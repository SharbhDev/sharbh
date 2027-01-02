use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use srx_kernel::PathRedactionContext;
use srx_proto::{
    ApprovalCard, ContentDigest, ReportKind, ReportSymptomKind, SessionId, Sha256Digest,
};
use srx_tui::{
    ApprovalModal, DiffScopeMode, ReportField, TuiApp, TuiEditorState, TuiLoopAction, TuiPane,
    dispatch_submitted_line, handle_key_event, read_tui_file_window, search_tui_workspace,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("srx-tui-int-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    dir
}

fn key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
    KeyEvent::new(code, modifiers)
}

fn type_text(
    app: &mut TuiApp,
    text: &str,
    ctx: &PathRedactionContext,
    root: Option<&std::path::Path>,
) {
    for ch in text.chars() {
        assert_eq!(
            handle_key_event(
                app,
                key(KeyCode::Char(ch), KeyModifiers::NONE),
                ctx,
                root,
                None
            ),
            TuiLoopAction::Continue
        );
    }
}

fn sample_approval_card(scope: &str) -> ApprovalCard {
    ApprovalCard {
        request_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        worktree_label: "wt-main".to_owned(),
        agent_label: "agent-1".to_owned(),
        action_digest: ContentDigest([3u8; 32]),
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        determining_policy_ids: vec!["inv-5-egress-require-approval".to_owned()],
        scope_summary: scope.to_owned(),
        command_preview: "curl https://example.com".to_owned(),
        diff_hunks: Vec::new(),
        impacted_file_count: 1,
        impacted_symbol_count: 1,
        top_impacted_paths: vec!["src/lib.rs".to_owned()],
        action_risk: 2,
        reversible: true,
        tainted: false,
        session_scope_eligible: true,
        prompt_options: vec!["Allow once".to_owned(), "Deny".to_owned()],
        arming_deadzone_ms: 400,
        expires_ns: 9_999_999_999,
    }
}

#[test]
fn workspace_search_and_slash_command_filter_and_scrub() {
    let dir = temp_dir("search");
    fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    fs::create_dir_all(dir.join("ignored")).unwrap_or_else(|e| panic!("mkdir ignored: {e}"));
    fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
    fs::create_dir_all(dir.join(".git")).unwrap_or_else(|e| panic!("mkdir .git: {e}"));

    fs::write(dir.join(".gitignore"), "ignored/\n").unwrap_or_else(|e| panic!("gitignore: {e}"));
    fs::write(
        dir.join("src/a.rs"),
        "fn main() {\n    let k = \"Needle sk-1234567890abcdefghijklmnop\";\n}\n",
    )
    .unwrap_or_else(|e| panic!("write a.rs: {e}"));
    fs::write(dir.join("src/b.rs"), "pub fn needle() {}\n")
        .unwrap_or_else(|e| panic!("write b.rs: {e}"));
    fs::write(dir.join("ignored/c.rs"), "needle ignored\n")
        .unwrap_or_else(|e| panic!("write c.rs: {e}"));
    fs::write(dir.join(".env"), "TOKEN=needle\n").unwrap_or_else(|e| panic!("write .env: {e}"));
    fs::write(dir.join(".env.local"), "SECRET=needle\n")
        .unwrap_or_else(|e| panic!("write .env.local: {e}"));
    fs::write(dir.join(".srx/cfg.toml"), "needle = 1\n")
        .unwrap_or_else(|e| panic!("write .srx: {e}"));
    fs::write(dir.join(".git/config"), "needle = 1\n")
        .unwrap_or_else(|e| panic!("write .git: {e}"));
    fs::write(dir.join("src/bin.dat"), b"needle\0\x01\x02")
        .unwrap_or_else(|e| panic!("write bin: {e}"));

    #[cfg(unix)]
    {
        let outside = temp_dir("outside");
        fs::write(outside.join("leak.rs"), "needle outside\n")
            .unwrap_or_else(|e| panic!("write leak: {e}"));
        let _ = std::os::unix::fs::symlink(outside.join("leak.rs"), dir.join("src/link.rs"));
    }

    let (hits, scanned, truncated) =
        search_tui_workspace(&dir, "needle", false).unwrap_or_else(|e| panic!("search: {e}"));
    assert_eq!(hits.len(), 2);
    assert!(scanned >= 2);
    assert!(!truncated);
    assert_eq!(hits[0].rel_path, "src/a.rs");
    assert_eq!(hits[0].line, 2);
    assert_eq!(hits[1].rel_path, "src/b.rs");

    let (exact, _, _) =
        search_tui_workspace(&dir, "needle", true).unwrap_or_else(|e| panic!("case search: {e}"));
    assert_eq!(exact.len(), 1);
    assert_eq!(exact[0].rel_path, "src/b.rs");

    let mut app = TuiApp::new();
    let ctx = PathRedactionContext::default();
    dispatch_submitted_line(&mut app, "/search needle", &ctx, Some(&dir), None);
    let joined = app.chat_lines.join("\n");
    assert!(joined.contains("Found 2 matches"));
    assert!(joined.contains("src/a.rs:2:"));
    assert!(!joined.contains("sk-1234567890abcdefghijklmnop"));

    dispatch_submitted_line(&mut app, "/search -c needle", &ctx, Some(&dir), None);
    assert!(app.chat_lines.iter().any(|l| l.contains("Found 1 matches")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_file_window_enforces_confinement_and_slash_open() {
    let dir = temp_dir("open");
    fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    fs::write(dir.join(".env"), "KEY=secret\n").unwrap_or_else(|e| panic!("write .env: {e}"));
    fs::write(dir.join("src/bin.dat"), b"abc\0def").unwrap_or_else(|e| panic!("write bin: {e}"));
    let mut lines = String::new();
    for i in 1..=60 {
        lines.push_str(&format!("row {i}\n"));
    }
    fs::write(dir.join("src/data.txt"), lines).unwrap_or_else(|e| panic!("write data: {e}"));

    #[cfg(unix)]
    {
        use srx_tui::DEFAULT_TUI_VIEW_LINES;
        let outside = temp_dir("open-out");
        fs::write(outside.join("secret.txt"), "nope\n")
            .unwrap_or_else(|e| panic!("write outside: {e}"));
        let _ = std::os::unix::fs::symlink(outside.join("secret.txt"), dir.join("src/sym.txt"));
        assert!(read_tui_file_window(&dir, "src/sym.txt", 1, DEFAULT_TUI_VIEW_LINES).is_err());
    }

    assert!(read_tui_file_window(&dir, "../etc/passwd", 1, 10).is_err());
    assert!(read_tui_file_window(&dir, "/etc/passwd", 1, 10).is_err());
    assert!(read_tui_file_window(&dir, ".env", 1, 10).is_err());
    assert!(read_tui_file_window(&dir, "src/bin.dat", 1, 10).is_err());

    let excerpt = read_tui_file_window(&dir, "src/data.txt", 10, 5)
        .unwrap_or_else(|e| panic!("excerpt: {e}"));
    assert_eq!(excerpt.start_line, 10);
    assert_eq!(excerpt.total_lines, 60);
    assert_eq!(excerpt.lines.len(), 5);
    assert_eq!(excerpt.lines[0], (10, "row 10".to_owned()));

    let mut app = TuiApp::new();
    let ctx = PathRedactionContext::default();
    dispatch_submitted_line(&mut app, "/open src/data.txt 58", &ctx, Some(&dir), None);
    let joined = app.chat_lines.join("\n");
    assert!(joined.contains("src/data.txt (from line 58, 60 total lines)"));
    assert!(joined.contains("  58 | row 58"));
    assert!(joined.contains("  60 | row 60"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn handle_key_event_routes_modals_chat_steer_diff_and_standalone() {
    let mut app = TuiApp::new();
    let ctx = PathRedactionContext::default();

    // Plain message and Alt+Enter steer.
    type_text(&mut app, "hello world", &ctx, None);
    handle_key_event(
        &mut app,
        key(KeyCode::Enter, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(app.chat_lines.iter().any(|l| l == "> hello world"));

    type_text(&mut app, "focus tests", &ctx, None);
    handle_key_event(
        &mut app,
        key(KeyCode::Enter, KeyModifiers::ALT),
        &ctx,
        None,
        None,
    );
    assert!(app.chat_lines.iter().any(|l| l == "[steer] focus tests"));

    // ApprovalModal captures keys, blocks Esc (VER-SURF-27), and toggles via Alt+A.
    app.approval_modal = Some(ApprovalModal::new(sample_approval_card("egress call")));
    app.composer.buffer.clear();
    handle_key_event(
        &mut app,
        key(KeyCode::Char('x'), KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(app.composer.buffer.is_empty());
    handle_key_event(
        &mut app,
        key(KeyCode::Down, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    handle_key_event(
        &mut app,
        key(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    let Some(open_modal) = app.approval_modal.as_ref() else {
        panic!("modal stays open on Esc");
    };
    assert!(open_modal.esc_hint_visible);
    assert!(open_modal.chosen.is_none());
    let mut hint_term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40))
        .unwrap_or_else(|e| panic!("init test terminal: {e}"));
    hint_term
        .draw(|f| srx_tui::render_app(f, &app))
        .unwrap_or_else(|e| panic!("render approval micro-hint: {e}"));
    let hint_screen: String = hint_term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(hint_screen.contains(srx_kit::APPROVAL_ESC_MICRO_HINT));

    // Alt+A minimizes to header beacon without stealing composer focus.
    handle_key_event(
        &mut app,
        key(KeyCode::Char('a'), KeyModifiers::ALT),
        &ctx,
        None,
        None,
    );
    let Some(min_modal) = app.approval_modal.as_ref() else {
        panic!("modal stays pending");
    };
    assert!(min_modal.minimized);
    assert!(!min_modal.esc_hint_visible);
    let mut beacon_term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40))
        .unwrap_or_else(|e| panic!("init beacon terminal: {e}"));
    beacon_term
        .draw(|f| srx_tui::render_app(f, &app))
        .unwrap_or_else(|e| panic!("render minimized beacon: {e}"));
    let beacon_screen: String = beacon_term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(beacon_screen.contains("[APPROVAL PENDING (Alt+A)]"));
    handle_key_event(
        &mut app,
        key(KeyCode::Char('z'), KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert_eq!(app.composer.buffer, "z");
    app.composer.buffer.clear();

    // Alt+A restores the approval modal, then Enter confirms selected option.
    handle_key_event(
        &mut app,
        key(KeyCode::Char('a'), KeyModifiers::ALT),
        &ctx,
        None,
        None,
    );
    assert!(app.approval_modal.as_ref().is_some_and(|m| !m.minimized));
    app.approval_modal = Some(ApprovalModal::new(sample_approval_card("allow task")));
    handle_key_event(
        &mut app,
        key(KeyCode::Up, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    handle_key_event(
        &mut app,
        key(KeyCode::Up, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    handle_key_event(
        &mut app,
        key(KeyCode::Enter, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(app.approval_modal.is_none());
    assert!(
        app.chat_lines
            .iter()
            .any(|l| l == "[approval] allow task -> Allow once")
    );

    // ReportComposerModal typing, field cycling, kind/symptom toggle, preview, and close.
    app.open_report_composer(ReportKind::Bug, ctx.clone());
    type_text(&mut app, "Bug title", &ctx, None);
    handle_key_event(
        &mut app,
        key(KeyCode::Tab, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert_eq!(
        app.report_modal.as_ref().map(|m| m.active_field),
        Some(ReportField::Body)
    );
    type_text(&mut app, "Details here", &ctx, None);
    handle_key_event(
        &mut app,
        key(KeyCode::Tab, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    handle_key_event(
        &mut app,
        key(KeyCode::Tab, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert_eq!(
        app.report_modal.as_ref().map(|m| m.active_field),
        Some(ReportField::Symptom)
    );
    handle_key_event(
        &mut app,
        key(KeyCode::Char(' '), KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert_eq!(
        app.report_modal.as_ref().and_then(|m| m.symptom_kind),
        Some(ReportSymptomKind::Regression)
    );
    handle_key_event(
        &mut app,
        key(KeyCode::Char('p'), KeyModifiers::CONTROL),
        &ctx,
        None,
        None,
    );
    assert!(
        app.report_modal
            .as_ref()
            .and_then(|m| m.preview_sha256)
            .is_some()
    );
    handle_key_event(
        &mut app,
        key(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(app.report_modal.is_none());

    // Diff review slash round-trip.
    app.diff_review.hunks = vec!["@@ -1 +1 @@".to_owned()];
    dispatch_submitted_line(&mut app, "/diff-reject-all", &ctx, None, None);
    assert!(app.diff_review.hunks.is_empty());
    dispatch_submitted_line(&mut app, "/diff-undo", &ctx, None, None);
    assert_eq!(app.diff_review.hunks.len(), 1);
    dispatch_submitted_line(&mut app, "/diff-scope", &ctx, None, None);
    assert_eq!(app.diff_review.scope, DiffScopeMode::CumulativeUnreviewed);

    // Standalone daemon commands fail softly with notices.
    dispatch_submitted_line(&mut app, "/map auth", &ctx, None, None);
    dispatch_submitted_line(&mut app, "/workers", &ctx, None, None);
    assert!(
        app.chat_lines
            .iter()
            .filter(|l| l.contains("Standalone mode"))
            .count()
            >= 2
    );

    // Double-Esc cancels turn; Ctrl+Q quits.
    handle_key_event(
        &mut app,
        key(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    handle_key_event(
        &mut app,
        key(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(
        app.chat_lines
            .iter()
            .any(|l| l == "[turn] Cancel requested. Quick Check skipped.")
    );
    assert_eq!(
        handle_key_event(
            &mut app,
            key(KeyCode::Char('q'), KeyModifiers::CONTROL),
            &ctx,
            None,
            None
        ),
        TuiLoopAction::Quit
    );
}

#[test]
fn header_renders_ambient_usage_and_breaker_badge() {
    let mut app = TuiApp::new().with_layout_mode(srx_tui::LayoutMode::Full);
    app.usage = Some(srx_proto::UsageSummaryResp {
        active_model: "local".to_owned(),
        prompt_tokens: 10_000,
        completion_tokens: 2_500,
        total_usd_micros: 450_000,
        task_usd_cap_micros: 500_000,
        campaign_usd_cap_micros: 2_000_000,
        active_sessions: 1,
        active_schedules: 0,
        circuit_breaker_state: "open".to_owned(),
    });
    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(140, 40))
        .unwrap_or_else(|e| panic!("init usage terminal: {e}"));
    term.draw(|f| srx_tui::render_app(f, &app))
        .unwrap_or_else(|e| panic!("render usage header: {e}"));
    let screen: String = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(screen.contains("12.5k tok · $0.45/$0.50 [OPEN]"));
}

#[test]
fn a_listed_command_never_answers_unknown_command() {
    let ctx = PathRedactionContext::default();
    let run = |line: &str| {
        let mut app = TuiApp::new();
        app.chat_lines.clear();
        let _ = dispatch_submitted_line(&mut app, line, &ctx, None, None);
        app
    };
    let is_unknown = |app: &TuiApp| app.chat_lines.iter().any(|l| l.contains("Unknown command"));
    let wrong: Vec<&str> = srx_tui::SLASH_COMMAND_CATALOG
        .iter()
        .map(|spec| spec.command)
        .filter(|command| is_unknown(&run(command)))
        .collect();
    assert!(wrong.is_empty(), "{wrong:?}");

    for (line, answer) in [
        (
            "/goal make a file",
            "usage: /goal <task> --verify <command>",
        ),
        (
            "/loop make a file",
            "usage: /loop <task> --verify <command>",
        ),
        ("/map --budget x", "[map] invalid --budget value `x`"),
        ("/swarm hi", "[swarm] usage: "),
        ("/theme", "[theme] active=sharbh-dark"),
        ("/theme bogus", "[theme] unknown theme 'bogus'"),
        ("/add-dir", "[workspace] usage: /add-dir"),
        ("/add-dir ../x", "[workspace] Rejected directory"),
        ("/density", "[density] requested="),
        ("/tools", "[tools] open_file="),
    ] {
        let app = run(line);
        assert!(
            app.chat_lines.len() == 1 && app.chat_lines[0].contains(answer),
            "{line}: {:?}",
            app.chat_lines
        );
    }

    // Controls: a name that is not a command, and a theme that an unknown name must not reset.
    assert!(is_unknown(&run("/no-such-command")));
    let mut app = TuiApp::new();
    for line in ["/theme nord", "/theme bogus"] {
        let _ = dispatch_submitted_line(&mut app, line, &ctx, None, None);
        assert_eq!(app.theme_ref.slug(), "nord", "{line}");
    }
}

#[test]
fn dag_pane_proposal_checklist_navigation_toggle_and_render() {
    let mut app = TuiApp::new();
    let ctx = PathRedactionContext::default();
    let id = srx_proto::PlanItemId([0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let batch = srx_proto::PlanProposalBatch {
        entries: vec![
            srx_proto::PlanProposalEntry {
                expected_blake3: None,
                op: srx_proto::PlanOp::CreateTask {
                    id,
                    key: "t-plan".to_owned(),
                    kind: srx_proto::PlanKind::Task,
                    title: "Ship checklist".to_owned(),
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
                    body_diff: "+step".to_owned(),
                },
            },
        ],
        tainted_sources: Vec::new(),
        bundle_blake3: srx_proto::ContentDigest([0u8; 32]),
    };

    app.open_proposal_review(batch, None);
    app.active_pane = srx_tui::TuiPane::DagPlan;

    handle_key_event(
        &mut app,
        key(KeyCode::Char('j'), KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    handle_key_event(
        &mut app,
        key(KeyCode::Char(' '), KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    let Some(review) = app.proposal_review.as_ref() else {
        panic!("expected active proposal review");
    };
    assert_eq!(review.cursor, 1);
    assert_eq!(review.selected, vec![true, false]);

    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(160, 40))
        .unwrap_or_else(|e| panic!("init dag terminal: {e}"));
    term.draw(|f| srx_tui::render_app(f, &app))
        .unwrap_or_else(|e| panic!("render dag checklist: {e}"));
    let screen: String = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(screen.contains("[x]"));
    assert!(screen.contains("[ ]"));
    assert!(screen.contains("t-plan"));
    assert!(screen.contains("Ship checklist"));

    handle_key_event(
        &mut app,
        key(KeyCode::Char('c'), KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert_eq!(
        app.proposal_review.as_ref().map(|r| r.selected_count()),
        Some(0)
    );

    handle_key_event(
        &mut app,
        key(KeyCode::Char('a'), KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert_eq!(
        app.proposal_review.as_ref().map(|r| r.selected_count()),
        Some(2)
    );

    for ch in "/plan-discard".chars() {
        handle_key_event(
            &mut app,
            key(KeyCode::Char(ch), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
    }
    handle_key_event(
        &mut app,
        key(KeyCode::Enter, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(app.proposal_review.is_none());
}

#[test]
fn esc_or_a_prompt_goes_back_from_another_pane_to_the_chat() {
    use srx_tui::TuiPane;
    let ctx = PathRedactionContext::default();
    let press = |app: &mut TuiApp, code: KeyCode, mods: KeyModifiers| {
        let _ = handle_key_event(app, key(code, mods), &ctx, None, None);
    };
    for pane in TuiPane::ALL {
        let mut app = TuiApp::new();
        app.composer.buffer = "draft".to_owned();
        app.active_pane = pane;
        app.dismiss_canvas_turn0_hint();
        press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(app.active_pane, TuiPane::ChatPty, "{pane:?}");
        assert_eq!(app.composer.buffer, "draft");
        // Only an Esc in the chat counts as the first of the two that cancel a turn.
        assert_eq!(app.composer.pending_esc, pane == TuiPane::ChatPty);
    }

    let mut app = TuiApp::new();
    let open_diff = |app: &mut TuiApp| {
        let _ = dispatch_submitted_line(app, "/diff", &ctx, None, None);
        assert_eq!(app.active_pane, TuiPane::DiffReview);
    };
    for (text, mods) in [
        ("hello", KeyModifiers::NONE),
        ("hello", KeyModifiers::ALT),
        ("/plan hello", KeyModifiers::NONE),
    ] {
        open_diff(&mut app);
        app.composer.buffer = text.to_owned();
        press(&mut app, KeyCode::Enter, mods);
        assert_eq!(app.active_pane, TuiPane::ChatPty, "{text} {mods:?}");
    }

    // A command for the diff keeps the diff open, and Esc closes the command list first.
    open_diff(&mut app);
    let _ = dispatch_submitted_line(&mut app, "/diff-scope", &ctx, None, None);
    assert_eq!(app.active_pane, TuiPane::DiffReview);
    press(&mut app, KeyCode::Char('/'), KeyModifiers::NONE);
    press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
    assert_eq!(app.active_pane, TuiPane::DiffReview);
    press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
    assert_eq!(app.active_pane, TuiPane::ChatPty);

    // The distraction-free editor has no prompt line, so Esc does not leave it.
    app.active_pane = TuiPane::Editor;
    app.composer.buffer.clear();
    press(&mut app, KeyCode::F(11), KeyModifiers::SHIFT);
    press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
    assert_eq!(app.active_pane, TuiPane::Editor);
}

#[test]
fn diff_pane_risk_sorting_and_boilerplate_fold_toggle() {
    let mut app = TuiApp::new();
    let ctx = PathRedactionContext::default();
    app.active_pane = srx_tui::TuiPane::DiffReview;
    app.diff_review.hunks = vec![
        "diff --git a/Cargo.lock b/Cargo.lock".to_owned(),
        "@@ -1 +1 @@".to_owned(),
        "+checksum = \"abc\"".to_owned(),
        "diff --git a/src/lib.rs b/src/lib.rs".to_owned(),
        "@@ -1 +1 @@".to_owned(),
        "+pub fn ok() {}".to_owned(),
        "diff --git a/policies/main.cedar b/policies/main.cedar".to_owned(),
        "@@ -1 +1 @@".to_owned(),
        "+permit(principal);".to_owned(),
    ];

    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(180, 60))
        .unwrap_or_else(|e| panic!("init diff terminal: {e}"));
    term.draw(|f| srx_tui::render_app(f, &app))
        .unwrap_or_else(|e| panic!("render folded diff: {e}"));
    let folded: String = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    let high_pos = folded
        .find("[HIGH] policies/main.cedar")
        .unwrap_or_else(|| panic!("missing high section in {folded}"));
    let std_pos = folded
        .find("src/lib.rs")
        .unwrap_or_else(|| panic!("missing normal section in {folded}"));
    let bp_pos = folded
        .find("[AUTO-FOLD] Cargo.lock")
        .unwrap_or_else(|| panic!("missing boilerplate section in {folded}"));
    assert!(high_pos < std_pos && std_pos < bp_pos);
    assert!(!folded.contains("checksum = \"abc\""));

    handle_key_event(
        &mut app,
        key(KeyCode::Char('f'), KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(app.diff_review.show_boilerplate_hunks);

    term.draw(|f| srx_tui::render_app(f, &app))
        .unwrap_or_else(|e| panic!("render expanded diff: {e}"));
    let expanded: String = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(expanded.contains("checksum = \"abc\""));
    assert!(expanded.contains("[expanded]"));

    for ch in "/diff-fold".chars() {
        handle_key_event(
            &mut app,
            key(KeyCode::Char(ch), KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
    }
    handle_key_event(
        &mut app,
        key(KeyCode::Enter, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(!app.diff_review.show_boilerplate_hunks);
}

#[cfg(unix)]
#[test]
fn schedule_slash_reaches_scheduler_not_outliner_planning() {
    let mut app = TuiApp::new();
    let ctx = PathRedactionContext::default();
    let standalone = "[schedule] Standalone mode (no --state-dir configured).";

    dispatch_submitted_line(&mut app, "/schedule list", &ctx, None, None);
    assert_eq!(app.chat_lines.last().map(String::as_str), Some(standalone));
    assert!(!app.chat_lines.iter().any(|l| l.starts_with("[plan]")));

    app.outliner.load_document_from_disk("pages/a.md", "- a\n");
    app.outliner.active = true;
    for line in ["/schedule", "/schedule list", "/schedule run job-1"] {
        dispatch_submitted_line(&mut app, line, &ctx, None, None);
        assert_eq!(
            app.chat_lines.last().map(String::as_str),
            Some(standalone),
            "{line}"
        );
    }
    assert!(!app.outliner.source_text.contains("SCHEDULED:"));

    dispatch_submitted_line(&mut app, "/schedule 2030-01-02", &ctx, None, None);
    assert_eq!(
        app.chat_lines.last().map(String::as_str),
        Some("[schedule] updated")
    );
    assert!(app.outliner.source_text.contains("SCHEDULED: <2030-01-02"));

    dispatch_submitted_line(&mut app, "/deadline 2030-01-03", &ctx, None, None);
    assert_eq!(
        app.chat_lines.last().map(String::as_str),
        Some("[deadline] updated")
    );
    assert!(app.outliner.source_text.contains("DEADLINE: <2030-01-03"));

    dispatch_submitted_line(&mut app, "/schedule clear", &ctx, None, None);
    assert_eq!(
        app.chat_lines.last().map(String::as_str),
        Some("[schedule] cleared")
    );
    assert!(!app.outliner.source_text.contains("SCHEDULED:"));
    assert!(app.outliner.source_text.contains("DEADLINE: <2030-01-03"));
}

#[test]
fn enter_at_the_end_of_a_parent_bullet_keeps_its_children() {
    let mut app = TuiApp::new();
    let ctx = PathRedactionContext::default();
    let press = |app: &mut TuiApp, code: KeyCode| {
        let _ = handle_key_event(app, key(code, KeyModifiers::NONE), &ctx, None, None);
    };
    app.outliner
        .load_document_from_disk("pages/demo.md", "- Parent\n  id:: u-1\n  - Child\n- Next\n");
    app.outliner.active = true;
    app.outliner.focused_block = 0;
    app.outliner.enter_edit_mode();
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('x'));
    assert_eq!(
        app.outliner.source_text,
        "- Parent\n  id:: u-1\n  - Child\n- x\n- Next\n"
    );

    // With the cursor inside the text, Enter still splits the bullet.
    app.outliner.focused_block = 1;
    app.outliner.edit_cursor_byte = 2;
    press(&mut app, KeyCode::Enter);
    assert_eq!(
        app.outliner.source_text,
        "- Parent\n  id:: u-1\n  - Ch\n  - ild\n- x\n- Next\n"
    );
}

#[test]
fn enter_starts_a_new_line_in_the_focused_editor() {
    let ctx = PathRedactionContext::default();
    let mut app = TuiApp::new();
    app.active_pane = TuiPane::Editor;
    let press = |app: &mut TuiApp, code: KeyCode, mods: KeyModifiers| {
        let _ = handle_key_event(app, key(code, mods), &ctx, None, None);
    };
    press(&mut app, KeyCode::Char('a'), KeyModifiers::NONE);
    press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
    press(&mut app, KeyCode::Char('b'), KeyModifiers::NONE);
    assert_eq!(app.editor.text(), "a\nb");
    // A terminal with the Kitty protocol reports Shift+Enter; it must not reach the composer.
    app.kkp_enabled = true;
    press(&mut app, KeyCode::Enter, KeyModifiers::SHIFT);
    assert_eq!(app.editor.text(), "a\nb\n");
    assert!(app.composer.buffer.is_empty());

    // A CRLF buffer keeps its line-ending style.
    app.editor = TuiEditorState::open_text("dos.txt", "one\r\ntwo\r\n");
    press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
    assert_eq!(app.editor.text(), "\r\none\r\ntwo\r\n");

    // Enter still sends the chat message when the composer holds text.
    app.composer.buffer = "hello".to_owned();
    press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
    assert!(app.composer.buffer.is_empty());
    assert!(app.chat_lines.iter().any(|l| l == "> hello"));
    assert_eq!(app.editor.text(), "\r\none\r\ntwo\r\n");
}
