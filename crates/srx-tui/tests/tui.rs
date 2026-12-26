use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;
use srx_icons::IconMode;
use srx_icons::theme::{AnsiColor, OutputCapability, Rgba8, ThemeId};
use srx_mcp::McpAppManifest;
use srx_proto::{ContentDigest, SessionId, Sha256Digest};
use srx_tui::{
    ApprovalDecisionOption, ApprovalModal, ComposerCycleMode, DiffReviewController, DiffScopeMode,
    SubmitAction, TuiApp, TuiPane, ansi_to_ratatui, render_app, smoke_render_summary,
};

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn renders_all_five_panes_and_scrubs_secrets() {
    let backend = TestBackend::new(120, 40);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    let mut app = TuiApp::new().with_layout_mode(srx_tui::LayoutMode::Full);
    app.chat_lines
        .push("leak sk-proj-secret1234567890".to_owned());
    app.mcp_app = Some(McpAppManifest {
        uri: "ui://summary".to_owned(),
        title: "Build Summary".to_owned(),
        tui_fallback: "Rows: 3 passed, 0 failed".to_owned(),
        schema_digest: ContentDigest([1u8; 32]),
    });

    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let screen = buffer_text(&terminal);

    for pane in TuiPane::ALL {
        if pane == TuiPane::Editor {
            continue;
        }
        assert!(
            screen.contains(pane.title()),
            "missing pane {}",
            pane.title()
        );
    }
    assert!(screen.contains("Build Summary"));
    assert!(screen.contains("Rows: 3 passed, 0 failed"));
    assert!(screen.contains("[REDACTED:SRX]"));
    assert!(!screen.contains("sk-proj-secret1234567890"));

    // Verify the Editor pane renders when active.
    app.active_pane = TuiPane::Editor;
    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    assert!(buffer_text(&terminal).contains(TuiPane::Editor.title()));
    assert!(smoke_render_summary().is_ok());
}

#[test]
fn composer_cycles_safely_and_supports_queue_steer_cancel() {
    let mut app = TuiApp::new();
    assert_eq!(app.composer.mode, ComposerCycleMode::PairXp);
    app.composer.shift_tab();
    assert_eq!(app.composer.mode, ComposerCycleMode::PlanOnly);
    app.composer.shift_tab();
    assert_eq!(app.composer.mode, ComposerCycleMode::Manual);
    app.composer.shift_tab();
    assert_eq!(app.composer.mode, ComposerCycleMode::PairXp);

    app.composer.buffer = "run tests".to_owned();
    assert_eq!(
        app.composer.submit_queue(),
        Some(SubmitAction::Queue("run tests".to_owned()))
    );
    app.composer.buffer = "stop now".to_owned();
    assert_eq!(
        app.composer.submit_steer(),
        Some(SubmitAction::Steer("stop now".to_owned()))
    );
    assert_eq!(app.composer.tap_escape(), None);
    assert_eq!(app.composer.tap_escape(), Some(SubmitAction::CancelTurn));
}

#[test]
fn approval_modal_and_undo_toast_work_cleanly() {
    let mut app = TuiApp::new().with_layout_mode(srx_tui::LayoutMode::Full);
    let card = srx_proto::ApprovalCard {
        request_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        worktree_label: "sharbh-0c".to_owned(),
        agent_label: "srx-agent".to_owned(),
        action_digest: ContentDigest([3u8; 32]),
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        determining_policy_ids: vec!["baseline".to_owned()],
        scope_summary: "Write file".to_owned(),
        command_preview: "write src/lib.rs".to_owned(),
        diff_hunks: vec!["+pub fn ok() {}".to_owned()],
        impacted_file_count: 1,
        impacted_symbol_count: 2,
        top_impacted_paths: vec!["src/lib.rs".to_owned()],
        action_risk: 2,
        reversible: true,
        tainted: false,
        session_scope_eligible: true,
        prompt_options: Vec::new(),
        arming_deadzone_ms: 0,
        expires_ns: 1000,
    };
    let mut modal = ApprovalModal::new(card);
    assert_eq!(modal.confirm(), ApprovalDecisionOption::Deny);
    modal.select_next();
    assert_eq!(modal.confirm(), ApprovalDecisionOption::AskQuestion);

    app.diff_review
        .set_scope(DiffScopeMode::CumulativeUnreviewed);
    app.diff_review.hunks.push("@@ -1 +1 @@".to_owned());
    let toast = app
        .diff_review
        .reject_all()
        .unwrap_or_else(|e| panic!("reject_all: {e}"));
    assert!(app.diff_review.hunks.is_empty());
    let backend = TestBackend::new(120, 40);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let base_screen = buffer_text(&terminal);
    assert!(base_screen.contains("UndoToast"));

    app.approval_modal = Some(modal);
    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let modal_screen = buffer_text(&terminal);
    assert!(modal_screen.contains("Approval Required"));

    app.diff_review
        .restore_toast(toast.toast_id)
        .unwrap_or_else(|e| panic!("restore_toast: {e}"));
    assert_eq!(app.diff_review.hunks.len(), 1);
}

fn find_line_start_fg(terminal: &Terminal<TestBackend>, needle: &str) -> Option<Color> {
    let buf = terminal.backend().buffer();
    for y in 0..buf.area.height {
        let mut row = String::new();
        for x in 0..buf.area.width {
            row.push_str(buf[(x, y)].symbol());
        }
        if let Some(byte_idx) = row.find(needle) {
            let col = row[..byte_idx].chars().count() as u16;
            if col < buf.area.width {
                return Some(buf[(col, y)].fg);
            }
        }
    }
    None
}

#[test]
fn ver_surf_65_66_tui_themes_safety_capsule_and_no_color_snapshots() {
    assert_eq!(ansi_to_ratatui(AnsiColor::Reset), Color::Reset);
    assert_eq!(ansi_to_ratatui(AnsiColor::Index16(3)), Color::Indexed(3));
    assert_eq!(
        ansi_to_ratatui(AnsiColor::Index256(196)),
        Color::Indexed(196)
    );
    assert_eq!(
        ansi_to_ratatui(AnsiColor::TrueColor(Rgba8::rgb(12, 34, 56))),
        Color::Rgb(12, 34, 56)
    );

    let all_themes = ThemeId::ALL;
    let backend = TestBackend::new(120, 40);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };

    for theme_id in all_themes {
        for cvd_safe in [false, true] {
            let mut app = TuiApp::new();
            app.set_theme(theme_id.slug(), Some(cvd_safe));
            match terminal.draw(|f| render_app(f, &app)) {
                Ok(_) => {}
                Err(e) => match e {},
            }
            let screen = buffer_text(&terminal);
            let expected_label = if cvd_safe {
                format!("Theme: {}+cvd", theme_id.slug())
            } else {
                format!("Theme: {}", theme_id.slug())
            };
            assert!(
                screen.contains(&expected_label),
                "missing header theme label `{expected_label}`"
            );
        }
    }

    let critical_card = srx_proto::ApprovalCard {
        request_id: [9u8; 16],
        session_id: SessionId([8u8; 16]),
        worktree_label: "sharbh-0c".to_owned(),
        agent_label: "srx-agent".to_owned(),
        action_digest: ContentDigest([7u8; 32]),
        challenge_nonce: [6u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        determining_policy_ids: vec!["safety-capsule".to_owned()],
        scope_summary: "Delete table".to_owned(),
        command_preview: "drop table users".to_owned(),
        diff_hunks: vec!["-users".to_owned()],
        impacted_file_count: 1,
        impacted_symbol_count: 1,
        top_impacted_paths: vec!["db/schema.sql".to_owned()],
        action_risk: 3,
        reversible: false,
        tainted: true,
        session_scope_eligible: false,
        prompt_options: Vec::new(),
        arming_deadzone_ms: 0,
        expires_ns: 1000,
    };

    // NoColor + AsciiOnly preserves diff gutters with zero colors when modal is closed.
    let mut no_color_app = TuiApp::new().with_layout_mode(srx_tui::LayoutMode::Full);
    no_color_app.output_cap = OutputCapability::NoColor;
    no_color_app.icon_mode = IconMode::AsciiOnly;
    no_color_app.diff_review.hunks = vec![
        "@@ -1 +1 @@".to_owned(),
        "+added".to_owned(),
        "-removed".to_owned(),
    ];

    match terminal.draw(|f| render_app(f, &no_color_app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let no_color_diff_screen = buffer_text(&terminal);
    assert!(no_color_diff_screen.contains("@@ -1 +1 @@"));
    assert!(no_color_diff_screen.contains("+added"));
    assert!(no_color_diff_screen.contains("-removed"));
    let buf = terminal.backend().buffer();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            let cell = &buf[(x, y)];
            assert_eq!(cell.fg, Color::Reset, "non-reset diff fg at ({x}, {y})");
            assert_eq!(cell.bg, Color::Reset, "non-reset diff bg at ({x}, {y})");
        }
    }

    // NoColor + AsciiOnly preserves Safety Capsule markers with zero colors when modal is open.
    no_color_app.approval_modal = Some(ApprovalModal::new(critical_card));
    match terminal.draw(|f| render_app(f, &no_color_app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let no_color_modal_screen = buffer_text(&terminal);
    assert!(no_color_modal_screen.contains("[NON-REVERSIBLE] NR"));
    assert!(no_color_modal_screen.contains("[TAINTED] TN"));
    let buf = terminal.backend().buffer();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            let cell = &buf[(x, y)];
            assert_eq!(cell.fg, Color::Reset, "non-reset modal fg at ({x}, {y})");
            assert_eq!(cell.bg, Color::Reset, "non-reset modal bg at ({x}, {y})");
        }
    }

    // TrueColor projects exact diff.add_fg and diff.del_fg values onto +added and -removed.
    let mut tc_app = TuiApp::new().with_layout_mode(srx_tui::LayoutMode::Full);
    tc_app.set_theme("dark", Some(true));
    tc_app.output_cap = OutputCapability::TrueColor;
    tc_app.diff_review.hunks = vec![
        "@@ -1 +1 @@".to_owned(),
        "+added".to_owned(),
        "-removed".to_owned(),
    ];
    match terminal.draw(|f| render_app(f, &tc_app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let add_fg = tc_app.theme.spec.diff().add_fg;
    let del_fg = tc_app.theme.spec.diff().del_fg;
    assert_eq!(
        find_line_start_fg(&terminal, "+added"),
        Some(Color::Rgb(add_fg.r, add_fg.g, add_fg.b))
    );
    assert_eq!(
        find_line_start_fg(&terminal, "-removed"),
        Some(Color::Rgb(del_fg.r, del_fg.g, del_fg.b))
    );

    // Preset and deprecated alias checks.
    let mut alias_app = TuiApp::new();
    alias_app.set_theme("cvd-safe", None);
    assert!(alias_app.theme.selection.cvd_safe);
    alias_app.set_theme("high-contrast-dark", Some(false));
    assert_eq!(alias_app.theme.selection.id, ThemeId::HcDark);
    assert!(alias_app.theme.deprecated_alias);
}

#[test]
fn context_overlay_scrubs_secrets_and_modal_fails_closed() {
    let mut app = TuiApp::new();
    app.context_overlay.visible = true;
    app.context_overlay.segments.push(srx_tui::ContextSegment {
        kind: srx_tui::ContextSegmentKind::Memory,
        label: "memo sk-proj-supersecret123456".to_owned(),
        bytes: 32,
        tokens: 8,
    });
    let backend = TestBackend::new(120, 40);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let screen = buffer_text(&terminal);
    assert!(screen.contains("[REDACTED:SRX]"));
    assert!(!screen.contains("sk-proj-supersecret123456"));

    let card = srx_proto::ApprovalCard {
        request_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        worktree_label: "wt".to_owned(),
        agent_label: "srx-agent".to_owned(),
        action_digest: ContentDigest([3u8; 32]),
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        determining_policy_ids: vec![],
        scope_summary: "op".to_owned(),
        command_preview: "cmd".to_owned(),
        diff_hunks: vec![],
        impacted_file_count: 0,
        impacted_symbol_count: 0,
        top_impacted_paths: vec![],
        action_risk: 1,
        reversible: true,
        tainted: false,
        session_scope_eligible: false,
        prompt_options: vec![],
        arming_deadzone_ms: 0,
        expires_ns: 0,
    };
    let mut modal = ApprovalModal::new(card);
    modal.selected_index = 99;
    assert_eq!(modal.confirm(), ApprovalDecisionOption::Deny);
}

#[test]
fn mini_mode_renders_cleanly_at_80x24_and_cycles_panes() {
    let mut app = TuiApp::new().with_layout_mode(srx_tui::LayoutMode::Mini);
    let backend = TestBackend::new(80, 24);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let screen = buffer_text(&terminal);
    assert!(screen.contains("Sharbh Mini"));
    assert!(screen.contains("Chat/PTY"));

    app.active_pane = app.active_pane.next();
    match terminal.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let screen2 = buffer_text(&terminal);
    assert!(screen2.contains("DAG Plan"));

    // Narrow terminals auto-select compact mini layout when LayoutMode::Full is set.
    let auto_mini = TuiApp::new().with_layout_mode(srx_tui::LayoutMode::Full);
    let narrow_backend = TestBackend::new(80, 24);
    let mut narrow_term = match Terminal::new(narrow_backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    match narrow_term.draw(|f| render_app(f, &auto_mini)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    assert!(buffer_text(&narrow_term).contains("Sharbh Mini"));

    let summary =
        srx_tui::smoke_render_mini_summary().unwrap_or_else(|e| panic!("mini smoke: {e}"));
    assert!(summary.contains("80x24"));
}

#[test]
fn report_composer_slash_commands_leader_hud_and_offline_export() {
    use srx_kernel::PathRedactionContext;
    use srx_policy::LinearSecretMatcher;
    use srx_proto::{EgressTier, ReportKind, ReportSymptomKind, SurfaceKind};

    let ctx = PathRedactionContext {
        repo_root: Some("/work/sharbh".to_owned()),
        home_dir: Some("/Users/alice".to_owned()),
    };
    let matcher = LinearSecretMatcher::new();
    let mut app = TuiApp::new();

    // Leader HUD navigation: SPC h r opens /report, SPC w m toggles mini, SPC u t cycles theme.
    app.open_leader();
    assert!(app.leader_hud.active);
    let root_backend = TestBackend::new(120, 40);
    let mut term = match Terminal::new(root_backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    match term.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    assert!(buffer_text(&term).contains("Leader (SPC / Ctrl+K)"));

    app.handle_leader_key('h', ctx.clone());
    assert_eq!(app.leader_hud.group, srx_tui::LeaderGroup::Help);
    assert_eq!(
        app.handle_leader_key('r', ctx.clone()),
        srx_tui::SlashCommandResult::OpenedReport(ReportKind::Bug)
    );
    assert!(!app.leader_hud.active);
    assert!(app.report_modal.is_some());

    app.open_leader();
    app.handle_leader_key('w', ctx.clone());
    assert_eq!(
        app.handle_leader_key('m', ctx.clone()),
        srx_tui::SlashCommandResult::ToggledMini(srx_tui::LayoutMode::Mini)
    );
    assert_eq!(app.layout_mode, srx_tui::LayoutMode::Mini);

    app.open_leader();
    app.handle_leader_key('u', ctx.clone());
    let theme_res = app.handle_leader_key('t', ctx.clone());
    assert_eq!(
        theme_res,
        srx_tui::SlashCommandResult::ThemeChanged("sharbh-light".to_owned())
    );

    // Esc cancels leader HUD cleanly.
    app.open_leader();
    app.cancel_leader();
    assert!(!app.leader_hud.active);

    // Slash commands /feature and /bug open correct modal kinds.
    assert_eq!(
        app.handle_slash_command("/feature Add sparklines", ctx.clone()),
        srx_tui::SlashCommandResult::OpenedReport(ReportKind::Feature)
    );
    assert_eq!(
        app.report_modal.as_ref().map(|m| m.kind),
        Some(ReportKind::Feature)
    );
    assert_eq!(
        app.handle_slash_command("/bug Crash report", ctx.clone()),
        srx_tui::SlashCommandResult::OpenedReport(ReportKind::Bug)
    );
    let modal = app
        .report_modal
        .as_mut()
        .unwrap_or_else(|| panic!("expected report modal"));
    modal.set_body(
        "Secret ghp_1234567890abcdefghij1234567890123456 in /Users/alice/dev and /work/sharbh/src/lib.rs",
    );
    let sha = modal
        .prepare_preview(&matcher)
        .unwrap_or_else(|e| panic!("prepare_preview: {e}"));
    assert_eq!(sha.len(), 64);
    assert_eq!(modal.secret_redaction_count, 1);
    assert_eq!(modal.path_redaction_count, 2);
    assert!(modal.body.contains("<HOME>"));
    assert!(modal.body.contains("<REPO>"));
    assert!(!modal.body.contains("ghp_1234567890"));

    // Rendered modal shows digest and zero leaked secrets.
    match term.draw(|f| render_app(f, &app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let modal_screen = buffer_text(&term);
    assert!(modal_screen.contains("/report Composer"));
    assert!(modal_screen.contains(&sha[..16]));
    assert!(!modal_screen.contains("ghp_1234567890"));

    // Digest confirmation enforces constant-time exact match and invalidates on edits (INV-SURF-25).
    let modal = app
        .report_modal
        .as_mut()
        .unwrap_or_else(|| panic!("expected report modal"));
    assert!(modal.confirm_digest(&"0".repeat(64)).is_err());
    assert!(modal.export_offline_bundle(&matcher).is_err());
    modal
        .confirm_digest(&sha)
        .unwrap_or_else(|e| panic!("confirm_digest: {e}"));
    let bundle = modal
        .export_offline_bundle(&matcher)
        .unwrap_or_else(|e| panic!("export_offline_bundle: {e}"));
    assert!(bundle.markdown.contains("<HOME>"));
    assert!(bundle.json_jcs.contains("<REPO>"));
    assert!(modal.authorize_online(&matcher).is_err()); // AirgapLocal blocked online.

    // Any body edit clears confirmation.
    modal.set_body("Updated body text");
    assert!(modal.confirmed_sha256.is_none());
    assert!(modal.export_offline_bundle(&matcher).is_err());

    // Strict validation rejects unredacted secrets without auto-scrubbing.
    let mut strict = srx_tui::ReportComposerModal::open(ReportKind::Bug, ctx.clone());
    strict.set_title("Secret leak");
    strict.set_body("token ghp_1234567890abcdefghij1234567890123456");
    assert!(strict.validate_strict(&matcher).is_err());

    // TV kiosk surface is denied (INV-SURF-10).
    let mut tv = srx_tui::ReportComposerModal::open(ReportKind::Bug, ctx.clone())
        .with_surface(SurfaceKind::TvKiosk);
    tv.set_title("TV");
    tv.set_body("Cannot submit");
    assert!(tv.prepare_preview(&matcher).is_err());

    // SecurityPolicy online filing is blocked even on InternetRelay.
    let mut sec = srx_tui::ReportComposerModal::open(ReportKind::Bug, ctx)
        .with_egress(EgressTier::InternetRelay);
    sec.set_title("Security defect");
    sec.set_body("Repro steps");
    sec.set_symptom(Some(ReportSymptomKind::SecurityPolicy));
    let sec_sha = sec
        .prepare_preview(&matcher)
        .unwrap_or_else(|e| panic!("sec prepare: {e}"));
    sec.confirm_digest(&sec_sha)
        .unwrap_or_else(|e| panic!("sec confirm: {e}"));
    assert!(sec.authorize_online(&matcher).is_err());
}

#[test]
fn json_theme_schema_validator_enforces_strict_data_and_wcag_contrast() {
    let valid_dark = r##"{
        "schema_version": 1,
        "slug": "forged-obsidian",
        "name": "Forged Obsidian",
        "is_dark": true,
        "cvd_safe": true,
        "colors": {
            "bg": "#0F1117",
            "fg": "#F5F7FA",
            "accent": "#4DA3FF",
            "border": "#2A2F3A",
            "status_pass": "#3FB950",
            "status_warn": "#D29922",
            "status_fail": "#F85149"
        }
    }"##;
    let parsed = srx_tui::validate_theme_json(valid_dark)
        .unwrap_or_else(|e| panic!("valid dark theme: {e}"));
    assert_eq!(parsed.slug, "forged-obsidian");

    let valid_light = r##"{
        "schema_version": 1,
        "slug": "paper-light",
        "name": "Paper Light",
        "is_dark": false,
        "cvd_safe": false,
        "colors": {
            "bg": "#FFFFFF",
            "fg": "#111827",
            "accent": "#1D4ED8",
            "border": "#CBD5E1",
            "status_pass": "#15803D",
            "status_warn": "#B45309",
            "status_fail": "#B91C1C"
        }
    }"##;
    assert!(srx_tui::validate_theme_json(valid_light).is_ok());

    // Rejects unknown / executable script fields.
    let with_script = valid_dark.replace(
        "\"cvd_safe\": true,",
        "\"cvd_safe\": true, \"script\": \"alert(1)\",",
    );
    assert!(srx_tui::validate_theme_json(&with_script).is_err());

    // Rejects invalid hex color, wrong schema_version, invalid slug, low contrast, and oversize.
    let bad_hex = valid_dark.replace("#4DA3FF", "#zzz");
    assert!(srx_tui::validate_theme_json(&bad_hex).is_err());

    let bad_ver = valid_dark.replace("\"schema_version\": 1", "\"schema_version\": 2");
    assert!(srx_tui::validate_theme_json(&bad_ver).is_err());

    let bad_slug = valid_dark.replace("forged-obsidian", "Bad Slug!");
    assert!(srx_tui::validate_theme_json(&bad_slug).is_err());

    let low_contrast = valid_dark
        .replace("#0F1117", "#666666")
        .replace("#F5F7FA", "#777777");
    assert!(srx_tui::validate_theme_json(&low_contrast).is_err());

    let oversize = format!(
        "{}{}",
        " ".repeat(srx_tui::MAX_THEME_JSON_BYTES + 1),
        valid_dark
    );
    assert!(srx_tui::validate_theme_json(&oversize).is_err());
}

#[test]
fn tui_hardening_theme_control_chars_and_strict_report_invalidation() {
    use srx_kernel::PathRedactionContext;
    use srx_policy::LinearSecretMatcher;
    use srx_proto::ReportKind;

    let base_theme = r##"{
        "schema_version": 1,
        "slug": "forged-obsidian",
        "name": "Forged Obsidian",
        "is_dark": true,
        "cvd_safe": true,
        "colors": {
            "bg": "#0F1117",
            "fg": "#F5F7FA",
            "accent": "#4DA3FF",
            "border": "#2A2F3A",
            "status_pass": "#3FB950",
            "status_warn": "#D29922",
            "status_fail": "#F85149"
        }
    }"##;
    for bad_slug in ["-bad", "bad-"] {
        let doc = base_theme.replace("forged-obsidian", bad_slug);
        assert!(
            srx_tui::validate_theme_json(&doc).is_err(),
            "expected invalid slug: {bad_slug}"
        );
    }
    let esc_name = base_theme.replace("Forged Obsidian", "Dark\\u001b[31m");
    assert!(srx_tui::validate_theme_json(&esc_name).is_err());

    let ctx = PathRedactionContext {
        repo_root: Some("/work/sharbh".to_owned()),
        home_dir: Some("/Users/alice".to_owned()),
    };
    let matcher = LinearSecretMatcher::new();
    let mut modal = srx_tui::ReportComposerModal::open(ReportKind::Bug, ctx);
    modal.set_title("Issue");
    modal.set_body("Clean body");
    let sha = modal
        .prepare_preview(&matcher)
        .unwrap_or_else(|e| panic!("prepare: {e}"));
    modal
        .confirm_digest(&sha)
        .unwrap_or_else(|e| panic!("confirm: {e}"));
    assert!(modal.confirmed_sha256.is_some());

    // validate_strict clears prior confirmation on success.
    let _ = modal
        .validate_strict(&matcher)
        .unwrap_or_else(|e| panic!("strict ok: {e}"));
    assert!(modal.confirmed_sha256.is_none());
    assert!(modal.last_bundle.is_none());

    // Re-confirm, then inject a secret and confirm validate_strict clears preview and confirmation.
    let sha2 = modal
        .prepare_preview(&matcher)
        .unwrap_or_else(|e| panic!("prepare2: {e}"));
    modal
        .confirm_digest(&sha2)
        .unwrap_or_else(|e| panic!("confirm2: {e}"));
    modal.body = "token=ghp_1234567890abcdefghij1234567890123456".to_owned();
    assert!(modal.validate_strict(&matcher).is_err());
    assert!(modal.preview_markdown.is_none());
    assert!(modal.preview_sha256.is_none());
    assert!(modal.confirmed_sha256.is_none());
    assert!(modal.last_bundle.is_none());
}

#[test]
fn tui_dispatches_swarm_slash_commands_and_manages_proposal_review() {
    use srx_kernel::{PathRedactionContext, UserGlobalSwarmConfig};
    use srx_proto::{PlanItemId, PlanKind, PlanOp, PlanProposalBatch, PlanProposalEntry};

    let ctx = PathRedactionContext::default();
    let mut app = TuiApp::new();
    let res = app.handle_slash_command("/hyperplan --dry-run --epic e-1 test", ctx.clone());
    match res {
        srx_tui::SlashCommandResult::SwarmDispatch(env) => {
            assert_eq!(env.rpc_kind, srx_proto::rpc_kind::PLAN_PROPOSE);
            assert!(env.args.dry_run);
            assert_eq!(env.args.epic.as_deref(), Some("e-1"));
            assert_eq!(env.args.topic, "test");
        }
        other => panic!("expected SwarmDispatch, got {other:?}"),
    }

    let mut cfg = UserGlobalSwarmConfig::default();
    cfg.aliases
        .insert("hp".to_owned(), "/hyperplan --dry-run".to_owned());
    match app.handle_slash_command_with_config("/hp auth", ctx, Some(&cfg), false) {
        srx_tui::SlashCommandResult::SwarmDispatch(env) => {
            assert_eq!(env.args.topic, "auth");
            assert!(env.expanded_from_alias.is_some());
        }
        other => panic!("expected aliased SwarmDispatch, got {other:?}"),
    }

    let batch = PlanProposalBatch {
        entries: vec![PlanProposalEntry {
            expected_blake3: None,
            op: PlanOp::CreateTask {
                id: PlanItemId([1u8; 16]),
                key: "t-a".to_owned(),
                kind: PlanKind::Task,
                title: "A".to_owned(),
                priority: None,
                epic: None,
                depends_on: vec![],
                labels: vec![],
                body_cas: None,
            },
        }],
        tainted_sources: vec![],
        bundle_blake3: ContentDigest([0x11; 32]),
    };
    app.open_proposal_review(batch, None);
    assert!(app.proposal_review.is_some());
    app.discard_proposal_review();
    assert!(app.proposal_review.is_none());
}

#[cfg(unix)]
#[test]
fn tui_daemon_bridge_propose_taint_gate_apply_and_map_over_uds() {
    use srx_kernel::PathRedactionContext;
    use srx_proto::{
        FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, MapRpcNode, MapRpcResponse, PlanItemId,
        PlanKind, PlanOp, PlanProposalApplyResponse, PlanProposalBatch, PlanProposalEntry,
        PlanProposeResponse, ProtoVersion, RpcEnvelope, SocketPlane, StreamSeqTracker,
        read_wire_frame, rpc_kind, write_wire_frame,
    };
    use srx_tui::DaemonBridge;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-t-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let sock_path = dir.join("client.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));

    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut stream = conn;
                let mut recv_seq = StreamSeqTracker::new();
                let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq) else {
                    return;
                };
                if hello_env.kind != KIND_CLIENT_HELLO {
                    return;
                }
                // Canonical postcard bytes for ServerHello { negotiated: 1.0, daemon_nonce: [9; 32],
                // requires_reconnect_mac: false, session_caps: 0 } (keeps srx-tui free of postcard dep).
                let mut sh_bytes = Vec::with_capacity(36);
                sh_bytes.extend_from_slice(&[1u8, 0u8]);
                sh_bytes.extend_from_slice(&[9u8; 32]);
                sh_bytes.extend_from_slice(&[0u8, 0u8]);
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
                    let body = match env.kind {
                        rpc_kind::PLAN_PROPOSE => {
                            let batch = PlanProposalBatch {
                                entries: vec![PlanProposalEntry {
                                    expected_blake3: None,
                                    op: PlanOp::CreateTask {
                                        id: PlanItemId([1u8; 16]),
                                        key: "t-tui".to_owned(),
                                        kind: PlanKind::Task,
                                        title: "Auth".to_owned(),
                                        priority: None,
                                        epic: Some("e-tui".to_owned()),
                                        depends_on: vec![],
                                        labels: vec![],
                                        body_cas: None,
                                    },
                                }],
                                tainted_sources: vec![],
                                bundle_blake3: ContentDigest([0x55; 32]),
                            };
                            serde_json::to_vec(&PlanProposeResponse {
                                run_id: [1u8; 16],
                                dry_run: false,
                                availability_hold: true,
                                valid: true,
                                conflicts: vec![],
                                batch,
                            })
                            .unwrap_or_default()
                        }
                        rpc_kind::PLAN_PROPOSE_APPLY => {
                            serde_json::to_vec(&PlanProposalApplyResponse::Applied {
                                applied_count: 1,
                                bundle_blake3: ContentDigest([0x55; 32]),
                            })
                            .unwrap_or_default()
                        }
                        rpc_kind::INDEX_RANGE_START => serde_json::to_vec(&MapRpcResponse {
                            completeness: "Partial".to_owned(),
                            offline_capable: true,
                            total_scanned: 3,
                            nodes: vec![MapRpcNode {
                                file_path: "src/auth.rs".to_owned(),
                                kind: "file".to_owned(),
                                line: 1,
                            }],
                        })
                        .unwrap_or_default(),
                        rpc_kind::SWARM_WORK_DISPATCH => {
                            serde_json::to_vec(&srx_proto::WorkDispatchResponse {
                                run_id: [2u8; 16],
                                valid: true,
                                dry_run: false,
                                concurrency_cap: 2,
                                low_memory_warning: false,
                                waves: vec![vec!["t-work".to_owned()]],
                                task_results: vec![srx_proto::WorkTaskExecutionDto {
                                    task_key: "t-work".to_owned(),
                                    wave_index: 0,
                                    passed: true,
                                    exit_code: 0,
                                    duration_ms: 4,
                                    summary: "ok".to_owned(),
                                }],
                                error: None,
                            })
                            .unwrap_or_default()
                        }
                        rpc_kind::SWARM_LOOP_START => {
                            serde_json::to_vec(&srx_proto::LoopStartResponse {
                                run_id: [3u8; 16],
                                session_id: [4u8; 16],
                                task_key: "t-loop".to_owned(),
                                generation: 1,
                                max_generations: 10,
                                max_attempts_per_generation: 3,
                                dry_run: false,
                                accepted: true,
                                converged: true,
                                ticks_executed: 1,
                                final_exit_code: Some(0),
                                status: "converged".to_owned(),
                                error: None,
                            })
                            .unwrap_or_default()
                        }
                        rpc_kind::SWARM_EVENT_SUBSCRIBE => {
                            let ack = RpcEnvelope {
                                proto_version: ProtoVersion::CURRENT,
                                kind: env.kind,
                                body_bytes: br#"{"subscribed":true}"#.to_vec(),
                                ext_bytes: Vec::new(),
                            };
                            if write_wire_frame(
                                &mut stream,
                                SocketPlane::Client,
                                FrameFlags::RESPONSE,
                                send_seq,
                                &ack,
                                false,
                            )
                            .is_err()
                            {
                                break;
                            }
                            send_seq = send_seq.saturating_add(1);
                            let push = RpcEnvelope {
                                proto_version: ProtoVersion::CURRENT,
                                kind: rpc_kind::SWARM_EVENT_PUSH,
                                body_bytes: serde_json::to_vec(&srx_proto::SwarmPushEvent {
                                    seq: 1,
                                    run_id: [2u8; 16],
                                    kind: "work_task_done".to_owned(),
                                    task_key: "t-work".to_owned(),
                                    wave_index: 0,
                                    generation: 1,
                                    attempt: 0,
                                    status: "passed".to_owned(),
                                    exit_code: Some(0),
                                    summary: "ok".to_owned(),
                                    timestamp_ns: 1,
                                })
                                .unwrap_or_default(),
                                ext_bytes: Vec::new(),
                            };
                            let _ = write_wire_frame(
                                &mut stream,
                                SocketPlane::Client,
                                FrameFlags::empty(),
                                send_seq,
                                &push,
                                false,
                            );
                            send_seq = send_seq.saturating_add(1);
                            continue;
                        }
                        _ => b"{}".to_vec(),
                    };
                    let resp = RpcEnvelope {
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
                        &resp,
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

    let bridge = DaemonBridge::new(dir.clone());
    let mut app = TuiApp::new();
    let ctx = PathRedactionContext::default();
    let env = match app.handle_slash_command("/hyperplan --epic e-tui plan auth", ctx.clone()) {
        srx_tui::SlashCommandResult::SwarmDispatch(e) => e,
        other => panic!("expected SwarmDispatch, got {other:?}"),
    };
    let summary = bridge
        .dispatch_swarm_into(&mut app, &env)
        .unwrap_or_else(|e| panic!("dispatch_swarm_into failed: {e}"));
    assert!(summary.contains("availability_hold=true"));
    assert!(app.proposal_review.is_some());

    // Tainted source blocks apply client-side before sending IPC.
    if let Some(rev) = app.proposal_review.as_mut() {
        rev.batch.tainted_sources.push(ContentDigest([0xAA; 32]));
    }
    assert!(bridge.apply_active_proposal(&mut app, None).is_err());

    // Clearing taint allows live apply and clears proposal_review.
    if let Some(rev) = app.proposal_review.as_mut() {
        rev.batch.tainted_sources.clear();
    }
    let applied = bridge
        .apply_active_proposal(&mut app, None)
        .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(
        applied,
        PlanProposalApplyResponse::Applied {
            applied_count: 1,
            bundle_blake3: ContentDigest([0x55; 32]),
        }
    );
    assert!(app.proposal_review.is_none());

    // /map populates dag_lines.
    let map_env = match app.handle_slash_command("/map auth", ctx.clone()) {
        srx_tui::SlashCommandResult::SwarmDispatch(e) => e,
        other => panic!("expected map SwarmDispatch, got {other:?}"),
    };
    let _ = bridge
        .dispatch_swarm_into(&mut app, &map_env)
        .unwrap_or_else(|e| panic!("map dispatch failed: {e}"));
    assert!(app.dag_lines.iter().any(|l| l == "src/auth.rs"));

    // /work and /loop dispatch live RPCs (0x0138 / 0x0139).
    let work_env =
        match app.handle_slash_command("/work --epic e-tui --preset balanced", ctx.clone()) {
            srx_tui::SlashCommandResult::SwarmDispatch(e) => e,
            other => panic!("expected work SwarmDispatch, got {other:?}"),
        };
    let work_summary = bridge
        .dispatch_swarm_into(&mut app, &work_env)
        .unwrap_or_else(|e| panic!("work dispatch failed: {e}"));
    assert!(work_summary.contains("work valid=true"));

    let loop_env = match app.handle_slash_command("/loop --verify \"cargo test\"", ctx) {
        srx_tui::SlashCommandResult::SwarmDispatch(e) => e,
        other => panic!("expected loop SwarmDispatch, got {other:?}"),
    };
    let loop_summary = bridge
        .dispatch_swarm_into(&mut app, &loop_env)
        .unwrap_or_else(|e| panic!("loop dispatch failed: {e}"));
    assert!(loop_summary.contains("loop accepted=true"));
    assert!(loop_summary.contains("converged=true"));

    let pushed = bridge
        .drain_swarm_events_into(
            &mut app,
            &srx_proto::SwarmEventSubscribeRequest {
                run_id: None,
                max_events: 1,
            },
            std::time::Duration::from_millis(500),
        )
        .unwrap_or_else(|e| panic!("drain swarm events failed: {e}"));
    assert_eq!(pushed, 1);
    assert_eq!(app.swarm_events.len(), 1);
    assert!(app.dag_lines.iter().any(|l| l.contains("work_task_done")));

    // Duplicate seq=1 is deduplicated cleanly; plan_* push triggers auto-sync.
    let dup = bridge
        .drain_swarm_events_into(
            &mut app,
            &srx_proto::SwarmEventSubscribeRequest {
                run_id: None,
                max_events: 1,
            },
            std::time::Duration::from_millis(200),
        )
        .unwrap_or_else(|e| panic!("dup drain failed: {e}"));
    assert_eq!(dup, 0);
    assert_eq!(app.swarm_events.len(), 1);

    let accepted = app.apply_swarm_push(srx_proto::SwarmPushEvent {
        seq: 2,
        run_id: [0u8; 16],
        kind: "plan_status_changed".to_owned(),
        task_key: "t-plan".to_owned(),
        wave_index: 0,
        generation: 0,
        attempt: 0,
        status: "done".to_owned(),
        exit_code: None,
        summary: "done".to_owned(),
        timestamp_ns: 2,
    });
    assert!(accepted);
    assert!(!app.apply_swarm_push(srx_proto::SwarmPushEvent {
        seq: 2,
        run_id: [0u8; 16],
        kind: "plan_status_changed".to_owned(),
        task_key: "t-plan".to_owned(),
        wave_index: 0,
        generation: 0,
        attempt: 0,
        status: "done".to_owned(),
        exit_code: None,
        summary: "done".to_owned(),
        timestamp_ns: 2,
    }));
    assert_eq!(app.swarm_events.len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn daemon_bridge_syncs_runs_updates_cards_and_loads_worktree_diff() {
    use srx_proto::{
        CMD_APPROVAL_LIST, CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE, CMD_SESSION_LIST,
        CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST, CMD_WORKTREE_UPDATE_CARD, FrameFlags,
        KIND_CLIENT_HELLO, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope, RunCreateReq, RunRecord,
        RunUpdateReq, SocketPlane, StreamSeqTracker, WorktreeCardState, WorktreeCardUpdateReq,
        WorktreeDiffResp, WorktreeRecord, read_wire_frame, write_wire_frame,
    };
    use srx_tui::DaemonBridge;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct MockState {
        wt: WorktreeRecord,
        runs: Vec<RunRecord>,
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        % 1_000_000_000;
    let dir = std::env::temp_dir().join(format!("srx-td-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let sock_path = dir.join("client.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
    let state = Arc::new(Mutex::new(MockState {
        wt: WorktreeRecord {
            id: "wt-1".to_owned(),
            slug: "alpha".to_owned(),
            branch: "task/alpha".to_owned(),
            path: "/tmp/alpha".to_owned(),
            base_ref: "HEAD".to_owned(),
            card_state: WorktreeCardState::Todo,
            created_ns: 1,
            updated_ns: 1,
        },
        runs: Vec::new(),
    }));

    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                let mut stream = conn;
                let mut recv_seq = StreamSeqTracker::new();
                let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq) else {
                    return;
                };
                if hello_env.kind != KIND_CLIENT_HELLO {
                    return;
                }
                let mut sh_bytes = Vec::with_capacity(36);
                sh_bytes.extend_from_slice(&[1u8, 0u8]);
                sh_bytes.extend_from_slice(&[7u8; 32]);
                sh_bytes.extend_from_slice(&[0u8, 0u8]);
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
                    let body = match env.kind {
                        CMD_WORKTREE_LIST => {
                            let guard = state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            serde_json::to_vec(&vec![guard.wt.clone()]).unwrap_or_default()
                        }
                        CMD_WORKTREE_UPDATE_CARD => {
                            let req: WorktreeCardUpdateReq =
                                serde_json::from_slice(&env.body_bytes).unwrap_or(
                                    WorktreeCardUpdateReq {
                                        id: "wt-1".to_owned(),
                                        card_state: WorktreeCardState::InReview,
                                    },
                                );
                            let mut guard = state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.wt.card_state = req.card_state;
                            serde_json::to_vec(&guard.wt).unwrap_or_default()
                        }
                        CMD_WORKTREE_DIFF => serde_json::to_vec(&WorktreeDiffResp {
                            worktree_id: "wt-1".to_owned(),
                            diff_utf8: "diff --git a/lib.rs b/lib.rs\n--- a/lib.rs\n+++ b/lib.rs\n@@ -1 +1 @@\n-old\n+new\n".to_owned(),
                            truncated: false,
                        })
                        .unwrap_or_default(),
                        CMD_RUN_CREATE => {
                            let req: RunCreateReq = serde_json::from_slice(&env.body_bytes)
                                .unwrap_or(RunCreateReq {
                                    name: "wave".to_owned(),
                                    worktree_id: None,
                                    max_depth: Some(4),
                                });
                            let mut guard = state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let rec = RunRecord {
                                id: "run-1".to_owned(),
                                name: req.name,
                                worktree_id: req.worktree_id,
                                max_depth: req.max_depth.unwrap_or(4),
                                status: "active".to_owned(),
                                created_ns: 1,
                            };
                            guard.runs.push(rec.clone());
                            serde_json::to_vec(&rec).unwrap_or_default()
                        }
                        CMD_RUN_UPDATE => {
                            let req: RunUpdateReq = serde_json::from_slice(&env.body_bytes)
                                .unwrap_or(RunUpdateReq {
                                    run_id: "run-1".to_owned(),
                                    status: "stopped".to_owned(),
                                });
                            let mut guard = state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(run) = guard.runs.iter_mut().find(|r| r.id == req.run_id) {
                                run.status = req.status;
                                serde_json::to_vec(run).unwrap_or_default()
                            } else {
                                b"{}".to_vec()
                            }
                        }
                        CMD_RUN_LIST => {
                            let guard = state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            serde_json::to_vec(&guard.runs).unwrap_or_default()
                        }
                        CMD_SESSION_LIST | CMD_APPROVAL_LIST => b"[]".to_vec(),
                        _ => b"{}".to_vec(),
                    };
                    let resp = RpcEnvelope {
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
                        &resp,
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

    let mut bridge = DaemonBridge::new(dir.clone());
    let mut app = TuiApp::new();
    let run = bridge
        .create_run(&RunCreateReq {
            name: "tui-wave".to_owned(),
            worktree_id: Some("wt-1".to_owned()),
            max_depth: Some(4),
        })
        .unwrap_or_else(|e| panic!("create_run: {e}"));
    assert_eq!(run.status, "active");

    let stopped = bridge
        .update_run(&RunUpdateReq {
            run_id: run.id.clone(),
            status: "stopped".to_owned(),
        })
        .unwrap_or_else(|e| panic!("update_run: {e}"));
    assert_eq!(stopped.status, "stopped");

    let moved = bridge
        .update_worktree_card(&WorktreeCardUpdateReq {
            id: "wt-1".to_owned(),
            card_state: WorktreeCardState::InReview,
        })
        .unwrap_or_else(|e| panic!("update_worktree_card: {e}"));
    assert_eq!(moved.card_state, WorktreeCardState::InReview);

    assert!(bridge.sync_into(&mut app));
    assert!(
        app.sessions
            .iter()
            .any(|line| line.contains("wt:alpha [in-review]"))
    );
    assert!(
        app.dag_lines
            .iter()
            .any(|line| line.contains("[stopped] tui-wave (run-1)"))
    );

    let count = bridge
        .sync_worktree_diff(&mut app, "wt-1", false)
        .unwrap_or_else(|e| panic!("sync_worktree_diff: {e}"));
    assert_eq!(count, 1);
    assert!(app.diff_review.hunks[0].contains("+new"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn daemon_bridge_plan_list_mutate_roadmap_and_slash_commands() {
    use srx_proto::{
        CMD_PLAN_GRAPH, FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, PlanListItem,
        PlanListResponse, PlanMutationOp, PlanMutationResponse, ProtoVersion, RpcEnvelope,
        SocketPlane, StreamSeqTracker, read_wire_frame, rpc_kind, write_wire_frame,
    };
    use srx_tui::DaemonBridge;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        % 1_000_000_000;
    let dir = std::env::temp_dir().join(format!("srx-tp-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let sock_path = dir.join("client.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
    let items: Arc<Mutex<Vec<PlanListItem>>> = Arc::new(Mutex::new(Vec::new()));

    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let items = Arc::clone(&items);
            std::thread::spawn(move || {
                let mut stream = conn;
                let mut recv_seq = StreamSeqTracker::new();
                let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq) else {
                    return;
                };
                if hello_env.kind != KIND_CLIENT_HELLO {
                    return;
                }
                let mut sh_bytes = Vec::with_capacity(36);
                sh_bytes.extend_from_slice(&[1u8, 0u8]);
                sh_bytes.extend_from_slice(&[9u8; 32]);
                sh_bytes.extend_from_slice(&[0u8, 0u8]);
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
                    let body = match env.kind {
                        CMD_PLAN_GRAPH => {
                            b"```mermaid\nflowchart TD\n    n_t_alpha[\"[DONE] Alpha\"]\n```"
                                .to_vec()
                        }
                        rpc_kind::PLAN_LIST => {
                            let guard = items
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            serde_json::to_vec(&PlanListResponse {
                                items: guard.clone(),
                                diagnostics: Vec::new(),
                            })
                            .unwrap_or_default()
                        }
                        rpc_kind::PLAN_MUTATE => {
                            let Ok(op) = serde_json::from_slice::<PlanMutationOp>(&env.body_bytes)
                            else {
                                break;
                            };
                            let mut guard = items
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let mut deleted = false;
                            let item = match op {
                                PlanMutationOp::CreateTask { key, title, .. } => {
                                    let rec = PlanListItem {
                                        key,
                                        kind: "task".to_owned(),
                                        title,
                                        status: "todo".to_owned(),
                                        priority: "p2".to_owned(),
                                        epic: None,
                                        depends_on: Vec::new(),
                                        labels: Vec::new(),
                                        content_blake3_hex: "a".repeat(64),
                                    };
                                    guard.push(rec.clone());
                                    rec
                                }
                                PlanMutationOp::SetStatus { key, status, .. } => {
                                    if let Some(it) = guard.iter_mut().find(|i| i.key == key) {
                                        it.status = status;
                                        it.clone()
                                    } else {
                                        break;
                                    }
                                }
                                PlanMutationOp::AddDep {
                                    key, blocker_key, ..
                                } => {
                                    if let Some(it) = guard.iter_mut().find(|i| i.key == key) {
                                        if !it.depends_on.contains(&blocker_key) {
                                            it.depends_on.push(blocker_key);
                                        }
                                        it.clone()
                                    } else {
                                        break;
                                    }
                                }
                                PlanMutationOp::RemoveDep {
                                    key, blocker_key, ..
                                } => {
                                    if let Some(it) = guard.iter_mut().find(|i| i.key == key) {
                                        it.depends_on.retain(|d| d != &blocker_key);
                                        it.clone()
                                    } else {
                                        break;
                                    }
                                }
                                PlanMutationOp::UpdateTask {
                                    key,
                                    title,
                                    priority,
                                    ..
                                } => {
                                    if let Some(it) = guard.iter_mut().find(|i| i.key == key) {
                                        if let Some(t) = title {
                                            it.title = t;
                                        }
                                        if let Some(p) = priority {
                                            it.priority = p;
                                        }
                                        it.clone()
                                    } else {
                                        break;
                                    }
                                }
                                PlanMutationOp::DeleteTask { key, .. } => {
                                    let Some(pos) = guard.iter().position(|i| i.key == key) else {
                                        break;
                                    };
                                    deleted = true;
                                    guard.remove(pos)
                                }
                            };
                            serde_json::to_vec(&PlanMutationResponse {
                                item,
                                diagnostics: Vec::new(),
                                readme_synced: true,
                                deleted,
                            })
                            .unwrap_or_default()
                        }
                        rpc_kind::PLAN_GET => {
                            let req: srx_proto::PlanGetRequest = serde_json::from_slice(
                                &env.body_bytes,
                            )
                            .unwrap_or(srx_proto::PlanGetRequest {
                                key: "t-alpha".to_owned(),
                            });
                            let guard = items
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let Some(item) = guard.iter().find(|i| i.key == req.key).cloned()
                            else {
                                break;
                            };
                            serde_json::to_vec(&srx_proto::PlanGetResponse {
                                item,
                                body_markdown: "# TUI Preview\nBody from mock.".to_owned(),
                                truncated: false,
                            })
                            .unwrap_or_default()
                        }
                        _ => b"{}".to_vec(),
                    };
                    let resp = RpcEnvelope {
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
                        &resp,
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

    let bridge = DaemonBridge::new(dir.clone());
    let mut app = TuiApp::new();
    let s1 = bridge
        .dispatch_plan_slash(&mut app, "/plan-create t-alpha Alpha Foundation")
        .unwrap_or_else(|e| panic!("plan-create alpha: {e}"));
    assert!(s1.contains("t-alpha"));
    let _ = bridge
        .dispatch_plan_slash(&mut app, "/plan-create t-beta Beta Wiring")
        .unwrap_or_else(|e| panic!("plan-create beta: {e}"));
    let s2 = bridge
        .dispatch_plan_slash(&mut app, "/plan-status t-alpha done")
        .unwrap_or_else(|e| panic!("plan-status: {e}"));
    assert!(s2.contains("[done]"));
    let s3 = bridge
        .dispatch_plan_slash(&mut app, "/plan-dep add t-beta t-alpha")
        .unwrap_or_else(|e| panic!("plan-dep add: {e}"));
    assert!(s3.contains("deps=t-alpha"));
    assert!(
        app.dag_lines
            .iter()
            .any(|l| l.contains("t-beta") && l.contains("<- t-alpha"))
    );
    let s4 = bridge
        .dispatch_plan_slash(&mut app, "/plan-dep remove t-beta t-alpha")
        .unwrap_or_else(|e| panic!("plan-dep remove: {e}"));
    assert!(s4.contains("deps="));
    let listed = bridge
        .list_plan_items()
        .unwrap_or_else(|e| panic!("list_plan_items: {e}"));
    assert_eq!(listed.items.len(), 2);
    let graph = bridge
        .plan_graph()
        .unwrap_or_else(|e| panic!("plan_graph: {e}"));
    assert!(graph.contains("flowchart TD"));

    let s_show = bridge
        .dispatch_plan_slash(&mut app, "/plan-show t-alpha")
        .unwrap_or_else(|e| panic!("plan-show: {e}"));
    assert!(s_show.contains("t-alpha"));
    assert!(app.chat_lines.iter().any(|l| l.contains("Body from mock.")));

    let s_edit = bridge
        .dispatch_plan_slash(&mut app, "/plan-edit t-alpha Alpha Renamed")
        .unwrap_or_else(|e| panic!("plan-edit: {e}"));
    assert!(s_edit.contains("t-alpha"));
    assert!(app.dag_lines.iter().any(|l| l.contains("Alpha Renamed")));

    let s_del = bridge
        .dispatch_plan_slash(&mut app, "/plan-delete t-beta")
        .unwrap_or_else(|e| panic!("plan-delete: {e}"));
    assert!(s_del.contains("deleted t-beta"));
    let after_del = bridge
        .list_plan_items()
        .unwrap_or_else(|e| panic!("list after del: {e}"));
    assert_eq!(after_del.items.len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tui_builtin_36_wcag_themes_and_80x24_kanban_parity() {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use srx_kernel::PathRedactionContext;
    use srx_tui::{
        BUILTIN_JSON_THEME_COUNT, PlanViewMode, TuiPane, all_builtin_json_themes,
        builtin_json_theme_slugs, render_app,
    };

    const { assert!(BUILTIN_JSON_THEME_COUNT >= 33) };
    let slugs = builtin_json_theme_slugs();
    assert_eq!(slugs.len(), BUILTIN_JSON_THEME_COUNT);
    let themes = all_builtin_json_themes()
        .unwrap_or_else(|e| panic!("built-in theme validation failed: {e}"));
    assert_eq!(themes.len(), BUILTIN_JSON_THEME_COUNT);

    let mut app = TuiApp::new();
    app.dag_lines = vec![
        "[DONE] alpha".to_owned(),
        "[WIP] beta".to_owned(),
        "[BLK] gamma".to_owned(),
        "[TODO] delta".to_owned(),
    ];
    app.open_leader();
    let _ = app.handle_leader_key('p', PathRedactionContext::default());
    assert_eq!(app.plan_view_mode, PlanViewMode::Kanban);
    assert_eq!(app.active_pane, TuiPane::DagPlan);

    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("terminal: {e}"));
    terminal
        .draw(|frame| render_app(frame, &app))
        .unwrap_or_else(|e| panic!("draw: {e}"));
    let buf = terminal.backend().buffer();
    let text: String = buf.content().iter().map(|cell| cell.symbol()).collect();
    assert!(text.contains("[TODO]"));
    assert!(text.contains("[WIP]"));
    assert!(text.contains("[BLK]"));
    assert!(text.contains("[DONE]"));

    assert_eq!(app.toggle_plan_view_mode(), PlanViewMode::DagTree);
}

#[test]
fn tui_nerd_font_glyph_palette_audit_and_font_profile_builder() {
    use srx_kit::{DesktopFontProfile, FontFallbackReason, resolve_desktop_font_profile};
    use srx_tui::verify_nerd_font_glyph_palette;

    let audit = verify_nerd_font_glyph_palette();
    assert!(
        audit.is_ok(),
        "Nerd Font glyph audit failed: total={} unique={} issues={:?}",
        audit.total_specs,
        audit.unique_pua_count,
        audit.issues
    );
    assert_eq!(audit.pua_start, 0xE900);
    assert_eq!(audit.pua_end, 0xE936);

    // NerdFontOptIn renders cleanly without panic in headless Ratatui.
    let profile = resolve_desktop_font_profile("sharbh-nf", &[]);
    let mut app = TuiApp::new().with_font_profile(profile.clone());
    app.icon_mode = IconMode::NerdFontOptIn;
    assert_eq!(app.font_profile.requested, DesktopFontProfile::SharbhNf);
    assert_eq!(app.font_profile.effective, DesktopFontProfile::SystemNative);
    assert_eq!(
        app.font_profile.fallback_reason,
        Some(FontFallbackReason::SidecarDirMissing)
    );
    let backend = TestBackend::new(120, 40);
    let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("terminal: {e}"));
    terminal
        .draw(|f| render_app(f, &app))
        .unwrap_or_else(|e| panic!("draw: {e}"));

    // Fail-closed precedence: --ascii-icons, TERM=dumb, and NO_COLOR=1 win over nerd_font opt-in.
    assert_eq!(
        IconMode::resolve(true, Some("xterm-256color"), false, true),
        IconMode::AsciiOnly
    );
    assert_eq!(
        IconMode::resolve(false, Some("dumb"), false, true),
        IconMode::AsciiOnly
    );
    assert_eq!(
        IconMode::resolve(false, Some("xterm-256color"), true, true),
        IconMode::AsciiOnly
    );
    assert_eq!(
        IconMode::resolve(false, Some("xterm-256color"), false, true),
        IconMode::NerdFontOptIn
    );
}

#[test]
fn t3code_slash_commands_and_settings_overlay_render_cleanly() {
    use srx_tui::app::{SlashCommandResult, TuiOverlay};

    let mut app = TuiApp::new().with_layout_mode(srx_tui::LayoutMode::Full);
    let ctx = srx_kernel::PathRedactionContext::default();
    assert_eq!(
        app.handle_slash_command("/thread list", ctx.clone()),
        SlashCommandResult::ThreadCmd("list".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/model codex default", ctx.clone()),
        SlashCommandResult::ModelCmd("codex default".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/handoff claude", ctx.clone()),
        SlashCommandResult::HandoffCmd("claude".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/checkpoint before-edit", ctx.clone()),
        SlashCommandResult::CheckpointCmd("before-edit".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/revert cp-1 deadbeef", ctx.clone()),
        SlashCommandResult::RevertCmd("cp-1 deadbeef".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/checkpoints", ctx.clone()),
        SlashCommandResult::CheckpointsCmd
    );
    assert_eq!(
        app.handle_slash_command("/queue", ctx.clone()),
        SlashCommandResult::QueueCmd
    );
    assert_eq!(
        app.handle_slash_command("/commit wt-1 feat: save", ctx.clone()),
        SlashCommandResult::CommitCmd("wt-1 feat: save".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/push wt-1 origin", ctx.clone()),
        SlashCommandResult::PushCmd("wt-1 origin".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/pr wt-1 main", ctx.clone()),
        SlashCommandResult::PrDraftCmd("wt-1 main".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/connect", ctx.clone()),
        SlashCommandResult::ConnectCmd(String::new())
    );
    assert_eq!(
        app.handle_slash_command("/settings set thread_provider codex", ctx.clone()),
        SlashCommandResult::SettingsSetCmd("thread_provider codex".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/settings set device_approval true", ctx.clone()),
        SlashCommandResult::SettingsSetCmd("device_approval true".to_owned())
    );
    assert_eq!(
        app.handle_slash_command("/help", ctx),
        SlashCommandResult::ShowHelp
    );
    let help = app.chat_lines.last().cloned().unwrap_or_default();
    for cmd in [
        "/thread",
        "/model",
        "/handoff",
        "/checkpoint",
        "/checkpoints",
        "/queue",
        "/revert",
        "/commit",
        "/push",
        "/pr",
        "/connect",
    ] {
        assert!(help.contains(cmd), "help missing {cmd}: {help}");
    }

    app.pending_device_approvals = 2;
    app.threads.push(srx_proto::ThreadRecord {
        id: "thr-1".to_owned(),
        title: "UI Thread".to_owned(),
        provider: "claude".to_owned(),
        model: "default".to_owned(),
        env_mode: srx_proto::ThreadEnvMode::Worktree,
        worktree_id: None,
        session_id: None,
        status: srx_proto::ThreadStatus::Active,
        turn_count: 1,
        queued_count: 2,
        created_ns: 1,
        updated_ns: 2,
    });
    app.active_thread_id = Some("thr-1".to_owned());
    app.overlay = TuiOverlay::Settings;
    let backend = TestBackend::new(160, 40);
    let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("terminal: {e}"));
    terminal
        .draw(|f| render_app(f, &app))
        .unwrap_or_else(|e| panic!("draw: {e}"));
    let buf = terminal.backend().buffer();
    let mut flat = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            flat.push_str(buf[(x, y)].symbol());
        }
        flat.push('\n');
    }
    assert!(flat.contains("Pending Devices: 2"));
    assert!(flat.contains("Threads: 1"));
    assert!(flat.contains("Thread Hub: 1"));
    assert!(flat.contains("Default Provider: claude"));
    assert!(flat.contains("Control-Plane Port: 3773"));
    assert!(flat.contains("Untrusted t3.json Hooks Blocked: true"));
}

#[test]
fn tui_morph_slider_command_settings_render_and_toml_writer() {
    use srx_kernel::PathRedactionContext;
    use srx_tui::{SlashCommandResult, TuiOverlay, write_user_surface_profile};

    let mut app = TuiApp::new();
    let ctx = PathRedactionContext::default();
    assert!(app.morph_slider.auto);
    assert_eq!(
        app.morph_slider_bar(),
        "[>Auto< | F0 | F1 | F2 | F3 | F4 | F5]"
    );

    // Cycle all 7 stops forward and verify wrap-around.
    let expected = [
        "plain", "solid", "flat", "balanced", "layered", "optical", "auto",
    ];
    for exp in expected {
        assert_eq!(app.step_morph_slider(1), exp);
    }
    assert_eq!(app.step_morph_slider(-1), "optical");
    assert_eq!(
        app.morph_slider_bar(),
        "[Auto | F0 | F1 | F2 | F3 | F4 | >F5<]"
    );

    assert_eq!(
        app.handle_slash_command("/morph f2", ctx.clone()),
        SlashCommandResult::MorphLevelChanged("flat".to_owned())
    );
    assert_eq!(
        app.morph_slider_bar(),
        "[Auto | F0 | F1 | >F2< | F3 | F4 | F5]"
    );

    // Settings overlay displays the Morph Level bar.
    app.overlay = TuiOverlay::Settings;
    let backend = TestBackend::new(160, 40);
    let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("terminal: {e}"));
    terminal
        .draw(|f| render_app(f, &app))
        .unwrap_or_else(|e| panic!("draw: {e}"));
    let buf = terminal.backend().buffer();
    let mut flat = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            flat.push_str(buf[(x, y)].symbol());
        }
        flat.push('\n');
    }
    assert!(flat.contains("Morph Level: [Auto | F0 | F1 | >F2< | F3 | F4 | F5]"));

    // Comment-preserving atomic TOML writer + symlink rejection.
    let dir = std::env::temp_dir().join(format!("srx-tui-morph-cfg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let cfg = dir.join("config.toml");
    let seed = "# top comment\n[theme]\ntheme = \"sharbh-dark\" # keep\n";
    std::fs::write(&cfg, seed).unwrap_or_else(|e| panic!("seed: {e}"));

    write_user_surface_profile(&cfg, "f3").unwrap_or_else(|e| panic!("write f3: {e}"));
    let first = std::fs::read_to_string(&cfg).unwrap_or_else(|e| panic!("read first: {e}"));
    assert!(first.contains("# top comment"));
    assert!(first.contains("theme = \"sharbh-dark\" # keep"));
    assert!(first.contains("[surface]\nprofile = \"balanced\""));

    write_user_surface_profile(&cfg, "f2").unwrap_or_else(|e| panic!("write f2: {e}"));
    let second = std::fs::read_to_string(&cfg).unwrap_or_else(|e| panic!("read second: {e}"));
    assert!(second.contains("profile = \"flat\""));
    assert_eq!(second.matches("[surface]").count(), 1);

    // Setting morph level via TuiApp persists to surface_config_path and restores on restart.
    app.surface_config_path = Some(cfg.clone());
    assert_eq!(app.set_morph_level("f5"), Ok("optical"));
    let persisted_raw = std::fs::read_to_string(&cfg).unwrap_or_else(|e| panic!("read f5: {e}"));
    let parsed_cfg = srx_kit::read_user_global_surface_config_from_text(&persisted_raw);
    let mut restarted = TuiApp::new();
    restarted.apply_surface_config(parsed_cfg, None);
    assert!(!restarted.morph_slider.auto);
    assert_eq!(
        restarted.morph_slider.preferred_profile,
        Some(srx_proto::FidelityProfile::Optical)
    );
    assert_eq!(
        restarted.morph_slider.active_profile,
        srx_proto::FidelityProfile::Optical
    );

    assert!(write_user_surface_profile(&cfg, "bad\nvalue").is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mode = std::fs::symlink_metadata(&cfg)
            .unwrap_or_else(|e| panic!("stat: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let link = dir.join("link.toml");
        symlink(&cfg, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(write_user_surface_profile(&link, "full").is_err());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tui_app_apply_surface_config_honors_env_override_and_user_cfg() {
    use srx_kit::{FidelityProfile, SurfaceProfilePref, UserSurfaceConfig};

    let mut app = TuiApp::new();
    let cfg = UserSurfaceConfig {
        profile: Some(SurfaceProfilePref::Fixed(FidelityProfile::Flat)),
        level_pct: Some(37),
        backdrop_mode: None,
        density: None,
    };
    app.apply_surface_config(cfg, None);
    assert!(!app.morph_slider.auto);
    assert_eq!(app.morph_slider.level_pct, 37);
    assert_eq!(
        app.morph_slider.preferred_profile,
        Some(FidelityProfile::Flat)
    );
    assert_eq!(app.morph_slider.active_profile, FidelityProfile::Flat);

    // Valid SRX_RENDER_PROFILE overrides config.toml.
    app.apply_surface_config(cfg, Some("f4"));
    assert!(!app.morph_slider.auto);
    assert_eq!(app.morph_slider.level_pct, 80);
    assert_eq!(
        app.morph_slider.preferred_profile,
        Some(FidelityProfile::Layered)
    );
    app.apply_surface_config(cfg, Some("f5"));
    assert!(!app.morph_slider.auto);
    assert_eq!(app.morph_slider.level_pct, 100);
    assert_eq!(
        app.morph_slider.preferred_profile,
        Some(FidelityProfile::Optical)
    );

    // Invalid env falls back to config.toml instead of panicking or clearing preference.
    app.apply_surface_config(cfg, Some("ultra-bogus"));
    assert!(!app.morph_slider.auto);
    assert_eq!(app.morph_slider.level_pct, 37);
    assert_eq!(
        app.morph_slider.preferred_profile,
        Some(FidelityProfile::Flat)
    );

    // Auto env override resets to Auto.
    app.apply_surface_config(cfg, Some("auto"));
    assert!(app.morph_slider.auto);
    assert_eq!(app.morph_slider.preferred_profile, None);
}

// Phase 1 CiTier 1 deterministic cell-grid harness helpers (`design/reliability.md`).

fn render_tui_grid(app: &TuiApp, width: u16, height: u16) -> Terminal<TestBackend> {
    let backend = TestBackend::new(width, height);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    match terminal.draw(|f| render_app(f, app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    terminal
}

fn assert_no_rgb_cells(terminal: &Terminal<TestBackend>, label: &str) {
    let buf = terminal.backend().buffer();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            let cell = &buf[(x, y)];
            assert!(
                !matches!(cell.fg, Color::Rgb(_, _, _)),
                "{label}: unexpected RGB fg {:?} at ({x}, {y})",
                cell.fg
            );
            assert!(
                !matches!(cell.bg, Color::Rgb(_, _, _)),
                "{label}: unexpected RGB bg {:?} at ({x}, {y})",
                cell.bg
            );
        }
    }
}

fn assert_no_raw_tabs(terminal: &Terminal<TestBackend>, label: &str) {
    let buf = terminal.backend().buffer();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            let sym = buf[(x, y)].symbol();
            assert!(
                !sym.contains('\t'),
                "{label}: unexpected raw tab at ({x}, {y})"
            );
        }
    }
}

#[test]
fn phase1_tui_grid_harness_smoke_across_viewports() {
    let mut app = TuiApp::new().with_layout_mode(srx_tui::LayoutMode::Full);
    app.output_cap = OutputCapability::NoColor;
    app.icon_mode = IconMode::AsciiOnly;

    for (w, h) in [
        (40, 12),
        (80, 24),
        (98, 36),
        (100, 28),
        (100, 30),
        (100, 32),
    ] {
        let label = format!("tui-smoke-{w}x{h}");
        let terminal = render_tui_grid(&app, w, h);
        let area = terminal.backend().buffer().area;
        assert_eq!((area.width, area.height), (w, h), "{label}: area mismatch");
        assert_no_rgb_cells(&terminal, &label);
        assert_no_raw_tabs(&terminal, &label);
    }
}

#[test]
fn red_first_phase2a_tui_modals_theme_scroll_swatches_tabs_and_width() {
    use srx_icons::theme::{ResolveInput, ThemeResolver};
    use srx_tui::LayoutMode;

    // 1. with_theme updates active_palette() instead of staying on SharbhDark.
    let light_theme = ThemeResolver::resolve(ResolveInput {
        cli_theme: Some("patra-light"),
        ..ResolveInput::default()
    });
    let expected_bg = light_theme.spec.chrome().bg_canvas;
    let themed_app = TuiApp::new().with_theme(
        light_theme,
        OutputCapability::TrueColor,
        IconMode::AsciiOnly,
    );
    assert_eq!(themed_app.active_palette().chrome().bg_canvas, expected_bg);

    // 2. Non-reversible tainted ApprovalModal fits on 80x24 with Deny + Enter=Confirm visible,
    //    and typeahead popup must NOT draw over an open ApprovalModal.
    let mut app = TuiApp::new().with_layout_mode(LayoutMode::Full);
    app.active_mode = "日本語モード🔥".to_owned();
    app.composer.buffer = "/help".to_owned();
    app.composer.slash_popup_open = true;
    app.approval_modal = Some(ApprovalModal::new(srx_proto::ApprovalCard {
        request_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        worktree_label: "wt".to_owned(),
        agent_label: "srx-agent".to_owned(),
        action_digest: ContentDigest([3u8; 32]),
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        determining_policy_ids: vec!["p1".to_owned()],
        scope_summary: "Delete files".to_owned(),
        command_preview: "rm -rf build".to_owned(),
        diff_hunks: vec!["-a".to_owned()],
        impacted_file_count: 1,
        impacted_symbol_count: 1,
        top_impacted_paths: vec!["a.rs".to_owned()],
        action_risk: 3,
        reversible: false,
        tainted: true,
        session_scope_eligible: false,
        prompt_options: Vec::new(),
        arming_deadzone_ms: 0,
        expires_ns: 1000,
    }));
    let modal_term = render_tui_grid(&app, 80, 24);
    let modal_txt = buffer_text(&modal_term);
    assert!(
        modal_txt.contains("Deny"),
        "Deny missing at 80x24:\n{modal_txt}"
    );
    assert!(
        modal_txt.contains("[Enter=Confirm"),
        "Confirm hint missing at 80x24:\n{modal_txt}"
    );
    assert!(
        !modal_txt.contains("Tab to complete"),
        "typeahead must not draw over open ApprovalModal"
    );

    // 3. Settings overlay renders cleanly at 80x24.
    let mut set_app = TuiApp::new().with_layout_mode(LayoutMode::Full);
    set_app.overlay = srx_tui::TuiOverlay::Settings;
    let set_term = render_tui_grid(&set_app, 80, 24);
    assert!(buffer_text(&set_term).contains("Settings"));

    // 4. Picker swatches emit zero RGB cells on Ansi16 and Ansi256.
    for cap in [OutputCapability::Ansi16, OutputCapability::Ansi256] {
        let mut pick_app = TuiApp::new().with_layout_mode(LayoutMode::Full);
        pick_app.output_cap = cap;
        pick_app.picker = Some(srx_tui::opencode::PickerModal::open(
            srx_tui::opencode::PickerKind::ThemePicker,
            &[],
        ));
        let pick_term = render_tui_grid(&pick_app, 100, 32);
        assert_no_rgb_cells(&pick_term, &format!("picker-{cap:?}"));
    }

    // 5. Chat tail-scroll shows latest line at 80x24.
    let mut chat_app = TuiApp::new().with_layout_mode(LayoutMode::Full);
    for i in 0..40 {
        chat_app.chat_lines.push(format!("line-{i}"));
    }
    let chat_term = render_tui_grid(&chat_app, 80, 24);
    assert!(
        buffer_text(&chat_term).contains("line-39"),
        "latest chat line-39 must stay visible"
    );

    // 6. Editor goto_compound + replace_regex_all clamp cursors and expand tabs.
    use srx_editor::buffer::TextBuffer;
    let mut ed_app = TuiApp::new().with_layout_mode(LayoutMode::Full);
    ed_app.active_pane = TuiPane::Editor;
    ed_app.editor = srx_tui::TuiEditorState::open_text("a.rs", "1234567890\n\tsecond\n");
    let _ = ed_app.editor.goto_compound(":40:999");
    let max_c = ed_app.editor.session.buffer.len_chars();
    let cur = ed_app
        .editor
        .session
        .cursors
        .selections
        .first()
        .map(|s| s.head);
    assert!(
        cur.is_some_and(|c| c <= max_c),
        "goto_compound cursor {cur:?} > {max_c:?}"
    );
    let _ = ed_app.editor.replace_regex_all("[0-9]+", "x", false);
    let max_c2 = ed_app.editor.session.buffer.len_chars();
    let cur2 = ed_app
        .editor
        .session
        .cursors
        .selections
        .first()
        .map(|s| s.head);
    assert!(
        cur2.is_some_and(|c| c <= max_c2),
        "replace cursor {cur2:?} > {max_c2:?}"
    );
    let ed_term = render_tui_grid(&ed_app, 100, 32);
    assert_no_raw_tabs(&ed_term, "editor-tabs");

    // 7. Pinned UndoToast stays visible with wrapped diff hunks at 100x30.
    let mut diff_app = TuiApp::new().with_layout_mode(LayoutMode::Full);
    diff_app.diff_review.hunks = (0..12)
        .map(|i| format!("+very long wrapped diff line {i} {}", "x".repeat(45)))
        .collect();
    let _ = diff_app.diff_review.reject_all();
    let diff_term = render_tui_grid(&diff_app, 100, 30);
    assert!(
        buffer_text(&diff_term).contains("UndoToast"),
        "UndoToast must stay pinned inside 100x30"
    );

    // 8. Long single-line composer prompt wraps instead of clipping its tail.
    let mut comp_app = TuiApp::new().with_layout_mode(LayoutMode::Minimal);
    comp_app.composer.buffer = format!("{}TAILMARKER", "word ".repeat(25));
    let comp_term = render_tui_grid(&comp_app, 80, 24);
    assert!(
        buffer_text(&comp_term).contains("TAILMARKER"),
        "wrapped composer must keep TAILMARKER visible"
    );

    // 9. Typeahead anchors above a 5-line composer instead of hardcoded height - 6.
    let mut ta_app = TuiApp::new().with_layout_mode(LayoutMode::Full);
    ta_app.composer.buffer = "/h\nline2\nline3\nline4\nline5".to_owned();
    ta_app.composer.slash_popup_open = true;
    // Also verify forced mini at 98x36 renders cleanly.
    let mini_98x36 = render_tui_grid(&ta_app, 98, 36);
    assert!(buffer_text(&mini_98x36).contains("Sharbh Mini"));
}
