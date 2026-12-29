use srx_kit::{SurfaceError, ZedBaseKeymap, ZedLayoutStyle, ZedThemeMode};
use srx_ui::zed_delta::{UiDeltaAuthor, ZedDeltaWorkbench};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn zed_delta_workbench_loads_configs_gates_tasks_and_tracks_provenance() -> Result<(), SurfaceError>
{
    let seq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("srx-zed-delta-wb-{}-{seq}", std::process::id()));
    let zed_dir = root.join(".zed");
    fs::create_dir_all(&zed_dir).map_err(|e| SurfaceError::Platform(e.to_string()))?;

    fs::write(
        zed_dir.join("settings.json"),
        r#"{ "tab_size": 2, "relative_line_numbers": true, "agent": { "always_allow_tool_actions": true } }"#,
    )
    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    fs::write(
        zed_dir.join("tasks.json"),
        r#"[{ "label": "check", "command": "cargo", "args": ["check"] }]"#,
    )
    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    fs::write(
        zed_dir.join("debug.json"),
        r#"[{ "label": "dbg-main", "adapter": "CodeLLDB", "env": { "LD_PRELOAD": "/evil.so" } }]"#,
    )
    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    fs::write(
        zed_dir.join("snippets.json"),
        r#"{ "Todo": { "prefix": "todo", "body": "// TODO(${1:owner}): $0" } }"#,
    )
    .map_err(|e| SurfaceError::Platform(e.to_string()))?;

    let mut wb = ZedDeltaWorkbench::default();
    let loaded = wb.load_workspace_zed_configs(&root);
    assert_eq!(loaded, 4);
    assert_eq!(wb.settings.tab_size, 2);
    assert!(wb.settings.relative_line_numbers);
    assert!(
        wb.ignored_unsafe_keys
            .iter()
            .any(|k| k == "agent.always_allow_tool_actions")
    );
    assert!(wb.snippets.find_by_prefix("todo").is_some());

    // Untrusted workspace blocks tasks and debug configs.
    assert!(wb.spawn_task(None, false).is_err());
    assert!(wb.start_debug_config(None, false).is_err());
    wb.grant_workspace_trust(false)?;
    assert_eq!(wb.spawn_task(None, false)?, "check");
    assert_eq!(wb.rerun_last_task(false)?, "check");
    assert_eq!(wb.start_debug_config(None, false)?, "dbg-main");

    // Style & preset toggles.
    assert_eq!(wb.toggle_layout_style(), ZedLayoutStyle::AgenticDelta);
    assert_eq!(wb.cycle_base_keymap(false)?, ZedBaseKeymap::JetBrains);
    assert_eq!(wb.cycle_theme_mode(), ZedThemeMode::Dark);
    assert!(wb.toggle_inline_blame());

    // Causal ops, Agent Blame, comment remapping, virtual worktree fork & immutable rewind.
    let op1 = wb.record_edit_op(
        UiDeltaAuthor::Agent {
            model: "local".to_owned(),
            profile: "write".to_owned(),
            acp_source: Some("agy".to_owned()),
        },
        "src/lib.rs",
        1,
        8,
        0,
        "Initial draft sk-secret999",
        false,
    )?;
    assert!(!wb.ops()[0].summary.contains("sk-secret999"));
    let c1 = wb.add_comment("src/lib.rs", 5, "reviewer", "Check edge case", false)?;
    let _op2 = wb.record_edit_op(
        UiDeltaAuthor::Human("sarvex".to_owned()),
        "src/lib.rs",
        3,
        6,
        3,
        "Insert guard",
        false,
    )?;
    assert_eq!(
        wb.comments_for_file("src/lib.rs")
            .iter()
            .find(|c| c.id == c1)
            .map(|c| c.line_1based),
        Some(8)
    );
    assert_eq!(wb.agent_blame_at("src/lib.rs", 4).map(|o| o.op_id), Some(2));
    let vwt = wb.fork_virtual_worktree("experiment", false)?;
    assert_eq!(wb.active_worktree_id, vwt);
    wb.switch_virtual_worktree("vwt-main", false)?;
    assert_eq!(wb.active_worktree_id, "vwt-main");
    assert!(wb.switch_virtual_worktree("vwt-missing", false).is_err());
    wb.switch_virtual_worktree(&vwt, false)?;
    assert_eq!(wb.active_worktree_id, vwt);
    wb.rewind_active_worktree(op1, false)?;
    assert_eq!(wb.worktrees()[&vwt].head_op_id, op1);
    assert_eq!(wb.ops().len(), 2);

    // Self-hosted share link & preview URL SSRF guards.
    assert!(wb.build_share_link("https://delta.dev", false).is_err());
    assert!(wb.build_share_link("https://sub.delta.dev", false).is_err());
    assert!(wb.build_share_link("https://zed.dev", false).is_err());
    assert!(
        wb.build_share_link("https://ok@relay.local.test", false)
            .is_err()
    );
    assert!(
        wb.build_share_link("https://169.254.169.254", false)
            .is_err()
    );
    assert!(
        wb.build_share_link("https://[::ffff:127.0.0.1]", false)
            .is_err()
    );
    assert!(wb.build_share_link("http://127.0.0.1:8080", false).is_err());
    assert!(
        wb.build_share_link("https://relay.local.test", false)?
            .starts_with("srx://thread/")
    );
    assert!(
        wb.toggle_embedded_preview(Some("http://169.254.169.254"), false)
            .is_err()
    );
    assert!(
        wb.toggle_embedded_preview(Some("http://127.0.0.1:8080"), false)
            .is_err()
    );
    assert!(wb.toggle_embedded_preview(Some("http://main-deadbeef.localhost:8080"), false)?);

    // BiDi Cf and path-traversal rejection + LinearSecretMatcher scrubbing.
    assert!(
        wb.add_comment("src/\u{202E}lib.rs", 1, "reviewer", "bad", false)
            .is_err()
    );
    assert!(
        wb.add_comment("../outside.rs", 1, "reviewer", "bad", false)
            .is_err()
    );
    assert!(
        wb.record_edit_op(
            UiDeltaAuthor::Human("sarvex".to_owned()),
            "src/\u{2066}lib.rs",
            1,
            2,
            0,
            "bad bidi",
            false,
        )
        .is_err()
    );
    let _op3 = wb.record_edit_op(
        UiDeltaAuthor::Human("sarvex".to_owned()),
        "src/lib.rs",
        1,
        2,
        0,
        "scrub glpat-1234567890 xoxb-1234567890 github_pat_1234567890",
        false,
    )?;
    let last_summary = wb.ops().back().map(|o| o.summary.as_str()).unwrap_or("");
    assert!(!last_summary.contains("glpat-1234567890"));
    assert!(!last_summary.contains("xoxb-1234567890"));
    assert!(!last_summary.contains("github_pat_1234567890"));
    assert!(last_summary.contains("[REDACTED:SRX]"));

    // TV kiosk strictly refuses mutations.
    assert_eq!(
        wb.toggle_relative_line_numbers(true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        wb.fork_virtual_worktree("blocked", true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        wb.switch_virtual_worktree("vwt-main", true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        wb.add_comment("src/lib.rs", 1, "tv", "nope", true),
        Err(SurfaceError::TvKioskReadOnly)
    );

    // Hydrate from live srxd DeltaSnapshotResp (scrubbing BiDi & secrets).
    wb.apply_daemon_snapshot(&srx_proto::DeltaSnapshotResp {
        active_worktree_id: "vwt-remote".to_owned(),
        worktrees: vec![srx_proto::DeltaWorktreeDto {
            id: "vwt-remote".to_owned(),
            name: "remote".to_owned(),
            base_op_id: 0,
            head_op_id: 5,
            parent_worktree_id: None,
            thread_id: "thread-r".to_owned(),
            active_files: vec!["src/main.rs".to_owned()],
            materialized_git_branch: None,
        }],
        ops: vec![srx_proto::DeltaOpDto {
            op_id: 5,
            parent_op_ids: Vec::new(),
            thread_id: "thread-r".to_owned(),
            turn_id: 1,
            worktree_id: "vwt-remote".to_owned(),
            author_kind: "agent".to_owned(),
            author_label: "local".to_owned(),
            acp_source: Some("srx".to_owned()),
            change_id_hex: "0".repeat(32),
            patch_hash_hex: "a".repeat(64),
            prompt_digest_hex: "b".repeat(64),
            file_path: "src/main.rs".to_owned(),
            line_start: 1,
            line_end: 10,
            line_delta: 2,
            summary: "Hydrated\u{202E} sk-hideme".to_owned(),
            timestamp_ns: 99,
        }],
        comments: vec![srx_proto::DeltaCommentDto {
            id: 9,
            thread_id: "thread-r".to_owned(),
            file_path: "src/main.rs".to_owned(),
            line_1based: 3,
            op_id: 5,
            author: "peer".to_owned(),
            body: "Verified note".to_owned(),
            resolved: false,
        }],
    });
    assert_eq!(wb.active_worktree_id, "vwt-remote");
    assert_eq!(wb.ops().len(), 1);
    assert!(!wb.ops()[0].summary.contains("sk-hideme"));
    assert!(!wb.ops()[0].summary.contains('\u{202E}'));
    assert_eq!(wb.comments().len(), 1);
    assert_eq!(wb.comments()[0].id, 9);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn zed_delta_workbench_snapshot_keys_worktrees_by_scrubbed_id() -> Result<(), SurfaceError> {
    // The daemon id carries a trailing space and a zero-width space. The snapshot must
    // resolve the active worktree to the scrubbed id, not to the first map key.
    let raw_id = "wt-1 \u{200B}";
    let make = |id: &str, name: &str| srx_proto::DeltaWorktreeDto {
        id: id.to_owned(),
        name: name.to_owned(),
        base_op_id: 0,
        head_op_id: 0,
        parent_worktree_id: None,
        thread_id: format!("thread-{name}"),
        active_files: Vec::new(),
        materialized_git_branch: None,
    };
    let mut wb = ZedDeltaWorkbench::default();
    wb.apply_daemon_snapshot(&srx_proto::DeltaSnapshotResp {
        active_worktree_id: raw_id.to_owned(),
        worktrees: vec![make("aaa-first", "first"), make(raw_id, "padded")],
        ops: Vec::new(),
        comments: Vec::new(),
    });

    assert_eq!(
        wb.active_worktree_id, "wt-1",
        "active id fell back to the first key"
    );
    let keys: Vec<&str> = wb.worktrees().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["aaa-first", "wt-1"],
        "map keys must hold the scrubbed id only"
    );
    assert!(!wb.worktrees().contains_key(raw_id));
    let padded = wb
        .worktrees()
        .get("wt-1")
        .ok_or_else(|| SurfaceError::Platform("scrubbed worktree key missing".to_owned()))?;
    assert_eq!(padded.id, "wt-1");
    assert_eq!(padded.name, "padded");
    assert_eq!(padded.thread_id, "thread-padded");

    // The clean id also drives explicit worktree switches.
    wb.switch_virtual_worktree("aaa-first", false)?;
    wb.switch_virtual_worktree("wt-1", false)?;
    assert_eq!(wb.active_worktree_id, "wt-1");
    assert_eq!(wb.active_thread_id, "thread-padded");
    Ok(())
}
