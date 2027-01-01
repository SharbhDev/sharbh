#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Live `srxd` OpenCode parity integration tests for `srx-tui`.

#[cfg(unix)]
mod unix_tui_opencode_tests {
    use srx_kernel::PathRedactionContext;
    use srx_proto::{
        CMD_CHAT_PROMPT, CMD_CHAT_SESSION_CREATE, CMD_CHAT_SESSION_LIST, ChatPromptReq,
        ChatPromptResp, ChatSessionRecord, FrameFlags, InboxDeliveryMode, KIND_CLIENT_HELLO,
        KIND_SERVER_HELLO, PinSyncAction, PinSyncReq, ProtoVersion, RevertPhaseDto, RpcEnvelope,
        SocketPlane, StreamSeqTracker, read_wire_frame, write_wire_frame,
    };
    use srx_tui::{DaemonBridge, TuiApp, dispatch_submitted_line};
    use std::fs;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-{tag}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        dir
    }

    fn find_srxd() -> PathBuf {
        if let Ok(exe) = std::env::current_exe() {
            for ancestor in exe.ancestors() {
                let candidate = ancestor.join("srxd");
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
        panic!("missing sibling srxd binary (run `cargo build -p srxd --no-default-features`)");
    }

    #[test]
    fn live_srxd_tui_opencode_chat_sessions_pins_revert_compact_and_machines() {
        let srxd_bin = find_srxd();
        let state_dir = temp_dir("tui-oc-s");
        let work_dir = temp_dir("tui-oc-w");

        let _srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args(["--state-dir"])
                .arg(&state_dir)
                .args(["--workspace"])
                .arg(&work_dir)
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        let bridge = DaemonBridge::new(state_dir.clone());
        let p1 = bridge
            .send_chat_prompt(None, "first live prompt", InboxDeliveryMode::Steer, false)
            .unwrap_or_else(|e| panic!("send_chat_prompt: {e}"));
        assert!(!p1.btw);

        let btw = bridge
            .send_chat_prompt(None, "quick side note", InboxDeliveryMode::Steer, true)
            .unwrap_or_else(|e| panic!("send btw: {e}"));
        assert!(btw.btw);

        let sessions = bridge
            .list_chat_sessions()
            .unwrap_or_else(|e| panic!("list_chat_sessions: {e}"));
        assert_eq!(sessions.len(), 1);
        let sid = &sessions[0].session_id;

        let compact = bridge
            .compact_chat(sid)
            .unwrap_or_else(|e| panic!("compact_chat: {e}"));
        assert_eq!(compact.session_id, *sid);

        let undo = bridge
            .revert_chat(sid, RevertPhaseDto::Undo)
            .unwrap_or_else(|e| panic!("undo: {e}"));
        assert_eq!(undo.phase, "undo");

        let redo = bridge
            .revert_chat(sid, RevertPhaseDto::Redo)
            .unwrap_or_else(|e| panic!("redo: {e}"));
        assert_eq!(redo.phase, "redo");

        let pins = bridge
            .sync_pins(&PinSyncReq {
                action: PinSyncAction::Replace,
                session_ids: vec![sid.clone()],
            })
            .unwrap_or_else(|e| panic!("sync_pins: {e}"));
        assert_eq!(pins.pinned_ids, vec![sid.clone()]);

        let machines = bridge
            .list_machines()
            .unwrap_or_else(|e| panic!("list_machines: {e}"));
        assert!(machines.is_empty());

        let mut app = TuiApp::default();
        let ctx = PathRedactionContext::default();
        let _ =
            dispatch_submitted_line(&mut app, "/sessions", &ctx, Some(&work_dir), Some(&bridge));
        let _ =
            dispatch_submitted_line(&mut app, "/settings", &ctx, Some(&work_dir), Some(&bridge));
        let _ =
            dispatch_submitted_line(&mut app, "/keybinds", &ctx, Some(&work_dir), Some(&bridge));
        let _ = dispatch_submitted_line(
            &mut app,
            "/delivery queue",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/effort high",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(&mut app, "/pins", &ctx, Some(&work_dir), Some(&bridge));
        let _ =
            dispatch_submitted_line(&mut app, "/machines", &ctx, Some(&work_dir), Some(&bridge));
        let _ = dispatch_submitted_line(
            &mut app,
            "/stage-revert",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/clear-revert",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(&mut app, "/undo", &ctx, Some(&work_dir), Some(&bridge));
        let _ = dispatch_submitted_line(&mut app, "/redo", &ctx, Some(&work_dir), Some(&bridge));
        let _ = dispatch_submitted_line(&mut app, "/compact", &ctx, Some(&work_dir), Some(&bridge));
        let log = app.chat_lines.join("\n");
        assert!(log.contains("[sessions] 1 durable session(s):"), "{log}");
        assert!(log.contains("[settings] 14 categories"), "{log}");
        assert!(log.contains("[keybinds]"), "{log}");
        assert!(
            log.contains("[delivery] Inbox delivery mode persisted as queue."),
            "{log}"
        );
        assert!(
            log.contains("[effort] Reasoning effort persisted as high (thinking=high)."),
            "{log}"
        );
        assert!(log.contains("[pins] rev="), "{log}");
        assert!(
            log.contains("[machines] No remote machines configured."),
            "{log}"
        );
        assert!(log.contains("[stage-revert]"), "{log}");
        assert!(log.contains("[clear-revert]"), "{log}");
        assert!(log.contains("[undo]"), "{log}");
        assert!(
            log.contains("[redo] redo_chat_only") && log.contains("turns=1"),
            "expected live redo to move the chat forward 1 turn: {log}"
        );
        assert!(log.contains("[compact]"), "{log}");

        // Wave 5 live slash commands: /review, /voice, /export, /pair, /auth, /interrupt.
        let _ = dispatch_submitted_line(
            &mut app,
            "/review src/lib.rs check bounds",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(&mut app, "/review", &ctx, Some(&work_dir), Some(&bridge));
        let _ = dispatch_submitted_line(
            &mut app,
            "/voice status check",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(&mut app, "/export", &ctx, Some(&work_dir), Some(&bridge));
        let _ =
            dispatch_submitted_line(&mut app, "/pair ios", &ctx, Some(&work_dir), Some(&bridge));
        let _ = dispatch_submitted_line(&mut app, "/auth", &ctx, Some(&work_dir), Some(&bridge));
        let _ =
            dispatch_submitted_line(&mut app, "/interrupt", &ctx, Some(&work_dir), Some(&bridge));
        let w5_log = app.chat_lines.join("\n");
        assert!(w5_log.contains("[review] added"), "{w5_log}");
        assert!(w5_log.contains("Walkthrough Required"), "{w5_log}");
        assert!(w5_log.contains("[voice]"), "{w5_log}");
        assert!(w5_log.contains("[export] sanitized=true"), "{w5_log}");
        assert!(w5_log.contains("[pair] sharbh://pair?"), "{w5_log}");
        assert!(w5_log.contains("[auth] status="), "{w5_log}");
        assert!(w5_log.contains("[interrupt] requested for"), "{w5_log}");

        // Wave 6 live slash commands: /diff-comments, /new, /agent, /move, /import, /cancel-inbox, /delete.
        let _ = dispatch_submitted_line(
            &mut app,
            "/diff-comments",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let diff_comments_log = app.chat_lines.join("\n");
        assert!(
            diff_comments_log.contains("check bounds"),
            "{diff_comments_log}"
        );
        let _ =
            dispatch_submitted_line(&mut app, "/new Plan", &ctx, Some(&work_dir), Some(&bridge));
        let _ = dispatch_submitted_line(
            &mut app,
            "/agent Explore",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/move repo-alt {sid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let exp = bridge
            .export_chat(sid)
            .unwrap_or_else(|e| panic!("export_chat for import: {e}"));
        let snap_path = work_dir.join("snap.json");
        let snap_bytes = serde_json::to_vec(&exp).unwrap_or_else(|e| panic!("encode snap: {e}"));
        fs::write(&snap_path, &snap_bytes).unwrap_or_else(|e| panic!("write snap: {e}"));
        let symlink_path = work_dir.join("snap-link.json");
        std::os::unix::fs::symlink(&snap_path, &symlink_path)
            .unwrap_or_else(|e| panic!("symlink snap: {e}"));
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/import {}", symlink_path.display()),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/import {}", snap_path.display()),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let queued = bridge
            .send_chat_prompt(None, "queued turn", InboxDeliveryMode::Queue, false)
            .unwrap_or_else(|e| panic!("send queued prompt: {e}"));
        let cancel_id = queued.inbox_id.unwrap_or(1);
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/cancel-inbox {cancel_id} {sid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/fork {sid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(&mut app, "/stats", &ctx, Some(&work_dir), Some(&bridge));
        let all_after_fork = bridge
            .list_chat_sessions()
            .unwrap_or_else(|e| panic!("list_chat_sessions after fork: {e}"));
        assert!(
            all_after_fork
                .iter()
                .any(|s| s.parent_session_id.as_deref() == Some(sid.as_str())),
            "expected forked session linked to {sid}"
        );
        // Wave 8 live slash commands: /auth login/switch/logout, /machines add/remove,
        // /pins toggle/up/down, and /sessions <query>.
        let _ = dispatch_submitted_line(
            &mut app,
            "/auth login openai bad sk-1234567890abcdefghijklmnop",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/auth login openai work keychain://openai/work",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/auth switch openai work",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/auth logout openai work",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/machines add devbox ssh devbox.local",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/machines remove devbox ssh devbox.local",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        // Wave 21: reject SSH option injection, empty keychain://, and path traversal in /review;
        // accept relay transport and 2-arg /machines remove.
        let _ = dispatch_submitted_line(
            &mut app,
            "/machines add bad ssh -oProxyCommand=evil",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("[machines] Refused: invalid label")),
            "expected option-injection refusal in chat_lines"
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/machines add relaybox relay relay.local",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        assert!(
            bridge
                .list_machines()
                .unwrap_or_else(|e| panic!("list_machines: {e}"))
                .iter()
                .any(|m| m.label == "relaybox" && m.transport == "relay")
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/machines remove relaybox",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        assert!(
            bridge
                .list_machines()
                .unwrap_or_else(|e| panic!("list_machines after 2-arg remove: {e}"))
                .iter()
                .all(|m| m.label != "relaybox")
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/auth login openai empty keychain://",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        assert!(app.chat_lines.iter().any(|l| {
            l.contains("credentials must use keychain://<service>/<account> references only")
        }));
        let _ = dispatch_submitted_line(
            &mut app,
            "/review ../etc/passwd bad",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        assert!(
            app.chat_lines
                .iter()
                .any(|l| l.contains("[review] Refused: invalid relative path."))
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/pins toggle {sid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/pins up {sid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/pins down {sid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/sessions {sid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ =
            dispatch_submitted_line(&mut app, "/sessions", &ctx, Some(&work_dir), Some(&bridge));
        let _ = dispatch_submitted_line(
            &mut app,
            "/find first",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        // Wave 11: /resume selects active session by prefix; /diff-comments resolve/reopen persists.
        let forked_id = all_after_fork
            .iter()
            .find(|s| s.parent_session_id.as_deref() == Some(sid.as_str()))
            .map(|s| s.session_id.clone())
            .unwrap_or_default();
        assert!(!forked_id.is_empty());
        let fork_prefix = &forked_id[..forked_id.len().min(8)];
        // /resume replaces the chat with the resumed session's history, so keep the earlier
        // command output for the assertions below.
        let pre_resume_log = app.chat_lines.join("\n");
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/resume {fork_prefix}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        assert_eq!(
            app.active_chat_session_id.as_deref(),
            Some(forked_id.as_str())
        );
        let dc_list = bridge
            .list_diff_comments(None)
            .unwrap_or_else(|e| panic!("list_diff_comments: {e}"));
        let cid = dc_list[0].annotation_id.clone();
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/diff-comments resolve {cid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/diff-comments",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/diff-comments reopen {cid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let w8_log = app.chat_lines.join("\n");
        assert!(
            w8_log.contains(&format!("[resume] active session set to {forked_id}")),
            "expected /resume confirmation: {w8_log}"
        );
        assert!(
            w8_log.contains(&format!("[diff-comments] resolved {cid} (updated=true)")),
            "expected resolve confirmation: {w8_log}"
        );
        assert!(
            w8_log.contains("[resolved]"),
            "expected [resolved] tag in /diff-comments list: {w8_log}"
        );
        assert!(
            w8_log.contains(&format!("[diff-comments] reopened {cid} (updated=true)")),
            "expected reopen confirmation: {w8_log}"
        );
        assert!(
            pre_resume_log.contains("[auth] Refused: credentials must use keychain://<service>/<account> references only."),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[auth] status=stored_ref refs=1"),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[auth] status=switched refs=1"),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[auth] status=removed refs=0"),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[machines] add 'devbox' ok (1 configured)."),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[machines] remove 'devbox' ok (0 configured)."),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains(&format!("[sessions] 2 matching session(s) for '{sid}':")),
            "{pre_resume_log}"
        );
        let sid_prefix = &sid[..sid.len().min(8)];
        assert!(
            pre_resume_log.contains(&format!("forked_from={sid_prefix}")),
            "expected forked_from={sid_prefix} in /sessions output: {pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[find] ") && pre_resume_log.contains("matching node(s) in "),
            "expected /find header in output: {pre_resume_log}"
        );

        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/delete {sid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        // Wave 12: archived list, /unarchive restore, /rename, and /resume by title substring.
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/sessions --archived {sid_prefix}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/unarchive {sid_prefix}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/rename Wave12 TUI Title",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let pre_title_resume_log = app.chat_lines.join("\n");
        app.active_chat_session_id = None;
        let _ = dispatch_submitted_line(
            &mut app,
            "/resume wave12 tui",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        assert_eq!(app.active_chat_session_id.as_deref(), Some(sid.as_str()));
        let w12_log = app.chat_lines.join("\n");
        assert!(
            pre_title_resume_log.contains("[archived]"),
            "expected [archived] tag in /sessions --archived: {pre_title_resume_log}"
        );
        assert!(
            pre_title_resume_log.contains(&format!("[unarchive] restored {sid}")),
            "expected /unarchive confirmation: {pre_title_resume_log}"
        );
        assert!(
            pre_title_resume_log.contains(&format!("[rename] {sid} -> Wave12 TUI Title")),
            "expected /rename confirmation: {pre_title_resume_log}"
        );
        assert!(
            w12_log.contains("\"Wave12 TUI Title\""),
            "expected title in /resume confirmation: {w12_log}"
        );
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/delete {sid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        // Wave 13: /delivery, /effort, and /settings set persist to srxd.
        let _ = dispatch_submitted_line(
            &mut app,
            "/delivery queue",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/effort high",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut app,
            "/settings set diff_mode split",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let persisted = bridge
            .settings_get()
            .unwrap_or_else(|e| panic!("settings_get after TUI commands: {e}"));
        assert_eq!(persisted.default_prompt_delivery, "queue");
        assert_eq!(persisted.thinking_level, "high");
        assert_eq!(persisted.diff_mode, "split");
        assert!(
            pre_resume_log.contains(&format!("[fork] forked {sid} -> ")),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[stats] sessions="),
            "{pre_resume_log}"
        );
        assert!(
            diff_comments_log.contains("[diff-comments] 1 diff comment(s):"),
            "{diff_comments_log}"
        );
        assert!(
            pre_resume_log.contains("[new] created "),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[agent] mode=Explore session="),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("-> repo-alt (moved=true)"),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[import] Refused: path must be a regular non-symlink file."),
            "{pre_resume_log}"
        );
        assert!(
            pre_resume_log.contains("[import] imported "),
            "{pre_resume_log}"
        );
        assert!(pre_resume_log.contains("tainted="), "{pre_resume_log}");
        assert!(
            pre_resume_log.contains(&format!(
                "[cancel-inbox] session={sid} inbox_id={cancel_id} cancelled="
            )),
            "{pre_resume_log}"
        );
        assert!(
            pre_title_resume_log.contains(&format!("[delete] archived {sid}")),
            "{pre_title_resume_log}"
        );

        // Wave 9: /diff-comments add|list with path guard, secret scrubbing, and resolve/reopen.
        let mut w9_app = TuiApp::default();
        for cmd in [
            "/diff-comments add",
            "/diff-comments add ../.env 1 secret",
            "/diff-comments add src/tui_wave9.rs 42 check ghp_123456789012345678901234567890123456 bounds",
        ] {
            let _ = dispatch_submitted_line(&mut w9_app, cmd, &ctx, Some(&work_dir), Some(&bridge));
        }
        let w9_add_log = w9_app.chat_lines.join("\n");
        assert!(
            w9_add_log.contains("[diff-comments] Usage: /diff-comments add <path> <line> <body>"),
            "{w9_add_log}"
        );
        assert!(
            w9_add_log.contains("[diff-comments] Refused: invalid relative path."),
            "{w9_add_log}"
        );
        assert!(
            w9_add_log.contains("[diff-comments] added "),
            "{w9_add_log}"
        );
        assert!(
            !w9_add_log.contains("ghp_123456789012345678901234567890123456"),
            "{w9_add_log}"
        );
        let w9_rows = bridge
            .list_diff_comments(Some("src/tui_wave9.rs".to_owned()))
            .unwrap_or_else(|e| panic!("list_diff_comments wave9: {e}"));
        assert_eq!(w9_rows.len(), 1);
        let w9_aid = w9_rows[0].annotation_id.clone();
        assert!(!w9_aid.is_empty());
        assert_eq!(w9_rows[0].line_start, 42);
        assert_eq!(w9_rows[0].author, "tui");
        assert!(
            !w9_rows[0]
                .body
                .contains("ghp_123456789012345678901234567890123456")
        );
        let _ = dispatch_submitted_line(
            &mut w9_app,
            "/diff-comments list src/tui_wave9.rs",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut w9_app,
            &format!("/diff-comments resolve {w9_aid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let _ = dispatch_submitted_line(
            &mut w9_app,
            &format!("/diff-comments reopen {w9_aid}"),
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        let w9_log = w9_app.chat_lines.join("\n");
        assert!(
            w9_log.contains("[diff-comments] 1 diff comment(s):"),
            "{w9_log}"
        );
        assert!(w9_log.contains(&w9_aid), "{w9_log}");
        assert!(
            w9_log.contains(&format!("[diff-comments] resolved {w9_aid} (updated=true)")),
            "{w9_log}"
        );
        assert!(
            w9_log.contains(&format!("[diff-comments] reopened {w9_aid} (updated=true)")),
            "{w9_log}"
        );

        // Offline fallback check when bridge is None.
        let mut offline_app = TuiApp::default();
        for cmd in [
            "/review",
            "/voice",
            "/export",
            "/pair",
            "/auth",
            "/interrupt",
            "/diff-comments",
            "/new",
            "/agent",
            "/move",
            "/delete",
            "/import",
            "/cancel-inbox",
            "/fork",
            "/stats",
        ] {
            let _ = dispatch_submitted_line(&mut offline_app, cmd, &ctx, Some(&work_dir), None);
        }
        let offline_log = offline_app.chat_lines.join("\n");
        assert!(offline_log.contains("[review] Offline:"), "{offline_log}");
        assert!(offline_log.contains("[voice] Offline:"), "{offline_log}");
        assert!(offline_log.contains("[export] Offline:"), "{offline_log}");
        assert!(offline_log.contains("[pair] Offline:"), "{offline_log}");
        assert!(offline_log.contains("[auth] Offline:"), "{offline_log}");
        assert!(
            offline_log.contains("[interrupt] Offline:"),
            "{offline_log}"
        );
        assert!(
            offline_log.contains("[diff-comments] Offline:"),
            "{offline_log}"
        );
        assert!(offline_log.contains("[new] Offline:"), "{offline_log}");
        assert!(offline_log.contains("[agent] Offline:"), "{offline_log}");
        assert!(offline_log.contains("[move] Offline:"), "{offline_log}");
        assert!(offline_log.contains("[delete] Offline:"), "{offline_log}");
        assert!(offline_log.contains("[import] Offline:"), "{offline_log}");
        assert!(
            offline_log.contains("[cancel-inbox] Offline:"),
            "{offline_log}"
        );
        assert!(offline_log.contains("[fork] Offline:"), "{offline_log}");
        assert!(offline_log.contains("[stats] Offline:"), "{offline_log}");

        // `/btw` slash command stays strictly in the read-only drawer without mutating chat_lines.
        let before_btw = app.chat_lines.len();
        let _ = dispatch_submitted_line(
            &mut app,
            "/btw check scope",
            &ctx,
            Some(&work_dir),
            Some(&bridge),
        );
        assert_eq!(app.chat_lines.len(), before_btw);
        assert!(!app.btw_lines.is_empty());

        let _ = fs::remove_dir_all(&state_dir);
        let _ = fs::remove_dir_all(&work_dir);
    }

    const FIRST_SESSION: &str = "sess-a-first";
    const SECOND_SESSION: &str = "sess-b-second";
    const NEW_SESSION: &str = "sess-c-new";

    fn fake_chat_session(session_id: &str, title: &str, created_ns: i64) -> ChatSessionRecord {
        ChatSessionRecord {
            session_id: session_id.to_owned(),
            parent_session_id: None,
            repo_id: "repo-1".to_owned(),
            title: title.to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "manual".to_owned(),
            sandbox_tier: "workspace".to_owned(),
            egress_tier: "none".to_owned(),
            tainted: false,
            archived: false,
            created_ns,
            updated_ns: created_ns,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        }
    }

    /// Serves two durable sessions on `client.sock` and records each `CMD_CHAT_PROMPT` target.
    fn spawn_fake_chat_srxd(state_dir: &Path, prompted: Arc<Mutex<Vec<String>>>) {
        let sock_path = state_dir.join("client.sock");
        let _ = fs::remove_file(&sock_path);
        let listener =
            UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind fake srxd: {e}"));
        thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let prompted = Arc::clone(&prompted);
                thread::spawn(move || serve_fake_chat_conn(conn, &prompted));
            }
        });
    }

    fn serve_fake_chat_conn(mut stream: UnixStream, prompted: &Mutex<Vec<String>>) {
        let mut rx = StreamSeqTracker::new();
        let Ok((_h, hello)) = read_wire_frame(&mut stream, true, &mut rx) else {
            return;
        };
        if hello.kind != KIND_CLIENT_HELLO {
            return;
        }
        // Canonical postcard bytes for ServerHello { negotiated: 1.0, daemon_nonce: [9; 32],
        // requires_reconnect_mac: false, session_caps: 0 }.
        let mut sh_bytes = Vec::with_capacity(36);
        sh_bytes.extend_from_slice(&[srx_proto::PROTO_MAJOR as u8, srx_proto::PROTO_MINOR as u8]);
        sh_bytes.extend_from_slice(&[9u8; 32]);
        sh_bytes.extend_from_slice(&[0u8, 0u8]);
        let sh = RpcEnvelope {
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
            &sh,
            true,
        )
        .is_err()
        {
            return;
        }
        if read_wire_frame(&mut stream, true, &mut rx).is_err() {
            return;
        }
        let mut tx_seq = 1u64;
        while let Ok((_hdr, env)) = read_wire_frame(&mut stream, false, &mut rx) {
            let body_bytes = match env.kind {
                CMD_CHAT_SESSION_LIST => serde_json::to_vec(&[
                    fake_chat_session(FIRST_SESSION, "First", 1),
                    fake_chat_session(SECOND_SESSION, "Second", 2),
                ])
                .unwrap_or_default(),
                CMD_CHAT_SESSION_CREATE => {
                    serde_json::to_vec(&fake_chat_session(NEW_SESSION, "", 3)).unwrap_or_default()
                }
                CMD_CHAT_PROMPT => {
                    let Ok(req) = serde_json::from_slice::<ChatPromptReq>(&env.body_bytes) else {
                        break;
                    };
                    prompted
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(req.session_id.clone());
                    serde_json::to_vec(&ChatPromptResp {
                        session_id: req.session_id,
                        inbox_id: None,
                        delivery: "steer".to_owned(),
                        btw: req.btw,
                        assistant_text: "ok".to_owned(),
                        turn_index: Some(1),
                        model_id: "fake".to_owned(),
                        tainted: false,
                    })
                    .unwrap_or_default()
                }
                _ => b"{}".to_vec(),
            };
            let resp = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: env.kind,
                body_bytes,
                ext_bytes: Vec::new(),
            };
            if write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::RESPONSE,
                tx_seq,
                &resp,
                false,
            )
            .is_err()
            {
                break;
            }
            tx_seq = tx_seq.saturating_add(1);
        }
    }

    /// Returns the session id of the `index`-th recorded prompt, or panics after `10` s.
    fn wait_for_prompt(prompted: &Mutex<Vec<String>>, index: usize) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(sid) = prompted
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(index)
            {
                return sid.clone();
            }
            assert!(
                Instant::now() < deadline,
                "prompt #{index} never reached the fake srxd"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_chat_switch_during_a_turn_leaves_that_turn_behind() {
        let state_dir = temp_dir("oc-sw");
        let prompted = Arc::new(Mutex::new(Vec::new()));
        spawn_fake_chat_srxd(&state_dir, Arc::clone(&prompted));
        let bridge = DaemonBridge::new(state_dir.clone());
        let ctx = PathRedactionContext::default();
        let waits_for = |app: &TuiApp| app.live_chat.as_ref().map(|live| live.session_id.clone());

        for (i, (command, target)) in [("/new", NEW_SESSION), ("/resume sess-b", SECOND_SESSION)]
            .into_iter()
            .enumerate()
        {
            let mut app = TuiApp::default();
            let _ = dispatch_submitted_line(&mut app, "old prompt", &ctx, None, Some(&bridge));
            assert_eq!(wait_for_prompt(&prompted, 2 * i), FIRST_SESSION);

            // Control: the chat with the running turn can be selected again.
            let _ = dispatch_submitted_line(&mut app, "/resume sess-a", &ctx, None, Some(&bridge));
            assert_eq!(waits_for(&app).as_deref(), Some(FIRST_SESSION));

            // No poll runs here, so the turn of the first chat is still active.
            let _ = dispatch_submitted_line(&mut app, command, &ctx, None, Some(&bridge));
            assert_eq!(waits_for(&app), None, "{command}");
            assert_eq!(app.active_chat_session_id.as_deref(), Some(target));

            let _ = dispatch_submitted_line(&mut app, "new prompt", &ctx, None, Some(&bridge));
            assert_eq!(wait_for_prompt(&prompted, 2 * i + 1), target);
            assert_eq!(waits_for(&app).as_deref(), Some(target), "{command}");
        }

        let _ = fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn resume_routes_following_prompt_to_selected_session() {
        let state_dir = temp_dir("oc-rs");
        let prompted = Arc::new(Mutex::new(Vec::new()));
        spawn_fake_chat_srxd(&state_dir, Arc::clone(&prompted));
        let bridge = DaemonBridge::new(state_dir.clone());
        let ctx = PathRedactionContext::default();

        // Control: without `/resume`, the first prompt still goes to the first session.
        let mut control = TuiApp::default();
        let _ = dispatch_submitted_line(&mut control, "control prompt", &ctx, None, Some(&bridge));
        assert_eq!(wait_for_prompt(&prompted, 0), FIRST_SESSION);
        assert_eq!(
            control.active_chat_session_id.as_deref(),
            Some(FIRST_SESSION)
        );

        let mut app = TuiApp::default();
        let _ = dispatch_submitted_line(&mut app, "/resume sess-b", &ctx, None, Some(&bridge));
        assert_eq!(app.active_chat_session_id.as_deref(), Some(SECOND_SESSION));
        let _ = dispatch_submitted_line(&mut app, "hello", &ctx, None, Some(&bridge));
        assert_eq!(
            wait_for_prompt(&prompted, 1),
            SECOND_SESSION,
            "prompt after /resume must target the selected session"
        );
        assert_eq!(app.active_chat_session_id.as_deref(), Some(SECOND_SESSION));
        assert_eq!(
            app.live_chat.as_ref().map(|live| live.session_id.as_str()),
            Some(SECOND_SESSION)
        );

        // A follow-up prompt during the live turn and a `/btw` side question keep the selection.
        let _ = dispatch_submitted_line(&mut app, "follow-up", &ctx, None, Some(&bridge));
        assert_eq!(wait_for_prompt(&prompted, 2), SECOND_SESSION);
        let _ = dispatch_submitted_line(&mut app, "/btw side question", &ctx, None, Some(&bridge));
        assert_eq!(wait_for_prompt(&prompted, 3), SECOND_SESSION);
        assert_eq!(app.active_chat_session_id.as_deref(), Some(SECOND_SESSION));

        let _ = fs::remove_dir_all(&state_dir);
    }
}
