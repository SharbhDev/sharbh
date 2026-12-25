//! Antigravity CLI/TUI slash commands, `/` typeahead completions, and `@` mention picker.

use srx_kit::MentionKind;

/// Metadata entry displayed inside the `/` slash typeahead completion menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlashCommandSpec {
    pub command: &'static str,
    pub summary: &'static str,
}

/// Complete Antigravity-parity slash commands available in `srx-tui`.
pub const SLASH_COMMAND_CATALOG: &[SlashCommandSpec] = &[
    SlashCommandSpec {
        command: "/plan",
        summary: "Enter two-model plan mode",
    },
    SlashCommandSpec {
        command: "/fast",
        summary: "Execute simple tasks directly",
    },
    SlashCommandSpec {
        command: "/goal",
        summary: "Run autonomous goal loop",
    },
    SlashCommandSpec {
        command: "/compact",
        summary: "Compact conversation context",
    },
    SlashCommandSpec {
        command: "/btw",
        summary: "Ask read-only side question",
    },
    SlashCommandSpec {
        command: "/diff",
        summary: "Open diff review pane",
    },
    SlashCommandSpec {
        command: "/agents",
        summary: "Open subagents and swarm monitor",
    },
    SlashCommandSpec {
        command: "/swarm",
        summary: "Dispatch parallel swarm agents",
    },
    SlashCommandSpec {
        command: "/schedule",
        summary: "Create or list scheduled tasks",
    },
    SlashCommandSpec {
        command: "/fork",
        summary: "Fork session into folder or worktree",
    },
    SlashCommandSpec {
        command: "/learn",
        summary: "Draft rule or skill from session",
    },
    SlashCommandSpec {
        command: "/grill-me",
        summary: "Start interactive requirements interview",
    },
    SlashCommandSpec {
        command: "/add-dir",
        summary: "Attach workspace context directory",
    },
    SlashCommandSpec {
        command: "/attach",
        summary: "Attach workspace file or media context",
    },
    SlashCommandSpec {
        command: "/usage",
        summary: "Show quota, spend, and breaker state",
    },
    SlashCommandSpec {
        command: "/config",
        summary: "Open settings overlay",
    },
    SlashCommandSpec {
        command: "/settings",
        summary: "Open settings overlay",
    },
    SlashCommandSpec {
        command: "/plugin",
        summary: "List or search plugins and skills",
    },
    SlashCommandSpec {
        command: "/marketplace",
        summary: "Browse verified Hub marketplace catalog and shards",
    },
    SlashCommandSpec {
        command: "/browser",
        summary: "Control isolated browser worker",
    },
    SlashCommandSpec {
        command: "/thread",
        summary: "Manage Multi-Agent Thread Hub (new|steer|queue|send|archive|filter)",
    },
    SlashCommandSpec {
        command: "/zed",
        summary: "Import .zed configs, toggle styles, and gate tasks/debug",
    },
    SlashCommandSpec {
        command: "/delta",
        summary: "Inspect DeltaLog ops, worktrees, blame, comments, and shares",
    },
    SlashCommandSpec {
        command: "/teamwork",
        summary: "Coordinate parallel subagents in worktrees",
    },
    SlashCommandSpec {
        command: "/boost",
        summary: "Run deep reasoning with multi-angle checks",
    },
    SlashCommandSpec {
        command: "/ask",
        summary: "Answer question in advisory mode",
    },
    SlashCommandSpec {
        command: "/thinking",
        summary: "Cycle thinking level (low/medium/high/xhigh)",
    },
    SlashCommandSpec {
        command: "/aux",
        summary: "Cycle Auxiliary Pane tab",
    },
    SlashCommandSpec {
        command: "/model",
        summary: "Switch provider and model mid-thread",
    },
    SlashCommandSpec {
        command: "/handoff",
        summary: "Hand off thread to another provider/model",
    },
    SlashCommandSpec {
        command: "/checkpoint",
        summary: "Save a turn-by-turn Git tree checkpoint",
    },
    SlashCommandSpec {
        command: "/checkpoints",
        summary: "List turn-by-turn Git checkpoints for active thread",
    },
    SlashCommandSpec {
        command: "/queue",
        summary: "List queued and steered prompts for active thread",
    },
    SlashCommandSpec {
        command: "/revert",
        summary: "Revert thread to a saved checkpoint",
    },
    SlashCommandSpec {
        command: "/commit",
        summary: "Commit changes inside active worktree",
    },
    SlashCommandSpec {
        command: "/push",
        summary: "Push worktree branch (policy-gated, blocked in AirgapLocal)",
    },
    SlashCommandSpec {
        command: "/pr",
        summary: "Draft offline Pull Request summary",
    },
    SlashCommandSpec {
        command: "/connect",
        summary: "Create pairing ticket pending device approval",
    },
    SlashCommandSpec {
        command: "/context",
        summary: "Toggle context window breakdown",
    },
    SlashCommandSpec {
        command: "/mini",
        summary: "Toggle compact 80x24 mode",
    },
    SlashCommandSpec {
        command: "/theme",
        summary: "Switch active theme slug",
    },
    SlashCommandSpec {
        command: "/report",
        summary: "Open bug report composer",
    },
    SlashCommandSpec {
        command: "/feature",
        summary: "Open feature request composer",
    },
    SlashCommandSpec {
        command: "/clear",
        summary: "Clear transcript and start fresh",
    },
    SlashCommandSpec {
        command: "/new",
        summary: "Start new conversation",
    },
    SlashCommandSpec {
        command: "/help",
        summary: "Show slash command reference",
    },
    SlashCommandSpec {
        command: "/exit",
        summary: "Exit interactive TUI",
    },
    SlashCommandSpec {
        command: "/quit",
        summary: "Exit interactive TUI",
    },
    SlashCommandSpec {
        command: "/agent",
        summary: "Switch active session agent mode",
    },
    SlashCommandSpec {
        command: "/move",
        summary: "Move session to target repository",
    },
    SlashCommandSpec {
        command: "/delete",
        summary: "Archive durable chat session",
    },
    SlashCommandSpec {
        command: "/import",
        summary: "Import sanitized session snapshot file",
    },
    SlashCommandSpec {
        command: "/export",
        summary: "Export sanitized session snapshot",
    },
    SlashCommandSpec {
        command: "/cancel-inbox",
        summary: "Cancel pending queued inbox item",
    },
    SlashCommandSpec {
        command: "/interrupt",
        summary: "Interrupt active turn cooperatively",
    },
    SlashCommandSpec {
        command: "/review",
        summary: "List or add hash-anchored diff review note",
    },
    SlashCommandSpec {
        command: "/voice",
        summary: "Check voice transcript safety gate",
    },
    SlashCommandSpec {
        command: "/pair",
        summary: "Create mobile pairing QR ticket",
    },
    SlashCommandSpec {
        command: "/auth",
        summary: "Manage keychain provider auth references",
    },
    SlashCommandSpec {
        command: "/stats",
        summary: "Show live OpenCode session statistics",
    },
    SlashCommandSpec {
        command: "/diff-comments",
        summary: "List hash-anchored diff comments",
    },
    SlashCommandSpec {
        command: "/pins",
        summary: "List, toggle, or reorder pinned sessions",
    },
    SlashCommandSpec {
        command: "/machines",
        summary: "List, add, or remove remote machines",
    },
    SlashCommandSpec {
        command: "/sessions",
        summary: "List or filter durable chat sessions",
    },
    SlashCommandSpec {
        command: "/keybinds",
        summary: "Show OpenCode keybinding reference",
    },
    SlashCommandSpec {
        command: "/models",
        summary: "Show available provider and model catalog",
    },
    SlashCommandSpec {
        command: "/themes",
        summary: "List built-in theme slugs",
    },
    SlashCommandSpec {
        command: "/delivery",
        summary: "Set inbox delivery mode (steer/queue)",
    },
    SlashCommandSpec {
        command: "/effort",
        summary: "Set reasoning effort level",
    },
    SlashCommandSpec {
        command: "/stage-revert",
        summary: "Stage two-phase chat turn revert",
    },
    SlashCommandSpec {
        command: "/clear-revert",
        summary: "Clear staged chat turn revert",
    },
    SlashCommandSpec {
        command: "/commit-revert",
        summary: "Commit staged chat turn revert",
    },
    SlashCommandSpec {
        command: "/undo",
        summary: "Undo latest chat turn with redo frame",
    },
    SlashCommandSpec {
        command: "/redo",
        summary: "Redo latest undone chat turn",
    },
    SlashCommandSpec {
        command: "/find",
        summary: "Search active session timeline messages",
    },
    SlashCommandSpec {
        command: "/resume",
        summary: "Select active durable chat session by ID, prefix, or title",
    },
    SlashCommandSpec {
        command: "/rename",
        summary: "Rename active durable chat session",
    },
    SlashCommandSpec {
        command: "/unarchive",
        summary: "Restore an archived chat session",
    },
];

/// Returns slash command completions matching `prefix` (case-insensitive).
pub fn slash_completions(prefix: &str) -> Vec<&'static SlashCommandSpec> {
    let trimmed = prefix.trim().to_ascii_lowercase();
    let needle = if trimmed.starts_with('/') {
        trimmed
    } else {
        format!("/{trimmed}")
    };
    SLASH_COMMAND_CATALOG
        .iter()
        .filter(|spec| spec.command.starts_with(&needle))
        .collect()
}

/// One candidate entry rendered inside the `@` mention picker menu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MentionCandidate {
    pub kind: MentionKind,
    pub label: String,
    pub insert_text: String,
}

/// Builds bounded `@` mention candidates across files, terminals, rules, and MCP servers.
pub fn mention_completions(
    query: &str,
    workspace_files: &[String],
    terminals: &[String],
    rules: &[String],
    mcp_servers: &[String],
) -> Vec<MentionCandidate> {
    let q = query.trim().trim_start_matches('@').to_ascii_lowercase();
    let mut out = Vec::new();
    let mut push_group = |kind: MentionKind, prefix: &str, items: &[String]| {
        for item in items {
            if out.len() >= 32 {
                return;
            }
            if q.is_empty() || item.to_ascii_lowercase().contains(&q) {
                out.push(MentionCandidate {
                    kind,
                    label: format!("{prefix}{item}"),
                    insert_text: format!("@{prefix}{item}"),
                });
            }
        }
    };
    push_group(MentionKind::File, "", workspace_files);
    push_group(MentionKind::Terminal, "term:", terminals);
    push_group(MentionKind::Rule, "rule:", rules);
    push_group(MentionKind::McpServer, "mcp:", mcp_servers);
    out
}

/// Pending interactive question state rendered inside the TUI AskQuestion overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingQuestionState {
    pub question: String,
    pub options: Vec<String>,
    pub selected: usize,
}

/// Ordered thinking levels cycled by `/thinking`.
pub const TUI_THINKING_LEVELS: &[&str] = &["low", "medium", "high", "xhigh"];
/// Ordered model identifiers cycled by `/model` when invoked with no argument.
pub const TUI_MODEL_CYCLE: &[&str] = &[
    "local-default",
    "gemini-4-neon",
    "gemini-4-carbon",
    "gemini-4-hydrogen",
];
/// Ordered Auxiliary Pane tabs cycled by `/aux`.
pub const TUI_AUX_TABS: &[&str] = &[
    "Subagents",
    "BackgroundTasks",
    "Artifacts",
    "FilesChanged",
    "Terminals",
];

/// Maximum attachment byte size accepted by `/attach` (`10 MiB`).
pub const MAX_TUI_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;

/// Validates a workspace-confined file attachment path, rejecting `..`, symlinks, and > 10 MiB.
fn is_unsafe_attachment_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub fn validate_workspace_attachment(
    workspace_root: &std::path::Path,
    rel_path: &str,
) -> Result<String, String> {
    use std::path::{Component, Path};
    if workspace_root.as_os_str().is_empty()
        || workspace_root
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || workspace_root
            .to_string_lossy()
            .chars()
            .any(is_unsafe_attachment_char)
    {
        return Err("Workspace root path is invalid.".to_owned());
    }
    let root_meta = std::fs::symlink_metadata(workspace_root)
        .map_err(|e| format!("Workspace root not accessible: {e}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err("Workspace root must be a real non-symlink directory.".to_owned());
    }
    let clean = rel_path.trim();
    if clean.is_empty()
        || clean.len() > 256
        || clean.contains('\\')
        || clean.contains(':')
        || clean.chars().any(is_unsafe_attachment_char)
    {
        return Err("Attachment path must be 1..=256 printable bytes.".to_owned());
    }
    let rel = Path::new(clean);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err("Attachment path must stay inside the workspace.".to_owned());
    }
    let mut cursor = workspace_root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err("Invalid attachment path component.".to_owned());
        };
        cursor.push(seg);
        let meta = std::fs::symlink_metadata(&cursor)
            .map_err(|e| format!("Attachment not accessible: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Symlink attachments are blocked.".to_owned());
        }
    }
    let meta = std::fs::symlink_metadata(&cursor)
        .map_err(|e| format!("Attachment metadata failed: {e}"))?;
    if !meta.is_file() {
        return Err("Attachment must be a regular file.".to_owned());
    }
    if meta.len() > MAX_TUI_ATTACHMENT_BYTES {
        return Err(format!(
            "Attachment exceeds {MAX_TUI_ATTACHMENT_BYTES} bytes."
        ));
    }
    Ok(clean.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_and_mention_completions_filter_cleanly() {
        let hits = slash_completions("/sc");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].command, "/schedule");

        let mentions = mention_completions(
            "api",
            &["src/api.rs".to_owned(), "src/main.rs".to_owned()],
            &["build-term".to_owned()],
            &["api-rules".to_owned()],
            &["github-api".to_owned()],
        );
        assert_eq!(mentions.len(), 3);
        assert_eq!(mentions[0].kind, MentionKind::File);
        assert_eq!(mentions[1].kind, MentionKind::Rule);
        assert_eq!(mentions[2].kind, MentionKind::McpServer);
    }

    #[test]
    fn tui_handles_antigravity_slash_commands() {
        use crate::app::{SlashCommandResult, TuiApp};
        use srx_kernel::PathRedactionContext;

        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command("/plan", ctx.clone()),
            SlashCommandResult::EnteredPlanMode
        );
        assert_eq!(
            app.handle_slash_command("/fast", ctx.clone()),
            SlashCommandResult::EnteredFastMode
        );
        assert_eq!(
            app.handle_slash_command("/compact", ctx.clone()),
            SlashCommandResult::TriggeredCompaction
        );
        assert_eq!(
            app.handle_slash_command("/btw why?", ctx.clone()),
            SlashCommandResult::SideQuestion("why?".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/diff", ctx.clone()),
            SlashCommandResult::OpenedDiff
        );
        assert_eq!(
            app.handle_slash_command("/agents", ctx.clone()),
            SlashCommandResult::OpenedAgents
        );
        assert_eq!(
            app.handle_slash_command("/settings", ctx.clone()),
            SlashCommandResult::OpenedSettings
        );
        assert_eq!(
            app.handle_slash_command("/plugin cf", ctx.clone()),
            SlashCommandResult::OpenedPlugins(Some("cf".to_owned()))
        );
        assert_eq!(
            app.handle_slash_command("/marketplace lint", ctx.clone()),
            SlashCommandResult::MarketplaceCmd("lint".to_owned())
        );
        assert_eq!(
            slash_completions("/ma")
                .iter()
                .map(|s| s.command)
                .collect::<Vec<_>>(),
            vec!["/marketplace", "/machines"]
        );
        assert_eq!(
            app.handle_slash_command("/add-dir libs", ctx.clone()),
            SlashCommandResult::AddedDir("libs".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/usage", ctx.clone()),
            SlashCommandResult::UsageCmd
        );
        assert_eq!(
            app.handle_slash_command("/help", ctx.clone()),
            SlashCommandResult::ShowHelp
        );
        assert_eq!(
            app.handle_slash_command("/clear", ctx.clone()),
            SlashCommandResult::ClearedTranscript
        );
        assert_eq!(
            app.handle_slash_command("/exit", ctx),
            SlashCommandResult::RequestedExit
        );
    }

    #[test]
    fn runtime_exit_tab_completion_and_overlay_render() {
        use crate::app::{TuiApp, TuiOverlay};
        use crate::render::render_app;
        use crate::runtime::{TuiLoopAction, dispatch_submitted_line, handle_key_event};
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        use srx_kernel::PathRedactionContext;

        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();

        assert_eq!(
            dispatch_submitted_line(&mut app, "/exit", &ctx, None, None),
            TuiLoopAction::Quit
        );
        assert_eq!(
            dispatch_submitted_line(&mut app, "/quit", &ctx, None, None),
            TuiLoopAction::Quit
        );

        app.composer.buffer = "/sc".to_owned();
        let action = handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            &ctx,
            None,
            None,
        );
        assert_eq!(action, TuiLoopAction::Continue);
        assert_eq!(app.composer.buffer, "/schedule ");

        let chat_len_before = app.chat_lines.len();
        let _ = dispatch_submitted_line(&mut app, "/btw quick check", &ctx, None, None);
        assert_eq!(app.chat_lines.len(), chat_len_before);
        assert_eq!(app.overlay, TuiOverlay::BtwDrawer);
        assert!(!app.btw_lines.is_empty());

        for overlay in [
            TuiOverlay::Agents,
            TuiOverlay::Settings,
            TuiOverlay::Plugins,
            TuiOverlay::BtwDrawer,
        ] {
            app.overlay = overlay;
            let backend = TestBackend::new(120, 40);
            let mut terminal = match Terminal::new(backend) {
                Ok(t) => t,
                Err(e) => match e {},
            };
            match terminal.draw(|f| render_app(f, &app)) {
                Ok(_) => {}
                Err(e) => match e {},
            }
            assert_eq!(
                handle_key_event(
                    &mut app,
                    KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
                    &ctx,
                    None,
                    None,
                ),
                TuiLoopAction::Continue
            );
            assert_eq!(app.overlay, TuiOverlay::None);
        }

        app.subagents.push(srx_proto::SubagentDto {
            conversation_id: "sa-test01".to_owned(),
            type_name: "research".to_owned(),
            role: "Code Researcher".to_owned(),
            state: "running".to_owned(),
            workspace_mode: "inherit".to_owned(),
            inbox_len: 1,
            created_ns: 0,
        });
        app.overlay = TuiOverlay::Agents;
        let backend = TestBackend::new(120, 40);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => match e {},
        };
        match terminal.draw(|f| render_app(f, &app)) {
            Ok(_) => {}
            Err(e) => match e {},
        }
        let buf = terminal.backend().buffer();
        let text: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(text.contains("sa-test01"));

        let chat_before_mkt = app.chat_lines.len();
        assert_eq!(
            dispatch_submitted_line(&mut app, "/marketplace shards", &ctx, None, None),
            TuiLoopAction::Continue
        );
        assert_eq!(app.chat_lines.len(), chat_before_mkt + 1);
        assert!(
            app.chat_lines
                .last()
                .is_some_and(|l| l.contains("[marketplace] daemon bridge disconnected"))
        );
    }

    #[test]
    fn settings_and_attach_validation() -> Result<(), Box<dyn std::error::Error>> {
        use crate::app::{SlashCommandResult, TuiApp};
        use srx_kernel::PathRedactionContext;

        assert!(
            slash_completions("/at")
                .iter()
                .any(|s| s.command == "/attach")
        );

        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command("/settings set preset strict", ctx.clone()),
            SlashCommandResult::SettingsSetCmd("preset strict".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/attach notes.md", ctx),
            SlashCommandResult::AttachCmd("notes.md".to_owned())
        );

        let base = std::env::temp_dir().join(format!("srx-tui-att-{}", std::process::id()));
        std::fs::create_dir_all(&base)?;
        std::fs::write(base.join("notes.md"), "hello")?;
        assert_eq!(
            validate_workspace_attachment(&base, "notes.md")?,
            "notes.md"
        );
        assert!(validate_workspace_attachment(&base, "../etc/passwd").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("notes.md"), base.join("link.md"))?;
            assert!(validate_workspace_attachment(&base, "link.md").is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn phase6_workflows_thinking_aux_and_question_state() {
        use crate::app::{SlashCommandResult, TuiApp, TuiOverlay};
        use srx_kernel::PathRedactionContext;

        for cmd in ["/teamwork", "/boost", "/ask", "/thinking", "/aux"] {
            assert!(
                slash_completions(cmd).iter().any(|s| s.command == cmd),
                "missing slash command {cmd}"
            );
        }
        let mut app = TuiApp::new();
        let ctx = PathRedactionContext::default();
        assert_eq!(
            app.handle_slash_command("/teamwork ship parity", ctx.clone()),
            SlashCommandResult::TeamworkCmd("ship parity".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/boost audit security", ctx.clone()),
            SlashCommandResult::BoostCmd("audit security".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/ask how does auth work?", ctx.clone()),
            SlashCommandResult::AskCmd("how does auth work?".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/thinking", ctx.clone()),
            SlashCommandResult::ThinkingCycled("xhigh".to_owned())
        );
        assert_eq!(
            app.handle_slash_command("/aux", ctx),
            SlashCommandResult::AuxTabCycled("BackgroundTasks".to_owned())
        );
        assert_eq!(app.overlay, TuiOverlay::AuxPane);

        app.open_question(
            "Choose preset",
            vec!["strict".to_owned(), "auto".to_owned()],
        );
        assert_eq!(app.overlay, TuiOverlay::AskQuestion);
        assert_eq!(app.answer_question(1).as_deref(), Some("auto"));
        assert!(app.pending_question.is_none());
        assert_eq!(app.overlay, TuiOverlay::None);
    }

    #[test]
    fn opencode_slash_completions_cover_live_commands() {
        for cmd in [
            "/new",
            "/agent",
            "/move",
            "/delete",
            "/import",
            "/export",
            "/fork",
            "/cancel-inbox",
            "/interrupt",
            "/review",
            "/voice",
            "/pair",
            "/auth",
            "/stats",
            "/diff-comments",
            "/pins",
            "/machines",
            "/sessions",
            "/keybinds",
            "/models",
            "/themes",
            "/delivery",
            "/effort",
            "/stage-revert",
            "/clear-revert",
            "/commit-revert",
            "/undo",
            "/redo",
            "/find",
            "/resume",
            "/thread",
            "/checkpoints",
            "/queue",
            "/push",
            "/rename",
            "/unarchive",
        ] {
            let matches = slash_completions(cmd);
            assert!(
                matches.iter().any(|s| s.command == cmd),
                "missing OpenCode slash command {cmd}"
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        for spec in SLASH_COMMAND_CATALOG {
            assert!(
                seen.insert(spec.command),
                "duplicate slash command {}",
                spec.command
            );
        }
    }

    #[test]
    fn validate_workspace_attachment_rejects_tags_backslashes_and_symlink_root() {
        let dir = std::env::temp_dir().join(format!("srx-tui-attach-hard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        assert!(std::fs::write(dir.join("ok.txt"), b"ok").is_ok());

        assert!(validate_workspace_attachment(&dir, "ok\u{E0061}.txt").is_err());
        assert!(validate_workspace_attachment(&dir, "sub\\ok.txt").is_err());
        assert!(validate_workspace_attachment(&dir, "C:ok.txt").is_err());
        assert!(validate_workspace_attachment(&dir, "ok.txt").is_ok());

        #[cfg(unix)]
        {
            let link =
                std::env::temp_dir().join(format!("srx-tui-attach-link-{}", std::process::id()));
            let _ = std::fs::remove_file(&link);
            assert!(std::os::unix::fs::symlink(&dir, &link).is_ok());
            assert!(validate_workspace_attachment(&link, "ok.txt").is_err());
            let _ = std::fs::remove_file(&link);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
