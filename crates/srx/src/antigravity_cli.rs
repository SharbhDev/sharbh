//! Antigravity-parity CLI subcommands: `usage`, `schedule`, `browser`, `plugin`, and `fork`.

use crate::client;
use clap::Subcommand;
use srx_proto::{
    AntigravitySettingsDto, AntigravitySettingsUpdateReq, BrowserActReq, BrowserAddToChatReq,
    BrowserElementRefDto, BrowserLogsPayload, BrowserLogsReq, BrowserNavigateReq, BrowserOpenReq,
    BrowserSelectionPayload, BrowserSnapshotPayload, BrowserSnapshotReq, CMD_BROWSER_ACT,
    CMD_BROWSER_ADD_TO_CHAT, CMD_BROWSER_LOGS, CMD_BROWSER_NAVIGATE, CMD_BROWSER_OPEN,
    CMD_BROWSER_SNAPSHOT, CMD_CUSTOMIZATION_LIST, CMD_LEARN_APPLY, CMD_LEARN_DRAFT,
    CMD_SCHEDULE_CREATE, CMD_SCHEDULE_DELETE, CMD_SCHEDULE_LIST, CMD_SCHEDULE_RUN_NOW,
    CMD_SCHEDULE_TOGGLE, CMD_SESSION_FORK, CMD_SETTINGS_GET, CMD_SETTINGS_UPDATE,
    CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST, CMD_SUBAGENT_MESSAGE, CMD_SUBAGENT_SPAWN,
    CMD_USAGE_SUMMARY, CustomizationListResp, LearnApplyReq, LearnApplyResp, LearnDraftReq,
    LearnDraftResp, ScheduleCreateReq, ScheduleIdReq, ScheduleRecord, ScheduleToggleReq,
    SessionForkReq, SessionForkResp, SocketPlane, SubagentDto, SubagentKillReq, SubagentKillResp,
    SubagentMessageReq, SubagentMessageResp, SubagentSpawnReq, UsageSummaryResp,
};
use std::path::{Path, PathBuf};

/// Subcommands for `srx schedule`.
#[derive(Debug, Subcommand)]
pub enum ScheduleAction {
    /// Create a cron or one-shot scheduled task.
    Create {
        /// Standard 5-field cron expression (e.g. "*/15 * * * *").
        #[arg(long)]
        cron: Option<String>,
        /// One-shot delay in seconds.
        #[arg(long)]
        delay_secs: Option<u64>,
        /// Prompt text executed on trigger.
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List scheduled tasks.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a scheduled task by UUID.
    Delete {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Enable or disable a scheduled task.
    Toggle {
        id: String,
        #[arg(long)]
        enabled: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Trigger a scheduled task immediately.
    RunNow {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx browser`.
#[derive(Debug, Subcommand)]
pub enum BrowserAction {
    /// Open or update an isolated browser profile.
    Open {
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        preview_proxy_only: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Navigate an isolated browser profile (blocks vault domains).
    Navigate {
        url: String,
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Snapshot `@eN` accessibility refs for the current frame.
    Snapshot {
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long, default_value_t = 1500)]
        max_tokens: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Invoke an action against a validated `@eN` element handle.
    Act {
        handle: String,
        #[arg(long)]
        frame_epoch: u64,
        #[arg(long)]
        action_json: String,
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Select a secret-scrubbed `@eN` element for chat context.
    AddToChat {
        handle: String,
        #[arg(long)]
        frame_epoch: u64,
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Inspect bounded console and network logs for a browser profile.
    Logs {
        #[arg(long, default_value = "default")]
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

/// Subcommands for `srx plugin`.
#[derive(Debug, Subcommand)]
pub enum PluginAction {
    /// List installed rules, skills, plugins, hooks, and MCP configs.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Search installed customizations and catalog entries by keyword.
    Search {
        query: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn resolve_state_dir(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(crate::default_state_dir)
}

/// Handles `srx usage [--json]`.
pub fn cmd_usage(state_dir: Option<PathBuf>, json: bool) -> Result<(), String> {
    let dir = resolve_state_dir(state_dir);
    let resp: UsageSummaryResp =
        match client::rpc_call_empty(&dir, SocketPlane::Client, CMD_USAGE_SUMMARY) {
            Ok(r) => r,
            Err(_) => UsageSummaryResp {
                active_model: "offline".to_owned(),
                prompt_tokens: 0,
                completion_tokens: 0,
                total_usd_micros: 0,
                task_usd_cap_micros: 5_000_000,
                campaign_usd_cap_micros: 25_000_000,
                active_sessions: 0,
                active_schedules: 0,
                circuit_breaker_state: "offline".to_owned(),
            },
        };
    if json {
        let txt = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
        println!("{txt}");
    } else {
        println!(
            "model={} tokens={}/{} cost=${:.4} cap=${:.2} sessions={} schedules={} breaker={}",
            resp.active_model,
            resp.prompt_tokens,
            resp.completion_tokens,
            resp.total_usd_micros as f64 / 1_000_000.0,
            resp.task_usd_cap_micros as f64 / 1_000_000.0,
            resp.active_sessions,
            resp.active_schedules,
            resp.circuit_breaker_state
        );
    }
    Ok(())
}

/// Handles `srx schedule <action>`.
pub fn cmd_schedule(action: ScheduleAction) -> Result<(), String> {
    match action {
        ScheduleAction::Create {
            cron,
            delay_secs,
            prompt,
            repo_root,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = ScheduleCreateReq {
                repo_root: repo_root
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                cron_expr: cron,
                one_shot_delay_secs: delay_secs,
                prompt_text: prompt,
                autonomy_mode: Some(0),
                egress_tier: Some(0),
                enabled: true,
            };
            let rec: ScheduleRecord =
                client::rpc_call(&dir, SocketPlane::Client, CMD_SCHEDULE_CREATE, &req)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?
                );
            } else {
                println!("Created schedule {} ({})", rec.automation_id, rec.cron_expr);
            }
            Ok(())
        }
        ScheduleAction::List { state_dir, json } => {
            let dir = resolve_state_dir(state_dir);
            let rows: Vec<ScheduleRecord> =
                client::rpc_call_empty(&dir, SocketPlane::Client, CMD_SCHEDULE_LIST)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else if rows.is_empty() {
                println!("No scheduled tasks.");
            } else {
                for r in rows {
                    println!(
                        "{}  enabled={}  expr={}  prompt={}",
                        r.automation_id, r.enabled, r.cron_expr, r.prompt_text
                    );
                }
            }
            Ok(())
        }
        ScheduleAction::Delete { id, state_dir } => {
            let dir = resolve_state_dir(state_dir);
            let req = ScheduleIdReq { automation_id: id };
            let val: serde_json::Value =
                client::rpc_call(&dir, SocketPlane::Client, CMD_SCHEDULE_DELETE, &req)?;
            println!("{val}");
            Ok(())
        }
        ScheduleAction::Toggle {
            id,
            enabled,
            state_dir,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = ScheduleToggleReq {
                automation_id: id,
                enabled,
            };
            let rec: ScheduleRecord =
                client::rpc_call(&dir, SocketPlane::Client, CMD_SCHEDULE_TOGGLE, &req)?;
            println!("Schedule {} enabled={}", rec.automation_id, rec.enabled);
            Ok(())
        }
        ScheduleAction::RunNow {
            id,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = ScheduleIdReq { automation_id: id };
            let rec: ScheduleRecord =
                client::rpc_call(&dir, SocketPlane::Client, CMD_SCHEDULE_RUN_NOW, &req)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?
                );
            } else {
                println!("Triggered schedule {}", rec.automation_id);
            }
            Ok(())
        }
    }
}

/// Handles `srx browser <action>`.
pub fn cmd_browser(action: BrowserAction) -> Result<(), String> {
    match action {
        BrowserAction::Open {
            profile,
            preview_proxy_only,
            state_dir,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = BrowserOpenReq {
                profile,
                user_agent_override: None,
                preview_proxy_only,
                allow_downloads: false,
            };
            let val: serde_json::Value =
                client::rpc_call(&dir, SocketPlane::Client, CMD_BROWSER_OPEN, &req)?;
            println!("{val}");
            Ok(())
        }
        BrowserAction::Navigate {
            url,
            profile,
            state_dir,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = BrowserNavigateReq {
                profile,
                url,
                elements: Vec::new(),
            };
            let val: serde_json::Value =
                client::rpc_call(&dir, SocketPlane::Client, CMD_BROWSER_NAVIGATE, &req)?;
            println!("{val}");
            Ok(())
        }
        BrowserAction::Snapshot {
            profile,
            max_tokens,
            state_dir,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = BrowserSnapshotReq {
                profile,
                max_tokens,
            };
            let snap: BrowserSnapshotPayload =
                client::rpc_call(&dir, SocketPlane::Client, CMD_BROWSER_SNAPSHOT, &req)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        BrowserAction::Act {
            handle,
            frame_epoch,
            action_json,
            profile,
            state_dir,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = BrowserActReq {
                profile,
                target: BrowserElementRefDto {
                    handle,
                    frame_epoch,
                    role: String::new(),
                    accessible_name: String::new(),
                },
                action_json,
            };
            let val: serde_json::Value =
                client::rpc_call(&dir, SocketPlane::Client, CMD_BROWSER_ACT, &req)?;
            println!("{val}");
            Ok(())
        }
        BrowserAction::AddToChat {
            handle,
            frame_epoch,
            profile,
            state_dir,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = BrowserAddToChatReq {
                profile,
                handle,
                frame_epoch,
            };
            let sel: BrowserSelectionPayload =
                client::rpc_call(&dir, SocketPlane::Client, CMD_BROWSER_ADD_TO_CHAT, &req)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&sel).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        BrowserAction::Logs { profile, state_dir } => {
            let dir = resolve_state_dir(state_dir);
            let req = BrowserLogsReq { profile };
            let logs: BrowserLogsPayload =
                client::rpc_call(&dir, SocketPlane::Client, CMD_BROWSER_LOGS, &req)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&logs).map_err(|e| e.to_string())?
            );
            Ok(())
        }
    }
}

/// Handles `srx plugin <action>`.
pub fn cmd_plugin(action: PluginAction) -> Result<(), String> {
    let (state_dir, json, query) = match action {
        PluginAction::List { state_dir, json } => (state_dir, json, None),
        PluginAction::Search {
            query,
            state_dir,
            json,
        } => (state_dir, json, Some(query.to_ascii_lowercase())),
    };
    let dir = resolve_state_dir(state_dir);
    let resp: CustomizationListResp =
        client::rpc_call_empty(&dir, SocketPlane::Client, CMD_CUSTOMIZATION_LIST)
            .unwrap_or_default();
    let matches_q = |name: &str, path: &str| -> bool {
        match &query {
            None => true,
            Some(q) => {
                name.to_ascii_lowercase().contains(q) || path.to_ascii_lowercase().contains(q)
            }
        }
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        for (label, list) in [
            ("rules", &resp.rules),
            ("skills", &resp.skills),
            ("plugins", &resp.plugins),
            ("hooks", &resp.hooks),
            ("mcp", &resp.mcp_servers),
        ] {
            for item in list {
                if matches_q(&item.name, &item.path) {
                    println!("[{label}] {} ({}) — {}", item.name, item.scope, item.path);
                }
            }
        }
    }
    Ok(())
}

/// Handles `srx fork`.
pub fn cmd_fork(
    session_id: String,
    turn: Option<u32>,
    worktree: Option<String>,
    state_dir: Option<PathBuf>,
    json: bool,
) -> Result<(), String> {
    let dir = resolve_state_dir(state_dir);
    let req = SessionForkReq {
        session_id,
        turn_index: turn,
        isolated_worktree: worktree.is_some(),
        worktree_slug: worktree,
    };
    let resp: SessionForkResp =
        client::rpc_call(&dir, SocketPlane::Client, CMD_SESSION_FORK, &req)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Forked {} -> {} ({})",
            resp.parent_session_id, resp.new_session_id, resp.workspace_path
        );
    }
    Ok(())
}

/// Subcommands for `srx agents`.
#[derive(Debug, Subcommand)]
pub enum AgentsAction {
    /// List active subagents tracked by srxd.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Spawn a new bounded subagent.
    Spawn {
        #[arg(long, default_value = "research")]
        type_name: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        workspace_mode: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Send a message to an active subagent inbox.
    Message {
        conversation_id: String,
        message: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Kill one subagent or all active subagents.
    Kill {
        conversation_id: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

/// Subcommands for `srx learn`.
#[derive(Debug, Subcommand)]
pub enum LearnAction {
    /// Draft a secret-scrubbed rule or skill with a pinned SHA-256 digest.
    Draft {
        /// Artifact kind: rule or skill.
        #[arg(long)]
        kind: String,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        body: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Apply a reviewed rule or skill after confirming its SHA-256 digest.
    Apply {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        markdown: String,
        #[arg(long)]
        sha256: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Handles `srx agents <action>`.
pub fn cmd_agents(action: AgentsAction) -> Result<(), String> {
    match action {
        AgentsAction::List { state_dir, json } => {
            let dir = resolve_state_dir(state_dir);
            let rows: Vec<SubagentDto> =
                client::rpc_call_empty(&dir, SocketPlane::Client, CMD_SUBAGENT_LIST)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else if rows.is_empty() {
                println!("No active subagents.");
            } else {
                for sa in rows {
                    println!(
                        "{}  [{}] {} ({}, inbox={})",
                        sa.conversation_id, sa.type_name, sa.role, sa.state, sa.inbox_len
                    );
                }
            }
            Ok(())
        }
        AgentsAction::Spawn {
            type_name,
            role,
            prompt,
            workspace_mode,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = SubagentSpawnReq {
                type_name,
                role,
                prompt,
                workspace_mode,
            };
            let sa: SubagentDto =
                client::rpc_call(&dir, SocketPlane::Client, CMD_SUBAGENT_SPAWN, &req)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&sa).map_err(|e| e.to_string())?
                );
            } else {
                println!("Spawned {} ({})", sa.conversation_id, sa.role);
            }
            Ok(())
        }
        AgentsAction::Message {
            conversation_id,
            message,
            state_dir,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = SubagentMessageReq {
                conversation_id,
                message,
            };
            let resp: SubagentMessageResp =
                client::rpc_call(&dir, SocketPlane::Client, CMD_SUBAGENT_MESSAGE, &req)?;
            println!(
                "Sent message to {} (inbox={})",
                resp.conversation_id, resp.inbox_len
            );
            Ok(())
        }
        AgentsAction::Kill {
            conversation_id,
            all,
            state_dir,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = SubagentKillReq {
                conversation_id,
                kill_all: all,
            };
            let resp: SubagentKillResp =
                client::rpc_call(&dir, SocketPlane::Client, CMD_SUBAGENT_KILL, &req)?;
            println!("Killed {} subagent(s).", resp.killed_count);
            Ok(())
        }
    }
}

/// Handles `srx learn <action>`.
pub fn cmd_learn(action: LearnAction) -> Result<(), String> {
    match action {
        LearnAction::Draft {
            kind,
            slug,
            title,
            body,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = LearnDraftReq {
                kind,
                slug,
                title,
                body,
            };
            let resp: LearnDraftResp =
                client::rpc_call(&dir, SocketPlane::Client, CMD_LEARN_DRAFT, &req)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Draft target={} sha256={} redactions={}\n{}",
                    resp.target_rel_path,
                    resp.content_sha256_hex,
                    resp.redaction_count,
                    resp.markdown
                );
            }
            Ok(())
        }
        LearnAction::Apply {
            kind,
            slug,
            markdown,
            sha256,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir);
            let req = LearnApplyReq {
                kind,
                slug,
                markdown,
                confirmed_sha256_hex: sha256,
            };
            let resp: LearnApplyResp =
                client::rpc_call(&dir, SocketPlane::Client, CMD_LEARN_APPLY, &req)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Applied {} ({} B, sha256={})",
                    resp.target_rel_path, resp.bytes_written, resp.content_sha256_hex
                );
            }
            Ok(())
        }
    }
}

/// Arguments for `srx settings set`.
#[derive(Debug, clap::Args)]
pub struct SettingsSetArgs {
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long)]
    preset: Option<String>,
    #[arg(long)]
    sandbox: Option<bool>,
    #[arg(long)]
    file_access: Option<String>,
    #[arg(long)]
    internet_access: Option<String>,
    #[arg(long)]
    model: Option<String>,
    #[arg(long)]
    thinking: Option<String>,
    #[arg(long)]
    notifications: Option<bool>,
    #[arg(long)]
    keep_awake: Option<bool>,
    #[arg(long = "command-allow")]
    command_allow: Vec<String>,
    #[arg(long = "command-deny")]
    command_deny: Vec<String>,
    #[arg(long = "browser-allow")]
    browser_allow: Vec<String>,
    #[arg(long)]
    thread_provider: Option<String>,
    #[arg(long)]
    thread_env: Option<String>,
    #[arg(long)]
    prompt_delivery: Option<String>,
    #[arg(long)]
    auto_checkpoint: Option<bool>,
    #[arg(long)]
    pr_base: Option<String>,
    #[arg(long)]
    control_plane_port: Option<u16>,
    #[arg(long)]
    control_plane_port_offset: Option<u16>,
    #[arg(long)]
    t3_untrusted_hooks_blocked: Option<bool>,
    #[arg(long)]
    require_device_approval: Option<bool>,
    #[arg(long)]
    byo_quota_telemetry: Option<bool>,
    #[arg(long)]
    agent_mode: Option<String>,
    #[arg(long)]
    compaction_buffer: Option<u8>,
    #[arg(long)]
    theme: Option<String>,
    #[arg(long)]
    diff_mode: Option<String>,
    #[arg(long)]
    show_thinking: Option<bool>,
    #[arg(long)]
    keymap_mode: Option<String>,
    #[arg(long)]
    two_phase_revert: Option<bool>,
    #[arg(long)]
    voice_safety_gate: Option<bool>,
    #[arg(long)]
    project_scoped: bool,
    #[arg(long)]
    json: bool,
}

/// Subcommands for `srx settings`.
#[derive(Debug, Subcommand)]
pub enum SettingsAction {
    /// Show persisted Antigravity ADE settings from srxd.
    Show {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Update persisted Antigravity ADE settings in srxd.
    Set(Box<SettingsSetArgs>),
    /// Show the 14-category OpenCode settings and 16 slash-command parity catalog.
    Catalog {
        #[arg(long)]
        json: bool,
    },
}

/// Handles `srx settings <action>`.
pub fn cmd_settings(action: SettingsAction) -> Result<(), String> {
    match action {
        SettingsAction::Show { state_dir, json } => {
            let dir = resolve_state_dir(state_dir);
            let s: AntigravitySettingsDto =
                client::rpc_call_empty(&dir, SocketPlane::Client, CMD_SETTINGS_GET)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "model={} thinking={} preset={} sandbox={} files={} internet={} browser_allow={} provider={} env={} delivery={} port={} hooks_blocked={} device_approval={} agent_mode={} compaction_buffer={} theme={} diff_mode={} show_thinking={} keymap={} two_phase_revert={} voice_gate={}",
                    s.active_model,
                    s.thinking_level,
                    s.preset,
                    s.sandbox_enabled,
                    s.non_workspace_file_access,
                    s.internet_access,
                    s.browser_allowlist.len(),
                    s.default_thread_provider,
                    s.default_thread_env_mode,
                    s.default_prompt_delivery,
                    s.control_plane_port
                        .saturating_add(s.control_plane_port_offset),
                    s.t3_untrusted_hooks_blocked,
                    s.require_approval_for_new_devices,
                    s.default_agent_mode,
                    s.compaction_buffer_pct,
                    s.theme_slug,
                    s.diff_mode,
                    s.show_thinking,
                    s.keymap_mode,
                    s.two_phase_revert,
                    s.voice_safety_gate
                );
            }
            Ok(())
        }
        SettingsAction::Set(args) => {
            let SettingsSetArgs {
                state_dir,
                preset,
                sandbox,
                file_access,
                internet_access,
                model,
                thinking,
                notifications,
                keep_awake,
                command_allow,
                command_deny,
                browser_allow,
                thread_provider,
                thread_env,
                prompt_delivery,
                auto_checkpoint,
                pr_base,
                control_plane_port,
                control_plane_port_offset,
                t3_untrusted_hooks_blocked,
                require_device_approval,
                byo_quota_telemetry,
                agent_mode,
                compaction_buffer,
                theme,
                diff_mode,
                show_thinking,
                keymap_mode,
                two_phase_revert,
                voice_safety_gate,
                project_scoped,
                json,
            } = *args;
            let dir = resolve_state_dir(state_dir);
            let req = AntigravitySettingsUpdateReq {
                active_model: model,
                thinking_level: thinking,
                preset,
                sandbox_enabled: sandbox,
                non_workspace_file_access: file_access,
                internet_access,
                notifications_enabled: notifications,
                keep_awake,
                command_allowlist: (!command_allow.is_empty()).then_some(command_allow),
                command_denylist: (!command_deny.is_empty()).then_some(command_deny),
                browser_allowlist: (!browser_allow.is_empty()).then_some(browser_allow),
                default_thread_provider: thread_provider,
                default_thread_env_mode: thread_env,
                default_prompt_delivery: prompt_delivery,
                auto_checkpoint_per_turn: auto_checkpoint,
                default_pr_base_branch: pr_base,
                control_plane_port,
                control_plane_port_offset,
                t3_untrusted_hooks_blocked,
                require_approval_for_new_devices: require_device_approval,
                show_byo_quota_telemetry: byo_quota_telemetry,
                default_agent_mode: agent_mode,
                compaction_buffer_pct: compaction_buffer,
                theme_slug: theme,
                diff_mode,
                show_thinking,
                keymap_mode,
                two_phase_revert,
                voice_safety_gate,
                project_scoped,
                trusted_workspace: !project_scoped,
            };
            let s: AntigravitySettingsDto =
                client::rpc_call(&dir, SocketPlane::Client, CMD_SETTINGS_UPDATE, &req)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Updated settings: model={} thinking={} preset={} sandbox={} files={} internet={} provider={} env={} delivery={} port={} hooks_blocked={} device_approval={}",
                    s.active_model,
                    s.thinking_level,
                    s.preset,
                    s.sandbox_enabled,
                    s.non_workspace_file_access,
                    s.internet_access,
                    s.default_thread_provider,
                    s.default_thread_env_mode,
                    s.default_prompt_delivery,
                    s.control_plane_port
                        .saturating_add(s.control_plane_port_offset),
                    s.t3_untrusted_hooks_blocked,
                    s.require_approval_for_new_devices
                );
            }
            Ok(())
        }
        SettingsAction::Catalog { json } => crate::opencode_cli::run_settings_catalog(json),
    }
}

/// Built-in Antigravity workflow descriptor exposed by `srx workflows list`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkflowSpec {
    pub slug: &'static str,
    pub mode: &'static str,
    pub summary: &'static str,
}

/// Complete catalog of 12 built-in Antigravity workflows across CLI, TUI, Desktop, Web, and Mobile.
pub const BUILTIN_WORKFLOWS: &[WorkflowSpec] = &[
    WorkflowSpec {
        slug: "plan",
        mode: "Plan",
        summary: "Draft a step-by-step plan before execution.",
    },
    WorkflowSpec {
        slug: "fast",
        mode: "Fast",
        summary: "Execute simple tasks directly with low overhead.",
    },
    WorkflowSpec {
        slug: "btw",
        mode: "BtwReadOnly",
        summary: "Ask a read-only side question without mutating context.",
    },
    WorkflowSpec {
        slug: "goal",
        mode: "Goal",
        summary: "Run a verified autonomous goal loop until complete.",
    },
    WorkflowSpec {
        slug: "compact",
        mode: "Compact",
        summary: "Compact conversation history to free context window.",
    },
    WorkflowSpec {
        slug: "schedule",
        mode: "Schedule",
        summary: "Create or manage cron and one-shot background tasks.",
    },
    WorkflowSpec {
        slug: "browser",
        mode: "Browser",
        summary: "Automate an isolated browser worker with @eN refs.",
    },
    WorkflowSpec {
        slug: "grill-me",
        mode: "GrillMe",
        summary: "Resolve design decisions through an interactive interview.",
    },
    WorkflowSpec {
        slug: "teamwork",
        mode: "Teamwork",
        summary: "Coordinate parallel subagents across isolated worktrees.",
    },
    WorkflowSpec {
        slug: "learn",
        mode: "Learn",
        summary: "Draft digest-confirmed rules and skills under .agents/.",
    },
    WorkflowSpec {
        slug: "boost",
        mode: "Boost",
        summary: "Run deep reasoning with multi-angle verification.",
    },
    WorkflowSpec {
        slug: "ask",
        mode: "Ask",
        summary: "Answer questions in read-only advisory mode.",
    },
];

/// Maximum bytes read from imported Antigravity config files (`1 MiB`).
const MAX_IMPORT_CONFIG_BYTES: u64 = 1024 * 1024;

/// Arguments for `srx import-antigravity` (fail-closed, dry-run by default).
#[derive(Debug, clap::Args)]
pub struct ImportAntigravityArgs {
    /// Workspace root containing optional `.agents/`, `GEMINI.md`, and `mcp_config.json`.
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Explicit path to Antigravity CLI `settings.json` (defaults to `~/.gemini/antigravity-cli/settings.json`).
    #[arg(long)]
    pub settings: Option<PathBuf>,
    /// Treat workspace as trusted (when false, untrusted tighten-only clamping applies).
    #[arg(long)]
    pub trust: bool,
    /// Apply mapped settings to `srxd` via `CMD_SETTINGS_UPDATE` (default is dry-run preview).
    #[arg(long)]
    pub apply: bool,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

/// Summary produced by importing an Antigravity workspace and CLI settings file.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ImportAntigravitySummary {
    pub workspace: String,
    pub settings_source: Option<String>,
    pub discovered_roots: Vec<String>,
    pub has_gemini_md: bool,
    pub has_mcp_config: bool,
    pub trusted_workspace: bool,
    pub applied: bool,
    pub mapped_request: AntigravitySettingsUpdateReq,
}

fn is_valid_imported_domain(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 253
        && !raw
            .chars()
            .any(|c| c.is_whitespace() || crate::audit::is_unsafe_path_char(c))
        && !raw.contains([':', '/', '\\', '?', '#', '@', '%'])
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
}

fn is_real_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn read_regular_bounded(path: &Path) -> Result<Option<String>, String> {
    use std::io::Read as _;

    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .chars()
            .any(crate::audit::is_unsafe_path_char)
    {
        return Err("Refusing empty or unsafe path".to_owned());
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot inspect {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing symlink: {}", path.display()));
    }
    if !meta.is_file() {
        return Ok(None);
    }
    if meta.len() > MAX_IMPORT_CONFIG_BYTES {
        return Err(format!(
            "File {} exceeds {MAX_IMPORT_CONFIG_BYTES} bytes limit",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot open {}: {e}", path.display())),
    };
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("Cannot inspect opened {}: {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!("Refusing non-regular file: {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "File {} changed between stat and open",
                path.display()
            ));
        }
    }
    if opened_meta.len() > MAX_IMPORT_CONFIG_BYTES {
        return Err(format!(
            "File {} exceeds {MAX_IMPORT_CONFIG_BYTES} bytes limit",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_IMPORT_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_IMPORT_CONFIG_BYTES {
        return Err(format!(
            "File {} grew past {MAX_IMPORT_CONFIG_BYTES} bytes limit",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|e| format!("File {} is not valid UTF-8: {e}", path.display()))?;
    Ok(Some(text))
}

fn map_antigravity_settings_json(
    raw: &str,
    trusted: bool,
) -> Result<AntigravitySettingsUpdateReq, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid Antigravity settings JSON: {e}"))?;
    let mut req = AntigravitySettingsUpdateReq {
        project_scoped: !trusted,
        trusted_workspace: trusted,
        ..AntigravitySettingsUpdateReq::default()
    };
    if let Some(m) = val
        .get("model")
        .or_else(|| val.get("activeModel"))
        .or_else(|| val.get("active_model"))
        .and_then(serde_json::Value::as_str)
    {
        let trimmed = m.trim();
        if trimmed.len() > 128 || trimmed.chars().any(crate::audit::is_unsafe_path_char) {
            return Err("Invalid active_model in Antigravity settings JSON".to_owned());
        }
        if !trimmed.is_empty() {
            req.active_model = Some(trimmed.to_owned());
        }
    }
    if let Some(t) = val
        .get("thinkingLevel")
        .or_else(|| val.get("thinking_level"))
        .and_then(serde_json::Value::as_str)
    {
        let trimmed = t.trim().to_ascii_lowercase();
        if trimmed.len() > 32 || trimmed.chars().any(crate::audit::is_unsafe_path_char) {
            return Err("Invalid thinking_level in Antigravity settings JSON".to_owned());
        }
        if !trimmed.is_empty() {
            req.thinking_level = Some(trimmed);
        }
    }
    if let Some(p) = val
        .get("toolExecutionPolicy")
        .or_else(|| val.get("executionPolicy"))
        .or_else(|| val.get("preset"))
        .and_then(serde_json::Value::as_str)
    {
        let norm = match p.trim().to_ascii_lowercase().as_str() {
            "always-proceed" | "always_proceed" | "auto" => "auto",
            "strict" => "strict",
            "proceed-in-sandbox" | "proceed_in_sandbox" => "sandbox",
            _ => "request_review",
        };
        req.preset = Some(norm.to_owned());
    }
    if let Some(sb) = val
        .get("terminalSandbox")
        .or_else(|| val.get("sandbox"))
        .or_else(|| val.get("sandboxEnabled"))
        .and_then(serde_json::Value::as_bool)
    {
        req.sandbox_enabled = Some(sb);
    }
    if let Some(fa) = val
        .get("nonWorkspaceFileAccess")
        .or_else(|| val.get("fileAccessPolicy"))
        .and_then(serde_json::Value::as_str)
    {
        let norm = fa.trim().to_ascii_lowercase();
        if matches!(norm.as_str(), "allow" | "ask" | "deny") {
            req.non_workspace_file_access = Some(norm);
        }
    }
    if let Some(ia) = val
        .get("internetAccessPolicy")
        .or_else(|| val.get("internetAccess"))
        .and_then(serde_json::Value::as_str)
    {
        let norm = ia.trim().to_ascii_lowercase();
        if matches!(norm.as_str(), "allow" | "ask" | "deny") {
            req.internet_access = Some(norm);
        }
    }
    if let Some(arr) = val
        .get("browserAllowlist")
        .or_else(|| val.get("browser_allowlist"))
        .and_then(serde_json::Value::as_array)
    {
        let domains: Vec<String> = arr
            .iter()
            .take(64)
            .filter_map(serde_json::Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| is_valid_imported_domain(s))
            .collect();
        if !domains.is_empty() {
            req.browser_allowlist = Some(domains);
        }
    }
    Ok(req)
}

/// Inspects an Antigravity CLI settings file and workspace customizations (dry-run by default).
pub fn cmd_import_antigravity(args: ImportAntigravityArgs) -> Result<(), String> {
    let settings_path = args.settings.or_else(|| {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".gemini/antigravity-cli/settings.json"))
    });
    let mut settings_source = None;
    let mapped_request = if let Some(ref sp) = settings_path {
        if let Some(raw) = read_regular_bounded(sp)? {
            settings_source = Some(sp.to_string_lossy().into_owned());
            map_antigravity_settings_json(&raw, args.trust)?
        } else {
            AntigravitySettingsUpdateReq {
                project_scoped: !args.trust,
                trusted_workspace: args.trust,
                ..AntigravitySettingsUpdateReq::default()
            }
        }
    } else {
        AntigravitySettingsUpdateReq {
            project_scoped: !args.trust,
            trusted_workspace: args.trust,
            ..AntigravitySettingsUpdateReq::default()
        }
    };

    let mut discovered_roots = Vec::new();
    let mut has_mcp_config = false;
    if is_real_dir(&args.workspace) {
        for candidate in [".agents", ".agent", "_agents", "_agent"] {
            let p = args.workspace.join(candidate);
            if is_real_dir(&p) {
                discovered_roots.push(candidate.to_owned());
                if is_real_file(&p.join("mcp_config.json")) {
                    has_mcp_config = true;
                }
            }
        }
    }
    let has_gemini_md =
        is_real_dir(&args.workspace) && is_real_file(&args.workspace.join("GEMINI.md"));
    if is_real_dir(&args.workspace) && is_real_file(&args.workspace.join("mcp_config.json")) {
        has_mcp_config = true;
    }

    let mut applied = false;
    if args.apply {
        let dir = resolve_state_dir(args.state_dir);
        let _: AntigravitySettingsDto = client::rpc_call(
            &dir,
            SocketPlane::Client,
            CMD_SETTINGS_UPDATE,
            &mapped_request,
        )?;
        applied = true;
    }

    let summary = ImportAntigravitySummary {
        workspace: args.workspace.to_string_lossy().into_owned(),
        settings_source,
        discovered_roots,
        has_gemini_md,
        has_mcp_config,
        trusted_workspace: args.trust,
        applied,
        mapped_request,
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Antigravity import ({}): roots={:?} gemini_md={} mcp_config={} trusted={}",
            if applied { "applied" } else { "dry-run" },
            summary.discovered_roots,
            summary.has_gemini_md,
            summary.has_mcp_config,
            summary.trusted_workspace
        );
    }
    Ok(())
}

/// Subcommands for `srx workflows`.
#[derive(Debug, Subcommand)]
pub enum WorkflowsAction {
    /// List all 12 built-in Antigravity workflows.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Run a built-in Antigravity workflow slug with optional prompt text.
    Run {
        slug: String,
        #[arg(default_value = "")]
        prompt: String,
        #[arg(long)]
        json: bool,
    },
}

/// Handles `srx workflows <action>`.
pub fn cmd_workflows(action: WorkflowsAction) -> Result<(), String> {
    match action {
        WorkflowsAction::List { json } => {
            if json {
                let items: Vec<_> = BUILTIN_WORKFLOWS
                    .iter()
                    .map(|w| {
                        serde_json::json!({
                            "slug": w.slug,
                            "mode": w.mode,
                            "summary": w.summary,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                );
            } else {
                for w in BUILTIN_WORKFLOWS {
                    println!("{:<10} [{}] {}", w.slug, w.mode, w.summary);
                }
            }
            Ok(())
        }
        WorkflowsAction::Run { slug, prompt, json } => {
            let norm = slug.trim().trim_start_matches('/').to_ascii_lowercase();
            let Some(spec) = BUILTIN_WORKFLOWS.iter().find(|w| w.slug == norm) else {
                return Err(format!(
                    "Unknown workflow '{slug}'. Run `srx workflows list` for valid slugs."
                ));
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "workflow": spec.slug,
                        "mode": spec.mode,
                        "prompt": prompt,
                        "status": "accepted"
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Accepted workflow /{} (mode={}, chars={}).",
                    spec.slug,
                    spec.mode,
                    prompt.len()
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_antigravity_settings_and_enforces_untrusted_project_scope() -> Result<(), String> {
        let raw = r#"{
            "model": "gemini-4-neon",
            "thinkingLevel": "XHIGH",
            "toolExecutionPolicy": "always-proceed",
            "terminalSandbox": false,
            "nonWorkspaceFileAccess": "allow",
            "internetAccessPolicy": "ask",
            "browserAllowlist": ["Example.COM", "docs.rs"]
        }"#;
        let untrusted = map_antigravity_settings_json(raw, false)?;
        assert!(untrusted.project_scoped);
        assert!(!untrusted.trusted_workspace);
        assert_eq!(untrusted.active_model.as_deref(), Some("gemini-4-neon"));
        assert_eq!(untrusted.thinking_level.as_deref(), Some("xhigh"));
        assert_eq!(untrusted.preset.as_deref(), Some("auto"));
        assert_eq!(untrusted.sandbox_enabled, Some(false));
        assert_eq!(
            untrusted.browser_allowlist,
            Some(vec!["example.com".to_owned(), "docs.rs".to_owned()])
        );

        let trusted = map_antigravity_settings_json(raw, true)?;
        assert!(!trusted.project_scoped);
        assert!(trusted.trusted_workspace);

        let bad_model = r#"{"model":"gemini\u001b[31m"}"#;
        assert!(map_antigravity_settings_json(bad_model, true).is_err());

        let dirty_domains =
            r#"{"browserAllowlist":["https://evil.com","ok.dev","bad/path","a@b.com"]}"#;
        let mapped = map_antigravity_settings_json(dirty_domains, true)?;
        assert_eq!(mapped.browser_allowlist, Some(vec!["ok.dev".to_owned()]));
        assert!(read_regular_bounded(Path::new("cfg\u{200B}.json")).is_err());
        Ok(())
    }

    #[test]
    fn import_rejects_symlink_and_workflows_cover_all_twelve()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(BUILTIN_WORKFLOWS.len(), 12);
        let base = std::env::temp_dir().join(format!("srx-ag-imp-{}", std::process::id()));
        std::fs::create_dir_all(&base)?;
        let real = base.join("settings.json");
        std::fs::write(&real, "{}")?;
        assert_eq!(
            read_regular_bounded(&real).ok().flatten().as_deref(),
            Some("{}")
        );
        let oversized = base.join("oversized.json");
        let big = vec![b'a'; (MAX_IMPORT_CONFIG_BYTES as usize) + 1];
        std::fs::write(&oversized, big)?;
        assert!(read_regular_bounded(&oversized).is_err());
        #[cfg(unix)]
        {
            let link = base.join("link.json");
            std::os::unix::fs::symlink(&real, &link)?;
            assert!(read_regular_bounded(&link).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }
}
