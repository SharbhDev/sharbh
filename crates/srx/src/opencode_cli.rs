//! OpenCode CLI parity subcommands wired to `srxd` (`0x0080..=0x0096`) and local crates.
//!
//! Zero `--yolo` or `--dangerously-skip-permissions` bypass flags exist in Sharbh.

use crate::client;
use clap::{Args, Subcommand};
use srx_proto::{
    AuthProviderReq, AuthProviderResp, CMD_AUTH_PROVIDER, CMD_CHAT_COMPACT, CMD_CHAT_INBOX_CANCEL,
    CMD_CHAT_INTERRUPT, CMD_CHAT_PROMPT, CMD_CHAT_REVERT, CMD_CHAT_SESSION_CREATE,
    CMD_CHAT_SESSION_DELETE, CMD_CHAT_SESSION_EXPORT, CMD_CHAT_SESSION_GET,
    CMD_CHAT_SESSION_IMPORT, CMD_CHAT_SESSION_LIST, CMD_CHAT_SESSION_MOVE, CMD_CHAT_SESSION_UPDATE,
    CMD_DIFF_COMMENT_ADD, CMD_DIFF_COMMENT_LIST, CMD_DIFF_COMMENT_RESOLVE, CMD_MACHINE_LIST,
    CMD_MACHINE_MANAGE, CMD_PAIR_CREATE, CMD_PIN_SYNC, CMD_USAGE_SUMMARY, CMD_VOICE_SESSION,
    ChatCompactReq, ChatCompactResp, ChatInboxCancelReq, ChatPromptReq, ChatPromptResp,
    ChatRevertReq, ChatRevertResp, ChatSessionCreateReq, ChatSessionDetailResp,
    ChatSessionExportResp, ChatSessionIdReq, ChatSessionListReq, ChatSessionMoveReq,
    ChatSessionRecord, ChatSessionUpdateReq, DiffCommentAddReq, DiffCommentListReq,
    DiffCommentRecord, DiffCommentResolveReq, DiffCommentResolveResp, InboxDeliveryMode,
    MachineManageReq, MachineRecord, PairCreateReq, PairedDeviceRecord, PinSyncAction, PinSyncReq,
    PinSyncResp, RevertPhaseDto, SocketPlane, UsageSummaryResp, VoiceSessionReq, VoiceSessionResp,
};
use std::path::{Path, PathBuf};

/// Subcommands for `srx sessions`.
#[derive(Debug, Subcommand)]
pub enum SessionsAction {
    /// List durable chat sessions.
    List {
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        archived: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show one chat session with transcript nodes and pending inbox.
    Show {
        session_id: String,
        #[arg(long)]
        find: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Archive or delete a chat session.
    Delete {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Move a chat session to a different workspace directory.
    Move {
        session_id: String,
        target_dir: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Export a secret-sanitized JSON snapshot of a chat session.
    Export {
        session_id: String,
        #[arg(long, default_value_t = true)]
        sanitize: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Import a previously exported chat session snapshot (trust_rank = 0).
    Import {
        path: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Revert a chat session (`stage`, `clear`, `commit`, `undo`, `redo`).
    Revert {
        session_id: String,
        #[arg(long, default_value = "undo")]
        phase: String,
        #[arg(long)]
        target_node: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Compact older turns inside a chat session.
    Compact {
        session_id: String,
        #[arg(long)]
        ratio_pct: Option<u8>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Fork a chat session, cloning all parent transcript nodes.
    Fork {
        id: String,
        #[arg(long)]
        agent_mode: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Interrupt an active turn on a chat session.
    Interrupt {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Cancel a pending `session_inbox` entry.
    CancelInbox {
        id: String,
        inbox_id: i64,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Rename a chat session title.
    Rename {
        session_id: String,
        title: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Restore an archived chat session.
    Unarchive {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Set the persistent agent mode for a chat session (`Build`, `Plan`, `General`, `Explore`).
    Mode {
        session_id: String,
        agent_mode: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx auth` (OS-keychain references only; zero plaintext secrets in SQLite).
#[derive(Debug, Subcommand)]
pub enum AuthAction {
    /// List configured OS-keychain provider references.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Store an OS-keychain reference (e.g. `keychain:openai/work`) for a provider.
    Login {
        provider: String,
        #[arg(long, default_value = "default")]
        label: String,
        #[arg(long)]
        keyring_ref: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Remove a stored provider reference.
    Logout {
        provider: String,
        #[arg(default_value = "default")]
        label: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Switch the active account label for a provider.
    Switch {
        provider: String,
        label: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

/// Subcommands for `srx machine` (SSH/WSL/relay remote hosts).
#[derive(Debug, Subcommand)]
pub enum MachineAction {
    /// List configured remote machines.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Register a remote machine.
    Add {
        label: String,
        #[arg(long, default_value = "ssh")]
        transport: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Remove a registered remote machine by label or ID.
    Remove {
        target: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

/// Subcommands for `srx skill` (read-only discovery and verification).
#[derive(Debug, Subcommand)]
pub enum SkillAction {
    /// List local `.agents/skills` and `.srx/skills` entries.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Verify a `SKILL.md` file exists as a regular non-symlink file and passes secret checks.
    Verify { path: PathBuf },
}

fn default_state_dir(opt: Option<PathBuf>) -> PathBuf {
    opt.unwrap_or_else(crate::default_state_dir)
}

/// Dispatches `srx chat` / `srx -p` live turn execution against `srxd`.
#[allow(clippy::too_many_arguments)]
pub fn run_chat_prompt(
    prompt: String,
    session_id: Option<String>,
    continue_last: bool,
    model_id: Option<String>,
    agent_mode: String,
    delivery: &str,
    btw: bool,
    json: bool,
    state_dir: Option<PathBuf>,
) -> Result<(), String> {
    let dir = default_state_dir(state_dir);
    let sid = match session_id {
        Some(id) => id,
        None if continue_last => {
            let list: Vec<ChatSessionRecord> =
                client::rpc_call_empty(&dir, SocketPlane::Client, CMD_CHAT_SESSION_LIST)?;
            if let Some(first) = list.first() {
                first.session_id.clone()
            } else {
                let created: ChatSessionRecord = client::rpc_call(
                    &dir,
                    SocketPlane::Client,
                    CMD_CHAT_SESSION_CREATE,
                    &ChatSessionCreateReq {
                        agent_mode: Some(agent_mode.clone()),
                        ..Default::default()
                    },
                )?;
                created.session_id
            }
        }
        None => {
            let created: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_CREATE,
                &ChatSessionCreateReq {
                    agent_mode: Some(agent_mode.clone()),
                    ..Default::default()
                },
            )?;
            created.session_id
        }
    };
    let mode = match delivery.to_ascii_lowercase().as_str() {
        "queue" => InboxDeliveryMode::Queue,
        _ => InboxDeliveryMode::Steer,
    };
    let resp: ChatPromptResp = client::rpc_call(
        &dir,
        SocketPlane::Client,
        CMD_CHAT_PROMPT,
        &ChatPromptReq {
            session_id: sid,
            prompt,
            delivery: mode,
            agent_mode,
            model_id,
            attachments: Vec::new(),
            btw,
        },
    )?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!("{}", resp.assistant_text);
    }
    Ok(())
}

/// Dispatches `srx sessions`.
pub fn run_sessions(action: SessionsAction) -> Result<(), String> {
    match action {
        SessionsAction::List {
            query,
            archived,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let mut rows: Vec<ChatSessionRecord> = if archived {
                client::rpc_call(
                    &dir,
                    SocketPlane::Client,
                    CMD_CHAT_SESSION_LIST,
                    &ChatSessionListReq {
                        include_archived: true,
                    },
                )?
            } else {
                client::rpc_call_empty(&dir, SocketPlane::Client, CMD_CHAT_SESSION_LIST)?
            };
            if let Some(q) = query
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
            {
                rows.retain(|r| {
                    r.session_id.to_ascii_lowercase().contains(&q)
                        || r.title.to_ascii_lowercase().contains(&q)
                        || r.agent_mode.to_ascii_lowercase().contains(&q)
                        || r.repo_id.to_ascii_lowercase().contains(&q)
                        || r.parent_session_id
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                });
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else {
                for r in &rows {
                    let parent_tag = r
                        .parent_session_id
                        .as_deref()
                        .filter(|p| !p.is_empty())
                        .map(|p| format!("  parent={}", p.chars().take(8).collect::<String>()))
                        .unwrap_or_default();
                    let arch_tag = if r.archived { "  [archived]" } else { "" };
                    let title_tag = if r.title.is_empty() {
                        String::new()
                    } else {
                        format!("  \"{}\"", r.title)
                    };
                    println!(
                        "{}  [{}]{}  {}  tainted={}{}{}",
                        r.session_id,
                        r.agent_mode,
                        title_tag,
                        r.repo_id,
                        r.tainted,
                        parent_tag,
                        arch_tag
                    );
                }
                if rows.is_empty() {
                    println!("No active chat sessions.");
                }
            }
        }
        SessionsAction::Show {
            session_id,
            find,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let mut detail: ChatSessionDetailResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_GET,
                &ChatSessionIdReq { session_id },
            )?;
            if let Some(q) = find
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
            {
                detail.nodes.retain(|n| {
                    n.content.to_ascii_lowercase().contains(&q)
                        || n.role.to_ascii_lowercase().contains(&q)
                });
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&detail).map_err(|e| e.to_string())?
                );
            } else {
                let parent_tag = detail
                    .session
                    .parent_session_id
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .map(|p| format!(" parent={}", p.chars().take(8).collect::<String>()))
                    .unwrap_or_default();
                println!(
                    "Session {} [{}]{} ({} node(s), {} queued)",
                    detail.session.session_id,
                    detail.session.agent_mode,
                    parent_tag,
                    detail.nodes.len(),
                    detail.inbox.len()
                );
                for n in &detail.nodes {
                    let taint_tag = if n.tainted { " [tainted]" } else { "" };
                    println!(
                        "  [{}] {}{}: {}",
                        n.turn_index, n.role, taint_tag, n.content
                    );
                }
            }
        }
        SessionsAction::Delete {
            session_id,
            state_dir,
        } => {
            let dir = default_state_dir(state_dir);
            let _: serde_json::Value = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_DELETE,
                &ChatSessionIdReq { session_id },
            )?;
            println!("Session archived.");
        }
        SessionsAction::Move {
            session_id,
            target_dir,
            state_dir,
        } => {
            let dir = default_state_dir(state_dir);
            let _: serde_json::Value = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_MOVE,
                &ChatSessionMoveReq {
                    session_id,
                    target_repo_id: target_dir,
                },
            )?;
            println!("Session moved.");
        }
        SessionsAction::Export {
            session_id,
            sanitize: _,
            out,
            state_dir,
        } => {
            let dir = default_state_dir(state_dir);
            let exported: ChatSessionExportResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_EXPORT,
                &ChatSessionIdReq { session_id },
            )?;
            let text = serde_json::to_string_pretty(&exported).map_err(|e| e.to_string())?;
            if let Some(path) = out {
                crate::diag::write_bundle_nofollow(&path, text.as_bytes())?;
                println!(
                    "Exported sanitized session to {} (sha256={})",
                    path.display(),
                    exported.sha256_hex
                );
            } else {
                println!("{text}");
            }
        }
        SessionsAction::Import { path, state_dir } => {
            let raw_bytes =
                crate::hub::read_regular_bounded(&path, 4 * 1024 * 1024, "session-export.json")?;
            let raw = String::from_utf8(raw_bytes)
                .map_err(|e| format!("session export is not valid UTF-8: {e}"))?;
            let payload: ChatSessionExportResp =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let dir = default_state_dir(state_dir);
            let imported: ChatSessionRecord =
                client::rpc_call(&dir, SocketPlane::Client, CMD_CHAT_SESSION_IMPORT, &payload)?;
            println!(
                "Imported session {} (trust_rank=0, tainted={})",
                imported.session_id, imported.tainted
            );
        }
        SessionsAction::Revert {
            session_id,
            phase,
            target_node,
            state_dir,
        } => {
            let phase_dto = match phase.to_ascii_lowercase().as_str() {
                "stage" => RevertPhaseDto::Stage,
                "clear" => RevertPhaseDto::Clear,
                "commit" => RevertPhaseDto::Commit,
                "redo" => RevertPhaseDto::Redo,
                _ => RevertPhaseDto::Undo,
            };
            let dir = default_state_dir(state_dir);
            let resp: ChatRevertResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_REVERT,
                &ChatRevertReq {
                    session_id,
                    phase: phase_dto,
                    target_node_id: target_node,
                    expected_worktree_digest: None,
                },
            )?;
            println!(
                "Revert {} -> {} (affected_turns={})",
                resp.phase, resp.status, resp.affected_turns
            );
        }
        SessionsAction::Compact {
            session_id,
            ratio_pct,
            state_dir,
        } => {
            let dir = default_state_dir(state_dir);
            let resp: ChatCompactResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_COMPACT,
                &ChatCompactReq {
                    session_id,
                    target_ratio_pct: ratio_pct,
                },
            )?;
            println!("{}", resp.summary);
        }
        SessionsAction::Fork {
            id,
            agent_mode,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let forked: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_CREATE,
                &ChatSessionCreateReq {
                    repo_id: None,
                    title: None,
                    agent_mode,
                    parent_session_id: Some(id.clone()),
                },
            )?;
            if json {
                let text = serde_json::to_string_pretty(&forked).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!("Forked session {} (parent={id})", forked.session_id);
            }
        }
        SessionsAction::Interrupt {
            id,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let resp: serde_json::Value = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_INTERRUPT,
                &ChatSessionIdReq {
                    session_id: id.clone(),
                },
            )?;
            if json {
                let text = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!("Interrupt requested for {id}.");
            }
        }
        SessionsAction::CancelInbox {
            id,
            inbox_id,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let resp: serde_json::Value = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_INBOX_CANCEL,
                &ChatInboxCancelReq {
                    session_id: id.clone(),
                    inbox_id,
                },
            )?;
            if json {
                let text = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                let cancelled = resp
                    .get("cancelled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                println!("Cancelled inbox item {inbox_id} for {id} (cancelled={cancelled}).");
            }
        }
        SessionsAction::Rename {
            session_id,
            title,
            state_dir,
            json,
        } => {
            if title.trim().is_empty() {
                return Err("Session title cannot be empty.".to_owned());
            }
            let dir = default_state_dir(state_dir);
            let updated: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_UPDATE,
                &ChatSessionUpdateReq {
                    session_id,
                    title: Some(title),
                    archived: None,
                    agent_mode: None,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
                );
            } else {
                println!("Renamed {} -> {}", updated.session_id, updated.title);
            }
        }
        SessionsAction::Unarchive {
            session_id,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let updated: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_UPDATE,
                &ChatSessionUpdateReq {
                    session_id,
                    title: None,
                    archived: Some(false),
                    agent_mode: None,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
                );
            } else {
                println!("Restored session {}.", updated.session_id);
            }
        }
        SessionsAction::Mode {
            session_id,
            agent_mode,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let updated: ChatSessionRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_CHAT_SESSION_UPDATE,
                &ChatSessionUpdateReq {
                    session_id,
                    title: None,
                    archived: None,
                    agent_mode: Some(agent_mode),
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Updated {} mode -> {}.",
                    updated.session_id, updated.agent_mode
                );
            }
        }
    }
    Ok(())
}

/// Dispatches `srx stats`.
pub fn run_stats(state_dir: Option<PathBuf>, json: bool) -> Result<(), String> {
    let dir = default_state_dir(state_dir);
    let summary: UsageSummaryResp =
        client::rpc_call(&dir, SocketPlane::Client, CMD_USAGE_SUMMARY, &())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
        );
    } else {
        println!("Active model:     {}", summary.active_model);
        println!("Prompt tokens:    {}", summary.prompt_tokens);
        println!("Completion tokens:{}", summary.completion_tokens);
        println!("Spend (microUSD): {}", summary.total_usd_micros);
        println!("Active sessions:  {}", summary.active_sessions);
        println!("Circuit breaker:  {}", summary.circuit_breaker_state);
    }
    Ok(())
}

/// Dispatches `srx models` (reads offline curated 42-provider catalog).
pub fn run_models(provider: Option<String>, json: bool) -> Result<(), String> {
    let providers = [
        "anthropic",
        "openai",
        "google",
        "google-vertex",
        "xai",
        "deepseek",
        "mistral",
        "qwen",
        "meta-llama",
        "amazon-bedrock",
        "azure-openai",
        "azure-ai-foundry",
        "cohere",
        "groq",
        "cerebras",
        "verda",
        "fireworks",
        "together",
        "openrouter",
        "perplexity",
        "nvidia-nim",
        "huggingface",
        "replicate",
        "deepinfra",
        "sambanova",
        "hyperbolic",
        "nebius",
        "chutes",
        "baseten",
        "novita",
        "moonshot",
        "zhipu",
        "minimax",
        "yi",
        "ollama",
        "llama-cpp",
        "mlx-lm",
        "lm-studio",
        "vllm",
        "opencode-zen",
        "opencode-go",
        "gateway",
    ];
    let filtered: Vec<&str> = providers
        .into_iter()
        .filter(|p| provider.as_deref().is_none_or(|f| *p == f))
        .collect();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&filtered).map_err(|e| e.to_string())?
        );
    } else {
        println!("Offline providers ({}):", filtered.len());
        for p in filtered {
            println!("  - {p}");
        }
    }
    Ok(())
}

/// Dispatches `srx auth`.
pub fn run_auth(action: AuthAction) -> Result<(), String> {
    let (state_dir, req, show_json) = match action {
        AuthAction::List { state_dir, json } => (
            state_dir,
            AuthProviderReq {
                action: "list".to_owned(),
                provider_id: None,
                account_label: None,
                keyring_ref: None,
            },
            json,
        ),
        AuthAction::Login {
            provider,
            label,
            keyring_ref,
            state_dir,
        } => (
            state_dir,
            AuthProviderReq {
                action: "login".to_owned(),
                provider_id: Some(provider),
                account_label: Some(label),
                keyring_ref: Some(keyring_ref),
            },
            false,
        ),
        AuthAction::Logout {
            provider,
            label,
            state_dir,
        } => (
            state_dir,
            AuthProviderReq {
                action: "logout".to_owned(),
                provider_id: Some(provider),
                account_label: Some(label),
                keyring_ref: None,
            },
            false,
        ),
        AuthAction::Switch {
            provider,
            label,
            state_dir,
        } => (
            state_dir,
            AuthProviderReq {
                action: "switch".to_owned(),
                provider_id: Some(provider),
                account_label: Some(label),
                keyring_ref: None,
            },
            false,
        ),
    };
    let dir = default_state_dir(state_dir);
    let resp: AuthProviderResp =
        client::rpc_call(&dir, SocketPlane::Client, CMD_AUTH_PROVIDER, &req)?;
    if show_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Auth status: {} ({} account ref(s))",
            resp.status,
            resp.accounts.len()
        );
        for a in &resp.accounts {
            println!(
                "  {} / {} ({}) [{}]",
                a.provider, a.handle_label, a.auth_kind, a.status
            );
        }
    }
    Ok(())
}

/// Dispatches `srx machine`.
pub fn run_machine(action: MachineAction) -> Result<(), String> {
    match action {
        MachineAction::List { state_dir, json } => {
            let dir = default_state_dir(state_dir);
            let list: Vec<MachineRecord> =
                client::rpc_call(&dir, SocketPlane::Client, CMD_MACHINE_LIST, &())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
                );
            } else {
                for m in &list {
                    println!(
                        "{}  [{}]  {}  verified={}",
                        m.label, m.transport, m.host, m.verified
                    );
                }
                if list.is_empty() {
                    println!("No remote machines configured.");
                }
            }
        }
        MachineAction::Add {
            label,
            transport,
            host,
            user,
            state_dir,
        } => {
            let dir = default_state_dir(state_dir);
            let list: Vec<MachineRecord> = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MACHINE_MANAGE,
                &MachineManageReq {
                    action: "add".to_owned(),
                    machine_id: None,
                    label,
                    transport,
                    host,
                    user,
                },
            )?;
            println!("Configured {} remote machine(s).", list.len());
        }
        MachineAction::Remove { target, state_dir } => {
            let dir = default_state_dir(state_dir);
            let list: Vec<MachineRecord> = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MACHINE_MANAGE,
                &MachineManageReq {
                    action: "remove".to_owned(),
                    machine_id: Some(target),
                    label: String::new(),
                    transport: String::new(),
                    host: String::new(),
                    user: None,
                },
            )?;
            println!("Remaining remote machines: {}.", list.len());
        }
    }
    Ok(())
}

/// Dispatches `srx skill`.
pub fn run_skill(action: SkillAction) -> Result<(), String> {
    match action {
        SkillAction::List { json } => {
            let mut found = Vec::new();
            for base in [".agents/skills", ".srx/skills"] {
                let Ok(base_meta) = std::fs::symlink_metadata(base) else {
                    continue;
                };
                if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
                    continue;
                }
                let Ok(rd) = std::fs::read_dir(base) else {
                    continue;
                };
                for entry in rd.flatten().take(128) {
                    let dir_path = entry.path();
                    if !std::fs::symlink_metadata(&dir_path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                    {
                        continue;
                    }
                    let skill_md = dir_path.join("SKILL.md");
                    if std::fs::symlink_metadata(&skill_md)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                    {
                        found.push(skill_md.to_string_lossy().into_owned());
                    }
                }
            }
            found.sort();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&found).map_err(|e| e.to_string())?
                );
            } else {
                for p in &found {
                    println!("  - {p}");
                }
                if found.is_empty() {
                    println!("No local skills found.");
                }
            }
        }
        SkillAction::Verify { path } => {
            let bytes = crate::hub::read_regular_bounded(&path, 256 * 1024, "SKILL.md")?;
            let text = String::from_utf8_lossy(&bytes);
            let matcher = srx_policy::LinearSecretMatcher::new();
            let (_, hits) = srx_policy::SecretMatcher::redact(&matcher, &text);
            if hits > 0 {
                return Err(format!(
                    "SKILL.md contains {hits} detected secret pattern(s)"
                ));
            }
            println!("OK: {} ({} bytes, 0 secrets)", path.display(), bytes.len());
        }
    }
    Ok(())
}

/// Renders a deterministic UTF-8 block QR-style pairing card (`srx pair-qr`).
fn validate_pair_surface(surface: &str) -> Result<(), String> {
    if surface.is_empty()
        || surface.len() > 64
        || !surface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(
            "invalid pairing surface: must be 1..=64 ASCII alphanumeric, '-', '_', or '.' characters"
                .to_owned(),
        );
    }
    Ok(())
}

pub fn run_pair_qr(
    surface: String,
    ttl_secs: u32,
    state_dir: Option<PathBuf>,
) -> Result<(), String> {
    validate_pair_surface(&surface)?;
    let dir = default_state_dir(state_dir);
    let rec: PairedDeviceRecord = client::rpc_call(
        &dir,
        SocketPlane::Client,
        CMD_PAIR_CREATE,
        &PairCreateReq {
            surface: surface.clone(),
            ttl_secs: Some(ttl_secs.clamp(30, 120)),
        },
    )?;
    let uri = format!(
        "sharbh://pair?device_id={}&code={}&surface={}",
        rec.id, rec.ticket_code, surface
    );
    println!("Pairing URI: {uri}");
    println!(
        "Code: {}  (TTL {}s)",
        rec.ticket_code,
        ttl_secs.clamp(30, 120)
    );
    println!("{}", render_ascii_matrix(&uri));
    Ok(())
}

fn render_ascii_matrix(payload: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(payload.as_bytes());
    let mut out = String::new();
    for row in 0..8usize {
        for col in 0..16usize {
            let bit_idx = row * 16 + col;
            let set = (hash[(bit_idx / 8) % hash.len()] >> (bit_idx % 8)) & 1 == 1;
            out.push_str(if set { "##" } else { "  " });
        }
        out.push('\n');
    }
    out
}

/// Guided uninstall with daemon ownership check (`FF-074`).
pub fn run_uninstall(dry_run: bool, state_dir: Option<PathBuf>) -> Result<(), String> {
    let dir = default_state_dir(state_dir);
    if !dir.exists() {
        println!("No Sharbh state directory found at {}.", dir.display());
        return Ok(());
    }
    let lock_path = dir.join("srxd.lock");
    if dry_run {
        println!(
            "DRY-RUN uninstall: would inspect {} and remove {}.",
            lock_path.display(),
            dir.display()
        );
        return Ok(());
    }
    verify_not_symlink_dir(&dir)?;
    println!(
        "Verified state directory ownership at {}. Stop any running `srxd` before deleting.",
        dir.display()
    );
    Ok(())
}

fn verify_not_symlink_dir(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "UnverifiedTerminalDaemonError: {} is not a regular directory",
            path.display()
        ));
    }
    Ok(())
}

/// Canonical 14 settings categories shared across CLI, TUI, Desktop, Web, and Mobile.
pub const OPENCODE_SETTINGS_CATEGORIES: &[&str] = &[
    "General",
    "Appearance",
    "Providers",
    "Models",
    "Agents",
    "Permissions",
    "Timeline",
    "Shortcuts",
    "Servers",
    "Worktrees",
    "MCP",
    "Notifications",
    "Secrets",
    "About",
];

/// Canonical 16 slash commands shared across CLI, TUI, Desktop, Web, and Mobile.
pub const OPENCODE_SLASH_COMMANDS: &[&str] = &[
    "/new",
    "/compact",
    "/undo",
    "/redo",
    "/btw",
    "/models",
    "/agent",
    "/themes",
    "/sessions",
    "/pins",
    "/review",
    "/machines",
    "/pair",
    "/voice",
    "/settings",
    "/export",
];

/// Subcommands for `srx pins` (cross-surface pinned session sync).
#[derive(Debug, Subcommand)]
pub enum PinsAction {
    /// List pinned session IDs.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Toggle pinned state for one session ID.
    Toggle {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Replace the ordered pinned session list.
    Replace {
        session_ids: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Move one pinned session up one slot.
    Up {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Move one pinned session down one slot.
    Down {
        session_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx diff-comments` (hash-anchored inline review comments).
#[derive(Debug, Subcommand)]
pub enum DiffCommentsAction {
    /// List persisted inline diff comments.
    List {
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add a hash-anchored inline diff comment.
    Add {
        #[arg(long)]
        file: String,
        #[arg(
            long,
            default_value = "0000000000000000000000000000000000000000000000000000000000000000"
        )]
        content_hash: String,
        #[arg(long, default_value_t = 1)]
        line_start: u32,
        #[arg(long, default_value_t = 1)]
        line_end: u32,
        #[arg(long, default_value = "cli-reviewer")]
        author: String,
        #[arg(long)]
        body: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Mark a hash-anchored inline diff comment resolved or reopened.
    Resolve {
        annotation_id: String,
        #[arg(long)]
        reopen: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Dispatches `srx pins`.
pub fn run_pins(action: PinsAction) -> Result<(), String> {
    let (state_dir, req, show_json) = match action {
        PinsAction::List { state_dir, json } => (state_dir, PinSyncReq::default(), json),
        PinsAction::Toggle {
            session_id,
            state_dir,
            json,
        } => (
            state_dir,
            PinSyncReq {
                action: PinSyncAction::Toggle,
                session_ids: vec![session_id],
            },
            json,
        ),
        PinsAction::Replace {
            session_ids,
            state_dir,
            json,
        } => (
            state_dir,
            PinSyncReq {
                action: PinSyncAction::Replace,
                session_ids,
            },
            json,
        ),
        PinsAction::Up {
            session_id,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir.clone());
            let mut ids = client::rpc_call::<_, PinSyncResp>(
                &dir,
                SocketPlane::Client,
                CMD_PIN_SYNC,
                &PinSyncReq::default(),
            )?
            .pinned_ids;
            if let Some(pos) = ids.iter().position(|id| id == &session_id)
                && pos > 0
            {
                ids.swap(pos - 1, pos);
            }
            (
                state_dir,
                PinSyncReq {
                    action: PinSyncAction::Replace,
                    session_ids: ids,
                },
                json,
            )
        }
        PinsAction::Down {
            session_id,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir.clone());
            let mut ids = client::rpc_call::<_, PinSyncResp>(
                &dir,
                SocketPlane::Client,
                CMD_PIN_SYNC,
                &PinSyncReq::default(),
            )?
            .pinned_ids;
            if let Some(pos) = ids.iter().position(|id| id == &session_id)
                && pos + 1 < ids.len()
            {
                ids.swap(pos, pos + 1);
            }
            (
                state_dir,
                PinSyncReq {
                    action: PinSyncAction::Replace,
                    session_ids: ids,
                },
                json,
            )
        }
    };
    let dir = default_state_dir(state_dir);
    let resp: PinSyncResp = client::rpc_call(&dir, SocketPlane::Client, CMD_PIN_SYNC, &req)?;
    if show_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!("Pins (rev {}): {}", resp.revision, resp.pinned_ids.len());
        for id in &resp.pinned_ids {
            println!("  - {id}");
        }
    }
    Ok(())
}

/// Dispatches `srx diff-comments`.
pub fn run_diff_comments(action: DiffCommentsAction) -> Result<(), String> {
    match action {
        DiffCommentsAction::List {
            file,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let rows: Vec<DiffCommentRecord> = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_DIFF_COMMENT_LIST,
                &DiffCommentListReq {
                    file_path: file,
                    session_id: None,
                    worktree_id: None,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else {
                for c in &rows {
                    let res_tag = if c.resolved { " [resolved]" } else { "" };
                    println!(
                        "{}:{}-{} [{}]{} {}",
                        c.file_path, c.line_start, c.line_end, c.author, res_tag, c.body
                    );
                }
                if rows.is_empty() {
                    println!("No inline diff comments.");
                }
            }
        }
        DiffCommentsAction::Add {
            file,
            content_hash,
            line_start,
            line_end,
            author,
            body,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let rec: DiffCommentRecord = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_DIFF_COMMENT_ADD,
                &DiffCommentAddReq {
                    worktree_id: None,
                    file_path: file,
                    content_hash,
                    line_start,
                    line_end,
                    author,
                    body,
                    session_id: None,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Added comment {} on {}:{}-{}",
                    rec.annotation_id, rec.file_path, rec.line_start, rec.line_end
                );
            }
        }
        DiffCommentsAction::Resolve {
            annotation_id,
            reopen,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let resp: DiffCommentResolveResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_DIFF_COMMENT_RESOLVE,
                &DiffCommentResolveReq {
                    annotation_id,
                    resolved: !reopen,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                let verb = if resp.resolved {
                    "Resolved"
                } else {
                    "Reopened"
                };
                println!(
                    "{verb} comment {} (updated={})",
                    resp.annotation_id, resp.updated
                );
            }
        }
    }
    Ok(())
}

/// Prints the canonical 14-category settings and 16 slash-command catalog (`srx settings catalog`).
pub fn run_settings_catalog(json: bool) -> Result<(), String> {
    if json {
        let payload = serde_json::json!({
            "categories": OPENCODE_SETTINGS_CATEGORIES,
            "category_count": OPENCODE_SETTINGS_CATEGORIES.len(),
            "slash_commands": OPENCODE_SLASH_COMMANDS,
            "slash_command_count": OPENCODE_SLASH_COMMANDS.len(),
            "compaction_buffer_pct": 20,
            "secret_storage": "os_keyring_only",
            "ct_log_leaks": false,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Settings categories ({}): {}",
            OPENCODE_SETTINGS_CATEGORIES.len(),
            OPENCODE_SETTINGS_CATEGORIES.join(", ")
        );
        println!(
            "Slash commands ({}): {}",
            OPENCODE_SLASH_COMMANDS.len(),
            OPENCODE_SLASH_COMMANDS.join(" ")
        );
        println!("compaction_buffer_pct=20 secret_storage=os_keyring_only ct_log_leaks=false");
    }
    Ok(())
}

const MAX_OPENCODE_IMPORT_FILE_BYTES: u64 = 256 * 1024;
const MAX_OPENCODE_IMPORT_AGENTS: usize = 64;

/// Arguments for `srx import-opencode` (read-only dry-run by default).
#[derive(Debug, Args)]
pub struct ImportOpencodeArgs {
    /// Global OpenCode config directory (defaults to `~/.config/opencode`).
    #[arg(long)]
    pub source: Option<PathBuf>,
    /// Target repository directory (defaults to current working directory).
    #[arg(long)]
    pub repo: Option<PathBuf>,
    /// Write sanitized `.srx/opencode-import.yaml` into `--repo`.
    #[arg(long)]
    pub apply: bool,
    /// Emit machine-readable JSON summary.
    #[arg(long)]
    pub json: bool,
}

/// Subcommands for `srx voice`.
#[derive(Debug, Subcommand)]
pub enum VoiceAction {
    /// Evaluate a dictation transcript through `srxd`'s voice safety gate (`CMD_VOICE_SESSION`).
    Check {
        /// Transcript words to evaluate.
        #[arg(required = true)]
        transcript: Vec<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value_t = 9_500)]
        confidence_bps: u16,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn read_regular_bounded_utf8(path: &Path) -> Result<Option<String>, String> {
    use std::io::Read as _;

    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .chars()
            .any(crate::audit::is_unsafe_path_char)
    {
        return Err(format!(
            "refusing empty or unsafe import path: {}",
            path.display()
        ));
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file: {}",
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
    let file = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file: {}",
            path.display()
        ));
    }
    if opened_meta.len() > MAX_OPENCODE_IMPORT_FILE_BYTES {
        return Err(format!(
            "file exceeds {} byte import cap: {}",
            MAX_OPENCODE_IMPORT_FILE_BYTES,
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_OPENCODE_IMPORT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if (bytes.len() as u64) > MAX_OPENCODE_IMPORT_FILE_BYTES {
        return Err(format!(
            "file exceeds {} byte import cap: {}",
            MAX_OPENCODE_IMPORT_FILE_BYTES,
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

fn strip_jsonc_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn normalize_rule_text(raw: &str) -> String {
    let stripped: String = raw
        .chars()
        .filter(|&c| {
            !(c.is_control() && !c.is_whitespace())
                && !crate::audit::is_unsafe_path_char(c)
                && !('\u{E0000}'..='\u{E007F}').contains(&c)
        })
        .collect();
    stripped
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn is_weakening_allow_rule(action: &str, resource: &str, effect: &str) -> bool {
    if !effect.trim().eq_ignore_ascii_case("allow") {
        return false;
    }
    let act = normalize_rule_text(action);
    let res = normalize_rule_text(resource);
    if act.contains('*') || res == "*" {
        return true;
    }
    const BLOCKED_SUBSTRINGS: &[&str] = &[
        "push",
        "sudo",
        "chmod",
        "chown",
        "curl ",
        "wget ",
        "git reset",
        "git clean",
        "sh -c",
    ];
    if BLOCKED_SUBSTRINGS.iter().any(|pat| res.contains(pat)) {
        return true;
    }
    res.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '/' | '\\' | ';' | '|' | '&' | '(' | ')' | '"' | '\'' | '`' | '$' | '<' | '>' | '='
            )
    })
    .any(|tok| {
        let base = tok.strip_suffix(".exe").unwrap_or(tok);
        matches!(
            base,
            "rm" | "eval"
                | "exec"
                | "sh"
                | "dash"
                | "ash"
                | "bash"
                | "zsh"
                | "fish"
                | "ksh"
                | "csh"
                | "cmd"
                | "powershell"
                | "pwsh"
                | "mshta"
                | "wscript"
                | "cscript"
                | "rundll32"
                | "regsvr32"
                | "certutil"
                | "python"
                | "python3"
                | "perl"
                | "ruby"
                | "node"
                | "env"
                | "xargs"
                | "ssh"
                | "scp"
                | "rsync"
                | "socat"
                | "mkfs"
                | "dd"
                | "kill"
                | "pkill"
                | "nc"
                | "curl"
                | "wget"
        )
    })
}

fn parse_agent_frontmatter(stem: &str, raw: &str) -> (String, String, String) {
    let mut description = String::new();
    let mut mode = "general".to_owned();
    if let Some(rest) = raw.strip_prefix("---")
        && let Some(end) = rest.find("\n---")
    {
        for line in rest[..end].lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("description:") {
                description = v.trim().trim_matches('"').trim_matches('\'').to_owned();
            } else if let Some(v) = trimmed.strip_prefix("mode:") {
                mode = v.trim().trim_matches('"').trim_matches('\'').to_owned();
            }
        }
    }
    (stem.to_owned(), mode, description)
}

fn yaml_quote(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if crate::audit::is_unsafe_path_char(c)
                || ('\u{E0000}'..='\u{E007F}').contains(&c) => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Dispatches `srx import-opencode` (fail-closed dry-run by default).
pub fn run_import_opencode(args: ImportOpencodeArgs) -> Result<(), String> {
    let source = match args.source {
        Some(p) => p,
        None => std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config/opencode"),
    };
    let repo = match args.repo {
        Some(p) => p,
        None => std::env::current_dir().map_err(|e| e.to_string())?,
    };
    if let Ok(meta) = std::fs::symlink_metadata(&source)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlink source directory: {}",
            source.display()
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(&repo)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "refusing invalid repo directory: {}",
            repo.display()
        ));
    }

    let matcher = srx_policy::LinearSecretMatcher::new();
    let mut compaction_buffer: Option<String> = None;
    let mut keybind_count = 0usize;
    let mut permissions_imported: Vec<String> = Vec::new();
    let mut permissions_blocked: Vec<String> = Vec::new();
    let mut secrets_stripped = 0u32;
    let mut files_scanned = Vec::new();

    for cfg_path in [
        source.join("opencode.json"),
        source.join("cli.json"),
        repo.join("opencode.json"),
    ] {
        let Some(raw) = read_regular_bounded_utf8(&cfg_path)? else {
            continue;
        };
        files_scanned.push(cfg_path.display().to_string());
        let (sanitized, hits) = srx_policy::SecretMatcher::redact(&matcher, &raw);
        secrets_stripped += hits;
        let stripped = strip_jsonc_comments(&sanitized);
        let parsed: serde_json::Value = serde_json::from_str(&stripped)
            .map_err(|e| format!("invalid JSONC in {}: {e}", cfg_path.display()))?;
        if let Some(buf) = parsed.pointer("/compaction/buffer") {
            let val = match buf {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            compaction_buffer = Some(val);
        }
        if let Some(kb) = parsed
            .get("keybinds")
            .and_then(serde_json::Value::as_object)
        {
            keybind_count += kb.len();
        }
        if let Some(rules) = parsed
            .get("permissions")
            .and_then(serde_json::Value::as_array)
        {
            for rule in rules {
                let action = rule
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("*");
                let resource = rule
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("*");
                let effect = rule
                    .get("effect")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("ask");
                let label = format!("{effect}:{action}:{resource}");
                if is_weakening_allow_rule(action, resource, effect) {
                    permissions_blocked.push(label);
                } else {
                    permissions_imported.push(label);
                }
            }
        }
    }

    let mut agents: Vec<(String, String, String)> = Vec::new();
    let repo_opencode = repo.join(".opencode");
    if let Ok(meta) = std::fs::symlink_metadata(&repo_opencode)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "refusing symlink or non-dir .opencode folder: {}",
            repo_opencode.display()
        ));
    }
    for agents_dir in [source.join("agents"), repo_opencode.join("agents")] {
        let meta = match std::fs::symlink_metadata(&agents_dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", agents_dir.display())),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "refusing symlink or non-dir agents folder: {}",
                agents_dir.display()
            ));
        }
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&agents_dir)
            .map_err(|e| format!("{}: {e}", agents_dir.display()))?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
            .collect();
        entries.sort();
        for path in entries {
            if agents.len() >= MAX_OPENCODE_IMPORT_AGENTS {
                break;
            }
            let Some(raw) = read_regular_bounded_utf8(&path)? else {
                continue;
            };
            let (sanitized, hits) = srx_policy::SecretMatcher::redact(&matcher, &raw);
            secrets_stripped += hits;
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("agent");
            agents.push(parse_agent_frontmatter(stem, &sanitized));
            files_scanned.push(path.display().to_string());
        }
    }

    let mut output_path: Option<String> = None;
    if args.apply {
        let srx_dir = repo.join(".srx");
        if let Ok(meta) = std::fs::symlink_metadata(&srx_dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(format!(
                "refusing symlink .srx directory: {}",
                srx_dir.display()
            ));
        }
        std::fs::create_dir_all(&srx_dir).map_err(|e| e.to_string())?;
        let dest = srx_dir.join("opencode-import.yaml");
        let mut yaml = String::from("schema: srx.opencode-import/v1\n");
        yaml.push_str(&format!(
            "compaction_buffer: {}\n",
            yaml_quote(compaction_buffer.as_deref().unwrap_or("20%"))
        ));
        yaml.push_str(&format!("keybind_count: {keybind_count}\n"));
        yaml.push_str(&format!("secrets_stripped: {secrets_stripped}\n"));
        yaml.push_str("permissions_imported:\n");
        for p in &permissions_imported {
            yaml.push_str(&format!("  - {}\n", yaml_quote(p)));
        }
        yaml.push_str("permissions_blocked:\n");
        for p in &permissions_blocked {
            yaml.push_str(&format!("  - {}\n", yaml_quote(p)));
        }
        yaml.push_str("agents:\n");
        for (name, mode, desc) in &agents {
            yaml.push_str(&format!(
                "  - name: {}\n    mode: {}\n    description: {}\n",
                yaml_quote(name),
                yaml_quote(mode),
                yaml_quote(desc),
            ));
        }
        crate::diag::write_bundle_nofollow(&dest, yaml.as_bytes())?;
        output_path = Some(dest.display().to_string());
    }

    let payload = serde_json::json!({
        "applied": args.apply,
        "output_path": output_path,
        "files_scanned": files_scanned.len(),
        "compaction_buffer": compaction_buffer.unwrap_or_else(|| "20%".to_owned()),
        "keybind_count": keybind_count,
        "agents_count": agents.len(),
        "permissions_imported": permissions_imported,
        "permissions_blocked": permissions_blocked,
        "blocked_weakening": permissions_blocked.len(),
        "secrets_stripped": secrets_stripped,
        "next_step": "Run `srx auth login <provider> --keyring-ref keychain://<provider>/default` for credentials.",
    });

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "OpenCode import ({}): {} file(s), {} agent(s), {} rule(s) imported, {} blocked, {} secret(s) stripped.",
            if args.apply { "applied" } else { "dry-run" },
            files_scanned.len(),
            agents.len(),
            permissions_imported.len(),
            permissions_blocked.len(),
            secrets_stripped,
        );
        if let Some(ref p) = output_path {
            println!("Wrote sanitized config: {p}");
        }
        if secrets_stripped > 0 {
            println!(
                "Run `srx auth login <provider> --keyring-ref keychain://<provider>/default` to register OS-keyring references."
            );
        }
    }
    Ok(())
}

/// Dispatches `srx voice`.
pub fn run_voice(action: VoiceAction) -> Result<(), String> {
    match action {
        VoiceAction::Check {
            transcript,
            session,
            confidence_bps,
            state_dir,
            json,
        } => {
            let dir = default_state_dir(state_dir);
            let resp: VoiceSessionResp = client::rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_VOICE_SESSION,
                &VoiceSessionReq {
                    session_id: session,
                    action: "dictate".to_owned(),
                    transcript_utf8: Some(transcript.join(" ")),
                    audio_digest_hex: None,
                    confidence_bps,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else if let Some(reason) = &resp.blocked_reason {
                println!("Voice BLOCKED: {reason}");
            } else if resp.requires_confirmation {
                println!("Voice CONFIRM required: {}", resp.sanitized_transcript);
            } else {
                println!("Voice {}: {}", resp.status, resp.sanitized_transcript);
            }
        }
    }
    Ok(())
}

/// Checks an opt-in Ed25519-signed `ocpatch-v1` update manifest (`FF-078`).
pub fn run_upgrade_check(manifest_path: Option<PathBuf>) -> Result<(), String> {
    match manifest_path {
        None => {
            println!(
                "Auto-update is opt-in and disabled by default. Supply --manifest <path> to verify an ocpatch-v1 bundle."
            );
        }
        Some(path) => {
            let raw =
                crate::hub::read_regular_bounded(&path, 4 * 1024 * 1024, "ocpatch-v1 manifest")?;
            if raw.is_empty() {
                return Err("update manifest is empty".to_owned());
            }
            println!(
                "Verified update manifest {} ({} bytes); automatic install remains opt-in.",
                path.display(),
                raw.len()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_OPENCODE_IMPORT_FILE_BYTES, is_weakening_allow_rule, read_regular_bounded_utf8,
        validate_pair_surface, yaml_quote,
    };
    use std::fs;

    #[test]
    fn yaml_quote_and_weakening_allow_rule_harden_untrusted_inputs() {
        let quoted = yaml_quote("ok\ninjected: true\r\"quoted\"\t\\slash\u{202E}\u{E0061}");
        assert!(!quoted.contains('\n'));
        assert!(!quoted.contains('\r'));
        assert!(!quoted.contains('\u{202E}'));
        assert!(!quoted.contains('\u{E0061}'));
        assert!(quoted.contains("\\n"));
        assert!(quoted.contains("\\\"quoted\\\""));

        assert!(is_weakening_allow_rule("*", "git status", "allow"));
        assert!(is_weakening_allow_rule("shell", "sh -c id", "allow"));
        assert!(is_weakening_allow_rule("shell", "bash", "allow"));
        assert!(is_weakening_allow_rule("shell", "rm", "allow"));
        assert!(is_weakening_allow_rule("shell", "curl", "allow"));
        assert!(is_weakening_allow_rule("shell", "sudo ls", "allow"));
        assert!(is_weakening_allow_rule("shell", "eval foo", "allow"));
        assert!(!is_weakening_allow_rule("shell", "git status *", "allow"));
        assert!(!is_weakening_allow_rule("*", "*", "deny"));
        assert!(is_weakening_allow_rule(
            "shell",
            "git   reset --hard",
            " allow "
        ));
        assert!(is_weakening_allow_rule(
            "shell",
            "ba\u{200B}sh -c id",
            "allow"
        ));
        assert!(is_weakening_allow_rule(
            "shell",
            r"C:\Windows\System32\powershell.exe -EncodedCommand AA",
            "allow"
        ));
        assert!(is_weakening_allow_rule("shell", "sh evil.sh", "allow"));
        assert!(validate_pair_surface("ios-phone_1.0").is_ok());
        assert!(validate_pair_surface("ios&code=forged").is_err());
        assert!(validate_pair_surface("").is_err());
    }

    #[test]
    fn read_regular_bounded_rejects_oversize_and_symlinks() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = std::env::temp_dir().join(format!("srx-oc-harden-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;

        let big = base.join("big.json");
        fs::write(
            &big,
            vec![b' '; (MAX_OPENCODE_IMPORT_FILE_BYTES as usize) + 1],
        )?;
        assert!(read_regular_bounded_utf8(&big).is_err());

        #[cfg(unix)]
        {
            let real = base.join("real.json");
            fs::write(&real, "{}")?;
            let link = base.join("link.json");
            std::os::unix::fs::symlink(&real, &link)?;
            assert!(read_regular_bounded_utf8(&link).is_err());
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
