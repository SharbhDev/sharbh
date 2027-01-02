//! T3 Code parity lifecycle CLI (`srx up`, `serve`, `status`, `connect`, `thread`, `import-t3`)
//! (`FF-188`..`FF-194`).

use crate::client::{rpc_call, rpc_call_empty};
use crate::{default_state_dir, print_or_json};
use clap::Subcommand;
use serde::Serialize;
use srx_kernel::{WorkspaceTrustDecision, import_t3_json};
use srx_proto::{
    CMD_PAIR_CREATE, CMD_PAIR_LIST, CMD_PING, CMD_RELAY_STATUS, CMD_SESSION_LIST,
    CMD_THREAD_ARCHIVE, CMD_THREAD_CHECKPOINT_CREATE, CMD_THREAD_CHECKPOINT_LIST,
    CMD_THREAD_CHECKPOINT_REVERT, CMD_THREAD_CREATE, CMD_THREAD_HANDOFF, CMD_THREAD_LIST,
    CMD_THREAD_QUEUE_LIST, CMD_THREAD_QUEUE_PUSH, CMD_THREAD_SETTLE, CMD_THREAD_SWITCH_MODEL,
    CMD_THREAD_UNSETTLE, CMD_USAGE_SUMMARY, CMD_WORKTREE_LIST, LiveSessionInfo, PairCreateReq,
    PairedDeviceRecord, RelayStatusResp, SocketPlane, ThreadArchiveReq, ThreadCheckpointCreateReq,
    ThreadCheckpointListReq, ThreadCheckpointRecord, ThreadCheckpointRevertReq,
    ThreadCheckpointRevertResp, ThreadCreateReq, ThreadEnvMode, ThreadHandoffReq,
    ThreadHandoffResp, ThreadQueueItem, ThreadQueueListReq, ThreadQueueMode, ThreadQueuePushReq,
    ThreadRecord, ThreadSettleReq, ThreadStatus, ThreadSwitchModelReq, ThreadUnsettleReq,
    UsageSummaryResp, WorktreeRecord,
};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

/// Default loopback port for `srx up` and `srx serve` (T3 Code ergonomics).
pub const DEFAULT_SRX_PORT: u16 = 3773;
/// Maximum allowed `SRX_PORT_OFFSET`.
pub const MAX_PORT_OFFSET: u16 = 1_000;

/// CLI arguments for `srx up` (boxed in `Commands` to keep stack frames small).
#[derive(Debug, clap::Args)]
pub struct UpArgs {
    #[arg(long)]
    pub connect: bool,
    #[arg(long)]
    pub lan: bool,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long = "public-host")]
    pub public_hosts: Vec<String>,
    #[arg(long)]
    pub no_browser: bool,
    #[arg(long, short = 'y')]
    pub yes: bool,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

/// CLI arguments for `srx serve` (boxed in `Commands` to keep stack frames small).
#[derive(Debug, clap::Args)]
pub struct ServeArgs {
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long = "public-host")]
    pub public_hosts: Vec<String>,
    #[arg(long)]
    pub no_browser: bool,
    #[arg(long)]
    pub lan: bool,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
}

/// CLI arguments for `srx status` (boxed in `Commands` to keep stack frames small).
#[derive(Debug, clap::Args)]
pub struct StatusArgs {
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

/// CLI arguments for `srx connect` (boxed in `Commands` to keep stack frames small).
#[derive(Debug, clap::Args)]
pub struct ConnectArgs {
    #[arg(long = "for")]
    pub target_label: Option<String>,
    #[arg(long)]
    pub ttl_secs: Option<u32>,
    #[arg(long)]
    pub lan: bool,
    #[arg(long)]
    pub qr: bool,
    #[arg(long)]
    pub relay_hint: Option<String>,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

/// CLI arguments for `srx import-t3` (boxed in `Commands` to keep stack frames small).
#[derive(Debug, clap::Args)]
pub struct ImportT3Args {
    pub path: PathBuf,
    #[arg(long)]
    pub trust: bool,
    #[arg(long)]
    pub write_tasks: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

/// Resolved host/port/instance binding derived from CLI flags and `SRX_*` env vars.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedBind {
    pub host: String,
    pub port: u16,
    pub bind_addr: String,
    pub instance: Option<String>,
    pub allow_remote: bool,
    pub egress: String,
}

fn is_valid_instance_slug(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 32
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim();
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn resolve_host_port_from(
    cli_host: Option<&str>,
    cli_port: Option<u16>,
    env_host: Option<&str>,
    env_port: Option<&str>,
    env_offset: Option<&str>,
    env_instance: Option<&str>,
    allow_lan: bool,
    connect: bool,
) -> Result<ResolvedBind, String> {
    resolve_host_port_with_persisted(
        cli_host,
        cli_port,
        env_host,
        env_port,
        env_offset,
        env_instance,
        None,
        None,
        allow_lan,
        connect,
    )
}

/// Resolves bind settings with precedence: explicit CLI flag > `SRX_*` env var >
/// persisted `srxd` setting > built-in fail-closed default.
#[allow(clippy::too_many_arguments)]
pub fn resolve_host_port_with_persisted(
    cli_host: Option<&str>,
    cli_port: Option<u16>,
    env_host: Option<&str>,
    env_port: Option<&str>,
    env_offset: Option<&str>,
    env_instance: Option<&str>,
    persisted_port: Option<u16>,
    persisted_offset: Option<u16>,
    allow_lan: bool,
    connect: bool,
) -> Result<ResolvedBind, String> {
    let host = cli_host
        .or(env_host)
        .unwrap_or("127.0.0.1")
        .trim()
        .to_owned();
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|c| {
            c.is_whitespace() || is_unsafe_t3_char(c) || matches!(c, '/' | '\\' | '?' | '#' | '@')
        })
    {
        return Err("invalid host value".to_owned());
    }
    let base_port = match (cli_port, env_port) {
        (Some(p), _) => p,
        (None, Some(raw)) => raw
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("invalid SRX_PORT '{raw}'"))?,
        (None, None) => persisted_port
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_SRX_PORT),
    };
    let offset = match env_offset {
        Some(raw) => {
            let v = raw
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("invalid SRX_PORT_OFFSET '{raw}'"))?;
            if v > MAX_PORT_OFFSET {
                return Err(format!(
                    "SRX_PORT_OFFSET {v} exceeds maximum {MAX_PORT_OFFSET}"
                ));
            }
            v
        }
        None => match persisted_offset {
            Some(v) if v > MAX_PORT_OFFSET => {
                return Err(format!(
                    "persisted control_plane_port_offset {v} exceeds maximum {MAX_PORT_OFFSET}"
                ));
            }
            Some(v) => v,
            None => 0,
        },
    };
    let port = base_port
        .checked_add(offset)
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("resolved port overflowed from {base_port}+{offset}"))?;
    let instance = match env_instance {
        Some(raw) => {
            let t = raw.trim();
            if !is_valid_instance_slug(t) {
                return Err(format!(
                    "invalid SRX_INSTANCE '{t}' (expected 1..=32 ASCII [A-Za-z0-9_-])"
                ));
            }
            Some(t.to_owned())
        }
        None => None,
    };
    if !is_loopback_host(&host) && !allow_lan {
        return Err(format!(
            "refusing non-loopback host '{host}' without --lan or --allow-remote"
        ));
    }
    let bind_addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let egress = if connect {
        "InternetRelay"
    } else if allow_lan {
        "LanVpnMesh"
    } else {
        "AirgapLocal"
    };
    Ok(ResolvedBind {
        host,
        port,
        bind_addr,
        instance,
        allow_remote: allow_lan,
        egress: egress.to_owned(),
    })
}

fn resolve_host_port_for_state_dir(
    cli_host: Option<&str>,
    cli_port: Option<u16>,
    allow_lan: bool,
    connect: bool,
    state_dir: Option<&Path>,
) -> Result<
    (
        ResolvedBind,
        PathBuf,
        Option<srx_proto::AntigravitySettingsDto>,
    ),
    String,
> {
    let env_host = std::env::var("SRX_HOST")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_port = std::env::var("SRX_PORT")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_offset = std::env::var("SRX_PORT_OFFSET")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_instance = std::env::var("SRX_INSTANCE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    if let Some(raw) = env_instance.as_deref() {
        let t = raw.trim();
        if !is_valid_instance_slug(t) {
            return Err(format!(
                "invalid SRX_INSTANCE '{t}' (expected 1..=32 ASCII [A-Za-z0-9_-])"
            ));
        }
    }
    let dir = instance_state_dir(
        state_dir.map(Path::to_path_buf),
        env_instance.as_deref().map(str::trim),
    )?;
    let persisted = fetch_persisted_settings(&dir);
    let bind = resolve_host_port_with_persisted(
        cli_host,
        cli_port,
        env_host.as_deref(),
        env_port.as_deref(),
        env_offset.as_deref(),
        env_instance.as_deref(),
        persisted.as_ref().map(|s| s.control_plane_port),
        persisted.as_ref().map(|s| s.control_plane_port_offset),
        allow_lan,
        connect,
    )?;
    Ok((bind, dir, persisted))
}

fn is_unsafe_t3_char(ch: char) -> bool {
    crate::audit::is_unsafe_path_char(ch) || matches!(ch, '\u{E0000}'..='\u{E007F}')
}

fn resolve_checked_state_dir(base: Option<PathBuf>) -> Result<PathBuf, String> {
    let Some(dir) = base else {
        return Ok(default_state_dir());
    };
    validate_cli_file_path(&dir, "--state-dir")?;
    Ok(dir)
}

fn instance_state_dir(base: Option<PathBuf>, instance: Option<&str>) -> Result<PathBuf, String> {
    let dir = resolve_checked_state_dir(base)?;
    if let Some(raw_slug) = instance {
        let slug = raw_slug.trim();
        if !is_valid_instance_slug(slug) {
            return Err(format!(
                "invalid SRX_INSTANCE '{slug}' (expected 1..=32 ASCII [A-Za-z0-9_-])"
            ));
        }
        Ok(dir.join("instances").join(slug))
    } else {
        Ok(dir)
    }
}

#[derive(Debug, Subcommand)]
pub enum ThreadAction {
    /// Create a Multi-Agent Thread Hub thread.
    #[command(alias = "start")]
    Create {
        title: String,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long, default_value = "default")]
        model: String,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        worktree: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List Thread Hub threads.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect one thread with its prompt queue and checkpoints.
    #[command(alias = "show")]
    Inspect {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Shortcut to steer an active thread immediately.
    #[command(alias = "send")]
    Steer {
        id: String,
        prompt: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Swap provider and model mid-thread.
    SwitchModel {
        id: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        model: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Steer or queue a prompt onto an active thread.
    Queue {
        id: String,
        prompt: String,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List queued or steering prompts for a thread.
    QueueList {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Hand off a thread to another provider/model with secret-scrubbed summary.
    Handoff {
        id: String,
        #[arg(long)]
        to_provider: String,
        #[arg(long)]
        to_model: String,
        #[arg(long)]
        summary: Option<String>,
        #[arg(long)]
        new_worktree: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Save a turn-by-turn Git tree checkpoint for a thread.
    Checkpoint {
        id: String,
        #[arg(long)]
        turn: u32,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List checkpoints saved for a thread.
    Checkpoints {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revert a thread to a checkpoint (with optional file rollback and expected tree guard).
    Revert {
        id: String,
        checkpoint_id: String,
        #[arg(long)]
        revert_files: bool,
        #[arg(long)]
        expected_tree: Option<String>,
        /// Override the fail-closed guard that blocks file rollback when another active thread shares the checkout.
        #[arg(long)]
        allow_shared_checkout: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Settle a thread while keeping it searchable.
    Settle {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Reopen a settled thread back to active.
    #[command(alias = "reopen")]
    Unsettle {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Archive a thread.
    Archive {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Executes `srx up`.
#[allow(clippy::too_many_arguments)]
pub fn cmd_up(
    connect: bool,
    lan: bool,
    port: Option<u16>,
    host: Option<String>,
    no_browser: bool,
    yes: bool,
    state_dir: Option<PathBuf>,
    dry_run: bool,
    json: bool,
) -> Result<(), String> {
    let (bind, dir, persisted) =
        resolve_host_port_for_state_dir(host.as_deref(), port, lan, connect, state_dir.as_deref())?;
    let daemon_ok =
        rpc_call_empty::<serde_json::Value>(&dir, SocketPlane::Client, CMD_PING).is_ok();
    let pairing = if connect && daemon_ok && !dry_run {
        rpc_call::<_, PairedDeviceRecord>(
            &dir,
            SocketPlane::Client,
            CMD_PAIR_CREATE,
            &PairCreateReq {
                surface: "mobile".to_owned(),
                ttl_secs: Some(120),
            },
        )
        .ok()
    } else {
        None
    };

    if dry_run {
        let t3_untrusted_hooks_blocked = persisted
            .as_ref()
            .is_none_or(|s| s.t3_untrusted_hooks_blocked);
        let require_approval_for_new_devices = persisted
            .as_ref()
            .is_none_or(|s| s.require_approval_for_new_devices);
        let val = serde_json::json!({
            "mode": "up",
            "bind_addr": bind.bind_addr,
            "url": format!("http://{}/", bind.bind_addr),
            "egress": bind.egress,
            "allow_remote": bind.allow_remote,
            "no_browser": no_browser,
            "non_interactive": yes,
            "fail_closed_defaults": {
                "sandbox_enabled": true,
                "t3_untrusted_hooks_blocked": t3_untrusted_hooks_blocked,
                "require_approval_for_new_devices": require_approval_for_new_devices,
            },
            "state_dir": dir.display().to_string(),
            "daemon_reachable": daemon_ok,
            "instance": bind.instance,
        });
        let human = format!(
            "srx up (dry-run): url=http://{}/ egress={} non_interactive={} daemon={} state_dir={}",
            bind.bind_addr,
            bind.egress,
            yes,
            if daemon_ok { "online" } else { "offline" },
            dir.display()
        );
        return print_or_json(&val, json, &human);
    }

    if yes {
        eprintln!(
            "Non-interactive startup (--yes): keeping fail-closed defaults (loopback={}, egress={}, sandbox=on, untrusted_t3_hooks=blocked, device_approval=required).",
            bind.bind_addr, bind.egress
        );
    }

    if let Some(p) = &pairing {
        eprintln!(
            "Pairing ticket created (pending approval): id={} code={} — run: srx pair approve {}",
            p.id, p.ticket_code, p.id
        );
    }
    let _ = no_browser;
    cmd_serve_inner(bind, dir, None)
}

/// Executes `srx serve`.
pub fn cmd_serve(
    port: Option<u16>,
    host: Option<String>,
    no_browser: bool,
    lan: bool,
    state_dir: Option<PathBuf>,
    workspace: Option<PathBuf>,
) -> Result<(), String> {
    let (bind, dir, _persisted) =
        resolve_host_port_for_state_dir(host.as_deref(), port, lan, false, state_dir.as_deref())?;
    let _ = no_browser;
    cmd_serve_inner(bind, dir, workspace)
}

fn cmd_serve_inner(
    bind: ResolvedBind,
    state_dir: PathBuf,
    workspace: Option<PathBuf>,
) -> Result<(), String> {
    let bin = crate::drill::resolve_sibling_bin("srx-web", None)?.ok_or_else(|| {
        crate::drill::unavailable_helper_message(
            "srx-web",
            "the web surface ships in a later layer",
            "cargo build -p srx-web --bin srx-web",
        )
    })?;
    let mut cmd = std::process::Command::new(&bin);
    cmd.arg("serve")
        .arg("--bind")
        .arg(&bind.bind_addr)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--egress")
        .arg(&bind.egress)
        .arg("--banner")
        .arg("t3");
    if let Some(ws) = workspace {
        cmd.arg("--workspace").arg(ws);
    }
    if bind.allow_remote {
        cmd.arg("--allow-remote");
    }
    let status = cmd
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .map_err(|e| format!("failed to launch sibling 'srx-web': {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("srx-web exited with status {status}"))
    }
}

/// Executes `srx status`.
pub fn cmd_status(state_dir: Option<PathBuf>, json: bool) -> Result<(), String> {
    let env_instance = std::env::var("SRX_INSTANCE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let dir = instance_state_dir(state_dir, env_instance.as_deref())?;
    let ping = rpc_call_empty::<serde_json::Value>(&dir, SocketPlane::Client, CMD_PING).ok();
    let threads: Vec<ThreadRecord> =
        rpc_call_empty(&dir, SocketPlane::Client, CMD_THREAD_LIST).unwrap_or_default();
    let worktrees: Vec<WorktreeRecord> =
        rpc_call_empty(&dir, SocketPlane::Client, CMD_WORKTREE_LIST).unwrap_or_default();
    let terminals: Vec<LiveSessionInfo> =
        rpc_call_empty(&dir, SocketPlane::Client, CMD_SESSION_LIST).unwrap_or_default();
    let pairs: Vec<PairedDeviceRecord> =
        rpc_call_empty(&dir, SocketPlane::Client, CMD_PAIR_LIST).unwrap_or_default();
    let usage: Option<UsageSummaryResp> =
        rpc_call_empty(&dir, SocketPlane::Client, CMD_USAGE_SUMMARY).ok();
    let relay: Option<RelayStatusResp> =
        rpc_call_empty(&dir, SocketPlane::Client, CMD_RELAY_STATUS).ok();
    let settings = fetch_persisted_settings(&dir);
    let base_port = settings
        .as_ref()
        .map(|s| s.control_plane_port)
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_SRX_PORT);
    let eff_port = settings.as_ref().map_or(base_port, |s| {
        base_port.saturating_add(s.control_plane_port_offset)
    });
    let pending_approvals = pairs.iter().filter(|p| !p.revoked && !p.approved).count();
    let chats = usage.as_ref().map_or(0, |u| u.active_sessions);
    let t3_json_detected = Path::new("t3.json").is_file();
    let val = serde_json::json!({
        "daemon_online": ping.is_some(),
        "state_dir": dir.display().to_string(),
        "control_plane_port": eff_port,
        "threads": threads.len(),
        "worktrees": worktrees.len(),
        "sessions": chats,
        "terminals": terminals.len(),
        "paired_devices": pairs.len(),
        "pending_device_approvals": pending_approvals,
        "t3_json_detected": t3_json_detected,
        "usage": usage,
        "relay": relay,
        "settings": settings,
    });
    let mut human = format!(
        "daemon: {}\nstate_dir: {}\nthreads: {}\nworktrees: {}\nsessions: {}\nterminals: {}\ndevices: {} (pending approval: {})",
        if ping.is_some() { "online" } else { "offline" },
        dir.display(),
        threads.len(),
        worktrees.len(),
        chats,
        terminals.len(),
        pairs.len(),
        pending_approvals
    );
    if let Some(u) = &usage {
        human.push_str(&format!(
            "\nusage: model={}, prompt_tokens={}, completion_tokens={}",
            u.active_model, u.prompt_tokens, u.completion_tokens
        ));
    }
    if let Some(s) = &settings {
        human.push_str(&format!(
            "\ncontrol_plane: 127.0.0.1:{eff_port} (provider={}, env={}, delivery={}, auto_ckpt={}, pr_base={})",
            s.default_thread_provider,
            s.default_thread_env_mode,
            s.default_prompt_delivery,
            s.auto_checkpoint_per_turn,
            s.default_pr_base_branch
        ));
    }
    if let Some(hint) = status_dx_hints(pending_approvals, t3_json_detected) {
        human.push('\n');
        human.push_str(&hint);
    }
    if let Some(env_hint) = detect_legacy_t3code_env_hints() {
        human.push('\n');
        human.push_str(&env_hint);
    }
    print_or_json(&val, json, &human)
}

fn detect_legacy_t3code_env_hints_from(
    host: Option<&str>,
    port: Option<&str>,
    offset: Option<&str>,
    instance: Option<&str>,
) -> Option<String> {
    let mut lines = Vec::new();
    if host.is_some_and(|v| !v.trim().is_empty()) {
        lines.push("Hint: T3CODE_HOST is ignored — set SRX_HOST (non-loopback requires --lan).");
    }
    if port.is_some_and(|v| !v.trim().is_empty()) {
        lines.push("Hint: T3CODE_PORT is ignored — set SRX_PORT (default 3773).");
    }
    if offset.is_some_and(|v| !v.trim().is_empty()) {
        lines.push("Hint: T3CODE_PORT_OFFSET is ignored — set SRX_PORT_OFFSET (0..=1000).");
    }
    if instance.is_some_and(|v| !v.trim().is_empty()) {
        lines.push("Hint: T3CODE_DEV_INSTANCE is ignored — set SRX_INSTANCE.");
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

fn detect_legacy_t3code_env_hints() -> Option<String> {
    let h = std::env::var("T3CODE_HOST").ok();
    let p = std::env::var("T3CODE_PORT").ok();
    let o = std::env::var("T3CODE_PORT_OFFSET").ok();
    let i = std::env::var("T3CODE_DEV_INSTANCE").ok();
    detect_legacy_t3code_env_hints_from(h.as_deref(), p.as_deref(), o.as_deref(), i.as_deref())
}

fn status_dx_hints(pending_approvals: usize, t3_json_detected: bool) -> Option<String> {
    let mut lines = Vec::new();
    if pending_approvals > 0 {
        lines.push(format!(
            "Hint: {pending_approvals} device(s) awaiting approval — run 'srx pair approve <id>'"
        ));
    }
    if t3_json_detected {
        lines.push(
            "Hint: detected t3.json — preview safe migration with 'srx import-t3 t3.json'"
                .to_owned(),
        );
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// Renders a deterministic UTF-8 pairing card / QR block for `srx connect --qr`.
fn render_pairing_qr_card(device_id: &str, ticket_code: &str) -> String {
    let uri = format!("sharbh://pair?id={device_id}&code={ticket_code}");
    let seed = uri.bytes().fold(0x9E37_79B9_u64, |acc, b| {
        acc.wrapping_mul(31).wrapping_add(u64::from(b))
    });
    let mut grid = String::new();
    grid.push_str("  +----------------+\n");
    for row in 0..8_u32 {
        grid.push_str("  |");
        for col in 0..8_u32 {
            let border_finder =
                (row < 2 && col < 2) || (row < 2 && col >= 6) || (row >= 6 && col < 2);
            let bit = ((seed >> ((row * 8 + col) % 64)) & 1) == 1;
            if border_finder || bit {
                grid.push_str("##");
            } else {
                grid.push_str("  ");
            }
        }
        grid.push_str("|\n");
    }
    grid.push_str("  +----------------+\n");
    format!("{grid}  uri: {uri}")
}

/// Executes `srx connect`.
pub fn cmd_connect(
    target_label: Option<String>,
    ttl_secs: Option<u32>,
    lan: bool,
    qr: bool,
    relay_hint: Option<String>,
    state_dir: Option<PathBuf>,
    json: bool,
) -> Result<(), String> {
    let dir = resolve_checked_state_dir(state_dir)?;
    let surface = if lan { "web" } else { "mobile" }.to_owned();
    let rec: PairedDeviceRecord = rpc_call(
        &dir,
        SocketPlane::Client,
        CMD_PAIR_CREATE,
        &PairCreateReq { surface, ttl_secs },
    )?;
    let qr_card = qr.then(|| render_pairing_qr_card(&rec.id, &rec.ticket_code));
    let val = serde_json::json!({
        "device_id": rec.id,
        "surface": rec.surface,
        "ticket_code": rec.ticket_code,
        "approved": rec.approved,
        "expires_ns": rec.expires_ns,
        "for_label": target_label,
        "relay_hint": relay_hint,
        "qr": qr,
        "approve_cmd": format!("srx pair approve {}", rec.id),
    });
    let mut human = format!(
        "Pairing ticket created (approval required)\n  device_id: {}\n  code:      {}\n  approved:  {}\n  next:      srx pair approve {}",
        rec.id, rec.ticket_code, rec.approved, rec.id
    );
    if let Some(card) = qr_card {
        human.push('\n');
        human.push_str(&card);
    }
    print_or_json(&val, json, &human)
}

fn fetch_persisted_settings(state_dir: &Path) -> Option<srx_proto::AntigravitySettingsDto> {
    rpc_call_empty(state_dir, SocketPlane::Client, srx_proto::CMD_SETTINGS_GET).ok()
}

fn resolve_thread_env_mode(
    cli_env: Option<&str>,
    persisted_env: Option<&str>,
) -> Result<ThreadEnvMode, String> {
    if let Some(raw) = cli_env {
        return ThreadEnvMode::parse_slug(raw)
            .ok_or_else(|| format!("invalid env mode '{raw}' (expected local|worktree)"));
    }
    Ok(persisted_env
        .and_then(ThreadEnvMode::parse_slug)
        .unwrap_or(ThreadEnvMode::Worktree))
}

fn resolve_thread_queue_mode(
    cli_mode: Option<&str>,
    persisted_mode: Option<&str>,
) -> Result<ThreadQueueMode, String> {
    if let Some(raw) = cli_mode {
        return ThreadQueueMode::parse_slug(raw)
            .ok_or_else(|| format!("invalid mode '{raw}' (expected steer|queue)"));
    }
    Ok(persisted_mode
        .and_then(ThreadQueueMode::parse_slug)
        .unwrap_or(ThreadQueueMode::Queue))
}

/// Executes `srx thread ...`.
pub fn cmd_thread(action: ThreadAction) -> Result<(), String> {
    match action {
        ThreadAction::Create {
            title,
            provider,
            model,
            env,
            worktree,
            branch,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let provider = provider.unwrap_or_else(|| "default".to_owned());
            let persisted_env = if env.is_none() {
                fetch_persisted_settings(&dir).map(|s| s.default_thread_env_mode)
            } else {
                None
            };
            let env_mode = resolve_thread_env_mode(env.as_deref(), persisted_env.as_deref())?;
            let rec: ThreadRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_CREATE,
                &ThreadCreateReq {
                    title,
                    provider,
                    model,
                    env_mode,
                    worktree_id: worktree,
                    branch,
                },
            )?;
            emit(
                &rec,
                json,
                &format!(
                    "created thread {} [{}/{}] {}",
                    rec.id, rec.provider, rec.model, rec.title
                ),
            )
        }
        ThreadAction::List { state_dir, json } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let items: Vec<ThreadRecord> =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_THREAD_LIST)?;
            let human = items
                .iter()
                .map(|t| {
                    format!(
                        "{}  {}/{}  {:?}  turns={}  queued={}  {}",
                        t.id, t.provider, t.model, t.status, t.turn_count, t.queued_count, t.title
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(no threads)"
                } else {
                    &human
                },
            )
        }
        ThreadAction::Inspect {
            id,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let items: Vec<ThreadRecord> =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_THREAD_LIST)?;
            let thread = items
                .into_iter()
                .find(|t| t.id == id)
                .ok_or_else(|| format!("thread '{id}' not found"))?;
            let queue: Vec<ThreadQueueItem> = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_QUEUE_LIST,
                &ThreadQueueListReq {
                    thread_id: id.clone(),
                },
            )
            .unwrap_or_default();
            let checkpoints: Vec<ThreadCheckpointRecord> = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_CHECKPOINT_LIST,
                &ThreadCheckpointListReq {
                    thread_id: id.clone(),
                },
            )
            .unwrap_or_default();
            let val = serde_json::json!({
                "thread": thread,
                "queue": queue,
                "checkpoints": checkpoints,
            });
            let human = format!(
                "thread {} [{}/{}] status={:?} env={:?}\n  title:       {}\n  turns:       {}\n  queued:      {}\n  checkpoints: {}",
                thread.id,
                thread.provider,
                thread.model,
                thread.status,
                thread.env_mode,
                thread.title,
                thread.turn_count,
                queue.len(),
                checkpoints.len()
            );
            print_or_json(&val, json, &human)
        }
        ThreadAction::Steer {
            id,
            prompt,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let item: ThreadQueueItem = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_QUEUE_PUSH,
                &ThreadQueuePushReq {
                    thread_id: id,
                    mode: ThreadQueueMode::Steer,
                    prompt,
                },
            )?;
            emit(
                &item,
                json,
                &format!("steered {} on {}", item.id, item.thread_id),
            )
        }
        ThreadAction::SwitchModel {
            id,
            provider,
            model,
            reason,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let rec: ThreadRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_SWITCH_MODEL,
                &ThreadSwitchModelReq {
                    thread_id: id,
                    provider,
                    model,
                    reason,
                },
            )?;
            emit(
                &rec,
                json,
                &format!("thread {} -> {}/{}", rec.id, rec.provider, rec.model),
            )
        }
        ThreadAction::Queue {
            id,
            prompt,
            mode,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let persisted_mode = if mode.is_none() {
                fetch_persisted_settings(&dir).map(|s| s.default_prompt_delivery)
            } else {
                None
            };
            let q_mode = resolve_thread_queue_mode(mode.as_deref(), persisted_mode.as_deref())?;
            let item: ThreadQueueItem = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_QUEUE_PUSH,
                &ThreadQueuePushReq {
                    thread_id: id,
                    mode: q_mode,
                    prompt,
                },
            )?;
            emit(
                &item,
                json,
                &format!(
                    "queued {} ({}) on {}",
                    item.id,
                    item.mode.as_str(),
                    item.thread_id
                ),
            )
        }
        ThreadAction::QueueList {
            id,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let items: Vec<ThreadQueueItem> = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_QUEUE_LIST,
                &ThreadQueueListReq { thread_id: id },
            )?;
            let human = items
                .iter()
                .map(|i| {
                    format!(
                        "{}  {}  delivered={}  {}",
                        i.id,
                        i.mode.as_str(),
                        i.delivered,
                        i.prompt
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(queue empty)"
                } else {
                    &human
                },
            )
        }
        ThreadAction::Handoff {
            id,
            to_provider,
            to_model,
            summary,
            new_worktree,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let resp: ThreadHandoffResp = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_HANDOFF,
                &ThreadHandoffReq {
                    source_thread_id: id,
                    target_provider: to_provider,
                    target_model: to_model,
                    summary,
                    create_worktree: new_worktree,
                },
            )?;
            emit(
                &resp,
                json,
                &format!(
                    "handoff {} -> {} [{}/{}]",
                    resp.source_thread_id,
                    resp.target_thread.id,
                    resp.target_thread.provider,
                    resp.target_thread.model
                ),
            )
        }
        ThreadAction::Checkpoint {
            id,
            turn,
            label,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let cp: ThreadCheckpointRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_CHECKPOINT_CREATE,
                &ThreadCheckpointCreateReq {
                    thread_id: id,
                    turn_index: turn,
                    label,
                },
            )?;
            emit(
                &cp,
                json,
                &format!(
                    "checkpoint {} turn={} tree={}",
                    cp.id, cp.turn_index, cp.tree_oid
                ),
            )
        }
        ThreadAction::Checkpoints {
            id,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let items: Vec<ThreadCheckpointRecord> = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_CHECKPOINT_LIST,
                &ThreadCheckpointListReq { thread_id: id },
            )?;
            let human = items
                .iter()
                .map(|c| {
                    format!(
                        "{}  turn={}  reverted={}  tree={}  {}",
                        c.id, c.turn_index, c.reverted, c.tree_oid, c.label
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(no checkpoints)"
                } else {
                    &human
                },
            )
        }
        ThreadAction::Revert {
            id,
            checkpoint_id,
            revert_files,
            expected_tree,
            allow_shared_checkout,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            if revert_files && !allow_shared_checkout {
                let threads: Vec<ThreadRecord> =
                    rpc_call_empty(&dir, SocketPlane::Client, CMD_THREAD_LIST)?;
                check_shared_checkout_conflict(&threads, &id)?;
            }
            let resp: ThreadCheckpointRevertResp = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_CHECKPOINT_REVERT,
                &ThreadCheckpointRevertReq {
                    thread_id: id,
                    checkpoint_id,
                    revert_files,
                    expected_tree_oid: expected_tree,
                },
            )?;
            emit(
                &resp,
                json,
                &format!(
                    "reverted {} (files={}) tree={}",
                    resp.checkpoint_id, resp.reverted_files, resp.restored_tree_oid
                ),
            )
        }
        ThreadAction::Settle {
            id,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let rec: ThreadRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_SETTLE,
                &ThreadSettleReq { thread_id: id },
            )?;
            emit(&rec, json, &format!("settled thread {}", rec.id))
        }
        ThreadAction::Unsettle {
            id,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let rec: ThreadRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_UNSETTLE,
                &ThreadUnsettleReq { thread_id: id },
            )?;
            emit(&rec, json, &format!("unsettled thread {}", rec.id))
        }
        ThreadAction::Archive {
            id,
            state_dir,
            json,
        } => {
            let dir = resolve_checked_state_dir(state_dir)?;
            let rec: ThreadRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_THREAD_ARCHIVE,
                &ThreadArchiveReq { thread_id: id },
            )?;
            emit(&rec, json, &format!("archived thread {}", rec.id))
        }
    }
}

fn check_shared_checkout_conflict(
    threads: &[ThreadRecord],
    target_thread_id: &str,
) -> Result<(), String> {
    let Some(target) = threads.iter().find(|t| t.id == target_thread_id) else {
        return Err(format!("thread not found: {target_thread_id}"));
    };
    if let Some(other) = threads.iter().find(|other| {
        other.id != target_thread_id
            && other.status == ThreadStatus::Active
            && other.worktree_id == target.worktree_id
    }) {
        return Err(format!(
            "checkpoint file revert blocked: active peer thread '{}' shares checkout; isolate in a worktree, archive peer thread first, or pass --allow-shared-checkout",
            other.id
        ));
    }
    Ok(())
}

fn validate_cli_file_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.to_string_lossy().chars().any(is_unsafe_t3_char)
    {
        return Err(format!("invalid {label}"));
    }
    Ok(())
}

fn read_t3_file_bounded(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    validate_cli_file_path(path, "t3.json path")?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("failed stating {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular or symlink t3.json path {}",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed opening {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed fstat {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!(
            "refusing non-regular t3.json path {}",
            path.display()
        ));
    }
    let cap = srx_kernel::MAX_T3_CONFIG_BYTES;
    let mut buf = Vec::new();
    file.take((cap as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    if buf.len() > cap {
        return Err(format!("t3.json exceeds {cap} byte limit"));
    }
    String::from_utf8(buf).map_err(|_| "t3.json must be valid UTF-8".to_owned())
}

fn write_tasks_file_nofollow(out_path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    validate_cli_file_path(out_path, "--write-tasks path")?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "output parent {} must be a regular non-symlink directory",
                        parent.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent)
                    .map_err(|err| format!("failed creating {}: {err}", parent.display()))?;
            }
            Err(e) => return Err(format!("failed stating {}: {e}", parent.display())),
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(out_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to write non-regular or symlink target {}",
            out_path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock())
            .mode(0o600);
    }
    let mut file = opts
        .open(out_path)
        .map_err(|e| format!("failed creating {}: {e}", out_path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed fstat {}: {e}", out_path.display()))?;
    if !fmeta.is_file() {
        return Err(format!(
            "refusing non-regular output target {}",
            out_path.display()
        ));
    }
    file.set_len(0)
        .map_err(|e| format!("failed truncating {}: {e}", out_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed writing {}: {e}", out_path.display()))
}

fn format_import_t3_summary(safe_path: &str, report: &srx_kernel::T3ImportReport) -> String {
    let submodules = match report.lifecycle.worktree_submodules {
        srx_kernel::T3WorktreeSubmodules::Recursive => "recursive",
        srx_kernel::T3WorktreeSubmodules::TopLevel => "top-level",
        srx_kernel::T3WorktreeSubmodules::None => "none",
    };
    let sparse = report
        .lifecycle
        .worktree_sparse_patterns_path
        .as_deref()
        .map(crate::audit::sanitize_terminal_text)
        .unwrap_or_else(|| "none".to_owned());
    let layout = match report.lifecycle.worktree_layout.as_ref() {
        None => "none",
        Some(l) if l.neutralized => "neutralized",
        Some(_) => "active",
    };
    let mut out = format!(
        "imported {} script(s) from {safe_path} (trust={:?}, submodules={submodules}, sparse={sparse}, ignored_repos={}, layout={layout}, hooks_neutralized={}, warnings={})",
        report.scripts.len(),
        report.trust,
        report.lifecycle.ignore_repositories.len(),
        report.lifecycle.auto_hooks_neutralized,
        report.warnings.len()
    );
    for w in &report.warnings {
        out.push_str("\nwarning: ");
        out.push_str(&crate::audit::sanitize_terminal_text(w));
    }
    out
}

/// Executes `srx import-t3 <path>`.
pub fn cmd_import_t3(
    path: &Path,
    trust: bool,
    write_tasks: Option<&Path>,
    json: bool,
) -> Result<(), String> {
    let raw = read_t3_file_bounded(path)?;
    let decision = if trust {
        WorkspaceTrustDecision::Trusted
    } else {
        WorkspaceTrustDecision::Restricted
    };
    let report = import_t3_json(&raw, decision).map_err(|e| e.to_string())?;
    if let Some(out_path) = write_tasks {
        let toml_text = toml::to_string_pretty(&report.manifest)
            .map_err(|e| format!("failed serializing tasks manifest: {e}"))?;
        write_tasks_file_nofollow(out_path, &toml_text)?;
    }
    let safe_path = crate::audit::sanitize_terminal_text(&path.display().to_string());
    let human = format_import_t3_summary(&safe_path, &report);
    emit(&report, json, &human)
}

fn emit<T: Serialize>(value: &T, json: bool, human: &str) -> Result<(), String> {
    let v = serde_json::to_value(value).map_err(|e| e.to_string())?;
    print_or_json(&v, json, human)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_bind_defaults_offset_and_rejects_remote_without_flag() {
        let def = resolve_host_port_from(None, None, None, None, None, None, false, false)
            .unwrap_or_else(|e| panic!("default failed: {e}"));
        assert_eq!(def.host, "127.0.0.1");
        assert_eq!(def.port, 3773);
        assert_eq!(def.egress, "AirgapLocal");

        let off = resolve_host_port_from(
            None,
            None,
            None,
            Some("3773"),
            Some("10"),
            Some("dev-1"),
            false,
            false,
        )
        .unwrap_or_else(|e| panic!("offset failed: {e}"));
        assert_eq!(off.port, 3783);
        assert_eq!(off.instance.as_deref(), Some("dev-1"));

        assert!(
            resolve_host_port_from(Some("0.0.0.0"), None, None, None, None, None, false, false)
                .is_err()
        );
        let lan =
            resolve_host_port_from(Some("0.0.0.0"), None, None, None, None, None, true, false)
                .unwrap_or_else(|e| panic!("lan failed: {e}"));
        assert_eq!(lan.egress, "LanVpnMesh");
        assert!(lan.allow_remote);
        assert!(
            resolve_host_port_from(None, None, None, None, Some("5000"), None, false, false)
                .is_err()
        );
        assert!(
            resolve_host_port_from(None, None, None, None, None, Some("../bad"), false, false)
                .is_err()
        );
    }

    #[test]
    fn dx_hints_and_qr_card_format_cleanly() {
        assert!(status_dx_hints(0, false).is_none());
        let both = status_dx_hints(2, true).unwrap_or_default();
        assert!(both.contains("srx pair approve <id>"));
        assert!(both.contains("srx import-t3 t3.json"));

        let card = render_pairing_qr_card("dev-1", "123456");
        assert!(card.contains("+----------------+"));
        assert!(card.contains("sharbh://pair?id=dev-1&code=123456"));

        assert!(detect_legacy_t3code_env_hints_from(None, None, None, None).is_none());
        let env_hints = detect_legacy_t3code_env_hints_from(
            Some("0.0.0.0"),
            Some("3773"),
            Some("10"),
            Some("dev"),
        )
        .unwrap_or_default();
        assert!(env_hints.contains("SRX_HOST"));
        assert!(env_hints.contains("SRX_PORT"));
        assert!(env_hints.contains("SRX_PORT_OFFSET"));
        assert!(env_hints.contains("SRX_INSTANCE"));
    }

    #[test]
    fn t3_file_io_rejects_oversize_and_symlinks_and_sets_0600() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-t3-io-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        let big = dir.join("big.json");
        let _ = std::fs::write(&big, vec![b' '; srx_kernel::MAX_T3_CONFIG_BYTES + 8]);
        assert!(read_t3_file_bounded(&big).is_err());

        let ok_out = dir.join("tasks.toml");
        assert!(write_tasks_file_nofollow(&ok_out, "version = 1\n").is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&ok_out)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o600);

            let outside = dir.join("outside.toml");
            let _ = std::fs::write(&outside, b"keep-me");
            let sym_in = dir.join("sym.json");
            let _ = std::os::unix::fs::symlink(&outside, &sym_in);
            assert!(read_t3_file_bounded(&sym_in).is_err());

            let sym_out = dir.join("sym-out.toml");
            let _ = std::os::unix::fs::symlink(&outside, &sym_out);
            assert!(write_tasks_file_nofollow(&sym_out, "overwrite").is_err());
            assert_eq!(std::fs::read(&outside).ok(), Some(b"keep-me".to_vec()));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_t3_summary_surfaces_worktree_lifecycle_and_sanitizes_warnings() {
        let doc = r#"{
            "worktreeSubmodules": "top-level",
            "worktreeSparsePatternsPath": ".t3/sparse-checkout",
            "ignoreRepositories": ["vendor/big", "third_party/heavy"],
            "worktreeLayout": {
                "create": "git worktree add ../wt main"
            },
            "scripts": []
        }"#;
        let mut restricted = import_t3_json(doc, WorkspaceTrustDecision::Restricted)
            .unwrap_or_else(|e| panic!("restricted import failed: {e}"));
        restricted
            .warnings
            .push("\x1b[31mbad\x1b[0m\u{202E}warn".to_owned());
        let summary = format_import_t3_summary("t3.json", &restricted);
        assert!(summary.contains("submodules=top-level"));
        assert!(summary.contains("sparse=.t3/sparse-checkout"));
        assert!(summary.contains("ignored_repos=2"));
        assert!(summary.contains("layout=neutralized"));
        assert!(summary.contains("hooks_neutralized=true"));
        assert!(summary.contains("\nwarning: "));
        assert!(!summary.contains('\x1b'));
        assert!(!summary.contains('\u{202E}'));

        let trusted = import_t3_json(doc, WorkspaceTrustDecision::Trusted)
            .unwrap_or_else(|e| panic!("trusted import failed: {e}"));
        let t_summary = format_import_t3_summary("t3.json", &trusted);
        assert!(t_summary.contains("layout=active"));
        assert!(t_summary.contains("hooks_neutralized=false"));
    }

    #[test]
    fn thread_action_accepts_t3_start_show_send_aliases() {
        use clap::Parser;

        #[derive(Parser)]
        struct TestCli {
            #[command(subcommand)]
            action: ThreadAction,
        }

        let start = TestCli::try_parse_from(["test", "start", "Title"])
            .unwrap_or_else(|e| panic!("start alias failed: {e}"));
        assert!(matches!(start.action, ThreadAction::Create { title, .. } if title == "Title"));

        let show = TestCli::try_parse_from(["test", "show", "t-1"])
            .unwrap_or_else(|e| panic!("show alias failed: {e}"));
        assert!(matches!(show.action, ThreadAction::Inspect { id, .. } if id == "t-1"));

        let send = TestCli::try_parse_from(["test", "send", "t-1", "hi"])
            .unwrap_or_else(|e| panic!("send alias failed: {e}"));
        assert!(
            matches!(send.action, ThreadAction::Steer { id, prompt, .. } if id == "t-1" && prompt == "hi")
        );
    }

    #[test]
    fn thread_cli_resolves_persisted_env_and_queue_defaults() {
        assert_eq!(
            resolve_thread_env_mode(Some("local"), Some("worktree")).ok(),
            Some(ThreadEnvMode::Local)
        );
        assert_eq!(
            resolve_thread_env_mode(None, Some("local")).ok(),
            Some(ThreadEnvMode::Local)
        );
        assert_eq!(
            resolve_thread_env_mode(None, None).ok(),
            Some(ThreadEnvMode::Worktree)
        );
        assert!(resolve_thread_env_mode(Some("bogus"), Some("local")).is_err());

        assert_eq!(
            resolve_thread_queue_mode(Some("queue"), Some("steer")).ok(),
            Some(ThreadQueueMode::Queue)
        );
        assert_eq!(
            resolve_thread_queue_mode(None, Some("steer")).ok(),
            Some(ThreadQueueMode::Steer)
        );
        assert_eq!(
            resolve_thread_queue_mode(None, None).ok(),
            Some(ThreadQueueMode::Queue)
        );
        assert!(resolve_thread_queue_mode(Some("bogus"), Some("steer")).is_err());
    }

    #[test]
    fn resolve_bind_honors_persisted_port_and_offset_below_cli_and_env() {
        let from_persisted = resolve_host_port_with_persisted(
            None,
            None,
            None,
            None,
            None,
            None,
            Some(4100),
            Some(10),
            false,
            false,
        )
        .unwrap_or_else(|e| panic!("persisted fallback failed: {e}"));
        assert_eq!(from_persisted.port, 4110);
        assert_eq!(from_persisted.bind_addr, "127.0.0.1:4110");

        let zero_port = resolve_host_port_with_persisted(
            None,
            None,
            None,
            None,
            None,
            None,
            Some(0),
            Some(5),
            false,
            false,
        )
        .unwrap_or_else(|e| panic!("zero persisted port fallback failed: {e}"));
        assert_eq!(zero_port.port, DEFAULT_SRX_PORT + 5);

        let env_port_keeps_offset = resolve_host_port_with_persisted(
            None,
            None,
            None,
            Some("4200"),
            None,
            None,
            Some(4100),
            Some(10),
            false,
            false,
        )
        .unwrap_or_else(|e| panic!("env port override failed: {e}"));
        assert_eq!(env_port_keeps_offset.port, 4210);

        let env_offset_overrides = resolve_host_port_with_persisted(
            None,
            None,
            None,
            Some("4200"),
            Some("5"),
            None,
            Some(4100),
            Some(10),
            false,
            false,
        )
        .unwrap_or_else(|e| panic!("env offset override failed: {e}"));
        assert_eq!(env_offset_overrides.port, 4205);

        let cli_port_wins = resolve_host_port_with_persisted(
            None,
            Some(4300),
            None,
            Some("4200"),
            Some("5"),
            None,
            Some(4100),
            Some(10),
            false,
            false,
        )
        .unwrap_or_else(|e| panic!("cli port precedence failed: {e}"));
        assert_eq!(cli_port_wins.port, 4305);

        assert!(
            resolve_host_port_with_persisted(
                None,
                None,
                None,
                None,
                None,
                None,
                Some(3773),
                Some(MAX_PORT_OFFSET + 1),
                false,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn shared_checkout_conflict_blocks_active_peer_and_allows_archived_or_isolated_peer() {
        let mk = |id: &str, status: ThreadStatus, worktree_id: Option<&str>| ThreadRecord {
            id: id.to_owned(),
            title: id.to_owned(),
            provider: "claude".to_owned(),
            model: "sonnet-4".to_owned(),
            env_mode: ThreadEnvMode::Local,
            worktree_id: worktree_id.map(str::to_owned),
            session_id: None,
            status,
            turn_count: 0,
            queued_count: 0,
            created_ns: 0,
            updated_ns: 0,
        };

        let missing = check_shared_checkout_conflict(&[mk("t1", ThreadStatus::Active, None)], "t2");
        assert!(missing.is_err());

        let shared_active = [
            mk("t1", ThreadStatus::Active, None),
            mk("t2", ThreadStatus::Active, None),
        ];
        let err = check_shared_checkout_conflict(&shared_active, "t1")
            .err()
            .unwrap_or_default();
        assert!(err.contains("shares checkout"));
        assert!(err.contains("t2"));

        let archived_peer = [
            mk("t1", ThreadStatus::Active, None),
            mk("t2", ThreadStatus::Archived, None),
        ];
        assert!(check_shared_checkout_conflict(&archived_peer, "t1").is_ok());

        let settled_peer = [
            mk("t1", ThreadStatus::Active, None),
            mk("t2", ThreadStatus::Settled, None),
        ];
        assert!(check_shared_checkout_conflict(&settled_peer, "t1").is_ok());

        let isolated_peer = [
            mk("t1", ThreadStatus::Active, Some("wt-1")),
            mk("t2", ThreadStatus::Active, Some("wt-2")),
        ];
        assert!(check_shared_checkout_conflict(&isolated_peer, "t1").is_ok());
    }

    #[test]
    fn thread_action_parses_settle_unsettle_and_reopen_alias() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(subcommand)]
            action: ThreadAction,
        }

        let s = Wrapper::try_parse_from(["srx-test", "settle", "thr-1", "--json"])
            .unwrap_or_else(|e| panic!("settle parse: {e}"));
        assert!(
            matches!(s.action, ThreadAction::Settle { ref id, json: true, .. } if id == "thr-1")
        );

        let u = Wrapper::try_parse_from(["srx-test", "unsettle", "thr-1"])
            .unwrap_or_else(|e| panic!("unsettle parse: {e}"));
        assert!(
            matches!(u.action, ThreadAction::Unsettle { ref id, json: false, .. } if id == "thr-1")
        );

        let r = Wrapper::try_parse_from(["srx-test", "reopen", "thr-2"])
            .unwrap_or_else(|e| panic!("reopen alias parse: {e}"));
        assert!(matches!(r.action, ThreadAction::Unsettle { ref id, .. } if id == "thr-2"));
    }
}

#[cfg(test)]
mod t3_cli_hardening_tests {
    use super::*;

    #[test]
    fn instance_state_dir_and_cli_path_reject_traversal_and_tags() {
        assert!(instance_state_dir(None, Some("../../etc")).is_err());
        assert!(instance_state_dir(Some(PathBuf::from("/tmp/../escape")), None).is_err());
        assert!(instance_state_dir(Some(PathBuf::from("/tmp/ok\u{E0001}")), None).is_err());
        assert!(instance_state_dir(Some(PathBuf::from("/tmp/srx")), Some("dev-1")).is_ok());
        assert!(validate_cli_file_path(Path::new("../t3.json"), "t3.json").is_err());
        assert!(validate_cli_file_path(Path::new("t3\u{E0020}.json"), "t3.json").is_err());
    }

    #[test]
    fn resolve_host_port_from_rejects_url_delimiters_and_whitespace_in_host() {
        assert!(
            resolve_host_port_from(
                Some("127.0.0.1/evil"),
                None,
                None,
                None,
                None,
                None,
                true,
                false
            )
            .is_err()
        );
        assert!(
            resolve_host_port_from(Some("host name"), None, None, None, None, None, true, false)
                .is_err()
        );
        assert!(
            resolve_host_port_from(
                Some("127.0.0.1\u{E0001}"),
                None,
                None,
                None,
                None,
                None,
                true,
                false
            )
            .is_err()
        );
        assert!(
            resolve_host_port_from(
                Some("127.0.0.1"),
                Some(3773),
                None,
                None,
                None,
                None,
                false,
                false
            )
            .is_ok()
        );
    }
}
