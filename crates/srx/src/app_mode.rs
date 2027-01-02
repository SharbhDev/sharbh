//! Multicall standalone focus mode routing (`srx --app <terminal|editor|chat|browser>`),
//! headless `srx-tui` fallback, offline `.jsonl`/`.md` `chat_dag` loading, and ephemeral
//! `srx-webview` worker spawning with port-pinned loopback origins (`design/apps.md` §4).

use crate::{client, drill};
use clap::ValueEnum;
use srx_kit::chat_dag::{
    ChatEnvelope, ChatInputEvent, ChatLayoutBudget, ConversationDag, TrustLevel,
};
use srx_kit::hooks::{LinearFallbackRedactor, NoopTelemetrySink, StaticClock};
use srx_tui::TuiAppMode;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

/// Maximum local offline `.jsonl` or `.md` chat file size (`4 MiB`).
pub const MAX_OFFLINE_CHAT_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum byte length accepted for `--allow-loopback-origin`.
pub const MAX_LOOPBACK_ORIGIN_BYTES: usize = 128;

/// Ambient secret env vars stripped before spawning standalone PTY/browser child processes.
pub const AMBIENT_SECRET_ENV_VARS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "SRX_API_KEY",
];

/// CLI `--app` focus mode selector (`design/apps.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AppModeArg {
    Terminal,
    Editor,
    Chat,
    Browser,
}

impl AppModeArg {
    /// Returns the canonical lowercase mode name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Editor => "editor",
            Self::Chat => "chat",
            Self::Browser => "browser",
        }
    }

    /// Converts into `srx-tui`'s [`TuiAppMode`].
    #[must_use]
    pub const fn to_tui_mode(self) -> TuiAppMode {
        match self {
            Self::Terminal => TuiAppMode::Terminal,
            Self::Editor => TuiAppMode::Editor,
            Self::Chat => TuiAppMode::Chat,
            Self::Browser => TuiAppMode::Browser,
        }
    }
}

/// Validates a strictly port-pinned loopback origin (`http://127.0.0.1:<PORT>` or
/// `http://[::1]:<PORT>` with `1 <= PORT <= 65535`).
pub fn validate_pinned_loopback_origin(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw.len() > MAX_LOOPBACK_ORIGIN_BYTES
        || raw
            .chars()
            .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
    {
        return Err(
            "invalid --allow-loopback-origin: empty, oversized, or control chars".to_owned(),
        );
    }
    let Some(rest) = raw.strip_prefix("http://") else {
        return Err(
            "invalid --allow-loopback-origin: only http://127.0.0.1:<PORT> or http://[::1]:<PORT> is allowed"
                .to_owned(),
        );
    };
    if rest.contains('@') || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(
            "invalid --allow-loopback-origin: userinfo, path, query, and fragment are forbidden"
                .to_owned(),
        );
    }
    let port_str = if let Some(p) = rest.strip_prefix("127.0.0.1:") {
        p
    } else if let Some(p) = rest.strip_prefix("[::1]:") {
        p
    } else {
        return Err(
            "invalid --allow-loopback-origin: host must be 127.0.0.1 or [::1] with explicit port"
                .to_owned(),
        );
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid --allow-loopback-origin: port must be numeric".to_owned());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "invalid --allow-loopback-origin: port out of range".to_owned())?;
    if port == 0 {
        return Err("invalid --allow-loopback-origin: port must be 1..=65535".to_owned());
    }
    Ok(raw.to_owned())
}

/// Resolves the canonical runtime posture disclosure label (`design/apps.md` §4).
#[must_use]
pub const fn resolve_posture_badge(attach_daemon: bool, loopback: Option<&str>) -> &'static str {
    if attach_daemon {
        "ADE: Cedar + Sandbox"
    } else if loopback.is_some() {
        "Standalone: PinnedLoopback"
    } else {
        "Standalone: LocalHost"
    }
}

/// Pure host-graphics detector used to pick `srx-ui` vs. headless `srx-tui` fallback.
#[must_use]
pub fn is_graphical_host_from_env(
    os: &str,
    display: Option<&str>,
    wayland: Option<&str>,
    ssh_tty: Option<&str>,
    ssh_conn: Option<&str>,
) -> bool {
    if ssh_tty.is_some_and(|v| !v.is_empty()) || ssh_conn.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if os == "macos" || os == "windows" {
        return true;
    }
    display.is_some_and(|v| !v.is_empty()) || wayland.is_some_and(|v| !v.is_empty())
}

fn detect_graphical_host() -> bool {
    let display = std::env::var("DISPLAY").ok();
    let wayland = std::env::var("WAYLAND_DISPLAY").ok();
    let ssh_tty = std::env::var("SSH_TTY").ok();
    let ssh_conn = std::env::var("SSH_CONNECTION").ok();
    is_graphical_host_from_env(
        std::env::consts::OS,
        display.as_deref(),
        wayland.as_deref(),
        ssh_tty.as_deref(),
        ssh_conn.as_deref(),
    )
}

fn read_regular_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let buf = srx_sys::read_regular_file_capped(path, max_bytes, "offline chat file")
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    String::from_utf8(buf).map_err(|e| {
        format!(
            "offline chat file '{}' is not valid UTF-8: {e}",
            path.display()
        )
    })
}

/// Loads an optional local `.jsonl` or `.md` file into a pure Layer 0 [`ConversationDag`] with
/// zero network egress, zero LLM keys, and zero SQLite writes.
pub fn load_offline_chat_dag(
    path: Option<&Path>,
    worktree_root: &str,
) -> Result<ConversationDag<()>, String> {
    let mut dag: ConversationDag<()> =
        ConversationDag::new(worktree_root, ChatLayoutBudget::default());
    let Some(path) = path else {
        return Ok(dag);
    };
    let text = read_regular_capped(path, MAX_OFFLINE_CHAT_FILE_BYTES)?;
    let is_jsonl = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"));
    let clock = StaticClock(0);
    let redactor = LinearFallbackRedactor;
    let tel = NoopTelemetrySink;
    let mut seq = 1u64;
    let mut parent: Option<u128> = None;
    let mut next_id = 1u128;

    if is_jsonl {
        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let chunk = match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(val) => val
                    .get("text")
                    .or_else(|| val.get("content"))
                    .or_else(|| val.get("message"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| trimmed.to_owned()),
                Err(_) => trimmed.to_owned(),
            };
            let turn_id = next_id;
            next_id = next_id.saturating_add(1);
            dag.apply(
                ChatEnvelope {
                    seq,
                    event: ChatInputEvent::TurnStart {
                        turn_id,
                        parent_id: parent,
                        trust: TrustLevel::UntrustedExternal,
                        meta: (),
                    },
                },
                &clock,
                &redactor,
                None,
                &tel,
            )
            .map_err(|e| e.to_string())?;
            seq = seq.saturating_add(1);
            dag.apply(
                ChatEnvelope {
                    seq,
                    event: ChatInputEvent::TextDelta { turn_id, chunk },
                },
                &clock,
                &redactor,
                None,
                &tel,
            )
            .map_err(|e| e.to_string())?;
            seq = seq.saturating_add(1);
            dag.apply(
                ChatEnvelope {
                    seq,
                    event: ChatInputEvent::TurnEnd { turn_id },
                },
                &clock,
                &redactor,
                None,
                &tel,
            )
            .map_err(|e| e.to_string())?;
            seq = seq.saturating_add(1);
            parent = Some(turn_id);
        }
    } else if !text.is_empty() {
        let turn_id = next_id;
        dag.apply(
            ChatEnvelope {
                seq,
                event: ChatInputEvent::TurnStart {
                    turn_id,
                    parent_id: parent,
                    trust: TrustLevel::WorkspaceAuthored,
                    meta: (),
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .map_err(|e| e.to_string())?;
        seq = seq.saturating_add(1);
        dag.apply(
            ChatEnvelope {
                seq,
                event: ChatInputEvent::TextDelta {
                    turn_id,
                    chunk: text,
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .map_err(|e| e.to_string())?;
        seq = seq.saturating_add(1);
        dag.apply(
            ChatEnvelope {
                seq,
                event: ChatInputEvent::TurnEnd { turn_id },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(dag)
}

/// Dispatches `srx --app <terminal|editor|chat|browser>` with fail-closed standalone defaults.
#[allow(clippy::too_many_arguments)]
pub fn run_app_mode(
    mode: AppModeArg,
    attach_daemon: bool,
    allow_loopback_origin: Option<&str>,
    chat_file: Option<&Path>,
    smoke_render: bool,
    mini: bool,
    theme: Option<String>,
    cvd_safe: Option<bool>,
    ascii_icons: bool,
    nerd_font: bool,
    font_profile: Option<String>,
    state_dir: Option<PathBuf>,
    safe_mode: bool,
) -> Result<ExitCode, String> {
    let pinned = match allow_loopback_origin {
        Some(raw) => {
            if mode != AppModeArg::Browser {
                return Err(format!(
                    "--allow-loopback-origin is valid only with --app browser (got --app {})",
                    mode.as_str()
                ));
            }
            Some(validate_pinned_loopback_origin(raw)?)
        }
        None => None,
    };
    if let Some(ref t) = theme {
        crate::validate_theme_slug(t)?;
    }
    let posture = resolve_posture_badge(attach_daemon, pinned.as_deref());
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let cwd_str = cwd.display().to_string();

    if smoke_render {
        match mode {
            AppModeArg::Chat => {
                let dag = load_offline_chat_dag(chat_file, &cwd_str)?;
                let blocks = dag.project_active_blocks().len();
                println!(
                    "srx app: mode=chat surface=tui posture=\"{posture}\" nodes={} blocks={blocks} attach_daemon={attach_daemon} egress=airgap",
                    dag.node_count()
                );
            }
            AppModeArg::Browser => {
                let egress = if pinned.is_some() {
                    "pinned_loopback"
                } else {
                    "airgap"
                };
                let origin = pinned.as_deref().unwrap_or("none");
                println!(
                    "srx app: mode=browser surface=worker posture=\"{posture}\" vault=disabled egress={egress} loopback={origin}"
                );
            }
            AppModeArg::Terminal | AppModeArg::Editor => {
                let line =
                    srx_tui::smoke_render_app_summary(mode.to_tui_mode(), posture, attach_daemon)
                        .map_err(|e| e.to_string())?;
                println!("{line}");
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    if !mini
        && detect_graphical_host()
        && let Some(ui_bin) = drill::resolve_sibling_bin("srx-ui", None)?
    {
        let mut cmd = Command::new(&ui_bin);
        cmd.arg("--window")
            .arg("--app")
            .arg(mode.as_str())
            .arg("--workspace")
            .arg(&cwd);
        if let Some(t) = theme {
            cmd.arg("--theme").arg(t);
        }
        if attach_daemon {
            let sd = state_dir.unwrap_or_else(crate::default_state_dir);
            let _ = client::ensure_daemon_running_with_options(&sd, &cwd, safe_mode)?;
            cmd.arg("--attach-daemon").arg("--state-dir").arg(&sd);
        }
        if let Some(ref origin) = pinned {
            cmd.arg("--allow-loopback-origin").arg(origin);
        }
        if let Some(cf) = chat_file {
            cmd.arg("--chat-file").arg(cf);
        }
        for key in AMBIENT_SECRET_ENV_VARS {
            cmd.env_remove(key);
        }
        let status = cmd
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| format!("failed to launch srx-ui --app {}: {e}", mode.as_str()))?;
        return if status.success() {
            Ok(ExitCode::SUCCESS)
        } else {
            Err(format!("srx-ui exited with status {status}"))
        };
    }

    if mode == AppModeArg::Browser {
        let bin = drill::resolve_sibling_bin("srx-webview", None)?.ok_or_else(|| {
            drill::unavailable_helper_message(
                "srx-webview",
                "the isolated browser worker ships as a sibling binary",
                "cargo build -p srx-webview --bin srx-webview",
            )
        })?;
        let mut cmd = Command::new(&bin);
        cmd.arg("--egress").arg(if pinned.is_some() {
            "pinned-loopback"
        } else {
            "airgap"
        });
        for key in AMBIENT_SECRET_ENV_VARS {
            cmd.env_remove(key);
        }
        let status = cmd
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| format!("failed to spawn srx-webview worker: {e}"))?;
        return if status.success() {
            Ok(ExitCode::SUCCESS)
        } else {
            Err(format!("srx-webview exited with status {status}"))
        };
    }

    if mode == AppModeArg::Chat {
        let dag = load_offline_chat_dag(chat_file, &cwd_str)?;
        if !std::io::stdout().is_terminal() {
            println!(
                "srx app: mode=chat surface=tui posture=\"{posture}\" nodes={} blocks={} attach_daemon={attach_daemon} egress=airgap",
                dag.node_count(),
                dag.project_active_blocks().len()
            );
            return Ok(ExitCode::SUCCESS);
        }
    }

    let attached_state_dir = if attach_daemon {
        let sd = state_dir.unwrap_or_else(crate::default_state_dir);
        let _ = client::ensure_daemon_running_with_options(&sd, &cwd, safe_mode)?;
        Some(sd)
    } else {
        None
    };

    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        let line = srx_tui::smoke_render_app_summary(mode.to_tui_mode(), posture, attach_daemon)
            .map_err(|e| e.to_string())?;
        println!("{line}");
        return Ok(ExitCode::SUCCESS);
    }

    srx_tui::run_interactive(&srx_tui::TuiRunOptions {
        mini,
        theme,
        cvd_safe,
        ascii_icons,
        nerd_font,
        font_profile,
        state_dir: attached_state_dir,
        esc_timeout_ms: srx_tui::DEFAULT_ESC_TIMEOUT_MS,
        enable_kkp: true,
        app_mode: Some(mode.to_tui_mode()),
        posture_badge: posture,
        continue_last: false,
        initial_session_id: None,
        initial_model: None,
        initial_mode: None,
    })
    .map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn validates_loopback_origin_and_posture_badges() {
        assert_eq!(
            validate_pinned_loopback_origin("http://127.0.0.1:4321"),
            Ok("http://127.0.0.1:4321".to_owned())
        );
        assert_eq!(
            validate_pinned_loopback_origin("http://[::1]:5173"),
            Ok("http://[::1]:5173".to_owned())
        );
        for bad in [
            "",
            "https://127.0.0.1:4321",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://localhost:3000",
            "http://127.0.0.1:3000/api",
        ] {
            assert!(validate_pinned_loopback_origin(bad).is_err());
        }
        assert_eq!(resolve_posture_badge(false, None), "Standalone: LocalHost");
        assert_eq!(
            resolve_posture_badge(false, Some("http://127.0.0.1:3000")),
            "Standalone: PinnedLoopback"
        );
        assert_eq!(
            resolve_posture_badge(true, Some("http://127.0.0.1:3000")),
            "ADE: Cedar + Sandbox"
        );
    }

    #[test]
    fn graphical_host_detection_falls_back_on_ssh_and_headless_linux() {
        assert!(is_graphical_host_from_env("macos", None, None, None, None));
        assert!(!is_graphical_host_from_env(
            "macos",
            None,
            None,
            Some("/dev/ttys001"),
            None
        ));
        assert!(!is_graphical_host_from_env("linux", None, None, None, None));
        assert!(is_graphical_host_from_env(
            "linux",
            Some(":0"),
            None,
            None,
            None
        ));
        assert!(is_graphical_host_from_env(
            "linux",
            None,
            Some("wayland-0"),
            None,
            None
        ));
    }

    #[test]
    fn offline_chat_dag_loads_md_and_jsonl_with_redaction() {
        let md_path = std::env::temp_dir().join(format!("srx-app-chat-{}.md", std::process::id()));
        let _ = fs::write(
            &md_path,
            "# Offline\n\nsecret ghp_1234567890abcdefghij1234567890123456\n",
        );
        let dag = load_offline_chat_dag(Some(&md_path), "/tmp/repo")
            .unwrap_or_else(|e| panic!("md load failed: {e}"));
        let _ = fs::remove_file(&md_path);
        assert_eq!(dag.node_count(), 1);
        assert!(dag.redacted_count() >= 1);
        let node = dag.node(1).unwrap_or_else(|| panic!("node 1 missing"));
        assert!(!node.text.contains("ghp_1234567890"));
        assert_eq!(node.trust, TrustLevel::WorkspaceAuthored);

        let err = run_app_mode(
            AppModeArg::Editor,
            false,
            Some("http://127.0.0.1:3000"),
            None,
            true,
            false,
            None,
            None,
            false,
            false,
            None,
            None,
            false,
        );
        assert!(err.is_err());
    }

    #[test]
    fn hardening_offline_chat_rejects_symlink_and_oversized_file() -> Result<(), String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-app-chat-hardening-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;

        let oversized = dir.join("huge.md");
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&oversized)
            .map_err(|e| format!("create {}: {e}", oversized.display()))?;
        file.set_len(MAX_OFFLINE_CHAT_FILE_BYTES + 1)
            .map_err(|e| format!("set_len {}: {e}", oversized.display()))?;
        drop(file);
        assert!(load_offline_chat_dag(Some(&oversized), "/tmp/repo").is_err());

        #[cfg(unix)]
        {
            let target = dir.join("real.md");
            let link = dir.join("link.md");
            fs::write(&target, "# Hello\n")
                .map_err(|e| format!("write {}: {e}", target.display()))?;
            std::os::unix::fs::symlink(&target, &link)
                .map_err(|e| format!("symlink {}: {e}", link.display()))?;
            assert!(load_offline_chat_dag(Some(&link), "/tmp/repo").is_err());
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
