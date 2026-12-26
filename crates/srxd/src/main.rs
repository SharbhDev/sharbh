#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Resident `srxd` control-plane daemon binary serving `client.sock` and `admin.sock`.

use srxd::{DaemonConfig, DaemonRuntime};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
#[cfg(unix)]
use tokio::sync::Notify;

const MAX_CLI_PATH_BYTES: usize = 4_096;

const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_safe_cli_path(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_CLI_PATH_BYTES
        && !raw
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
}

fn sanitize_err_token(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && !is_bidi_or_invisible(c))
        .take(64)
        .collect()
}

fn main() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("ERROR: failed to build tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let code = rt.block_on(run());
    // serve_daemon already waited up to SHUTDOWN_DRAIN_BUDGET; abandon handlers that still run.
    // A child process of an abandoned handler (an MCP server or `git`) can outlive srxd.
    rt.shutdown_background();
    code
}

async fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut state_dir_opt: Option<PathBuf> = None;
    let mut workspace_opt: Option<PathBuf> = None;
    let mut egress_override: Option<String> = None;
    let mut once_ready_print = false;
    let mut safe_mode = false;
    let mut no_plugins = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                if args.len() != 1 {
                    eprintln!("ERROR: unexpected arguments with --version");
                    return ExitCode::FAILURE;
                }
                println!("srxd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                if args.len() != 1 {
                    eprintln!("ERROR: unexpected arguments with --help");
                    return ExitCode::FAILURE;
                }
                println!(
                    "srxd - Resident control-plane daemon\nUSAGE: srxd [--state-dir <path>] [--workspace <path>] [--egress <airgap|lan|internet>] [--safe-mode] [--no-plugins] [--once-ready-print]"
                );
                return ExitCode::SUCCESS;
            }
            "--state-dir" => {
                let Some(val) = args.get(i + 1).filter(|v| is_safe_cli_path(v)) else {
                    eprintln!("ERROR: invalid or missing value for --state-dir");
                    return ExitCode::FAILURE;
                };
                state_dir_opt = Some(PathBuf::from(val));
                i += 2;
            }
            "--workspace" => {
                let Some(val) = args.get(i + 1).filter(|v| is_safe_cli_path(v)) else {
                    eprintln!("ERROR: invalid or missing value for --workspace");
                    return ExitCode::FAILURE;
                };
                workspace_opt = Some(PathBuf::from(val));
                i += 2;
            }
            "--egress" => {
                let Some(val) = args.get(i + 1).filter(|v| !v.is_empty()) else {
                    eprintln!("ERROR: missing value for --egress");
                    return ExitCode::FAILURE;
                };
                let jcs = match val.as_str() {
                    "airgap" => None,
                    "lan" => Some(r#"{"egress":"LanVpnMesh"}"#.to_owned()),
                    "internet" => Some(r#"{"egress":"InternetRelay"}"#.to_owned()),
                    other => {
                        eprintln!(
                            "ERROR: invalid --egress value: {}",
                            sanitize_err_token(other)
                        );
                        return ExitCode::FAILURE;
                    }
                };
                egress_override = jcs;
                i += 2;
            }
            "--once-ready-print" => {
                once_ready_print = true;
                i += 1;
            }
            "--safe-mode" => {
                safe_mode = true;
                i += 1;
            }
            "--no-plugins" => {
                no_plugins = true;
                i += 1;
            }
            other => {
                eprintln!("ERROR: unknown flag: {}", sanitize_err_token(other));
                return ExitCode::FAILURE;
            }
        }
    }

    let state_dir = state_dir_opt.unwrap_or_else(default_state_dir);
    let workspace_root = workspace_opt.unwrap_or_else(|| PathBuf::from("."));

    let mut cfg = DaemonConfig::zero_config(state_dir, workspace_root);
    cfg.cli_overrides_jcs = egress_override;
    cfg.safe_mode = safe_mode;
    cfg.no_plugins = no_plugins;
    let runtime = match DaemonRuntime::open(cfg) {
        Ok(rt) => Arc::new(rt),
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };

    if once_ready_print {
        match runtime.status() {
            Ok(status) => match serde_json::to_string(&status) {
                Ok(json) => println!("{json}"),
                Err(err) => {
                    eprintln!("ERROR: failed to serialize daemon status: {err}");
                    return ExitCode::FAILURE;
                }
            },
            Err(err) => {
                eprintln!("ERROR: {err}");
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }

    #[cfg(unix)]
    {
        let shutdown = Arc::new(Notify::new());
        let sig_notify = Arc::clone(&shutdown);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            sig_notify.notify_waiters();
        });
        if let Err(err) = srxd::server::serve_daemon(Arc::clone(&runtime), shutdown).await {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            eprintln!("ERROR: signal handler failed: {err}");
            return ExitCode::FAILURE;
        }
        runtime.pty_mgr.kill_all();
        let _ = runtime.drain_outbox();
    }

    ExitCode::SUCCESS
}

fn default_state_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("srx/daemon");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/state/srx/daemon");
    }
    std::env::temp_dir().join("srx-daemon")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_path_guard_blocks_invisible_format_and_unicode_tags() {
        assert!(is_safe_cli_path("/tmp/srx-state"));
        assert!(!is_safe_cli_path(""));
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{115F}',
            '\u{17B4}',
            '\u{180E}',
            '\u{200B}',
            '\u{2028}',
            '\u{202E}',
            '\u{2060}',
            '\u{2066}',
            '\u{3164}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{E0001}',
            '\u{E007F}',
        ] {
            let bad = format!("/tmp/srx{ch}state");
            assert!(
                !is_safe_cli_path(&bad),
                "expected rejection for U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn sanitize_err_token_strips_control_and_invisible_chars_and_bounds_len() {
        let dirty = "bad\x1b[31m\u{202E}\u{200B}\u{E0001}flag\n";
        assert_eq!(sanitize_err_token(dirty), "bad[31mflag");
        let long = "x".repeat(120);
        assert_eq!(sanitize_err_token(&long).len(), 64);
    }
}
