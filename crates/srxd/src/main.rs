#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Resident `srxd` control-plane daemon binary serving `client.sock` and `admin.sock`.

use srx_kernel::{AuditCategory, AuditOutboxEntry, BreakerConfig, OutboxSeq};
use srx_store::{AuditStore, migration_backup_path_for, rollback_kernel_db_with_security_replay};
use srx_sys::{
    AdvisoryFileLock, BOOT_WATCHDOG_MAX_ATTEMPTS, BOOT_WATCHDOG_WINDOW_SECS, FileLock,
    PendingAuditReceipt, TRIAL_LOCK_FILENAME, UpdatePhase, acquire_update_lock, load_update_state,
    save_update_state, system_utc_secs,
};
use srxd::{DaemonConfig, DaemonRuntime};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const MAX_CLI_PATH_BYTES: usize = 4_096;

fn is_safe_cli_path(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_CLI_PATH_BYTES
        && !raw.chars().any(srx_proto::is_invisible_or_control)
}

fn sanitize_err_token(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !srx_proto::is_invisible_or_control(c))
        .take(64)
        .collect()
}

fn main() -> ExitCode {
    srx_sandbox_sys::unset_provider_secrets();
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
    let mut install_prefix_opt: Option<PathBuf> = None;
    let mut egress_override: Option<String> = None;
    let mut once_ready_print = false;
    let mut safe_mode = false;
    let mut no_plugins = false;
    let mut migrate_restore = false;
    let mut purge_restore = false;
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
                    "srxd - Resident control-plane daemon\nUSAGE: srxd [--state-dir <path>] [--workspace <path>] [--install-prefix <path>] [--egress <airgap|lan|internet>] [--safe-mode] [--no-plugins] [--once-ready-print | --migrate-plaintext-restore-points | --purge-plaintext-restore-points]"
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
            "--install-prefix" => {
                let Some(val) = args.get(i + 1).filter(|v| is_safe_cli_path(v)) else {
                    eprintln!("ERROR: invalid or missing value for --install-prefix");
                    return ExitCode::FAILURE;
                };
                install_prefix_opt = Some(PathBuf::from(val));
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
            "--migrate-plaintext-restore-points" => {
                migrate_restore = true;
                i += 1;
            }
            "--purge-plaintext-restore-points" => {
                purge_restore = true;
                i += 1;
            }
            other => {
                eprintln!("ERROR: unknown flag: {}", sanitize_err_token(other));
                return ExitCode::FAILURE;
            }
        }
    }

    if migrate_restore && purge_restore {
        eprintln!(
            "ERROR: --migrate-plaintext-restore-points and --purge-plaintext-restore-points are mutually exclusive"
        );
        return ExitCode::FAILURE;
    }

    let state_dir = state_dir_opt.unwrap_or_else(default_state_dir);
    if migrate_restore {
        return match srxd::restore::migrate_plaintext_restore_points(
            &state_dir,
            srxd::restore::os_restore_keys().as_ref(),
        ) {
            Ok(report) => {
                println!(
                    "restore migration complete: manifests_migrated={} blobs_encrypted={} pre_dirs_removed={} plaintext_blobs_removed={}",
                    report.manifests_migrated,
                    report.blobs_encrypted,
                    report.pre_dirs_removed,
                    report.plaintext_blobs_removed
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::FAILURE
            }
        };
    }
    if purge_restore {
        return match srxd::restore::purge_plaintext_restore_points(&state_dir) {
            Ok(report) => {
                println!(
                    "restore purge complete: manifests_removed={} pre_dirs_removed={} plaintext_blobs_removed={}",
                    report.manifests_removed,
                    report.pre_dirs_removed,
                    report.plaintext_blobs_removed
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::FAILURE
            }
        };
    }
    let workspace_root = workspace_opt.unwrap_or_else(|| PathBuf::from("."));
    if let Err(err) = validate_workspace_dir(&workspace_root) {
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }
    let boot_log_dir = state_dir.clone();
    let install_prefix = install_prefix_opt.or_else(infer_standalone_install_prefix);

    // Exclude --once-ready-print (alongside --version/--help handled above) from boot_attempts.
    if !once_ready_print
        && let Some(ref prefix) = install_prefix
        && let Err(err) = boot_watchdog_precheck(&state_dir, prefix)
    {
        record_boot_fault(&boot_log_dir, &format!("srxd boot watchdog: {err}"));
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }

    // srxd opens its sockets after the databases. Check the paths before, so that a path that
    // is too long makes no database. --once-ready-print opens no socket. The watchdog counts
    // this start first, as it does for each other start that fails.
    if !once_ready_print && let Err(err) = srxd::server::check_state_dir_socket_length(&state_dir) {
        record_boot_fault(&boot_log_dir, &format!("srxd boot failed: {err}"));
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }

    let mut cfg = DaemonConfig::zero_config(state_dir.clone(), workspace_root);
    cfg.cli_overrides_jcs = egress_override;
    cfg.safe_mode = safe_mode;
    cfg.no_plugins = no_plugins;
    cfg.install_prefix = install_prefix.clone();
    let runtime = match DaemonRuntime::open(cfg) {
        Ok(rt) => Arc::new(rt),
        Err(err) => {
            record_boot_fault(&boot_log_dir, &format!("srxd boot failed: {err}"));
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };

    if !once_ready_print && let Some(ref prefix) = install_prefix {
        flush_pending_audit_receipt(prefix, &runtime);
    }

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

    srxd::log_daemon_event(
        &state_dir,
        &format!(
            "srxd start version={} state={}",
            env!("CARGO_PKG_VERSION"),
            redact_home(&state_dir)
        ),
    );

    #[cfg(any(unix, windows))]
    {
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let sig_notify = Arc::clone(&shutdown);
        let sig_state_dir = state_dir.clone();
        tokio::spawn(async move {
            stop_signal().await;
            srxd::log_daemon_event(&sig_state_dir, "srxd stop reason=signal");
            sig_notify.notify_waiters();
        });
        if let Err(err) = srxd::server::serve_daemon(Arc::clone(&runtime), shutdown).await {
            record_boot_fault(&boot_log_dir, &format!("srxd serve failed: {err}"));
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    }

    #[cfg(not(any(unix, windows)))]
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

/// Waits for SIGINT (`Ctrl-C`) or for SIGTERM (`kill`, `launchd`, `systemd`).
#[cfg(unix)]
async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut term) = signal(SignalKind::terminate()) else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

/// Replaces a leading `$HOME` in `path` with `<HOME>`, the token the project uses elsewhere
/// (`srx diag`, opencode export). A path outside `$HOME` returns unchanged.
fn redact_home(path: &Path) -> String {
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
        && let Ok(rest) = path.strip_prefix(&home)
    {
        let rest = rest.display().to_string();
        if rest.is_empty() {
            return "<HOME>".to_owned();
        }
        return format!("<HOME>/{rest}");
    }
    path.display().to_string()
}

/// Writes one scrubbed fault line to `state_dir/srxd.log`.
///
/// `srx daemon start` reads this line and shows the real boot failure reason.
/// The rotating log stays bounded and `0o600`. The scrubber removes secrets.
fn infer_standalone_install_prefix() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;
    if parent.file_name().and_then(|s| s.to_str()) == Some("sharbh")
        && let Some(libexec) = parent.parent()
        && libexec.file_name().and_then(|s| s.to_str()) == Some("libexec")
    {
        return libexec.parent().map(Path::to_path_buf);
    }
    None
}

fn boot_watchdog_precheck(state_dir: &Path, prefix: &Path) -> Result<(), String> {
    let Some(initial) = load_update_state(prefix).map_err(|e| format!("load update state: {e}"))?
    else {
        return Ok(());
    };
    if initial.phase != UpdatePhase::Trial {
        return Ok(());
    }

    let _ = std::fs::create_dir_all(state_dir);
    let trial_lock_path = state_dir.join(TRIAL_LOCK_FILENAME);
    let trial_lock_str = trial_lock_path
        .to_str()
        .ok_or_else(|| "trial lock path must be UTF-8".to_owned())?;
    let trial_lock = AdvisoryFileLock::new();
    if !trial_lock
        .try_lock_exclusive(trial_lock_str)
        .map_err(|e| format!("acquire trial lock: {e}"))?
    {
        return Err("another srxd trial startup holds srxd.trial.lock".to_owned());
    }
    let _update_lock =
        acquire_update_lock(prefix).map_err(|e| format!("acquire update lock: {e}"))?;

    let Some(mut state) =
        load_update_state(prefix).map_err(|e| format!("reload update state: {e}"))?
    else {
        return Ok(());
    };
    if state.phase != UpdatePhase::Trial {
        return Ok(());
    }

    let now = system_utc_secs();
    if state.first_trial_start_utc_secs == 0
        || now.saturating_sub(state.first_trial_start_utc_secs) > BOOT_WATCHDOG_WINDOW_SECS
    {
        state.first_trial_start_utc_secs = now;
        state.boot_attempts = 1;
    } else {
        state.boot_attempts = state.boot_attempts.saturating_add(1);
    }
    save_update_state(prefix, &state).map_err(|e| format!("save boot_attempts: {e}"))?;

    if state.boot_attempts < BOOT_WATCHDOG_MAX_ATTEMPTS {
        return Ok(());
    }

    let Some(prev_ver) = state.previous_version.clone() else {
        state.phase = UpdatePhase::RollbackFailed;
        state.last_rollback_reason = Some("missing_previous_version".to_owned());
        let _ = save_update_state(prefix, &state);
        return Err("boot watchdog exhausted without previous_version".to_owned());
    };

    if let Some(ref floor) = state.min_allowed_semver
        && matches!(
            srx_sys::compare_update_semver(&prev_ver, floor),
            None | Some(std::cmp::Ordering::Less)
        )
    {
        state.phase = UpdatePhase::RollbackFailed;
        state.last_rollback_reason = Some("auto_rollback_blocked_by_security_floor".to_owned());
        let _ = save_update_state(prefix, &state);
        return Err(format!(
            "automatic rollback to {prev_ver} blocked by min_allowed_semver {floor}"
        ));
    }

    state.phase = UpdatePhase::RollingBack;
    let _ = save_update_state(prefix, &state);

    let unix_libexec = prefix.join("libexec/sharbh.prev").is_dir();
    srx_sys::rollback_standalone_slot(prefix, unix_libexec, &state.replaced_files, now as u64)
        .map_err(|e| {
            state.phase = UpdatePhase::RollbackFailed;
            state.last_rollback_reason = Some(format!("slot_rollback_failed: {e}"));
            let _ = save_update_state(prefix, &state);
            format!("rollback standalone slot failed: {e}")
        })?;

    if state.active_schema_version > state.previous_schema_version {
        let db_path = state_dir.join("srx-kernel.db");
        let bak_path = match state.last_backup_path.as_deref() {
            Some(name) => state_dir.join(name),
            None => migration_backup_path_for(&db_path, state.active_schema_version),
        };
        rollback_kernel_db_with_security_replay(
            &db_path,
            &bak_path,
            state.previous_schema_version,
            now as u64,
        )
        .map_err(|e| {
            state.phase = UpdatePhase::RollbackFailed;
            state.last_rollback_reason = Some(format!("db_rollback_failed: {e}"));
            let _ = save_update_state(prefix, &state);
            format!("db rollback failed: {e}")
        })?;
    }

    let payload_jcs = serde_json::json!({
        "event": "boot_watchdog_rollback",
        "from": state.active_version,
        "to": prev_ver,
        "attempts": state.boot_attempts,
    })
    .to_string();
    let audit_path = state_dir.join("srx-audit.db");
    let receipt_written = AuditStore::open(&audit_path, BreakerConfig::default())
        .and_then(|audit| {
            audit.append_event_with_ext(
                &AuditOutboxEntry {
                    outbox_seq: OutboxSeq(1),
                    event_id: uuid::Uuid::now_v7(),
                    category: AuditCategory::CheckpointEvent,
                    actor: "srxd_boot_watchdog".to_owned(),
                    payload_jcs: payload_jcs.clone(),
                    created_ns: now.saturating_mul(1_000_000_000),
                },
                "{}",
            )
        })
        .is_ok();
    if !receipt_written {
        state.pending_audit_receipt = Some(PendingAuditReceipt {
            category: "CheckpointEvent".to_owned(),
            actor: "srxd_boot_watchdog".to_owned(),
            payload_jcs,
            created_utc_secs: now,
        });
    }

    state.phase = UpdatePhase::RolledBack;
    state.active_version = prev_ver;
    state.active_schema_version = state.previous_schema_version;
    state.boot_attempts = 0;
    state.boot_healthy = true;
    state.last_rollback_reason = Some("boot_watchdog_3_crashes_60s".to_owned());
    save_update_state(prefix, &state).map_err(|e| format!("save rolled-back state: {e}"))?;
    Err("boot watchdog rolled back standalone install to N-1; restart srxd".to_owned())
}

fn flush_pending_audit_receipt(prefix: &Path, runtime: &DaemonRuntime) {
    let Ok(_lock) = acquire_update_lock(prefix) else {
        return;
    };
    let Ok(Some(mut state)) = load_update_state(prefix) else {
        return;
    };
    let Some(pending) = state.pending_audit_receipt.clone() else {
        return;
    };
    let category = match pending.category.as_str() {
        "OperatorOverride" => AuditCategory::OperatorOverride,
        _ => AuditCategory::CheckpointEvent,
    };
    let audit_arc = runtime.audit_store_arc();
    let ok = audit_arc
        .lock()
        .ok()
        .and_then(|audit| {
            audit
                .append_event_with_ext(
                    &AuditOutboxEntry {
                        outbox_seq: OutboxSeq(1),
                        event_id: uuid::Uuid::now_v7(),
                        category,
                        actor: pending.actor,
                        payload_jcs: pending.payload_jcs,
                        created_ns: pending.created_utc_secs.saturating_mul(1_000_000_000),
                    },
                    "{}",
                )
                .ok()
        })
        .is_some();
    if ok {
        state.pending_audit_receipt = None;
        let _ = save_update_state(prefix, &state);
    }
}

fn record_boot_fault(state_dir: &std::path::Path, message: &str) {
    use srx_policy::SecretMatcher;
    let matcher = srx_policy::LinearSecretMatcher::new();
    let scrub = |line: &str| matcher.redact(line).0;
    let log = srx_sys::RotatingPrivateLog::for_state_dir(state_dir);
    let _ = log.append_line(message, Some(&scrub));
}

fn default_state_dir() -> PathBuf {
    match try_default_state_dir() {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(1);
        }
    }
}

fn try_default_state_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join(r"srx\daemon"));
        }
        return Err(
            "No durable state directory. Set HOME or LOCALAPPDATA, then run srx.".to_owned(),
        );
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("srx/daemon"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home).join(".local/state/srx/daemon"));
        }
        Err("No durable state directory. Set HOME or LOCALAPPDATA, then run srx.".to_owned())
    }
}

fn validate_workspace_dir(path: &std::path::Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => Err(format!(
            "workspace '{}' must be a regular non-symlink directory",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("workspace '{}' does not exist", path.display()))
        }
        Err(e) => Err(format!("cannot stat workspace '{}': {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::{is_safe_cli_path, sanitize_err_token};

    #[test]
    fn adr0034_cli_path_guard_rejects_fillers_and_tag_chars() {
        for bad in [
            "/tmp/a\u{3164}b",
            "/tmp/a\u{FFA0}b",
            "/tmp/a\u{202E}b",
            "/tmp/a\u{E0001}b",
            "/tmp/a\x00b",
        ] {
            assert!(!is_safe_cli_path(bad), "expected reject for {bad:?}");
        }
        assert!(is_safe_cli_path("/var/run/srxd/state"));
    }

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

    #[test]
    fn validate_workspace_dir_requires_existing_regular_directory() {
        let base = std::env::temp_dir().join(format!("srxd-ws-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let missing = base.join("missing");
        assert!(super::validate_workspace_dir(&missing).is_err());
        let _ = std::fs::create_dir_all(&base);
        assert!(super::validate_workspace_dir(&base).is_ok());
        let file = base.join("not-a-dir");
        let _ = std::fs::write(&file, b"x");
        assert!(super::validate_workspace_dir(&file).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
