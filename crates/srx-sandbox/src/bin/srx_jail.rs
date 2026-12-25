#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Isolated `srx-jail` confinement wrapper binary.

#[cfg(not(all(target_os = "linux", feature = "jail")))]
use srx_proto::{EgressTier, SandboxTier, SessionId};
use srx_sandbox::probe_host_sandbox;
#[cfg(not(all(target_os = "linux", feature = "jail")))]
use srx_sandbox::{LocalSandboxProvider, SandboxProvider, SandboxSpec};
use std::collections::BTreeMap;
use std::fs;
use std::process::ExitCode;
#[cfg(not(all(target_os = "linux", feature = "jail")))]
use std::time::Duration;

const MAX_RO_MOUNTS: usize = 64;
const MAX_JAIL_PATH_BYTES: usize = 4_096;
const MAX_JAIL_COMMAND_ARGS: usize = 1_024;

use srx_proto::is_invisible_or_control as is_bidi_or_invisible_control;

fn validate_jail_path_syntax(path: &str, label: &str) -> Result<(), String> {
    if path.is_empty()
        || path.len() > MAX_JAIL_PATH_BYTES
        || path.trim() != path
        || path.chars().any(is_bidi_or_invisible_control)
        || std::path::Path::new(path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("invalid {label} path"));
    }
    Ok(())
}

fn validate_jail_command(command: &[String]) -> Result<(), String> {
    if command.is_empty() {
        return Err("missing command after '--'.".to_owned());
    }
    if command.len() > MAX_JAIL_COMMAND_ARGS {
        return Err(format!(
            "command argument count exceeds cap ({MAX_JAIL_COMMAND_ARGS})"
        ));
    }
    let prog = &command[0];
    if prog.is_empty()
        || prog.len() > MAX_JAIL_PATH_BYTES
        || prog.trim() != prog
        || prog.chars().any(is_bidi_or_invisible_control)
    {
        return Err("invalid command executable".to_owned());
    }
    for arg in &command[1..] {
        if arg.contains('\0') {
            return Err("command argument must not contain NUL".to_owned());
        }
    }
    Ok(())
}

fn print_help() {
    println!("srx-jail - Isolated OS confinement wrapper");
    println!();
    println!("USAGE:");
    println!(
        "  srx-jail --worktree <path> [--strict-airgap] [--read-only-mount <path>]... [--writable-dir <path>]... [--allow-loopback-port <port>] [--allow-loopback-bind] [--allow-network-bind] [--allow-network-inbound] [--allow-udp] [--allow-unix-socket-dir <path>] [--restrict-socket-umask] -- <cmd> [args...]"
    );
    println!("  srx-jail --room-b-wrap [--room-a-deny <path>] -- <cmd> [args...]");
    println!("  srx-jail --probe");
    println!("  srx-jail --version");
    println!("  srx-jail --help");
}

struct JailFlags {
    worktree: String,
    strict: bool,
    read_only_mounts: Vec<String>,
    writable_dirs: Vec<String>,
    allow_loopback_port: Option<u16>,
    allow_loopback_bind: bool,
    allow_network_bind: bool,
    allow_network_inbound: bool,
    allow_udp: bool,
    allow_unix_socket_dir: Option<String>,
    restrict_socket_umask: bool,
    room_b_wrap: bool,
    room_a_deny: Option<String>,
}

fn parse_jail_flags(flags: &[String]) -> Result<JailFlags, String> {
    let mut worktree: Option<String> = None;
    let mut strict = false;
    let mut read_only_mounts = Vec::new();
    let mut writable_dirs = Vec::new();
    let mut allow_loopback_port: Option<u16> = None;
    let mut allow_loopback_bind = false;
    let mut allow_network_bind = false;
    let mut allow_network_inbound = false;
    let mut allow_udp = false;
    let mut allow_unix_socket_dir: Option<String> = None;
    let mut restrict_socket_umask = false;
    let mut room_b_wrap = false;
    let mut room_a_deny: Option<String> = None;

    let mut i = 0usize;
    while i < flags.len() {
        match flags[i].as_str() {
            "--worktree" => {
                if worktree.is_some() {
                    return Err("duplicate flag: --worktree".to_owned());
                }
                let Some(val) = flags.get(i + 1) else {
                    return Err("missing value for --worktree".to_owned());
                };
                worktree = Some(val.clone());
                i += 2;
            }
            "--read-only-mount" => {
                if read_only_mounts.len() >= MAX_RO_MOUNTS {
                    return Err(format!(
                        "too many --read-only-mount flags (max {MAX_RO_MOUNTS})"
                    ));
                }
                let Some(val) = flags.get(i + 1) else {
                    return Err("missing value for --read-only-mount".to_owned());
                };
                read_only_mounts.push(val.clone());
                i += 2;
            }
            "--writable-dir" => {
                if writable_dirs.len() >= MAX_RO_MOUNTS {
                    return Err(format!(
                        "too many --writable-dir flags (max {MAX_RO_MOUNTS})"
                    ));
                }
                let Some(val) = flags.get(i + 1) else {
                    return Err("missing value for --writable-dir".to_owned());
                };
                writable_dirs.push(val.clone());
                i += 2;
            }
            "--allow-unix-socket-dir" => {
                if allow_unix_socket_dir.is_some() {
                    return Err("duplicate flag: --allow-unix-socket-dir".to_owned());
                }
                let Some(val) = flags.get(i + 1) else {
                    return Err("missing value for --allow-unix-socket-dir".to_owned());
                };
                allow_unix_socket_dir = Some(val.clone());
                i += 2;
            }
            "--strict-airgap" => {
                strict = true;
                i += 1;
            }
            "--allow-loopback-port" => {
                if allow_loopback_port.is_some() {
                    return Err("duplicate flag: --allow-loopback-port".to_owned());
                }
                let Some(val) = flags.get(i + 1) else {
                    return Err("missing value for --allow-loopback-port".to_owned());
                };
                let port = val
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --allow-loopback-port '{val}'"))?;
                if port == 0 {
                    return Err("--allow-loopback-port must be >= 1".to_owned());
                }
                allow_loopback_port = Some(port);
                i += 2;
            }
            "--allow-loopback-bind" => {
                allow_loopback_bind = true;
                i += 1;
            }
            "--allow-network-bind" => {
                allow_network_bind = true;
                i += 1;
            }
            "--allow-network-inbound" => {
                allow_network_inbound = true;
                i += 1;
            }
            "--allow-udp" => {
                allow_udp = true;
                i += 1;
            }
            "--restrict-socket-umask" => {
                restrict_socket_umask = true;
                i += 1;
            }
            "--room-b-wrap" => {
                room_b_wrap = true;
                i += 1;
            }
            "--room-a-deny" => {
                if room_a_deny.is_some() {
                    return Err("duplicate flag: --room-a-deny".to_owned());
                }
                let Some(val) = flags.get(i + 1) else {
                    return Err("missing value for --room-a-deny".to_owned());
                };
                if val.is_empty()
                    || val != val.trim()
                    || val.starts_with('-')
                    || val.chars().any(is_bidi_or_invisible_control)
                {
                    return Err("invalid --room-a-deny path".to_owned());
                }
                room_a_deny = Some(val.clone());
                i += 2;
            }
            other => {
                return Err(format!("unknown flag '{other}'"));
            }
        }
    }

    if !room_b_wrap && room_a_deny.is_some() {
        return Err("--room-a-deny requires --room-b-wrap".to_owned());
    }
    if room_b_wrap
        && (worktree.is_some()
            || strict
            || !read_only_mounts.is_empty()
            || !writable_dirs.is_empty()
            || allow_loopback_port.is_some()
            || allow_loopback_bind
            || allow_network_bind
            || allow_network_inbound
            || allow_udp
            || allow_unix_socket_dir.is_some()
            || restrict_socket_umask)
    {
        return Err("--room-b-wrap cannot be combined with strict jail flags".to_owned());
    }

    Ok(JailFlags {
        worktree: worktree.unwrap_or_else(|| ".".to_owned()),
        strict,
        read_only_mounts,
        writable_dirs,
        allow_loopback_port,
        allow_loopback_bind,
        allow_network_bind,
        allow_network_inbound,
        allow_udp,
        allow_unix_socket_dir,
        restrict_socket_umask,
        room_b_wrap,
        room_a_deny,
    })
}

fn validate_non_symlink_dir(path: &str, label: &str) -> Result<(), String> {
    validate_jail_path_syntax(path, label)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("{label} path unavailable ('{path}'): {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "{label} path '{path}' must be a regular non-symlink directory"
        ));
    }
    Ok(())
}

fn validate_ro_mount(path: &str) -> Result<(), String> {
    validate_jail_path_syntax(path, "--read-only-mount")?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("--read-only-mount path unavailable ('{path}'): {e}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "--read-only-mount path '{path}' must not be a symlink"
        ));
    }
    if !meta.file_type().is_file() && !meta.file_type().is_dir() {
        return Err(format!(
            "--read-only-mount path '{path}' must be a regular file or directory"
        ));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sep_idx = args.iter().position(|a| a == "--");
    let pre_sep = match sep_idx {
        Some(idx) => &args[..idx],
        None => args.as_slice(),
    };
    if pre_sep.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return ExitCode::SUCCESS;
    }
    if pre_sep.iter().any(|a| a == "--version" || a == "-V") {
        println!("srx-jail {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if pre_sep.iter().any(|a| a == "--probe") {
        match serde_json::to_string(&probe_host_sandbox()) {
            Ok(json) => {
                println!("{json}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("ERROR: failed encoding probe output: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(sep) = sep_idx else {
        eprintln!(
            "Usage: srx-jail --worktree <path> [--strict-airgap] [--read-only-mount <path>]... [--writable-dir <path>]... [--allow-loopback-port <port>] [--allow-loopback-bind] [--allow-network-bind] [--allow-network-inbound] [--allow-udp] [--allow-unix-socket-dir <path>] [--restrict-socket-umask] -- <cmd> [args...]"
        );
        return ExitCode::FAILURE;
    };
    let command: Vec<String> = args[sep + 1..].to_vec();
    if let Err(err) = validate_jail_command(&command) {
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }
    let parsed = match parse_jail_flags(&args[..sep]) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };
    if parsed.room_b_wrap {
        return run_room_b_wrap(parsed.room_a_deny.as_deref(), &command);
    }
    if let Err(err) = validate_non_symlink_dir(&parsed.worktree, "--worktree") {
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }
    for mount in &parsed.read_only_mounts {
        if let Err(err) = validate_ro_mount(mount) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    }
    for wdir in &parsed.writable_dirs {
        if let Err(err) = validate_non_symlink_dir(wdir, "--writable-dir") {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    }
    if let Some(ref sock_dir) = parsed.allow_unix_socket_dir
        && let Err(err) = validate_non_symlink_dir(sock_dir, "--allow-unix-socket-dir")
    {
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }

    #[cfg(all(target_os = "linux", feature = "jail"))]
    {
        use srx_sandbox::scrub_child_env;
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        if parsed.strict && !probe_host_sandbox().landlock_abi.is_some_and(|v| v >= 4) {
            eprintln!("ERROR: --strict-airgap requires Landlock ABI >= 4.");
            return ExitCode::FAILURE;
        }
        let plan = srx_sandbox_sys::JailPlan {
            worktree_root: parsed.worktree.clone(),
            read_only_mounts: parsed.read_only_mounts,
            writable_dirs: parsed.writable_dirs,
            command: command.clone(),
            clean_env: BTreeMap::new(),
            deny_network: parsed.strict,
            allow_loopback_port: parsed.allow_loopback_port,
            allow_loopback_bind: parsed.allow_loopback_bind,
            allow_network_bind: parsed.allow_network_bind,
            allow_network_inbound: parsed.allow_network_inbound,
            allow_udp: parsed.allow_udp,
            allow_unix_socket_dir: parsed.allow_unix_socket_dir,
            allow_metal: false,
            metal_cache_dir: None,
            restrict_socket_umask: parsed.restrict_socket_umask,
            stdio_piped: false,
            use_seatbelt_if_available: false,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        if let Err(err) = srx_sandbox_sys::apply_linux_jail_in_current_process(&plan) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
        let env_map: BTreeMap<String, String> = std::env::vars().collect();
        let err = Command::new(&command[0])
            .args(&command[1..])
            .current_dir(&parsed.worktree)
            .env_clear()
            .envs(&scrub_child_env(&env_map))
            .exec();
        eprintln!("ERROR: exec failed: {err}");
        ExitCode::FAILURE
    }

    #[cfg(not(all(target_os = "linux", feature = "jail")))]
    {
        let _ = (
            parsed.allow_loopback_port,
            parsed.allow_loopback_bind,
            parsed.allow_network_bind,
            parsed.allow_network_inbound,
            parsed.allow_udp,
            parsed.restrict_socket_umask,
        );
        let provider = LocalSandboxProvider::new(parsed.strict);
        let spec = SandboxSpec {
            session_id: SessionId([0u8; 16]),
            requested_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            worktree_root: parsed.worktree,
            read_only_mounts: parsed.read_only_mounts,
            command,
            clean_env: BTreeMap::new(),
            wall_timeout: Duration::from_secs(60),
            memory_limit_bytes: 512 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 64,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: parsed.writable_dirs,
            allow_unix_socket_dir: parsed.allow_unix_socket_dir,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        match provider.spawn(&spec) {
            Ok(handle) => match provider.wait_child(&handle) {
                Ok(code) => {
                    if let Ok(byte) = u8::try_from(code) {
                        ExitCode::from(byte)
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::FAILURE
            }
        }
    }
}

fn run_room_b_wrap(room_a_deny: Option<&str>, command: &[String]) -> ExitCode {
    let raw = match room_a_deny
        .map(str::to_owned)
        .or_else(|| std::env::var("SRX_ROOM_A_DIR").ok())
    {
        Some(v) if !v.trim().is_empty() => v,
        _ => {
            eprintln!("ERROR: --room-b-wrap requires --room-a-deny <path> or SRX_ROOM_A_DIR.");
            return ExitCode::FAILURE;
        }
    };
    let profile = match srx_sandbox_sys::generate_room_b_agent_sbpl_profile(&raw) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };
    #[cfg(target_os = "macos")]
    {
        if !std::path::Path::new("/usr/bin/sandbox-exec").is_file() {
            eprintln!("ERROR: /usr/bin/sandbox-exec is unavailable on this host.");
            return ExitCode::FAILURE;
        }
        let status = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .arg("--")
            .arg(&command[0])
            .args(&command[1..])
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .status();
        match status {
            Ok(s) => s
                .code()
                .and_then(|c| u8::try_from(c).ok())
                .map_or(ExitCode::FAILURE, ExitCode::from),
            Err(err) => {
                eprintln!("ERROR: sandbox-exec failed: {err}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (profile, command);
        eprintln!("ERROR: --room-b-wrap requires macOS Seatbelt (/usr/bin/sandbox-exec).");
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_jail_flags, validate_jail_command, validate_jail_path_syntax};

    #[test]
    fn parses_room_b_wrap_and_room_a_deny() -> Result<(), Box<dyn std::error::Error>> {
        let parsed = parse_jail_flags(&[
            "--room-b-wrap".to_owned(),
            "--room-a-deny".to_owned(),
            "/tmp/room-a".to_owned(),
        ])?;
        assert!(parsed.room_b_wrap);
        assert_eq!(parsed.room_a_deny.as_deref(), Some("/tmp/room-a"));
        assert!(
            parse_jail_flags(&[
                "--room-b-wrap".to_owned(),
                "--room-a-deny".to_owned(),
                "/a".to_owned(),
                "--room-a-deny".to_owned(),
                "/b".to_owned(),
            ])
            .is_err()
        );
        assert!(parse_jail_flags(&["--room-a-deny".to_owned(), "/tmp/room-a".to_owned()]).is_err());
        assert!(
            parse_jail_flags(&[
                "--room-b-wrap".to_owned(),
                "--worktree".to_owned(),
                "/tmp".to_owned(),
                "--room-a-deny".to_owned(),
                "/tmp/room-a".to_owned(),
            ])
            .is_err()
        );
        assert!(
            parse_jail_flags(&[
                "--room-b-wrap".to_owned(),
                "--strict-airgap".to_owned(),
                "--room-a-deny".to_owned(),
                "/tmp/room-a".to_owned(),
            ])
            .is_err()
        );
        assert!(
            parse_jail_flags(&[
                "--room-b-wrap".to_owned(),
                "--room-a-deny".to_owned(),
                "--strict-airgap".to_owned(),
            ])
            .is_err()
        );
        assert!(
            parse_jail_flags(&[
                "--room-b-wrap".to_owned(),
                "--room-a-deny".to_owned(),
                "/tmp/bad\u{202e}".to_owned(),
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn parses_allow_loopback_port_and_rejects_zero_or_duplicate()
    -> Result<(), Box<dyn std::error::Error>> {
        let parsed = parse_jail_flags(&[
            "--worktree".to_owned(),
            ".".to_owned(),
            "--allow-loopback-port".to_owned(),
            "8080".to_owned(),
        ])?;
        assert_eq!(parsed.allow_loopback_port, Some(8080));

        assert!(parse_jail_flags(&["--allow-loopback-port".to_owned(), "0".to_owned()]).is_err());
        assert!(
            parse_jail_flags(&["--allow-loopback-port".to_owned(), "notaport".to_owned()]).is_err()
        );
        assert!(
            parse_jail_flags(&[
                "--allow-loopback-port".to_owned(),
                "8080".to_owned(),
                "--allow-loopback-port".to_owned(),
                "8081".to_owned(),
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn jail_path_and_command_validators_reject_traversal_tags_and_nul() {
        assert!(validate_jail_path_syntax("../escape", "--worktree").is_err());
        assert!(validate_jail_path_syntax("dir\u{E0001}", "--worktree").is_err());
        assert!(validate_jail_path_syntax(" /tmp", "--worktree").is_err());
        assert!(validate_jail_path_syntax(".", "--worktree").is_ok());

        assert!(validate_jail_command(&[]).is_err());
        assert!(validate_jail_command(&["/bin/sh\u{202E}".to_owned()]).is_err());
        assert!(validate_jail_command(&["echo".to_owned(), "a\0b".to_owned()]).is_err());
        assert!(validate_jail_command(&["echo".to_owned(), "ok".to_owned()]).is_ok());
    }
}
