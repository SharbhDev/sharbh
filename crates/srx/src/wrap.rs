//! Fail-closed CLI sandbox wrapper (`srx wrap`).
//!
//! Strips ambient provider keys and loader/proxy variables, confines the target
//! command inside the host OS sandbox (`srx-sandbox` / `srx-jail`), propagates
//! its exit code, and emits optional `sharbh.wrap-receipt/v1` JSON receipts.
//!
//! Security boundary: never reads, stores, or prints environment variable values
//! or raw command arguments in receipts or summaries — only key names, counts,
//! canonicalized safe paths, and the program name.

use crate::airgap::strip_terminal_hazards;
use crate::audit::is_unsafe_path_char;
use crate::scan::PROVIDER_ENV_KEYS;
use clap::Args;
use serde::Serialize;
use srx_proto::{EgressTier, SandboxTier, SessionId};
use srx_sandbox::{EgressEnforcement, LocalSandboxProvider, SandboxProvider, SandboxSpec};
use srx_sandbox_sys::{is_blocked_env_key, scrub_child_env};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const WRAP_SCHEMA: &str = "sharbh.wrap-receipt/v1";
const MAX_RO_MOUNTS: usize = 64;
const MAX_ALLOW_ENV: usize = 64;
const DEFAULT_WALL_TIMEOUT: Duration = Duration::from_secs(3600);

#[cfg(unix)]
const SAFE_BASELINE_ENV_KEYS: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "TZ",
    "TMPDIR",
];

#[cfg(windows)]
const SAFE_BASELINE_ENV_KEYS: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PROCESSOR_ARCHITECTURE",
];

const AIRGAP_BLOCKED_EGRESS_ENV_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "OPENAI_BASE_URL",
    "ANTHROPIC_BASE_URL",
    "GEMINI_API_BASE",
    "OLLAMA_HOST",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
];

/// CLI arguments for `srx wrap`.
#[derive(Debug, Args)]
pub struct WrapArgs {
    /// Workspace directory confined as read-write inside the sandbox.
    #[arg(long, default_value = ".")]
    pub workdir: PathBuf,
    /// Opt into InternetRelay egress (allow outbound network); default is AirgapLocal.
    #[arg(long, conflicts_with = "strict_airgap")]
    pub allow_net: bool,
    /// Fail closed unless the host backend can enforce strict airgap alone.
    #[arg(long, conflicts_with = "allow_net")]
    pub strict_airgap: bool,
    /// Explicit non-secret parent environment variable name to forward (repeatable).
    #[arg(long = "allow-env", value_name = "NAME")]
    pub allow_env: Vec<String>,
    /// Extra read-only file or directory mount inside the sandbox (repeatable).
    #[arg(long = "read-only-mount", value_name = "PATH")]
    pub read_only_mounts: Vec<PathBuf>,
    /// Optional directory holding sibling `srx-jail` binary (used on Linux when present).
    #[arg(long)]
    pub bin_dir: Option<PathBuf>,
    /// Override daemon state directory storing UserGlobal confinement acknowledgments.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Record one-time UserGlobal acknowledgment for BestEffort OS confinement.
    #[arg(long)]
    pub acknowledge_best_effort: bool,
    /// Print the containment plan and exit 0 without spawning the target command.
    #[arg(long)]
    pub dry_run: bool,
    /// Emit `sharbh.wrap-receipt/v1` JSON (stdout on --dry-run, stderr on live runs).
    #[arg(long)]
    pub json: bool,
    /// Write `sharbh.wrap-receipt/v1` JSON receipt to a regular non-symlink file.
    #[arg(long)]
    pub receipt: Option<PathBuf>,
    /// Suppress the one-line stderr containment summary banner on live runs.
    #[arg(long)]
    pub quiet: bool,
    /// Target command and arguments to run inside the sandbox (after `--`).
    #[arg(
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "COMMAND"
    )]
    pub command: Vec<String>,
}

/// Structured containment receipt emitted by `srx wrap` (`sharbh.wrap-receipt/v1`).
///
/// Never stores environment variable values or command arguments (`command[1..]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WrapReceipt {
    pub schema: &'static str,
    pub mode: &'static str,
    pub os: String,
    pub arch: String,
    pub backend_id: String,
    pub sandbox_tier: String,
    pub egress_tier: String,
    pub egress_enforcement: String,
    pub can_enforce_airgap_alone: bool,
    pub best_effort_acknowledged: bool,
    pub strict_airgap: bool,
    pub via_jail_helper: bool,
    pub workdir: String,
    pub program: String,
    pub arg_count: usize,
    pub read_only_mounts: Vec<String>,
    pub forwarded_env_keys: Vec<String>,
    pub scrubbed_secret_env_keys: Vec<String>,
    pub omitted_ambient_env_count: usize,
    pub residual_risk_note: Option<String>,
    pub exit_code: Option<i32>,
}

#[derive(Debug, PartialEq, Eq)]
struct ConfinedEnv {
    clean_env: BTreeMap<String, String>,
    forwarded_keys: Vec<String>,
    scrubbed_secret_keys: Vec<String>,
    omitted_ambient_count: usize,
}

fn is_secret_or_blocked_key(key: &str) -> bool {
    is_blocked_env_key(key)
        || PROVIDER_ENV_KEYS
            .iter()
            .any(|p| p.eq_ignore_ascii_case(key))
}

fn is_airgap_egress_key(key: &str) -> bool {
    AIRGAP_BLOCKED_EGRESS_ENV_KEYS
        .iter()
        .any(|p| p.eq_ignore_ascii_case(key))
}

fn is_safe_baseline_key(key: &str) -> bool {
    #[cfg(windows)]
    {
        SAFE_BASELINE_ENV_KEYS
            .iter()
            .any(|b| b.eq_ignore_ascii_case(key))
    }
    #[cfg(not(windows))]
    {
        SAFE_BASELINE_ENV_KEYS.contains(&key)
    }
}

fn key_matches_allowlist(key: &str, allow_env: &[String]) -> bool {
    #[cfg(windows)]
    {
        allow_env.iter().any(|a| a.eq_ignore_ascii_case(key))
    }
    #[cfg(not(windows))]
    {
        allow_env.iter().any(|a| a == key)
    }
}

fn validate_allow_env(allow_env: &[String], allow_net: bool) -> Result<Vec<String>, String> {
    if allow_env.len() > MAX_ALLOW_ENV {
        return Err(format!(
            "too many --allow-env entries (max {MAX_ALLOW_ENV})"
        ));
    }
    let mut validated = Vec::with_capacity(allow_env.len());
    for raw in allow_env {
        if raw.is_empty() || raw.contains('=') || raw.chars().any(|c| c.is_ascii_control()) {
            return Err(format!(
                "invalid --allow-env variable name '{}'",
                strip_terminal_hazards(raw)
            ));
        }
        if is_secret_or_blocked_key(raw) {
            return Err(format!(
                "refusing to forward blocked secret or loader env key '{}'",
                strip_terminal_hazards(raw)
            ));
        }
        if !allow_net && is_airgap_egress_key(raw) {
            return Err(format!(
                "refusing to forward egress/proxy env key '{}' in AirgapLocal mode (pass --allow-net if required)",
                strip_terminal_hazards(raw)
            ));
        }
        validated.push(raw.clone());
    }
    Ok(validated)
}

fn build_confined_env(
    parent_env: &[(String, String)],
    allow_env: &[String],
    allow_net: bool,
) -> Result<ConfinedEnv, String> {
    let validated_allow = validate_allow_env(allow_env, allow_net)?;
    let mut raw_clean = BTreeMap::new();
    let mut scrubbed_secret_keys = BTreeSet::new();
    let mut omitted_ambient_count = 0usize;

    for (key, value) in parent_env {
        if is_secret_or_blocked_key(key) || (!allow_net && is_airgap_egress_key(key)) {
            scrubbed_secret_keys.insert(key.clone());
            continue;
        }
        if (is_safe_baseline_key(key) || key_matches_allowlist(key, &validated_allow))
            && !value.contains('\0')
        {
            raw_clean.insert(key.clone(), value.clone());
        } else {
            omitted_ambient_count = omitted_ambient_count.saturating_add(1);
        }
    }

    let clean_env = scrub_child_env(&raw_clean);
    let forwarded_keys: Vec<String> = clean_env.keys().cloned().collect();
    let scrubbed_secret_keys: Vec<String> = scrubbed_secret_keys.into_iter().collect();

    Ok(ConfinedEnv {
        clean_env,
        forwarded_keys,
        scrubbed_secret_keys,
        omitted_ambient_count,
    })
}

fn has_unsafe_path_chars(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.is_empty() || raw.chars().any(is_unsafe_path_char)
}

fn validate_workdir(workdir: &Path) -> Result<PathBuf, String> {
    if has_unsafe_path_chars(workdir) {
        return Err("--workdir path is empty or contains unsafe control characters".to_owned());
    }
    let meta = fs::symlink_metadata(workdir).map_err(|e| {
        format!(
            "cannot inspect --workdir '{}': {e}",
            strip_terminal_hazards(&workdir.to_string_lossy())
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked --workdir '{}'",
            strip_terminal_hazards(&workdir.to_string_lossy())
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "--workdir '{}' is not a directory",
            strip_terminal_hazards(&workdir.to_string_lossy())
        ));
    }
    fs::canonicalize(workdir).map_err(|e| {
        format!(
            "cannot canonicalize --workdir '{}': {e}",
            strip_terminal_hazards(&workdir.to_string_lossy())
        )
    })
}

fn resolve_executable_path(program: &str, clean_env: &BTreeMap<String, String>) -> Option<PathBuf> {
    let as_path = Path::new(program);
    let has_sep = program.contains('/') || program.contains('\\');
    if has_sep {
        if as_path.is_file() {
            return fs::canonicalize(as_path).ok();
        }
        return None;
    }
    let path_var = clean_env
        .get("PATH")
        .map(std::ffi::OsString::from)
        .or_else(|| std::env::var_os("PATH"))?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return fs::canonicalize(&candidate).ok();
        }
        #[cfg(windows)]
        {
            if let Some(pathext) = clean_env.get("PATHEXT") {
                for ext in pathext.split(';') {
                    let trimmed = ext.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let with_ext = dir.join(format!("{program}{trimmed}"));
                    if with_ext.is_file() {
                        return fs::canonicalize(&with_ext).ok();
                    }
                }
            }
        }
    }
    None
}

fn is_system_ro_prefix(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        for prefix in ["/usr", "/bin", "/System", "/Library"] {
            if dir.starts_with(prefix) {
                return true;
            }
        }
        dir == Path::new("/")
    }
    #[cfg(not(unix))]
    {
        dir.parent().is_none()
    }
}

fn resolve_read_only_mounts(
    requested: &[PathBuf],
    canon_workdir: &Path,
    program: &str,
    clean_env: &BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    if requested.len() > MAX_RO_MOUNTS {
        return Err(format!(
            "too many --read-only-mount entries (max {MAX_RO_MOUNTS})"
        ));
    }
    let mut mounts = Vec::new();
    let mut seen = BTreeSet::new();

    for path in requested {
        if has_unsafe_path_chars(path) {
            return Err(
                "--read-only-mount path is empty or contains unsafe control characters".to_owned(),
            );
        }
        let meta = fs::symlink_metadata(path).map_err(|e| {
            format!(
                "cannot inspect --read-only-mount '{}': {e}",
                strip_terminal_hazards(&path.to_string_lossy())
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked --read-only-mount '{}'",
                strip_terminal_hazards(&path.to_string_lossy())
            ));
        }
        if !meta.file_type().is_file() && !meta.file_type().is_dir() {
            return Err(format!(
                "--read-only-mount '{}' must be a regular file or directory",
                strip_terminal_hazards(&path.to_string_lossy())
            ));
        }
        let canonical = fs::canonicalize(path).map_err(|e| {
            format!(
                "cannot canonicalize --read-only-mount '{}': {e}",
                strip_terminal_hazards(&path.to_string_lossy())
            )
        })?;
        let s = canonical.to_string_lossy().into_owned();
        if seen.insert(s.clone()) {
            mounts.push(s);
        }
    }

    // Auto-mount the canonical parent directory of the target executable as read-only so
    // Homebrew, Cargo target/, and user-local binaries run cleanly under macOS Seatbelt.
    if mounts.len() < MAX_RO_MOUNTS
        && let Some(exe_path) = resolve_executable_path(program, clean_env)
        && let Some(parent) = exe_path.parent()
        && !is_system_ro_prefix(parent)
        && !parent.starts_with(canon_workdir)
        && parent.is_dir()
    {
        let s = parent.to_string_lossy().into_owned();
        if seen.insert(s.clone()) {
            mounts.push(s);
        }
    }

    Ok(mounts)
}

fn validate_command(command: &[String]) -> Result<(), String> {
    let Some((program, args)) = command.split_first() else {
        return Err("missing command after '--'".to_owned());
    };
    if program.is_empty() || program.contains('\0') {
        return Err("command program must be non-empty and contain no NUL bytes".to_owned());
    }
    if args.iter().any(|a| a.contains('\0')) {
        return Err("command arguments must not contain NUL bytes".to_owned());
    }
    Ok(())
}

fn validate_and_write_receipt(path: &Path, receipt: &WrapReceipt) -> Result<(), String> {
    if has_unsafe_path_chars(path) || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(
            "--receipt path is empty, traverses '..', or contains unsafe characters".to_owned(),
        );
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || meta.file_type().is_dir())
    {
        return Err(format!(
            "refusing to write --receipt to symlink or directory '{}'",
            strip_terminal_hazards(&path.to_string_lossy())
        ));
    }
    let payload = serde_json::to_vec_pretty(receipt)
        .map_err(|e| format!("failed to serialize wrap receipt: {e}"))?;

    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        opts.custom_flags(crate::audit::unix_o_nofollow());
    }
    let mut file = opts.open(path).map_err(|e| {
        format!(
            "failed to open --receipt '{}': {e}",
            strip_terminal_hazards(&path.to_string_lossy())
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to restrict --receipt permissions to 0600: {e}"))?;
    }
    file.write_all(&payload)
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|e| format!("failed to write --receipt: {e}"))?;
    Ok(())
}

fn egress_enforcement_str(tier: EgressEnforcement) -> &'static str {
    match tier {
        EgressEnforcement::Strict => "enforced",
        EgressEnforcement::BestEffort => "tier_limited_best_effort",
        EgressEnforcement::None => "none",
    }
}

fn print_dry_run_text(receipt: &WrapReceipt) {
    println!(
        "srx wrap (dry-run): backend={} sandbox_tier={} egress={} enforcement={} airgap_alone={}",
        receipt.backend_id,
        receipt.sandbox_tier,
        receipt.egress_tier,
        receipt.egress_enforcement,
        receipt.can_enforce_airgap_alone,
    );
    println!("  workdir: {}", receipt.workdir);
    println!(
        "  program: {} ({} arg(s))",
        receipt.program, receipt.arg_count
    );
    if !receipt.read_only_mounts.is_empty() {
        println!(
            "  read_only_mounts: {}",
            receipt.read_only_mounts.join(", ")
        );
    }
    println!(
        "  forwarded_env_keys ({}): {}",
        receipt.forwarded_env_keys.len(),
        if receipt.forwarded_env_keys.is_empty() {
            "(none)".to_owned()
        } else {
            receipt.forwarded_env_keys.join(", ")
        }
    );
    println!(
        "  scrubbed_secret_env_keys ({}): {}",
        receipt.scrubbed_secret_env_keys.len(),
        if receipt.scrubbed_secret_env_keys.is_empty() {
            "(none)".to_owned()
        } else {
            receipt.scrubbed_secret_env_keys.join(", ")
        }
    );
    println!(
        "  omitted_ambient_env_count: {}",
        receipt.omitted_ambient_env_count
    );
    if let Some(ref note) = receipt.residual_risk_note {
        println!("  note: {note}");
    }
}

#[cfg(target_os = "linux")]
fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

#[cfg(target_os = "linux")]
fn resolve_jail_bin(bin_dir: Option<&Path>) -> Result<Option<PathBuf>, String> {
    let fname = "srx-jail";
    if let Some(dir) = bin_dir {
        if has_unsafe_path_chars(dir) || dir.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err("--bin-dir path is empty, traverses '..', or contains unsafe chars".into());
        }
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("cannot stat --bin-dir '{}': {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err("--bin-dir must be a regular non-symlink directory".into());
        }
        let direct = dir.join(fname);
        if is_regular_non_symlink_file(&direct) {
            return Ok(Some(direct));
        }
        if let Some(parent) = dir.parent() {
            let libexec = parent.join("libexec").join("sharbh").join(fname);
            if is_regular_non_symlink_file(&libexec) {
                return Ok(Some(libexec));
            }
        }
        return Ok(None);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let direct = parent.join(fname);
        if is_regular_non_symlink_file(&direct) {
            return Ok(Some(direct));
        }
        if let Some(grand) = parent.parent() {
            let libexec = grand.join("libexec").join("sharbh").join(fname);
            if is_regular_non_symlink_file(&libexec) {
                return Ok(Some(libexec));
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(fname);
            if is_regular_non_symlink_file(&candidate) {
                return Ok(Some(candidate));
            }
        }
    }
    Ok(None)
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    if code == 0 {
        ExitCode::SUCCESS
    } else if let Ok(byte) = u8::try_from(code) {
        ExitCode::from(byte)
    } else {
        ExitCode::FAILURE
    }
}

fn run_wrap(args: WrapArgs) -> Result<ExitCode, String> {
    validate_command(&args.command)?;
    let canon_workdir = validate_workdir(&args.workdir)?;
    let canon_workdir_str = canon_workdir.to_string_lossy().into_owned();

    let parent_env: Vec<(String, String)> = std::env::vars().collect();
    let confined = build_confined_env(&parent_env, &args.allow_env, args.allow_net)?;
    let read_only_mounts = resolve_read_only_mounts(
        &args.read_only_mounts,
        &canon_workdir,
        &args.command[0],
        &confined.clean_env,
    )?;

    let provider = LocalSandboxProvider::new(args.strict_airgap);
    let caps = provider.probe_capabilities();
    let doctor = provider.doctor_report();
    let state_dir = args
        .state_dir
        .clone()
        .unwrap_or_else(crate::default_state_dir);
    let egress_tier = if args.allow_net {
        EgressTier::InternetRelay
    } else {
        EgressTier::AirgapLocal
    };
    let egress_label = if args.allow_net {
        "InternetRelay"
    } else {
        "AirgapLocal"
    };

    if args.strict_airgap && !caps.can_enforce_airgap_alone {
        return Err(format!(
            "host sandbox backend '{}' cannot enforce --strict-airgap alone (egress_enforcement={})",
            caps.backend_id,
            egress_enforcement_str(caps.egress_enforcement)
        ));
    }

    let safe_workdir = strip_terminal_hazards(&canon_workdir_str);
    let safe_program = strip_terminal_hazards(&args.command[0]);
    let safe_mounts: Vec<String> = read_only_mounts
        .iter()
        .map(|m| strip_terminal_hazards(m))
        .collect();
    let safe_forwarded: Vec<String> = confined
        .forwarded_keys
        .iter()
        .map(|k| strip_terminal_hazards(k))
        .collect();
    let safe_scrubbed: Vec<String> = confined
        .scrubbed_secret_keys
        .iter()
        .map(|k| strip_terminal_hazards(k))
        .collect();
    let residual_risk_note = if caps.egress_enforcement != EgressEnforcement::Strict {
        Some(format!(
            "egress_enforcement={}; same_uid_ptrace_isolated={}",
            egress_enforcement_str(caps.egress_enforcement),
            caps.same_uid_ptrace_isolated
        ))
    } else {
        None
    };

    if args.dry_run {
        let ack_status = crate::confinement_ack::query_best_effort_status(&state_dir, &doctor);
        let receipt = WrapReceipt {
            schema: WRAP_SCHEMA,
            mode: "dry_run",
            os: doctor.os,
            arch: doctor.arch,
            backend_id: caps.backend_id,
            sandbox_tier: format!("{:?}", caps.tier),
            egress_tier: egress_label.to_owned(),
            egress_enforcement: egress_enforcement_str(caps.egress_enforcement).to_owned(),
            can_enforce_airgap_alone: caps.can_enforce_airgap_alone,
            best_effort_acknowledged: ack_status.acknowledged,
            strict_airgap: args.strict_airgap,
            via_jail_helper: false,
            workdir: safe_workdir,
            program: safe_program,
            arg_count: args.command.len().saturating_sub(1),
            read_only_mounts: safe_mounts,
            forwarded_env_keys: safe_forwarded,
            scrubbed_secret_env_keys: safe_scrubbed,
            omitted_ambient_env_count: confined.omitted_ambient_count,
            residual_risk_note,
            exit_code: None,
        };
        if let Some(ref receipt_path) = args.receipt {
            validate_and_write_receipt(receipt_path, &receipt)?;
        }
        if args.json {
            let text = serde_json::to_string_pretty(&receipt)
                .map_err(|e| format!("failed to serialize wrap receipt: {e}"))?;
            println!("{text}");
        } else {
            print_dry_run_text(&receipt);
        }
        return Ok(ExitCode::SUCCESS);
    }

    let interactive_tty = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let ack_outcome = crate::confinement_ack::ensure_best_effort_acknowledged(
        &state_dir,
        &doctor,
        interactive_tty,
        args.acknowledge_best_effort,
    )?;
    let best_effort_acknowledged = !matches!(
        ack_outcome,
        crate::confinement_ack::BestEffortGateOutcome::NotRequired
    );

    if !args.quiet {
        eprintln!(
            "srx wrap: backend={} egress={} scrubbed_secrets={} forwarded_env={} workdir={}",
            caps.backend_id,
            egress_label,
            safe_scrubbed.len(),
            safe_forwarded.len(),
            safe_workdir
        );
    }

    let private_tmp = PrivateWrapTempDir::create()?;
    let tmp_str = private_tmp.path.to_string_lossy().into_owned();
    let mut run_env = confined.clean_env.clone();
    let writable_dirs = apply_private_tmpdir_env(&mut run_env, &canon_workdir_str, &tmp_str);

    #[cfg(target_os = "linux")]
    let (exit_code, via_jail_helper, run_note) = {
        let jail_bin = resolve_jail_bin(args.bin_dir.as_deref())?;
        if let Some(jail_path) = jail_bin {
            let mut cmd = std::process::Command::new(&jail_path);
            cmd.arg("--worktree").arg(&canon_workdir_str);
            if !args.allow_net && caps.can_enforce_airgap_alone {
                cmd.arg("--strict-airgap");
            }
            for mount in &read_only_mounts {
                cmd.arg("--read-only-mount").arg(mount);
            }
            for wdir in &writable_dirs {
                cmd.arg("--writable-dir").arg(wdir);
            }
            cmd.arg("--").args(&args.command);
            cmd.env_clear().envs(&run_env);
            let status = cmd
                .status()
                .map_err(|e| format!("failed to launch srx-jail '{}': {e}", jail_path.display()))?;
            (status.code().unwrap_or(1), true, residual_risk_note)
        } else if args.strict_airgap {
            return Err(
                "srx-jail helper not found; required for --strict-airgap on Linux".to_owned(),
            );
        } else {
            let spec = SandboxSpec {
                session_id: SessionId([0u8; 16]),
                requested_tier: SandboxTier::Tier2OsSandbox,
                egress_tier,
                worktree_root: canon_workdir_str.clone(),
                read_only_mounts: read_only_mounts.clone(),
                command: args.command.clone(),
                clean_env: run_env,
                wall_timeout: DEFAULT_WALL_TIMEOUT,
                memory_limit_bytes: 0,
                cpu_quota_percent: 100,
                max_pids: 256,
                local_ca_bundle_path: None,
                proxy_listen_addr: None,
                writable_dirs,
                allow_unix_socket_dir: None,
                inherit_handles: Vec::new(),
                allow_debugger: false,
            };
            let handle = provider
                .spawn(&spec)
                .map_err(|e| format!("sandbox spawn failed: {e}"))?;
            let code = provider
                .wait_child(&handle)
                .map_err(|e| format!("sandbox wait failed: {e}"))?;
            (
                code,
                false,
                handle.residual_risk_note.or(residual_risk_note),
            )
        }
    };

    #[cfg(not(target_os = "linux"))]
    let (exit_code, via_jail_helper, run_note) = {
        let _ = &args.bin_dir;
        let spec = SandboxSpec {
            session_id: SessionId([0u8; 16]),
            requested_tier: SandboxTier::Tier2OsSandbox,
            egress_tier,
            worktree_root: canon_workdir_str.clone(),
            read_only_mounts: read_only_mounts.clone(),
            command: args.command.clone(),
            clean_env: run_env,
            wall_timeout: DEFAULT_WALL_TIMEOUT,
            memory_limit_bytes: 0,
            cpu_quota_percent: 100,
            max_pids: 256,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs,
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let handle = provider
            .spawn(&spec)
            .map_err(|e| format!("sandbox spawn failed: {e}"))?;
        let code = provider
            .wait_child(&handle)
            .map_err(|e| format!("sandbox wait failed: {e}"))?;
        (
            code,
            false,
            handle.residual_risk_note.or(residual_risk_note),
        )
    };
    drop(private_tmp);

    let receipt = WrapReceipt {
        schema: WRAP_SCHEMA,
        mode: "executed",
        os: doctor.os,
        arch: doctor.arch,
        backend_id: caps.backend_id,
        sandbox_tier: format!("{:?}", caps.tier),
        egress_tier: egress_label.to_owned(),
        egress_enforcement: egress_enforcement_str(caps.egress_enforcement).to_owned(),
        can_enforce_airgap_alone: caps.can_enforce_airgap_alone,
        best_effort_acknowledged,
        strict_airgap: args.strict_airgap,
        via_jail_helper,
        workdir: safe_workdir,
        program: safe_program,
        arg_count: args.command.len().saturating_sub(1),
        read_only_mounts: safe_mounts,
        forwarded_env_keys: safe_forwarded,
        scrubbed_secret_env_keys: safe_scrubbed,
        omitted_ambient_env_count: confined.omitted_ambient_count,
        residual_risk_note: run_note,
        exit_code: Some(exit_code),
    };
    if let Some(ref receipt_path) = args.receipt {
        validate_and_write_receipt(receipt_path, &receipt)?;
    }
    if args.json {
        let text = serde_json::to_string_pretty(&receipt)
            .map_err(|e| format!("failed to serialize wrap receipt: {e}"))?;
        eprintln!("{text}");
    }

    Ok(exit_code_from_i32(exit_code))
}

/// Entrypoint for `srx wrap`.
pub fn cmd_wrap(args: WrapArgs) -> ExitCode {
    match run_wrap(args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_confined_env_strips_provider_and_egress_keys_by_default() -> Result<(), String> {
        let parent = vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("TERM".to_owned(), "xterm-256color".to_owned()),
            ("OPENAI_API_KEY".to_owned(), "sk-sentinel-1".to_owned()),
            ("ANTHROPIC_API_KEY".to_owned(), "sk-sentinel-2".to_owned()),
            ("GITHUB_TOKEN".to_owned(), "ghp-sentinel-3".to_owned()),
            (
                "AWS_SECRET_ACCESS_KEY".to_owned(),
                "aws-sentinel-4".to_owned(),
            ),
            ("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned()),
            (
                "DYLD_INSERT_LIBRARIES".to_owned(),
                "/tmp/evil.dylib".to_owned(),
            ),
            ("HTTPS_PROXY".to_owned(), "http://127.0.0.1:9999".to_owned()),
            ("RANDOM_USER_VAR".to_owned(), "ignored".to_owned()),
        ];

        let result = build_confined_env(&parent, &[], false)?;
        #[cfg(unix)]
        {
            assert_eq!(
                result.forwarded_keys,
                vec!["PATH".to_owned(), "TERM".to_owned()]
            );
            assert_eq!(result.omitted_ambient_count, 1);
        }
        #[cfg(windows)]
        {
            assert_eq!(result.forwarded_keys, vec!["PATH".to_owned()]);
            assert_eq!(result.omitted_ambient_count, 2);
        }
        for expected in [
            "ANTHROPIC_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "DYLD_INSERT_LIBRARIES",
            "GITHUB_TOKEN",
            "HTTPS_PROXY",
            "LD_PRELOAD",
            "OPENAI_API_KEY",
        ] {
            assert!(
                result.scrubbed_secret_keys.iter().any(|k| k == expected),
                "missing scrubbed key {expected}: {:?}",
                result.scrubbed_secret_keys
            );
            assert!(
                !result.clean_env.contains_key(expected),
                "blocked key {expected} leaked into clean_env"
            );
        }
        assert!(!result.clean_env.contains_key("RANDOM_USER_VAR"));
        Ok(())
    }

    #[test]
    fn allow_env_forwards_safe_vars_and_rejects_secrets_and_airgap_egress() -> Result<(), String> {
        let parent = vec![
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("RUST_LOG".to_owned(), "info".to_owned()),
            ("HTTPS_PROXY".to_owned(), "http://127.0.0.1:8080".to_owned()),
        ];

        let allowed = build_confined_env(&parent, &["RUST_LOG".to_owned()], false)?;
        assert_eq!(
            allowed.clean_env.get("RUST_LOG").map(String::as_str),
            Some("info")
        );
        assert!(!allowed.clean_env.contains_key("HTTPS_PROXY"));
        assert!(
            allowed
                .scrubbed_secret_keys
                .iter()
                .any(|k| k == "HTTPS_PROXY")
        );

        assert!(build_confined_env(&parent, &["OPENAI_API_KEY".to_owned()], false).is_err());
        assert!(build_confined_env(&parent, &["LD_PRELOAD".to_owned()], false).is_err());
        assert!(build_confined_env(&parent, &["HTTPS_PROXY".to_owned()], false).is_err());

        let with_net = build_confined_env(&parent, &["HTTPS_PROXY".to_owned()], true)?;
        assert_eq!(
            with_net.clean_env.get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:8080")
        );
        Ok(())
    }

    #[test]
    fn private_wrap_tmpdir_creates_canonical_0700_dir_sets_env_and_cleans_up_on_drop()
    -> Result<(), String> {
        let tmp = PrivateWrapTempDir::create()?;
        let path = tmp.path.clone();
        assert!(path.is_dir());
        assert_eq!(fs::canonicalize(&path).map_err(|e| e.to_string())?, path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
        let mut env = BTreeMap::new();
        let tmp_str = path.to_string_lossy().into_owned();
        let writable = apply_private_tmpdir_env(&mut env, "/work/repo", &tmp_str);
        assert_eq!(writable, vec!["/work/repo".to_owned(), tmp_str.clone()]);
        assert_eq!(
            env.get("TMPDIR").map(String::as_str),
            Some(tmp_str.as_str())
        );
        assert_eq!(env.get("TMP").map(String::as_str), Some(tmp_str.as_str()));
        assert_eq!(env.get("TEMP").map(String::as_str), Some(tmp_str.as_str()));
        drop(tmp);
        assert!(!path.exists());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_wrap_sandbox_allows_mktemp_inside_private_tmpdir() -> Result<(), String> {
        let work = PrivateWrapTempDir::create()?;
        let tmp = PrivateWrapTempDir::create()?;
        let work_str = work.path.to_string_lossy().into_owned();
        let tmp_str = tmp.path.to_string_lossy().into_owned();
        let mut clean_env = BTreeMap::new();
        clean_env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
        let writable_dirs = apply_private_tmpdir_env(&mut clean_env, &work_str, &tmp_str);
        let provider = LocalSandboxProvider::new(false);
        let spec = SandboxSpec {
            session_id: SessionId([0u8; 16]),
            requested_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            worktree_root: work_str,
            read_only_mounts: Vec::new(),
            command: vec!["/usr/bin/mktemp".to_owned()],
            clean_env,
            wall_timeout: Duration::from_secs(10),
            memory_limit_bytes: 0,
            cpu_quota_percent: 100,
            max_pids: 64,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs,
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let handle = provider
            .spawn(&spec)
            .map_err(|e| format!("sandbox spawn failed: {e}"))?;
        let code = provider
            .wait_child(&handle)
            .map_err(|e| format!("sandbox wait failed: {e}"))?;
        assert_eq!(code, 0, "mktemp must succeed inside private TMPDIR");
        Ok(())
    }
}

struct PrivateWrapTempDir {
    path: PathBuf,
}

impl PrivateWrapTempDir {
    fn create() -> Result<Self, String> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for _ in 0..16 {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("srx-wrap-{pid}-{nanos}-{seq}"));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => {
                    let canonical = fs::canonicalize(&candidate).unwrap_or(candidate);
                    return Ok(Self { path: canonical });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!("failed to create private wrap temp dir: {e}"));
                }
            }
        }
        Err("failed to allocate unique private wrap temp dir after 16 attempts".to_owned())
    }
}

impl Drop for PrivateWrapTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn apply_private_tmpdir_env(
    clean_env: &mut BTreeMap<String, String>,
    workdir: &str,
    tmpdir: &str,
) -> Vec<String> {
    clean_env.insert("TMPDIR".to_owned(), tmpdir.to_owned());
    clean_env.insert("TMP".to_owned(), tmpdir.to_owned());
    clean_env.insert("TEMP".to_owned(), tmpdir.to_owned());
    // Include both workdir and tmpdir: Seatbelt and Landlock keep worktree_root
    // read-only whenever `writable_dirs` is non-empty.
    vec![workdir.to_owned(), tmpdir.to_owned()]
}
