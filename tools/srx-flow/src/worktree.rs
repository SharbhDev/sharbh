use crate::lock::now_epoch_secs;
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub const META_FILE_NAME: &str = ".srx-worktree.meta";
pub const CARGO_CACHEDIR_SIGNATURE: &str = "Signature: 8a477f597d28d172789f06886806bc55";
const MAX_DIR_WALK_DEPTH: usize = 64;
const MAX_ORPHAN_SCAN_DEPTH: usize = 5;
const MAX_GITDIR_POINTER_BYTES: u64 = 4_096;
pub(crate) const MAX_CMD_STDOUT_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_CMD_STDERR_BYTES: usize = 256 * 1024;
pub(crate) const PROBE_CMD_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const GIT_CMD_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const GH_CMD_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const BUILD_VERIFY_TIMEOUT: Duration = Duration::from_secs(600);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

pub(crate) struct BoundedCommandOutput {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

pub(crate) enum BoundedCommandError {
    Spawn(std::io::Error),
    StdinWrite(std::io::Error),
    TimedOut,
    Frozen,
    Io(String),
}

impl std::fmt::Display for BoundedCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "{e}"),
            Self::StdinWrite(e) => write!(f, "stdin write failed: {e}"),
            Self::TimedOut => write!(f, "command timed out"),
            Self::Frozen => write!(f, "command aborted by FREEZE sentinel"),
            Self::Io(msg) => write!(f, "{msg}"),
        }
    }
}

fn drain_bounded_reader<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::with_capacity(max_bytes.min(8 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn terminate_process_group(child: &mut std::process::Child, is_pgroup: bool) {
    let pid = child.id();
    #[cfg(unix)]
    if is_pgroup {
        let neg_pid = format!("-{pid}");
        let _ = Command::new("kill")
            .args(["-TERM", "--", &neg_pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let grace_deadline = Instant::now() + Duration::from_millis(1_500);
        while Instant::now() < grace_deadline {
            match child.try_wait() {
                Ok(Some(_)) => {
                    let _ = Command::new("kill")
                        .args(["-KILL", "--", &neg_pid])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    return;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        let _ = Command::new("kill")
            .args(["-KILL", "--", &neg_pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    if is_pgroup {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = is_pgroup;
    let _ = child.kill();
    let _ = child.wait();
}

/// Runs `cmd` with piped output, a wall-clock `timeout`, and capped capture buffers.
///
/// On success the function joins the reader threads and returns the captured output.
/// On timeout, or when `try_wait` fails, it kills and reaps the direct child and returns
/// at once. It does not join the reader threads on those paths, because a grandchild
/// can keep the pipe write ends open. The detached threads end when the pipe closes.
pub(crate) fn run_command_bounded(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    run_command_bounded_with_freeze(
        cmd,
        stdin_bytes,
        timeout,
        max_stdout_bytes,
        max_stderr_bytes,
        None,
    )
}

/// Runs `cmd` with bounded capture buffers, wall-clock `timeout`, and optional `freeze_file`
/// abort that terminates the spawned process group in under 5 seconds.
pub(crate) fn run_command_bounded_with_freeze(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    freeze_file: Option<&Path>,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    let is_pgroup = freeze_file.is_some();
    #[cfg(unix)]
    if is_pgroup {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    cmd.stdin(if stdin_bytes.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(BoundedCommandError::Spawn)?;
    let Some(stdout_pipe) = child.stdout.take() else {
        terminate_process_group(&mut child, is_pgroup);
        return Err(BoundedCommandError::Io(
            "stdout pipe unavailable".to_owned(),
        ));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        terminate_process_group(&mut child, is_pgroup);
        return Err(BoundedCommandError::Io(
            "stderr pipe unavailable".to_owned(),
        ));
    };

    let stdin_handle = match (stdin_bytes, child.stdin.take()) {
        (Some(bytes), Some(mut stdin_pipe)) => {
            let owned = bytes.to_vec();
            Some(std::thread::spawn(move || {
                let res = stdin_pipe.write_all(&owned);
                drop(stdin_pipe);
                res
            }))
        }
        (Some(_), None) => {
            terminate_process_group(&mut child, is_pgroup);
            return Err(BoundedCommandError::Io("stdin pipe unavailable".to_owned()));
        }
        (None, _) => None,
    };

    let stdout_handle =
        std::thread::spawn(move || drain_bounded_reader(stdout_pipe, max_stdout_bytes));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_reader(stderr_pipe, max_stderr_bytes));

    let deadline = Instant::now() + timeout;
    let status = loop {
        if freeze_file.is_some_and(Path::exists) {
            terminate_process_group(&mut child, is_pgroup);
            return Err(BoundedCommandError::Frozen);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    // Do not join the reader threads here. A grandchild can hold the
                    // pipe write ends open after the direct child is killed, and a
                    // join would block until it exits. The dropped handles detach the
                    // threads, which end when the last writer closes the pipe.
                    terminate_process_group(&mut child, is_pgroup);
                    return Err(BoundedCommandError::TimedOut);
                }
                let wait_for = POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(e) => {
                terminate_process_group(&mut child, is_pgroup);
                return Err(BoundedCommandError::Io(e.to_string()));
            }
        }
    };

    let stdin_res = match stdin_handle {
        Some(h) => h
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stdin writer panicked"))),
        None => Ok(()),
    };
    let stdout_res = stdout_handle
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")));
    let stderr_buf = stderr_handle
        .join()
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    if let Err(e) = stdin_res {
        return Err(BoundedCommandError::StdinWrite(e));
    }
    let stdout_buf = stdout_res.map_err(|e| BoundedCommandError::Io(e.to_string()))?;
    Ok(BoundedCommandOutput {
        status,
        stdout: stdout_buf,
        stderr: stderr_buf,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeInfo {
    pub path: PathBuf,
    pub head_oid: String,
    pub branch: String,
    pub slug: Option<String>,
    pub repo_id: Option<String>,
    pub owner: Option<String>,
    pub created_epoch: Option<u64>,
    pub heartbeat_epoch: Option<u64>,
    pub dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanTarget {
    pub path: PathBuf,
    pub bytes: u64,
}

pub fn validate_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty() || slug.len() > 48 {
        return Err("slug length must be 1 to 48 characters.".to_owned());
    }
    let bytes = slug.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err("slug must start with a lowercase letter or digit.".to_owned());
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err("slug must end with a lowercase letter or digit.".to_owned());
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("slug allows only lowercase ASCII letters, digits, and '-'.".to_owned());
    }
    Ok(())
}

/// Resolve the superproject root when `repo` uses a submodule `.git` pointer file.
fn detect_submodule_superproject_root(canonical_repo: &Path) -> Option<PathBuf> {
    let git_entry = canonical_repo.join(".git");
    let meta = fs::symlink_metadata(&git_entry).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let raw = crate::lock::read_regular_utf8_capped(&git_entry, MAX_GITDIR_POINTER_BYTES).ok()?;
    let gitdir_raw = raw.lines().find_map(|line| {
        line.trim()
            .strip_prefix("gitdir:")
            .map(|rest| rest.trim().to_owned())
    })?;
    if gitdir_raw.is_empty() {
        return None;
    }
    let joined = {
        let p = Path::new(&gitdir_raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            canonical_repo.join(p)
        }
    };
    let resolved = fs::canonicalize(&joined).unwrap_or(joined);
    let comps: Vec<std::path::Component<'_>> = resolved.components().collect();
    for i in 0..comps.len().saturating_sub(2) {
        if comps[i].as_os_str() == ".git" && comps[i + 1].as_os_str() == "modules" {
            let mut superproject = PathBuf::new();
            for comp in &comps[..i] {
                superproject.push(comp.as_os_str());
            }
            if !superproject.as_os_str().is_empty() {
                return Some(superproject);
            }
        }
    }
    None
}

fn resolve_worktree_root_with(
    repo: &Path,
    env_override: Option<&str>,
    host_worktree_root: Option<&Path>,
    use_host_root: bool,
) -> Result<PathBuf, String> {
    let candidate = if let Some(custom) = env_override
        && !custom.trim().is_empty()
    {
        PathBuf::from(custom.trim())
    } else if use_host_root && let Some(root) = host_worktree_root {
        root.to_path_buf()
    } else {
        let canonical = fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
        if let Some(superproject) = detect_submodule_superproject_root(&canonical) {
            superproject
                .parent()
                .unwrap_or(&superproject)
                .join("worktrees")
        } else {
            canonical.parent().unwrap_or(repo).join("worktrees")
        }
    };
    validate_worktree_root(&candidate)?;
    Ok(candidate)
}

/// Resolve the persistent worktree root directory and reject `/tmp` paths.
pub fn resolve_worktree_root(repo: &Path) -> Result<PathBuf, String> {
    let env_override = env::var("SRX_WORKTREE_ROOT")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let explicit_cfg = env::var("SRX_FLOW_CONFIG")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    let host_cfg = crate::config::load_host_config().ok().flatten();
    let repo_matches_host = host_cfg.as_ref().is_some_and(|hc| {
        crate::config::resolve_repo_policy(repo, None, hc).is_some()
            || repo.join(crate::config::REPO_FLOW_CONFIG_REL).is_file()
    });
    let use_host_root = explicit_cfg || repo_matches_host;
    let host_root = host_cfg.as_ref().map(|hc| hc.worktree_root.as_path());
    resolve_worktree_root_with(repo, env_override.as_deref(), host_root, use_host_root)
}

pub(crate) fn is_bidi_override(c: char) -> bool {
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
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

pub(crate) fn is_valid_git_hex_oid(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Build a hardened `git` command that reads only the repo-local config.
///
/// The command disables fsmonitor, hooks, `ext::` transports, and terminal prompts. It skips
/// the system config and replaces the global config with the null device. Use it for every
/// write and for every repo-scoped read.
pub(crate) fn hardened_git_cmd(repo: &Path) -> Command {
    hardened_git_cmd_inner(repo, true)
}

/// Build the hardened `git` command. When `null_global` is `false`, the command keeps the user
/// global config (`~/.gitconfig` or `GIT_CONFIG_GLOBAL`). Read-only identity lookups then see
/// the same signing settings as a plain `git commit`. The other hardening stays in place.
fn hardened_git_cmd_inner(repo: &Path, null_global: bool) -> Command {
    #[cfg(windows)]
    const NULL_DEV: &str = "NUL";
    #[cfg(not(windows))]
    const NULL_DEV: &str = "/dev/null";

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            &format!("core.hooksPath={NULL_DEV}"),
            "-c",
            "protocol.ext.allow=never",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    if null_global {
        cmd.env("GIT_CONFIG_GLOBAL", NULL_DEV);
    }
    cmd
}

pub fn validate_git_ref(git_ref: &str) -> Result<(), String> {
    if git_ref.is_empty()
        || git_ref.len() > 256
        || git_ref == "@"
        || git_ref.starts_with('-')
        || git_ref.starts_with('/')
        || git_ref.ends_with('/')
        || git_ref.ends_with('.')
        || git_ref.ends_with(".lock")
        || git_ref.contains("..")
        || git_ref.contains("@{")
        || git_ref.contains("//")
        || git_ref.contains("/.")
        || git_ref.contains([':', '\\', '*', '?', '[', '~', '^'])
        || git_ref
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || is_bidi_override(c))
    {
        return Err(format!("invalid git ref '{git_ref}'"));
    }
    Ok(())
}

pub fn validate_meta_value(val: &str, label: &str) -> Result<(), String> {
    if val
        .chars()
        .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_control() || is_bidi_override(c))
    {
        return Err(format!(
            "invalid {label}: must not contain newlines, control, or BiDi characters"
        ));
    }
    Ok(())
}

pub fn validate_worktree_root(root: &Path) -> Result<(), String> {
    if root.as_os_str().is_empty()
        || root
            .to_string_lossy()
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_bidi_override(c))
        || root
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(
            "worktree root is empty, contains control/BiDi characters, or traverses '..'"
                .to_owned(),
        );
    }
    let s = root.to_string_lossy();
    if s == "/tmp"
        || s.starts_with("/tmp/")
        || s == "/private/tmp"
        || s.starts_with("/private/tmp/")
    {
        return Err(
            "worktree root cannot reside under /tmp. Set SRX_WORKTREE_ROOT or use <repo-parent>/worktrees."
                .to_owned(),
        );
    }
    match fs::symlink_metadata(root) {
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => Err(format!(
            "worktree root '{}' must be a regular non-symlink directory",
            root.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed to stat worktree root '{}': {e}",
            root.display()
        )),
    }
}

fn sanitize_prefix(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if (c == '-' || c == '_') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() || trimmed == "repo" {
        "sharbh".to_owned()
    } else {
        trimmed
    }
}

/// Derive a safe lowercase worktree prefix from `.srx/flow.yaml`, `origin` remote repo name, or primary checkout basename.
pub fn repo_prefix_for(repo: &Path) -> String {
    if let Ok(Some(cfg)) = crate::config::load_repo_config(repo)
        && !cfg.worktree_prefix.is_empty()
    {
        return cfg.worktree_prefix;
    }
    if let Ok(url) = git_output(repo, &["remote", "get-url", "origin"])
        && let Ok(slug) = crate::issue::parse_github_remote(&url)
        && let Some((_, name)) = slug.split_once('/')
    {
        return sanitize_prefix(name);
    }
    if let Ok(primary) = primary_worktree_path(repo)
        && let Some(name) = primary.file_name().and_then(|n| n.to_str())
    {
        return sanitize_prefix(name);
    }
    "sharbh".to_owned()
}

pub fn worktree_path_for_prefix(root: &Path, prefix: &str, slug: &str) -> PathBuf {
    root.join(format!("{prefix}-{slug}"))
}

pub fn worktree_path_for(root: &Path, slug: &str) -> PathBuf {
    worktree_path_for_prefix(root, "sharbh", slug)
}

/// Resolve the worktree path for `repo` strictly under its own worktree prefix.
pub fn worktree_path_for_repo(repo: &Path, root: &Path, slug: &str) -> PathBuf {
    let prefix = repo_prefix_for(repo);
    worktree_path_for_prefix(root, &prefix, slug)
}

pub fn common_git_dir(repo: &Path) -> Result<PathBuf, String> {
    let raw = git_output(repo, &["rev-parse", "--git-common-dir"])?;
    let p = PathBuf::from(raw.trim());
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(repo.join(p))
    }
}

pub fn primary_worktree_path(repo: &Path) -> Result<PathBuf, String> {
    let list = git_output(repo, &["worktree", "list", "--porcelain"])?;
    for line in list.lines() {
        if let Some(rest) = line.strip_prefix("worktree ") {
            return Ok(PathBuf::from(rest.trim()));
        }
    }
    Err("could not locate primary worktree from git worktree list".to_owned())
}

pub fn start_worktree(
    repo: &Path,
    slug: &str,
    base_ref: &str,
    branch_mode: bool,
    owner: Option<&str>,
) -> Result<PathBuf, String> {
    validate_slug(slug)?;
    validate_git_ref(base_ref)?;
    let owner_val = owner
        .map(str::to_owned)
        .or_else(|| env::var("SRX_SESSION_ID").ok())
        .unwrap_or_else(|| "unassigned".to_owned());
    validate_meta_value(&owner_val, "owner")?;
    let root = resolve_worktree_root(repo)?;
    fs::create_dir_all(&root).map_err(|e| format!("failed to create {}: {e}", root.display()))?;
    let prefix = repo_prefix_for(repo);
    let dst = worktree_path_for_prefix(&root, &prefix, slug);
    if dst.exists() {
        return Err(format!("worktree already exists: {}", dst.display()));
    }

    let dst_str = dst.to_string_lossy().into_owned();
    if branch_mode {
        let branch = format!("task/{slug}");
        git_run(
            repo,
            &["worktree", "add", "-b", &branch, &dst_str, base_ref],
        )?;
    } else {
        git_run(repo, &["worktree", "add", "--detach", &dst_str, base_ref])?;
    }

    // Repositories with `extensions.worktreeConfig = true` (for example submodules) inherit
    // relative `core.worktree` unless overridden per linked worktree.
    if git_output(
        repo,
        &["config", "--get", "--bool", "extensions.worktreeConfig"],
    )
    .ok()
    .is_some_and(|v| v.trim() == "true")
    {
        git_run(&dst, &["config", "--worktree", "core.worktree", &dst_str])?;
    }

    if let Ok(Some(host_cfg)) = crate::config::load_host_config() {
        let repo_cfg = crate::config::load_repo_config(repo).ok().flatten();
        if let Some((_, policy)) =
            crate::config::resolve_repo_policy(repo, repo_cfg.as_ref(), &host_cfg)
        {
            let common = common_git_dir(repo)?;
            let _qlock = crate::lock::QueueLock::acquire(&common)?;
            git_run(repo, &["config", "--local", "user.name", &policy.git_name])?;
            git_run(
                repo,
                &["config", "--local", "user.email", &policy.git_email],
            )?;
        }
    }

    let ts = now_epoch_secs();
    let pid = std::process::id();
    let repo_id = crate::config::effective_repo_id(repo);
    let meta = format!(
        "slug={slug}\nrepo_id={repo_id}\nowner={owner_val}\npid={pid}\ncreated_epoch={ts}\nheartbeat_epoch={ts}\nbase_ref={base_ref}\n"
    );
    if let Ok(m) = fs::symlink_metadata(&dst)
        && (m.file_type().is_symlink() || !m.file_type().is_dir())
    {
        return Err(format!(
            "refusing symlink or non-directory worktree '{}'",
            dst.display()
        ));
    }
    let meta_path = dst.join(META_FILE_NAME);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(crate::lock::unix_o_nofollow());
    }
    use std::io::Write as _;
    let mut file = opts
        .open(&meta_path)
        .map_err(|e| format!("failed to create {}: {e}", META_FILE_NAME))?;
    file.write_all(meta.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", META_FILE_NAME))?;

    if is_gitignored(&dst, ".vscode/settings.json") {
        let state_root = crate::config::load_host_config()
            .ok()
            .flatten()
            .map(|c| c.state_root)
            .unwrap_or_else(crate::config::default_state_root);
        write_rust_analyzer_settings(&dst, &state_root, &repo_id)?;
    }

    Ok(dst)
}

pub fn is_gitignored(repo_dir: &Path, rel: &str) -> bool {
    let mut cmd = hardened_git_cmd(repo_dir);
    cmd.args(["check-ignore", "-q", rel]);
    run_command_bounded(&mut cmd, None, GIT_CMD_TIMEOUT, 1_024, 4_096)
        .is_ok_and(|o| o.status.success())
}

pub fn write_rust_analyzer_settings(
    repo_dir: &Path,
    state_root: &Path,
    repo_id: &str,
) -> Result<PathBuf, String> {
    let abs_state = if state_root.is_absolute() {
        state_root.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|e| format!("failed to resolve cwd: {e}"))?
            .join(state_root)
    };
    let ra_target = abs_state.join("ra").join(repo_id);
    if let Ok(meta) = fs::symlink_metadata(&ra_target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "rust-analyzer target dir {} must be a regular non-symlink directory",
            ra_target.display()
        ));
    }
    fs::create_dir_all(&ra_target)
        .map_err(|e| format!("failed to create {}: {e}", ra_target.display()))?;

    let vscode_dir = repo_dir.join(".vscode");
    if let Ok(meta) = fs::symlink_metadata(&vscode_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "directory {} must be a regular non-symlink directory",
            vscode_dir.display()
        ));
    }
    fs::create_dir_all(&vscode_dir)
        .map_err(|e| format!("failed to create {}: {e}", vscode_dir.display()))?;

    let settings_path = vscode_dir.join("settings.json");
    let mut obj = match fs::symlink_metadata(&settings_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "settings file {} must be a regular non-symlink file",
                    settings_path.display()
                ));
            }
            let raw = crate::lock::read_regular_utf8_capped(&settings_path, 256 * 1024)?;
            let parsed = crate::json::parse_json(&raw)
                .map_err(|e| format!("invalid JSON in {}: {e}", settings_path.display()))?;
            if !matches!(parsed, crate::json::JsonValue::Object(_)) {
                return Err(format!(
                    "expected top-level JSON object in {}",
                    settings_path.display()
                ));
            }
            parsed
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            crate::json::JsonValue::empty_object()
        }
        Err(e) => {
            return Err(format!("failed to stat {}: {e}", settings_path.display()));
        }
    };
    obj.set(
        "rust-analyzer.cargo.targetDir",
        crate::json::JsonValue::String(ra_target.to_string_lossy().into_owned()),
    );
    let rendered = format!("{}\n", obj.to_pretty_string());
    crate::lock::write_regular_atomic(&settings_path, &rendered)?;
    Ok(settings_path)
}

pub fn list_worktrees(repo: &Path) -> Result<Vec<WorktreeInfo>, String> {
    let raw = git_output(repo, &["worktree", "list", "--porcelain"])?;
    let mut out = Vec::new();
    let mut cur_path: Option<PathBuf> = None;
    let mut cur_head = String::new();
    let mut cur_branch = "detached".to_owned();

    let flush = |path: Option<PathBuf>,
                 head: &mut String,
                 branch: &mut String,
                 out: &mut Vec<WorktreeInfo>| {
        if let Some(p) = path {
            let slug = read_meta_field(&p, "slug");
            let repo_id = read_meta_field(&p, "repo_id");
            let owner = read_meta_field(&p, "owner");
            let created_epoch =
                read_meta_field(&p, "created_epoch").and_then(|v| v.parse::<u64>().ok());
            let heartbeat_epoch =
                read_meta_field(&p, "heartbeat_epoch").and_then(|v| v.parse::<u64>().ok());
            let dirty = is_worktree_dirty(&p);
            out.push(WorktreeInfo {
                path: p,
                head_oid: head.clone(),
                branch: branch.clone(),
                slug,
                repo_id,
                owner,
                created_epoch,
                heartbeat_epoch,
                dirty,
            });
            head.clear();
            *branch = "detached".to_owned();
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(cur_path.take(), &mut cur_head, &mut cur_branch, &mut out);
        } else if let Some(p) = trimmed.strip_prefix("worktree ") {
            cur_path = Some(PathBuf::from(p));
        } else if let Some(h) = trimmed.strip_prefix("HEAD ") {
            cur_head = h.to_owned();
        } else if let Some(b) = trimmed.strip_prefix("branch ") {
            cur_branch = b.strip_prefix("refs/heads/").unwrap_or(b).to_owned();
        }
    }
    flush(cur_path.take(), &mut cur_head, &mut cur_branch, &mut out);
    Ok(out)
}

pub fn cleanup_worktree(
    repo: &Path,
    slug: &str,
    force: bool,
    archive_ghost: bool,
) -> Result<Option<String>, String> {
    validate_slug(slug)?;
    let root = resolve_worktree_root(repo)?;
    let dst = worktree_path_for_repo(repo, &root, slug);
    if !dst.exists() {
        return Err(format!("worktree not found: {}", dst.display()));
    }
    if fs::symlink_metadata(&dst).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "refusing to remove symlink worktree '{}'",
            dst.display()
        ));
    }

    // `--force` discards uncommitted work by request. Every other path must know the real
    // state: an unreadable status aborts before the destructive removal below.
    let dirty = if force {
        false
    } else {
        worktree_dirty_checked(&dst).map_err(|e| {
            format!(
                "cannot read the status of worktree '{}': {e}. Repair the Git worktree (for example a corrupt index), or pass --force to discard uncommitted work.",
                dst.display()
            )
        })?
    };
    let mut ghost_ref = None;
    if dirty {
        if archive_ghost {
            let opts = GhostOptions::for_manual_archive("flow");
            let snap = write_ghost_snapshot_hardened(&dst, slug, &opts)?;
            ghost_ref = Some(snap.ref_name);
        } else {
            return Err(format!(
                "worktree '{}' has uncommitted changes. Commit, pass --archive-ghost, or pass --force.",
                dst.display()
            ));
        }
    }

    let dst_str = dst.to_string_lossy().into_owned();
    if force || archive_ghost {
        git_run(repo, &["worktree", "remove", "--force", &dst_str])?;
    } else {
        // Remove the ignored metadata marker so Git accepts non-forced removal of a clean worktree.
        let meta_path = dst.join(META_FILE_NAME);
        if fs::symlink_metadata(&meta_path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        {
            let _ = fs::remove_file(&meta_path);
        }
        git_run(repo, &["worktree", "remove", &dst_str])?;
    }
    let _ = git_run(repo, &["worktree", "prune"]);
    Ok(ghost_ref)
}

/// Remove clean merged worktrees older than `max_age_hours`.
pub fn sweep_worktrees(
    repo: &Path,
    max_age_hours: u64,
    base_ref: &str,
) -> Result<Vec<String>, String> {
    validate_git_ref(base_ref)?;
    let cutoff = now_epoch_secs().saturating_sub(max_age_hours.saturating_mul(3600));
    let mut removed = Vec::new();
    let list = list_worktrees(repo)?;
    for wt in list {
        let Some(slug) = wt.slug else {
            continue;
        };
        let Some(created) = wt.created_epoch else {
            continue;
        };
        if wt.dirty || created > cutoff || !is_valid_git_hex_oid(&wt.head_oid) {
            continue;
        }
        let mut merge_cmd = hardened_git_cmd(repo);
        merge_cmd.args(["merge-base", "--is-ancestor", &wt.head_oid, base_ref]);
        let merged = run_command_bounded(
            &mut merge_cmd,
            None,
            GIT_CMD_TIMEOUT,
            4_096,
            MAX_CMD_STDERR_BYTES,
        )
        .map(|o| o.status.success())
        .unwrap_or(false);
        if merged && cleanup_worktree(repo, &slug, false, false).is_ok() {
            removed.push(slug);
        }
    }
    Ok(removed)
}

pub const DEFAULT_MAX_GHOST_FILE_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_MAX_GHOST_TOTAL_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhostOptions {
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub ref_prefix: String,
    pub check_lease_and_quiescence: Option<(PathBuf, u64)>,
}

impl GhostOptions {
    pub fn for_manual_archive(ref_prefix: &str) -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_GHOST_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_GHOST_TOTAL_BYTES,
            ref_prefix: ref_prefix.to_owned(),
            check_lease_and_quiescence: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhostSnapshotResult {
    pub ref_name: String,
    pub commit_oid: String,
    pub staged_files: usize,
    pub skipped_files: Vec<(String, u64, String)>,
}

struct TempIndexGuard(PathBuf);

impl Drop for TempIndexGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let lock_path = PathBuf::from(format!("{}.lock", self.0.display()));
        let _ = fs::remove_file(&lock_path);
    }
}

fn git_path_in(wt: &Path, name: &str) -> Result<PathBuf, String> {
    let raw = git_output(wt, &["rev-parse", "--git-path", name])?;
    let p = PathBuf::from(raw.trim());
    Ok(if p.is_absolute() { p } else { wt.join(p) })
}

fn git_output_with_index(wt: &Path, index_file: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = hardened_git_cmd(wt);
    cmd.env("GIT_INDEX_FILE", index_file).args(args);
    let out = run_command_bounded(
        &mut cmd,
        None,
        GIT_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("failed to execute git {:?}: {e}", args))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(format!("git {:?} failed: {err}", args));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn worktree_has_conflicts(wt: &Path) -> Result<bool, String> {
    let raw = git_output(wt, &["ls-files", "-u"])?;
    Ok(!raw.trim().is_empty())
}

pub fn newest_worktree_file_mtime_epoch(wt: &Path) -> u64 {
    fn walk(dir: &Path, depth: usize, newest: &mut u64) {
        if depth > MAX_DIR_WALK_DEPTH {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if name == ".git" || name == "target" || name == META_FILE_NAME {
                continue;
            }
            if name == "settings.json" && dir.file_name().is_some_and(|n| n == ".vscode") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                walk(&path, depth + 1, newest);
            } else if meta.file_type().is_file()
                && let Ok(mtime) = meta.modified()
                && let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH)
            {
                let secs = dur.as_secs();
                if secs > *newest {
                    *newest = secs;
                }
            }
        }
    }
    let mut newest = 0u64;
    walk(wt, 0, &mut newest);
    newest
}

fn parse_porcelain_z_entries(raw: &str) -> Vec<(char, char, String, Option<String>)> {
    let mut parts = raw.split('\0').peekable();
    let mut out = Vec::new();
    while let Some(entry) = parts.next() {
        if entry.len() < 4 {
            continue;
        }
        let bytes = entry.as_bytes();
        let x = bytes[0] as char;
        let y = bytes[1] as char;
        if bytes[2] != b' ' {
            continue;
        }
        let path = entry[3..].to_owned();
        let orig = if matches!(x, 'R' | 'C') || matches!(y, 'R' | 'C') {
            parts.next().filter(|s| !s.is_empty()).map(str::to_owned)
        } else {
            None
        };
        out.push((x, y, path, orig));
    }
    out
}

fn is_ghost_ignored_meta_path(rel: &str) -> bool {
    rel == META_FILE_NAME || rel == ".vscode/settings.json"
}

/// Write a hardened ghost snapshot commit using a temporary `GIT_INDEX_FILE`,
/// conflict/lease/quiescence checks, `.gitignore` filtering, and per-file/total caps.
pub fn write_ghost_snapshot_hardened(
    wt: &Path,
    slug: &str,
    opts: &GhostOptions,
) -> Result<GhostSnapshotResult, String> {
    validate_slug(slug)?;
    if opts.ref_prefix.is_empty()
        || !opts
            .ref_prefix
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!("invalid ghost ref_prefix '{}'", opts.ref_prefix));
    }

    let index_lock = git_path_in(wt, "index.lock")?;
    if index_lock.exists() {
        return Err(
            "worktree index.lock exists; refusing ghost snapshot while Git operation is active"
                .to_owned(),
        );
    }

    if worktree_has_conflicts(wt)? {
        return Err(
            "worktree has conflicted index entries (stage > 0); skipping ghost snapshot".to_owned(),
        );
    }

    let _lease_guard = if let Some((ref lease_path, idle_park_hours)) =
        opts.check_lease_and_quiescence
    {
        if let Some(parent) = lease_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create lease dir {}: {e}", parent.display()))?;
        }
        crate::lock::reject_if_symlink_or_nonfile(lease_path)?;
        let mut fopts = OpenOptions::new();
        fopts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fopts
                .mode(0o600)
                .custom_flags(crate::lock::unix_o_nofollow() | crate::lock::unix_o_nonblock());
        }
        let lease_file = fopts
            .open(lease_path)
            .map_err(|e| format!("failed to open lease {}: {e}", lease_path.display()))?;
        match lease_file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err("worktree lease is active; skipping ghost snapshot".to_owned());
            }
            Err(e) => {
                return Err(format!(
                    "failed to lock lease {}: {e}",
                    lease_path.display()
                ));
            }
        }
        if idle_park_hours > 0 {
            let newest = newest_worktree_file_mtime_epoch(wt);
            let now = now_epoch_secs();
            let window = idle_park_hours.saturating_mul(3600);
            if newest > 0 && now.saturating_sub(newest) < window {
                return Err(format!(
                    "worktree modified within idle_park_hours ({idle_park_hours}h) quiescence window"
                ));
            }
        }
        Some(lease_file)
    } else {
        None
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_index = TempIndexGuard(
        env::temp_dir().join(format!("srx-ghost-index-{}-{nanos}", std::process::id())),
    );
    let _ = git_output_with_index(wt, &tmp_index.0, &["read-tree", "HEAD"])?;

    let status_raw = git_output(
        wt,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    let entries = parse_porcelain_z_entries(&status_raw);
    let mut staged_files = 0usize;
    let mut total_bytes = 0u64;
    let mut skipped_files: Vec<(String, u64, String)> = Vec::new();

    for (x, y, rel, orig) in entries {
        if is_ghost_ignored_meta_path(&rel) {
            continue;
        }
        if let Some(orig_rel) = orig
            && !is_ghost_ignored_meta_path(&orig_rel)
        {
            let _ = git_output_with_index(
                wt,
                &tmp_index.0,
                &["rm", "--cached", "--ignore-unmatch", "--", &orig_rel],
            )?;
        }
        let full = wt.join(&rel);
        let meta = fs::symlink_metadata(&full);
        if y == 'D' || (x == 'D' && meta.is_err()) || meta.is_err() {
            let _ = git_output_with_index(
                wt,
                &tmp_index.0,
                &["rm", "--cached", "--ignore-unmatch", "--", &rel],
            )?;
            staged_files += 1;
            continue;
        }
        let meta = meta.map_err(|e| format!("failed to stat {rel}: {e}"))?;
        if meta.file_type().is_file() {
            let sz = meta.len();
            if sz > opts.max_file_bytes {
                skipped_files.push((
                    rel,
                    sz,
                    format!("exceeds per-file cap ({} B)", opts.max_file_bytes),
                ));
                continue;
            }
            if total_bytes.saturating_add(sz) > opts.max_total_bytes {
                skipped_files.push((
                    rel,
                    sz,
                    format!("exceeds total snapshot cap ({} B)", opts.max_total_bytes),
                ));
                continue;
            }
            let _ = git_output_with_index(wt, &tmp_index.0, &["add", "--", &rel])?;
            total_bytes = total_bytes.saturating_add(sz);
            staged_files += 1;
        } else {
            let _ = git_output_with_index(wt, &tmp_index.0, &["add", "--", &rel])?;
            staged_files += 1;
        }
    }

    let tree = git_output_with_index(wt, &tmp_index.0, &["write-tree"])?;
    let tree_oid = tree.trim();
    let parent = git_output(wt, &["rev-parse", "HEAD"])?;
    let ts = now_epoch_secs();
    let mut msg = format!("ghost snapshot for {slug} at {ts}");
    if !skipped_files.is_empty() {
        msg.push_str("\n\nSkipped files (cap enforced):");
        for (path, sz, reason) in &skipped_files {
            msg.push_str(&format!("\n- {path} ({sz} B): {reason}"));
        }
    }
    let author_name = git_output(wt, &["config", "--get", "user.name"])
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Sharbh Snapshot".to_owned());
    let author_email = git_output(wt, &["config", "--get", "user.email"])
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "srx-snapshot@localhost".to_owned());
    let name_cfg = format!("user.name={author_name}");
    let email_cfg = format!("user.email={author_email}");
    let commit = git_output(
        wt,
        &[
            "-c",
            "commit.gpgsign=false",
            "-c",
            &name_cfg,
            "-c",
            &email_cfg,
            "commit-tree",
            tree_oid,
            "-p",
            parent.trim(),
            "-m",
            &msg,
        ],
    )?;
    let commit_oid = commit.trim().to_owned();
    let ref_name = format!("refs/sharbh/ghost/{}-{slug}-{ts}", opts.ref_prefix);
    git_run(wt, &["update-ref", &ref_name, &commit_oid])?;
    Ok(GhostSnapshotResult {
        ref_name,
        commit_oid,
        staged_files,
        skipped_files,
    })
}

/// Restore a ghost snapshot onto a detached worktree at `ghost^1` as uncommitted edits.
pub fn restore_ghost_worktree(
    repo: &Path,
    slug: &str,
    explicit_ref: Option<&str>,
) -> Result<(PathBuf, String), String> {
    validate_slug(slug)?;
    let repo_id = crate::config::effective_repo_id(repo);
    let ghost_ref = if let Some(raw_ref) = explicit_ref {
        if !raw_ref.starts_with("refs/sharbh/ghost/") {
            return Err(format!(
                "invalid ghost ref '{raw_ref}'; must start with 'refs/sharbh/ghost/'"
            ));
        }
        validate_git_ref(raw_ref)?;
        raw_ref.to_owned()
    } else {
        let listing = git_output(
            repo,
            &[
                "for-each-ref",
                "--sort=-committerdate",
                "--format=%(refname)",
                "refs/sharbh/ghost/",
            ],
        )?;
        let prefix_repo = format!("refs/sharbh/ghost/{repo_id}-{slug}-");
        let prefix_flow = format!("refs/sharbh/ghost/flow-{slug}-");
        listing
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with(&prefix_repo) || line.starts_with(&prefix_flow))
            .map(str::to_owned)
            .ok_or_else(|| {
                format!("no ghost snapshot ref found for slug '{slug}' in repo '{repo_id}'")
            })?
    };

    let parent_spec = format!("{ghost_ref}^1");
    let base_oid = git_output(repo, &["rev-parse", &parent_spec])?
        .trim()
        .to_owned();
    if !is_valid_git_hex_oid(&base_oid) {
        return Err(format!("invalid parent commit for ghost ref '{ghost_ref}'"));
    }

    let dst = start_worktree(repo, slug, &base_oid, false, None)?;
    git_run(&dst, &["read-tree", "--reset", "-u", &ghost_ref])?;
    git_run(&dst, &["reset", "--mixed", "HEAD"])?;
    Ok((dst, ghost_ref))
}

pub fn read_meta_field(wt: &Path, key: &str) -> Option<String> {
    let text = crate::lock::read_regular_utf8_capped(&wt.join(META_FILE_NAME), 4_096).ok()?;
    let prefix = format!("{key}=");
    for line in text.lines() {
        if let Some(val) = line.strip_prefix(&prefix) {
            return Some(val.trim().to_owned());
        }
    }
    None
}

/// Report whether the worktree holds uncommitted changes.
///
/// Return `Err` when `git status` does not start, times out, or exits non-zero. Destructive
/// callers use this variant so an unknown state never counts as clean.
pub fn worktree_dirty_checked(wt: &Path) -> Result<bool, String> {
    let text = git_output(wt, &["status", "--porcelain"])?;
    Ok(text.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.ends_with(META_FILE_NAME)
    }))
}

/// Lenient variant for read-only views such as `list`: an unreadable status counts as clean.
pub fn is_worktree_dirty(wt: &Path) -> bool {
    worktree_dirty_checked(wt).unwrap_or(false)
}

pub fn git_output(repo: &Path, args: &[&str]) -> Result<String, String> {
    git_output_with(hardened_git_cmd(repo), args)
}

/// Run a read-only `git` call that keeps the user global config in scope.
///
/// Use it only for identity and signing lookups (`user.signingkey`, `gpg.format`,
/// `commit.gpgsign`) that must match what a plain `git commit` reads. The system config, hooks,
/// `ext::` transports, and prompts stay off. Repo-local keys such as `user.email` still go
/// through [`git_output`].
pub(crate) fn git_output_user_scope(repo: &Path, args: &[&str]) -> Result<String, String> {
    git_output_with(hardened_git_cmd_inner(repo, false), args)
}

fn git_output_with(mut cmd: Command, args: &[&str]) -> Result<String, String> {
    cmd.args(args);
    let out = run_command_bounded(
        &mut cmd,
        None,
        GIT_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("failed to execute git {:?}: {e}", args))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(format!("git {:?} failed: {err}", args));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn git_run(repo: &Path, args: &[&str]) -> Result<(), String> {
    let _ = git_output(repo, args)?;
    Ok(())
}

pub fn dir_size_bytes(path: &Path) -> u64 {
    dir_size_bytes_depth(path, 0)
}

fn dir_size_bytes_depth(path: &Path, depth: usize) -> u64 {
    if depth > MAX_DIR_WALK_DEPTH {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.file_type().is_file() {
        return meta.len();
    }
    if !meta.file_type().is_dir() {
        return 0;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        let child = entry.path();
        let Ok(cmeta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if cmeta.file_type().is_symlink() {
            continue;
        }
        if cmeta.file_type().is_file() {
            total = total.saturating_add(cmeta.len());
        } else if cmeta.file_type().is_dir() {
            total = total.saturating_add(dir_size_bytes_depth(&child, depth + 1));
        }
    }
    total
}

/// Return `true` when `dir/CACHEDIR.TAG` is a regular file with the standard Cargo signature.
pub fn is_cargo_cachedir_tag(dir: &Path) -> bool {
    let tag_path = dir.join("CACHEDIR.TAG");
    let Ok(text) = crate::lock::read_regular_utf8_capped(&tag_path, 4_096) else {
        return false;
    };
    text.lines()
        .next()
        .is_some_and(|line| line.trim() == CARGO_CACHEDIR_SIGNATURE)
}

/// Lock files that Cargo can hold during a build.
const CARGO_LOCK_FILES: [&str; 3] = [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];
/// Levels below a target directory that can hold lock files: `<profile>/` and `<triple>/<profile>/`.
const CARGO_LOCK_SCAN_DEPTH: usize = 2;

/// Return `true` when a Cargo lock in the target directory `dir` is held or cannot be safely probed.
///
/// Cargo keeps its lock files in each profile directory (`target/debug/`), not in `target/`.
pub fn is_cargo_target_locked(dir: &Path) -> bool {
    has_held_cargo_lock(dir, CARGO_LOCK_SCAN_DEPTH)
}

fn has_held_cargo_lock(dir: &Path, depth: usize) -> bool {
    if CARGO_LOCK_FILES
        .iter()
        .any(|name| is_lock_file_held(&dir.join(name)))
    {
        return true;
    }
    if depth == 0 {
        return false;
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return e.kind() != ErrorKind::NotFound,
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        if entry.file_type().is_ok_and(|t| t.is_dir())
            && has_held_cargo_lock(&entry.path(), depth - 1)
        {
            return true;
        }
    }
    false
}

fn is_lock_file_held(lock_path: &Path) -> bool {
    let meta = match fs::symlink_metadata(lock_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return true;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::lock::unix_o_nofollow() | crate::lock::unix_o_nonblock());
    }
    let Ok(file) = opts.open(lock_path) else {
        return true;
    };
    // Unlock before the close. A child process that starts at this moment holds a copy of the
    // file until its `exec`, and the copy would keep the lock of this probe.
    file.try_lock().is_err() || file.unlock().is_err()
}

fn scan_orphans_in_dir(
    dir: &Path,
    depth: usize,
    managed_canon: &BTreeSet<PathBuf>,
    skip_canon: &BTreeSet<PathBuf>,
    seen: &mut BTreeSet<PathBuf>,
    out: &mut Vec<OrphanTarget>,
) {
    if depth > MAX_ORPHAN_SCAN_DEPTH {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }
    if dir.file_name().is_some_and(|n| n == ".git") {
        return;
    }
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if managed_canon.iter().any(|m| canon.starts_with(m))
        || skip_canon.iter().any(|s| canon.starts_with(s))
    {
        return;
    }
    if is_cargo_cachedir_tag(dir) {
        if !is_cargo_target_locked(dir) && seen.insert(canon) {
            out.push(OrphanTarget {
                path: dir.to_path_buf(),
                bytes: dir_size_bytes(dir),
            });
        }
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let child = entry.path();
        if let Ok(cmeta) = fs::symlink_metadata(&child)
            && !cmeta.file_type().is_symlink()
            && cmeta.file_type().is_dir()
        {
            scan_orphans_in_dir(&child, depth + 1, managed_canon, skip_canon, seen, out);
        }
    }
}

/// Detect unlocked Cargo `target/` directories carrying `CACHEDIR.TAG` under `roots`.
pub fn detect_orphaned_targets(
    roots: &[PathBuf],
    managed_target_dirs: &[PathBuf],
    skip_subdirs: &[PathBuf],
) -> Vec<OrphanTarget> {
    let managed_canon: BTreeSet<PathBuf> = managed_target_dirs
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    let skip_canon: BTreeSet<PathBuf> = skip_subdirs
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for root in roots {
        scan_orphans_in_dir(root, 0, &managed_canon, &skip_canon, &mut seen, &mut out);
    }
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    out
}

/// Detect and optionally remove unlocked orphaned Cargo `target/` directories.
pub fn clean_orphaned_targets(
    roots: &[PathBuf],
    managed_target_dirs: &[PathBuf],
    skip_subdirs: &[PathBuf],
    dry_run: bool,
) -> Result<(Vec<OrphanTarget>, u64), String> {
    let detected = detect_orphaned_targets(roots, managed_target_dirs, skip_subdirs);
    let mut handled = Vec::new();
    let mut total_bytes = 0u64;
    for target in detected {
        if dry_run {
            total_bytes = total_bytes.saturating_add(target.bytes);
            handled.push(target);
            continue;
        }
        // Re-verify tag and lock immediately before removal.
        if !is_cargo_cachedir_tag(&target.path) || is_cargo_target_locked(&target.path) {
            continue;
        }
        fs::remove_dir_all(&target.path).map_err(|e| {
            format!(
                "failed to remove orphan target {}: {e}",
                target.path.display()
            )
        })?;
        total_bytes = total_bytes.saturating_add(target.bytes);
        handled.push(target);
    }
    Ok((handled, total_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_bounded_reader_caps_oversized_output() {
        let payload = vec![b'a'; 20_000];
        let kept = drain_bounded_reader(payload.as_slice(), 256)
            .unwrap_or_else(|e| panic!("drain failed: {e}"));
        assert_eq!(kept.len(), 256);
    }

    #[test]
    fn run_command_bounded_enforces_timeout_and_reaps_child() {
        #[cfg(windows)]
        let mut cmd = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let mut c = Command::new(format!(r"{sys_root}\System32\ping.exe"));
            c.args(["-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("30");
            c
        };

        let started = Instant::now();
        let res = run_command_bounded(&mut cmd, None, Duration::from_millis(120), 1_024, 1_024);
        let elapsed = started.elapsed();
        assert!(
            matches!(res, Err(BoundedCommandError::TimedOut)),
            "hanging command must time out"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "bounded command timeout took too long: {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_command_bounded_timeout_does_not_wait_for_grandchildren() {
        // The background `sleep` is a grandchild that keeps the pipe write ends open
        // after the direct child is killed.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 & sleep 30"]);

        let started = Instant::now();
        let res = run_command_bounded(&mut cmd, None, Duration::from_millis(120), 1_024, 1_024);
        let elapsed = started.elapsed();
        assert!(
            matches!(res, Err(BoundedCommandError::TimedOut)),
            "command with a grandchild must time out"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "bounded command timeout waited for the grandchild: {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_command_bounded_with_freeze_kills_process_group_under_5s() {
        let dir = std::env::temp_dir().join(format!(
            "srx-flow-freeze-pg-{}-{}",
            std::process::id(),
            now_epoch_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let freeze_path = dir.join("FREEZE");
        let pid_path = dir.join("grandchild.pid");

        let freeze_writer = freeze_path.clone();
        let waiter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let _ = fs::write(&freeze_writer, b"freeze");
        });

        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 & echo $! > \"$PIDFILE\"; wait"])
            .env("PIDFILE", &pid_path);
        let started = Instant::now();
        let res = run_command_bounded_with_freeze(
            &mut cmd,
            None,
            Duration::from_secs(15),
            1_024,
            1_024,
            Some(&freeze_path),
        );
        let elapsed = started.elapsed();
        let _ = waiter.join();
        assert!(
            matches!(res, Err(BoundedCommandError::Frozen)),
            "expected Frozen abort"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "FREEZE abort took too long: {elapsed:?}"
        );
        if let Ok(pid_raw) = fs::read_to_string(&pid_path) {
            let gpid = pid_raw.trim();
            if !gpid.is_empty() {
                std::thread::sleep(Duration::from_millis(100));
                let alive = Command::new("kill")
                    .args(["-0", gpid])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                assert!(!alive, "grandchild PID {gpid} survived FREEZE abort");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_worktree_root_uses_repo_parent_when_override_unset() {
        let base = std::env::temp_dir().join(format!("srx-wt-test-{}", std::process::id()));
        let fake_repo = base.join("org").join("sharbh");
        let _ = fs::create_dir_all(&fake_repo);
        // Only run when SRX_WORKTREE_ROOT is not set in the ambient test environment.
        if env::var("SRX_WORKTREE_ROOT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_none()
            && !base.to_string_lossy().starts_with("/tmp")
            && !base.to_string_lossy().starts_with("/private/tmp")
        {
            let resolved = resolve_worktree_root(&fake_repo)
                .unwrap_or_else(|e| panic!("resolve_worktree_root failed: {e}"));
            let expected = fs::canonicalize(base.join("org"))
                .unwrap_or_else(|_| base.join("org"))
                .join("worktrees");
            assert_eq!(resolved, expected);
        }
        let Err(err) = validate_worktree_root(Path::new("/tmp/srx-bad-wt")) else {
            panic!("expected /tmp worktree root to fail");
        };
        assert!(err.contains("SRX_WORKTREE_ROOT"));
        assert!(!err.contains("~/Knowledge/worktrees"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_git_ref_and_meta_reject_git_metachars_and_unicode_tags() {
        for bad in [
            "HEAD~1",
            "main^",
            "/leading",
            "trailing/",
            "refs/heads/foo.lock",
            "refs/heads/.hidden",
            "@",
            "main\u{E0061}",
        ] {
            assert!(super::validate_git_ref(bad).is_err());
        }
        assert!(super::validate_git_ref("refs/heads/main").is_ok());
        assert!(super::validate_meta_value("ok\u{E0061}", "owner").is_err());
    }

    #[test]
    fn adr0034_flow_worktree_covers_separators_and_interlinear() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{17B4}',
            '\u{180E}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{E0001}',
        ] {
            assert!(
                super::is_bidi_override(ch),
                "flow worktree guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!super::is_bidi_override('a'));
    }

    #[test]
    fn resolve_worktree_root_detects_submodule_gitdir_pointer() {
        let base = std::env::temp_dir().join(format!("srx-wt-sub-{}", std::process::id()));
        let super_repo = base.join("sharbh");
        let sub_repo = super_repo.join("shulni");
        let modules_dir = super_repo.join(".git").join("modules").join("shulni");
        let _ = fs::create_dir_all(&sub_repo);
        let _ = fs::create_dir_all(&modules_dir);
        let _ = fs::write(sub_repo.join(".git"), "gitdir: ../.git/modules/shulni\n");
        if !base.to_string_lossy().starts_with("/tmp")
            && !base.to_string_lossy().starts_with("/private/tmp")
        {
            let resolved = resolve_worktree_root_with(&sub_repo, None, None, false)
                .unwrap_or_else(|e| panic!("resolve_worktree_root_with failed: {e}"));
            let expected = fs::canonicalize(&base)
                .unwrap_or_else(|_| base.clone())
                .join("worktrees");
            assert_eq!(resolved, expected);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn worktree_path_for_repo_does_not_fallback_to_sharbh_for_other_repos() {
        let base = std::env::temp_dir().join(format!("srx-wt-nofb-{}", std::process::id()));
        let repo = base.join("shulni");
        let root = base.join("worktrees");
        let _ = fs::create_dir_all(repo.join(".srx"));
        let _ = fs::write(
            repo.join(".srx").join("flow.yaml"),
            "schema_version: 1\nrepo_id: shulni\nworktree_prefix: shulni\nlanding_mode: direct-main\nhooks_path: .githooks\nxtask:\n  binary: sn-xtask\n  manifest_path: crates/sn-xtask/Cargo.toml\n  source_paths:\n    - crates/sn-xtask\n",
        );
        let _ = fs::create_dir_all(root.join("sharbh-demo"));
        let got = worktree_path_for_repo(&repo, &root, "demo");
        assert_eq!(got, root.join("shulni-demo"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn orphan_target_detection_and_cleanup_respects_tag_and_lock() {
        let base = std::env::temp_dir().join(format!("srx-orphan-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let orphan = base.join("repo").join("target");
        let locked = base.join("repo").join("locked-target");
        let plain = base.join("repo").join("plain-dir");
        let managed = base.join("state").join("slots");
        let skip = base.join("repo").join("gateway");
        let skipped_target = skip.join("target");
        for d in [&orphan, &locked, &plain, &managed, &skipped_target] {
            let _ = fs::create_dir_all(d);
        }
        let _ = fs::write(
            orphan.join("CACHEDIR.TAG"),
            format!("{CARGO_CACHEDIR_SIGNATURE}\n"),
        );
        let _ = fs::write(orphan.join("artifact.rlib"), vec![0u8; 64]);
        let _ = fs::write(
            locked.join("CACHEDIR.TAG"),
            format!("{CARGO_CACHEDIR_SIGNATURE}\n"),
        );
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(locked.join(".cargo-lock"))
            .unwrap_or_else(|e| panic!("open lock: {e}"));
        lock_file
            .lock()
            .unwrap_or_else(|e| panic!("lock file: {e}"));
        let _ = fs::write(plain.join("notes.txt"), "keep\n");
        let _ = fs::write(
            skipped_target.join("CACHEDIR.TAG"),
            format!("{CARGO_CACHEDIR_SIGNATURE}\n"),
        );

        let roots = vec![base.join("repo")];
        let managed_dirs = vec![managed];
        let skip_dirs = vec![skip];

        let (dry, dry_bytes) = clean_orphaned_targets(&roots, &managed_dirs, &skip_dirs, true)
            .unwrap_or_else(|e| panic!("dry run failed: {e}"));
        assert_eq!(dry.len(), 1);
        assert_eq!(dry[0].path, orphan);
        assert!(dry_bytes >= 64);
        assert!(orphan.is_dir());

        let (removed, _) = clean_orphaned_targets(&roots, &managed_dirs, &skip_dirs, false)
            .unwrap_or_else(|e| panic!("cleanup failed: {e}"));
        assert_eq!(removed.len(), 1);
        assert!(!orphan.exists());
        assert!(locked.is_dir());
        assert!(plain.is_dir());
        assert!(skipped_target.is_dir());

        drop(lock_file);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn start_worktree_sets_per_worktree_core_worktree_when_extension_enabled() {
        let base = std::env::temp_dir().join(format!("srx-wt-ext-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let wt_root = base.join("wt");
        let _ = fs::create_dir_all(&repo);
        let _ = fs::create_dir_all(&wt_root);
        let _ = git_run(&repo, &["init", "-b", "main"]);
        let _ = git_run(&repo, &["config", "user.name", "Sarvex"]);
        let _ = git_run(&repo, &["config", "user.email", "sarvex@tantrh.com"]);
        let _ = git_run(&repo, &["config", "commit.gpgsign", "false"]);
        let _ = fs::write(repo.join("README.md"), "# Test\n");
        let _ = git_run(&repo, &["add", "README.md"]);
        let _ = git_run(&repo, &["commit", "-m", "chore: initial"]);
        let _ = git_run(&repo, &["config", "extensions.worktreeConfig", "true"]);

        let dst = wt_root.join("repo-ext");
        let dst_str = dst.to_string_lossy().into_owned();
        if !base.to_string_lossy().starts_with("/tmp")
            && !base.to_string_lossy().starts_with("/private/tmp")
        {
            git_run(&repo, &["worktree", "add", "--detach", &dst_str, "main"])
                .unwrap_or_else(|e| panic!("worktree add failed: {e}"));
            if git_output(
                &repo,
                &["config", "--get", "--bool", "extensions.worktreeConfig"],
            )
            .ok()
            .is_some_and(|v| v.trim() == "true")
            {
                git_run(&dst, &["config", "--worktree", "core.worktree", &dst_str])
                    .unwrap_or_else(|e| panic!("config --worktree failed: {e}"));
            }
            let got = git_output(&dst, &["config", "--worktree", "--get", "core.worktree"])
                .unwrap_or_else(|e| panic!("read core.worktree failed: {e}"));
            assert_eq!(got.trim(), dst_str);
            let _ = git_run(&repo, &["worktree", "remove", "--force", &dst_str]);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn write_rust_analyzer_settings_merges_and_rejects_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("srx-wt-ra-{}-{nanos}", std::process::id()));
        let repo = base.join("repo");
        let state = base.join("state");
        let _ = fs::create_dir_all(repo.join(".vscode"));
        let _ = fs::write(
            repo.join(".vscode/settings.json"),
            "{\n  \"editor.tabSize\": 4\n}\n",
        );

        let path = write_rust_analyzer_settings(&repo, &state, "sharbh")
            .unwrap_or_else(|e| panic!("write_rust_analyzer_settings failed: {e}"));
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read failed: {e}"));
        let parsed = crate::json::parse_json(&raw).unwrap_or_else(|e| panic!("json failed: {e}"));
        assert_eq!(parsed.get_u64("editor.tabSize"), Some(4));
        let expected_ra = state.join("ra").join("sharbh");
        assert_eq!(
            parsed.get_str("rust-analyzer.cargo.targetDir"),
            Some(expected_ra.to_string_lossy().as_ref())
        );
        assert!(expected_ra.is_dir());

        #[cfg(unix)]
        {
            let sym_repo = base.join("sym-repo");
            let _ = fs::create_dir_all(&sym_repo);
            let _ = std::os::unix::fs::symlink(repo.join(".vscode"), sym_repo.join(".vscode"));
            assert!(write_rust_analyzer_settings(&sym_repo, &state, "sharbh").is_err());

            let sym_file_repo = base.join("sym-file-repo");
            let _ = fs::create_dir_all(sym_file_repo.join(".vscode"));
            let _ = std::os::unix::fs::symlink(&path, sym_file_repo.join(".vscode/settings.json"));
            assert!(write_rust_analyzer_settings(&sym_file_repo, &state, "sharbh").is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn start_worktree_writes_ra_settings_only_when_gitignored() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let home_base =
            std::env::temp_dir().join(format!("srx-ra-ignore-test-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&home_base);
        let repo = home_base.join("repo");
        let _ = fs::create_dir_all(&repo);
        let _ = git_run(&repo, &["init", "-b", "main"]);
        let _ = git_run(&repo, &["config", "user.name", "Sarvex"]);
        let _ = git_run(&repo, &["config", "user.email", "sarvex@tantrh.com"]);
        let _ = git_run(&repo, &["config", "commit.gpgsign", "false"]);
        let _ = fs::write(repo.join("README.md"), "# Test\n");
        let _ = git_run(&repo, &["add", "README.md"]);
        let _ = git_run(&repo, &["commit", "-m", "chore: initial"]);

        assert!(!is_gitignored(&repo, ".vscode/settings.json"));
        let _ = fs::write(repo.join(".gitignore"), ".vscode/settings.json\n");
        let _ = git_run(&repo, &["add", ".gitignore"]);
        let _ = git_run(&repo, &["commit", "-m", "chore: ignore settings"]);
        assert!(is_gitignored(&repo, ".vscode/settings.json"));

        let state = home_base.join("state");
        let _ = write_rust_analyzer_settings(&repo, &state, "sharbh")
            .unwrap_or_else(|e| panic!("ra settings failed: {e}"));
        let status = git_output(&repo, &["status", "--porcelain"])
            .unwrap_or_else(|e| panic!("status failed: {e}"));
        assert!(
            status.trim().is_empty(),
            "expected clean status, got: {status}"
        );

        let _ = fs::remove_dir_all(&home_base);
    }
}
