use crate::lock::now_epoch_secs;
use std::env;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub const META_FILE_NAME: &str = ".srx-worktree.meta";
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
    Io(String),
}

impl std::fmt::Display for BoundedCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "{e}"),
            Self::StdinWrite(e) => write!(f, "stdin write failed: {e}"),
            Self::TimedOut => write!(f, "command timed out"),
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
    cmd.stdin(if stdin_bytes.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(BoundedCommandError::Spawn)?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BoundedCommandError::Io(
            "stdout pipe unavailable".to_owned(),
        ));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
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
            let _ = child.kill();
            let _ = child.wait();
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
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    // Do not join the reader threads here. A grandchild can hold the
                    // pipe write ends open after the direct child is killed, and a
                    // join would block until it exits. The dropped handles detach the
                    // threads, which end when the last writer closes the pipe.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(BoundedCommandError::TimedOut);
                }
                let wait_for = POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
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
    pub owner: Option<String>,
    pub created_epoch: Option<u64>,
    pub dirty: bool,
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

/// Resolve the persistent worktree root directory and reject `/tmp` paths.
pub fn resolve_worktree_root(repo: &Path) -> Result<PathBuf, String> {
    let candidate = if let Ok(custom) = env::var("SRX_WORKTREE_ROOT")
        && !custom.trim().is_empty()
    {
        PathBuf::from(custom.trim())
    } else {
        let canonical = fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
        canonical.parent().unwrap_or(repo).join("worktrees")
    };
    validate_worktree_root(&candidate)?;
    Ok(candidate)
}

pub(crate) fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200D}'
            | '\u{FEFF}'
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
        || git_ref.starts_with('-')
        || git_ref.contains("..")
        || git_ref.contains("@{")
        || git_ref.contains("//")
        || git_ref.contains([':', '\\', '*', '?', '['])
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

/// Derive a safe lowercase worktree prefix from `origin` remote repo name or primary checkout basename.
pub fn repo_prefix_for(repo: &Path) -> String {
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

/// Resolve the worktree path for `repo`, checking legacy `sharbh-<slug>` when looking up an existing worktree.
pub fn worktree_path_for_repo(repo: &Path, root: &Path, slug: &str) -> PathBuf {
    let prefix = repo_prefix_for(repo);
    let candidate = worktree_path_for_prefix(root, &prefix, slug);
    if candidate.exists() {
        return candidate;
    }
    let legacy = worktree_path_for_prefix(root, "sharbh", slug);
    if legacy.exists() {
        return legacy;
    }
    candidate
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

    let ts = now_epoch_secs();
    let pid = std::process::id();
    let meta = format!(
        "slug={slug}\nowner={owner_val}\npid={pid}\ncreated_epoch={ts}\nbase_ref={base_ref}\n"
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
    Ok(dst)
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
            let owner = read_meta_field(&p, "owner");
            let created_epoch =
                read_meta_field(&p, "created_epoch").and_then(|v| v.parse::<u64>().ok());
            let dirty = is_worktree_dirty(&p);
            out.push(WorktreeInfo {
                path: p,
                head_oid: head.clone(),
                branch: branch.clone(),
                slug,
                owner,
                created_epoch,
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
            let ref_name = write_ghost_snapshot(&dst, slug)?;
            ghost_ref = Some(ref_name);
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

fn write_ghost_snapshot(wt: &Path, slug: &str) -> Result<String, String> {
    let ts = now_epoch_secs();
    git_run(wt, &["add", "-A"])?;
    let tree = git_output(wt, &["write-tree"])?;
    let tree_oid = tree.trim();
    let parent = git_output(wt, &["rev-parse", "HEAD"])?;
    let msg = format!("ghost snapshot for {slug} at {ts}");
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
    let ref_name = format!("refs/sharbh/ghost/flow-{slug}-{ts}");
    git_run(wt, &["update-ref", &ref_name, commit.trim()])?;
    Ok(ref_name)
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
}
