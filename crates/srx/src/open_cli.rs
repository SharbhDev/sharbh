//! Zed-compatible CLI open target and flag parsing (`FF-165`).
//!
//! Supports `srx [path[:line[:col]]]`, `--wait`, `--diff <LEFT> <RIGHT>` (repeatable),
//! `-a`/`--add`, `-n`/`--new`, stdin `-`, and validated `ssh://[user@]host[:port]/path` remote
//! URIs with typed shell-free `ssh_argv` and `srx-ui` launch arguments.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{ActorPrincipal, FileMeta, PathCheckFs, PathPolicyError};
use srx_sys::{ConfinedDir, NativeFs, OsFs};
use std::io::{IsTerminal, Read};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Maximum UTF-8 bytes read from stdin when `-` is passed (`4 MiB`).
pub const MAX_OPEN_STDIN_BYTES: usize = 4 * 1024 * 1024;
/// Maximum byte length of a single CLI open target argument.
pub const MAX_OPEN_TARGET_BYTES: usize = 4_096;
/// Maximum positional targets accepted in one CLI invocation.
pub const MAX_OPEN_TARGETS: usize = 64;
/// Maximum `--diff` file pairs accepted in one CLI invocation.
pub const MAX_DIFF_PAIRS: usize = 16;
/// Maximum accepted 1-based line or column index.
pub const MAX_LINE_OR_COL: usize = 10_000_000;
/// Maximum byte length for an SSH username.
pub const MAX_SSH_USER_BYTES: usize = 64;
/// Maximum byte length for an SSH hostname.
pub const MAX_SSH_HOST_BYTES: usize = 253;

/// One validated CLI open target passed to `srx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OpenTarget {
    LocalFile {
        path: String,
        line: Option<usize>,
        col: Option<usize>,
    },
    Stdin,
    SshRemote {
        user: Option<String>,
        host: String,
        port: Option<u16>,
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        line: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        col: Option<usize>,
        ssh_argv: Vec<String>,
    },
    SrxRef {
        uri: String,
        target: srx_kit::SrxRefUri,
    },
}

impl OpenTarget {
    /// Returns `(page, block_id)` when this target is an `srx-ref://note/` reference.
    #[cfg(test)]
    #[must_use]
    pub fn note_target(&self) -> Option<(&str, Option<&str>)> {
        match self {
            Self::SrxRef {
                target: srx_kit::SrxRefUri::Note { page, block_id },
                ..
            } => Some((page.as_str(), block_id.as_deref())),
            _ => None,
        }
    }
}

/// Bounded summary of UTF-8 stdin content read via `-`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdinCapture {
    pub bytes: usize,
    pub lines: usize,
    pub sha256: String,
}

/// Optional UI flags forwarded into typed `srx-ui` launch arguments.
#[derive(Debug, Clone, Default)]
pub struct UiLaunchOptions {
    pub state_dir: Option<PathBuf>,
    pub theme: Option<String>,
    pub font_profile: Option<String>,
    pub cvd_safe: Option<bool>,
    pub add_dirs: Vec<PathBuf>,
}

/// Validated dispatch plan for Zed-style CLI open invocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDispatchPlan {
    pub targets: Vec<OpenTarget>,
    pub wait: bool,
    pub add_to_window: bool,
    pub new_window: bool,
    #[serde(default)]
    pub reuse_window: bool,
    #[serde(default)]
    pub foreground: bool,
    pub diff_pair: Option<(OpenTarget, OpenTarget)>,
    pub diff_pairs: Vec<(OpenTarget, OpenTarget)>,
}

/// CLI window and lifecycle flags for building an [`OpenDispatchPlan`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenPlanFlags {
    pub wait: bool,
    pub add_to_window: bool,
    pub new_window: bool,
    pub reuse_window: bool,
    pub foreground: bool,
}

/// One entry mapping an upstream Zed CLI flag or operand to its Sharbh `srx` equivalent.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZedCliFlagMapping {
    pub zed_flag: &'static str,
    pub srx_flag: &'static str,
    pub status: &'static str,
    pub notes: &'static str,
}

/// Canonical 16-entry parity matrix for upstream Zed CLI flags (`FF-165`, Gap `0H-10`).
#[cfg(test)]
pub const ZED_CLI_FLAG_PARITY_MATRIX: &[ZedCliFlagMapping] = &[
    ZedCliFlagMapping {
        zed_flag: "PATHS_WITH_POSITION",
        srx_flag: "srx [TARGET]...",
        status: "mapped",
        notes: "Local files, directories, and `path[:line[:col]]` coordinates.",
    },
    ZedCliFlagMapping {
        zed_flag: "-",
        srx_flag: "srx -",
        status: "mapped",
        notes: "Bounded UTF-8 stdin capture with line count and SHA-256 digest.",
    },
    ZedCliFlagMapping {
        zed_flag: "ssh://[user@]host[:port]/path",
        srx_flag: "srx ssh://...",
        status: "mapped",
        notes: "Validated remote URI emitting typed shell-free `ssh_argv`.",
    },
    ZedCliFlagMapping {
        zed_flag: "-w, --wait",
        srx_flag: "srx -w, --wait",
        status: "mapped",
        notes: "Blocks on daemon wait pipe `0x00B0`-`0x00B2` until close or discard.",
    },
    ZedCliFlagMapping {
        zed_flag: "-a, --add",
        srx_flag: "srx -a, --add",
        status: "mapped",
        notes: "Adds targets to the active window; mutually exclusive with `--new` and `--reuse`.",
    },
    ZedCliFlagMapping {
        zed_flag: "-n, --new",
        srx_flag: "srx -n, --new",
        status: "mapped",
        notes: "Opens targets in a new window; mutually exclusive with `--add` and `--reuse`.",
    },
    ZedCliFlagMapping {
        zed_flag: "-r, --reuse",
        srx_flag: "srx -r, --reuse",
        status: "mapped",
        notes: "Replaces the active window; mutually exclusive with `--add` and `--new`.",
    },
    ZedCliFlagMapping {
        zed_flag: "--foreground",
        srx_flag: "srx --foreground",
        status: "mapped",
        notes: "Keeps the editor invocation attached in the foreground.",
    },
    ZedCliFlagMapping {
        zed_flag: "--diff <OLD> <NEW>",
        srx_flag: "srx --diff <LEFT> <RIGHT>",
        status: "mapped",
        notes: "Repeatable local-file diff pairs (capped at 16 pairs).",
    },
    ZedCliFlagMapping {
        zed_flag: "--user-data-dir <DIR>",
        srx_flag: "srx --user-data-dir <DIR> (--state-dir)",
        status: "mapped",
        notes: "Visible alias routing daemon and UI state directory to `--state-dir`.",
    },
    ZedCliFlagMapping {
        zed_flag: "-v, --version",
        srx_flag: "srx -v, -V, --version",
        status: "mapped",
        notes: "Prints `srx` crate version and exits with status 0.",
    },
    ZedCliFlagMapping {
        zed_flag: "-h, --help",
        srx_flag: "srx -h, --help",
        status: "mapped",
        notes: "Prints CLI help for root and `srx edit` invocations.",
    },
    ZedCliFlagMapping {
        zed_flag: "--system-specs",
        srx_flag: "srx doctor",
        status: "superseded",
        notes: "Replaced by non-destructive `srx doctor --json` host diagnostics.",
    },
    ZedCliFlagMapping {
        zed_flag: "--dev-server-token",
        srx_flag: "refused",
        status: "refused",
        notes: "Proprietary Zed cloud dev-server tokens are rejected fail-closed.",
    },
    ZedCliFlagMapping {
        zed_flag: "--zed",
        srx_flag: "refused",
        status: "refused",
        notes: "External rival editor binary wrapper flag is refused.",
    },
    ZedCliFlagMapping {
        zed_flag: "--uninstall",
        srx_flag: "refused",
        status: "refused",
        notes: "Self-uninstall wrapper flag is not supported; use package manager removal.",
    },
];

/// Exit outcome returned when `srx --wait` completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitCloseOutcome {
    CleanClose,
    ForcedDiscard,
    Signaled(i32),
    Crashed,
}

impl WaitCloseOutcome {
    /// Maps a `--wait` completion state to a distinct POSIX exit code.
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::CleanClose => 0,
            Self::ForcedDiscard => 3,
            Self::Crashed => 70,
            Self::Signaled(sig) => {
                let raw = 128i32.saturating_add(sig);
                if raw > 0 && raw <= 255 {
                    raw as u8
                } else {
                    130
                }
            }
        }
    }

    /// Maps an `srxd` `EditorOpenResponse.error_code` to an initial wait outcome.
    pub const fn from_open_error_code(code: u32) -> Self {
        match code {
            0 => Self::CleanClose,
            3 => Self::ForcedDiscard,
            70 => Self::Crashed,
            c if c >= 128 => Self::Signaled((c - 128) as i32),
            _ => Self::Crashed,
        }
    }
}

/// Pure-Rust OS adapter implementing [`PathCheckFs`] via `srx-sys`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsPathCheckFs;

impl PathCheckFs for OsPathCheckFs {
    fn open_nofollow_nonblock_regular(&self, path: &Path) -> Result<FileMeta, PathPolicyError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| PathPolicyError::Denied("invalid target file name".to_owned()))?;
        let confined =
            ConfinedDir::open(parent).map_err(|_| PathPolicyError::SymlinkOrTraversal)?;
        let meta =
            std::fs::symlink_metadata(path).map_err(|e| PathPolicyError::Io(e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(PathPolicyError::SymlinkOrTraversal);
        }
        let file = NativeFs
            .open_read_nofollow_under(&confined, file_name)
            .map_err(|_| PathPolicyError::NotRegularFile)?;
        let fmeta = file
            .metadata()
            .map_err(|e| PathPolicyError::Io(e.to_string()))?;
        #[cfg(unix)]
        let (owner_uid, dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (fmeta.uid(), fmeta.dev(), fmeta.ino())
        };
        #[cfg(not(unix))]
        let (owner_uid, dev, ino) = (0u32, 0u64, 0u64);
        Ok(FileMeta {
            is_regular: fmeta.file_type().is_file(),
            owner_uid,
            dev,
            ino,
            size: fmeta.len(),
        })
    }

    fn read_small_regular(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<Vec<u8>, PathPolicyError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| PathPolicyError::Denied("invalid target file name".to_owned()))?;
        let confined =
            ConfinedDir::open(parent).map_err(|_| PathPolicyError::SymlinkOrTraversal)?;
        NativeFs
            .read_capped_under(&confined, file_name, max_bytes as u64)
            .map_err(|e| PathPolicyError::Io(e.to_string()))
    }

    fn current_uid(&self) -> u32 {
        #[cfg(unix)]
        {
            srx_sandbox::current_euid().unwrap_or(u32::MAX)
        }
        #[cfg(not(unix))]
        {
            0
        }
    }
}

fn rel_for_policy(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let norm = raw.trim().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    if let Some(idx) = lower.find("/.git/") {
        return norm[idx + 1..].to_owned();
    }
    if let Some(idx) = lower.find("/.ssh/") {
        return norm[idx + 1..].to_owned();
    }
    let mut cur = norm.as_str();
    while let Some(rest) = cur.strip_prefix("./") {
        cur = rest;
    }
    cur.to_owned()
}

fn is_protected_local_open_path(path: &Path) -> bool {
    let raw_rel = rel_for_policy(path);
    #[cfg(windows)]
    {
        let mut norm = raw_rel.replace('\\', "/");
        let bytes = norm.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/'
        {
            norm = norm[3..].to_owned();
        }
        srx_policy::is_protected_write_path(&norm, ActorPrincipal::HumanExplicitCli)
    }
    #[cfg(not(windows))]
    {
        if !raw_rel.contains(':') {
            return srx_policy::is_protected_write_path(&raw_rel, ActorPrincipal::HumanExplicitCli);
        }
        let underscore = raw_rel.replace(':', "_");
        let prefix_only = raw_rel
            .split('/')
            .map(|seg| seg.split(':').next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("/");
        srx_policy::is_protected_write_path(&underscore, ActorPrincipal::HumanExplicitCli)
            || srx_policy::is_protected_write_path(&prefix_only, ActorPrincipal::HumanExplicitCli)
    }
}

fn find_dot_git_ancestor(raw: &str) -> Option<(&str, &str)> {
    let lower = raw.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    if bytes.len() < 6 {
        return None;
    }
    for i in 0..=bytes.len() - 6 {
        if matches!(bytes[i], b'/' | b'\\')
            && &bytes[i + 1..i + 5] == b".git"
            && matches!(bytes[i + 5], b'/' | b'\\')
            && raw.is_char_boundary(i + 5)
            && raw.is_char_boundary(i + 6)
        {
            return Some((&raw[..i + 5], &raw[i + 6..]));
        }
    }
    None
}

fn check_linked_worktree_ancestor(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    let Some((dot_git_raw, target_rel_raw)) = find_dot_git_ancestor(&raw) else {
        return Ok(());
    };
    let dot_git = Path::new(dot_git_raw);
    let target_rel = target_rel_raw.replace('\\', "/");
    if let Ok(meta) = std::fs::symlink_metadata(dot_git)
        && meta.file_type().is_file()
    {
        srx_policy::validate_linked_worktree_gitfile(&OsPathCheckFs, dot_git, &target_rel)
            .map_err(|e| {
                format!(
                    "linked worktree validation failed for `{}`: {e}",
                    path.display()
                )
            })?;
    }
    Ok(())
}

fn open_regular_under_confined(
    confined: &ConfinedDir,
    file_name: &str,
    display_path: &Path,
) -> Result<std::fs::File, String> {
    #[cfg(unix)]
    if file_name.contains(':') {
        use std::os::unix::fs::OpenOptionsExt;
        if file_name.is_empty()
            || file_name == "."
            || file_name == ".."
            || file_name.contains('/')
            || file_name.contains('\\')
            || file_name.contains('\0')
            || file_name
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible(c))
        {
            return Err(format!(
                "invalid target file name: `{}`",
                display_path.display()
            ));
        }
        return std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock())
            .open(confined.as_path().join(file_name))
            .map_err(|e| {
                format!(
                    "cannot open regular target `{}`: {e}",
                    display_path.display()
                )
            });
    }
    NativeFs
        .open_read_nofollow_under(confined, file_name)
        .map_err(|e| {
            format!(
                "cannot open regular target `{}`: {e}",
                display_path.display()
            )
        })
}

/// Validates one local open target with `O_NOFOLLOW | O_NONBLOCK`, regular-file, and policy checks.
pub fn validate_local_open_target(path: &Path) -> Result<(), String> {
    if is_protected_local_open_path(path) {
        return Err(format!(
            "protected path rejected for CLI open: `{}`",
            path.display()
        ));
    }
    check_linked_worktree_ancestor(path)?;

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("symlink target rejected: `{}`", path.display()));
            }
            if meta.file_type().is_dir() {
                return Ok(());
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let file_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| format!("invalid target file name: `{}`", path.display()))?;
            let confined = ConfinedDir::open(parent)
                .map_err(|e| format!("invalid target parent `{}`: {e}", parent.display()))?;
            let file = open_regular_under_confined(&confined, file_name, path)?;
            let fmeta = file
                .metadata()
                .map_err(|e| format!("stat target `{}`: {e}", path.display()))?;
            if !fmeta.file_type().is_file() {
                return Err(format!("non-regular target rejected: `{}`", path.display()));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
                && let Ok(pmeta) = std::fs::symlink_metadata(parent)
                && pmeta.file_type().is_symlink()
            {
                return Err(format!(
                    "symlink parent directory rejected: `{}`",
                    parent.display()
                ));
            }
            Ok(())
        }
        Err(err) => Err(format!("cannot inspect target `{}`: {err}", path.display())),
    }
}

fn format_ssh_remote_uri(user: Option<&str>, host: &str, port: Option<u16>, path: &str) -> String {
    let mut out = String::from("ssh://");
    if let Some(u) = user {
        out.push_str(u);
        out.push('@');
    }
    if host.contains(':') && !host.starts_with('[') {
        out.push('[');
        out.push_str(host);
        out.push(']');
    } else {
        out.push_str(host);
    }
    if let Some(p) = port {
        use std::fmt::Write;
        let _ = write!(&mut out, ":{p}");
    }
    out.push_str(path);
    out
}

fn collect_open_request_paths(plan: &OpenDispatchPlan) -> (Vec<String>, Option<u32>, Option<u32>) {
    let mut paths = Vec::new();
    let mut first_line = None;
    let mut first_col = None;
    for target in &plan.targets {
        match target {
            OpenTarget::LocalFile { path, line, col } => {
                if first_line.is_none() {
                    first_line = line.and_then(|v| u32::try_from(v).ok());
                }
                if first_col.is_none() {
                    first_col = col.and_then(|v| u32::try_from(v).ok());
                }
                paths.push(path.clone());
            }
            OpenTarget::Stdin => paths.push("-".to_owned()),
            OpenTarget::SshRemote {
                user,
                host,
                port,
                path,
                ..
            } => paths.push(format_ssh_remote_uri(user.as_deref(), host, *port, path)),
            OpenTarget::SrxRef { uri, .. } => paths.push(uri.clone()),
        }
    }
    for (left, right) in &plan.diff_pairs {
        if let OpenTarget::LocalFile { path, .. } = left {
            paths.push(path.clone());
        }
        if let OpenTarget::LocalFile { path, .. } = right {
            paths.push(path.clone());
        }
    }
    paths.truncate(srx_proto::MAX_EDITOR_OPEN_PATHS);
    (paths, first_line, first_col)
}

fn format_wait_handle_hex(id: srx_proto::WaitHandleId) -> String {
    let mut out = String::with_capacity(32);
    for b in id.0 {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Validates every target, reads bounded stdin if requested, and optionally dispatches
/// `CMD_EDITOR_OPEN` to a live `srxd` daemon.
pub fn execute_open_plan(
    plan: &OpenDispatchPlan,
    opts: &UiLaunchOptions,
    output_format: &str,
    dispatch_to_daemon: bool,
) -> Result<ExitCode, String> {
    if let Some(ref t) = opts.theme {
        crate::validate_theme_slug(t)?;
    }
    for target in &plan.targets {
        if let OpenTarget::LocalFile { path, .. } = target
            && let Err(msg) = validate_local_open_target(Path::new(path))
        {
            eprintln!("ERROR: {msg}");
            return Ok(ExitCode::from(2));
        }
    }
    for (left, right) in &plan.diff_pairs {
        for side in [left, right] {
            if let OpenTarget::LocalFile { path, .. } = side
                && let Err(msg) = validate_local_open_target(Path::new(path))
            {
                eprintln!("ERROR: {msg}");
                return Ok(ExitCode::from(2));
            }
        }
    }

    let stdin_capture = if plan.targets.iter().any(|t| matches!(t, OpenTarget::Stdin))
        && !std::io::stdin().is_terminal()
    {
        match read_bounded_stdin() {
            Ok(cap) => Some(cap),
            Err(msg) => {
                eprintln!("ERROR: {msg}");
                return Ok(ExitCode::from(2));
            }
        }
    } else {
        None
    };

    let mut wait_handle_hex = None;
    let mut exit_code = WaitCloseOutcome::CleanClose.exit_code();
    if dispatch_to_daemon
        && let Some(ref state_dir) = opts.state_dir
        && state_dir.join("client.sock").exists()
    {
        let (paths, line, col) = collect_open_request_paths(plan);
        let req = srx_proto::EditorOpenRequest {
            paths,
            line,
            col,
            diff: !plan.diff_pairs.is_empty(),
            add_folder: plan.add_to_window,
            new_window: plan.new_window,
            wait: plan.wait,
            actor_principal: srx_proto::EDITOR_ACTOR_HUMAN_EXPLICIT_CLI,
        };
        let resp: srx_proto::EditorOpenResponse = crate::client::rpc_call_structured(
            state_dir,
            srx_proto::SocketPlane::Client,
            srx_proto::CMD_EDITOR_OPEN,
            &req,
        )
        .map_err(|e| format!("editor open RPC failed: {e}"))?;
        if resp.error_code != 0 {
            exit_code = WaitCloseOutcome::from_open_error_code(resp.error_code).exit_code();
        }
        if let Some(id) = resp.wait_handle_id {
            wait_handle_hex = Some(format_wait_handle_hex(id));
            if plan.wait && resp.error_code == 0 {
                let wait_req = srx_proto::EditorWaitEventRequest {
                    wait_handle_id: id,
                    state: "wait".to_owned(),
                    exit_code: None,
                };
                exit_code = match crate::client::rpc_call_structured::<
                    _,
                    srx_proto::EditorWaitEventResponse,
                >(
                    state_dir,
                    srx_proto::SocketPlane::Client,
                    srx_proto::CMD_EDITOR_WAIT_EVENT,
                    &wait_req,
                ) {
                    Ok(wait_resp) => {
                        match wait_resp
                            .exit_code
                            .unwrap_or(srx_proto::EDITOR_EXIT_CLEAN_CLOSE)
                        {
                            0 => WaitCloseOutcome::CleanClose.exit_code(),
                            3 => WaitCloseOutcome::ForcedDiscard.exit_code(),
                            70 => WaitCloseOutcome::Crashed.exit_code(),
                            c if (128..=255).contains(&c) => c as u8,
                            _ => WaitCloseOutcome::Crashed.exit_code(),
                        }
                    }
                    Err(_) => WaitCloseOutcome::Crashed.exit_code(),
                };
            }
        }
    }

    let ui_argv = build_ui_launch_argv(plan, opts);
    if output_format.eq_ignore_ascii_case("json") {
        let mut value =
            serde_json::to_value(plan).map_err(|e| format!("JSON encode error: {e}"))?;
        if let Some(obj) = value.as_object_mut() {
            obj.insert("ui_argv".to_owned(), serde_json::json!(ui_argv));
            if let Some(ref cap) = stdin_capture {
                obj.insert("stdin_bytes".to_owned(), serde_json::json!(cap.bytes));
                obj.insert("stdin_lines".to_owned(), serde_json::json!(cap.lines));
                obj.insert("stdin_sha256".to_owned(), serde_json::json!(cap.sha256));
            }
            if let Some(ref handle) = wait_handle_hex {
                obj.insert("wait_handle_id".to_owned(), serde_json::json!(handle));
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| format!("JSON encode error: {e}"))?
        );
    } else {
        let wait_suffix = wait_handle_hex
            .map(|h| format!(" wait_handle={h}"))
            .unwrap_or_default();
        println!(
            "open plan: targets={} diffs={} wait={} add={} new={} reuse={} foreground={}{}{}",
            plan.targets.len(),
            plan.diff_pairs.len(),
            plan.wait,
            plan.add_to_window,
            plan.new_window,
            plan.reuse_window,
            plan.foreground,
            stdin_capture
                .map(|c| format!(
                    " stdin_bytes={} stdin_lines={} stdin_sha256={}",
                    c.bytes, c.lines, c.sha256
                ))
                .unwrap_or_default(),
            wait_suffix
        );
    }
    Ok(ExitCode::from(exit_code))
}

use srx_proto::is_invisible_format as is_bidi_or_invisible;

fn has_forbidden_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c == '\0' || c.is_control() || is_bidi_or_invisible(c))
}

fn has_shell_meta(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '\'' | '"' | '\\'
            )
    })
}

fn has_uri_scheme(raw: &str) -> bool {
    let Some((scheme, _)) = raw.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn split_windows_drive(raw: &str) -> (&str, &str) {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        (&raw[..2], &raw[2..])
    } else {
        ("", raw)
    }
}

fn parse_positive_coord(raw: &str, label: &str) -> Result<usize, String> {
    let val = raw
        .parse::<usize>()
        .map_err(|_| format!("invalid {label} number `{raw}`"))?;
    if val == 0 || val > MAX_LINE_OR_COL {
        return Err(format!(
            "invalid {label} number `{raw}`: value must be 1..={MAX_LINE_OR_COL}"
        ));
    }
    Ok(val)
}

fn split_optional_line_col(rest: &str) -> Result<(&str, Option<usize>, Option<usize>), String> {
    let Some(last_colon) = rest.rfind(':') else {
        return Ok((rest, None, None));
    };
    let last_seg = &rest[last_colon + 1..];
    if last_seg.is_empty() || !last_seg.bytes().all(|b| b.is_ascii_digit()) {
        return Ok((rest, None, None));
    }
    let before_last = &rest[..last_colon];
    if let Some(prev_colon) = before_last.rfind(':') {
        let mid_seg = &before_last[prev_colon + 1..];
        if !mid_seg.is_empty() && mid_seg.bytes().all(|b| b.is_ascii_digit()) {
            let path_body = &before_last[..prev_colon];
            if path_body.is_empty() {
                return Err("open target path before line and column cannot be empty".to_owned());
            }
            let ln = parse_positive_coord(mid_seg, "line")?;
            let cl = parse_positive_coord(last_seg, "column")?;
            return Ok((path_body, Some(ln), Some(cl)));
        }
    }
    if before_last.is_empty() {
        return Err("open target path before line number cannot be empty".to_owned());
    }
    let ln = parse_positive_coord(last_seg, "line")?;
    Ok((before_last, Some(ln), None))
}

fn validate_ssh_user(user: &str, raw: &str) -> Result<(), String> {
    if user.is_empty() || user.len() > MAX_SSH_USER_BYTES {
        return Err(format!(
            "invalid SSH username length in `{raw}` (must be 1..={MAX_SSH_USER_BYTES} bytes)"
        ));
    }
    if user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid SSH username in `{raw}`"));
    }
    Ok(())
}

fn validate_ssh_hostname(host: &str, raw: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > MAX_SSH_HOST_BYTES {
        return Err(format!(
            "invalid SSH host length in `{raw}` (must be 1..={MAX_SSH_HOST_BYTES} bytes)"
        ));
    }
    if host.starts_with('-') || host.starts_with('.') || host.ends_with('.') || host.contains("..")
    {
        return Err(format!("invalid SSH host `{host}` in `{raw}`"));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid SSH host `{host}` in `{raw}`"));
        }
    }
    Ok(())
}

/// Builds a typed, shell-free `ssh` argument vector terminated with `--`.
pub fn build_ssh_argv(user: Option<&str>, host: &str, port: Option<u16>) -> Vec<String> {
    let mut argv = vec![
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
        "-o".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
    ];
    if let Some(p) = port {
        argv.push("-p".to_owned());
        argv.push(p.to_string());
    }
    argv.push("--".to_owned());
    let dest = match user {
        Some(u) => format!("{u}@{host}"),
        None => host.to_owned(),
    };
    argv.push(dest);
    argv
}

fn parse_ssh_uri(raw: &str) -> Result<OpenTarget, String> {
    let rest = raw
        .strip_prefix("ssh://")
        .ok_or_else(|| "expected ssh:// prefix".to_owned())?;
    if rest.is_empty() || has_forbidden_chars(rest) || has_shell_meta(rest) {
        return Err(format!("invalid SSH URI `{raw}`"));
    }
    let (authority, raw_path) = match rest.split_once('/') {
        Some((auth, p)) => (auth, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() {
        return Err(format!("SSH URI missing host: `{raw}`"));
    }
    let (user, host_port) = match authority.split_once('@') {
        Some((u, hp)) => {
            if hp.contains('@') {
                return Err(format!(
                    "SSH URI authority cannot contain multiple `@` symbols: `{raw}`"
                ));
            }
            if u.contains(':') {
                return Err("embedded SSH passwords in URIs are not allowed".to_owned());
            }
            validate_ssh_user(u, raw)?;
            (Some(u.to_owned()), hp)
        }
        None => (None, authority),
    };

    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| format!("unclosed IPv6 host in `{raw}`"))?;
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 host in `{raw}`"));
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p_str) = tail.strip_prefix(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid SSH port in `{raw}`"))?;
            if p == 0 {
                return Err(format!("SSH port must be non-zero in `{raw}`"));
            }
            Some(p)
        } else {
            return Err(format!("invalid SSH host suffix in `{raw}`"));
        };
        (ipv6.to_owned(), port)
    } else {
        let (h, p_opt) = match host_port.rsplit_once(':') {
            Some((h, p_str)) => {
                let p = p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid SSH port in `{raw}`"))?;
                if p == 0 {
                    return Err(format!("SSH port must be non-zero in `{raw}`"));
                }
                (h, Some(p))
            }
            None => (host_port, None),
        };
        validate_ssh_hostname(h, raw)?;
        (h.to_owned(), p_opt)
    };

    if raw_path.contains('?') || raw_path.contains('#') || raw_path.contains('%') {
        return Err(format!(
            "remote SSH path cannot contain `?`, `#`, or `%`: `{raw}`"
        ));
    }
    let (clean_path, line, col) = split_optional_line_col(&raw_path)?;
    if clean_path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(format!(
            "remote SSH path cannot contain `.` or `..` traversal segments: `{raw}`"
        ));
    }
    let ssh_argv = build_ssh_argv(user.as_deref(), &host, port);

    Ok(OpenTarget::SshRemote {
        user,
        host,
        port,
        path: clean_path.to_owned(),
        line,
        col,
        ssh_argv,
    })
}

impl OpenTarget {
    /// Parses and validates one CLI open target (`-`, `ssh://...`, or `path[:line[:col]]`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() || raw.len() > MAX_OPEN_TARGET_BYTES {
            return Err(format!(
                "open target length must be 1..={MAX_OPEN_TARGET_BYTES} bytes"
            ));
        }
        if has_forbidden_chars(raw) {
            return Err(
                "open target contains NUL, control, or Unicode BiDi/invisible characters"
                    .to_owned(),
            );
        }
        if raw == "-" {
            return Ok(Self::Stdin);
        }
        if raw.starts_with("ssh://") {
            return parse_ssh_uri(raw);
        }
        if raw
            .to_ascii_lowercase()
            .starts_with(srx_kit::SRX_REF_SCHEME)
        {
            let target = srx_kit::SrxRefUri::parse(raw)
                .map_err(|e| format!("invalid srx-ref URI `{raw}`: {e}"))?;
            return Ok(Self::SrxRef {
                uri: target.to_uri(),
                target,
            });
        }
        if has_uri_scheme(raw) {
            return Err(format!(
                "unsupported URI scheme in `{raw}`; use ssh://[user@]host[:port]/path"
            ));
        }
        let (drive, rest) = split_windows_drive(raw);
        if rest.is_empty() {
            return Err(format!("invalid local open target `{raw}`"));
        }
        if Path::new(raw).exists() {
            return Ok(Self::LocalFile {
                path: raw.to_owned(),
                line: None,
                col: None,
            });
        }
        let (path_body, line, col) = split_optional_line_col(rest)?;
        let path = format!("{drive}{path_body}");
        if path.is_empty() {
            return Err(format!("open target path is empty: `{raw}`"));
        }
        Ok(Self::LocalFile { path, line, col })
    }
}

/// Validates and builds an [`OpenDispatchPlan`] from CLI flags and positional targets.
pub fn build_open_dispatch_plan(
    raw_targets: &[String],
    flags: OpenPlanFlags,
    diff_args: &[String],
) -> Result<OpenDispatchPlan, String> {
    if flags.add_to_window && flags.new_window {
        return Err("--add and --new cannot be combined".to_owned());
    }
    if flags.reuse_window && (flags.add_to_window || flags.new_window) {
        return Err("--reuse cannot be combined with --add or --new".to_owned());
    }
    if raw_targets.len() > MAX_OPEN_TARGETS {
        return Err(format!(
            "target count exceeds maximum limit of {MAX_OPEN_TARGETS}"
        ));
    }
    if !diff_args.len().is_multiple_of(2) {
        return Err("--diff requires pairs of LEFT and RIGHT target paths".to_owned());
    }
    let diff_count = diff_args.len() / 2;
    if diff_count > MAX_DIFF_PAIRS {
        return Err(format!(
            "diff pair count exceeds maximum limit of {MAX_DIFF_PAIRS}"
        ));
    }

    let mut targets = Vec::with_capacity(raw_targets.len());
    let mut seen_stdin = false;
    for raw in raw_targets {
        let target = OpenTarget::parse(raw)?;
        if matches!(target, OpenTarget::Stdin) {
            if seen_stdin {
                return Err("stdin target `-` can appear only once".to_owned());
            }
            seen_stdin = true;
        }
        targets.push(target);
    }

    let mut diff_pairs = Vec::with_capacity(diff_count);
    for [left_raw, right_raw] in diff_args.as_chunks::<2>().0 {
        let left = OpenTarget::parse(left_raw)?;
        let right = OpenTarget::parse(right_raw)?;
        if !matches!(left, OpenTarget::LocalFile { .. })
            || !matches!(right, OpenTarget::LocalFile { .. })
        {
            return Err("--diff accepts local file paths only".to_owned());
        }
        diff_pairs.push((left, right));
    }
    let diff_pair = diff_pairs.first().cloned();

    Ok(OpenDispatchPlan {
        targets,
        wait: flags.wait,
        add_to_window: flags.add_to_window,
        new_window: flags.new_window,
        reuse_window: flags.reuse_window,
        foreground: flags.foreground,
        diff_pair,
        diff_pairs,
    })
}

/// Reads bounded UTF-8 stdin from an arbitrary reader and computes bytes, lines, and SHA-256.
pub fn read_bounded_stdin_from<R: Read>(
    reader: R,
    max_bytes: usize,
) -> Result<StdinCapture, String> {
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading stdin: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("stdin exceeds {max_bytes} byte limit"));
    }
    if buf.contains(&0) {
        return Err("stdin cannot contain NUL bytes".to_owned());
    }
    let text = String::from_utf8(buf).map_err(|_| "stdin must be valid UTF-8 text".to_owned())?;
    let digest = Sha256::digest(text.as_bytes());
    let mut sha256 = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut sha256, "{byte:02x}");
    }
    Ok(StdinCapture {
        bytes: text.len(),
        lines: text.lines().count(),
        sha256,
    })
}

/// Reads bounded UTF-8 stdin bytes when `-` is requested in a non-TTY invocation.
pub fn read_bounded_stdin() -> Result<StdinCapture, String> {
    read_bounded_stdin_from(std::io::stdin().lock(), MAX_OPEN_STDIN_BYTES)
}

fn first_workspace_hint(plan: &OpenDispatchPlan, add_dirs: &[PathBuf]) -> Option<PathBuf> {
    for target in &plan.targets {
        if let OpenTarget::LocalFile { path, .. } = target {
            let p = Path::new(path);
            if std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir()) {
                return Some(p.to_path_buf());
            }
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                return Some(parent.to_path_buf());
            }
            return Some(PathBuf::from("."));
        }
    }
    if let Some((OpenTarget::LocalFile { path, .. }, _)) = plan.diff_pairs.first() {
        let p = Path::new(path);
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            return Some(parent.to_path_buf());
        }
        return Some(PathBuf::from("."));
    }
    add_dirs.first().cloned()
}

/// Builds typed, shell-free `srx-ui` launch arguments for an [`OpenDispatchPlan`].
pub fn build_ui_launch_argv(plan: &OpenDispatchPlan, opts: &UiLaunchOptions) -> Vec<String> {
    let mut argv = vec!["--window".to_owned()];
    if let Some(workspace) = first_workspace_hint(plan, &opts.add_dirs) {
        argv.push("--workspace".to_owned());
        argv.push(workspace.to_string_lossy().into_owned());
    }
    if let Some(ref state_dir) = opts.state_dir {
        argv.push("--state-dir".to_owned());
        argv.push(state_dir.to_string_lossy().into_owned());
    }
    if let Some(ref theme) = opts.theme {
        argv.push("--theme".to_owned());
        argv.push(theme.clone());
    }
    if let Some(ref font_profile) = opts.font_profile {
        argv.push("--font-profile".to_owned());
        argv.push(font_profile.clone());
    }
    if opts.cvd_safe == Some(true) {
        argv.push("--cvd-safe".to_owned());
    }
    argv
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_windows_drive_paths_with_optional_line_col() -> Result<(), String> {
        let plain = OpenTarget::parse(r"C:\repo\src\lib.rs")?;
        assert_eq!(
            plain,
            OpenTarget::LocalFile {
                path: r"C:\repo\src\lib.rs".to_owned(),
                line: None,
                col: None,
            }
        );

        let with_line = OpenTarget::parse(r"C:\repo\src\lib.rs:42")?;
        assert_eq!(
            with_line,
            OpenTarget::LocalFile {
                path: r"C:\repo\src\lib.rs".to_owned(),
                line: Some(42),
                col: None,
            }
        );

        let with_col = OpenTarget::parse(r"C:\repo\src\lib.rs:42:7")?;
        assert_eq!(
            with_col,
            OpenTarget::LocalFile {
                path: r"C:\repo\src\lib.rs".to_owned(),
                line: Some(42),
                col: Some(7),
            }
        );

        assert!(OpenTarget::parse("C:").is_err());
        assert!(OpenTarget::parse("src/main.rs:0").is_err());
        assert!(OpenTarget::parse("src/main.rs:10:0").is_err());
        assert!(OpenTarget::parse(":42").is_err());
        Ok(())
    }

    #[test]
    fn rejects_unsafe_uris_and_emits_typed_ssh_argv() -> Result<(), String> {
        let parsed = OpenTarget::parse("ssh://alice@dev.example.com:2222/srv/app/lib.rs:18:4")?;
        assert_eq!(
            parsed,
            OpenTarget::SshRemote {
                user: Some("alice".to_owned()),
                host: "dev.example.com".to_owned(),
                port: Some(2222),
                path: "/srv/app/lib.rs".to_owned(),
                line: Some(18),
                col: Some(4),
                ssh_argv: vec![
                    "-o".to_owned(),
                    "BatchMode=yes".to_owned(),
                    "-o".to_owned(),
                    "ClearAllForwardings=yes".to_owned(),
                    "-p".to_owned(),
                    "2222".to_owned(),
                    "--".to_owned(),
                    "alice@dev.example.com".to_owned(),
                ],
            }
        );

        let ipv6 = OpenTarget::parse("ssh://[2001:db8::1]:2200/workspace/main.rs")?;
        assert!(matches!(
            ipv6,
            OpenTarget::SshRemote {
                ref host,
                port: Some(2200),
                ..
            } if host == "2001:db8::1"
        ));

        for bad in [
            "ssh://-oProxyCommand=id@evil.example/repo",
            "ssh://user@-oProxyCommand=id/repo",
            "ssh://user:secret@dev.example.com/repo",
            "ssh://user@a@b/repo",
            "ssh://dev.example.com:0/repo",
            "ssh://dev.example.com/repo/../etc/passwd",
            "ssh://dev.example.com/repo?cmd=id",
            "ssh://dev.example.com/repo#frag",
            "ssh://dev.example.com/repo\u{200B}x",
            "ssh://[not-ipv6]/repo",
            "https://example.com/file.rs",
            "file:///etc/passwd",
        ] {
            assert!(OpenTarget::parse(bad).is_err(), "must reject `{bad}`");
        }
        Ok(())
    }

    #[test]
    fn reads_bounded_stdin_with_sha256_lines_and_nul_guard() -> Result<(), String> {
        let cap = read_bounded_stdin_from(Cursor::new(b"alpha\nbeta\n"), 64)?;
        assert_eq!(cap.bytes, 11);
        assert_eq!(cap.lines, 2);
        assert_eq!(cap.sha256.len(), 64);

        assert!(read_bounded_stdin_from(Cursor::new(b"0123456789"), 4).is_err());
        assert!(read_bounded_stdin_from(Cursor::new(b"bad\0byte"), 64).is_err());
        assert!(read_bounded_stdin_from(Cursor::new([0xff_u8, 0xfe]), 64).is_err());
        Ok(())
    }

    #[test]
    fn wait_close_outcomes_emit_distinct_exit_codes() {
        assert_eq!(WaitCloseOutcome::CleanClose.exit_code(), 0);
        assert_eq!(WaitCloseOutcome::ForcedDiscard.exit_code(), 3);
        assert_eq!(WaitCloseOutcome::Crashed.exit_code(), 70);
        assert_eq!(WaitCloseOutcome::Signaled(2).exit_code(), 130);
    }

    #[test]
    fn local_open_validation_enforces_regular_file_and_policy_rules() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!(
            "srx-open-cli-test-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).map_err(|e| e.to_string())?;
        let regular = dir.join("note.txt");
        std::fs::write(&regular, b"hello").map_err(|e| e.to_string())?;
        let commit_msg = dir.join(".git").join("COMMIT_EDITMSG");
        std::fs::write(&commit_msg, b"feat: ok").map_err(|e| e.to_string())?;
        let git_cfg = dir.join(".git").join("config");
        std::fs::write(&git_cfg, b"[core]\n").map_err(|e| e.to_string())?;

        assert!(validate_local_open_target(&regular).is_ok());
        assert!(validate_local_open_target(&dir).is_ok());
        assert!(validate_local_open_target(&dir.join("new-file.txt")).is_ok());
        assert!(validate_local_open_target(&commit_msg).is_ok());
        assert!(validate_local_open_target(&git_cfg).is_err());

        #[cfg(not(windows))]
        {
            let colon_log = dir.join("log:12");
            std::fs::write(&colon_log, b"literal\n").map_err(|e| e.to_string())?;
            assert!(validate_local_open_target(&colon_log).is_ok());
            assert!(validate_local_open_target(&dir.join(".env:12")).is_err());
            assert!(validate_local_open_target(&dir.join("Cargo.toml:12")).is_err());
            assert!(
                validate_local_open_target(&dir.join(".git").join("COMMIT_EDITMSG:1")).is_err()
            );
        }

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&regular, &link).map_err(|e| e.to_string())?;
            assert!(validate_local_open_target(&link).is_err());

            let plan = build_open_dispatch_plan(
                &[link.to_string_lossy().into_owned()],
                OpenPlanFlags::default(),
                &[],
            )?;
            let code = execute_open_plan(&plan, &UiLaunchOptions::default(), "text", false)?;
            assert_eq!(code, ExitCode::from(2));
        }

        let ok_plan = build_open_dispatch_plan(
            &[regular.to_string_lossy().into_owned()],
            OpenPlanFlags::default(),
            &[],
        )?;
        let ok_code = execute_open_plan(&ok_plan, &UiLaunchOptions::default(), "text", false)?;
        assert_eq!(ok_code, ExitCode::SUCCESS);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn zed_cli_flag_parity_matrix_is_complete_and_unique() {
        assert_eq!(ZED_CLI_FLAG_PARITY_MATRIX.len(), 16);
        let mut seen = std::collections::BTreeSet::new();
        for entry in ZED_CLI_FLAG_PARITY_MATRIX {
            assert!(!entry.zed_flag.is_empty());
            assert!(!entry.srx_flag.is_empty());
            assert!(!entry.notes.is_empty());
            assert!(
                matches!(entry.status, "mapped" | "superseded" | "refused"),
                "unexpected status `{}` for `{}`",
                entry.status,
                entry.zed_flag
            );
            assert!(
                seen.insert(entry.zed_flag),
                "duplicate zed_flag `{}`",
                entry.zed_flag
            );
        }
    }

    #[test]
    fn rejects_reuse_combined_with_add_or_new() -> Result<(), String> {
        let targets = vec!["src/lib.rs".to_owned()];
        assert!(
            build_open_dispatch_plan(
                &targets,
                OpenPlanFlags {
                    reuse_window: true,
                    add_to_window: true,
                    ..OpenPlanFlags::default()
                },
                &[],
            )
            .is_err()
        );
        assert!(
            build_open_dispatch_plan(
                &targets,
                OpenPlanFlags {
                    reuse_window: true,
                    new_window: true,
                    ..OpenPlanFlags::default()
                },
                &[],
            )
            .is_err()
        );
        let ok = build_open_dispatch_plan(
            &targets,
            OpenPlanFlags {
                wait: true,
                reuse_window: true,
                foreground: true,
                ..OpenPlanFlags::default()
            },
            &[],
        )?;
        assert!(ok.wait);
        assert!(ok.reuse_window);
        assert!(ok.foreground);
        assert!(!ok.add_to_window);
        assert!(!ok.new_window);
        Ok(())
    }

    #[test]
    fn open_target_extracts_note_target() -> Result<(), String> {
        let note = OpenTarget::parse("srx-ref://note/journal/2026-12-26#b2")?;
        assert_eq!(note.note_target(), Some(("journal/2026-12-26", Some("b2"))));
        let file = OpenTarget::parse("srx-ref://file/wt1/src/lib.rs:10")?;
        assert_eq!(file.note_target(), None);
        Ok(())
    }

    #[test]
    fn has_forbidden_chars_rejects_canonical_invisible_format_scalars() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{180E}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            let s = format!("a{ch}b");
            assert!(
                has_forbidden_chars(&s),
                "expected forbidden char match for U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn hardens_ssh_canonical_uris_traversal_and_protected_paths() -> Result<(), String> {
        let plan = build_open_dispatch_plan(
            &[
                "ssh://alice@[2001:db8::1]:2222/workspace/lib.rs".to_owned(),
                "ssh://bob@dev.example.com/srv/app.rs".to_owned(),
            ],
            OpenPlanFlags::default(),
            &[],
        )?;
        let (paths, _, _) = collect_open_request_paths(&plan);
        assert_eq!(
            paths,
            vec![
                "ssh://alice@[2001:db8::1]:2222/workspace/lib.rs",
                "ssh://bob@dev.example.com/srv/app.rs",
            ]
        );

        for bad in [
            "ssh://dev.example.com/repo/%2e%2e/etc/passwd",
            "ssh://dev.example.com/repo/./main.rs",
        ] {
            assert!(OpenTarget::parse(bad).is_err(), "must reject `{bad}`");
        }

        for protected in [
            "/tmp/repo/.GIT/config",
            "/tmp/repo/.SSH/id_rsa",
            r"repo\.git\hooks\pre-commit",
            r"C:\repo\.git\config",
        ] {
            assert!(
                is_protected_local_open_path(Path::new(protected)),
                "must protect `{protected}`"
            );
        }
        assert!(!is_protected_local_open_path(Path::new(
            r"C:\repo\.git\COMMIT_EDITMSG"
        )));
        assert!(OpenTarget::parse("c:").is_err());
        assert_eq!(
            rel_for_policy(Path::new(r"C:\repo\.git\COMMIT_EDITMSG")),
            ".git/COMMIT_EDITMSG"
        );
        assert_eq!(
            rel_for_policy(Path::new(r"C:\Users\dev\.ssh\id_ed25519")),
            ".ssh/id_ed25519"
        );
        assert_eq!(
            find_dot_git_ancestor(r"C:\repo\.git\COMMIT_EDITMSG"),
            Some((r"C:\repo\.git", "COMMIT_EDITMSG"))
        );
        assert_eq!(
            find_dot_git_ancestor("/repo/.git/hooks/pre-commit"),
            Some(("/repo/.git", "hooks/pre-commit"))
        );
        Ok(())
    }
}
