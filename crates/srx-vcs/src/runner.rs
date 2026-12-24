//! Hardened out-of-process `git` runner, capability probe, and ref/OID validators (`VCS-01, 02, 10, 12`).

use crate::VcsError;
use crate::audit::{is_bidi_override, is_blocked_config_entry};
use srx_proto::{Oid, RepoHashAlgo};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Default limit for stdout bytes that one `git` command buffers (`32 MiB`).
pub const DEFAULT_MAX_STDOUT_BYTES: usize = 32 * 1024 * 1024;
/// Default limit for stderr bytes that one `git` command buffers (`64 KiB`).
pub const DEFAULT_MAX_STDERR_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 bytes that Sharbh copies into [`VcsError::SubprocessFailed::stderr_tail`].
pub const MAX_STDERR_TAIL_BYTES: usize = 4 * 1024;
/// Maximum byte length accepted for a Git refname.
pub const MAX_REF_NAME_BYTES: usize = 1_024;
/// Default wall-clock timeout for one `git` subprocess in seconds.
pub const DEFAULT_CMD_TIMEOUT_SECS: u64 = 60;

const ZERO_SHA1_HEX: &str = "0000000000000000000000000000000000000000";
const ZERO_SHA256_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const FORBIDDEN_EXTRA_ENV: &[&str] = &[
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_ALLOW_PROTOCOL",
    "GIT_PROTOCOL_FROM_USER",
    "GIT_UPLOAD_PACK",
    "GIT_RECEIVE_PACK",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_PROXY_COMMAND",
    "GIT_COMMON_DIR",
    "GIT_ATTR_SOURCE",
    "GIT_HOOKS_PATH",
    "GIT_SSH_VARIANT",
    "GIT_REPLACE_REF_BASE",
    "GIT_GRAFT_FILE",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "PATH",
    "HOME",
    "XDG_CONFIG_HOME",
    "SHELL",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "IFS",
    "PROMPT_COMMAND",
    "CDPATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONINSPECT",
    "PERL5OPT",
    "PERL5LIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "RUSTC_WRAPPER",
];

const MAX_REMOTE_URL_BYTES: usize = 4_096;

/// Parsed host `git --version` version record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GitVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

/// Host `git` feature capabilities and compatibility warnings (`VCS-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitCapabilities {
    pub version: GitVersion,
    pub supports_sha256: bool,
    pub supports_reftable: bool,
    pub warnings: Vec<String>,
}

/// Bounded retry policy for transient file-sharing and reftable lock errors (`VCS-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u8,
    pub base_delay_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            base_delay_ms: 10,
        }
    }
}

/// Hardened out-of-process `git` runner that blocks untrusted hooks and uses a safe environment.
#[derive(Clone, Debug)]
pub struct HardenedGitRunner {
    git_bin: PathBuf,
    allow_global_config: bool,
    retry: RetryPolicy,
    max_stdout_bytes: usize,
    timeout: Duration,
}

impl Default for HardenedGitRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl HardenedGitRunner {
    /// Creates a runner from host `PATH` with fail-closed defaults.
    pub fn new() -> Self {
        Self {
            git_bin: resolve_git_binary(),
            allow_global_config: false,
            retry: RetryPolicy::default(),
            max_stdout_bytes: DEFAULT_MAX_STDOUT_BYTES,
            timeout: Duration::from_secs(DEFAULT_CMD_TIMEOUT_SECS),
        }
    }

    /// Overrides the retry policy for sharing-violation retries (`VCS-10`).
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry = RetryPolicy {
            max_attempts: policy.max_attempts.max(1),
            base_delay_ms: policy.base_delay_ms,
        };
        self
    }

    /// Enables the global Git configuration file of the user (default: `false`).
    pub fn with_allow_global_config(mut self, allow: bool) -> Self {
        self.allow_global_config = allow;
        self
    }

    /// Sets the maximum stdout bytes that each command captures.
    pub fn with_max_stdout_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stdout_bytes = max_bytes.max(1);
        self
    }

    /// Returns the configured [`RetryPolicy`].
    pub fn retry_policy(&self) -> RetryPolicy {
        self.retry
    }

    /// Blocks any attempt to re-enable repository hooks without explicit trust.
    pub fn require_hooks_disabled(&self, requested_enable_hooks: bool) -> Result<(), VcsError> {
        if requested_enable_hooks {
            return Err(VcsError::HookExecutionDenied);
        }
        Ok(())
    }

    /// Runs `git`, requires exit status `0`, and returns captured stdout bytes.
    pub fn run(
        &self,
        cwd: &Path,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Result<Vec<u8>, VcsError> {
        let (code, stdout, stderr) = self.run_status(cwd, args, extra_env)?;
        if code != 0 {
            return Err(VcsError::SubprocessFailed {
                exit_code: code,
                stderr_tail: stderr_tail(&stderr),
            });
        }
        Ok(stdout)
    }

    /// Runs `git` and returns trimmed UTF-8 stdout on exit status `0`.
    pub fn run_utf8(
        &self,
        cwd: &Path,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Result<String, VcsError> {
        let bytes = self.run(cwd, args, extra_env)?;
        Ok(String::from_utf8_lossy(&bytes).trim().to_owned())
    }

    /// Runs `git` and returns `(exit_code, stdout, stderr)` with bounded pipe reads.
    pub fn run_status(
        &self,
        cwd: &Path,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Result<(i32, Vec<u8>, Vec<u8>), VcsError> {
        validate_caller_args(args)?;
        validate_extra_env(extra_env)?;

        let max_attempts = self.retry.max_attempts.max(1);
        let pid = u64::from(std::process::id());
        let mut attempt: u8 = 1;
        loop {
            let mut cmd = self.build_command(cwd, args, extra_env);
            let mut child = cmd.spawn().map_err(|e| VcsError::BinaryMissing {
                name: format!("git: {e}"),
            })?;

            let stdout_cap = self.max_stdout_bytes;
            let stdout_handle = child.stdout.take().map(|mut pipe| {
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let _ = (&mut pipe)
                        .take((stdout_cap as u64).saturating_add(1))
                        .read_to_end(&mut buf);
                    buf
                })
            });
            let stderr_handle = child.stderr.take().map(|mut pipe| {
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let _ = (&mut pipe)
                        .take(DEFAULT_MAX_STDERR_BYTES as u64)
                        .read_to_end(&mut buf);
                    buf
                })
            });

            let deadline = Instant::now() + self.timeout;
            let status = loop {
                match child.try_wait() {
                    Ok(Some(st)) => break st,
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(VcsError::Io("git subprocess timed out".to_owned()));
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => {
                        let _ = child.kill();
                        return Err(VcsError::Io(format!("failed to wait for git: {e}")));
                    }
                }
            };

            let stdout = stdout_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            let stderr = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            if stdout.len() > stdout_cap {
                return Err(VcsError::Io(format!(
                    "git stdout exceeds {stdout_cap} bytes"
                )));
            }
            let code = status.code().unwrap_or(-1);
            if code != 0 && attempt < max_attempts && is_sharing_or_lock_stderr(&stderr) {
                let jitter = (pid ^ u64::from(attempt)) % 7;
                let delay_ms = self
                    .retry
                    .base_delay_ms
                    .saturating_mul(u64::from(attempt))
                    .saturating_add(jitter);
                std::thread::sleep(Duration::from_millis(delay_ms));
                attempt = attempt.saturating_add(1);
                continue;
            }
            // Return the final status even on lock errors so callers can classify CAS conflicts.
            return Ok((code, stdout, stderr));
        }
    }

    /// Queries the host `git --version` version record.
    pub fn git_version(&self) -> Result<GitVersion, VcsError> {
        let out = self.run_utf8(Path::new("."), &["--version"], &[])?;
        parse_git_version(&out)
    }

    /// Probes host `git` capabilities and emits warnings for old `git < 2.45.0`.
    pub fn probe_capabilities(&self) -> Result<GitCapabilities, VcsError> {
        let version = self.git_version()?;
        let supports_sha256 = version
            >= GitVersion {
                major: 2,
                minor: 29,
                patch: 0,
            };
        let supports_reftable = version
            >= GitVersion {
                major: 2,
                minor: 45,
                patch: 0,
            };
        let mut warnings = Vec::new();
        if !supports_sha256 {
            warnings.push(format!(
                "git {}.{}.{} is older than 2.29.0; SHA-256 repositories are unavailable",
                version.major, version.minor, version.patch
            ));
        }
        if !supports_reftable {
            warnings.push(format!(
                "git {}.{}.{} is older than 2.45.0; reftable backend is unavailable",
                version.major, version.minor, version.patch
            ));
        }
        Ok(GitCapabilities {
            version,
            supports_sha256,
            supports_reftable,
            warnings,
        })
    }

    fn build_command(&self, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Command {
        let mut cmd = Command::new(&self.git_bin);
        cmd.current_dir(cwd)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        for key in safe_env_allowlist() {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        // Apply caller extra_env before mandatory hardening overrides.
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.env("LANG", "C")
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_PROTOCOL", "version=2")
            .env("GIT_PAGER", "cat");

        if !self.allow_global_config {
            cmd.env("GIT_CONFIG_GLOBAL", null_device());
        }

        let hooks_override = format!("core.hooksPath={}", null_device());
        let attrs_override = format!("core.attributesFile={}", null_device());
        cmd.args([
            "-c",
            &hooks_override,
            "-c",
            &attrs_override,
            "-c",
            "transfer.fsckObjects=true",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "protocol.ssh.allow=always",
            "-c",
            "protocol.git.allow=always",
            "-c",
            "protocol.file.allow=user",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "diff.external=",
            "-c",
            "filter.lfs.clean=",
            "-c",
            "filter.lfs.smudge=",
            "-c",
            "filter.lfs.process=",
            "-c",
            "filter.lfs.required=false",
            "-c",
            "commit.gpgsign=false",
        ]);
        for filter_name in discover_local_filter_drivers(cwd) {
            cmd.args([
                "-c",
                &format!("filter.{filter_name}.clean="),
                "-c",
                &format!("filter.{filter_name}.smudge="),
                "-c",
                &format!("filter.{filter_name}.process="),
                "-c",
                &format!("filter.{filter_name}.required=false"),
            ]);
        }
        cmd.args(args);
        cmd
    }
}

const MAX_GIT_CONFIG_BYTES: u64 = 256 * 1024;

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn read_regular_config_capped(path: &Path) -> Option<String> {
    use std::io::Read as _;

    let link_meta = std::fs::symlink_metadata(path).ok()?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let file = opts.open(path).ok()?;
    let file_meta = file.metadata().ok()?;
    if !file_meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (file_meta.dev(), file_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            return None;
        }
    }
    let cap = MAX_GIT_CONFIG_BYTES.saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_GIT_CONFIG_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn discover_local_filter_drivers(cwd: &Path) -> Vec<String> {
    const MAX_FILTER_DRIVERS: usize = 64;
    let dot_git = cwd.join(".git");
    let mut cfg_paths = Vec::new();
    let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() {
        return Vec::new();
    }
    if meta.file_type().is_dir() {
        cfg_paths.push(dot_git.join("config"));
    } else if meta.file_type().is_file()
        && let Some(raw) = read_regular_config_capped(&dot_git)
        && let Some(rest) = raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("gitdir:"))
            .map(str::trim)
        && !rest.is_empty()
    {
        let git_dir = Path::new(rest);
        let resolved = if git_dir.is_absolute() {
            git_dir.to_path_buf()
        } else {
            cwd.join(git_dir)
        };
        cfg_paths.push(resolved.join("config"));
        let commondir_path = resolved.join("commondir");
        if let Some(common_raw) = read_regular_config_capped(&commondir_path) {
            let common_rel = common_raw.trim();
            if !common_rel.is_empty() {
                let common_dir = Path::new(common_rel);
                let common_abs = if common_dir.is_absolute() {
                    common_dir.to_path_buf()
                } else {
                    resolved.join(common_dir)
                };
                cfg_paths.push(common_abs.join("config"));
            }
        }
    }

    let mut names = std::collections::BTreeSet::new();
    for cfg in cfg_paths {
        let Some(content) = read_regular_config_capped(&cfg) else {
            continue;
        };
        for line in content.lines() {
            let trimmed = line.trim();
            let Some(inner) = trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .map(str::trim)
            else {
                continue;
            };
            let Some((sec, rest)) = inner.split_once(char::is_whitespace) else {
                continue;
            };
            if !sec.eq_ignore_ascii_case("filter") {
                continue;
            }
            let Some(name) = rest
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
            else {
                continue;
            };
            if !name.is_empty()
                && name.len() <= 128
                && !name.eq_ignore_ascii_case("lfs")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'=' && b != b'"' && b != b'\\')
            {
                names.insert(name.to_owned());
                if names.len() >= MAX_FILTER_DRIVERS {
                    break;
                }
            }
        }
        if names.len() >= MAX_FILTER_DRIVERS {
            break;
        }
    }
    names.into_iter().collect()
}

/// Parses `"git version 2.49.0 ..."` into a [`GitVersion`].
pub fn parse_git_version(raw: &str) -> Result<GitVersion, VcsError> {
    let token = raw
        .split_whitespace()
        .find(|t| t.bytes().next().is_some_and(|b| b.is_ascii_digit()))
        .ok_or_else(|| VcsError::Io(format!("unrecognized git version string: {raw}")))?;
    let mut parts = token.split('.');
    let major = parse_numeric_prefix(parts.next().unwrap_or(""))
        .ok_or_else(|| VcsError::Io(format!("invalid git major version: {raw}")))?;
    let minor = parse_numeric_prefix(parts.next().unwrap_or("0")).unwrap_or(0);
    let patch = parse_numeric_prefix(parts.next().unwrap_or("0")).unwrap_or(0);
    Ok(GitVersion {
        major,
        minor,
        patch,
    })
}

/// Retries `op` with deterministic jitter on file-sharing or reftable lock errors (`VCS-10`).
pub fn retry_on_sharing_violation<T, F>(policy: RetryPolicy, mut op: F) -> Result<T, VcsError>
where
    F: FnMut(u8) -> Result<T, VcsError>,
{
    let attempts = policy.max_attempts.max(1);
    let pid = u64::from(std::process::id());
    let mut attempt: u8 = 1;
    loop {
        match op(attempt) {
            Ok(val) => return Ok(val),
            Err(err) if attempt < attempts && is_retryable_error(&err) => {
                let jitter = (pid ^ u64::from(attempt)) % 7;
                let delay_ms = policy
                    .base_delay_ms
                    .saturating_mul(u64::from(attempt))
                    .saturating_add(jitter);
                std::thread::sleep(Duration::from_millis(delay_ms));
                attempt = attempt.saturating_add(1);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Encodes a canonical [`Oid`] as lowercase hexadecimal.
pub fn oid_to_hex(oid: &Oid) -> String {
    let mut out = String::with_capacity(oid.as_bytes().len() * 2);
    for b in oid.as_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Decodes a 40-character (SHA-1) or 64-character (SHA-256) hexadecimal digest into a canonical [`Oid`].
pub fn parse_oid_hex(hex: &str) -> Result<Oid, VcsError> {
    let algo = match hex.len() {
        40 => RepoHashAlgo::Sha1,
        64 => RepoHashAlgo::Sha256,
        other => {
            return Err(VcsError::Io(format!(
                "unexpected OID hexadecimal length {other}"
            )));
        }
    };
    let mut raw = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi =
            hex_nibble(b[i]).ok_or_else(|| VcsError::Io("invalid OID hexadecimal".to_owned()))?;
        let lo = hex_nibble(b[i + 1])
            .ok_or_else(|| VcsError::Io("invalid OID hexadecimal".to_owned()))?;
        raw.push((hi << 4) | lo);
        i += 2;
    }
    Oid::from_slice(algo, &raw).ok_or_else(|| VcsError::Io("invalid OID bytes".to_owned()))
}

/// Returns the all-zero OID string for `algo` (`40` or `64` zeros).
pub fn zero_oid_hex(algo: RepoHashAlgo) -> &'static str {
    match algo {
        RepoHashAlgo::Sha1 => ZERO_SHA1_HEX,
        RepoHashAlgo::Sha256 => ZERO_SHA256_HEX,
    }
}

/// Rejects empty arguments, control/BiDi characters, and arguments that start with `-`.
pub fn validate_no_flag_prefix(val: &str, label: &str) -> Result<(), VcsError> {
    if val.is_empty()
        || val.starts_with('-')
        || val.chars().any(|c| c.is_control() || is_bidi_override(c))
    {
        return Err(VcsError::Io(format!("unsafe git argument for {label}")));
    }
    Ok(())
}

/// Validates one ref leaf segment (no slashes; only `[A-Za-z0-9._-]`).
pub fn validate_single_segment(val: &str, label: &str) -> Result<(), VcsError> {
    if val.is_empty()
        || val.len() > 128
        || val.starts_with('-')
        || val.starts_with('.')
        || val.ends_with('.')
        || val.ends_with(".lock")
        || val.contains("..")
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(VcsError::Io(format!("invalid git ref segment for {label}")));
    }
    Ok(())
}

/// Validates a full Git refname against `git-check-ref-format` rules.
pub fn validate_ref_name(val: &str, label: &str) -> Result<(), VcsError> {
    if val.is_empty()
        || val.len() > MAX_REF_NAME_BYTES
        || val == "@"
        || val.starts_with('-')
        || val.starts_with('/')
        || val.ends_with('/')
        || val.ends_with('.')
        || val.contains("//")
        || val.contains("..")
        || val.contains("@{")
        || val.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || val.chars().any(|c| c.is_control() || is_bidi_override(c))
        || val.contains(['~', '^', ':', '?', '*', '[', '\\'])
    {
        return Err(VcsError::Io(format!("invalid git ref for {label}")));
    }
    for comp in val.split('/') {
        if comp.is_empty() || comp.starts_with('.') || comp.ends_with(".lock") {
            return Err(VcsError::Io(format!("invalid git ref for {label}")));
        }
    }
    Ok(())
}

/// Validates a remote URL or local path before it runs `git ls-remote`.
pub fn validate_remote_url(url: &str) -> Result<(), VcsError> {
    if url.len() > MAX_REMOTE_URL_BYTES {
        return Err(VcsError::Io("remote URL exceeds length limit".to_owned()));
    }
    if url != url.trim() {
        return Err(VcsError::Io(
            "remote URL contains outer whitespace".to_owned(),
        ));
    }
    if url
        .chars()
        .any(|c| c.is_whitespace() || is_bidi_override(c))
    {
        return Err(VcsError::Io(
            "remote URL contains whitespace or bidi control".to_owned(),
        ));
    }
    validate_no_flag_prefix(url, "remote_url")?;
    let lower = url.to_ascii_lowercase();
    // Reject all `<helper>::` remote-helper transport syntax (ext::, fd::, custom helpers).
    if let Some((scheme, _)) = lower.split_once("::")
        && !scheme.contains('/')
        && !scheme.contains('\\')
    {
        return Err(VcsError::Io("remote-helper URL syntax rejected".to_owned()));
    }
    let has_network_scheme = lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("ssh://")
        || lower.starts_with("git://");
    let has_allowed_scheme = has_network_scheme || lower.starts_with("file://");
    if has_network_scheme && let Some((_, rest)) = url.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('\\') {
            return Err(VcsError::Io(
                "remote URL authority contains backslash".to_owned(),
            ));
        }
        let host_port = match authority.rsplit_once('@') {
            Some((user, host)) => {
                if user.is_empty() || user.starts_with('-') {
                    return Err(VcsError::Io(
                        "remote URL userinfo is empty or starts with option prefix".to_owned(),
                    ));
                }
                host
            }
            None => authority,
        };
        if host_port.is_empty() || host_port.starts_with('-') || host_port.starts_with(':') {
            return Err(VcsError::Io(
                "remote URL host is empty or starts with option prefix".to_owned(),
            ));
        }
    }
    let has_path_sep = url.contains('/') || url.contains('\\');
    let is_scp = url.contains('@') && url.contains(':');
    if !has_allowed_scheme
        && is_scp
        && let Some((prefix, _)) = url.split_once(':')
    {
        let host = match prefix.rsplit_once('@') {
            Some((user, h)) => {
                if user.is_empty() || user.starts_with('-') {
                    return Err(VcsError::Io(
                        "SCP remote user is empty or starts with option prefix".to_owned(),
                    ));
                }
                h
            }
            None => prefix,
        };
        if host.is_empty() || host.starts_with('-') {
            return Err(VcsError::Io(
                "SCP remote host is empty or starts with option prefix".to_owned(),
            ));
        }
    }
    if !has_allowed_scheme && !has_path_sep && !is_scp {
        return Err(VcsError::Io(
            "bare remote alias rejected; pass an explicit URL or path".to_owned(),
        ));
    }
    Ok(())
}

/// Formats a Windows extended-length path (`\\?\`) when `raw` exceeds 240 characters (`VCS-13`).
pub fn format_windows_long_path(raw: &str) -> String {
    if raw.encode_utf16().count() <= 240 || raw.starts_with(r"\\?\") {
        return raw.to_owned();
    }
    if let Some(unc) = raw.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else if raw.len() >= 3 && raw.as_bytes()[1] == b':' && raw.as_bytes()[2] == b'\\' {
        format!(r"\\?\{raw}")
    } else {
        raw.to_owned()
    }
}

/// Returns a Windows extended-length path on Windows when the path needs it (`VCS-13`).
pub fn to_windows_long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(format_windows_long_path(&path.to_string_lossy()))
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn validate_caller_args(args: &[&str]) -> Result<(), VcsError> {
    for arg in args {
        if arg.contains('\0') {
            return Err(VcsError::UnsafeConfigBlocked {
                key: "arg.nul".to_owned(),
            });
        }
    }
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if arg == "--" {
            break;
        }
        if arg == "--config-env"
            || arg.starts_with("--config-env=")
            || arg == "--exec-path"
            || arg.starts_with("--exec-path=")
            || arg == "--git-dir"
            || arg.starts_with("--git-dir=")
            || arg == "--work-tree"
            || arg.starts_with("--work-tree=")
            || arg == "--upload-pack"
            || arg.starts_with("--upload-pack=")
            || arg == "--receive-pack"
            || arg.starts_with("--receive-pack=")
            || arg == "--template"
            || arg.starts_with("--template=")
            || arg == "--namespace"
            || arg.starts_with("--namespace=")
            || arg.starts_with("-C")
        {
            return Err(VcsError::UnsafeConfigBlocked {
                key: arg.to_owned(),
            });
        }
        let kv = if arg == "-c" {
            i += 1;
            let Some(next) = args.get(i).copied() else {
                return Err(VcsError::UnsafeConfigBlocked {
                    key: "-c".to_owned(),
                });
            };
            Some(next)
        } else {
            arg.strip_prefix("-c")
        };
        if let Some(pair) = kv {
            let (raw_key, raw_val, has_equals) = match pair.split_once('=') {
                Some((k, v)) => (k.trim(), v, true),
                None => (pair.trim(), "", false),
            };
            let lower = raw_key.to_ascii_lowercase();
            let (sec, key) = match lower.rsplit_once('.') {
                Some((s, k)) => (s, k),
                None => ("", lower.as_str()),
            };
            if sec == "core" && key == "hookspath" && (!has_equals || !raw_val.trim().is_empty()) {
                return Err(VcsError::HookExecutionDenied);
            }
            if is_blocked_config_entry(sec, key, raw_val, has_equals) {
                return Err(VcsError::UnsafeConfigBlocked { key: lower });
            }
        }
        i += 1;
    }
    Ok(())
}

fn validate_extra_env(extra_env: &[(&str, &str)]) -> Result<(), VcsError> {
    for &(k, v) in extra_env {
        if k.is_empty()
            || k.contains('=')
            || k.chars().any(|c| c.is_control() || is_bidi_override(c))
            || v.contains('\0')
        {
            return Err(VcsError::UnsafeConfigBlocked {
                key: format!("env.{k}"),
            });
        }
        let upper = k.to_ascii_uppercase();
        if FORBIDDEN_EXTRA_ENV.iter().any(|f| upper == *f)
            || upper.starts_with("GIT_CONFIG_KEY_")
            || upper.starts_with("GIT_CONFIG_VALUE_")
            || upper.starts_with("BASH_FUNC_")
            || upper.starts_with("LD_")
            || upper.starts_with("DYLD_")
        {
            return Err(VcsError::UnsafeConfigBlocked {
                key: format!("env.{k}"),
            });
        }
    }
    Ok(())
}

fn is_retryable_error(err: &VcsError) -> bool {
    match err {
        VcsError::SubprocessFailed { stderr_tail, .. } => {
            is_sharing_or_lock_stderr(stderr_tail.as_bytes())
        }
        VcsError::Io(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("sharing violation")
                || lower.contains("lock violation")
                || lower.contains("os error 32")
                || lower.contains("os error 33")
        }
        _ => false,
    }
}

fn is_sharing_or_lock_stderr(stderr: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    lower.contains("sharing violation")
        || lower.contains("lock violation")
        || (lower.contains("unable to create") && lower.contains(".lock"))
        || (lower.contains("reftable") && lower.contains("lock"))
}

fn parse_numeric_prefix(part: &str) -> Option<u32> {
    let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

pub(crate) fn stderr_tail(stderr: &[u8]) -> String {
    let slice = if stderr.len() > MAX_STDERR_TAIL_BYTES {
        &stderr[stderr.len() - MAX_STDERR_TAIL_BYTES..]
    } else {
        stderr
    };
    String::from_utf8_lossy(slice).trim().to_owned()
}

fn resolve_git_binary() -> PathBuf {
    #[cfg(windows)]
    let names = ["git.exe", "git"];
    #[cfg(not(windows))]
    let names = ["git"];

    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if !dir.is_absolute() {
                continue;
            }
            for name in names {
                let cand = dir.join(name);
                if cand.is_file() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let Ok(meta) = std::fs::metadata(&cand) else {
                            continue;
                        };
                        let mode = meta.permissions().mode();
                        if (mode & 0o002) != 0 || (mode & 0o111) == 0 {
                            continue;
                        }
                    }
                    return cand;
                }
            }
        }
    }
    PathBuf::from("git")
}

const fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

const fn safe_env_allowlist() -> &'static [&'static str] {
    if cfg!(windows) {
        &["PATH", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP"]
    } else {
        &["PATH"]
    }
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_config_capped_enforces_cap_and_rejects_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-vcs-runner-cfg-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ok = dir.join("config");
        let big = dir.join("big-config");
        std::fs::write(&ok, "[filter \"lfs\"]\n\tclean = git-lfs clean\n")
            .unwrap_or_else(|e| panic!("write ok: {e}"));
        std::fs::write(&big, "x".repeat((MAX_GIT_CONFIG_BYTES as usize) + 64))
            .unwrap_or_else(|e| panic!("write big: {e}"));

        assert!(read_regular_config_capped(&ok).is_some());
        assert!(read_regular_config_capped(&big).is_none());
        assert!(read_regular_config_capped(&dir).is_none());

        #[cfg(unix)]
        {
            let link = dir.join("link-config");
            std::os::unix::fs::symlink(&ok, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(read_regular_config_capped(&link).is_none());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
