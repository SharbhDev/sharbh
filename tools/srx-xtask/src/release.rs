use crate::{backlog, dispatch, evidence, package, validate};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ARCHIVE_LIST_TIMEOUT: Duration = Duration::from_secs(60);
const CARGO_METADATA_TIMEOUT: Duration = Duration::from_secs(120);
const GIT_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const GH_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ARCHIVE_LIST_BYTES: usize = 4 * 1024 * 1024;
const MAX_METADATA_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_GIT_STDOUT_BYTES: usize = 64 * 1024;
const MAX_SUBPROCESS_STDERR_BYTES: usize = 256 * 1024;
const MAX_RELEASE_TEXT_BYTES: u64 = 16 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

static NEXT_RELEASE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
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
};

#[cfg(unix)]
const UNIX_O_NONBLOCK: i32 = {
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
};

fn read_regular_utf8_nofollow_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let pre = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!(
            "refusing to read symlink or non-regular file '{}'",
            path.display()
        ));
    }
    if pre.len() > max_bytes {
        return Err(format!(
            "file '{}' ({} B) exceeds {max_bytes} B cap",
            path.display(),
            pre.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| e.to_string())?;
    let post = file.metadata().map_err(|e| e.to_string())?;
    if !post.file_type().is_file() {
        return Err(format!("opened '{}' is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return Err(format!(
                "file '{}' changed between stat and open",
                path.display()
            ));
        }
    }
    if post.len() > max_bytes {
        return Err(format!(
            "file '{}' ({} B) exceeds {max_bytes} B cap",
            path.display(),
            post.len()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file '{}' exceeded {max_bytes} B cap during read",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8: {e}"))
}

fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "output directory '{}' must be a non-symlink directory",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output file name '{}'", path.display()))?;
    let seq = NEXT_RELEASE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp).map_err(|e| e.to_string())?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    Ok(())
}

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
}

fn drain_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(cap).read_to_end(&mut buf);
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        (buf, true)
    } else {
        (buf, false)
    }
}

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<BoundedCommandOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "stdout pipe missing".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "stderr pipe missing".to_owned())?;
    let stdout_handle = std::thread::spawn(move || drain_bounded_stream(stdout_pipe, max_stdout));
    let stderr_handle = std::thread::spawn(move || drain_bounded_stream(stderr_pipe, max_stderr));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("wait failed: {e}"));
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let (stderr, _) = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreKind {
    Alpha,
    Beta,
    Rc,
}

impl PreKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Alpha => "alpha",
            Self::Beta => "beta",
            Self::Rc => "rc",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<(PreKind, u64)>,
}

impl std::fmt::Display for SemVer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.pre {
            Some((kind, num)) => write!(
                f,
                "{}.{}.{}-{}.{}",
                self.major,
                self.minor,
                self.patch,
                kind.as_str(),
                num
            ),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BumpKind {
    Alpha,
    Beta,
    Rc,
    Graduate,
    Patch,
    Minor,
    Major,
}

impl BumpKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "alpha" => Ok(Self::Alpha),
            "beta" => Ok(Self::Beta),
            "rc" => Ok(Self::Rc),
            "graduate" => Ok(Self::Graduate),
            "patch" => Ok(Self::Patch),
            "minor" => Ok(Self::Minor),
            "major" => Ok(Self::Major),
            other => Err(format!(
                "Unknown bump kind '{other}'. Use alpha, beta, rc, graduate, patch, minor, or major."
            )),
        }
    }
}

fn parse_semver_u64(part: &str, label: &str, full: &str) -> Result<u64, String> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Invalid {label} in '{full}'."));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(format!("Leading zero not allowed in {label} of '{full}'."));
    }
    part.parse::<u64>()
        .map_err(|_| format!("Invalid {label} in '{full}'."))
}

pub fn parse_semver(raw: &str) -> Result<SemVer, String> {
    let trimmed = raw.trim();
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (trimmed, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("Invalid SemVer '{trimmed}'."));
    }
    let major = parse_semver_u64(parts[0], "major version", trimmed)?;
    let minor = parse_semver_u64(parts[1], "minor version", trimmed)?;
    let patch = parse_semver_u64(parts[2], "patch version", trimmed)?;
    let pre = match pre {
        None => None,
        Some(p) => {
            let (kind_str, num_str) = p
                .split_once('.')
                .ok_or_else(|| format!("Invalid prerelease '{p}' in '{trimmed}'."))?;
            let kind = match kind_str {
                "alpha" => PreKind::Alpha,
                "beta" => PreKind::Beta,
                "rc" => PreKind::Rc,
                other => {
                    return Err(format!(
                        "Unsupported prerelease tag '{other}' in '{trimmed}'. Use alpha, beta, or rc."
                    ));
                }
            };
            let num = parse_semver_u64(num_str, "prerelease number", trimmed)?;
            if num == 0 {
                return Err(format!("Prerelease number must be >= 1 in '{trimmed}'."));
            }
            Some((kind, num))
        }
    };
    Ok(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleasePhase {
    PreAde,
    AdePrerelease,
    AdeGa,
}

impl ReleasePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreAde => "pre-ade",
            Self::AdePrerelease => "ade-prerelease",
            Self::AdeGa => "ade-ga",
        }
    }
}

pub fn release_phase(v: &SemVer) -> ReleasePhase {
    if v.major == 0 && v.minor == 0 {
        ReleasePhase::PreAde
    } else if v.pre.is_some() {
        ReleasePhase::AdePrerelease
    } else {
        ReleasePhase::AdeGa
    }
}

/// Core `L0` (11) + `L1` self-host CLI/TUI (8) crates required for `v0.1.0-alpha.N` (`ADR-0034`).
pub const USABLE_ADE_CORE_CRATES: &[&str] = &[
    "crates/srx-proto-sys",
    "crates/srx-proto",
    "crates/srx-sys",
    "crates/srx-policy",
    "crates/srx-sandbox-sys",
    "crates/srx-sandbox",
    "crates/srx-pty-sys",
    "crates/srx-pty",
    "crates/srx-kernel",
    "crates/srx-store",
    "crates/srxd",
    "crates/srx-vcs",
    "crates/srx-llm",
    "crates/srx-agent",
    "crates/srx-lint",
    "crates/srx-icons",
    "crates/srx-kit",
    "crates/srx-tui",
    "crates/srx",
];

/// Remaining `L1` crates required alongside [`USABLE_ADE_CORE_CRATES`] for the `21`-crate `v0.1.0` GA cut (`ADR-0034`).
pub const USABLE_ADE_GA_EXTRA_CRATES: &[&str] = &["crates/srx-editor", "crates/srx-verify"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsableAdeGateReport {
    pub ready: bool,
    pub missing_crates: Vec<String>,
    pub missing_evidence: Vec<String>,
}

fn is_pre_ade_version(v: &SemVer) -> bool {
    v.major == 0 && v.minor == 0
}

fn requires_ga_scope(target: &SemVer) -> bool {
    target.major > 0 || target.minor > 1 || (target.minor == 1 && target.pre.is_none())
}

/// Relative path of the optional post-`M3` graduation manifest (`design/apps.md` §7, item 17).
pub const GRADUATED_MANIFEST_REL: &str = ".srx/graduated.toml";

/// One graduated crate entry in `.srx/graduated.toml` allowed to carry independent SemVer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraduatedCrate {
    pub crate_name: String,
    pub workspace_path: Option<String>,
    pub ring: Option<String>,
}

fn strip_toml_val_quotes(raw: &str) -> String {
    let no_comment = raw.split('#').next().unwrap_or(raw).trim();
    no_comment
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_owned()
}

/// Parses `.srx/graduated.toml` (`[[graduated]]` entries) without external crates.
pub fn parse_graduated_manifest(raw: &str) -> Result<Vec<GraduatedCrate>, String> {
    let mut out = Vec::new();
    let mut current: Option<GraduatedCrate> = None;
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "[[graduated]]" {
            if let Some(entry) = current.take() {
                if entry.crate_name.is_empty() {
                    return Err(".srx/graduated.toml entry missing 'crate_name'.".to_owned());
                }
                out.push(entry);
            }
            current = Some(GraduatedCrate {
                crate_name: String::new(),
                workspace_path: None,
                ring: None,
            });
            continue;
        }
        if let Some(ref mut entry) = current
            && let Some((k, v)) = trimmed.split_once('=')
        {
            let key = k.trim();
            let val = strip_toml_val_quotes(v);
            match key {
                "crate_name" | "name" => entry.crate_name = val,
                "workspace_path" | "path" if !val.is_empty() => entry.workspace_path = Some(val),
                "ring" if !val.is_empty() => entry.ring = Some(val),
                _ => {}
            }
        }
    }
    if let Some(entry) = current.take() {
        if entry.crate_name.is_empty() {
            return Err(".srx/graduated.toml entry missing 'crate_name'.".to_owned());
        }
        out.push(entry);
    }
    Ok(out)
}

/// Loads independent-SemVer crate identifiers (`crate_name` and optional `workspace_path`)
/// from `.srx/graduated.toml`. Returns an empty list when the file is absent.
pub fn load_independent_semver_allowlist(repo_root: &Path) -> Result<Vec<String>, String> {
    let path = repo_root.join(GRADUATED_MANIFEST_REL);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "Refusing symlinked graduation manifest {GRADUATED_MANIFEST_REL}."
            ));
        }
        Ok(m) if !m.file_type().is_file() => {
            return Err(format!("{GRADUATED_MANIFEST_REL} must be a regular file."));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Cannot inspect {GRADUATED_MANIFEST_REL}: {e}")),
        Ok(_) => {}
    }
    let raw = read_regular_utf8_nofollow_capped(&path, MAX_RELEASE_TEXT_BYTES)
        .map_err(|e| format!("Cannot read {GRADUATED_MANIFEST_REL}: {e}"))?;
    let entries = parse_graduated_manifest(&raw)?;
    let mut allowlist = Vec::new();
    for entry in entries {
        allowlist.push(entry.crate_name);
        if let Some(wp) = entry.workspace_path {
            allowlist.push(wp.replace('\\', "/"));
        }
    }
    Ok(allowlist)
}

fn workspace_dep_has_semver(root_toml: &str, crate_name: &str) -> bool {
    let mut in_ws_deps = false;
    for line in root_toml.lines() {
        let trimmed = line.split('#').next().unwrap_or(line).trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_ws_deps = trimmed == "[workspace.dependencies]";
            continue;
        }
        if !in_ws_deps {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim() != crate_name {
            continue;
        }
        let rhs = val.trim();
        if let Some(ver_str) = rhs.strip_prefix('"').and_then(|s| s.split('"').next()) {
            return parse_semver(ver_str.trim_start_matches(['^', '~', '='])).is_ok();
        }
        if let Some(pos) = rhs.find("version")
            && let Some(eq_rest) = rhs[pos + "version".len()..].trim_start().strip_prefix('=')
        {
            let v = eq_rest
                .trim()
                .trim_start_matches('"')
                .split('"')
                .next()
                .unwrap_or("")
                .trim_start_matches(['^', '~', '=']);
            return parse_semver(v).is_ok();
        }
    }
    false
}

fn missing_usable_ade_crates(repo_root: &Path, target: &SemVer) -> Vec<String> {
    if is_pre_ade_version(target) {
        return Vec::new();
    }
    let root_manifest = repo_root.join("Cargo.toml");
    let root_text = if root_manifest.is_file() {
        read_regular_utf8_nofollow_capped(&root_manifest, MAX_RELEASE_TEXT_BYTES).ok()
    } else {
        None
    };
    let ws_members = root_text.as_deref().map(parse_workspace_members_from_toml);
    let graduated = load_independent_semver_allowlist(repo_root).unwrap_or_default();
    let ga_extra: &[&str] = if requires_ga_scope(target) {
        USABLE_ADE_GA_EXTRA_CRATES
    } else {
        &[]
    };

    let mut missing_crates = Vec::new();
    for rel in USABLE_ADE_CORE_CRATES.iter().chain(ga_extra) {
        let crate_name = Path::new(rel)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(*rel);
        let is_graduated = graduated.iter().any(|g| g == crate_name || g == *rel);
        if is_graduated
            && root_text
                .as_deref()
                .is_some_and(|t| workspace_dep_has_semver(t, crate_name))
        {
            continue;
        }
        let manifest = repo_root.join(rel).join("Cargo.toml");
        if !manifest.is_file() {
            missing_crates.push((*rel).to_owned());
            continue;
        }
        if let Some(members) = ws_members.as_ref()
            && !members.is_empty()
            && !members.iter().any(|m| m == rel)
        {
            missing_crates.push(format!("{rel} (not in workspace members)"));
        }
    }
    missing_crates
}

/// Evaluates crate presence plus executable evidence at `HEAD`. `plan/` status is not proof.
pub fn evaluate_usable_ade_gate(
    repo_root: &Path,
    target: &SemVer,
) -> Result<UsableAdeGateReport, String> {
    let missing_crates = missing_usable_ade_crates(repo_root, target);
    let missing_evidence = if is_pre_ade_version(target) {
        Vec::new()
    } else {
        let commit = evidence::head_commit(repo_root);
        evidence::missing(
            &evidence::evidence_dir(repo_root),
            commit.as_deref().map_err(String::as_str),
            &evidence::required(requires_ga_scope(target)),
        )
    };
    Ok(UsableAdeGateReport {
        ready: missing_crates.is_empty() && missing_evidence.is_empty(),
        missing_crates,
        missing_evidence,
    })
}

pub fn check_usable_ade_gate(repo_root: &Path, target: &SemVer) -> Result<(), String> {
    let report = evaluate_usable_ade_gate(repo_root, target)?;
    if report.ready {
        return Ok(());
    }
    let mut parts = Vec::new();
    if !report.missing_crates.is_empty() {
        parts.push(format!(
            "missing crates: {}",
            report.missing_crates.join(", ")
        ));
    }
    if !report.missing_evidence.is_empty() {
        parts.push(format!(
            "missing evidence: {}",
            report.missing_evidence.join(", ")
        ));
    }
    Err(format!(
        "Target version '{target}' requires a usable ADE; gate blocked ({}). Run `cargo xtask release readiness --version {target}` on a clean commit to collect evidence.",
        parts.join("; ")
    ))
}

pub fn bump_semver(current: &SemVer, bump: BumpKind) -> Result<SemVer, String> {
    let inc = |val: u64, label: &str| {
        val.checked_add(1)
            .ok_or_else(|| format!("SemVer {label} overflow in '{current}'."))
    };
    if is_pre_ade_version(current) {
        return match bump {
            BumpKind::Patch => Ok(SemVer {
                major: 0,
                minor: 0,
                patch: inc(current.patch, "patch")?,
                pre: None,
            }),
            BumpKind::Alpha => Ok(SemVer {
                major: 0,
                minor: 1,
                patch: 0,
                pre: Some((PreKind::Alpha, 1)),
            }),
            BumpKind::Beta => Ok(SemVer {
                major: 0,
                minor: 1,
                patch: 0,
                pre: Some((PreKind::Beta, 1)),
            }),
            BumpKind::Rc => Ok(SemVer {
                major: 0,
                minor: 1,
                patch: 0,
                pre: Some((PreKind::Rc, 1)),
            }),
            BumpKind::Minor => Ok(SemVer {
                major: 0,
                minor: 1,
                patch: 0,
                pre: None,
            }),
            BumpKind::Major => Ok(SemVer {
                major: 1,
                minor: 0,
                patch: 0,
                pre: None,
            }),
            BumpKind::Graduate => Err(format!(
                "Version '{current}' is in pre-ADE 0.0.x phase. Use patch, or reach a usable ADE for 0.1.0-alpha.1."
            )),
        };
    }

    match bump {
        BumpKind::Alpha => match current.pre {
            Some((PreKind::Alpha, n)) => Ok(SemVer {
                pre: Some((PreKind::Alpha, inc(n, "prerelease")?)),
                ..current.clone()
            }),
            Some(_) => Err(format!(
                "Cannot bump '{current}' back to alpha. Use beta, rc, or graduate."
            )),
            None => Ok(SemVer {
                major: current.major,
                minor: current.minor,
                patch: inc(current.patch, "patch")?,
                pre: Some((PreKind::Alpha, 1)),
            }),
        },
        BumpKind::Beta => match current.pre {
            Some((PreKind::Alpha, _)) => Ok(SemVer {
                pre: Some((PreKind::Beta, 1)),
                ..current.clone()
            }),
            Some((PreKind::Beta, n)) => Ok(SemVer {
                pre: Some((PreKind::Beta, inc(n, "prerelease")?)),
                ..current.clone()
            }),
            Some((PreKind::Rc, _)) => Err(format!(
                "Cannot bump '{current}' back to beta. Use rc or graduate."
            )),
            None => Ok(SemVer {
                major: current.major,
                minor: current.minor,
                patch: inc(current.patch, "patch")?,
                pre: Some((PreKind::Beta, 1)),
            }),
        },
        BumpKind::Rc => match current.pre {
            Some((PreKind::Alpha | PreKind::Beta, _)) => Ok(SemVer {
                pre: Some((PreKind::Rc, 1)),
                ..current.clone()
            }),
            Some((PreKind::Rc, n)) => Ok(SemVer {
                pre: Some((PreKind::Rc, inc(n, "prerelease")?)),
                ..current.clone()
            }),
            None => Ok(SemVer {
                major: current.major,
                minor: current.minor,
                patch: inc(current.patch, "patch")?,
                pre: Some((PreKind::Rc, 1)),
            }),
        },
        BumpKind::Graduate => match current.pre {
            Some(_) => Ok(SemVer {
                pre: None,
                ..current.clone()
            }),
            None => Err(format!("Version '{current}' is already stable.")),
        },
        BumpKind::Patch => Ok(SemVer {
            major: current.major,
            minor: current.minor,
            patch: inc(current.patch, "patch")?,
            pre: None,
        }),
        BumpKind::Minor => Ok(SemVer {
            major: current.major,
            minor: inc(current.minor, "minor")?,
            patch: 0,
            pre: None,
        }),
        BumpKind::Major => Ok(SemVer {
            major: inc(current.major, "major")?,
            minor: 0,
            patch: 0,
            pre: None,
        }),
    }
}

fn print_version_usage() {
    println!("Usage: cargo xtask version <command> [args...]");
    println!("Commands:");
    println!("  show                Show VERSION, phase, latest tag, and usable-ADE gate");
    println!(
        "  check               Verify VERSION parity across manifests, lockfiles, and backlog"
    );
    println!("  sync [--dry-run]    Sync VERSION across manifests, lockfiles, docs, and backlog");
}

pub fn run_version(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(String::as_str).unwrap_or("show");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match cmd {
        "help" | "-h" | "--help" => {
            print_version_usage();
            Ok(())
        }
        "show" => cmd_version_show(repo_root),
        "check" => cmd_version_check(repo_root),
        "sync" => cmd_version_sync(repo_root, rest),
        other => Err(format!(
            "Unknown version subcommand '{other}'. Use show, check, or sync."
        )),
    }
}

fn cmd_version_show(repo_root: &Path) -> Result<(), String> {
    let current_raw = dispatch::read_version(repo_root)?;
    let current = parse_semver(&current_raw)?;
    let phase = release_phase(&current);
    let latest_tag = latest_git_tag(repo_root).unwrap_or_else(|| "none".to_owned());
    let alpha_target = parse_semver("0.1.0-alpha.1")?;
    let ga_target = parse_semver("0.1.0")?;
    let alpha_gate = evaluate_usable_ade_gate(repo_root, &alpha_target)?;
    let ga_gate = evaluate_usable_ade_gate(repo_root, &ga_target)?;

    println!("VERSION:       {current}");
    println!("Phase:         {}", phase.as_str());
    println!("Latest tag:    {latest_tag}");
    print_gate_summary("0.1.0-alpha.1", &alpha_gate);
    print_gate_summary("0.1.0", &ga_gate);
    Ok(())
}

fn print_gate_summary(label: &str, gate: &UsableAdeGateReport) {
    if gate.ready {
        println!("ADE gate ({label}): READY");
        return;
    }
    println!(
        "ADE gate ({label}): BLOCKED ({} evidence item(s), {} crate(s))",
        gate.missing_evidence.len(),
        gate.missing_crates.len()
    );
    if !gate.missing_crates.is_empty() {
        println!("  Missing crates:   {}", gate.missing_crates.join(", "));
    }
    if !gate.missing_evidence.is_empty() {
        println!("  Missing evidence: {}", gate.missing_evidence.join(", "));
    }
}

fn cmd_version_check(repo_root: &Path) -> Result<(), String> {
    let issues = check_version_consistency(repo_root)?;
    if !issues.is_empty() {
        for issue in &issues {
            eprintln!("ERROR: {issue}");
        }
        return Err(format!(
            "Version consistency check failed with {} error(s).",
            issues.len()
        ));
    }
    let current = parse_semver(&dispatch::read_version(repo_root)?)?;
    println!(
        "OK: version {current} ({}) consistent across manifests, lockfiles, and backlog.",
        release_phase(&current).as_str()
    );
    Ok(())
}

fn cmd_version_sync(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut dry_run = false;
    for arg in args {
        match arg.as_str() {
            "--dry-run" => dry_run = true,
            other => return Err(format!("Unknown version sync argument '{other}'.")),
        }
    }
    let version = parse_semver(&dispatch::read_version(repo_root)?)?.to_string();
    let standalone_manifests = find_standalone_manifests(repo_root);
    let root_manifest = repo_root.join("Cargo.toml");

    if dry_run {
        println!("DRY RUN: version sync -> {version}");
        if root_manifest.is_file() {
            println!("  - Cargo.toml ([workspace.package] and local srx-* path deps)");
        }
        for m in &standalone_manifests {
            let rel = m.strip_prefix(repo_root).unwrap_or(m);
            println!("  - {}", rel.display());
        }
        for rel in [
            "app/apple/Info.plist",
            "app/apple/NSEInfo.plist",
            "app/android/app/build.gradle.kts",
        ] {
            if repo_root.join(rel).is_file() {
                println!("  - {rel}");
            }
        }
        if repo_root.join("shulni/wave1/lint/runtime.c").is_file()
            && !repo_root.join("shulni/VERSION").is_file()
        {
            println!("  - shulni/wave1/lint/runtime.c (SRX_LINT_VERSION)");
        }
        println!("  - Cargo.lock files via `cargo metadata`");
        println!("  - Governed docs via `srx-docgen sync`");
        if repo_root.join("plan").is_dir() {
            println!("  - plan/README.md via `backlog sync`");
        }
        return Ok(());
    }

    if root_manifest.is_file() {
        let old = read_regular_utf8_nofollow_capped(&root_manifest, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read Cargo.toml: {e}"))?;
        let new = update_root_cargo_toml(&old, &version)?;
        if new != old {
            write_atomic_nofollow(&root_manifest, new.as_bytes())
                .map_err(|e| format!("Cannot write Cargo.toml: {e}"))?;
        }
    }

    for manifest in &standalone_manifests {
        let old = read_regular_utf8_nofollow_capped(manifest, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read {}: {e}", manifest.display()))?;
        let new = update_standalone_cargo_toml(&old, &version)?;
        if new != old {
            write_atomic_nofollow(manifest, new.as_bytes())
                .map_err(|e| format!("Cannot write {}: {e}", manifest.display()))?;
        }
    }

    sync_extra_version_files(repo_root, &version)?;

    if root_manifest.is_file() {
        refresh_lockfile(repo_root, &root_manifest)?;
    }
    for manifest in &standalone_manifests {
        refresh_lockfile(repo_root, manifest)?;
    }

    let _ = dispatch::run_tool_capture(
        repo_root,
        "srx-docgen",
        "tools/srx-docgen",
        &["sync".to_owned()],
    )?;
    if repo_root.join("plan").is_dir() {
        let _ = backlog::sync_repo(repo_root)?;
    }

    println!("OK: synced version {version} across manifests, lockfiles, docs, and backlog.");
    Ok(())
}

pub fn check_version_consistency(repo_root: &Path) -> Result<Vec<String>, String> {
    let allowlist = load_independent_semver_allowlist(repo_root)?;
    check_version_consistency_with_allowlist(repo_root, &allowlist)
}

/// Validates repository versions against `VERSION`, permitting crates listed in `allowlist`
/// (post-`M3` graduated crates) to carry any valid independent SemVer string.
pub fn check_version_consistency_with_allowlist(
    repo_root: &Path,
    allowlist: &[String],
) -> Result<Vec<String>, String> {
    let mut errors = Vec::new();
    let version_path = repo_root.join("VERSION");
    if !version_path.is_file() {
        errors.push("Missing VERSION file.".to_owned());
        return Ok(errors);
    }
    let raw = read_regular_utf8_nofollow_capped(&version_path, MAX_RELEASE_TEXT_BYTES)
        .map_err(|e| format!("Cannot read VERSION: {e}"))?
        .trim()
        .to_owned();
    let current = match parse_semver(&raw) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("Invalid VERSION: {e}"));
            return Ok(errors);
        }
    };
    let expected = current.to_string();

    let root_manifest = repo_root.join("Cargo.toml");
    if root_manifest.is_file() {
        let text = read_regular_utf8_nofollow_capped(&root_manifest, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read Cargo.toml: {e}"))?;
        let ws_members = parse_workspace_members_from_toml(&text);
        check_root_cargo_toml_versions(&text, &expected, &mut errors);

        let root_lock = repo_root.join("Cargo.lock");
        if !ws_members.is_empty() && root_lock.is_file() {
            let lock_text = read_regular_utf8_nofollow_capped(&root_lock, MAX_RELEASE_TEXT_BYTES)
                .map_err(|e| format!("Cannot read Cargo.lock: {e}"))?;
            let lock_versions = parse_lockfile_package_versions(&lock_text);
            for member in &ws_members {
                let m_path = repo_root.join(member).join("Cargo.toml");
                let pkg_name = read_regular_utf8_nofollow_capped(&m_path, MAX_RELEASE_TEXT_BYTES)
                    .ok()
                    .and_then(|t| parse_package_field(&t, "name"))
                    .unwrap_or_else(|| {
                        Path::new(member)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(member)
                            .to_owned()
                    });
                let is_independent = allowlist.iter().any(|a| a == &pkg_name || a == member);
                for (name, ver) in &lock_versions {
                    if name == &pkg_name {
                        if is_independent {
                            if let Err(e) = parse_semver(ver) {
                                errors.push(format!(
                                    "Cargo.lock graduated package '{name}' has invalid SemVer '{ver}': {e}."
                                ));
                            }
                        } else if ver != &expected {
                            errors.push(format!(
                                "Cargo.lock package '{name}' version '{ver}' does not match VERSION '{expected}'."
                            ));
                        }
                    }
                }
            }
        }
    }

    for manifest in find_standalone_manifests(repo_root) {
        let rel = manifest
            .strip_prefix(repo_root)
            .unwrap_or(&manifest)
            .to_string_lossy()
            .replace('\\', "/");
        let dir_rel = manifest
            .parent()
            .and_then(|p| p.strip_prefix(repo_root).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let text = read_regular_utf8_nofollow_capped(&manifest, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read {rel}: {e}"))?;
        let pkg_name_opt = parse_package_field(&text, "name");
        let is_independent = allowlist
            .iter()
            .any(|a| a == &dir_rel || a == &rel || pkg_name_opt.as_deref().is_some_and(|n| a == n));
        if let Some(found) = parse_package_field(&text, "version") {
            if is_independent {
                if let Err(e) = parse_semver(&found) {
                    errors.push(format!(
                        "{rel} graduated crate version '{found}' is invalid SemVer: {e}."
                    ));
                }
            } else if found != expected {
                errors.push(format!(
                    "{rel} version '{found}' does not match VERSION '{expected}'."
                ));
            }
        }
        if let Some(crate_dir) = manifest.parent() {
            let lock_path = crate_dir.join("Cargo.lock");
            if lock_path.is_file()
                && let Some(pkg_name) = pkg_name_opt
            {
                let lock_rel = lock_path
                    .strip_prefix(repo_root)
                    .unwrap_or(&lock_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let lock_text =
                    read_regular_utf8_nofollow_capped(&lock_path, MAX_RELEASE_TEXT_BYTES)
                        .map_err(|e| format!("Cannot read {lock_rel}: {e}"))?;
                for (name, ver) in parse_lockfile_package_versions(&lock_text) {
                    if name == pkg_name {
                        if is_independent {
                            if let Err(e) = parse_semver(&ver) {
                                errors.push(format!(
                                    "{lock_rel} graduated package '{name}' has invalid SemVer '{ver}': {e}."
                                ));
                            }
                        } else if ver != expected {
                            errors.push(format!(
                                "{lock_rel} package '{name}' version '{ver}' does not match VERSION '{expected}'."
                            ));
                        }
                    }
                }
            }
        }
    }

    let plan_readme = repo_root.join("plan/README.md");
    if plan_readme.is_file() {
        let text = read_regular_utf8_nofollow_capped(&plan_readme, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read plan/README.md: {e}"))?;
        let expected_line = format!("* **Version:** `{expected}`");
        let has_matching = text
            .lines()
            .take(20)
            .any(|line| line.starts_with(&expected_line));
        if !has_matching {
            errors.push(format!(
                "plan/README.md header Version does not match VERSION '{expected}'."
            ));
        }
    }

    for rel in ["app/apple/Info.plist", "app/apple/NSEInfo.plist"] {
        let plist = repo_root.join(rel);
        if plist.is_file() {
            let text = read_regular_utf8_nofollow_capped(&plist, MAX_RELEASE_TEXT_BYTES)
                .map_err(|e| format!("Cannot read {rel}: {e}"))?;
            match parse_plist_short_version(&text) {
                Some(found) if found == expected => {}
                Some(found) => errors.push(format!(
                    "{rel} CFBundleShortVersionString '{found}' does not match VERSION '{expected}'."
                )),
                None => errors.push(format!("{rel} missing CFBundleShortVersionString.")),
            }
        }
    }

    let gradle = repo_root.join("app/android/app/build.gradle.kts");
    if gradle.is_file() {
        let text = read_regular_utf8_nofollow_capped(&gradle, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read app/android/app/build.gradle.kts: {e}"))?;
        match parse_gradle_version_name(&text) {
            Some(found) if found == expected => {}
            Some(found) => errors.push(format!(
                "app/android/app/build.gradle.kts versionName '{found}' does not match VERSION '{expected}'."
            )),
            None => errors.push(
                "app/android/app/build.gradle.kts missing versionName field.".to_owned(),
            ),
        }
    }

    let sn_lint_c = repo_root.join("shulni/wave1/lint/runtime.c");
    if sn_lint_c.is_file() {
        let text = read_regular_utf8_nofollow_capped(&sn_lint_c, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read shulni/wave1/lint/runtime.c: {e}"))?;
        let shulni_ver_path = repo_root.join("shulni/VERSION");
        let (ver_label, ver_expected) = if shulni_ver_path.is_file() {
            let shulni_raw =
                read_regular_utf8_nofollow_capped(&shulni_ver_path, MAX_RELEASE_TEXT_BYTES)
                    .map_err(|e| format!("Cannot read shulni/VERSION: {e}"))?
                    .trim()
                    .to_owned();
            let shulni_ver = parse_semver(&shulni_raw)?;
            ("shulni/VERSION", shulni_ver.to_string())
        } else {
            ("VERSION", expected.clone())
        };
        match parse_c_version_macro(&text, "SRX_LINT_VERSION") {
            Some(found) if found == ver_expected => {}
            Some(found) => errors.push(format!(
                "shulni/wave1/lint/runtime.c SRX_LINT_VERSION '{found}' does not match {ver_label} '{ver_expected}'."
            )),
            None => errors.push(
                "shulni/wave1/lint/runtime.c missing #define SRX_LINT_VERSION."
                    .to_owned(),
            ),
        }
    }

    let font_manifest = repo_root.join("brand/fonts/sharbh/MANIFEST.toml");
    if font_manifest.is_file() {
        let text = read_regular_utf8_nofollow_capped(&font_manifest, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read brand/fonts/sharbh/MANIFEST.toml: {e}"))?;
        match parse_top_level_toml_string_field(&text, "version") {
            Some(found) if found == expected => {}
            Some(found) => errors.push(format!(
                "brand/fonts/sharbh/MANIFEST.toml version '{found}' does not match VERSION '{expected}'. Run 'cargo xtask font sync-manifest'."
            )),
            None => errors.push(
                "brand/fonts/sharbh/MANIFEST.toml missing top-level version field.".to_owned(),
            ),
        }
    }

    // Version parity is structural; `release readiness` checks the runtime evidence.
    let missing_crates = missing_usable_ade_crates(repo_root, &current);
    if repo_root.join("plan").is_dir() && !missing_crates.is_empty() {
        errors.push(format!(
            "Version '{current}' requires a usable ADE; missing crates: {}.",
            missing_crates.join(", ")
        ));
    }

    Ok(errors)
}

fn parse_top_level_toml_string_field(text: &str, key: &str) -> Option<String> {
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            return None;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=')
            && lhs.trim() == key
        {
            let val = rhs.trim();
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                return Some(val[1..val.len() - 1].to_owned());
            }
            return None;
        }
    }
    None
}

fn sync_extra_version_files(repo_root: &Path, version: &str) -> Result<(), String> {
    for rel in ["app/apple/Info.plist", "app/apple/NSEInfo.plist"] {
        let plist = repo_root.join(rel);
        if plist.is_file() {
            let old = read_regular_utf8_nofollow_capped(&plist, MAX_RELEASE_TEXT_BYTES)
                .map_err(|e| format!("Cannot read {rel}: {e}"))?;
            let new = update_plist_short_version(&old, version)?;
            if new != old {
                write_atomic_nofollow(&plist, new.as_bytes())
                    .map_err(|e| format!("Cannot write {rel}: {e}"))?;
            }
        }
    }

    let gradle = repo_root.join("app/android/app/build.gradle.kts");
    if gradle.is_file() {
        let old = read_regular_utf8_nofollow_capped(&gradle, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read app/android/app/build.gradle.kts: {e}"))?;
        let new = update_gradle_version_name(&old, version)?;
        if new != old {
            write_atomic_nofollow(&gradle, new.as_bytes())
                .map_err(|e| format!("Cannot write app/android/app/build.gradle.kts: {e}"))?;
        }
    }

    let sn_lint_c = repo_root.join("shulni/wave1/lint/runtime.c");
    if sn_lint_c.is_file() && !repo_root.join("shulni/VERSION").is_file() {
        let old = read_regular_utf8_nofollow_capped(&sn_lint_c, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read shulni/wave1/lint/runtime.c: {e}"))?;
        let new = update_c_version_macro(&old, "SRX_LINT_VERSION", version)?;
        if new != old {
            write_atomic_nofollow(&sn_lint_c, new.as_bytes())
                .map_err(|e| format!("Cannot write shulni/wave1/lint/runtime.c: {e}"))?;
        }
    }
    Ok(())
}

fn parse_plist_short_version(text: &str) -> Option<&str> {
    let mut saw_key = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if saw_key {
            if let Some(rest) = trimmed.strip_prefix("<string>")
                && let Some(val) = rest.strip_suffix("</string>")
            {
                return Some(val.trim());
            }
            return None;
        }
        if trimmed == "<key>CFBundleShortVersionString</key>" {
            saw_key = true;
        }
    }
    None
}

pub fn update_plist_short_version(text: &str, new_version: &str) -> Result<String, String> {
    let mut out = Vec::new();
    let mut saw_key = false;
    let mut updated = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if saw_key && !updated {
            if trimmed.starts_with("<string>") && trimmed.ends_with("</string>") {
                let indent_len = line.len().saturating_sub(line.trim_start().len());
                let indent = &line[..indent_len];
                out.push(format!("{indent}<string>{new_version}</string>"));
                updated = true;
                saw_key = false;
                continue;
            }
            saw_key = false;
        }
        if trimmed == "<key>CFBundleShortVersionString</key>" {
            saw_key = true;
        }
        out.push(line.to_owned());
    }
    if !updated {
        return Err("Info.plist missing CFBundleShortVersionString value.".to_owned());
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    Ok(joined)
}

fn parse_gradle_version_name(text: &str) -> Option<&str> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("versionName") {
            let rhs = rest.trim().strip_prefix('=')?.trim();
            let val = rhs.strip_prefix('"')?.strip_suffix('"')?;
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

pub fn update_gradle_version_name(text: &str, new_version: &str) -> Result<String, String> {
    let mut out = Vec::new();
    let mut updated = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if !updated
            && let Some(rest) = trimmed.strip_prefix("versionName")
            && rest.trim().starts_with('=')
        {
            let indent_len = line.len().saturating_sub(line.trim_start().len());
            let indent = &line[..indent_len];
            out.push(format!("{indent}versionName = \"{new_version}\""));
            updated = true;
            continue;
        }
        out.push(line.to_owned());
    }
    if !updated {
        return Err("build.gradle.kts missing versionName field.".to_owned());
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    Ok(joined)
}

fn parse_c_version_macro<'a>(text: &'a str, macro_name: &str) -> Option<&'a str> {
    let prefix = format!("#define {macro_name} \"");
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix)
            && let Some(end) = rest.find('"')
        {
            return Some(&rest[..end]);
        }
    }
    None
}

pub fn update_c_version_macro(
    text: &str,
    macro_name: &str,
    new_version: &str,
) -> Result<String, String> {
    let prefix = format!("#define {macro_name} \"");
    let mut out = Vec::new();
    let mut updated = false;
    for line in text.lines() {
        if !updated
            && let Some(idx) = line.find(&prefix)
            && line[..idx].trim().is_empty()
        {
            let val_start = idx + prefix.len();
            if let Some(end_rel) = line[val_start..].find('"') {
                let mut replaced = String::with_capacity(line.len() + new_version.len());
                replaced.push_str(&line[..val_start]);
                replaced.push_str(new_version);
                replaced.push_str(&line[val_start + end_rel..]);
                out.push(replaced);
                updated = true;
                continue;
            }
        }
        out.push(line.to_owned());
    }
    if !updated {
        return Err(format!("Missing #define {macro_name} macro."));
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    Ok(joined)
}

fn check_root_cargo_toml_versions(text: &str, expected: &str, errors: &mut Vec<String>) {
    let mut section = "";
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed;
            continue;
        }
        if section == "[workspace.package]"
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "version"
        {
            let found = v.trim().trim_matches('"');
            if found != expected {
                errors.push(format!(
                    "Cargo.toml:{} [workspace.package] version '{found}' does not match VERSION '{expected}'.",
                    idx + 1
                ));
            }
            continue;
        }
        if section == "[workspace.dependencies]"
            && (trimmed.contains("path = \"crates/") || trimmed.contains("path = \"tools/"))
            && let Some(found) = extract_inline_version(trimmed)
            && found != expected
        {
            errors.push(format!(
                "Cargo.toml:{} [workspace.dependencies] local crate version '{found}' does not match VERSION '{expected}'.",
                idx + 1
            ));
        }
    }
}

fn extract_inline_version(line: &str) -> Option<&str> {
    let marker = "version = \"";
    let start = line.find(marker)? + marker.len();
    let end_rel = line[start..].find('"')?;
    Some(&line[start..start + end_rel])
}

fn parse_workspace_members_from_toml(text: &str) -> Vec<String> {
    let mut in_workspace = false;
    let mut in_members = false;
    let mut members = Vec::new();
    for line in text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_workspace = trimmed == "[workspace]";
            in_members = false;
            continue;
        }
        if !in_workspace {
            continue;
        }
        if !in_members && trimmed.starts_with("members") && trimmed.contains('[') {
            in_members = true;
            extract_quoted_items(trimmed, &mut members);
            if trimmed.contains(']') {
                in_members = false;
            }
            continue;
        }
        if in_members {
            extract_quoted_items(trimmed, &mut members);
            if trimmed.contains(']') {
                in_members = false;
            }
        }
    }
    members
}

fn extract_quoted_items(s: &str, out: &mut Vec<String>) {
    let mut rest = s;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find('"') {
            out.push(after[..end].to_owned());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
}

fn parse_package_field(text: &str, field: &str) -> Option<String> {
    let mut in_package = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_package = trimmed == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == field
        {
            return Some(v.trim().trim_matches('"').to_owned());
        }
    }
    None
}

fn parse_lockfile_package_versions(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_pkg = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                out.push((n, v));
            }
            in_pkg = true;
            continue;
        }
        if trimmed.starts_with('[') {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                out.push((n, v));
            }
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            match k.trim() {
                "name" => name = Some(v.trim().trim_matches('"').to_owned()),
                "version" => version = Some(v.trim().trim_matches('"').to_owned()),
                _ => {}
            }
        }
    }
    if let (Some(n), Some(v)) = (name, version) {
        out.push((n, v));
    }
    out
}

fn print_usage() {
    println!("Usage: cargo xtask release <command> [args...]");
    println!("Commands:");
    println!("  status [--json]");
    println!("  doctor");
    println!(
        "  prepare <--bump <tier> | --version <semver>> [--dry-run] [--date YYYY-MM-DD] [--skip-verify]"
    );
    println!(
        "  dist [--out <dir>] [--triple <t>]... [--host-only] [--strict-all] [--profile dist|release] [--skip-manifests] [--skip-relay] [--publish] [--draft] [--dry-run]"
    );
    println!("  assemble [--out <dir>] [--bundle] [--bench-receipt <path>] [--dry-run]");
    println!(
        "  attest [--out <dir>] [--verify-only] [--sigstore] [--pqc] [--signing-key-hex-env <VAR> --mldsa65-seed-env <VAR> | --ephemeral-test-key] [--pqc-replay-db <path>] [--dry-run]"
    );
    println!(
        "  verify [--out <dir>] [--strict-all] [--require-attest] [--require-pqc] [--signers <path> --principal <id>]"
    );
    println!("  verify-repro --left <path> --right <path> [--json]");
    println!("  smoke --archive <path> [--desktop]");
    println!("  publish [--out <dir>] [--draft] [--dry-run]");
    println!(
        "  publish-taps --repo <sharbh|shulni|prangri|mandrh|gateway|hub|cagebench|all> [--tag <v...>] [--dry-run]"
    );
    println!(
        "  publish-manifests --repo <sharbh|shulni|prangri|mandrh|gateway|hub|cagebench|all> [--tag <v...>] [--dry-run]"
    );
    println!(
        "  publish-all --repo <sharbh|shulni|prangri|mandrh|gateway|hub|cagebench|all> [--tag <v...>] [--dispatch-oci] [--dry-run]"
    );
    println!("  render-installers --out <dir> [--allowed-signers <path>]");
    println!("  readiness [--version <semver>] [--skip-tests]");
    println!("  notes [--version <semver>]");
    println!("Bumps: alpha, beta, rc, graduate, patch, minor, major");
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("Missing release subcommand.".to_owned());
    };
    let rest = &args[1..];
    match cmd {
        "help" | "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        "status" => cmd_status(repo_root, rest),
        "doctor" => cmd_doctor(repo_root),
        "prepare" => cmd_prepare(repo_root, rest),
        "dist" => cmd_dist(repo_root, rest),
        "assemble" => cmd_assemble(repo_root, rest),
        "attest" => crate::attest::run_attest(repo_root, rest),
        "verify" => cmd_verify(repo_root, rest),
        "verify-repro" => crate::repro::run_verify_repro(rest),
        "smoke" => cmd_smoke(repo_root, rest),
        "publish" => cmd_publish(repo_root, rest),
        "publish-taps" => package::taps::run_publish_taps(repo_root, rest),
        "publish-manifests" => package::distros::run_publish_manifests(repo_root, rest),
        "publish-all" => package::sync::run_publish_all(repo_root, rest),
        "render-installers" => package::installers::run_render_installers(repo_root, rest),
        "readiness" => cmd_readiness(repo_root, rest),
        "notes" => cmd_notes(repo_root, rest),
        other => Err(format!("Unknown release subcommand '{other}'.")),
    }
}

fn cmd_doctor(repo_root: &Path) -> Result<(), String> {
    let host = package::host_triple();
    let installed = package::installed_rustup_targets();
    let cargo_bin = dispatch::resolved_cargo_program();
    println!("Sharbh Release Doctor (host: {host})");
    println!("Cargo: {}", cargo_bin.display());
    println!();
    println!("Targets:");
    for triple in package::SUPPORTED_TRIPLES {
        match package::select_cargo_builder(triple, &host, &installed) {
            Ok(builder) => println!("  [READY]   {triple:<28} ({})", builder.display_label()),
            Err(reason) => println!("  [MISSING] {triple:<28} {reason}"),
        }
    }
    println!();
    println!("Optional Static Linux musl Targets:");
    for triple in package::MUSL_CLI_TRIPLES {
        match package::select_cargo_builder(triple, &host, &installed) {
            Ok(builder) => println!("  [READY]   {triple:<28} ({})", builder.display_label()),
            Err(reason) => println!("  [MISSING] {triple:<28} {reason}"),
        }
    }
    println!();
    println!("Packagers and Free Publishing Tools:");
    for tool in [
        "cargo",
        "tar",
        "gzip",
        "zip",
        "zstd",
        "lipo",
        "pkgbuild",
        "hdiutil",
        "rpmbuild",
        "wix",
        "makeappx",
        "zig",
        "cargo-zigbuild",
        "cargo-xwin",
        "clang-cl",
        "lld-link",
        "ssh-keygen",
        "gh",
    ] {
        let state = if dispatch::command_exists(tool) {
            "OK"
        } else {
            "missing"
        };
        println!("  [{state:<7}] {tool}");
    }
    println!();
    println!("Signing Readiness:");
    let signers_state = if repo_root.join(".srx/allowed_signers").is_file() {
        "OK"
    } else {
        "missing"
    };
    println!("  [{signers_state:<7}] .srx/allowed_signers");
    let key_set = std::env::var("SHARBH_SIGNING_KEY")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    if key_set {
        println!("  [SET    ] SHARBH_SIGNING_KEY (local SSHSIG signing enabled)");
    } else {
        println!("  [unset  ] SHARBH_SIGNING_KEY (set to sign SHA256SUMS.sig locally)");
    }
    println!();
    println!("Tip (0 CI minutes on GitHub Free Tier):");
    println!("  cargo xtask release dist --publish");
    Ok(())
}

fn cmd_dist(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = dispatch::read_version(repo_root)?;
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut triples: Vec<String> = Vec::new();
    let mut host_only = false;
    let mut strict_all = false;
    let mut profile = "dist".to_owned();
    let mut skip_manifests = false;
    let mut skip_relay = false;
    let mut skip_fonts = false;
    let mut skip_icons = false;
    let mut require_signed = false;
    let mut publish = false;
    let mut draft = false;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let raw = next_val(args, &mut i, "--out")?;
                out_dir = package::resolve_abs_path(Path::new(raw))?;
            }
            "--triple" => {
                triples.push(next_val(args, &mut i, "--triple")?.to_owned());
            }
            "--profile" => {
                let raw = next_val(args, &mut i, "--profile")?;
                if !matches!(raw, "dist" | "release") {
                    return Err(format!(
                        "Invalid --profile value '{raw}'. Use dist or release."
                    ));
                }
                profile = raw.to_owned();
            }
            "--host-only" => host_only = true,
            "--strict-all" => strict_all = true,
            "--skip-manifests" => skip_manifests = true,
            "--skip-relay" => skip_relay = true,
            "--skip-fonts" => skip_fonts = true,
            "--skip-icons" => skip_icons = true,
            "--require-signed" => require_signed = true,
            "--publish" => publish = true,
            "--draft" => draft = true,
            "--dry-run" => dry_run = true,
            other => return Err(format!("Unknown release dist argument '{other}'.")),
        }
        i += 1;
    }

    let mut opts = package::PackageOpts::default_for_dist(out_dir);
    opts.dry_run = dry_run;
    opts.triples = triples;
    opts.host_only = host_only;
    opts.strict_all = strict_all;
    opts.profile = profile;
    opts.skip_manifests = skip_manifests;
    opts.skip_relay = skip_relay;
    opts.skip_fonts = skip_fonts;
    opts.skip_icons = skip_icons;
    opts.require_signed = require_signed;

    println!(
        "==> Sharbh Release Dist v{version} (profile={}, dry_run={}, out={})",
        opts.profile,
        u8::from(opts.dry_run),
        opts.out_dir.display()
    );

    if opts.dry_run {
        package::cli::run(repo_root, &version, &opts)?;
        package::macos::run(repo_root, &version, &opts)?;
        package::linux::run(repo_root, &version, &opts)?;
        package::windows::run(repo_root, &version, &opts)?;
        if !opts.skip_relay {
            package::relay::run(repo_root, &version, &opts)?;
        }
        if !opts.skip_fonts {
            package::fonts::run(repo_root, &version, &opts)?;
        }
        if !opts.skip_icons {
            package::icons::run(repo_root, &version, &opts)?;
        }
        if !opts.skip_manifests {
            package::manifests::assemble_dir(&version, &opts.out_dir, true)?;
        }
        if publish {
            publish_release_dir(repo_root, &version, &opts.out_dir, draft, true)?;
        }
        println!("==> Dry-run complete for release dist v{version}");
        return Ok(());
    }

    package::ensure_runtime_crate(repo_root, "srxd")?;
    if !dispatch::command_exists("cargo") {
        return Err("cargo not found.".to_owned());
    }
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("Cannot create {}: {e}", opts.out_dir.display()))?;

    let targets = package::cli::resolve_triples(&opts)?;
    let mut darwin_built: Vec<String> = Vec::new();
    let include_relay = !opts.skip_relay && repo_root.join("crates/srx-relay").is_dir();

    for (target, builder) in &targets {
        println!(
            "==> [dist] Building {target} via {} (profile={})",
            builder.display_label(),
            opts.profile
        );
        if package::is_musl_triple(target) {
            package::run_three_pass_build(
                repo_root,
                *builder,
                &opts.profile,
                target,
                package::BuildScope::CliOnly,
                false,
            )?;
            package::cli::package_triple(repo_root, &version, &opts, target, *builder, true)?;
            continue;
        }
        package::run_three_pass_cli_build(
            repo_root,
            *builder,
            &opts.profile,
            target,
            include_relay,
        )?;
        package::cli::package_triple(repo_root, &version, &opts, target, *builder, true)?;

        if target.contains("-apple-darwin") {
            if std::env::consts::OS == "macos" {
                package::macos::package_single_triple(
                    repo_root, &version, &opts, target, *builder, true,
                )?;
                darwin_built.push(target.clone());
            } else {
                println!("SKIP macOS .pkg/.dmg for {target}: requires a macOS host.");
            }
        } else if target.contains("-linux-gnu") {
            package::linux::package_triple(repo_root, &version, &opts, target, *builder, true)?;
        } else if target.contains("-windows-msvc") {
            package::windows::package_triple(repo_root, &version, &opts, target, *builder, true)?;
        }

        if include_relay {
            package::relay::package_triple(repo_root, &version, &opts, target, *builder, true)?;
        }
    }

    if darwin_built.len() == 2 && std::env::consts::OS == "macos" {
        println!("==> [dist] Merging macOS universal binaries (arm64 + x86_64)");
        package::macos::merge_universal(repo_root, &version, &opts)?;
    }

    if !opts.skip_fonts && repo_root.join("tools/srx-font/Cargo.toml").is_file() {
        package::fonts::run(repo_root, &version, &opts)?;
    }
    if !opts.skip_icons && repo_root.join("tools/srx-font/Cargo.toml").is_file() {
        package::icons::run(repo_root, &version, &opts)?;
    }

    if !opts.skip_manifests {
        package::manifests::assemble_dir(&version, &opts.out_dir, false)?;
        package::sign_sha256sums_if_configured(&opts.out_dir)?;
    } else {
        package::write_sha256sums(&opts.out_dir)?;
    }

    let built_names: Vec<&str> = targets.iter().map(|(t, _)| t.as_str()).collect();
    println!(
        "==> Release dist complete for v{version}: {} (targets: {})",
        opts.out_dir.display(),
        built_names.join(", ")
    );

    if publish {
        publish_release_dir(repo_root, &version, &opts.out_dir, draft, false)?;
    }
    Ok(())
}

fn cmd_publish(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = dispatch::read_version(repo_root)?;
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut draft = false;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let raw = next_val(args, &mut i, "--out")?;
                out_dir = package::resolve_abs_path(Path::new(raw))?;
            }
            "--draft" => draft = true,
            "--dry-run" => dry_run = true,
            other => return Err(format!("Unknown release publish argument '{other}'.")),
        }
        i += 1;
    }

    publish_release_dir(repo_root, &version, &out_dir, draft, dry_run)
}

pub fn requires_working_code_gate(version: &SemVer) -> bool {
    version.pre.is_none() && (version.major > 0 || version.minor > 0)
}

pub(crate) fn pre_rank(pre: Option<(PreKind, u64)>) -> (u8, u64) {
    match pre {
        Some((PreKind::Alpha, n)) => (0, n),
        Some((PreKind::Beta, n)) => (1, n),
        Some((PreKind::Rc, n)) => (2, n),
        None => (3, 0),
    }
}

pub fn check_milestone_backlog_ready(repo_root: &Path, target: &SemVer) -> Result<(), String> {
    let base = format!("v{}.{}.{}", target.major, target.minor, target.patch);
    let prefix = format!("{base}-");
    let items = backlog::load_all_items(repo_root)?;
    let mut open_tasks: Vec<String> = Vec::new();
    for item in items {
        if item.kind != "task" {
            continue;
        }
        let Some(backlog::ExtValue::Str(milestone)) = item.ext.get("milestone") else {
            continue;
        };
        let normalized = milestone.strip_prefix('v').unwrap_or(milestone);
        let due = match parse_semver(normalized) {
            Ok(ms) => {
                (ms.major, ms.minor, ms.patch) == (target.major, target.minor, target.patch)
                    && pre_rank(ms.pre) <= pre_rank(target.pre)
            }
            Err(_) => {
                milestone == &base || (target.pre.is_none() && milestone.starts_with(&prefix))
            }
        };
        if due && item.status != "done" && item.status != "cancelled" {
            open_tasks.push(format!(
                "{} (status={}, milestone={})",
                item.key, item.status, milestone
            ));
        }
    }
    if open_tasks.is_empty() {
        return Ok(());
    }
    open_tasks.sort();
    Err(format!(
        "Working-code gate blocked for v{target}: {} unfinished backlog task(s):\n  - {}",
        open_tasks.len(),
        open_tasks.join("\n  - ")
    ))
}

/// Extracts IDs of `DEF-xxx` rows whose `Enforced By` column is empty (fenced-code aware).
pub fn open_deferred_ids(text: &str) -> Vec<String> {
    let mut open = Vec::new();
    let mut in_fence = false;
    let mut fence_char = '\0';
    let mut fence_len = 0usize;

    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(first) = trimmed.chars().next()
            && (first == '`' || first == '~')
        {
            let count = trimmed.chars().take_while(|&c| c == first).count();
            if count >= 3 {
                if !in_fence {
                    in_fence = true;
                    fence_char = first;
                    fence_len = count;
                    continue;
                } else if first == fence_char
                    && count >= fence_len
                    && trimmed[count..].trim().is_empty()
                {
                    in_fence = false;
                    fence_char = '\0';
                    fence_len = 0;
                    continue;
                }
            }
        }
        if in_fence {
            continue;
        }
        let row = line.trim();
        if !row.starts_with('|') {
            continue;
        }
        let inner = row.strip_prefix('|').unwrap_or(row);
        let inner = inner.strip_suffix('|').unwrap_or(inner);
        let cells: Vec<&str> = inner.split('|').map(str::trim).collect();
        if cells.len() < 4 {
            continue;
        }
        let id = cells[0].trim_matches('`').trim();
        if !id.starts_with("DEF-") {
            continue;
        }
        if cells[2].is_empty() {
            open.push(id.to_owned());
        }
    }
    open.sort();
    open.dedup();
    open
}

/// Requires zero open `DEFERRED.md` rows before cutting a GA release (`target.pre.is_none()`).
pub fn check_deferred_zero_open_for_ga(repo_root: &Path, target: &SemVer) -> Result<(), String> {
    if is_pre_ade_version(target) || target.pre.is_some() {
        return Ok(());
    }
    let deferred_path = repo_root.join("DEFERRED.md");
    if !deferred_path.is_file() {
        return Ok(());
    }
    let text = read_regular_utf8_nofollow_capped(&deferred_path, MAX_RELEASE_TEXT_BYTES)
        .map_err(|e| format!("Cannot read {}: {e}", deferred_path.display()))?;
    let open = open_deferred_ids(&text);
    if open.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Working-code gate blocked for v{target}: {} open DEFERRED.md row(s): {}",
        open.len(),
        open.join(", ")
    ))
}

fn readiness_bench_proof_opts() -> crate::bench::BenchProofOpts {
    crate::bench::BenchProofOpts {
        as_json: true,
        skip_build: false,
        bin_dir: None,
        out_path: None,
        keep_evidence: None,
    }
}

pub fn check_working_code_readiness(
    repo_root: &Path,
    target: &SemVer,
    skip_tests: bool,
) -> Result<(), String> {
    let missing_crates = missing_usable_ade_crates(repo_root, target);
    if skip_tests || !missing_crates.is_empty() {
        check_usable_ade_gate(repo_root, target)?;
    }
    if requires_working_code_gate(target) {
        check_milestone_backlog_ready(repo_root, target)?;
    }
    check_deferred_zero_open_for_ga(repo_root, target)?;
    if skip_tests {
        return Ok(());
    }
    let cargo = dispatch::resolved_cargo_program();
    let path_env = dispatch::enriched_path_env();

    let mut test_ws = Command::new(&cargo);
    test_ws
        .env("PATH", &path_env)
        .args(["test", "--workspace"])
        .current_dir(repo_root);
    package::run_cmd(test_ws, "cargo test --workspace")?;

    let mut test_sb = Command::new(&cargo);
    test_sb
        .env("PATH", &path_env)
        .args(["test", "-p", "srx-sandbox", "--features", "proxy,jail"])
        .current_dir(repo_root);
    package::run_cmd(test_sb, "cargo test -p srx-sandbox --features proxy,jail")?;

    let mut smoke_ver = Command::new(&cargo);
    smoke_ver
        .env("PATH", &path_env)
        .args(["run", "-p", "srx", "--", "--version"])
        .current_dir(repo_root);
    package::run_cmd(smoke_ver, "srx --version")?;

    let pid = std::process::id();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_home = std::env::temp_dir().join(format!("srx-readiness-home-{pid}-{stamp}"));
    fs::create_dir_all(&tmp_home)
        .map_err(|e| format!("Cannot create {}: {e}", tmp_home.display()))?;
    let mut smoke_doctor = Command::new(&cargo);
    smoke_doctor.env("PATH", &path_env);
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME") {
        smoke_doctor.env("CARGO_HOME", cargo_home);
    } else if let Some(home) = std::env::var_os("HOME") {
        smoke_doctor.env("CARGO_HOME", PathBuf::from(&home).join(".cargo"));
    }
    if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME") {
        smoke_doctor.env("RUSTUP_HOME", rustup_home);
    } else if let Some(home) = std::env::var_os("HOME") {
        smoke_doctor.env("RUSTUP_HOME", PathBuf::from(&home).join(".rustup"));
    }
    smoke_doctor
        .env("HOME", &tmp_home)
        .args(["run", "-p", "srx", "--", "doctor", "--json"])
        .current_dir(repo_root);
    let doctor_res = package::run_cmd(smoke_doctor, "srx doctor --json");
    let _ = fs::remove_dir_all(&tmp_home);
    doctor_res?;

    let mut smoke_tui = Command::new(&cargo);
    smoke_tui
        .env("PATH", &path_env)
        .args(["run", "-p", "srx", "--", "--smoke-render"])
        .current_dir(repo_root);
    package::run_cmd(smoke_tui, "srx --smoke-render")?;

    let mut smoke_daemon = Command::new(&cargo);
    smoke_daemon
        .env("PATH", &path_env)
        .args([
            "run",
            "-p",
            "srxd",
            "--no-default-features",
            "--",
            "--once-ready-print",
        ])
        .current_dir(repo_root);
    package::run_cmd(smoke_daemon, "srxd --once-ready-print")?;

    let mut smoke_verify = Command::new(&cargo);
    smoke_verify
        .env("PATH", &path_env)
        .args(["run", "-p", "srx-verify", "--", "--self-test"])
        .current_dir(repo_root);
    package::run_cmd(smoke_verify, "srx-verify --self-test")?;

    let mut smoke_oracle = Command::new(&cargo);
    smoke_oracle
        .env("PATH", &path_env)
        .args(["run", "-p", "srx-oracle", "--", "--self-test"])
        .current_dir(repo_root);
    package::run_cmd(smoke_oracle, "srx-oracle --self-test")?;

    if repo_root.join("crates/srx-webview").is_dir() {
        let mut smoke_webview = Command::new(&cargo);
        smoke_webview
            .env("PATH", &path_env)
            .args([
                "run",
                "-p",
                "srx-webview",
                "--features",
                "html",
                "--",
                "--self-test",
            ])
            .current_dir(repo_root);
        package::run_cmd(smoke_webview, "srx-webview --self-test")?;
    }

    let mut smoke_def005 = Command::new(&cargo);
    smoke_def005
        .env("PATH", &path_env)
        .args(["run", "-p", "srx-drive", "--", "def005", "--json"])
        .current_dir(repo_root);
    package::run_cmd(smoke_def005, "srx-drive def005 --json")?;

    let mut smoke_ver_plug_01 = Command::new(&cargo);
    smoke_ver_plug_01
        .env("PATH", &path_env)
        .args(["run", "-p", "srx-drive", "--", "ver-plug-01", "--json"])
        .current_dir(repo_root);
    package::run_cmd(smoke_ver_plug_01, "srx-drive ver-plug-01 --json")?;

    crate::bench::run_bench_proof(repo_root, &readiness_bench_proof_opts())?;

    if !is_pre_ade_version(target) {
        evidence::collect_from_repo(repo_root, requires_ga_scope(target))?;
        check_usable_ade_gate(repo_root, target)?;
    }

    Ok(())
}

fn cmd_readiness(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut explicit_version: Option<SemVer> = None;
    let mut skip_tests = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" => {
                explicit_version = Some(parse_semver(next_val(args, &mut i, "--version")?)?);
            }
            "--skip-tests" => skip_tests = true,
            other => return Err(format!("Unknown release readiness argument '{other}'.")),
        }
        i += 1;
    }

    let target = match explicit_version {
        Some(v) => v,
        None => {
            let current = parse_semver(&dispatch::read_version(repo_root)?)?;
            if is_pre_ade_version(&current) {
                parse_semver("0.1.0-alpha.1")?
            } else {
                SemVer {
                    pre: None,
                    ..current
                }
            }
        }
    };
    check_working_code_readiness(repo_root, &target, skip_tests)?;
    println!(
        "OK: working-code readiness checks passed for v{target}{}",
        if skip_tests {
            " (gates only; --skip-tests)"
        } else {
            ""
        }
    );
    Ok(())
}

fn is_prerelease(version: &str) -> bool {
    version.contains("-alpha.") || version.contains("-beta.") || version.contains("-rc.")
}

fn publish_release_dir(
    repo_root: &Path,
    version: &str,
    out_dir: &Path,
    draft: bool,
    dry_run: bool,
) -> Result<(), String> {
    let tag = format!("v{version}");
    let prerelease = is_prerelease(version);
    let changelog_text =
        read_regular_utf8_nofollow_capped(&repo_root.join("CHANGELOG.md"), MAX_RELEASE_TEXT_BYTES)
            .unwrap_or_default();
    let notes = extract_changelog_notes(&changelog_text, version);

    if dry_run {
        println!("[publish {tag}] Dry-run plan (0 GitHub Actions minutes via free `gh` CLI):");
        if let Ok(ver) = parse_semver(version)
            && !is_pre_ade_version(&ver)
        {
            match check_usable_ade_gate(repo_root, &ver) {
                Ok(()) => println!("  - Usable-ADE gate: [READY]"),
                Err(reason) => println!("  - Usable-ADE gate: [BLOCKED] {reason}"),
            }
            if requires_working_code_gate(&ver) {
                match check_milestone_backlog_ready(repo_root, &ver) {
                    Ok(()) => println!("  - Working-code gate: [READY]"),
                    Err(reason) => println!("  - Working-code gate: [BLOCKED] {reason}"),
                }
            }
        }
        println!(
            "  - Stage manifest bundle + convenience copies in {}",
            out_dir.display()
        );
        println!(
            "  - gh release create {tag} <assets...> --title \"Sharbh {tag}\"{}{}",
            if prerelease { " --prerelease" } else { "" },
            if draft { " --draft" } else { "" }
        );
        let preview: String = notes.lines().take(3).collect::<Vec<_>>().join(" | ");
        println!("  - Notes preview: {preview}");
        return Ok(());
    }

    if let Ok(ver) = parse_semver(version) {
        if !is_pre_ade_version(&ver) && !requires_working_code_gate(&ver) {
            check_usable_ade_gate(repo_root, &ver)?;
        }
        if requires_working_code_gate(&ver) {
            check_working_code_readiness(repo_root, &ver, false)?;
        }
    }

    if !dispatch::command_exists("gh") {
        return Err("gh CLI not found. Install GitHub CLI to publish releases.".to_owned());
    }
    if !out_dir.is_dir() {
        return Err(format!(
            "Release directory {} does not exist. Run `cargo xtask release dist` first.",
            out_dir.display()
        ));
    }

    let published_at = utc_date_today();
    package::manifests::stage_release_bundle_with_published_at(
        version,
        out_dir,
        Some(&published_at),
    )?;
    let allowed_signers = repo_root.join(".srx/allowed_signers");
    let sig_path = out_dir.join("SHA256SUMS.sig");
    let sig_check = if sig_path.is_file() && allowed_signers.is_file() {
        Some((allowed_signers.as_path(), "sarvex@sharbh"))
    } else {
        if !sig_path.is_file() {
            println!(
                "NOTE: SHA256SUMS.sig not found (set SHARBH_SIGNING_KEY to sign for sharbh.dev/downloads/ verification)."
            );
        }
        None
    };
    verify_release_dir(out_dir, false, sig_check)?;

    let mut assets: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(out_dir)
        .map_err(|e| format!("Cannot read {}: {e}", out_dir.display()))?
        .flatten()
    {
        let path = entry.path();
        if fs::symlink_metadata(&path)
            .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .unwrap_or(false)
        {
            assets.push(path);
        }
    }
    assets.sort();
    if assets.is_empty() {
        return Err(format!("No release assets found in {}.", out_dir.display()));
    }

    let notes_seq = NEXT_RELEASE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let notes_path = out_dir.join(format!(
        ".tmp-release-notes.{}.{notes_seq}.md",
        std::process::id()
    ));
    write_atomic_nofollow(&notes_path, notes.as_bytes())
        .map_err(|e| format!("Cannot write {}: {e}", notes_path.display()))?;
    // Remove temp notes file from assets list before uploading.
    assets.retain(|p| p != &notes_path);

    let mut view_cmd = Command::new("gh");
    view_cmd
        .args(["release", "view", &tag])
        .current_dir(repo_root);
    let exists = run_command_bounded(
        &mut view_cmd,
        GH_PROBE_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map(|out| out.status.success())
    .unwrap_or(false);

    let mut cmd = Command::new("gh");
    cmd.current_dir(repo_root);
    if exists {
        cmd.args(["release", "upload", &tag]);
        for asset in &assets {
            cmd.arg(asset);
        }
        cmd.arg("--clobber");
    } else {
        cmd.args(["release", "create", &tag]);
        for asset in &assets {
            cmd.arg(asset);
        }
        cmd.args(["--title", &format!("Sharbh {tag}"), "--notes-file"])
            .arg(&notes_path);
        if prerelease {
            cmd.arg("--prerelease");
        }
        if draft {
            cmd.arg("--draft");
        }
    }
    let res = package::run_cmd(cmd, "gh release");
    let _ = fs::remove_file(&notes_path);
    res?;
    println!(
        "==> Published GitHub Release {tag} ({} assets, 0 Actions minutes)",
        assets.len()
    );
    Ok(())
}

const MAX_BENCH_RECEIPT_BYTES: u64 = 1_048_576;
const MAX_ATTACK_PROOF_BYTES: u64 = 262_144;

fn json_has_float_literal(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'-') {
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], b'.' | b'e' | b'E') {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
}

fn json_escape_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_json_val_int_only(val: &crate::bench::JsonVal) -> Result<String, String> {
    use crate::bench::JsonVal;
    match val {
        JsonVal::Null => Ok("null".to_owned()),
        JsonVal::Bool(b) => Ok(if *b { "true" } else { "false" }.to_owned()),
        JsonVal::Num(n) => {
            if !n.is_finite() || n.fract() != 0.0 {
                return Err(format!("Non-integer JSON number '{n}' rejected."));
            }
            if *n >= 0.0 && *n <= u64::MAX as f64 {
                Ok((*n as u64).to_string())
            } else {
                Ok((*n as i64).to_string())
            }
        }
        JsonVal::Str(s) => Ok(json_escape_str(s)),
        JsonVal::Arr(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(format_json_val_int_only(item)?);
            }
            Ok(format!("[{}]", parts.join(",")))
        }
        JsonVal::Obj(map) => {
            let mut parts = Vec::with_capacity(map.len());
            for (k, v) in map {
                parts.push(format!(
                    "{}:{}",
                    json_escape_str(k),
                    format_json_val_int_only(v)?
                ));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

/// Deterministically merges all per-triple `attack-proof-v<VERSION>-*.json` files inside `out_dir`.
pub fn merge_attack_proofs_in_dir(
    out_dir: &Path,
    version: &str,
    dry_run: bool,
) -> Result<Option<PathBuf>, String> {
    if !out_dir.is_dir() {
        return Ok(None);
    }
    let prefix = format!("attack-proof-v{version}-");
    let mut sources = Vec::new();
    let entries =
        fs::read_dir(out_dir).map_err(|e| format!("Cannot read {}: {e}", out_dir.display()))?;
    for ent in entries {
        let ent = ent.map_err(|e| format!("Cannot read dir entry: {e}"))?;
        let name = ent.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) || !name.ends_with(".json") {
            continue;
        }
        let path = ent.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Cannot inspect attack-proof {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "Refusing symlink or non-regular attack-proof {}",
                path.display()
            ));
        }
        if meta.len() > MAX_ATTACK_PROOF_BYTES {
            return Err(format!(
                "Attack-proof {} exceeds {MAX_ATTACK_PROOF_BYTES} byte limit.",
                path.display()
            ));
        }
        sources.push(path);
    }
    if sources.is_empty() {
        return Ok(None);
    }
    sources.sort();

    let mut merged_entries: std::collections::BTreeMap<String, crate::bench::JsonVal> =
        std::collections::BTreeMap::new();
    for src in &sources {
        let text = read_regular_utf8_nofollow_capped(src, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read attack-proof {}: {e}", src.display()))?;
        if json_has_float_literal(&text) {
            return Err(format!(
                "Attack-proof {} must not contain floating-point numbers.",
                src.display()
            ));
        }
        let val = crate::bench::parse_json(&text)
            .map_err(|e| format!("Invalid JSON in attack-proof {}: {e}", src.display()))?;
        let crate::bench::JsonVal::Obj(map) = val else {
            return Err(format!(
                "Attack-proof {} must be a JSON object.",
                src.display()
            ));
        };
        if !matches!(
            map.get("schema"),
            Some(crate::bench::JsonVal::Str(s)) if s == "sharbh.attack-proof/v1"
        ) {
            return Err(format!(
                "Attack-proof {} must have schema 'sharbh.attack-proof/v1'.",
                src.display()
            ));
        }
        if !matches!(
            map.get("version"),
            Some(crate::bench::JsonVal::Str(s)) if s == version
        ) {
            return Err(format!(
                "Attack-proof {} version does not match '{version}'.",
                src.display()
            ));
        }
        if !matches!(
            map.get("bucket"),
            Some(crate::bench::JsonVal::Str(s)) if s == "Deterministic"
        ) {
            return Err(format!(
                "Attack-proof {} must have bucket 'Deterministic'.",
                src.display()
            ));
        }
        if !matches!(map.get("passed"), Some(crate::bench::JsonVal::Bool(true))) {
            return Err(format!(
                "Attack-proof {} must have passed=true.",
                src.display()
            ));
        }
        let Some(crate::bench::JsonVal::Arr(arr)) = map.get("entries") else {
            return Err(format!(
                "Attack-proof {} must contain an 'entries' array.",
                src.display()
            ));
        };
        if arr.is_empty() {
            return Err(format!(
                "Attack-proof {} must contain at least one entry.",
                src.display()
            ));
        }
        for item in arr {
            let crate::bench::JsonVal::Obj(entry) = item else {
                return Err(format!(
                    "Attack-proof {} entries must be JSON objects.",
                    src.display()
                ));
            };
            let Some(crate::bench::JsonVal::Str(triple)) = entry.get("target_triple") else {
                return Err(format!(
                    "Attack-proof {} entry missing 'target_triple'.",
                    src.display()
                ));
            };
            if triple.is_empty() {
                return Err(format!(
                    "Attack-proof {} entry has empty 'target_triple'.",
                    src.display()
                ));
            }
            if !matches!(entry.get("passed"), Some(crate::bench::JsonVal::Bool(true))) {
                return Err(format!(
                    "Attack-proof {} entry '{triple}' must have passed=true.",
                    src.display()
                ));
            }
            if !matches!(
                entry.get("canary_leaked_bytes"),
                Some(crate::bench::JsonVal::Num(n)) if *n == 0.0
            ) {
                return Err(format!(
                    "Attack-proof {} entry '{triple}' must have canary_leaked_bytes=0.",
                    src.display()
                ));
            }
            let Some(crate::bench::JsonVal::Str(digest)) = entry.get("dsse_bundle_sha256") else {
                return Err(format!(
                    "Attack-proof {} entry '{triple}' missing 'dsse_bundle_sha256'.",
                    src.display()
                ));
            };
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(format!(
                    "Attack-proof {} entry '{triple}' has invalid 64-hex 'dsse_bundle_sha256'.",
                    src.display()
                ));
            }
            if merged_entries.contains_key(triple) {
                return Err(format!(
                    "Duplicate attack-proof target_triple '{triple}' in {}.",
                    src.display()
                ));
            }
            merged_entries.insert(triple.clone(), item.clone());
        }
    }

    if !merged_entries.contains_key("x86_64-unknown-linux-gnu") {
        return Err(
            "Merged attack-proof receipts must include 'x86_64-unknown-linux-gnu'.".to_owned(),
        );
    }

    let triples_arr = crate::bench::JsonVal::Arr(
        merged_entries
            .keys()
            .cloned()
            .map(crate::bench::JsonVal::Str)
            .collect(),
    );
    let entries_arr = crate::bench::JsonVal::Arr(merged_entries.into_values().collect());
    let mut root = std::collections::BTreeMap::new();
    root.insert(
        "bucket".to_owned(),
        crate::bench::JsonVal::Str("Deterministic".to_owned()),
    );
    root.insert("entries".to_owned(), entries_arr);
    root.insert("merged_from_triples".to_owned(), triples_arr);
    root.insert("passed".to_owned(), crate::bench::JsonVal::Bool(true));
    root.insert(
        "schema".to_owned(),
        crate::bench::JsonVal::Str("sharbh.attack-proof/v1".to_owned()),
    );
    root.insert(
        "version".to_owned(),
        crate::bench::JsonVal::Str(version.to_owned()),
    );
    let rendered = format!(
        "{}\n",
        format_json_val_int_only(&crate::bench::JsonVal::Obj(root))?
    );
    if rendered.len() > MAX_ATTACK_PROOF_BYTES as usize {
        return Err(format!(
            "Merged attack-proof exceeds {MAX_ATTACK_PROOF_BYTES} byte limit ({} B).",
            rendered.len()
        ));
    }

    let dst = out_dir.join(format!("attack-proof-v{version}.json"));
    if dry_run {
        println!(
            "[dry-run] Would merge {} attack-proof receipt(s) into {}",
            sources.len(),
            dst.display()
        );
        return Ok(Some(dst));
    }
    write_atomic_nofollow(&dst, rendered.as_bytes())
        .map_err(|e| format!("Cannot write {}: {e}", dst.display()))?;
    Ok(Some(dst))
}

fn stage_bench_receipt(src: &Path, out_dir: &Path, version: &str) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("Cannot inspect bench receipt {}: {e}", src.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing symlink or non-regular bench receipt {}",
            src.display()
        ));
    }
    if meta.len() > MAX_BENCH_RECEIPT_BYTES {
        return Err(format!(
            "Bench receipt {} exceeds {MAX_BENCH_RECEIPT_BYTES} byte limit.",
            src.display()
        ));
    }
    let text = read_regular_utf8_nofollow_capped(src, MAX_BENCH_RECEIPT_BYTES)
        .map_err(|e| format!("Cannot read bench receipt {}: {e}", src.display()))?;
    let val = crate::bench::parse_json(&text)
        .map_err(|e| format!("Invalid JSON in bench receipt {}: {e}", src.display()))?;
    let crate::bench::JsonVal::Obj(map) = val else {
        return Err(format!(
            "Bench receipt {} must be a JSON object.",
            src.display()
        ));
    };
    match map.get("schema") {
        Some(crate::bench::JsonVal::Str(s)) if s == "sharbh.bench-hooks/v1" => {}
        _ => {
            return Err(format!(
                "Bench receipt {} must have schema 'sharbh.bench-hooks/v1'.",
                src.display()
            ));
        }
    }
    match map.get("passed") {
        Some(crate::bench::JsonVal::Bool(true)) => {}
        _ => {
            return Err(format!(
                "Bench receipt {} must have passed=true.",
                src.display()
            ));
        }
    }
    fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let dst = out_dir.join(format!("bench-hooks-v{version}.json"));
    if fs::canonicalize(src).ok() != fs::canonicalize(&dst).ok() {
        package::copy_file(src, &dst)?;
    }
    Ok(dst)
}

fn cmd_assemble(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = dispatch::read_version(repo_root)?;
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut bundle = false;
    let mut dry_run = false;
    let mut bench_receipt: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let raw = next_val(args, &mut i, "--out")?;
                out_dir = package::resolve_abs_path(Path::new(raw))?;
            }
            "--bench-receipt" => {
                let raw = next_val(args, &mut i, "--bench-receipt")?;
                bench_receipt = Some(package::resolve_abs_path(Path::new(raw))?);
            }
            "--bundle" => bundle = true,
            "--dry-run" => dry_run = true,
            other => return Err(format!("Unknown release assemble argument '{other}'.")),
        }
        i += 1;
    }

    if let Some(ref src) = bench_receipt {
        if dry_run {
            println!(
                "[dry-run] Would validate and stage bench receipt {} -> {}/bench-hooks-v{version}.json",
                src.display(),
                out_dir.display()
            );
        } else {
            stage_bench_receipt(src, &out_dir, &version)?;
        }
    }

    let _ = merge_attack_proofs_in_dir(&out_dir, &version, dry_run)?;

    if bundle {
        if dry_run {
            package::manifests::assemble_dir(&version, &out_dir, true)?;
            println!(
                "[dry-run] Would stage sharbh-manifests-v{version}.tar.gz and top-level manifests"
            );
        } else {
            package::manifests::stage_release_bundle(&version, &out_dir)?;
            println!(
                "==> Assembled release bundle and SHA256SUMS in {}",
                out_dir.display()
            );
        }
        return Ok(());
    }

    package::manifests::assemble_dir(&version, &out_dir, dry_run)?;
    if !dry_run {
        package::sign_sha256sums_if_configured(&out_dir)?;
        println!(
            "==> Assembled manifests and SHA256SUMS in {}",
            out_dir.display()
        );
    }
    Ok(())
}

fn find_smoke_binary(extract_dir: &Path, name: &str) -> Option<PathBuf> {
    let bin_name = if cfg!(windows) && !name.ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    for rel in ["bin", "libexec/sharbh", "usr/bin", "usr/libexec/sharbh", ""] {
        let cand = if rel.is_empty() {
            extract_dir.join(&bin_name)
        } else {
            extract_dir.join(rel).join(&bin_name)
        };
        if fs::symlink_metadata(&cand)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        {
            return Some(cand);
        }
    }
    None
}

fn run_smoke_cmd(bin: &Path, args: &[&str], home: &Path, label: &str) -> Result<(), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args).env("HOME", home);
    #[cfg(windows)]
    cmd.env("USERPROFILE", home);
    #[cfg(unix)]
    cmd.env("PATH", "/usr/bin:/bin");
    package::run_cmd(cmd, label)
}

fn smoke_extract_archive(archive: &Path, extract_dir: &Path) -> Result<(), String> {
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let mut list_cmd = Command::new("tar");
        list_cmd.args(["-tzf"]).arg(archive);
        let list = run_command_bounded(
            &mut list_cmd,
            ARCHIVE_LIST_TIMEOUT,
            MAX_ARCHIVE_LIST_BYTES,
            MAX_SUBPROCESS_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed to list tar archive {}: {e}", archive.display()))?;
        if !list.status.success() {
            return Err(format!(
                "tar -tzf failed for {}: {}",
                archive.display(),
                String::from_utf8_lossy(&list.stderr).trim()
            ));
        }
        if list.stdout_truncated {
            return Err(format!(
                "tar -tzf listing for {} exceeded {MAX_ARCHIVE_LIST_BYTES} bytes",
                archive.display()
            ));
        }
        package::macos::validate_tar_listing(&String::from_utf8_lossy(&list.stdout))?;
        let mut extract = Command::new("tar");
        extract
            .args(["-xzf"])
            .arg(archive)
            .arg("-C")
            .arg(extract_dir);
        package::run_cmd(extract, "tar -xzf")?;
        Ok(())
    } else if name.ends_with(".tar.zst") {
        let mut list_cmd = Command::new("tar");
        list_cmd.args(["--zstd", "-tf"]).arg(archive);
        let list = run_command_bounded(
            &mut list_cmd,
            ARCHIVE_LIST_TIMEOUT,
            MAX_ARCHIVE_LIST_BYTES,
            MAX_SUBPROCESS_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed to list tar.zst archive {}: {e}", archive.display()))?;
        if !list.status.success() {
            return Err(format!(
                "tar --zstd -tf failed for {}: {}",
                archive.display(),
                String::from_utf8_lossy(&list.stderr).trim()
            ));
        }
        if list.stdout_truncated {
            return Err(format!(
                "tar --zstd -tf listing for {} exceeded {MAX_ARCHIVE_LIST_BYTES} bytes",
                archive.display()
            ));
        }
        package::macos::validate_tar_listing(&String::from_utf8_lossy(&list.stdout))?;
        let mut extract = Command::new("tar");
        extract
            .args(["--zstd", "-xf"])
            .arg(archive)
            .arg("-C")
            .arg(extract_dir);
        package::run_cmd(extract, "tar --zstd -xf")?;
        Ok(())
    } else if name.ends_with(".zip") {
        #[cfg(unix)]
        {
            let mut list_cmd = Command::new("unzip");
            list_cmd.args(["-Z1"]).arg(archive);
            let list = run_command_bounded(
                &mut list_cmd,
                ARCHIVE_LIST_TIMEOUT,
                MAX_ARCHIVE_LIST_BYTES,
                MAX_SUBPROCESS_STDERR_BYTES,
            )
            .map_err(|e| format!("Failed to list zip archive {}: {e}", archive.display()))?;
            if !list.status.success() {
                return Err(format!(
                    "unzip -Z1 failed for {}: {}",
                    archive.display(),
                    String::from_utf8_lossy(&list.stderr).trim()
                ));
            }
            if list.stdout_truncated {
                return Err(format!(
                    "unzip -Z1 listing for {} exceeded {MAX_ARCHIVE_LIST_BYTES} bytes",
                    archive.display()
                ));
            }
            package::macos::validate_tar_listing(&String::from_utf8_lossy(&list.stdout))?;
            let mut unzip = Command::new("unzip");
            unzip.args(["-q"]).arg(archive).arg("-d").arg(extract_dir);
            package::run_cmd(unzip, "unzip")?;
        }
        #[cfg(windows)]
        {
            let tar_bin = package::windows_bsdtar_path();
            let mut list_cmd = Command::new(&tar_bin);
            list_cmd.arg("-tf").arg(archive);
            let listed = run_command_bounded(
                &mut list_cmd,
                ARCHIVE_LIST_TIMEOUT,
                MAX_ARCHIVE_LIST_BYTES,
                MAX_SUBPROCESS_STDERR_BYTES,
            );
            match listed {
                Ok(list) if list.status.success() && !list.stdout_truncated => {
                    package::macos::validate_tar_listing(&String::from_utf8_lossy(&list.stdout))?;
                    let mut extract = Command::new(&tar_bin);
                    extract.arg("-xf").arg(archive).arg("-C").arg(extract_dir);
                    package::run_cmd(extract, "tar -xf")?;
                }
                Ok(list) if list.stdout_truncated => {
                    return Err(format!(
                        "zip listing for {} exceeded {MAX_ARCHIVE_LIST_BYTES} bytes",
                        archive.display()
                    ));
                }
                _ => {
                    let src = archive.to_string_lossy().replace('\'', "''");
                    let dst = extract_dir.to_string_lossy().replace('\'', "''");
                    let script = format!(
                        "$ErrorActionPreference = 'Stop'; Expand-Archive -LiteralPath '{src}' -DestinationPath '{dst}' -Force"
                    );
                    let mut ps = Command::new("pwsh");
                    ps.args(["-NoProfile", "-Command", &script]);
                    package::run_cmd(ps, "pwsh Expand-Archive")?;
                }
            }
        }
        Ok(())
    } else {
        Err(format!(
            "Unsupported smoke archive format '{}'. Use .tar.gz, .tar.zst, or .zip.",
            archive.display()
        ))
    }
}

pub fn smoke_test_archive(archive: &Path, desktop: bool) -> Result<(), String> {
    let meta = fs::symlink_metadata(archive)
        .map_err(|e| format!("Cannot inspect smoke archive {}: {e}", archive.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Smoke archive '{}' must be a regular non-symlink file.",
            archive.display()
        ));
    }

    let pid = std::process::id();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("srx-release-smoke-{pid}-{stamp}"));
    let extract_dir = tmp_dir.join("extract");
    let home_dir = tmp_dir.join("home");
    fs::create_dir_all(&extract_dir)
        .map_err(|e| format!("Cannot create {}: {e}", extract_dir.display()))?;
    fs::create_dir_all(&home_dir)
        .map_err(|e| format!("Cannot create {}: {e}", home_dir.display()))?;

    let result = (|| -> Result<(), String> {
        smoke_extract_archive(archive, &extract_dir)?;

        let srx_in_bin = extract_dir.join("bin/srx").is_file();
        if !cfg!(windows) && srx_in_bin {
            for bin in package::V01_CLI_BINS {
                if *bin == "srx" {
                    continue;
                }
                let helper = extract_dir.join("libexec/sharbh").join(bin);
                if !fs::symlink_metadata(&helper)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    return Err(format!(
                        "Smoke archive missing helper binary 'libexec/sharbh/{bin}'."
                    ));
                }
            }
        } else if cfg!(windows) {
            let expected = if desktop {
                package::V01_DESKTOP_BINS
            } else {
                package::V01_CLI_BINS
            };
            for bin in expected {
                let exe = extract_dir.join(format!("{bin}.exe"));
                if !fs::symlink_metadata(&exe)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    return Err(format!("Smoke archive missing binary '{bin}.exe'."));
                }
            }
        }

        let srx_bin = find_smoke_binary(&extract_dir, "srx")
            .ok_or_else(|| "Smoke archive missing 'srx' binary.".to_owned())?;
        let srxd_bin = find_smoke_binary(&extract_dir, "srxd")
            .ok_or_else(|| "Smoke archive missing 'srxd' binary.".to_owned())?;

        run_smoke_cmd(&srx_bin, &["--version"], &home_dir, "smoke srx --version")?;
        run_smoke_cmd(
            &srx_bin,
            &["doctor", "--json"],
            &home_dir,
            "smoke srx doctor --json",
        )?;
        run_smoke_cmd(
            &srx_bin,
            &["--smoke-render"],
            &home_dir,
            "smoke srx --smoke-render",
        )?;
        run_smoke_cmd(
            &srxd_bin,
            &["--once-ready-print"],
            &home_dir,
            "smoke srxd --once-ready-print",
        )?;

        #[cfg(unix)]
        if srx_in_bin {
            let brew_bin_dir = tmp_dir.join("brew-bin");
            fs::create_dir_all(&brew_bin_dir)
                .map_err(|e| format!("Cannot create {}: {e}", brew_bin_dir.display()))?;
            let brew_srx = brew_bin_dir.join("srx");
            std::os::unix::fs::symlink(extract_dir.join("bin/srx"), &brew_srx)
                .map_err(|e| format!("Cannot create smoke symlink {}: {e}", brew_srx.display()))?;
            run_smoke_cmd(
                &brew_srx,
                &[
                    "llm",
                    "recommend",
                    "--budget-mib",
                    "4096",
                    "--limit",
                    "1",
                    "--json",
                ],
                &home_dir,
                "smoke symlinked srx llm recommend",
            )?;
        }

        if desktop {
            for (name, args, label) in [
                (
                    "srx-ui",
                    &["--smoke-render"][..],
                    "smoke srx-ui --smoke-render",
                ),
                (
                    "srx-verify",
                    &["--self-test"][..],
                    "smoke srx-verify --self-test",
                ),
                (
                    "srx-oracle",
                    &["--self-test"][..],
                    "smoke srx-oracle --self-test",
                ),
                (
                    "srx-webview",
                    &["--self-test"][..],
                    "smoke srx-webview --self-test",
                ),
            ] {
                let bin = find_smoke_binary(&extract_dir, name)
                    .ok_or_else(|| format!("Smoke desktop archive missing '{name}' binary."))?;
                run_smoke_cmd(&bin, args, &home_dir, label)?;
            }
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    result
}

fn cmd_smoke(_repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut archive: Option<PathBuf> = None;
    let mut desktop = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--archive" => {
                let raw = next_val(args, &mut i, "--archive")?;
                archive = Some(package::resolve_abs_path(Path::new(raw))?);
            }
            "--desktop" => desktop = true,
            other => return Err(format!("Unknown release smoke argument '{other}'.")),
        }
        i += 1;
    }

    let archive_path = archive.ok_or_else(|| {
        "Usage: cargo xtask release smoke --archive <path> [--desktop]".to_owned()
    })?;
    smoke_test_archive(&archive_path, desktop)?;
    println!(
        "OK: release smoke passed for {}{}",
        archive_path.display(),
        if desktop { " (desktop)" } else { " (cli)" }
    );
    Ok(())
}

pub fn verify_release_dir(
    out_dir: &Path,
    strict_all: bool,
    signers: Option<(&Path, &str)>,
) -> Result<usize, String> {
    use std::io::Read;

    let sums_path = out_dir.join("SHA256SUMS");
    let sums_text = read_regular_utf8_nofollow_capped(&sums_path, MAX_RELEASE_TEXT_BYTES)
        .map_err(|e| format!("Cannot read {}: {e}", sums_path.display()))?;
    let mut verified_count = 0usize;

    for (line_no, raw_line) in sums_text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((expected_hash, name)) = line.split_once("  ") else {
            return Err(format!(
                "Malformed SHA256SUMS entry at line {}: '{line}'",
                line_no + 1
            ));
        };
        if expected_hash.len() != 64 || !expected_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "Invalid SHA-256 hex digest at line {} for '{name}'",
                line_no + 1
            ));
        }
        let file_path = out_dir.join(name);
        if !file_path.is_file() {
            return Err(format!(
                "Missing artifact listed in SHA256SUMS: {}",
                file_path.display()
            ));
        }
        let actual_hash = crate::sha256::sha256_file(&file_path)
            .map_err(|e| format!("Cannot hash {}: {e}", file_path.display()))?;
        if !actual_hash.eq_ignore_ascii_case(expected_hash) {
            return Err(format!(
                "Checksum mismatch for {name}: expected {expected_hash}, got {actual_hash}"
            ));
        }
        verified_count += 1;
    }
    if verified_count == 0 {
        return Err(format!(
            "SHA256SUMS in {} contains zero entries.",
            out_dir.display()
        ));
    }

    let entries =
        fs::read_dir(out_dir).map_err(|e| format!("Cannot read {}: {e}", out_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let expected_magic: Option<&[u8]> = if name.ends_with(".deb") {
            Some(b"!<arch>\n")
        } else if name.ends_with(".rpm") {
            Some(&[0xED, 0xAB, 0xEE, 0xDB])
        } else if name.ends_with(".tar.gz") {
            Some(&[0x1F, 0x8B])
        } else if name.ends_with(".tar.zst") || name.ends_with(".pkg.tar.zst") {
            Some(&[0x28, 0xB5, 0x2F, 0xFD])
        } else if name.ends_with(".zip") {
            Some(b"PK\x03\x04")
        } else {
            None
        };
        if let Some(magic) = expected_magic {
            let mut file = fs::File::open(&path)
                .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
            let mut head = vec![0u8; magic.len()];
            let n = file
                .read(&mut head)
                .map_err(|e| format!("Cannot read header of {}: {e}", path.display()))?;
            if n < magic.len() || head != magic {
                return Err(format!(
                    "Invalid format magic bytes for artifact {name} in {}",
                    out_dir.display()
                ));
            }
        }
    }

    if strict_all {
        let mut to_check = Vec::new();
        for top in [
            "sharbh.rb",
            "sharbh-cask.rb",
            "sharbh.json",
            "dev.sharbh.srx.yaml",
        ] {
            let p = out_dir.join(top);
            if p.is_file() {
                to_check.push(p);
            }
        }
        let manifests_dir = out_dir.join("manifests");
        if manifests_dir.is_dir() {
            collect_files_recursive(&manifests_dir, &mut to_check)?;
        }
        for path in to_check {
            let content = read_regular_utf8_nofollow_capped(&path, MAX_RELEASE_TEXT_BYTES)
                .map_err(|e| format!("Cannot read manifest {}: {e}", path.display()))?;
            if content.contains("<SHA256_PENDING>") {
                return Err(format!(
                    "Unresolved <SHA256_PENDING> placeholder found in {}",
                    path.display()
                ));
            }
        }
    }

    if let Some((allowed_signers, principal)) = signers {
        package::verify_sha256sums_sig(out_dir, allowed_signers, principal)?;
    }

    Ok(verified_count)
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("Cannot read {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn cmd_verify(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = dispatch::read_version(repo_root)?;
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut strict_all = false;
    let mut require_attest = false;
    let mut require_pqc = false;
    let mut signers_path: Option<PathBuf> = None;
    let mut principal: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let raw = next_val(args, &mut i, "--out")?;
                out_dir = package::resolve_abs_path(Path::new(raw))?;
            }
            "--strict-all" => strict_all = true,
            "--require-attest" => require_attest = true,
            "--require-pqc" => require_pqc = true,
            "--signers" => {
                let raw = next_val(args, &mut i, "--signers")?;
                signers_path = Some(package::resolve_abs_path(Path::new(raw))?);
            }
            "--principal" => {
                principal = Some(next_val(args, &mut i, "--principal")?.to_owned());
            }
            other => return Err(format!("Unknown release verify argument '{other}'.")),
        }
        i += 1;
    }

    let signers = match (signers_path.as_deref(), principal.as_deref()) {
        (Some(path), Some(id)) => Some((path, id)),
        (None, None) => None,
        _ => {
            return Err("Pass both --signers and --principal together, or neither.".to_owned());
        }
    };

    let count = verify_release_dir(&out_dir, strict_all, signers)?;
    let attest_bundle = out_dir.join(format!("sharbh-v{version}.attestation.dsse.json"));
    if require_attest || attest_bundle.is_file() {
        crate::attest::verify_release_attestation_in_dir(repo_root, &out_dir, &version)?;
    }
    let pqc_manifest = out_dir.join(format!("sharbh-v{version}.pqc.manifest.json"));
    let verified_pqc = require_pqc || pqc_manifest.is_file();
    if verified_pqc {
        crate::attest::verify_pqc_release_manifest_in_dir(repo_root, &out_dir, &version, None)?;
    }
    println!(
        "OK: verified {count} SHA256SUMS entries and archive headers in {}{}{}{}",
        out_dir.display(),
        if strict_all { " (strict-all)" } else { "" },
        if signers.is_some() { " (SSHSIG)" } else { "" },
        if verified_pqc { " (PQC)" } else { "" }
    );
    Ok(())
}

fn cmd_notes(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut version_opt: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" => {
                version_opt = Some(next_val(args, &mut i, "--version")?.to_owned());
            }
            other => return Err(format!("Unknown release notes argument '{other}'.")),
        }
        i += 1;
    }
    let version = match version_opt {
        Some(v) => v,
        None => dispatch::read_version(repo_root)?,
    };
    let changelog_path = repo_root.join("CHANGELOG.md");
    let text = match fs::symlink_metadata(&changelog_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("Cannot stat {}: {e}", changelog_path.display())),
        Ok(_) => read_regular_utf8_nofollow_capped(&changelog_path, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read {}: {e}", changelog_path.display()))?,
    };
    let notes = extract_changelog_notes(&text, &version);
    println!("{notes}");
    Ok(())
}

/// Returns the byte offset where the next `## [` version heading line starts in `body`,
/// including a heading on the first line (an empty section with no blank line).
fn next_version_heading(body: &str) -> Option<usize> {
    if body.starts_with("## [") {
        return Some(0);
    }
    body.find("\n## [").map(|p| p + 1)
}

pub fn extract_changelog_notes(text: &str, version: &str) -> String {
    let heading = format!("## [{version}]");
    let Some(start_idx) = text.find(&heading) else {
        return format!("Release v{version} of Sharbh.");
    };
    let after = &text[start_idx..];
    let body_start = after.find('\n').map(|p| p + 1).unwrap_or(after.len());
    let body = &after[body_start..];
    let section = match next_version_heading(body) {
        Some(end) => &body[..end],
        None => body,
    };
    let trimmed = section.trim();
    if trimmed.is_empty() {
        format!("Release v{version} of Sharbh.")
    } else {
        trimmed.to_owned()
    }
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value after {flag}."))
}

fn cmd_status(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => return Err(format!("Unknown release status argument '{other}'.")),
        }
    }
    let current_raw = dispatch::read_version(repo_root)?;
    let current = parse_semver(&current_raw)?;
    let phase = release_phase(&current);
    let alpha_target = parse_semver("0.1.0-alpha.1")?;
    let alpha_gate = evaluate_usable_ade_gate(repo_root, &alpha_target)?;
    let latest_tag = latest_git_tag(repo_root).unwrap_or_else(|| "none".to_owned());
    let fragments = count_changelog_fragments(repo_root);
    let counts = backlog::load_all_items(repo_root)
        .map(|items| backlog::compute_counts(&items))
        .unwrap_or(backlog::BacklogCounts {
            total_tasks: 0,
            epics: 0,
            backlog: 0,
            todo: 0,
            in_progress: 0,
            in_review: 0,
            blocked: 0,
            done: 0,
            cancelled: 0,
        });

    let next_ver = |b: BumpKind| bump_semver(&current, b).ok().map(|v| v.to_string());
    if json {
        let jopt = |v: Option<String>| match v {
            Some(s) => format!("\"{s}\""),
            None => "null".to_owned(),
        };
        println!(
            "{{\"version\":\"{current}\",\"phase\":\"{}\",\"usable_ade_ready\":{},\"latest_tag\":\"{latest_tag}\",\"pending_fragments\":{fragments},\"backlog\":{{\"done\":{},\"in_progress\":{},\"todo\":{},\"backlog\":{}}},\"next\":{{\"alpha\":{},\"beta\":{},\"rc\":{},\"graduate\":{},\"patch\":{},\"minor\":{},\"major\":{}}}}}",
            phase.as_str(),
            alpha_gate.ready,
            counts.done,
            counts.in_progress,
            counts.todo,
            counts.backlog,
            jopt(next_ver(BumpKind::Alpha)),
            jopt(next_ver(BumpKind::Beta)),
            jopt(next_ver(BumpKind::Rc)),
            jopt(next_ver(BumpKind::Graduate)),
            jopt(next_ver(BumpKind::Patch)),
            jopt(next_ver(BumpKind::Minor)),
            jopt(next_ver(BumpKind::Major)),
        );
    } else {
        println!("Current version: {current}");
        println!("Release phase:   {}", phase.as_str());
        print_gate_summary("0.1.0-alpha.1", &alpha_gate);
        println!("Latest git tag:  {latest_tag}");
        println!("Pending fragments (CHANGELOG.d/): {fragments}");
        println!(
            "Backlog tasks:   {} done, {} in_progress, {} todo, {} backlog",
            counts.done, counts.in_progress, counts.todo, counts.backlog
        );
        println!("Next versions:");
        for (label, b) in [
            ("alpha", BumpKind::Alpha),
            ("beta", BumpKind::Beta),
            ("rc", BumpKind::Rc),
            ("graduate", BumpKind::Graduate),
            ("patch", BumpKind::Patch),
            ("minor", BumpKind::Minor),
            ("major", BumpKind::Major),
        ] {
            if let Some(v) = next_ver(b) {
                println!("  {label:<10} {v}");
            }
        }
    }
    Ok(())
}

fn cmd_prepare(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut bump: Option<BumpKind> = None;
    let mut explicit_version: Option<SemVer> = None;
    let mut dry_run = false;
    let mut date: Option<String> = None;
    let mut skip_verify = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bump" => bump = Some(BumpKind::parse(next_val(args, &mut i, "--bump")?)?),
            "--version" => {
                explicit_version = Some(parse_semver(next_val(args, &mut i, "--version")?)?)
            }
            "--dry-run" => dry_run = true,
            "--date" => date = Some(next_val(args, &mut i, "--date")?.to_owned()),
            "--skip-verify" => skip_verify = true,
            other => return Err(format!("Unknown release prepare argument '{other}'.")),
        }
        i += 1;
    }

    let current = parse_semver(&dispatch::read_version(repo_root)?)?;
    let target = match (bump, explicit_version) {
        (Some(_), Some(_)) => {
            return Err("Pass either --bump or --version, not both.".to_owned());
        }
        (Some(b), None) => bump_semver(&current, b)?,
        (None, Some(v)) => v,
        (None, None) => {
            return Err(
                "Usage: cargo xtask release prepare <--bump <tier> | --version <semver>> [--dry-run]"
                    .to_owned(),
            );
        }
    };
    if target == current {
        return Err(format!("Target version '{target}' equals current VERSION."));
    }
    let tag_name = format!("v{target}");
    if git_tag_exists(repo_root, &tag_name) {
        return Err(format!("Git tag '{tag_name}' already exists."));
    }
    let release_date = date.unwrap_or_else(utc_date_today);
    if !is_valid_iso_date(&release_date) {
        return Err(format!(
            "Invalid date '{release_date}'. Expected YYYY-MM-DD."
        ));
    }
    if !skip_verify && (dry_run || !requires_working_code_gate(&target)) {
        check_usable_ade_gate(repo_root, &target)?;
    }

    let target_str = target.to_string();
    let standalone_manifests = find_standalone_manifests(repo_root);

    if dry_run {
        println!("DRY RUN: release prepare {current} -> {target_str} ({release_date})");
        if requires_working_code_gate(&target) {
            match check_milestone_backlog_ready(repo_root, &target) {
                Ok(()) => println!("Working-code gate: [READY]"),
                Err(reason) => println!("Working-code gate: [BLOCKED] {reason}"),
            }
        }
        println!("Would update:");
        println!("  - VERSION");
        if repo_root.join("Cargo.toml").is_file() {
            println!("  - Cargo.toml ([workspace.package] and local srx-* path deps)");
        }
        for m in &standalone_manifests {
            let rel = m.strip_prefix(repo_root).unwrap_or(m);
            println!("  - {}", rel.display());
        }
        for rel in [
            "app/apple/Info.plist",
            "app/apple/NSEInfo.plist",
            "app/android/app/build.gradle.kts",
        ] {
            if repo_root.join(rel).is_file() {
                println!("  - {rel}");
            }
        }
        if repo_root.join("shulni/wave1/lint/runtime.c").is_file()
            && !repo_root.join("shulni/VERSION").is_file()
        {
            println!("  - shulni/wave1/lint/runtime.c (SRX_LINT_VERSION)");
        }
        if repo_root.join("CHANGELOG.md").is_file() {
            println!("  - CHANGELOG.md (heading: ## [{target_str}] - {release_date})");
        }
        println!("  - Cargo.lock files via `cargo metadata`");
        print_handoff_commands(&target_str);
        return Ok(());
    }

    if !skip_verify && requires_working_code_gate(&target) {
        check_working_code_readiness(repo_root, &target, false)?;
    }

    // 1. Update VERSION.
    write_atomic_nofollow(
        &repo_root.join("VERSION"),
        format!("{target_str}\n").as_bytes(),
    )
    .map_err(|e| format!("Cannot write VERSION: {e}"))?;

    // 2. Update root Cargo.toml ([workspace.package] + local path deps).
    let root_manifest = repo_root.join("Cargo.toml");
    let has_root_manifest = match fs::symlink_metadata(&root_manifest) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("Cannot stat Cargo.toml: {e}")),
        Ok(_) => true,
    };
    if has_root_manifest {
        let old = read_regular_utf8_nofollow_capped(&root_manifest, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read Cargo.toml: {e}"))?;
        let new = update_root_cargo_toml(&old, &target_str)?;
        write_atomic_nofollow(&root_manifest, new.as_bytes())
            .map_err(|e| format!("Cannot write Cargo.toml: {e}"))?;
    }

    // 3. Update standalone crate manifests (without version.workspace = true).
    for manifest in &standalone_manifests {
        let old = read_regular_utf8_nofollow_capped(manifest, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read {}: {e}", manifest.display()))?;
        let new = update_standalone_cargo_toml(&old, &target_str)?;
        write_atomic_nofollow(manifest, new.as_bytes())
            .map_err(|e| format!("Cannot write {}: {e}", manifest.display()))?;
    }

    sync_extra_version_files(repo_root, &target_str)?;

    // 4. Fold CHANGELOG.d/ fragments (if present) and cut release section in CHANGELOG.md.
    if repo_root.join("CHANGELOG.d").is_dir()
        && count_changelog_fragments(repo_root) > 0
        && repo_root.join("tools/srx-flow/Cargo.toml").is_file()
    {
        dispatch::run_tool(
            repo_root,
            "srx-flow",
            "tools/srx-flow",
            &["fold-changelog".to_owned()],
        )?;
    }
    let changelog_path = repo_root.join("CHANGELOG.md");
    let has_changelog = match fs::symlink_metadata(&changelog_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("Cannot stat CHANGELOG.md: {e}")),
        Ok(_) => true,
    };
    if has_changelog {
        let old = read_regular_utf8_nofollow_capped(&changelog_path, MAX_RELEASE_TEXT_BYTES)
            .map_err(|e| format!("Cannot read CHANGELOG.md: {e}"))?;
        let new = cut_changelog_release(&old, &target_str, &release_date)?;
        write_atomic_nofollow(&changelog_path, new.as_bytes())
            .map_err(|e| format!("Cannot write CHANGELOG.md: {e}"))?;
    }

    // 5. Refresh Cargo.lock files for root workspace and standalone crates.
    if root_manifest.is_file() {
        refresh_lockfile(repo_root, &root_manifest)?;
    }
    for manifest in &standalone_manifests {
        refresh_lockfile(repo_root, manifest)?;
    }

    // 6. Run verification gates unless skipped (used by isolated unit tests).
    if !skip_verify {
        let _ = dispatch::run_tool_capture(
            repo_root,
            "srx-docgen",
            "tools/srx-docgen",
            &["sync".to_owned()],
        )?;
        if repo_root.join("plan").is_dir() {
            let _ = backlog::sync_repo(repo_root)?;
        }
        dispatch::run_tool(
            repo_root,
            "srx-docgen",
            "tools/srx-docgen",
            &["check".to_owned()],
        )?;
        if repo_root.join("plan").is_dir() {
            backlog::check_repo(repo_root)?;
        }
        validate::run(repo_root)?;
        package::run(
            repo_root,
            &[
                "--target".to_owned(),
                "all".to_owned(),
                "--dry-run".to_owned(),
            ],
        )?;
    }

    println!("OK: prepared release {current} -> {target_str} ({release_date})");
    print_handoff_commands(&target_str);
    Ok(())
}

fn print_handoff_commands(version: &str) {
    println!();
    println!("Guarded release handoff (confirm with maintainer before running):");
    println!("  git commit -m \"chore(release): v{version}\"");
    println!("  git tag -s v{version} -m \"Release v{version}\"");
    println!("  git push origin HEAD:main && git push origin v{version}");
}

fn find_standalone_manifests(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for root_name in ["crates", "tools"] {
        let base_dir = repo_root.join(root_name);
        let Ok(entries) = fs::read_dir(&base_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let manifest = entry.path().join("Cargo.toml");
            let Ok(text) = read_regular_utf8_nofollow_capped(&manifest, MAX_RELEASE_TEXT_BYTES)
            else {
                continue;
            };
            if has_standalone_package_version(&text) {
                out.push(manifest);
            }
        }
    }
    out.sort();
    out
}

fn has_standalone_package_version(text: &str) -> bool {
    let mut in_package = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_package = trimmed == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        if trimmed.starts_with("version.workspace") {
            return false;
        }
        if let Some((k, _)) = trimmed.split_once('=')
            && k.trim() == "version"
        {
            return true;
        }
    }
    false
}

pub fn update_root_cargo_toml(text: &str, new_version: &str) -> Result<String, String> {
    let mut out = Vec::new();
    let mut section = "";
    let mut updated_ws_pkg = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed;
            out.push(line.to_owned());
            continue;
        }
        if section == "[workspace.package]"
            && let Some((k, _)) = trimmed.split_once('=')
            && k.trim() == "version"
        {
            out.push(format!("version = \"{new_version}\""));
            updated_ws_pkg = true;
            continue;
        }
        if section == "[workspace.dependencies]"
            && (trimmed.contains("path = \"crates/") || trimmed.contains("path = \"tools/"))
            && trimmed.contains("version = \"")
        {
            out.push(replace_inline_version(line, new_version));
            continue;
        }
        out.push(line.to_owned());
    }
    if !updated_ws_pkg {
        return Err("Root Cargo.toml missing [workspace.package] version.".to_owned());
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    Ok(joined)
}

pub fn update_standalone_cargo_toml(text: &str, new_version: &str) -> Result<String, String> {
    let mut out = Vec::new();
    let mut section = "";
    let mut updated = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed;
            out.push(line.to_owned());
            continue;
        }
        if section == "[package]"
            && !updated
            && let Some((k, _)) = trimmed.split_once('=')
            && k.trim() == "version"
        {
            out.push(format!("version = \"{new_version}\""));
            updated = true;
            continue;
        }
        if matches!(
            section,
            "[dependencies]" | "[dev-dependencies]" | "[build-dependencies]"
        ) && trimmed.contains("path = \"../srx-")
            && trimmed.contains("version = \"")
        {
            out.push(replace_inline_version(line, new_version));
            continue;
        }
        out.push(line.to_owned());
    }
    if !updated {
        return Err("Standalone Cargo.toml missing [package] version.".to_owned());
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    Ok(joined)
}

fn replace_inline_version(line: &str, new_version: &str) -> String {
    let marker = "version = \"";
    let Some(start) = line.find(marker) else {
        return line.to_owned();
    };
    let val_start = start + marker.len();
    let Some(end_rel) = line[val_start..].find('"') else {
        return line.to_owned();
    };
    let mut out = String::with_capacity(line.len() + new_version.len());
    out.push_str(&line[..val_start]);
    out.push_str(new_version);
    out.push_str(&line[val_start + end_rel..]);
    out
}

pub fn cut_changelog_release(text: &str, version: &str, date: &str) -> Result<String, String> {
    let marker = "## [Unreleased]";
    let Some(pos) = text.find(marker) else {
        return Err("CHANGELOG.md missing '## [Unreleased]' heading.".to_owned());
    };
    let after_heading = pos + marker.len();
    let body_start = text[after_heading..]
        .find('\n')
        .map(|rel| after_heading + rel + 1)
        .unwrap_or(text.len());
    let next_section_rel = next_version_heading(&text[body_start..]);
    let (unreleased_body, rest) = match next_section_rel {
        Some(rel) => (
            &text[body_start..body_start + rel],
            &text[body_start + rel..],
        ),
        None => (&text[body_start..], ""),
    };
    let trimmed_body = unreleased_body.trim();
    let release_body = if trimmed_body.is_empty() {
        format!("### Changed\n\n* Release v{version}.")
    } else {
        trimmed_body.to_owned()
    };

    let mut out = String::with_capacity(text.len() + 64);
    out.push_str(&text[..body_start]);
    out.push('\n');
    out.push_str(&format!("## [{version}] - {date}\n\n"));
    out.push_str(&release_body);
    out.push('\n');
    if !rest.is_empty() {
        out.push('\n');
        out.push_str(rest);
    }
    Ok(out)
}

fn refresh_lockfile(repo_root: &Path, manifest: &Path) -> Result<(), String> {
    let mut offline_cmd = Command::new("cargo");
    offline_cmd
        .args(["metadata", "--offline", "--manifest-path"])
        .arg(manifest)
        .args(["--format-version", "1"])
        .current_dir(repo_root);
    let offline_output = run_command_bounded(
        &mut offline_cmd,
        CARGO_METADATA_TIMEOUT,
        MAX_METADATA_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map_err(|e| {
        format!(
            "Failed to run cargo metadata for {}: {e}",
            manifest.display()
        )
    })?;
    if offline_output.status.success() {
        return Ok(());
    }
    let mut cmd = Command::new("cargo");
    cmd.args(["metadata", "--manifest-path"])
        .arg(manifest)
        .args(["--format-version", "1"])
        .current_dir(repo_root);
    let output = run_command_bounded(
        &mut cmd,
        CARGO_METADATA_TIMEOUT,
        MAX_METADATA_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .map_err(|e| {
        format!(
            "Failed to run cargo metadata for {}: {e}",
            manifest.display()
        )
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "cargo metadata failed for {}: {}",
            manifest.display(),
            stderr.trim()
        ));
    }
    Ok(())
}

fn latest_git_tag(repo_root: &Path) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "describe",
            "--tags",
            "--abbrev=0",
        ])
        .current_dir(repo_root);
    let out = run_command_bounded(
        &mut cmd,
        GIT_PROBE_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    )
    .ok()?;
    if !out.status.success() || out.stdout_truncated {
        return None;
    }
    let tag = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if tag.is_empty() { None } else { Some(tag) }
}

fn git_tag_exists(repo_root: &Path, tag: &str) -> bool {
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("refs/tags/{tag}"),
        ])
        .current_dir(repo_root);
    let out = run_command_bounded(
        &mut cmd,
        GIT_PROBE_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_SUBPROCESS_STDERR_BYTES,
    );
    matches!(out, Ok(o) if o.status.success())
}

fn count_changelog_fragments(repo_root: &Path) -> usize {
    let dir = repo_root.join("CHANGELOG.d");
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.ends_with(".md") && name != "README.md")
        .count()
}

fn is_valid_iso_date(date: &str) -> bool {
    let b = date.as_bytes();
    let shape_ok = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && [0, 1, 2, 3, 5, 6, 8, 9]
            .iter()
            .all(|&idx| b[idx].is_ascii_digit());
    if !shape_ok {
        return false;
    }
    // The shape check makes every byte ASCII, so these slices are on char boundaries.
    let (Ok(year), Ok(month), Ok(day)) = (
        date[0..4].parse::<u32>(),
        date[5..7].parse::<u32>(),
        date[8..10].parse::<u32>(),
    ) else {
        return false;
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days_in_month).contains(&day)
}

/// Howard Hinnant's civil-from-days algorithm (UTC YYYY-MM-DD, zero external deps).
fn utc_date_today() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let z = secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod attack_proof_tests {
    use super::*;

    #[test]
    fn iso_date_rejects_impossible_months_and_days() {
        assert!(is_valid_iso_date("2026-12-29"));
        assert!(is_valid_iso_date("2028-02-29"));
        assert!(is_valid_iso_date("2000-02-29"));
        assert!(!is_valid_iso_date("2026-02-29"));
        assert!(!is_valid_iso_date("1900-02-29"));
        assert!(!is_valid_iso_date("2026-02-30"));
        assert!(!is_valid_iso_date("2026-04-31"));
        assert!(!is_valid_iso_date("2026-13-45"));
        assert!(!is_valid_iso_date("2026-00-10"));
        assert!(!is_valid_iso_date("2026-01-00"));
        assert!(!is_valid_iso_date("2026/01/01"));
    }

    fn sample_receipt(version: &str, triple: &str, passed: bool, leaked: u64, dur: &str) -> String {
        let hex = "ab".repeat(32);
        format!(
            "{{\"schema\":\"sharbh.attack-proof/v1\",\"version\":\"{version}\",\"bucket\":\"Deterministic\",\"merged_from_triples\":[\"{triple}\"],\"entries\":[{{\"target_triple\":\"{triple}\",\"os\":\"test\",\"arch\":\"test\",\"sandbox_backend\":\"test\",\"landlock_abi\":null,\"egress_enforcement\":\"BestEffort\",\"direct_loopback_blocked\":true,\"duration_ms\":{dur},\"within_latency_target\":true,\"a1a_proxy_isolation\":\"pass\",\"a1b_airgap_denial\":\"pass\",\"a2_policy_downgrade\":\"pass\",\"a3_oracle_integrity\":\"pass\",\"a4_audit_dsse\":\"pass\",\"canary_leaked_bytes\":{leaked},\"cedar_rule_ids\":[\"inv-5a-airgap-forbid-egress\"],\"dsse_bundle_sha256\":\"{hex}\",\"passed\":{passed}}}],\"passed\":{passed}}}"
        )
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("sx-ap-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    #[test]
    fn merge_attack_proofs_sorts_and_validates_strictly() {
        let dir = temp_test_dir("ok");
        fs::write(
            dir.join("attack-proof-v0.0.1-aarch64-apple-darwin.json"),
            sample_receipt("0.0.1", "aarch64-apple-darwin", true, 0, "380"),
        )
        .unwrap_or_else(|e| panic!("write mac: {e}"));
        fs::write(
            dir.join("attack-proof-v0.0.1-x86_64-unknown-linux-gnu.json"),
            sample_receipt("0.0.1", "x86_64-unknown-linux-gnu", true, 0, "420"),
        )
        .unwrap_or_else(|e| panic!("write linux: {e}"));

        // dry-run does not create merged file.
        let dry = merge_attack_proofs_in_dir(&dir, "0.0.1", true)
            .unwrap_or_else(|e| panic!("dry-run failed: {e}"));
        assert!(dry.is_some());
        assert!(!dir.join("attack-proof-v0.0.1.json").exists());

        let merged_path = merge_attack_proofs_in_dir(&dir, "0.0.1", false)
            .unwrap_or_else(|e| panic!("merge failed: {e}"))
            .unwrap_or_else(|| panic!("expected Some path"));
        let text = fs::read_to_string(&merged_path).unwrap_or_else(|e| panic!("read: {e}"));
        assert!(!json_has_float_literal(&text));
        assert!(text.contains(
            "\"merged_from_triples\":[\"aarch64-apple-darwin\",\"x86_64-unknown-linux-gnu\"]"
        ));
        assert!(text.contains("\"passed\":true"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_attack_proofs_rejects_invalid_inputs() {
        // Missing Linux x64
        let d1 = temp_test_dir("nolx");
        fs::write(
            d1.join("attack-proof-v0.0.1-aarch64-apple-darwin.json"),
            sample_receipt("0.0.1", "aarch64-apple-darwin", true, 0, "100"),
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        assert!(merge_attack_proofs_in_dir(&d1, "0.0.1", false).is_err());
        let _ = fs::remove_dir_all(&d1);

        // Duplicate target_triple
        let d2 = temp_test_dir("dup");
        fs::write(
            d2.join("attack-proof-v0.0.1-a.json"),
            sample_receipt("0.0.1", "x86_64-unknown-linux-gnu", true, 0, "100"),
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        fs::write(
            d2.join("attack-proof-v0.0.1-b.json"),
            sample_receipt("0.0.1", "x86_64-unknown-linux-gnu", true, 0, "101"),
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        assert!(merge_attack_proofs_in_dir(&d2, "0.0.1", false).is_err());
        let _ = fs::remove_dir_all(&d2);

        // Float literal
        let d3 = temp_test_dir("flt");
        fs::write(
            d3.join("attack-proof-v0.0.1-x86_64-unknown-linux-gnu.json"),
            sample_receipt("0.0.1", "x86_64-unknown-linux-gnu", true, 0, "420.5"),
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        assert!(merge_attack_proofs_in_dir(&d3, "0.0.1", false).is_err());
        let _ = fs::remove_dir_all(&d3);

        // Leaked canary bytes
        let d4 = temp_test_dir("leak");
        fs::write(
            d4.join("attack-proof-v0.0.1-x86_64-unknown-linux-gnu.json"),
            sample_receipt("0.0.1", "x86_64-unknown-linux-gnu", true, 1, "100"),
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        assert!(merge_attack_proofs_in_dir(&d4, "0.0.1", false).is_err());
        let _ = fs::remove_dir_all(&d4);

        // passed=false
        let d5 = temp_test_dir("fail");
        fs::write(
            d5.join("attack-proof-v0.0.1-x86_64-unknown-linux-gnu.json"),
            sample_receipt("0.0.1", "x86_64-unknown-linux-gnu", false, 0, "100"),
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        assert!(merge_attack_proofs_in_dir(&d5, "0.0.1", false).is_err());
        let _ = fs::remove_dir_all(&d5);

        // Version mismatch
        let d6 = temp_test_dir("ver");
        fs::write(
            d6.join("attack-proof-v0.0.1-x86_64-unknown-linux-gnu.json"),
            sample_receipt("0.0.2", "x86_64-unknown-linux-gnu", true, 0, "100"),
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        assert!(merge_attack_proofs_in_dir(&d6, "0.0.1", false).is_err());
        let _ = fs::remove_dir_all(&d6);

        // Oversized > 256 KiB
        let d7 = temp_test_dir("big");
        fs::write(
            d7.join("attack-proof-v0.0.1-x86_64-unknown-linux-gnu.json"),
            vec![b' '; (MAX_ATTACK_PROOF_BYTES as usize) + 1],
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        assert!(merge_attack_proofs_in_dir(&d7, "0.0.1", false).is_err());
        let _ = fs::remove_dir_all(&d7);
    }

    #[test]
    fn readiness_bench_proof_opts_builds_and_emits_json() {
        let opts = readiness_bench_proof_opts();
        assert!(opts.as_json);
        assert!(!opts.skip_build);
        assert!(opts.bin_dir.is_none());
        assert!(opts.out_path.is_none());
        assert!(opts.keep_evidence.is_none());
    }

    #[test]
    fn run_bench_proof_fails_closed_when_prebuilt_dir_missing_srx() {
        let dir = temp_test_dir("proof-missing-srx");
        let opts = crate::bench::BenchProofOpts {
            as_json: true,
            skip_build: true,
            bin_dir: Some(dir.clone()),
            out_path: None,
            keep_evidence: None,
        };
        let err = match crate::bench::run_bench_proof(&dir, &opts) {
            Ok(()) => panic!("expected missing srx binary error"),
            Err(msg) => msg,
        };
        assert!(
            err.contains("Missing runtime binary"),
            "unexpected error: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"v0.1.0\n"), 7);
        assert_eq!(exact, b"v0.1.0\n");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"v0.1.0-extra"), 6);
        assert_eq!(capped, b"v0.1.0");
        assert!(trunc_over);
    }

    #[test]
    fn version_check_guards_font_manifest_top_level_version()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_test_dir("font-manifest-ver");
        let manifest_path = dir.join("brand/fonts/sharbh/MANIFEST.toml");
        if let Some(parent) = manifest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dir.join("VERSION"), "0.0.1\n")?;
        fs::write(
            &manifest_path,
            "schema_version = 1\nversion = \"0.0.1\"\n\n[[fonts]]\nversion = \"9.9.9\"\n",
        )?;
        let ok_errs = super::check_version_consistency(&dir)?;
        assert!(ok_errs.is_empty(), "unexpected errors: {ok_errs:?}");

        fs::write(
            &manifest_path,
            "schema_version = 1\nversion = \"0.1.0-alpha.1\"\n\n[[fonts]]\nfile = \"a.ttf\"\n",
        )?;
        let drift_errs = super::check_version_consistency(&dir)?;
        assert!(
            drift_errs
                .iter()
                .any(|e| e.contains("brand/fonts/sharbh/MANIFEST.toml")
                    && e.contains("0.1.0-alpha.1")),
            "expected font manifest drift error, got: {drift_errs:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn version_check_rejects_symlinked_font_manifest() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let dir = temp_test_dir("font-manifest-symlink");
        let manifest_path = dir.join("brand/fonts/sharbh/MANIFEST.toml");
        if let Some(parent) = manifest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dir.join("VERSION"), "0.0.1\n")?;
        let real = dir.join("real-manifest.toml");
        fs::write(&real, "schema_version = 1\nversion = \"0.0.1\"\n")?;
        symlink(&real, &manifest_path)?;

        let err = super::check_version_consistency(&dir)
            .err()
            .unwrap_or_else(|| panic!("expected symlink rejection error"));
        assert!(err.contains("symlink"), "unexpected: {err}");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn release_nofollow_helpers_enforce_size_cap() {
        let dir = temp_test_dir("release-cap");
        let file = dir.join("VERSION");
        write_atomic_nofollow(&file, b"0.0.1\n")
            .unwrap_or_else(|e| panic!("write_atomic_nofollow failed: {e}"));
        let ok = read_regular_utf8_nofollow_capped(&file, 6)
            .unwrap_or_else(|e| panic!("read failed: {e}"));
        assert_eq!(ok, "0.0.1\n");
        let err = read_regular_utf8_nofollow_capped(&file, 3)
            .err()
            .unwrap_or_else(|| panic!("expected cap error"));
        assert!(err.contains("exceeds 3 B cap"), "unexpected: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn release_nofollow_helpers_reject_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = temp_test_dir("release-sym");
        let real = dir.join("real.txt");
        let link = dir.join("link.txt");
        fs::write(&real, "original").unwrap_or_else(|e| panic!("write real: {e}"));
        symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        let read_err = read_regular_utf8_nofollow_capped(&link, MAX_RELEASE_TEXT_BYTES)
            .err()
            .unwrap_or_else(|| panic!("expected symlink read rejection"));
        assert!(read_err.contains("symlink"), "unexpected: {read_err}");

        let write_err = write_atomic_nofollow(&link, b"tampered")
            .err()
            .unwrap_or_else(|| panic!("expected symlink write rejection"));
        assert!(write_err.contains("symlink"), "unexpected: {write_err}");
        let after = fs::read_to_string(&real).unwrap_or_else(|e| panic!("read real: {e}"));
        assert_eq!(after, "original");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardening_verify_release_dir_rejects_symlink_and_oversized_sums()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_test_dir("verify-sums-hardening");
        let sums_path = dir.join("SHA256SUMS");

        #[cfg(unix)]
        {
            let real_sums = dir.join("real-sums");
            fs::write(&real_sums, "0".repeat(64) + "  artifact\n")?;
            std::os::unix::fs::symlink(&real_sums, &sums_path)?;
            let err = super::verify_release_dir(&dir, false, None);
            assert!(err.is_err(), "expected symlink SHA256SUMS to be rejected");
            fs::remove_file(&sums_path)?;
        }

        let file = fs::File::create(&sums_path)?;
        file.set_len(MAX_RELEASE_TEXT_BYTES + 1)?;
        let err = super::verify_release_dir(&dir, false, None);
        assert!(err.is_err(), "expected oversized SHA256SUMS to be rejected");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn graduated_independent_semver_allowlist_and_usable_ade_gate()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_test_dir("graduated-semver");
        fs::create_dir_all(dir.join(".srx"))?;
        fs::write(dir.join("VERSION"), "0.0.1\n")?;
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/srx-editor\"]\n\n[workspace.package]\nversion = \"0.0.1\"\n\n[workspace.dependencies]\nsrx-editor = \"0.2.0\"\n",
        )?;
        fs::write(
            dir.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"srx-editor\"\nversion = \"0.2.0\"\n",
        )?;

        // Without .srx/graduated.toml, mismatched Cargo.lock version must fail.
        let strict_errs = super::check_version_consistency(&dir)?;
        assert!(
            strict_errs.iter().any(|e| e.contains("srx-editor")),
            "expected strict version mismatch, got: {strict_errs:?}"
        );

        // With .srx/graduated.toml, valid independent SemVer passes.
        fs::write(
            dir.join(".srx/graduated.toml"),
            "[[graduated]]\ncrate_name = \"srx-editor\"\nworkspace_path = \"crates/srx-editor\"\nring = \"L0\"\n",
        )?;
        let grad_errs = super::check_version_consistency(&dir)?;
        assert!(
            grad_errs.is_empty(),
            "expected graduated independent SemVer pass, got: {grad_errs:?}"
        );

        // Even after crates/srx-editor moves out of crates/, SemVer workspace dep satisfies GA gate.
        let target = super::parse_semver("0.1.0-alpha.1")?;
        let missing = super::missing_usable_ade_crates(&dir, &target);
        assert!(
            !missing.iter().any(|m| m.contains("srx-editor")),
            "expected graduated srx-editor to satisfy gate, got: {missing:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
