use crate::audit::collect_dossier_paths;
use crate::json::JsonValue;
use crate::model::{
    CACHE_REL_PATH, DossierCache, RESEARCH_END, RESEARCH_START, ResearchFacts,
    extract_header_upstream_repo, extract_meta_field, extract_verdict, is_tier1_slug,
    parse_gitmodules, today_iso_date,
};
use crate::queue::TierFilter;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Maximum response body size accepted from GitHub API / raw README fetches (`8 MiB`).
pub const MAX_API_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const MAX_API_RESPONSE_LEN: usize = 8 * 1024 * 1024;
pub(crate) const MAX_DOSSIER_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_STDERR_BYTES: usize = 64 * 1024;
const MAX_AUTH_STDOUT_BYTES: usize = 16 * 1024;
const MAX_GIT_META_STDOUT_BYTES: usize = 4 * 1024;
const AUTH_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const GIT_LOCAL_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const HTTP_CMD_TIMEOUT: Duration = Duration::from_secs(20);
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
    OutputLimitExceeded,
    Io(String),
}

impl BoundedCommandError {
    pub(crate) fn describe(&self, label: &str) -> String {
        match self {
            Self::Spawn(e) => format!("failed to invoke {label}: {e}"),
            Self::StdinWrite(e) => format!("failed to write {label} config: {e}"),
            Self::TimedOut => format!("{label} timed out"),
            Self::OutputLimitExceeded => {
                format!("{label} response exceeds {MAX_API_RESPONSE_BYTES} byte cap")
            }
            Self::Io(msg) => format!("{label} failed: {msg}"),
        }
    }
}

fn drain_bounded_reader<R: Read>(
    mut reader: R,
    max_bytes: usize,
    overflow: Option<&AtomicBool>,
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
                if n > take
                    && let Some(flag) = overflow
                {
                    flag.store(true, Ordering::Relaxed);
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

pub(crate) fn run_command_bounded(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    fail_on_stdout_overflow: bool,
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

    let stdout_overflow = Arc::new(AtomicBool::new(false));
    let stdout_flag = Arc::clone(&stdout_overflow);
    let stdout_handle = std::thread::spawn(move || {
        let flag = if fail_on_stdout_overflow {
            Some(stdout_flag.as_ref())
        } else {
            None
        };
        drain_bounded_reader(stdout_pipe, max_stdout_bytes, flag)
    });
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_reader(stderr_pipe, max_stderr_bytes, None));

    if let Some(bytes) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(bytes)
    {
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        let _ = stdout_handle.join();
        let _ = stderr_handle.join();
        return Err(BoundedCommandError::StdinWrite(e));
    }

    let deadline = Instant::now() + timeout;
    let status = loop {
        if fail_on_stdout_overflow && stdout_overflow.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(BoundedCommandError::OutputLimitExceeded);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(BoundedCommandError::TimedOut);
                }
                let wait_for = POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(BoundedCommandError::Io(e.to_string()));
            }
        }
    };

    let stdout_res = stdout_handle
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")));
    let stderr_buf = stderr_handle
        .join()
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    if fail_on_stdout_overflow && stdout_overflow.load(Ordering::Relaxed) {
        return Err(BoundedCommandError::OutputLimitExceeded);
    }

    let stdout_buf = stdout_res.map_err(|e| BoundedCommandError::Io(e.to_string()))?;
    Ok(BoundedCommandOutput {
        status,
        stdout: stdout_buf,
        stderr: stderr_buf,
    })
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

pub(crate) fn is_bidi_or_invisible(c: char) -> bool {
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

pub(crate) fn is_bidi_override(c: char) -> bool {
    is_bidi_or_invisible(c)
}

pub fn validate_http_header_value(val: &str, label: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 512
        || val.trim() != val
        || val.contains(['\r', '\n', '\0', '"', '\\'])
        || val
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(format!("invalid HTTP header value for {label}"));
    }
    Ok(())
}

pub fn validate_github_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint.is_empty()
        || endpoint.len() > 256
        || endpoint.starts_with(['-', '/'])
        || endpoint.contains("..")
        || endpoint.contains(['\\', '#'])
        || endpoint
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || is_bidi_override(c))
    {
        return Err(format!("invalid GitHub endpoint '{endpoint}'"));
    }
    Ok(())
}

pub fn validate_github_repo_slug(repo: &str) -> Result<(), String> {
    let Some((owner, name)) = repo.split_once('/') else {
        return Err(format!("invalid GitHub repo slug '{repo}'"));
    };
    if owner.is_empty()
        || name.is_empty()
        || name.contains('/')
        || owner.starts_with('-')
        || name.starts_with('-')
        || repo.contains("..")
        || repo.contains(['\\', '?', '#'])
        || repo
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || is_bidi_override(c))
    {
        return Err(format!("invalid GitHub repo slug '{repo}'"));
    }
    Ok(())
}

pub(crate) fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "opened path {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "path {} changed between stat and open",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "file {} exceeds {max_bytes} byte cap",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

pub(crate) fn write_regular_atomic(
    path: &Path,
    content: &str,
    mode_0600: bool,
) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(pm) = fs::symlink_metadata(parent)
        && (pm.file_type().is_symlink() || !pm.file_type().is_dir())
    {
        return Err(format!(
            "refusing symlink or non-directory parent {}",
            parent.display()
        ));
    }
    if let Ok(m) = fs::symlink_metadata(path)
        && (m.file_type().is_symlink() || !m.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file {}",
            path.display()
        ));
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dossier");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        if mode_0600 {
            opts.mode(0o600);
        }
    }
    #[cfg(not(unix))]
    let _ = mode_0600;
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("failed to create temp file {}: {e}", tmp.display()))?;
    let tmp_meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed to stat temp file {}: {e}", tmp.display()));
        }
    };
    if !tmp_meta.file_type().is_file() {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("refusing non-regular temp file {}", tmp.display()));
    }
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write temp file {}: {e}", tmp.display()));
    }
    drop(file);
    if let Ok(m) = fs::symlink_metadata(path)
        && (m.file_type().is_symlink() || !m.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "refusing to overwrite symlink or non-regular file {}",
            path.display()
        ));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to replace {}: {e}", path.display())
    })
}

pub(crate) fn hardened_git_cmd(dir: &Path) -> Command {
    #[cfg(windows)]
    const NULL_DEV: &str = "NUL";
    #[cfg(not(windows))]
    const NULL_DEV: &str = "/dev/null";

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            &format!("core.hooksPath={NULL_DEV}"),
            "-c",
            "protocol.ext.allow=never",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEV)
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

#[derive(Debug, Clone)]
pub struct RefreshOptions {
    pub tier: TierFilter,
    pub slug: Option<String>,
    pub limit: usize,
    pub offline: bool,
    pub write: bool,
    pub dry_run: bool,
}

impl Default for RefreshOptions {
    fn default() -> Self {
        Self {
            tier: TierFilter::All,
            slug: None,
            limit: 0,
            offline: false,
            write: false,
            dry_run: false,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct RefreshReport {
    pub checked: usize,
    pub refreshed_live: usize,
    pub refreshed_local: usize,
    pub refreshed_cache: usize,
    pub cache_hits_304: usize,
    pub files_updated: usize,
    pub warnings: Vec<String>,
}

enum Transport {
    GhCli,
    Curl { token: Option<String> },
}

enum ApiResult {
    NotModified,
    Ok { body: String, etag: Option<String> },
    NotFound,
    Error(String),
}

pub fn refresh_repo(root: &Path, opts: &RefreshOptions) -> Result<RefreshReport, String> {
    let today = today_iso_date();
    let cache_path = root.join(CACHE_REL_PATH);
    let mut cache = DossierCache::load(&cache_path);
    let submodules = parse_gitmodules(&root.join(".gitmodules"));
    let paths = collect_dossier_paths(&root.join("dossiers"))?;

    let transport = if opts.offline {
        None
    } else {
        Some(detect_transport())
    };

    let mut report = RefreshReport::default();

    for path in paths {
        if opts.limit > 0 && report.checked >= opts.limit {
            break;
        }
        let Some(slug) = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(str::to_owned)
        else {
            continue;
        };
        if let Some(want) = opts.slug.as_deref()
            && slug != want
        {
            continue;
        }
        let text = read_regular_utf8_capped(&path, MAX_DOSSIER_FILE_BYTES)?;
        let lines: Vec<&str> = text.lines().collect();
        let verdict = extract_verdict(&text).unwrap_or("Unknown");
        let is_cluster = extract_meta_field(&lines, &["Cluster Scope"]).is_some()
            || lines
                .first()
                .is_some_and(|l| l.to_ascii_lowercase().contains("cluster"));
        let matches_tier = match opts.tier {
            TierFilter::All => true,
            TierFilter::Tier1 => is_tier1_slug(&slug),
            TierFilter::Supersede => verdict == "Supersede",
            TierFilter::Foundation => verdict == "Foundation",
            TierFilter::Interop => verdict == "Interop",
            TierFilter::Disqualified => verdict == "Disqualified",
            TierFilter::Clusters => is_cluster,
        };
        if !matches_tier {
            continue;
        }

        let declared_license =
            extract_meta_field(&lines, &["Access & License", "Access and License"])
                .unwrap_or_else(|| "Unknown".to_owned());

        let is_submodule = submodules.contains_key(&slug);
        let upstream_repo = submodules
            .get(&slug)
            .cloned()
            .or_else(|| extract_header_upstream_repo(&lines));

        let mut facts: Option<ResearchFacts> = None;

        if is_submodule {
            let sub_dir = root.join(&slug);
            if sub_dir.join(".git").exists()
                && let Some(local_facts) =
                    inspect_local_submodule(&slug, &sub_dir, upstream_repo.as_deref(), &today)
            {
                report.checked += 1;
                report.refreshed_local += 1;
                cache.repos.insert(
                    upstream_repo
                        .clone()
                        .unwrap_or_else(|| format!("local:{slug}")),
                    local_facts.clone(),
                );
                facts = Some(local_facts);
            }
        }

        if facts.is_none()
            && let Some(repo) = upstream_repo.clone()
        {
            report.checked += 1;
            if opts.offline {
                if let Some(cached) = cache.repos.get(&repo) {
                    report.refreshed_cache += 1;
                    facts = Some(cached.clone());
                }
            } else if let Some(tr) = transport.as_ref() {
                let prev = cache.repos.get(&repo).cloned();
                match fetch_github_facts(tr, &slug, &repo, prev.as_ref(), &today) {
                    Ok((new_facts, was_304)) => {
                        if was_304 {
                            report.cache_hits_304 += 1;
                        } else {
                            report.refreshed_live += 1;
                        }
                        if new_facts.archived {
                            report
                                .warnings
                                .push(format!("{slug}: upstream repo `{repo}` is ARCHIVED"));
                        }
                        if let Some(spdx) = &new_facts.spdx_license
                            && spdx != "NOASSERTION"
                            && !declared_license
                                .to_ascii_lowercase()
                                .contains(&spdx.to_ascii_lowercase())
                            && !declared_license.to_ascii_lowercase().contains("split")
                            && !declared_license.to_ascii_lowercase().contains("dual")
                            && !declared_license.to_ascii_lowercase().contains("mixed")
                        {
                            report.warnings.push(format!(
                                "{slug}: license drift? dossier says `{declared_license}`, GitHub SPDX is `{spdx}`"
                            ));
                        }
                        if let Some(returned_repo) = &new_facts.upstream_repo
                            && !returned_repo.eq_ignore_ascii_case(&repo)
                        {
                            report.warnings.push(format!(
                                "{slug}: repo renamed from `{repo}` to `{returned_repo}`"
                            ));
                        }
                        cache.repos.insert(repo, new_facts.clone());
                        facts = Some(new_facts);
                    }
                    Err(err) => {
                        report.warnings.push(format!("{slug} ({repo}): {err}"));
                        if let Some(cached) = prev {
                            report.refreshed_cache += 1;
                            facts = Some(cached);
                        }
                    }
                }
            }
        }

        if let Some(f) = facts
            && opts.write
        {
            let block = f.render_block();
            if let Some(updated) = upsert_research_block(&text, &block)
                && updated != text
            {
                if !opts.dry_run {
                    write_regular_atomic(&path, &updated, false)?;
                }
                report.files_updated += 1;
            }
        }
    }

    if !opts.dry_run && !opts.offline {
        cache.save(&cache_path)?;
    }

    Ok(report)
}

/// Insert or idempotently replace `<!-- srx:research:start -->`...`<!-- srx:research:end -->`.
pub fn upsert_research_block(text: &str, block: &str) -> Option<String> {
    let lines: Vec<&str> = text.split('\n').collect();
    let start_idx = lines.iter().position(|l| l.trim() == RESEARCH_START);
    let end_idx = lines.iter().position(|l| l.trim() == RESEARCH_END);

    if let (Some(si), Some(ei)) = (start_idx, end_idx)
        && ei > si
    {
        let mut out: Vec<String> = Vec::with_capacity(lines.len());
        for l in &lines[..si] {
            out.push((*l).to_owned());
        }
        for bl in block.split('\n') {
            out.push(bl.to_owned());
        }
        for l in &lines[ei + 1..] {
            out.push((*l).to_owned());
        }
        return Some(out.join("\n"));
    }

    // No existing block: insert right after the top metadata bullet block, before first `---`.
    let mut insert_at: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate().take(24) {
        let t = line.trim();
        if t == "---" {
            insert_at = Some(idx);
            break;
        }
    }
    let at = insert_at?;
    // Trim trailing blank lines immediately before `---` for clean spacing.
    let mut prefix_end = at;
    while prefix_end > 0 && lines[prefix_end - 1].trim().is_empty() {
        prefix_end -= 1;
    }

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 5);
    for l in &lines[..prefix_end] {
        out.push((*l).to_owned());
    }
    for bl in block.split('\n') {
        out.push(bl.to_owned());
    }
    out.push(String::new());
    for l in &lines[at..] {
        out.push((*l).to_owned());
    }
    Some(out.join("\n"))
}

fn inspect_local_submodule(
    slug: &str,
    sub_dir: &Path,
    upstream_repo: Option<&str>,
    today: &str,
) -> Option<ResearchFacts> {
    let mut sha_cmd = hardened_git_cmd(sub_dir);
    sha_cmd.args(["rev-parse", "HEAD"]);
    let sha_out = run_command_bounded(
        &mut sha_cmd,
        None,
        GIT_LOCAL_TIMEOUT,
        MAX_GIT_META_STDOUT_BYTES,
        MAX_STDERR_BYTES,
        false,
    )
    .ok()?;
    if !sha_out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&sha_out.stdout).trim().to_owned();
    let mut tag_cmd = hardened_git_cmd(sub_dir);
    tag_cmd.args(["describe", "--tags", "--abbrev=0"]);
    let tag = run_command_bounded(
        &mut tag_cmd,
        None,
        GIT_LOCAL_TIMEOUT,
        MAX_GIT_META_STDOUT_BYTES,
        MAX_STDERR_BYTES,
        false,
    )
    .ok()
    .filter(|o| o.status.success())
    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    .filter(|s| !s.is_empty());

    let url = upstream_repo
        .map(|r| format!("https://github.com/{r}"))
        .unwrap_or_else(|| format!("local:{slug}"));

    Some(ResearchFacts {
        slug: slug.to_owned(),
        upstream_url: url,
        upstream_repo: upstream_repo.map(str::to_owned),
        spdx_license: None,
        latest_release: tag,
        default_branch: None,
        latest_commit: Some(sha),
        stars: None,
        open_issues: None,
        archived: false,
        pushed_at: None,
        description: None,
        homepage: None,
        last_verified: today.to_owned(),
        method: "local-submodule".to_owned(),
        etag: None,
        release_etag: None,
    })
}

fn detect_transport() -> Transport {
    let mut gh_cmd = Command::new("gh");
    gh_cmd.args(["auth", "status"]);
    if let Ok(out) = run_command_bounded(
        &mut gh_cmd,
        None,
        AUTH_PROBE_TIMEOUT,
        MAX_AUTH_STDOUT_BYTES,
        MAX_STDERR_BYTES,
        false,
    ) && out.status.success()
    {
        return Transport::GhCli;
    }
    let token = env::var("GITHUB_TOKEN")
        .or_else(|_| env::var("GH_TOKEN"))
        .ok()
        .filter(|s| !s.is_empty());
    Transport::Curl { token }
}

fn fetch_github_facts(
    transport: &Transport,
    slug: &str,
    repo: &str,
    prev: Option<&ResearchFacts>,
    today: &str,
) -> Result<(ResearchFacts, bool), String> {
    validate_github_repo_slug(repo)?;
    let repo_endpoint = format!("repos/{repo}");
    let prev_etag = prev.and_then(|p| p.etag.as_deref());
    let repo_resp = api_get(transport, &repo_endpoint, prev_etag);

    let (mut facts, was_304) = match repo_resp {
        ApiResult::NotModified => {
            let mut f = prev
                .cloned()
                .ok_or_else(|| "received 304 without cached entry".to_owned())?;
            f.last_verified = today.to_owned();
            f.slug = slug.to_owned();
            return Ok((f, true));
        }
        ApiResult::NotFound => return Err("HTTP 404 (not found or private)".to_owned()),
        ApiResult::Error(e) => return Err(e),
        ApiResult::Ok { body, etag } => {
            let val = JsonValue::parse(&body)?;
            let full_name = val
                .get_opt_str("full_name")
                .unwrap_or_else(|| repo.to_owned());
            let spdx = val
                .get("license")
                .and_then(|l| l.get_opt_str("spdx_id"))
                .filter(|s| !s.is_empty());
            let html_url = val
                .get_opt_str("html_url")
                .unwrap_or_else(|| format!("https://github.com/{full_name}"));
            let f = ResearchFacts {
                slug: slug.to_owned(),
                upstream_url: html_url,
                upstream_repo: Some(full_name),
                spdx_license: spdx,
                latest_release: prev.and_then(|p| p.latest_release.clone()),
                default_branch: val.get_opt_str("default_branch"),
                latest_commit: prev.and_then(|p| p.latest_commit.clone()),
                stars: val.get_u64("stargazers_count"),
                open_issues: val.get_u64("open_issues_count"),
                archived: val.get_bool("archived").unwrap_or(false),
                pushed_at: val.get_opt_str("pushed_at"),
                description: val.get_opt_str("description"),
                homepage: val.get_opt_str("homepage"),
                last_verified: today.to_owned(),
                method: "github-api".to_owned(),
                etag,
                release_etag: prev.and_then(|p| p.release_etag.clone()),
            };
            (f, false)
        }
    };

    // Fetch latest release tag (best-effort; ignore 404 when repo uses tags only).
    let rel_endpoint = format!("repos/{repo}/releases/latest");
    match api_get(transport, &rel_endpoint, facts.release_etag.as_deref()) {
        ApiResult::Ok { body, etag } => {
            if let Ok(val) = JsonValue::parse(&body) {
                facts.latest_release = val.get_opt_str("tag_name");
                facts.release_etag = etag;
            }
        }
        ApiResult::NotModified => {}
        ApiResult::NotFound => {
            let tag_endpoint = format!("repos/{repo}/tags?per_page=1");
            if let ApiResult::Ok { body, .. } = api_get(transport, &tag_endpoint, None)
                && let Ok(val) = JsonValue::parse(&body)
                && let JsonValue::Array(arr) = val
                && let Some(first) = arr.first()
            {
                facts.latest_release = first.get_opt_str("name");
            }
        }
        ApiResult::Error(_) => {}
    }

    Ok((facts, was_304))
}

fn api_get(transport: &Transport, endpoint: &str, etag: Option<&str>) -> ApiResult {
    if let Err(e) = validate_github_endpoint(endpoint) {
        return ApiResult::Error(e);
    }
    let clean_etag = match etag {
        Some(tag) => match validate_http_header_value(tag, "etag") {
            Ok(()) => Some(tag),
            Err(e) => return ApiResult::Error(e),
        },
        None => None,
    };
    match transport {
        Transport::GhCli => {
            let mut cmd = Command::new("gh");
            cmd.args(["api", "--include"]);
            if let Some(tag) = clean_etag {
                cmd.args(["-H", &format!("If-None-Match: {tag}")]);
            }
            cmd.args(["--", endpoint]);
            let out = match run_command_bounded(
                &mut cmd,
                None,
                HTTP_CMD_TIMEOUT,
                MAX_API_RESPONSE_LEN,
                MAX_STDERR_BYTES,
                true,
            ) {
                Ok(o) => o,
                Err(e) => return ApiResult::Error(e.describe("gh api")),
            };
            let raw = String::from_utf8_lossy(&out.stdout).to_string();
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            let parsed = split_http_headers_body(&raw);
            if !out.status.success() {
                if matches!(parsed, ApiResult::NotModified | ApiResult::NotFound) {
                    return parsed;
                }
                if err.contains("404") {
                    return ApiResult::NotFound;
                }
                return ApiResult::Error(
                    err.trim()
                        .lines()
                        .next()
                        .unwrap_or("gh api failed")
                        .to_owned(),
                );
            }
            parsed
        }
        Transport::Curl { token } => {
            let url = format!("https://api.github.com/{endpoint}");
            let mut cmd = Command::new("curl");
            let max_size_arg = MAX_API_RESPONSE_BYTES.to_string();
            cmd.args([
                "-q",
                "-sS",
                "-L",
                "-i",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-redirs",
                "5",
                "--max-filesize",
                &max_size_arg,
                "--connect-timeout",
                "10",
                "--max-time",
                "15",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "User-Agent: sharbh-srx-dossier/0.0.1",
            ]);
            if let Some(tag) = clean_etag {
                cmd.args(["-H", &format!("If-None-Match: {tag}")]);
            }
            let cfg_line = if let Some(tok) = token {
                if let Err(e) = validate_http_header_value(tok, "token") {
                    return ApiResult::Error(e);
                }
                cmd.args(["--config", "-", "--", &url]);
                Some(format!("header = \"Authorization: Bearer {tok}\"\n"))
            } else {
                cmd.args(["--", &url]);
                None
            };
            let out = match run_command_bounded(
                &mut cmd,
                cfg_line.as_deref().map(str::as_bytes),
                HTTP_CMD_TIMEOUT,
                MAX_API_RESPONSE_LEN,
                MAX_STDERR_BYTES,
                true,
            ) {
                Ok(o) => o,
                Err(e) => return ApiResult::Error(e.describe("curl")),
            };
            if !out.status.success() {
                return ApiResult::Error("curl failed".to_owned());
            }
            let raw = String::from_utf8_lossy(&out.stdout).to_string();
            split_http_headers_body(&raw)
        }
    }
}

fn split_http_headers_body(raw: &str) -> ApiResult {
    // Handle possible redirect blocks by taking the last HTTP header block before body.
    let sep = if raw.contains("\r\n\r\n") {
        "\r\n\r\n"
    } else {
        "\n\n"
    };
    let parts = raw.split(sep);
    let mut headers = "";
    let mut body_parts: Vec<&str> = Vec::new();
    for chunk in parts {
        if chunk.starts_with("HTTP/") {
            headers = chunk;
            body_parts.clear();
        } else {
            body_parts.push(chunk);
        }
    }
    let body = body_parts.join(sep);
    let status_line = headers.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    match status_code {
        Some(304) => return ApiResult::NotModified,
        Some(404) => return ApiResult::NotFound,
        Some(403 | 429) => {
            return ApiResult::Error(format!("rate limited or forbidden ({status_line})"));
        }
        Some(200 | 201) | None => {}
        Some(_) => {
            return ApiResult::Error(format!("unexpected HTTP status: {status_line}"));
        }
    }
    let etag = headers.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("etag:") {
            let offset = line.len() - rest.len();
            Some(line[offset..].trim().to_owned())
        } else {
            None
        }
    });
    ApiResult::Ok { body, etag }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_bounded_reader_caps_output_and_flags_overflow() {
        let payload = vec![b'x'; 20_000];
        let overflow = AtomicBool::new(false);
        let kept = drain_bounded_reader(payload.as_slice(), 256, Some(&overflow))
            .unwrap_or_else(|e| panic!("drain failed: {e}"));
        assert_eq!(kept.len(), 256);
        assert!(overflow.load(Ordering::Relaxed));

        let small = b"ok";
        let no_overflow = AtomicBool::new(false);
        let kept_small = drain_bounded_reader(small.as_slice(), 256, Some(&no_overflow))
            .unwrap_or_else(|e| panic!("drain small failed: {e}"));
        assert_eq!(kept_small, b"ok");
        assert!(!no_overflow.load(Ordering::Relaxed));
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
        let res = run_command_bounded(
            &mut cmd,
            None,
            Duration::from_millis(120),
            1_024,
            1_024,
            false,
        );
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

    #[test]
    fn write_regular_atomic_writes_regular_and_rejects_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-dossier-atomic-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let target = dir.join("cache.json");
        if let Err(e) = write_regular_atomic(&target, "{}\n", true) {
            panic!("write failed: {e}");
        }
        assert_eq!(fs::read(&target).ok().as_deref(), Some(&b"{}\n"[..]));

        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
                panic!("symlink failed: {e}");
            }
            assert!(write_regular_atomic(&link, "{}", true).is_err());

            let link_dir = dir.join("link-dir");
            if let Err(e) = std::os::unix::fs::symlink(&dir, &link_dir) {
                panic!("symlink dir failed: {e}");
            }
            assert!(write_regular_atomic(&link_dir.join("out.json"), "{}", true).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
