use crate::extract::{clean_inline_markdown, sanitize_cell};
use crate::json::JsonValue;
use crate::model::{
    CACHE_REL_PATH, CandidateItem, ItemKind, ItemOrigin, ItemStatus, Ledger, PollCache, PollTier,
    current_epoch_secs,
};
use crate::safety::{
    MAX_HTTP_RESPONSE_BYTES, contains_unsafe_control, escape_curl_config_value,
    is_safe_github_https_url, is_safe_http_header_value, is_valid_git_sha, is_valid_owner_repo,
    strip_unsafe_controls, validate_local_checkout,
};
use std::env;
use std::io::{ErrorKind, Read, Write as _};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MAX_STDERR_BYTES: usize = 64 * 1024;
const MAX_AUTH_STDOUT_BYTES: usize = 16 * 1024;
const MAX_GIT_FETCH_STDOUT_BYTES: usize = 64 * 1024;
const MAX_GIT_REV_STDOUT_BYTES: usize = 4 * 1024;
const MAX_GIT_LOG_STDOUT_BYTES: usize = 256 * 1024;
const AUTH_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const GIT_LOCAL_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_CMD_TIMEOUT: Duration = Duration::from_secs(25);
const GIT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

enum BoundedCommandError {
    Spawn(std::io::Error),
    StdinWrite(std::io::Error),
    TimedOut,
    OutputLimitExceeded,
    Io(String),
}

impl BoundedCommandError {
    fn describe(&self, label: &str) -> String {
        match self {
            Self::Spawn(e) => format!("{label} failed to start: {e}"),
            Self::StdinWrite(e) => format!("failed to pass {label} config on stdin: {e}"),
            Self::TimedOut => format!("{label} timed out"),
            Self::OutputLimitExceeded => "HTTP response exceeded maximum size".to_owned(),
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

fn run_command_bounded(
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

#[derive(Debug, Clone)]
pub struct PollOptions {
    pub tier: TierFilter,
    pub slug: Option<String>,
    pub limit: usize,
    pub min_reactions: u64,
    pub offline: bool,
    pub fetch_submodules: bool,
    pub dry_run: bool,
}

impl Default for PollOptions {
    fn default() -> Self {
        Self {
            tier: TierFilter::All,
            slug: None,
            limit: 60,
            min_reactions: 5,
            offline: false,
            fetch_submodules: false,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierFilter {
    All,
    Tier1,
    Tier2,
    Tier3,
    Tier4,
}

impl TierFilter {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "" => Ok(Self::All),
            "tier1" | "tier1-submodule" => Ok(Self::Tier1),
            "tier2" | "tier2-supersede" => Ok(Self::Tier2),
            "tier3" | "tier3-foundation" => Ok(Self::Tier3),
            "tier4" | "tier4-interop" => Ok(Self::Tier4),
            other => Err(format!("unknown tier filter: {other}")),
        }
    }

    fn matches(self, tier: PollTier) -> bool {
        match self {
            Self::All => tier != PollTier::None,
            Self::Tier1 => tier == PollTier::Tier1Submodule,
            Self::Tier2 => tier == PollTier::Tier2Supersede,
            Self::Tier3 => tier == PollTier::Tier3Foundation,
            Self::Tier4 => tier == PollTier::Tier4Interop,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PollReport {
    pub submodules_checked: usize,
    pub repos_polled: usize,
    pub cache_hits_304: usize,
    pub new_features: usize,
    pub new_pain_points: usize,
    pub new_requests: usize,
    pub rate_limit_remaining: Option<u64>,
    pub warnings: Vec<String>,
}

enum HttpResponse {
    NotModified,
    Ok {
        body: String,
        etag: Option<String>,
        rate_remaining: Option<u64>,
    },
    NotFound,
    Error(String),
}

enum Transport {
    Curl { token: Option<String> },
    GhCli,
}

pub fn poll_into_ledger(
    root: &Path,
    ledger: &mut Ledger,
    opts: &PollOptions,
    today: &str,
) -> Result<PollReport, String> {
    let mut report = PollReport::default();
    if let Some(ref slug_filter) = opts.slug
        && contains_unsafe_control(slug_filter)
    {
        return Err("invalid control characters in slug filter".to_owned());
    }
    let cache_path = root.join(CACHE_REL_PATH);
    let mut cache = PollCache::load_from_path(&cache_path);
    let now_epoch = current_epoch_secs();

    // 1. Inspect local git submodules (works offline).
    let sub_indices: Vec<usize> = ledger
        .sources
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.local_checkout.is_some()
                && opts.slug.as_deref().is_none_or(|want| want == s.slug)
                && matches!(opts.tier, TierFilter::All | TierFilter::Tier1)
        })
        .map(|(idx, _)| idx)
        .collect();

    for idx in sub_indices {
        let Some(local_rel) = ledger.sources[idx].local_checkout.clone() else {
            continue;
        };
        let sub_dir = match validate_local_checkout(root, &local_rel) {
            Ok(dir) => dir,
            Err(msg) => {
                report.warnings.push(msg);
                continue;
            }
        };
        if !sub_dir.join(".git").exists() {
            continue;
        }
        report.submodules_checked += 1;

        // A branch with an upstream follows `@{upstream}`, as its `for-merge` `FETCH_HEAD`
        // line did. A detached submodule marks every fetched ref `not-for-merge`, so the
        // first `FETCH_HEAD` line is the alphabetically first branch. Use the remote
        // default branch there, then `FETCH_HEAD` when `origin/HEAD` is absent.
        let target_refs: &[&str] = if opts.fetch_submodules && !opts.offline {
            const FETCHED: &[&str] = &[
                "@{upstream}",
                "refs/remotes/origin/HEAD",
                "FETCH_HEAD",
                "HEAD",
            ];
            let mut fetch_cmd = Command::new("git");
            fetch_cmd
                .env("GIT_TERMINAL_PROMPT", "0")
                .args([
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "protocol.ext.allow=never",
                    "-c",
                    "protocol.file.allow=never",
                ])
                .arg("-C")
                .arg(&sub_dir)
                .args(["fetch", "--tags", "--quiet"]);
            match run_command_bounded(
                &mut fetch_cmd,
                None,
                GIT_FETCH_TIMEOUT,
                MAX_GIT_FETCH_STDOUT_BYTES,
                MAX_STDERR_BYTES,
                false,
            ) {
                Ok(out) if out.status.success() => FETCHED,
                Ok(out) => {
                    let msg = strip_unsafe_controls(&String::from_utf8_lossy(&out.stderr))
                        .trim()
                        .to_owned();
                    report
                        .warnings
                        .push(format!("git fetch failed for {local_rel}: {msg}"));
                    &["HEAD"]
                }
                Err(e) => {
                    report.warnings.push(format!(
                        "git fetch failed for {local_rel}: {}",
                        e.describe("git fetch")
                    ));
                    &["HEAD"]
                }
            }
        } else {
            &["HEAD"]
        };

        let Some(new_sha) = target_refs.iter().find_map(|r| git_rev_parse(&sub_dir, r)) else {
            report
                .warnings
                .push(format!("unable to resolve HEAD for submodule {local_rel}"));
            continue;
        };

        let old_sha = ledger.sources[idx].last_checked_ref.clone();
        if let Some(prev) = old_sha
            && prev != new_sha
        {
            if !is_valid_git_sha(&prev) {
                report.warnings.push(format!(
                    "ignoring invalid last_checked_ref for submodule {local_rel}"
                ));
                ledger.sources[idx].last_checked_ref = Some(new_sha);
                continue;
            }
            let commits = git_log_range(&sub_dir, &prev, &new_sha);
            let slug = ledger.sources[idx].slug.clone();
            let name = ledger.sources[idx].name.clone();
            let verdict = ledger.sources[idx].verdict.clone();
            let repo = ledger.sources[idx].upstream_repo.clone();
            for (sha, date, subject) in commits {
                if let Some((kind, title)) = classify_commit(&subject) {
                    let origin_ref = match &repo {
                        Some(r) => format!("https://github.com/{r}/commit/{sha}"),
                        None => format!("{local_rel}@{sha}"),
                    };
                    let cand = CandidateItem {
                        kind,
                        source_slug: slug.clone(),
                        source_name: name.clone(),
                        verdict: verdict.clone(),
                        domain: infer_domain_from_text(&title),
                        title: sanitize_cell(&title, 90),
                        summary: sanitize_cell(
                            &format!("Submodule commit ({date}): {subject}"),
                            180,
                        ),
                        origin: ItemOrigin::SubmoduleCommit,
                        origin_ref,
                        sharbh_owner: infer_owner_from_slug(&slug),
                        sharbh_spec: String::new(),
                        initial_status: ItemStatus::PendingApproval,
                        priority: "high".to_owned(),
                        approved_by: None,
                        decision_note: None,
                    };
                    if ledger.upsert_item(cand, today).is_some() {
                        match kind {
                            ItemKind::Feature => report.new_features += 1,
                            ItemKind::PainPoint => report.new_pain_points += 1,
                            ItemKind::FeatureRequest => report.new_requests += 1,
                            ItemKind::AntiFeature => {}
                        }
                    }
                }
            }
        }
        ledger.sources[idx].last_checked_ref = Some(new_sha);
    }

    // 2. Remote GitHub API polling (skipped when --offline).
    if opts.offline || opts.limit == 0 {
        if !opts.dry_run {
            let _ = cache.save_to_path(&cache_path);
        }
        return Ok(report);
    }

    let transport = select_transport();
    let mut eligible: Vec<usize> = ledger
        .sources
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.upstream_repo.is_some()
                && opts.tier.matches(s.poll_tier)
                && opts.slug.as_deref().is_none_or(|want| want == s.slug)
        })
        .map(|(idx, _)| idx)
        .collect();

    eligible.sort_by(|&a, &b| {
        let sa = &ledger.sources[a];
        let sb = &ledger.sources[b];
        sa.poll_tier
            .priority_rank()
            .cmp(&sb.poll_tier.priority_rank())
            .then_with(|| {
                sa.last_polled_at
                    .as_deref()
                    .unwrap_or("")
                    .cmp(sb.last_polled_at.as_deref().unwrap_or(""))
            })
            .then_with(|| sa.slug.cmp(&sb.slug))
    });
    eligible.truncate(opts.limit);

    for idx in eligible {
        if let Some(rem) = report.rate_limit_remaining
            && rem < 50
        {
            report.warnings.push(format!(
                "stopped early: GitHub API rate limit remaining is {rem}"
            ));
            break;
        }
        let Some(repo) = ledger.sources[idx].upstream_repo.clone() else {
            continue;
        };
        if !is_valid_owner_repo(&repo) {
            report
                .warnings
                .push(format!("skipping invalid upstream_repo: {repo}"));
            continue;
        }
        let slug = ledger.sources[idx].slug.clone();
        let name = ledger.sources[idx].name.clone();
        let verdict = ledger.sources[idx].verdict.clone();
        let tier = ledger.sources[idx].poll_tier;
        let last_tag = ledger.sources[idx].last_release_tag.clone();

        let entry = cache.repos.entry(repo.clone()).or_default();
        report.repos_polled += 1;

        // 2a. Releases
        let rel_url = format!("https://api.github.com/repos/{repo}/releases?per_page=3");
        match http_get(&transport, &rel_url, entry.etag_releases.as_deref()) {
            HttpResponse::NotModified => report.cache_hits_304 += 1,
            HttpResponse::NotFound => {
                report
                    .warnings
                    .push(format!("404/410 for releases on {repo}"));
            }
            HttpResponse::Error(msg) => {
                report.warnings.push(format!("{repo} releases: {msg}"));
            }
            HttpResponse::Ok {
                body,
                etag,
                rate_remaining,
            } => {
                if let Some(rem) = rate_remaining {
                    report.rate_limit_remaining = Some(rem);
                }
                if etag.is_some() {
                    entry.etag_releases = etag;
                }
                if let Ok(JsonValue::Array(releases)) = JsonValue::parse(&body)
                    && let Some(latest) = releases.first()
                {
                    let tag: String =
                        strip_unsafe_controls(latest.get_str("tag_name").unwrap_or("").trim())
                            .chars()
                            .take(128)
                            .collect();
                    let rel_name = latest.get_str("name").unwrap_or(&tag);
                    let html_url_raw = latest.get_str("html_url").unwrap_or("");
                    let html_url = if is_safe_github_https_url(html_url_raw) {
                        html_url_raw.to_owned()
                    } else {
                        format!("https://github.com/{repo}")
                    };
                    let rel_body = latest.get_str("body").unwrap_or("");
                    if !tag.is_empty() && last_tag.as_deref() != Some(tag.as_str()) {
                        let bullets = extract_release_bullets(rel_body, 5);
                        if bullets.is_empty() {
                            let cand = CandidateItem {
                                kind: ItemKind::Feature,
                                source_slug: slug.clone(),
                                source_name: name.clone(),
                                verdict: verdict.clone(),
                                domain: infer_domain_from_text(rel_name),
                                title: sanitize_cell(&format!("Release {tag}: {rel_name}"), 90),
                                summary: sanitize_cell(
                                    &format!("Upstream release {tag} on {repo}."),
                                    180,
                                ),
                                origin: ItemOrigin::UpstreamRelease,
                                origin_ref: html_url.clone(),
                                sharbh_owner: infer_owner_from_slug(&slug),
                                sharbh_spec: String::new(),
                                initial_status: ItemStatus::PendingApproval,
                                priority: tier_priority(tier),
                                approved_by: None,
                                decision_note: None,
                            };
                            if ledger.upsert_item(cand, today).is_some() {
                                report.new_features += 1;
                            }
                        } else {
                            for b in bullets {
                                let cand = CandidateItem {
                                    kind: ItemKind::Feature,
                                    source_slug: slug.clone(),
                                    source_name: name.clone(),
                                    verdict: verdict.clone(),
                                    domain: infer_domain_from_text(&b),
                                    title: sanitize_cell(&format!("[{tag}] {b}"), 90),
                                    summary: sanitize_cell(&b, 180),
                                    origin: ItemOrigin::UpstreamRelease,
                                    origin_ref: html_url.clone(),
                                    sharbh_owner: infer_owner_from_slug(&slug),
                                    sharbh_spec: String::new(),
                                    initial_status: ItemStatus::PendingApproval,
                                    priority: tier_priority(tier),
                                    approved_by: None,
                                    decision_note: None,
                                };
                                if ledger.upsert_item(cand, today).is_some() {
                                    report.new_features += 1;
                                }
                            }
                        }
                        ledger.sources[idx].last_release_tag = Some(tag);
                    }
                }
            }
        }

        // 2b. Enhancement issues -> feature requests
        let req_url = format!(
            "https://api.github.com/repos/{repo}/issues?state=open&labels=enhancement&sort=reactions-%2B1&direction=desc&per_page=5"
        );
        match http_get(&transport, &req_url, entry.etag_issues_req.as_deref()) {
            HttpResponse::NotModified => report.cache_hits_304 += 1,
            HttpResponse::NotFound => {}
            HttpResponse::Error(msg) => {
                report.warnings.push(format!("{repo} enhancements: {msg}"));
            }
            HttpResponse::Ok {
                body,
                etag,
                rate_remaining,
            } => {
                if let Some(rem) = rate_remaining {
                    report.rate_limit_remaining = Some(rem);
                }
                if etag.is_some() {
                    entry.etag_issues_req = etag;
                }
                let added = ingest_issues(
                    &body,
                    ItemKind::FeatureRequest,
                    &slug,
                    &name,
                    &verdict,
                    &repo,
                    tier,
                    opts.min_reactions,
                    ledger,
                    today,
                );
                report.new_requests += added;
            }
        }

        // 2c. Bug issues -> pain points
        let pain_url = format!(
            "https://api.github.com/repos/{repo}/issues?state=open&labels=bug&sort=reactions-%2B1&direction=desc&per_page=5"
        );
        match http_get(&transport, &pain_url, entry.etag_issues_pain.as_deref()) {
            HttpResponse::NotModified => report.cache_hits_304 += 1,
            HttpResponse::NotFound => {}
            HttpResponse::Error(msg) => {
                report.warnings.push(format!("{repo} bugs: {msg}"));
            }
            HttpResponse::Ok {
                body,
                etag,
                rate_remaining,
            } => {
                if let Some(rem) = rate_remaining {
                    report.rate_limit_remaining = Some(rem);
                }
                if etag.is_some() {
                    entry.etag_issues_pain = etag;
                }
                let added = ingest_issues(
                    &body,
                    ItemKind::PainPoint,
                    &slug,
                    &name,
                    &verdict,
                    &repo,
                    tier,
                    opts.min_reactions,
                    ledger,
                    today,
                );
                report.new_pain_points += added;
            }
        }

        entry.last_polled_epoch = now_epoch;
        ledger.sources[idx].last_polled_at = Some(today.to_owned());
    }

    if !opts.dry_run {
        cache.save_to_path(&cache_path)?;
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn ingest_issues(
    body: &str,
    kind: ItemKind,
    slug: &str,
    name: &str,
    verdict: &str,
    repo: &str,
    tier: PollTier,
    min_reactions: u64,
    ledger: &mut Ledger,
    today: &str,
) -> usize {
    let Ok(JsonValue::Array(issues)) = JsonValue::parse(body) else {
        return 0;
    };
    let mut added = 0usize;
    for issue in issues {
        // Skip pull requests returned by the /issues endpoint.
        if issue.get("pull_request").is_some() {
            continue;
        }
        let reactions = issue
            .get("reactions")
            .and_then(|r| r.get_u64("total_count"))
            .unwrap_or(0);
        if reactions < min_reactions {
            continue;
        }
        let number = issue.get_u64("number").unwrap_or(0);
        let title_raw = issue.get_str("title").unwrap_or("").trim();
        let html_url_raw = issue.get_str("html_url").unwrap_or("");
        let html_url = if is_safe_github_https_url(html_url_raw) {
            html_url_raw.to_owned()
        } else {
            format!("https://github.com/{repo}")
        };
        if title_raw.is_empty() {
            continue;
        }
        let cand = CandidateItem {
            kind,
            source_slug: slug.to_owned(),
            source_name: name.to_owned(),
            verdict: verdict.to_owned(),
            domain: infer_domain_from_text(title_raw),
            title: sanitize_cell(&format!("#{number}: {title_raw}"), 90),
            summary: sanitize_cell(
                &format!("Open upstream issue ({reactions} reactions): {title_raw}"),
                180,
            ),
            origin: ItemOrigin::UpstreamIssue,
            origin_ref: html_url,
            sharbh_owner: infer_owner_from_slug(slug),
            sharbh_spec: String::new(),
            initial_status: ItemStatus::PendingApproval,
            priority: if reactions >= 25 {
                "high".to_owned()
            } else {
                tier_priority(tier)
            },
            approved_by: None,
            decision_note: None,
        };
        if ledger.upsert_item(cand, today).is_some() {
            added += 1;
        }
    }
    added
}

fn select_transport() -> Transport {
    let token = env::var("GITHUB_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env::var("GH_TOKEN").ok().filter(|s| !s.trim().is_empty()));
    if token.is_some() {
        return Transport::Curl { token };
    }
    let mut gh_cmd = Command::new("gh");
    gh_cmd.args(["auth", "status"]);
    let gh_ok = run_command_bounded(
        &mut gh_cmd,
        None,
        AUTH_PROBE_TIMEOUT,
        MAX_AUTH_STDOUT_BYTES,
        MAX_STDERR_BYTES,
        false,
    )
    .map(|o| o.status.success())
    .unwrap_or(false);
    if gh_ok {
        Transport::GhCli
    } else {
        Transport::Curl { token: None }
    }
}

fn http_get(transport: &Transport, url: &str, etag: Option<&str>) -> HttpResponse {
    match transport {
        Transport::Curl { token } => curl_get(url, token.as_deref(), etag),
        Transport::GhCli => gh_get(url, etag),
    }
}

fn build_curl_config(token: Option<&str>, etag: Option<&str>) -> Result<String, String> {
    let mut cfg = String::new();
    if let Some(tok) = token {
        if !is_safe_http_header_value(tok, 512) {
            return Err("invalid characters in GitHub API token".to_owned());
        }
        let escaped = escape_curl_config_value(tok);
        cfg.push_str("header = \"Authorization: Bearer ");
        cfg.push_str(&escaped);
        cfg.push_str("\"\n");
    }
    if let Some(tag) = etag {
        if !is_safe_http_header_value(tag, 512) {
            return Err("invalid characters in ETag header".to_owned());
        }
        let escaped = escape_curl_config_value(tag);
        cfg.push_str("header = \"If-None-Match: ");
        cfg.push_str(&escaped);
        cfg.push_str("\"\n");
    }
    Ok(cfg)
}

fn curl_get(url: &str, token: Option<&str>, etag: Option<&str>) -> HttpResponse {
    if !url.starts_with("https://api.github.com/repos/")
        || !url.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return HttpResponse::Error("refusing invalid GitHub API URL".to_owned());
    }
    let config = match build_curl_config(token, etag) {
        Ok(c) => c,
        Err(msg) => return HttpResponse::Error(msg),
    };

    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "-sS",
        "-i",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "10",
        "--max-time",
        "20",
        "--max-filesize",
        "8388608",
        "--config",
        "-",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        "X-GitHub-Api-Version: 2022-11-28",
        "-H",
        "User-Agent: sharbh-srx-track",
        "--",
        url,
    ]);

    let output = match run_command_bounded(
        &mut cmd,
        Some(config.as_bytes()),
        HTTP_CMD_TIMEOUT,
        MAX_HTTP_RESPONSE_BYTES,
        MAX_STDERR_BYTES,
        true,
    ) {
        Ok(o) => o,
        Err(e) => return HttpResponse::Error(e.describe("curl")),
    };
    if !output.status.success() {
        let err = strip_unsafe_controls(&String::from_utf8_lossy(&output.stderr))
            .trim()
            .to_owned();
        let safe_err = match token {
            Some(tok) if !tok.is_empty() => err.replace(tok, "[REDACTED]"),
            _ => err,
        };
        return HttpResponse::Error(safe_err);
    }
    parse_raw_http_response(&String::from_utf8_lossy(&output.stdout))
}

fn gh_get(url: &str, etag: Option<&str>) -> HttpResponse {
    let Some(path) = url.strip_prefix("https://api.github.com/") else {
        return HttpResponse::Error("refusing invalid GitHub API URL".to_owned());
    };
    if !path.starts_with("repos/") || !path.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return HttpResponse::Error("refusing invalid GitHub API path".to_owned());
    }
    let mut cmd = Command::new("gh");
    cmd.args(["api", "-i", path]);
    if let Some(tag) = etag {
        if !is_safe_http_header_value(tag, 256) {
            return HttpResponse::Error("invalid characters in ETag header".to_owned());
        }
        cmd.args(["-H", &format!("If-None-Match: {tag}")]);
    }
    let output = match run_command_bounded(
        &mut cmd,
        None,
        HTTP_CMD_TIMEOUT,
        MAX_HTTP_RESPONSE_BYTES,
        MAX_STDERR_BYTES,
        true,
    ) {
        Ok(o) => o,
        Err(e) => return HttpResponse::Error(e.describe("gh")),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let resp = parse_raw_http_response(&text);
    if !output.status.success()
        && !matches!(resp, HttpResponse::NotModified | HttpResponse::NotFound)
    {
        let err = strip_unsafe_controls(&String::from_utf8_lossy(&output.stderr))
            .trim()
            .to_owned();
        return HttpResponse::Error(err);
    }
    resp
}

fn split_earliest_http_header_block(raw: &str) -> Option<(&str, &str)> {
    match (raw.find("\r\n\r\n"), raw.find("\n\n")) {
        (Some(crlf), Some(lf)) if crlf <= lf => Some((&raw[..crlf], &raw[crlf + 4..])),
        (Some(_), Some(lf)) => Some((&raw[..lf], &raw[lf + 2..])),
        (Some(crlf), None) => Some((&raw[..crlf], &raw[crlf + 4..])),
        (None, Some(lf)) => Some((&raw[..lf], &raw[lf + 2..])),
        (None, None) => None,
    }
}

fn parse_raw_http_response(raw: &str) -> HttpResponse {
    if raw.len() > MAX_HTTP_RESPONSE_BYTES {
        return HttpResponse::Error("HTTP response exceeded maximum size".to_owned());
    }
    // Handle possible proxy/redirect header blocks by taking the last HTTP/ block,
    // picking the earliest header/body delimiter on each hop so CRLF inside a JSON body
    // cannot split past an LF-delimited header block.
    let mut remainder = raw;
    let mut headers = "";
    let mut body = "";
    let mut hops = 0usize;
    let mut found_sep = false;
    while let Some((h, b)) = split_earliest_http_header_block(remainder) {
        found_sep = true;
        if hops >= 10 {
            return HttpResponse::Error("too many HTTP header blocks".to_owned());
        }
        if h.starts_with("HTTP/") {
            headers = h;
            body = b;
            if b.starts_with("HTTP/") {
                remainder = b;
                hops += 1;
                continue;
            }
        }
        break;
    }
    if !found_sep {
        return HttpResponse::Error("malformed HTTP response".to_owned());
    }
    let status_line = headers.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    if status_code == 304 {
        return HttpResponse::NotModified;
    }
    if status_code == 404 || status_code == 410 {
        return HttpResponse::NotFound;
    }
    if !(200..300).contains(&status_code) {
        return HttpResponse::Error(format!("HTTP {status_code}"));
    }

    let mut etag = None;
    let mut rate_remaining = None;
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "etag" {
                if is_safe_http_header_value(val, 256) {
                    etag = Some(val.to_owned());
                }
            } else if kl == "x-ratelimit-remaining" {
                rate_remaining = val.parse::<u64>().ok();
            }
        }
    }
    HttpResponse::Ok {
        body: body.to_owned(),
        etag,
        rate_remaining,
    }
}

fn git_rev_parse(dir: &Path, rev: &str) -> Option<String> {
    if rev.is_empty() || rev.starts_with('-') || contains_unsafe_control(rev) {
        return None;
    }
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "protocol.file.allow=never",
        ])
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--verify", rev]);
    let out = run_command_bounded(
        &mut cmd,
        None,
        GIT_LOCAL_TIMEOUT,
        MAX_GIT_REV_STDOUT_BYTES,
        MAX_STDERR_BYTES,
        false,
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if is_valid_git_sha(&sha) {
        Some(sha)
    } else {
        None
    }
}

fn git_log_range(dir: &Path, old_sha: &str, new_sha: &str) -> Vec<(String, String, String)> {
    if !is_valid_git_sha(old_sha) || !is_valid_git_sha(new_sha) {
        return Vec::new();
    }
    let range = format!("{old_sha}..{new_sha}");
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "protocol.file.allow=never",
        ])
        .arg("-C")
        .arg(dir)
        .args([
            "log",
            &range,
            "--pretty=format:%H%x1f%ad%x1f%s",
            "--date=short",
            "--no-merges",
            "-n",
            "40",
            "--",
        ]);
    let Ok(out) = run_command_bounded(
        &mut cmd,
        None,
        GIT_LOCAL_TIMEOUT,
        MAX_GIT_LOG_STDOUT_BYTES,
        MAX_STDERR_BYTES,
        false,
    ) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut commits = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(3, '\x1f');
        if let (Some(sha), Some(date), Some(subj)) = (parts.next(), parts.next(), parts.next()) {
            let clean_sha = sha.trim();
            if !is_valid_git_sha(clean_sha) {
                continue;
            }
            let clean_date = strip_unsafe_controls(date).trim().to_owned();
            commits.push((clean_sha.to_owned(), clean_date, subj.trim().to_owned()));
        }
    }
    commits
}

pub fn classify_commit(subject: &str) -> Option<(ItemKind, String)> {
    let trimmed = subject.trim();
    let lower = trimmed.to_ascii_lowercase();
    for skip in [
        "chore",
        "bump",
        "deps",
        "docs:",
        "doc:",
        "merge ",
        "style:",
        "refactor:",
        "ci:",
        "test:",
        "release ",
    ] {
        if lower.starts_with(skip) {
            return None;
        }
    }
    if lower.starts_with("feat")
        || lower.starts_with("add ")
        || lower.starts_with("support ")
        || lower.starts_with("implement ")
    {
        return Some((ItemKind::Feature, clean_inline_markdown(trimmed)));
    }
    if lower.starts_with("fix")
        || lower.starts_with("perf")
        || lower.contains("crash")
        || lower.contains("hang")
        || lower.contains("leak")
        || lower.contains("memory")
    {
        return Some((ItemKind::PainPoint, clean_inline_markdown(trimmed)));
    }
    None
}

fn extract_release_bullets(body: &str, max_items: usize) -> Vec<String> {
    let mut out = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        let rest = if let Some(r) = trimmed.strip_prefix("* ") {
            r
        } else if let Some(r) = trimmed.strip_prefix("- ") {
            r
        } else {
            continue;
        };
        let cleaned = clean_inline_markdown(rest);
        if cleaned.len() >= 12 {
            out.push(cleaned);
            if out.len() >= max_items {
                break;
            }
        }
    }
    out
}

fn infer_domain_from_text(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if lower.contains("terminal") || lower.contains("pty") || lower.contains("osc ") {
        "Terminal and Multiplexer".to_owned()
    } else if lower.contains("editor") || lower.contains("pane") || lower.contains("ui") {
        "Editor and UI".to_owned()
    } else if lower.contains("worktree") || lower.contains("git") || lower.contains("merge") {
        "VCS and Worktrees".to_owned()
    } else if lower.contains("sandbox") || lower.contains("policy") || lower.contains("security") {
        "Security and Sandboxing".to_owned()
    } else if lower.contains("token") || lower.contains("cache") || lower.contains("context") {
        "Token Optimization".to_owned()
    } else if lower.contains("agent") || lower.contains("task") || lower.contains("orchestrat") {
        "Multi-Agent Orchestration".to_owned()
    } else {
        "Ecosystem and Interop".to_owned()
    }
}

fn infer_owner_from_slug(slug: &str) -> String {
    match slug {
        "orca" => "srxd".to_owned(),
        "rscode" => "srx-editor".to_owned(),
        "opencode" => "srx-agent".to_owned(),
        "canario" | "warp" | "waveterm" | "velaterm" | "ghostty" => "srx-pty".to_owned(),
        _ => "unassigned".to_owned(),
    }
}

fn tier_priority(tier: PollTier) -> String {
    match tier {
        PollTier::Tier1Submodule | PollTier::Tier2Supersede => "high".to_owned(),
        PollTier::Tier3Foundation => "medium".to_owned(),
        PollTier::Tier4Interop | PollTier::None => "low".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_raw_http_response_caps_hops_and_validates_etag() {
        let ok = "HTTP/1.1 200 OK\r\nETag: \"abc123\"\r\nX-RateLimit-Remaining: 42\r\n\r\n[]";
        match parse_raw_http_response(ok) {
            HttpResponse::Ok {
                body,
                etag,
                rate_remaining,
            } => {
                assert_eq!(body, "[]");
                assert_eq!(etag.as_deref(), Some("\"abc123\""));
                assert_eq!(rate_remaining, Some(42));
            }
            _ => panic!("expected Ok response"),
        }

        let bad_etag = "HTTP/1.1 200 OK\r\nETag: bad\u{202E}tag\r\n\r\n[]";
        match parse_raw_http_response(bad_etag) {
            HttpResponse::Ok { etag, .. } => assert!(etag.is_none()),
            _ => panic!("expected Ok response with dropped unsafe ETag"),
        }

        let mut chained = String::new();
        for _ in 0..12 {
            chained.push_str("HTTP/1.1 100 Continue\r\n\r\n");
        }
        chained.push_str("HTTP/1.1 200 OK\r\n\r\n[]");
        assert!(matches!(
            parse_raw_http_response(&chained),
            HttpResponse::Error(_)
        ));

        // LF-delimited headers must not be split inside a JSON body containing CRLF blank lines.
        let lf_headers_crlf_body =
            "HTTP/1.1 200 OK\nETag: \"real\"\n\n{\"note\":\"ETag: spoof\\r\\n\\r\\n\"}\r\n\r\ntail";
        match parse_raw_http_response(lf_headers_crlf_body) {
            HttpResponse::Ok { body, etag, .. } => {
                assert_eq!(etag.as_deref(), Some("\"real\""));
                assert!(body.starts_with("{\"note\""));
                assert!(body.ends_with("tail"));
            }
            _ => panic!("expected Ok response with LF header boundary"),
        }
    }

    #[test]
    fn build_curl_config_escapes_and_rejects_control_chars() {
        assert!(build_curl_config(Some("tok\r\nInject: 1"), None).is_err());
        assert!(build_curl_config(None, Some("etag\nInject: 1")).is_err());
        assert!(build_curl_config(Some("good\\\"tok"), Some("W/\"123\"")).is_ok());
    }

    #[test]
    fn validate_local_checkout_rejects_traversal_and_flags() {
        let base = std::env::temp_dir();
        assert!(validate_local_checkout(&base, "../escape").is_err());
        assert!(validate_local_checkout(&base, "/abs/path").is_err());
        assert!(validate_local_checkout(&base, "--upload-pack").is_err());
        assert!(validate_local_checkout(&base, "sub\\dir").is_err());
    }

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
}
