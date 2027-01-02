//! Pure-Rust Phase 4 TDD defect metrics and guardrail collector (`cargo xtask tdd metrics`).
//!
//! Counts non-documentation lines of code under `crates/` and `tools/`, computes
//! Git landing, fix, revert, `Regressed-Commit:`, and lead-time metrics against
//! the Phase 0A baseline (`66ee35c3c`), and optionally queries GitHub guardrails
//! through `gh` with bounded timeouts.

use crate::dispatch::read_regular_utf8_capped;
use crate::gui::run_command_bounded;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// Phase 0A baseline snapshot (`plan/testing-baseline.md`, commit `66ee35c3c`).
pub const PHASE0A_BASELINE_COMMIT: &str = "66ee35c3c";
pub const PHASE0A_TOTAL_LANDINGS: u64 = 2799;
pub const PHASE0A_FIX_COMMITS: u64 = 580;
pub const PHASE0A_FIX_PER_100: f64 =
    (PHASE0A_FIX_COMMITS as f64) * 100.0 / (PHASE0A_TOTAL_LANDINGS as f64);

const MAX_WALK_DEPTH: usize = 32;
const MAX_SOURCE_FILE_BYTES: u64 = 8 * 1024 * 1024;
const GIT_TIMEOUT: Duration = Duration::from_secs(60);
const GH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_GIT_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_GH_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 256 * 1024;
const MIN_WINDOW_DAYS: u32 = 1;
const MAX_WINDOW_DAYS: u32 = 365;
const DEFAULT_WINDOW_DAYS: u32 = 60;

const SCAN_ROOTS: &[&str] = &["crates", "tools"];

const SKIP_DIR_NAMES: &[&str] = &[
    "target",
    ".git",
    "fixtures",
    "generated",
    "vendor",
    "design",
    "dossiers",
    "research",
    "specs",
    "adr",
    "plan",
    "brand",
    "journeys",
    "features",
    "principles",
    "prangri",
    "shulni",
    "mandrh",
    "apps",
    "site",
];

const CODE_EXTENSIONS: &[&str] = &["rs", "c", "h", "wgsl", "glsl", "cedar", "sql", "wit"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricsFormat {
    Text,
    Json,
    Markdown,
}

#[derive(Debug, Clone)]
pub struct MetricsOptions {
    pub base_ref: String,
    pub since_ref: Option<String>,
    pub window_days: u32,
    pub offline: bool,
    pub format: MetricsFormat,
}

impl Default for MetricsOptions {
    fn default() -> Self {
        Self {
            base_ref: "HEAD".to_owned(),
            since_ref: None,
            window_days: DEFAULT_WINDOW_DAYS,
            offline: false,
            format: MetricsFormat::Text,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocReport {
    pub total_files: u64,
    pub total_non_doc_loc: u64,
    pub crates_loc: u64,
    pub tools_loc: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GitMetrics {
    pub range_label: String,
    pub total_landings: u64,
    pub fix_commits: u64,
    pub regressed_commit_trailers: u64,
    pub revert_commits: u64,
    pub tracked_escaped_defects: u64,
    pub fix_per_100_landings: f64,
    pub fix_per_10k_loc: f64,
    pub escaped_per_100_landings: f64,
    pub escaped_per_10k_loc: f64,
    pub revert_rate_pct: f64,
    pub fix_delta_vs_phase0a_pct: f64,
    pub lead_time_p50_secs: u64,
    pub lead_time_p95_secs: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GithubGuardrails {
    pub status: String,
    pub closed_bug_issues: Option<u64>,
    pub reopened_bug_issues: Option<u64>,
    pub reopened_bug_rate_pct: Option<f64>,
    pub audit_main_bypass_issues: Option<u64>,
    pub audit_main_open_issues: Option<u64>,
    pub ci_runs_sampled: Option<u64>,
    pub ci_tier1_p95_secs: Option<u64>,
    pub detail: Option<String>,
}

impl GithubGuardrails {
    pub fn offline() -> Self {
        Self {
            status: "offline".to_owned(),
            closed_bug_issues: None,
            reopened_bug_issues: None,
            reopened_bug_rate_pct: None,
            audit_main_bypass_issues: None,
            audit_main_open_issues: None,
            ci_runs_sampled: None,
            ci_tier1_p95_secs: None,
            detail: Some("GitHub queries skipped (--offline)".to_owned()),
        }
    }

    pub fn unavailable(reason: String) -> Self {
        Self {
            status: "unavailable".to_owned(),
            closed_bug_issues: None,
            reopened_bug_issues: None,
            reopened_bug_rate_pct: None,
            audit_main_bypass_issues: None,
            audit_main_open_issues: None,
            ci_runs_sampled: None,
            ci_tier1_p95_secs: None,
            detail: Some(reason),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Phase4MetricsReport {
    pub loc: LocReport,
    pub git: GitMetrics,
    pub github: GithubGuardrails,
}

fn is_code_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    CODE_EXTENSIONS
        .iter()
        .any(|allowed| ext.eq_ignore_ascii_case(allowed))
}

fn is_sql_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("sql"))
}

/// Counts non-blank, non-comment code lines in a single source buffer.
pub fn count_code_lines_in_str(content: &str, sql_comments: bool) -> u64 {
    let mut loc: u64 = 0;
    let mut in_block_comment = false;

    for raw_line in content.lines() {
        let mut chars = raw_line.chars().peekable();
        let mut has_code = false;
        let mut in_string: Option<char> = None;

        while let Some(ch) = chars.next() {
            if in_block_comment {
                if ch == '*' && chars.peek() == Some(&'/') {
                    let _ = chars.next();
                    in_block_comment = false;
                }
                continue;
            }
            if let Some(quote) = in_string {
                has_code = true;
                if ch == '\\' {
                    let _ = chars.next();
                } else if ch == quote {
                    in_string = None;
                }
                continue;
            }
            if ch.is_whitespace() {
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'/') {
                break;
            }
            if sql_comments && ch == '-' && chars.peek() == Some(&'-') {
                break;
            }
            if ch == '/' && chars.peek() == Some(&'*') {
                let _ = chars.next();
                in_block_comment = true;
                continue;
            }
            if ch == '"' {
                in_string = Some('"');
            }
            has_code = true;
        }

        if has_code {
            loc = loc.saturating_add(1);
        }
    }

    loc
}

fn walk_loc_dir(dir: &Path, depth: usize, files: &mut u64, loc: &mut u64) -> Result<(), String> {
    if depth > MAX_WALK_DEPTH {
        return Ok(());
    }
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory '{}': {e}", dir.display()))?;
    for entry_res in entries {
        let entry =
            entry_res.map_err(|e| format!("Failed to read entry in '{}': {e}", dir.display()))?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = entry.file_name();
            if let Some(name_str) = name.to_str()
                && SKIP_DIR_NAMES.contains(&name_str)
            {
                continue;
            }
            walk_loc_dir(&path, depth.saturating_add(1), files, loc)?;
            continue;
        }
        if !meta.is_file() || !is_code_file(&path) {
            continue;
        }
        if meta.len() > MAX_SOURCE_FILE_BYTES {
            continue;
        }
        let Ok(content) = read_regular_utf8_capped(&path, MAX_SOURCE_FILE_BYTES) else {
            continue;
        };
        let line_count = count_code_lines_in_str(&content, is_sql_file(&path));
        *files = files.saturating_add(1);
        *loc = loc.saturating_add(line_count);
    }
    Ok(())
}

/// Counts non-documentation code lines under `crates/` and `tools/`.
pub fn count_non_doc_loc(repo_root: &Path) -> Result<LocReport, String> {
    let mut report = LocReport::default();
    for root in SCAN_ROOTS {
        let dir = repo_root.join(root);
        if !dir.is_dir() {
            continue;
        }
        let mut files: u64 = 0;
        let mut loc: u64 = 0;
        walk_loc_dir(&dir, 0, &mut files, &mut loc)?;
        report.total_files = report.total_files.saturating_add(files);
        report.total_non_doc_loc = report.total_non_doc_loc.saturating_add(loc);
        if *root == "crates" {
            report.crates_loc = loc;
        } else if *root == "tools" {
            report.tools_loc = loc;
        }
    }
    Ok(report)
}

fn is_fix_subject(subject: &str) -> bool {
    let trimmed = subject.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("fix:") || lower.starts_with("fix(")
}

fn is_revert_subject(subject: &str) -> bool {
    let trimmed = subject.trim_start();
    if trimmed.starts_with("Revert \"") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("revert:") || lower.starts_with("revert(")
}

fn has_regressed_commit_trailer(body: &str) -> bool {
    body.lines()
        .any(|line| line.trim_start().starts_with("Regressed-Commit:"))
}

fn percentile_u64(sorted: &[u64], num: usize, den: usize) -> u64 {
    if sorted.is_empty() || den == 0 {
        return 0;
    }
    let last = sorted.len().saturating_sub(1);
    let idx = last.saturating_mul(num).div_ceil(den).min(last);
    sorted[idx]
}

fn rate_per_100(count: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (count as f64) * 100.0 / (total as f64)
    }
}

fn rate_per_10k_loc(count: u64, non_doc_loc: u64) -> f64 {
    if non_doc_loc == 0 {
        0.0
    } else {
        (count as f64) * 10_000.0 / (non_doc_loc as f64)
    }
}

/// Parses `git log --no-merges --format=%H%x1f%at%x1f%ct%x1f%s%x1f%b%x1e` output.
pub fn parse_git_log_metrics(raw: &str, range_label: &str, non_doc_loc: u64) -> GitMetrics {
    let mut metrics = GitMetrics {
        range_label: range_label.to_owned(),
        ..GitMetrics::default()
    };
    let mut lead_times: Vec<u64> = Vec::new();

    for record in raw.split('\x1e') {
        let trimmed = record.trim_matches(|c| c == '\n' || c == '\r');
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.splitn(5, '\x1f');
        let Some(_hash) = fields.next() else {
            continue;
        };
        let at = fields
            .next()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let ct = fields
            .next()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let subject = fields.next().unwrap_or("");
        let body = fields.next().unwrap_or("");

        metrics.total_landings = metrics.total_landings.saturating_add(1);
        if is_fix_subject(subject) {
            metrics.fix_commits = metrics.fix_commits.saturating_add(1);
        }
        if is_revert_subject(subject) {
            metrics.revert_commits = metrics.revert_commits.saturating_add(1);
        }
        if has_regressed_commit_trailer(body) {
            metrics.regressed_commit_trailers = metrics.regressed_commit_trailers.saturating_add(1);
        }
        lead_times.push(ct.saturating_sub(at));
    }

    lead_times.sort_unstable();
    metrics.tracked_escaped_defects = metrics
        .regressed_commit_trailers
        .saturating_add(metrics.revert_commits);
    metrics.fix_per_100_landings = rate_per_100(metrics.fix_commits, metrics.total_landings);
    metrics.fix_per_10k_loc = rate_per_10k_loc(metrics.fix_commits, non_doc_loc);
    metrics.escaped_per_100_landings =
        rate_per_100(metrics.tracked_escaped_defects, metrics.total_landings);
    metrics.escaped_per_10k_loc = rate_per_10k_loc(metrics.tracked_escaped_defects, non_doc_loc);
    metrics.revert_rate_pct = rate_per_100(metrics.revert_commits, metrics.total_landings);
    metrics.fix_delta_vs_phase0a_pct = if PHASE0A_FIX_PER_100 > 0.0 {
        ((metrics.fix_per_100_landings - PHASE0A_FIX_PER_100) / PHASE0A_FIX_PER_100) * 100.0
    } else {
        0.0
    };
    metrics.lead_time_p50_secs = percentile_u64(&lead_times, 50, 100);
    metrics.lead_time_p95_secs = percentile_u64(&lead_times, 95, 100);
    metrics
}

fn validate_git_ref(raw: &str, name: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("Option {name} must not be empty."));
    }
    if trimmed.starts_with('-') {
        return Err(format!("Option {name} must not start with '-'."));
    }
    if trimmed.chars().any(char::is_whitespace) || trimmed.chars().any(char::is_control) {
        return Err(format!(
            "Option {name} contains invalid whitespace or control characters."
        ));
    }
    Ok(())
}

/// Collects Git defect and lead-time metrics for the configured window.
pub fn collect_git_metrics(
    repo_root: &Path,
    opts: &MetricsOptions,
    non_doc_loc: u64,
) -> Result<GitMetrics, String> {
    if opts.window_days < MIN_WINDOW_DAYS || opts.window_days > MAX_WINDOW_DAYS {
        return Err(format!(
            "window-days must be between {MIN_WINDOW_DAYS} and {MAX_WINDOW_DAYS}, got {}.",
            opts.window_days
        ));
    }
    validate_git_ref(&opts.base_ref, "--base")?;

    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root).args([
        "log",
        "--no-merges",
        "--format=%H%x1f%at%x1f%ct%x1f%s%x1f%b%x1e",
    ]);

    let range_label = if let Some(since_ref) = opts.since_ref.as_deref() {
        validate_git_ref(since_ref, "--since-ref")?;
        let spec = format!("{since_ref}..{}", opts.base_ref);
        cmd.arg(&spec);
        spec
    } else {
        cmd.arg(format!("--since={} days ago", opts.window_days));
        cmd.arg(&opts.base_ref);
        format!("last {}d -> {}", opts.window_days, opts.base_ref)
    };

    let output = run_command_bounded(
        &mut cmd,
        GIT_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_STDERR_BYTES,
    )?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "git log failed for '{range_label}': {}",
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_git_log_metrics(&stdout, &range_label, non_doc_loc))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into Unix epoch seconds.
pub fn parse_iso8601_utc(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.len() < 20 || !s.ends_with('Z') {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u64 = s.get(11..13)?.parse().ok()?;
    let min: u64 = s.get(14..16)?.parse().ok()?;
    let sec: u64 = s.get(17..19)?.parse().ok()?;

    if year < 1970 || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }

    let mut total_days: u64 = 0;
    for y in 1970..year {
        total_days = total_days.saturating_add(if is_leap_year(y) { 366 } else { 365 });
    }
    for m in 1..month {
        total_days = total_days.saturating_add(u64::from(days_in_month(year, m)?));
    }
    total_days = total_days.saturating_add(u64::from(day.saturating_sub(1)));

    Some(
        total_days
            .saturating_mul(86_400)
            .saturating_add(hour.saturating_mul(3_600))
            .saturating_add(min.saturating_mul(60))
            .saturating_add(sec),
    )
}

/// Extracts quoted string values for a given JSON key across a flat/array JSON payload.
fn extract_json_string_values(json: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let mut values = Vec::new();
    let mut rest = json;

    while let Some(pos) = rest.find(&needle) {
        let after_key = &rest[pos + needle.len()..];
        let trimmed = after_key.trim_start();
        let Some(after_colon) = trimmed.strip_prefix(':') else {
            rest = after_key;
            continue;
        };
        let val_start = after_colon.trim_start();
        let Some(after_quote) = val_start.strip_prefix('"') else {
            rest = val_start;
            continue;
        };
        let mut out = String::new();
        let mut escaped = false;
        let mut consumed = 0usize;
        let mut found_end = false;
        for (idx, ch) in after_quote.char_indices() {
            consumed = idx + ch.len_utf8();
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                found_end = true;
                break;
            } else {
                out.push(ch);
            }
        }
        if found_end {
            values.push(out);
            rest = &after_quote[consumed..];
        } else {
            break;
        }
    }

    values
}

/// Splits a top-level JSON array of flat objects into individual `{...}` slices.
fn split_json_objects(json: &str) -> Vec<&str> {
    let mut objects = Vec::new();
    let mut depth: usize = 0;
    let mut start: Option<usize> = None;
    let mut in_string = false;
    let mut escaped = false;

    for (idx, ch) in json.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth = depth.saturating_add(1);
            }
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0
                    && let Some(s) = start.take()
                {
                    objects.push(&json[s..=idx]);
                }
            }
            _ => {}
        }
    }

    objects
}

fn run_gh_json(repo_root: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("gh");
    cmd.current_dir(repo_root).args(args);
    let output = run_command_bounded(&mut cmd, GH_TIMEOUT, MAX_GH_STDOUT_BYTES, MAX_STDERR_BYTES)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "gh exited {:?}: {}",
            output.status.code(),
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Queries optional GitHub guardrails (`Bug` reopen rate, `audit-main`, `ci.yml` p95).
pub fn collect_github_guardrails(repo_root: &Path, offline: bool) -> GithubGuardrails {
    if offline {
        return GithubGuardrails::offline();
    }

    let mut errors = Vec::new();
    let mut closed_bugs: Option<u64> = None;
    let mut reopened_bugs: Option<u64> = None;
    let mut reopened_rate: Option<f64> = None;

    match run_gh_json(
        repo_root,
        &[
            "issue",
            "list",
            "--label",
            "Bug",
            "--state",
            "closed",
            "--limit",
            "100",
            "--json",
            "number,state,stateReason",
        ],
    ) {
        Ok(json) => {
            let objects = split_json_objects(&json);
            let closed = u64::try_from(objects.len()).unwrap_or(0);
            let reopened = objects
                .iter()
                .filter(|obj| {
                    extract_json_string_values(obj, "stateReason")
                        .first()
                        .is_some_and(|r| r.eq_ignore_ascii_case("REOPENED"))
                })
                .count() as u64;
            closed_bugs = Some(closed);
            reopened_bugs = Some(reopened);
            reopened_rate = Some(rate_per_100(reopened, closed));
        }
        Err(err) => errors.push(format!("bugs: {err}")),
    }

    let mut audit_total: Option<u64> = None;
    let mut audit_open: Option<u64> = None;
    match run_gh_json(
        repo_root,
        &[
            "issue",
            "list",
            "--search",
            "audit-main in:title",
            "--state",
            "all",
            "--limit",
            "100",
            "--json",
            "number,state",
        ],
    ) {
        Ok(json) => {
            let objects = split_json_objects(&json);
            let total = u64::try_from(objects.len()).unwrap_or(0);
            let open = objects
                .iter()
                .filter(|obj| {
                    extract_json_string_values(obj, "state")
                        .first()
                        .is_some_and(|s| s.eq_ignore_ascii_case("OPEN"))
                })
                .count() as u64;
            audit_total = Some(total);
            audit_open = Some(open);
        }
        Err(err) => errors.push(format!("audit-main: {err}")),
    }

    let mut ci_runs_sampled: Option<u64> = None;
    let mut ci_p95: Option<u64> = None;
    match run_gh_json(
        repo_root,
        &[
            "run",
            "list",
            "--workflow",
            "ci.yml",
            "--limit",
            "20",
            "--json",
            "createdAt,updatedAt,conclusion,status",
        ],
    ) {
        Ok(json) => {
            let mut durations = Vec::new();
            for obj in split_json_objects(&json) {
                let status = extract_json_string_values(obj, "status");
                if status
                    .first()
                    .is_some_and(|s| !s.eq_ignore_ascii_case("completed"))
                {
                    continue;
                }
                let created = extract_json_string_values(obj, "createdAt")
                    .into_iter()
                    .next()
                    .and_then(|s| parse_iso8601_utc(&s));
                let updated = extract_json_string_values(obj, "updatedAt")
                    .into_iter()
                    .next()
                    .and_then(|s| parse_iso8601_utc(&s));
                if let (Some(c), Some(u)) = (created, updated) {
                    durations.push(u.saturating_sub(c));
                }
            }
            durations.sort_unstable();
            ci_runs_sampled = Some(u64::try_from(durations.len()).unwrap_or(0));
            ci_p95 = if durations.is_empty() {
                None
            } else {
                Some(percentile_u64(&durations, 95, 100))
            };
        }
        Err(err) => errors.push(format!("ci-runs: {err}")),
    }

    if closed_bugs.is_none() && audit_total.is_none() && ci_runs_sampled.is_none() {
        return GithubGuardrails::unavailable(errors.join("; "));
    }

    let status = if errors.is_empty() {
        "ok".to_owned()
    } else {
        "partial".to_owned()
    };
    let detail = if errors.is_empty() {
        None
    } else {
        Some(errors.join("; "))
    };
    GithubGuardrails {
        status,
        closed_bug_issues: closed_bugs,
        reopened_bug_issues: reopened_bugs,
        reopened_bug_rate_pct: reopened_rate,
        audit_main_bypass_issues: audit_total,
        audit_main_open_issues: audit_open,
        ci_runs_sampled,
        ci_tier1_p95_secs: ci_p95,
        detail,
    }
}

/// Collects the full Phase 4 metrics report.
pub fn collect_metrics(
    repo_root: &Path,
    opts: &MetricsOptions,
) -> Result<Phase4MetricsReport, String> {
    let loc = count_non_doc_loc(repo_root)?;
    let git = collect_git_metrics(repo_root, opts, loc.total_non_doc_loc)?;
    let github = collect_github_guardrails(repo_root, opts.offline);
    Ok(Phase4MetricsReport { loc, git, github })
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn json_opt_u64(val: Option<u64>) -> String {
    match val {
        Some(n) => n.to_string(),
        None => "null".to_owned(),
    }
}

fn json_opt_f64(val: Option<f64>) -> String {
    match val {
        Some(n) => format!("{n:.2}"),
        None => "null".to_owned(),
    }
}

fn json_opt_str(val: Option<&str>) -> String {
    match val {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_owned(),
    }
}

pub fn format_text_report(report: &Phase4MetricsReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Phase 4 TDD Metrics ({})", report.git.range_label);
    let _ = writeln!(
        out,
        "Non-doc LOC: {} ({} files; crates={}, tools={})",
        report.loc.total_non_doc_loc,
        report.loc.total_files,
        report.loc.crates_loc,
        report.loc.tools_loc
    );
    let _ = writeln!(
        out,
        "Landings: {} | fix commits: {} ({:.2}/100, {:.2}/10k LOC, {:+.2}% vs Phase 0A {:.2}/100)",
        report.git.total_landings,
        report.git.fix_commits,
        report.git.fix_per_100_landings,
        report.git.fix_per_10k_loc,
        report.git.fix_delta_vs_phase0a_pct,
        PHASE0A_FIX_PER_100
    );
    let _ = writeln!(
        out,
        "Tracked escaped defects: {} (Regressed-Commit={} + Revert={}; {:.2}/100, {:.2}/10k LOC, revert rate {:.2}%)",
        report.git.tracked_escaped_defects,
        report.git.regressed_commit_trailers,
        report.git.revert_commits,
        report.git.escaped_per_100_landings,
        report.git.escaped_per_10k_loc,
        report.git.revert_rate_pct
    );
    let _ = writeln!(
        out,
        "Lead time: p50={}s p95={}s",
        report.git.lead_time_p50_secs, report.git.lead_time_p95_secs
    );
    let _ = writeln!(
        out,
        "GitHub guardrails [{}]: closed_bugs={} reopened_bugs={} audit_main_total={} audit_main_open={} ci_runs={} ci_p95_s={}",
        report.github.status,
        json_opt_u64(report.github.closed_bug_issues),
        json_opt_u64(report.github.reopened_bug_issues),
        json_opt_u64(report.github.audit_main_bypass_issues),
        json_opt_u64(report.github.audit_main_open_issues),
        json_opt_u64(report.github.ci_runs_sampled),
        json_opt_u64(report.github.ci_tier1_p95_secs)
    );
    if let Some(detail) = &report.github.detail {
        let _ = writeln!(out, "GitHub note: {detail}");
    }
    out
}

pub fn format_json_report(report: &Phase4MetricsReport) -> String {
    format!(
        "{{\n  \"range\": \"{}\",\n  \"phase0a_baseline\": \"{PHASE0A_BASELINE_COMMIT}\",\n  \"phase0a_fix_per_100\": {PHASE0A_FIX_PER_100:.2},\n  \"loc\": {{\n    \"total_files\": {},\n    \"total_non_doc_loc\": {},\n    \"crates_loc\": {},\n    \"tools_loc\": {}\n  }},\n  \"git\": {{\n    \"total_landings\": {},\n    \"fix_commits\": {},\n    \"regressed_commit_trailers\": {},\n    \"revert_commits\": {},\n    \"tracked_escaped_defects\": {},\n    \"fix_per_100_landings\": {:.2},\n    \"fix_per_10k_loc\": {:.2},\n    \"escaped_per_100_landings\": {:.2},\n    \"escaped_per_10k_loc\": {:.2},\n    \"revert_rate_pct\": {:.2},\n    \"fix_delta_vs_phase0a_pct\": {:.2},\n    \"lead_time_p50_secs\": {},\n    \"lead_time_p95_secs\": {}\n  }},\n  \"github\": {{\n    \"status\": \"{}\",\n    \"closed_bug_issues\": {},\n    \"reopened_bug_issues\": {},\n    \"reopened_bug_rate_pct\": {},\n    \"audit_main_bypass_issues\": {},\n    \"audit_main_open_issues\": {},\n    \"ci_runs_sampled\": {},\n    \"ci_tier1_p95_secs\": {},\n    \"detail\": {}\n  }}\n}}\n",
        json_escape(&report.git.range_label),
        report.loc.total_files,
        report.loc.total_non_doc_loc,
        report.loc.crates_loc,
        report.loc.tools_loc,
        report.git.total_landings,
        report.git.fix_commits,
        report.git.regressed_commit_trailers,
        report.git.revert_commits,
        report.git.tracked_escaped_defects,
        report.git.fix_per_100_landings,
        report.git.fix_per_10k_loc,
        report.git.escaped_per_100_landings,
        report.git.escaped_per_10k_loc,
        report.git.revert_rate_pct,
        report.git.fix_delta_vs_phase0a_pct,
        report.git.lead_time_p50_secs,
        report.git.lead_time_p95_secs,
        json_escape(&report.github.status),
        json_opt_u64(report.github.closed_bug_issues),
        json_opt_u64(report.github.reopened_bug_issues),
        json_opt_f64(report.github.reopened_bug_rate_pct),
        json_opt_u64(report.github.audit_main_bypass_issues),
        json_opt_u64(report.github.audit_main_open_issues),
        json_opt_u64(report.github.ci_runs_sampled),
        json_opt_u64(report.github.ci_tier1_p95_secs),
        json_opt_str(report.github.detail.as_deref()),
    )
}

pub fn format_markdown_report(report: &Phase4MetricsReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "| Metric | Measured Value |");
    let _ = writeln!(out, "| :--- | :--- |");
    let _ = writeln!(out, "| Window / range | `{}` |", report.git.range_label);
    let _ = writeln!(
        out,
        "| Non-doc LOC (`crates/` + `tools/`) | `{}` (`{}` files; `crates={}`, `tools={}`) |",
        report.loc.total_non_doc_loc,
        report.loc.total_files,
        report.loc.crates_loc,
        report.loc.tools_loc
    );
    let _ = writeln!(
        out,
        "| Non-merge landings | `{}` |",
        report.git.total_landings
    );
    let _ = writeln!(
        out,
        "| `fix` commits | `{}` (`{:.2}` per `100` landings, `{:.2}` per `10k` non-doc LOC) |",
        report.git.fix_commits, report.git.fix_per_100_landings, report.git.fix_per_10k_loc
    );
    let _ = writeln!(
        out,
        "| `fix` rate change vs. Phase 0A (`{PHASE0A_FIX_PER_100:.2}/100`) | `{:+.2}%` |",
        report.git.fix_delta_vs_phase0a_pct
    );
    let _ = writeln!(
        out,
        "| `Regressed-Commit:` trailers | `{}` |",
        report.git.regressed_commit_trailers
    );
    let _ = writeln!(
        out,
        "| Revert commits | `{}` (`{:.2}%` revert rate) |",
        report.git.revert_commits, report.git.revert_rate_pct
    );
    let _ = writeln!(
        out,
        "| Tracked escaped defects (`Regressed-Commit` + `Revert`) | `{}` (`{:.2}` per `100` landings, `{:.2}` per `10k` non-doc LOC) |",
        report.git.tracked_escaped_defects,
        report.git.escaped_per_100_landings,
        report.git.escaped_per_10k_loc
    );
    let _ = writeln!(
        out,
        "| Lead time (`ct - at`) | `p50={}s`, `p95={}s` |",
        report.git.lead_time_p50_secs, report.git.lead_time_p95_secs
    );
    let _ = writeln!(
        out,
        "| GitHub guardrails status | `{}` |",
        report.github.status
    );
    if let Some(closed) = report.github.closed_bug_issues {
        let reopened = report.github.reopened_bug_issues.unwrap_or(0);
        let rate = report.github.reopened_bug_rate_pct.unwrap_or(0.0);
        let _ = writeln!(
            out,
            "| `Bug` issues (closed / reopened) | `{closed}` / `{reopened}` (`{rate:.2}%` reopen rate) |"
        );
    }
    if let Some(total) = report.github.audit_main_bypass_issues {
        let open = report.github.audit_main_open_issues.unwrap_or(0);
        let _ = writeln!(
            out,
            "| `audit-main.yml` bypass issues (total / open) | `{total}` / `{open}` |"
        );
    }
    if let Some(sampled) = report.github.ci_runs_sampled {
        let p95 = match report.github.ci_tier1_p95_secs {
            Some(s) => format!("{s}s"),
            None => "n/a".to_owned(),
        };
        let _ = writeln!(
            out,
            "| `ci.yml` sampled runs / p95 duration | `{sampled}` / `{p95}` |"
        );
    }
    if let Some(detail) = &report.github.detail {
        let _ = writeln!(out, "| GitHub note | {detail} |");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_code_lines_strips_blanks_and_comments() {
        let rust_src = "\
// header comment

/* multi-line
   block comment */
pub fn ok() -> &'static str { /* inline */
    \"// not a comment\"
}
";
        assert_eq!(count_code_lines_in_str(rust_src, false), 3);

        let sql_src = "\
-- sql comment
SELECT 1; /* block */
   -- indented comment
";
        assert_eq!(count_code_lines_in_str(sql_src, true), 1);
    }

    #[test]
    fn parse_git_log_metrics_classifies_commits_and_percentiles() {
        let raw = concat!(
            "aaa\x1f100\x1f110\x1ffix(store): prevent leak\x1fbody\nRegressed-Commit: deadbeef\n\x1e",
            "bbb\x1f200\x1f250\x1ffix: tighten check\x1fplain body\x1e",
            "ccc\x1f300\x1f400\x1fRevert \"feat: risky change\"\x1f\x1e",
            "ddd\x1f400\x1f405\x1ffeat(ui): add panel\x1f\x1e",
            "eee\x1f500\x1f520\x1fdocs: update readme\x1f\x1e",
        );
        let m = parse_git_log_metrics(raw, "base..HEAD", 10_000);
        assert_eq!(m.total_landings, 5);
        assert_eq!(m.fix_commits, 2);
        assert_eq!(m.regressed_commit_trailers, 1);
        assert_eq!(m.revert_commits, 1);
        assert_eq!(m.tracked_escaped_defects, 2);
        assert!((m.fix_per_100_landings - 40.0).abs() < 0.01);
        assert!((m.fix_per_10k_loc - 2.0).abs() < 0.01);
        assert!((m.escaped_per_100_landings - 40.0).abs() < 0.01);
        assert!((m.revert_rate_pct - 20.0).abs() < 0.01);
        // sorted lead times: [5, 10, 20, 50, 100]
        assert_eq!(m.lead_time_p50_secs, 20);
        assert_eq!(m.lead_time_p95_secs, 100);
        assert!(m.fix_delta_vs_phase0a_pct > 90.0);
    }

    #[test]
    fn parse_iso8601_utc_validates_dates() {
        assert_eq!(parse_iso8601_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601_utc("1970-01-02T01:02:03Z"), Some(90_123));
        assert_eq!(
            parse_iso8601_utc("2024-02-29T00:00:00Z"),
            Some(1_709_164_800)
        );
        assert_eq!(parse_iso8601_utc("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_iso8601_utc("not-a-timestamp"), None);
    }

    #[test]
    fn renderers_emit_expected_fields() {
        let report = Phase4MetricsReport {
            loc: LocReport {
                total_files: 10,
                total_non_doc_loc: 1000,
                crates_loc: 800,
                tools_loc: 200,
            },
            git: GitMetrics {
                range_label: "a..b".to_owned(),
                total_landings: 20,
                fix_commits: 2,
                regressed_commit_trailers: 1,
                revert_commits: 0,
                tracked_escaped_defects: 1,
                fix_per_100_landings: 10.0,
                fix_per_10k_loc: 20.0,
                escaped_per_100_landings: 5.0,
                escaped_per_10k_loc: 10.0,
                revert_rate_pct: 0.0,
                fix_delta_vs_phase0a_pct: -51.74,
                lead_time_p50_secs: 10,
                lead_time_p95_secs: 45,
            },
            github: GithubGuardrails::offline(),
        };
        let text = format_text_report(&report);
        assert!(text.contains("Non-doc LOC: 1000"));
        let json = format_json_report(&report);
        assert!(json.contains("\"total_non_doc_loc\": 1000"));
        assert!(json.contains("\"status\": \"offline\""));
        let md = format_markdown_report(&report);
        assert!(md.contains("| Non-merge landings | `20` |"));
    }
}
