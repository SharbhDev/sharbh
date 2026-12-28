use crate::lock::{FlowLock, now_epoch_secs, read_regular_utf8_capped};
use crate::worktree::{
    GH_CMD_TIMEOUT, GIT_CMD_TIMEOUT, MAX_CMD_STDERR_BYTES, MAX_CMD_STDOUT_BYTES, PROBE_CMD_TIMEOUT,
    common_git_dir, git_output, git_output_user_scope, hardened_git_cmd, primary_worktree_path,
    read_meta_field, run_command_bounded,
};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

pub const REQUIRED_SHARBH_EMAIL: &str = "sarvex.jatasra@gmail.com";

pub const REQUIRED_CITIER1_JOBS: &[&str] = &["ubuntu-latest", "supply-chain"];

pub const ALLOWED_SKIPPED_JOBS: &[&str] = &[
    "macos-latest",
    "windows-latest",
    "pqc-archive (ubuntu-latest)",
    "pqc-archive (macos-latest)",
    "track-b-sn (ubuntu-latest)",
    "track-b-sn (macos-latest)",
    "android-native-check",
    "native-live-gateway-e2e",
    "live-daemon-e2e",
    "apple-xcframework-and-ios",
    "tdd-replay",
];

const IDENTITY_OVERRIDE_VARS: &[&str] = &["GIT_CONFIG_PARAMETERS"];

const IDENTITY_OVERRIDE_CONFIG_KEYS: &[&str] = &[
    "user.name",
    "user.email",
    "user.signingkey",
    "author.name",
    "author.email",
    "committer.name",
    "committer.email",
    "commit.gpgsign",
    "core.hookspath",
    "include.path",
];

const SECRET_PREFIXES: &[(&str, &str)] = &[
    ("Bearer ", "Bearer [REDACTED]"),
    ("SRX-PQC-WRAP1:", "SRX-PQC-WRAP1:[REDACTED]"),
    ("SRX-PQC-SK1:", "SRX-PQC-SK1:[REDACTED]"),
    ("github_pat_", "github_pat_[REDACTED]"),
    ("glpat-", "glpat-[REDACTED]"),
    ("sk-proj-", "sk-proj-[REDACTED]"),
    ("sk-ant-", "sk-ant-[REDACTED]"),
    ("sk-live-", "sk-live-[REDACTED]"),
    ("sk_live_", "sk_live_[REDACTED]"),
    ("rk_live_", "rk_live_[REDACTED]"),
    ("ghp_", "ghp_[REDACTED]"),
    ("gho_", "gho_[REDACTED]"),
    ("ghs_", "ghs_[REDACTED]"),
    ("ghu_", "ghu_[REDACTED]"),
    ("ghr_", "ghr_[REDACTED]"),
    ("npm_", "npm_[REDACTED]"),
    ("hf_", "hf_[REDACTED]"),
    ("AIza", "AIza[REDACTED]"),
    ("xoxb-", "xoxb-[REDACTED]"),
    ("xoxp-", "xoxp-[REDACTED]"),
    ("xoxa-", "xoxa-[REDACTED]"),
    ("xoxs-", "xoxs-[REDACTED]"),
    ("xoxe-", "xoxe-[REDACTED]"),
    ("AKIA", "AKIA[REDACTED]"),
    ("ASIA", "ASIA[REDACTED]"),
    ("sk-", "sk-[REDACTED]"),
];

fn find_private_key_header_end(after_begin: &str) -> Option<usize> {
    for marker in ["PRIVATE KEY-----", "PRIVATE KEY BLOCK-----"] {
        if let Some(pos) = after_begin.find(marker) {
            return Some(pos + marker.len());
        }
    }
    None
}

/// Detect high-confidence private key blocks and API token prefixes without email/variable PII false positives.
pub fn scan_credentials(input: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut cursor = input;
    while let Some(begin) = cursor.find("-----BEGIN ") {
        let after_begin = &cursor[begin..];
        if let Some(head_end) = find_private_key_header_end(after_begin) {
            hits.push("Private key block detected".to_owned());
            cursor = &after_begin[head_end..];
            continue;
        }
        cursor = &after_begin["-----BEGIN ".len()..];
    }

    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < input.len() {
        let rest = &input[i..];
        let at_boundary = i == 0
            || !matches!(
                bytes[i - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'
            );
        if at_boundary {
            for &(prefix, _) in SECRET_PREFIXES {
                if let Some(after) = rest.strip_prefix(prefix) {
                    let body_len = after
                        .char_indices()
                        .take_while(|&(_, c)| {
                            !c.is_whitespace()
                                && !matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '&')
                        })
                        .map(|(idx, c)| idx + c.len_utf8())
                        .last()
                        .unwrap_or(0);
                    if body_len > 0 {
                        hits.push(format!("Credential prefix '{prefix}' detected"));
                        i += prefix.len() + body_len;
                        break;
                    }
                }
            }
        }
        if let Some(ch) = rest.chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

/// Redact common API tokens, private keys, and credentials per K-INV-12.
pub fn redact_secrets(input: &str) -> String {
    let mut pem_scrubbed = String::with_capacity(input.len());
    let mut cursor = input;
    while let Some(begin) = cursor.find("-----BEGIN ") {
        pem_scrubbed.push_str(&cursor[..begin]);
        let after_begin = &cursor[begin..];
        if let Some(head_end) = find_private_key_header_end(after_begin) {
            let body = &after_begin[head_end..];
            if let Some(end_marker) = body.find("-----END ")
                && let Some(end_tail) = body[end_marker..].find("-----")
                && let Some(final_dash) = body[end_marker + end_tail + 5..].find("-----")
            {
                pem_scrubbed.push_str("[REDACTED PRIVATE KEY]");
                cursor = &body[end_marker + end_tail + 5 + final_dash + 5..];
                continue;
            }
            pem_scrubbed.push_str("[REDACTED PRIVATE KEY]");
            cursor = "";
            break;
        }
        pem_scrubbed.push_str("-----BEGIN ");
        cursor = &after_begin["-----BEGIN ".len()..];
    }
    pem_scrubbed.push_str(cursor);
    let input = pem_scrubbed.as_str();

    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < input.len() {
        let rest = &input[i..];
        let at_boundary = i == 0
            || !matches!(
                bytes[i - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'
            );
        let mut matched = false;
        if at_boundary {
            for &(prefix, replacement) in SECRET_PREFIXES {
                if let Some(after) = rest.strip_prefix(prefix) {
                    let body_len = after
                        .char_indices()
                        .take_while(|&(_, c)| {
                            !c.is_whitespace()
                                && !matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '&')
                        })
                        .map(|(idx, c)| idx + c.len_utf8())
                        .last()
                        .unwrap_or(0);
                    if body_len > 0 {
                        out.push_str(replacement);
                        i += prefix.len() + body_len;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched && let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Escape a UTF-8 string strictly for RFC-8259 JSON string literals.
pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    Allow,
    Deny { reason: String },
}

/// Evaluate best-effort PreToolUse checkout guard.
/// Never claims fail-closed Cedar security on BYO CLI harnesses.
pub fn eval_hook_guard(
    repo: &Path,
    target_path: Option<&Path>,
    session_id: Option<&str>,
    guard_primary: bool,
) -> GuardDecision {
    let Some(target) = target_path else {
        return GuardDecision::Allow;
    };
    let canonical_target = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());

    // 1. Check whether target lives inside another session's locked worktree.
    if let Some(wt_root) = find_worktree_meta_ancestor(&canonical_target)
        && let Some(owner) = read_meta_field(&wt_root, "owner")
    {
        let current = session_id.unwrap_or("");
        if !owner.is_empty() && owner != "unassigned" && !current.is_empty() && owner != current {
            return GuardDecision::Deny {
                reason: format!(
                    "Target {} belongs to active worktree owner '{owner}'. Create your own worktree with `cargo xtask flow start <slug>`.",
                    canonical_target.display()
                ),
            };
        }
    }

    // 2. Optionally guard direct writes to the primary main checkout.
    if guard_primary && let Ok(primary) = primary_worktree_path(repo) {
        let canonical_primary = std::fs::canonicalize(&primary).unwrap_or(primary);
        if canonical_target.starts_with(&canonical_primary)
            && !is_under_git_metadata(&canonical_target, &canonical_primary)
        {
            return GuardDecision::Deny {
                reason: format!(
                    "Direct writes to primary checkout {} are blocked while SRX_FLOW_GUARD=1. Use `cargo xtask flow start <slug>`.",
                    canonical_primary.display()
                ),
            };
        }
    }

    GuardDecision::Allow
}

pub fn format_guard_output(runtime: &str, decision: &GuardDecision) -> (i32, String) {
    match decision {
        GuardDecision::Allow => {
            if runtime == "antigravity" {
                (0, "{}".to_owned())
            } else {
                (0, String::new())
            }
        }
        GuardDecision::Deny { reason } => {
            if runtime == "antigravity" {
                let escaped = escape_json_str(reason);
                (
                    0,
                    format!("{{\"decision\":\"deny\",\"reason\":\"{escaped}\"}}"),
                )
            } else {
                (2, format!("DENY: {reason}"))
            }
        }
    }
}

/// Check env vars and identity for commits.
/// Explicitly allows XDG_CONFIG_HOME, GIT_CONFIG_NOSYSTEM, and GIT_CONFIG_GLOBAL
/// so desktop dotfiles, CI isolation, and srx-vcs subprocesses stay compatible.
pub fn check_commit_env_with<F>(
    repo: &Path,
    require_worktree: bool,
    get_env: F,
) -> Result<(), String>
where
    F: Fn(&str) -> Option<String>,
{
    for var in IDENTITY_OVERRIDE_VARS {
        if let Some(val) = get_env(var)
            && !val.trim().is_empty()
        {
            return Err(format!(
                "IDENTITY_OVERRIDE: unset {var} before committing. Use repo-local git config instead."
            ));
        }
    }

    // Fail closed when repo-local user.email is missing or empty.
    let repo_email = git_output(repo, &["config", "--get", "user.email"])
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if repo_email.is_empty() {
        return Err(
            "user.email is missing or empty. Run `git config user.email <your-email>`.".to_owned(),
        );
    }

    // Enforce founder email strictly when user.signingkey matches the founder entry in .srx/allowed_signers.
    let using_founder_key = is_using_founder_signing_key(repo);
    if using_founder_key && repo_email != REQUIRED_SHARBH_EMAIL {
        return Err(format!(
            "user.email is '{repo_email}'; expected '{REQUIRED_SHARBH_EMAIL}' for the founder signing key."
        ));
    }

    // Git exports GIT_AUTHOR_EMAIL / GIT_COMMITTER_EMAIL into pre-commit hooks from repo config.
    // Fail closed on whitespace-only values or spoofed overrides disagreeing with user.email.
    let expected_email = if using_founder_key {
        REQUIRED_SHARBH_EMAIL
    } else {
        repo_email.as_str()
    };
    for var in ["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL", "EMAIL"] {
        if let Some(val) = get_env(var) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "IDENTITY_OVERRIDE: {var} is empty or whitespace-only."
                ));
            }
            if trimmed != expected_email {
                return Err(format!(
                    "IDENTITY_OVERRIDE: {var} is '{trimmed}'; expected '{expected_email}'."
                ));
            }
        }
    }

    if let Some(count_raw) = get_env("GIT_CONFIG_COUNT") {
        let count = count_raw
            .trim()
            .parse::<usize>()
            .map_err(|_| "IDENTITY_OVERRIDE: invalid GIT_CONFIG_COUNT value.".to_owned())?;
        if count > 256 {
            return Err("IDENTITY_OVERRIDE: GIT_CONFIG_COUNT exceeds limit.".to_owned());
        }
        for i in 0..count {
            let key_var = format!("GIT_CONFIG_KEY_{i}");
            if let Some(key) = get_env(&key_var) {
                let lower = key.trim().to_ascii_lowercase();
                if IDENTITY_OVERRIDE_CONFIG_KEYS.contains(&lower.as_str())
                    || (lower.starts_with("includeif.") && lower.ends_with(".path"))
                {
                    return Err(format!(
                        "IDENTITY_OVERRIDE: {key_var} overrides '{key}'. Remove the override."
                    ));
                }
            }
        }
    }

    if require_worktree {
        let top = git_output(repo, &["rev-parse", "--show-toplevel"])?;
        let primary = primary_worktree_path(repo)?;
        let c_top = std::fs::canonicalize(PathBuf::from(top.trim()))
            .unwrap_or_else(|_| PathBuf::from(top.trim()));
        let c_pri = std::fs::canonicalize(&primary).unwrap_or(primary);
        if c_top == c_pri {
            return Err(
                "Direct commits in the primary checkout are blocked. Run `cargo xtask flow start <slug>`."
                    .to_owned(),
            );
        }
    }

    Ok(())
}

const MAX_SIGNING_KEY_FILE_BYTES: u64 = 64 * 1024;

fn founder_signing_key_matches(signers_path: &Path, signing_key: &str) -> bool {
    let key = signing_key.trim();
    if key.is_empty() {
        return false;
    }
    let Ok(signers) = read_regular_utf8_capped(signers_path, MAX_SIGNING_KEY_FILE_BYTES) else {
        return false;
    };
    let key_payload = if let Some(b64) = key.split_whitespace().nth(1) {
        b64.to_owned()
    } else {
        let expanded = if let Some(rest) = key.strip_prefix("~/") {
            env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(rest))
                .unwrap_or_else(|| PathBuf::from(key))
        } else {
            PathBuf::from(key)
        };
        let pub_path = if expanded.extension().is_some_and(|e| e == "pub") {
            expanded
        } else {
            PathBuf::from(format!("{}.pub", expanded.display()))
        };
        let Ok(pub_text) = read_regular_utf8_capped(&pub_path, MAX_SIGNING_KEY_FILE_BYTES) else {
            return false;
        };
        let Some(b64) = pub_text.split_whitespace().nth(1) else {
            return false;
        };
        b64.to_owned()
    };
    signers.lines().any(|line| {
        let t = line.trim();
        !t.starts_with('#') && t.contains("sarvex@sharbh") && t.contains(&key_payload)
    })
}

/// Report whether the effective `user.signingkey` is the founder key in `.srx/allowed_signers`.
///
/// The read keeps the user global config in scope, because the rules keep `user.signingkey` in
/// `~/.gitconfig` and a plain `git commit` signs with that key. A repo-local read misses it.
fn is_using_founder_signing_key(repo: &Path) -> bool {
    let Ok(signing_key) = git_output_user_scope(repo, &["config", "--get", "user.signingkey"])
    else {
        return false;
    };
    founder_signing_key_matches(&repo.join(".srx/allowed_signers"), &signing_key)
}

pub fn check_commit_env(repo: &Path, require_worktree: bool) -> Result<(), String> {
    check_commit_env_with(repo, require_worktree, |k| env::var(k).ok())
}

fn is_zero_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.bytes().all(|b| b == b'0')
}

fn split_json_objects(raw: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    let mut start: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'{' {
            if depth == 0 {
                start = Some(i);
            }
            depth += 1;
        } else if b == b'}' {
            if depth == 0 {
                return Err("malformed JSON check-runs payload: unmatched '}'".to_owned());
            }
            depth -= 1;
            if depth == 0
                && let Some(s) = start.take()
            {
                out.push(&raw[s..=i]);
            }
        }
        i += 1;
    }
    if depth != 0 || in_str {
        return Err("malformed JSON check-runs payload: truncated object".to_owned());
    }
    Ok(out)
}

/// Evaluate paginated GitHub `check-runs` JSON output fail-closed against `REQUIRED_CITIER1_JOBS`.
pub fn evaluate_check_runs_json(raw_paginated: &str) -> Result<(), String> {
    let trimmed = raw_paginated.trim();
    if trimmed.is_empty() {
        return Err("empty check-runs response from gh api.".to_owned());
    }
    let pages = split_json_objects(trimmed)?;
    if pages.is_empty() {
        return Err("no JSON objects found in gh api check-runs response.".to_owned());
    }
    let mut jobs: BTreeMap<String, (String, String)> = BTreeMap::new();
    for page in pages {
        let parsed = crate::json::parse_json(page)
            .map_err(|e| format!("failed to parse check-runs JSON: {e}"))?;
        let Some(runs) = parsed.get_array("check_runs") else {
            return Err("check-runs payload missing 'check_runs' array.".to_owned());
        };
        for run in runs {
            let name = run.get_str("name").unwrap_or("").to_owned();
            let status = run.get_str("status").unwrap_or("").to_owned();
            let conclusion = run.get_str("conclusion").unwrap_or("").to_owned();
            if name.is_empty() {
                continue;
            }
            jobs.insert(name, (status, conclusion));
        }
    }
    if jobs.is_empty() {
        return Err("no check runs recorded for staging tip.".to_owned());
    }
    for (name, (status, conclusion)) in &jobs {
        if status != "completed" {
            return Err(format!(
                "check run '{name}' is not completed (status={status})."
            ));
        }
        if conclusion == "success" {
            continue;
        }
        if conclusion == "skipped" && ALLOWED_SKIPPED_JOBS.contains(&name.as_str()) {
            continue;
        }
        return Err(format!(
            "check run '{name}' did not pass (conclusion={conclusion})."
        ));
    }
    for &req in REQUIRED_CITIER1_JOBS {
        match jobs.get(req) {
            Some((status, conclusion)) if status == "completed" && conclusion == "success" => {}
            Some((status, conclusion)) => {
                return Err(format!(
                    "required CiTier 1 job '{req}' did not succeed (status={status}, conclusion={conclusion})."
                ));
            }
            None => {
                return Err(format!(
                    "required CiTier 1 job '{req}' is missing on staging tip."
                ));
            }
        }
    }
    Ok(())
}

fn is_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn ls_remote_staging_tip(repo: &Path) -> Result<String, String> {
    let mut cmd = hardened_git_cmd(repo);
    cmd.args(["ls-remote", "origin", crate::queue::VERIFIED_REF]);
    let out = run_command_bounded(
        &mut cmd,
        None,
        GIT_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("failed to query remote staging ref: {e}"))?;
    if !out.status.success() {
        let stderr = redact_secrets(&String::from_utf8_lossy(&out.stderr));
        return Err(format!("git ls-remote failed: {}", stderr.trim()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let tip = text
        .lines()
        .find_map(|line| line.split_whitespace().next())
        .unwrap_or("")
        .to_owned();
    if !is_hex_oid(&tip) {
        return Err(format!(
            "remote {} is missing or invalid; run `cargo xtask flow stage-push` first.",
            crate::queue::VERIFIED_REF
        ));
    }
    Ok(tip)
}

fn fetch_check_runs_via_gh(repo: &Path, staging_tip: &str) -> Result<String, String> {
    let target = crate::issue::resolve_target_repo(repo, None)?;
    let ep = format!("repos/{target}/commits/{staging_tip}/check-runs");
    let mut cmd = Command::new("gh");
    cmd.args(["api", "--paginate", &ep]);
    let out = run_command_bounded(
        &mut cmd,
        None,
        GH_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("failed to invoke gh api (fail-closed): {e}"))?;
    if !out.status.success() {
        let stderr = redact_secrets(&String::from_utf8_lossy(&out.stderr));
        return Err(format!(
            "gh api check-runs failed (fail-closed): {}",
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Validate `pre-push` hook stdin lines with injectable environment and remote lookups.
pub fn check_pre_push_with<FEnv, FLsRemote, FGh>(
    repo: &Path,
    stdin_text: &str,
    env_get: FEnv,
    ls_remote: FLsRemote,
    fetch_checks: FGh,
) -> Result<(), String>
where
    FEnv: Fn(&str) -> Option<String>,
    FLsRemote: Fn(&Path) -> Result<String, String>,
    FGh: Fn(&Path, &str) -> Result<String, String>,
{
    check_commit_env_with(repo, false, &env_get)?;
    let stage_push_env = env_get("SRX_STAGE_PUSH").as_deref() == Some("1");
    for line in stdin_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let local_ref = cols[0];
        let local_oid = cols[1];
        let remote_ref = cols[2];
        let remote_oid = cols[3];

        // Legacy local staging namespace is unconditionally blocked from remote push.
        if remote_ref.starts_with("refs/refinery/staging/")
            || local_ref.starts_with("refs/refinery/staging/")
        {
            return Err(format!(
                "Pushing legacy staging ref ({local_ref} -> {remote_ref}) is blocked."
            ));
        }
        if remote_ref == crate::queue::VERIFIED_REF {
            let lock_held = common_git_dir(repo)
                .map(|common| FlowLock::is_held(&common))
                .unwrap_or(false);
            if !stage_push_env && !lock_held {
                return Err(format!(
                    "Direct push to {} is blocked. Run `cargo xtask flow stage-push` instead.",
                    crate::queue::VERIFIED_REF
                ));
            }
            if is_zero_oid(local_oid) {
                return Err(format!(
                    "Deletion of {} is blocked by pre-push guard.",
                    crate::queue::VERIFIED_REF
                ));
            }
            continue;
        }
        if remote_ref.starts_with("refs/heads/refinery/")
            || local_ref.starts_with("refs/heads/refinery/")
        {
            return Err(format!(
                "Pushing Refinery ref ({local_ref} -> {remote_ref}) is blocked. Use `cargo xtask flow stage-push` or `promote-execute`."
            ));
        }
        if remote_ref != "refs/heads/main" {
            continue;
        }
        if is_zero_oid(local_oid) {
            return Err("Deletion of refs/heads/main is blocked by pre-push guard.".to_owned());
        }
        if !is_zero_oid(remote_oid) {
            let mut ff_cmd = hardened_git_cmd(repo);
            ff_cmd.args(["merge-base", "--is-ancestor", remote_oid, local_oid]);
            let ff_ok = run_command_bounded(
                &mut ff_cmd,
                None,
                GIT_CMD_TIMEOUT,
                4_096,
                MAX_CMD_STDERR_BYTES,
            )
            .map(|o| o.status.success())
            .unwrap_or(false);
            if !ff_ok {
                return Err(
                    "Non-fast-forward push to refs/heads/main is blocked. Rebase onto origin/main first."
                        .to_owned(),
                );
            }
        }

        let enforce_staging = env_get("SRX_STAGING_PRE_PUSH").as_deref() == Some("enforce");
        let staging_check: Result<(), String> = (|| {
            let staging_tip = ls_remote(repo)?;
            if !is_hex_oid(&staging_tip) {
                return Err("remote staging tip is not a valid commit OID.".to_owned());
            }
            let local_tree = git_output(
                repo,
                &["rev-parse", "--verify", &format!("{local_oid}^{{tree}}")],
            )
            .map_err(|e| format!("failed to resolve local tree OID: {e}"))?
            .trim()
            .to_owned();
            let staging_tree = git_output(
                repo,
                &["rev-parse", "--verify", &format!("{staging_tip}^{{tree}}")],
            )
            .map_err(|_| {
                format!(
                    "remote staging tip {staging_tip} is not available locally; fetch origin refinery/verified first."
                )
            })?
            .trim()
            .to_owned();
            if local_tree != staging_tree {
                return Err(format!(
                    "local tree_oid ({local_tree}) does not match verified staging tree_oid ({staging_tree})."
                ));
            }
            if !is_zero_oid(remote_oid) {
                let local_parent =
                    git_output(repo, &["rev-parse", "--verify", &format!("{local_oid}^")])
                        .map_err(|e| format!("failed to resolve promoted commit parent: {e}"))?
                        .trim()
                        .to_owned();
                if local_parent != remote_oid {
                    return Err(format!(
                        "promoted base_oid ({local_parent}) does not match remote main ({remote_oid})."
                    ));
                }
                let mut anc_cmd = hardened_git_cmd(repo);
                anc_cmd.args(["merge-base", "--is-ancestor", remote_oid, &staging_tip]);
                let anc_ok = run_command_bounded(
                    &mut anc_cmd,
                    None,
                    GIT_CMD_TIMEOUT,
                    4_096,
                    MAX_CMD_STDERR_BYTES,
                )
                .map(|o| o.status.success())
                .unwrap_or(false);
                if !anc_ok {
                    return Err(format!(
                        "remote main ({remote_oid}) is not an ancestor of staging tip ({staging_tip})."
                    ));
                }
            }
            let checks_raw = fetch_checks(repo, &staging_tip)?;
            evaluate_check_runs_json(&checks_raw)
        })();
        if let Err(msg) = staging_check {
            if enforce_staging {
                return Err(msg);
            }
            eprintln!(
                "WARN [PRE-PUSH staging-warn-window]: {msg} (set SRX_STAGING_PRE_PUSH=enforce to fail closed)"
            );
        }
    }
    Ok(())
}

/// Validate `pre-push` hook stdin lines against force-push, deletion, and unverified `main` pushes.
pub fn check_pre_push(repo: &Path, stdin_text: &str) -> Result<(), String> {
    check_pre_push_with(
        repo,
        stdin_text,
        |k| env::var(k).ok(),
        ls_remote_staging_tip,
        fetch_check_runs_via_gh,
    )
}

/// Validate `reference-transaction` hook stdin lines during the `prepared` phase.
pub fn check_ref_transaction(phase: &str, stdin_text: &str) -> Result<(), String> {
    if phase != "prepared" {
        return Ok(());
    }
    for line in stdin_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let new_val = cols[1];
        let ref_name = cols[2];
        if ref_name == "refs/heads/main" && is_zero_oid(new_val) {
            return Err(
                "Deletion of refs/heads/main is blocked by reference-transaction guard.".to_owned(),
            );
        }
    }
    Ok(())
}

const MAX_GUARD_WALK_DEPTH: usize = 64;

fn any_rs_newer_than(dir: &Path, bin_mtime: SystemTime) -> bool {
    any_rs_newer_than_depth(dir, bin_mtime, 0)
}

fn any_rs_newer_than_depth(dir: &Path, bin_mtime: SystemTime, depth: usize) -> bool {
    if depth > MAX_GUARD_WALK_DEPTH {
        return true;
    }
    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            if any_rs_newer_than_depth(&path, bin_mtime, depth + 1) {
                return true;
            }
        } else if ft.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(meta) = std::fs::symlink_metadata(&path)
            && let Ok(mtime) = meta.modified()
            && mtime > bin_mtime
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `bin_path` exists and is at least as new as `Cargo.toml` and all `src/**/*.rs` files.
pub fn is_prebuilt_fresh(bin_path: &Path, crate_dir: &Path) -> bool {
    if !bin_path.is_file() {
        return false;
    }
    let Ok(bin_mtime) = std::fs::metadata(bin_path).and_then(|m| m.modified()) else {
        return false;
    };
    let manifest = crate_dir.join("Cargo.toml");
    if manifest.is_file()
        && let Ok(mtime) = std::fs::metadata(&manifest).and_then(|m| m.modified())
        && mtime > bin_mtime
    {
        return false;
    }
    let src_dir = crate_dir.join("src");
    !(src_dir.is_dir() && any_rs_newer_than(&src_dir, bin_mtime))
}

/// Parse `gh version X.Y.Z ...` into `(major, minor, patch)`.
pub fn parse_gh_semver(version_line: &str) -> Option<(u64, u64, u64)> {
    let token = version_line
        .split_whitespace()
        .find(|t| t.as_bytes().first().is_some_and(|b| b.is_ascii_digit()))?;
    let mut parts = token.trim_start_matches('v').split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch_raw = parts.next().unwrap_or("0");
    let patch_digits: String = patch_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let patch = patch_digits.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn run_doctor(repo: &Path) -> String {
    run_doctor_checked(repo).0
}

pub fn run_doctor_checked(repo: &Path) -> (String, bool) {
    let mut lines = Vec::new();
    let mut ok = true;
    let ts = now_epoch_secs();
    lines.push(format!("srx-flow doctor (epoch={ts})"));

    let mut gh_available = false;
    for tool in ["git", "cargo", "sccache", "gh"] {
        let mut ver_cmd = Command::new(tool);
        ver_cmd.arg("--version");
        let status = run_command_bounded(&mut ver_cmd, None, PROBE_CMD_TIMEOUT, 4_096, 4_096)
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("ok")
                    .to_owned()
            });
        match status {
            Some(ver) if tool == "gh" => match parse_gh_semver(&ver) {
                Some(v) if v >= (2, 65, 0) => {
                    gh_available = true;
                    lines.push(format!("  [ok] gh: {ver}"));
                }
                Some(v) => {
                    ok = false;
                    lines.push(format!(
                        "  [error] gh: {}.{}.{} < required 2.65.0 ({ver})",
                        v.0, v.1, v.2
                    ));
                }
                None => {
                    gh_available = true;
                    lines.push(format!("  [warn] gh: could not parse semver from '{ver}'"));
                }
            },
            Some(ver) => lines.push(format!("  [ok] {tool}: {ver}")),
            None if tool == "sccache" => {
                lines.push("  [info] sccache: not installed (optional Interop cache)".to_owned());
            }
            None if tool == "gh" => {
                lines.push(
                    "  [warn] gh: not installed (required for GitHub issue/PR commands)".to_owned(),
                );
            }
            None => {
                ok = false;
                lines.push(format!("  [missing] {tool}: not found on PATH"));
            }
        }
    }

    if gh_available {
        let mut auth_cmd = Command::new("gh");
        auth_cmd.args(["auth", "status"]);
        let auth_ok = run_command_bounded(
            &mut auth_cmd,
            None,
            PROBE_CMD_TIMEOUT,
            MAX_CMD_STDERR_BYTES,
            MAX_CMD_STDERR_BYTES,
        )
        .is_ok_and(|o| o.status.success());
        if !auth_ok {
            lines.push("  [warn] gh auth: unauthenticated or offline (AirgapLocal)".to_owned());
        } else if let Ok(target) = crate::issue::resolve_target_repo(repo, None) {
            let mut label_cmd = Command::new("gh");
            label_cmd.args([
                "label", "list", "--repo", &target, "--json", "name", "--limit", "100",
            ]);
            match run_command_bounded(
                &mut label_cmd,
                None,
                GH_CMD_TIMEOUT,
                MAX_CMD_STDOUT_BYTES,
                MAX_CMD_STDERR_BYTES,
            ) {
                Ok(out) if out.status.success() => {
                    let raw = String::from_utf8_lossy(&out.stdout);
                    if let Ok(crate::json::JsonValue::Array(arr)) = crate::json::parse_json(&raw) {
                        let names: Vec<String> = arr
                            .iter()
                            .filter_map(|v| v.get_str("name").map(str::to_owned))
                            .collect();
                        for req in crate::issue::WORKFLOW_LABELS {
                            if !names.iter().any(|n| n == req) {
                                ok = false;
                                lines.push(format!(
                                    "  [error] label '{req}' missing in {target} (run Phase 0 setup)"
                                ));
                            }
                        }
                        if names.iter().any(|n| n.eq_ignore_ascii_case("under-review")) {
                            ok = false;
                            lines.push(format!(
                                "  [error] banned label 'under-review' exists in {target}"
                            ));
                        } else if crate::issue::WORKFLOW_LABELS
                            .iter()
                            .all(|req| names.iter().any(|n| n == req))
                        {
                            lines.push(format!("  [ok] labels: workflow labels clean in {target}"));
                        }
                    }
                }
                _ => {
                    lines.push(format!(
                        "  [warn] labels: could not query {target} (offline/AirgapLocal)"
                    ));
                }
            }
            if let Some((owner, _)) = target.split_once('/') {
                let ep = format!("/orgs/{owner}/issue-types");
                let mut types_cmd = Command::new("gh");
                types_cmd.args(["api", &ep]);
                match run_command_bounded(
                    &mut types_cmd,
                    None,
                    GH_CMD_TIMEOUT,
                    MAX_CMD_STDOUT_BYTES,
                    MAX_CMD_STDERR_BYTES,
                ) {
                    Ok(out) if out.status.success() => {
                        let raw = String::from_utf8_lossy(&out.stdout);
                        if let Ok(crate::json::JsonValue::Array(arr)) =
                            crate::json::parse_json(&raw)
                        {
                            let types: Vec<String> = arr
                                .iter()
                                .filter_map(|v| v.get_str("name").map(str::to_owned))
                                .collect();
                            for req in ["Bug", "Feature"] {
                                if !types.iter().any(|t| t == req) {
                                    ok = false;
                                    lines.push(format!(
                                        "  [error] org issue-type '{req}' missing in {owner}"
                                    ));
                                }
                            }
                            if types.iter().any(|t| t == "Bug")
                                && types.iter().any(|t| t == "Feature")
                            {
                                lines.push(format!(
                                    "  [ok] issue-types: Bug and Feature active in {owner}"
                                ));
                            }
                        }
                    }
                    _ => {
                        lines.push(format!(
                            "  [warn] issue-types: could not query {owner} (offline/AirgapLocal)"
                        ));
                    }
                }
            }
        }
    }

    if let Ok(home) = env::var("HOME") {
        let bin_dir = PathBuf::from(home).join(".local").join("bin");
        for bin in [
            "srx-xtask",
            "srx-flow",
            "srx-docgen",
            "srx-track",
            "srx-research",
            "srx-dossier",
        ] {
            let path = bin_dir.join(bin);
            if path.is_file() {
                let crate_dir = repo.join("crates").join(bin);
                if crate_dir.is_dir() && !is_prebuilt_fresh(&path, &crate_dir) {
                    lines.push(format!(
                        "  [stale] installed: {} (rebuild with: cargo install --path crates/{bin} --locked --force --root ~/.local)",
                        path.display()
                    ));
                } else {
                    lines.push(format!("  [ok] installed: {}", path.display()));
                }
            } else {
                lines.push(format!(
                    "  [info] not installed: {} (run cargo install --path crates/{bin} --locked --root ~/.local)",
                    path.display()
                ));
            }
        }
    }

    // Signing keys live in the user global config per the rules; read them with that scope.
    for (label, args, user_scope) in [
        ("user.email", &["config", "--get", "user.email"][..], false),
        ("gpg.format", &["config", "--get", "gpg.format"][..], true),
        (
            "commit.gpgsign",
            &["config", "--get", "commit.gpgsign"][..],
            true,
        ),
        (
            "core.hooksPath",
            &["config", "--get", "core.hooksPath"][..],
            false,
        ),
    ] {
        let read = if user_scope {
            git_output_user_scope(repo, args)
        } else {
            git_output(repo, args)
        };
        let val = read.unwrap_or_else(|_| "<unset>".to_owned());
        lines.push(format!("  [git] {label}={}", val.trim()));
    }

    match crate::worktree::resolve_worktree_root(repo) {
        Ok(root) => lines.push(format!("  [ok] worktree_root={}", root.display())),
        Err(e) => {
            ok = false;
            lines.push(format!("  [error] worktree_root: {e}"));
        }
    }

    if let Ok(common) = crate::worktree::common_git_dir(repo) {
        let holder =
            crate::lock::FlowLock::try_read_holder(&common).unwrap_or_else(|| "none".to_owned());
        lines.push(format!("  [lock] {holder}"));
    }

    match crate::doors::check_doors(repo) {
        Ok(issues) if issues.is_empty() => {
            let count = crate::doors::list_doors(repo).map(|d| d.len()).unwrap_or(0);
            lines.push(format!("  [ok] agents: {count} doors synced"));
        }
        Ok(issues) => {
            lines.push(format!("  [warn] agents: {} drift issue(s)", issues.len()));
        }
        Err(_) => {
            lines.push("  [info] agents: .agents/doors not found".to_owned());
        }
    }

    (lines.join("\n"), ok)
}

fn find_worktree_meta_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if cur.join(".srx-worktree.meta").is_file() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

fn is_under_git_metadata(target: &Path, primary: &Path) -> bool {
    target.starts_with(primary.join(".git"))
}

#[cfg(test)]
mod guard_walk_tests {
    use super::{
        MAX_GUARD_WALK_DEPTH, any_rs_newer_than, any_rs_newer_than_depth,
        founder_signing_key_matches,
    };
    use std::fs;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[test]
    fn any_rs_newer_than_skips_symlink_cycles_and_bounds_depth() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-guard-{}-{nanos}", std::process::id()));
        let sub = dir.join("nested");
        let _ = fs::create_dir_all(&sub);
        let _ = fs::write(sub.join("lib.rs"), "pub fn ok() {}\n");
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&dir, sub.join("loop"));
        }

        assert!(any_rs_newer_than(&dir, UNIX_EPOCH));
        let future = SystemTime::now() + Duration::from_secs(3600);
        assert!(!any_rs_newer_than(&dir, future));
        assert!(any_rs_newer_than_depth(
            &dir,
            future,
            MAX_GUARD_WALK_DEPTH + 1
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn founder_signing_key_matches_rejects_symlinks_and_accepts_regular_files() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-guard-key-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let signers = dir.join("allowed_signers");
        let key_pub = dir.join("founder.pub");
        let _ = fs::write(
            &signers,
            "sarvex@sharbh ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST\n",
        );
        let _ = fs::write(
            &key_pub,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST sarvex\n",
        );

        assert!(founder_signing_key_matches(
            &signers,
            &key_pub.to_string_lossy()
        ));

        #[cfg(unix)]
        {
            let sym_signers = dir.join("sym_signers");
            let sym_pub = dir.join("sym_founder.pub");
            let _ = std::os::unix::fs::symlink(&signers, &sym_signers);
            let _ = std::os::unix::fs::symlink(&key_pub, &sym_pub);
            assert!(!founder_signing_key_matches(
                &sym_signers,
                &key_pub.to_string_lossy()
            ));
            assert!(!founder_signing_key_matches(
                &signers,
                &sym_pub.to_string_lossy()
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
