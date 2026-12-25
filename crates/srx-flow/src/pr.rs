use crate::guard::{redact_secrets, scan_credentials};
use crate::issue::{prepare_review_body, resolve_target_repo, run_gh, run_gh_graphql};
use crate::json::JsonValue;
use crate::queue::emit_event;
use crate::report::sha256_hex;
use crate::worktree::{common_git_dir, is_bidi_override};
use std::path::Path;

pub const MAX_PR_DIFF_BYTES: usize = 131_072;
pub const MAX_PR_FULL_DIFF_BYTES: usize = 10_485_760;
pub const MAX_PR_FILES: usize = 40;
pub const MAX_PR_COMMITS: usize = 250;

pub const SENSITIVE_PATHS: &[&str] = &[
    ".github/workflows/",
    ".githooks/",
    ".cargo/",
    "Cargo.toml",
    "Cargo.lock",
    "deny.toml",
    "LICENSE",
    "DCO",
    "REUSE.toml",
    ".gitmodules",
    ".gitattributes",
    "rust-toolchain.toml",
    ".srx/",
    ".agents/",
    ".claude/",
    ".codex/",
    ".cursor/",
    ".gemini/",
    ".opencode/",
    "AGENTS.md",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffScanSummary {
    pub full_bytes: usize,
    pub diff_sha256: String,
    pub secret_hits: Vec<String>,
    pub bidi_hits: usize,
    pub script_hits: Vec<String>,
    pub sensitive_hits: Vec<String>,
    pub emitted_diff: String,
    pub diff_truncated: bool,
}

fn is_forbidden_pr_invisible(c: char) -> bool {
    c == '\0'
        || is_bidi_override(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{200B}'..='\u{200D}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_sensitive_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let mut trimmed = normalized.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "build.rs" || lower.ends_with("/build.rs") {
        return true;
    }
    SENSITIVE_PATHS.iter().any(|pat| {
        let pat_lower = pat.to_ascii_lowercase();
        lower == pat_lower || lower.starts_with(&pat_lower)
    })
}

fn is_forbidden_script_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    if (p.starts_with("scripts/") || p.starts_with("benches/"))
        && (p.ends_with(".sh") || p.ends_with(".bash") || p.ends_with(".ps1"))
    {
        return true;
    }
    p.starts_with(".github/")
        && (p.ends_with(".py")
            || p.ends_with(".js")
            || p.ends_with(".mjs")
            || p.ends_with(".cjs")
            || p.ends_with(".ts")
            || p.ends_with(".sh")
            || p.ends_with(".bash")
            || p.ends_with(".ps1")
            || p.ends_with(".rb")
            || p.ends_with(".pl")
            || p.ends_with(".php"))
}

fn sanitize_bidi_text(input: &str) -> (String, usize) {
    let mut hits = 0usize;
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if is_forbidden_pr_invisible(c) {
            hits += 1;
        } else {
            out.push(c);
        }
    }
    (out, hits)
}

fn is_valid_dco_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !email
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>'))
}

/// Validate DCO 1.1 `Signed-off-by:` trailers strictly on committed GitHub PR messages.
/// Does NOT truncate at editor scissors lines (`>8`), and validates every `Signed-off-by:` line.
pub fn validate_dco_commit_message(message: &str) -> Result<Vec<String>, String> {
    if message.chars().any(is_forbidden_pr_invisible) {
        return Err("commit message contains forbidden NUL, BiDi, or invisible chars".to_owned());
    }
    let mut signoffs = Vec::new();
    for line in message.replace("\r\n", "\n").lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("Signed-off-by:") else {
            continue;
        };
        let val = rest.trim();
        let Some((name, email_part)) = val.rsplit_once('<') else {
            return Err(format!("malformed Signed-off-by trailer: '{trimmed}'"));
        };
        let Some(email) = email_part.strip_suffix('>') else {
            return Err(format!("malformed Signed-off-by trailer: '{trimmed}'"));
        };
        if name.trim().is_empty() || !is_valid_dco_email(email) {
            return Err(format!("malformed Signed-off-by trailer: '{trimmed}'"));
        }
        signoffs.push(format!("Signed-off-by: {} <{}>", name.trim(), email));
    }
    if signoffs.is_empty() {
        return Err("missing Signed-off-by: trailer".to_owned());
    }
    Ok(signoffs)
}

/// Scan a full diff for Bucket D invariants while emitting only a bounded, redacted slice for Bucket N LLM context.
pub fn scan_pr_diff(raw_diff: &str, max_emit_bytes: usize) -> Result<DiffScanSummary, String> {
    let full_bytes = raw_diff.len();
    if full_bytes > MAX_PR_FULL_DIFF_BYTES {
        return Err(format!(
            "PR diff size {full_bytes} bytes exceeds hard Bucket D cap ({MAX_PR_FULL_DIFF_BYTES})."
        ));
    }
    let diff_sha256 = sha256_hex(raw_diff.as_bytes())?;
    let mut added_lines = String::new();
    let mut script_hits = Vec::new();
    let mut sensitive_hits = Vec::new();
    let mut bidi_hits = 0usize;

    for line in raw_diff.lines() {
        let path_candidate = line
            .strip_prefix("+++ b/")
            .or_else(|| line.strip_prefix("--- a/"))
            .or_else(|| line.strip_prefix("rename from "))
            .or_else(|| line.strip_prefix("rename to "));
        if let Some(rest) = path_candidate {
            let path = rest.trim();
            if is_forbidden_script_path(path) {
                script_hits.push(path.to_owned());
            }
            if is_sensitive_path(path) {
                sensitive_hits.push(path.to_owned());
            }
        }
        if line.starts_with('+') && !line.starts_with("+++ ") {
            let content = &line[1..];
            added_lines.push_str(content);
            added_lines.push('\n');
        }
        if line.chars().any(is_forbidden_pr_invisible) {
            bidi_hits += 1;
        }
    }
    script_hits.sort();
    script_hits.dedup();
    sensitive_hits.sort();
    sensitive_hits.dedup();
    let secret_hits = scan_credentials(&added_lines);

    let (clean_full, _) = sanitize_bidi_text(&redact_secrets(raw_diff));
    let cap = max_emit_bytes.min(MAX_PR_DIFF_BYTES);
    let diff_truncated = clean_full.len() > cap;
    let emitted_diff = if diff_truncated {
        let mut end = cap;
        while end > 0 && !clean_full.is_char_boundary(end) {
            end -= 1;
        }
        clean_full[..end].to_owned()
    } else {
        clean_full
    };

    Ok(DiffScanSummary {
        full_bytes,
        diff_sha256,
        secret_hits,
        bidi_hits,
        script_hits,
        sensitive_hits,
        emitted_diff,
        diff_truncated,
    })
}

/// Inspect a pull request strictly read-only (zero local checkout, zero Cargo execution).
pub fn inspect_pr(
    repo: &Path,
    target_repo: Option<&str>,
    pr_num: u64,
    include_diff: bool,
    max_diff_bytes: usize,
) -> Result<String, String> {
    if pr_num == 0 {
        return Err("PR number must be greater than zero.".to_owned());
    }
    let target = resolve_target_repo(repo, target_repo)?;
    let (owner, name) = target
        .split_once('/')
        .ok_or_else(|| format!("invalid repo slug '{target}'"))?;
    let gql = r#"
query($owner: String!, $name: String!, $num: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $num) {
      number
      title
      url
      state
      isDraft
      isCrossRepository
      baseRefName
      headRefName
      headRefOid
      mergeable
      mergeStateStatus
      reviewDecision
      author { login }
      authorAssociation
      closingIssuesReferences(first: 20) { nodes { number } }
      files(first: 100) { nodes { path } }
      commits(first: 100) {
        totalCount
        nodes {
          commit {
            oid
            messageHeadline
            messageBody
            statusCheckRollup {
              state
              contexts(first: 100) {
                nodes {
                  ... on CheckRun { name status conclusion }
                  ... on StatusContext { context state }
                }
              }
            }
          }
        }
      }
    }
  }
}
"#;
    let parsed = run_gh_graphql(
        gql,
        &[
            ("owner", owner.to_owned()),
            ("name", name.to_owned()),
            ("num", pr_num.to_string()),
        ],
    )?;
    let pr = parsed
        .get("data")
        .and_then(|d| d.get("repository"))
        .and_then(|r| r.get("pullRequest"))
        .ok_or_else(|| format!("PR #{pr_num} not found in {target}"))?;

    let mut sensitive_paths = Vec::new();
    let mut file_script_hits = Vec::new();
    let mut files_count = 0usize;
    if let Some(files) = pr.get("files").and_then(|f| f.get_array("nodes")) {
        files_count = files.len();
        for f in files {
            if let Some(p) = f.get_str("path") {
                if is_sensitive_path(p) {
                    sensitive_paths.push(p.to_owned());
                }
                if is_forbidden_script_path(p) {
                    file_script_hits.push(p.to_owned());
                }
            }
        }
    }
    sensitive_paths.sort();
    sensitive_paths.dedup();
    file_script_hits.sort();
    file_script_hits.dedup();

    let commits_obj = pr.get("commits");
    let commits_total = commits_obj
        .and_then(|c| c.get_u64("totalCount"))
        .unwrap_or(0) as usize;
    let commit_nodes = commits_obj
        .and_then(|c| c.get_array("nodes"))
        .unwrap_or_default();
    let commits_checked = commit_nodes.len();
    let commits_truncated = commits_total > commits_checked || commits_total > MAX_PR_COMMITS;
    let mut dco_missing = Vec::new();
    for node in commit_nodes {
        let Some(c) = node.get("commit") else {
            continue;
        };
        let oid = c.get_str("oid").unwrap_or("unknown");
        let headline = c.get_str("messageHeadline").unwrap_or("");
        let body = c.get_str("messageBody").unwrap_or("");
        let full_msg = format!("{headline}\n\n{body}");
        if validate_dco_commit_message(&full_msg).is_err() {
            dco_missing.push(oid[..oid.len().min(12)].to_owned());
        }
    }
    let dco_ok = !commits_truncated && dco_missing.is_empty();

    let mut ci_checks = Vec::new();
    let mut any_ci_fail = false;
    let mut any_ci_action = false;
    let mut any_ci_pending = false;
    let mut any_ci_success = false;
    if let Some(last_commit) = commit_nodes.last().and_then(|n| n.get("commit"))
        && let Some(contexts) = last_commit
            .get("statusCheckRollup")
            .and_then(|r| r.get("contexts"))
            .and_then(|c| c.get_array("nodes"))
    {
        for ctx in contexts {
            if let Some(name) = ctx.get_str("name") {
                let status = ctx.get_str("status").unwrap_or("");
                let conclusion = ctx.get_str("conclusion").unwrap_or("");
                if status != "COMPLETED" {
                    any_ci_pending = true;
                } else if conclusion == "SUCCESS" {
                    any_ci_success = true;
                } else if conclusion == "SKIPPED" || conclusion == "NEUTRAL" {
                } else if conclusion == "ACTION_REQUIRED" {
                    any_ci_action = true;
                } else {
                    any_ci_fail = true;
                }
                let mut co = JsonValue::empty_object();
                co.set("name", JsonValue::String(name.to_owned()));
                co.set("status", JsonValue::String(status.to_owned()));
                co.set("conclusion", JsonValue::String(conclusion.to_owned()));
                ci_checks.push(co);
            }
        }
    }
    let ci_state = if any_ci_fail {
        "failed"
    } else if any_ci_action {
        "action-required"
    } else if any_ci_pending {
        "pending"
    } else if any_ci_success {
        "green"
    } else {
        "not-found"
    };

    let diff_raw = run_gh(&[
        "pr".to_owned(),
        "diff".to_owned(),
        pr_num.to_string(),
        "--repo".to_owned(),
        target.clone(),
    ])?;
    let diff_summary = scan_pr_diff(&diff_raw, max_diff_bytes)?;
    sensitive_paths.extend(diff_summary.sensitive_hits.iter().cloned());
    sensitive_paths.sort();
    sensitive_paths.dedup();
    let mut all_script_hits = file_script_hits;
    all_script_hits.extend(diff_summary.script_hits.iter().cloned());
    all_script_hits.sort();
    all_script_hits.dedup();

    let (safe_title, title_bidi) =
        sanitize_bidi_text(&redact_secrets(pr.get_str("title").unwrap_or("")));
    let total_bidi = diff_summary.bidi_hits + title_bidi;
    let diff_truncated = diff_summary.diff_truncated || files_count > MAX_PR_FILES;

    let mut out = JsonValue::empty_object();
    out.set("schema", JsonValue::String("srx.pr.inspect/v1".to_owned()));
    out.set("repo", JsonValue::String(target));
    out.set("number", JsonValue::Int(pr_num as i64));
    out.set("title", JsonValue::String(safe_title));
    out.set(
        "url",
        JsonValue::String(pr.get_str("url").unwrap_or("").to_owned()),
    );
    out.set(
        "state",
        JsonValue::String(pr.get_str("state").unwrap_or("").to_owned()),
    );
    out.set(
        "is_draft",
        JsonValue::Bool(pr.get_bool("isDraft").unwrap_or(false)),
    );
    out.set(
        "is_cross_repository",
        JsonValue::Bool(pr.get_bool("isCrossRepository").unwrap_or(false)),
    );
    out.set(
        "author",
        JsonValue::String(
            pr.get("author")
                .and_then(|a| a.get_str("login"))
                .unwrap_or("")
                .to_owned(),
        ),
    );
    out.set(
        "base_ref",
        JsonValue::String(pr.get_str("baseRefName").unwrap_or("").to_owned()),
    );
    out.set(
        "head_oid",
        JsonValue::String(pr.get_str("headRefOid").unwrap_or("").to_owned()),
    );
    out.set(
        "mergeable",
        JsonValue::String(pr.get_str("mergeable").unwrap_or("").to_owned()),
    );
    out.set(
        "merge_state_status",
        JsonValue::String(pr.get_str("mergeStateStatus").unwrap_or("").to_owned()),
    );
    out.set(
        "review_decision",
        JsonValue::String(pr.get_str("reviewDecision").unwrap_or("").to_owned()),
    );
    out.set("files_count", JsonValue::Int(files_count as i64));
    out.set(
        "sensitive_paths",
        JsonValue::Array(sensitive_paths.into_iter().map(JsonValue::String).collect()),
    );
    out.set("commits_total", JsonValue::Int(commits_total as i64));
    out.set("commits_checked", JsonValue::Int(commits_checked as i64));
    out.set("commits_truncated", JsonValue::Bool(commits_truncated));
    out.set("dco_ok", JsonValue::Bool(dco_ok));
    out.set(
        "dco_missing_commits",
        JsonValue::Array(dco_missing.into_iter().map(JsonValue::String).collect()),
    );
    out.set("ci_state", JsonValue::String(ci_state.to_owned()));
    out.set("ci_checks", JsonValue::Array(ci_checks));
    out.set("diff_bytes", JsonValue::Int(diff_summary.full_bytes as i64));
    out.set("diff_sha256", JsonValue::String(diff_summary.diff_sha256));
    out.set("diff_truncated", JsonValue::Bool(diff_truncated));
    out.set(
        "secret_hits",
        JsonValue::Array(
            diff_summary
                .secret_hits
                .into_iter()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    out.set("bidi_hits", JsonValue::Int(total_bidi as i64));
    out.set(
        "script_hits",
        JsonValue::Array(all_script_hits.into_iter().map(JsonValue::String).collect()),
    );
    out.set(
        "diff",
        if include_diff {
            JsonValue::String(diff_summary.emitted_diff)
        } else {
            JsonValue::Null
        },
    );
    Ok(out.to_pretty_string())
}

/// Submit a secret-screened PR review pinned server-side to `commit_id`.
pub fn review_pr(
    repo: &Path,
    target_repo: Option<&str>,
    pr_num: u64,
    event: &str,
    head_sha: &str,
    body: &str,
) -> Result<String, String> {
    if pr_num == 0 {
        return Err("PR number must be greater than zero.".to_owned());
    }
    if head_sha.len() != 40 || !head_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid --head-sha '{head_sha}'. Expected 40-char hex SHA."
        ));
    }
    let api_event = match event {
        "approve" => "APPROVE",
        "request-changes" => "REQUEST_CHANGES",
        "comment" => "COMMENT",
        other => {
            return Err(format!(
                "invalid --event '{other}'. Allowed: approve, request-changes, comment."
            ));
        }
    };
    let clean_body = prepare_review_body(body)?;
    let target = resolve_target_repo(repo, target_repo)?;
    let (owner, name) = target
        .split_once('/')
        .ok_or_else(|| format!("invalid repo slug '{target}'"))?;

    let gql = "query($owner: String!, $name: String!, $num: Int!) { viewer { login } repository(owner: $owner, name: $name) { pullRequest(number: $num) { headRefOid author { login } } } }";
    let parsed = run_gh_graphql(
        gql,
        &[
            ("owner", owner.to_owned()),
            ("name", name.to_owned()),
            ("num", pr_num.to_string()),
        ],
    )?;
    let viewer = parsed
        .get("data")
        .and_then(|d| d.get("viewer"))
        .and_then(|v| v.get_str("login"))
        .unwrap_or("");
    let pr = parsed
        .get("data")
        .and_then(|d| d.get("repository"))
        .and_then(|r| r.get("pullRequest"))
        .ok_or_else(|| format!("PR #{pr_num} not found in {target}"))?;
    let live_head = pr.get_str("headRefOid").unwrap_or("");
    if !live_head.eq_ignore_ascii_case(head_sha) {
        return Err(format!(
            "PR #{pr_num} HEAD moved (expected {head_sha}, live {live_head}). Re-run `pr inspect`."
        ));
    }
    let author = pr
        .get("author")
        .and_then(|a| a.get_str("login"))
        .unwrap_or("");
    if author == viewer && api_event != "COMMENT" {
        return Err(format!(
            "cannot submit '{event}' on self-authored PR #{pr_num}. Use --event comment."
        ));
    }

    let endpoint = format!("repos/{target}/pulls/{pr_num}/reviews");
    let _ = run_gh(&[
        "api".to_owned(),
        endpoint,
        "--method".to_owned(),
        "POST".to_owned(),
        "-f".to_owned(),
        format!("commit_id={head_sha}"),
        "-f".to_owned(),
        format!("event={api_event}"),
        "-f".to_owned(),
        format!("body={clean_body}"),
    ])?;

    if let Ok(common) = common_git_dir(repo) {
        let _ = emit_event(&common, 0, &format!("pr-{pr_num}"), "pr_review", event);
    }
    Ok(format!(
        "OK: submitted '{event}' review on PR #{pr_num} in {target} (commit={})",
        &head_sha[..12]
    ))
}

#[cfg(test)]
mod pr_hardening_tests {
    use super::*;

    #[test]
    fn sensitive_path_dco_and_diff_scan_handle_case_unicode_tags_and_emails() {
        assert!(is_sensitive_path(".GITHUB/WORKFLOWS/ci.yml"));
        assert!(is_sensitive_path("./CARGO.TOML"));
        assert!(is_sensitive_path("crates/foo/BUILD.RS"));
        assert!(!is_sensitive_path("crates/foo/src/lib.rs"));

        assert!(validate_dco_commit_message("ok\n\nSigned-off-by: A <a@>").is_err());
        assert!(validate_dco_commit_message("ok\n\nSigned-off-by: A <@b.com>").is_err());
        assert!(validate_dco_commit_message("ok\n\nSigned-off-by: A <a@b@c.com>").is_err());
        assert!(validate_dco_commit_message("ok\u{E0041}\n\nSigned-off-by: A <a@b.com>").is_err());
        assert!(validate_dco_commit_message("ok\n\nSigned-off-by: A <a@b.com>").is_ok());

        let summary = scan_pr_diff("+let x = \"hi\u{E0041}\";\n", 1024)
            .unwrap_or_else(|e| panic!("scan_pr_diff: {e}"));
        assert_eq!(summary.bidi_hits, 1);
        assert!(!summary.emitted_diff.contains('\u{E0041}'));
    }
}
