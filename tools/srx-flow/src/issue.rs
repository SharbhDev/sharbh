use crate::guard::{redact_secrets, scan_credentials};
use crate::json::{JsonValue, parse_json};
use crate::lock::{age_since_rfc3339_secs, now_epoch_secs};
use crate::queue::emit_event;
use crate::report::{
    ALLOWED_SYMPTOMS, MAX_BODY_BYTES, allowed_surfaces_for_profile, scan_secret_residue,
};
use crate::worktree::{
    GH_CMD_TIMEOUT, MAX_CMD_STDERR_BYTES, MAX_CMD_STDOUT_BYTES, common_git_dir, git_output,
    is_bidi_override, is_valid_git_hex_oid, run_command_bounded, validate_git_ref,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

pub const WORKFLOW_LABELS: &[&str] = &["claimed", "verifying", "clarify", "blocked"];
pub const BANNED_LABELS: &[&str] = &["under-review"];
/// Maximum byte length allowed for issue comment bodies and close summaries (`64 KiB`).
pub const MAX_ISSUE_COMMENT_BYTES: usize = 65_536;
pub const DEFAULT_STALE_CLAIM_HOURS: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentMode {
    Plain,
    Clarify,
    Blocked,
    Decision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiState {
    Green,
    Pending,
    Failed,
    ActionRequired,
    AvailabilityHold,
    NotFound,
}

impl CiState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Pending => "pending",
            Self::Failed => "failed",
            Self::ActionRequired => "action-required",
            Self::AvailabilityHold => "availability-hold",
            Self::NotFound => "not-found",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiStatusReport {
    pub commit: String,
    pub on_origin_main: bool,
    pub state: CiState,
    pub runs_checked: usize,
}

#[derive(Debug, Clone, Default)]
pub struct FetchOptions {
    pub issue_nums: Vec<u64>,
    pub labels: Vec<String>,
    pub issue_type: Option<String>,
    pub include_claimed: bool,
    pub include_clarify: bool,
    pub stale_hours: u64,
    pub as_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeError {
    pub code: String,
    pub field: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeReport {
    pub issue_number: u64,
    pub issue_type: String,
    pub profile: String,
    pub surface: String,
    pub symptom_kind: String,
    pub valid: bool,
    pub security_redirect: bool,
    pub errors: Vec<IntakeError>,
    pub warnings: Vec<String>,
}

fn is_invisible_or_tag_char(c: char) -> bool {
    is_bidi_override(c)
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}')
}

fn contains_forbidden_text_char(s: &str) -> bool {
    s.chars().any(|c| {
        c == '\0'
            || is_invisible_or_tag_char(c)
            || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    })
}

pub fn validate_repo_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty() || slug.len() > 128 {
        return Err(format!("invalid GitHub repository slug '{slug}'"));
    }
    let Some((owner, name)) = slug.split_once('/') else {
        return Err(format!("invalid GitHub repository slug '{slug}'"));
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && !part.starts_with('-')
            && !part.contains("..")
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_part(owner) || !valid_part(name) {
        return Err(format!("invalid GitHub repository slug '{slug}'"));
    }
    Ok(())
}

pub fn validate_gh_label(label: &str) -> Result<(), String> {
    if label.eq_ignore_ascii_case("under-review") {
        return Err(
            "label 'under-review' is banned. Use claimed, verifying, clarify, or blocked."
                .to_owned(),
        );
    }
    if label.trim().is_empty()
        || label.len() > 64
        || label.starts_with('-')
        || label.contains(['"', '\\'])
        || label
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_or_tag_char(c))
    {
        return Err(format!("invalid GitHub label '{label}'"));
    }
    Ok(())
}

pub fn validate_gh_issue_type(issue_type: &str) -> Result<(), String> {
    if issue_type.is_empty()
        || issue_type.len() > 64
        || issue_type.starts_with('-')
        || !issue_type
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(format!("invalid GitHub issue type '{issue_type}'"));
    }
    Ok(())
}

pub fn validate_gh_assignee(assignee: &str) -> Result<(), String> {
    if assignee == "@me" {
        return Ok(());
    }
    if assignee.is_empty()
        || assignee.len() > 64
        || assignee.starts_with('-')
        || assignee
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || is_bidi_override(c))
    {
        return Err(format!("invalid GitHub assignee '{assignee}'"));
    }
    Ok(())
}

/// Parse a GitHub SSH or HTTPS remote URL into `owner/name`.
pub fn parse_github_remote(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("git@github.com:") {
        r
    } else if let Some(r) = trimmed.strip_prefix("ssh://git@github.com/") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://github.com/") {
        r
    } else {
        return Err(format!(
            "unsupported origin remote URL '{trimmed}'. Pass --target-repo <owner/name>."
        ));
    };
    let clean = rest.strip_suffix(".git").unwrap_or(rest).trim_matches('/');
    validate_repo_slug(clean).map_err(|_| {
        format!("invalid GitHub repository path '{clean}'. Pass --target-repo <owner/name>.")
    })?;
    Ok(clean.to_owned())
}

pub fn resolve_target_repo(repo: &Path, explicit: Option<&str>) -> Result<String, String> {
    if let Some(val) = explicit {
        let trimmed = val.trim();
        validate_repo_slug(trimmed)
            .map_err(|_| format!("invalid --target-repo '{trimmed}'. Expected '<owner/name>'."))?;
        return Ok(trimmed.to_owned());
    }
    let url = git_output(repo, &["remote", "get-url", "origin"])?;
    parse_github_remote(&url)
}

pub(crate) fn run_gh(args: &[String]) -> Result<String, String> {
    let mut cmd = Command::new("gh");
    cmd.args(args);
    let out = run_command_bounded(
        &mut cmd,
        None,
        GH_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| {
        format!("failed to run 'gh' CLI: {e}. Install GitHub CLI (gh) and run `gh auth login`.")
    })?;
    if !out.status.success() {
        let err = redact_secrets(String::from_utf8_lossy(&out.stderr).trim());
        return Err(format!("gh {:?} failed: {err}", args));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(crate) fn run_gh_graphql(query: &str, vars: &[(&str, String)]) -> Result<JsonValue, String> {
    let mut args = vec![
        "api".to_owned(),
        "graphql".to_owned(),
        "-f".to_owned(),
        format!("query={query}"),
    ];
    for (k, v) in vars {
        if v.starts_with('@') {
            return Err(format!("invalid GraphQL variable value for '{k}'"));
        }
        args.push("-F".to_owned());
        args.push(format!("{k}={v}"));
    }
    let raw = run_gh(&args)?;
    let parsed = parse_json(&raw)?;
    if let Some(errs) = parsed.get_array("errors")
        && !errs.is_empty()
    {
        let msgs: Vec<String> = errs
            .iter()
            .filter_map(|e| e.get_str("message").map(redact_secrets))
            .collect();
        return Err(format!("GitHub GraphQL error: {}", msgs.join("; ")));
    }
    Ok(parsed)
}

fn log_issue_event(repo: &Path, slug: &str, event: &str, outcome: &str) {
    if let Ok(common) = common_git_dir(repo) {
        let _ = emit_event(&common, 0, slug, event, outcome);
    }
}

fn extract_labels_gql(item: &JsonValue) -> Vec<String> {
    if let Some(nodes) = item.get("labels").and_then(|l| l.get_array("nodes")) {
        return nodes
            .iter()
            .filter_map(|n| n.get_str("name").map(str::to_owned))
            .collect();
    }
    if let Some(arr) = item.get_array("labels") {
        return arr
            .iter()
            .filter_map(|l| l.get_str("name").or_else(|| l.as_str()).map(str::to_owned))
            .collect();
    }
    Vec::new()
}

fn extract_assignees_gql(item: &JsonValue) -> Vec<String> {
    if let Some(nodes) = item.get("assignees").and_then(|a| a.get_array("nodes")) {
        return nodes
            .iter()
            .filter_map(|n| n.get_str("login").map(str::to_owned))
            .collect();
    }
    if let Some(arr) = item.get_array("assignees") {
        return arr
            .iter()
            .filter_map(|a| a.get_str("login").or_else(|| a.as_str()).map(str::to_owned))
            .collect();
    }
    Vec::new()
}

fn extract_issue_type(item: &JsonValue) -> Option<String> {
    item.get("issueType")
        .and_then(|t| t.get_str("name"))
        .or_else(|| item.get("type").and_then(|t| t.get_str("name")))
        .map(str::to_owned)
}

fn extract_claimed_at(item: &JsonValue) -> Option<String> {
    let nodes = item
        .get("labeledEvents")
        .and_then(|t| t.get_array("nodes"))?;
    nodes
        .iter()
        .rev()
        .find(|n| {
            n.get("label")
                .and_then(|l| l.get_str("name"))
                .is_some_and(|name| name == "claimed")
        })
        .and_then(|n| n.get_str("createdAt"))
        .map(str::to_owned)
}

fn parse_markdown_sections(body: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut cur_heading: Option<String> = None;
    let mut cur_lines: Vec<String> = Vec::new();
    let flush = |heading: &mut Option<String>,
                 lines: &mut Vec<String>,
                 out: &mut BTreeMap<String, String>| {
        if let Some(h) = heading.take() {
            let val = lines.join("\n").trim().to_owned();
            out.insert(h, val);
            lines.clear();
        }
    };
    for line in body.replace("\r\n", "\n").lines() {
        if let Some(rest) = line.strip_prefix("### ") {
            flush(&mut cur_heading, &mut cur_lines, &mut map);
            cur_heading = Some(rest.trim().to_ascii_lowercase());
        } else if cur_heading.is_some() {
            cur_lines.push(line.to_owned());
        }
    }
    flush(&mut cur_heading, &mut cur_lines, &mut map);
    map
}

fn normalize_surface(raw: &str) -> String {
    let cleaned = raw.trim().trim_matches('`').to_ascii_lowercase();
    match cleaned.as_str() {
        "cli / tui" => "cli".to_owned(),
        "gui desktop" => "gui".to_owned(),
        "web (wasm32)" => "web".to_owned(),
        "mobile (phone)" => "mobile".to_owned(),
        "tablet" => "tablet".to_owned(),
        "tv (10-foot)" => "tv".to_owned(),
        "docs / specs" => "docs".to_owned(),
        other => other.to_owned(),
    }
}

fn normalize_symptom(raw: &str) -> String {
    raw.trim().trim_matches('`').to_ascii_lowercase()
}

fn is_missing_section_value(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty() || trimmed == "_No response_" || trimmed.contains("TODO:")
}

/// Format a comment body and fail closed on secret residue before any network call.
pub fn prepare_comment_body(body: &str, mode: CommentMode) -> Result<String, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("comment body cannot be empty.".to_owned());
    }
    if trimmed.len() > MAX_ISSUE_COMMENT_BYTES {
        return Err(format!(
            "comment body exceeds {MAX_ISSUE_COMMENT_BYTES} byte limit."
        ));
    }
    if contains_forbidden_text_char(trimmed) {
        return Err("comment body contains forbidden control or BiDi characters.".to_owned());
    }
    let formatted = match mode {
        CommentMode::Decision => {
            if trimmed.starts_with("Decision:") {
                trimmed.to_owned()
            } else {
                format!("Decision: {trimmed}")
            }
        }
        CommentMode::Plain | CommentMode::Clarify | CommentMode::Blocked => trimmed.to_owned(),
    };
    let hits = scan_secret_residue(&formatted);
    if !hits.is_empty() {
        return Err(format!("SECRET_RESIDUE: {}", hits.join("; ")));
    }
    Ok(formatted)
}

/// Screen a PR review comment using credential checks without email/variable PII false positives.
pub fn prepare_review_body(body: &str) -> Result<String, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("review body cannot be empty.".to_owned());
    }
    if trimmed.len() > MAX_ISSUE_COMMENT_BYTES {
        return Err(format!(
            "review body exceeds {MAX_ISSUE_COMMENT_BYTES} byte limit."
        ));
    }
    if contains_forbidden_text_char(trimmed) {
        return Err("review body contains forbidden control or BiDi characters.".to_owned());
    }
    let hits = scan_credentials(trimmed);
    if !hits.is_empty() {
        return Err(format!("SECRET_RESIDUE: {}", hits.join("; ")));
    }
    Ok(trimmed.to_owned())
}

const ISSUE_NODE_FIELDS: &str = r#"
number
title
state
url
body
updatedAt
issueType { name }
labels(first: 20) { nodes { name } }
assignees(first: 10) { nodes { login } }
labeledEvents: timelineItems(last: 25, itemTypes: [LABELED_EVENT]) {
  nodes {
    ... on LabeledEvent {
      createdAt
      label { name }
    }
  }
}
closedByPullRequestsReferences(first: 10, includeClosedPrs: false) {
  nodes {
    number
    title
    state
    isDraft
    url
    isCrossRepository
    headRefOid
    updatedAt
    baseRepository { nameWithOwner }
    reviews(last: 10) {
      nodes {
        state
        authorAssociation
        author { login }
        commit { oid }
      }
    }
  }
}
refEvents: timelineItems(last: 30, itemTypes: [CROSS_REFERENCED_EVENT, CONNECTED_EVENT]) {
  pageInfo { hasPreviousPage }
  nodes {
    ... on CrossReferencedEvent {
      source {
        ... on PullRequest {
          number
          title
          state
          isDraft
          url
          isCrossRepository
          headRefOid
          updatedAt
          baseRepository { nameWithOwner }
          reviews(last: 10) {
            nodes {
              state
              authorAssociation
              author { login }
              commit { oid }
            }
          }
        }
      }
    }
    ... on ConnectedEvent {
      subject {
        ... on PullRequest {
          number
          title
          state
          isDraft
          url
          isCrossRepository
          headRefOid
          updatedAt
          baseRepository { nameWithOwner }
          reviews(last: 10) {
            nodes {
              state
              authorAssociation
              author { login }
              commit { oid }
            }
          }
        }
      }
    }
  }
}
"#;

fn pr_to_json(pr: &JsonValue, link_kind: &str) -> JsonValue {
    let mut obj = JsonValue::empty_object();
    obj.set(
        "number",
        JsonValue::Int(pr.get_u64("number").unwrap_or(0) as i64),
    );
    obj.set(
        "title",
        JsonValue::String(pr.get_str("title").unwrap_or("").to_owned()),
    );
    obj.set(
        "state",
        JsonValue::String(pr.get_str("state").unwrap_or("").to_owned()),
    );
    obj.set(
        "is_draft",
        JsonValue::Bool(pr.get_bool("isDraft").unwrap_or(false)),
    );
    obj.set(
        "url",
        JsonValue::String(pr.get_str("url").unwrap_or("").to_owned()),
    );
    obj.set("link_kind", JsonValue::String(link_kind.to_owned()));
    obj.set(
        "is_cross_repository",
        JsonValue::Bool(pr.get_bool("isCrossRepository").unwrap_or(false)),
    );
    obj.set(
        "head_oid",
        JsonValue::String(pr.get_str("headRefOid").unwrap_or("").to_owned()),
    );
    obj.set(
        "updated_at",
        JsonValue::String(pr.get_str("updatedAt").unwrap_or("").to_owned()),
    );
    obj
}

fn is_pr_re_eligible(pr: &JsonValue, viewer: &str) -> bool {
    let head_oid = pr.get_str("headRefOid").unwrap_or("");
    if head_oid.is_empty() {
        return false;
    }
    let Some(reviews) = pr.get("reviews").and_then(|r| r.get_array("nodes")) else {
        return false;
    };
    let mut latest_reviewer_oid: Option<&str> = None;
    for rev in reviews {
        let state = rev.get_str("state").unwrap_or("");
        if state != "CHANGES_REQUESTED" && state != "COMMENTED" {
            continue;
        }
        let assoc = rev.get_str("authorAssociation").unwrap_or("");
        let login = rev
            .get("author")
            .and_then(|a| a.get_str("login"))
            .unwrap_or("");
        let is_maintainer = login == viewer || matches!(assoc, "OWNER" | "MEMBER" | "COLLABORATOR");
        if is_maintainer && let Some(oid) = rev.get("commit").and_then(|c| c.get_str("oid")) {
            latest_reviewer_oid = Some(oid);
        }
    }
    latest_reviewer_oid.is_some_and(|oid| oid != head_oid)
}

fn normalize_issue_json(
    item: &JsonValue,
    target_repo: &str,
    viewer: &str,
    now_epoch: u64,
    stale_secs: u64,
) -> (JsonValue, bool, bool) {
    let labels = extract_labels_gql(item);
    let banned_labels: Vec<String> = labels
        .iter()
        .filter(|l| BANNED_LABELS.iter().any(|b| l.eq_ignore_ascii_case(b)))
        .cloned()
        .collect();
    let assignees = extract_assignees_gql(item);
    let has_claimed = labels.iter().any(|l| l == "claimed");
    let has_clarify = labels.iter().any(|l| l == "clarify");
    let claimed_at = if has_claimed {
        extract_claimed_at(item).or_else(|| item.get_str("updatedAt").map(str::to_owned))
    } else {
        None
    };
    let claim_age_secs = claimed_at
        .as_deref()
        .and_then(|ts| age_since_rfc3339_secs(ts, now_epoch).ok());
    let claim_stale = has_claimed && claim_age_secs.is_some_and(|age| age > stale_secs);

    let mut seen_prs = BTreeSet::new();
    let mut linked_prs = Vec::new();
    let mut re_eligible = false;
    if let Some(closing) = item
        .get("closedByPullRequestsReferences")
        .and_then(|c| c.get_array("nodes"))
    {
        for pr in closing {
            if pr.get_str("state") != Some("OPEN") {
                continue;
            }
            let base = pr
                .get("baseRepository")
                .and_then(|b| b.get_str("nameWithOwner"))
                .unwrap_or("");
            if !base.eq_ignore_ascii_case(target_repo) {
                continue;
            }
            let num = pr.get_u64("number").unwrap_or(0);
            if num > 0 && seen_prs.insert(num) {
                if has_clarify && is_pr_re_eligible(pr, viewer) {
                    re_eligible = true;
                }
                linked_prs.push(pr_to_json(pr, "closing_reference"));
            }
        }
    }
    let timeline_truncated = item
        .get("refEvents")
        .and_then(|r| r.get("pageInfo"))
        .and_then(|p| p.get_bool("hasPreviousPage"))
        .unwrap_or(false);
    if let Some(events) = item.get("refEvents").and_then(|r| r.get_array("nodes")) {
        for ev in events {
            let pr = ev.get("source").or_else(|| ev.get("subject"));
            let Some(pr) = pr else {
                continue;
            };
            if pr.get_str("state") != Some("OPEN") {
                continue;
            }
            let base = pr
                .get("baseRepository")
                .and_then(|b| b.get_str("nameWithOwner"))
                .unwrap_or("");
            if !base.eq_ignore_ascii_case(target_repo) {
                continue;
            }
            let num = pr.get_u64("number").unwrap_or(0);
            if num > 0 && seen_prs.insert(num) {
                if has_clarify && is_pr_re_eligible(pr, viewer) {
                    re_eligible = true;
                }
                linked_prs.push(pr_to_json(pr, "cross_reference"));
            }
        }
    }

    let body = item.get_str("body").unwrap_or("");
    let sections = parse_markdown_sections(body);
    let symptom_kind = sections
        .get("symptom kind")
        .map(|s| normalize_symptom(s))
        .unwrap_or_default();

    let mut obj = JsonValue::empty_object();
    obj.set(
        "number",
        JsonValue::Int(item.get_u64("number").unwrap_or(0) as i64),
    );
    obj.set(
        "title",
        JsonValue::String(item.get_str("title").unwrap_or("").to_owned()),
    );
    obj.set(
        "state",
        JsonValue::String(item.get_str("state").unwrap_or("").to_owned()),
    );
    obj.set(
        "url",
        JsonValue::String(item.get_str("url").unwrap_or("").to_owned()),
    );
    obj.set(
        "issue_type",
        extract_issue_type(item)
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    obj.set(
        "labels",
        JsonValue::Array(labels.into_iter().map(JsonValue::String).collect()),
    );
    obj.set(
        "banned_labels",
        JsonValue::Array(banned_labels.into_iter().map(JsonValue::String).collect()),
    );
    obj.set(
        "assignees",
        JsonValue::Array(assignees.into_iter().map(JsonValue::String).collect()),
    );
    obj.set(
        "updated_at",
        JsonValue::String(item.get_str("updatedAt").unwrap_or("").to_owned()),
    );
    obj.set(
        "claimed_at",
        claimed_at.map(JsonValue::String).unwrap_or(JsonValue::Null),
    );
    obj.set(
        "claim_age_secs",
        claim_age_secs
            .map(|v| JsonValue::Int(v as i64))
            .unwrap_or(JsonValue::Null),
    );
    obj.set("claim_stale", JsonValue::Bool(claim_stale));
    obj.set("re_eligible", JsonValue::Bool(re_eligible));
    obj.set("timeline_truncated", JsonValue::Bool(timeline_truncated));
    obj.set(
        "symptom_kind",
        if symptom_kind.is_empty() {
            JsonValue::Null
        } else {
            JsonValue::String(symptom_kind)
        },
    );
    obj.set("linked_prs", JsonValue::Array(linked_prs));
    (obj, claim_stale, re_eligible)
}

fn search_issues_gql(query_str: &str) -> Result<(String, Vec<JsonValue>), String> {
    let gql = format!(
        "query($q: String!) {{ viewer {{ login }} search(query: $q, type: ISSUE, first: 50) {{ nodes {{ ... on Issue {{ {ISSUE_NODE_FIELDS} }} }} }} }}"
    );
    let parsed = run_gh_graphql(&gql, &[("q", query_str.to_owned())])?;
    let viewer = parsed
        .get("data")
        .and_then(|d| d.get("viewer"))
        .and_then(|v| v.get_str("login"))
        .unwrap_or("")
        .to_owned();
    let nodes = parsed
        .get("data")
        .and_then(|d| d.get("search"))
        .and_then(|s| s.get_array("nodes"))
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    Ok((viewer, nodes))
}

/// Fetch open issues using two explicit read-only GraphQL/search calls (unclaimed + claimed/clarify).
pub fn fetch_issues_with_opts(
    repo: &Path,
    target_repo: Option<&str>,
    opts: &FetchOptions,
) -> Result<String, String> {
    let target = resolve_target_repo(repo, target_repo)?;
    let (owner, name) = target
        .split_once('/')
        .ok_or_else(|| format!("invalid repo slug '{target}'"))?;
    let stale_hours = opts.stale_hours.max(1);
    let stale_secs = stale_hours.saturating_mul(3600);
    let now_epoch = now_epoch_secs();

    let mut viewer = String::new();
    let mut raw_items = Vec::new();
    let mut seen_nums = BTreeSet::new();

    if !opts.issue_nums.is_empty() {
        for &num in &opts.issue_nums {
            let gql = format!(
                "query($owner: String!, $name: String!, $num: Int!) {{ viewer {{ login }} repository(owner: $owner, name: $name) {{ issue(number: $num) {{ {ISSUE_NODE_FIELDS} }} }} }}"
            );
            let parsed = run_gh_graphql(
                &gql,
                &[
                    ("owner", owner.to_owned()),
                    ("name", name.to_owned()),
                    ("num", num.to_string()),
                ],
            )?;
            if viewer.is_empty() {
                viewer = parsed
                    .get("data")
                    .and_then(|d| d.get("viewer"))
                    .and_then(|v| v.get_str("login"))
                    .unwrap_or("")
                    .to_owned();
            }
            if let Some(issue) = parsed
                .get("data")
                .and_then(|d| d.get("repository"))
                .and_then(|r| r.get("issue"))
                && let Some(n) = issue.get_u64("number")
                && seen_nums.insert(n)
            {
                raw_items.push(issue.clone());
            }
        }
    } else {
        let mut label_filters = String::new();
        for lbl in &opts.labels {
            validate_gh_label(lbl)?;
            label_filters.push_str(&format!(" label:\"{lbl}\""));
        }
        let type_filter = match opts.issue_type.as_deref() {
            Some(t) => {
                validate_gh_issue_type(t)?;
                format!(" type:{t}")
            }
            None => String::new(),
        };
        // Query 1: open unclaimed and un-clarified issues (server-side exclusion avoids 50-item starvation).
        let q1 = format!(
            "repo:{target} is:issue is:open -label:claimed -label:clarify{label_filters}{type_filter}"
        );
        let (v1, nodes1) = search_issues_gql(&q1)?;
        viewer = v1;
        for n in nodes1 {
            if let Some(num) = n.get_u64("number")
                && seen_nums.insert(num)
            {
                raw_items.push(n);
            }
        }
        // Query 2: claimed/clarify issues so stale (>4h) claims and re-eligible PRs surface.
        let q2 = format!("repo:{target} is:issue is:open label:claimed,clarify{type_filter}");
        let (_, nodes2) = search_issues_gql(&q2)?;
        for n in nodes2 {
            if let Some(num) = n.get_u64("number")
                && seen_nums.insert(num)
            {
                raw_items.push(n);
            }
        }
    }

    let mut out_issues = Vec::new();
    let mut stale_claims = Vec::new();
    let explicit_mode = !opts.issue_nums.is_empty();
    let explicit_claimed = opts.include_claimed || opts.labels.iter().any(|l| l == "claimed");
    let explicit_clarify = opts.include_clarify || opts.labels.iter().any(|l| l == "clarify");

    for raw in &raw_items {
        let num = raw.get_u64("number").unwrap_or(0);
        let labels = extract_labels_gql(raw);
        let has_claimed = labels.iter().any(|l| l == "claimed");
        let has_clarify = labels.iter().any(|l| l == "clarify");
        let (obj, is_stale, is_re_eligible) =
            normalize_issue_json(raw, &target, &viewer, now_epoch, stale_secs);
        if is_stale {
            stale_claims.push(JsonValue::Int(num as i64));
        }
        let include = explicit_mode
            || (!has_claimed && !has_clarify)
            || (has_claimed && (explicit_claimed || is_stale))
            || (has_clarify && (explicit_clarify || is_re_eligible));
        if include {
            out_issues.push(obj);
        }
    }

    if opts.as_json {
        let mut env = JsonValue::empty_object();
        env.set("schema", JsonValue::String("srx.issue.fetch/v1".to_owned()));
        env.set("repo", JsonValue::String(target));
        env.set("fetched_at_epoch", JsonValue::Int(now_epoch as i64));
        env.set("stale_threshold_secs", JsonValue::Int(stale_secs as i64));
        env.set("issues", JsonValue::Array(out_issues));
        env.set("stale_claims", JsonValue::Array(stale_claims));
        return Ok(env.to_pretty_string());
    }

    if out_issues.is_empty() {
        return Ok(format!("No matching open issues in {target}."));
    }
    let mut lines = Vec::new();
    for item in &out_issues {
        let num = item.get_u64("number").unwrap_or(0);
        let title = item.get_str("title").unwrap_or("-");
        let state = item.get_str("state").unwrap_or("-");
        let itype = item.get_str("issue_type").unwrap_or("-");
        let item_labels = extract_labels_gql(item).join(",");
        let prs = item
            .get_array("linked_prs")
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| p.get_u64("number").map(|n| format!("#{n}")))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let stale_tag = if item.get_bool("claim_stale").unwrap_or(false) {
            " STALE"
        } else {
            ""
        };
        let re_tag = if item.get_bool("re_eligible").unwrap_or(false) {
            " RE-ELIGIBLE"
        } else {
            ""
        };
        lines.push(format!(
            "#{num} | {state} | type={itype} | labels=[{item_labels}] | prs=[{prs}]{stale_tag}{re_tag} | {title}"
        ));
    }
    Ok(lines.join("\n"))
}

/// Backward-compatible wrapper around `fetch_issues_with_opts`.
pub fn fetch_issues(
    repo: &Path,
    target_repo: Option<&str>,
    issue_nums: &[u64],
    labels: &[String],
    as_json: bool,
) -> Result<String, String> {
    fetch_issues_with_opts(
        repo,
        target_repo,
        &FetchOptions {
            issue_nums: issue_nums.to_vec(),
            labels: labels.to_vec(),
            stale_hours: DEFAULT_STALE_CLAIM_HOURS,
            as_json,
            ..FetchOptions::default()
        },
    )
}

/// Validate an issue payload (GraphQL or REST JSON) against static Trinity profile rules.
pub fn validate_intake_json(raw_json: &str, profile: &str) -> Result<IntakeReport, String> {
    let allowed_surfaces = allowed_surfaces_for_profile(profile)?;
    if raw_json.len() > MAX_BODY_BYTES.saturating_mul(2) {
        return Err(format!(
            "intake payload exceeds {} byte limit.",
            MAX_BODY_BYTES.saturating_mul(2)
        ));
    }
    let root = parse_json(raw_json)?;
    let issue = root.get("issue").unwrap_or(&root);
    let issue_number = issue.get_u64("number").unwrap_or(0);
    let body = issue.get_str("body").unwrap_or("");
    let issue_type = extract_issue_type(issue).unwrap_or_default();
    let labels = extract_labels_gql(issue);

    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let push_err = |errors: &mut Vec<IntakeError>, code: &str, field: &str, message: &str| {
        errors.push(IntakeError {
            code: code.to_owned(),
            field: field.to_owned(),
            message: message.to_owned(),
        });
    };

    if body.len() > MAX_BODY_BYTES {
        push_err(
            &mut errors,
            "BODY_TOO_LARGE",
            "body",
            "issue body exceeds 65536 bytes",
        );
    }
    if body.chars().any(|c| c == '\0' || is_bidi_override(c)) {
        push_err(
            &mut errors,
            "FORBIDDEN_CHARS",
            "body",
            "issue body contains NUL or BiDi override characters",
        );
    }
    if !scan_secret_residue(body).is_empty() {
        push_err(
            &mut errors,
            "SECRET_RESIDUE",
            "body",
            "issue body contains possible secret residue (redacted)",
        );
    }
    if labels
        .iter()
        .any(|l| l.eq_ignore_ascii_case("under-review"))
    {
        push_err(
            &mut errors,
            "BANNED_LABEL",
            "labels",
            "banned label 'under-review' present",
        );
    }

    let sections = parse_markdown_sections(body);
    let surface = sections
        .get("surface")
        .map(|s| normalize_surface(s))
        .unwrap_or_default();
    let symptom_kind = sections
        .get("symptom kind")
        .map(|s| normalize_symptom(s))
        .unwrap_or_default();

    let security_redirect = symptom_kind == "security-policy";
    if security_redirect {
        warnings.push(
            "Security vulnerability report: follow SECURITY.md instead of public GitHub issues."
                .to_owned(),
        );
    }

    if issue_type != "Bug" && issue_type != "Feature" {
        push_err(
            &mut errors,
            "INVALID_TYPE",
            "type",
            "issue type must be 'Bug' or 'Feature'",
        );
    }
    if surface.is_empty() || !allowed_surfaces.contains(&surface.as_str()) {
        push_err(
            &mut errors,
            "INVALID_SURFACE",
            "surface",
            &format!(
                "surface '{surface}' not allowed for profile '{profile}' (allowed: {})",
                allowed_surfaces.join(", ")
            ),
        );
    }

    if issue_type == "Bug" {
        if symptom_kind.is_empty() || !ALLOWED_SYMPTOMS.contains(&symptom_kind.as_str()) {
            push_err(
                &mut errors,
                "INVALID_SYMPTOM",
                "symptom_kind",
                "symptom_kind must be crash, wrong-result, regression, doc-or-spec-defect, or security-policy",
            );
        }
        for (key, field) in [
            ("operating system and version", "os"),
            ("steps to reproduce", "steps"),
        ] {
            if sections
                .get(key)
                .is_none_or(|v| is_missing_section_value(v))
            {
                push_err(
                    &mut errors,
                    "MISSING_SECTION",
                    field,
                    &format!("missing or placeholder section '### {key}'"),
                );
            }
        }
        let has_split = sections
            .get("expected behavior")
            .is_some_and(|v| !is_missing_section_value(v))
            && sections
                .get("actual behavior")
                .is_some_and(|v| !is_missing_section_value(v));
        let has_legacy = sections
            .get("expected vs actual behavior")
            .is_some_and(|v| !is_missing_section_value(v));
        if !has_split && !has_legacy {
            push_err(
                &mut errors,
                "MISSING_SECTION",
                "expected",
                "missing 'Expected Behavior' / 'Actual Behavior' section",
            );
        } else if has_legacy && !has_split {
            warnings.push("legacy 'Expected vs Actual Behavior' section accepted".to_owned());
        }
    } else if issue_type == "Feature" {
        for (key, field) in [
            ("problem statement", "problem"),
            ("pure-rust proposal", "proposal"),
            ("license and security impact", "license_impact"),
            ("acceptance criteria", "acceptance"),
        ] {
            if sections
                .get(key)
                .is_none_or(|v| is_missing_section_value(v))
            {
                push_err(
                    &mut errors,
                    "MISSING_SECTION",
                    field,
                    &format!("missing or placeholder section '### {key}'"),
                );
            }
        }
    }

    let valid = errors.is_empty() && !security_redirect;
    Ok(IntakeReport {
        issue_number,
        issue_type,
        profile: profile.to_owned(),
        surface,
        symptom_kind,
        valid,
        security_redirect,
        errors,
        warnings,
    })
}

pub fn intake_report_to_json(report: &IntakeReport) -> String {
    let mut obj = JsonValue::empty_object();
    obj.set(
        "schema",
        JsonValue::String("srx.issue.intake/v1".to_owned()),
    );
    obj.set("issue_number", JsonValue::Int(report.issue_number as i64));
    obj.set("issue_type", JsonValue::String(report.issue_type.clone()));
    obj.set("profile", JsonValue::String(report.profile.clone()));
    obj.set("surface", JsonValue::String(report.surface.clone()));
    obj.set(
        "symptom_kind",
        JsonValue::String(report.symptom_kind.clone()),
    );
    obj.set("valid", JsonValue::Bool(report.valid));
    obj.set(
        "security_redirect",
        JsonValue::Bool(report.security_redirect),
    );
    obj.set(
        "errors",
        JsonValue::Array(
            report
                .errors
                .iter()
                .map(|e| {
                    let mut eo = JsonValue::empty_object();
                    eo.set("code", JsonValue::String(e.code.clone()));
                    eo.set("field", JsonValue::String(e.field.clone()));
                    eo.set("message", JsonValue::String(e.message.clone()));
                    eo
                })
                .collect(),
        ),
    );
    obj.set(
        "warnings",
        JsonValue::Array(
            report
                .warnings
                .iter()
                .map(|w| JsonValue::String(w.clone()))
                .collect(),
        ),
    );
    obj.to_pretty_string()
}

pub fn fetch_issue_for_intake(
    repo: &Path,
    target_repo: Option<&str>,
    issue_num: u64,
) -> Result<String, String> {
    if issue_num == 0 {
        return Err("issue number must be greater than zero.".to_owned());
    }
    let target = resolve_target_repo(repo, target_repo)?;
    let (owner, name) = target
        .split_once('/')
        .ok_or_else(|| format!("invalid repo slug '{target}'"))?;
    let gql = "query($owner: String!, $name: String!, $num: Int!) { repository(owner: $owner, name: $name) { issue(number: $num) { number body issueType { name } labels(first: 20) { nodes { name } } } } }";
    let parsed = run_gh_graphql(
        gql,
        &[
            ("owner", owner.to_owned()),
            ("name", name.to_owned()),
            ("num", issue_num.to_string()),
        ],
    )?;
    let issue = parsed
        .get("data")
        .and_then(|d| d.get("repository"))
        .and_then(|r| r.get("issue"))
        .ok_or_else(|| format!("issue #{issue_num} not found in {target}"))?;
    Ok(issue.to_compact_string())
}

/// Claim an issue for active work, resolving `@me` and enforcing `>4h` stale reclaim.
pub fn claim_issue(
    repo: &Path,
    target_repo: Option<&str>,
    issue_num: u64,
    assignee: Option<&str>,
    reclaim: bool,
) -> Result<String, String> {
    if issue_num == 0 {
        return Err("issue number must be greater than zero.".to_owned());
    }
    let target = resolve_target_repo(repo, target_repo)?;
    let (owner, name) = target
        .split_once('/')
        .ok_or_else(|| format!("invalid repo slug '{target}'"))?;
    let gql = "query($owner: String!, $name: String!, $num: Int!) { viewer { login } repository(owner: $owner, name: $name) { issue(number: $num) { state updatedAt labels(first: 20) { nodes { name } } assignees(first: 10) { nodes { login } } labeledEvents: timelineItems(last: 25, itemTypes: [LABELED_EVENT]) { nodes { ... on LabeledEvent { createdAt label { name } } } } } } }";
    let parsed = run_gh_graphql(
        gql,
        &[
            ("owner", owner.to_owned()),
            ("name", name.to_owned()),
            ("num", issue_num.to_string()),
        ],
    )?;
    let viewer = parsed
        .get("data")
        .and_then(|d| d.get("viewer"))
        .and_then(|v| v.get_str("login"))
        .unwrap_or("")
        .to_owned();
    let issue = parsed
        .get("data")
        .and_then(|d| d.get("repository"))
        .and_then(|r| r.get("issue"))
        .ok_or_else(|| format!("issue #{issue_num} not found in {target}"))?;

    if issue.get_str("state") == Some("CLOSED") {
        return Err(format!("issue #{issue_num} is already CLOSED."));
    }

    let current_labels = extract_labels_gql(issue);
    let current_assignees = extract_assignees_gql(issue);
    let requested = assignee.unwrap_or("@me");
    validate_gh_assignee(requested)?;
    let resolved_assignee = if requested == "@me" && !viewer.is_empty() {
        viewer.as_str()
    } else {
        requested
    };

    let foreign_claim = current_labels.iter().any(|l| l == "claimed")
        && !current_assignees.is_empty()
        && !current_assignees.iter().any(|a| a == resolved_assignee);
    if foreign_claim {
        let claimed_at =
            extract_claimed_at(issue).or_else(|| issue.get_str("updatedAt").map(str::to_owned));
        let age_secs = claimed_at
            .as_deref()
            .and_then(|ts| age_since_rfc3339_secs(ts, now_epoch_secs()).ok())
            .unwrap_or(0);
        if !reclaim {
            return Err(format!(
                "issue #{issue_num} is already claimed by [{}] (age={age_secs}s). Pass --reclaim only after >14400s (4h).",
                current_assignees.join(", ")
            ));
        }
        if age_secs <= DEFAULT_STALE_CLAIM_HOURS.saturating_mul(3600) {
            return Err(format!(
                "refusing --reclaim on #{issue_num}: claim age is {age_secs}s (must exceed 14400s / 4h)."
            ));
        }
    }

    let mut args = vec![
        "issue".to_owned(),
        "edit".to_owned(),
        issue_num.to_string(),
        "--repo".to_owned(),
        target.clone(),
        "--add-label".to_owned(),
        "claimed".to_owned(),
        "--add-assignee".to_owned(),
        resolved_assignee.to_owned(),
    ];
    for lbl in ["clarify", "blocked", "verifying", "under-review"] {
        if current_labels.iter().any(|l| l.eq_ignore_ascii_case(lbl)) {
            args.push("--remove-label".to_owned());
            args.push(lbl.to_owned());
        }
    }
    if reclaim {
        for old in &current_assignees {
            if old != resolved_assignee && validate_gh_assignee(old).is_ok() {
                args.push("--remove-assignee".to_owned());
                args.push(old.clone());
            }
        }
    }
    let _ = run_gh(&args)?;
    log_issue_event(repo, &format!("issue-{issue_num}"), "issue_claim", "Ok");
    Ok(format!(
        "OK: claimed #{issue_num} in {target} (assignee={resolved_assignee})"
    ))
}

/// Post a secret-screened comment and optionally apply `clarify` or `blocked` labels.
pub fn comment_issue(
    repo: &Path,
    target_repo: Option<&str>,
    issue_num: u64,
    body: &str,
    mode: CommentMode,
) -> Result<String, String> {
    if issue_num == 0 {
        return Err("issue number must be greater than zero.".to_owned());
    }
    let formatted = prepare_comment_body(body, mode)?;
    let target = resolve_target_repo(repo, target_repo)?;

    let _ = run_gh(&[
        "issue".to_owned(),
        "comment".to_owned(),
        issue_num.to_string(),
        "--repo".to_owned(),
        target.clone(),
        "--body".to_owned(),
        formatted,
    ])?;

    match mode {
        CommentMode::Clarify => {
            let _ = run_gh(&[
                "issue".to_owned(),
                "edit".to_owned(),
                issue_num.to_string(),
                "--repo".to_owned(),
                target.clone(),
                "--add-label".to_owned(),
                "clarify".to_owned(),
                "--remove-label".to_owned(),
                "claimed".to_owned(),
            ])?;
        }
        CommentMode::Blocked => {
            let _ = run_gh(&[
                "issue".to_owned(),
                "edit".to_owned(),
                issue_num.to_string(),
                "--repo".to_owned(),
                target.clone(),
                "--add-label".to_owned(),
                "blocked".to_owned(),
                "--remove-label".to_owned(),
                "claimed".to_owned(),
            ])?;
        }
        CommentMode::Plain | CommentMode::Decision => {}
    }

    log_issue_event(repo, &format!("issue-{issue_num}"), "issue_comment", "Ok");
    Ok(format!("OK: posted comment on #{issue_num} in {target}"))
}

/// Evaluate `main` ancestry and CI check status read-only via GitHub API (never runs `git fetch`).
pub fn ci_status(
    repo: &Path,
    target_repo: Option<&str>,
    commit_ref: &str,
) -> Result<CiStatusReport, String> {
    validate_git_ref(commit_ref)?;
    let target = resolve_target_repo(repo, target_repo)?;
    let sha = if is_valid_git_hex_oid(commit_ref) {
        commit_ref.to_owned()
    } else {
        let local = git_output(repo, &["rev-parse", commit_ref])?
            .trim()
            .to_owned();
        if !is_valid_git_hex_oid(&local) {
            return Err(format!("invalid resolved commit SHA '{local}'"));
        }
        local
    };

    // Compare API determines whether `sha` is already contained in remote `main`.
    let cmp_ep = format!("repos/{target}/compare/main...{sha}");
    let cmp_raw = match run_gh(&["api".to_owned(), cmp_ep]) {
        Ok(s) => s,
        Err(_) => {
            return Ok(CiStatusReport {
                commit: sha,
                on_origin_main: false,
                state: CiState::AvailabilityHold,
                runs_checked: 0,
            });
        }
    };
    let cmp = parse_json(&cmp_raw)?;
    let on_origin_main = matches!(cmp.get_str("status"), Some("behind" | "identical"));

    let checks_ep = format!("repos/{target}/commits/{sha}/check-runs");
    let checks_raw = match run_gh(&["api".to_owned(), checks_ep]) {
        Ok(s) => s,
        Err(_) => {
            return Ok(CiStatusReport {
                commit: sha,
                on_origin_main,
                state: CiState::AvailabilityHold,
                runs_checked: 0,
            });
        }
    };
    let parsed_checks = parse_json(&checks_raw)?;
    let mut runs_checked = 0usize;
    let mut any_failed = false;
    let mut any_action_required = false;
    let mut any_pending = false;
    let mut any_real_success = false;

    if let Some(runs) = parsed_checks.get_array("check_runs") {
        runs_checked = runs.len();
        for r in runs {
            let status = r.get_str("status").unwrap_or("");
            let conclusion = r.get_str("conclusion").unwrap_or("");
            if status != "completed" {
                any_pending = true;
            } else if conclusion == "success" {
                any_real_success = true;
            } else if conclusion == "skipped" || conclusion == "neutral" {
                // Skipped/neutral alone must not produce Green.
            } else if conclusion == "action_required" {
                any_action_required = true;
            } else {
                any_failed = true;
            }
        }
    }

    let state = if any_failed {
        CiState::Failed
    } else if any_action_required {
        CiState::ActionRequired
    } else if any_pending {
        CiState::Pending
    } else if any_real_success {
        CiState::Green
    } else {
        CiState::NotFound
    };

    Ok(CiStatusReport {
        commit: sha,
        on_origin_main,
        state,
        runs_checked,
    })
}

/// Close an issue with class validation, secret screening, and CI verification for code fixes.
pub fn close_issue(
    repo: &Path,
    target_repo: Option<&str>,
    issue_num: u64,
    class: &str,
    summary: &str,
    commit: Option<&str>,
) -> Result<String, String> {
    if issue_num == 0 {
        return Err("issue number must be greater than zero.".to_owned());
    }
    let reason = match class {
        "fix" | "already-fixed" => "completed",
        "working-as-designed" | "duplicate" | "wontfix" => "not planned",
        other => {
            return Err(format!(
                "invalid --class '{other}'. Allowed: fix, already-fixed, working-as-designed, duplicate, wontfix."
            ));
        }
    };
    let clean_summary = summary.trim();
    if clean_summary.is_empty() {
        return Err("--summary cannot be empty.".to_owned());
    }
    if clean_summary.len() > MAX_ISSUE_COMMENT_BYTES {
        return Err(format!(
            "--summary exceeds {MAX_ISSUE_COMMENT_BYTES} byte limit."
        ));
    }
    if contains_forbidden_text_char(clean_summary) {
        return Err("--summary contains forbidden control or BiDi characters.".to_owned());
    }
    let hits = scan_secret_residue(clean_summary);
    if !hits.is_empty() {
        return Err(format!("SECRET_RESIDUE: {}", hits.join("; ")));
    }

    let target = resolve_target_repo(repo, target_repo)?;
    let requires_ci = matches!(class, "fix" | "already-fixed");
    let mut commit_note = String::new();

    if requires_ci {
        let commit_ref = commit.ok_or_else(|| {
            format!("--commit <ref> is required when closing with --class '{class}'.")
        })?;
        let status = ci_status(repo, Some(&target), commit_ref)?;
        if !status.on_origin_main {
            return Err(format!(
                "commit {} is not an ancestor of origin/main. Push and rebase before closing #{issue_num}.",
                &status.commit[..status.commit.len().min(10)]
            ));
        }
        if status.state != CiState::Green {
            let _ = run_gh(&[
                "issue".to_owned(),
                "edit".to_owned(),
                issue_num.to_string(),
                "--repo".to_owned(),
                target.clone(),
                "--add-label".to_owned(),
                "verifying".to_owned(),
                "--remove-label".to_owned(),
                "claimed".to_owned(),
            ])?;
            return Err(format!(
                "CI status for {} is '{}' (runs={}). Labeled #{issue_num} as 'verifying'; rerun close after CI is green.",
                &status.commit[..status.commit.len().min(10)],
                status.state.as_str(),
                status.runs_checked
            ));
        }
        commit_note = format!(
            " (commit `{}`)",
            &status.commit[..status.commit.len().min(10)]
        );
    }

    let view_raw = run_gh(&[
        "issue".to_owned(),
        "view".to_owned(),
        issue_num.to_string(),
        "--repo".to_owned(),
        target.clone(),
        "--json".to_owned(),
        "labels".to_owned(),
    ])?;
    let current_labels = parse_json(&view_raw)
        .map(|v| extract_labels_gql(&v))
        .unwrap_or_default();

    let comment = format!("Closed as `{class}`{commit_note}: {clean_summary}");
    let _ = run_gh(&[
        "issue".to_owned(),
        "comment".to_owned(),
        issue_num.to_string(),
        "--repo".to_owned(),
        target.clone(),
        "--body".to_owned(),
        comment,
    ])?;

    let mut edit_args = vec![
        "issue".to_owned(),
        "edit".to_owned(),
        issue_num.to_string(),
        "--repo".to_owned(),
        target.clone(),
    ];
    let mut remove_any = false;
    for lbl in WORKFLOW_LABELS.iter().chain(BANNED_LABELS.iter()) {
        if current_labels.iter().any(|l| l.eq_ignore_ascii_case(lbl)) {
            edit_args.push("--remove-label".to_owned());
            edit_args.push((*lbl).to_owned());
            remove_any = true;
        }
    }
    if remove_any {
        let _ = run_gh(&edit_args)?;
    }

    let _ = run_gh(&[
        "issue".to_owned(),
        "close".to_owned(),
        issue_num.to_string(),
        "--repo".to_owned(),
        target.clone(),
        "--reason".to_owned(),
        reason.to_owned(),
    ])?;

    log_issue_event(repo, &format!("issue-{issue_num}"), "issue_close", "Ok");
    Ok(format!(
        "OK: closed #{issue_num} in {target} as {class} ({reason})"
    ))
}

#[cfg(test)]
mod issue_hardening_tests {
    use super::*;

    #[test]
    fn slug_label_and_issue_type_reject_query_and_file_injection() {
        assert!(validate_repo_slug("SharbhDev/sharbh").is_ok());
        assert!(validate_repo_slug("@etc/passwd").is_err());
        assert!(validate_repo_slug("owner/@secret").is_err());
        assert!(validate_repo_slug("owner/repo\" is:closed").is_err());
        assert!(validate_repo_slug("./repo").is_err());

        assert!(validate_gh_label("bug").is_ok());
        assert!(validate_gh_label("good first issue").is_ok());
        assert!(validate_gh_label("   ").is_err());
        assert!(validate_gh_label("bug\" -is:open").is_err());
        assert!(validate_gh_label("bug\\slash").is_err());
        assert!(validate_gh_label("bug\u{200B}").is_err());

        assert!(validate_gh_issue_type("Bug").is_ok());
        assert!(validate_gh_issue_type("Feature_Req-1").is_ok());
        assert!(validate_gh_issue_type("Bug is:closed").is_err());
        assert!(validate_gh_issue_type("-Bug").is_err());
        assert!(validate_gh_issue_type("Bug\"or").is_err());
    }

    #[test]
    fn comment_and_review_bodies_reject_control_and_invisible_chars() {
        assert!(prepare_comment_body("valid\nline\ttab", CommentMode::Plain).is_ok());
        assert!(prepare_comment_body("bad\u{001b}[31m", CommentMode::Plain).is_err());
        assert!(prepare_comment_body("bad\u{E0001}", CommentMode::Plain).is_err());
        assert!(prepare_review_body("bad\u{0007}bell").is_err());
        assert!(prepare_review_body("bad\u{200B}zwsp").is_err());
    }
}
