//! Multi-forge clients, origin-pinned redirects, `ApprovalReceipt` mutation gates,
//! and GitHub Projects v2 + Stacks merge-through (`FF-081`, `FF-083`..`FF-086`).

use crate::prompt::cached_secret_matcher;
use crate::runtime::ForgeOriginPolicy;
use crate::types::{AgentError, CreatedIssue, ForgeKind, IssueSummary, PullRequestSummary};
use serde::{Deserialize, Serialize};
use srx_policy::{ScrubStatus, SecretMatcher};
use srx_proto::{ApprovalDecision, ApprovalReceipt, EgressTier, HardwareSig};
use std::collections::{BTreeMap, BTreeSet};

/// HTTP method used by [`ForgeHttpRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForgeHttpMethod {
    Get,
    Post,
    Put,
    Patch,
}

/// Outbound forge HTTP request carrying only an opaque broker credential reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeHttpRequest {
    pub method: ForgeHttpMethod,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub broker_credential_ref: Option<String>,
}

/// Approval and egress context shared by forge mutation operations.
#[derive(Clone, Copy, Debug)]
pub struct MutationContext<'a> {
    pub approval: Option<&'a ApprovalReceipt>,
    pub now_ns: i64,
    pub egress: EgressTier,
}

/// Response returned by a [`ForgeHttpTransport`] implementation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

/// Renderer- and client-agnostic HTTP seam for forge and tracker providers.
pub trait ForgeHttpTransport: Send + Sync {
    fn send(&self, req: &ForgeHttpRequest) -> Result<ForgeHttpResponse, AgentError>;
}

const MAX_BROKER_REF_BYTES: usize = 512;
const MAX_URL_SEGMENT_BYTES: usize = 256;
const MAX_FORGE_HEADERS: usize = 64;
const MAX_FORGE_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_FORGE_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_FORGE_ITEMS: usize = 1_000;
const MAX_STACK_BRANCHES: usize = 128;
const MAX_GRAPHQL_ID_BYTES: usize = 256;

const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

const RAW_AUTH_HEADERS: &[&str] = &[
    "authorization",
    "private-token",
    "proxy-authorization",
    "x-api-key",
    "cookie",
    "set-cookie",
    "x-auth-token",
    "x-gitlab-token",
    "x-github-token",
    "api-key",
];

fn is_valid_broker_ref(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_BROKER_REF_BYTES {
        return false;
    }
    let rest = raw
        .strip_prefix("aws://")
        .or_else(|| raw.strip_prefix("op://"))
        .or_else(|| raw.strip_prefix("keychain://"));
    let Some(rest) = rest else {
        return false;
    };
    if rest.is_empty()
        || rest.contains("..")
        || raw.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || is_bidi_or_invisible(c)
                || matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\\')
        })
    {
        return false;
    }
    !matches!(
        cached_secret_matcher().scan(raw.as_bytes()),
        ScrubStatus::SecretFound { .. }
    )
}

/// Verifies outbound forge requests obey egress mode, carry zero raw auth headers, and leak zero secrets.
pub fn validate_outbound_forge_request(
    req: &ForgeHttpRequest,
    egress: EgressTier,
) -> Result<(), AgentError> {
    if egress == EgressTier::AirgapLocal {
        return Err(AgentError::PolicyDenied {
            reason: "forge HTTP request blocked under AirgapLocal".to_owned(),
        });
    }
    if req.url.is_empty()
        || req
            .url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(AgentError::OriginMismatch {
            target: req.url.clone(),
        });
    }
    if req.headers.len() > MAX_FORGE_HEADERS {
        return Err(AgentError::PolicyDenied {
            reason: "forge request exceeded maximum header count".to_owned(),
        });
    }
    if let Some(ref cred_ref) = req.broker_credential_ref
        && !is_valid_broker_ref(cred_ref)
    {
        return Err(AgentError::SecretBlocked);
    }
    let matcher = cached_secret_matcher();
    if matches!(
        matcher.scan(req.url.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(AgentError::SecretBlocked);
    }
    for (k, v) in &req.headers {
        if k.trim().is_empty()
            || k.chars().any(|c| c.is_control() || is_bidi_or_invisible(c))
            || v.chars().any(|c| c.is_control() || is_bidi_or_invisible(c))
        {
            return Err(AgentError::PolicyDenied {
                reason: "invalid control or bidi character or empty forge request header"
                    .to_owned(),
            });
        }
        let lower_k = k.trim().to_ascii_lowercase();
        if RAW_AUTH_HEADERS.contains(&lower_k.as_str()) {
            return Err(AgentError::SecretBlocked);
        }
        if matches!(matcher.scan(k.as_bytes()), ScrubStatus::SecretFound { .. })
            || matches!(matcher.scan(v.as_bytes()), ScrubStatus::SecretFound { .. })
        {
            return Err(AgentError::SecretBlocked);
        }
    }
    if let Some(body) = &req.body {
        if body.len() > MAX_FORGE_BODY_BYTES {
            return Err(AgentError::PolicyDenied {
                reason: "forge request body exceeded maximum size".to_owned(),
            });
        }
        if matches!(
            matcher.scan(body.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(AgentError::SecretBlocked);
        }
    }
    Ok(())
}

/// Enforces a valid, unexpired, non-zero signed human [`ApprovalReceipt`] before mutations.
pub fn verify_mutation_approval(
    approval: Option<&ApprovalReceipt>,
    now_ns: i64,
) -> Result<(), AgentError> {
    let Some(receipt) = approval else {
        return Err(AgentError::PolicyDenied {
            reason: "missing ApprovalReceipt for forge or tracker mutation".to_owned(),
        });
    };
    let decision_ok = matches!(
        receipt.decision,
        ApprovalDecision::ApproveOnce | ApprovalDecision::AllowForSession { .. }
    );
    if !decision_ok {
        return Err(AgentError::PolicyDenied {
            reason: "ApprovalReceipt decision does not authorize mutation".to_owned(),
        });
    }
    if receipt.expires_ns <= now_ns {
        return Err(AgentError::PolicyDenied {
            reason: "ApprovalReceipt has expired".to_owned(),
        });
    }
    let sig_ok = match &receipt.signature {
        HardwareSig::Ed25519(bytes) => bytes.iter().any(|&b| b != 0),
        HardwareSig::EcdsaP256Der(bytes) => !bytes.is_empty() && bytes.iter().any(|&b| b != 0),
    };
    if !sig_ok {
        return Err(AgentError::PolicyDenied {
            reason: "ApprovalReceipt carries an empty or zero signature".to_owned(),
        });
    }
    Ok(())
}

/// Executes an origin-pinned request and rejects any `3xx` redirect leaving `policy.pinned_origin`.
pub fn execute_pinned_request(
    transport: &dyn ForgeHttpTransport,
    policy: &ForgeOriginPolicy,
    req: &ForgeHttpRequest,
    egress: EgressTier,
) -> Result<ForgeHttpResponse, AgentError> {
    validate_outbound_forge_request(req, egress)?;
    policy.check_redirect(&req.url)?;
    let resp = transport.send(req)?;
    if (300..400).contains(&resp.status) {
        let locs: Vec<&str> = resp
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str())
            .collect();
        if locs.len() != 1 {
            return Err(AgentError::OriginMismatch {
                target: locs.into_iter().next().unwrap_or_default().to_owned(),
            });
        }
        policy.check_redirect(locs[0])?;
    }
    Ok(resp)
}

fn parse_strict_port(port_s: &str) -> Option<u16> {
    if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_s.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

fn is_valid_unbracketed_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || host.contains('[')
        || host.contains(']')
        || host.contains(':')
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn require_https_origin(host_url: &str) -> Result<String, AgentError> {
    let trimmed = host_url.trim().trim_end_matches('/');
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(AgentError::OriginMismatch {
            target: host_url.to_owned(),
        });
    };
    if rest.is_empty()
        || rest.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || is_bidi_or_invisible(c)
                || matches!(c, '/' | '?' | '#' | '@' | '\\')
        })
    {
        return Err(AgentError::OriginMismatch {
            target: host_url.to_owned(),
        });
    }
    if let Some(bracket_rest) = rest.strip_prefix('[') {
        let Some((ipv6, after)) = bracket_rest.split_once(']') else {
            return Err(AgentError::OriginMismatch {
                target: host_url.to_owned(),
            });
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(AgentError::OriginMismatch {
                target: host_url.to_owned(),
            });
        }
        if !after.is_empty() {
            let Some(port_s) = after.strip_prefix(':') else {
                return Err(AgentError::OriginMismatch {
                    target: host_url.to_owned(),
                });
            };
            if parse_strict_port(port_s).is_none() {
                return Err(AgentError::OriginMismatch {
                    target: host_url.to_owned(),
                });
            }
        }
    } else if let Some((host, port_s)) = rest.split_once(':') {
        if !is_valid_unbracketed_host(host) || parse_strict_port(port_s).is_none() {
            return Err(AgentError::OriginMismatch {
                target: host_url.to_owned(),
            });
        }
    } else if !is_valid_unbracketed_host(rest) {
        return Err(AgentError::OriginMismatch {
            target: host_url.to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_url_segment(label: &str, seg: &str, allow_pct_slash: bool) -> Result<(), AgentError> {
    if seg.is_empty()
        || seg.len() > MAX_URL_SEGMENT_BYTES
        || seg == "."
        || seg == ".."
        || seg.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || is_bidi_or_invisible(c)
                || matches!(c, '/' | '\\' | '?' | '#' | '@')
        })
    {
        return Err(AgentError::PolicyDenied {
            reason: format!("invalid forge URL segment: {label}"),
        });
    }
    let lower = seg.to_ascii_lowercase();
    if lower.contains("%25")
        || lower.contains("%2e%2e")
        || lower.contains("%2e.")
        || lower.contains(".%2e")
        || lower.contains("%00")
        || lower.contains("%0a")
        || lower.contains("%0d")
        || lower.contains("%5c")
        || (!allow_pct_slash && lower.contains("%2f"))
    {
        return Err(AgentError::PolicyDenied {
            reason: format!("encoded traversal or control byte in forge URL segment: {label}"),
        });
    }
    if allow_pct_slash
        && !lower
            .split("%2f")
            .all(|part| !part.is_empty() && part != "." && part != "..")
    {
        return Err(AgentError::PolicyDenied {
            reason: format!("traversal or empty path segment in forge URL segment: {label}"),
        });
    }
    Ok(())
}

fn ensure_2xx(forge: &str, status: u16) -> Result<(), AgentError> {
    if !(200..300).contains(&status) {
        return Err(AgentError::TransportFailed {
            detail: format!("{forge} returned HTTP {status}"),
        });
    }
    Ok(())
}

fn parse_pr_list(
    body: &str,
    title_key: &str,
    num_key: &str,
) -> Result<Vec<PullRequestSummary>, AgentError> {
    if body.len() > MAX_FORGE_RESPONSE_BYTES {
        return Err(AgentError::TransportFailed {
            detail: "PR payload exceeded maximum size".to_owned(),
        });
    }
    let val: serde_json::Value =
        serde_json::from_str(body).map_err(|e| AgentError::TransportFailed {
            detail: format!("invalid PR JSON: {e}"),
        })?;
    let items = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val.get("value").and_then(serde_json::Value::as_array) {
        arr.as_slice()
    } else if let Some(arr) = val.get("values").and_then(serde_json::Value::as_array) {
        arr.as_slice()
    } else {
        return Err(AgentError::TransportFailed {
            detail: "PR payload missing array".to_owned(),
        });
    };
    if items.len() > MAX_FORGE_ITEMS {
        return Err(AgentError::TransportFailed {
            detail: "PR payload exceeded maximum item count".to_owned(),
        });
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let number = item
            .get(num_key)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let title = item
            .get(title_key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let head_ref = item
            .get("source_branch")
            .or_else(|| item.get("sourceRefName"))
            .or_else(|| item.get("head").and_then(|h| h.get("ref")))
            .or_else(|| {
                item.get("source")
                    .and_then(|s| s.get("branch"))
                    .and_then(|b| b.get("name"))
            })
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let base_ref = item
            .get("target_branch")
            .or_else(|| item.get("targetRefName"))
            .or_else(|| item.get("base").and_then(|b| b.get("ref")))
            .or_else(|| {
                item.get("destination")
                    .and_then(|d| d.get("branch"))
                    .and_then(|b| b.get("name"))
            })
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let state = item
            .get("state")
            .or_else(|| item.get("status"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("open")
            .to_owned();
        out.push(PullRequestSummary {
            number,
            title,
            head_ref,
            base_ref,
            state,
        });
    }
    Ok(out)
}

fn parse_issue_list(
    body: &str,
    num_key: &str,
    url_key: &str,
) -> Result<Vec<IssueSummary>, AgentError> {
    if body.len() > MAX_FORGE_RESPONSE_BYTES {
        return Err(AgentError::TransportFailed {
            detail: "issue payload exceeded maximum size".to_owned(),
        });
    }
    let val: serde_json::Value =
        serde_json::from_str(body).map_err(|e| AgentError::TransportFailed {
            detail: format!("invalid issue JSON: {e}"),
        })?;
    let items = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val.get("values").and_then(serde_json::Value::as_array) {
        arr.as_slice()
    } else if let Some(arr) = val.get("value").and_then(serde_json::Value::as_array) {
        arr.as_slice()
    } else {
        return Err(AgentError::TransportFailed {
            detail: "issue payload missing array".to_owned(),
        });
    };
    if items.len() > MAX_FORGE_ITEMS {
        return Err(AgentError::TransportFailed {
            detail: "issue payload exceeded maximum item count".to_owned(),
        });
    }
    Ok(items
        .iter()
        .map(|item| IssueSummary {
            number: item
                .get(num_key)
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            title: item
                .get("title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned(),
            state: item
                .get("state")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("open")
                .to_owned(),
            url: item
                .get(url_key)
                .or_else(|| item.get("url"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
        .collect())
}

fn parse_created_issue(
    body: &str,
    num_key: &str,
    url_key: &str,
) -> Result<CreatedIssue, AgentError> {
    if body.len() > MAX_FORGE_RESPONSE_BYTES {
        return Err(AgentError::TransportFailed {
            detail: "created-issue payload exceeded maximum size".to_owned(),
        });
    }
    let val: serde_json::Value =
        serde_json::from_str(body).map_err(|e| AgentError::TransportFailed {
            detail: format!("invalid created-issue JSON: {e}"),
        })?;
    Ok(CreatedIssue {
        number: val
            .get(num_key)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        url: val
            .get(url_key)
            .or_else(|| val.get("url"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned(),
    })
}

/// Origin-pinned GitLab forge client (`FF-083`).
pub struct GitLabForgeClient {
    pub policy: ForgeOriginPolicy,
    pub broker_ref: String,
}

impl GitLabForgeClient {
    /// Creates a client pinned strictly to `gitlab_host` (`GITLAB_HOST`).
    pub fn new(gitlab_host: &str, broker_ref: impl Into<String>) -> Result<Self, AgentError> {
        let pinned_origin = require_https_origin(gitlab_host)?;
        Ok(Self {
            policy: ForgeOriginPolicy {
                kind: ForgeKind::GitLab,
                pinned_origin,
                api_version: "v4".to_owned(),
            },
            broker_ref: broker_ref.into(),
        })
    }

    pub fn list_merge_requests(
        &self,
        transport: &dyn ForgeHttpTransport,
        project_path_encoded: &str,
        egress: EgressTier,
    ) -> Result<Vec<PullRequestSummary>, AgentError> {
        validate_url_segment("project_path_encoded", project_path_encoded, true)?;
        let req = ForgeHttpRequest {
            method: ForgeHttpMethod::Get,
            url: format!(
                "{}/api/v4/projects/{project_path_encoded}/merge_requests",
                self.policy.pinned_origin
            ),
            headers: BTreeMap::new(),
            body: None,
            broker_credential_ref: Some(self.broker_ref.clone()),
        };
        let resp = execute_pinned_request(transport, &self.policy, &req, egress)?;
        ensure_2xx("GitLab", resp.status)?;
        parse_pr_list(&resp.body, "title", "iid")
    }

    pub fn list_issues(
        &self,
        transport: &dyn ForgeHttpTransport,
        project_path_encoded: &str,
        egress: EgressTier,
    ) -> Result<Vec<IssueSummary>, AgentError> {
        validate_url_segment("project_path_encoded", project_path_encoded, true)?;
        let req = ForgeHttpRequest {
            method: ForgeHttpMethod::Get,
            url: format!(
                "{}/api/v4/projects/{project_path_encoded}/issues",
                self.policy.pinned_origin
            ),
            headers: BTreeMap::new(),
            body: None,
            broker_credential_ref: Some(self.broker_ref.clone()),
        };
        let resp = execute_pinned_request(transport, &self.policy, &req, egress)?;
        ensure_2xx("GitLab", resp.status)?;
        parse_issue_list(&resp.body, "iid", "web_url")
    }

    pub fn create_issue(
        &self,
        transport: &dyn ForgeHttpTransport,
        project_path_encoded: &str,
        title: &str,
        description: &str,
        ctx: MutationContext<'_>,
    ) -> Result<CreatedIssue, AgentError> {
        verify_mutation_approval(ctx.approval, ctx.now_ns)?;
        validate_url_segment("project_path_encoded", project_path_encoded, true)?;
        let body = serde_json::json!({ "title": title, "description": description }).to_string();
        let req = ForgeHttpRequest {
            method: ForgeHttpMethod::Post,
            url: format!(
                "{}/api/v4/projects/{project_path_encoded}/issues",
                self.policy.pinned_origin
            ),
            headers: BTreeMap::new(),
            body: Some(body),
            broker_credential_ref: Some(self.broker_ref.clone()),
        };
        let resp = execute_pinned_request(transport, &self.policy, &req, ctx.egress)?;
        ensure_2xx("GitLab", resp.status)?;
        parse_created_issue(&resp.body, "iid", "web_url")
    }
}

/// Bitbucket Cloud forge client pinned to `https://api.bitbucket.org` (`FF-084`).
pub struct BitbucketForgeClient {
    pub policy: ForgeOriginPolicy,
    pub broker_ref: String,
}

impl BitbucketForgeClient {
    pub fn new(broker_ref: impl Into<String>) -> Self {
        Self {
            policy: ForgeOriginPolicy {
                kind: ForgeKind::BitbucketCloud,
                pinned_origin: "https://api.bitbucket.org".to_owned(),
                api_version: "2.0".to_owned(),
            },
            broker_ref: broker_ref.into(),
        }
    }

    pub fn list_pull_requests(
        &self,
        transport: &dyn ForgeHttpTransport,
        workspace: &str,
        repo_slug: &str,
        egress: EgressTier,
    ) -> Result<Vec<PullRequestSummary>, AgentError> {
        validate_url_segment("workspace", workspace, false)?;
        validate_url_segment("repo_slug", repo_slug, false)?;
        let req = ForgeHttpRequest {
            method: ForgeHttpMethod::Get,
            url: format!(
                "{}/2.0/repositories/{workspace}/{repo_slug}/pullrequests",
                self.policy.pinned_origin
            ),
            headers: BTreeMap::new(),
            body: None,
            broker_credential_ref: Some(self.broker_ref.clone()),
        };
        let resp = execute_pinned_request(transport, &self.policy, &req, egress)?;
        ensure_2xx("Bitbucket", resp.status)?;
        parse_pr_list(&resp.body, "title", "id")
    }

    pub fn create_issue(
        &self,
        transport: &dyn ForgeHttpTransport,
        workspace: &str,
        repo_slug: &str,
        title: &str,
        content: &str,
        ctx: MutationContext<'_>,
    ) -> Result<CreatedIssue, AgentError> {
        verify_mutation_approval(ctx.approval, ctx.now_ns)?;
        validate_url_segment("workspace", workspace, false)?;
        validate_url_segment("repo_slug", repo_slug, false)?;
        let body = serde_json::json!({
            "title": title,
            "content": { "raw": content }
        })
        .to_string();
        let req = ForgeHttpRequest {
            method: ForgeHttpMethod::Post,
            url: format!(
                "{}/2.0/repositories/{workspace}/{repo_slug}/issues",
                self.policy.pinned_origin
            ),
            headers: BTreeMap::new(),
            body: Some(body),
            broker_credential_ref: Some(self.broker_ref.clone()),
        };
        let resp = execute_pinned_request(transport, &self.policy, &req, ctx.egress)?;
        ensure_2xx("Bitbucket", resp.status)?;
        parse_created_issue(&resp.body, "id", "url")
    }
}

/// Azure DevOps forge client with automatic `api-version` fallback `7.1 -> 6.1 -> 5.1` (`FF-085`).
pub struct AzureDevOpsForgeClient {
    pub policy: ForgeOriginPolicy,
    pub broker_ref: String,
}

impl AzureDevOpsForgeClient {
    pub fn new(org_host: &str, broker_ref: impl Into<String>) -> Result<Self, AgentError> {
        let pinned_origin = require_https_origin(org_host)?;
        Ok(Self {
            policy: ForgeOriginPolicy {
                kind: ForgeKind::AzureDevOps,
                pinned_origin,
                api_version: "7.1".to_owned(),
            },
            broker_ref: broker_ref.into(),
        })
    }

    /// Lists pull requests, stepping `api-version` down `7.1 -> 6.1 -> 5.1` on `400`/`404`/`410`.
    pub fn list_pull_requests(
        &self,
        transport: &dyn ForgeHttpTransport,
        project: &str,
        repo_id: &str,
        egress: EgressTier,
    ) -> Result<(String, Vec<PullRequestSummary>), AgentError> {
        validate_url_segment("project", project, false)?;
        validate_url_segment("repo_id", repo_id, false)?;
        let mut version = self.policy.api_version.clone();
        loop {
            let req = ForgeHttpRequest {
                method: ForgeHttpMethod::Get,
                url: format!(
                    "{}/{project}/_apis/git/repositories/{repo_id}/pullrequests?api-version={version}",
                    self.policy.pinned_origin
                ),
                headers: BTreeMap::new(),
                body: None,
                broker_credential_ref: Some(self.broker_ref.clone()),
            };
            let resp = execute_pinned_request(transport, &self.policy, &req, egress)?;
            if matches!(resp.status, 400 | 404 | 410)
                && let Some(next) = ForgeOriginPolicy::azure_fallback_version(&version)
            {
                version = next.to_owned();
                continue;
            }
            if !(200..300).contains(&resp.status) {
                return Err(AgentError::TransportFailed {
                    detail: format!("Azure DevOps returned HTTP {}", resp.status),
                });
            }
            return Ok((
                version,
                parse_pr_list(&resp.body, "title", "pullRequestId")?,
            ));
        }
    }
}

/// Origin-pinned Gitea forge client (`FF-086`).
pub struct GiteaForgeClient {
    pub policy: ForgeOriginPolicy,
    pub broker_ref: String,
}

impl GiteaForgeClient {
    pub fn new(gitea_host: &str, broker_ref: impl Into<String>) -> Result<Self, AgentError> {
        let pinned_origin = require_https_origin(gitea_host)?;
        Ok(Self {
            policy: ForgeOriginPolicy {
                kind: ForgeKind::Gitea,
                pinned_origin,
                api_version: "v1".to_owned(),
            },
            broker_ref: broker_ref.into(),
        })
    }

    pub fn list_pull_requests(
        &self,
        transport: &dyn ForgeHttpTransport,
        owner: &str,
        repo: &str,
        egress: EgressTier,
    ) -> Result<Vec<PullRequestSummary>, AgentError> {
        validate_url_segment("owner", owner, false)?;
        validate_url_segment("repo", repo, false)?;
        let req = ForgeHttpRequest {
            method: ForgeHttpMethod::Get,
            url: format!(
                "{}/api/v1/repos/{owner}/{repo}/pulls",
                self.policy.pinned_origin
            ),
            headers: BTreeMap::new(),
            body: None,
            broker_credential_ref: Some(self.broker_ref.clone()),
        };
        let resp = execute_pinned_request(transport, &self.policy, &req, egress)?;
        ensure_2xx("Gitea", resp.status)?;
        parse_pr_list(&resp.body, "title", "number")
    }
}

/// One branch entry in a stacked PR chain (`FF-081`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackBranch {
    pub name: String,
    pub parent: String,
    pub pr_number: u64,
}

/// Ordered merge-through plan generated for a valid acyclic stack (`FF-081`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackMergePlan {
    pub ordered_branches: Vec<String>,
    pub requires_force_push_restack: bool,
}

/// Validates an acyclic PR stack and emits bottom-up merge-through order (requires `ApprovalReceipt`).
pub fn plan_stack_merge_through(
    branches: &[StackBranch],
    target_branch: &str,
    trunk: &str,
    approval: Option<&ApprovalReceipt>,
    now_ns: i64,
) -> Result<StackMergePlan, AgentError> {
    verify_mutation_approval(approval, now_ns)?;
    if branches.len() > MAX_STACK_BRANCHES {
        return Err(AgentError::PolicyDenied {
            reason: "PR stack exceeded maximum branch count".to_owned(),
        });
    }
    let valid_branch_name = |s: &str| {
        !s.trim().is_empty() && !s.chars().any(|c| c.is_control() || is_bidi_or_invisible(c))
    };
    if !valid_branch_name(trunk) || !valid_branch_name(target_branch) || target_branch == trunk {
        return Err(AgentError::PolicyDenied {
            reason: "invalid stack trunk or target branch".to_owned(),
        });
    }
    let mut by_name: BTreeMap<&str, &StackBranch> = BTreeMap::new();
    for b in branches {
        if !valid_branch_name(&b.name) || !valid_branch_name(&b.parent) {
            return Err(AgentError::PolicyDenied {
                reason: "invalid control or bidi character in stack branch name".to_owned(),
            });
        }
        if by_name.insert(b.name.as_str(), b).is_some() {
            return Err(AgentError::PolicyDenied {
                reason: format!("duplicate stack branch: {}", b.name),
            });
        }
    }
    if !by_name.contains_key(target_branch) {
        return Err(AgentError::PolicyDenied {
            reason: format!("stack target branch not found: {target_branch}"),
        });
    }
    let mut visited = BTreeSet::new();
    let mut chain = Vec::new();
    let mut cursor = target_branch;
    while cursor != trunk {
        if !visited.insert(cursor.to_owned()) {
            return Err(AgentError::PolicyDenied {
                reason: format!("cycle detected in PR stack at branch {cursor}"),
            });
        }
        let branch = by_name
            .get(cursor)
            .ok_or_else(|| AgentError::PolicyDenied {
                reason: format!("broken stack parent link at branch {cursor}"),
            })?;
        chain.push(branch.name.clone());
        cursor = branch.parent.as_str();
    }
    chain.reverse();
    let requires_force_push_restack = chain.len() > 1;
    Ok(StackMergePlan {
        ordered_branches: chain,
        requires_force_push_restack,
    })
}

/// Builds an approval-gated GitHub Projects v2 GraphQL mutation payload (`FF-081`).
pub fn build_github_project_v2_status_mutation(
    project_id: &str,
    item_id: &str,
    field_id: &str,
    single_select_option_id: &str,
    approval: Option<&ApprovalReceipt>,
    now_ns: i64,
) -> Result<String, AgentError> {
    verify_mutation_approval(approval, now_ns)?;
    for (label, val) in [
        ("project_id", project_id),
        ("item_id", item_id),
        ("field_id", field_id),
        ("single_select_option_id", single_select_option_id),
    ] {
        if val.trim().is_empty()
            || val.len() > MAX_GRAPHQL_ID_BYTES
            || val
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible(c))
        {
            return Err(AgentError::PolicyDenied {
                reason: format!("invalid GitHub Project v2 field: {label}"),
            });
        }
    }
    let payload = serde_json::json!({
        "query": "mutation($projectId:ID!,$itemId:ID!,$fieldId:ID!,$optionId:String!){updateProjectV2ItemFieldValue(input:{projectId:$projectId,itemId:$itemId,fieldId:$fieldId,value:{singleSelectOptionId:$optionId}}){projectV2Item{id}}}",
        "variables": {
            "projectId": project_id,
            "itemId": item_id,
            "fieldId": field_id,
            "optionId": single_select_option_id,
        }
    });
    let text = payload.to_string();
    let matcher = cached_secret_matcher();
    if matches!(
        matcher.scan(text.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(AgentError::SecretBlocked);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_https_origin_rejects_signed_ports_and_invalid_hosts() {
        for bad in [
            "https://gitlab.example.com:+443",
            "https://[::1]:+443",
            "https://[evil.example]",
            "https://[[::1]]",
            "https://..example.com",
            "https://bad[host].example",
        ] {
            assert!(
                require_https_origin(bad).is_err(),
                "expected invalid origin rejected: {bad}"
            );
        }
        assert!(require_https_origin("https://gitlab.example.com:8443").is_ok());
        assert!(require_https_origin("https://[::1]:8443").is_ok());
    }

    #[test]
    fn validate_url_segment_blocks_encoded_backslash_and_pct_slash_traversal() {
        for bad in [
            "org%2f..%2fadmin",
            "org%2f.%2fadmin",
            "%2fadmin",
            "org%2f%2frepo",
            "org%5crepo",
        ] {
            assert!(
                validate_url_segment("project", bad, true).is_err(),
                "expected traversal/backslash rejected: {bad}"
            );
        }
        assert!(validate_url_segment("project", "org%2Fsub%2Frepo", true).is_ok());
    }
}
