//! Pure control-plane `/report` redaction, offline bundle builder, and metadata-only audit entries.

use crate::{AuditCategory, AuditOutboxEntry, KernelError, OutboxSeq, to_jcs};
use serde::{Deserialize, Serialize};
use serde_json::json;
use srx_policy::{
    ReportPolicyError, SecretMatcher, authorize_report_submission, validate_report_draft,
};
use srx_proto::{
    EgressTier, ReportDraft, ReportKind, ReportReceipt, ReportSymptomKind, ReportValidationResult,
    ScrubStatus, Sha256Digest,
};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use uuid::Uuid;

/// Local path prefixes redacted before validation, preview, or export.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathRedactionContext {
    pub repo_root: Option<String>,
    pub home_dir: Option<String>,
}

/// Deterministic offline bundle produced when `AirgapLocal` or offline export is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineReportBundle {
    pub filename_stem: String,
    pub markdown: String,
    pub json_jcs: String,
    pub receipt: ReportReceipt,
}

impl OfflineReportBundle {
    /// Returns the relative `(filename, bytes)` pair (`<stem>.md`, `<stem>.json`) for confined offline export.
    pub fn files(&self) -> [(String, &[u8]); 2] {
        [
            (
                format!("{}.md", self.filename_stem),
                self.markdown.as_bytes(),
            ),
            (
                format!("{}.json", self.filename_stem),
                self.json_jcs.as_bytes(),
            ),
        ]
    }
}

/// Error returned by [`ReportEngine`] operations.
#[derive(Debug, Error)]
pub enum ReportKernelError {
    #[error(transparent)]
    Policy(#[from] ReportPolicyError),
    #[error(transparent)]
    Kernel(#[from] KernelError),
}

/// Encodes a 32-byte SHA-256 digest as 64 lowercase ASCII hex characters.
pub fn sha256_lower_hex(digest: &Sha256Digest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in &digest.0 {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parses a 64-character ASCII hex SHA-256 string into a [`Sha256Digest`].
/// Rejects wrong length, whitespace, prefixes (`0x`, `sha256:`), and non-hex bytes.
pub fn parse_sha256_hex(raw: &str) -> Option<Sha256Digest> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 || !raw.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(Sha256Digest(out))
}

fn is_path_segment_continuation(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn is_leading_path_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'/' || byte == b'\\'
}

fn is_trivial_root(path: &str) -> bool {
    path.len() <= 1 || (path.len() == 2 && path.as_bytes()[1] == b':')
}

fn trim_trailing_seps(raw: &str) -> &str {
    raw.trim_end_matches(['/', '\\'])
}

fn redact_str(input: &str, pairs: &[(&str, &str)]) -> (String, u32) {
    let mut out = input.to_owned();
    let mut count: u32 = 0;
    for &(needle, replacement) in pairs {
        if needle.is_empty() || !out.contains(needle) {
            continue;
        }
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        let mut changed = false;
        while let Some(pos) = rest.find(needle) {
            let after_idx = pos + needle.len();
            let before_ok = pos == 0 || !is_leading_path_char(rest.as_bytes()[pos - 1]);
            let after_ok = rest
                .as_bytes()
                .get(after_idx)
                .is_none_or(|&b| !is_path_segment_continuation(b));
            if before_ok && after_ok {
                rebuilt.push_str(&rest[..pos]);
                rebuilt.push_str(replacement);
                rest = &rest[after_idx..];
                count = count.saturating_add(1);
                changed = true;
            } else {
                rebuilt.push_str(&rest[..after_idx]);
                rest = &rest[after_idx..];
            }
        }
        if changed {
            rebuilt.push_str(rest);
            out = rebuilt;
        }
    }
    (out, count)
}

/// Replaces configured local repository and home paths with `<REPO>` and `<HOME>`.
/// Longest prefixes match first so `<REPO>` wins over `<HOME>` when the repository sits inside `$HOME`.
pub fn redact_report_draft(draft: &ReportDraft, ctx: &PathRedactionContext) -> (ReportDraft, u32) {
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    if let Some(repo) = ctx.repo_root.as_deref().map(trim_trailing_seps)
        && !is_trivial_root(repo)
    {
        pairs.push((repo, "<REPO>"));
    }
    if let Some(home) = ctx.home_dir.as_deref().map(trim_trailing_seps)
        && !is_trivial_root(home)
    {
        pairs.push((home, "<HOME>"));
    }
    pairs.sort_by(|(a, a_rep), (b, b_rep)| {
        b.len()
            .cmp(&a.len())
            .then_with(|| u8::from(*a_rep != "<REPO>").cmp(&u8::from(*b_rep != "<REPO>")))
    });

    let mut total: u32 = 0;
    let (title, n1) = redact_str(&draft.title, &pairs);
    total = total.saturating_add(n1);
    let (rendered_body, n2) = redact_str(&draft.rendered_body, &pairs);
    total = total.saturating_add(n2);
    let crate_scope = draft.crate_scope.as_deref().map(|scope| {
        let (clean, n) = redact_str(scope, &pairs);
        total = total.saturating_add(n);
        clean
    });
    let labels = draft
        .labels
        .iter()
        .map(|label| {
            let (clean, n) = redact_str(label, &pairs);
            total = total.saturating_add(n);
            clean
        })
        .collect();

    let sanitized = ReportDraft {
        schema_version: draft.schema_version,
        kind: draft.kind,
        surface: draft.surface,
        symptom_kind: draft.symptom_kind,
        title,
        rendered_body,
        crate_scope,
        labels,
    };
    (sanitized, total)
}

fn digests_eq_ct(a: &Sha256Digest, b: &Sha256Digest) -> bool {
    bool::from(a.0.ct_eq(&b.0))
}

fn report_kind_label(kind: ReportKind) -> &'static str {
    match kind {
        ReportKind::Bug => "bug",
        ReportKind::Feature => "feature",
    }
}

fn symptom_kind_label(symptom: ReportSymptomKind) -> &'static str {
    match symptom {
        ReportSymptomKind::Crash => "crash",
        ReportSymptomKind::WrongResult => "wrong_result",
        ReportSymptomKind::Regression => "regression",
        ReportSymptomKind::DocOrSpecDefect => "doc_or_spec_defect",
        ReportSymptomKind::SecurityPolicy => "security_policy",
    }
}

fn validate_audit_actor(actor: &str) -> Result<(), KernelError> {
    if actor.is_empty()
        || actor.len() > 64
        || actor
            .bytes()
            .any(|b| !b.is_ascii_graphic() || b == b'/' || b == b'\\')
    {
        return Err(KernelError::PolicyDenied(
            "audit actor must use 1-64 ASCII graphic characters without path separators".into(),
        ));
    }
    Ok(())
}

fn is_windows_reserved_stem(filename: &str) -> bool {
    let stem = filename
        .split('.')
        .next()
        .unwrap_or(filename)
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_audit_bundle_filename(path: &str) -> Result<(), KernelError> {
    if path.is_empty()
        || path == "."
        || path.starts_with('-')
        || path.len() > 128
        || path.contains("..")
        || is_windows_reserved_stem(path)
        || path
            .bytes()
            .any(|b| !b.is_ascii_graphic() || b == b'/' || b == b'\\' || b == b':')
    {
        return Err(KernelError::PolicyDenied(
            "offline_bundle_path must be 1-128 safe ASCII filename characters without leading '-', reserved names, '.', '..', '/', '\\', or ':'"
                .into(),
        ));
    }
    Ok(())
}

fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    trimmed.split('.').all(|label| {
        if label.is_empty() {
            return false;
        }
        if let Some(hex) = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"))
        {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            label.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

fn is_public_issue_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed.contains('.')
        || trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".localdomain")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".home.arpa")
        || trimmed.ends_with(".lan")
        || trimmed.parse::<std::net::IpAddr>().is_ok()
        || is_non_canonical_numeric_ipv4(trimmed)
    {
        return false;
    }
    let valid_labels = trimmed.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    let numeric_tld = trimmed
        .rsplit('.')
        .next()
        .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()));
    valid_labels && !numeric_tld
}

fn validate_audit_issue_url(url: &str) -> Result<(), KernelError> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        KernelError::PolicyDenied(
            "issue_url must start with https:// and contain a non-empty host".into(),
        )
    })?;
    let host_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..host_end];
    let path_part = &rest[host_end..];
    let host_ok = if authority.starts_with('[') {
        false
    } else if let Some((h, p)) = authority.split_once(':') {
        is_public_issue_hostname(h)
            && !p.contains(':')
            && !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && matches!(p.parse::<u16>(), Ok(1..=u16::MAX))
    } else {
        is_public_issue_hostname(authority)
    };
    let lower = url.to_ascii_lowercase();
    let has_traversal = path_part.split('/').any(|seg| seg == "..")
        || lower.contains("%2e%2e")
        || lower.contains("%25");
    if !host_ok
        || has_traversal
        || url.len() > 512
        || url
            .bytes()
            .any(|b| !b.is_ascii_graphic() || b == b'@' || b == b'?' || b == b'#' || b == b'\\')
        || lower.contains("%40")
        || lower.contains("%3f")
        || lower.contains("%23")
        || lower.contains("%00")
        || lower.contains("%09")
        || lower.contains("%0a")
        || lower.contains("%0d")
        || lower.contains("%5c")
        || lower.contains("%7f")
    {
        return Err(KernelError::PolicyDenied(
            "issue_url must be https://<public-host>/... (<= 512 bytes) without IP/local hosts, traversal, userinfo, query, fragment, control, or backslash"
                .into(),
        ));
    }
    Ok(())
}

/// Stateless pure control-plane coordinator for `/report` validation, export, and auditing.
pub struct ReportEngine;

impl ReportEngine {
    /// Redacts local paths and runs `srx-policy` validation and `K-INV-12` secret scanning.
    pub fn validate_and_redact(
        draft: &ReportDraft,
        ctx: &PathRedactionContext,
        matcher: &dyn SecretMatcher,
    ) -> Result<(ReportDraft, ReportValidationResult), ReportPolicyError> {
        let (sanitized, redactions) = redact_report_draft(draft, ctx);
        let mut result = validate_report_draft(&sanitized, matcher)?;
        result.redaction_count = redactions;
        Ok((sanitized, result))
    }

    /// Redacts local paths and authorizes online submission after digest confirmation and egress check.
    pub fn authorize_online(
        draft: &ReportDraft,
        confirmed_body_sha256: &Sha256Digest,
        egress: EgressTier,
        ctx: &PathRedactionContext,
        matcher: &dyn SecretMatcher,
    ) -> Result<(ReportDraft, ReportValidationResult), ReportPolicyError> {
        let (sanitized, redactions) = redact_report_draft(draft, ctx);
        let mut result =
            authorize_report_submission(&sanitized, confirmed_body_sha256, egress, matcher)?;
        result.redaction_count = redactions;
        Ok((sanitized, result))
    }

    /// Builds a deterministic sanitized offline bundle (allowed in `AirgapLocal`) after digest confirmation.
    pub fn build_offline_bundle(
        draft: &ReportDraft,
        confirmed_body_sha256: &Sha256Digest,
        ctx: &PathRedactionContext,
        matcher: &dyn SecretMatcher,
    ) -> Result<OfflineReportBundle, ReportKernelError> {
        let (sanitized, result) = Self::validate_and_redact(draft, ctx, matcher)?;
        if !digests_eq_ct(&result.body_sha256, confirmed_body_sha256) {
            return Err(ReportPolicyError::DigestMismatch.into());
        }
        let hex = sha256_lower_hex(&result.body_sha256);
        let filename_stem = format!("report-{}", &hex[..12]);
        let markdown = format!("# {}\n\n{}", sanitized.title, sanitized.rendered_body);
        let json_val = json!({
            "kind": report_kind_label(sanitized.kind),
            "surface": format!("{:?}", sanitized.surface),
            "symptom_kind": sanitized.symptom_kind.map(symptom_kind_label),
            "crate_scope": sanitized.crate_scope,
            "title": sanitized.title,
            "labels": sanitized.labels,
            "body_sha256": hex,
            "redaction_count": result.redaction_count,
            "warnings": result.warnings,
            "rendered_body": sanitized.rendered_body,
        });
        let json_jcs = to_jcs(&json_val)?;
        let receipt = ReportReceipt {
            kind: sanitized.kind,
            confirmed_body_sha256: result.body_sha256,
            issue_url: None,
            offline_bundle_path: Some(format!("{filename_stem}.md")),
        };
        Ok(OfflineReportBundle {
            filename_stem,
            markdown,
            json_jcs,
            receipt,
        })
    }

    /// Builds a metadata-only RFC 8785 JCS audit outbox entry (`INV-GUI-09`: zero raw titles or bodies).
    pub fn build_audit_entry(
        outbox_seq: OutboxSeq,
        event_id: Uuid,
        actor: &str,
        draft: &ReportDraft,
        validation: &ReportValidationResult,
        receipt: &ReportReceipt,
        now_ns: i64,
    ) -> Result<AuditOutboxEntry, KernelError> {
        if validation.scrub_status != ScrubStatus::Clean {
            return Err(KernelError::PolicyDenied(
                "audit entry requires clean scrub_status. Run prepare or validate first.".into(),
            ));
        }
        if draft.kind != receipt.kind {
            return Err(KernelError::PolicyDenied(
                "audit receipt kind does not match report draft kind".into(),
            ));
        }
        if !digests_eq_ct(&draft.body_sha256(), &validation.body_sha256) {
            return Err(KernelError::PolicyDenied(
                "validated body_sha256 does not match report draft body. Run prepare or validate again."
                    .into(),
            ));
        }
        if !digests_eq_ct(&validation.body_sha256, &receipt.confirmed_body_sha256) {
            return Err(KernelError::PolicyDenied(
                "audit receipt digest does not match validated body_sha256. Pass the digest from prepare or validate."
                    .into(),
            ));
        }
        validate_audit_actor(actor)?;
        if let Some(bundle_path) = receipt.offline_bundle_path.as_deref() {
            validate_audit_bundle_filename(bundle_path)?;
        }
        if let Some(issue_url) = receipt.issue_url.as_deref() {
            validate_audit_issue_url(issue_url)?;
        }
        let hex = sha256_lower_hex(&validation.body_sha256);
        let payload = json!({
            "event": "report_handled",
            "kind": report_kind_label(draft.kind),
            "surface": format!("{:?}", draft.surface),
            "body_sha256": hex,
            "redaction_count": validation.redaction_count,
            "warning_count": validation.warnings.len(),
            "issue_url": receipt.issue_url,
            "offline_bundle_path": receipt.offline_bundle_path,
        });
        let payload_jcs = to_jcs(&payload)?;
        Ok(AuditOutboxEntry {
            outbox_seq,
            event_id,
            category: AuditCategory::PolicyDecision,
            actor: actor.to_owned(),
            payload_jcs,
            created_ns: now_ns,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_issue_url_rejects_local_ip_numeric_tld_and_traversal() {
        assert!(validate_audit_issue_url("https://github.com/SharbhDev/sharbh/issues/42").is_ok());
        for bad in [
            "https://localhost/issues/1",
            "https://foo.local/issues/1",
            "https://foo.localdomain/issues/1",
            "https://127.0.0.1/issues/1",
            "https://[::1]/issues/1",
            "https://2130706433/issues/1",
            "https://evil.123/issues/1",
            "https://github.com/org/repo/../../evil",
            "https://github.com/org/%2e%2e/evil",
            "https://github.com/org/%252e%252e/evil",
            "https://github.com/org/repo/issues/1%09",
        ] {
            assert!(
                validate_audit_issue_url(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn audit_bundle_filename_rejects_leading_dash_and_windows_reserved_names() {
        assert!(validate_audit_bundle_filename("report-deadbeefcafe.md").is_ok());
        for bad in ["-rf.md", "CON.md", "nul.json", "COM1.md", "lpt9.json"] {
            assert!(
                validate_audit_bundle_filename(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }
}
