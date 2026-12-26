//! Fail-closed report validation and submission authorization (`INV-SURF-10`, `INV-SURF-25`).

use crate::secrets::{self, SecretMatcher};
use srx_proto::{
    EgressTier, ReportBoundsError, ReportDraft, ReportSymptomKind, ReportValidationResult,
    Sha256Digest, SurfaceKind,
};
use subtle::ConstantTimeEq as _;
use thiserror::Error;

const SECURITY_POLICY_WARNING: &str =
    "Security vulnerabilities must follow SECURITY.md instead of public GitHub issues.";

/// Policy failure returned when validating or authorizing a `/report` draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ReportPolicyError {
    #[error("read-only TV kiosk surface cannot submit reports (INV-SURF-10)")]
    TvKioskDenied,
    #[error(transparent)]
    Bounds(#[from] ReportBoundsError),
    #[error("secret residue detected in report ({match_count} match(es)); submission blocked")]
    SecretDetected { match_count: u32 },
    #[error("security-policy reports cannot be filed publicly; follow SECURITY.md")]
    SecurityVulnerabilityPublicBlocked,
    #[error("confirmed body_sha256 does not match the validated report body")]
    DigestMismatch,
    #[error("online report filing is blocked in AirgapLocal mode; export an offline bundle")]
    AirgapEgressBlocked,
}

fn scan_field(matcher: &dyn SecretMatcher, field: &str) -> u32 {
    let raw = match matcher.scan(field.as_bytes()) {
        secrets::ScrubStatus::SecretFound { match_count } => match_count,
        secrets::ScrubStatus::Clean => 0,
    };
    if field.chars().any(crate::is_invisible_format) {
        let stripped: String = field
            .chars()
            .filter(|c| !crate::is_invisible_format(*c))
            .collect();
        let clean_hits = match matcher.scan(stripped.as_bytes()) {
            secrets::ScrubStatus::SecretFound { match_count } => match_count,
            secrets::ScrubStatus::Clean => 0,
        };
        raw.max(clean_hits)
    } else {
        raw
    }
}

/// Validates bounds, rejects TV kiosk origin, and scans every report field with `SecretMatcher`.
pub fn validate_report_draft(
    draft: &ReportDraft,
    matcher: &dyn SecretMatcher,
) -> Result<ReportValidationResult, ReportPolicyError> {
    if draft.surface == SurfaceKind::TvKiosk {
        return Err(ReportPolicyError::TvKioskDenied);
    }

    let mut total_hits: u32 = 0;
    for field in [draft.title.as_str(), draft.rendered_body.as_str()] {
        total_hits = total_hits.saturating_add(scan_field(matcher, field));
    }
    if let Some(scope) = draft.crate_scope.as_deref() {
        total_hits = total_hits.saturating_add(scan_field(matcher, scope));
    }
    for label in &draft.labels {
        total_hits = total_hits.saturating_add(scan_field(matcher, label));
    }

    if total_hits > 0 {
        return Err(ReportPolicyError::SecretDetected {
            match_count: total_hits,
        });
    }

    draft.validate_bounds()?;

    let mut warnings = Vec::new();
    if draft.symptom_kind == Some(ReportSymptomKind::SecurityPolicy) {
        warnings.push(SECURITY_POLICY_WARNING.to_owned());
    }

    Ok(ReportValidationResult {
        scrub_status: srx_proto::ScrubStatus::Clean,
        body_sha256: draft.body_sha256(),
        redaction_count: 0,
        warnings,
    })
}

/// Authorizes online report submission after validation, constant-time digest binding, and egress check.
pub fn authorize_report_submission(
    draft: &ReportDraft,
    confirmed_body_sha256: &Sha256Digest,
    egress: EgressTier,
    matcher: &dyn SecretMatcher,
) -> Result<ReportValidationResult, ReportPolicyError> {
    let result = validate_report_draft(draft, matcher)?;
    if !bool::from(result.body_sha256.0.ct_eq(&confirmed_body_sha256.0)) {
        return Err(ReportPolicyError::DigestMismatch);
    }
    if draft.symptom_kind == Some(ReportSymptomKind::SecurityPolicy) {
        return Err(ReportPolicyError::SecurityVulnerabilityPublicBlocked);
    }
    if egress == EgressTier::AirgapLocal {
        return Err(ReportPolicyError::AirgapEgressBlocked);
    }
    Ok(result)
}
