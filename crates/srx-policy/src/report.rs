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

fn strip_ansi_and_invisibles(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if c.is_ascii() && (0x40..=0x7E).contains(&(c as u8)) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' || c == '\u{009C}' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\u{009C}' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    while let Some(&c) = chars.peek() {
                        if c.is_ascii() && (0x20..=0x2F).contains(&(c as u8)) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&c) = chars.peek()
                        && c.is_ascii()
                        && (0x30..=0x7E).contains(&(c as u8))
                    {
                        let _ = chars.next();
                    }
                }
                None => {}
            },
            '\u{009B}' => {
                for c in chars.by_ref() {
                    if c.is_ascii() && (0x40..=0x7E).contains(&(c as u8)) {
                        break;
                    }
                }
            }
            '\u{009D}' => {
                while let Some(c) = chars.next() {
                    if c == '\x07' || c == '\u{009C}' {
                        break;
                    }
                    if c == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                while let Some(c) = chars.next() {
                    if c == '\u{009C}' {
                        break;
                    }
                    if c == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            c if crate::is_invisible_format(c) => {}
            c => out.push(c),
        }
    }
    out
}

fn needs_obfuscation_strip(field: &str) -> bool {
    field.chars().any(|c| {
        crate::is_invisible_format(c) || c == '\x1b' || ('\u{0090}'..='\u{009F}').contains(&c)
    })
}

fn scan_field(matcher: &dyn SecretMatcher, field: &str) -> u32 {
    let raw = match matcher.scan(field.as_bytes()) {
        secrets::ScrubStatus::SecretFound { match_count } => match_count,
        secrets::ScrubStatus::Clean => 0,
    };
    if needs_obfuscation_strip(field) {
        let stripped = strip_ansi_and_invisibles(field);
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
    if strip_ansi_and_invisibles(&draft.title).trim().is_empty() {
        return Err(ReportPolicyError::Bounds(ReportBoundsError::EmptyTitle));
    }
    if strip_ansi_and_invisibles(&draft.rendered_body)
        .trim()
        .is_empty()
    {
        return Err(ReportPolicyError::Bounds(ReportBoundsError::EmptyBody));
    }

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
    if bool::from(confirmed_body_sha256.0.ct_eq(&[0u8; 32]))
        || !bool::from(result.body_sha256.0.ct_eq(&confirmed_body_sha256.0))
    {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::LinearSecretMatcher;
    use srx_proto::{ProtoVersion, ReportKind};

    fn base_draft() -> ReportDraft {
        ReportDraft {
            schema_version: ProtoVersion::CURRENT,
            kind: ReportKind::Bug,
            surface: SurfaceKind::Cli,
            symptom_kind: Some(ReportSymptomKind::WrongResult),
            title: "[bug]: sample".to_owned(),
            rendered_body: "repro steps".to_owned(),
            crate_scope: Some("srx-policy".to_owned()),
            labels: vec!["bug".to_owned()],
        }
    }

    #[test]
    fn blocks_ansi_and_combined_invisible_split_secrets() {
        let matcher = LinearSecretMatcher::new();
        for obfuscated in [
            "token: ghp_\x1b[31m1234567890abcdef123456\x1b[0m",
            "token: ghp_\x1b]0;title\x07\u{200B}1234567890abcdef123456",
            "token: ghp_\u{009B}31m1234567890abcdef123456",
        ] {
            assert!(
                scan_field(&matcher, obfuscated) >= 1,
                "expected scan_field hit for {obfuscated:?}"
            );
            let mut draft = base_draft();
            draft.rendered_body = obfuscated.to_owned();
            assert!(
                matches!(
                    validate_report_draft(&draft, &matcher),
                    Err(ReportPolicyError::SecretDetected { match_count }) if match_count >= 1
                ),
                "expected SecretDetected before bounds check for {obfuscated:?}"
            );
        }
    }

    #[test]
    fn rejects_ansi_or_invisible_only_body_and_zero_digest() {
        let matcher = LinearSecretMatcher::new();

        assert!(
            strip_ansi_and_invisibles("\x1b[31m\u{200B}\u{E0020}\x1b[0m")
                .trim()
                .is_empty()
        );
        assert!(
            strip_ansi_and_invisibles("\u{009B}31m\u{009B}0m")
                .trim()
                .is_empty()
        );

        let mut blank_body = base_draft();
        blank_body.rendered_body = "\x1b[31m\u{200B}\u{E0020}\x1b[0m".to_owned();
        assert_eq!(
            validate_report_draft(&blank_body, &matcher),
            Err(ReportPolicyError::Bounds(
                ReportBoundsError::InvalidBodyControlChars
            ))
        );

        let clean = base_draft();
        assert_eq!(
            authorize_report_submission(
                &clean,
                &Sha256Digest([0u8; 32]),
                EgressTier::InternetRelay,
                &matcher,
            ),
            Err(ReportPolicyError::DigestMismatch)
        );
    }
}
