//! Normative `srx-oracle` wire and barrier contracts (`specs/pty.md` Section 2.6).

use serde::{Deserialize, Serialize};
use srx_proto::{Bucket, Sha256Digest, Sha384Digest, VerificationEnvelope};
use std::path::Path;
use thiserror::Error;

/// Maximum accepted JSON byte size for [`AuthorView`] payloads crossing the barrier.
pub const MAX_AUTHOR_VIEW_BYTES: usize = 16 * 1024;

pub(crate) fn is_valid_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && s.len() <= 256
        && !s.chars().any(|c| {
            c.is_control()
                || crate::is_invisible_format(c)
                || matches!(c, '\u{2028}'..='\u{2029}' | '\u{3164}')
        })
}

/// Explicit RFC 3339 UTC timestamp supplied by callers (zero ambient clock reads inside verifiers).
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EvalUtc(pub String);

impl EvalUtc {
    /// Parses a strict RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`) into Unix epoch nanoseconds.
    pub fn parse_rfc3339_utc_ns(&self) -> Option<i64> {
        let b = self.0.as_bytes();
        if b.len() < 20 || b[b.len() - 1] != b'Z' {
            return None;
        }
        if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
            return None;
        }
        let parse_digits = |slice: &[u8]| -> Option<u32> {
            let mut val = 0u32;
            for &ch in slice {
                if !ch.is_ascii_digit() {
                    return None;
                }
                val = val.checked_mul(10)?.checked_add(u32::from(ch - b'0'))?;
            }
            Some(val)
        };
        let year = parse_digits(&b[0..4])?;
        let month = parse_digits(&b[5..7])?;
        let day = parse_digits(&b[8..10])?;
        let hour = parse_digits(&b[11..13])?;
        let minute = parse_digits(&b[14..16])?;
        let second = parse_digits(&b[17..19])?;

        let mut frac_ns = 0i64;
        if b.len() > 20 {
            if b[19] != b'.' {
                return None;
            }
            let frac = &b[20..b.len() - 1];
            if frac.is_empty() || frac.len() > 9 || !frac.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let mut scale = 100_000_000i64;
            for &ch in frac {
                frac_ns = frac_ns.checked_add(i64::from(ch - b'0') * scale)?;
                scale /= 10;
            }
        }

        if !(1..=12).contains(&month)
            || hour > 23
            || minute > 59
            || second > 60
            || (second == 60 && (hour != 23 || minute != 59))
        {
            return None;
        }
        let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let max_day = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if is_leap => 29,
            2 => 28,
            _ => return None,
        };
        if !(1..=max_day).contains(&day) {
            return None;
        }

        // Convert civil date to days since 1970-01-01 (Howard Hinnant's algorithm).
        let y = i64::from(year) - i64::from(month <= 2);
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let m = i64::from(month);
        let d = i64::from(day);
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;

        let sec_clamped = i64::from(second.min(59));
        let total_secs = days
            .checked_mul(86_400)?
            .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + sec_clamped)?;
        total_secs.checked_mul(1_000_000_000)?.checked_add(frac_ns)
    }

    /// Returns true if the timestamp is a valid RFC 3339 UTC timestamp.
    pub fn is_valid_utc(&self) -> bool {
        self.parse_rfc3339_utc_ns().is_some()
    }
}

/// Author-submitted view sent across the barrier into `srx-oracle`.
///
/// Rejects unknown fields so injected holdout overrides fail at decode time.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorView {
    pub run_id: [u8; 16],
    pub task_id: String,
    pub candidate_bundle_sha256: Sha256Digest,
    pub candidate_tree_sha384: Sha384Digest,
    pub eval_utc: EvalUtc,
    pub requested_suite_id: String,
}

/// Decodes an [`AuthorView`] strictly, rejecting oversized payloads, unknown fields, and bad IDs.
pub fn decode_author_view_json(bytes: &[u8]) -> Result<AuthorView, OracleError> {
    if bytes.len() > MAX_AUTHOR_VIEW_BYTES || bytes.contains(&0) {
        return Err(OracleError::BarrierSchemaViolation);
    }
    let view = serde_json::from_slice::<AuthorView>(bytes)
        .map_err(|_| OracleError::BarrierSchemaViolation)?;
    if !is_valid_identifier(&view.task_id)
        || !is_valid_identifier(&view.requested_suite_id)
        || !view.eval_utc.is_valid_utc()
    {
        return Err(OracleError::BarrierSchemaViolation);
    }
    Ok(view)
}

/// Public verdict view returned from `srx-oracle` to `srx-agent`.
///
/// Omits holdout paths, raw stdout/stderr, and assertion source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditorView {
    pub run_id: [u8; 16],
    pub receipt_id: [u8; 16],
    pub suite_id: String,
    pub bucket: Bucket,
    pub envelope: VerificationEnvelope,
    pub read_only_verified: bool,
    pub probes_remaining: u32,
    pub pre_tree_sha384: Sha384Digest,
    pub post_tree_sha384: Sha384Digest,
}

/// Descriptor-pinned file custody record built with `O_RDONLY | O_NOFOLLOW`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyEntry {
    pub rel_path: String,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub sha384: Sha384Digest,
}

/// Immutable receipt mirrored idempotently from `srx-oracle.db` to `srx-audit.db`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleReceipt {
    pub receipt_id: [u8; 16],
    pub run_id: [u8; 16],
    pub suite_id: String,
    pub pre_tree_sha384: Sha384Digest,
    pub post_tree_sha384: Sha384Digest,
    pub read_only_verified: bool,
    pub bucket: Bucket,
    pub envelope: VerificationEnvelope,
    pub probes_consumed_total: u32,
    pub probes_remaining: u32,
    pub recorded_ns: i64,
    pub eval_utc: EvalUtc,
}

/// Two-halves liveness result reported by a [`HoldoutProbe`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeLiveness {
    pub detector_id: String,
    pub detector_version: String,
    pub clean_control_ok: bool,
    pub planted_positive_ok: bool,
}

/// Result returned by a [`HoldoutProbe`] execution against a read-only candidate tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeRunOutcome {
    pub bucket: Bucket,
    pub envelope: VerificationEnvelope,
}

/// Internal holdout probe executed by [`crate::LocalOracleBarrier`].
pub trait HoldoutProbe: Send + Sync + 'static {
    fn run_liveness(&self) -> Result<ProbeLiveness, OracleError>;
    fn run_probe(
        &self,
        target_root: &Path,
        view: &AuthorView,
    ) -> Result<ProbeRunOutcome, OracleError>;
}

/// Core trait implemented by `srx-oracle` inside its isolated namespace.
pub trait OracleBarrier: Send + Sync + 'static {
    /// Verifies bundle custody, decrements probe cap, runs RO probe, returns [`AuditorView`].
    fn evaluate(&self, view: AuthorView) -> Result<AuditorView, OracleError>;

    /// Lists unmirrored receipts for idempotent replication to `srx-audit.db`.
    fn pending_receipts(&self, limit: usize) -> Result<Vec<OracleReceipt>, OracleError>;

    /// Marks receipts mirrored after `srx-audit.db` commits the row chain.
    fn ack_receipts(&self, receipt_ids: &[[u8; 16]]) -> Result<(), OracleError>;
}

/// Structured error codes returned by `srx-oracle`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum OracleError {
    #[error("probe budget exhausted for suite {suite_id}")]
    ProbeBudgetExhausted { suite_id: String },
    #[error("symlink or non-regular file rejected during custody walk: {rel_path}")]
    CustodySymlinkRejected { rel_path: String },
    #[error("target tree mutated during read-only probe")]
    ReadOnlyViolation,
    #[error("unknown or extra field rejected by barrier schema")]
    BarrierSchemaViolation,
    #[error("two-halves detector self-test failed: {detector_id}")]
    DetectorInert { detector_id: String },
    #[error("namespace isolation check failed: {reason}")]
    IsolationCheckFailed { reason: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_rejects_edge_whitespace_line_separators_and_hangul_filler() {
        assert!(is_valid_identifier("suite-alpha_01"));
        assert!(!is_valid_identifier(""));
        assert!(!is_valid_identifier(" suite-alpha"));
        assert!(!is_valid_identifier("suite-alpha "));
        assert!(!is_valid_identifier("suite\u{2028}break"));
        assert!(!is_valid_identifier("suite\u{2029}break"));
        assert!(!is_valid_identifier("suite\u{3164}spoof"));
    }

    #[test]
    fn eval_utc_only_permits_leap_second_at_23_59_60() {
        assert!(EvalUtc("2026-06-30T23:59:60Z".to_owned()).is_valid_utc());
        assert!(!EvalUtc("2026-06-30T12:34:60Z".to_owned()).is_valid_utc());
        assert!(!EvalUtc("2026-06-30T23:58:60Z".to_owned()).is_valid_utc());
    }

    #[test]
    fn decode_author_view_json_rejects_embedded_nul_bytes() {
        assert_eq!(
            decode_author_view_json(b"{}\0"),
            Err(OracleError::BarrierSchemaViolation)
        );
    }
}
