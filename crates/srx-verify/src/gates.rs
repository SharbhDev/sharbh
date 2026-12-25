//! Deterministic verification gates: diff scope, assertion balance, rule promotion, and TrustRoot.

use crate::{
    AssertionBalanceGate, DiffScopeCeiling, DiffScopeVerdict, FailureAttribution,
    FileAssertionDelta, FixturePair, SupplyChainError, TrustRoot, VerificationFinding,
};
use srx_proto::{
    AssuranceRank, Bucket, BufferRev, ByteOffset, ByteSpan, Disposition, EvidenceTier,
    VerificationStatus,
};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum distinct rejection signatures tracked by [`RulePromotionTracker`].
pub const MAX_PROMOTION_SIGNATURES: usize = 4_096;

/// Pure-Rust glob matcher supporting `*`, `?`, and `**` path segments in iterative O(P*T) time.
pub fn glob_matches(pattern: &str, path: &str) -> bool {
    let pat_parts: Vec<&str> = pattern.split('/').collect();
    let path_parts: Vec<&str> = path.split('/').collect();
    glob_parts_match(&pat_parts, &path_parts)
}

fn glob_parts_match(pat: &[&str], path: &[&str]) -> bool {
    let t_len = path.len();
    let mut prev = vec![false; t_len + 1];
    let mut curr = vec![false; t_len + 1];
    prev[0] = true;
    for pat_seg in pat {
        if *pat_seg == "**" {
            curr[0] = prev[0];
            for ti in 1..=t_len {
                curr[ti] = prev[ti] || curr[ti - 1];
            }
        } else {
            curr[0] = false;
            let pat_bytes = pat_seg.as_bytes();
            for ti in 1..=t_len {
                curr[ti] = prev[ti - 1] && segment_matches(pat_bytes, path[ti - 1].as_bytes());
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[t_len]
}

const MAX_PROMOTION_SIGNATURE_BYTES: usize = 512;
const MAX_EXPECTED_CODE_BYTES: usize = 128;

const fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn has_unsafe_gate_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_invisible_or_bidi(c))
}

fn normalize_scope_path(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let has_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if raw.is_empty()
        || raw.trim() != raw
        || raw.chars().any(srx_proto::is_invisible_or_control)
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || has_drive
    {
        return Err(());
    }
    let replaced = raw.replace('\\', "/");
    let mut segments = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(());
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(());
    }
    Ok(segments.join("/"))
}

fn normalize_glob_pattern(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut segments = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        segments.push(seg);
    }
    segments.join("/")
}

fn normalize_protected_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut segments = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        segments.push(seg);
    }
    segments.join("/")
}

fn segment_matches(pat: &[u8], txt: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_ti) = (None::<usize>, 0usize);
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Evaluates hard diff-scope ceilings (`W-04`) before PR draft or promotion.
pub fn evaluate_diff_scope(
    ceiling: &DiffScopeCeiling,
    changed_paths: &[String],
    changed_lines: u32,
    now_ns: i64,
) -> DiffScopeVerdict {
    let changed_files = u32::try_from(changed_paths.len()).unwrap_or(u32::MAX);
    let mut matched_forbidden = Vec::new();
    let mut matched_protected = Vec::new();

    for path in changed_paths {
        let Ok(normalized) = normalize_scope_path(path) else {
            matched_forbidden.push(format!("{path} (invalid-path)"));
            continue;
        };
        let norm_lower = normalized.to_ascii_lowercase();
        for glob in &ceiling.forbidden_globs {
            let norm_glob = normalize_glob_pattern(glob);
            if glob_matches(&norm_glob, &normalized)
                || glob_matches(&norm_glob.to_ascii_lowercase(), &norm_lower)
            {
                matched_forbidden.push(format!("{normalized} ({glob})"));
            }
        }
        for protected in &ceiling.protected_paths {
            let pnorm = normalize_protected_path(protected);
            let pnorm_lower = pnorm.to_ascii_lowercase();
            if pnorm.is_empty()
                || norm_lower == pnorm_lower
                || norm_lower
                    .strip_prefix(&pnorm_lower)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                matched_protected.push(normalized.clone());
            }
        }
    }

    let violated = changed_files > ceiling.max_files
        || changed_lines > ceiling.max_changed_lines
        || !matched_forbidden.is_empty()
        || !matched_protected.is_empty();

    DiffScopeVerdict {
        status: if violated {
            VerificationStatus::Violated
        } else {
            VerificationStatus::Verified
        },
        disposition: if violated {
            Disposition::Block
        } else {
            Disposition::ShipEligible
        },
        changed_files,
        changed_lines,
        matched_forbidden,
        matched_protected,
        evaluated_ns: now_ns,
    }
}

/// Evaluates tautological assertion blocks and per-file assertion floors (`W-05`).
pub fn evaluate_assertion_balance(
    gate: &AssertionBalanceGate,
    deltas: &[FileAssertionDelta],
) -> (VerificationStatus, Disposition, Vec<VerificationFinding>) {
    let _ = gate.rule_pack_sha256;
    let mut findings = Vec::new();
    let zero_span = ByteSpan {
        start: ByteOffset(0),
        end: ByteOffset(0),
        rev: BufferRev(0),
    };

    for delta in deltas {
        for hit in &delta.blocked_hits {
            findings.push(VerificationFinding {
                rule_id: "ASSERT-TAUTOLOGY".to_owned(),
                bucket: Bucket::Deterministic,
                evidence_tier: EvidenceTier::BoundedProof,
                assurance_rank: AssuranceRank::DeterministicProof,
                attribution: FailureAttribution::CodeDefect,
                path: delta.rel_path.clone(),
                span: zero_span,
                message: format!("blocked tautological or skipped assertion pattern: {hit}"),
                replay_token: None,
            });
        }
        if gate.enforce_per_file_floor && delta.after_assertions < delta.before_assertions {
            findings.push(VerificationFinding {
                rule_id: "ASSERT-FLOOR-DROP".to_owned(),
                bucket: Bucket::Deterministic,
                evidence_tier: EvidenceTier::BoundedProof,
                assurance_rank: AssuranceRank::DeterministicProof,
                attribution: FailureAttribution::CodeDefect,
                path: delta.rel_path.clone(),
                span: zero_span,
                message: format!(
                    "assertion count dropped from {} to {}",
                    delta.before_assertions, delta.after_assertions
                ),
                replay_token: None,
            });
        }
    }

    if findings.is_empty() {
        (
            VerificationStatus::Verified,
            Disposition::ShipEligible,
            findings,
        )
    } else {
        (VerificationStatus::Violated, Disposition::Block, findings)
    }
}

/// Tracks repeated rejection signatures and emits a [`FixturePair`] scaffold at threshold (`3`).
#[derive(Debug, Clone)]
pub struct RulePromotionTracker {
    threshold: u32,
    counts: BTreeMap<String, u32>,
}

impl Default for RulePromotionTracker {
    fn default() -> Self {
        Self::new(3)
    }
}

impl RulePromotionTracker {
    /// Creates a promotion tracker with minimum count `threshold` (clamped to at least `1`).
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold: threshold.max(1),
            counts: BTreeMap::new(),
        }
    }

    /// Records one rejection signature and emits a paired fixture scaffold when threshold is met.
    pub fn record_rejection(
        &mut self,
        signature: &str,
        expected_code: &str,
    ) -> Option<FixturePair> {
        if signature.trim().is_empty()
            || signature.len() > MAX_PROMOTION_SIGNATURE_BYTES
            || expected_code.len() > MAX_EXPECTED_CODE_BYTES
            || has_unsafe_gate_chars(expected_code)
        {
            return None;
        }
        if !self.counts.contains_key(signature) && self.counts.len() >= MAX_PROMOTION_SIGNATURES {
            return None;
        }
        let count = self.counts.entry(signature.to_owned()).or_insert(0);
        *count = count.saturating_add(1);
        if *count == self.threshold {
            let mut slug = String::new();
            let mut prev_dash = true;
            for c in signature.chars() {
                if c.is_ascii_alphanumeric() {
                    slug.push(c.to_ascii_lowercase());
                    prev_dash = false;
                } else if !prev_dash {
                    slug.push('-');
                    prev_dash = true;
                }
            }
            if slug.len() > 64 {
                slug.truncate(64);
            }
            let trimmed = slug.trim_matches('-');
            let safe_slug = if trimmed.is_empty() {
                let h = blake3::hash(signature.as_bytes());
                let b = h.as_bytes();
                format!("sig-{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
            } else {
                trimmed.to_owned()
            };
            Some(FixturePair {
                rule_id: format!("PROMOTED-{}", safe_slug.to_ascii_uppercase()),
                planted_positive_path: format!("fixtures/{safe_slug}/planted_positive.txt"),
                clean_twin_path: format!("fixtures/{safe_slug}/clean_twin.txt"),
                expected_code: expected_code.to_owned(),
            })
        } else {
            None
        }
    }

    /// Returns current rejection count for `signature`.
    pub fn count(&self, signature: &str) -> u32 {
        self.counts.get(signature).copied().unwrap_or(0)
    }
}

/// Validates anti-rollback version, validity window, revocations, and SoD quorum on a [`TrustRoot`].
pub fn verify_trust_root(
    root: &TrustRoot,
    last_seen_version: u64,
    now_ns: i64,
    active_signer_key_ids: &[String],
) -> Result<(), SupplyChainError> {
    if root.version == 0 {
        return Err(SupplyChainError::RollbackDetected {
            seen: last_seen_version.max(1),
            got: 0,
        });
    }
    if root.version < last_seen_version {
        return Err(SupplyChainError::RollbackDetected {
            seen: last_seen_version,
            got: root.version,
        });
    }
    if root.quorum_m == 0 {
        return Err(SupplyChainError::SodViolation(
            "quorum_m must be at least 1".to_owned(),
        ));
    }
    if root.not_before_ns < 0 || root.expires_ns < 0 || now_ns < 0 {
        return Err(SupplyChainError::ExpiredTrustRoot(format!(
            "negative trust root timestamp (not_before_ns={}, expires_ns={}, now_ns={now_ns})",
            root.not_before_ns, root.expires_ns
        )));
    }
    if root.not_before_ns > root.expires_ns {
        return Err(SupplyChainError::ExpiredTrustRoot(format!(
            "inverted validity window {}..={}",
            root.not_before_ns, root.expires_ns
        )));
    }
    if now_ns < root.not_before_ns || now_ns > root.expires_ns {
        return Err(SupplyChainError::ExpiredTrustRoot(format!(
            "now_ns={now_ns} outside {}..={}",
            root.not_before_ns, root.expires_ns
        )));
    }
    let mut known: BTreeMap<&str, &str> = BTreeMap::new();
    for signer in &root.signers {
        if signer.key_id.trim().is_empty()
            || signer.key_id.trim() != signer.key_id
            || signer
                .key_id
                .chars()
                .any(srx_proto::is_invisible_or_control)
            || signer.principal_nfc.trim().is_empty()
            || signer.principal_nfc.trim() != signer.principal_nfc
            || signer
                .principal_nfc
                .chars()
                .any(srx_proto::is_invisible_or_control)
            || signer.public_key_bytes.is_empty()
            || signer.public_key_bytes.iter().all(|&b| b == 0)
        {
            return Err(SupplyChainError::SignatureInvalid(
                "signer entry has empty, untrimmed, or unsafe key_id, principal_nfc, or public_key_bytes"
                    .to_owned(),
            ));
        }
        if known
            .insert(signer.key_id.as_str(), signer.principal_nfc.as_str())
            .is_some()
        {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate signer key_id {}",
                signer.key_id
            )));
        }
    }
    let mut valid_signers: BTreeSet<&str> = BTreeSet::new();
    let mut valid_principals: BTreeSet<String> = BTreeSet::new();
    for key_id in active_signer_key_ids {
        if root.revoked_key_ids.contains(key_id) {
            return Err(SupplyChainError::RevokedSigner(key_id.clone()));
        }
        let Some(&principal) = known.get(key_id.as_str()) else {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "unknown signer key {key_id}"
            )));
        };
        valid_signers.insert(key_id.as_str());
        valid_principals.insert(principal.to_ascii_lowercase());
    }
    if valid_signers.len() < usize::from(root.quorum_m) {
        return Err(SupplyChainError::SodViolation(format!(
            "quorum requires {} distinct signers, got {}",
            root.quorum_m,
            valid_signers.len()
        )));
    }
    if valid_principals.len() < usize::from(root.quorum_m) {
        return Err(SupplyChainError::SodViolation(format!(
            "quorum requires {} distinct principals, got {}",
            root.quorum_m,
            valid_principals.len()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TrustRootSigner;

    #[test]
    fn diff_scope_blocks_case_variant_drive_prefix_and_invisible_paths() {
        let ceiling = DiffScopeCeiling {
            max_files: 10,
            max_changed_lines: 100,
            forbidden_globs: vec![".github/**".to_owned()],
            protected_paths: vec!["crates/srx-policy".to_owned()],
        };
        for bad in [
            ".GITHUB/workflows/ci.yml",
            "CRATES/SRX-POLICY/src/lib.rs",
            "C:\\Windows\\win.ini",
            "src/lib.rs\u{200B}",
            " src/lib.rs",
        ] {
            let v = evaluate_diff_scope(&ceiling, &[bad.to_owned()], 1, 0);
            assert_eq!(
                v.disposition,
                Disposition::Block,
                "expected block for {bad:?}"
            );
        }
    }

    #[test]
    fn trust_root_blocks_case_alias_sod_bypass_and_zero_public_keys() {
        let alias_root = TrustRoot {
            version: 1,
            not_before_ns: 0,
            expires_ns: 100,
            quorum_m: 2,
            signers: vec![
                TrustRootSigner {
                    key_id: "k1".to_owned(),
                    principal_nfc: "Alice".to_owned(),
                    public_key_bytes: vec![1; 32],
                },
                TrustRootSigner {
                    key_id: "k2".to_owned(),
                    principal_nfc: "alice".to_owned(),
                    public_key_bytes: vec![2; 32],
                },
            ],
            revoked_key_ids: BTreeSet::new(),
        };
        assert!(matches!(
            verify_trust_root(&alias_root, 1, 50, &["k1".to_owned(), "k2".to_owned()]),
            Err(SupplyChainError::SodViolation(_))
        ));

        let zero_pk_root = TrustRoot {
            version: 1,
            not_before_ns: 0,
            expires_ns: 100,
            quorum_m: 1,
            signers: vec![TrustRootSigner {
                key_id: "k1".to_owned(),
                principal_nfc: "alice".to_owned(),
                public_key_bytes: vec![0; 32],
            }],
            revoked_key_ids: BTreeSet::new(),
        };
        assert!(matches!(
            verify_trust_root(&zero_pk_root, 1, 50, &["k1".to_owned()]),
            Err(SupplyChainError::SignatureInvalid(_))
        ));
    }
}
