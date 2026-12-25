//! Epistemic subordination, bucket capping, transient classification, and disposition lattice.

use crate::VerifyReport;
use srx_policy::release;
use srx_proto::{
    AssuranceRank, Bucket, Disposition, EvidenceTier, UnknownReason, Verdict, VerificationEnvelope,
    VerificationStatus,
};

/// Caps `Bucket::NonDeterministic` findings at `Heuristic` tier and `UnverifiedCandidate` rank.
pub fn enforce_bucket_cap(
    bucket: Bucket,
    tier: EvidenceTier,
    rank: AssuranceRank,
) -> (EvidenceTier, AssuranceRank) {
    match bucket {
        Bucket::Deterministic => (tier, rank),
        Bucket::NonDeterministic => {
            let capped_tier = if tier > EvidenceTier::Heuristic {
                EvidenceTier::Heuristic
            } else {
                tier
            };
            let capped_rank = if rank < AssuranceRank::UnverifiedCandidate {
                AssuranceRank::UnverifiedCandidate
            } else {
                rank
            };
            (capped_tier, capped_rank)
        }
    }
}

/// Returns true for transient statuses excluded from permanent `verify_cache`.
pub const fn is_transient_unknown(status: &VerificationStatus) -> bool {
    match status {
        VerificationStatus::TimedOut | VerificationStatus::Error { .. } => true,
        VerificationStatus::Unknown { reason } => matches!(
            reason,
            UnknownReason::TimedOut
                | UnknownReason::ResourceExhausted
                | UnknownReason::Cancelled
                | UnknownReason::AvailabilityHold
                | UnknownReason::InternalError
                | UnknownReason::DetectorInert
                | UnknownReason::TreeMutated
        ),
        VerificationStatus::Verified
        | VerificationStatus::BoundedVerified { .. }
        | VerificationStatus::CounterexampleFound
        | VerificationStatus::Violated
        | VerificationStatus::Unsupported { .. } => false,
    }
}

/// Combines verification reports using epistemic subordination and lattice `min()`.
///
/// Rules (`specs/verify.md` Section 1.3):
/// - Empty report slice returns [`Disposition::Hold`].
/// - [`AssuranceRank::ExperimentalPrototype`] entries are quarantined and ignored.
/// - Any `Bucket::Deterministic` failure, inert detector, tree mutation, or `Block` forces `Block`.
/// - `Bucket::NonDeterministic` reports alone never exceed [`Disposition::Hold`].
/// - The result never exceeds [`release::disposition_ceiling`] (no `Ship` before `0F`).
pub fn compute_disposition(reports: &[VerifyReport]) -> Disposition {
    release::cap_disposition(lattice_disposition(reports))
}

/// True only when the evidence alone justifies `Ship`, whatever the release tier permits.
///
/// Use this for a precondition that must not widen under the `0F` cap. It returns no
/// [`Disposition`], so it cannot emit `Ship`.
pub fn is_ship_grade(reports: &[VerifyReport]) -> bool {
    lattice_disposition(reports) == Disposition::Ship
}

fn lattice_disposition(reports: &[VerifyReport]) -> Disposition {
    let mut saw_active = false;
    let mut saw_deterministic_pass = false;
    let mut acc = Disposition::Ship;

    for report in reports {
        if report.assurance_rank == AssuranceRank::ExperimentalPrototype {
            continue;
        }
        saw_active = true;

        let (_, capped_rank) = enforce_bucket_cap(
            report.envelope.bucket,
            report.envelope.tier,
            report.assurance_rank,
        );

        let derived = report.envelope.status.to_verdict();
        let tree_mutated = report.envelope.pre_tree_sha384 != report.envelope.post_tree_sha384
            || matches!(
                report.envelope.verdict,
                Verdict::Unknown {
                    reason: UnknownReason::TreeMutated
                }
            )
            || matches!(
                derived,
                Verdict::Unknown {
                    reason: UnknownReason::TreeMutated
                }
            );

        let effective = match report.envelope.bucket {
            Bucket::Deterministic => {
                if matches!(report.envelope.verdict, Verdict::Fail)
                    || matches!(derived, Verdict::Fail)
                    || matches!(
                        report.envelope.verdict,
                        Verdict::Unknown {
                            reason: UnknownReason::DetectorInert | UnknownReason::TreeMutated
                        }
                    )
                    || matches!(
                        derived,
                        Verdict::Unknown {
                            reason: UnknownReason::DetectorInert | UnknownReason::TreeMutated
                        }
                    )
                    || tree_mutated
                    || !report.envelope.read_only_verified
                    || report.disposition == Disposition::Block
                {
                    Disposition::Block
                } else if !report.envelope.is_pass() {
                    report.disposition.min(Disposition::Hold)
                } else {
                    saw_deterministic_pass = true;
                    report.disposition
                }
            }
            Bucket::NonDeterministic => {
                let _ = capped_rank;
                if tree_mutated {
                    Disposition::Block
                } else if report.disposition == Disposition::Block
                    || !report.envelope.is_pass()
                    || !report.envelope.read_only_verified
                    || report.disposition == Disposition::Hold
                {
                    Disposition::Hold
                } else {
                    Disposition::ShipEligible
                }
            }
        };

        acc = acc.min(effective);
    }

    if !saw_active {
        return Disposition::Hold;
    }
    if !saw_deterministic_pass && acc > Disposition::Hold {
        return Disposition::Hold;
    }
    acc
}

/// Returns true only when `next` satisfies epistemic override rules over `prior`.
pub fn verify_override_allowed(prior: &VerificationEnvelope, next: &VerificationEnvelope) -> bool {
    if !next.read_only_verified || next.pre_tree_sha384 != next.post_tree_sha384 {
        return false;
    }
    let mut norm_prior = prior.clone();
    norm_prior.verdict = prior.status.to_verdict();
    norm_prior.tier =
        enforce_bucket_cap(prior.bucket, prior.tier, AssuranceRank::DeterministicProof).0;

    let mut norm_next = next.clone();
    norm_next.verdict = next.status.to_verdict();
    norm_next.tier =
        enforce_bucket_cap(next.bucket, next.tier, AssuranceRank::DeterministicProof).0;

    if next.verdict != norm_next.verdict {
        return false;
    }
    norm_next.may_override(&norm_prior)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CacheKey, FailureAttribution};
    use srx_proto::{
        ChangeId, ContentDigest, Oid, ProtoVersion, RepoHashAlgo, Sha384Digest, VerifyLane,
    };
    use std::collections::BTreeMap;

    fn sample_report(bucket: Bucket, read_only_verified: bool) -> VerifyReport {
        VerifyReport {
            envelope: VerificationEnvelope {
                schema_version: ProtoVersion::CURRENT,
                envelope_id: [1u8; 16],
                change_id: ChangeId([2u8; 16]),
                tree_oid: Oid {
                    algo: RepoHashAlgo::Sha256,
                    bytes: [3u8; 32],
                },
                pre_tree_sha384: Sha384Digest([4u8; 48]),
                post_tree_sha384: Sha384Digest([4u8; 48]),
                bucket,
                tier: EvidenceTier::BoundedProof,
                status: VerificationStatus::Verified,
                verdict: Verdict::Pass,
                verifier_id: "test".to_owned(),
                tool_version: "1.0.0".to_owned(),
                eval_utc: "2026-12-25T00:00:00Z".to_owned(),
                duration_ms: 1,
                evidence_digest: ContentDigest([5u8; 32]),
                read_only_verified,
                summary: "ok".to_owned(),
            },
            lane: VerifyLane::Lane0,
            assurance_rank: AssuranceRank::DeterministicProof,
            disposition: Disposition::Ship,
            attribution: FailureAttribution::NotApplicable,
            cache_key: CacheKey {
                tree_sha384: Sha384Digest([4u8; 48]),
                tool_id: "test".to_owned(),
                tool_version: "1.0.0".to_owned(),
                rule_pack_sha256: [6u8; 32],
                lane_config_sha256: [7u8; 32],
            },
            recorded_ns: 0,
            replay_tokens: Vec::new(),
            findings: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn unverified_read_only_and_tree_mutation_block_disposition_and_override() {
        let det_unverified = sample_report(Bucket::Deterministic, false);
        assert_eq!(compute_disposition(&[det_unverified]), Disposition::Block);

        let det_ok = sample_report(Bucket::Deterministic, true);
        let mut nd_mutated = sample_report(Bucket::NonDeterministic, true);
        nd_mutated.envelope.post_tree_sha384 = Sha384Digest([9u8; 48]);
        assert_eq!(
            compute_disposition(&[det_ok.clone(), nd_mutated]),
            Disposition::Block
        );

        let mut prior = det_ok.envelope.clone();
        prior.tier = EvidenceTier::Heuristic;
        let mut next = det_ok.envelope;
        next.tier = EvidenceTier::FormalProof;
        next.read_only_verified = false;
        assert!(!verify_override_allowed(&prior, &next));

        next.read_only_verified = true;
        next.post_tree_sha384 = Sha384Digest([9u8; 48]);
        assert!(!verify_override_allowed(&prior, &next));
    }
}
