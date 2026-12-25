//! Verification envelope, evidence lattice, and gated distillation records.

use crate::{ChangeId, ContentDigest, Oid, ProtoVersion, Sha384Digest};
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Bucket separation between deterministic and probabilistic checks.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum Bucket {
    /// Deterministic proof, AST, crypto, ledger, or replay check.
    Deterministic = 1,
    /// Probabilistic heuristic or LLM-based check.
    NonDeterministic = 2,
}

/// Ascending evidence strength tier (`0` weakest, `4` strongest).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum EvidenceTier {
    /// No check ran yet.
    Unverified = 0,
    /// Advisory heuristic or LLM review (`Bucket::NonDeterministic` only).
    Heuristic = 1,
    /// Dynamic unit, property, or integration test pass.
    DynamicTest = 2,
    /// Bounded static check, fuzz campaign, or SMT solver check.
    BoundedProof = 3,
    /// Unbounded machine-checked proof or cryptographic attestation.
    FormalProof = 4,
}

/// Ordered finding severity and assurance rank (`0` strongest, `5` weakest).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum AssuranceRank {
    /// Rank 0: reproduced exploit or PoC (eligible to block).
    VerifiedExploit = 0,
    /// Rank 1: deductive proof, SMT unsat, or bounded check with unwind pass.
    DeterministicProof = 1,
    /// Rank 2: unverified finding or probabilistic output (capped at `Hold`).
    UnverifiedCandidate = 2,
    /// Rank 3: unsupported target, missing tool, or stale snapshot (capped at `Hold`).
    CoverageGap = 3,
    /// Rank 4: clean run strictly inside executed scope.
    ScopedExecutedClean = 4,
    /// Rank 5: quarantined prototype telemetry (no verdict mutation).
    ExperimentalPrototype = 5,
}

/// Closed disposition lattice ordered from strictest to weakest.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum Disposition {
    Block = 0,
    Hold = 1,
    ShipEligible = 2,
    Ship = 3,
}

/// Structured reason for an `Unknown` verdict.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum UnknownReason {
    TimedOut = 1,
    ResourceExhausted = 2,
    Cancelled = 3,
    Skipped = 4,
    NotApplicable = 5,
    SolverInconclusive = 6,
    AvailabilityHold = 7,
    DetectorInert = 8,
    TreeMutated = 9,
    InternalError = 10,
}

/// Canonical eight-variant verification status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum VerificationStatus {
    Verified,
    BoundedVerified { bound: u64, unwind_asserted: bool },
    CounterexampleFound,
    Violated,
    Unknown { reason: UnknownReason },
    TimedOut,
    Unsupported { reason: String },
    Error { code: String, detail: String },
}

/// Canonical four-variant decision verdict derived from [`VerificationStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Verdict {
    Pass,
    Fail,
    Unknown { reason: UnknownReason },
    Unsupported,
}

impl VerificationStatus {
    /// Maps status to verdict. Only `Verified` and unwind-asserted `BoundedVerified` pass.
    pub const fn to_verdict(&self) -> Verdict {
        match self {
            Self::Verified => Verdict::Pass,
            Self::BoundedVerified {
                unwind_asserted: true,
                ..
            } => Verdict::Pass,
            Self::BoundedVerified {
                unwind_asserted: false,
                ..
            } => Verdict::Unknown {
                reason: UnknownReason::SolverInconclusive,
            },
            Self::CounterexampleFound | Self::Violated => Verdict::Fail,
            Self::Unknown { reason } => Verdict::Unknown { reason: *reason },
            Self::TimedOut => Verdict::Unknown {
                reason: UnknownReason::TimedOut,
            },
            Self::Unsupported { .. } => Verdict::Unsupported,
            Self::Error { .. } => Verdict::Unknown {
                reason: UnknownReason::InternalError,
            },
        }
    }
}

/// Single canonical envelope returned by `srx-verify` and `srx-oracle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationEnvelope {
    pub schema_version: ProtoVersion,
    pub envelope_id: [u8; 16],
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub pre_tree_sha384: Sha384Digest,
    pub post_tree_sha384: Sha384Digest,
    pub bucket: Bucket,
    pub tier: EvidenceTier,
    pub status: VerificationStatus,
    pub verdict: Verdict,
    pub verifier_id: String,
    pub tool_version: String,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub evidence_digest: ContentDigest,
    pub read_only_verified: bool,
    pub summary: String,
}

impl VerificationEnvelope {
    /// Returns true only for an explicit `Pass` verdict backed by passing status, canonical OID,
    /// and intact read-only custody.
    pub fn is_pass(&self) -> bool {
        matches!(self.verdict, Verdict::Pass)
            && matches!(self.status.to_verdict(), Verdict::Pass)
            && self.tree_oid.is_canonical()
            && self.read_only_verified
            && self.pre_tree_sha384 == self.post_tree_sha384
    }

    /// Returns true only when `self` may supersede `prior` on the same `(change_id, tree_oid)`.
    pub fn may_override(&self, prior: &Self) -> bool {
        if self.change_id != prior.change_id || self.tree_oid != prior.tree_oid {
            return false;
        }
        if !self.tree_oid.is_canonical() || !prior.tree_oid.is_canonical() {
            return false;
        }
        if self.verdict != self.status.to_verdict() {
            return false;
        }
        if matches!(self.verdict, Verdict::Pass) && !self.is_pass() {
            return false;
        }
        let prior_non_pass = matches!(
            prior.verdict,
            Verdict::Fail | Verdict::Unknown { .. } | Verdict::Unsupported
        ) || matches!(
            prior.status.to_verdict(),
            Verdict::Fail | Verdict::Unknown { .. } | Verdict::Unsupported
        );
        if matches!(prior.bucket, Bucket::Deterministic)
            && prior_non_pass
            && matches!(self.bucket, Bucket::NonDeterministic)
        {
            return false;
        }
        let effective_tier = if matches!(self.bucket, Bucket::NonDeterministic)
            && self.tier > EvidenceTier::Heuristic
        {
            EvidenceTier::Heuristic
        } else {
            self.tier
        };
        let prior_tier = if matches!(prior.bucket, Bucket::NonDeterministic)
            && prior.tier > EvidenceTier::Heuristic
        {
            EvidenceTier::Heuristic
        } else {
            prior.tier
        };
        let prior_failed_or_corrupt = matches!(prior.verdict, Verdict::Fail)
            || matches!(prior.status.to_verdict(), Verdict::Fail)
            || prior.pre_tree_sha384 != prior.post_tree_sha384
            || matches!(
                prior.verdict,
                Verdict::Unknown {
                    reason: UnknownReason::DetectorInert | UnknownReason::TreeMutated
                }
            )
            || matches!(
                prior.status.to_verdict(),
                Verdict::Unknown {
                    reason: UnknownReason::DetectorInert | UnknownReason::TreeMutated
                }
            );
        !(prior_failed_or_corrupt
            && matches!(self.verdict, Verdict::Pass)
            && effective_tier < prior_tier)
    }
}

/// Scrub status gate for trace distillation exports.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum ScrubStatus {
    Clean = 1,
    SecretDetected = 2,
    PiiDetected = 3,
    HoldoutDerived = 4,
}

/// Model provenance attached to each distilled trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceModelMeta {
    pub provider: String,
    pub model_id: String,
    pub weights_license: String,
    pub distillation_permitted: bool,
}

/// Gated local distillation JSONL record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistillationRecord {
    pub schema_version: ProtoVersion,
    pub export_id: [u8; 16],
    pub trace_id: [u8; 16],
    pub span_ids: Vec<[u8; 8]>,
    pub change_id: ChangeId,
    pub repo_id: String,
    pub base_commit_oid: Oid,
    pub task_format: String,
    pub payload_digest: ContentDigest,
    pub outcome: Verdict,
    pub verifier_evidence: Vec<ContentDigest>,
    pub source_model: SourceModelMeta,
    pub repo_license_spdx: String,
    pub taint_labels: Vec<String>,
    pub scrub_pipeline_version: String,
    pub scrub_status: ScrubStatus,
    pub human_consent_actor: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RepoHashAlgo;

    fn sample_envelope(
        bucket: Bucket,
        tier: EvidenceTier,
        status: VerificationStatus,
    ) -> VerificationEnvelope {
        let verdict = status.to_verdict();
        VerificationEnvelope {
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
            tier,
            status,
            verdict,
            verifier_id: String::from("test"),
            tool_version: String::from("1.0.0"),
            eval_utc: String::from("2026-12-25T00:00:00Z"),
            duration_ms: 1,
            evidence_digest: ContentDigest([5u8; 32]),
            read_only_verified: true,
            summary: String::from("ok"),
        }
    }

    #[test]
    fn weaker_pass_cannot_override_forged_prior_fail_or_tree_mutation() {
        let mut forged_prior = sample_envelope(
            Bucket::Deterministic,
            EvidenceTier::FormalProof,
            VerificationStatus::Violated,
        );
        forged_prior.verdict = Verdict::Pass;

        let weak_pass = sample_envelope(
            Bucket::Deterministic,
            EvidenceTier::DynamicTest,
            VerificationStatus::Verified,
        );
        assert!(!weak_pass.may_override(&forged_prior));

        let mut mutated_prior = sample_envelope(
            Bucket::Deterministic,
            EvidenceTier::FormalProof,
            VerificationStatus::Verified,
        );
        mutated_prior.post_tree_sha384 = Sha384Digest([9u8; 48]);
        assert!(!weak_pass.may_override(&mutated_prior));
    }
}
