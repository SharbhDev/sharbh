//! Deterministic `Bucket D` formal-lane evaluators (`specs/verify.md` §5.1):
//! `V-TEST-09` (`tear`/`turmoil` replay tokens), `V-TEST-11` (`cvc5`/SMT `rlimit`),
//! and `V-TEST-13` (`Verus` quantifier-loop bounds).

use crate::engine::is_valid_rfc3339_utc;
use crate::{CacheKey, FailureAttribution, VerificationFinding, VerifyError, VerifyReport};
use serde::{Deserialize, Serialize};
use srx_proto::{
    AssuranceRank, Bucket, BufferRev, ByteOffset, ByteSpan, ChangeId, ContentDigest, Disposition,
    EvidenceTier, Oid, ProtoVersion, Sha384Digest, UnknownReason, Verdict, VerificationEnvelope,
    VerificationStatus, VerifyLane,
};
use std::collections::BTreeMap;

/// Replay token prefix emitted by `tear` / `turmoil` v1 harnesses (`V-TEST-09`).
pub const TPBT1_PREFIX: &str = "tpbt1_";
/// Replay token prefix emitted by `tear` / `turmoil` v2 harnesses (`V-TEST-09`).
pub const TPBT2_PREFIX: &str = "tpbt2_";
/// Maximum allowed length for a `tpbt1_` / `tpbt2_` replay token.
pub const MAX_REPLAY_TOKEN_LEN: usize = 256;
const MAX_FORMAL_FIELD_BYTES: usize = 256;
const MAX_FORMAL_PATH_BYTES: usize = 1_024;

/// Returns `true` when `token` is a bounded, well-formed `tpbt1_` or `tpbt2_` replay token.
pub fn is_valid_tpbt_token(token: &str) -> bool {
    if token.len() > MAX_REPLAY_TOKEN_LEN {
        return false;
    }
    let Some(suffix) = token
        .strip_prefix(TPBT1_PREFIX)
        .or_else(|| token.strip_prefix(TPBT2_PREFIX))
    else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Result sample from a deterministic `tear` / `turmoil` replay-token run (`V-TEST-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayTokenRunSample {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub tree_sha384: Sha384Digest,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub harness_id: String,
    pub seed_hex: String,
    pub failure_detected: bool,
    pub replay_token: Option<String>,
    pub replay_reproduced_identically: bool,
    pub fault_summary: String,
    pub recorded_ns: i64,
}

/// SMT solver backend kind evaluated under `V-TEST-11`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SmtSolverKind {
    Cvc5,
    Z3OutOfProcess,
}

impl SmtSolverKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Cvc5 => "cvc5",
            Self::Z3OutOfProcess => "z3-out-of-process",
        }
    }
}

/// Raw outcome reported by an external SMT solver check (`V-TEST-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SmtOutcome {
    UnsatProven,
    SatCounterexample { witness: String },
    RlimitExceeded,
    TimedOut,
    SolverError { detail: String },
}

/// Sample emitted by an external `cvc5` / `Z3` policy-proof invocation (`V-TEST-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtPolicyProofSample {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub tree_sha384: Sha384Digest,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub solver: SmtSolverKind,
    pub solver_version: String,
    pub rlimit: u64,
    pub policy_id: String,
    pub policy_critical_cedar: bool,
    pub outcome: SmtOutcome,
    pub recorded_ns: i64,
}

/// Raw outcome reported by an external `Verus` proof check (`V-TEST-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum VerusOutcome {
    Verified,
    CounterexampleFound { detail: String },
    RlimitExceeded,
    TimedOut,
    Error { detail: String },
}

/// Sample emitted by an external `Verus` verification run (`V-TEST-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerusProofSample {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub tree_sha384: Sha384Digest,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub verus_version: String,
    pub rlimit: u64,
    pub verified_items: u32,
    pub failed_items: u32,
    pub target_path: String,
    pub outcome: VerusOutcome,
    pub recorded_ns: i64,
}

fn zero_span() -> ByteSpan {
    ByteSpan {
        start: ByteOffset(0),
        end: ByteOffset(0),
        rev: BufferRev(0),
    }
}

fn make_finding(
    rule_id: &str,
    attribution: FailureAttribution,
    path: &str,
    message: String,
    replay_token: Option<String>,
) -> VerificationFinding {
    VerificationFinding {
        rule_id: rule_id.to_owned(),
        bucket: Bucket::Deterministic,
        evidence_tier: EvidenceTier::BoundedProof,
        assurance_rank: AssuranceRank::DeterministicProof,
        attribution,
        path: path.to_owned(),
        span: zero_span(),
        message,
        replay_token,
    }
}

fn deterministic_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(b"\0");
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn deterministic_envelope_id(verifier_id: &str, evidence_digest: [u8; 32]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"srx.verify.envelope-id/v1\0");
    hasher.update(verifier_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(&evidence_digest);
    let full = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full.as_bytes()[..16]);
    out
}

fn validate_eval_utc(eval_utc: &str) -> Result<(), VerifyError> {
    if !is_valid_rfc3339_utc(eval_utc) {
        return Err(VerifyError::InvalidInput(format!(
            "invalid RFC 3339 UTC timestamp: {eval_utc}"
        )));
    }
    Ok(())
}

fn is_unsafe_formal_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_formal_text(
    field: &str,
    value: &str,
    max_len: usize,
    allow_empty: bool,
) -> Result<(), VerifyError> {
    if !allow_empty && value.trim().is_empty() {
        return Err(VerifyError::InvalidInput(format!(
            "{field} must not be empty"
        )));
    }
    if value.len() > max_len {
        return Err(VerifyError::InvalidInput(format!(
            "{field} exceeds {max_len} bytes"
        )));
    }
    if value.chars().any(is_unsafe_formal_char) {
        return Err(VerifyError::InvalidInput(format!(
            "{field} must not contain control or invisible characters"
        )));
    }
    Ok(())
}

fn validate_formal_rel_path(path: &str) -> Result<(), VerifyError> {
    validate_formal_text("Verus target_path", path, MAX_FORMAL_PATH_BYTES, false)?;
    if path != path.trim() || path.starts_with('/') || path.starts_with('\\') || path.contains(':')
    {
        return Err(VerifyError::InvalidInput(format!(
            "Verus target_path must be a relative path: {path}"
        )));
    }
    for seg in path.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." || seg != seg.trim() {
            return Err(VerifyError::InvalidInput(format!(
                "Verus target_path contains invalid path segment: {path}"
            )));
        }
    }
    Ok(())
}

/// Evaluates a `tear` / `turmoil` deterministic replay-token run (`V-TEST-09`).
pub fn evaluate_replay_token_run(
    sample: &ReplayTokenRunSample,
) -> Result<VerifyReport, VerifyError> {
    validate_eval_utc(&sample.eval_utc)?;
    validate_formal_text(
        "replay-token harness_id",
        &sample.harness_id,
        MAX_FORMAL_FIELD_BYTES,
        false,
    )?;
    validate_formal_text(
        "replay-token seed_hex",
        &sample.seed_hex,
        MAX_FORMAL_FIELD_BYTES,
        true,
    )?;

    let mut replay_tokens = Vec::new();
    let mut findings = Vec::new();
    let (status, verdict, disposition, attribution, summary) = if !sample.failure_detected {
        (
            VerificationStatus::Verified,
            Verdict::Pass,
            Disposition::ShipEligible,
            FailureAttribution::NotApplicable,
            format!("replay harness '{}' passed cleanly", sample.harness_id),
        )
    } else if let Some(tok) = sample.replay_token.as_deref()
        && is_valid_tpbt_token(tok)
        && sample.replay_reproduced_identically
    {
        replay_tokens.push(tok.to_owned());
        findings.push(make_finding(
            "PBT-COUNTEREXAMPLE",
            FailureAttribution::CodeDefect,
            &sample.harness_id,
            if sample.fault_summary.trim().is_empty() {
                format!("deterministic replay failure reproduced with {tok}")
            } else {
                sample.fault_summary.clone()
            },
            Some(tok.to_owned()),
        ));
        (
            VerificationStatus::CounterexampleFound,
            Verdict::Fail,
            Disposition::Block,
            FailureAttribution::CodeDefect,
            format!(
                "replay harness '{}' reproduced fault {tok}",
                sample.harness_id
            ),
        )
    } else {
        findings.push(make_finding(
            "PBT-REPLAY-TOKEN-INVALID",
            FailureAttribution::ToolchainFault,
            &sample.harness_id,
            "failure lacked a valid reproducible tpbt1_/tpbt2_ replay token".to_owned(),
            None,
        ));
        (
            VerificationStatus::Unknown {
                reason: UnknownReason::InternalError,
            },
            Verdict::Unknown {
                reason: UnknownReason::InternalError,
            },
            Disposition::Block,
            FailureAttribution::ToolchainFault,
            format!(
                "replay harness '{}' failed without reproducible tpbt token",
                sample.harness_id
            ),
        )
    };

    let payload = serde_json::to_vec(sample)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize replay-token sample: {e}")))?;
    let evidence_digest = deterministic_digest(b"srx.verify.formal.pbt/v1", &payload);
    let verifier_id = "srx-verify-replay-pbt";
    let tool_version = env!("CARGO_PKG_VERSION").to_owned();
    let mut metadata = BTreeMap::new();
    metadata.insert("harness_id".to_owned(), sample.harness_id.clone());
    metadata.insert("seed_hex".to_owned(), sample.seed_hex.clone());
    metadata.insert(
        "replay_reproduced_identically".to_owned(),
        sample.replay_reproduced_identically.to_string(),
    );

    Ok(VerifyReport {
        envelope: VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: deterministic_envelope_id(verifier_id, evidence_digest),
            change_id: sample.change_id,
            tree_oid: sample.tree_oid,
            pre_tree_sha384: sample.tree_sha384,
            post_tree_sha384: sample.tree_sha384,
            bucket: Bucket::Deterministic,
            tier: EvidenceTier::BoundedProof,
            status,
            verdict,
            verifier_id: verifier_id.to_owned(),
            tool_version: tool_version.clone(),
            eval_utc: sample.eval_utc.clone(),
            duration_ms: sample.duration_ms,
            evidence_digest: ContentDigest(evidence_digest),
            read_only_verified: true,
            summary,
        },
        lane: VerifyLane::Lane1,
        assurance_rank: AssuranceRank::DeterministicProof,
        disposition,
        attribution,
        cache_key: CacheKey {
            tree_sha384: sample.tree_sha384,
            tool_id: verifier_id.to_owned(),
            tool_version,
            rule_pack_sha256: deterministic_digest(b"srx.verify.rule.pbt/v1", b"tpbt"),
            lane_config_sha256: deterministic_digest(
                b"srx.verify.formal.pbt.cfg/v1",
                sample.harness_id.as_bytes(),
            ),
        },
        recorded_ns: sample.recorded_ns,
        replay_tokens,
        findings,
        metadata,
    })
}

/// Evaluates an external `cvc5` / `Z3` policy proof run with fail-closed `rlimit` handling (`V-TEST-11`).
pub fn evaluate_smt_policy_proof(
    sample: &SmtPolicyProofSample,
) -> Result<VerifyReport, VerifyError> {
    validate_eval_utc(&sample.eval_utc)?;
    validate_formal_text(
        "SMT solver_version",
        &sample.solver_version,
        MAX_FORMAL_FIELD_BYTES,
        false,
    )?;
    validate_formal_text(
        "SMT policy_id",
        &sample.policy_id,
        MAX_FORMAL_FIELD_BYTES,
        false,
    )?;
    if sample.rlimit == 0 {
        return Err(VerifyError::InvalidInput(
            "SMT rlimit must be greater than zero".to_owned(),
        ));
    }

    let solver_name = sample.solver.as_str();
    let mut findings = Vec::new();
    let (status, verdict, disposition, attribution, summary) = match &sample.outcome {
        SmtOutcome::UnsatProven => (
            VerificationStatus::Verified,
            Verdict::Pass,
            Disposition::ShipEligible,
            FailureAttribution::NotApplicable,
            format!(
                "{solver_name} proved policy '{}' unsat within rlimit={}",
                sample.policy_id, sample.rlimit
            ),
        ),
        SmtOutcome::SatCounterexample { witness } => {
            findings.push(make_finding(
                "SMT-POLICY-COUNTEREXAMPLE",
                FailureAttribution::CodeDefect,
                &sample.policy_id,
                format!("{solver_name} found policy counterexample: {witness}"),
                None,
            ));
            (
                VerificationStatus::CounterexampleFound,
                Verdict::Fail,
                Disposition::Block,
                FailureAttribution::CodeDefect,
                format!("{solver_name} refuted policy '{}'", sample.policy_id),
            )
        }
        SmtOutcome::RlimitExceeded => {
            let disp = if sample.policy_critical_cedar {
                Disposition::Block
            } else {
                Disposition::Hold
            };
            findings.push(make_finding(
                "SMT-RLIMIT-INCONCLUSIVE",
                FailureAttribution::ToolchainFault,
                &sample.policy_id,
                format!(
                    "{solver_name} exceeded rlimit={} for policy '{}'",
                    sample.rlimit, sample.policy_id
                ),
                None,
            ));
            (
                VerificationStatus::Unknown {
                    reason: UnknownReason::SolverInconclusive,
                },
                Verdict::Unknown {
                    reason: UnknownReason::SolverInconclusive,
                },
                disp,
                FailureAttribution::ToolchainFault,
                format!(
                    "{solver_name} inconclusive (rlimit={}) on policy '{}'",
                    sample.rlimit, sample.policy_id
                ),
            )
        }
        SmtOutcome::TimedOut => {
            let disp = if sample.policy_critical_cedar {
                Disposition::Block
            } else {
                Disposition::Hold
            };
            findings.push(make_finding(
                "SMT-TIMED-OUT",
                FailureAttribution::ToolchainFault,
                &sample.policy_id,
                format!("{solver_name} timed out on policy '{}'", sample.policy_id),
                None,
            ));
            (
                VerificationStatus::TimedOut,
                Verdict::Unknown {
                    reason: UnknownReason::TimedOut,
                },
                disp,
                FailureAttribution::ToolchainFault,
                format!("{solver_name} timed out on policy '{}'", sample.policy_id),
            )
        }
        SmtOutcome::SolverError { detail } => {
            findings.push(make_finding(
                "SMT-SOLVER-ERROR",
                FailureAttribution::ToolchainFault,
                &sample.policy_id,
                format!(
                    "{solver_name} error on policy '{}': {detail}",
                    sample.policy_id
                ),
                None,
            ));
            (
                VerificationStatus::Error {
                    code: "SMT-SOLVER-ERROR".to_owned(),
                    detail: detail.clone(),
                },
                Verdict::Unknown {
                    reason: UnknownReason::InternalError,
                },
                Disposition::Block,
                FailureAttribution::ToolchainFault,
                format!("{solver_name} error on policy '{}'", sample.policy_id),
            )
        }
    };

    let payload = serde_json::to_vec(sample)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize SMT sample: {e}")))?;
    let evidence_digest = deterministic_digest(b"srx.verify.formal.smt/v1", &payload);
    let verifier_id = "srx-verify-smt-policy";
    let tool_version = env!("CARGO_PKG_VERSION").to_owned();
    let mut metadata = BTreeMap::new();
    metadata.insert("solver".to_owned(), solver_name.to_owned());
    metadata.insert("solver_version".to_owned(), sample.solver_version.clone());
    metadata.insert("rlimit".to_owned(), sample.rlimit.to_string());
    metadata.insert("policy_id".to_owned(), sample.policy_id.clone());
    metadata.insert(
        "policy_critical_cedar".to_owned(),
        sample.policy_critical_cedar.to_string(),
    );

    Ok(VerifyReport {
        envelope: VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: deterministic_envelope_id(verifier_id, evidence_digest),
            change_id: sample.change_id,
            tree_oid: sample.tree_oid,
            pre_tree_sha384: sample.tree_sha384,
            post_tree_sha384: sample.tree_sha384,
            bucket: Bucket::Deterministic,
            tier: EvidenceTier::BoundedProof,
            status,
            verdict,
            verifier_id: verifier_id.to_owned(),
            tool_version: tool_version.clone(),
            eval_utc: sample.eval_utc.clone(),
            duration_ms: sample.duration_ms,
            evidence_digest: ContentDigest(evidence_digest),
            read_only_verified: true,
            summary,
        },
        lane: VerifyLane::Lane1,
        assurance_rank: AssuranceRank::DeterministicProof,
        disposition,
        attribution,
        cache_key: CacheKey {
            tree_sha384: sample.tree_sha384,
            tool_id: verifier_id.to_owned(),
            tool_version,
            rule_pack_sha256: deterministic_digest(
                b"srx.verify.rule.smt/v1",
                solver_name.as_bytes(),
            ),
            lane_config_sha256: deterministic_digest(
                b"srx.verify.formal.smt.cfg/v1",
                &sample.rlimit.to_be_bytes(),
            ),
        },
        recorded_ns: sample.recorded_ns,
        replay_tokens: Vec::new(),
        findings,
        metadata,
    })
}

/// Evaluates an external `Verus` proof run ensuring `rlimit`/timeout never map to `Verified` (`V-TEST-13`).
pub fn evaluate_verus_proof(sample: &VerusProofSample) -> Result<VerifyReport, VerifyError> {
    validate_eval_utc(&sample.eval_utc)?;
    validate_formal_text(
        "Verus verus_version",
        &sample.verus_version,
        MAX_FORMAL_FIELD_BYTES,
        false,
    )?;
    validate_formal_rel_path(&sample.target_path)?;
    if sample.rlimit == 0 {
        return Err(VerifyError::InvalidInput(
            "Verus rlimit must be greater than zero".to_owned(),
        ));
    }

    let mut findings = Vec::new();
    let (status, verdict, disposition, attribution, summary) = match &sample.outcome {
        VerusOutcome::Verified if sample.verified_items > 0 && sample.failed_items == 0 => (
            VerificationStatus::Verified,
            Verdict::Pass,
            Disposition::ShipEligible,
            FailureAttribution::NotApplicable,
            format!(
                "Verus verified {} item(s) on '{}'",
                sample.verified_items, sample.target_path
            ),
        ),
        VerusOutcome::Verified => {
            findings.push(make_finding(
                "VERUS-ZERO-OR-FAILED-ITEMS",
                FailureAttribution::ToolchainFault,
                &sample.target_path,
                format!(
                    "Verus reported Verified with verified_items={} failed_items={}",
                    sample.verified_items, sample.failed_items
                ),
                None,
            ));
            (
                VerificationStatus::Unknown {
                    reason: UnknownReason::SolverInconclusive,
                },
                Verdict::Unknown {
                    reason: UnknownReason::SolverInconclusive,
                },
                Disposition::Hold,
                FailureAttribution::ToolchainFault,
                format!(
                    "Verus result inconclusive on '{}' (verified={}, failed={})",
                    sample.target_path, sample.verified_items, sample.failed_items
                ),
            )
        }
        VerusOutcome::CounterexampleFound { detail } => {
            findings.push(make_finding(
                "VERUS-COUNTEREXAMPLE",
                FailureAttribution::CodeDefect,
                &sample.target_path,
                format!("Verus counterexample: {detail}"),
                None,
            ));
            (
                VerificationStatus::CounterexampleFound,
                Verdict::Fail,
                Disposition::Block,
                FailureAttribution::CodeDefect,
                format!("Verus found counterexample on '{}'", sample.target_path),
            )
        }
        VerusOutcome::RlimitExceeded => {
            findings.push(make_finding(
                "VERUS-RLIMIT-INCONCLUSIVE",
                FailureAttribution::ToolchainFault,
                &sample.target_path,
                format!(
                    "Verus exceeded rlimit={} on '{}'",
                    sample.rlimit, sample.target_path
                ),
                None,
            ));
            (
                VerificationStatus::Unknown {
                    reason: UnknownReason::SolverInconclusive,
                },
                Verdict::Unknown {
                    reason: UnknownReason::SolverInconclusive,
                },
                Disposition::Hold,
                FailureAttribution::ToolchainFault,
                format!(
                    "Verus exceeded rlimit={} on '{}'",
                    sample.rlimit, sample.target_path
                ),
            )
        }
        VerusOutcome::TimedOut => {
            findings.push(make_finding(
                "VERUS-TIMED-OUT",
                FailureAttribution::ToolchainFault,
                &sample.target_path,
                format!("Verus timed out on '{}'", sample.target_path),
                None,
            ));
            (
                VerificationStatus::TimedOut,
                Verdict::Unknown {
                    reason: UnknownReason::TimedOut,
                },
                Disposition::Hold,
                FailureAttribution::ToolchainFault,
                format!("Verus timed out on '{}'", sample.target_path),
            )
        }
        VerusOutcome::Error { detail } => {
            findings.push(make_finding(
                "VERUS-ERROR",
                FailureAttribution::ToolchainFault,
                &sample.target_path,
                format!("Verus error on '{}': {detail}", sample.target_path),
                None,
            ));
            (
                VerificationStatus::Error {
                    code: "VERUS-ERROR".to_owned(),
                    detail: detail.clone(),
                },
                Verdict::Unknown {
                    reason: UnknownReason::InternalError,
                },
                Disposition::Block,
                FailureAttribution::ToolchainFault,
                format!("Verus error on '{}'", sample.target_path),
            )
        }
    };

    let payload = serde_json::to_vec(sample)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize Verus sample: {e}")))?;
    let evidence_digest = deterministic_digest(b"srx.verify.formal.verus/v1", &payload);
    let verifier_id = "srx-verify-verus";
    let tool_version = env!("CARGO_PKG_VERSION").to_owned();
    let mut metadata = BTreeMap::new();
    metadata.insert("verus_version".to_owned(), sample.verus_version.clone());
    metadata.insert("rlimit".to_owned(), sample.rlimit.to_string());
    metadata.insert(
        "verified_items".to_owned(),
        sample.verified_items.to_string(),
    );
    metadata.insert("failed_items".to_owned(), sample.failed_items.to_string());
    metadata.insert("target_path".to_owned(), sample.target_path.clone());

    Ok(VerifyReport {
        envelope: VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: deterministic_envelope_id(verifier_id, evidence_digest),
            change_id: sample.change_id,
            tree_oid: sample.tree_oid,
            pre_tree_sha384: sample.tree_sha384,
            post_tree_sha384: sample.tree_sha384,
            bucket: Bucket::Deterministic,
            tier: EvidenceTier::BoundedProof,
            status,
            verdict,
            verifier_id: verifier_id.to_owned(),
            tool_version: tool_version.clone(),
            eval_utc: sample.eval_utc.clone(),
            duration_ms: sample.duration_ms,
            evidence_digest: ContentDigest(evidence_digest),
            read_only_verified: true,
            summary,
        },
        lane: VerifyLane::Lane2,
        assurance_rank: AssuranceRank::DeterministicProof,
        disposition,
        attribution,
        cache_key: CacheKey {
            tree_sha384: sample.tree_sha384,
            tool_id: verifier_id.to_owned(),
            tool_version,
            rule_pack_sha256: deterministic_digest(
                b"srx.verify.rule.verus/v1",
                sample.verus_version.as_bytes(),
            ),
            lane_config_sha256: deterministic_digest(
                b"srx.verify.formal.verus.cfg/v1",
                &sample.rlimit.to_be_bytes(),
            ),
        },
        recorded_ns: sample.recorded_ns,
        replay_tokens: Vec::new(),
        findings,
        metadata,
    })
}

#[cfg(test)]
mod formal_hardening_tests {
    use super::*;

    #[test]
    fn formal_text_and_path_reject_bidi_tags_and_bad_segments() {
        assert!(validate_formal_text("harness", "ok\u{E0061}", 64, false).is_err());
        assert!(validate_formal_text("harness", "ok\u{202E}", 64, false).is_err());
        assert!(validate_formal_rel_path("crates/srx/src/lib.rs").is_ok());
        assert!(validate_formal_rel_path("crates/../lib.rs").is_err());
        assert!(validate_formal_rel_path("crates/ ./lib.rs").is_err());
        assert!(validate_formal_rel_path("crates//lib.rs").is_err());
        assert!(validate_formal_rel_path("crates/lib\u{E0061}.rs").is_err());
    }
}
