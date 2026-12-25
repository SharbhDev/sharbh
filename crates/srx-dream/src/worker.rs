//! Offline self-refine worker loop enforcing `Bucket D` and `OracleBarrier` admission (`FF-040`).

use crate::budget::{DreamBudget, DreamBudgetTracker, DreamError, StopReason};
use crate::ledger::{DreamJournalRecord, DreamLedger};
use crate::redact::{CandidateProposal, sanitize_proposal_for_admission};
use srx_oracle::{AuthorView, EvalUtc, OracleBarrier, OracleError};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{Bucket, Disposition, Sha256Digest, Verdict};
use srx_verify::{VerifyReport, compute_disposition};
use std::collections::BTreeSet;

const MAX_CONFIG_ID_BYTES: usize = 128;
const MAX_EVAL_UTC_BYTES: usize = 64;

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn is_valid_rfc3339_utc(raw: &str) -> bool {
    let Some(body) = raw.strip_suffix('Z') else {
        return false;
    };
    let (main, frac_opt) = match body.split_once('.') {
        Some((m, f)) => (m, Some(f)),
        None => (body, None),
    };
    if let Some(frac) = frac_opt
        && (!(1..=9).contains(&frac.len()) || !frac.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let b = main.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_ascii_digits(&b[0..4]),
        parse_ascii_digits(&b[5..7]),
        parse_ascii_digits(&b[8..10]),
        parse_ascii_digits(&b[11..13]),
        parse_ascii_digits(&b[14..16]),
        parse_ascii_digits(&b[17..19]),
    ) else {
        return false;
    };
    let second_ok = second <= 59 || (second == 60 && hour == 23 && minute == 59);
    (1970..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour <= 23
        && minute <= 59
        && second_ok
}

fn validate_config_field(
    matcher: &LinearSecretMatcher,
    name: &str,
    value: &str,
    max_bytes: usize,
) -> Result<(), DreamError> {
    if value.trim().is_empty()
        || value.trim() != value
        || value.len() > max_bytes
        || value
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(DreamError::InvalidBudget(format!(
            "{name} failed bounds or control-char check"
        )));
    }
    let cleaned: String = value
        .chars()
        .filter(|c| !crate::is_invisible_format(*c))
        .collect();
    if matches!(
        matcher.scan(value.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) || matches!(
        matcher.scan(cleaned.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(DreamError::PromptOrSecretLeakDetected(format!(
            "secret detected in config.{name}"
        )));
    }
    Ok(())
}

/// Redacted feedback passed to a [`CandidateProposer`] with zero holdout source or assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundContext {
    pub round: u32,
    pub remaining_tokens: u64,
    pub remaining_wall_ms: u64,
    pub remaining_oracle_probes: u32,
    pub consecutive_stalls: u32,
    pub best_score_milli: Option<u32>,
    pub last_disposition: Option<Disposition>,
    pub last_verdict: Option<Verdict>,
}

/// Offline candidate generator trait (never receives holdout probe internals).
pub trait CandidateProposer {
    fn propose(&mut self, ctx: &RoundContext) -> Result<Option<CandidateProposal>, DreamError>;
}

/// Deterministic verifier suite invoked before the holdout oracle barrier.
pub trait DeterministicVerifier {
    fn verify(&mut self, proposal: &CandidateProposal) -> Result<Vec<VerifyReport>, DreamError>;
}

/// Static configuration for one `srx-dream` campaign.
#[derive(Debug, Clone)]
pub struct DreamRunConfig {
    pub run_id: [u8; 16],
    pub task_id: String,
    pub suite_id: String,
    pub eval_utc: EvalUtc,
    pub budget: DreamBudget,
}

/// Final summary returned by [`DreamWorker::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DreamRunSummary {
    pub stop_reason: StopReason,
    pub admitted_candidate_id: Option<String>,
    pub admitted_receipt_id: Option<[u8; 16]>,
    pub rounds_executed: u32,
    pub tokens_used: u64,
    pub wall_ms_used: u64,
    pub oracle_probes_used: u32,
    pub consecutive_stalls: u32,
    pub recovered_rounds: u32,
    pub mirrored_receipts: usize,
    pub history: Vec<DreamJournalRecord>,
}

/// Offline self-refine coordinator binding proposer, `srx-verify`, `srx-oracle`, and `DreamLedger`.
pub struct DreamWorker<P, V, O> {
    proposer: P,
    verifier: V,
    oracle: O,
    ledger: Option<DreamLedger>,
}

impl<P, V, O> DreamWorker<P, V, O>
where
    P: CandidateProposer,
    V: DeterministicVerifier,
    O: OracleBarrier,
{
    /// Creates a worker with an optional durable [`DreamLedger`] for crash-safe receipt mirroring.
    pub fn new(proposer: P, verifier: V, oracle: O, ledger: Option<DreamLedger>) -> Self {
        Self {
            proposer,
            verifier,
            oracle,
            ledger,
        }
    }

    /// Runs the bounded propose -> `Bucket D` -> oracle barrier loop until admission or stop.
    pub fn run(&mut self, config: &DreamRunConfig) -> Result<DreamRunSummary, DreamError> {
        let cfg_matcher = LinearSecretMatcher::new();
        if config.run_id == [0u8; 16] {
            return Err(DreamError::InvalidBudget(
                "run_id must not be all-zero".to_owned(),
            ));
        }
        validate_config_field(
            &cfg_matcher,
            "task_id",
            &config.task_id,
            MAX_CONFIG_ID_BYTES,
        )?;
        validate_config_field(
            &cfg_matcher,
            "suite_id",
            &config.suite_id,
            MAX_CONFIG_ID_BYTES,
        )?;
        validate_config_field(
            &cfg_matcher,
            "eval_utc",
            &config.eval_utc.0,
            MAX_EVAL_UTC_BYTES,
        )?;
        if !is_valid_rfc3339_utc(&config.eval_utc.0) {
            return Err(DreamError::InvalidBudget(format!(
                "eval_utc '{}' is not valid RFC 3339 UTC",
                config.eval_utc.0
            )));
        }
        let mut tracker = DreamBudgetTracker::new(config.budget.clone())?;
        let mut mirrored_ids: BTreeSet<[u8; 16]> = BTreeSet::new();
        let mut recovered_rounds = 0u32;

        if let Some(ledger) = &self.ledger {
            let recovered = ledger.recover()?;
            recovered_rounds = recovered.completed_rounds;
            mirrored_ids = recovered.mirrored_receipt_ids;
        }

        let mut history = Vec::new();
        let mut last_disposition = None;
        let mut last_verdict = None;
        let mut admitted_candidate_id = None;
        let mut admitted_receipt_id = None;
        let mut mirrored_receipts = 0usize;

        let stop_reason = loop {
            if let Some(reason) = tracker.pre_round_stop() {
                break reason;
            }
            let round = recovered_rounds
                .saturating_add(tracker.rounds_used)
                .saturating_add(1);
            let ctx = RoundContext {
                round,
                remaining_tokens: tracker.remaining_tokens(),
                remaining_wall_ms: tracker.remaining_wall_ms(),
                remaining_oracle_probes: tracker.remaining_oracle_probes(),
                consecutive_stalls: tracker.consecutive_stalls,
                best_score_milli: tracker.best_score_milli,
                last_disposition,
                last_verdict,
            };

            let Some(proposal) = self.proposer.propose(&ctx)? else {
                break StopReason::ProposerExhausted;
            };

            if let Err(_leak) = sanitize_proposal_for_admission(&proposal) {
                break StopReason::SecretLeakBlocked;
            }

            if let Some(reason) =
                tracker.charge_proposal(proposal.tokens_consumed, proposal.wall_ms)
            {
                break reason;
            }

            let reports = self.verifier.verify(&proposal)?;
            let disposition = compute_disposition(&reports);
            let all_det_custody_ok = reports
                .iter()
                .filter(|r| r.envelope.bucket == Bucket::Deterministic)
                .all(|r| {
                    r.envelope.read_only_verified
                        && r.envelope.pre_tree_sha384 == proposal.tree_sha384
                        && r.envelope.post_tree_sha384 == proposal.tree_sha384
                });
            let has_det_pass = all_det_custody_ok
                && reports.iter().any(|r| {
                    r.envelope.bucket == Bucket::Deterministic
                        && r.envelope.is_pass()
                        && r.envelope.read_only_verified
                        && r.envelope.pre_tree_sha384 == proposal.tree_sha384
                        && r.envelope.post_tree_sha384 == proposal.tree_sha384
                });
            last_disposition = Some(disposition);

            if disposition != Disposition::Ship || !has_det_pass {
                let stop_opt = tracker.record_score(proposal.score_milli);
                let rec = DreamJournalRecord {
                    round,
                    candidate_id: proposal.candidate_id,
                    tree_sha384: proposal.tree_sha384,
                    prompt_sha256: proposal.prompt_sha256,
                    disposition,
                    oracle_receipt_id: None,
                    oracle_verdict: None,
                    stop_reason: stop_opt,
                    eval_utc: config.eval_utc.0.clone(),
                };
                if let Some(ledger) = &self.ledger {
                    ledger.append(&rec)?;
                }
                history.push(rec);
                if let Some(reason) = stop_opt {
                    break reason;
                }
                continue;
            }

            if let Some(reason) = tracker.reserve_oracle_probe() {
                break reason;
            }

            let author_view = AuthorView {
                run_id: config.run_id,
                task_id: config.task_id.clone(),
                candidate_bundle_sha256: Sha256Digest(proposal.prompt_sha256.0),
                candidate_tree_sha384: proposal.tree_sha384,
                eval_utc: config.eval_utc.clone(),
                requested_suite_id: config.suite_id.clone(),
            };

            let auditor_view = match self.oracle.evaluate(author_view) {
                Ok(view) => view,
                Err(OracleError::DetectorInert { .. }) => break StopReason::DetectorInert,
                Err(OracleError::ReadOnlyViolation) => break StopReason::ReadOnlyViolation,
                Err(OracleError::ProbeBudgetExhausted { .. }) => {
                    break StopReason::OracleBudgetExhausted;
                }
                Err(err) => return Err(DreamError::Oracle(err)),
            };

            last_verdict = Some(auditor_view.envelope.verdict);
            let ro_ok = auditor_view.read_only_verified && auditor_view.envelope.read_only_verified;
            let admitted = auditor_view.receipt_id != [0u8; 16]
                && auditor_view.envelope.envelope_id != [0u8; 16]
                && auditor_view.envelope.evidence_digest.0 != [0u8; 32]
                && auditor_view.bucket == Bucket::Deterministic
                && auditor_view.envelope.bucket == Bucket::Deterministic
                && ro_ok
                && auditor_view.run_id == config.run_id
                && auditor_view.suite_id == config.suite_id
                && auditor_view.envelope.eval_utc == config.eval_utc.0
                && auditor_view.pre_tree_sha384 == proposal.tree_sha384
                && auditor_view.post_tree_sha384 == proposal.tree_sha384
                && auditor_view.envelope.pre_tree_sha384 == proposal.tree_sha384
                && auditor_view.envelope.post_tree_sha384 == proposal.tree_sha384
                && auditor_view.envelope.verdict == Verdict::Pass
                && auditor_view.envelope.is_pass();

            let non_admitted_stop = if !admitted && ro_ok {
                tracker.record_score(proposal.score_milli)
            } else {
                None
            };
            let current_stop_reason = if admitted {
                Some(StopReason::Admitted)
            } else if !ro_ok {
                Some(StopReason::ReadOnlyViolation)
            } else {
                non_admitted_stop
            };

            // Mirror pending oracle receipts into the durable ledger before acking.
            let pending = self.oracle.pending_receipts(32)?;
            let mut to_ack = Vec::new();
            for receipt in pending {
                if receipt.receipt_id == [0u8; 16] {
                    return Err(DreamError::InvalidBudget(
                        "oracle returned all-zero pending receipt_id".to_owned(),
                    ));
                }
                if !mirrored_ids.contains(&receipt.receipt_id) {
                    if let Some(ledger) = &self.ledger {
                        let mirror_rec = if receipt.receipt_id == auditor_view.receipt_id {
                            DreamJournalRecord {
                                round,
                                candidate_id: proposal.candidate_id.clone(),
                                tree_sha384: receipt.post_tree_sha384,
                                prompt_sha256: proposal.prompt_sha256,
                                disposition,
                                oracle_receipt_id: Some(receipt.receipt_id),
                                oracle_verdict: Some(receipt.envelope.verdict),
                                stop_reason: current_stop_reason,
                                eval_utc: receipt.eval_utc.0,
                            }
                        } else {
                            let safe_suite: String = receipt
                                .suite_id
                                .chars()
                                .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
                                .take(64)
                                .collect();
                            DreamJournalRecord {
                                round,
                                candidate_id: format!("recovered-pending-{safe_suite}"),
                                tree_sha384: receipt.post_tree_sha384,
                                prompt_sha256: Sha256Digest([0u8; 32]),
                                disposition: if receipt.envelope.is_pass() {
                                    Disposition::Hold
                                } else {
                                    Disposition::Block
                                },
                                oracle_receipt_id: Some(receipt.receipt_id),
                                oracle_verdict: Some(receipt.envelope.verdict),
                                stop_reason: None,
                                eval_utc: receipt.eval_utc.0,
                            }
                        };
                        ledger.append(&mirror_rec)?;
                        mirrored_receipts += 1;
                    }
                    mirrored_ids.insert(receipt.receipt_id);
                }
                to_ack.push(receipt.receipt_id);
            }
            if !to_ack.is_empty() {
                self.oracle.ack_receipts(&to_ack)?;
            }

            if admitted {
                let rec = DreamJournalRecord {
                    round,
                    candidate_id: proposal.candidate_id.clone(),
                    tree_sha384: proposal.tree_sha384,
                    prompt_sha256: proposal.prompt_sha256,
                    disposition,
                    oracle_receipt_id: Some(auditor_view.receipt_id),
                    oracle_verdict: Some(auditor_view.envelope.verdict),
                    stop_reason: Some(StopReason::Admitted),
                    eval_utc: config.eval_utc.0.clone(),
                };
                if let Some(ledger) = &self.ledger
                    && !mirrored_ids.contains(&auditor_view.receipt_id)
                {
                    ledger.append(&rec)?;
                }
                history.push(rec);
                admitted_candidate_id = Some(proposal.candidate_id);
                admitted_receipt_id = Some(auditor_view.receipt_id);
                break StopReason::Admitted;
            }

            if !ro_ok {
                let rec = DreamJournalRecord {
                    round,
                    candidate_id: proposal.candidate_id,
                    tree_sha384: proposal.tree_sha384,
                    prompt_sha256: proposal.prompt_sha256,
                    disposition,
                    oracle_receipt_id: Some(auditor_view.receipt_id),
                    oracle_verdict: Some(auditor_view.envelope.verdict),
                    stop_reason: Some(StopReason::ReadOnlyViolation),
                    eval_utc: config.eval_utc.0.clone(),
                };
                if let Some(ledger) = &self.ledger
                    && !mirrored_ids.contains(&auditor_view.receipt_id)
                {
                    ledger.append(&rec)?;
                }
                history.push(rec);
                break StopReason::ReadOnlyViolation;
            }

            let rec = DreamJournalRecord {
                round,
                candidate_id: proposal.candidate_id,
                tree_sha384: proposal.tree_sha384,
                prompt_sha256: proposal.prompt_sha256,
                disposition,
                oracle_receipt_id: Some(auditor_view.receipt_id),
                oracle_verdict: Some(auditor_view.envelope.verdict),
                stop_reason: non_admitted_stop,
                eval_utc: config.eval_utc.0.clone(),
            };
            if let Some(ledger) = &self.ledger
                && !mirrored_ids.contains(&auditor_view.receipt_id)
            {
                ledger.append(&rec)?;
            }
            history.push(rec);
            if let Some(reason) = non_admitted_stop {
                break reason;
            }
        };

        Ok(DreamRunSummary {
            stop_reason,
            admitted_candidate_id,
            admitted_receipt_id,
            rounds_executed: tracker.rounds_used,
            tokens_used: tracker.tokens_used,
            wall_ms_used: tracker.wall_ms_used,
            oracle_probes_used: tracker.oracle_probes_used,
            consecutive_stalls: tracker.consecutive_stalls,
            recovered_rounds,
            mirrored_receipts,
            history,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_utc_restricts_leap_second_to_23_59() {
        assert!(is_valid_rfc3339_utc("2026-12-31T23:59:60Z"));
        assert!(!is_valid_rfc3339_utc("2026-12-31T12:30:60Z"));
        assert!(!is_valid_rfc3339_utc("2026-12-31T23:58:60Z"));
    }

    #[test]
    fn validate_config_field_rejects_untrimmed_values() {
        let matcher = LinearSecretMatcher::new();
        assert!(validate_config_field(&matcher, "task_id", "task-1", 128).is_ok());
        assert!(validate_config_field(&matcher, "task_id", " task-1", 128).is_err());
        assert!(validate_config_field(&matcher, "task_id", "task-1 ", 128).is_err());
    }
}
