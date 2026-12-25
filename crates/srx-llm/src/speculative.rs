#![forbid(unsafe_code)]

//! Phase 1.5 distributed speculative decoding gate and stateless token-frontier failover
//! (`ADR-0022`, Leviathan et al. `2211.17192v2`).
//!
//! Pure integer basis-point arithmetic with zero `iroh` or `candle` dependencies so both
//! default `srx-llm` and `--features local-infer` share identical admission and replay rules.

use srx_proto::{EgressTier, HoldReason, TokenFrontierSnapshot};

/// Basis-point denominator representing `1.0` (`100.00%`).
pub const BPS_ONE: u32 = 10_000;

/// Configuration governing Phase 1.5 speculative decoding admission and break-even checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpeculativeGateConfig {
    pub draft_tok_per_s: u32,
    pub target_local_tok_per_s: u32,
    pub verifier_batch_ms: u32,
    pub max_draft_len: u16,
    pub expected_acceptance_bps: u16,
    pub max_rtt_ms: u32,
}

impl Default for SpeculativeGateConfig {
    fn default() -> Self {
        Self {
            draft_tok_per_s: 80,
            target_local_tok_per_s: 12,
            verifier_batch_ms: 25,
            max_draft_len: 8,
            expected_acceptance_bps: 7_000,
            max_rtt_ms: 150,
        }
    }
}

/// Fail-closed reason speculative offloading is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeculativeRejectReason {
    AirgapForbidden,
    TokenizerMismatch,
    RttExceedsBreakEven,
    InvalidConfig,
}

/// Outcome of the Phase 1.5 speculative decoding admission gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeculativeAdmission {
    Admit {
        expected_speedup_bps: u32,
        draft_len: u16,
    },
    Reject {
        reason: SpeculativeRejectReason,
    },
}

/// Evaluates whether speculative draft-verify offload beats local target decoding.
pub fn check_speculative_admission(
    egress: EgressTier,
    local_tokenizer_sha256: &[u8; 32],
    remote_tokenizer_sha256: &[u8; 32],
    rtt_ms: u32,
    cfg: &SpeculativeGateConfig,
) -> SpeculativeAdmission {
    if egress == EgressTier::AirgapLocal {
        return SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::AirgapForbidden,
        };
    }
    if local_tokenizer_sha256 == &[0u8; 32]
        || remote_tokenizer_sha256 == &[0u8; 32]
        || local_tokenizer_sha256 != remote_tokenizer_sha256
    {
        return SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::TokenizerMismatch,
        };
    }
    if cfg.draft_tok_per_s == 0
        || cfg.target_local_tok_per_s == 0
        || cfg.max_draft_len == 0
        || u32::from(cfg.expected_acceptance_bps) > BPS_ONE
    {
        return SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::InvalidConfig,
        };
    }
    if rtt_ms > cfg.max_rtt_ms {
        return SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::RttExceedsBreakEven,
        };
    }

    // Expected accepted tokens per round in bps: draft_len * acceptance_bps + 1 bonus token.
    let expected_accepted_bps = u32::from(cfg.max_draft_len)
        .saturating_mul(u32::from(cfg.expected_acceptance_bps))
        .saturating_add(BPS_ONE);
    let draft_ms = u32::from(cfg.max_draft_len)
        .saturating_mul(1_000)
        .checked_div(cfg.draft_tok_per_s)
        .unwrap_or(1)
        .max(1);
    let round_ms = draft_ms
        .saturating_add(rtt_ms)
        .saturating_add(cfg.verifier_batch_ms)
        .max(1);

    // Compare expected remote speculative rate against local baseline in basis points.
    let denom = u64::from(round_ms).saturating_mul(u64::from(cfg.target_local_tok_per_s));
    let numer = u64::from(expected_accepted_bps).saturating_mul(1_000);
    let expected_speedup_bps = u32::try_from(numer / denom).unwrap_or(u32::MAX);

    if expected_speedup_bps > BPS_ONE {
        SpeculativeAdmission::Admit {
            expected_speedup_bps,
            draft_len: cfg.max_draft_len,
        }
    } else {
        SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::RttExceedsBreakEven,
        }
    }
}

/// Applies exact Leviathan et al. (`2211.17192v2`) rejection sampling in integer basis points.
///
/// Returns `(accepted_draft_count, bonus_token)` stopping at the first rejected draft token.
pub fn verify_draft_tokens_bps(
    draft_tokens: &[u32],
    draft_probs_bps: &[u16],
    target_probs_bps: &[u16],
    bonus_token: Option<u32>,
    uniform_draws_bps: &[u16],
) -> Result<(u16, Option<u32>), String> {
    let n = draft_tokens.len();
    if n > usize::from(u16::MAX) {
        return Err("draft_tokens length exceeds u16::MAX".to_owned());
    }
    if draft_probs_bps.len() != n || target_probs_bps.len() != n || uniform_draws_bps.len() != n {
        return Err("speculative verifier slice lengths must match draft_tokens".to_owned());
    }
    let mut accepted: u16 = 0;
    for i in 0..n {
        let q = u32::from(draft_probs_bps[i]);
        let p = u32::from(target_probs_bps[i]);
        let u = u32::from(uniform_draws_bps[i]);
        if q > BPS_ONE || p > BPS_ONE || u > BPS_ONE {
            return Err("probability and uniform draw basis points must be <= 10000".to_owned());
        }
        // A token with zero target probability must never be accepted, even if q == 0 or u == 0.
        let accept = if p == 0 {
            false
        } else if p >= q {
            true
        } else {
            u.saturating_mul(q) <= p.saturating_mul(BPS_ONE)
        };
        if accept {
            accepted = accepted.saturating_add(1);
        } else {
            return Ok((accepted, bonus_token));
        }
    }
    Ok((accepted, bonus_token))
}

/// Builds a contiguous `[prompt || emitted[0..t]]` replay vector for stateless peer failover.
pub fn build_frontier_replay(
    snapshot: &TokenFrontierSnapshot,
    replacement_tokenizer_sha256: &[u8; 32],
    max_context_tokens: usize,
) -> Result<Vec<u32>, HoldReason> {
    if snapshot.session_id == [0u8; 16]
        || snapshot.tokenizer_sha256 == [0u8; 32]
        || replacement_tokenizer_sha256 == &[0u8; 32]
        || &snapshot.tokenizer_sha256 != replacement_tokenizer_sha256
    {
        return Err(HoldReason::PolicyDenied);
    }
    let total = snapshot
        .prompt_tokens
        .len()
        .checked_add(snapshot.emitted_tokens.len())
        .ok_or(HoldReason::TransferCapExceeded)?;
    if total > max_context_tokens {
        return Err(HoldReason::TransferCapExceeded);
    }
    let mut replay = Vec::with_capacity(total);
    replay.extend_from_slice(&snapshot.prompt_tokens);
    replay.extend_from_slice(&snapshot.emitted_tokens);
    Ok(replay)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_target_prob_tokens_and_zero_digests() -> Result<(), String> {
        // Zero target probability must never be accepted, even when q == 0 or u == 0.
        let (acc_zero_q, _) = verify_draft_tokens_bps(&[1], &[0], &[0], Some(9), &[0])?;
        assert_eq!(acc_zero_q, 0);

        let (acc_zero_u, _) = verify_draft_tokens_bps(&[1], &[5_000], &[0], Some(9), &[0])?;
        assert_eq!(acc_zero_u, 0);

        let zero = [0u8; 32];
        assert_eq!(
            check_speculative_admission(
                EgressTier::LanVpnMesh,
                &zero,
                &zero,
                2,
                &SpeculativeGateConfig::default(),
            ),
            SpeculativeAdmission::Reject {
                reason: SpeculativeRejectReason::TokenizerMismatch,
            }
        );

        let zero_tok_snap = TokenFrontierSnapshot {
            session_id: [1u8; 16],
            tokenizer_sha256: zero,
            prompt_tokens: vec![1],
            emitted_tokens: vec![2],
        };
        assert_eq!(
            build_frontier_replay(&zero_tok_snap, &zero, 16),
            Err(HoldReason::PolicyDenied)
        );

        let zero_sess_snap = TokenFrontierSnapshot {
            session_id: [0u8; 16],
            tokenizer_sha256: [0xAB; 32],
            prompt_tokens: vec![1],
            emitted_tokens: vec![2],
        };
        assert_eq!(
            build_frontier_replay(&zero_sess_snap, &[0xAB; 32], 16),
            Err(HoldReason::PolicyDenied)
        );
        Ok(())
    }
}
