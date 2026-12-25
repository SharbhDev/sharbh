#![forbid(unsafe_code)]

//! Phase 1.5 distributed speculative decoding gate and stateless token-frontier failover
//! (`ADR-0022`, Leviathan et al. `2211.17192v2`).
//!
//! Pure integer basis-point arithmetic with zero `iroh` or `candle` dependencies so both
//! default `srx-llm` and `--features local-infer` share identical admission and replay rules.

use srx_proto::{EgressTier, HoldReason, TokenFrontierSnapshot};

/// Basis-point denominator representing `1.0` (`100.00%`).
pub const BPS_ONE: u32 = 10_000;

/// Fixed byte length of the `sharbh/mesh/1` (`SRXM`) binary frame header.
pub const SRXM_HEADER_LEN: usize = 12;

/// `SRXM` `SpecDraftVerify` flag requesting stochastic Leviathan bps rejection sampling.
pub const SPEC_FLAG_VERIFY_BATCH: u16 = 0;

/// `SRXM` `SpecDraftVerify` reply flag indicating success.
pub const SPEC_FLAG_OK: u16 = 1;

/// `SRXM` `SpecDraftVerify` flag carrying a [`TokenFrontierSnapshot`] init or failover replay.
pub const SPEC_FLAG_FRONTIER_SYNC: u16 = 2;

/// `SRXM` `SpecDraftVerify` flag requesting greedy exact-match speculative verification.
pub const SPEC_FLAG_VERIFY_GREEDY: u16 = 3;

const SPEC_READ_CHUNK_BYTES: usize = 16 * 1024;

/// Framed `SRXM` `SpecDraftVerify` (`0x07`) message used on local UDS worker sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrxmSpecFrame {
    pub flags: u16,
    pub payload: Vec<u8>,
}

/// Writes one `SRXM` `SpecDraftVerify` (`0x07`) frame to `writer`, enforcing the `64 KiB` cap.
pub fn write_spec_srxm_frame<W: std::io::Write>(
    writer: &mut W,
    frame: &SrxmSpecFrame,
) -> Result<(), String> {
    if frame.payload.len() > srx_proto::MAX_SPEC_DRAFT_FRAME_BYTES {
        return Err(format!(
            "spec frame payload {} exceeds cap {}",
            frame.payload.len(),
            srx_proto::MAX_SPEC_DRAFT_FRAME_BYTES
        ));
    }
    let len_u32 =
        u32::try_from(frame.payload.len()).map_err(|_| "spec frame length overflow".to_owned())?;
    let mut header = [0u8; SRXM_HEADER_LEN];
    header[0..4].copy_from_slice(&srx_proto::MESH_FRAME_MAGIC);
    header[4] = srx_proto::MESH_FRAME_VERSION;
    header[5] = srx_proto::MeshFrameKind::SpecDraftVerify as u8;
    header[6..8].copy_from_slice(&frame.flags.to_be_bytes());
    header[8..12].copy_from_slice(&len_u32.to_be_bytes());
    writer
        .write_all(&header)
        .map_err(|e| format!("write spec frame header: {e}"))?;
    if !frame.payload.is_empty() {
        writer
            .write_all(&frame.payload)
            .map_err(|e| format!("write spec frame payload: {e}"))?;
    }
    writer.flush().map_err(|e| format!("flush spec frame: {e}"))
}

/// Reads one `SRXM` `SpecDraftVerify` (`0x07`) frame from `reader` with bounded chunked reads.
pub fn read_spec_srxm_frame<R: std::io::Read>(reader: &mut R) -> Result<SrxmSpecFrame, String> {
    let mut header = [0u8; SRXM_HEADER_LEN];
    reader
        .read_exact(&mut header)
        .map_err(|e| format!("read spec frame header: {e}"))?;
    if header[0..4] != srx_proto::MESH_FRAME_MAGIC {
        return Err("invalid spec frame magic".to_owned());
    }
    if header[4] != srx_proto::MESH_FRAME_VERSION {
        return Err(format!("unsupported spec frame version {}", header[4]));
    }
    if header[5] != srx_proto::MeshFrameKind::SpecDraftVerify as u8 {
        return Err(format!(
            "unexpected spec frame kind {:#04x}: expected SpecDraftVerify",
            header[5]
        ));
    }
    let flags = u16::from_be_bytes([header[6], header[7]]);
    let payload_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    if payload_len > srx_proto::MAX_SPEC_DRAFT_FRAME_BYTES {
        return Err(format!(
            "spec frame payload {payload_len} exceeds cap {}",
            srx_proto::MAX_SPEC_DRAFT_FRAME_BYTES
        ));
    }
    let mut payload = Vec::with_capacity(payload_len.min(SPEC_READ_CHUNK_BYTES));
    let mut remaining = payload_len;
    let mut chunk = [0u8; SPEC_READ_CHUNK_BYTES];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        reader
            .read_exact(&mut chunk[..want])
            .map_err(|e| format!("read spec frame payload: {e}"))?;
        payload.extend_from_slice(&chunk[..want]);
        remaining -= want;
    }
    Ok(SrxmSpecFrame { flags, payload })
}

/// Generates deterministic SplitMix64 uniform draws in `1..=10_000` bps for one draft round.
///
/// Using `1..=10_000` avoids falsely accepting a zero-probability draft token (`p == 0 && q > 0`).
pub fn deterministic_spec_draws_bps(
    session_id: &[u8; 16],
    round_seq: u32,
    count: usize,
) -> Vec<u16> {
    let mut lo_bytes = [0u8; 8];
    let mut hi_bytes = [0u8; 8];
    lo_bytes.copy_from_slice(&session_id[..8]);
    hi_bytes.copy_from_slice(&session_id[8..]);
    let mut state = u64::from_le_bytes(lo_bytes)
        ^ u64::from_le_bytes(hi_bytes).rotate_left(17)
        ^ u64::from(round_seq).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ 0xD1B5_4A32_D192_ED03;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bps = (1 + (z % u64::from(BPS_ONE))) as u16;
        out.push(bps);
    }
    out
}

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
