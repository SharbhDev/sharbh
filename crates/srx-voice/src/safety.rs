//! `P-03` voice safety gate and Cedar Invariant 4 `ActionRisk` barrier.
//!
//! Voice transcripts never set `human_approved = true`. Speaker-ID and voiceprint
//! authentication are permanently banned. Actions with `ActionRisk >= ExternalMutation`
//! require an explicit, unexpired, digest-bound [`ApprovalReceipt`].

use crate::{MAX_TRANSCRIPT_BYTES, VoiceError};
use srx_proto::{
    ActionRisk, ApprovalDecision, ApprovalReceipt, ContentDigest, HardwareSig, XrError,
    XrIntentProposalV1,
};

const MAX_GRANT_SCOPE_BYTES: usize = 128;
const MAX_SESSION_GRANT_TTL_S: u32 = 86_400;

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

fn parse_der_positive_int(slice: &[u8]) -> Option<&[u8]> {
    if slice.len() < 3 || slice[0] != 0x02 {
        return None;
    }
    let len = usize::from(slice[1]);
    if len == 0 || len > 33 || slice.len() < 2 + len {
        return None;
    }
    let body = &slice[2..2 + len];
    if (body[0] & 0x80) != 0 {
        return None;
    }
    if len > 1 && body[0] == 0x00 && (body[1] & 0x80) == 0 {
        return None;
    }
    if !body.iter().any(|&b| b != 0) {
        return None;
    }
    Some(&slice[2 + len..])
}

fn is_valid_hardware_sig(sig: &HardwareSig) -> bool {
    match sig {
        HardwareSig::Ed25519(bytes) => {
            let mut acc = 0u8;
            for &b in bytes {
                acc |= b;
            }
            core::hint::black_box(acc) != 0
        }
        HardwareSig::EcdsaP256Der(der) => {
            if !(8..=72).contains(&der.len())
                || der[0] != 0x30
                || usize::from(der[1]) + 2 != der.len()
            {
                return false;
            }
            let Some(after_r) = parse_der_positive_int(&der[2..]) else {
                return false;
            };
            let Some(after_s) = parse_der_positive_int(after_r) else {
                return false;
            };
            after_s.is_empty()
        }
    }
}

/// Unconfirmed transcript draft produced by offline speech recognition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceTranscriptDraft {
    pub text: String,
    pub confidence_bps: u16,
    pub model_id: &'static str,
    pub human_approved: bool,
}

impl VoiceTranscriptDraft {
    /// Creates an unconfirmed draft (`human_approved = false` unconditionally).
    pub fn from_transcript(text: String, confidence_bps: u16, model_id: &'static str) -> Self {
        Self {
            text,
            confidence_bps: confidence_bps.min(10_000),
            model_id,
            human_approved: false,
        }
    }
}

/// Decision returned by [`evaluate_voice_action_barrier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceActionVerdict {
    /// Safe for preview staging only; never auto-confirms execution.
    StageDraftOnly,
    /// Authorized by an explicit human hardware/UI [`ApprovalReceipt`].
    ApprovedWithReceipt { receipt_id: [u8; 16] },
}

/// Enforces `P-03` voice authority limits and `Cedar` Invariant 4.
pub fn evaluate_voice_action_barrier(
    draft: &VoiceTranscriptDraft,
    risk: ActionRisk,
    approval: Option<&ApprovalReceipt>,
    expected_action_digest: ContentDigest,
    now_ns: i64,
    speaker_id_requested: bool,
) -> Result<VoiceActionVerdict, VoiceError> {
    if speaker_id_requested {
        return Err(VoiceError::SpeakerIdBanned);
    }
    if draft.human_approved {
        return Err(VoiceError::ApprovalReceiptRequired);
    }
    if draft.text.len() > MAX_TRANSCRIPT_BYTES {
        return Err(VoiceError::InvalidInput {
            detail: format!(
                "voice transcript byte length {} exceeds {MAX_TRANSCRIPT_BYTES}",
                draft.text.len()
            ),
        });
    }
    if draft
        .text
        .chars()
        .any(|c| (c.is_control() && c != '\n' && c != '\t') || crate::is_invisible_format(c))
    {
        return Err(VoiceError::InvalidInput {
            detail: "voice transcript contains disallowed control characters".to_owned(),
        });
    }
    if expected_action_digest.0 == [0u8; 32] {
        return Err(VoiceError::ApprovalReceiptInvalid);
    }
    if risk < ActionRisk::ExternalMutation {
        return Ok(VoiceActionVerdict::StageDraftOnly);
    }
    let Some(receipt) = approval else {
        return Err(VoiceError::ApprovalReceiptRequired);
    };
    if receipt.receipt_id == [0u8; 16]
        || receipt.device_id == [0u8; 16]
        || receipt.session_id.0 == [0u8; 16]
        || receipt.request_id == [0u8; 16]
        || receipt.challenge_nonce == [0u8; 32]
        || receipt.card_display_digest.0 == [0u8; 32]
        || now_ns <= 0
        || receipt.expires_ns <= now_ns
        || !ct_eq_32(&receipt.action_digest.0, &expected_action_digest.0)
        || !is_valid_hardware_sig(&receipt.signature)
    {
        return Err(VoiceError::ApprovalReceiptInvalid);
    }
    match &receipt.decision {
        ApprovalDecision::ApproveOnce => Ok(VoiceActionVerdict::ApprovedWithReceipt {
            receipt_id: receipt.receipt_id,
        }),
        ApprovalDecision::AllowForSession { grant_scope, ttl_s }
            if !grant_scope.trim().is_empty()
                && grant_scope.trim().len() == grant_scope.len()
                && grant_scope.len() <= MAX_GRANT_SCOPE_BYTES
                && !grant_scope
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c))
                && *ttl_s > 0
                && *ttl_s <= MAX_SESSION_GRANT_TTL_S =>
        {
            Ok(VoiceActionVerdict::ApprovedWithReceipt {
                receipt_id: receipt.receipt_id,
            })
        }
        _ => Err(VoiceError::ApprovalReceiptInvalid),
    }
}

/// Decodes an untrusted `xr_peer_v1` `PNXR` frame and enforces `P-03`,
/// `inv-4-voice-only-mutation` (`Stage` only), and `inv-8-peer-biometric-required`.
pub fn evaluate_xr_intent_proposal(
    frame: &[u8],
    risk: ActionRisk,
    approval: Option<&ApprovalReceipt>,
    expected_action_digest: ContentDigest,
    now_ns: i64,
) -> Result<(XrIntentProposalV1, VoiceActionVerdict), VoiceError> {
    let proposal = XrIntentProposalV1::decode(frame).map_err(|err| match err {
        XrError::VoiceMutationForbidden | XrError::BiometricStepUpRequired => {
            VoiceError::ApprovalReceiptRequired
        }
        other => VoiceError::InvalidInput {
            detail: format!("xr_peer_v1 frame rejected: {other}"),
        },
    })?;
    let draft =
        VoiceTranscriptDraft::from_transcript(proposal.prompt.clone(), 10_000, "xr_peer_v1");
    let verdict = evaluate_voice_action_barrier(
        &draft,
        risk,
        approval,
        expected_action_digest,
        now_ns,
        false,
    )?;
    Ok((proposal, verdict))
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_proto::{SessionId, Sha256Digest};

    fn sample_receipt(digest: ContentDigest, sig: HardwareSig) -> ApprovalReceipt {
        ApprovalReceipt {
            receipt_id: [1u8; 16],
            host_node_id: [0u8; 32],
            device_id: [2u8; 16],
            session_id: SessionId([3u8; 16]),
            request_id: [4u8; 16],
            challenge_nonce: [5u8; 32],
            card_display_digest: Sha256Digest([6u8; 32]),
            action_digest: digest,
            decision: ApprovalDecision::ApproveOnce,
            expires_ns: 100,
            signature: sig,
        }
    }

    #[test]
    fn rejects_non_positive_clock_and_malformed_der_ecdsa_signatures() {
        let draft = VoiceTranscriptDraft::from_transcript("deploy".to_owned(), 9_000, "parakeet");
        let digest = ContentDigest([9u8; 32]);
        let valid_der =
            HardwareSig::EcdsaP256Der(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        let receipt = sample_receipt(digest, valid_der);

        assert_eq!(
            evaluate_voice_action_barrier(
                &draft,
                ActionRisk::ExternalMutation,
                Some(&receipt),
                digest,
                0,
                false,
            ),
            Err(VoiceError::ApprovalReceiptInvalid)
        );
        assert_eq!(
            evaluate_voice_action_barrier(
                &draft,
                ActionRisk::ExternalMutation,
                Some(&receipt),
                digest,
                -5,
                false,
            ),
            Err(VoiceError::ApprovalReceiptInvalid)
        );

        for bad_der in [
            vec![0x30, 0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01],
            vec![0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01],
            vec![0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01],
        ] {
            let bad = sample_receipt(digest, HardwareSig::EcdsaP256Der(bad_der));
            assert_eq!(
                evaluate_voice_action_barrier(
                    &draft,
                    ActionRisk::ExternalMutation,
                    Some(&bad),
                    digest,
                    10,
                    false,
                ),
                Err(VoiceError::ApprovalReceiptInvalid)
            );
        }
    }

    #[test]
    fn xr_intent_proposal_enforces_inv4_inv8_and_scrubs_prompt()
    -> Result<(), Box<dyn std::error::Error>> {
        use srx_proto::{XR_FRAME_HEADER_BYTES, XrProposalMode};

        let digest = ContentDigest([9u8; 32]);
        let valid_der =
            HardwareSig::EcdsaP256Der(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        let receipt = sample_receipt(digest, valid_der);

        let frame = XrIntentProposalV1 {
            proposal_id: 11,
            target_node_id: 3,
            mode: XrProposalMode::Stage,
            biometric_step_up_required: true,
            prompt: "\x1B[31mscale 10x\x1B[0m\u{202E}".to_owned(),
        }
        .sanitize_and_encode()?;

        let (proposal, read_verdict) =
            evaluate_xr_intent_proposal(&frame, ActionRisk::ReadOnly, None, digest, 10)?;
        assert_eq!(proposal.prompt, "scale 10x");
        assert_eq!(read_verdict, VoiceActionVerdict::StageDraftOnly);

        let (_, local_verdict) =
            evaluate_xr_intent_proposal(&frame, ActionRisk::LocalStateWrite, None, digest, 10)?;
        assert_eq!(local_verdict, VoiceActionVerdict::StageDraftOnly);

        for high_risk in [
            ActionRisk::ExternalMutation,
            ActionRisk::DestructiveOrPrivilege,
        ] {
            assert_eq!(
                evaluate_xr_intent_proposal(&frame, high_risk, None, digest, 10),
                Err(VoiceError::ApprovalReceiptRequired)
            );
            let (_, approved) =
                evaluate_xr_intent_proposal(&frame, high_risk, Some(&receipt), digest, 10)?;
            assert_eq!(
                approved,
                VoiceActionVerdict::ApprovedWithReceipt {
                    receipt_id: receipt.receipt_id
                }
            );
        }

        let mode_offset = XR_FRAME_HEADER_BYTES + 8 + 4;
        for raw_mode in [1u8, 2u8] {
            let mut tampered = frame.clone();
            tampered[mode_offset] = raw_mode;
            assert_eq!(
                evaluate_xr_intent_proposal(
                    &tampered,
                    ActionRisk::ExternalMutation,
                    Some(&receipt),
                    digest,
                    10,
                ),
                Err(VoiceError::ApprovalReceiptRequired)
            );
        }

        let mut no_bio = frame;
        no_bio[mode_offset + 1] = 0;
        assert_eq!(
            evaluate_xr_intent_proposal(
                &no_bio,
                ActionRisk::ExternalMutation,
                Some(&receipt),
                digest,
                10,
            ),
            Err(VoiceError::ApprovalReceiptRequired)
        );

        assert!(matches!(
            evaluate_xr_intent_proposal(b"BAD!", ActionRisk::ReadOnly, None, digest, 10),
            Err(VoiceError::InvalidInput { .. })
        ));
        Ok(())
    }
}
