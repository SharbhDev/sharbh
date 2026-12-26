//! Pairing ticket validation, device revocation, and P-256/Ed25519 biometric verification.

use crate::{
    ApprovalDecision, ApprovalReceipt, BiometricAssertion, HardwareSig, MobileApprovalCard,
    MobileError, PairingTicket, PeerRole, PluginApproveReq, PluginPushApprovalCard, ProtoVersion,
    SurfaceKind,
};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{ContentDigest, SessionId, Sha256Digest};
use std::collections::{BTreeMap, BTreeSet};

pub use srx_proto::{
    EXT_TLV_MUST_UNDERSTAND, ExtTlvEntry, MAX_APPROVAL_TTL_NS, MAX_EXT_TLV_ENTRIES,
    MAX_PAIRING_TTL_NS, decode_ext_tlv, encode_ext_tlv, pairing_ticket_signing_bytes,
};

/// Maximum single-use pairing nonces and receipts stored in [`PairingGuard`].
pub const MAX_TRACKED_NONCES: usize = 8_192;
/// Maximum session grant lifetime for `ApprovalDecision::AllowForSession` (`24 h`).
pub const MAX_SESSION_GRANT_TTL_SECS: u32 = 86_400;
const MAX_CARD_SCOPE_BYTES: usize = 4_096;
const MAX_CARD_PROMPT_OPTIONS: usize = 16;
const MAX_CARD_OPTION_BYTES: usize = 256;
const MAX_CARD_RISK_BADGE_BYTES: usize = 64;
const MAX_PAIRING_HINT_BYTES: usize = 512;

pub(crate) fn is_bidi_or_invisible_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn hash_len_prefixed(hasher: &mut Sha256, value: &str) {
    let bytes = value.as_bytes();
    hasher.update((bytes.len() as u32).to_le_bytes());
    hasher.update(bytes);
}

fn hash_decision(hasher: &mut Sha256, decision: &ApprovalDecision) {
    match decision {
        ApprovalDecision::ApproveOnce => hasher.update([0u8]),
        ApprovalDecision::AllowForSession { grant_scope, ttl_s } => {
            hasher.update([1u8]);
            hash_len_prefixed(hasher, grant_scope);
            hasher.update(ttl_s.to_le_bytes());
        }
        ApprovalDecision::Deny => hasher.update([2u8]),
        ApprovalDecision::DenyWithSteer { note } => {
            hasher.update([3u8]);
            hash_len_prefixed(hasher, note);
        }
        ApprovalDecision::DeferToDesktop => hasher.update([4u8]),
        ApprovalDecision::SelectOption { option_idx } => {
            hasher.update([5u8, *option_idx]);
        }
        ApprovalDecision::WaiveAvailabilityHold { reason } => {
            hasher.update([6u8]);
            hash_len_prefixed(hasher, reason);
        }
    }
}

/// Computes the canonical digest that `ApprovalReceipt` signs (`SHA-256("srx.bio.v1" || fields || decision)`).
pub fn approval_receipt_digest(receipt: &ApprovalReceipt) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.bio.v1");
    hasher.update(receipt.receipt_id);
    hasher.update(receipt.host_node_id);
    hasher.update(receipt.device_id);
    hasher.update(receipt.session_id.0);
    hasher.update(receipt.request_id);
    hasher.update(receipt.challenge_nonce);
    hasher.update(receipt.card_display_digest.0);
    hasher.update(receipt.action_digest.0);
    hash_decision(&mut hasher, &receipt.decision);
    hasher.update(receipt.expires_ns.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Computes the canonical digest signed by a [`BiometricAssertion`] for a plugin approval card.
pub fn plugin_approval_action_digest(
    card: &PluginPushApprovalCard,
    repo_root_hash_hex: &str,
    capability_set_sha256: &str,
    signer_key_pin: Option<&str>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.plugin-approve.v1");
    hasher.update(card.request_id);
    hash_len_prefixed(&mut hasher, &card.plugin_id);
    hash_len_prefixed(&mut hasher, &card.bundle_cas_digest);
    hash_len_prefixed(&mut hasher, repo_root_hash_hex);
    hash_len_prefixed(&mut hasher, capability_set_sha256);
    match signer_key_pin {
        Some(pin) => {
            hasher.update([1u8]);
            hash_len_prefixed(&mut hasher, pin);
        }
        None => hasher.update([0u8]),
    }
    hasher.update(card.expires_ns.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes the canonical digest that `BiometricAssertion` signs (`SHA-256("srx.assert.v1" || fields)`).
pub fn biometric_assertion_digest(assertion: &BiometricAssertion) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.assert.v1");
    hasher.update(assertion.device_id);
    hasher.update(assertion.action_digest);
    hasher.update(assertion.expires_ns.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Enforces `<= 120 s` QR pairing TTL, bounded single-use nonces/receipts, and immediate device revocation.
#[derive(Debug, Default)]
pub struct PairingGuard {
    used_nonces: BTreeMap<[u8; 32], i64>,
    used_receipts: BTreeMap<([u8; 16], [u8; 32]), i64>,
    revoked_devices: BTreeSet<[u8; 16]>,
    secrets: LinearSecretMatcher,
}

impl PairingGuard {
    /// Creates an empty pairing guard.
    pub fn new() -> Self {
        Self::default()
    }

    fn validate_hint(&self, hint: &str, ticket: &PairingTicket) -> Result<(), MobileError> {
        if hint.len() > MAX_PAIRING_HINT_BYTES
            || hint.trim().is_empty()
            || hint
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_bidi_or_invisible_control(c))
            || hint.contains('?')
            || hint.contains('#')
            || hint.contains('@')
            || hint.contains('\\')
        {
            return Err(MobileError::SecretBlocked);
        }
        if matches!(
            self.secrets.scan(hint.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(MobileError::SecretBlocked);
        }
        let lower = hint.to_ascii_lowercase();
        for enc in ["%00", "%25", "%5c", "%3f", "%23", "%40", "%0d", "%0a"] {
            if lower.contains(enc) {
                return Err(MobileError::SecretBlocked);
            }
        }
        for bytes in [
            ticket.nonce.as_slice(),
            ticket.ticket_id.as_slice(),
            ticket.host_sig.as_slice(),
            &ticket.host_sig[..16],
        ] {
            let mut hex = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                hex.push_str(&format!("{b:02x}"));
            }
            if lower.contains(&hex) {
                return Err(MobileError::SecretBlocked);
            }
        }
        Ok(())
    }

    /// Marks `(receipt_id, challenge_nonce)` as consumed. Does not prune expired entries.
    pub fn check_and_mark_receipt(
        &mut self,
        receipt_id: [u8; 16],
        challenge_nonce: [u8; 32],
    ) -> Result<(), MobileError> {
        if receipt_id == [0u8; 16] || challenge_nonce == [0u8; 32] {
            return Err(MobileError::InvalidSignature);
        }
        let key = (receipt_id, challenge_nonce);
        if self.used_receipts.contains_key(&key) {
            return Err(MobileError::NonceReplayed);
        }
        if self.used_receipts.len() >= MAX_TRACKED_NONCES {
            return Err(MobileError::Codec("replay table full".to_owned()));
        }
        self.used_receipts.insert(key, i64::MAX);
        Ok(())
    }

    /// Prunes expired entries and marks `(receipt_id, challenge_nonce)` as consumed until `expires_ns`.
    pub fn check_and_mark_receipt_until(
        &mut self,
        receipt_id: [u8; 16],
        challenge_nonce: [u8; 32],
        expires_ns: i64,
        now_ns: i64,
    ) -> Result<(), MobileError> {
        if receipt_id == [0u8; 16] || challenge_nonce == [0u8; 32] {
            return Err(MobileError::InvalidSignature);
        }
        if expires_ns <= now_ns || expires_ns.saturating_sub(now_ns) > MAX_APPROVAL_TTL_NS {
            return Err(MobileError::PairingExpired);
        }
        self.used_receipts.retain(|_, exp| *exp > now_ns);
        let key = (receipt_id, challenge_nonce);
        if self.used_receipts.contains_key(&key) {
            return Err(MobileError::NonceReplayed);
        }
        if self.used_receipts.len() >= MAX_TRACKED_NONCES {
            return Err(MobileError::Codec("replay table full".to_owned()));
        }
        self.used_receipts.insert(key, expires_ns);
        Ok(())
    }

    /// Validates a QR [`PairingTicket`] signature, TTL (`<= 120 s`), role ceiling, hints, and nonce.
    pub fn accept_ticket(
        &mut self,
        ticket: &PairingTicket,
        now_ns: i64,
    ) -> Result<(), MobileError> {
        if ticket.ticket_id == [0u8; 16]
            || ticket.host_node_id == [0u8; 32]
            || ticket.nonce == [0u8; 32]
        {
            return Err(MobileError::InvalidSignature);
        }
        if ticket.expires_ns <= now_ns
            || ticket.expires_ns.saturating_sub(now_ns) > MAX_PAIRING_TTL_NS
        {
            return Err(MobileError::PairingExpired);
        }
        let pk = EdVerifyingKey::from_bytes(&ticket.host_node_id)
            .map_err(|_| MobileError::InvalidSignature)?;
        let sig = EdSignature::from_bytes(&ticket.host_sig);
        let msg = pairing_ticket_signing_bytes(ticket);
        pk.verify_strict(&msg, &sig)
            .map_err(|_| MobileError::InvalidSignature)?;
        if ticket.intended_surface == SurfaceKind::TvKiosk
            && !matches!(ticket.max_role, PeerRole::KioskViewer | PeerRole::Observer)
        {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        if let Some(hint) = ticket.lan_hint.as_deref() {
            self.validate_hint(hint, ticket)?;
        }
        if let Some(hint) = ticket.relay_hint.as_deref() {
            self.validate_hint(hint, ticket)?;
        }
        self.used_nonces.retain(|_, exp| *exp > now_ns);
        if self.used_nonces.contains_key(&ticket.nonce) {
            return Err(MobileError::NonceReplayed);
        }
        if self.used_nonces.len() >= MAX_TRACKED_NONCES {
            return Err(MobileError::Codec("replay table full".to_owned()));
        }
        self.used_nonces.insert(ticket.nonce, ticket.expires_ns);
        Ok(())
    }

    /// Revokes `device_id` immediately so all future assertions fail closed (`INV-SURF-08`).
    pub fn revoke_device(&mut self, device_id: [u8; 16]) {
        if device_id == [0u8; 16] {
            return;
        }
        self.revoked_devices.insert(device_id);
    }

    /// Returns `true` when [`PairingGuard`] revoked `device_id`.
    pub fn is_revoked(&self, device_id: &[u8; 16]) -> bool {
        self.revoked_devices.contains(device_id)
    }
}

/// Verifies `MobileApprovalCard` blast-radius completeness, biometric proofs, and `N-4` skew.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApprovalVerifier;

impl ApprovalVerifier {
    /// Checks non-empty scope, prompt options, and field length limits (`U-11`, `VER-SURF-24`).
    pub fn validate_card(card: &MobileApprovalCard) -> Result<(), MobileError> {
        if card.request_id == [0u8; 16]
            || card.scope_summary.trim().is_empty()
            || card.prompt_options.is_empty()
            || card.prompt_options.iter().any(|opt| opt.trim().is_empty())
            || card.risk_badge.trim().is_empty()
        {
            return Err(MobileError::BlastRadiusMissing);
        }
        if card
            .scope_summary
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
            || card
                .risk_badge
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
            || card.prompt_options.iter().any(|opt| {
                opt.chars()
                    .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
            })
        {
            return Err(MobileError::Codec(
                "approval card contains forbidden control or bidi characters".to_owned(),
            ));
        }
        if card.scope_summary.len() > MAX_CARD_SCOPE_BYTES
            || card.prompt_options.len() > MAX_CARD_PROMPT_OPTIONS
            || card
                .prompt_options
                .iter()
                .any(|opt| opt.len() > MAX_CARD_OPTION_BYTES)
            || card.risk_badge.len() > MAX_CARD_RISK_BADGE_BYTES
        {
            return Err(MobileError::Codec(
                "approval card exceeds field bounds".to_owned(),
            ));
        }
        Ok(())
    }

    /// Blocks offline or TV-remote confirmation of `Non-Reversible` actions (`VER-SURF-15, 52`).
    pub fn authorize_action(
        pairing: &PairingGuard,
        card: &MobileApprovalCard,
        assertion: Option<&BiometricAssertion>,
        online_live_nonce: bool,
        from_tv_remote: bool,
        now_ns: i64,
    ) -> Result<(), MobileError> {
        Self::validate_card(card)?;
        if !card.reversible {
            if from_tv_remote {
                return Err(MobileError::TvRemoteConfirmRejected);
            }
            if !online_live_nonce {
                return Err(MobileError::OfflineApprovalRequiresLiveNonce);
            }
            let proof = assertion.ok_or(MobileError::BiometricRequired)?;
            if pairing.is_revoked(&proof.device_id) {
                return Err(MobileError::DeviceRevoked);
            }
            if proof.device_id == [0u8; 16] {
                return Err(MobileError::InvalidSignature);
            }
            if proof.expires_ns <= now_ns
                || proof.expires_ns.saturating_sub(now_ns) > MAX_APPROVAL_TTL_NS
            {
                return Err(MobileError::PairingExpired);
            }
            let invalid_sig = match &proof.signature {
                HardwareSig::EcdsaP256Der(der) => der.is_empty(),
                HardwareSig::Ed25519(sig) => sig.iter().all(|&b| b == 0),
            };
            if invalid_sig {
                return Err(MobileError::InvalidSignature);
            }
        }
        Ok(())
    }

    /// Verifies a hardware-backed [`ApprovalReceipt`] with `ring` P-256 or `ed25519-dalek`.
    pub fn verify_receipt(
        pairing: &PairingGuard,
        receipt: &ApprovalReceipt,
        device_pubkey: &[u8],
        now_ns: i64,
    ) -> Result<(), MobileError> {
        if pairing.is_revoked(&receipt.device_id) {
            return Err(MobileError::DeviceRevoked);
        }
        if receipt.receipt_id == [0u8; 16]
            || receipt.device_id == [0u8; 16]
            || receipt.challenge_nonce == [0u8; 32]
        {
            return Err(MobileError::InvalidSignature);
        }
        if receipt.expires_ns <= now_ns
            || receipt.expires_ns.saturating_sub(now_ns) > MAX_APPROVAL_TTL_NS
        {
            return Err(MobileError::PairingExpired);
        }
        if device_pubkey.is_empty() {
            return Err(MobileError::InvalidSignature);
        }
        let digest = approval_receipt_digest(receipt);
        Self::verify_hardware_sig(&receipt.signature, device_pubkey, &digest)
    }

    /// Verifies the signature of a [`BiometricAssertion`] against `expected_action_digest`.
    pub fn verify_biometric_assertion(
        pairing: &PairingGuard,
        assertion: &BiometricAssertion,
        expected_action_digest: [u8; 32],
        device_pubkey: &[u8],
        now_ns: i64,
    ) -> Result<(), MobileError> {
        if pairing.is_revoked(&assertion.device_id) {
            return Err(MobileError::DeviceRevoked);
        }
        if assertion.device_id == [0u8; 16] || expected_action_digest == [0u8; 32] {
            return Err(MobileError::InvalidSignature);
        }
        if assertion.expires_ns <= now_ns
            || assertion.expires_ns.saturating_sub(now_ns) > MAX_APPROVAL_TTL_NS
        {
            return Err(MobileError::PairingExpired);
        }
        if assertion.action_digest != expected_action_digest || device_pubkey.is_empty() {
            return Err(MobileError::InvalidSignature);
        }
        let digest = biometric_assertion_digest(assertion);
        Self::verify_hardware_sig(&assertion.signature, device_pubkey, &digest)
    }

    /// Authorizes an action with cryptographic biometric verification for non-reversible requests.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_action_verified(
        pairing: &PairingGuard,
        card: &MobileApprovalCard,
        expected_action_digest: [u8; 32],
        assertion: Option<&BiometricAssertion>,
        device_pubkey: Option<&[u8]>,
        online_live_nonce: bool,
        from_tv_remote: bool,
        now_ns: i64,
    ) -> Result<(), MobileError> {
        Self::validate_card(card)?;
        if !card.reversible {
            if from_tv_remote {
                return Err(MobileError::TvRemoteConfirmRejected);
            }
            if !online_live_nonce {
                return Err(MobileError::OfflineApprovalRequiresLiveNonce);
            }
            let proof = assertion.ok_or(MobileError::BiometricRequired)?;
            let pubkey = device_pubkey.ok_or(MobileError::InvalidSignature)?;
            Self::verify_biometric_assertion(
                pairing,
                proof,
                expected_action_digest,
                pubkey,
                now_ns,
            )?;
        }
        Ok(())
    }

    /// Authorizes an action with a context-bound, single-use hardware [`ApprovalReceipt`].
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_receipt_verified(
        pairing: &mut PairingGuard,
        card: &MobileApprovalCard,
        receipt: &ApprovalReceipt,
        device_pubkey: &[u8],
        expected_host_node_id: &[u8; 32],
        expected_session_id: SessionId,
        expected_card_display_digest: Sha256Digest,
        expected_action_digest: ContentDigest,
        expected_challenge_nonce: &[u8; 32],
        online_live_nonce: bool,
        from_tv_remote: bool,
        now_ns: i64,
    ) -> Result<(), MobileError> {
        Self::validate_card(card)?;
        if expected_host_node_id == &[0u8; 32]
            || expected_session_id.0 == [0u8; 16]
            || expected_card_display_digest.0 == [0u8; 32]
            || expected_action_digest.0 == [0u8; 32]
            || expected_challenge_nonce == &[0u8; 32]
        {
            return Err(MobileError::InvalidSignature);
        }
        if !card.reversible {
            if from_tv_remote {
                return Err(MobileError::TvRemoteConfirmRejected);
            }
            if !online_live_nonce {
                return Err(MobileError::OfflineApprovalRequiresLiveNonce);
            }
        }
        match &receipt.decision {
            ApprovalDecision::Deny
            | ApprovalDecision::DenyWithSteer { .. }
            | ApprovalDecision::DeferToDesktop => return Err(MobileError::BiometricRequired),
            ApprovalDecision::AllowForSession { .. } if !card.reversible => {
                return Err(MobileError::BiometricRequired);
            }
            ApprovalDecision::AllowForSession { grant_scope, ttl_s } => {
                if grant_scope.trim().is_empty()
                    || *ttl_s == 0
                    || *ttl_s > MAX_SESSION_GRANT_TTL_SECS
                {
                    return Err(MobileError::BlastRadiusMissing);
                }
                if grant_scope.len() > MAX_CARD_SCOPE_BYTES
                    || grant_scope
                        .chars()
                        .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
                {
                    return Err(MobileError::Codec(
                        "session grant_scope exceeds bounds or contains control/bidi chars"
                            .to_owned(),
                    ));
                }
            }
            ApprovalDecision::SelectOption { option_idx } => {
                if usize::from(*option_idx) >= card.prompt_options.len() {
                    return Err(MobileError::BlastRadiusMissing);
                }
            }
            ApprovalDecision::WaiveAvailabilityHold { reason } => {
                if reason.trim().is_empty() {
                    return Err(MobileError::BlastRadiusMissing);
                }
                if reason.len() > MAX_CARD_SCOPE_BYTES
                    || reason
                        .chars()
                        .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
                {
                    return Err(MobileError::Codec(
                        "waive reason exceeds bounds or contains control/bidi chars".to_owned(),
                    ));
                }
            }
            ApprovalDecision::ApproveOnce => {}
        }
        if receipt.request_id != card.request_id
            || &receipt.host_node_id != expected_host_node_id
            || receipt.session_id != expected_session_id
            || receipt.card_display_digest != expected_card_display_digest
            || receipt.action_digest != expected_action_digest
            || &receipt.challenge_nonce != expected_challenge_nonce
        {
            return Err(MobileError::InvalidSignature);
        }
        if receipt.expires_ns <= now_ns
            || receipt.expires_ns.saturating_sub(now_ns) > MAX_APPROVAL_TTL_NS
        {
            return Err(MobileError::PairingExpired);
        }
        Self::verify_receipt_once(pairing, receipt, device_pubkey, now_ns)
    }

    /// Verifies a hardware-backed [`ApprovalReceipt`] once and records it against replay.
    pub fn verify_receipt_once(
        pairing: &mut PairingGuard,
        receipt: &ApprovalReceipt,
        device_pubkey: &[u8],
        now_ns: i64,
    ) -> Result<(), MobileError> {
        Self::verify_receipt(pairing, receipt, device_pubkey, now_ns)?;
        pairing.check_and_mark_receipt_until(
            receipt.receipt_id,
            receipt.challenge_nonce,
            receipt.expires_ns,
            now_ns,
        )
    }

    /// Verifies biometric proof, surface, and card bounds, then constructs a [`PluginApproveReq`] (`FF-169`).
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_plugin_approval(
        pairing: &PairingGuard,
        card: &PluginPushApprovalCard,
        repo_root_hash_hex: &str,
        capability_set_sha256: &str,
        signer_key_pin: Option<&str>,
        surface: SurfaceKind,
        voice_only: bool,
        online_live_nonce: bool,
        approved_by: &str,
        assertion: Option<&BiometricAssertion>,
        device_pubkey: Option<&[u8]>,
        now_ns: i64,
    ) -> Result<PluginApproveReq, MobileError> {
        match surface {
            SurfaceKind::Mobile | SurfaceKind::Tablet => {}
            SurfaceKind::TvKiosk => return Err(MobileError::TvRemoteConfirmRejected),
            _ => {
                return Err(MobileError::Codec(
                    "plugin mobile approval requires Mobile or Tablet surface".to_owned(),
                ));
            }
        }
        if voice_only {
            return Err(MobileError::BiometricRequired);
        }
        if !online_live_nonce {
            return Err(MobileError::OfflineApprovalRequiresLiveNonce);
        }
        if card.expires_ns <= now_ns || card.expires_ns.saturating_sub(now_ns) > MAX_APPROVAL_TTL_NS
        {
            return Err(MobileError::PairingExpired);
        }
        crate::encode_plugin_push_payload(card).map_err(|e| MobileError::Codec(e.to_string()))?;
        if card.bucket_summary.is_empty() {
            return Err(MobileError::BlastRadiusMissing);
        }
        if !is_lower_hex_64(repo_root_hash_hex) {
            return Err(MobileError::Codec(
                "repo_root_hash_hex must be 64 lowercase hex chars".to_owned(),
            ));
        }
        if capability_set_sha256
            .strip_prefix("sha256:")
            .is_none_or(|h| !is_lower_hex_64(h))
        {
            return Err(MobileError::Codec(
                "capability_set_sha256 must be sha256:<64 lowercase hex>".to_owned(),
            ));
        }
        if let Some(pin) = signer_key_pin
            && (pin.trim().is_empty()
                || pin.len() > 256
                || pin
                    .chars()
                    .any(|c| c.is_control() || is_bidi_or_invisible_control(c)))
        {
            return Err(MobileError::Codec("invalid signer_key_pin".to_owned()));
        }
        if approved_by.trim().is_empty()
            || approved_by.len() > 128
            || approved_by
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
        {
            return Err(MobileError::Codec("invalid approved_by".to_owned()));
        }
        let expected_digest = plugin_approval_action_digest(
            card,
            repo_root_hash_hex,
            capability_set_sha256,
            signer_key_pin,
        );
        let proof = assertion.ok_or(MobileError::BiometricRequired)?;
        let pubkey = device_pubkey.ok_or(MobileError::InvalidSignature)?;
        Self::verify_biometric_assertion(pairing, proof, expected_digest, pubkey, now_ns)?;
        Ok(PluginApproveReq {
            repo_root_hash_hex: repo_root_hash_hex.to_owned(),
            plugin_id: card.plugin_id.clone(),
            bundle_cas_digest: card.bundle_cas_digest.clone(),
            capability_set_sha256: capability_set_sha256.to_owned(),
            signer_key_pin: signer_key_pin.map(str::to_owned),
            approval_surface: surface,
            approved_by: approved_by.to_owned(),
            principal_kind: "User".to_owned(),
        })
    }

    /// Guards mobile/TV plan dispatch (`VER-SURF-61`, `INV-SURF-10`).
    pub fn guard_plan_dispatch(
        online: bool,
        surface: SurfaceKind,
        biometric_verified: bool,
    ) -> Result<(), MobileError> {
        if surface == SurfaceKind::TvKiosk {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        if !online {
            return Err(MobileError::OfflineApprovalRequiresLiveNonce);
        }
        if !biometric_verified {
            return Err(MobileError::BiometricRequired);
        }
        Ok(())
    }

    fn verify_hardware_sig(
        sig: &HardwareSig,
        device_pubkey: &[u8],
        digest: &[u8; 32],
    ) -> Result<(), MobileError> {
        match sig {
            HardwareSig::EcdsaP256Der(der) => {
                if device_pubkey.len() != 65
                    || device_pubkey[0] != 0x04
                    || !device_pubkey[1..].iter().any(|&b| b != 0)
                    || der.is_empty()
                    || der.len() > 128
                {
                    return Err(MobileError::InvalidSignature);
                }
                let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, device_pubkey);
                key.verify(digest, der)
                    .map_err(|_| MobileError::InvalidSignature)
            }
            HardwareSig::Ed25519(sig_bytes) => {
                let pk_bytes: [u8; 32] = device_pubkey
                    .try_into()
                    .map_err(|_| MobileError::InvalidSignature)?;
                if pk_bytes == [0u8; 32] {
                    return Err(MobileError::InvalidSignature);
                }
                let pk = EdVerifyingKey::from_bytes(&pk_bytes)
                    .map_err(|_| MobileError::InvalidSignature)?;
                if pk.is_weak() {
                    return Err(MobileError::InvalidSignature);
                }
                let ed_sig = EdSignature::from_bytes(sig_bytes);
                pk.verify_strict(digest, &ed_sig)
                    .map_err(|_| MobileError::InvalidSignature)
            }
        }
    }

    /// Negotiates protocol version with the remote `N-4` compatibility rule (`VER-SURF-48`).
    pub fn negotiate_n4(
        local: ProtoVersion,
        peer_min: ProtoVersion,
        peer_max: ProtoVersion,
    ) -> Result<ProtoVersion, MobileError> {
        local
            .negotiate_compat_n4(peer_min, peer_max)
            .map_err(|_| MobileError::VersionMismatch)
    }
}

#[cfg(test)]
mod mobile_security_hardening_tests {
    use super::*;

    #[test]
    fn verify_hardware_sig_rejects_weak_ed25519_and_malformed_p256_keys() {
        let digest = [7u8; 32];
        let mut small_order = [0u8; 32];
        small_order[0] = 1;
        let ed_sig = HardwareSig::Ed25519([0u8; 64]);
        assert!(ApprovalVerifier::verify_hardware_sig(&ed_sig, &small_order, &digest).is_err());

        let mut zero_p256 = [0u8; 65];
        zero_p256[0] = 0x04;
        let p256_sig =
            HardwareSig::EcdsaP256Der(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        assert!(ApprovalVerifier::verify_hardware_sig(&p256_sig, &zero_p256, &digest).is_err());

        let oversized_der = HardwareSig::EcdsaP256Der(vec![0x30; 129]);
        let mut non_zero_p256 = [1u8; 65];
        non_zero_p256[0] = 0x04;
        assert!(
            ApprovalVerifier::verify_hardware_sig(&oversized_der, &non_zero_p256, &digest).is_err()
        );
    }
}
