//! Multi-signature `OrgMdm` v2 verification primitives, sticky emergency freeze,
//! quorum rotation, spend leases, and pricing rate cards (zero `cedar-policy` dependency).

use crate::unicode::is_invisible_format;
use crate::{
    EmergencyFreezeFrameV1, OrgFreezeClearReq, OrgKeySig, OrgMdmEnvelopeV2, OrgQuorumRotateReq,
    PRICING_RATE_CARD_V1_SCHEMA_VER, PricingRateCardV1, SPEND_LEASE_V1_SCHEMA_VER, SpendLeaseV1,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Domain-separation prefix for `OrgMdmEnvelopeV2` (`2-of-3` tighten-only overlay).
pub const ORG_MDM_V2_DOMAIN: &[u8] = b"sharbh-org-mdm-v2\n";
/// Domain-separation prefix for `EmergencyFreezeFrameV1` (`1-of-3` emergency freeze).
pub const ORG_FREEZE_V1_DOMAIN: &[u8] = b"sharbh-org-freeze-v1\n";
/// Domain-separation prefix for `OrgFreezeClearReq` (`2-of-3` sticky freeze clear).
pub const ORG_FREEZE_CLEAR_V1_DOMAIN: &[u8] = b"sharbh-org-freeze-clear-v1\n";
/// Domain-separation prefix for `OrgQuorumRotateReq` (`2-of-3` cool-down / `3-of-3` immediate).
pub const ORG_QUORUM_V1_DOMAIN: &[u8] = b"sharbh-org-quorum-v1\n";
/// Domain-separation prefix for `SpendLeaseV1` (signed per-agent spend lease, `CUJ 2`).
pub const SPEND_LEASE_V1_DOMAIN: &[u8] = b"sharbh-spend-lease-v1\n";
/// Maximum permitted TTL for a single [`SpendLeaseV1`] (`7 days`).
pub const MAX_SPEND_LEASE_TTL_NS: i64 = 7 * 24 * 3600 * 1_000_000_000;
/// Permitted clock-skew window for `SpendLeaseV1.issued_ns` (`60 s`).
pub const SPEND_LEASE_CLOCK_SKEW_NS: i64 = 60_000_000_000;
/// Domain-separation prefix for `PricingRateCardV1` (signed customer override rate cards).
pub const PRICING_RATE_CARD_V1_DOMAIN: &[u8] = b"sharbh-pricing-rate-card-v1\n";
/// Maximum per-model override entries permitted in one [`PricingRateCardV1`].
pub const MAX_PRICING_OVERRIDES: usize = 256;
/// Maximum permitted TTL for a single [`PricingRateCardV1`] (`90 days`).
pub const MAX_PRICING_RATE_CARD_TTL_NS: i64 = 90 * 24 * 3600 * 1_000_000_000;
/// Maximum permitted price per million tokens in a [`PricingRateCardV1`] (`$10,000 / MTok`).
pub const MAX_PRICING_RATE_MICRO_USD_PER_MTOK: u64 = 10_000_000_000;

/// Maximum accepted byte length for `OrgMdmEnvelopeV2.cedar_payload` (`256 KiB`).
pub const MAX_ORG_MDM_V2_CEDAR_BYTES: usize = 256 * 1024;
/// Maximum accepted UTF-8 byte length for `org_scope` and key identifiers.
pub const MAX_ORG_SCOPE_BYTES: usize = 128;
/// Maximum number of signatures or pinned trust-root keys accepted per quorum check.
pub const MAX_QUORUM_SIGNATURES: usize = 32;
/// Mandatory cool-down window (`48 h`) for `2-of-3` single-key break-glass rotation.
pub const ORG_QUORUM_COOLDOWN_NS: i64 = 48 * 3600 * 1_000_000_000;
/// Permitted selector scopes for `EmergencyFreezeFrameV1`.
pub const ALLOWED_FREEZE_SCOPES: &[&str] = &["global", "enclave", "team", "principal", "repo"];

/// Fail-closed verification errors for `SEAM-03` multi-key `OrgMdm` operations.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OrgQuorumError {
    #[error("invalid field: {0}")]
    InvalidField(String),
    #[error("epoch rollback rejected: {0}")]
    Rollback(String),
    #[error("quorum threshold not met: {0}")]
    QuorumInsufficient(String),
    #[error("duplicate signer key_id: {0}")]
    DuplicateSigner(String),
    #[error("signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("policy overlay rejected: {0}")]
    PolicyViolation(String),
    #[error("2-of-3 rotation requires 48h cooldown: {0}")]
    CooldownRequired(String),
}

/// Pinned signer-set trust root for one monotonic `signer_set_epoch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgQuorumTrustRoot {
    pub signer_set_epoch: u64,
    pub keys: BTreeMap<String, [u8; 32]>,
}

/// Outcome of validating an [`OrgQuorumRotateReq`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgQuorumRotationOutcome {
    pub next_root: OrgQuorumTrustRoot,
    pub immediate: bool,
    pub effective_after_ns: i64,
}

/// Capability-segmented offline grace state derived from dual-anchor lease checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgLeaseGraceMode {
    Active,
    GraceTightened,
    Frozen,
}

impl OrgLeaseGraceMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::GraceTightened => "grace_tightened",
            Self::Frozen => "frozen",
        }
    }
}

/// Dual-anchor offline lease and sticky freeze snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrgLeaseState {
    pub not_after_ns: i64,
    pub max_wall_ns: u64,
    pub elapsed_wall_ns: u64,
    pub freeze_active: bool,
}

fn validate_safe_ident(field: &str, value: &str, allow_empty: bool) -> Result<(), OrgQuorumError> {
    if !allow_empty && value.is_empty() {
        return Err(OrgQuorumError::InvalidField(format!(
            "{field} must not be empty"
        )));
    }
    if value != value.trim() {
        return Err(OrgQuorumError::InvalidField(format!(
            "{field} must not have leading or trailing whitespace"
        )));
    }
    if value.len() > MAX_ORG_SCOPE_BYTES {
        return Err(OrgQuorumError::InvalidField(format!(
            "{field} exceeds {MAX_ORG_SCOPE_BYTES} bytes"
        )));
    }
    if value
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c) || matches!(c, '\u{E0000}'..='\u{E007F}'))
    {
        return Err(OrgQuorumError::InvalidField(format!(
            "{field} contains control or invisible format characters"
        )));
    }
    Ok(())
}

fn parse_strong_verifying_key(bytes: &[u8; 32], field: &str) -> Result<VerifyingKey, String> {
    if bytes == &[0u8; 32] {
        return Err(format!("{field} must not be all-zero"));
    }
    let vk = VerifyingKey::from_bytes(bytes).map_err(|e| format!("invalid {field}: {e}"))?;
    if vk.is_weak() {
        return Err(format!("{field} is a weak small-order Ed25519 key"));
    }
    Ok(vk)
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn is_canonical_lowercase_uuid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(idx, &b)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
        }
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_lower_fixed<const N: usize>(
    field: &str,
    raw: &str,
) -> Result<[u8; N], OrgQuorumError> {
    let expected_len = N * 2;
    if raw.len() != expected_len {
        return Err(OrgQuorumError::InvalidField(format!(
            "{field} must be {expected_len} lowercase hex characters"
        )));
    }
    let src = raw.as_bytes();
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = match src[idx * 2] {
            b'0'..=b'9' => src[idx * 2] - b'0',
            b'a'..=b'f' => src[idx * 2] - b'a' + 10,
            _ => {
                return Err(OrgQuorumError::InvalidField(format!(
                    "{field} must contain lowercase hex digits"
                )));
            }
        };
        let lo = match src[idx * 2 + 1] {
            b'0'..=b'9' => src[idx * 2 + 1] - b'0',
            b'a'..=b'f' => src[idx * 2 + 1] - b'a' + 10,
            _ => {
                return Err(OrgQuorumError::InvalidField(format!(
                    "{field} must contain lowercase hex digits"
                )));
            }
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// Canonical domain-separated signing bytes for [`OrgMdmEnvelopeV2`].
pub fn org_mdm_v2_signing_bytes(env: &OrgMdmEnvelopeV2) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + env.cedar_payload.len());
    out.extend_from_slice(ORG_MDM_V2_DOMAIN);
    out.extend_from_slice(&env.schema_ver.to_le_bytes());
    push_len_prefixed(&mut out, env.org_scope.as_bytes());
    out.extend_from_slice(&env.signer_set_epoch.to_le_bytes());
    out.extend_from_slice(&env.policy_epoch.to_le_bytes());
    out.extend_from_slice(&env.not_after_ns.to_le_bytes());
    out.extend_from_slice(&env.max_wall_ns.to_le_bytes());
    push_len_prefixed(&mut out, env.cedar_payload.as_bytes());
    out
}

/// Canonical domain-separated signing bytes for [`EmergencyFreezeFrameV1`].
pub fn org_freeze_v1_signing_bytes(frame: &EmergencyFreezeFrameV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(ORG_FREEZE_V1_DOMAIN);
    out.extend_from_slice(&frame.schema_ver.to_le_bytes());
    push_len_prefixed(&mut out, frame.org_scope.as_bytes());
    out.extend_from_slice(&frame.signer_set_epoch.to_le_bytes());
    out.extend_from_slice(&frame.policy_epoch.to_le_bytes());
    push_len_prefixed(&mut out, frame.selector_scope.as_bytes());
    push_len_prefixed(&mut out, frame.selector_value.as_bytes());
    out.extend_from_slice(&frame.reason_code.to_le_bytes());
    out.extend_from_slice(&frame.issued_ns.to_le_bytes());
    out.extend_from_slice(&frame.expires_ns.to_le_bytes());
    out
}

/// Canonical domain-separated signing bytes for [`OrgFreezeClearReq`].
pub fn org_freeze_clear_v1_signing_bytes(req: &OrgFreezeClearReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(ORG_FREEZE_CLEAR_V1_DOMAIN);
    out.extend_from_slice(&req.schema_ver.to_le_bytes());
    push_len_prefixed(&mut out, req.org_scope.as_bytes());
    out.extend_from_slice(&req.signer_set_epoch.to_le_bytes());
    out.extend_from_slice(&req.clear_epoch.to_le_bytes());
    out.extend_from_slice(&req.issued_ns.to_le_bytes());
    out
}

/// Canonical domain-separated signing bytes for [`OrgQuorumRotateReq`].
pub fn org_quorum_rotate_v1_signing_bytes(req: &OrgQuorumRotateReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(ORG_QUORUM_V1_DOMAIN);
    out.extend_from_slice(&req.schema_ver.to_le_bytes());
    push_len_prefixed(&mut out, req.org_scope.as_bytes());
    out.extend_from_slice(&req.signer_set_epoch.to_le_bytes());
    push_len_prefixed(&mut out, req.remove_key_id.as_bytes());
    push_len_prefixed(&mut out, req.add_key_id.as_bytes());
    push_len_prefixed(&mut out, req.add_verifying_key_hex.as_bytes());
    out.extend_from_slice(&req.effective_after_ns.to_le_bytes());
    out
}

/// Canonical domain-separated signing bytes for [`SpendLeaseV1`].
pub fn spend_lease_v1_signing_bytes(lease: &SpendLeaseV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(SPEND_LEASE_V1_DOMAIN);
    out.extend_from_slice(&lease.schema_ver.to_le_bytes());
    push_len_prefixed(&mut out, lease.lease_id.as_bytes());
    push_len_prefixed(&mut out, lease.org_scope.as_bytes());
    out.extend_from_slice(&lease.signer_set_epoch.to_le_bytes());
    match &lease.cost_center {
        None => out.push(0u8),
        Some(cc) => {
            out.push(1u8);
            push_len_prefixed(&mut out, cc.as_bytes());
        }
    }
    push_len_prefixed(&mut out, lease.principal_scope.as_bytes());
    out.extend_from_slice(&lease.budget_micro_usd.to_le_bytes());
    match lease.max_request_micro_usd {
        None => out.push(0u8),
        Some(max_req) => {
            out.push(1u8);
            out.extend_from_slice(&max_req.to_le_bytes());
        }
    }
    out.extend_from_slice(&lease.issued_ns.to_le_bytes());
    out.extend_from_slice(&lease.expires_ns.to_le_bytes());
    out.push(u8::from(lease.allow_local_fallback));
    out
}

/// Canonical domain-separated signing bytes for [`PricingRateCardV1`].
pub fn pricing_rate_card_v1_signing_bytes(card: &PricingRateCardV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + card.overrides.len() * 48);
    out.extend_from_slice(PRICING_RATE_CARD_V1_DOMAIN);
    out.extend_from_slice(&card.schema_ver.to_le_bytes());
    push_len_prefixed(&mut out, card.org_scope.as_bytes());
    out.extend_from_slice(&card.signer_set_epoch.to_le_bytes());
    out.extend_from_slice(&card.revision_epoch.to_le_bytes());
    out.extend_from_slice(&card.issued_ns.to_le_bytes());
    out.extend_from_slice(&card.expires_ns.to_le_bytes());
    out.push(u8::from(card.zero_byok_markup));
    out.extend_from_slice(&(card.overrides.len() as u64).to_le_bytes());
    for (model_id, price) in &card.overrides {
        push_len_prefixed(&mut out, model_id.as_bytes());
        out.extend_from_slice(&price.input_micro_usd_per_mtok.to_le_bytes());
        out.extend_from_slice(&price.output_micro_usd_per_mtok.to_le_bytes());
    }
    out
}

/// Computes the lowercase 64-hex `SHA-256` revision digest matching `FinOpsExtV1.pricing_rev`.
pub fn pricing_rate_card_v1_sha256_hex(card: &PricingRateCardV1) -> String {
    let digest = Sha256::digest(pricing_rate_card_v1_signing_bytes(card));
    hex_lower(&digest)
}

/// Signs [`PricingRateCardV1`] canonical bytes with one Ed25519 key.
pub fn sign_pricing_rate_card_v1(
    card: &PricingRateCardV1,
    key_id: &str,
    key: &SigningKey,
) -> OrgKeySig {
    let msg = pricing_rate_card_v1_signing_bytes(card);
    OrgKeySig {
        key_id: key_id.to_owned(),
        signature_hex: hex_lower(&key.sign(&msg).to_bytes()),
    }
}

/// Validates structural bounds, safe identifiers, and TTL for a [`PricingRateCardV1`]
/// without performing signature or wall-clock checks.
pub fn validate_pricing_rate_card_v1_fields(
    card: &PricingRateCardV1,
) -> Result<(), OrgQuorumError> {
    if card.schema_ver != PRICING_RATE_CARD_V1_SCHEMA_VER {
        return Err(OrgQuorumError::InvalidField(format!(
            "PricingRateCardV1 schema_ver must equal {PRICING_RATE_CARD_V1_SCHEMA_VER}"
        )));
    }
    validate_safe_ident("org_scope", &card.org_scope, false)?;
    if card.org_scope.chars().any(char::is_whitespace) {
        return Err(OrgQuorumError::InvalidField(
            "org_scope must not contain whitespace".to_owned(),
        ));
    }
    if !card.zero_byok_markup {
        return Err(OrgQuorumError::InvalidField(
            "zero_byok_markup must be true".to_owned(),
        ));
    }
    if card.overrides.is_empty() || card.overrides.len() > MAX_PRICING_OVERRIDES {
        return Err(OrgQuorumError::InvalidField(format!(
            "overrides count {} must be in 1..={MAX_PRICING_OVERRIDES}",
            card.overrides.len()
        )));
    }
    for (model_id, price) in &card.overrides {
        validate_safe_ident("model_id", model_id, false)?;
        if model_id.chars().any(char::is_whitespace) {
            return Err(OrgQuorumError::InvalidField(
                "model_id must not contain whitespace".to_owned(),
            ));
        }
        if price.input_micro_usd_per_mtok > MAX_PRICING_RATE_MICRO_USD_PER_MTOK
            || price.output_micro_usd_per_mtok > MAX_PRICING_RATE_MICRO_USD_PER_MTOK
        {
            return Err(OrgQuorumError::InvalidField(format!(
                "price override for '{model_id}' exceeds {MAX_PRICING_RATE_MICRO_USD_PER_MTOK} micro-USD/MTok"
            )));
        }
    }
    if card.issued_ns <= 0 {
        return Err(OrgQuorumError::InvalidField(
            "issued_ns must be positive".to_owned(),
        ));
    }
    if card.expires_ns <= card.issued_ns {
        return Err(OrgQuorumError::InvalidField(
            "expires_ns must exceed issued_ns".to_owned(),
        ));
    }
    if card.expires_ns.saturating_sub(card.issued_ns) > MAX_PRICING_RATE_CARD_TTL_NS {
        return Err(OrgQuorumError::InvalidField(format!(
            "pricing rate card TTL exceeds {MAX_PRICING_RATE_CARD_TTL_NS} ns"
        )));
    }
    Ok(())
}

/// Verifies a signed [`PricingRateCardV1`] and returns its lowercase 64-hex `pricing_rev` digest.
pub fn verify_pricing_rate_card_v1(
    card: &PricingRateCardV1,
    root: &OrgQuorumTrustRoot,
    min_revision_epoch: u64,
    now_ns: i64,
) -> Result<String, OrgQuorumError> {
    validate_org_quorum_trust_root(root)?;
    if card.signer_set_epoch < root.signer_set_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "signer_set_epoch {} < pinned {}",
            card.signer_set_epoch, root.signer_set_epoch
        )));
    }
    if card.signer_set_epoch > root.signer_set_epoch {
        return Err(OrgQuorumError::InvalidField(format!(
            "signer_set_epoch {} > pinned {}",
            card.signer_set_epoch, root.signer_set_epoch
        )));
    }
    if card.revision_epoch < min_revision_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "revision_epoch {} < active {min_revision_epoch}",
            card.revision_epoch
        )));
    }
    validate_pricing_rate_card_v1_fields(card)?;
    if now_ns <= 0 {
        return Err(OrgQuorumError::InvalidField(
            "now_ns must be positive".to_owned(),
        ));
    }
    if now_ns > card.expires_ns {
        return Err(OrgQuorumError::InvalidField(format!(
            "pricing rate card expired at {}",
            card.expires_ns
        )));
    }
    if now_ns < card.issued_ns.saturating_sub(SPEND_LEASE_CLOCK_SKEW_NS) {
        return Err(OrgQuorumError::InvalidField(format!(
            "pricing rate card is not valid yet (issued_ns={})",
            card.issued_ns
        )));
    }
    let msg = pricing_rate_card_v1_signing_bytes(card);
    verify_one_sig(&msg, &card.signature, root)?;
    Ok(hex_lower(&Sha256::digest(&msg)))
}

/// Signs [`OrgMdmEnvelopeV2`] canonical bytes with one Ed25519 key.
pub fn sign_org_mdm_v2(env: &OrgMdmEnvelopeV2, key_id: &str, key: &SigningKey) -> OrgKeySig {
    let msg = org_mdm_v2_signing_bytes(env);
    OrgKeySig {
        key_id: key_id.to_owned(),
        signature_hex: hex_lower(&key.sign(&msg).to_bytes()),
    }
}

/// Signs [`EmergencyFreezeFrameV1`] canonical bytes with one Ed25519 key.
pub fn sign_org_freeze_v1(
    frame: &EmergencyFreezeFrameV1,
    key_id: &str,
    key: &SigningKey,
) -> OrgKeySig {
    let msg = org_freeze_v1_signing_bytes(frame);
    OrgKeySig {
        key_id: key_id.to_owned(),
        signature_hex: hex_lower(&key.sign(&msg).to_bytes()),
    }
}

/// Signs [`OrgFreezeClearReq`] canonical bytes with one Ed25519 key.
pub fn sign_org_freeze_clear_v1(
    req: &OrgFreezeClearReq,
    key_id: &str,
    key: &SigningKey,
) -> OrgKeySig {
    let msg = org_freeze_clear_v1_signing_bytes(req);
    OrgKeySig {
        key_id: key_id.to_owned(),
        signature_hex: hex_lower(&key.sign(&msg).to_bytes()),
    }
}

/// Signs [`OrgQuorumRotateReq`] canonical bytes with one Ed25519 key.
pub fn sign_org_quorum_rotate_v1(
    req: &OrgQuorumRotateReq,
    key_id: &str,
    key: &SigningKey,
) -> OrgKeySig {
    let msg = org_quorum_rotate_v1_signing_bytes(req);
    OrgKeySig {
        key_id: key_id.to_owned(),
        signature_hex: hex_lower(&key.sign(&msg).to_bytes()),
    }
}

/// Signs [`SpendLeaseV1`] canonical bytes with one Ed25519 key.
pub fn sign_spend_lease_v1(lease: &SpendLeaseV1, key_id: &str, key: &SigningKey) -> OrgKeySig {
    let msg = spend_lease_v1_signing_bytes(lease);
    OrgKeySig {
        key_id: key_id.to_owned(),
        signature_hex: hex_lower(&key.sign(&msg).to_bytes()),
    }
}

fn verify_one_sig(
    msg: &[u8],
    sig: &OrgKeySig,
    root: &OrgQuorumTrustRoot,
) -> Result<(), OrgQuorumError> {
    validate_safe_ident("key_id", &sig.key_id, false)?;
    let vk_bytes = root.keys.get(&sig.key_id).ok_or_else(|| {
        OrgQuorumError::InvalidSignature(format!("unknown signer key_id '{}'", sig.key_id))
    })?;
    let vk = parse_strong_verifying_key(vk_bytes, "pinned key")
        .map_err(OrgQuorumError::InvalidSignature)?;
    let sig_bytes = decode_hex_lower_fixed::<64>("signature_hex", &sig.signature_hex)?;
    let ed_sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(msg, &ed_sig).map_err(|e| {
        OrgQuorumError::InvalidSignature(format!("Ed25519 verify failed for '{}': {e}", sig.key_id))
    })
}

fn verify_distinct_threshold(
    msg: &[u8],
    sigs: &[OrgKeySig],
    root: &OrgQuorumTrustRoot,
    min_required: usize,
) -> Result<usize, OrgQuorumError> {
    if root.keys.len() > MAX_QUORUM_SIGNATURES {
        return Err(OrgQuorumError::InvalidField(format!(
            "trust root key count {} exceeds {MAX_QUORUM_SIGNATURES}",
            root.keys.len()
        )));
    }
    if sigs.len() > MAX_QUORUM_SIGNATURES {
        return Err(OrgQuorumError::InvalidField(format!(
            "signature count {} exceeds {MAX_QUORUM_SIGNATURES}",
            sigs.len()
        )));
    }
    let mut seen = BTreeSet::new();
    let mut seen_vks: BTreeSet<[u8; 32]> = BTreeSet::new();
    for sig in sigs {
        if !seen.insert(sig.key_id.as_str()) {
            return Err(OrgQuorumError::DuplicateSigner(sig.key_id.clone()));
        }
        verify_one_sig(msg, sig, root)?;
        if let Some(&vk_bytes) = root.keys.get(&sig.key_id)
            && !seen_vks.insert(vk_bytes)
        {
            return Err(OrgQuorumError::DuplicateSigner(format!(
                "duplicate verifying key for '{}'",
                sig.key_id
            )));
        }
    }
    if seen.len() < min_required {
        return Err(OrgQuorumError::QuorumInsufficient(format!(
            "got {} valid signatures, need >= {min_required}",
            seen.len()
        )));
    }
    Ok(seen.len())
}

/// Verifies envelope headers, epochs, payload bounds, and `2-of-3` Ed25519 signatures for [`OrgMdmEnvelopeV2`].
pub fn verify_org_mdm_v2_signatures(
    env: &OrgMdmEnvelopeV2,
    root: &OrgQuorumTrustRoot,
    min_policy_epoch: u64,
) -> Result<(), OrgQuorumError> {
    if env.schema_ver != 2 {
        return Err(OrgQuorumError::InvalidField(
            "OrgMdmEnvelopeV2 schema_ver must equal 2".to_owned(),
        ));
    }
    validate_safe_ident("org_scope", &env.org_scope, false)?;
    if env.signer_set_epoch != root.signer_set_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "signer_set_epoch {} != pinned {}",
            env.signer_set_epoch, root.signer_set_epoch
        )));
    }
    if env.policy_epoch < min_policy_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "policy_epoch {} < active {}",
            env.policy_epoch, min_policy_epoch
        )));
    }
    if env.not_after_ns <= 0 {
        return Err(OrgQuorumError::InvalidField(
            "not_after_ns must be positive".to_owned(),
        ));
    }
    if env.max_wall_ns == 0 {
        return Err(OrgQuorumError::InvalidField(
            "max_wall_ns must be greater than zero".to_owned(),
        ));
    }
    if env.cedar_payload.len() > MAX_ORG_MDM_V2_CEDAR_BYTES {
        return Err(OrgQuorumError::InvalidField(format!(
            "cedar_payload exceeds {MAX_ORG_MDM_V2_CEDAR_BYTES} bytes"
        )));
    }
    let msg = org_mdm_v2_signing_bytes(env);
    let _ = verify_distinct_threshold(&msg, &env.signatures, root, 2)?;
    Ok(())
}

/// Verifies a `1-of-3` emergency freeze frame with strict selector-scope allowlist.
pub fn verify_org_freeze_v1(
    frame: &EmergencyFreezeFrameV1,
    root: &OrgQuorumTrustRoot,
    min_policy_epoch: u64,
) -> Result<(), OrgQuorumError> {
    if frame.schema_ver != 1 {
        return Err(OrgQuorumError::InvalidField(
            "EmergencyFreezeFrameV1 schema_ver must equal 1".to_owned(),
        ));
    }
    validate_safe_ident("org_scope", &frame.org_scope, false)?;
    if frame.signer_set_epoch != root.signer_set_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "signer_set_epoch {} != pinned {}",
            frame.signer_set_epoch, root.signer_set_epoch
        )));
    }
    if frame.policy_epoch < min_policy_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "freeze policy_epoch {} < active {}",
            frame.policy_epoch, min_policy_epoch
        )));
    }
    if !ALLOWED_FREEZE_SCOPES.contains(&frame.selector_scope.as_str()) {
        return Err(OrgQuorumError::InvalidField(format!(
            "selector_scope '{}' is not allowed",
            frame.selector_scope
        )));
    }
    let allow_empty_val = frame.selector_scope == "global";
    validate_safe_ident("selector_value", &frame.selector_value, allow_empty_val)?;
    if frame.issued_ns <= 0 {
        return Err(OrgQuorumError::InvalidField(
            "freeze issued_ns must be positive".to_owned(),
        ));
    }
    if frame.expires_ns <= frame.issued_ns {
        return Err(OrgQuorumError::InvalidField(
            "freeze expires_ns must exceed issued_ns".to_owned(),
        ));
    }
    let msg = org_freeze_v1_signing_bytes(frame);
    verify_one_sig(&msg, &frame.signature, root)
}

/// Verifies a `2-of-3` request to clear a sticky emergency freeze.
pub fn verify_org_freeze_clear_v1(
    req: &OrgFreezeClearReq,
    root: &OrgQuorumTrustRoot,
    active_freeze_epoch: u64,
) -> Result<(), OrgQuorumError> {
    if req.schema_ver != 1 {
        return Err(OrgQuorumError::InvalidField(
            "OrgFreezeClearReq schema_ver must equal 1".to_owned(),
        ));
    }
    validate_safe_ident("org_scope", &req.org_scope, false)?;
    if req.signer_set_epoch != root.signer_set_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "signer_set_epoch {} != pinned {}",
            req.signer_set_epoch, root.signer_set_epoch
        )));
    }
    if req.clear_epoch < active_freeze_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "clear_epoch {} < active_freeze_epoch {}",
            req.clear_epoch, active_freeze_epoch
        )));
    }
    if req.issued_ns <= 0 {
        return Err(OrgQuorumError::InvalidField(
            "clear issued_ns must be positive".to_owned(),
        ));
    }
    let msg = org_freeze_clear_v1_signing_bytes(req);
    verify_distinct_threshold(&msg, &req.signatures, root, 2)?;
    Ok(())
}

/// Verifies single-key quorum rotation (`2-of-3` requires `48 h` cool-down; `3-of-3` is immediate).
pub fn verify_org_quorum_rotate_v1(
    req: &OrgQuorumRotateReq,
    root: &OrgQuorumTrustRoot,
    now_ns: i64,
) -> Result<OrgQuorumRotationOutcome, OrgQuorumError> {
    if req.schema_ver != 1 {
        return Err(OrgQuorumError::InvalidField(
            "OrgQuorumRotateReq schema_ver must equal 1".to_owned(),
        ));
    }
    validate_safe_ident("org_scope", &req.org_scope, false)?;
    let expected_epoch = root
        .signer_set_epoch
        .checked_add(1)
        .ok_or_else(|| OrgQuorumError::Rollback("signer_set_epoch overflow".to_owned()))?;
    if req.signer_set_epoch != expected_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "signer_set_epoch {} != expected {expected_epoch}",
            req.signer_set_epoch
        )));
    }
    if !root.keys.contains_key(&req.remove_key_id) {
        return Err(OrgQuorumError::InvalidField(format!(
            "remove_key_id '{}' not found in trust root",
            req.remove_key_id
        )));
    }
    validate_safe_ident("add_key_id", &req.add_key_id, false)?;
    let new_vk_bytes =
        decode_hex_lower_fixed::<32>("add_verifying_key_hex", &req.add_verifying_key_hex)?;
    parse_strong_verifying_key(&new_vk_bytes, "add_verifying_key_hex")
        .map_err(OrgQuorumError::InvalidField)?;
    if req.remove_key_id == req.add_key_id
        && root.keys.get(&req.remove_key_id) == Some(&new_vk_bytes)
    {
        return Err(OrgQuorumError::InvalidField(
            "rotation must change key_id or verifying key".to_owned(),
        ));
    }

    let mut next_keys = root.keys.clone();
    next_keys.remove(&req.remove_key_id);
    if next_keys.contains_key(&req.add_key_id) {
        return Err(OrgQuorumError::InvalidField(format!(
            "add_key_id '{}' duplicates a remaining signer",
            req.add_key_id
        )));
    }
    if next_keys.values().any(|k| k == &new_vk_bytes) {
        return Err(OrgQuorumError::InvalidField(
            "add_verifying_key_hex duplicates a remaining signer key".to_owned(),
        ));
    }
    next_keys.insert(req.add_key_id.clone(), new_vk_bytes);

    let msg = org_quorum_rotate_v1_signing_bytes(req);
    let valid_count = verify_distinct_threshold(&msg, &req.signatures, root, 2)?;
    let immediate = valid_count >= 3;
    if !immediate {
        let min_effective = now_ns.checked_add(ORG_QUORUM_COOLDOWN_NS).ok_or_else(|| {
            OrgQuorumError::InvalidField("cooldown timestamp overflow".to_owned())
        })?;
        if req.effective_after_ns < min_effective {
            return Err(OrgQuorumError::CooldownRequired(format!(
                "effective_after_ns {} < required {min_effective}",
                req.effective_after_ns
            )));
        }
    }

    Ok(OrgQuorumRotationOutcome {
        next_root: OrgQuorumTrustRoot {
            signer_set_epoch: expected_epoch,
            keys: next_keys,
        },
        immediate,
        effective_after_ns: req.effective_after_ns,
    })
}

/// Validates an [`OrgQuorumTrustRoot`] against size, identifier, and Ed25519 key-strength rules.
pub fn validate_org_quorum_trust_root(root: &OrgQuorumTrustRoot) -> Result<(), OrgQuorumError> {
    if root.keys.is_empty() {
        return Err(OrgQuorumError::InvalidField(
            "trust root keys must not be empty".to_owned(),
        ));
    }
    if root.keys.len() > MAX_QUORUM_SIGNATURES {
        return Err(OrgQuorumError::InvalidField(format!(
            "trust root keys exceed {MAX_QUORUM_SIGNATURES} entries"
        )));
    }
    let mut seen_vks: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (key_id, bytes) in &root.keys {
        validate_safe_ident("key_id", key_id, false)?;
        parse_strong_verifying_key(bytes, "verifying_key").map_err(OrgQuorumError::InvalidField)?;
        if !seen_vks.insert(*bytes) {
            return Err(OrgQuorumError::DuplicateSigner(format!(
                "duplicate verifying key in trust root for '{key_id}'"
            )));
        }
    }
    Ok(())
}

/// Verifies a signed [`SpendLeaseV1`] against a pinned [`OrgQuorumTrustRoot`] at `now_ns`.
pub fn verify_spend_lease_v1(
    lease: &SpendLeaseV1,
    root: &OrgQuorumTrustRoot,
    now_ns: i64,
) -> Result<(), OrgQuorumError> {
    validate_org_quorum_trust_root(root)?;
    if lease.schema_ver != SPEND_LEASE_V1_SCHEMA_VER {
        return Err(OrgQuorumError::InvalidField(format!(
            "SpendLeaseV1 schema_ver must equal {SPEND_LEASE_V1_SCHEMA_VER}"
        )));
    }
    if !is_canonical_lowercase_uuid(&lease.lease_id) {
        return Err(OrgQuorumError::InvalidField(
            "lease_id must be a canonical lowercase UUID".to_owned(),
        ));
    }
    validate_safe_ident("org_scope", &lease.org_scope, false)?;
    validate_safe_ident("principal_scope", &lease.principal_scope, false)?;
    if let Some(cost_center) = &lease.cost_center {
        validate_safe_ident("cost_center", cost_center, false)?;
    }
    if lease.signer_set_epoch < root.signer_set_epoch {
        return Err(OrgQuorumError::Rollback(format!(
            "signer_set_epoch {} < pinned {}",
            lease.signer_set_epoch, root.signer_set_epoch
        )));
    }
    if lease.signer_set_epoch > root.signer_set_epoch {
        return Err(OrgQuorumError::InvalidField(format!(
            "signer_set_epoch {} > pinned {}",
            lease.signer_set_epoch, root.signer_set_epoch
        )));
    }
    if lease.budget_micro_usd == 0 {
        return Err(OrgQuorumError::InvalidField(
            "budget_micro_usd must be greater than zero".to_owned(),
        ));
    }
    if let Some(max_req) = lease.max_request_micro_usd
        && (max_req == 0 || max_req > lease.budget_micro_usd)
    {
        return Err(OrgQuorumError::InvalidField(
            "max_request_micro_usd must be in 1..=budget_micro_usd".to_owned(),
        ));
    }
    if lease.issued_ns <= 0 {
        return Err(OrgQuorumError::InvalidField(
            "issued_ns must be positive".to_owned(),
        ));
    }
    if lease.expires_ns <= lease.issued_ns {
        return Err(OrgQuorumError::InvalidField(
            "expires_ns must exceed issued_ns".to_owned(),
        ));
    }
    if lease.expires_ns.saturating_sub(lease.issued_ns) > MAX_SPEND_LEASE_TTL_NS {
        return Err(OrgQuorumError::InvalidField(format!(
            "spend lease TTL exceeds {MAX_SPEND_LEASE_TTL_NS} ns"
        )));
    }
    if now_ns <= 0 {
        return Err(OrgQuorumError::InvalidField(
            "now_ns must be positive".to_owned(),
        ));
    }
    if now_ns > lease.expires_ns {
        return Err(OrgQuorumError::InvalidField(format!(
            "spend lease '{}' expired at {}",
            lease.lease_id, lease.expires_ns
        )));
    }
    if now_ns < lease.issued_ns.saturating_sub(SPEND_LEASE_CLOCK_SKEW_NS) {
        return Err(OrgQuorumError::InvalidField(format!(
            "spend lease '{}' is not valid yet (issued_ns={})",
            lease.lease_id, lease.issued_ns
        )));
    }
    let msg = spend_lease_v1_signing_bytes(lease);
    verify_one_sig(&msg, &lease.signature, root)
}

/// Evaluates dual-anchor offline lease status with sticky freeze precedence (`SEAM-03`).
pub fn evaluate_org_lease(
    state: &OrgLeaseState,
    wall_now_ns: i64,
    last_seen_wall_ns: i64,
    skew_budget_ns: i64,
) -> OrgLeaseGraceMode {
    if state.freeze_active {
        return OrgLeaseGraceMode::Frozen;
    }
    let backwards_jump = wall_now_ns < last_seen_wall_ns.saturating_sub(skew_budget_ns.max(0));
    if backwards_jump
        || wall_now_ns > state.not_after_ns
        || state.elapsed_wall_ns > state.max_wall_ns
    {
        return OrgLeaseGraceMode::GraceTightened;
    }
    OrgLeaseGraceMode::Active
}
