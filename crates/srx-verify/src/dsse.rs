//! Offline `in-toto` v1 + byte-exact `DSSE` v1.0 proof bundles (`V-INV-14`, `V-INV-15`, `V-INV-21`, `V-TEST-22`).

use crate::engine::is_valid_rfc3339_utc;
use crate::gates::verify_trust_root;
use crate::types::{AttestationRecord, SupplyChainError, TrustRoot, VerifyReport};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{Disposition, VerifyLane, is_invisible_format as is_bidi_override};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Current [`OfflineProofBundle`] schema version.
pub const OFFLINE_BUNDLE_SCHEMA_VERSION: u32 = 1;
/// Canonical `in-toto` Statement v1 `_type` identifier.
pub const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
/// Canonical `DSSE` `payloadType` for `in-toto` JSON statements.
pub const IN_TOTO_DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// Sharbh verification predicate type URI.
pub const SHARBH_VERIFY_PREDICATE_V1: &str = "https://sharbh.dev/attestation/verify/v1";
/// Maximum decoded `DSSE` payload byte size (`1 MiB`).
pub const MAX_DSSE_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Maximum serialized [`OfflineProofBundle`] JSON input size (`2 MiB`).
pub const MAX_BUNDLE_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Maximum signatures permitted inside one `DSSE` envelope.
pub const MAX_DSSE_SIGNATURES: usize = 32;
/// Maximum nonces retained by [`NonceReplayStore`].
pub const MAX_REPLAY_NONCES: usize = 65_536;

const MAX_REPLAY_NONCE_BYTES: usize = 128;
const MAX_ARTIFACT_NAME_BYTES: usize = 512;
const NORMALIZED_FORBIDDEN_METADATA_KEYS: &[&str] = &[
    "prompt",
    "secret",
    "apikey",
    "password",
    "privatekey",
    "bearer",
    "authtoken",
    "accesstoken",
    "refreshtoken",
];

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
const FORBIDDEN_METADATA_VALUES: &[&str] = &[
    "sk-",
    "ghp_",
    "AKIA",
    "BEGIN PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "SRX-PQC-SK1:",
];

/// Subject entry inside an `in-toto` v1 statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

/// Sanitized Sharbh verification predicate embedded in an `in-toto` v1 statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationPredicate {
    pub change_id_hex: String,
    pub tree_oid_hex: String,
    pub lane: VerifyLane,
    pub disposition: Disposition,
    pub eval_utc: String,
    pub replay_nonce: String,
    pub findings_count: usize,
    pub metadata: BTreeMap<String, String>,
}

/// `in-toto` v1 statement (`https://in-toto.io/Statement/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: VerificationPredicate,
}

/// Detached signature entry inside a `DSSE` v1.0 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

/// `DSSE` v1.0 envelope carrying an unparsed Base64 payload and detached signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

/// Portable offline proof bundle exported with zero raw prompts (`V-INV-14`, `V-INV-15`, `V-INV-21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineProofBundle {
    pub schema_version: u32,
    pub trust_root: TrustRoot,
    pub envelope: DsseEnvelope,
    pub offline_only: bool,
}

/// Bounded single-use nonce store rejecting replayed attestations (`V-TEST-22`).
#[derive(Debug, Clone)]
pub struct NonceReplayStore {
    seen: BTreeSet<String>,
    order: VecDeque<String>,
    cap: usize,
}

impl Default for NonceReplayStore {
    fn default() -> Self {
        Self::new(MAX_REPLAY_NONCES)
    }
}

impl NonceReplayStore {
    /// Creates a bounded replay store clamped to `1..=MAX_REPLAY_NONCES`.
    pub fn new(cap: usize) -> Self {
        Self {
            seen: BTreeSet::new(),
            order: VecDeque::new(),
            cap: cap.clamp(1, MAX_REPLAY_NONCES),
        }
    }

    /// Returns `true` if `nonce` is currently tracked as used.
    pub fn contains(&self, nonce: &str) -> bool {
        self.seen.contains(nonce)
    }

    /// Returns the number of tracked nonces.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns `true` when no nonces are tracked.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Rejects duplicate nonces and records new ones, evicting the oldest entry at capacity.
    pub fn check_and_record(&mut self, nonce: &str) -> Result<(), SupplyChainError> {
        validate_replay_nonce(nonce)?;
        if self.seen.contains(nonce) {
            return Err(SupplyChainError::ReplayDetected(nonce.to_owned()));
        }
        if self.order.len() >= self.cap
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        let owned = nonce.to_owned();
        self.order.push_back(owned.clone());
        self.seen.insert(owned);
        Ok(())
    }
}

/// Encodes `input` using standard RFC 4648 Base64 with `=` padding.
pub fn encode_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(ALPHABET[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn b64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_bounded(input: &str, max_decoded: usize) -> Result<Vec<u8>, SupplyChainError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(SupplyChainError::SignatureInvalid(
            "invalid base64 length".to_owned(),
        ));
    }
    let pad = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    let decoded_len = (bytes.len() / 4)
        .checked_mul(3)
        .and_then(|n| n.checked_sub(pad))
        .ok_or_else(|| SupplyChainError::SignatureInvalid("base64 length overflow".to_owned()))?;
    if decoded_len > max_decoded {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "base64 payload exceeds {max_decoded} bytes"
        )));
    }
    let mut out = Vec::with_capacity(decoded_len);
    let quad_count = bytes.len() / 4;
    for (idx, q) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == quad_count;
        let v0 = b64_value(q[0]).ok_or_else(|| {
            SupplyChainError::SignatureInvalid("invalid base64 character".to_owned())
        })?;
        let v1 = b64_value(q[1]).ok_or_else(|| {
            SupplyChainError::SignatureInvalid("invalid base64 character".to_owned())
        })?;
        if q[2] == b'=' {
            if !is_last || q[3] != b'=' {
                return Err(SupplyChainError::SignatureInvalid(
                    "misplaced base64 padding".to_owned(),
                ));
            }
            if (v1 & 0x0f) != 0 {
                return Err(SupplyChainError::SignatureInvalid(
                    "non-canonical base64 padding bits".to_owned(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if q[3] == b'=' {
            if !is_last {
                return Err(SupplyChainError::SignatureInvalid(
                    "misplaced base64 padding".to_owned(),
                ));
            }
            let v2 = b64_value(q[2]).ok_or_else(|| {
                SupplyChainError::SignatureInvalid("invalid base64 character".to_owned())
            })?;
            if (v2 & 0x03) != 0 {
                return Err(SupplyChainError::SignatureInvalid(
                    "non-canonical base64 padding bits".to_owned(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64_value(q[2]).ok_or_else(|| {
                SupplyChainError::SignatureInvalid("invalid base64 character".to_owned())
            })?;
            let v3 = b64_value(q[3]).ok_or_else(|| {
                SupplyChainError::SignatureInvalid("invalid base64 character".to_owned())
            })?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Ok(out)
}

/// Strictly decodes standard RFC 4648 Base64 bounded to [`MAX_DSSE_PAYLOAD_BYTES`].
pub fn decode_base64_strict(input: &str) -> Result<Vec<u8>, SupplyChainError> {
    decode_base64_bounded(input, MAX_DSSE_PAYLOAD_BYTES)
}

/// Computes the exact `DSSE` v1.0 Pre-Authentication Encoding (`PAE`).
pub fn dsse_pae(payload_type: &str, payload_bytes: &[u8]) -> Vec<u8> {
    let type_len = payload_type.len().to_string();
    let body_len = payload_bytes.len().to_string();
    let total =
        7 + type_len.len() + 1 + payload_type.len() + 1 + body_len.len() + 1 + payload_bytes.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(type_len.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(body_len.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_bytes);
    out
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn validate_replay_nonce(nonce: &str) -> Result<(), SupplyChainError> {
    if nonce.is_empty() || nonce.len() > MAX_REPLAY_NONCE_BYTES {
        return Err(SupplyChainError::SignatureInvalid(
            "replay nonce length must be 1..=128 bytes".to_owned(),
        ));
    }
    if !nonce.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(SupplyChainError::SignatureInvalid(
            "replay nonce must contain ASCII graphic characters only".to_owned(),
        ));
    }
    Ok(())
}

fn validate_no_raw_prompts_or_secrets(
    metadata: &BTreeMap<String, String>,
) -> Result<(), SupplyChainError> {
    let matcher = LinearSecretMatcher::default();
    for (k, v) in metadata {
        if k.chars().any(srx_proto::is_invisible_or_control)
            || v.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err(SupplyChainError::SignatureInvalid(
                "control or Unicode BiDi character forbidden in bundle metadata".to_owned(),
            ));
        }
        let norm_k: String = k
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        for forbidden in NORMALIZED_FORBIDDEN_METADATA_KEYS {
            if norm_k.contains(forbidden) {
                return Err(SupplyChainError::SignatureInvalid(format!(
                    "forbidden metadata key containing '{forbidden}'"
                )));
            }
        }
        for forbidden in FORBIDDEN_METADATA_VALUES {
            if v.contains(forbidden) {
                return Err(SupplyChainError::SignatureInvalid(format!(
                    "forbidden secret material detected in metadata key '{k}'"
                )));
            }
        }
        if matches!(matcher.scan(k.as_bytes()), ScrubStatus::SecretFound { .. })
            || matches!(matcher.scan(v.as_bytes()), ScrubStatus::SecretFound { .. })
        {
            return Err(SupplyChainError::SignatureInvalid(
                "secret pattern matched in bundle metadata".to_owned(),
            ));
        }
    }
    Ok(())
}

fn index_trust_root_signers(
    trust_root: &TrustRoot,
) -> Result<BTreeMap<&str, (&str, &[u8])>, SupplyChainError> {
    let mut map: BTreeMap<&str, (&str, &[u8])> = BTreeMap::new();
    for signer in &trust_root.signers {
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
        {
            return Err(SupplyChainError::SignatureInvalid(
                "trust root signer entry has empty, untrimmed, or unsafe key_id, principal_nfc, or public_key_bytes"
                    .to_owned(),
            ));
        }
        if map
            .insert(
                signer.key_id.as_str(),
                (signer.principal_nfc.as_str(), &signer.public_key_bytes),
            )
            .is_some()
        {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate trust root signer key_id {}",
                signer.key_id
            )));
        }
    }
    Ok(map)
}

/// Exports a signed offline `in-toto` v1 + `DSSE` v1.0 proof bundle from a [`VerifyReport`].
pub fn export_offline_proof_bundle(
    report: &VerifyReport,
    artifact_name: &str,
    artifact_sha256: [u8; 32],
    replay_nonce: &str,
    trust_root: TrustRoot,
    signers: &[(&str, &SigningKey)],
) -> Result<OfflineProofBundle, SupplyChainError> {
    if artifact_name.trim().is_empty()
        || artifact_name.trim() != artifact_name
        || artifact_name.len() > MAX_ARTIFACT_NAME_BYTES
        || artifact_name
            .chars()
            .any(srx_proto::is_invisible_or_control)
    {
        return Err(SupplyChainError::SignatureInvalid(
            "artifact_name must be 1..=512 trimmed bytes and free of control/invisible characters"
                .to_owned(),
        ));
    }
    validate_replay_nonce(replay_nonce)?;
    if !is_valid_rfc3339_utc(&report.envelope.eval_utc) {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "invalid eval_utc timestamp: {}",
            report.envelope.eval_utc
        )));
    }
    validate_no_raw_prompts_or_secrets(&report.metadata)?;
    if signers.is_empty() || signers.len() > MAX_DSSE_SIGNATURES {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "signer count must be 1..={MAX_DSSE_SIGNATURES}"
        )));
    }

    let known = index_trust_root_signers(&trust_root)?;
    let mut seen_key_ids: BTreeSet<&str> = BTreeSet::new();
    for &(key_id, sk) in signers {
        if !seen_key_ids.insert(key_id) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate signing key_id {key_id}"
            )));
        }
        if trust_root.revoked_key_ids.contains(key_id) {
            return Err(SupplyChainError::RevokedSigner(key_id.to_owned()));
        }
        let Some(&(_principal, expected_pk)) = known.get(key_id) else {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "signing key_id {key_id} absent from trust root"
            )));
        };
        if sk.verifying_key().to_bytes().as_slice() != expected_pk {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "signing key bytes mismatch trust root entry {key_id}"
            )));
        }
    }

    let mut digest_map = BTreeMap::new();
    digest_map.insert("sha256".to_owned(), encode_hex_lower(&artifact_sha256));
    let statement = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
        subject: vec![InTotoSubject {
            name: artifact_name.to_owned(),
            digest: digest_map,
        }],
        predicate_type: SHARBH_VERIFY_PREDICATE_V1.to_owned(),
        predicate: VerificationPredicate {
            change_id_hex: encode_hex_lower(&report.envelope.change_id.0),
            tree_oid_hex: encode_hex_lower(&report.envelope.tree_oid.bytes),
            lane: report.lane,
            disposition: srx_policy::release::cap_disposition(report.disposition),
            eval_utc: report.envelope.eval_utc.clone(),
            replay_nonce: replay_nonce.to_owned(),
            findings_count: report.findings.len(),
            metadata: report.metadata.clone(),
        },
    };

    let payload_bytes = serde_json::to_vec(&statement).map_err(|e| {
        SupplyChainError::SignatureInvalid(format!("serialize in-toto statement: {e}"))
    })?;
    if payload_bytes.len() > MAX_DSSE_PAYLOAD_BYTES {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "in-toto statement exceeds {MAX_DSSE_PAYLOAD_BYTES} bytes"
        )));
    }

    let pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, &payload_bytes);
    let mut signatures = Vec::with_capacity(signers.len());
    for &(key_id, sk) in signers {
        let sig = sk.sign(&pae);
        signatures.push(DsseSignature {
            keyid: key_id.to_owned(),
            sig: encode_base64(&sig.to_bytes()),
        });
    }

    Ok(OfflineProofBundle {
        schema_version: OFFLINE_BUNDLE_SCHEMA_VERSION,
        trust_root,
        envelope: DsseEnvelope {
            payload_type: IN_TOTO_DSSE_PAYLOAD_TYPE.to_owned(),
            payload: encode_base64(&payload_bytes),
            signatures,
        },
        offline_only: true,
    })
}

/// Exports a signed offline proof bundle serialized as JSON bytes.
pub fn export_offline_proof_bundle_json(
    report: &VerifyReport,
    artifact_name: &str,
    artifact_sha256: [u8; 32],
    replay_nonce: &str,
    trust_root: TrustRoot,
    signers: &[(&str, &SigningKey)],
) -> Result<Vec<u8>, SupplyChainError> {
    let bundle = export_offline_proof_bundle(
        report,
        artifact_name,
        artifact_sha256,
        replay_nonce,
        trust_root,
        signers,
    )?;
    serde_json::to_vec(&bundle).map_err(|e| {
        SupplyChainError::SignatureInvalid(format!("serialize offline proof bundle: {e}"))
    })
}

/// Verifies an [`OfflineProofBundle`] over exact decoded payload bytes without re-serialization.
pub fn verify_offline_proof_bundle(
    bundle: &OfflineProofBundle,
    expected_artifact_sha256: [u8; 32],
    last_seen_trust_root_version: u64,
    now_ns: i64,
    airgap_local: bool,
    allow_online_tlog: bool,
    replay_store: &mut NonceReplayStore,
) -> Result<AttestationRecord, SupplyChainError> {
    if airgap_local && (allow_online_tlog || !bundle.offline_only) {
        return Err(SupplyChainError::NetworkForbiddenInAirgap);
    }
    if bundle.schema_version != OFFLINE_BUNDLE_SCHEMA_VERSION {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "unsupported bundle schema_version {}",
            bundle.schema_version
        )));
    }
    if bundle.envelope.payload_type != IN_TOTO_DSSE_PAYLOAD_TYPE {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "unexpected DSSE payloadType {}",
            bundle.envelope.payload_type
        )));
    }
    if bundle.envelope.signatures.is_empty()
        || bundle.envelope.signatures.len() > MAX_DSSE_SIGNATURES
    {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "signature count must be 1..={MAX_DSSE_SIGNATURES}"
        )));
    }

    let payload_bytes = decode_base64_bounded(&bundle.envelope.payload, MAX_DSSE_PAYLOAD_BYTES)?;
    // Verify signatures strictly over exact decoded bytes before parsing JSON (V-INV-15, V-TEST-22).
    let pae = dsse_pae(&bundle.envelope.payload_type, &payload_bytes);
    let known = index_trust_root_signers(&bundle.trust_root)?;

    let mut seen_key_ids: BTreeSet<&str> = BTreeSet::new();
    let mut verified_key_ids: Vec<String> = Vec::with_capacity(bundle.envelope.signatures.len());
    let mut verified_principals: BTreeSet<String> = BTreeSet::new();

    for entry in &bundle.envelope.signatures {
        if !seen_key_ids.insert(entry.keyid.as_str()) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate signature keyid {}",
                entry.keyid
            )));
        }
        if bundle.trust_root.revoked_key_ids.contains(&entry.keyid) {
            return Err(SupplyChainError::RevokedSigner(entry.keyid.clone()));
        }
        let Some(&(principal, pk_bytes)) = known.get(entry.keyid.as_str()) else {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "unknown signer keyid {}",
                entry.keyid
            )));
        };
        let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
            SupplyChainError::SignatureInvalid(format!(
                "ed25519 public key for {} must be 32 bytes",
                entry.keyid
            ))
        })?;
        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| {
            SupplyChainError::SignatureInvalid(format!("invalid ed25519 public key: {e}"))
        })?;
        if vk.is_weak() {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "weak ed25519 public key for {}",
                entry.keyid
            )));
        }
        let sig_bytes = decode_base64_bounded(&entry.sig, 64)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            SupplyChainError::SignatureInvalid(format!(
                "ed25519 signature for {} must be 64 bytes",
                entry.keyid
            ))
        })?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&pae, &sig).map_err(|e| {
            SupplyChainError::SignatureInvalid(format!(
                "DSSE signature mismatch for {}: {e}",
                entry.keyid
            ))
        })?;
        verified_key_ids.push(entry.keyid.clone());
        verified_principals.insert(principal.to_owned());
    }

    verify_trust_root(
        &bundle.trust_root,
        last_seen_trust_root_version,
        now_ns,
        &verified_key_ids,
    )?;

    let statement: InTotoStatement = serde_json::from_slice(&payload_bytes).map_err(|e| {
        SupplyChainError::SignatureInvalid(format!("invalid in-toto statement json: {e}"))
    })?;
    if statement.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "unexpected in-toto _type {}",
            statement.statement_type
        )));
    }
    if statement.predicate_type != SHARBH_VERIFY_PREDICATE_V1 {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "unexpected predicateType {}",
            statement.predicate_type
        )));
    }
    if !is_valid_rfc3339_utc(&statement.predicate.eval_utc) {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "invalid eval_utc in statement: {}",
            statement.predicate.eval_utc
        )));
    }
    validate_replay_nonce(&statement.predicate.replay_nonce)?;
    validate_no_raw_prompts_or_secrets(&statement.predicate.metadata)?;

    let expected_hex = encode_hex_lower(&expected_artifact_sha256);
    let subject_matches = statement.subject.iter().any(|s| {
        s.digest
            .get("sha256")
            .is_some_and(|h| ct_eq_bytes(h.as_bytes(), expected_hex.as_bytes()))
    });
    if !subject_matches {
        return Err(SupplyChainError::SignatureInvalid(
            "statement subject sha256 does not match expected artifact".to_owned(),
        ));
    }

    // Record nonce only after all cryptographic and policy checks succeed.
    replay_store.check_and_record(&statement.predicate.replay_nonce)?;

    let signer_identity = verified_principals
        .into_iter()
        .collect::<Vec<_>>()
        .join(",");
    Ok(AttestationRecord {
        artifact_sha256: expected_artifact_sha256,
        predicate_type: statement.predicate_type,
        signer_identity,
        trust_root_version: bundle.trust_root.version,
        verified_ns: now_ns,
        eval_utc: statement.predicate.eval_utc,
        offline_verified: true,
    })
}

/// Parses and verifies a JSON-encoded [`OfflineProofBundle`].
pub fn verify_offline_proof_bundle_json(
    bundle_json: &[u8],
    expected_artifact_sha256: [u8; 32],
    last_seen_trust_root_version: u64,
    now_ns: i64,
    airgap_local: bool,
    allow_online_tlog: bool,
    replay_store: &mut NonceReplayStore,
) -> Result<AttestationRecord, SupplyChainError> {
    if bundle_json.len() > MAX_BUNDLE_JSON_BYTES {
        return Err(SupplyChainError::SignatureInvalid(
            "offline proof bundle JSON exceeds size cap".to_owned(),
        ));
    }
    let bundle: OfflineProofBundle = serde_json::from_slice(bundle_json).map_err(|e| {
        SupplyChainError::SignatureInvalid(format!("invalid offline proof bundle json: {e}"))
    })?;
    verify_offline_proof_bundle(
        &bundle,
        expected_artifact_sha256,
        last_seen_trust_root_version,
        now_ns,
        airgap_local,
        allow_online_tlog,
        replay_store,
    )
}

/// Sharbh release attestation predicate type URI (`t-v10-sbom-release-attest`).
pub const SHARBH_RELEASE_PREDICATE_V1: &str = "https://sharbh.dev/attestation/release/v1";

/// One release artifact filename and lowercase SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseArtifactDigest {
    pub name: String,
    pub sha256_hex: String,
}

/// Release attestation predicate binding version, CycloneDX 1.6 SBOM, `about.toml`, and artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAttestationPredicate {
    pub version: String,
    pub sbom_sha256_hex: String,
    pub about_spdx_verified: bool,
    pub sigstore_bundle_digest: Option<String>,
    pub artifacts: Vec<ReleaseArtifactDigest>,
    pub eval_utc: String,
    pub replay_nonce: String,
}

/// `in-toto` Statement v1 carrying a [`ReleaseAttestationPredicate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseInTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: ReleaseAttestationPredicate,
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_safe_artifact_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= MAX_ARTIFACT_NAME_BYTES
        && !name.starts_with('/')
        && !name.starts_with('\\')
        && !name.chars().any(|c| c.is_control() || is_bidi_override(c))
        && !name.split(['/', '\\']).any(|seg| seg == "..")
}

/// Signs an offline `DSSE`/`in-toto` release attestation bundle binding SBOM and artifact digests.
pub fn export_release_attestation_bundle_json(
    predicate: &ReleaseAttestationPredicate,
    trust_root: &TrustRoot,
    signers: &[(&str, &SigningKey)],
) -> Result<String, SupplyChainError> {
    if predicate.version.trim().is_empty()
        || predicate
            .version
            .chars()
            .any(|c| c.is_control() || is_bidi_override(c))
    {
        return Err(SupplyChainError::SignatureInvalid(
            "release version must be non-empty".to_owned(),
        ));
    }
    if !is_valid_sha256_hex(&predicate.sbom_sha256_hex) {
        return Err(SupplyChainError::SignatureInvalid(
            "sbom_sha256_hex must be 64 hex chars".to_owned(),
        ));
    }
    if !predicate.about_spdx_verified {
        return Err(SupplyChainError::SignatureInvalid(
            "about.toml SPDX attribution must be verified before release attestation".to_owned(),
        ));
    }
    if let Some(ref sig_hex) = predicate.sigstore_bundle_digest
        && !is_valid_sha256_hex(sig_hex)
    {
        return Err(SupplyChainError::SignatureInvalid(
            "sigstore_bundle_digest must be 64 hex chars".to_owned(),
        ));
    }
    if predicate.artifacts.is_empty() {
        return Err(SupplyChainError::SignatureInvalid(
            "release attestation requires at least one artifact digest".to_owned(),
        ));
    }
    if !is_valid_rfc3339_utc(&predicate.eval_utc) {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "invalid release eval_utc: {}",
            predicate.eval_utc
        )));
    }
    validate_replay_nonce(&predicate.replay_nonce)?;

    let mut seen_art_names: BTreeSet<&str> = BTreeSet::new();
    let mut normalized_artifacts = Vec::with_capacity(predicate.artifacts.len());
    for art in &predicate.artifacts {
        if !is_safe_artifact_name(&art.name) || !is_valid_sha256_hex(&art.sha256_hex) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "invalid release artifact entry '{}'",
                art.name
            )));
        }
        if !seen_art_names.insert(art.name.as_str()) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate release artifact entry '{}'",
                art.name
            )));
        }
        normalized_artifacts.push(ReleaseArtifactDigest {
            name: art.name.clone(),
            sha256_hex: art.sha256_hex.to_ascii_lowercase(),
        });
    }
    normalized_artifacts.sort_by(|a, b| a.name.cmp(&b.name));

    let sbom_hex = predicate.sbom_sha256_hex.to_ascii_lowercase();
    let mut subjects = Vec::with_capacity(normalized_artifacts.len() + 1);
    let mut sbom_digest = BTreeMap::new();
    sbom_digest.insert("sha256".to_owned(), sbom_hex.clone());
    subjects.push(InTotoSubject {
        name: format!("sharbh-v{}.cdx.json", predicate.version),
        digest: sbom_digest,
    });
    for art in &normalized_artifacts {
        let mut d = BTreeMap::new();
        d.insert("sha256".to_owned(), art.sha256_hex.clone());
        subjects.push(InTotoSubject {
            name: art.name.clone(),
            digest: d,
        });
    }
    subjects.sort_by(|a, b| a.name.cmp(&b.name));

    let stmt = ReleaseInTotoStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
        subject: subjects,
        predicate_type: SHARBH_RELEASE_PREDICATE_V1.to_owned(),
        predicate: ReleaseAttestationPredicate {
            version: predicate.version.clone(),
            sbom_sha256_hex: sbom_hex,
            about_spdx_verified: true,
            sigstore_bundle_digest: predicate
                .sigstore_bundle_digest
                .as_deref()
                .map(str::to_ascii_lowercase),
            artifacts: normalized_artifacts,
            eval_utc: predicate.eval_utc.clone(),
            replay_nonce: predicate.replay_nonce.clone(),
        },
    };
    let payload_bytes = serde_json::to_vec(&stmt).map_err(|e| {
        SupplyChainError::SignatureInvalid(format!("serialize release in-toto statement: {e}"))
    })?;
    if payload_bytes.len() > MAX_DSSE_PAYLOAD_BYTES {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "release in-toto statement exceeds {MAX_DSSE_PAYLOAD_BYTES} bytes"
        )));
    }
    if signers.is_empty() || signers.len() > MAX_DSSE_SIGNATURES {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "signer count must be 1..={MAX_DSSE_SIGNATURES}"
        )));
    }

    let known = index_trust_root_signers(trust_root)?;
    let pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, &payload_bytes);
    let mut seen_key_ids: BTreeSet<&str> = BTreeSet::new();
    let mut signatures = Vec::with_capacity(signers.len());
    for &(key_id, sk) in signers {
        if !seen_key_ids.insert(key_id) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate signing key_id {key_id}"
            )));
        }
        if trust_root.revoked_key_ids.contains(key_id) {
            return Err(SupplyChainError::RevokedSigner(key_id.to_owned()));
        }
        let Some(&(_principal, expected_pk)) = known.get(key_id) else {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "signing key_id {key_id} absent from trust root"
            )));
        };
        if sk.verifying_key().to_bytes().as_slice() != expected_pk {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "signing key bytes mismatch trust root entry {key_id}"
            )));
        }
        let sig = sk.sign(&pae);
        signatures.push(DsseSignature {
            keyid: key_id.to_owned(),
            sig: encode_base64(&sig.to_bytes()),
        });
    }

    let bundle = OfflineProofBundle {
        schema_version: OFFLINE_BUNDLE_SCHEMA_VERSION,
        trust_root: trust_root.clone(),
        envelope: DsseEnvelope {
            payload_type: IN_TOTO_DSSE_PAYLOAD_TYPE.to_owned(),
            payload: encode_base64(&payload_bytes),
            signatures,
        },
        offline_only: true,
    };
    serde_json::to_string_pretty(&bundle).map_err(|e| {
        SupplyChainError::SignatureInvalid(format!("serialize release attestation bundle: {e}"))
    })
}

/// Verifies an offline release `DSSE`/`in-toto` attestation bundle against expected SBOM and
/// artifact SHA-256 digests, trust root quorum, and single-use replay nonces.
pub fn verify_release_attestation_bundle_json(
    bundle_json: &[u8],
    expected_sbom_sha256: &str,
    expected_artifacts: &[ReleaseArtifactDigest],
    replay_store: &mut NonceReplayStore,
    now_ns: i64,
) -> Result<ReleaseAttestationPredicate, SupplyChainError> {
    if bundle_json.len() > MAX_BUNDLE_JSON_BYTES {
        return Err(SupplyChainError::SignatureInvalid(
            "release attestation bundle JSON exceeds size cap".to_owned(),
        ));
    }
    if !is_valid_sha256_hex(expected_sbom_sha256) {
        return Err(SupplyChainError::SignatureInvalid(
            "expected_sbom_sha256 must be 64 hex chars".to_owned(),
        ));
    }
    let bundle: OfflineProofBundle = serde_json::from_slice(bundle_json).map_err(|e| {
        SupplyChainError::SignatureInvalid(format!("invalid release attestation JSON: {e}"))
    })?;
    if !bundle.offline_only {
        return Err(SupplyChainError::NetworkForbiddenInAirgap);
    }
    if bundle.schema_version != OFFLINE_BUNDLE_SCHEMA_VERSION {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "unsupported bundle schema_version {}",
            bundle.schema_version
        )));
    }
    if bundle.envelope.payload_type != IN_TOTO_DSSE_PAYLOAD_TYPE {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "unexpected DSSE payloadType {}",
            bundle.envelope.payload_type
        )));
    }
    if bundle.envelope.signatures.is_empty()
        || bundle.envelope.signatures.len() > MAX_DSSE_SIGNATURES
    {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "signature count must be 1..={MAX_DSSE_SIGNATURES}"
        )));
    }

    let payload_bytes = decode_base64_bounded(&bundle.envelope.payload, MAX_DSSE_PAYLOAD_BYTES)?;
    let pae = dsse_pae(&bundle.envelope.payload_type, &payload_bytes);
    let known = index_trust_root_signers(&bundle.trust_root)?;

    let mut seen_key_ids: BTreeSet<&str> = BTreeSet::new();
    let mut verified_key_ids: Vec<String> = Vec::with_capacity(bundle.envelope.signatures.len());
    for entry in &bundle.envelope.signatures {
        if !seen_key_ids.insert(entry.keyid.as_str()) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate signature keyid {}",
                entry.keyid
            )));
        }
        if bundle.trust_root.revoked_key_ids.contains(&entry.keyid) {
            return Err(SupplyChainError::RevokedSigner(entry.keyid.clone()));
        }
        let Some(&(_principal, pk_bytes)) = known.get(entry.keyid.as_str()) else {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "unknown signer keyid {}",
                entry.keyid
            )));
        };
        let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
            SupplyChainError::SignatureInvalid("ed25519 public key must be 32 bytes".to_owned())
        })?;
        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| {
            SupplyChainError::SignatureInvalid(format!("invalid ed25519 public key: {e}"))
        })?;
        if vk.is_weak() {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "weak ed25519 public key for {}",
                entry.keyid
            )));
        }
        let sig_bytes = decode_base64_bounded(&entry.sig, 64)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            SupplyChainError::SignatureInvalid("ed25519 signature must be 64 bytes".to_owned())
        })?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&pae, &sig).map_err(|e| {
            SupplyChainError::SignatureInvalid(format!(
                "DSSE signature mismatch for {}: {e}",
                entry.keyid
            ))
        })?;
        verified_key_ids.push(entry.keyid.clone());
    }

    verify_trust_root(&bundle.trust_root, 0, now_ns, &verified_key_ids)?;

    let stmt: ReleaseInTotoStatement = serde_json::from_slice(&payload_bytes).map_err(|e| {
        SupplyChainError::SignatureInvalid(format!("invalid release in-toto statement: {e}"))
    })?;
    if stmt.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "unexpected in-toto _type {}",
            stmt.statement_type
        )));
    }
    if stmt.predicate_type != SHARBH_RELEASE_PREDICATE_V1 {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "unexpected predicateType {}",
            stmt.predicate_type
        )));
    }
    if !stmt.predicate.about_spdx_verified {
        return Err(SupplyChainError::SignatureInvalid(
            "release attestation lacks verified about.toml SPDX flag".to_owned(),
        ));
    }
    if !is_valid_rfc3339_utc(&stmt.predicate.eval_utc) {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "invalid eval_utc: {}",
            stmt.predicate.eval_utc
        )));
    }
    validate_replay_nonce(&stmt.predicate.replay_nonce)?;

    let expected_sbom = expected_sbom_sha256.to_ascii_lowercase();
    let stmt_sbom_lower = stmt.predicate.sbom_sha256_hex.to_ascii_lowercase();
    if !is_valid_sha256_hex(&stmt_sbom_lower)
        || !ct_eq_bytes(stmt_sbom_lower.as_bytes(), expected_sbom.as_bytes())
    {
        return Err(SupplyChainError::SignatureInvalid(
            "release attestation SBOM SHA-256 mismatch".to_owned(),
        ));
    }

    let mut subject_map: BTreeMap<&str, String> = BTreeMap::new();
    for subj in &stmt.subject {
        if let Some(hex) = subj.digest.get("sha256")
            && is_valid_sha256_hex(hex)
            && subject_map
                .insert(subj.name.as_str(), hex.to_ascii_lowercase())
                .is_some()
        {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate in-toto subject entry '{}'",
                subj.name
            )));
        }
    }
    let sbom_subject_ok = subject_map
        .values()
        .any(|h| ct_eq_bytes(h.as_bytes(), expected_sbom.as_bytes()));
    if !sbom_subject_ok {
        return Err(SupplyChainError::SignatureInvalid(
            "release attestation in-toto subject missing SBOM SHA-256".to_owned(),
        ));
    }

    let mut actual_map: BTreeMap<&str, String> = BTreeMap::new();
    for art in &stmt.predicate.artifacts {
        if !is_safe_artifact_name(&art.name) || !is_valid_sha256_hex(&art.sha256_hex) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "invalid release artifact entry '{}'",
                art.name
            )));
        }
        if actual_map
            .insert(art.name.as_str(), art.sha256_hex.to_ascii_lowercase())
            .is_some()
        {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate release artifact entry '{}'",
                art.name
            )));
        }
    }
    for exp in expected_artifacts {
        if !is_valid_sha256_hex(&exp.sha256_hex) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "invalid expected artifact digest for '{}'",
                exp.name
            )));
        }
        let exp_hex = exp.sha256_hex.to_ascii_lowercase();
        match actual_map.get(exp.name.as_str()) {
            Some(act) if ct_eq_bytes(act.as_bytes(), exp_hex.as_bytes()) => {}
            Some(_) => {
                return Err(SupplyChainError::SignatureInvalid(format!(
                    "artifact digest mismatch in attestation for '{}'",
                    exp.name
                )));
            }
            None => {
                return Err(SupplyChainError::SignatureInvalid(format!(
                    "artifact '{}' missing from release attestation",
                    exp.name
                )));
            }
        }
        let subj_ok = subject_map
            .get(exp.name.as_str())
            .is_some_and(|h| ct_eq_bytes(h.as_bytes(), exp_hex.as_bytes()));
        if !subj_ok {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "artifact '{}' missing or mismatched in in-toto subject",
                exp.name
            )));
        }
    }

    // Record nonce only after signature, trust root, SBOM, and artifact checks pass.
    replay_store.check_and_record(&stmt.predicate.replay_nonce)?;
    Ok(stmt.predicate)
}

#[cfg(test)]
mod dsse_hardening_tests {
    use super::*;

    #[test]
    fn bidi_and_safe_artifact_guards_block_unicode_tags_and_fillers() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{180E}',
            '\u{200B}',
            '\u{FEFF}',
            '\u{E0061}',
        ] {
            assert!(is_bidi_override(ch));
        }
        assert!(!is_safe_artifact_name("sharbh\u{E0061}.tar.gz"));
        assert!(!is_safe_artifact_name("sharbh\u{202E}.tar.gz"));
        assert!(!is_safe_artifact_name("../escape.tar.gz"));
        assert!(is_safe_artifact_name("sharbh-0.1.0-linux-x86_64.tar.gz"));

        assert!(ct_eq_bytes(b"abcdef", b"abcdef"));
        assert!(!ct_eq_bytes(b"abcdef", b"abcdeg"));
        assert!(!ct_eq_bytes(b"abc", b"abcd"));
    }

    #[test]
    fn export_release_attestation_rejects_duplicate_artifact_names() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes().to_vec();
        let trust_root = TrustRoot {
            version: 1,
            not_before_ns: 0,
            expires_ns: 2_000_000_000_000_000_000,
            quorum_m: 1,
            signers: vec![crate::types::TrustRootSigner {
                key_id: "k1".to_owned(),
                principal_nfc: "rel@sharbh.dev".to_owned(),
                public_key_bytes: pk,
            }],
            revoked_key_ids: BTreeSet::new(),
        };
        let pred = ReleaseAttestationPredicate {
            version: "0.1.0".to_owned(),
            sbom_sha256_hex: "aa".repeat(32),
            about_spdx_verified: true,
            sigstore_bundle_digest: None,
            artifacts: vec![
                ReleaseArtifactDigest {
                    name: "srx.tar.gz".to_owned(),
                    sha256_hex: "bb".repeat(32),
                },
                ReleaseArtifactDigest {
                    name: "srx.tar.gz".to_owned(),
                    sha256_hex: "cc".repeat(32),
                },
            ],
            eval_utc: "2026-12-25T00:00:00Z".to_owned(),
            replay_nonce: "nonce-dup-1".to_owned(),
        };
        assert!(
            export_release_attestation_bundle_json(&pred, &trust_root, &[("k1", &sk)]).is_err()
        );
    }
}
