//! Clean-room pure-Rust offline Sigstore/Rekor `TrustedRoot` verifier (`FF-172`, `ADR-0015`).
//!
//! Verifies Ed25519 artifact signatures, canonical log-entry bindings, checkpoint signatures,
//! and RFC 6962 SHA-256 Merkle inclusion proofs without network access or extra crates.

use crate::is_invisible_format;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Schema version for offline Sigstore bundles and trusted roots.
pub const OFFLINE_SIGSTORE_SCHEMA_VERSION: u32 = 1;
/// Hard ceiling on RFC 6962 inclusion proof sibling hashes.
pub const MAX_SIGSTORE_PROOF_HASHES: usize = 64;
/// Hard ceiling on trusted signer identities in one offline trusted root.
pub const MAX_SIGSTORE_TRUSTED_SIGNERS: usize = 256;
/// Hard ceiling on serialized offline Sigstore bundle or root JSON files (`1 MiB`).
pub const MAX_SIGSTORE_BUNDLE_BYTES: usize = 1024 * 1024;
/// Domain separation prefix for Ed25519 artifact signatures.
pub const SIGSTORE_ARTIFACT_DOMAIN: &str = "sharbh-sigstore-artifact-v1";
/// Domain separation prefix for Ed25519 Rekor checkpoint signatures.
pub const REKOR_CHECKPOINT_DOMAIN: &str = "sharbh-rekor-checkpoint-v1";

const MAX_FIELD_BYTES: usize = 256;
const MAX_LOG_ENTRY_BYTES: usize = 16 * 1024;

/// Pinned signer identity entry inside an [`OfflineSigstoreTrustedRoot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedSignerIdentity {
    pub id: String,
    pub public_key_hex: String,
    pub valid_from_secs: Option<i64>,
    pub valid_until_secs: Option<i64>,
}

/// Offline transparency-log and signer trust anchor (`TrustedRoot`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineSigstoreTrustedRoot {
    pub schema_version: u32,
    pub tlog_id: String,
    pub tlog_origin: String,
    pub tlog_public_key_hex: String,
    pub signer_identities: Vec<TrustedSignerIdentity>,
}

/// RFC 6962 SHA-256 Merkle inclusion proof for one transparency-log entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RekorInclusionProof {
    pub log_index: u64,
    pub tree_size: u64,
    pub root_hash_hex: String,
    pub hashes_hex: Vec<String>,
}

/// Offline Sigstore/Rekor verification bundle paired with a plugin manifest digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineSigstoreBundle {
    pub schema_version: u32,
    pub tlog_id: String,
    pub signer_id: String,
    pub artifact_sha256_hex: String,
    pub artifact_signature_hex: String,
    pub integrated_time_secs: i64,
    pub log_entry_body_jcs: String,
    pub inclusion_proof: RekorInclusionProof,
    pub checkpoint_signature_hex: String,
}

/// Verified outcome emitted by [`verify_offline_sigstore_bundle`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedSigstoreBundle {
    pub signer_id: String,
    pub tlog_id: String,
    pub artifact_sha256_hex: String,
    pub log_index: u64,
    pub tree_size: u64,
    pub rekor_integrated_ns: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RekorLogEntryBody {
    artifact_sha256_hex: String,
    integrated_time_secs: i64,
    signer_id: String,
    tlog_id: String,
}

/// Error returned when an offline Sigstore/Rekor verification fails closed.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SigstoreError {
    #[error("unsupported offline Sigstore schema version: {0}")]
    InvalidSchema(u32),
    #[error("invalid Sigstore field: {0}")]
    InvalidField(String),
    #[error("untrusted signer identity: {0}")]
    UntrustedSigner(String),
    #[error("transparency log id mismatch: expected {expected}, actual {actual}")]
    TlogMismatch { expected: String, actual: String },
    #[error("signer identity not valid at integrated time {integrated_time_secs}")]
    SignerExpired { integrated_time_secs: i64 },
    #[error("artifact SHA-256 digest mismatch")]
    ArtifactDigestMismatch,
    #[error("invalid Ed25519 signature: {0}")]
    SignatureInvalid(&'static str),
    #[error("log entry body binding mismatch: {0}")]
    LogEntryBindingMismatch(String),
    #[error("RFC 6962 inclusion proof invalid: {0}")]
    InclusionProofInvalid(String),
}

fn has_unsafe_str(s: &str, max_bytes: usize) -> bool {
    s.is_empty()
        || s.len() > max_bytes
        || s.chars().any(|c| {
            c.is_control() || is_invisible_format(c) || matches!(c, '\u{E0000}'..='\u{E007F}')
        })
}

fn has_unsafe_ident(s: &str, max_bytes: usize) -> bool {
    has_unsafe_str(s, max_bytes) || s.trim() != s
}

fn is_lower_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Result<u8, SigstoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(SigstoreError::InvalidField(
            "expected lowercase hexadecimal characters".to_owned(),
        )),
    }
}

fn decode_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], SigstoreError> {
    if !is_lower_hex_len(s, N * 2) {
        return Err(SigstoreError::InvalidField(format!(
            "{label} must be {} lowercase hex characters",
            N * 2
        )));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn verifying_key_from_hex(hex: &str, label: &str) -> Result<VerifyingKey, SigstoreError> {
    let raw = decode_hex_fixed::<32>(hex, label)?;
    if raw == [0u8; 32] {
        return Err(SigstoreError::InvalidField(format!(
            "{label} must not be all-zero"
        )));
    }
    let vk = VerifyingKey::from_bytes(&raw)
        .map_err(|_| SigstoreError::InvalidField(format!("{label} is not a valid Ed25519 key")))?;
    if vk.is_weak() {
        return Err(SigstoreError::InvalidField(format!(
            "{label} is a weak small-order Ed25519 key"
        )));
    }
    Ok(vk)
}

fn signature_from_hex(hex: &str, label: &str) -> Result<Signature, SigstoreError> {
    let raw = decode_hex_fixed::<64>(hex, label)?;
    Ok(Signature::from_bytes(&raw))
}

/// Computes an RFC 6962 SHA-256 leaf hash (`SHA256(0x00 || leaf_bytes)`).
pub fn compute_rfc6962_leaf_hash(leaf_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf_bytes);
    h.finalize().into()
}

/// Computes an RFC 6962 SHA-256 internal node hash (`SHA256(0x01 || left || right)`).
pub fn compute_rfc6962_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn largest_pow2_lt(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

fn mth_hash(leaves: &[&[u8]]) -> [u8; 32] {
    match leaves.len() {
        1 => compute_rfc6962_leaf_hash(leaves[0]),
        n => {
            let k = largest_pow2_lt(n);
            let left = mth_hash(&leaves[..k]);
            let right = mth_hash(&leaves[k..]);
            compute_rfc6962_node_hash(&left, &right)
        }
    }
}

fn build_audit_path(m: usize, leaves: &[&[u8]], out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_pow2_lt(n);
    if m < k {
        build_audit_path(m, &leaves[..k], out);
        out.push(mth_hash(&leaves[k..]));
    } else {
        build_audit_path(m - k, &leaves[k..], out);
        out.push(mth_hash(&leaves[..k]));
    }
}

/// Computes the RFC 6962 SHA-256 Merkle tree root for a non-empty list of leaves.
pub fn compute_rfc6962_tree_root(leaves: &[&[u8]]) -> Result<[u8; 32], SigstoreError> {
    if leaves.is_empty() {
        return Err(SigstoreError::InclusionProofInvalid(
            "tree must contain at least one leaf".to_owned(),
        ));
    }
    Ok(mth_hash(leaves))
}

/// Builds an RFC 6962 SHA-256 Merkle inclusion proof for `leaves[log_index]`.
pub fn build_rfc6962_inclusion_proof(
    leaves: &[&[u8]],
    log_index: u64,
) -> Result<RekorInclusionProof, SigstoreError> {
    if leaves.is_empty() {
        return Err(SigstoreError::InclusionProofInvalid(
            "tree must contain at least one leaf".to_owned(),
        ));
    }
    let idx = usize::try_from(log_index).map_err(|_| {
        SigstoreError::InclusionProofInvalid("log_index exceeds platform usize".to_owned())
    })?;
    if idx >= leaves.len() {
        return Err(SigstoreError::InclusionProofInvalid(
            "log_index must be less than tree_size".to_owned(),
        ));
    }
    let mut path = Vec::new();
    build_audit_path(idx, leaves, &mut path);
    if path.len() > MAX_SIGSTORE_PROOF_HASHES {
        return Err(SigstoreError::InclusionProofInvalid(
            "inclusion proof exceeds MAX_SIGSTORE_PROOF_HASHES".to_owned(),
        ));
    }
    let root = mth_hash(leaves);
    Ok(RekorInclusionProof {
        log_index,
        tree_size: leaves.len() as u64,
        root_hash_hex: hex_encode(&root),
        hashes_hex: path.iter().map(|h| hex_encode(h)).collect(),
    })
}

/// Verifies an RFC 6962 §2.1.3 SHA-256 Merkle inclusion proof in constant time.
pub fn verify_rfc6962_inclusion_proof(
    leaf_bytes: &[u8],
    proof: &RekorInclusionProof,
) -> Result<(), SigstoreError> {
    if proof.tree_size == 0 {
        return Err(SigstoreError::InclusionProofInvalid(
            "tree_size must be greater than zero".to_owned(),
        ));
    }
    if proof.log_index >= proof.tree_size {
        return Err(SigstoreError::InclusionProofInvalid(
            "log_index must be less than tree_size".to_owned(),
        ));
    }
    if proof.hashes_hex.len() > MAX_SIGSTORE_PROOF_HASHES {
        return Err(SigstoreError::InclusionProofInvalid(
            "proof exceeds MAX_SIGSTORE_PROOF_HASHES".to_owned(),
        ));
    }
    let expected_root = decode_hex_fixed::<32>(&proof.root_hash_hex, "root_hash_hex")?;
    if expected_root == [0u8; 32] {
        return Err(SigstoreError::InclusionProofInvalid(
            "root_hash_hex must not be all-zero".to_owned(),
        ));
    }

    let mut fn_idx = proof.log_index;
    let mut sn = proof.tree_size - 1;
    let mut hash = compute_rfc6962_leaf_hash(leaf_bytes);

    for (i, sib_hex) in proof.hashes_hex.iter().enumerate() {
        if sn == 0 {
            return Err(SigstoreError::InclusionProofInvalid(format!(
                "unexpected extra sibling hash at index {i}"
            )));
        }
        let sibling = decode_hex_fixed::<32>(sib_hex, "hashes_hex entry")?;
        if (fn_idx & 1) == 1 || fn_idx == sn {
            hash = compute_rfc6962_node_hash(&sibling, &hash);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            hash = compute_rfc6962_node_hash(&hash, &sibling);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err(SigstoreError::InclusionProofInvalid(
            "inclusion proof ended before tree root".to_owned(),
        ));
    }
    if hash.ct_eq(&expected_root).unwrap_u8() != 1 {
        return Err(SigstoreError::InclusionProofInvalid(
            "computed root does not match checkpoint root".to_owned(),
        ));
    }
    Ok(())
}

/// Returns domain-separated signing bytes for an artifact SHA-256 digest.
pub fn sigstore_artifact_signing_bytes(artifact_sha256_hex: &str) -> Vec<u8> {
    format!("{SIGSTORE_ARTIFACT_DOMAIN}\n{artifact_sha256_hex}").into_bytes()
}

/// Returns domain-separated signing bytes for a Rekor transparency-log checkpoint.
pub fn rekor_checkpoint_signing_bytes(
    tlog_origin: &str,
    tree_size: u64,
    root_hash_hex: &str,
    integrated_time_secs: i64,
) -> Vec<u8> {
    format!("{REKOR_CHECKPOINT_DOMAIN}\n{tlog_origin}\n{tree_size}\n{root_hash_hex}\n{integrated_time_secs}")
        .into_bytes()
}

/// Returns deterministic sorted-key canonical JSON for a Rekor log entry body.
pub fn canonical_rekor_log_entry_jcs(
    tlog_id: &str,
    signer_id: &str,
    artifact_sha256_hex: &str,
    integrated_time_secs: i64,
) -> String {
    serde_json::json!({
        "artifact_sha256_hex": artifact_sha256_hex,
        "integrated_time_secs": integrated_time_secs,
        "signer_id": signer_id,
        "tlog_id": tlog_id,
    })
    .to_string()
}

/// Derives the 64-char lowercase hex Ed25519 verifying key from a non-zero 32-byte seed.
pub fn ed25519_public_key_hex(seed: &[u8; 32]) -> Result<String, SigstoreError> {
    if seed.iter().all(|&b| b == 0) {
        return Err(SigstoreError::InvalidField(
            "Ed25519 signing seed must not be all-zero".to_owned(),
        ));
    }
    let verifying_key = SigningKey::from_bytes(seed).verifying_key();
    Ok(hex_encode(&verifying_key.to_bytes()))
}

/// Signs an [`OfflineSigstoreBundle`] and builds its RFC 6962 inclusion proof.
#[allow(clippy::too_many_arguments)]
pub fn sign_offline_sigstore_bundle(
    tlog_id: &str,
    tlog_origin: &str,
    signer_id: &str,
    artifact_sha256_hex: &str,
    integrated_time_secs: i64,
    signer_seed: &[u8; 32],
    tlog_seed: &[u8; 32],
    peer_leaves: &[&[u8]],
    log_index: u64,
) -> Result<OfflineSigstoreBundle, SigstoreError> {
    if has_unsafe_ident(tlog_id, MAX_FIELD_BYTES)
        || has_unsafe_ident(tlog_origin, MAX_FIELD_BYTES)
        || tlog_origin.chars().any(char::is_whitespace)
        || has_unsafe_ident(signer_id, MAX_FIELD_BYTES)
    {
        return Err(SigstoreError::InvalidField(
            "tlog_id, tlog_origin, and signer_id must be safe trimmed non-empty strings".to_owned(),
        ));
    }
    if signer_seed.iter().all(|&b| b == 0) || tlog_seed.iter().all(|&b| b == 0) {
        return Err(SigstoreError::InvalidField(
            "Ed25519 signing seeds must not be all-zero".to_owned(),
        ));
    }
    if !is_lower_hex_len(artifact_sha256_hex, 64) {
        return Err(SigstoreError::InvalidField(
            "artifact_sha256_hex must be 64 lowercase hex characters".to_owned(),
        ));
    }
    if integrated_time_secs <= 0 || integrated_time_secs.checked_mul(1_000_000_000).is_none() {
        return Err(SigstoreError::InvalidField(
            "integrated_time_secs must be positive and fit in i64 nanoseconds".to_owned(),
        ));
    }
    let idx = usize::try_from(log_index).map_err(|_| {
        SigstoreError::InclusionProofInvalid("log_index exceeds platform usize".to_owned())
    })?;
    if idx > peer_leaves.len() {
        return Err(SigstoreError::InclusionProofInvalid(
            "log_index must be in 0..=peer_leaves.len()".to_owned(),
        ));
    }

    let log_entry_body_jcs = canonical_rekor_log_entry_jcs(
        tlog_id,
        signer_id,
        artifact_sha256_hex,
        integrated_time_secs,
    );
    let mut leaves: Vec<&[u8]> = Vec::with_capacity(peer_leaves.len() + 1);
    leaves.extend_from_slice(&peer_leaves[..idx]);
    leaves.push(log_entry_body_jcs.as_bytes());
    leaves.extend_from_slice(&peer_leaves[idx..]);
    let inclusion_proof = build_rfc6962_inclusion_proof(&leaves, log_index)?;

    let signer_key = SigningKey::from_bytes(signer_seed);
    let artifact_sig = signer_key.sign(&sigstore_artifact_signing_bytes(artifact_sha256_hex));

    let tlog_key = SigningKey::from_bytes(tlog_seed);
    let checkpoint_bytes = rekor_checkpoint_signing_bytes(
        tlog_origin,
        inclusion_proof.tree_size,
        &inclusion_proof.root_hash_hex,
        integrated_time_secs,
    );
    let checkpoint_sig = tlog_key.sign(&checkpoint_bytes);

    Ok(OfflineSigstoreBundle {
        schema_version: OFFLINE_SIGSTORE_SCHEMA_VERSION,
        tlog_id: tlog_id.to_owned(),
        signer_id: signer_id.to_owned(),
        artifact_sha256_hex: artifact_sha256_hex.to_owned(),
        artifact_signature_hex: hex_encode(&artifact_sig.to_bytes()),
        integrated_time_secs,
        log_entry_body_jcs,
        inclusion_proof,
        checkpoint_signature_hex: hex_encode(&checkpoint_sig.to_bytes()),
    })
}

/// Verifies an [`OfflineSigstoreBundle`] against a pinned [`OfflineSigstoreTrustedRoot`].
///
/// Checks schema version, signer allowlist and validity window, optional expected artifact
/// digest, Ed25519 artifact signature, canonical log-entry bindings, Ed25519 checkpoint
/// signature, and RFC 6962 SHA-256 Merkle inclusion proof.
pub fn verify_offline_sigstore_bundle(
    bundle: &OfflineSigstoreBundle,
    root: &OfflineSigstoreTrustedRoot,
    expected_artifact_sha256_hex: Option<&str>,
) -> Result<VerifiedSigstoreBundle, SigstoreError> {
    if bundle.schema_version != OFFLINE_SIGSTORE_SCHEMA_VERSION {
        return Err(SigstoreError::InvalidSchema(bundle.schema_version));
    }
    if root.schema_version != OFFLINE_SIGSTORE_SCHEMA_VERSION {
        return Err(SigstoreError::InvalidSchema(root.schema_version));
    }
    if has_unsafe_ident(&root.tlog_id, MAX_FIELD_BYTES)
        || has_unsafe_ident(&root.tlog_origin, MAX_FIELD_BYTES)
        || root.tlog_origin.chars().any(char::is_whitespace)
        || has_unsafe_ident(&bundle.tlog_id, MAX_FIELD_BYTES)
        || has_unsafe_ident(&bundle.signer_id, MAX_FIELD_BYTES)
        || has_unsafe_str(&bundle.log_entry_body_jcs, MAX_LOG_ENTRY_BYTES)
    {
        return Err(SigstoreError::InvalidField(
            "bundle or root contains empty, padded, oversized, control, or invisible field"
                .to_owned(),
        ));
    }
    if root.signer_identities.len() > MAX_SIGSTORE_TRUSTED_SIGNERS {
        return Err(SigstoreError::InvalidField(
            "trusted root exceeds MAX_SIGSTORE_TRUSTED_SIGNERS".to_owned(),
        ));
    }
    let tlog_vk = verifying_key_from_hex(&root.tlog_public_key_hex, "tlog_public_key_hex")?;
    let tlog_pk_bytes = tlog_vk.to_bytes();
    let mut seen_signers = BTreeSet::new();
    let mut seen_signer_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut matched_signer: Option<(&TrustedSignerIdentity, VerifyingKey)> = None;
    for entry in &root.signer_identities {
        if has_unsafe_ident(&entry.id, MAX_FIELD_BYTES) {
            return Err(SigstoreError::InvalidField(
                "trusted root signer id is empty, padded, oversized, or unsafe".to_owned(),
            ));
        }
        if !seen_signers.insert(entry.id.as_str()) {
            return Err(SigstoreError::InvalidField(format!(
                "duplicate signer identity '{}' in trusted root",
                entry.id
            )));
        }
        let vk = verifying_key_from_hex(&entry.public_key_hex, "signer public_key_hex")?;
        let vk_bytes = vk.to_bytes();
        if vk_bytes == tlog_pk_bytes {
            return Err(SigstoreError::InvalidField(
                "signer public key must be distinct from transparency log key".to_owned(),
            ));
        }
        if !seen_signer_keys.insert(vk_bytes) {
            return Err(SigstoreError::InvalidField(
                "duplicate signer public key in trusted root".to_owned(),
            ));
        }
        if let Some(from) = entry.valid_from_secs
            && from <= 0
        {
            return Err(SigstoreError::InvalidField(
                "signer valid_from_secs must be positive".to_owned(),
            ));
        }
        if let Some(until) = entry.valid_until_secs
            && until <= 0
        {
            return Err(SigstoreError::InvalidField(
                "signer valid_until_secs must be positive".to_owned(),
            ));
        }
        if let (Some(from), Some(until)) = (entry.valid_from_secs, entry.valid_until_secs)
            && from > until
        {
            return Err(SigstoreError::InvalidField(
                "signer valid_from_secs exceeds valid_until_secs".to_owned(),
            ));
        }
        if entry.id == bundle.signer_id {
            matched_signer = Some((entry, vk));
        }
    }
    if bundle.integrated_time_secs <= 0 {
        return Err(SigstoreError::InvalidField(
            "integrated_time_secs must be positive".to_owned(),
        ));
    }
    let rekor_integrated_ns = bundle
        .integrated_time_secs
        .checked_mul(1_000_000_000)
        .ok_or_else(|| {
            SigstoreError::InvalidField("integrated_time_secs overflows i64 ns".to_owned())
        })?;
    if bundle.tlog_id != root.tlog_id {
        return Err(SigstoreError::TlogMismatch {
            expected: root.tlog_id.clone(),
            actual: bundle.tlog_id.clone(),
        });
    }

    let (signer, signer_vk) =
        matched_signer.ok_or_else(|| SigstoreError::UntrustedSigner(bundle.signer_id.clone()))?;
    if let Some(from) = signer.valid_from_secs
        && bundle.integrated_time_secs < from
    {
        return Err(SigstoreError::SignerExpired {
            integrated_time_secs: bundle.integrated_time_secs,
        });
    }
    if let Some(until) = signer.valid_until_secs
        && bundle.integrated_time_secs > until
    {
        return Err(SigstoreError::SignerExpired {
            integrated_time_secs: bundle.integrated_time_secs,
        });
    }

    let artifact_digest = decode_hex_fixed::<32>(&bundle.artifact_sha256_hex, "artifact_sha256")?;
    if artifact_digest == [0u8; 32] {
        return Err(SigstoreError::InvalidField(
            "artifact_sha256_hex must not be all-zero".to_owned(),
        ));
    }
    if let Some(exp_hex) = expected_artifact_sha256_hex {
        let exp_digest = decode_hex_fixed::<32>(exp_hex, "expected_artifact_sha256")?;
        if artifact_digest.ct_eq(&exp_digest).unwrap_u8() != 1 {
            return Err(SigstoreError::ArtifactDigestMismatch);
        }
    }

    let artifact_sig =
        signature_from_hex(&bundle.artifact_signature_hex, "artifact_signature_hex")?;
    signer_vk
        .verify_strict(
            &sigstore_artifact_signing_bytes(&bundle.artifact_sha256_hex),
            &artifact_sig,
        )
        .map_err(|_| SigstoreError::SignatureInvalid("artifact signature failed"))?;

    let entry: RekorLogEntryBody =
        serde_json::from_str(&bundle.log_entry_body_jcs).map_err(|e| {
            SigstoreError::LogEntryBindingMismatch(format!("invalid log entry JSON: {e}"))
        })?;
    if entry.tlog_id != bundle.tlog_id
        || entry.signer_id != bundle.signer_id
        || entry.artifact_sha256_hex != bundle.artifact_sha256_hex
        || entry.integrated_time_secs != bundle.integrated_time_secs
    {
        return Err(SigstoreError::LogEntryBindingMismatch(
            "log entry fields do not match bundle metadata".to_owned(),
        ));
    }
    let expected_jcs = canonical_rekor_log_entry_jcs(
        &bundle.tlog_id,
        &bundle.signer_id,
        &bundle.artifact_sha256_hex,
        bundle.integrated_time_secs,
    );
    if bundle.log_entry_body_jcs != expected_jcs {
        return Err(SigstoreError::LogEntryBindingMismatch(
            "log_entry_body_jcs is not in canonical JCS form".to_owned(),
        ));
    }

    if bundle.inclusion_proof.tree_size == 0
        || bundle.inclusion_proof.log_index >= bundle.inclusion_proof.tree_size
    {
        return Err(SigstoreError::InclusionProofInvalid(
            "inclusion proof tree_size or log_index out of bounds".to_owned(),
        ));
    }
    let _ = decode_hex_fixed::<32>(&bundle.inclusion_proof.root_hash_hex, "root_hash_hex")?;

    let checkpoint_sig =
        signature_from_hex(&bundle.checkpoint_signature_hex, "checkpoint_signature_hex")?;
    let checkpoint_bytes = rekor_checkpoint_signing_bytes(
        &root.tlog_origin,
        bundle.inclusion_proof.tree_size,
        &bundle.inclusion_proof.root_hash_hex,
        bundle.integrated_time_secs,
    );
    tlog_vk
        .verify_strict(&checkpoint_bytes, &checkpoint_sig)
        .map_err(|_| SigstoreError::SignatureInvalid("checkpoint signature failed"))?;

    verify_rfc6962_inclusion_proof(
        bundle.log_entry_body_jcs.as_bytes(),
        &bundle.inclusion_proof,
    )?;

    Ok(VerifiedSigstoreBundle {
        signer_id: bundle.signer_id.clone(),
        tlog_id: bundle.tlog_id.clone(),
        artifact_sha256_hex: bundle.artifact_sha256_hex.clone(),
        log_index: bundle.inclusion_proof.log_index,
        tree_size: bundle.inclusion_proof.tree_size,
        rekor_integrated_ns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_root_and_seeds() -> (OfflineSigstoreTrustedRoot, [u8; 32], [u8; 32]) {
        let signer_seed = [0x11u8; 32];
        let tlog_seed = [0x22u8; 32];
        let signer_pk = SigningKey::from_bytes(&signer_seed).verifying_key();
        let tlog_pk = SigningKey::from_bytes(&tlog_seed).verifying_key();
        let root = OfflineSigstoreTrustedRoot {
            schema_version: OFFLINE_SIGSTORE_SCHEMA_VERSION,
            tlog_id: "rekor-local-1".to_owned(),
            tlog_origin: "rekor.sharbh.test".to_owned(),
            tlog_public_key_hex: hex_encode(&tlog_pk.to_bytes()),
            signer_identities: vec![TrustedSignerIdentity {
                id: "release@sharbh.test".to_owned(),
                public_key_hex: hex_encode(&signer_pk.to_bytes()),
                valid_from_secs: Some(1_700_000_000),
                valid_until_secs: Some(1_800_000_000),
            }],
        };
        (root, signer_seed, tlog_seed)
    }

    #[test]
    fn rfc6962_inclusion_proofs_verify_for_all_indices_across_tree_sizes()
    -> Result<(), SigstoreError> {
        for size in [1usize, 2, 3, 4, 5, 7, 8] {
            let owned: Vec<Vec<u8>> = (0..size)
                .map(|i| format!("leaf-{size}-{i}").into_bytes())
                .collect();
            let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
            let root = compute_rfc6962_tree_root(&refs)?;
            for idx in 0..size {
                let proof = build_rfc6962_inclusion_proof(&refs, idx as u64)?;
                assert_eq!(proof.root_hash_hex, hex_encode(&root));
                verify_rfc6962_inclusion_proof(refs[idx], &proof)?;
                // Wrong leaf fails closed.
                assert!(matches!(
                    verify_rfc6962_inclusion_proof(b"forged-leaf", &proof),
                    Err(SigstoreError::InclusionProofInvalid(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn offline_sigstore_bundle_verifies_and_rejects_tampering() -> Result<(), SigstoreError> {
        let (root, signer_seed, tlog_seed) = test_root_and_seeds();
        let artifact_sha = "cd".repeat(32);
        let integrated = 1_750_000_000i64;
        let peers: [&[u8]; 4] = [b"p0", b"p1", b"p2", b"p3"];
        let bundle = sign_offline_sigstore_bundle(
            &root.tlog_id,
            &root.tlog_origin,
            "release@sharbh.test",
            &artifact_sha,
            integrated,
            &signer_seed,
            &tlog_seed,
            &peers,
            2,
        )?;

        let ok = verify_offline_sigstore_bundle(&bundle, &root, Some(&artifact_sha))?;
        assert_eq!(ok.signer_id, "release@sharbh.test");
        assert_eq!(ok.log_index, 2);
        assert_eq!(ok.tree_size, 5);
        assert_eq!(ok.rekor_integrated_ns, integrated * 1_000_000_000);

        // Tampered artifact signature.
        let mut bad_art_sig = bundle.clone();
        bad_art_sig.artifact_signature_hex = "00".repeat(64);
        assert!(matches!(
            verify_offline_sigstore_bundle(&bad_art_sig, &root, Some(&artifact_sha)),
            Err(SigstoreError::SignatureInvalid(_))
        ));

        // Tampered checkpoint signature.
        let mut bad_cp = bundle.clone();
        bad_cp.checkpoint_signature_hex = "ff".repeat(64);
        assert!(matches!(
            verify_offline_sigstore_bundle(&bad_cp, &root, Some(&artifact_sha)),
            Err(SigstoreError::SignatureInvalid(_))
        ));

        // Mismatched integrated_time_secs vs leaf JSON.
        let mut bad_time = bundle.clone();
        bad_time.integrated_time_secs -= 100;
        assert!(matches!(
            verify_offline_sigstore_bundle(&bad_time, &root, Some(&artifact_sha)),
            Err(SigstoreError::LogEntryBindingMismatch(_))
        ));

        // Tampered sibling hash.
        let mut bad_sib = bundle.clone();
        bad_sib.inclusion_proof.hashes_hex[0] = "aa".repeat(32);
        assert!(matches!(
            verify_offline_sigstore_bundle(&bad_sib, &root, Some(&artifact_sha)),
            Err(SigstoreError::InclusionProofInvalid(_))
        ));

        // Extra sibling hash with freshly re-signed checkpoint rejected by RFC 6962 walk.
        let mut extra_proof = bundle.inclusion_proof.clone();
        extra_proof.hashes_hex.push("aa".repeat(32));
        assert!(matches!(
            verify_rfc6962_inclusion_proof(bundle.log_entry_body_jcs.as_bytes(), &extra_proof),
            Err(SigstoreError::InclusionProofInvalid(_))
        ));

        // Missing sibling hash rejected.
        let mut short_proof = bundle.inclusion_proof.clone();
        short_proof.hashes_hex.pop();
        assert!(matches!(
            verify_rfc6962_inclusion_proof(bundle.log_entry_body_jcs.as_bytes(), &short_proof),
            Err(SigstoreError::InclusionProofInvalid(_))
        ));

        // Mismatched expected artifact digest.
        assert!(matches!(
            verify_offline_sigstore_bundle(&bundle, &root, Some(&"ef".repeat(32))),
            Err(SigstoreError::ArtifactDigestMismatch)
        ));

        // Untrusted signer.
        let mut bad_root = root.clone();
        bad_root.signer_identities.clear();
        assert!(matches!(
            verify_offline_sigstore_bundle(&bundle, &bad_root, Some(&artifact_sha)),
            Err(SigstoreError::UntrustedSigner(_))
        ));

        // Expired signer window.
        let mut expired_root = root.clone();
        expired_root.signer_identities[0].valid_until_secs = Some(integrated - 1);
        assert!(matches!(
            verify_offline_sigstore_bundle(&bundle, &expired_root, Some(&artifact_sha)),
            Err(SigstoreError::SignerExpired { .. })
        ));

        // BiDi override control character rejected.
        let mut bidi_bundle = bundle;
        bidi_bundle.signer_id.push('\u{202E}');
        assert!(matches!(
            verify_offline_sigstore_bundle(&bidi_bundle, &root, Some(&artifact_sha)),
            Err(SigstoreError::InvalidField(_))
        ));
        Ok(())
    }

    #[test]
    fn offline_sigstore_rejects_weak_keys_duplicates_windows_and_non_canonical_jcs()
    -> Result<(), SigstoreError> {
        let (root, signer_seed, tlog_seed) = test_root_and_seeds();
        let artifact_sha = "cd".repeat(32);
        let integrated = 1_750_000_000i64;
        let bundle = sign_offline_sigstore_bundle(
            &root.tlog_id,
            &root.tlog_origin,
            "release@sharbh.test",
            &artifact_sha,
            integrated,
            &signer_seed,
            &tlog_seed,
            &[],
            0,
        )?;

        // All-zero and small-order Ed25519 keys rejected in both tlog and signer positions.
        let weak_point_hex = format!("01{}", "00".repeat(31));
        for bad_key in ["00".repeat(32), weak_point_hex] {
            let mut bad_tlog = root.clone();
            bad_tlog.tlog_public_key_hex = bad_key.clone();
            assert!(matches!(
                verify_offline_sigstore_bundle(&bundle, &bad_tlog, Some(&artifact_sha)),
                Err(SigstoreError::InvalidField(_))
            ));
            let mut bad_signer = root.clone();
            bad_signer.signer_identities[0].public_key_hex = bad_key;
            assert!(matches!(
                verify_offline_sigstore_bundle(&bundle, &bad_signer, Some(&artifact_sha)),
                Err(SigstoreError::InvalidField(_))
            ));
        }

        // Duplicate signer identity rejected even when first entry matches.
        let mut dup_root = root.clone();
        let second = dup_root.signer_identities[0].clone();
        dup_root.signer_identities.push(second);
        assert!(matches!(
            verify_offline_sigstore_bundle(&bundle, &dup_root, Some(&artifact_sha)),
            Err(SigstoreError::InvalidField(_))
        ));

        // Non-positive and inverted validity windows rejected.
        for (from, until) in [
            (Some(0), None),
            (None, Some(0)),
            (Some(1_800_000_000), Some(1_700_000_000)),
        ] {
            let mut bad_win = root.clone();
            bad_win.signer_identities[0].valid_from_secs = from;
            bad_win.signer_identities[0].valid_until_secs = until;
            assert!(matches!(
                verify_offline_sigstore_bundle(&bundle, &bad_win, Some(&artifact_sha)),
                Err(SigstoreError::InvalidField(_))
            ));
        }

        // Padded identifiers and newline-bearing root_hash_hex rejected.
        let mut padded_root = root.clone();
        padded_root.tlog_id = " rekor-local-1".to_owned();
        assert!(matches!(
            verify_offline_sigstore_bundle(&bundle, &padded_root, Some(&artifact_sha)),
            Err(SigstoreError::InvalidField(_))
        ));
        let mut bad_root_hash = bundle.clone();
        bad_root_hash.inclusion_proof.root_hash_hex = format!("{}\n", "ab".repeat(31));
        assert!(matches!(
            verify_offline_sigstore_bundle(&bad_root_hash, &root, Some(&artifact_sha)),
            Err(SigstoreError::InvalidField(_))
        ));

        // Non-canonical JSON body rejected even with freshly signed checkpoint and valid proof.
        let non_canonical = format!(
            "{{\"tlog_id\":\"{}\",\"signer_id\":\"release@sharbh.test\",\"artifact_sha256_hex\":\"{artifact_sha}\",\"integrated_time_secs\":{integrated}}}",
            root.tlog_id
        );
        let non_canon_proof = build_rfc6962_inclusion_proof(&[non_canonical.as_bytes()], 0)?;
        let tlog_key = SigningKey::from_bytes(&tlog_seed);
        let non_canon_cp = tlog_key.sign(&rekor_checkpoint_signing_bytes(
            &root.tlog_origin,
            non_canon_proof.tree_size,
            &non_canon_proof.root_hash_hex,
            integrated,
        ));
        let mut non_canon_bundle = bundle;
        non_canon_bundle.log_entry_body_jcs = non_canonical;
        non_canon_bundle.inclusion_proof = non_canon_proof;
        non_canon_bundle.checkpoint_signature_hex = hex_encode(&non_canon_cp.to_bytes());
        assert!(matches!(
            verify_offline_sigstore_bundle(&non_canon_bundle, &root, Some(&artifact_sha)),
            Err(SigstoreError::LogEntryBindingMismatch(_))
        ));

        // All-zero seeds rejected by signer.
        let zero_seed = [0u8; 32];
        assert!(matches!(
            sign_offline_sigstore_bundle(
                &root.tlog_id,
                &root.tlog_origin,
                "release@sharbh.test",
                &artifact_sha,
                integrated,
                &zero_seed,
                &tlog_seed,
                &[],
                0,
            ),
            Err(SigstoreError::InvalidField(_))
        ));
        assert!(matches!(
            sign_offline_sigstore_bundle(
                &root.tlog_id,
                &root.tlog_origin,
                "release@sharbh.test",
                &artifact_sha,
                integrated,
                &signer_seed,
                &zero_seed,
                &[],
                0,
            ),
            Err(SigstoreError::InvalidField(_))
        ));
        Ok(())
    }

    #[test]
    fn ed25519_public_key_hex_rejects_zero_and_matches_verifying_key() -> Result<(), SigstoreError>
    {
        let zero_seed = [0u8; 32];
        assert!(matches!(
            ed25519_public_key_hex(&zero_seed),
            Err(SigstoreError::InvalidField(_))
        ));

        let seed = [0x11u8; 32];
        let expected = hex_encode(&SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let actual = ed25519_public_key_hex(&seed)?;
        assert_eq!(actual.len(), 64);
        assert_eq!(actual, expected);
        Ok(())
    }

    #[test]
    fn offline_sigstore_rejects_unicode_tags_shared_tlog_key_and_zero_digest()
    -> Result<(), SigstoreError> {
        let (root, signer_seed, tlog_seed) = test_root_and_seeds();
        let artifact_sha = "cd".repeat(32);
        let bundle = sign_offline_sigstore_bundle(
            &root.tlog_id,
            &root.tlog_origin,
            "release@sharbh.test",
            &artifact_sha,
            1_750_000_000,
            &signer_seed,
            &tlog_seed,
            &[],
            0,
        )?;

        let mut shared_root = root.clone();
        shared_root.signer_identities[0].public_key_hex = shared_root.tlog_public_key_hex.clone();
        assert!(matches!(
            verify_offline_sigstore_bundle(&bundle, &shared_root, Some(&artifact_sha)),
            Err(SigstoreError::InvalidField(_))
        ));

        let mut tagged_root = root;
        tagged_root.tlog_origin = "rekor.sharbh\u{E0001}.test".to_owned();
        assert!(matches!(
            verify_offline_sigstore_bundle(&bundle, &tagged_root, Some(&artifact_sha)),
            Err(SigstoreError::InvalidField(_))
        ));

        let mut zero_art = bundle;
        zero_art.artifact_sha256_hex = "00".repeat(32);
        let (clean_root, _, _) = test_root_and_seeds();
        assert!(matches!(
            verify_offline_sigstore_bundle(&zero_art, &clean_root, None),
            Err(SigstoreError::InvalidField(_))
        ));
        Ok(())
    }
}
