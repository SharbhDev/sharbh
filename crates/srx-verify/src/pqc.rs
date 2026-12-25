//! Track A `ADR-0010` detached hybrid PQC release manifest verification
//! (`id-MLDSA65-Ed25519-SHA512` strict AND-combiner + optional/required `SLH-DSA` slot + `G17.5`)
//! and deterministic `Bucket D` evaluators for `G17.2` and `G17.4`.

use crate::dsse::{NonceReplayStore, decode_base64_strict};
use crate::engine::is_valid_rfc3339_utc;
use crate::gates::verify_trust_root;
use crate::{
    CacheKey, FailureAttribution, SupplyChainError, TrustRoot, VerificationFinding, VerifyError,
    VerifyReport,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use srx_proto::{
    AssuranceRank, Bucket, BufferRev, ByteOffset, ByteSpan, ChangeId, ContentDigest, Disposition,
    EvidenceTier, Oid, ProtoVersion, Sha384Digest, Verdict, VerificationEnvelope,
    VerificationStatus, VerifyLane,
};
use std::collections::{BTreeMap, BTreeSet};

/// Schema identifier for detached hybrid PQC release manifests (`ADR-0010`).
pub const PQC_RELEASE_MANIFEST_SCHEMA_V1: &str = "sharbh.pqc-release-manifest/v1";
/// `draft-ietf-lamps-pq-composite-sigs` OID for `id-MLDSA65-Ed25519-SHA512` (`ADR-0010`).
pub const OID_MLDSA65_ED25519_SHA512: &str = "1.3.6.1.5.5.7.6.48";
/// Domain-separation label for `COMPSIG-MLDSA65-Ed25519-SHA512` (`ADR-0010`).
pub const COMPSIG_MLDSA65_ED25519_LABEL: &str = "COMPSIG-MLDSA65-Ed25519-SHA512";

/// FIPS 204 `ML-DSA-65` verification key length in bytes.
pub const MLDSA65_VK_BYTES: usize = 1_952;
/// FIPS 204 `ML-DSA-65` signature length in bytes.
pub const MLDSA65_SIG_BYTES: usize = 3_309;
/// Ed25519 verification key length in bytes.
pub const ED25519_VK_BYTES: usize = 32;
/// Ed25519 signature length in bytes.
pub const ED25519_SIG_BYTES: usize = 64;
/// Minimum FIPS 205 `SLH-DSA` signature length in bytes (`SLH-DSA-128s`).
pub const SLH_DSA_MIN_SIG_BYTES: usize = 7_856;
/// Minimum PQC envelope version enforced by `G17.5` anti-downgrade pinning.
pub const PQC_MIN_ENVELOPE_VERSION: u16 = 2;
/// Maximum artifacts accepted in a single hybrid release manifest.
pub const MAX_MANIFEST_ARTIFACTS: usize = 1_024;

/// Minimum `dudect` trace count required by `G17.2`.
pub const G17_2_DUDECT_MIN_TRACES: u64 = 1_000_000;
/// Exclusive upper bound on `|t| * 1000` (`|t| < 4.5`) required by `G17.2`.
pub const G17_2_DUDECT_MAX_ABS_T_MILLI: u32 = 4_500;
/// Maximum `RP2350` `CryptoArena` SRAM footprint in bytes (`24 KiB`, `G17.4`).
pub const G17_4_RP2350_MAX_SRAM_BYTES: u32 = 24 * 1024;
/// Maximum `RP2350` Flash footprint per ISA in bytes (`64 KiB`, `G17.4`).
pub const G17_4_RP2350_MAX_FLASH_BYTES: u32 = 64 * 1024;
/// Minimum `RP2350` soak duration in seconds (`1 h`, `G17.4`).
pub const G17_4_RP2350_MIN_SOAK_SECS: u64 = 3_600;

const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const MAX_CTX_BYTES: usize = 255;
const MAX_MANIFEST_REL_PATH_BYTES: usize = 1_024;
const MAX_MANIFEST_VERSION_BYTES: usize = 128;
const MAX_MANIFEST_ID_BYTES: usize = 256;
const MAX_SLH_PARAM_SET_BYTES: usize = 64;

fn is_unsafe_manifest_char(c: char) -> bool {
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

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

fn validate_manifest_text(
    field: &str,
    value: &str,
    max_len: usize,
    allow_empty: bool,
) -> Result<(), SupplyChainError> {
    if !allow_empty && value.is_empty() {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "manifest field '{field}' must not be empty"
        )));
    }
    if value.len() > max_len {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "manifest field '{field}' exceeds {max_len} bytes"
        )));
    }
    if value.chars().any(is_unsafe_manifest_char) {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "manifest field '{field}' contains control or invisible characters"
        )));
    }
    Ok(())
}

fn is_all_zero_bytes(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    core::hint::black_box(acc) == 0
}

/// Clean-room verifier trait decoupling `srx-verify` from excluded `srx-pqc-sys`.
pub trait MlDsa65Verifier: Send + Sync {
    fn verify_mldsa65(
        &self,
        vk: &[u8; MLDSA65_VK_BYTES],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; MLDSA65_SIG_BYTES],
    ) -> bool;
}

/// Clean-room verifier trait for detached FIPS 205 `SLH-DSA` release signatures.
pub trait SlhDsaVerifier: Send + Sync {
    fn verify_slh_dsa(&self, vk: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

/// Single release artifact hash entry covered by a [`HybridReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridManifestArtifact {
    pub rel_path: String,
    pub sha256: [u8; 32],
    pub sha384: Sha384Digest,
    pub size_bytes: u64,
}

/// Detached FIPS 205 `SLH-DSA` signature slot inside a [`HybridReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedSlhDsaSig {
    pub parameter_set: String,
    pub vk_b64: String,
    pub sig_b64: String,
}

/// Detached hybrid PQC release manifest (`id-MLDSA65-Ed25519-SHA512` + optional `SLH-DSA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridReleaseManifest {
    pub schema_version: String,
    pub release_version: String,
    pub composite_oid: String,
    pub composite_label: String,
    pub min_envelope_version: u16,
    pub eval_utc: String,
    pub nonce: String,
    pub context: String,
    pub key_id: String,
    pub artifacts: Vec<HybridManifestArtifact>,
    pub ed25519_sig_b64: String,
    pub mldsa65_sig_b64: String,
    pub slh_dsa: Option<DetachedSlhDsaSig>,
}

/// Composite public key pairing Ed25519 and FIPS 204 `ML-DSA-65` verification keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridSignerKey {
    pub key_id: String,
    pub ed25519_vk: [u8; ED25519_VK_BYTES],
    pub mldsa65_vk: Vec<u8>,
}

/// Constant-time verification evidence emitted by `ctgrind`, `Binsec`, `dudect`, and `DWT CYCCNT` (`G17.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcConstantTimeSample {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub tree_sha384: Sha384Digest,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub target_arch: String,
    pub ctgrind_secret_branches: u32,
    pub binsec_secret_branches: u32,
    pub dudect_traces: u64,
    pub dudect_abs_t_milli: u32,
    pub dwt_cyccnt_parity_ok: bool,
    pub recorded_ns: i64,
}

/// `RP2350` instruction-set target evaluated under `G17.4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Rp2350Isa {
    CortexM33Thumb2,
    Hazard3Rv32imac,
}

/// `RP2350` cryptographic role evaluated against the `ADR-0010` `RV32IMAC` waiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Rp2350PqcRole {
    FullSigner,
    VerifyOnlyNonSecret,
}

/// `RP2350` hardware memory, symbol, TRNG, isolation, and soak sample (`G17.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rp2350BudgetSample {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub tree_sha384: Sha384Digest,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub isa: Rp2350Isa,
    pub role: Rp2350PqcRole,
    pub crypto_arena_sram_bytes: u32,
    pub flash_bytes: u32,
    pub slh_dsa_sign_symbol_count: u32,
    pub trng_fault_fail_closed: bool,
    pub soak_secs: u64,
    pub isolation_locks_active: bool,
    pub rv32imac_ct_kernel_verified: bool,
    pub latency_ms: u32,
    pub energy_mj: u32,
    pub recorded_ns: i64,
}

/// Computes the `draft-ietf-lamps-pq-composite-sigs` SHA-512 pre-hash message `M'`.
pub fn composite_mldsa65_ed25519_prehash(
    ctx: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, SupplyChainError> {
    if ctx.len() > MAX_CTX_BYTES {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "composite context length {} exceeds {MAX_CTX_BYTES}",
            ctx.len()
        )));
    }
    let ph = Sha512::digest(message);
    let label = COMPSIG_MLDSA65_ED25519_LABEL.as_bytes();
    let mut out =
        Vec::with_capacity(COMPOSITE_PREFIX.len() + label.len() + 1 + ctx.len() + ph.len());
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(label);
    out.push(u8::try_from(ctx.len()).map_err(|_| {
        SupplyChainError::SignatureInvalid("composite context length overflow".to_owned())
    })?);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&ph);
    Ok(out)
}

fn validate_artifact_rel_path(path: &str) -> Result<String, SupplyChainError> {
    if path.is_empty()
        || path.len() > MAX_MANIFEST_REL_PATH_BYTES
        || path.chars().any(is_unsafe_manifest_char)
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains(':')
    {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "invalid artifact path '{path}'"
        )));
    }
    let normalized = path.replace('\\', "/");
    let mut clean_segments = Vec::new();
    for seg in normalized.split('/') {
        if seg == ".." {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "artifact path contains parent traversal: '{path}'"
            )));
        }
        if !seg.is_empty() && seg != "." {
            clean_segments.push(seg);
        }
    }
    if clean_segments.is_empty() {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "artifact path has no file segment: '{path}'"
        )));
    }
    Ok(clean_segments.join("/"))
}

fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u64).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Serializes the deterministic length-prefixed canonical bytes signed in a [`HybridReleaseManifest`].
pub fn canonical_manifest_signing_bytes(
    manifest: &HybridReleaseManifest,
) -> Result<Vec<u8>, SupplyChainError> {
    if manifest.artifacts.is_empty() {
        return Err(SupplyChainError::SignatureInvalid(
            "hybrid release manifest contains no artifacts".to_owned(),
        ));
    }
    if manifest.artifacts.len() > MAX_MANIFEST_ARTIFACTS {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "hybrid release manifest exceeds {MAX_MANIFEST_ARTIFACTS} artifacts"
        )));
    }
    validate_manifest_text(
        "release_version",
        &manifest.release_version,
        MAX_MANIFEST_VERSION_BYTES,
        false,
    )?;
    validate_manifest_text("nonce", &manifest.nonce, MAX_MANIFEST_ID_BYTES, false)?;
    validate_manifest_text("context", &manifest.context, MAX_CTX_BYTES, true)?;
    validate_manifest_text("key_id", &manifest.key_id, MAX_MANIFEST_ID_BYTES, false)?;

    let mut out = Vec::new();
    out.extend_from_slice(b"srx.pqc.release-manifest/v1\0");
    push_len_prefixed(&mut out, manifest.schema_version.as_bytes());
    push_len_prefixed(&mut out, manifest.release_version.as_bytes());
    push_len_prefixed(&mut out, manifest.composite_oid.as_bytes());
    push_len_prefixed(&mut out, manifest.composite_label.as_bytes());
    out.extend_from_slice(&manifest.min_envelope_version.to_be_bytes());
    push_len_prefixed(&mut out, manifest.eval_utc.as_bytes());
    push_len_prefixed(&mut out, manifest.nonce.as_bytes());
    push_len_prefixed(&mut out, manifest.context.as_bytes());
    push_len_prefixed(&mut out, manifest.key_id.as_bytes());
    out.extend_from_slice(&(manifest.artifacts.len() as u64).to_be_bytes());
    let mut seen_paths = BTreeSet::new();
    for artifact in &manifest.artifacts {
        let canonical_path = validate_artifact_rel_path(&artifact.rel_path)?;
        if !seen_paths.insert(canonical_path.clone()) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "duplicate artifact path '{canonical_path}'"
            )));
        }
        if artifact.sha256.iter().all(|&b| b == 0) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "artifact '{}' has zero sha256 digest",
                artifact.rel_path
            )));
        }
        if artifact.sha384.0.iter().all(|&b| b == 0) {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "artifact '{}' has zero sha384 digest",
                artifact.rel_path
            )));
        }
        push_len_prefixed(&mut out, artifact.rel_path.as_bytes());
        out.extend_from_slice(&artifact.sha256);
        out.extend_from_slice(&artifact.sha384.0);
        out.extend_from_slice(&artifact.size_bytes.to_be_bytes());
    }
    Ok(out)
}

/// Verifies a detached hybrid PQC release manifest under strict AND-combiner and `G17.5` rules.
#[allow(clippy::too_many_arguments)]
pub fn verify_hybrid_release_manifest(
    manifest: &HybridReleaseManifest,
    signer_key: &HybridSignerKey,
    expected_release_version: &str,
    eval_now_ns: i64,
    trust_root: &TrustRoot,
    min_trust_root_version: u64,
    require_slh_dsa: bool,
    mldsa_verifier: &dyn MlDsa65Verifier,
    slh_verifier: Option<&dyn SlhDsaVerifier>,
    replay_store: &mut NonceReplayStore,
) -> Result<(), SupplyChainError> {
    if manifest.schema_version != PQC_RELEASE_MANIFEST_SCHEMA_V1 {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "unsupported manifest schema '{}'",
            manifest.schema_version
        )));
    }
    if manifest.release_version != expected_release_version {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "release version mismatch: expected '{expected_release_version}', got '{}'",
            manifest.release_version
        )));
    }
    if !is_valid_rfc3339_utc(&manifest.eval_utc) {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "invalid manifest RFC 3339 UTC timestamp '{}'",
            manifest.eval_utc
        )));
    }
    if manifest.min_envelope_version < PQC_MIN_ENVELOPE_VERSION {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "G17.5 downgrade rejected: min_envelope_version={} < {PQC_MIN_ENVELOPE_VERSION}",
            manifest.min_envelope_version
        )));
    }
    if manifest.composite_oid != OID_MLDSA65_ED25519_SHA512 {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "composite OID mismatch: expected '{OID_MLDSA65_ED25519_SHA512}', got '{}'",
            manifest.composite_oid
        )));
    }
    if manifest.composite_label != COMPSIG_MLDSA65_ED25519_LABEL {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "composite label mismatch: expected '{COMPSIG_MLDSA65_ED25519_LABEL}', got '{}'",
            manifest.composite_label
        )));
    }
    if signer_key.key_id != manifest.key_id {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "signer key_id mismatch: manifest='{}', key='{}'",
            manifest.key_id, signer_key.key_id
        )));
    }
    let mldsa_vk_arr: [u8; MLDSA65_VK_BYTES] =
        signer_key.mldsa65_vk.as_slice().try_into().map_err(|_| {
            SupplyChainError::SignatureInvalid(format!(
                "ML-DSA-65 verification key must be {MLDSA65_VK_BYTES} bytes, got {}",
                signer_key.mldsa65_vk.len()
            ))
        })?;
    if is_all_zero_bytes(&signer_key.ed25519_vk) || is_all_zero_bytes(&mldsa_vk_arr) {
        return Err(SupplyChainError::SignatureInvalid(
            "hybrid verification key component must not be all zeros".to_owned(),
        ));
    }

    verify_trust_root(
        trust_root,
        min_trust_root_version,
        eval_now_ns,
        std::slice::from_ref(&manifest.key_id),
    )?;
    let root_signer = trust_root
        .signers
        .iter()
        .find(|s| s.key_id == manifest.key_id)
        .ok_or_else(|| {
            SupplyChainError::SignatureInvalid(format!(
                "trust root missing signer '{}'",
                manifest.key_id
            ))
        })?;
    if !ct_eq_bytes(
        root_signer.public_key_bytes.as_slice(),
        signer_key.ed25519_vk.as_slice(),
    ) {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "trust root Ed25519 key mismatch for '{}'",
            manifest.key_id
        )));
    }

    let ed_sig_bytes = decode_base64_strict(&manifest.ed25519_sig_b64)?;
    let ed_sig_arr: [u8; ED25519_SIG_BYTES] = ed_sig_bytes.try_into().map_err(|_| {
        SupplyChainError::SignatureInvalid(format!(
            "Ed25519 signature must be {ED25519_SIG_BYTES} bytes"
        ))
    })?;
    let mldsa_sig_bytes = decode_base64_strict(&manifest.mldsa65_sig_b64)?;
    let mldsa_sig_arr: [u8; MLDSA65_SIG_BYTES] = mldsa_sig_bytes.try_into().map_err(|_| {
        SupplyChainError::SignatureInvalid(format!(
            "ML-DSA-65 signature must be {MLDSA65_SIG_BYTES} bytes"
        ))
    })?;
    if is_all_zero_bytes(&ed_sig_arr) || is_all_zero_bytes(&mldsa_sig_arr) {
        return Err(SupplyChainError::SignatureInvalid(
            "hybrid signature component must not be all zeros".to_owned(),
        ));
    }

    let canonical = canonical_manifest_signing_bytes(manifest)?;
    let m_prime = composite_mldsa65_ed25519_prehash(manifest.context.as_bytes(), &canonical)?;

    let ed_vk = VerifyingKey::from_bytes(&signer_key.ed25519_vk)
        .map_err(|e| SupplyChainError::SignatureInvalid(format!("invalid Ed25519 key: {e}")))?;
    if ed_vk.is_weak() {
        return Err(SupplyChainError::SignatureInvalid(
            "weak small-order Ed25519 key rejected".to_owned(),
        ));
    }
    let ed_sig = Signature::from_bytes(&ed_sig_arr);
    let ed_ok = ed_vk.verify_strict(&m_prime, &ed_sig).is_ok();
    let mldsa_ok = mldsa_verifier.verify_mldsa65(
        &mldsa_vk_arr,
        &m_prime,
        manifest.context.as_bytes(),
        &mldsa_sig_arr,
    );
    if !(ed_ok && mldsa_ok) {
        return Err(SupplyChainError::SignatureInvalid(format!(
            "hybrid AND-combiner failed (ed25519={ed_ok}, mldsa65={mldsa_ok})"
        )));
    }

    if require_slh_dsa || manifest.slh_dsa.is_some() {
        let slh = manifest.slh_dsa.as_ref().ok_or_else(|| {
            SupplyChainError::SignatureInvalid(
                "required detached SLH-DSA signature missing".to_owned(),
            )
        })?;
        let verifier = slh_verifier.ok_or_else(|| {
            SupplyChainError::SignatureInvalid("SLH-DSA verifier backend unavailable".to_owned())
        })?;
        if !slh.parameter_set.starts_with("SLH-DSA-")
            || slh.parameter_set.len() > MAX_SLH_PARAM_SET_BYTES
            || slh.parameter_set.chars().any(is_unsafe_manifest_char)
        {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "invalid SLH-DSA parameter set '{}'",
                slh.parameter_set
            )));
        }
        let slh_vk = decode_base64_strict(&slh.vk_b64)?;
        if slh_vk.is_empty() || is_all_zero_bytes(&slh_vk) {
            return Err(SupplyChainError::SignatureInvalid(
                "detached SLH-DSA verification key is empty or all zeros".to_owned(),
            ));
        }
        let slh_sig = decode_base64_strict(&slh.sig_b64)?;
        if slh_sig.len() < SLH_DSA_MIN_SIG_BYTES {
            return Err(SupplyChainError::SignatureInvalid(format!(
                "detached SLH-DSA signature length {} below minimum {SLH_DSA_MIN_SIG_BYTES}",
                slh_sig.len()
            )));
        }
        if is_all_zero_bytes(&slh_sig) {
            return Err(SupplyChainError::SignatureInvalid(
                "detached SLH-DSA signature must not be all zeros".to_owned(),
            ));
        }
        if !verifier.verify_slh_dsa(&slh_vk, &m_prime, &slh_sig) {
            return Err(SupplyChainError::SignatureInvalid(
                "detached SLH-DSA verification failed".to_owned(),
            ));
        }
    }

    // Record nonce only after every cryptographic verification succeeds.
    replay_store.check_and_record(&manifest.nonce)?;
    Ok(())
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
        replay_token: None,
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

/// Evaluates `G17.2` constant-time evidence (`ctgrind`, `Binsec`, `dudect`, `DWT CYCCNT`).
pub fn evaluate_pqc_constant_time(
    sample: &PqcConstantTimeSample,
) -> Result<VerifyReport, VerifyError> {
    if !is_valid_rfc3339_utc(&sample.eval_utc) {
        return Err(VerifyError::InvalidInput(format!(
            "invalid RFC 3339 UTC timestamp: {}",
            sample.eval_utc
        )));
    }
    if sample.target_arch.trim().is_empty() {
        return Err(VerifyError::InvalidInput(
            "G17.2 target_arch must not be empty".to_owned(),
        ));
    }

    let mut findings = Vec::new();
    if sample.ctgrind_secret_branches > 0 {
        findings.push(make_finding(
            "PQC-G17-2-CTGRIND",
            FailureAttribution::CodeDefect,
            &sample.target_arch,
            format!(
                "ctgrind detected {} secret-dependent branch(es)/load(s)",
                sample.ctgrind_secret_branches
            ),
        ));
    }
    if sample.binsec_secret_branches > 0 {
        findings.push(make_finding(
            "PQC-G17-2-BINSEC",
            FailureAttribution::CodeDefect,
            &sample.target_arch,
            format!(
                "Binsec detected {} secret-dependent branch(es)/load(s)",
                sample.binsec_secret_branches
            ),
        ));
    }
    if sample.dudect_traces < G17_2_DUDECT_MIN_TRACES {
        findings.push(make_finding(
            "PQC-G17-2-DUDECT-TRACES",
            FailureAttribution::CodeDefect,
            &sample.target_arch,
            format!(
                "dudect trace count {} below minimum {G17_2_DUDECT_MIN_TRACES}",
                sample.dudect_traces
            ),
        ));
    }
    if sample.dudect_abs_t_milli >= G17_2_DUDECT_MAX_ABS_T_MILLI {
        findings.push(make_finding(
            "PQC-G17-2-DUDECT-LEAK",
            FailureAttribution::CodeDefect,
            &sample.target_arch,
            format!(
                "dudect |t|*1000={} reached leak ceiling {G17_2_DUDECT_MAX_ABS_T_MILLI}",
                sample.dudect_abs_t_milli
            ),
        ));
    }
    if !sample.dwt_cyccnt_parity_ok {
        findings.push(make_finding(
            "PQC-G17-2-DWT-PARITY",
            FailureAttribution::CodeDefect,
            &sample.target_arch,
            "DWT CYCCNT timing parity check failed".to_owned(),
        ));
    }

    let payload = serde_json::to_vec(sample)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize G17.2 sample: {e}")))?;
    let evidence_digest = deterministic_digest(b"srx.verify.pqc.g17-2/v1", &payload);
    let verifier_id = "srx-verify-pqc-g17-2";
    let failed = !findings.is_empty();
    let tool_version = env!("CARGO_PKG_VERSION").to_owned();
    let mut metadata = BTreeMap::new();
    metadata.insert("gate".to_owned(), "G17.2".to_owned());
    metadata.insert("target_arch".to_owned(), sample.target_arch.clone());
    metadata.insert("dudect_traces".to_owned(), sample.dudect_traces.to_string());
    metadata.insert(
        "dudect_abs_t_milli".to_owned(),
        sample.dudect_abs_t_milli.to_string(),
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
            status: if failed {
                VerificationStatus::Violated
            } else {
                VerificationStatus::Verified
            },
            verdict: if failed { Verdict::Fail } else { Verdict::Pass },
            verifier_id: verifier_id.to_owned(),
            tool_version: tool_version.clone(),
            eval_utc: sample.eval_utc.clone(),
            duration_ms: sample.duration_ms,
            evidence_digest: ContentDigest(evidence_digest),
            read_only_verified: true,
            summary: if failed {
                format!("G17.2 failed with {} violation(s)", findings.len())
            } else {
                format!(
                    "G17.2 constant-time checks passed on {}",
                    sample.target_arch
                )
            },
        },
        lane: VerifyLane::Lane2,
        assurance_rank: AssuranceRank::DeterministicProof,
        disposition: if failed {
            Disposition::Block
        } else {
            Disposition::ShipEligible
        },
        attribution: if failed {
            FailureAttribution::CodeDefect
        } else {
            FailureAttribution::NotApplicable
        },
        cache_key: CacheKey {
            tree_sha384: sample.tree_sha384,
            tool_id: verifier_id.to_owned(),
            tool_version,
            rule_pack_sha256: deterministic_digest(b"srx.verify.rule.pqc.g17-2/v1", b"v1"),
            lane_config_sha256: deterministic_digest(
                b"srx.verify.pqc.g17-2.cfg/v1",
                sample.target_arch.as_bytes(),
            ),
        },
        recorded_ns: sample.recorded_ns,
        replay_tokens: Vec::new(),
        findings,
        metadata,
    })
}

/// Evaluates `G17.4` `RP2350` SRAM, Flash, symbol, TRNG, isolation, soak, and `RV32IMAC` waiver rules.
pub fn evaluate_rp2350_pqc_budget(
    sample: &Rp2350BudgetSample,
) -> Result<VerifyReport, VerifyError> {
    if !is_valid_rfc3339_utc(&sample.eval_utc) {
        return Err(VerifyError::InvalidInput(format!(
            "invalid RFC 3339 UTC timestamp: {}",
            sample.eval_utc
        )));
    }

    let isa_label = match sample.isa {
        Rp2350Isa::CortexM33Thumb2 => "rp2350-cortex-m33-thumb2",
        Rp2350Isa::Hazard3Rv32imac => "rp2350-hazard3-rv32imac",
    };

    let mut findings = Vec::new();
    if sample.crypto_arena_sram_bytes > G17_4_RP2350_MAX_SRAM_BYTES {
        findings.push(make_finding(
            "PQC-G17-4-SRAM",
            FailureAttribution::CodeDefect,
            isa_label,
            format!(
                "CryptoArena SRAM {} B exceeded ceiling {G17_4_RP2350_MAX_SRAM_BYTES} B",
                sample.crypto_arena_sram_bytes
            ),
        ));
    }
    if sample.flash_bytes > G17_4_RP2350_MAX_FLASH_BYTES {
        findings.push(make_finding(
            "PQC-G17-4-FLASH",
            FailureAttribution::CodeDefect,
            isa_label,
            format!(
                "Flash footprint {} B exceeded ceiling {G17_4_RP2350_MAX_FLASH_BYTES} B",
                sample.flash_bytes
            ),
        ));
    }
    if sample.slh_dsa_sign_symbol_count > 0 {
        findings.push(make_finding(
            "PQC-G17-4-SLH-DSA-SIGN",
            FailureAttribution::PolicyDenied,
            isa_label,
            format!(
                "found {} forbidden SLH-DSA sign symbol(s) in RP2350 image",
                sample.slh_dsa_sign_symbol_count
            ),
        ));
    }
    if !sample.trng_fault_fail_closed {
        findings.push(make_finding(
            "PQC-G17-4-TRNG",
            FailureAttribution::CodeDefect,
            isa_label,
            "TRNG fault did not fail closed".to_owned(),
        ));
    }
    if sample.soak_secs < G17_4_RP2350_MIN_SOAK_SECS {
        findings.push(make_finding(
            "PQC-G17-4-SOAK",
            FailureAttribution::CodeDefect,
            isa_label,
            format!(
                "soak duration {} s below minimum {G17_4_RP2350_MIN_SOAK_SECS} s",
                sample.soak_secs
            ),
        ));
    }
    if !sample.isolation_locks_active {
        findings.push(make_finding(
            "PQC-G17-4-ISOLATION",
            FailureAttribution::PolicyDenied,
            isa_label,
            "hardware SAU/MPU/PMP isolation locks inactive".to_owned(),
        ));
    }
    if sample.isa == Rp2350Isa::Hazard3Rv32imac
        && sample.role == Rp2350PqcRole::FullSigner
        && !sample.rv32imac_ct_kernel_verified
    {
        findings.push(make_finding(
            "PQC-G17-4-RV32IMAC-WAIVER",
            FailureAttribution::PolicyDenied,
            isa_label,
            "Hazard3 RV32IMAC restricted to verify-only/non-secret until constant-time kernel is verified"
                .to_owned(),
        ));
    }

    let payload = serde_json::to_vec(sample)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize G17.4 sample: {e}")))?;
    let evidence_digest = deterministic_digest(b"srx.verify.pqc.g17-4/v1", &payload);
    let verifier_id = "srx-verify-pqc-g17-4";
    let failed = !findings.is_empty();
    let attribution = findings
        .first()
        .map_or(FailureAttribution::NotApplicable, |f| f.attribution);
    let tool_version = env!("CARGO_PKG_VERSION").to_owned();
    let mut metadata = BTreeMap::new();
    metadata.insert("gate".to_owned(), "G17.4".to_owned());
    metadata.insert("isa".to_owned(), isa_label.to_owned());
    metadata.insert(
        "sram_bytes".to_owned(),
        sample.crypto_arena_sram_bytes.to_string(),
    );
    metadata.insert("flash_bytes".to_owned(), sample.flash_bytes.to_string());
    metadata.insert("latency_ms".to_owned(), sample.latency_ms.to_string());
    metadata.insert("energy_mj".to_owned(), sample.energy_mj.to_string());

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
            status: if failed {
                VerificationStatus::Violated
            } else {
                VerificationStatus::Verified
            },
            verdict: if failed { Verdict::Fail } else { Verdict::Pass },
            verifier_id: verifier_id.to_owned(),
            tool_version: tool_version.clone(),
            eval_utc: sample.eval_utc.clone(),
            duration_ms: sample.duration_ms,
            evidence_digest: ContentDigest(evidence_digest),
            read_only_verified: true,
            summary: if failed {
                format!("G17.4 failed with {} violation(s)", findings.len())
            } else {
                format!("G17.4 RP2350 budget checks passed on {isa_label}")
            },
        },
        lane: VerifyLane::Lane2,
        assurance_rank: AssuranceRank::DeterministicProof,
        disposition: if failed {
            Disposition::Block
        } else {
            Disposition::ShipEligible
        },
        attribution,
        cache_key: CacheKey {
            tree_sha384: sample.tree_sha384,
            tool_id: verifier_id.to_owned(),
            tool_version,
            rule_pack_sha256: deterministic_digest(b"srx.verify.rule.pqc.g17-4/v1", b"v1"),
            lane_config_sha256: deterministic_digest(
                b"srx.verify.pqc.g17-4.cfg/v1",
                isa_label.as_bytes(),
            ),
        },
        recorded_ns: sample.recorded_ns,
        replay_tokens: Vec::new(),
        findings,
        metadata,
    })
}

#[cfg(test)]
mod pqc_hardening_tests {
    use super::*;
    use crate::encode_base64;

    #[test]
    fn manifest_and_artifact_validation_rejects_bidi_and_unicode_tags() {
        assert!(validate_manifest_text("release", "0.1.0\u{E0061}", 64, false).is_err());
        assert!(validate_manifest_text("release", "0.1.0\u{202E}", 64, false).is_err());
        assert!(validate_artifact_rel_path("bin/srx\u{E0061}").is_err());
        assert!(validate_artifact_rel_path("bin/srx\u{202E}").is_err());
        assert_eq!(
            validate_artifact_rel_path("bin/srx").ok().as_deref(),
            Some("bin/srx")
        );
        assert!(ct_eq_bytes(b"abcd", b"abcd"));
        assert!(!ct_eq_bytes(b"abcd", b"abce"));
        assert!(!ct_eq_bytes(b"abc", b"abcd"));
    }

    struct AlwaysOkMlDsa;

    impl MlDsa65Verifier for AlwaysOkMlDsa {
        fn verify_mldsa65(
            &self,
            _vk: &[u8; MLDSA65_VK_BYTES],
            _msg: &[u8],
            _ctx: &[u8],
            _sig: &[u8; MLDSA65_SIG_BYTES],
        ) -> bool {
            true
        }
    }

    #[test]
    fn verify_hybrid_release_manifest_rejects_identity_point_weak_ed25519_key() {
        let mut identity_vk = [0u8; 32];
        identity_vk[0] = 0x01;
        let trust_root = TrustRoot {
            version: 2,
            not_before_ns: 0,
            expires_ns: 10_000,
            quorum_m: 1,
            signers: vec![crate::TrustRootSigner {
                key_id: "rel-k1".to_owned(),
                principal_nfc: "maintainer".to_owned(),
                public_key_bytes: identity_vk.to_vec(),
            }],
            revoked_key_ids: std::collections::BTreeSet::new(),
        };
        let signer_key = HybridSignerKey {
            key_id: "rel-k1".to_owned(),
            ed25519_vk: identity_vk,
            mldsa65_vk: vec![0x77u8; MLDSA65_VK_BYTES],
        };
        let manifest = HybridReleaseManifest {
            schema_version: PQC_RELEASE_MANIFEST_SCHEMA_V1.to_owned(),
            release_version: "0.0.1".to_owned(),
            composite_oid: OID_MLDSA65_ED25519_SHA512.to_owned(),
            composite_label: COMPSIG_MLDSA65_ED25519_LABEL.to_owned(),
            min_envelope_version: 2,
            eval_utc: "2026-12-25T00:00:00Z".to_owned(),
            nonce: "nonce-weak-key-1".to_owned(),
            context: "srx-release-v1".to_owned(),
            key_id: "rel-k1".to_owned(),
            artifacts: vec![HybridManifestArtifact {
                rel_path: "bin/srx".to_owned(),
                sha256: [1u8; 32],
                sha384: Sha384Digest([2u8; 48]),
                size_bytes: 4_096,
            }],
            ed25519_sig_b64: encode_base64(&[0x33u8; ED25519_SIG_BYTES]),
            mldsa65_sig_b64: encode_base64(&[0x55u8; MLDSA65_SIG_BYTES]),
            slh_dsa: None,
        };
        let mut replay = NonceReplayStore::new(8);
        let err = verify_hybrid_release_manifest(
            &manifest,
            &signer_key,
            "0.0.1",
            500,
            &trust_root,
            2,
            false,
            &AlwaysOkMlDsa,
            None,
            &mut replay,
        );
        match err {
            Err(SupplyChainError::SignatureInvalid(msg)) => {
                assert!(
                    msg.contains("weak small-order Ed25519 key rejected"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected weak-key SignatureInvalid error, got {other:?}"),
        }
    }
}
