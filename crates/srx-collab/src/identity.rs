//! Sharbh Identity core: `SrxId` derivation, `SRX-RK1-` Recovery Kit, causal DAG `IdLog`,
//! detached Vault `0` writer signatures, and optional `O(N)` `ChaCha20-Poly1305` vault envelopes
//! (`design/identity.md`, `v0.2.0` two-vault slice).

use crate::x25519::X25519Key;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{
    ApprovalDecision, ApprovalReceipt, BindIntent, ByokSecretEntry, ByokSecretKind,
    DeviceAttestationTier, DeviceCert, FederatedAttestationRecord, FederationKind, HardwareSig,
    HistoryMemoryChunk, IDENTITY_ENVELOPE_VER_V1, IdLogEntry, IdLogKind, IdentityFailureCode,
    MAX_SECRETS_JIT_LEASE_SECS, MemoryFactQuarantineState, OidcDeviceAuthStart,
    PolicyVaultApplyReq, SecretsVaultUnwrapPolicy, SignerRole, SurfaceKind, VaultEpochHeader,
    VaultPurgeChunk, crc32c_pure,
};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

/// Domain prefix for `SrxId` derivation (`BLAKE3`).
pub const SRX_ID_DOMAIN: &[u8] = b"srx:id:v1\0";
/// Formatted `SrxId` text prefix.
pub const SRX_ID_TEXT_PREFIX: &str = "srx:id:";
/// Domain prefix for `IdLog` entry signatures.
pub const IDLOG_SIGN_DOMAIN: &[u8] = b"SRX-IDLOG-ENTRY-V1\0";
/// Domain prefix for `BindIntent` cross-signatures.
pub const BIND_INTENT_DOMAIN: &[u8] = b"SRX-BIND-INTENT-V1\0";
/// Domain prefix for detached Vault `0`/`1` writer signatures.
pub const VAULT_WRITER_DOMAIN: &[u8] = b"SRX-VAULT-WRITE-V1\0";
/// ASCII armor prefix for the `32 B` offline Recovery Kit.
pub const RECOVERY_KIT_PREFIX: &str = "SRX-RK1-";
/// Maximum recipient stanzas per `VaultEpochHeader` (`16` devices plus `PK_rec`).
pub const MAX_RECIPIENT_STANZAS: usize = 17;
/// Maximum `IdLogEntry` items accepted in a single DAG merge.
pub const MAX_IDLOG_ENTRIES: usize = 16_384;
/// Maximum parent hashes allowed on one `IdLogEntry`.
pub const MAX_IDLOG_PARENTS: usize = 64;
/// Maximum serialized JCS payload size in bytes for one `IdLogEntry`.
pub const MAX_IDLOG_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 byte length for a device label in `DeviceAdd`.
pub const MAX_DEVICE_LABEL_BYTES: usize = 128;
/// Maximum UTF-8 byte length for an optional revocation reason.
pub const MAX_REVOKE_REASON_BYTES: usize = 256;
/// Maximum plaintext vault snapshot size in bytes accepted for sealing or opening.
pub const MAX_VAULT_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
/// `LocalCrdtStore` document ID for Vault `0` (**Appearance & Wallboard**).
pub const VAULT_DISPLAY_DOC_ID: &str = "srx:vault:display:v1";
/// `LocalCrdtStore` document ID for Vault `1` (**Workspace**).
pub const VAULT_WORKSPACE_DOC_ID: &str = "srx:vault:workspace:v1";
/// `LocalCrdtStore` document ID for Vault `2` (**Security Policy**, `ADR-0027`).
pub const VAULT_SECURITY_POLICY_DOC_ID: &str = "srx:vault:security:v1";
/// `LocalCrdtStore` document ID for Vault `3` (**Secrets**, `ADR-0027`).
pub const VAULT_SECRETS_DOC_ID: &str = "srx:vault:secrets:v1";
/// `LocalCrdtStore` document ID for Vault `4` (**History & Memory**, `ADR-0027`).
pub const VAULT_HISTORY_MEMORY_DOC_ID: &str = "srx:vault:history:v1";
/// Domain prefix for Vault `4` Merkle chunk hashes (`ADR-0027`).
pub const VAULT_HISTORY_CHUNK_DOMAIN: &[u8] = b"srx:vault:history:chunk:v1\0";
/// Domain prefix for signed Vault `4` chunk purge tombstones (`ADR-0027`).
pub const VAULT_PURGE_CHUNK_DOMAIN: &[u8] = b"SRX-VAULT-PURGE-CHUNK-V1\0";
/// Maximum plaintext size in bytes for a single static BYOK secret inside Vault `3`.
pub const MAX_BYOK_SECRET_BYTES: usize = 4_096;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_KIT_BASE32_LEN: usize = 58;

fn is_unsafe_identity_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn validate_identity_text(
    field: &str,
    value: &str,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<(), IdentityError> {
    if !allow_empty && value.trim().is_empty() {
        return Err(IdentityError::InvalidInput(format!(
            "{field} must not be empty"
        )));
    }
    if value.len() > max_bytes {
        return Err(IdentityError::InvalidInput(format!(
            "{field} exceeds maximum length of {max_bytes} bytes"
        )));
    }
    if value.chars().any(is_unsafe_identity_char) {
        return Err(IdentityError::InvalidInput(format!(
            "{field} contains forbidden control or BiDi characters"
        )));
    }
    Ok(())
}

/// Error returned by Sharbh Identity cryptographic and DAG operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentityError {
    #[error("{0:?}: {1}")]
    Failure(IdentityFailureCode, String),
    #[error("invalid identity input: {0}")]
    InvalidInput(String),
    #[error("invalid signature or key material: {0}")]
    InvalidSignature(String),
    #[error("recovery kit error: {0}")]
    RecoveryKit(String),
}

impl IdentityError {
    /// Returns the typed failure code when this error maps to a protocol rejection.
    pub const fn failure_code(&self) -> Option<IdentityFailureCode> {
        match self {
            Self::Failure(code, _) => Some(*code),
            _ => None,
        }
    }
}

/// Derives the immutable 32-byte `SrxId` from a genesis composite public key (`BLAKE3`).
pub fn derive_srx_id(composite_pk: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SRX_ID_DOMAIN);
    hasher.update(composite_pk);
    *hasher.finalize().as_bytes()
}

/// Formats a 32-byte `SrxId` as `srx:id:<64 lowercase hex chars>`.
pub fn format_srx_id(srx_id: &[u8; 32]) -> String {
    format!("{SRX_ID_TEXT_PREFIX}{}", crate::hex_encode(srx_id))
}

/// Parses `srx:id:<64 lowercase hex chars>` into raw 32-byte `SrxId`.
pub fn parse_srx_id(text: &str) -> Result<[u8; 32], IdentityError> {
    let Some(hex) = text.strip_prefix(SRX_ID_TEXT_PREFIX) else {
        return Err(IdentityError::InvalidInput(
            "SrxId must start with 'srx:id:'".to_owned(),
        ));
    };
    decode_hex_32(hex)
}

/// Encodes a 32-byte offline master seed into `SRX-RK1-<Base32(seed || crc32c)>`.
pub fn encode_recovery_kit(seed: &[u8; 32]) -> Zeroizing<String> {
    let mut payload = Zeroizing::new([0u8; 36]);
    payload[..32].copy_from_slice(seed);
    let crc = crc32c_pure(seed);
    payload[32..36].copy_from_slice(&crc.to_le_bytes());
    let encoded = base32_encode_no_pad(&payload[..]);
    Zeroizing::new(format!("{RECOVERY_KIT_PREFIX}{encoded}"))
}

/// Decodes and CRC32C-verifies an `SRX-RK1-` Recovery Kit into a zeroizing 32-byte seed.
pub fn decode_recovery_kit(kit: &str) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let trimmed = kit.trim();
    let Some(body) = trimmed.strip_prefix(RECOVERY_KIT_PREFIX) else {
        return Err(IdentityError::RecoveryKit(
            "recovery kit must start with 'SRX-RK1-'".to_owned(),
        ));
    };
    if body.len() != RECOVERY_KIT_BASE32_LEN {
        return Err(IdentityError::RecoveryKit(format!(
            "recovery kit body length {} must equal {RECOVERY_KIT_BASE32_LEN}",
            body.len()
        )));
    }
    let raw = Zeroizing::new(base32_decode_no_pad(body)?);
    if raw.len() != 36 {
        return Err(IdentityError::RecoveryKit(format!(
            "recovery kit decoded to {} bytes; expected 36",
            raw.len()
        )));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&raw[..32]);
    let expected_crc = u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]);
    let actual_crc = crc32c_pure(&seed[..]);
    if expected_crc != actual_crc {
        return Err(IdentityError::RecoveryKit(
            "recovery kit CRC32C checksum mismatch".to_owned(),
        ));
    }
    Ok(seed)
}

/// Deterministically derives the Offline Root `Ed25519` signing seed from a master seed.
pub fn derive_root_ed25519_seed(master_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        "srx-id-v1 offline-root-ed25519",
        master_seed,
    ))
}

/// Deterministically derives the `v0.2.0` `X25519` recovery keypair from a master seed.
pub fn derive_recovery_x25519_keypair(master_seed: &[u8; 32]) -> X25519Key {
    let sk = Zeroizing::new(blake3::derive_key("srx-id-v1 recovery-x25519", master_seed));
    X25519Key::from_secret_bytes(*sk)
}

/// Deterministically derives the `v0.4.0` `X-Wing` recovery seed from the same master seed.
pub fn derive_recovery_xwing_seed(master_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        "srx-id-v1 recovery-xwing-v2",
        master_seed,
    ))
}

fn id_log_signing_bytes(
    parent_hashes: &[[u8; 32]],
    kind: IdLogKind,
    signer_role: SignerRole,
    signer_pk: &[u8],
    payload_jcs: &str,
) -> Vec<u8> {
    let mut parents = parent_hashes.to_vec();
    parents.sort_unstable();
    let mut out = Vec::with_capacity(
        IDLOG_SIGN_DOMAIN.len() + 2 + parents.len() * 32 + 4 + signer_pk.len() + payload_jcs.len(),
    );
    out.extend_from_slice(IDLOG_SIGN_DOMAIN);
    out.push(kind as u8);
    out.push(signer_role as u8);
    out.extend_from_slice(&(parents.len() as u32).to_le_bytes());
    for p in parents {
        out.extend_from_slice(&p);
    }
    out.extend_from_slice(&(signer_pk.len() as u32).to_le_bytes());
    out.extend_from_slice(signer_pk);
    out.extend_from_slice(payload_jcs.as_bytes());
    out
}

/// Computes the deterministic `BLAKE3` `entry_hash` over a signed `IdLog` envelope.
pub fn compute_entry_hash(
    parent_hashes: &[[u8; 32]],
    kind: IdLogKind,
    signer_role: SignerRole,
    signer_pk: &[u8],
    payload_jcs: &str,
    sig: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let body = id_log_signing_bytes(parent_hashes, kind, signer_role, signer_pk, payload_jcs);
    hasher.update(&body);
    hasher.update(&(sig.len() as u32).to_le_bytes());
    hasher.update(sig);
    *hasher.finalize().as_bytes()
}

/// Signs and hashes one `IdLogEntry` using an `Ed25519` signing key.
pub fn sign_id_log_entry(
    signing_key: &SigningKey,
    mut parent_hashes: Vec<[u8; 32]>,
    kind: IdLogKind,
    signer_role: SignerRole,
    payload_jcs: String,
) -> Result<IdLogEntry, IdentityError> {
    if !role_may_sign(signer_role, kind) {
        return Err(IdentityError::InvalidSignature(format!(
            "role {signer_role:?} cannot sign {kind:?}"
        )));
    }
    if kind == IdLogKind::Genesis && !parent_hashes.is_empty() {
        return Err(IdentityError::InvalidInput(
            "Genesis entry must not have parent_hashes".to_owned(),
        ));
    }
    if parent_hashes.contains(&[0u8; 32]) {
        return Err(IdentityError::InvalidInput(
            "IdLogEntry parent_hashes must not contain all-zero hash".to_owned(),
        ));
    }
    parent_hashes.sort_unstable();
    parent_hashes.dedup();
    if parent_hashes.len() > MAX_IDLOG_PARENTS {
        return Err(IdentityError::InvalidInput(format!(
            "IdLogEntry parent count {} exceeds {MAX_IDLOG_PARENTS}",
            parent_hashes.len()
        )));
    }
    if payload_jcs.trim().is_empty() {
        return Err(IdentityError::InvalidInput(
            "IdLogEntry payload_jcs must not be empty".to_owned(),
        ));
    }
    if payload_jcs.len() > MAX_IDLOG_PAYLOAD_BYTES {
        return Err(IdentityError::InvalidInput(format!(
            "IdLogEntry payload length {} exceeds {MAX_IDLOG_PAYLOAD_BYTES}",
            payload_jcs.len()
        )));
    }
    let signer_pk = signing_key.verifying_key().to_bytes().to_vec();
    let msg = id_log_signing_bytes(&parent_hashes, kind, signer_role, &signer_pk, &payload_jcs);
    let sig = signing_key.sign(&msg).to_bytes().to_vec();
    let entry_hash = compute_entry_hash(
        &parent_hashes,
        kind,
        signer_role,
        &signer_pk,
        &payload_jcs,
        &sig,
    );
    Ok(IdLogEntry {
        entry_hash,
        parent_hashes,
        kind,
        signer_role,
        signer_pk,
        payload_jcs,
        sig,
    })
}

/// Verifies hash integrity, role authority, and `Ed25519` signature of one `IdLogEntry`.
pub fn verify_id_log_entry(entry: &IdLogEntry) -> Result<(), IdentityError> {
    if !role_may_sign(entry.signer_role, entry.kind) {
        return Err(IdentityError::InvalidSignature(format!(
            "role {:?} cannot sign {:?}",
            entry.signer_role, entry.kind
        )));
    }
    if entry.kind == IdLogKind::Genesis && !entry.parent_hashes.is_empty() {
        return Err(IdentityError::InvalidInput(
            "Genesis entry must not have parent_hashes".to_owned(),
        ));
    }
    if entry.parent_hashes.len() > MAX_IDLOG_PARENTS {
        return Err(IdentityError::InvalidInput(format!(
            "IdLogEntry parent count {} exceeds {MAX_IDLOG_PARENTS}",
            entry.parent_hashes.len()
        )));
    }
    if entry.payload_jcs.trim().is_empty() {
        return Err(IdentityError::InvalidInput(
            "IdLogEntry payload_jcs must not be empty".to_owned(),
        ));
    }
    if entry.payload_jcs.len() > MAX_IDLOG_PAYLOAD_BYTES {
        return Err(IdentityError::InvalidInput(format!(
            "IdLogEntry payload length {} exceeds {MAX_IDLOG_PAYLOAD_BYTES}",
            entry.payload_jcs.len()
        )));
    }
    if entry.parent_hashes.contains(&[0u8; 32]) {
        return Err(IdentityError::InvalidInput(
            "IdLogEntry parent_hashes must not contain all-zero hash".to_owned(),
        ));
    }
    let mut seen_parents = BTreeSet::new();
    for parent in &entry.parent_hashes {
        if *parent == entry.entry_hash {
            return Err(IdentityError::InvalidInput(
                "IdLogEntry cannot list itself as a parent".to_owned(),
            ));
        }
        if !seen_parents.insert(*parent) {
            return Err(IdentityError::InvalidInput(
                "IdLogEntry contains duplicate parent_hashes".to_owned(),
            ));
        }
    }
    if !entry.parent_hashes.windows(2).all(|w| w[0] < w[1]) {
        return Err(IdentityError::InvalidInput(
            "IdLogEntry parent_hashes must be strictly ascending and unique".to_owned(),
        ));
    }
    let pk_bytes: [u8; 32] =
        entry.signer_pk.as_slice().try_into().map_err(|_| {
            IdentityError::InvalidSignature("signer_pk must be 32 bytes".to_owned())
        })?;
    let sig_bytes: [u8; 64] = entry
        .sig
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::InvalidSignature("sig must be 64 bytes".to_owned()))?;
    let expected_hash = compute_entry_hash(
        &entry.parent_hashes,
        entry.kind,
        entry.signer_role,
        &entry.signer_pk,
        &entry.payload_jcs,
        &entry.sig,
    );
    if !bool::from(expected_hash.ct_eq(&entry.entry_hash)) {
        return Err(IdentityError::InvalidSignature(
            "IdLogEntry entry_hash mismatch".to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| IdentityError::InvalidSignature("invalid Ed25519 signer_pk".to_owned()))?;
    if vk.is_weak() {
        return Err(IdentityError::InvalidSignature(
            "weak Ed25519 signer_pk".to_owned(),
        ));
    }
    let msg = id_log_signing_bytes(
        &entry.parent_hashes,
        entry.kind,
        entry.signer_role,
        &entry.signer_pk,
        &entry.payload_jcs,
    );
    vk.verify_strict(&msg, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| IdentityError::InvalidSignature("IdLogEntry signature invalid".to_owned()))
}

const fn role_may_sign(role: SignerRole, kind: IdLogKind) -> bool {
    match role {
        SignerRole::OfflineRoot => matches!(
            kind,
            IdLogKind::Genesis
                | IdLogKind::DeviceAdd
                | IdLogKind::DeviceRevoke
                | IdLogKind::RecoveryKeySet
        ),
        SignerRole::DeviceAdmin => matches!(kind, IdLogKind::DeviceAdd | IdLogKind::DeviceRevoke),
        SignerRole::Operational => false,
    }
}

fn bind_intent_signing_bytes(srx_id: &[u8; 32], node_id: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BIND_INTENT_DOMAIN.len() + 64);
    out.extend_from_slice(BIND_INTENT_DOMAIN);
    out.extend_from_slice(srx_id);
    out.extend_from_slice(node_id);
    out
}

/// Cross-signs an existing host `NodeID` under a local `SrxId`.
pub fn sign_bind_intent(srx_id: [u8; 32], host_signing_key: &SigningKey) -> BindIntent {
    let node_id = host_signing_key.verifying_key().to_bytes();
    let msg = bind_intent_signing_bytes(&srx_id, &node_id);
    let sig_ed25519 = host_signing_key.sign(&msg).to_bytes();
    BindIntent {
        srx_id,
        node_id,
        sig_ed25519,
    }
}

/// Verifies a [`BindIntent`] cross-signature.
pub fn verify_bind_intent(intent: &BindIntent) -> Result<(), IdentityError> {
    if intent.srx_id == [0u8; 32] {
        return Err(IdentityError::InvalidInput(
            "BindIntent srx_id must not be all-zero".to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(&intent.node_id)
        .map_err(|_| IdentityError::InvalidSignature("invalid BindIntent node_id".to_owned()))?;
    if vk.is_weak() {
        return Err(IdentityError::InvalidSignature(
            "weak BindIntent node_id".to_owned(),
        ));
    }
    let msg = bind_intent_signing_bytes(&intent.srx_id, &intent.node_id);
    vk.verify_strict(&msg, &Signature::from_bytes(&intent.sig_ed25519))
        .map_err(|_| IdentityError::InvalidSignature("BindIntent signature invalid".to_owned()))
}

/// Payload encoded inside `IdLogKind::DeviceAdd` entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAddPayload {
    pub node_id_hex: String,
    pub device_label: String,
    pub surface_kind: SurfaceKind,
    pub vault_mask: u8,
    pub role: SignerRole,
}

/// Payload encoded inside `IdLogKind::DeviceRevoke` entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRevokePayload {
    pub node_id_hex: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Payload encoded inside `IdLogKind::RecoveryKeySet` entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKeySetPayload {
    pub pk_rec_x25519_hex: String,
    pub min_envelope_ver: u16,
}

/// Materialized device state produced by [`merge_id_log_dag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedDeviceState {
    pub node_id: [u8; 32],
    pub device_label: String,
    pub surface_kind: SurfaceKind,
    pub vault_mask: u8,
    pub role: SignerRole,
    pub revoked: bool,
    pub issued_entry_hash: [u8; 32],
}

/// Result of deterministic causal DAG merge over `IdLogEntry` rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdLogDagState {
    pub head_hashes: Vec<[u8; 32]>,
    pub devices: BTreeMap<[u8; 32], MergedDeviceState>,
    pub revoked_nodes: BTreeSet<[u8; 32]>,
    pub recovery_key_hex: Option<String>,
    pub min_envelope_ver: u16,
}

/// Deterministically merges a causal DAG of signed `IdLogEntry` rows.
///
/// Rules:
/// * Concurrent valid `DeviceAdd` branches union cleanly.
/// * Any `DeviceRevoke` dominates concurrent `DeviceAdd` entries signed by the revoked key.
/// * Conflicting concurrent `RecoveryKeySet` heads without a resolving `OfflineRoot`
///   descendant return `IdentityFailureCode::KeyEquivocationDetected`.
pub fn merge_id_log_dag(entries: &[IdLogEntry]) -> Result<IdLogDagState, IdentityError> {
    if entries.len() > MAX_IDLOG_ENTRIES {
        return Err(IdentityError::InvalidInput(format!(
            "IdLog entry count {} exceeds {MAX_IDLOG_ENTRIES}",
            entries.len()
        )));
    }
    let mut by_hash: BTreeMap<[u8; 32], &IdLogEntry> = BTreeMap::new();
    let mut referenced_as_parent: BTreeSet<[u8; 32]> = BTreeSet::new();

    for entry in entries {
        verify_id_log_entry(entry)?;
        if let Some(prev) = by_hash.get(&entry.entry_hash) {
            if *prev != entry {
                return Err(IdentityError::InvalidInput(
                    "conflicting IdLogEntry for identical entry_hash".to_owned(),
                ));
            }
            continue;
        }
        for p in &entry.parent_hashes {
            referenced_as_parent.insert(*p);
        }
        by_hash.insert(entry.entry_hash, entry);
    }

    if has_dag_cycle(&by_hash) {
        return Err(IdentityError::InvalidInput(
            "IdLog DAG contains a cycle".to_owned(),
        ));
    }

    let genesis_entries: Vec<&&IdLogEntry> = by_hash
        .values()
        .filter(|e| e.kind == IdLogKind::Genesis)
        .collect();
    if genesis_entries.len() > 1 {
        return Err(IdentityError::Failure(
            IdentityFailureCode::KeyEquivocationDetected,
            "multiple distinct Genesis entries in IdLog DAG".to_owned(),
        ));
    }
    let genesis_root_pk: Option<&[u8]> = genesis_entries.first().map(|e| e.signer_pk.as_slice());
    if let Some(root_pk) = genesis_root_pk {
        for entry in by_hash.values() {
            if entry.signer_role == SignerRole::OfflineRoot && entry.signer_pk.as_slice() != root_pk
            {
                return Err(IdentityError::InvalidSignature(
                    "OfflineRoot entry signed by foreign root key".to_owned(),
                ));
            }
        }
    }

    let mut revoked_nodes: BTreeSet<[u8; 32]> = BTreeSet::new();
    // Phase 1: OfflineRoot revocations always apply first.
    for entry in by_hash.values() {
        if entry.kind == IdLogKind::DeviceRevoke && entry.signer_role == SignerRole::OfflineRoot {
            let payload: DeviceRevokePayload = serde_json::from_str(&entry.payload_jcs)
                .map_err(|e| IdentityError::InvalidInput(format!("DeviceRevoke payload: {e}")))?;
            if let Some(reason) = payload.reason.as_deref() {
                validate_identity_text(
                    "DeviceRevoke reason",
                    reason,
                    MAX_REVOKE_REASON_BYTES,
                    true,
                )?;
            }
            let target = decode_hex_32(&payload.node_id_hex)?;
            if target == [0u8; 32] {
                return Err(IdentityError::InvalidInput(
                    "DeviceRevoke node_id must not be all-zero".to_owned(),
                ));
            }
            revoked_nodes.insert(target);
        }
    }
    // Phase 2: DeviceAdmin revocations apply only if signer is not revoked and target is not OfflineRoot.
    for entry in by_hash.values() {
        if entry.kind == IdLogKind::DeviceRevoke && entry.signer_role == SignerRole::DeviceAdmin {
            let payload: DeviceRevokePayload = serde_json::from_str(&entry.payload_jcs)
                .map_err(|e| IdentityError::InvalidInput(format!("DeviceRevoke payload: {e}")))?;
            if let Some(reason) = payload.reason.as_deref() {
                validate_identity_text(
                    "DeviceRevoke reason",
                    reason,
                    MAX_REVOKE_REASON_BYTES,
                    true,
                )?;
            }
            let target = decode_hex_32(&payload.node_id_hex)?;
            if target == [0u8; 32] {
                return Err(IdentityError::InvalidInput(
                    "DeviceRevoke node_id must not be all-zero".to_owned(),
                ));
            }
            if genesis_root_pk.is_some_and(|root_pk| root_pk == target.as_slice()) {
                return Err(IdentityError::InvalidSignature(
                    "DeviceAdmin cannot revoke OfflineRoot key".to_owned(),
                ));
            }
            let signer_pk_arr: [u8; 32] = entry.signer_pk.as_slice().try_into().map_err(|_| {
                IdentityError::InvalidSignature("signer_pk must be 32 bytes".to_owned())
            })?;
            if !revoked_nodes.contains(&signer_pk_arr) {
                revoked_nodes.insert(target);
            }
        }
    }

    // Validate all RecoveryKeySet entries and check concurrent unresolved equivocation.
    let rec_entries: Vec<&&IdLogEntry> = by_hash
        .values()
        .filter(|e| e.kind == IdLogKind::RecoveryKeySet)
        .collect();
    let mut max_min_envelope_ver = IDENTITY_ENVELOPE_VER_V1;
    let mut parsed_rec: BTreeMap<[u8; 32], (String, u16)> = BTreeMap::new();
    for entry in &rec_entries {
        let payload: RecoveryKeySetPayload = serde_json::from_str(&entry.payload_jcs)
            .map_err(|e| IdentityError::InvalidInput(format!("RecoveryKeySet payload: {e}")))?;
        let pk_bytes = decode_hex_32(&payload.pk_rec_x25519_hex)?;
        if pk_bytes == [0u8; 32] {
            return Err(IdentityError::InvalidInput(
                "RecoveryKeySet pk_rec_x25519 must not be all-zero".to_owned(),
            ));
        }
        if payload.min_envelope_ver < IDENTITY_ENVELOPE_VER_V1 {
            return Err(IdentityError::InvalidInput(format!(
                "RecoveryKeySet min_envelope_ver {} below minimum {IDENTITY_ENVELOPE_VER_V1}",
                payload.min_envelope_ver
            )));
        }
        if payload.min_envelope_ver > max_min_envelope_ver {
            max_min_envelope_ver = payload.min_envelope_ver;
        }
        parsed_rec.insert(
            entry.entry_hash,
            (payload.pk_rec_x25519_hex, payload.min_envelope_ver),
        );
    }
    let mut rec_tips: Vec<(&IdLogEntry, String, u16)> = Vec::new();
    for entry in &rec_entries {
        let is_ancestor_of_other_rec = rec_entries.iter().any(|other| {
            other.entry_hash != entry.entry_hash
                && is_ancestor(&by_hash, entry.entry_hash, other.entry_hash)
        });
        if !is_ancestor_of_other_rec && let Some((pk, ver)) = parsed_rec.get(&entry.entry_hash) {
            rec_tips.push((**entry, pk.clone(), *ver));
        }
    }
    if rec_tips.len() > 1 {
        let first_pk = &rec_tips[0].1;
        if rec_tips.iter().any(|(_, pk, _)| pk != first_pk) {
            return Err(IdentityError::Failure(
                IdentityFailureCode::KeyEquivocationDetected,
                "concurrent conflicting RecoveryKeySet branches detected".to_owned(),
            ));
        }
    }

    let mut devices: BTreeMap<[u8; 32], MergedDeviceState> = BTreeMap::new();
    for entry in by_hash.values() {
        if entry.kind != IdLogKind::DeviceAdd {
            continue;
        }
        // Revocation dominates any concurrent DeviceAdd signed by the revoked key.
        let signer_pk_arr: [u8; 32] = entry.signer_pk.as_slice().try_into().map_err(|_| {
            IdentityError::InvalidSignature("signer_pk must be 32 bytes".to_owned())
        })?;
        if revoked_nodes.contains(&signer_pk_arr) {
            continue;
        }
        let payload: DeviceAddPayload = serde_json::from_str(&entry.payload_jcs)
            .map_err(|e| IdentityError::InvalidInput(format!("DeviceAdd payload: {e}")))?;
        if payload.role == SignerRole::OfflineRoot {
            return Err(IdentityError::InvalidInput(
                "DeviceAdd cannot delegate OfflineRoot role".to_owned(),
            ));
        }
        validate_identity_text(
            "DeviceAdd device_label",
            &payload.device_label,
            MAX_DEVICE_LABEL_BYTES,
            false,
        )?;
        let node_id = decode_hex_32(&payload.node_id_hex)?;
        if node_id == [0u8; 32] {
            return Err(IdentityError::InvalidInput(
                "DeviceAdd node_id must not be all-zero".to_owned(),
            ));
        }
        if VerifyingKey::from_bytes(&node_id).is_ok_and(|vk| vk.is_weak()) {
            return Err(IdentityError::InvalidInput(
                "DeviceAdd node_id must not be a weak Ed25519 key".to_owned(),
            ));
        }
        if payload.role == SignerRole::DeviceAdmin && !is_valid_ed25519_pk(&node_id) {
            return Err(IdentityError::InvalidInput(
                "DeviceAdmin DeviceAdd node_id must be a valid non-weak Ed25519 public key"
                    .to_owned(),
            ));
        }
        let revoked = revoked_nodes.contains(&node_id);
        devices.insert(
            node_id,
            MergedDeviceState {
                node_id,
                device_label: payload.device_label,
                surface_kind: payload.surface_kind,
                vault_mask: if payload.surface_kind == SurfaceKind::TvKiosk {
                    payload.vault_mask & srx_proto::VAULT_MASK_DISPLAY
                } else {
                    payload.vault_mask
                },
                role: payload.role,
                revoked,
                issued_entry_hash: entry.entry_hash,
            },
        );
    }
    for revoked_id in &revoked_nodes {
        if let Some(dev) = devices.get_mut(revoked_id) {
            dev.revoked = true;
        }
    }

    let head_hashes: Vec<[u8; 32]> = by_hash
        .keys()
        .copied()
        .filter(|h| !referenced_as_parent.contains(h))
        .collect();
    let recovery_key_hex = rec_tips.first().map(|(_, pk, _)| pk.clone());

    Ok(IdLogDagState {
        head_hashes,
        devices,
        revoked_nodes,
        recovery_key_hex,
        min_envelope_ver: max_min_envelope_ver,
    })
}

fn is_valid_ed25519_pk(bytes: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(bytes).is_ok_and(|vk| !vk.is_weak())
}

fn has_dag_cycle(by_hash: &BTreeMap<[u8; 32], &IdLogEntry>) -> bool {
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut color: BTreeMap<[u8; 32], u8> = BTreeMap::new();
    for &start in by_hash.keys() {
        if color.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<([u8; 32], usize)> = vec![(start, 0)];
        color.insert(start, 1);
        while let Some((node, idx)) = stack.last_mut() {
            let Some(entry) = by_hash.get(node) else {
                color.insert(*node, 2);
                stack.pop();
                continue;
            };
            if *idx >= entry.parent_hashes.len() {
                color.insert(*node, 2);
                stack.pop();
                continue;
            }
            let parent = entry.parent_hashes[*idx];
            *idx += 1;
            if !by_hash.contains_key(&parent) {
                continue;
            }
            match color.get(&parent).copied().unwrap_or(0) {
                1 => return true,
                0 => {
                    color.insert(parent, 1);
                    stack.push((parent, 0));
                }
                _ => {}
            }
        }
    }
    false
}

fn is_ancestor(
    by_hash: &BTreeMap<[u8; 32], &IdLogEntry>,
    candidate: [u8; 32],
    target: [u8; 32],
) -> bool {
    let mut stack = Vec::new();
    let mut visited = BTreeSet::new();
    if let Some(t) = by_hash.get(&target) {
        stack.extend_from_slice(&t.parent_hashes);
    }
    while let Some(curr) = stack.pop() {
        if curr == candidate {
            return true;
        }
        if !visited.insert(curr) {
            continue;
        }
        if let Some(node) = by_hash.get(&curr) {
            stack.extend_from_slice(&node.parent_hashes);
        }
    }
    false
}

fn vault_header_signing_bytes(header: &VaultEpochHeader) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        VAULT_WRITER_DOMAIN.len() + 32 + 1 + 8 + 2 + 32 + header.stanzas.len() * 64,
    );
    out.extend_from_slice(VAULT_WRITER_DOMAIN);
    out.extend_from_slice(&header.srx_id);
    out.push(header.vault_id as u8);
    out.extend_from_slice(&header.vault_epoch.to_le_bytes());
    out.extend_from_slice(&header.envelope_ver.to_le_bytes());
    out.extend_from_slice(&header.writer_node_id);
    out.extend_from_slice(&(header.stanzas.len() as u32).to_le_bytes());
    for stanza in &header.stanzas {
        out.extend_from_slice(&stanza.recipient_id);
        out.extend_from_slice(&(stanza.encap_pk.len() as u32).to_le_bytes());
        out.extend_from_slice(&stanza.encap_pk);
        out.extend_from_slice(&(stanza.wrapped_dek.len() as u32).to_le_bytes());
        out.extend_from_slice(&stanza.wrapped_dek);
    }
    out
}

/// Signs a [`VaultEpochHeader`] with the writer device's operational `Ed25519` key.
pub fn sign_vault_header(header: &mut VaultEpochHeader, writer_key: &SigningKey) {
    header.writer_node_id = writer_key.verifying_key().to_bytes();
    let msg = vault_header_signing_bytes(header);
    header.writer_sig = writer_key.sign(&msg).to_bytes();
}

/// Verifies a detached writer signature on a [`VaultEpochHeader`] and blocks `TvKiosk` writes.
pub fn verify_vault_writer_sig(
    header: &VaultEpochHeader,
    cert: &DeviceCert,
) -> Result<(), IdentityError> {
    if cert.surface_kind == SurfaceKind::TvKiosk {
        return Err(IdentityError::Failure(
            IdentityFailureCode::TvWriteRejected,
            "TvKiosk peers cannot sign vault updates".to_owned(),
        ));
    }
    if header.srx_id == [0u8; 32] {
        return Err(IdentityError::InvalidInput(
            "VaultEpochHeader srx_id must not be all-zero".to_owned(),
        ));
    }
    if header.vault_epoch == 0 {
        return Err(IdentityError::InvalidInput(
            "VaultEpochHeader vault_epoch must be non-zero".to_owned(),
        ));
    }
    if header.envelope_ver < IDENTITY_ENVELOPE_VER_V1 {
        return Err(IdentityError::InvalidInput(format!(
            "VaultEpochHeader envelope_ver {} below minimum {IDENTITY_ENVELOPE_VER_V1}",
            header.envelope_ver
        )));
    }
    if header.stanzas.len() > MAX_RECIPIENT_STANZAS {
        return Err(IdentityError::InvalidInput(format!(
            "VaultEpochHeader stanza count {} exceeds {MAX_RECIPIENT_STANZAS}",
            header.stanzas.len()
        )));
    }
    if cert.srx_id != header.srx_id || cert.node_id != header.writer_node_id {
        return Err(IdentityError::InvalidSignature(
            "writer DeviceCert does not match VaultEpochHeader".to_owned(),
        ));
    }
    if cert.vault_mask & header.vault_id.mask_bit() == 0 {
        return Err(IdentityError::InvalidSignature(
            "writer DeviceCert lacks permission for this vault".to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(&header.writer_node_id)
        .map_err(|_| IdentityError::InvalidSignature("invalid writer_node_id".to_owned()))?;
    if vk.is_weak() {
        return Err(IdentityError::InvalidSignature(
            "weak writer_node_id".to_owned(),
        ));
    }
    let msg = vault_header_signing_bytes(header);
    vk.verify_strict(&msg, &Signature::from_bytes(&header.writer_sig))
        .map_err(|_| {
            IdentityError::InvalidSignature("VaultEpochHeader writer_sig invalid".to_owned())
        })
}

// ---------------------------------------------------------------------------
// ADR-0027 (v0.3.0): Sensitive Vaults 2, 3, and 4
// ---------------------------------------------------------------------------

fn hash_len_prefixed_sha256(hasher: &mut Sha256, value: &str) {
    let bytes = value.as_bytes();
    hasher.update((bytes.len() as u32).to_le_bytes());
    hasher.update(bytes);
}

fn hash_approval_decision(hasher: &mut Sha256, decision: &ApprovalDecision) {
    match decision {
        ApprovalDecision::ApproveOnce => hasher.update([0u8]),
        ApprovalDecision::AllowForSession { grant_scope, ttl_s } => {
            hasher.update([1u8]);
            hash_len_prefixed_sha256(hasher, grant_scope);
            hasher.update(ttl_s.to_le_bytes());
        }
        ApprovalDecision::Deny => hasher.update([2u8]),
        ApprovalDecision::DenyWithSteer { note } => {
            hasher.update([3u8]);
            hash_len_prefixed_sha256(hasher, note);
        }
        ApprovalDecision::DeferToDesktop => hasher.update([4u8]),
        ApprovalDecision::SelectOption { option_idx } => {
            hasher.update([5u8, *option_idx]);
        }
        ApprovalDecision::WaiveAvailabilityHold { reason } => {
            hasher.update([6u8]);
            hash_len_prefixed_sha256(hasher, reason);
        }
    }
}

/// Computes the canonical `ApprovalReceipt` digest matching `srx-mobile::security::approval_receipt_digest`.
pub fn canonical_approval_receipt_digest(receipt: &ApprovalReceipt) -> [u8; 32] {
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
    hash_approval_decision(&mut hasher, &receipt.decision);
    hasher.update(receipt.expires_ns.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Verifies a Vault `2` (**Security Policy**) apply request against a signed `Ed25519` `ApprovalReceipt`.
pub fn verify_policy_vault_apply(
    req: &PolicyVaultApplyReq,
    expected_policy_digest: &[u8; 32],
    approver_ed25519_pk: &[u8; 32],
    now_ns: i64,
) -> Result<(), IdentityError> {
    if req.vault_epoch == 0 {
        return Err(IdentityError::InvalidInput(
            "PolicyVaultApplyReq vault_epoch must be non-zero".to_owned(),
        ));
    }
    let declared_digest = decode_hex_32(&req.policy_digest_hex)?;
    if declared_digest.ct_eq(expected_policy_digest).unwrap_u8() != 1 {
        return Err(IdentityError::Failure(
            IdentityFailureCode::ApprovalReceiptRequired,
            "policy digest does not match expected digest".to_owned(),
        ));
    }
    let Some(ref receipt) = req.approval_receipt else {
        return Err(IdentityError::Failure(
            IdentityFailureCode::ApprovalReceiptRequired,
            "Vault 2 SecurityPolicy update requires an ApprovalReceipt".to_owned(),
        ));
    };
    if !matches!(
        receipt.decision,
        ApprovalDecision::ApproveOnce | ApprovalDecision::AllowForSession { .. }
    ) {
        return Err(IdentityError::Failure(
            IdentityFailureCode::ApprovalReceiptRequired,
            "ApprovalReceipt decision must approve the policy update".to_owned(),
        ));
    }
    if receipt.expires_ns <= now_ns {
        return Err(IdentityError::Failure(
            IdentityFailureCode::ApprovalReceiptRequired,
            "ApprovalReceipt has expired".to_owned(),
        ));
    }
    if receipt
        .action_digest
        .0
        .ct_eq(expected_policy_digest)
        .unwrap_u8()
        != 1
    {
        return Err(IdentityError::Failure(
            IdentityFailureCode::ApprovalReceiptRequired,
            "ApprovalReceipt action_digest does not match policy digest".to_owned(),
        ));
    }
    let sig_bytes = match receipt.signature {
        HardwareSig::Ed25519(sig) => sig,
        HardwareSig::EcdsaP256Der(_) => {
            return Err(IdentityError::Failure(
                IdentityFailureCode::ApprovalReceiptRequired,
                "Vault 2 local apply requires an Ed25519 ApprovalReceipt".to_owned(),
            ));
        }
    };
    let vk = VerifyingKey::from_bytes(approver_ed25519_pk).map_err(|_| {
        IdentityError::Failure(
            IdentityFailureCode::ApprovalReceiptRequired,
            "invalid approver Ed25519 public key".to_owned(),
        )
    })?;
    if vk.is_weak() {
        return Err(IdentityError::Failure(
            IdentityFailureCode::ApprovalReceiptRequired,
            "weak approver Ed25519 public key".to_owned(),
        ));
    }
    let digest = canonical_approval_receipt_digest(receipt);
    vk.verify_strict(&digest, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| {
            IdentityError::Failure(
                IdentityFailureCode::ApprovalReceiptRequired,
                "ApprovalReceipt Ed25519 signature invalid".to_owned(),
            )
        })
}

/// Validates a static BYOK entry before Vault `3` (**Secrets**) sealing or ingest.
pub fn validate_byok_secret_entry(entry: &ByokSecretEntry) -> Result<(), IdentityError> {
    if entry.kind != ByokSecretKind::StaticApiKey {
        return Err(IdentityError::InvalidInput(
            "Vault 3 accepts StaticApiKey BYOK entries only".to_owned(),
        ));
    }
    if entry.provider.trim().is_empty()
        || entry.provider.len() > 64
        || entry.provider.chars().any(is_unsafe_identity_char)
    {
        return Err(IdentityError::InvalidInput(
            "invalid BYOK provider identifier".to_owned(),
        ));
    }
    if entry.key_label.trim().is_empty()
        || entry.key_label.len() > MAX_DEVICE_LABEL_BYTES
        || entry.key_label.chars().any(is_unsafe_identity_char)
    {
        return Err(IdentityError::InvalidInput(
            "invalid BYOK key_label".to_owned(),
        ));
    }
    if entry.secret_utf8.is_empty() || entry.secret_utf8.len() > MAX_BYOK_SECRET_BYTES {
        return Err(IdentityError::InvalidInput(
            "BYOK secret must be between 1 and 4096 bytes".to_owned(),
        ));
    }
    let lower = entry.secret_utf8.to_ascii_lowercase();
    if entry.secret_utf8.starts_with("eyJ")
        || lower.contains("cookie:")
        || lower.contains("refresh_token")
    {
        return Err(IdentityError::InvalidInput(
            "Vault 3 rejects OAuth tokens and session cookies".to_owned(),
        ));
    }
    Ok(())
}

/// Enforces Vault `3` two-tier device attestation and ephemeral JIT lease limits.
pub fn verify_secrets_jit_unwrap(policy: &SecretsVaultUnwrapPolicy) -> Result<(), IdentityError> {
    if policy.attestation_tier < DeviceAttestationTier::OsKeychainBiometric {
        return Err(IdentityError::Failure(
            IdentityFailureCode::AttestationRequired,
            "Vault 3 unwrap requires OS keychain or hardware attestation".to_owned(),
        ));
    }
    if policy.lease_ttl_secs == 0 || policy.lease_ttl_secs > MAX_SECRETS_JIT_LEASE_SECS {
        return Err(IdentityError::InvalidInput(format!(
            "Vault 3 JIT lease_ttl_secs must be in 1..={MAX_SECRETS_JIT_LEASE_SECS}"
        )));
    }
    if policy.disk_persist {
        return Err(IdentityError::InvalidInput(
            "Vault 3 secrets must not persist decrypted bytes to disk".to_owned(),
        ));
    }
    Ok(())
}

/// Builds a sorted, deduplicated BYOK rotation checklist for `RecoveryKeySet` rotation.
pub fn build_recovery_rotation_checklist(active_secret_providers: &[String]) -> Vec<String> {
    let mut unique = BTreeSet::new();
    for raw in active_secret_providers {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !trimmed.chars().any(is_unsafe_identity_char) {
            unique.insert(format!(
                "Rotate BYOK static API key for provider `{trimmed}`"
            ));
        }
    }
    unique.into_iter().collect()
}

/// Signs an `OfflineRoot` `IdLogKind::RecoveryKeySet` rotation entry and produces a BYOK checklist.
pub fn build_recovery_rotation_entry(
    root_sk: &SigningKey,
    parents: Vec<[u8; 32]>,
    new_pk_rec_x25519: [u8; 32],
    min_envelope_ver: u16,
    active_secret_providers: &[String],
) -> Result<(IdLogEntry, Vec<String>), IdentityError> {
    if new_pk_rec_x25519 == [0u8; 32] {
        return Err(IdentityError::InvalidInput(
            "RecoveryKeySet new_pk_rec_x25519 must not be all-zero".to_owned(),
        ));
    }
    if min_envelope_ver < IDENTITY_ENVELOPE_VER_V1 {
        return Err(IdentityError::InvalidInput(format!(
            "min_envelope_ver {min_envelope_ver} below minimum {IDENTITY_ENVELOPE_VER_V1}"
        )));
    }
    let payload_jcs = serde_json::to_string(&RecoveryKeySetPayload {
        pk_rec_x25519_hex: encode_hex_32(&new_pk_rec_x25519),
        min_envelope_ver,
    })
    .map_err(|e| IdentityError::InvalidInput(format!("encode RecoveryKeySet payload: {e}")))?;
    let entry = sign_id_log_entry(
        root_sk,
        parents,
        IdLogKind::RecoveryKeySet,
        SignerRole::OfflineRoot,
        payload_jcs,
    )?;
    let checklist = build_recovery_rotation_checklist(active_secret_providers);
    Ok((entry, checklist))
}

/// Computes the deterministic `BLAKE3` Merkle hash for a Vault `4` (**History & Memory**) chunk.
pub fn compute_history_chunk_hash(
    merkle_parent: Option<[u8; 32]>,
    scrubbed_utf8: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(VAULT_HISTORY_CHUNK_DOMAIN);
    hasher.update(&merkle_parent.unwrap_or([0u8; 32]));
    hasher.update(scrubbed_utf8.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Validates tombstone status, Merkle integrity, remote quarantine, and secret scrubbing for Vault `4`.
pub fn validate_and_scrub_history_chunk(
    chunk: &HistoryMemoryChunk,
    purged_hashes: &BTreeSet<[u8; 32]>,
    is_remote_ingest: bool,
) -> Result<(), IdentityError> {
    if purged_hashes.contains(&chunk.chunk_hash) {
        return Err(IdentityError::Failure(
            IdentityFailureCode::PurgedChunkRejected,
            "Vault 4 chunk hash is tombstoned by VaultPurgeChunk".to_owned(),
        ));
    }
    let expected_hash = compute_history_chunk_hash(chunk.merkle_parent, &chunk.scrubbed_utf8);
    if expected_hash.ct_eq(&chunk.chunk_hash).unwrap_u8() != 1 {
        return Err(IdentityError::InvalidInput(
            "Vault 4 chunk_hash does not match Merkle parent and payload".to_owned(),
        ));
    }
    if is_remote_ingest && chunk.quarantine != MemoryFactQuarantineState::Quarantined {
        return Err(IdentityError::InvalidInput(
            "remote Vault 4 memory_facts must enter Quarantined state".to_owned(),
        ));
    }
    let matcher = LinearSecretMatcher::new();
    if matches!(
        matcher.scan(chunk.scrubbed_utf8.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(IdentityError::Failure(
            IdentityFailureCode::SecretLeakBlocked,
            "Vault 4 chunk contains unredacted secret pattern".to_owned(),
        ));
    }
    #[cfg(feature = "vault-history-scrub")]
    {
        let mut scrubber = srx_sandbox::StreamingSecretScrubber::new();
        for slice in chunk.scrubbed_utf8.as_bytes().chunks(128) {
            if matches!(scrubber.push_chunk(slice), ScrubStatus::SecretFound { .. }) {
                return Err(IdentityError::Failure(
                    IdentityFailureCode::SecretLeakBlocked,
                    "Vault 4 streaming scrubber detected encoded or split secret".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn vault_purge_chunk_signing_bytes(purge: &VaultPurgeChunk) -> Vec<u8> {
    let mut out = Vec::with_capacity(VAULT_PURGE_CHUNK_DOMAIN.len() + 112);
    out.extend_from_slice(VAULT_PURGE_CHUNK_DOMAIN);
    out.extend_from_slice(&purge.srx_id);
    out.extend_from_slice(&purge.vault_epoch.to_le_bytes());
    out.extend_from_slice(&purge.chunk_hash);
    out.extend_from_slice(&purge.purged_ns.to_le_bytes());
    out.extend_from_slice(&purge.signer_node_id);
    out
}

/// Signs a Vault `4` chunk purge tombstone (rejects `TvKiosk` peers).
pub fn sign_vault_purge_chunk(
    srx_id: [u8; 32],
    vault_epoch: u64,
    chunk_hash: [u8; 32],
    purged_ns: i64,
    signer_cert: &DeviceCert,
    signer_sk: &SigningKey,
) -> Result<VaultPurgeChunk, IdentityError> {
    if signer_cert.surface_kind == SurfaceKind::TvKiosk {
        return Err(IdentityError::Failure(
            IdentityFailureCode::TvWriteRejected,
            "TvKiosk peers cannot sign VaultPurgeChunk tombstones".to_owned(),
        ));
    }
    if srx_id == [0u8; 32] || chunk_hash == [0u8; 32] || vault_epoch == 0 {
        return Err(IdentityError::InvalidInput(
            "VaultPurgeChunk requires non-zero srx_id, chunk_hash, and vault_epoch".to_owned(),
        ));
    }
    let signer_node_id = signer_sk.verifying_key().to_bytes();
    if signer_cert.srx_id != srx_id || signer_cert.node_id != signer_node_id {
        return Err(IdentityError::InvalidSignature(
            "signer DeviceCert does not match VaultPurgeChunk signer".to_owned(),
        ));
    }
    let mut purge = VaultPurgeChunk {
        srx_id,
        vault_epoch,
        chunk_hash,
        purged_ns,
        signer_node_id,
        sig: [0u8; 64],
    };
    let msg = vault_purge_chunk_signing_bytes(&purge);
    purge.sig = signer_sk.sign(&msg).to_bytes();
    Ok(purge)
}

/// Verifies a signed Vault `4` chunk purge tombstone and rejects `TvKiosk` signers.
pub fn verify_vault_purge_chunk(
    purge: &VaultPurgeChunk,
    signer_cert: &DeviceCert,
) -> Result<(), IdentityError> {
    if signer_cert.surface_kind == SurfaceKind::TvKiosk {
        return Err(IdentityError::Failure(
            IdentityFailureCode::TvWriteRejected,
            "TvKiosk peers cannot sign VaultPurgeChunk tombstones".to_owned(),
        ));
    }
    if purge.srx_id == [0u8; 32] || purge.chunk_hash == [0u8; 32] || purge.vault_epoch == 0 {
        return Err(IdentityError::InvalidInput(
            "VaultPurgeChunk requires non-zero srx_id, chunk_hash, and vault_epoch".to_owned(),
        ));
    }
    if signer_cert.srx_id != purge.srx_id || signer_cert.node_id != purge.signer_node_id {
        return Err(IdentityError::InvalidSignature(
            "signer DeviceCert does not match VaultPurgeChunk".to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(&purge.signer_node_id)
        .map_err(|_| IdentityError::InvalidSignature("invalid purge signer_node_id".to_owned()))?;
    if vk.is_weak() {
        return Err(IdentityError::InvalidSignature(
            "weak purge signer_node_id".to_owned(),
        ));
    }
    let msg = vault_purge_chunk_signing_bytes(purge);
    vk.verify_strict(&msg, &Signature::from_bytes(&purge.sig))
        .map_err(|_| IdentityError::InvalidSignature("VaultPurgeChunk sig invalid".to_owned()))
}

#[cfg(feature = "identity-sync")]
mod envelope {
    use super::*;
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
    use ring::rand::{SecureRandom, SystemRandom};
    use srx_proto::{RecipientStanza, VaultId};

    const STANZA_HKDF_INFO: &[u8] = b"srx.identity.dek.x25519.chacha20poly1305.v1";

    struct KeyLen32;
    impl KeyType for KeyLen32 {
        fn len(&self) -> usize {
            32
        }
    }

    /// Encrypted vault snapshot envelope carrying `O(N)` recipient DEK stanzas.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct VaultCipherEnvelope {
        pub header: VaultEpochHeader,
        pub nonce: [u8; 12],
        pub ciphertext: Vec<u8>,
    }

    fn derive_wrap_key(
        shared: &[u8; 32],
        srx_id: &[u8; 32],
        vault_id: VaultId,
        vault_epoch: u64,
        ephem_pk: &[u8; 32],
        recipient_pk: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        let mut salt_in = Vec::with_capacity(32 + 1 + 8 + 32 + 32);
        salt_in.extend_from_slice(srx_id);
        salt_in.push(vault_id as u8);
        salt_in.extend_from_slice(&vault_epoch.to_le_bytes());
        salt_in.extend_from_slice(ephem_pk);
        salt_in.extend_from_slice(recipient_pk);
        let salt = Salt::new(HKDF_SHA256, &salt_in);
        let prk = salt.extract(shared);
        let mut key = Zeroizing::new([0u8; 32]);
        let okm = prk
            .expand(&[STANZA_HKDF_INFO], KeyLen32)
            .map_err(|_| IdentityError::InvalidInput("HKDF expand failed".to_owned()))?;
        okm.fill(key.as_mut())
            .map_err(|_| IdentityError::InvalidInput("HKDF fill failed".to_owned()))?;
        Ok(key)
    }

    fn vault_payload_aad(header: &VaultEpochHeader) -> Vec<u8> {
        let mut aad = Vec::with_capacity(32 + 32 + 1 + 8 + 2);
        aad.extend_from_slice(&header.srx_id);
        aad.extend_from_slice(&header.writer_node_id);
        aad.push(header.vault_id as u8);
        aad.extend_from_slice(&header.vault_epoch.to_le_bytes());
        aad.extend_from_slice(&header.envelope_ver.to_le_bytes());
        aad
    }

    /// Wraps a 32-byte vault DEK for up to [`MAX_RECIPIENT_STANZAS`] recipients (`X25519` + `ChaCha20-Poly1305`).
    pub fn wrap_dek_for_recipients(
        srx_id: [u8; 32],
        vault_id: VaultId,
        vault_epoch: u64,
        dek: &[u8; 32],
        recipients: &[([u8; 32], [u8; 32])],
    ) -> Result<Vec<RecipientStanza>, IdentityError> {
        if srx_id == [0u8; 32] {
            return Err(IdentityError::InvalidInput(
                "srx_id must not be all-zero".to_owned(),
            ));
        }
        if vault_epoch == 0 {
            return Err(IdentityError::InvalidInput(
                "vault_epoch must be non-zero".to_owned(),
            ));
        }
        if *dek == [0u8; 32] {
            return Err(IdentityError::InvalidInput(
                "dek must not be all-zero".to_owned(),
            ));
        }
        if recipients.is_empty() || recipients.len() > MAX_RECIPIENT_STANZAS {
            return Err(IdentityError::InvalidInput(format!(
                "recipient count {} must be in 1..={MAX_RECIPIENT_STANZAS}",
                recipients.len()
            )));
        }
        let rng = SystemRandom::new();
        let mut seen_ids = BTreeSet::new();
        let mut stanzas = Vec::with_capacity(recipients.len());
        for (recipient_id, recipient_pk) in recipients {
            if *recipient_id == [0u8; 32] {
                return Err(IdentityError::InvalidInput(
                    "recipient_id must not be all-zero".to_owned(),
                ));
            }
            if *recipient_pk == [0u8; 32] {
                return Err(IdentityError::InvalidInput(
                    "recipient_pk must not be all-zero".to_owned(),
                ));
            }
            if !seen_ids.insert(*recipient_id) {
                return Err(IdentityError::InvalidInput(
                    "duplicate recipient_id in DEK wrap list".to_owned(),
                ));
            }
            let mut ephem_sk = Zeroizing::new([0u8; 32]);
            rng.fill(ephem_sk.as_mut())
                .map_err(|_| IdentityError::InvalidInput("CSPRNG failure".to_owned()))?;
            let ephem = X25519Key::from_secret_bytes(*ephem_sk);
            let ephem_pk = ephem.public_key();
            let shared = ephem
                .agree_x25519(recipient_pk)
                .map_err(|e| IdentityError::InvalidInput(e.to_string()))?;
            let wrap_key = derive_wrap_key(
                &shared,
                &srx_id,
                vault_id,
                vault_epoch,
                &ephem_pk,
                recipient_pk,
            )?;

            let mut nonce = [0u8; 12];
            rng.fill(&mut nonce)
                .map_err(|_| IdentityError::InvalidInput("CSPRNG nonce failure".to_owned()))?;
            let unbound = UnboundKey::new(&CHACHA20_POLY1305, wrap_key.as_ref())
                .map_err(|_| IdentityError::InvalidInput("AEAD key init failed".to_owned()))?;
            let key = LessSafeKey::new(unbound);
            let mut buf = Zeroizing::new(dek.to_vec());
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(recipient_id.as_slice()),
                &mut *buf,
            )
            .map_err(|_| IdentityError::InvalidInput("AEAD stanza seal failed".to_owned()))?;
            let mut wrapped_dek = Vec::with_capacity(12 + buf.len());
            wrapped_dek.extend_from_slice(&nonce);
            wrapped_dek.extend_from_slice(&buf);
            stanzas.push(RecipientStanza {
                recipient_id: *recipient_id,
                encap_pk: ephem_pk.to_vec(),
                wrapped_dek,
            });
        }
        Ok(stanzas)
    }

    /// Unwraps the 32-byte vault DEK for `recipient_id` using its `X25519Key`.
    pub fn unwrap_dek_for_recipient(
        srx_id: [u8; 32],
        vault_id: VaultId,
        vault_epoch: u64,
        recipient_id: [u8; 32],
        recipient_key: &X25519Key,
        stanzas: &[RecipientStanza],
    ) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        if srx_id == [0u8; 32] {
            return Err(IdentityError::InvalidInput(
                "srx_id must not be all-zero".to_owned(),
            ));
        }
        if vault_epoch == 0 {
            return Err(IdentityError::InvalidInput(
                "vault_epoch must be non-zero".to_owned(),
            ));
        }
        if recipient_id == [0u8; 32] {
            return Err(IdentityError::InvalidInput(
                "recipient_id must not be all-zero".to_owned(),
            ));
        }
        if stanzas.len() > MAX_RECIPIENT_STANZAS {
            return Err(IdentityError::InvalidInput(format!(
                "stanza count {} exceeds {MAX_RECIPIENT_STANZAS}",
                stanzas.len()
            )));
        }
        if stanzas.is_empty() {
            return Err(IdentityError::Failure(
                IdentityFailureCode::AeadTagMismatch,
                "no DEK stanzas present".to_owned(),
            ));
        }
        let mut seen_ids = BTreeSet::new();
        for stanza in stanzas {
            if !seen_ids.insert(stanza.recipient_id) {
                return Err(IdentityError::InvalidInput(
                    "duplicate recipient_id in DEK stanza list".to_owned(),
                ));
            }
        }
        let Some(stanza) = stanzas.iter().find(|s| s.recipient_id == recipient_id) else {
            return Err(IdentityError::Failure(
                IdentityFailureCode::AeadTagMismatch,
                "no DEK stanza for recipient".to_owned(),
            ));
        };
        let ephem_pk: [u8; 32] = stanza
            .encap_pk
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidInput("encap_pk must be 32 bytes".to_owned()))?;
        if ephem_pk == [0u8; 32] {
            return Err(IdentityError::InvalidInput(
                "encap_pk must not be all-zero".to_owned(),
            ));
        }
        if stanza.wrapped_dek.len() != 12 + 32 + 16 {
            return Err(IdentityError::Failure(
                IdentityFailureCode::AeadTagMismatch,
                "invalid wrapped_dek length".to_owned(),
            ));
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&stanza.wrapped_dek[..12]);
        let shared = recipient_key
            .agree_x25519(&ephem_pk)
            .map_err(|e| IdentityError::InvalidInput(e.to_string()))?;
        let wrap_key = derive_wrap_key(
            &shared,
            &srx_id,
            vault_id,
            vault_epoch,
            &ephem_pk,
            &recipient_key.public_key(),
        )?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, wrap_key.as_ref())
            .map_err(|_| IdentityError::InvalidInput("AEAD key init failed".to_owned()))?;
        let key = LessSafeKey::new(unbound);
        let mut in_out = Zeroizing::new(stanza.wrapped_dek[12..].to_vec());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(recipient_id.as_slice()),
                &mut in_out,
            )
            .map_err(|_| {
                IdentityError::Failure(
                    IdentityFailureCode::AeadTagMismatch,
                    "DEK stanza AEAD authentication failed".to_owned(),
                )
            })?;
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(plain);
        Ok(dek)
    }

    /// Encrypts and signs one vault snapshot for the given active recipients.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_vault_snapshot(
        srx_id: [u8; 32],
        vault_id: VaultId,
        vault_epoch: u64,
        writer_cert: &DeviceCert,
        writer_key: &SigningKey,
        recipients: &[([u8; 32], [u8; 32])],
        plaintext_snapshot: &[u8],
    ) -> Result<VaultCipherEnvelope, IdentityError> {
        if writer_cert.surface_kind == SurfaceKind::TvKiosk {
            return Err(IdentityError::Failure(
                IdentityFailureCode::TvWriteRejected,
                "TvKiosk peers cannot seal vault snapshots".to_owned(),
            ));
        }
        if plaintext_snapshot.len() > MAX_VAULT_SNAPSHOT_BYTES {
            return Err(IdentityError::InvalidInput(format!(
                "vault snapshot size {} exceeds {MAX_VAULT_SNAPSHOT_BYTES}",
                plaintext_snapshot.len()
            )));
        }
        if writer_cert.srx_id != srx_id
            || writer_cert.node_id != writer_key.verifying_key().to_bytes()
        {
            return Err(IdentityError::InvalidSignature(
                "writer DeviceCert does not match signer or srx_id".to_owned(),
            ));
        }
        if writer_cert.vault_mask & vault_id.mask_bit() == 0 {
            return Err(IdentityError::InvalidSignature(
                "writer DeviceCert lacks permission for this vault".to_owned(),
            ));
        }
        let rng = SystemRandom::new();
        let mut dek = Zeroizing::new([0u8; 32]);
        rng.fill(dek.as_mut())
            .map_err(|_| IdentityError::InvalidInput("CSPRNG DEK failure".to_owned()))?;
        let stanzas = wrap_dek_for_recipients(srx_id, vault_id, vault_epoch, &dek, recipients)?;
        let mut header = VaultEpochHeader {
            srx_id,
            vault_id,
            vault_epoch,
            envelope_ver: IDENTITY_ENVELOPE_VER_V1,
            writer_node_id: [0u8; 32],
            writer_sig: [0u8; 64],
            stanzas,
        };
        sign_vault_header(&mut header, writer_key);
        verify_vault_writer_sig(&header, writer_cert)?;

        let mut nonce = [0u8; 12];
        rng.fill(&mut nonce)
            .map_err(|_| IdentityError::InvalidInput("CSPRNG nonce failure".to_owned()))?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, dek.as_ref())
            .map_err(|_| IdentityError::InvalidInput("AEAD key init failed".to_owned()))?;
        let key = LessSafeKey::new(unbound);
        let aad = vault_payload_aad(&header);
        let mut ciphertext = plaintext_snapshot.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            &mut ciphertext,
        )
        .map_err(|_| IdentityError::InvalidInput("vault snapshot AEAD seal failed".to_owned()))?;
        Ok(VaultCipherEnvelope {
            header,
            nonce,
            ciphertext,
        })
    }

    /// Verifies anti-rollback, writer signature, DEK wrap, and AEAD tag, returning plaintext bytes.
    pub fn open_vault_snapshot(
        env: &VaultCipherEnvelope,
        writer_cert: &DeviceCert,
        recipient_id: [u8; 32],
        recipient_key: &X25519Key,
        min_expected_epoch: u64,
    ) -> Result<Vec<u8>, IdentityError> {
        if env.header.srx_id == [0u8; 32] {
            return Err(IdentityError::InvalidInput(
                "envelope srx_id must not be all-zero".to_owned(),
            ));
        }
        if env.header.vault_epoch == 0 {
            return Err(IdentityError::InvalidInput(
                "envelope vault_epoch must be non-zero".to_owned(),
            ));
        }
        if env.header.envelope_ver < IDENTITY_ENVELOPE_VER_V1 {
            return Err(IdentityError::InvalidInput(format!(
                "envelope_ver {} below minimum {IDENTITY_ENVELOPE_VER_V1}",
                env.header.envelope_ver
            )));
        }
        if env.header.stanzas.is_empty() || env.header.stanzas.len() > MAX_RECIPIENT_STANZAS {
            return Err(IdentityError::InvalidInput(format!(
                "envelope stanza count {} must be in 1..={MAX_RECIPIENT_STANZAS}",
                env.header.stanzas.len()
            )));
        }
        if env.ciphertext.len() < 16 {
            return Err(IdentityError::InvalidInput(
                "vault ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        if env.ciphertext.len() > MAX_VAULT_SNAPSHOT_BYTES + 16 {
            return Err(IdentityError::InvalidInput(format!(
                "vault ciphertext size {} exceeds maximum",
                env.ciphertext.len()
            )));
        }
        if env.header.vault_epoch < min_expected_epoch {
            return Err(IdentityError::Failure(
                IdentityFailureCode::EpochRollbackRejected,
                format!(
                    "vault_epoch {} below minimum {min_expected_epoch}",
                    env.header.vault_epoch
                ),
            ));
        }
        verify_vault_writer_sig(&env.header, writer_cert)?;
        let dek = unwrap_dek_for_recipient(
            env.header.srx_id,
            env.header.vault_id,
            env.header.vault_epoch,
            recipient_id,
            recipient_key,
            &env.header.stanzas,
        )?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, dek.as_ref())
            .map_err(|_| IdentityError::InvalidInput("AEAD key init failed".to_owned()))?;
        let key = LessSafeKey::new(unbound);
        let aad = vault_payload_aad(&env.header);
        let mut in_out = Zeroizing::new(env.ciphertext.clone());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(env.nonce),
                Aad::from(&aad),
                &mut in_out,
            )
            .map_err(|_| {
                IdentityError::Failure(
                    IdentityFailureCode::AeadTagMismatch,
                    "vault snapshot AEAD tag mismatch".to_owned(),
                )
            })?;
        Ok(plain.to_vec())
    }
}

#[cfg(feature = "identity-sync")]
pub use envelope::{
    VaultCipherEnvelope, open_vault_snapshot, seal_vault_snapshot, unwrap_dek_for_recipient,
    wrap_dek_for_recipients,
};

// ---------------------------------------------------------------------------
// ADR-0031 (v0.4.0): Envelope anti-downgrade, stateless OIDC/JWKS, did:web,
// RFC 8628 validation, and opt-in X-Wing (envelope_ver = 2)
// ---------------------------------------------------------------------------

/// Domain prefix for deterministic `federated_bindings` attestation IDs.
pub const FEDERATION_ID_DOMAIN: &[u8] = b"srx:id:federation:v1\0";
const MAX_OIDC_JWT_BYTES: usize = 16 * 1024;
const MAX_OIDC_JWKS_BYTES: usize = 64 * 1024;
const MAX_OIDC_CLOCK_SKEW_SECS: i64 = 60;

/// Rejects envelopes whose `envelope_ver` falls below `min_envelope_ver` (`ADR-0031`).
pub fn enforce_min_envelope_ver(
    header: &VaultEpochHeader,
    min_envelope_ver: u16,
) -> Result<(), IdentityError> {
    if header.envelope_ver < min_envelope_ver {
        return Err(IdentityError::Failure(
            IdentityFailureCode::EnvelopeDowngradeRejected,
            format!(
                "envelope_ver {} is below required minimum {min_envelope_ver}",
                header.envelope_ver
            ),
        ));
    }
    Ok(())
}

fn is_disallowed_federation_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower.len() > 253
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.starts_with('[')
        || lower.contains(':')
    {
        return true;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return true;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return true;
        }
    }
    let tld = labels[labels.len() - 1];
    let valid_tld = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
        || (tld.starts_with("xn--") && tld.len() > 4);
    !valid_tld
}

/// Validates a W3C `did:web:<domain>[:path...]` identifier and returns its HTTPS DID URL.
pub fn parse_and_validate_did_web(did: &str) -> Result<String, IdentityError> {
    let invalid = |msg: &str| {
        IdentityError::Failure(IdentityFailureCode::FederationTokenInvalid, msg.to_owned())
    };
    if did.is_empty() || did.len() > 256 || did.chars().any(is_unsafe_identity_char) {
        return Err(invalid(
            "did:web is empty, oversized, or contains unsafe chars",
        ));
    }
    let lower = did.to_ascii_lowercase();
    if lower.contains("..")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || did.contains('?')
        || did.contains('#')
        || did.contains('/')
        || did.contains('\\')
        || did.contains('@')
    {
        return Err(invalid("did:web contains forbidden path or URI characters"));
    }
    let Some(rest) = did.strip_prefix("did:web:") else {
        return Err(invalid("DID must start with did:web:"));
    };
    let mut parts = rest.split(':');
    let Some(host_raw) = parts.next() else {
        return Err(invalid("did:web host segment missing"));
    };
    let host = host_raw.to_ascii_lowercase();
    if host.contains('%') || is_disallowed_federation_host(&host) {
        return Err(invalid(
            "did:web host must be a valid non-local domain name",
        ));
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(invalid("did:web host contains invalid characters"));
    }
    let mut path_segments = Vec::new();
    for seg in parts {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(invalid("did:web contains invalid path segment"));
        }
        path_segments.push(seg);
    }
    if path_segments.is_empty() {
        Ok(format!("https://{host}/.well-known/did.json"))
    } else {
        Ok(format!(
            "https://{host}/{}/did.json",
            path_segments.join("/")
        ))
    }
}

fn validate_https_issuer_host(url: &str, label: &str) -> Result<String, IdentityError> {
    let invalid = |msg: &str| {
        IdentityError::Failure(IdentityFailureCode::FederationTokenInvalid, msg.to_owned())
    };
    if url.is_empty() || url.len() > 256 || url.chars().any(is_unsafe_identity_char) {
        return Err(invalid(&format!("{label} is empty, oversized, or unsafe")));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(invalid(&format!("{label} must use https://")));
    };
    if rest.contains('@') || rest.contains('?') || rest.contains('#') || rest.contains('\\') {
        return Err(invalid(&format!(
            "{label} contains forbidden URI components"
        )));
    }
    let host = rest.split('/').next().unwrap_or("");
    if is_disallowed_federation_host(host) {
        return Err(invalid(&format!(
            "{label} host must be a non-local, non-IP domain"
        )));
    }
    Ok(host.to_ascii_lowercase())
}

/// Validates an `RFC 8628` OAuth 2.0 Device Authorization start payload.
pub fn validate_rfc8628_device_auth(start: &OidcDeviceAuthStart) -> Result<(), IdentityError> {
    let invalid = |msg: &str| {
        IdentityError::Failure(IdentityFailureCode::FederationTokenInvalid, msg.to_owned())
    };
    let _ = validate_https_issuer_host(&start.verification_uri, "verification_uri")?;
    if start.device_code.trim().is_empty()
        || start.device_code.len() > 512
        || start.device_code.chars().any(is_unsafe_identity_char)
    {
        return Err(invalid("RFC 8628 device_code is invalid"));
    }
    if start.user_code.trim().is_empty()
        || start.user_code.len() > 64
        || start.user_code.chars().any(is_unsafe_identity_char)
    {
        return Err(invalid("RFC 8628 user_code is invalid"));
    }
    if !(60..=1_800).contains(&start.expires_in_secs) {
        return Err(invalid("RFC 8628 expires_in_secs must be in 60..=1800"));
    }
    if start.interval_secs < 5 {
        return Err(invalid("RFC 8628 interval_secs must be >= 5"));
    }
    Ok(())
}

fn decode_base64url_nopad(input: &str) -> Result<Vec<u8>, IdentityError> {
    let invalid = |msg: &str| {
        IdentityError::Failure(IdentityFailureCode::FederationTokenInvalid, msg.to_owned())
    };
    if input.contains('=') {
        return Err(invalid("base64url segment must not contain padding"));
    }
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(invalid("invalid base64url length"));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &ch in bytes {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => (ch - b'a') + 26,
            b'0'..=b'9' => (ch - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(invalid("invalid base64url character")),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return Err(invalid("non-canonical base64url trailing bits"));
    }
    Ok(out)
}

#[derive(Deserialize)]
struct JwtHeaderView {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Deserialize)]
struct JwksDoc {
    keys: Vec<JwkEntry>,
}

#[derive(Deserialize)]
struct JwkEntry {
    kty: String,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[cfg_attr(not(feature = "identity-sync"), allow(dead_code))]
    #[serde(default)]
    y: Option<String>,
}

/// Verifies a stateless `EdDSA` (`Ed25519`) or `ES256` (`P-256`, `identity-sync`) OIDC JWT against JWKS.
pub fn verify_oidc_jwt_with_jwks(
    jwt: &str,
    jwks_json: &str,
    expected_issuer: &str,
    expected_audience: &str,
    expected_did_web: Option<&str>,
    now_secs: i64,
) -> Result<FederatedAttestationRecord, IdentityError> {
    let invalid = |msg: &str| {
        IdentityError::Failure(IdentityFailureCode::FederationTokenInvalid, msg.to_owned())
    };
    if jwt.is_empty() || jwt.len() > MAX_OIDC_JWT_BYTES {
        return Err(invalid("JWT is empty or exceeds 16 KiB limit"));
    }
    if jwks_json.is_empty() || jwks_json.len() > MAX_OIDC_JWKS_BYTES {
        return Err(invalid("JWKS is empty or exceeds 64 KiB limit"));
    }
    let issuer_host = validate_https_issuer_host(expected_issuer, "expected_issuer")?;
    if expected_audience.trim().is_empty() || expected_audience.chars().any(is_unsafe_identity_char)
    {
        return Err(invalid("expected_audience is invalid"));
    }
    let validated_did = match expected_did_web {
        Some(did) => {
            let url = parse_and_validate_did_web(did)?;
            let did_host = validate_https_issuer_host(&url, "did:web url")?;
            if did_host != issuer_host {
                return Err(invalid("did:web host does not match expected_issuer host"));
            }
            Some(did.to_owned())
        }
        None => None,
    };

    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(invalid(
            "JWT must contain exactly three dot-separated segments",
        ));
    }
    let header_bytes = decode_base64url_nopad(parts[0])?;
    let payload_bytes = decode_base64url_nopad(parts[1])?;
    let sig_bytes = decode_base64url_nopad(parts[2])?;

    let header: JwtHeaderView =
        serde_json::from_slice(&header_bytes).map_err(|_| invalid("malformed JWT header JSON"))?;
    let Some(kid) = header.kid.filter(|k| !k.trim().is_empty()) else {
        return Err(invalid("JWT header must specify a non-empty kid"));
    };
    let jwks: JwksDoc =
        serde_json::from_str(jwks_json).map_err(|_| invalid("malformed JWKS JSON"))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    match header.alg.as_str() {
        "EdDSA" => {
            let sig_arr: [u8; 64] = sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| invalid("EdDSA signature must be 64 bytes"))?;
            let jwk = jwks
                .keys
                .iter()
                .find(|k| {
                    k.kid.as_deref() == Some(kid.as_str())
                        && k.kty == "OKP"
                        && k.crv.as_deref() == Some("Ed25519")
                        && k.key_use.as_deref().is_none_or(|u| u == "sig")
                        && k.alg.as_deref().is_none_or(|a| a == "EdDSA")
                })
                .ok_or_else(|| invalid("no matching OKP/Ed25519 signing key found in JWKS"))?;
            let x_b64 = jwk
                .x
                .as_deref()
                .ok_or_else(|| invalid("matching JWK missing x public key coordinate"))?;
            let pk_bytes = decode_base64url_nopad(x_b64)?;
            let pk_arr: [u8; 32] = pk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| invalid("Ed25519 JWK x must decode to 32 bytes"))?;
            let vk = VerifyingKey::from_bytes(&pk_arr)
                .map_err(|_| invalid("invalid Ed25519 verifying key in JWKS"))?;
            if vk.is_weak() {
                return Err(invalid("weak Ed25519 verifying key rejected"));
            }
            vk.verify_strict(signing_input.as_bytes(), &Signature::from_bytes(&sig_arr))
                .map_err(|_| invalid("JWT EdDSA signature verification failed"))?;
        }
        "ES256" => {
            #[cfg(feature = "identity-sync")]
            {
                let sig_arr: [u8; 64] = sig_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| invalid("ES256 signature must be 64 bytes"))?;
                if sig_arr[..32].iter().all(|&b| b == 0) || sig_arr[32..].iter().all(|&b| b == 0) {
                    return Err(invalid("ES256 signature contains zero r or s component"));
                }
                let jwk = jwks
                    .keys
                    .iter()
                    .find(|k| {
                        k.kid.as_deref() == Some(kid.as_str())
                            && k.kty == "EC"
                            && k.crv.as_deref() == Some("P-256")
                            && k.key_use.as_deref().is_none_or(|u| u == "sig")
                            && k.alg.as_deref().is_none_or(|a| a == "ES256")
                    })
                    .ok_or_else(|| invalid("no matching EC/P-256 signing key found in JWKS"))?;
                let x_b64 = jwk
                    .x
                    .as_deref()
                    .ok_or_else(|| invalid("matching JWK missing x public key coordinate"))?;
                let y_b64 = jwk
                    .y
                    .as_deref()
                    .ok_or_else(|| invalid("matching JWK missing y public key coordinate"))?;
                let x_bytes = decode_base64url_nopad(x_b64)?;
                let y_bytes = decode_base64url_nopad(y_b64)?;
                let x_arr: [u8; 32] = x_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| invalid("P-256 JWK x must decode to 32 bytes"))?;
                let y_arr: [u8; 32] = y_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| invalid("P-256 JWK y must decode to 32 bytes"))?;
                if x_arr.iter().all(|&b| b == 0) || y_arr.iter().all(|&b| b == 0) {
                    return Err(invalid("P-256 JWK contains zero x or y coordinate"));
                }
                let mut uncompressed = [0u8; 65];
                uncompressed[0] = 0x04;
                uncompressed[1..33].copy_from_slice(&x_arr);
                uncompressed[33..65].copy_from_slice(&y_arr);
                ring::signature::UnparsedPublicKey::new(
                    &ring::signature::ECDSA_P256_SHA256_FIXED,
                    &uncompressed,
                )
                .verify(signing_input.as_bytes(), &sig_arr)
                .map_err(|_| invalid("JWT ES256 signature verification failed"))?;
            }
            #[cfg(not(feature = "identity-sync"))]
            {
                let _ = (sig_bytes, jwks, signing_input);
                return Err(invalid("JWT alg ES256 requires identity-sync feature"));
            }
        }
        _ => {
            return Err(invalid(
                "JWT alg must be EdDSA or ES256; alg:none and others rejected",
            ));
        }
    }

    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| invalid("malformed JWT payload JSON"))?;
    let iss = claims
        .get("iss")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("JWT missing iss claim"))?;
    if iss != expected_issuer {
        return Err(invalid("JWT iss claim does not match expected_issuer"));
    }
    let sub = claims
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty() && !s.chars().any(is_unsafe_identity_char))
        .ok_or_else(|| invalid("JWT missing or invalid sub claim"))?;
    let aud_ok = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => s == expected_audience,
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().any(|v| v.as_str() == Some(expected_audience))
        }
        _ => false,
    };
    if !aud_ok {
        return Err(invalid("JWT aud claim does not match expected_audience"));
    }
    let exp = claims
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| invalid("JWT missing integer exp claim"))?;
    if exp <= now_secs {
        return Err(invalid("JWT has expired"));
    }
    let iat = claims
        .get("iat")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| invalid("JWT missing integer iat claim"))?;
    if iat > now_secs.saturating_add(MAX_OIDC_CLOCK_SKEW_SECS) {
        return Err(invalid("JWT iat is in the future"));
    }
    if exp <= iat {
        return Err(invalid("JWT exp must be greater than iat"));
    }
    if let Some(raw_nbf) = claims.get("nbf") {
        let nbf = raw_nbf
            .as_i64()
            .ok_or_else(|| invalid("JWT nbf claim must be an integer"))?;
        if nbf > now_secs.saturating_add(MAX_OIDC_CLOCK_SKEW_SECS) {
            return Err(invalid("JWT nbf is not yet valid"));
        }
    }

    let mut id_hasher = blake3::Hasher::new();
    id_hasher.update(FEDERATION_ID_DOMAIN);
    id_hasher.update(iss.as_bytes());
    id_hasher.update(&[0u8]);
    id_hasher.update(sub.as_bytes());
    id_hasher.update(&[0u8]);
    id_hasher.update(expected_audience.as_bytes());
    id_hasher.update(&[0u8]);
    id_hasher.update(kid.as_bytes());
    id_hasher.update(&iat.to_le_bytes());
    let attestation_id = *id_hasher.finalize().as_bytes();
    let kind = if validated_did.is_some() {
        FederationKind::DidWeb
    } else {
        FederationKind::OidcJwks
    };
    Ok(FederatedAttestationRecord {
        attestation_id_hex: encode_hex_32(&attestation_id),
        kind,
        issuer: iss.to_owned(),
        subject: sub.to_owned(),
        audience: expected_audience.to_owned(),
        jwks_kid: kid,
        did_web: validated_did,
        issued_ns: iat.saturating_mul(1_000_000_000),
        expires_ns: exp.saturating_mul(1_000_000_000),
        revoked: false,
    })
}

#[cfg(feature = "identity-pqc")]
mod pqc_v2 {
    use super::*;
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
    use ring::rand::{SecureRandom, SystemRandom};
    use srx_proto::{
        IDENTITY_ENVELOPE_VER_V2_XWING, RecipientStanza, VaultId, XWING_CIPHERTEXT_BYTES,
        XWING_PUBLIC_KEY_BYTES,
    };
    use srx_sandbox_sys::pqc::{
        PQC_MLKEM768_CT_BYTES, PQC_MLKEM768_EK_BYTES, mlkem768_decapsulate, mlkem768_encapsulate,
        mlkem768_keypair, xwing_combine,
    };

    const STANZA_XWING_HKDF_INFO: &[u8] = b"srx:id:stanza-xwing-v2\0";

    struct KeyLen32;
    impl KeyType for KeyLen32 {
        fn len(&self) -> usize {
            32
        }
    }

    /// Hybrid `X-Wing` (`ML-KEM-768` + `X25519`) recovery keypair (`ADR-0031`).
    pub struct XWingKeypair {
        pub mlkem_ek: Vec<u8>,
        pub mlkem_dk: Zeroizing<Vec<u8>>,
        pub x25519: X25519Key,
    }

    impl XWingKeypair {
        /// Returns the `1216 B` combined public key (`mlkem_ek(1184) || x25519_pk(32)`).
        pub fn public_key_bytes(&self) -> Vec<u8> {
            let mut out = Vec::with_capacity(XWING_PUBLIC_KEY_BYTES);
            out.extend_from_slice(&self.mlkem_ek);
            out.extend_from_slice(&self.x25519.public_key());
            out
        }
    }

    /// Deterministically derives an `X-Wing` recovery keypair from an existing `SRX-RK1-` seed.
    pub fn derive_recovery_xwing_keypair(
        master_seed: &[u8; 32],
    ) -> Result<XWingKeypair, IdentityError> {
        let xwing_seed = derive_recovery_xwing_seed(master_seed);
        let mlkem_lo = Zeroizing::new(blake3::derive_key(
            "srx-id-v2 xwing-mlkem-seed-lo",
            xwing_seed.as_ref(),
        ));
        let mlkem_hi = Zeroizing::new(blake3::derive_key(
            "srx-id-v2 xwing-mlkem-seed-hi",
            xwing_seed.as_ref(),
        ));
        let mut seed64 = Zeroizing::new([0u8; 64]);
        seed64[..32].copy_from_slice(mlkem_lo.as_ref());
        seed64[32..].copy_from_slice(mlkem_hi.as_ref());
        let x_sk = Zeroizing::new(blake3::derive_key(
            "srx-id-v2 xwing-x25519-sk",
            xwing_seed.as_ref(),
        ));
        let (ek, dk) = mlkem768_keypair(&seed64)
            .map_err(|e| IdentityError::InvalidInput(format!("X-Wing keygen failed: {e}")))?;
        Ok(XWingKeypair {
            mlkem_ek: ek,
            mlkem_dk: Zeroizing::new(dk),
            x25519: X25519Key::from_secret_bytes(*x_sk),
        })
    }

    fn derive_xwing_wrap_key(
        combined_ss: &[u8; 32],
        srx_id: &[u8; 32],
        vault_id: VaultId,
        vault_epoch: u64,
        encap_ct: &[u8],
        recipient_pk: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        let mut salt_in = Vec::with_capacity(32 + 1 + 8 + 32 + 32);
        salt_in.extend_from_slice(srx_id);
        salt_in.push(vault_id as u8);
        salt_in.extend_from_slice(&vault_epoch.to_le_bytes());
        salt_in.extend_from_slice(blake3::hash(encap_ct).as_bytes());
        salt_in.extend_from_slice(blake3::hash(recipient_pk).as_bytes());
        let salt = Salt::new(HKDF_SHA256, &salt_in);
        let prk = salt.extract(combined_ss);
        let mut key = Zeroizing::new([0u8; 32]);
        let okm = prk
            .expand(&[STANZA_XWING_HKDF_INFO], KeyLen32)
            .map_err(|_| IdentityError::InvalidInput("HKDF expand failed".to_owned()))?;
        okm.fill(key.as_mut())
            .map_err(|_| IdentityError::InvalidInput("HKDF fill failed".to_owned()))?;
        Ok(key)
    }

    fn vault_payload_aad_v2(header: &VaultEpochHeader) -> Vec<u8> {
        let mut aad = Vec::with_capacity(32 + 32 + 1 + 8 + 2);
        aad.extend_from_slice(&header.srx_id);
        aad.extend_from_slice(&header.writer_node_id);
        aad.push(header.vault_id as u8);
        aad.extend_from_slice(&header.vault_epoch.to_le_bytes());
        aad.extend_from_slice(&header.envelope_ver.to_le_bytes());
        aad
    }

    /// Seals a vault snapshot with `X-Wing` hybrid encapsulation (`envelope_ver = 2`).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_vault_snapshot_v2_xwing(
        srx_id: [u8; 32],
        vault_id: VaultId,
        vault_epoch: u64,
        writer_cert: &DeviceCert,
        writer_key: &SigningKey,
        recipients: &[([u8; 32], Vec<u8>)],
        plaintext_snapshot: &[u8],
    ) -> Result<VaultCipherEnvelope, IdentityError> {
        if writer_cert.surface_kind == SurfaceKind::TvKiosk {
            return Err(IdentityError::Failure(
                IdentityFailureCode::TvWriteRejected,
                "TvKiosk peers cannot seal vault snapshots".to_owned(),
            ));
        }
        if plaintext_snapshot.len() > MAX_VAULT_SNAPSHOT_BYTES {
            return Err(IdentityError::InvalidInput(
                "vault snapshot exceeds maximum size".to_owned(),
            ));
        }
        if recipients.is_empty() || recipients.len() > MAX_RECIPIENT_STANZAS {
            return Err(IdentityError::InvalidInput(
                "recipient count out of range".to_owned(),
            ));
        }
        let rng = SystemRandom::new();
        let mut dek = Zeroizing::new([0u8; 32]);
        rng.fill(dek.as_mut())
            .map_err(|_| IdentityError::InvalidInput("CSPRNG DEK failure".to_owned()))?;
        let mut seen = BTreeSet::new();
        let mut stanzas = Vec::with_capacity(recipients.len());
        for (recipient_id, recipient_pk) in recipients {
            if *recipient_id == [0u8; 32] || !seen.insert(*recipient_id) {
                return Err(IdentityError::InvalidInput(
                    "invalid or duplicate recipient_id".to_owned(),
                ));
            }
            if recipient_pk.len() != XWING_PUBLIC_KEY_BYTES {
                return Err(IdentityError::InvalidInput(format!(
                    "X-Wing recipient_pk must be {XWING_PUBLIC_KEY_BYTES} bytes"
                )));
            }
            let ek_slice = &recipient_pk[..PQC_MLKEM768_EK_BYTES];
            let pk_x: [u8; 32] = recipient_pk[PQC_MLKEM768_EK_BYTES..]
                .try_into()
                .map_err(|_| IdentityError::InvalidInput("invalid x25519 pk slice".to_owned()))?;
            let mut mlkem_rand = Zeroizing::new([0u8; 32]);
            rng.fill(mlkem_rand.as_mut())
                .map_err(|_| IdentityError::InvalidInput("CSPRNG mlkem seed failure".to_owned()))?;
            let (ct_m, ss_m) = mlkem768_encapsulate(ek_slice, &mlkem_rand)
                .map_err(|e| IdentityError::InvalidInput(format!("ML-KEM encap failed: {e}")))?;
            let mut ephem_sk = Zeroizing::new([0u8; 32]);
            rng.fill(ephem_sk.as_mut())
                .map_err(|_| IdentityError::InvalidInput("CSPRNG x25519 failure".to_owned()))?;
            let ephem = X25519Key::from_secret_bytes(*ephem_sk);
            let ct_x = ephem.public_key();
            let ss_x = ephem
                .agree_x25519(&pk_x)
                .map_err(|e| IdentityError::InvalidInput(e.to_string()))?;
            let combined_ss =
                Zeroizing::new(xwing_combine(&ss_m, &ss_x, &ct_x, &pk_x).map_err(|e| {
                    IdentityError::InvalidInput(format!("X-Wing combine failed: {e}"))
                })?);
            let mut encap_ct = Vec::with_capacity(XWING_CIPHERTEXT_BYTES);
            encap_ct.extend_from_slice(&ct_m);
            encap_ct.extend_from_slice(&ct_x);
            let wrap_key = derive_xwing_wrap_key(
                &combined_ss,
                &srx_id,
                vault_id,
                vault_epoch,
                &encap_ct,
                recipient_pk,
            )?;
            let mut nonce = [0u8; 12];
            rng.fill(&mut nonce)
                .map_err(|_| IdentityError::InvalidInput("CSPRNG nonce failure".to_owned()))?;
            let unbound = UnboundKey::new(&CHACHA20_POLY1305, wrap_key.as_ref())
                .map_err(|_| IdentityError::InvalidInput("AEAD key init failed".to_owned()))?;
            let key = LessSafeKey::new(unbound);
            let mut buf = Zeroizing::new(dek.to_vec());
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(recipient_id.as_slice()),
                &mut *buf,
            )
            .map_err(|_| IdentityError::InvalidInput("AEAD stanza seal failed".to_owned()))?;
            let mut wrapped_dek = Vec::with_capacity(12 + buf.len());
            wrapped_dek.extend_from_slice(&nonce);
            wrapped_dek.extend_from_slice(&buf);
            stanzas.push(RecipientStanza {
                recipient_id: *recipient_id,
                encap_pk: encap_ct,
                wrapped_dek,
            });
        }
        let mut header = VaultEpochHeader {
            srx_id,
            vault_id,
            vault_epoch,
            envelope_ver: IDENTITY_ENVELOPE_VER_V2_XWING,
            writer_node_id: [0u8; 32],
            writer_sig: [0u8; 64],
            stanzas,
        };
        sign_vault_header(&mut header, writer_key);
        verify_vault_writer_sig(&header, writer_cert)?;
        let mut nonce = [0u8; 12];
        rng.fill(&mut nonce)
            .map_err(|_| IdentityError::InvalidInput("CSPRNG nonce failure".to_owned()))?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, dek.as_ref())
            .map_err(|_| IdentityError::InvalidInput("AEAD key init failed".to_owned()))?;
        let key = LessSafeKey::new(unbound);
        let aad = vault_payload_aad_v2(&header);
        let mut ciphertext = plaintext_snapshot.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            &mut ciphertext,
        )
        .map_err(|_| IdentityError::InvalidInput("vault snapshot AEAD seal failed".to_owned()))?;
        Ok(VaultCipherEnvelope {
            header,
            nonce,
            ciphertext,
        })
    }

    /// Opens an `X-Wing` (`envelope_ver = 2`) vault snapshot while enforcing `min_envelope_ver`.
    pub fn open_vault_snapshot_v2_xwing(
        env: &VaultCipherEnvelope,
        writer_cert: &DeviceCert,
        recipient_id: [u8; 32],
        recipient_key: &XWingKeypair,
        min_expected_epoch: u64,
        min_envelope_ver: u16,
    ) -> Result<Vec<u8>, IdentityError> {
        enforce_min_envelope_ver(&env.header, min_envelope_ver)?;
        enforce_min_envelope_ver(&env.header, IDENTITY_ENVELOPE_VER_V2_XWING)?;
        if env.header.vault_epoch < min_expected_epoch {
            return Err(IdentityError::Failure(
                IdentityFailureCode::EpochRollbackRejected,
                format!(
                    "vault_epoch {} below minimum {min_expected_epoch}",
                    env.header.vault_epoch
                ),
            ));
        }
        verify_vault_writer_sig(&env.header, writer_cert)?;
        let Some(stanza) = env
            .header
            .stanzas
            .iter()
            .find(|s| s.recipient_id == recipient_id)
        else {
            return Err(IdentityError::Failure(
                IdentityFailureCode::AeadTagMismatch,
                "no DEK stanza for recipient".to_owned(),
            ));
        };
        if stanza.encap_pk.len() != XWING_CIPHERTEXT_BYTES
            || stanza.wrapped_dek.len() != 12 + 32 + 16
        {
            return Err(IdentityError::Failure(
                IdentityFailureCode::AeadTagMismatch,
                "invalid X-Wing stanza lengths".to_owned(),
            ));
        }
        let ct_m = &stanza.encap_pk[..PQC_MLKEM768_CT_BYTES];
        let ct_x: [u8; 32] = stanza.encap_pk[PQC_MLKEM768_CT_BYTES..]
            .try_into()
            .map_err(|_| {
                IdentityError::Failure(
                    IdentityFailureCode::AeadTagMismatch,
                    "invalid ct_x".to_owned(),
                )
            })?;
        let pk_x = recipient_key.x25519.public_key();
        let ss_m = mlkem768_decapsulate(&recipient_key.mlkem_dk, ct_m)
            .map_err(|e| IdentityError::InvalidInput(format!("ML-KEM decap failed: {e}")))?;
        let ss_x = recipient_key
            .x25519
            .agree_x25519(&ct_x)
            .map_err(|e| IdentityError::InvalidInput(e.to_string()))?;
        let combined_ss = Zeroizing::new(
            xwing_combine(&ss_m, &ss_x, &ct_x, &pk_x)
                .map_err(|e| IdentityError::InvalidInput(format!("X-Wing combine failed: {e}")))?,
        );
        let wrap_key = derive_xwing_wrap_key(
            &combined_ss,
            &env.header.srx_id,
            env.header.vault_id,
            env.header.vault_epoch,
            &stanza.encap_pk,
            &recipient_key.public_key_bytes(),
        )?;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&stanza.wrapped_dek[..12]);
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, wrap_key.as_ref())
            .map_err(|_| IdentityError::InvalidInput("AEAD key init failed".to_owned()))?;
        let key = LessSafeKey::new(unbound);
        let mut dek_in_out = Zeroizing::new(stanza.wrapped_dek[12..].to_vec());
        let plain_dek = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(recipient_id.as_slice()),
                &mut dek_in_out,
            )
            .map_err(|_| {
                IdentityError::Failure(
                    IdentityFailureCode::AeadTagMismatch,
                    "X-Wing DEK stanza AEAD authentication failed".to_owned(),
                )
            })?;
        let unbound_p = UnboundKey::new(&CHACHA20_POLY1305, plain_dek)
            .map_err(|_| IdentityError::InvalidInput("AEAD key init failed".to_owned()))?;
        let key_p = LessSafeKey::new(unbound_p);
        let aad = vault_payload_aad_v2(&env.header);
        let mut in_out = Zeroizing::new(env.ciphertext.clone());
        let plain = key_p
            .open_in_place(
                Nonce::assume_unique_for_key(env.nonce),
                Aad::from(&aad),
                &mut in_out,
            )
            .map_err(|_| {
                IdentityError::Failure(
                    IdentityFailureCode::AeadTagMismatch,
                    "X-Wing vault snapshot AEAD tag mismatch".to_owned(),
                )
            })?;
        Ok(plain.to_vec())
    }
}

#[cfg(feature = "identity-pqc")]
pub use pqc_v2::{
    XWingKeypair, derive_recovery_xwing_keypair, open_vault_snapshot_v2_xwing,
    seal_vault_snapshot_v2_xwing,
};

fn base32_encode_no_pad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

fn base32_decode_no_pad(input: &str) -> Result<Vec<u8>, IdentityError> {
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in input.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => (ch - b'2') + 26,
            _ => {
                return Err(IdentityError::RecoveryKit(format!(
                    "invalid Base32 character '{}'",
                    ch as char
                )));
            }
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return Err(IdentityError::RecoveryKit(
            "non-canonical Base32 trailing bits".to_owned(),
        ));
    }
    Ok(out)
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], IdentityError> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(IdentityError::InvalidInput(
            "expected 64 hex characters".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(raw[idx * 2])?;
        let lo = hex_nibble(raw[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, IdentityError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(IdentityError::InvalidInput(
            "expected lowercase hex character".to_owned(),
        )),
    }
}
