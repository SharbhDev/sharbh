//! Sharbh Identity core: `SrxId` derivation, `SRX-RK1-` Recovery Kit, causal DAG `IdLog`,
//! detached Vault `0` writer signatures, and optional `O(N)` `ChaCha20-Poly1305` vault envelopes
//! (`design/identity.md`, `v0.2.0` two-vault slice).

use crate::x25519::X25519Key;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use srx_proto::{
    BindIntent, DeviceCert, IDENTITY_ENVELOPE_VER_V1, IdLogEntry, IdLogKind, IdentityFailureCode,
    SignerRole, SurfaceKind, VaultEpochHeader, crc32c_pure,
};
use std::collections::{BTreeMap, BTreeSet};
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
/// `LocalCrdtStore` document ID for Vault `0` (**Appearance & Wallboard**).
pub const VAULT_DISPLAY_DOC_ID: &str = "srx:vault:display:v1";
/// `LocalCrdtStore` document ID for Vault `1` (**Workspace**).
pub const VAULT_WORKSPACE_DOC_ID: &str = "srx:vault:workspace:v1";

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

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
    parent_hashes.sort_unstable();
    parent_hashes.dedup();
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
    if expected_hash != entry.entry_hash {
        return Err(IdentityError::InvalidSignature(
            "IdLogEntry entry_hash mismatch".to_owned(),
        ));
    }
    let vk = parse_strong_verifying_key(&pk_bytes, "Ed25519 signer_pk")?;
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

fn parse_strong_verifying_key(
    bytes: &[u8; 32],
    label: &str,
) -> Result<VerifyingKey, IdentityError> {
    if bytes == &[0u8; 32] {
        return Err(IdentityError::InvalidSignature(format!("all-zero {label}")));
    }
    let vk = VerifyingKey::from_bytes(bytes)
        .map_err(|_| IdentityError::InvalidSignature(format!("invalid {label}")))?;
    if vk.is_weak() {
        return Err(IdentityError::InvalidSignature(format!(
            "weak small-order {label}"
        )));
    }
    Ok(vk)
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
    let vk = parse_strong_verifying_key(&intent.node_id, "BindIntent node_id")?;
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

    let mut revoked_nodes: BTreeSet<[u8; 32]> = BTreeSet::new();
    for entry in by_hash.values() {
        if entry.kind == IdLogKind::DeviceRevoke {
            let payload: DeviceRevokePayload = serde_json::from_str(&entry.payload_jcs)
                .map_err(|e| IdentityError::InvalidInput(format!("DeviceRevoke payload: {e}")))?;
            revoked_nodes.insert(decode_hex_32(&payload.node_id_hex)?);
        }
    }

    // Check concurrent unresolved RecoveryKeySet equivocation.
    let rec_entries: Vec<&&IdLogEntry> = by_hash
        .values()
        .filter(|e| e.kind == IdLogKind::RecoveryKeySet)
        .collect();
    let mut rec_tips: Vec<(&IdLogEntry, String, u16)> = Vec::new();
    for entry in &rec_entries {
        let is_ancestor_of_other_rec = rec_entries.iter().any(|other| {
            other.entry_hash != entry.entry_hash
                && is_ancestor(&by_hash, entry.entry_hash, other.entry_hash)
        });
        if !is_ancestor_of_other_rec {
            let payload: RecoveryKeySetPayload = serde_json::from_str(&entry.payload_jcs)
                .map_err(|e| IdentityError::InvalidInput(format!("RecoveryKeySet payload: {e}")))?;
            rec_tips.push((**entry, payload.pk_rec_x25519_hex, payload.min_envelope_ver));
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
        let node_id = decode_hex_32(&payload.node_id_hex)?;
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
    let (recovery_key_hex, min_envelope_ver) = match rec_tips.first() {
        Some((_, pk, ver)) => (Some(pk.clone()), *ver),
        None => (None, IDENTITY_ENVELOPE_VER_V1),
    };

    Ok(IdLogDagState {
        head_hashes,
        devices,
        revoked_nodes,
        recovery_key_hex,
        min_envelope_ver,
    })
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
    let vk = parse_strong_verifying_key(&header.writer_node_id, "writer_node_id")?;
    let msg = vault_header_signing_bytes(header);
    vk.verify_strict(&msg, &Signature::from_bytes(&header.writer_sig))
        .map_err(|_| {
            IdentityError::InvalidSignature("VaultEpochHeader writer_sig invalid".to_owned())
        })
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
        let mut aad = Vec::with_capacity(32 + 1 + 8 + 2);
        aad.extend_from_slice(&header.srx_id);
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
        if recipients.is_empty() || recipients.len() > MAX_RECIPIENT_STANZAS {
            return Err(IdentityError::InvalidInput(format!(
                "recipient count {} must be in 1..={MAX_RECIPIENT_STANZAS}",
                recipients.len()
            )));
        }
        let rng = SystemRandom::new();
        let mut stanzas = Vec::with_capacity(recipients.len());
        for (recipient_id, recipient_pk) in recipients {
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
        let mut in_out = env.ciphertext.clone();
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
    if bits >= 5 || (bits > 0 && (buf & ((1u32 << bits) - 1)) != 0) {
        return Err(IdentityError::RecoveryKit(
            "non-canonical trailing Base32 bits".to_owned(),
        ));
    }
    Ok(out)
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

#[cfg(test)]
mod identity_hardening_tests {
    use super::*;

    #[test]
    fn rejects_all_zero_and_weak_small_order_ed25519_keys() {
        assert!(parse_strong_verifying_key(&[0u8; 32], "test_key").is_err());
        // Canonical Ed25519 small-order identity point (y = 1, x = 0).
        let mut small_order = [0u8; 32];
        small_order[0] = 1;
        assert!(parse_strong_verifying_key(&small_order, "test_key").is_err());

        let intent = BindIntent {
            srx_id: [9u8; 32],
            node_id: small_order,
            sig_ed25519: [0u8; 64],
        };
        assert!(verify_bind_intent(&intent).is_err());
    }

    #[test]
    fn base32_decode_rejects_non_canonical_trailing_bits() {
        // 1 byte = 8 bits -> 2 Base32 chars (10 bits), bottom 2 bits must be 0.
        // 0x00 encodes as "AA" (00000 00000); "AB" has trailing bit 1 set.
        assert_eq!(base32_decode_no_pad("AA").ok(), Some(vec![0u8]));
        assert!(base32_decode_no_pad("AB").is_err());
        assert!(base32_decode_no_pad("A").is_err());
    }
}
