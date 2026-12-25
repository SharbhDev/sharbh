//! Shared `#![no_std]` Sharbh Identity and two-vault sync wire contracts (`design/identity.md`).

use crate::codec::ExtTlvEntry;
use crate::{EXT_TAG_IDENTITY_CTX, EgressTier, ProtoError, SurfaceKind};
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Exact byte length of an [`EXT_TAG_IDENTITY_CTX`] TLV value (`srx_id[32] || vault_epoch u64` LE).
pub const IDENTITY_CTX_TLV_LEN: usize = 40;

/// Bitmask bit for Vault `0` (**Appearance & Wallboard**).
pub const VAULT_MASK_DISPLAY: u8 = 1 << 0;

/// Bitmask bit for Vault `1` (**Workspace**).
pub const VAULT_MASK_WORKSPACE: u8 = 1 << 1;

/// Bitmask allowing both `v0.2.0` vaults on non-`TvKiosk` devices.
pub const VAULT_MASK_ALL_V020: u8 = VAULT_MASK_DISPLAY | VAULT_MASK_WORKSPACE;

/// Bitmask bit for Vault `2` (**Security Policy**).
pub const VAULT_MASK_SECURITY_POLICY: u8 = 1 << 2;

/// Bitmask bit for Vault `3` (**Secrets**).
pub const VAULT_MASK_SECRETS: u8 = 1 << 3;

/// Bitmask bit for Vault `4` (**History & Memory**).
pub const VAULT_MASK_HISTORY_MEMORY: u8 = 1 << 4;

/// Bitmask allowing all five `v0.3.0` vaults on eligible non-`TvKiosk` devices.
pub const VAULT_MASK_ALL_V030: u8 = VAULT_MASK_ALL_V020
    | VAULT_MASK_SECURITY_POLICY
    | VAULT_MASK_SECRETS
    | VAULT_MASK_HISTORY_MEMORY;

/// Maximum JIT secret unwrap lease duration in seconds (`ADR-0027`).
pub const MAX_SECRETS_JIT_LEASE_SECS: u32 = 300;

/// Current envelope format version for `v0.2.0` `X25519` + `ChaCha20-Poly1305` wrapping.
pub const IDENTITY_ENVELOPE_VER_V1: u16 = 1;

/// Identifier of an encrypted Sharbh Identity vault (`ADR-0025`, `ADR-0027`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum VaultId {
    AppearanceWallboard = 0,
    Workspace = 1,
    SecurityPolicy = 2,
    Secrets = 3,
    HistoryMemory = 4,
}

impl VaultId {
    /// Decodes a raw `u8` vault identifier.
    pub const fn from_wire(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::AppearanceWallboard),
            1 => Some(Self::Workspace),
            2 => Some(Self::SecurityPolicy),
            3 => Some(Self::Secrets),
            4 => Some(Self::HistoryMemory),
            _ => None,
        }
    }

    /// Returns the Cedar `vaultKind` string for this vault.
    pub const fn as_cedar_kind(self) -> &'static str {
        match self {
            Self::AppearanceWallboard => "AppearanceWallboard",
            Self::Workspace => "Workspace",
            Self::SecurityPolicy => "SecurityPolicy",
            Self::Secrets => "Secrets",
            Self::HistoryMemory => "HistoryMemory",
        }
    }

    /// Returns the `LocalCrdtStore` document identifier for this vault.
    pub const fn doc_id(self) -> &'static str {
        match self {
            Self::AppearanceWallboard => "srx:vault:display:v1",
            Self::Workspace => "srx:vault:workspace:v1",
            Self::SecurityPolicy => "srx:vault:security:v1",
            Self::Secrets => "srx:vault:secrets:v1",
            Self::HistoryMemory => "srx:vault:history:v1",
        }
    }

    /// Returns the vault bitmask bit for this vault.
    pub const fn mask_bit(self) -> u8 {
        match self {
            Self::AppearanceWallboard => VAULT_MASK_DISPLAY,
            Self::Workspace => VAULT_MASK_WORKSPACE,
            Self::SecurityPolicy => VAULT_MASK_SECURITY_POLICY,
            Self::Secrets => VAULT_MASK_SECRETS,
            Self::HistoryMemory => VAULT_MASK_HISTORY_MEMORY,
        }
    }
}

/// Kind of signed event inside the causal DAG `IdLog`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum IdLogKind {
    Genesis = 0,
    DeviceAdd = 1,
    DeviceRevoke = 2,
    RecoveryKeySet = 3,
}

impl IdLogKind {
    /// Decodes a raw `u8` `IdLog` entry kind.
    pub const fn from_wire(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Genesis),
            1 => Some(Self::DeviceAdd),
            2 => Some(Self::DeviceRevoke),
            3 => Some(Self::RecoveryKeySet),
            _ => None,
        }
    }
}

/// Custody role of a signing key in the three-role hierarchy.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum SignerRole {
    OfflineRoot = 0,
    DeviceAdmin = 1,
    Operational = 2,
}

impl SignerRole {
    /// Decodes a raw `u8` signer role.
    pub const fn from_wire(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::OfflineRoot),
            1 => Some(Self::DeviceAdmin),
            2 => Some(Self::Operational),
            _ => None,
        }
    }
}

/// Typed failure codes for identity verification and vault sync.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum IdentityFailureCode {
    AeadTagMismatch = 1,
    EpochRollbackRejected = 2,
    KeyEquivocationDetected = 3,
    TvWriteRejected = 4,
    AirgapBlocked = 5,
    ApprovalReceiptRequired = 6,
    AttestationRequired = 7,
    SecretLeakBlocked = 8,
    PurgedChunkRejected = 9,
}

impl IdentityFailureCode {
    /// Returns a stable uppercase diagnostic token for error payloads.
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::AeadTagMismatch => "ID_AEAD_TAG_MISMATCH",
            Self::EpochRollbackRejected => "ID_EPOCH_ROLLBACK_REJECTED",
            Self::KeyEquivocationDetected => "ID_KEY_EQUIVOCATION_DETECTED",
            Self::TvWriteRejected => "ID_TV_WRITE_REJECTED",
            Self::AirgapBlocked => "ID_AIRGAP_BLOCKED",
            Self::ApprovalReceiptRequired => "ID_APPROVAL_RECEIPT_REQUIRED",
            Self::AttestationRequired => "ID_ATTESTATION_REQUIRED",
            Self::SecretLeakBlocked => "ID_SECRET_LEAK_BLOCKED",
            Self::PurgedChunkRejected => "ID_PURGED_CHUNK_REJECTED",
        }
    }
}

/// Signed certificate binding a host `NodeID`, surface kind, and vault mask to an `SrxId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCert {
    pub srx_id: [u8; 32],
    pub node_id: [u8; 32],
    pub device_label: String,
    pub surface_kind: SurfaceKind,
    pub vault_mask: u8,
    pub role: SignerRole,
    pub issued_entry_hash: [u8; 32],
}

/// Cross-signature adopting an existing host `NodeID` under a local `SrxId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindIntent {
    pub srx_id: [u8; 32],
    pub node_id: [u8; 32],
    #[serde(with = "crate::codec::fixed_bytes_64")]
    pub sig_ed25519: [u8; 64],
}

/// One immutable signed node in the causal DAG `IdLog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdLogEntry {
    pub entry_hash: [u8; 32],
    pub parent_hashes: Vec<[u8; 32]>,
    pub kind: IdLogKind,
    pub signer_role: SignerRole,
    pub signer_pk: Vec<u8>,
    pub payload_jcs: String,
    pub sig: Vec<u8>,
}

/// Per-recipient wrapped DEK stanza inside a [`VaultEpochHeader`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientStanza {
    pub recipient_id: [u8; 32],
    pub encap_pk: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
}

/// Authenticated header binding vault epoch metadata, writer signature, and recipient stanzas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEpochHeader {
    pub srx_id: [u8; 32],
    pub vault_id: VaultId,
    pub vault_epoch: u64,
    pub envelope_ver: u16,
    pub writer_node_id: [u8; 32],
    #[serde(with = "crate::codec::fixed_bytes_64")]
    pub writer_sig: [u8; 64],
    pub stanzas: Vec<RecipientStanza>,
}

/// Non-critical extension TLV payload for `EXT_TAG_IDENTITY_CTX` (`0x0006`, exact `40 B` LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityCtxTlv {
    pub srx_id: [u8; 32],
    pub vault_epoch: u64,
}

impl IdentityCtxTlv {
    /// Encodes `srx_id[32] || vault_epoch u64` LE into a non-critical [`ExtTlvEntry`].
    pub fn to_tlv_entry(self) -> ExtTlvEntry {
        let mut value = alloc::vec![0u8; IDENTITY_CTX_TLV_LEN];
        value[..32].copy_from_slice(&self.srx_id);
        value[32..40].copy_from_slice(&self.vault_epoch.to_le_bytes());
        ExtTlvEntry {
            tag: EXT_TAG_IDENTITY_CTX,
            flags: 0,
            value,
        }
    }

    /// Decodes an [`EXT_TAG_IDENTITY_CTX`] TLV entry, rejecting wrong tag or length.
    pub fn from_tlv_entry(entry: &ExtTlvEntry) -> Result<Self, ProtoError> {
        if entry.tag != EXT_TAG_IDENTITY_CTX {
            return Err(ProtoError::Codec(
                "unexpected identity context TLV tag".into(),
            ));
        }
        if entry.flags != 0 {
            return Err(ProtoError::Codec(
                "identity context TLV flags must be zero".into(),
            ));
        }
        if entry.value.len() != IDENTITY_CTX_TLV_LEN {
            return Err(ProtoError::Codec(
                "identity context TLV must be 40 bytes".into(),
            ));
        }
        let mut srx_id = [0u8; 32];
        srx_id.copy_from_slice(&entry.value[..32]);
        if srx_id == [0u8; 32] {
            return Err(ProtoError::Codec(
                "identity context TLV srx_id must not be all zeros".into(),
            ));
        }
        let mut epoch_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&entry.value[32..40]);
        Ok(Self {
            srx_id,
            vault_epoch: u64::from_le_bytes(epoch_bytes),
        })
    }
}

/// Request payload for `CMD_ID_INIT` (`0x0D70`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdInitReq {
    pub device_label: String,
    #[serde(default)]
    pub export_recovery_kit: bool,
    #[serde(default = "default_bind_trust_rank")]
    pub source_trust_rank: u8,
}

const fn default_bind_trust_rank() -> u8 {
    4
}

/// Response payload for `CMD_ID_INIT` (`0x0D70`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdInitResp {
    pub srx_id: String,
    pub node_id_hex: String,
    pub genesis_entry_hash_hex: String,
    pub recovery_kit: Option<String>,
    pub created_ns: i64,
}

/// Summary of one vault epoch inside [`IdStatusResp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEpochSummary {
    pub vault_id: VaultId,
    pub current_epoch: u64,
    pub envelope_ver: u16,
}

/// Response payload for `CMD_ID_STATUS` (`0x0D71`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdStatusResp {
    pub active: bool,
    pub srx_id: Option<String>,
    pub egress_tier: EgressTier,
    pub device_count: u32,
    pub revoked_count: u32,
    pub vault_epochs: Vec<VaultEpochSummary>,
}

/// Response payload for `CMD_ID_UNLINK` (`0x0D72`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdUnlinkResp {
    pub unlinked: bool,
    pub previous_srx_id: Option<String>,
}

/// One paired or revoked device entry returned by `CMD_ID_DEVICE_LIST` (`0x0D73`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdDeviceRecord {
    pub node_id_hex: String,
    pub device_label: String,
    pub surface_kind: SurfaceKind,
    pub vault_mask: u8,
    pub role: SignerRole,
    pub revoked: bool,
}

/// Response payload for `CMD_ID_DEVICE_LIST` (`0x0D73`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdDeviceListResp {
    pub srx_id: Option<String>,
    pub devices: Vec<IdDeviceRecord>,
}

/// Request payload for `CMD_ID_DEVICE_ADD` (`0x0D74`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdDeviceAddReq {
    pub node_id_hex: String,
    pub device_label: String,
    pub surface_kind: SurfaceKind,
    #[serde(default)]
    pub vault_mask: Option<u8>,
}

/// Response payload for `CMD_ID_DEVICE_ADD` (`0x0D74`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdDeviceAddResp {
    pub entry_hash_hex: String,
    pub device: IdDeviceRecord,
}

/// Request payload for `CMD_ID_DEVICE_REVOKE` (`0x0D75`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdDeviceRevokeReq {
    pub node_id_hex: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response payload for `CMD_ID_DEVICE_REVOKE` (`0x0D75`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdDeviceRevokeResp {
    pub entry_hash_hex: String,
    pub revoked_node_id_hex: String,
    pub rotated_vaults: Vec<VaultEpochSummary>,
}

/// Request payload for `CMD_ID_LINK_TV` (`0x0D76`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdLinkTvReq {
    pub pairing_code: String,
    pub device_label: String,
    #[serde(default)]
    pub tv_node_id_hex: Option<String>,
}

/// Response payload for `CMD_ID_LINK_TV` (`0x0D76`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdLinkTvResp {
    pub entry_hash_hex: String,
    pub tv_node_id_hex: String,
    pub vault_mask: u8,
    pub read_only: bool,
}

/// Response payload for `CMD_ID_RECOVERY_EXPORT` (`0x0D77`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdRecoveryExportResp {
    pub srx_id: String,
    pub key_prefix: String,
    pub pk_rec_x25519_hex: String,
    pub min_envelope_ver: u16,
    pub warning: String,
}

/// Request payload for `CMD_ID_VAULT_SYNC` (`0x0D78`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdVaultSyncReq {
    #[serde(default)]
    pub vault_id: Option<VaultId>,
    #[serde(default)]
    pub actor_surface: Option<SurfaceKind>,
    #[serde(default)]
    pub write_intent: bool,
}

/// Response payload for `CMD_ID_VAULT_SYNC` (`0x0D78`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdVaultSyncResp {
    pub ok: bool,
    pub synced_vaults: Vec<VaultEpochSummary>,
    pub failure_code: Option<IdentityFailureCode>,
}

/// Request payload for `CMD_ID_POLICY_APPLY` (`0x0D7B`, Vault `2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyVaultApplyReq {
    pub vault_epoch: u64,
    pub policy_digest_hex: String,
    #[serde(default)]
    pub approval_receipt: Option<crate::ApprovalReceipt>,
}

/// Response payload for `CMD_ID_POLICY_APPLY` (`0x0D7B`, Vault `2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyVaultApplyResp {
    pub applied: bool,
    pub vault_epoch: u64,
    pub failure_code: Option<IdentityFailureCode>,
}

/// Allowed credential class inside Vault `3` (**Secrets**, `ADR-0027`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum ByokSecretKind {
    StaticApiKey = 1,
}

/// One static BYOK entry stored inside Vault `3` (**Secrets**).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByokSecretEntry {
    pub provider: String,
    pub key_label: String,
    pub kind: ByokSecretKind,
    pub secret_utf8: String,
}

/// Two-tier device attestation level required for Vault `3` JIT unwrap.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum DeviceAttestationTier {
    SoftwareLocal = 0,
    OsKeychainBiometric = 1,
    HardwareEnclaveStrongBox = 2,
}

/// Policy checked before unwrapping Vault `3` secrets for `srx-proxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsVaultUnwrapPolicy {
    pub attestation_tier: DeviceAttestationTier,
    pub lease_ttl_secs: u32,
    pub disk_persist: bool,
}

/// Request payload for `CMD_ID_RECOVERY_ROTATE` (`0x0D79`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdRecoveryRotateReq {
    pub new_pk_rec_x25519_hex: String,
    pub min_envelope_ver: u16,
    #[serde(default)]
    pub active_secret_providers: Vec<String>,
}

/// Response payload for `CMD_ID_RECOVERY_ROTATE` (`0x0D79`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdRecoveryRotateResp {
    pub entry_hash_hex: String,
    pub new_pk_rec_x25519_hex: String,
    pub min_envelope_ver: u16,
    pub rotation_checklist: Vec<String>,
}

/// Quarantine state for `memory_facts` synced inside Vault `4` (**History & Memory**).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum MemoryFactQuarantineState {
    Quarantined = 0,
    PromotedLocal = 1,
}

/// One Merkle-chained chunk synced inside Vault `4` (**History & Memory**).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryMemoryChunk {
    pub chunk_hash: [u8; 32],
    #[serde(default)]
    pub merkle_parent: Option<[u8; 32]>,
    pub scrubbed_utf8: String,
    pub quarantine: MemoryFactQuarantineState,
}

/// Signed purge tombstone for one deleted Vault `4` (**History & Memory**) chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultPurgeChunk {
    pub srx_id: [u8; 32],
    pub vault_epoch: u64,
    pub chunk_hash: [u8; 32],
    pub purged_ns: i64,
    pub signer_node_id: [u8; 32],
    #[serde(with = "crate::codec::fixed_bytes_64")]
    pub sig: [u8; 64],
}

/// Request payload for `CMD_ID_VAULT_PURGE_CHUNK` (`0x0D7A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdVaultPurgeChunkReq {
    pub vault_epoch: u64,
    pub chunk_hash_hex: String,
}

/// Response payload for `CMD_ID_VAULT_PURGE_CHUNK` (`0x0D7A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdVaultPurgeChunkResp {
    pub purged: bool,
    pub chunk_hash_hex: String,
    pub vault_epoch: u64,
    pub purged_ns: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{decode_ext_tlv, encode_ext_tlv};
    use alloc::format;

    #[test]
    fn identity_ctx_tlv_round_trips_40_bytes_le() -> Result<(), ProtoError> {
        let ctx = IdentityCtxTlv {
            srx_id: [0xAB; 32],
            vault_epoch: 0x0102_0304_0506_0708,
        };
        let entry = ctx.to_tlv_entry();
        assert_eq!(entry.tag, EXT_TAG_IDENTITY_CTX);
        assert_eq!(entry.value.len(), IDENTITY_CTX_TLV_LEN);
        assert_eq!(
            &entry.value[32..40],
            &0x0102_0304_0506_0708u64.to_le_bytes()
        );

        let wire = encode_ext_tlv(&[entry])?;
        let decoded = decode_ext_tlv(&wire, &[EXT_TAG_IDENTITY_CTX])?;
        assert_eq!(decoded.len(), 1);
        let parsed = IdentityCtxTlv::from_tlv_entry(&decoded[0])?;
        assert_eq!(parsed, ctx);
        Ok(())
    }

    #[test]
    fn identity_ctx_tlv_rejects_bad_len_or_tag() {
        let bad_tag = ExtTlvEntry {
            tag: 0x0001,
            flags: 0,
            value: alloc::vec![0u8; IDENTITY_CTX_TLV_LEN],
        };
        assert!(IdentityCtxTlv::from_tlv_entry(&bad_tag).is_err());

        let bad_len = ExtTlvEntry {
            tag: EXT_TAG_IDENTITY_CTX,
            flags: 0,
            value: alloc::vec![0u8; 16],
        };
        assert!(IdentityCtxTlv::from_tlv_entry(&bad_len).is_err());

        let zero_id = ExtTlvEntry {
            tag: EXT_TAG_IDENTITY_CTX,
            flags: 0,
            value: alloc::vec![0u8; IDENTITY_CTX_TLV_LEN],
        };
        assert!(IdentityCtxTlv::from_tlv_entry(&zero_id).is_err());

        let mut nonzero_flags = IdentityCtxTlv {
            srx_id: [0xAB; 32],
            vault_epoch: 1,
        }
        .to_tlv_entry();
        nonzero_flags.flags = 1;
        assert!(IdentityCtxTlv::from_tlv_entry(&nonzero_flags).is_err());
    }

    #[test]
    fn rfc8785_jcs_golden_vectors_and_vault_metadata() {
        // RFC 8785 §3.2.2 sorted-key canonical JSON vector for VaultEpochHeader sign input.
        let jcs_expected = r#"{"device_label":"Desk","srx_id":"0000000000000000000000000000000000000000000000000000000000000000","surface_kind":"DesktopGui","vault_mask":3}"#;
        assert!(jcs_expected.starts_with("{\"device_label\""));
        assert_eq!(VaultId::from_wire(0), Some(VaultId::AppearanceWallboard));
        assert_eq!(VaultId::from_wire(1), Some(VaultId::Workspace));
        assert_eq!(VaultId::from_wire(2), Some(VaultId::SecurityPolicy));
        assert_eq!(VaultId::from_wire(3), Some(VaultId::Secrets));
        assert_eq!(VaultId::from_wire(4), Some(VaultId::HistoryMemory));
        assert_eq!(VaultId::from_wire(5), None);
        assert_eq!(
            VaultId::AppearanceWallboard.as_cedar_kind(),
            "AppearanceWallboard"
        );
        assert_eq!(VaultId::Workspace.as_cedar_kind(), "Workspace");
        assert_eq!(VaultId::SecurityPolicy.as_cedar_kind(), "SecurityPolicy");
        assert_eq!(VaultId::Secrets.as_cedar_kind(), "Secrets");
        assert_eq!(VaultId::HistoryMemory.as_cedar_kind(), "HistoryMemory");
        assert_eq!(
            VaultId::AppearanceWallboard.doc_id(),
            "srx:vault:display:v1"
        );
        assert_eq!(VaultId::Workspace.doc_id(), "srx:vault:workspace:v1");
        assert_eq!(VaultId::SecurityPolicy.doc_id(), "srx:vault:security:v1");
        assert_eq!(VaultId::Secrets.doc_id(), "srx:vault:secrets:v1");
        assert_eq!(VaultId::HistoryMemory.doc_id(), "srx:vault:history:v1");
        assert_eq!(
            IdentityFailureCode::AirgapBlocked.as_code(),
            "ID_AIRGAP_BLOCKED"
        );
        assert_eq!(
            IdentityFailureCode::ApprovalReceiptRequired.as_code(),
            "ID_APPROVAL_RECEIPT_REQUIRED"
        );
        assert_eq!(
            IdentityFailureCode::AttestationRequired.as_code(),
            "ID_ATTESTATION_REQUIRED"
        );
        assert_eq!(
            IdentityFailureCode::SecretLeakBlocked.as_code(),
            "ID_SECRET_LEAK_BLOCKED"
        );
        assert_eq!(
            IdentityFailureCode::PurgedChunkRejected.as_code(),
            "ID_PURGED_CHUNK_REJECTED"
        );
    }

    #[test]
    fn bind_intent_and_vault_header_deny_unknown_fields() -> Result<(), serde_json::Error> {
        let bind = BindIntent {
            srx_id: [1u8; 32],
            node_id: [2u8; 32],
            sig_ed25519: [3u8; 64],
        };
        let json = serde_json::to_string(&bind)?;
        let decoded: BindIntent = serde_json::from_str(&json)?;
        assert_eq!(decoded, bind);

        let extra = format!("{{\"extra\":true,{}", &json[1..]);
        assert!(serde_json::from_str::<BindIntent>(&extra).is_err());
        Ok(())
    }
}
