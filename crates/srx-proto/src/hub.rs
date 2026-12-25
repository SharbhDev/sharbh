//! `#![no_std]` Sharbh Hub catalog, `TUF`, `DSSE`, and weight provenance wire contracts (`ADR-0014`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Current [`StaticHubSnapshot`] and [`HubManifest`] schema version.
pub const HUB_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
/// Current [`WeightProvenance`] schema version.
pub const HUB_PROVENANCE_SCHEMA_VERSION: u32 = 1;
/// Maximum serialized [`StaticHubSnapshot`] byte size (`2 MiB`).
pub const HUB_MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
/// Default and maximum chunk size for mirror weight verification (`4 MiB`).
pub const HUB_WEIGHT_CHUNK_BYTES: u32 = 4 * 1024 * 1024;
/// Maximum chunk digest entries allowed inside one weight manifest (`64 GiB` at `4 MiB`/chunk).
pub const HUB_MAX_WEIGHT_CHUNKS: usize = 16_384;
/// Maximum capabilities permitted inside one `WASI 0.3` Hub plugin manifest.
pub const HUB_WASI_MAX_CAPABILITIES: usize = 64;
/// Current [`HubDisplayShard`] schema version (`FF-173`).
pub const HUB_DISPLAY_SHARD_SCHEMA_VERSION: u32 = 1;
/// Hard maximum listing rows permitted inside one [`HubDisplayShard`] (`FF-173`).
pub const HUB_MAX_DISPLAY_SHARD_ROWS: usize = 100;
/// Hard maximum compressed byte ceiling (`120 KiB`) for one [`HubDisplayShard`] (`FF-173`).
pub const HUB_MAX_DISPLAY_SHARD_GZIP_BYTES: usize = 120 * 1024;
/// Default `ADR-0015` tap identifier for official `Sharbh Hub` listings.
pub const HUB_DEFAULT_TAP_ID: &str = "hub";
/// Hard maximum fuel budget permitted for a `WASI 0.3` Hub plugin manifest.
pub const HUB_WASI_HARD_MAX_FUEL_BUDGET: u64 = 100_000_000;
/// Hard maximum linear memory ceiling (`256 MiB`) for a `WASI 0.3` Hub plugin manifest.
pub const HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// Hard maximum wall timeout (`5 min`) for a `WASI 0.3` Hub plugin manifest.
pub const HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS: u64 = 300_000;
/// Hard maximum table elements for a `WASI 0.3` Hub plugin manifest.
pub const HUB_WASI_HARD_MAX_TABLE_ELEMENTS: u32 = 65_536;
/// Default canonical `chat_template` override applied to external GGUF mirrors.
pub const CANONICAL_CHAT_TEMPLATE_OVERRIDE: &str = "canonical-sharbh";

/// `DSSE` v1.0 `payloadType` for `TUF` root metadata.
pub const HUB_DSSE_ROOT_PAYLOAD_TYPE: &str = "application/vnd.sharbh.hub.tuf.root.v1+json";
/// `DSSE` v1.0 `payloadType` for `TUF` per-class targets metadata.
pub const HUB_DSSE_TARGETS_PAYLOAD_TYPE: &str = "application/vnd.sharbh.hub.tuf.targets.v1+json";
/// `DSSE` v1.0 `payloadType` for `TUF` snapshot metadata.
pub const HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE: &str = "application/vnd.sharbh.hub.tuf.snapshot.v1+json";
/// `DSSE` v1.0 `payloadType` for `TUF` timestamp metadata.
pub const HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE: &str =
    "application/vnd.sharbh.hub.tuf.timestamp.v1+json";
/// `DSSE` v1.0 `payloadType` for `TUF` revocation epoch metadata.
pub const HUB_DSSE_REVOCATION_PAYLOAD_TYPE: &str =
    "application/vnd.sharbh.hub.tuf.revocation.v1+json";
/// `DSSE` v1.0 `payloadType` for individual Hub artifact manifests.
pub const HUB_DSSE_MANIFEST_PAYLOAD_TYPE: &str = "application/vnd.sharbh.hub.manifest.v1+json";

/// Detached Ed25519 signature entry inside a [`HubDsseEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDsseSignature {
    pub keyid: String,
    pub sig: String,
}

/// `DSSE` v1.0 envelope carrying an unparsed Base64 payload and detached Ed25519 signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<HubDsseSignature>,
}

/// Isolated artifact class delegated under its own `TUF` Targets role.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum HubArtifactClass {
    ModelWeight,
    Skill,
    CedarPolicyPack,
    Theme,
    EvalSmokeSuite,
    WasiPlugin,
    Unknown(String),
}

fn is_valid_unknown_artifact_class(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

impl Serialize for HubArtifactClass {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for HubArtifactClass {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "model_weight" => Ok(Self::ModelWeight),
            "skill" => Ok(Self::Skill),
            "cedar_policy_pack" => Ok(Self::CedarPolicyPack),
            "theme" => Ok(Self::Theme),
            "eval_smoke_suite" => Ok(Self::EvalSmokeSuite),
            "wasi_plugin" => Ok(Self::WasiPlugin),
            other if is_valid_unknown_artifact_class(other) => Ok(Self::Unknown(raw)),
            _ => Err(serde::de::Error::custom(
                "invalid HubArtifactClass identifier",
            )),
        }
    }
}

impl HubArtifactClass {
    /// Returns the canonical wire identifier for this artifact class.
    pub fn as_str(&self) -> &str {
        match self {
            Self::ModelWeight => "model_weight",
            Self::Skill => "skill",
            Self::CedarPolicyPack => "cedar_policy_pack",
            Self::Theme => "theme",
            Self::EvalSmokeSuite => "eval_smoke_suite",
            Self::WasiPlugin => "wasi_plugin",
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    /// Returns `true` for artifact classes known to this client build.
    pub const fn is_known(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }

    /// Returns the mandatory `TUF` delegation prefix for known artifact classes.
    pub const fn delegation_prefix(&self) -> Option<&'static str> {
        match self {
            Self::ModelWeight => Some("weights/"),
            Self::Skill => Some("skills/"),
            Self::CedarPolicyPack => Some("policies-cedar/"),
            Self::Theme => Some("themes/"),
            Self::EvalSmokeSuite => Some("evals-smoke/"),
            Self::WasiPlugin => Some("plugins-wasi/"),
            Self::Unknown(_) => None,
        }
    }

    /// Returns `true` when artifacts in this class carry executable code or policy logic.
    pub const fn is_executable(&self) -> bool {
        !matches!(self, Self::ModelWeight | Self::Theme)
    }

    /// Returns `true` only for passive model weights eligible for per-invocation digest pinning.
    pub const fn allows_user_pinned(&self) -> bool {
        matches!(self, Self::ModelWeight)
    }
}

/// Three-tier Hub artifact trust lattice replacing persistent `--allow-unsigned-mirror`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubTrustTier {
    Blocked,
    UserPinned,
    SignedManifest,
}

impl HubTrustTier {
    /// Maps this Hub trust tier onto the policy engine [`crate::TrustRank`] lattice.
    pub const fn to_policy_trust_rank(self) -> crate::TrustRank {
        match self {
            Self::SignedManifest => crate::TrustRank::VerifiedArtifact,
            Self::UserPinned => crate::TrustRank::RepoUnverified,
            Self::Blocked => crate::TrustRank::UntrustedExternal,
        }
    }
}

/// Threshold signing delegation for one `TUF` role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufRoleDelegation {
    pub threshold: u8,
    pub key_ids: Vec<String>,
}

/// Offline M-of-N `TUF` root metadata delegating isolated keys per artifact class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufRootMetadata {
    pub schema_version: u32,
    pub version: u64,
    pub expires_utc_secs: i64,
    pub keys: BTreeMap<String, String>,
    pub root: TufRoleDelegation,
    pub timestamp: TufRoleDelegation,
    pub snapshot: TufRoleDelegation,
    pub revocation: TufRoleDelegation,
    pub targets: BTreeMap<HubArtifactClass, TufRoleDelegation>,
}

/// Short-TTL `TUF` timestamp metadata preventing freeze and rollback attacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufTimestampMetadata {
    pub version: u64,
    pub expires_utc_secs: i64,
    pub snapshot_version: u64,
    pub snapshot_sha256: String,
    pub revocation_epoch: u64,
}

/// Digest and byte ceiling recorded inside `TUF` snapshot metadata for one targets role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufTargetFileMeta {
    pub version: u64,
    pub sha256: String,
    pub bytes: u64,
}

/// Catalog listing visibility state inside a decoupled [`HubDisplayShard`] (`FF-173`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubListingStatus {
    Active,
    Yanked,
    Tombstone,
}

/// Signed digest pointer binding a static [`HubDisplayShard`] outside the `2 MiB` snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDisplayShardDigest {
    pub shard_id: String,
    pub facet: String,
    pub page: u32,
    pub sha256: String,
    pub gzip_bytes: u32,
    pub row_count: u16,
}

/// Display-only catalog row inside a paginated [`HubDisplayShard`] (`FF-173`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDisplayRow {
    pub coordinate: String,
    pub id: String,
    pub class: HubArtifactClass,
    pub version: String,
    pub summary: String,
    pub license_spdx: String,
    pub trust_tier: HubTrustTier,
    pub status: HubListingStatus,
    pub byte_size: u64,
    pub sha256: String,
}

/// Maximum byte length accepted for a [`HubDisplayRow::coordinate`] install target.
pub const HUB_COORDINATE_MAX_BYTES: usize = 256;

fn is_safe_hub_coordinate(coord: &str) -> bool {
    if coord.is_empty() || coord.len() > HUB_COORDINATE_MAX_BYTES || coord.starts_with('-') {
        return false;
    }
    let Some((path, version)) = coord.split_once('@') else {
        return false;
    };
    if path.is_empty() || version.is_empty() {
        return false;
    }
    let mut segments = 0usize;
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return false;
        }
        segments += 1;
    }
    if segments < 2 {
        return false;
    }
    let ver_bytes = version.as_bytes();
    ver_bytes[0].is_ascii_alphanumeric()
        && ver_bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

impl HubDisplayRow {
    /// Returns a copyable `srx plugin add` command unless tombstoned, blocked,
    /// or carrying an unsafe or malformed coordinate.
    pub fn install_command(&self) -> Option<String> {
        if self.status == HubListingStatus::Tombstone
            || self.trust_tier == HubTrustTier::Blocked
            || !is_safe_hub_coordinate(&self.coordinate)
        {
            return None;
        }
        Some(alloc::format!("srx plugin add {}", self.coordinate))
    }
}

/// Paginated static display shard (`<= 100` rows, `<= 120 KiB` gzip) decoupled from snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDisplayShard {
    pub schema_version: u32,
    pub shard_id: String,
    pub facet: String,
    pub page: u32,
    pub total_pages: u32,
    pub rows: Vec<HubDisplayRow>,
}

/// `TUF` snapshot metadata binding exact versions and digests of all delegated targets roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufSnapshotMetadata {
    pub version: u64,
    pub expires_utc_secs: i64,
    pub targets_versions: BTreeMap<HubArtifactClass, TufTargetFileMeta>,
    pub revocation_epoch: u64,
    pub revocation_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub display_shards: Vec<HubDisplayShardDigest>,
}

/// Monotonic revocation epoch propagating revoked key IDs and compromised manifest digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufRevocationMetadata {
    pub epoch: u64,
    pub expires_utc_secs: i64,
    pub revoked_key_ids: Vec<String>,
    pub revoked_manifest_sha256s: Vec<String>,
}

/// Signed digest entry binding one manifest ID to its exact payload hash, size, and SPDX ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubTargetDigest {
    pub sha256: String,
    pub byte_size: u64,
    pub license_spdx: String,
}

/// Per-class `TUF` targets metadata indexing signed manifests inside one delegation prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufTargetsMetadata {
    pub class: HubArtifactClass,
    pub version: u64,
    pub expires_utc_secs: i64,
    pub manifests: BTreeMap<String, HubTargetDigest>,
}

/// Federated HTTPS mirror entry for an artifact blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorLocator {
    pub url: String,
    pub commit_oid: Option<String>,
    pub provider: String,
}

/// Capability proof and resource bounds required for `WASI 0.3` Hub plugin manifests (Phase 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasiCapabilityProof {
    pub wit_world: String,
    pub declared_capabilities: Vec<String>,
    pub cedar_policy_sha256: String,
    pub max_fuel_budget: u64,
    pub max_linear_memory_bytes: u64,
    pub max_wall_timeout_ms: u64,
    pub max_table_elements: u32,
}

/// Signed Sharbh Hub artifact manifest carrying mirror URLs and chunk digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubManifest {
    pub schema_version: u32,
    pub id: String,
    pub class: HubArtifactClass,
    pub version: String,
    pub license_spdx: String,
    pub sha256: String,
    pub byte_size: u64,
    pub chunk_size: u32,
    pub chunk_sha256s: Vec<String>,
    pub mirrors: Vec<MirrorLocator>,
    pub canonical_chat_template: Option<String>,
    pub is_blind_holdout: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasi_capability_proof: Option<WasiCapabilityProof>,
}

/// Static signed Sharbh Hub catalog snapshot (`< 2 MiB` serialized JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticHubSnapshot {
    pub schema_version: u32,
    pub generated_utc_secs: i64,
    pub root_envelope: HubDsseEnvelope,
    pub timestamp_envelope: HubDsseEnvelope,
    pub snapshot_envelope: HubDsseEnvelope,
    pub revocation_envelope: HubDsseEnvelope,
    pub targets_envelopes: BTreeMap<HubArtifactClass, HubDsseEnvelope>,
    pub manifest_envelopes: BTreeMap<String, HubDsseEnvelope>,
}

/// Persisted monotonic `TUF` client state used to reject rollback and replay attempts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufClientState {
    pub root_version: u64,
    pub timestamp_version: u64,
    pub snapshot_version: u64,
    pub revocation_epoch: u64,
    pub targets_versions: BTreeMap<HubArtifactClass, u64>,
}

/// Sibling `<sha256>/provenance.json` written beside unmodified `WeightSidecar` (`sidecar.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightProvenance {
    pub schema_version: u32,
    pub weight_sha256: String,
    pub manifest_sha256: Option<String>,
    pub dsse_key_id: Option<String>,
    pub mirror_origin: String,
    pub commit_oid: Option<String>,
    pub license_spdx: String,
    pub trust_rank: HubTrustTier,
    pub ingested_utc_secs: i64,
    pub chat_template_override: String,
}

/// Per-invocation request to pin an unsigned passive model weight by immutable commit and digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserPinnedWeightRequest {
    pub mirror_url: String,
    pub commit_oid: String,
    pub expected_sha256: String,
    pub expected_bytes: u64,
    pub license_spdx: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(coordinate: &str) -> HubDisplayRow {
        HubDisplayRow {
            coordinate: String::from(coordinate),
            id: String::from("skills/lint-fast"),
            class: HubArtifactClass::Skill,
            version: String::from("1.2.0"),
            summary: String::from("Fast linter skill"),
            license_spdx: String::from("Apache-2.0"),
            trust_tier: HubTrustTier::SignedManifest,
            status: HubListingStatus::Active,
            byte_size: 4096,
            sha256: "0".repeat(64),
        }
    }

    #[test]
    fn install_command_accepts_canonical_hub_coordinates() {
        let row = sample_row("hub/skills/lint-fast@1.2.0-rc.1+build.4");
        assert_eq!(
            row.install_command().as_deref(),
            Some("srx plugin add hub/skills/lint-fast@1.2.0-rc.1+build.4")
        );
    }

    #[test]
    fn install_command_rejects_shell_flag_traversal_and_control_injection() {
        let hostile = [
            "",
            "hub/skills/lint@1.0.0; rm -rf /",
            "hub/skills/lint@1.0.0$(id)",
            "hub/skills/lint@1.0.0`whoami`",
            "hub/skills/lint@1.0.0 | sh",
            "hub/skills/lint@1.0.0\nmalicious",
            "--allow-unsigned/skills/lint@1.0.0",
            "../evil/skills/lint@1.0.0",
            "hub/skills/lint",
            "hub/skills/lint@",
            "single-segment@1.0.0",
            "hub/skills/lint@1.0.0@2.0.0",
            "hub//skills/lint@1.0.0",
        ];
        for coord in hostile {
            let row = sample_row(coord);
            assert_eq!(
                row.install_command(),
                None,
                "coordinate {coord:?} must be rejected"
            );
        }
    }

    #[test]
    fn install_command_rejects_oversized_coordinate() {
        let long_name = "a".repeat(HUB_COORDINATE_MAX_BYTES);
        let coord = alloc::format!("hub/skills/{long_name}@1.0.0");
        assert_eq!(sample_row(&coord).install_command(), None);
    }
}
