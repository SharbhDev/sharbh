//! Control axes, trust lattice, policy receipts, and execution-mode enums.

use crate::{ContentDigest, SessionId};
use alloc::string::String;
use serde::{Deserialize, Serialize};

/// Session autonomy axis.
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
pub enum AutonomyMode {
    Manual = 0,
    PairXp = 1,
    SupervisedWave = 2,
    DarkFactory = 3,
}

/// OS sandbox isolation axis (distinct from `VerifyLane`).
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
pub enum SandboxTier {
    Tier1MicroVm = 1,
    Tier2OsSandbox = 2,
    Tier3WorktreeOnly = 3,
}

/// Outbound network egress axis.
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
pub enum EgressTier {
    AirgapLocal = 0,
    LanVpnMesh = 1,
    InternetRelay = 2,
}

/// Verification execution lane (distinct from `SandboxTier`).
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
pub enum VerifyLane {
    /// Under 200 ms: `cargo check`, `ast-grep-core`, `srx-lint`.
    Lane0 = 0,
    /// Seconds: `proptest`, `turmoil`, `Miri`, `cvc5`, `Kani`.
    Lane1 = 1,
    /// Async merge or burst: `Verus`, `Lean 4`, `VVAH`, `Strix`, `cargo-fuzz`.
    Lane2 = 2,
}

/// Source trust lattice ordered from lowest to highest trust.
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
pub enum TrustRank {
    UntrustedExternal = 0,
    RepoUnverified = 1,
    ToolOutput = 2,
    VerifiedArtifact = 3,
    OperatorSigned = 4,
}

impl TrustRank {
    /// Returns the lower (more restrictive) of two trust ranks.
    pub const fn min_rank(self, other: Self) -> Self {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }

    /// Computes `min(prompt_input_ranks)`, failing closed to `UntrustedExternal` when empty (`SRX-ASSURE-04`).
    pub fn propagate_min(prompt_input_ranks: &[Self]) -> Self {
        let mut iter = prompt_input_ranks.iter().copied();
        let Some(first) = iter.next() else {
            return Self::UntrustedExternal;
        };
        iter.fold(first, Self::min_rank)
    }

    /// Clamps `proposed` so it never exceeds `input_min`.
    pub const fn clamp_non_amplifying(proposed: Self, input_min: Self) -> Self {
        proposed.min_rank(input_min)
    }

    /// Returns `true` when `proposed` exceeds `input_min`.
    pub const fn is_amplification(proposed: Self, input_min: Self) -> bool {
        (proposed as u8) > (input_min as u8)
    }
}

/// Tool or action risk classification ordered from lowest to highest risk.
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
pub enum ActionRisk {
    ReadOnly = 0,
    LocalReversible = 1,
    LocalStateWrite = 2,
    NetworkRead = 3,
    ExternalMutation = 4,
    DestructiveOrPrivilege = 5,
}

/// Signed receipt permitting one tainted datum to cross a higher-risk boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclassificationReceipt {
    pub receipt_id: [u8; 16],
    pub source_digest: ContentDigest,
    pub destination_scope: String,
    pub action_risk: ActionRisk,
    pub approved_by: String,
    pub expires_ns: i64,
    #[serde(with = "crate::codec::fixed_bytes_64")]
    pub signature: [u8; 64],
}

/// Computes canonical SHA-256 signing bytes for a [`DeclassificationReceipt`].
#[must_use]
pub fn canonical_declassification_bytes(receipt: &DeclassificationReceipt) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"srx.declass.v1");
    hasher.update(receipt.receipt_id);
    hasher.update(receipt.source_digest.0);
    hasher.update((receipt.destination_scope.len() as u64).to_le_bytes());
    hasher.update(receipt.destination_scope.as_bytes());
    hasher.update([receipt.action_risk as u8]);
    hasher.update((receipt.approved_by.len() as u64).to_le_bytes());
    hasher.update(receipt.approved_by.as_bytes());
    hasher.update(receipt.expires_ns.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Signed per-session override allowing `DarkFactory` paired with `SandboxTier 3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionTierOverride {
    pub override_id: [u8; 16],
    pub session_id: SessionId,
    pub approved_by: String,
    pub expires_ns: i64,
    #[serde(with = "crate::codec::fixed_bytes_64")]
    pub signature: [u8; 64],
}

/// Canonical config precedence layer lattice (`OrgMdm = 4` is the immutable ceiling).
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
pub enum ConfigLayer {
    BuiltIn = 0,
    UserGlobal = 1,
    TrustedRepoHead = 2,
    Cli = 3,
    OrgMdm = 4,
}

/// Maximum byte length allowed for a dotted config key classified by [`classify_config_sync_scope`].
pub const MAX_CONFIG_SYNC_KEY_BYTES: usize = 128;

/// Cross-device sync scope classification for `.srx/config.toml` keys (`design/settings.md`, Switchblade `overrides.tsv`).
///
/// Separate from frozen [`ConfigLayer`]. Unknown, malformed, or sensitive keys never auto-sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSyncScope {
    LocalOnly,
    AppearanceWallboard,
    Workspace,
    SensitiveVault,
}

impl ConfigSyncScope {
    /// Returns the canonical snake_case identifier for this sync scope.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::AppearanceWallboard => "appearance_wallboard",
            Self::Workspace => "workspace",
            Self::SensitiveVault => "sensitive_vault",
        }
    }

    /// Returns `true` only for non-secret scopes eligible for automatic cross-device sync.
    pub const fn allows_auto_sync(self) -> bool {
        matches!(self, Self::AppearanceWallboard | Self::Workspace)
    }

    /// Returns `true` only for appearance/wallboard keys allowed on `TvKiosk` surfaces.
    pub const fn allows_tv_kiosk(self) -> bool {
        matches!(self, Self::AppearanceWallboard)
    }

    /// Maps auto-synced scopes onto their target [`crate::VaultId`].
    pub const fn target_vault(self) -> Option<crate::VaultId> {
        match self {
            Self::AppearanceWallboard => Some(crate::VaultId::AppearanceWallboard),
            Self::Workspace => Some(crate::VaultId::Workspace),
            Self::LocalOnly | Self::SensitiveVault => None,
        }
    }
}

fn is_sensitive_segment(seg: &str) -> bool {
    matches!(
        seg,
        "secret"
            | "secrets"
            | "token"
            | "password"
            | "api_key"
            | "private_key"
            | "seed"
            | "signing_key"
    )
}

/// Classifies one dotted config key into a fail-closed [`ConfigSyncScope`].
///
/// Malformed, oversized, invisible-character, or unknown keys fail closed to [`ConfigSyncScope::LocalOnly`].
/// Secret-bearing segments always escalate to [`ConfigSyncScope::SensitiveVault`] even inside `ui.*` or `surface.*`.
pub fn classify_config_sync_scope(raw_key: &str) -> ConfigSyncScope {
    if raw_key.is_empty()
        || raw_key.len() > MAX_CONFIG_SYNC_KEY_BYTES
        || raw_key.chars().any(crate::is_invisible_or_control)
    {
        return ConfigSyncScope::LocalOnly;
    }
    if raw_key.starts_with('.') || raw_key.ends_with('.') || raw_key.contains("..") {
        return ConfigSyncScope::LocalOnly;
    }
    if !raw_key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return ConfigSyncScope::LocalOnly;
    }
    let key = raw_key.to_ascii_lowercase();

    // 1. Sensitive vault escalation runs first so nested secrets never slip into auto-sync.
    const SENSITIVE_EXACT: &[&str] = &[
        "autonomy", "sandbox", "egress", "security", "secrets", "memory", "history", "auth",
        "org_mdm",
    ];
    const SENSITIVE_PREFIXES: &[&str] = &[
        "security.",
        "security_policy.",
        "policy.",
        "secrets.",
        "secret.",
        "credentials.",
        "credential.",
        "history.",
        "memory.",
        "vault.",
        "auth.",
        "org_mdm.",
    ];
    if SENSITIVE_EXACT.contains(&key.as_str())
        || SENSITIVE_PREFIXES.iter().any(|p| key.starts_with(p))
        || key.split('.').any(is_sensitive_segment)
    {
        return ConfigSyncScope::SensitiveVault;
    }

    // 2. Host-specific local-only keys never sync across devices.
    const LOCAL_EXACT: &[&str] = &[
        "worktree", "remote", "daemon", "socket", "path", "paths", "proxy",
    ];
    const LOCAL_PREFIXES: &[&str] = &[
        "sandbox.",
        "worktree.",
        "llm.local.",
        "remote.",
        "daemon.",
        "host.",
        "paths.",
        "path.",
        "socket.",
        "sockets.",
        "updater.",
        "update.",
        "proxy.",
    ];
    if LOCAL_EXACT.contains(&key.as_str()) || LOCAL_PREFIXES.iter().any(|p| key.starts_with(p)) {
        return ConfigSyncScope::LocalOnly;
    }

    // 3. Appearance and wallboard preferences sync across all paired surfaces including TvKiosk.
    const APPEARANCE_EXACT: &[&str] = &["theme", "cvd_safe", "density", "chrome_posture"];
    const APPEARANCE_PREFIXES: &[&str] = &["surface.", "ui.", "theme.", "wallboard."];
    if APPEARANCE_EXACT.contains(&key.as_str())
        || APPEARANCE_PREFIXES.iter().any(|p| key.starts_with(p))
    {
        return ConfigSyncScope::AppearanceWallboard;
    }

    // 4. Explicit allowlist of non-secret workspace preferences (non-TvKiosk only).
    const WORKSPACE_EXACT: &[&str] = &[
        "agent.compact_buffer",
        "agent.followup_mode",
        "pty.clipboard_read",
        "editor.tab_size",
        "editor.line_numbers",
        "editor.word_wrap",
    ];
    if WORKSPACE_EXACT.contains(&key.as_str()) {
        return ConfigSyncScope::Workspace;
    }

    // 5. Fail closed for any unknown key.
    ConfigSyncScope::LocalOnly
}

/// Canonical built-in agent execution mode (`Plan` and `Explore` stay read-only in `Cedar`).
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
#[non_exhaustive]
pub enum AgentMode {
    Build = 0,
    Plan = 1,
    General = 2,
    Explore = 3,
    Orchestrator = 4,
}

/// Three-tier execution badge for native versus external BYO CLI agents.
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
pub enum ByoExecutionTier {
    /// Default `srx-agent`: full per-tool `Cedar` gate and zero ambient secrets.
    NativeCedar = 1,
    /// API-key CLI confined in `srx-sandbox` behind loopback `ScopedReverseProxy`.
    ByoProxyInjected = 2,
    /// Explicit operator opt-in for OAuth subscription CLI inside `srx-sandbox`.
    ByoOAuthEscrow = 3,
}

/// Workspace isolation mode (`PlainFolder` disables `TrustedRepoHead` permanently).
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
pub enum WorkspaceKind {
    GitWorktree = 1,
    PlainFolder = 2,
}

/// Worker process lifecycle state (distinct from task DAG `Settled` outcome).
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
pub enum WorkerLifecycle {
    Active = 1,
    EndedResumable = 2,
    DestroyedConfirmed = 3,
}

/// Offline conflict policy for external non-CRDT forge `sync_queue` entries.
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
pub enum ConflictPolicy {
    Ours = 1,
    Theirs = 2,
    BranchIsolate = 3,
    PromptHuman = 4,
}

/// Offline mutation kind stored in `sync_queue`.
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
pub enum OfflineMutationKind {
    IssueComment = 1,
    ReviewComment = 2,
    DocPatch = 3,
    SafeApprovalDecision = 4,
    ForgeMetadata = 5,
}

/// Orthogonal IP egress axis (`ADR-0017`, `ADR-0018`).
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
pub enum IpEgress {
    None = 0,
    LanVpnMesh = 1,
    InternetRelay = 2,
}

/// Pre-pack offline bundle scan classification (`ADR-0017`).
/// Distinct from `srx_policy::secrets::ScrubStatus`.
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
pub enum ExportScanClass {
    Clean = 0,
    MatchedSecret = 1,
    OpaqueUnscannable = 2,
}

impl ExportScanClass {
    /// Returns the canonical `Cedar` context string representation.
    pub const fn as_cedar_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::MatchedSecret => "MatchedSecret",
            Self::OpaqueUnscannable => "OpaqueUnscannable",
        }
    }
}

/// Three-lane `0700` quarantine promotion classification (`ADR-0017`).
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
pub enum QuarantineLane {
    AutoPinned = 1,
    HumanReview = 2,
    Hardened = 3,
}

/// Host RF radio advisory reported by `srx doctor --airgap` (`ADR-0017`).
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
pub enum HostRadioAdvisory {
    Clear = 0,
    Active = 1,
    Partial = 2,
}

/// Orthogonal BLE 5 proximity mesh posture (`ADR-0018`).
/// `CarrierRelay = 2` is reserved for future multi-hop relay and rejected in v1.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum ProximityPosture {
    #[default]
    Disabled = 0,
    PairedTeamDtn = 1,
    CarrierRelay = 2,
}

impl ProximityPosture {
    /// Returns the canonical `Cedar` context string representation.
    pub const fn as_cedar_str(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::PairedTeamDtn => "PairedTeamDtn",
            Self::CarrierRelay => "CarrierRelay",
        }
    }
}

/// Single-use signed override receipt authorizing tainted or opaque bundle export (`ADR-0017`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AirgapExportReceipt {
    pub receipt_id: String,
    #[serde(with = "crate::codec::fixed_bytes_48")]
    pub manifest_commitment_xof48: [u8; 48],
    pub issuer_key_id: String,
    pub org_mdm_authorized: bool,
    pub created_unix_ns: i64,
    pub export_ttl_ns: i64,
}

impl AirgapExportReceipt {
    /// Maximum allowed export override receipt TTL (`7 days`).
    pub const MAX_EXPORT_TTL_NS: i64 = 7 * 86_400 * 1_000_000_000;

    /// Validates receipt TTL positivity, ceiling, non-future creation time, overflow safety, and expiry.
    pub fn validate_timing(&self, now_ns: i64) -> bool {
        if self.export_ttl_ns <= 0
            || self.export_ttl_ns > Self::MAX_EXPORT_TTL_NS
            || self.created_unix_ns <= 0
            || self.created_unix_ns > now_ns
        {
            return false;
        }
        match self.created_unix_ns.checked_add(self.export_ttl_ns) {
            Some(expires_ns) => now_ns <= expires_ns,
            None => false,
        }
    }
}

#[cfg(test)]
mod proximity_tests {
    use super::*;
    use crate::{CapFlags, EXT_TAG_PROXIMITY_SESSION, SpanBucket, rpc_kind};

    #[test]
    fn proximity_wire_slots_and_discriminants_are_pinned() {
        assert_eq!(CapFlags::PROXIMITY_V1.bits(), 1 << 22);
        assert_eq!(EXT_TAG_PROXIMITY_SESSION, 0x0004);
        assert_eq!(rpc_kind::CMD_PROXIMITY_ENABLE, 0x0A09);
        assert_eq!(rpc_kind::CMD_PROXIMITY_DISABLE, 0x0A0A);
        assert_eq!(rpc_kind::CMD_PROXIMITY_STATUS, 0x0A0B);
        assert_eq!(rpc_kind::CMD_PROXIMITY_ENQUEUE, 0x0A0C);
        assert_eq!(rpc_kind::CMD_PROXIMITY_PAIR, 0x0A0D);
        assert_eq!(rpc_kind::CMD_PROXIMITY_WORKER_SYNC, 0x0A0E);
        assert_eq!(SpanBucket::ProximityRadio as u8, 7);
        assert_eq!(ProximityPosture::default(), ProximityPosture::Disabled);
        assert_eq!(ProximityPosture::Disabled as u8, 0);
        assert_eq!(ProximityPosture::PairedTeamDtn as u8, 1);
        assert_eq!(ProximityPosture::CarrierRelay as u8, 2);
        assert_eq!(
            ProximityPosture::PairedTeamDtn.as_cedar_str(),
            "PairedTeamDtn"
        );
    }

    #[test]
    fn trust_rank_non_amplification_lattice_enforces_min_and_empty_fail_closed() {
        assert_eq!(TrustRank::propagate_min(&[]), TrustRank::UntrustedExternal);
        assert_eq!(
            TrustRank::propagate_min(&[
                TrustRank::OperatorSigned,
                TrustRank::RepoUnverified,
                TrustRank::VerifiedArtifact,
            ]),
            TrustRank::RepoUnverified
        );
        assert_eq!(
            TrustRank::clamp_non_amplifying(TrustRank::OperatorSigned, TrustRank::ToolOutput),
            TrustRank::ToolOutput
        );
        assert_eq!(
            TrustRank::clamp_non_amplifying(TrustRank::RepoUnverified, TrustRank::OperatorSigned),
            TrustRank::RepoUnverified
        );
        assert!(TrustRank::is_amplification(
            TrustRank::VerifiedArtifact,
            TrustRank::RepoUnverified
        ));
        assert!(!TrustRank::is_amplification(
            TrustRank::RepoUnverified,
            TrustRank::RepoUnverified
        ));
    }

    #[test]
    fn airgap_export_receipt_enforces_seven_day_ttl_cap() {
        let base = AirgapExportReceipt {
            receipt_id: alloc::string::String::from("rcpt-cap-01"),
            manifest_commitment_xof48: [1u8; 48],
            issuer_key_id: alloc::string::String::from("org-key-01"),
            org_mdm_authorized: true,
            created_unix_ns: 1_000,
            export_ttl_ns: AirgapExportReceipt::MAX_EXPORT_TTL_NS,
        };
        assert!(base.validate_timing(1_000));
        let over = AirgapExportReceipt {
            export_ttl_ns: AirgapExportReceipt::MAX_EXPORT_TTL_NS + 1,
            ..base
        };
        assert!(!over.validate_timing(1_000));
    }

    #[test]
    fn config_sync_scope_classifies_all_tiers_and_fails_closed() {
        assert_eq!(
            classify_config_sync_scope("surface.theme"),
            ConfigSyncScope::AppearanceWallboard
        );
        assert_eq!(
            classify_config_sync_scope("ui.density"),
            ConfigSyncScope::AppearanceWallboard
        );
        assert!(ConfigSyncScope::AppearanceWallboard.allows_auto_sync());
        assert!(ConfigSyncScope::AppearanceWallboard.allows_tv_kiosk());
        assert_eq!(
            ConfigSyncScope::AppearanceWallboard.target_vault(),
            Some(crate::VaultId::AppearanceWallboard)
        );

        assert_eq!(
            classify_config_sync_scope("agent.compact_buffer"),
            ConfigSyncScope::Workspace
        );
        assert_eq!(
            classify_config_sync_scope("pty.clipboard_read"),
            ConfigSyncScope::Workspace
        );
        assert!(ConfigSyncScope::Workspace.allows_auto_sync());
        assert!(!ConfigSyncScope::Workspace.allows_tv_kiosk());
        assert_eq!(
            ConfigSyncScope::Workspace.target_vault(),
            Some(crate::VaultId::Workspace)
        );

        assert_eq!(
            classify_config_sync_scope("sandbox.tier"),
            ConfigSyncScope::LocalOnly
        );
        assert_eq!(
            classify_config_sync_scope("llm.local.server_path"),
            ConfigSyncScope::LocalOnly
        );
        assert_eq!(
            classify_config_sync_scope("worktree.root"),
            ConfigSyncScope::LocalOnly
        );
        assert!(!ConfigSyncScope::LocalOnly.allows_auto_sync());
        assert_eq!(ConfigSyncScope::LocalOnly.target_vault(), None);

        assert_eq!(
            classify_config_sync_scope("security.autonomy"),
            ConfigSyncScope::SensitiveVault
        );
        assert_eq!(
            classify_config_sync_scope("secrets.keyring_backend"),
            ConfigSyncScope::SensitiveVault
        );
        assert_eq!(
            classify_config_sync_scope("ui.secret"),
            ConfigSyncScope::SensitiveVault
        );
        assert_eq!(
            classify_config_sync_scope("surface.api_key"),
            ConfigSyncScope::SensitiveVault
        );
        assert!(!ConfigSyncScope::SensitiveVault.allows_auto_sync());
        assert_eq!(ConfigSyncScope::SensitiveVault.target_vault(), None);

        // Malformed, oversized, invisible/BiDi, and unknown keys fail closed to LocalOnly.
        assert_eq!(classify_config_sync_scope(""), ConfigSyncScope::LocalOnly);
        assert_eq!(
            classify_config_sync_scope(".surface.theme"),
            ConfigSyncScope::LocalOnly
        );
        assert_eq!(
            classify_config_sync_scope("surface..theme"),
            ConfigSyncScope::LocalOnly
        );
        assert_eq!(
            classify_config_sync_scope("surface.theme\u{202E}"),
            ConfigSyncScope::LocalOnly
        );
        assert_eq!(
            classify_config_sync_scope("unknown.future_setting"),
            ConfigSyncScope::LocalOnly
        );
        let long_key = alloc::format!("surface.{}", "a".repeat(MAX_CONFIG_SYNC_KEY_BYTES));
        assert_eq!(
            classify_config_sync_scope(&long_key),
            ConfigSyncScope::LocalOnly
        );
    }
}
