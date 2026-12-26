//! Modular `sharbh:core@2.0.0` WIT contracts, opaque CAS handles, 4-state policy gate verdicts,
//! and `WasiCapabilityProof` validation (`FF-172`, `ADR-0015`).

use crate::capability::{WitCapability, WitCapabilitySet, WitInterfaceId};
use crate::error::WitError;
use serde::{Deserialize, Deserializer, Serialize};
use srx_proto::{
    HUB_WASI_HARD_MAX_FUEL_BUDGET, HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES,
    HUB_WASI_HARD_MAX_TABLE_ELEMENTS, HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS, HUB_WASI_MAX_CAPABILITIES,
    WasiCapabilityProof,
};
use std::collections::BTreeSet;

/// Hard maximum byte length backing a single opaque [`OpaqueCasHandle`] (`16 MiB`).
pub const MAX_CAS_HANDLE_BYTES: u64 = 16 * 1024 * 1024;

/// Opaque content-addressed store handle exposed to `sharbh:core@2.0.0` plugins.
///
/// Plugins never receive raw host filesystem paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpaqueCasHandle {
    pub handle_id: u64,
    pub digest: [u8; 32],
    pub byte_len: u64,
    pub read_only: bool,
}

impl<'de> Deserialize<'de> for OpaqueCasHandle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawOpaqueCasHandle {
            handle_id: u64,
            digest: [u8; 32],
            byte_len: u64,
            read_only: bool,
        }
        let raw = RawOpaqueCasHandle::deserialize(deserializer)?;
        Self::new(raw.handle_id, raw.digest, raw.byte_len, raw.read_only)
            .map_err(serde::de::Error::custom)
    }
}

impl OpaqueCasHandle {
    /// Constructs a validated opaque CAS handle bounded by [`MAX_CAS_HANDLE_BYTES`].
    pub fn new(
        handle_id: u64,
        digest: [u8; 32],
        byte_len: u64,
        read_only: bool,
    ) -> Result<Self, WitError> {
        if handle_id == 0 {
            return Err(WitError::InvalidManifest(
                "opaque cas-handle id must be non-zero".to_owned(),
            ));
        }
        if digest == [0u8; 32] {
            return Err(WitError::InvalidManifest(
                "opaque cas-handle digest must be non-zero".to_owned(),
            ));
        }
        if byte_len > MAX_CAS_HANDLE_BYTES {
            return Err(WitError::BlobTooLarge {
                bytes: byte_len as usize,
                limit: MAX_CAS_HANDLE_BYTES as usize,
            });
        }
        Ok(Self {
            handle_id,
            digest,
            byte_len,
            read_only,
        })
    }
}

/// Four-state policy verdict returned by `sharbh:core/policy-gate@2.0.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitPolicyGateVerdict {
    Permit,
    RequireApproval,
    RequireDeclassification,
    Forbid,
}

impl WitPolicyGateVerdict {
    /// Returns `true` only when the host authorizes immediate execution without escalation.
    pub const fn is_permitted(self) -> bool {
        matches!(self, Self::Permit)
    }
}

/// Modular least-privilege `sharbh:core@2.0.0` WASI plugin worlds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasiPluginWorldKind {
    UiSlotProvider,
    ToolProvider,
    HookObserver,
    CodemodeRunner,
    OutlinerExtension,
}

const UI_SLOT_PROVIDER_IFACES: &[&str] = &[
    "sharbh:core/cas-store@2.0.0",
    "sharbh:core/policy-gate@2.0.0",
    "sharbh:core/ui-slot-host@2.0.0",
    "wasi:clocks/monotonic-clock@0.3.0",
];

const TOOL_PROVIDER_IFACES: &[&str] = &[
    "sharbh:core/cas-store@2.0.0",
    "sharbh:core/policy-gate@2.0.0",
    "sharbh:core/tool-host@2.0.0",
    "sharbh:core/event-stream@2.0.0",
    "wasi:clocks/monotonic-clock@0.3.0",
];

const HOOK_OBSERVER_IFACES: &[&str] = &[
    "sharbh:core/policy-gate@2.0.0",
    "sharbh:core/event-stream@2.0.0",
    "wasi:clocks/monotonic-clock@0.3.0",
];

const CODEMODE_RUNNER_IFACES: &[&str] = &[
    "sharbh:core/policy-gate@2.0.0",
    "sharbh:core/tool-host@2.0.0",
    "wasi:clocks/monotonic-clock@0.3.0",
];

const OUTLINER_EXTENSION_IFACES: &[&str] = &[
    "sharbh:core/cas-store@2.0.0",
    "sharbh:core/policy-gate@2.0.0",
    "sharbh:core/outliner-host@2.0.0",
    "sharbh:core/event-stream@2.0.0",
    "wasi:clocks/monotonic-clock@0.3.0",
];

impl WasiPluginWorldKind {
    /// Parses a canonical `sharbh:core/<world>@2.0.0` world identifier.
    pub fn parse(raw: &str) -> Result<Self, WitError> {
        match raw {
            "sharbh:core/ui-slot-provider@2.0.0" => Ok(Self::UiSlotProvider),
            "sharbh:core/tool-provider@2.0.0" => Ok(Self::ToolProvider),
            "sharbh:core/hook-observer@2.0.0" => Ok(Self::HookObserver),
            "sharbh:core/codemode-runner@2.0.0" => Ok(Self::CodemodeRunner),
            "sharbh:core/outliner-extension@2.0.0" => Ok(Self::OutlinerExtension),
            other => Err(WitError::InvalidInterfaceId(format!(
                "unknown sharbh:core@2.0.0 plugin world '{other}'"
            ))),
        }
    }

    /// Returns the canonical `sharbh:core/<world>@2.0.0` string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UiSlotProvider => "sharbh:core/ui-slot-provider@2.0.0",
            Self::ToolProvider => "sharbh:core/tool-provider@2.0.0",
            Self::HookObserver => "sharbh:core/hook-observer@2.0.0",
            Self::CodemodeRunner => "sharbh:core/codemode-runner@2.0.0",
            Self::OutlinerExtension => "sharbh:core/outliner-extension@2.0.0",
        }
    }

    /// Returns the exact allowlist of host interfaces importable by this world.
    pub const fn allowed_interfaces(self) -> &'static [&'static str] {
        match self {
            Self::UiSlotProvider => UI_SLOT_PROVIDER_IFACES,
            Self::ToolProvider => TOOL_PROVIDER_IFACES,
            Self::HookObserver => HOOK_OBSERVER_IFACES,
            Self::CodemodeRunner => CODEMODE_RUNNER_IFACES,
            Self::OutlinerExtension => OUTLINER_EXTENSION_IFACES,
        }
    }
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates a Hub [`WasiCapabilityProof`] against its modular `sharbh:core@2.0.0` world
/// and hard runtime ceilings.
pub fn validate_wasi_capability_proof(
    proof: &WasiCapabilityProof,
) -> Result<(WasiPluginWorldKind, WitCapabilitySet), WitError> {
    let world = WasiPluginWorldKind::parse(&proof.wit_world)?;

    if !is_lower_sha256_hex(&proof.cedar_policy_sha256) {
        return Err(WitError::InvalidManifest(
            "cedar_policy_sha256 must be 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    if proof.cedar_policy_sha256.bytes().all(|b| b == b'0') {
        return Err(WitError::InvalidManifest(
            "cedar_policy_sha256 must not be all-zero".to_owned(),
        ));
    }

    if proof.max_fuel_budget == 0 || proof.max_fuel_budget > HUB_WASI_HARD_MAX_FUEL_BUDGET {
        return Err(WitError::InvalidManifest(format!(
            "max_fuel_budget {} must be in 1..={HUB_WASI_HARD_MAX_FUEL_BUDGET}",
            proof.max_fuel_budget
        )));
    }
    if proof.max_linear_memory_bytes == 0
        || proof.max_linear_memory_bytes > HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES
    {
        return Err(WitError::InvalidManifest(format!(
            "max_linear_memory_bytes {} must be in 1..={HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES}",
            proof.max_linear_memory_bytes
        )));
    }
    if proof.max_wall_timeout_ms == 0
        || proof.max_wall_timeout_ms > HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS
    {
        return Err(WitError::InvalidManifest(format!(
            "max_wall_timeout_ms {} must be in 1..={HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS}",
            proof.max_wall_timeout_ms
        )));
    }
    if proof.max_table_elements == 0 || proof.max_table_elements > HUB_WASI_HARD_MAX_TABLE_ELEMENTS
    {
        return Err(WitError::InvalidManifest(format!(
            "max_table_elements {} must be in 1..={HUB_WASI_HARD_MAX_TABLE_ELEMENTS}",
            proof.max_table_elements
        )));
    }

    if proof.declared_capabilities.len() > HUB_WASI_MAX_CAPABILITIES {
        return Err(WitError::InvalidManifest(format!(
            "declared_capabilities count {} exceeds {HUB_WASI_MAX_CAPABILITIES}",
            proof.declared_capabilities.len()
        )));
    }

    let allowed = world.allowed_interfaces();
    let mut seen = BTreeSet::new();
    let mut caps = Vec::with_capacity(proof.declared_capabilities.len());

    for raw in &proof.declared_capabilities {
        let iface = WitInterfaceId::parse(raw)?;
        if !seen.insert(iface.as_str().to_owned()) {
            return Err(WitError::InvalidManifest(format!(
                "duplicate capability '{}' in WasiCapabilityProof",
                iface.as_str()
            )));
        }
        if !allowed.contains(&iface.as_str()) {
            return Err(WitError::UndeclaredCapability(format!(
                "interface '{}' is not permitted in world '{}'",
                iface.as_str(),
                world.as_str()
            )));
        }
        caps.push(WitCapability::Custom(iface));
    }

    let cap_set = WitCapabilitySet::from_declared(caps)?;
    Ok((world, cap_set))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SHARBH_CORE_V2_WIT;

    fn sample_proof(world: &str, caps: Vec<&str>) -> WasiCapabilityProof {
        WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: caps.into_iter().map(str::to_owned).collect(),
            cedar_policy_sha256: "a".repeat(64),
            max_fuel_budget: 1_000_000,
            max_linear_memory_bytes: 16 * 1024 * 1024,
            max_wall_timeout_ms: 5_000,
            max_table_elements: 1_024,
        }
    }

    #[test]
    fn embedded_v2_wit_contains_expected_contracts() {
        for needle in [
            "package sharbh:core@2.0.0;",
            "resource cas-handle",
            "enum policy-verdict",
            "require-declassification",
            "world ui-slot-provider",
            "world tool-provider",
            "world hook-observer",
            "world codemode-runner",
            "interface outliner-host",
            "world outliner-extension",
        ] {
            assert!(
                SHARBH_CORE_V2_WIT.contains(needle),
                "missing '{needle}' in SHARBH_CORE_V2_WIT"
            );
        }
    }

    #[test]
    fn validates_all_four_modular_worlds() -> Result<(), WitError> {
        let cases = [
            (
                "sharbh:core/ui-slot-provider@2.0.0",
                WasiPluginWorldKind::UiSlotProvider,
                vec![
                    "sharbh:core/cas-store@2.0.0",
                    "sharbh:core/policy-gate@2.0.0",
                    "sharbh:core/ui-slot-host@2.0.0",
                ],
            ),
            (
                "sharbh:core/tool-provider@2.0.0",
                WasiPluginWorldKind::ToolProvider,
                vec![
                    "sharbh:core/cas-store@2.0.0",
                    "sharbh:core/policy-gate@2.0.0",
                    "sharbh:core/tool-host@2.0.0",
                    "sharbh:core/event-stream@2.0.0",
                ],
            ),
            (
                "sharbh:core/hook-observer@2.0.0",
                WasiPluginWorldKind::HookObserver,
                vec![
                    "sharbh:core/policy-gate@2.0.0",
                    "sharbh:core/event-stream@2.0.0",
                ],
            ),
            (
                "sharbh:core/codemode-runner@2.0.0",
                WasiPluginWorldKind::CodemodeRunner,
                vec![
                    "sharbh:core/policy-gate@2.0.0",
                    "sharbh:core/tool-host@2.0.0",
                    "wasi:clocks/monotonic-clock@0.3.0",
                ],
            ),
            (
                "sharbh:core/outliner-extension@2.0.0",
                WasiPluginWorldKind::OutlinerExtension,
                vec![
                    "sharbh:core/cas-store@2.0.0",
                    "sharbh:core/policy-gate@2.0.0",
                    "sharbh:core/outliner-host@2.0.0",
                    "sharbh:core/event-stream@2.0.0",
                ],
            ),
        ];

        for (world_str, expected_kind, caps) in cases {
            let proof = sample_proof(world_str, caps.clone());
            let (kind, set) = validate_wasi_capability_proof(&proof)?;
            assert_eq!(kind, expected_kind);
            assert_eq!(kind.as_str(), world_str);
            assert_eq!(set.len(), caps.len());
        }
        Ok(())
    }

    #[test]
    fn rejects_cross_world_escalation_duplicates_and_bad_bounds() {
        // Cross-world escalation: ui-slot-provider cannot request tool-host.
        let esc = sample_proof(
            "sharbh:core/ui-slot-provider@2.0.0",
            vec!["sharbh:core/tool-host@2.0.0"],
        );
        assert!(matches!(
            validate_wasi_capability_proof(&esc),
            Err(WitError::UndeclaredCapability(_))
        ));

        // Direct filesystem import is permanently denied inside outliner-extension.
        let fs_esc = sample_proof(
            "sharbh:core/outliner-extension@2.0.0",
            vec!["wasi:filesystem/types@0.3.0"],
        );
        assert!(matches!(
            validate_wasi_capability_proof(&fs_esc),
            Err(WitError::UndeclaredCapability(_))
        ));

        // Unknown world.
        let unknown = sample_proof("sharbh:core/root-shell@2.0.0", vec![]);
        assert!(matches!(
            validate_wasi_capability_proof(&unknown),
            Err(WitError::InvalidInterfaceId(_))
        ));

        // Duplicate capability.
        let dup = sample_proof(
            "sharbh:core/hook-observer@2.0.0",
            vec![
                "sharbh:core/event-stream@2.0.0",
                "sharbh:core/event-stream@2.0.0",
            ],
        );
        assert!(matches!(
            validate_wasi_capability_proof(&dup),
            Err(WitError::InvalidManifest(_))
        ));

        // Invalid policy SHA-256.
        let mut bad_hex = sample_proof("sharbh:core/hook-observer@2.0.0", vec![]);
        bad_hex.cedar_policy_sha256 = "A".repeat(64);
        assert!(validate_wasi_capability_proof(&bad_hex).is_err());

        // Zero and over-limit bounds.
        let mut p = sample_proof("sharbh:core/hook-observer@2.0.0", vec![]);
        p.max_fuel_budget = 0;
        assert!(validate_wasi_capability_proof(&p).is_err());
        p.max_fuel_budget = HUB_WASI_HARD_MAX_FUEL_BUDGET + 1;
        assert!(validate_wasi_capability_proof(&p).is_err());
        p.max_fuel_budget = 100;
        p.max_linear_memory_bytes = HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES + 1;
        assert!(validate_wasi_capability_proof(&p).is_err());
        p.max_linear_memory_bytes = 65_536;
        p.max_wall_timeout_ms = 0;
        assert!(validate_wasi_capability_proof(&p).is_err());
        p.max_wall_timeout_ms = HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS + 1;
        assert!(validate_wasi_capability_proof(&p).is_err());
        p.max_wall_timeout_ms = 1000;
        p.max_table_elements = 0;
        assert!(validate_wasi_capability_proof(&p).is_err());
        p.max_table_elements = HUB_WASI_HARD_MAX_TABLE_ELEMENTS + 1;
        assert!(validate_wasi_capability_proof(&p).is_err());
    }

    #[test]
    fn enforces_opaque_cas_handle_and_verdict_semantics() -> Result<(), WitError> {
        let digest = [0x42; 32];
        let handle = OpaqueCasHandle::new(1, digest, MAX_CAS_HANDLE_BYTES, true)?;
        assert!(handle.read_only);
        assert_eq!(handle.byte_len, MAX_CAS_HANDLE_BYTES);
        assert!(OpaqueCasHandle::new(0, digest, 10, true).is_err());
        assert!(matches!(
            OpaqueCasHandle::new(2, digest, MAX_CAS_HANDLE_BYTES + 1, false),
            Err(WitError::BlobTooLarge { .. })
        ));

        assert!(WitPolicyGateVerdict::Permit.is_permitted());
        assert!(!WitPolicyGateVerdict::RequireApproval.is_permitted());
        assert!(!WitPolicyGateVerdict::RequireDeclassification.is_permitted());
        assert!(!WitPolicyGateVerdict::Forbid.is_permitted());
        Ok(())
    }

    #[test]
    fn rejects_zero_digests_and_validates_opaque_cas_handle_serde()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut zero_policy = sample_proof("sharbh:core/hook-observer@2.0.0", vec![]);
        zero_policy.cedar_policy_sha256 = "0".repeat(64);
        assert!(matches!(
            validate_wasi_capability_proof(&zero_policy),
            Err(WitError::InvalidManifest(_))
        ));

        assert!(matches!(
            OpaqueCasHandle::new(1, [0u8; 32], 16, true),
            Err(WitError::InvalidManifest(_))
        ));

        let valid = OpaqueCasHandle::new(7, [0xAB; 32], 128, true)?;
        let json = serde_json::to_string(&valid)?;
        let decoded: OpaqueCasHandle = serde_json::from_str(&json)?;
        assert_eq!(decoded, valid);

        let bad_zero_id = format!(
            r#"{{"handle_id":0,"digest":{},"byte_len":16,"read_only":true}}"#,
            serde_json::to_string(&[0xABu8; 32])?
        );
        assert!(serde_json::from_str::<OpaqueCasHandle>(&bad_zero_id).is_err());

        let bad_zero_digest = format!(
            r#"{{"handle_id":1,"digest":{},"byte_len":16,"read_only":true}}"#,
            serde_json::to_string(&[0u8; 32])?
        );
        assert!(serde_json::from_str::<OpaqueCasHandle>(&bad_zero_digest).is_err());

        let bad_oversize = format!(
            r#"{{"handle_id":1,"digest":{},"byte_len":{},"read_only":true}}"#,
            serde_json::to_string(&[0xABu8; 32])?,
            MAX_CAS_HANDLE_BYTES + 1
        );
        assert!(serde_json::from_str::<OpaqueCasHandle>(&bad_oversize).is_err());
        Ok(())
    }
}
