#![forbid(unsafe_code)]

//! Headless `wasm32`-clean compute-mesh UI state types for `srx-ui` and `Prangri` (`design/mesh.md`).
//!
//! Keeps `iroh` and all network transport dependencies out of UI crates.

use serde::{Deserialize, Serialize};
use srx_proto::{EgressTier, HoldReason, MeshTrustTier};

/// Maximum paired peer badges rendered in [`MeshBannerState`].
pub const MAX_MESH_BANNER_PEERS: usize = 64;
const MAX_MESH_PEER_FIELD_BYTES: usize = 64;

fn sanitize_mesh_text(raw: &str, max_bytes: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        if matches!(ch, '\u{0000}'..='\u{001F}' | '\u{007F}')
            || ch.is_control()
            || srx_proto::is_invisible_format(ch)
            || matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
        {
            continue;
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = 0;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    trimmed[..end].to_owned()
}

/// Compact paired peer badge rendered across desktop, TUI, web, and `Prangri` surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshPeerBadge {
    pub peer_short_id: String,
    pub trust_tier: MeshTrustTier,
    pub online: bool,
    pub active_device: Option<String>,
}

/// Read-only mesh status banner model driven by `srxd` RPC snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshBannerState {
    pub enabled: bool,
    pub paused_until_ns: Option<i64>,
    pub hold_reason: Option<HoldReason>,
    pub peers: Vec<MeshPeerBadge>,
}

/// Headless UI intents emitted by mesh controls and preemption prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MeshUiIntent {
    EnableMesh,
    PauseDonor { duration_secs: u64 },
    RetryOnMesh,
    RunLocalFallback,
    CancelHold,
}

impl MeshBannerState {
    /// Returns the default-off, `0 MiB` RSS banner state.
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Returns the fail-closed banner state forced under `EgressTier::AirgapLocal`.
    pub fn for_airgap_override() -> Self {
        Self {
            enabled: false,
            paused_until_ns: None,
            hold_reason: None,
            peers: Vec::new(),
        }
    }

    /// Returns a compact status badge label (`MESH:1P`, `MESH:PAUSED`, `MESH:HOLD:*`).
    pub fn badge_label(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        if let Some(reason) = self.hold_reason {
            return Some(format!("MESH:HOLD:{reason:?}"));
        }
        if self.paused_until_ns.is_some_and(|ns| ns > 0) {
            return Some("MESH:PAUSED".to_owned());
        }
        Some(format!("MESH:{}P", self.peers.len()))
    }

    /// Returns a fail-closed, sanitized banner state scoped to `egress`.
    #[must_use]
    pub fn sanitized_for_egress(&self, egress: EgressTier) -> Self {
        if egress == EgressTier::AirgapLocal {
            return Self::for_airgap_override();
        }
        if !self.enabled {
            return Self::disabled();
        }
        let mut peers = Vec::with_capacity(self.peers.len().min(MAX_MESH_BANNER_PEERS));
        for peer in &self.peers {
            if peers.len() >= MAX_MESH_BANNER_PEERS {
                break;
            }
            let peer_short_id = sanitize_mesh_text(&peer.peer_short_id, MAX_MESH_PEER_FIELD_BYTES);
            if peer_short_id.is_empty() {
                continue;
            }
            let active_device = peer
                .active_device
                .as_deref()
                .map(|d| sanitize_mesh_text(d, MAX_MESH_PEER_FIELD_BYTES))
                .filter(|d| !d.is_empty());
            peers.push(MeshPeerBadge {
                peer_short_id,
                trust_tier: peer.trust_tier,
                online: peer.online,
                active_device,
            });
        }
        Self {
            enabled: true,
            paused_until_ns: self.paused_until_ns.filter(|&ns| ns > 0),
            hold_reason: self.hold_reason,
            peers,
        }
    }

    /// Returns `true` when the mesh is paused or holding a request.
    pub const fn is_alert(&self) -> bool {
        self.enabled
            && (self.hold_reason.is_some() || matches!(self.paused_until_ns, Some(ns) if ns > 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_banner_badges_and_airgap_override_match_contract() {
        let off = MeshBannerState::disabled();
        assert_eq!(off.badge_label(), None);
        assert!(!off.is_alert());

        let active = MeshBannerState {
            enabled: true,
            paused_until_ns: None,
            hold_reason: None,
            peers: vec![MeshPeerBadge {
                peer_short_id: "deadbeef".to_owned(),
                trust_tier: MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("mesh".to_owned()),
            }],
        };
        assert_eq!(active.badge_label().as_deref(), Some("MESH:1P"));
        assert!(!active.is_alert());

        let paused = MeshBannerState {
            paused_until_ns: Some(42),
            ..active.clone()
        };
        assert_eq!(paused.badge_label().as_deref(), Some("MESH:PAUSED"));
        assert!(paused.is_alert());

        let held = MeshBannerState {
            hold_reason: Some(HoldReason::DonorPreempted),
            ..active
        };
        assert_eq!(
            held.badge_label().as_deref(),
            Some("MESH:HOLD:DonorPreempted")
        );
        assert!(held.is_alert());

        let ag = MeshBannerState::for_airgap_override();
        assert!(!ag.enabled);
        assert!(ag.peers.is_empty());
        assert_eq!(ag.badge_label(), None);

        // Disabled banner suppresses stale hold_reason and paused_until_ns.
        let disabled_stale = MeshBannerState {
            enabled: false,
            paused_until_ns: Some(42),
            hold_reason: Some(HoldReason::DonorPreempted),
            peers: Vec::new(),
        };
        assert_eq!(disabled_stale.badge_label(), None);
        assert!(!disabled_stale.is_alert());

        // Non-positive paused_until_ns is treated as inactive.
        for ts in [0, -5] {
            let inactive_pause = MeshBannerState {
                enabled: true,
                paused_until_ns: Some(ts),
                hold_reason: None,
                peers: vec![MeshPeerBadge {
                    peer_short_id: "deadbeef".to_owned(),
                    trust_tier: MeshTrustTier::PersonalFleet,
                    online: true,
                    active_device: Some("mesh".to_owned()),
                }],
            };
            assert_eq!(inactive_pause.badge_label().as_deref(), Some("MESH:1P"));
            assert!(!inactive_pause.is_alert());
        }
    }

    #[test]
    fn sanitized_for_egress_fails_closed_strips_hazards_and_caps_peers() {
        let mut peers = vec![
            MeshPeerBadge {
                peer_short_id: " \u{202E}\u{E0100}\x07 ".to_owned(),
                trust_tier: MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("gpu".to_owned()),
            },
            MeshPeerBadge {
                peer_short_id: " ab\u{202E}cd\u{FE0F}\u{E0100}\x00 ".to_owned(),
                trust_tier: MeshTrustTier::TeamPeer,
                online: true,
                active_device: Some(" \u{200B}\u{E0100} ".to_owned()),
            },
        ];
        for i in 0..80 {
            peers.push(MeshPeerBadge {
                peer_short_id: format!("peer-{i}"),
                trust_tier: MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some(format!("dev\u{E0100}-{i}")),
            });
        }
        let raw = MeshBannerState {
            enabled: true,
            paused_until_ns: Some(0),
            hold_reason: Some(HoldReason::DonorPreempted),
            peers,
        };

        assert_eq!(
            raw.sanitized_for_egress(EgressTier::AirgapLocal),
            MeshBannerState::for_airgap_override()
        );

        let disabled = MeshBannerState {
            enabled: false,
            ..raw.clone()
        };
        assert_eq!(
            disabled.sanitized_for_egress(EgressTier::LanVpnMesh),
            MeshBannerState::disabled()
        );

        let clean = raw.sanitized_for_egress(EgressTier::LanVpnMesh);
        assert!(clean.enabled);
        assert_eq!(clean.paused_until_ns, None);
        assert_eq!(clean.hold_reason, Some(HoldReason::DonorPreempted));
        assert_eq!(clean.peers.len(), MAX_MESH_BANNER_PEERS);
        assert_eq!(clean.peers[0].peer_short_id, "abcd");
        assert_eq!(clean.peers[0].active_device, None);
        assert_eq!(clean.peers[1].peer_short_id, "peer-0");
        assert_eq!(clean.peers[1].active_device.as_deref(), Some("dev-0"));
    }
}
