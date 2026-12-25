//! Shared phone, tablet, and TV types and `postcard` wire enums for the C-ABI.

use serde::{Deserialize, Serialize};
use srx_proto::IdempotencyKey;
use thiserror::Error;

pub use srx_kit::{
    MeshBannerState, MeshPeerBadge, MeshUiIntent, PluginApprovalBuckets, PluginApprovalPrompt,
    PluginApprovalSurfacePlan,
};
pub use srx_proto::{
    ApprovalCard, ApprovalDecision, ApprovalReceipt, EncryptedPushBox, HardwareSig,
    MAX_PLUGIN_PUSH_PAYLOAD_BYTES, MAX_PUSH_BOX_BYTES, PairingTicket, PeerRole, PluginApproveReq,
    PluginPushApprovalCard, PluginSummaryDto, ProtoVersion, PushEventKind, SurfaceKind,
    TransferManifest, UiSlotNode, UiSlotTree, decode_plugin_push_payload,
    encode_plugin_push_payload,
};

/// Frozen C-ABI version integer returned by `srx_abi_version()`.
pub const SRX_MOBILE_ABI_VERSION: u32 = 1;

/// Interactive prompt and blast-radius card required before mobile approval (`U-11`, `VER-SURF-24`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileApprovalCard {
    pub request_id: [u8; 16],
    pub scope_summary: String,
    pub impacted_files: u32,
    pub impacted_symbols: u32,
    pub prompt_options: Vec<String>,
    pub risk_badge: String,
    pub reversible: bool,
}

/// Hardware-backed biometric approval assertion (`VER-SURF-13`, `VER-SURF-24`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BiometricAssertion {
    pub device_id: [u8; 16],
    pub action_digest: [u8; 32],
    pub expires_ns: i64,
    pub signature: HardwareSig,
}

/// Tablet stylus sample point (`VER-SURF-14`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StylusPoint {
    pub x_px: f32,
    pub y_px: f32,
    pub pressure: f32,
    pub tilt_x_deg: f32,
    pub tilt_y_deg: f32,
    pub timestamp_ns: i64,
}

/// Tablet stylus stroke buffered offline (`VER-SURF-14`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StylusStroke {
    pub stroke_id: u64,
    pub doc_ref: String,
    pub points: Vec<StylusPoint>,
}

/// TV display resolution (`VER-SURF-15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TvResolution {
    P1080,
    Uhd4k,
}

/// Overscan safe area for TV displays (minimum `5%` margin, `INV-SURF-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TvSafeArea {
    pub resolution: TvResolution,
    pub overscan_margin_pct: u8,
}

/// TV D-pad navigation input (`VER-SURF-15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DpadDirection {
    Up,
    Down,
    Left,
    Right,
    Select,
    Back,
}

/// Host mobile lifecycle phase delivered over `srx_mobile_lifecycle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum LifecyclePhase {
    Foreground = 0,
    BackgroundGrace = 1,
    SuspendNow = 2,
    NetworkChange = 3,
}

impl LifecyclePhase {
    /// Decodes a raw C-ABI phase byte.
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Foreground),
            1 => Some(Self::BackgroundGrace),
            2 => Some(Self::SuspendNow),
            3 => Some(Self::NetworkChange),
            _ => None,
        }
    }
}

/// Typed errors that `srx-mobile` returns.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MobileError {
    #[error("approval card missing scope or prompt options")]
    BlastRadiusMissing,
    #[error("pairing ticket expired")]
    PairingExpired,
    #[error("duplicate nonce or stroke")]
    NonceReplayed,
    #[error("device key is revoked")]
    DeviceRevoked,
    #[error("non-reversible action requires a biometric assertion")]
    BiometricRequired,
    #[error("cryptographic signature verification failed")]
    InvalidSignature,
    #[error("offline approval requires a live nonce")]
    OfflineApprovalRequiresLiveNonce,
    #[error("TV remote cannot confirm non-reversible action")]
    TvRemoteConfirmRejected,
    #[error("push box exceeds 2,600-byte ceiling: {bytes}")]
    PushBoxTooLarge { bytes: usize },
    #[error("protocol version mismatch")]
    VersionMismatch,
    #[error("offline draft exceeds {max_bytes}-byte limit: {bytes} bytes")]
    DraftTooLarge { bytes: usize, max_bytes: usize },
    #[error("outbound draft contains a secret")]
    SecretBlocked,
    #[error("codec error: {0}")]
    Codec(String),
}

/// Sanitized read-only catalog row surfaced to phone, tablet, and TV hosts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileMarketplaceRow {
    pub coordinate: String,
    pub id: String,
    pub class: String,
    pub version: String,
    pub summary: String,
    pub license_spdx: String,
    pub trust_tier: String,
    pub status: String,
    pub byte_size: u64,
    pub sha256: String,
    pub install_command: Option<String>,
}

/// Paginated read-only marketplace query result returned over the mobile C-ABI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileMarketplacePage {
    pub snapshot_version: u64,
    pub revocation_epoch: u64,
    pub source: String,
    pub total_matched: u32,
    pub rows: Vec<MobileMarketplaceRow>,
    pub shard_ids: Vec<String>,
}

/// Sanitized validated plugin UI slot projection for phone, tablet, and TV hosts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobilePluginSlotView {
    pub plugin_id: String,
    pub slot_id: String,
    pub title: String,
    pub lines: Vec<String>,
}

/// Read-only plugin inventory and validated UI slot snapshot over the mobile C-ABI.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobilePluginSnapshot {
    pub safe_mode: bool,
    pub plugins: Vec<PluginSummaryDto>,
    pub slots: Vec<MobilePluginSlotView>,
    pub rejected_slot_count: u32,
}

/// Coarse request envelope decoded by `srx_mobile_send_frame`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MobileRequest {
    Ping,
    NegotiateVersion {
        peer_min: ProtoVersion,
        peer_max: ProtoVersion,
    },
    PresentApprovalCard {
        card: MobileApprovalCard,
    },
    QueueOfflineDraft {
        idempotency_key: IdempotencyKey,
        body: String,
        requires_approval: bool,
    },
    SurfaceInfo {
        surface: SurfaceKind,
    },
    DecryptPushBox {
        sealed_box: Vec<u8>,
        recipient_secret_key: [u8; 32],
        expected_sender_node_id: [u8; 32],
        expected_device_id: [u8; 16],
        now_ns: i64,
    },
    TerminalKeyInput {
        utf8: String,
        ctrl: bool,
        alt: bool,
        meta: bool,
    },
    TerminalDaemonSync {
        confirmed_utf8: String,
    },
    ToggleModifier {
        modifier: u8,
    },
    ReplayOfflineDrafts,
    BuildApprovalPayload {
        approval_id: String,
        allow: bool,
        device_id: String,
        nonce: String,
    },
    LoadVerifiedMarketplaceSnapshot {
        snapshot_json: Vec<u8>,
        root_json: Vec<u8>,
        now_utc_secs: i64,
    },
    QueryMarketplace {
        query: String,
        class: Option<String>,
        include_tombstone: bool,
        limit: u16,
    },
    EditorFrame {
        frame: crate::frames::EditorFrameRequest,
    },
    SyncPluginState {
        safe_mode: bool,
        plugins: Vec<PluginSummaryDto>,
        slots: Vec<UiSlotTree>,
    },
    GetPluginState,
    PlanPluginApproval {
        prompt: PluginApprovalPrompt,
        surface: SurfaceKind,
        voice_origin: bool,
    },
    ApplyMeshBanner {
        banner: MeshBannerState,
        egress_tier: srx_proto::EgressTier,
    },
    GetMeshBanner,
}

/// Coarse response envelope returned by `srx_mobile_send_frame`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MobileResponse {
    Pong {
        abi_version: u32,
    },
    VersionNegotiated {
        version: ProtoVersion,
    },
    ApprovalCardAccepted {
        request_id: [u8; 16],
    },
    DraftQueued {
        count: usize,
    },
    SurfaceAck {
        surface: SurfaceKind,
    },
    DecryptedPushSummary {
        kind: u8,
        bytes: usize,
        safe_preview: String,
    },
    TerminalOverlayState {
        speculative_utf8: String,
        ctrl_latched: bool,
        alt_latched: bool,
        meta_latched: bool,
    },
    OfflineDraftCount {
        count: usize,
    },
    CanonicalApprovalPayload {
        bytes_to_sign: Vec<u8>,
    },
    MarketplaceSnapshotLoaded {
        snapshot_version: u64,
        revocation_epoch: u64,
        row_count: usize,
        shard_count: usize,
    },
    MarketplaceSearchResult {
        page: MobileMarketplacePage,
    },
    EditorFrameReply {
        response: crate::frames::EditorFrameResponse,
        viewport: Option<crate::frames::EditorViewportDiff>,
    },
    PluginStateUpdated {
        plugin_count: usize,
        valid_slot_count: usize,
        rejected_slot_count: u32,
        safe_mode: bool,
    },
    PluginState {
        snapshot: MobilePluginSnapshot,
    },
    PluginApprovalPlanned {
        plan: PluginApprovalSurfacePlan,
    },
    MeshBannerUpdated {
        banner: MeshBannerState,
        badge_label: Option<String>,
        is_alert: bool,
    },
}

/// Event emitted to host UIs via `srx_mobile_poll_event`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MobileEvent {
    LifecycleChanged {
        phase: LifecyclePhase,
    },
    ApprovalReady {
        request_id: [u8; 16],
    },
    EditorViewportUpdated {
        diff: crate::frames::EditorViewportDiff,
    },
    NetworkResetRequired,
    SuspendedCleanly,
}

impl std::fmt::Debug for MobileRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ping => f.write_str("Ping"),
            Self::NegotiateVersion { peer_min, peer_max } => f
                .debug_struct("NegotiateVersion")
                .field("peer_min", peer_min)
                .field("peer_max", peer_max)
                .finish(),
            Self::PresentApprovalCard { card } => f
                .debug_struct("PresentApprovalCard")
                .field("card", card)
                .finish(),
            Self::QueueOfflineDraft {
                idempotency_key,
                body,
                requires_approval,
            } => f
                .debug_struct("QueueOfflineDraft")
                .field("idempotency_key", idempotency_key)
                .field("body", body)
                .field("requires_approval", requires_approval)
                .finish(),
            Self::SurfaceInfo { surface } => f
                .debug_struct("SurfaceInfo")
                .field("surface", surface)
                .finish(),
            Self::DecryptPushBox {
                sealed_box,
                recipient_secret_key: _,
                expected_sender_node_id,
                expected_device_id,
                now_ns,
            } => f
                .debug_struct("DecryptPushBox")
                .field("sealed_box_bytes", &sealed_box.len())
                .field("recipient_secret_key", &"[REDACTED]")
                .field("expected_sender_node_id", expected_sender_node_id)
                .field("expected_device_id", expected_device_id)
                .field("now_ns", now_ns)
                .finish(),
            Self::TerminalKeyInput {
                utf8,
                ctrl,
                alt,
                meta,
            } => f
                .debug_struct("TerminalKeyInput")
                .field("utf8", utf8)
                .field("ctrl", ctrl)
                .field("alt", alt)
                .field("meta", meta)
                .finish(),
            Self::TerminalDaemonSync { confirmed_utf8 } => f
                .debug_struct("TerminalDaemonSync")
                .field("confirmed_utf8", confirmed_utf8)
                .finish(),
            Self::ToggleModifier { modifier } => f
                .debug_struct("ToggleModifier")
                .field("modifier", modifier)
                .finish(),
            Self::ReplayOfflineDrafts => f.write_str("ReplayOfflineDrafts"),
            Self::BuildApprovalPayload {
                approval_id,
                allow,
                device_id,
                nonce,
            } => f
                .debug_struct("BuildApprovalPayload")
                .field("approval_id", approval_id)
                .field("allow", allow)
                .field("device_id", device_id)
                .field("nonce", nonce)
                .finish(),
            Self::LoadVerifiedMarketplaceSnapshot {
                snapshot_json,
                root_json,
                now_utc_secs,
            } => f
                .debug_struct("LoadVerifiedMarketplaceSnapshot")
                .field("snapshot_json_bytes", &snapshot_json.len())
                .field("root_json_bytes", &root_json.len())
                .field("now_utc_secs", now_utc_secs)
                .finish(),
            Self::QueryMarketplace {
                query,
                class,
                include_tombstone,
                limit,
            } => f
                .debug_struct("QueryMarketplace")
                .field("query", query)
                .field("class", class)
                .field("include_tombstone", include_tombstone)
                .field("limit", limit)
                .finish(),
            Self::EditorFrame { frame } => {
                f.debug_struct("EditorFrame").field("frame", frame).finish()
            }
            Self::SyncPluginState {
                safe_mode,
                plugins,
                slots,
            } => f
                .debug_struct("SyncPluginState")
                .field("safe_mode", safe_mode)
                .field("plugins", plugins)
                .field("slots", slots)
                .finish(),
            Self::GetPluginState => f.write_str("GetPluginState"),
            Self::PlanPluginApproval {
                prompt,
                surface,
                voice_origin,
            } => f
                .debug_struct("PlanPluginApproval")
                .field("prompt", prompt)
                .field("surface", surface)
                .field("voice_origin", voice_origin)
                .finish(),
            Self::ApplyMeshBanner {
                banner,
                egress_tier,
            } => f
                .debug_struct("ApplyMeshBanner")
                .field("banner", banner)
                .field("egress_tier", egress_tier)
                .finish(),
            Self::GetMeshBanner => f.write_str("GetMeshBanner"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_request_debug_redacts_recipient_secret_key() {
        let req = MobileRequest::DecryptPushBox {
            sealed_box: vec![0xAA, 0xBB, 0xCC],
            recipient_secret_key: [0xEE; 32],
            expected_sender_node_id: [1u8; 32],
            expected_device_id: [2u8; 16],
            now_ns: 42,
        };
        let rendered = format!("{req:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("238"));
        assert!(!rendered.contains("170"));
    }
}
