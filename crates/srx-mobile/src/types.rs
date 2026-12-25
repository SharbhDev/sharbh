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
/// Maximum byte ceiling for a cursor-paginated `SyncBatch` response frame (`256 KiB`).
pub const MAX_MOBILE_SYNC_BATCH_BYTES: usize = 256 * 1024;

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

/// One theme catalog entry returned by `MobileRequest::ListThemes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileThemeEntry {
    pub slug: String,
    pub display_name: String,
    pub family: String,
    /// `"trinity"` or `"community"`.
    pub group: String,
    pub is_dark: bool,
    pub is_high_contrast: bool,
    /// Packed `0xRRGGBBAA` canvas background preview color.
    pub swatch_bg_rgba: u32,
    /// Packed `0xRRGGBBAA` primary accent preview color.
    pub swatch_accent_rgba: u32,
    /// Packed `0xRRGGBBAA` foreground preview color.
    pub swatch_fg_rgba: u32,
}

/// Resolved appearance snapshot returned over the frozen 8-symbol C-ABI.
///
/// Colors are packed `0xRRGGBBAA` sourced from `srx_icons::theme::spec_for`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileAppearanceDto {
    pub theme_slug: String,
    pub is_dark: bool,
    pub cvd_safe: bool,
    /// `0 = Compact`, `1 = Normal`, `2 = Comfortable`.
    pub density_u8: u8,
    pub density_card_pad_px: u16,
    pub density_section_gap_px: u16,
    pub density_item_gap_px: u16,
    pub density_row_h_px: u16,
    /// Effective iOS/macOS touch target floor (`>= 44 pt`).
    pub touch_target_ios_pt: u16,
    /// Effective Android touch target floor (`>= 48 dp`).
    pub touch_target_android_dp: u16,
    /// Effective 10-foot TV touch target floor (`>= 64 pt`).
    pub tv_touch_target_pt: u16,
    /// Resolved `FidelityProfile` byte (`0=F0..5=F5`, default `F2 Flat = 2`).
    pub fidelity_u8: u8,
    pub clamp_reason: Option<String>,
    // Chrome tokens (`0xRRGGBBAA`) from `spec.chrome()`.
    pub bg_canvas_rgba: u32,
    pub bg_elevated_rgba: u32,
    pub bg_recessed_rgba: u32,
    pub fg_primary_rgba: u32,
    pub fg_muted_rgba: u32,
    pub border_default_rgba: u32,
    pub accent_primary_rgba: u32,
    pub status_pass_rgba: u32,
    pub status_warn_rgba: u32,
    pub status_fail_rgba: u32,
    pub status_info_rgba: u32,
    // Sealed Zone-0 SafetyCapsule tokens (`0xRRGGBBAA`) from `spec.safety()`.
    pub capsule_cedar_bg_rgba: u32,
    pub capsule_cedar_fg_rgba: u32,
    pub capsule_cedar_border_rgba: u32,
    pub capsule_tainted_bg_rgba: u32,
    pub capsule_tainted_fg_rgba: u32,
    pub capsule_tainted_border_rgba: u32,
    pub capsule_tv_bg_rgba: u32,
    pub capsule_tv_fg_rgba: u32,
    pub capsule_tv_border_rgba: u32,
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
    GetAppearance,
    SetAppearance {
        theme_slug: String,
        cvd_safe: bool,
        density_u8: u8,
        fidelity_u8: Option<u8>,
    },
    ListThemes,
    SyncQuotaPool {
        snapshot: MobileQuotaPoolSnapshot,
    },
    GetQuotaPool,
    PollSyncBatch {
        cursor: u64,
        max_bytes: u32,
    },
    IngestSseChunk {
        chunk: Vec<u8>,
    },
    ApplyTerminalGridPatch {
        session_id: [u8; 16],
        rows: Vec<TerminalGridRow>,
    },
    OutlinerFrame {
        frame: srx_kit::OutlinerFrameRequest,
    },
    QueueOfflineOutlinerDraft {
        idempotency_key: IdempotencyKey,
        body: String,
        requires_approval: bool,
        target_vault_id: Option<[u8; 32]>,
        target_rel_path: Option<String>,
        capture_utc_date: Option<String>,
    },
    SyncBgTasksSummary {
        summary: MobileBgTasksSummary,
    },
    GetBgTasksSummary,
    SyncMediaMeta {
        meta: MobileMediaMeta,
    },
    GetMediaMeta,
    SyncWorkerHealth {
        health: MobileWorkerHealth,
    },
    GetWorkerHealth,
    SrsSummarySync {
        due_total: u64,
        shown_count: u32,
        lapsed_count: u32,
    },
    GetSrsSummary,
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
    AppearanceSnapshot(MobileAppearanceDto),
    ThemeCatalog(Vec<MobileThemeEntry>),
    QuotaPoolUpdated {
        revision: u64,
        account_count: usize,
        draining_count: usize,
        quarantined_count: usize,
    },
    QuotaPoolState {
        snapshot: MobileQuotaPoolSnapshot,
    },
    SyncBatch {
        page: MobileSyncBatchPage,
    },
    SseChunkApplied {
        last_seq: u64,
        resync_required: bool,
    },
    OutlinerFrameReply {
        response: srx_kit::OutlinerFrameResponse,
    },
    BgTasksSummaryState {
        summary: MobileBgTasksSummary,
    },
    MediaMetaState {
        meta: Option<MobileMediaMeta>,
    },
    WorkerHealthState {
        health: MobileWorkerHealth,
    },
    SrsSummaryState {
        due_total: u64,
        shown_count: u32,
        lapsed_count: u32,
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
    QuotaRevisionChanged {
        revision: u64,
        alert_active: bool,
    },
    SessionDeltaBatch {
        session_id: [u8; 16],
        seq: u64,
        ops_json: Vec<u8>,
    },
    TerminalGridPatch {
        session_id: [u8; 16],
        rows: Vec<TerminalGridRow>,
    },
    OutlinerUpdated {
        response: srx_kit::OutlinerFrameResponse,
    },
    BgTasksUpdated {
        active_count: u16,
        failed_count: u16,
    },
    WorkerHealthChanged {
        state: String,
        crash_trips: u8,
    },
    SrsDueUpdated {
        due_total: u64,
    },
}

/// One daemon-projected terminal row sent to mobile companions (`OSC 52` stripped).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalGridRow {
    pub row: u16,
    pub text: String,
}

/// Rolling-window quota row carried inside `MobileQuotaPoolSnapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileQuotaWindowDto {
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub window_kind: String,
    pub billing_class: String,
    pub trust_ring: String,
    pub source: String,
    pub draining: bool,
    pub limit_requests: Option<u64>,
    pub remaining_requests: Option<u64>,
    pub limit_tokens: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub reset_at_ns: Option<i64>,
    pub staleness_ms: u64,
    pub updated_ns: i64,
}

/// Non-PII credential pool account row carried inside `MobileQuotaPoolSnapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileAccountPoolRow {
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub trust_ring: String,
    pub status: String,
    pub draining: bool,
    pub consecutive_faults: u8,
    pub token_epoch: u64,
}

/// Sanitized quota and credential pool snapshot stored per mobile session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileQuotaPoolSnapshot {
    pub quota_revision: u64,
    pub active_provider: Option<String>,
    pub active_account_fp: Option<String>,
    pub quarantined_accounts: u32,
    pub draining_accounts: u32,
    pub windows: Vec<MobileQuotaWindowDto>,
    pub accounts: Vec<MobileAccountPoolRow>,
}

/// One cursor-indexed delta entry returned inside `MobileSyncBatchPage`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileSyncBatchItem {
    pub cursor: u64,
    pub kind: String,
    pub summary: String,
}

/// Cursor-paginated mobile sync batch strictly bounded under `256 KiB`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileSyncBatchPage {
    pub cursor: u64,
    pub next_cursor: Option<u64>,
    pub quota_revision: u64,
    pub items: Vec<MobileSyncBatchItem>,
}

/// Sanitized background task rollup row carried over the mobile C-ABI.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileBgTaskEntry {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub state: String,
    pub failed: bool,
}

/// Sanitized background task summary stored per mobile session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileBgTasksSummary {
    pub active_count: u16,
    pub failed_count: u16,
    pub entries: Vec<MobileBgTaskEntry>,
    pub truncated: bool,
}

/// Sanitized media metadata stored per mobile session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileMediaMeta {
    pub rel_path: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub inline_preview_allowed: bool,
    pub os_handoff_required: bool,
}

/// Sanitized lazy `srx-webview` worker health snapshot stored per mobile session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileWorkerHealth {
    pub state: String,
    pub pid: Option<u32>,
    pub crash_trips: u8,
    pub pss_kib: u64,
    pub available_in_build: bool,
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
            Self::GetAppearance => f.write_str("GetAppearance"),
            Self::SetAppearance {
                theme_slug,
                cvd_safe,
                density_u8,
                fidelity_u8,
            } => f
                .debug_struct("SetAppearance")
                .field("theme_slug", theme_slug)
                .field("cvd_safe", cvd_safe)
                .field("density_u8", density_u8)
                .field("fidelity_u8", fidelity_u8)
                .finish(),
            Self::ListThemes => f.write_str("ListThemes"),
            Self::SyncQuotaPool { snapshot } => f
                .debug_struct("SyncQuotaPool")
                .field("snapshot", snapshot)
                .finish(),
            Self::GetQuotaPool => f.write_str("GetQuotaPool"),
            Self::PollSyncBatch { cursor, max_bytes } => f
                .debug_struct("PollSyncBatch")
                .field("cursor", cursor)
                .field("max_bytes", max_bytes)
                .finish(),
            Self::IngestSseChunk { chunk } => f
                .debug_struct("IngestSseChunk")
                .field("chunk_bytes", &chunk.len())
                .finish(),
            Self::ApplyTerminalGridPatch { session_id, rows } => f
                .debug_struct("ApplyTerminalGridPatch")
                .field("session_id", session_id)
                .field("rows_len", &rows.len())
                .finish(),
            Self::OutlinerFrame { frame } => f
                .debug_struct("OutlinerFrame")
                .field("frame", frame)
                .finish(),
            Self::QueueOfflineOutlinerDraft {
                idempotency_key,
                body,
                requires_approval,
                target_vault_id,
                target_rel_path,
                capture_utc_date,
            } => f
                .debug_struct("QueueOfflineOutlinerDraft")
                .field("idempotency_key", idempotency_key)
                .field("body", body)
                .field("requires_approval", requires_approval)
                .field("target_vault_id", target_vault_id)
                .field("target_rel_path", target_rel_path)
                .field("capture_utc_date", capture_utc_date)
                .finish(),
            Self::SyncBgTasksSummary { summary } => f
                .debug_struct("SyncBgTasksSummary")
                .field("summary", summary)
                .finish(),
            Self::GetBgTasksSummary => f.write_str("GetBgTasksSummary"),
            Self::SyncMediaMeta { meta } => {
                f.debug_struct("SyncMediaMeta").field("meta", meta).finish()
            }
            Self::GetMediaMeta => f.write_str("GetMediaMeta"),
            Self::SyncWorkerHealth { health } => f
                .debug_struct("SyncWorkerHealth")
                .field("health", health)
                .finish(),
            Self::GetWorkerHealth => f.write_str("GetWorkerHealth"),
            Self::SrsSummarySync {
                due_total,
                shown_count,
                lapsed_count,
            } => f
                .debug_struct("SrsSummarySync")
                .field("due_total", due_total)
                .field("shown_count", shown_count)
                .field("lapsed_count", lapsed_count)
                .finish(),
            Self::GetSrsSummary => f.write_str("GetSrsSummary"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postcard_tail_variant_discriminants_are_frozen() {
        let approval = MobileEvent::ApprovalReady {
            request_id: [0x11; 16],
        };
        let approval_bytes = postcard::to_allocvec(&approval)
            .unwrap_or_else(|e| panic!("encode ApprovalReady: {e}"));
        assert_eq!(approval_bytes.first().copied(), Some(1));
        assert_eq!(
            postcard::from_bytes::<MobileEvent>(&approval_bytes)
                .unwrap_or_else(|e| panic!("decode ApprovalReady: {e}")),
            approval
        );

        let viewport = MobileEvent::EditorViewportUpdated {
            diff: crate::frames::EditorViewportDiff {
                doc_id: "d-1".to_owned(),
                rev: 3,
                first_line: 0,
                lines: vec!["fn main() {}".to_owned()],
            },
        };
        let viewport_bytes = postcard::to_allocvec(&viewport)
            .unwrap_or_else(|e| panic!("encode EditorViewportUpdated: {e}"));
        assert_eq!(viewport_bytes.first().copied(), Some(2));
        assert_eq!(
            postcard::from_bytes::<MobileEvent>(&viewport_bytes)
                .unwrap_or_else(|e| panic!("decode EditorViewportUpdated: {e}")),
            viewport
        );

        let quota_ev = MobileEvent::QuotaRevisionChanged {
            revision: 7,
            alert_active: true,
        };
        let quota_ev_bytes = postcard::to_allocvec(&quota_ev)
            .unwrap_or_else(|e| panic!("encode QuotaRevisionChanged: {e}"));
        assert_eq!(quota_ev_bytes.first().copied(), Some(5));
        assert_eq!(
            postcard::from_bytes::<MobileEvent>(&quota_ev_bytes)
                .unwrap_or_else(|e| panic!("decode QuotaRevisionChanged: {e}")),
            quota_ev
        );

        let r_updated = MobileResponse::QuotaPoolUpdated {
            revision: 2,
            account_count: 1,
            draining_count: 0,
            quarantined_count: 0,
        };
        let r_state = MobileResponse::QuotaPoolState {
            snapshot: MobileQuotaPoolSnapshot::default(),
        };
        let r_sync = MobileResponse::SyncBatch {
            page: MobileSyncBatchPage {
                cursor: 0,
                next_cursor: Some(1),
                quota_revision: 2,
                items: vec![MobileSyncBatchItem {
                    cursor: 1,
                    kind: "delta".to_owned(),
                    summary: "ok".to_owned(),
                }],
            },
        };
        let b_updated = postcard::to_allocvec(&r_updated)
            .unwrap_or_else(|e| panic!("encode QuotaPoolUpdated: {e}"));
        let b_state = postcard::to_allocvec(&r_state)
            .unwrap_or_else(|e| panic!("encode QuotaPoolState: {e}"));
        let b_sync =
            postcard::to_allocvec(&r_sync).unwrap_or_else(|e| panic!("encode SyncBatch: {e}"));

        let d_updated = b_updated
            .first()
            .copied()
            .unwrap_or_else(|| panic!("empty QuotaPoolUpdated"));
        let d_state = b_state
            .first()
            .copied()
            .unwrap_or_else(|| panic!("empty QuotaPoolState"));
        let d_sync = b_sync
            .first()
            .copied()
            .unwrap_or_else(|| panic!("empty SyncBatch"));

        assert_eq!(d_updated + 1, d_state);
        assert_eq!(d_state + 1, d_sync);

        assert_eq!(
            postcard::from_bytes::<MobileResponse>(&b_updated)
                .unwrap_or_else(|e| panic!("decode QuotaPoolUpdated: {e}")),
            r_updated
        );
        assert_eq!(
            postcard::from_bytes::<MobileResponse>(&b_state)
                .unwrap_or_else(|e| panic!("decode QuotaPoolState: {e}")),
            r_state
        );
        assert_eq!(
            postcard::from_bytes::<MobileResponse>(&b_sync)
                .unwrap_or_else(|e| panic!("decode SyncBatch: {e}")),
            r_sync
        );
    }

    #[test]
    fn stage4_shell_tail_variants_roundtrip_without_shifting_existing_discriminants() {
        let summary = MobileBgTasksSummary {
            active_count: 2,
            failed_count: 1,
            entries: vec![MobileBgTaskEntry {
                id: "run-1".to_owned(),
                kind: "Run".to_owned(),
                label: "cargo test".to_owned(),
                state: "Running".to_owned(),
                failed: false,
            }],
            truncated: false,
        };
        let meta = MobileMediaMeta {
            rel_path: "assets/logo.png".to_owned(),
            mime_type: "image/png".to_owned(),
            size_bytes: 128,
            inline_preview_allowed: true,
            os_handoff_required: false,
        };
        let health = MobileWorkerHealth {
            state: "Dormant".to_owned(),
            pid: None,
            crash_trips: 0,
            pss_kib: 0,
            available_in_build: false,
        };

        for req in [
            MobileRequest::SyncBgTasksSummary {
                summary: summary.clone(),
            },
            MobileRequest::GetBgTasksSummary,
            MobileRequest::SyncMediaMeta { meta: meta.clone() },
            MobileRequest::GetMediaMeta,
            MobileRequest::SyncWorkerHealth {
                health: health.clone(),
            },
            MobileRequest::GetWorkerHealth,
        ] {
            let bytes = postcard::to_allocvec(&req).unwrap_or_else(|e| panic!("encode req: {e}"));
            let decoded: MobileRequest =
                postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("decode req: {e}"));
            assert_eq!(decoded, req);
        }

        for resp in [
            MobileResponse::BgTasksSummaryState { summary },
            MobileResponse::MediaMetaState { meta: Some(meta) },
            MobileResponse::WorkerHealthState { health },
        ] {
            let bytes = postcard::to_allocvec(&resp).unwrap_or_else(|e| panic!("encode resp: {e}"));
            let decoded: MobileResponse =
                postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("decode resp: {e}"));
            assert_eq!(decoded, resp);
        }

        let ev_bg = MobileEvent::BgTasksUpdated {
            active_count: 2,
            failed_count: 1,
        };
        let ev_wh = MobileEvent::WorkerHealthChanged {
            state: "Ready".to_owned(),
            crash_trips: 0,
        };
        for ev in [ev_bg, ev_wh] {
            let bytes = postcard::to_allocvec(&ev).unwrap_or_else(|e| panic!("encode ev: {e}"));
            let decoded: MobileEvent =
                postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("decode ev: {e}"));
            assert_eq!(decoded, ev);
        }
    }
}

#[cfg(test)]
mod debug_redaction_tests {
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
