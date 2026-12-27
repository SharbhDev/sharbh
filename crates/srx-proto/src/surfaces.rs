//! Multi-surface manifests, viewport SHM cells, push boxes, receipts, and shared traits.

use crate::{
    BufferRev, ChangeId, CharOffset, ContentDigest, IdempotencyKey, LeaseId, Oid, ProtoError,
    ProtoVersion, SeqId, SessionId, Sha256Digest, TrustRank, WorkspaceGroupId,
};
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Active-span duration bucket for receipt and telemetry accounting.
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
pub enum SpanBucket {
    Llm = 1,
    RemoteCompute = 2,
    Queue = 3,
    HumanWait = 4,
    LocalTool = 5,
    OfflineTransferIo = 6,
    ProximityRadio = 7,
    MeshOffload = 8,
    IdentitySync = 9,
}

/// Typed internal telemetry span mapped by `srx-telemetry` only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdeSpanEvent {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub change_id: Option<ChangeId>,
    pub session_id: SessionId,
    pub bucket: SpanBucket,
    pub operation: String,
    pub start_unix_ns: i64,
    pub end_unix_ns: i64,
    pub status_ok: bool,
    pub dropped_spans_total: u64,
    /// Structured attributes; prompt and tool args stay off by default.
    pub attrs: Vec<(String, String)>,
}

/// Active VT parser backend identifier.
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
pub enum VtBackendKind {
    AlacrittyTerminal = 1,
    LibGhosttyVt = 2,
}

/// Durable reconnect descriptor emitted by `srxd` and `srx-pty`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionManifest {
    pub session_id: SessionId,
    pub workspace_group_id: WorkspaceGroupId,
    pub shim_pid: u32,
    pub ctl_sock: String,
    pub vt_backend: VtBackendKind,
    pub vt_blob_format_ver: u16,
    pub last_seq_id: SeqId,
    pub child_exit_status: (u8, i32),
    pub proto_version: ProtoVersion,
}

/// Canonical client surface identifier.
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
pub enum SurfaceKind {
    Cli = 1,
    Tui = 2,
    DesktopGui = 3,
    Web = 4,
    Mobile = 5,
    Tablet = 6,
    TvKiosk = 7,
}

/// Paired peer role bound immutably at pairing time.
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
pub enum PeerRole {
    Operator = 1,
    Collaborator = 2,
    Observer = 3,
    KioskViewer = 4,
    ClusterNode = 5,
}

/// Hardware-backed biometric or enclave signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HardwareSig {
    /// Apple Secure Enclave or Android StrongBox (`secp256r1`).
    EcdsaP256Der(Vec<u8>),
    /// Desktop software or hardware Ed25519 key.
    Ed25519(#[serde(with = "crate::codec::fixed_bytes_64")] [u8; 64]),
}

/// Canonical approval decision enum across Desktop, Web, Mobile, and Tablet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ApprovalDecision {
    ApproveOnce,
    AllowForSession { grant_scope: String, ttl_s: u32 },
    Deny,
    DenyWithSteer { note: String },
    DeferToDesktop,
    SelectOption { option_idx: u8 },
    WaiveAvailabilityHold { reason: String },
}

/// Canonical approval prompt payload pushed by `srxd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalCard {
    pub request_id: [u8; 16],
    pub session_id: SessionId,
    pub worktree_label: String,
    pub agent_label: String,
    pub action_digest: ContentDigest,
    pub challenge_nonce: [u8; 32],
    pub card_display_digest: Sha256Digest,
    pub determining_policy_ids: Vec<String>,
    pub scope_summary: String,
    pub command_preview: String,
    pub diff_hunks: Vec<String>,
    pub impacted_file_count: u32,
    pub impacted_symbol_count: u32,
    pub top_impacted_paths: Vec<String>,
    pub action_risk: u8,
    pub reversible: bool,
    pub tainted: bool,
    pub session_scope_eligible: bool,
    pub prompt_options: Vec<String>,
    pub arming_deadzone_ms: u32,
    pub expires_ns: i64,
}

/// Signed human approval receipt verified before `Cedar` evaluation.
/// Plan and wave approvals bind `action_digest` (BLAKE3) and `card_display_digest` (`Sha256Digest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalReceipt {
    pub receipt_id: [u8; 16],
    pub host_node_id: [u8; 32],
    pub device_id: [u8; 16],
    pub session_id: SessionId,
    pub request_id: [u8; 16],
    pub challenge_nonce: [u8; 32],
    pub card_display_digest: Sha256Digest,
    pub action_digest: ContentDigest,
    pub decision: ApprovalDecision,
    pub expires_ns: i64,
    /// Signs `SHA-256("srx.bio.v1" || canonical receipt fields)`.
    pub signature: HardwareSig,
}

/// Deterministic lease holder ID for preemptible `UiEffects` (`Batch = 1`, `design/morph.md`).
/// Leaves `0006` reserved for `design/mesh.md`.
pub const WORKER_ID_UI_EFFECTS_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0007u128.to_be_bytes();

/// Six-step pure-visual adaptive fidelity ladder (`F0 Plain`–`F5 Optical`), orthogonal to `WorkspaceMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum FidelityProfile {
    #[serde(alias = "Terminal")]
    Plain = 0,
    #[serde(alias = "Embedded")]
    Solid = 1,
    Flat = 2,
    Balanced = 3,
    #[serde(alias = "Full")]
    Layered = 4,
    Optical = 5,
}

impl FidelityProfile {
    /// All canonical fidelity profiles in ascending visual-complexity order.
    pub const ALL: [Self; 6] = [
        Self::Plain,
        Self::Solid,
        Self::Flat,
        Self::Balanced,
        Self::Layered,
        Self::Optical,
    ];

    /// Returns the canonical lowercase configuration string for this profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Solid => "solid",
            Self::Flat => "flat",
            Self::Balanced => "balanced",
            Self::Layered => "layered",
            Self::Optical => "optical",
        }
    }

    /// Returns the short human-readable display label for this profile.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Plain => "Plain",
            Self::Solid => "Solid",
            Self::Flat => "Flat",
            Self::Balanced => "Balanced",
            Self::Layered => "Layered",
            Self::Optical => "Optical",
        }
    }

    /// Returns the short `F0`–`F5` code for compact status chips and rails.
    pub const fn short_code(self) -> &'static str {
        match self {
            Self::Plain => "F0",
            Self::Solid => "F1",
            Self::Flat => "F2",
            Self::Balanced => "F3",
            Self::Layered => "F4",
            Self::Optical => "F5",
        }
    }

    /// Returns the stable `u8` wire discriminant (`0..=5`).
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a stable `u8` wire discriminant (`0..=5`) into [`FidelityProfile`].
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Plain),
            1 => Some(Self::Solid),
            2 => Some(Self::Flat),
            3 => Some(Self::Balanced),
            4 => Some(Self::Layered),
            5 => Some(Self::Optical),
            _ => None,
        }
    }

    /// Returns the exact canonical slider detent percentage (`0, 20, 40, 60, 80, 100`).
    pub const fn default_level_pct(self) -> u8 {
        match self {
            Self::Plain => 0,
            Self::Solid => 20,
            Self::Flat => 40,
            Self::Balanced => 60,
            Self::Layered => 80,
            Self::Optical => 100,
        }
    }

    /// Returns the exact canonical effect mix in basis points (`0..=10_000`, `2_000 bps` per step).
    pub const fn default_effect_mix_bps(self) -> u16 {
        match self {
            Self::Plain => 0,
            Self::Solid => 2_000,
            Self::Flat => 4_000,
            Self::Balanced => 6_000,
            Self::Layered => 8_000,
            Self::Optical => 10_000,
        }
    }

    /// Clamps `Optical` (`F5`) down to `Layered` (`F4`) when a peer lacks `MORPH_FIDELITY_V2`.
    pub const fn clamp_for_caps(self, negotiated_caps: u64) -> Self {
        if matches!(self, Self::Optical)
            && (negotiated_caps & crate::CapFlags::MORPH_FIDELITY_V2.bits()) == 0
        {
            Self::Layered
        } else {
            self
        }
    }

    /// Parses a canonical profile name, `f0`–`f5` code, or `v0.0.1` legacy alias.
    pub fn parse_str(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("plain")
            || trimmed.eq_ignore_ascii_case("terminal")
            || trimmed.eq_ignore_ascii_case("f0")
        {
            Some(Self::Plain)
        } else if trimmed.eq_ignore_ascii_case("solid")
            || trimmed.eq_ignore_ascii_case("embedded")
            || trimmed.eq_ignore_ascii_case("f1")
        {
            Some(Self::Solid)
        } else if trimmed.eq_ignore_ascii_case("flat") || trimmed.eq_ignore_ascii_case("f2") {
            Some(Self::Flat)
        } else if trimmed.eq_ignore_ascii_case("balanced") || trimmed.eq_ignore_ascii_case("f3") {
            Some(Self::Balanced)
        } else if trimmed.eq_ignore_ascii_case("layered")
            || trimmed.eq_ignore_ascii_case("full")
            || trimmed.eq_ignore_ascii_case("f4")
        {
            Some(Self::Layered)
        } else if trimmed.eq_ignore_ascii_case("optical") || trimmed.eq_ignore_ascii_case("f5") {
            Some(Self::Optical)
        } else {
            None
        }
    }
}

/// Orthogonal 3-mode UI spacing density (`Compact`, `Normal`, `Comfortable`).
///
/// Controls layout spacing on the `4 px` grid without changing font sizes.
/// Independent of `WorkspaceMode` and [`FidelityProfile`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum UiDensity {
    #[serde(alias = "Compact")]
    Compact = 0,
    #[default]
    #[serde(alias = "Normal")]
    Normal = 1,
    #[serde(alias = "Comfortable", alias = "spacious", alias = "Spacious")]
    Comfortable = 2,
}

impl UiDensity {
    /// All canonical density presets in increasing spacing order.
    pub const ALL: [Self; 3] = [Self::Compact, Self::Normal, Self::Comfortable];

    /// Returns the canonical lowercase configuration string for this density.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Normal => "normal",
            Self::Comfortable => "comfortable",
        }
    }

    /// Returns the display label for this density.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Compact => "Compact",
            Self::Normal => "Normal",
            Self::Comfortable => "Comfortable",
        }
    }

    /// Returns the stable `u8` wire code for this density.
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a stable `u8` wire code into [`UiDensity`].
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Compact),
            1 => Some(Self::Normal),
            2 => Some(Self::Comfortable),
            _ => None,
        }
    }

    /// Advances to the next density preset in cycle order.
    pub const fn cycle(self) -> Self {
        match self {
            Self::Compact => Self::Normal,
            Self::Normal => Self::Comfortable,
            Self::Comfortable => Self::Compact,
        }
    }

    /// Parses a density preset name or `"spacious"` alias; rejects control and invisible chars.
    pub fn parse_str(s: &str) -> Option<Self> {
        if s.chars().any(crate::unicode::is_invisible_or_control) {
            return None;
        }
        let trimmed = s.trim_matches(|c: char| c.is_ascii_whitespace());
        if trimmed.eq_ignore_ascii_case("compact") {
            Some(Self::Compact)
        } else if trimmed.eq_ignore_ascii_case("normal") {
            Some(Self::Normal)
        } else if trimmed.eq_ignore_ascii_case("comfortable")
            || trimmed.eq_ignore_ascii_case("spacious")
        {
            Some(Self::Comfortable)
        } else {
            None
        }
    }
}

/// Advisory pressure push frame sent from `srxd` to `srx-ui` (`CMD_UI_PRESSURE_PUSH = 0x032A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiPressurePush {
    pub seq: u64,
    pub pressure: crate::llm::PressureLevel,
    pub psi_some_avg10_bps: u16,
    pub available_bytes: u64,
    pub llm_active: bool,
}

/// Phase-B cooperative yield request sent from `srxd` to `srx-ui` (`CMD_UI_EFFECTS_YIELD = 0x032B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiEffectsYieldRequest {
    pub seq: u64,
    pub reclaim_offscreen_targets: bool,
    pub reason: String,
}

/// Phase-B yield acknowledgement returned from `srx-ui` to `srxd` (`CMD_UI_EFFECTS_YIELD = 0x032B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiEffectsYieldAck {
    pub seq: u64,
    pub reclaimed_bytes: u64,
    pub active_profile: FidelityProfile,
    pub effects_paused: bool,
}

/// Unified signed handoff and teleport manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferManifest {
    pub schema_ver: u16,
    pub manifest_id: [u8; 16],
    pub transfer_nonce: [u8; 32],
    pub fencing_epoch: u64,
    pub session_id: SessionId,
    pub source_node_id: [u8; 32],
    pub target_node_id: [u8; 32],
    pub source_surface: SurfaceKind,
    pub target_surface: SurfaceKind,
    pub repo_id: String,
    pub change_id: ChangeId,
    pub ghost_commit_oid: Option<Oid>,
    pub state_bundle_digest: Option<ContentDigest>,
    pub crdt_version: Vec<u8>,
    pub pty_last_seq_id: SeqId,
    pub autonomy_mode: u8,
    pub sandbox_tier: u8,
    pub egress_tier: u8,
    pub tainted_by_untrusted_read: bool,
    pub viewport_char_offset: Option<CharOffset>,
    pub viewport_buffer_rev: Option<BufferRev>,
    pub expires_ns: i64,
    pub signature: Vec<u8>,
    pub ext_bytes: Vec<u8>,
}

/// Canonical QR pairing ticket (`45-60 s` TTL, never shown on public TV walls).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingTicket {
    pub ticket_id: [u8; 16],
    pub host_node_id: [u8; 32],
    pub intended_surface: SurfaceKind,
    pub max_role: PeerRole,
    pub lan_hint: Option<String>,
    pub relay_hint: Option<String>,
    pub nonce: [u8; 32],
    pub expires_ns: i64,
    #[serde(with = "crate::codec::fixed_bytes_64")]
    pub host_sig: [u8; 64],
}

/// Opaque single-use TV step-up claim pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepUpChallenge {
    pub host_id_prefix: [u8; 8],
    pub request_id: [u8; 16],
    pub challenge_id: [u8; 16],
    pub match_code: String,
    pub expires_ns: i64,
}

/// Canonical MCP App widget manifest shared across all hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAppManifest {
    pub mcp_server_id: String,
    pub widget_uri: String,
    pub title: String,
    pub max_payload_bytes: u32,
    pub requires_iframe: bool,
    pub fallback_schema_ver: u16,
}

/// Fixed 16-byte GPU terminal cell inside [`PackedViewportFrameV1`].
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackedCell {
    pub codepoint_or_pool_idx: u32,
    pub fg: u32,
    pub bg: u32,
    pub attrs_flags: u32,
}

/// Canonical double-buffered SHM viewport header (`ring_kind = 1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackedViewportFrameV1 {
    pub magic: u32,
    pub version: u16,
    pub cols: u16,
    pub rows: u16,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cursor_style: u8,
    pub flags: u8,
    pub active_slot_gen: u64,
    pub sync_frame_gen: u64,
    pub palette_gen: u32,
    pub grapheme_pool_off: u32,
    pub image_count: u32,
    pub dirty_row_bitmap_len: u32,
}

/// Cross-platform socket or pipe ownership probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketOwnershipProbe {
    UnixDir {
        dev: u64,
        ino: u64,
    },
    WindowsPipe {
        instance_id: u64,
        owner_sid_sha256: [u8; 32],
    },
}

/// Canonical incident alert payload emitted by telemetry and webhook ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentAlert {
    pub alert_id: [u8; 16],
    pub source_system: String,
    pub severity: u8,
    pub service_name: String,
    pub fingerprint: Sha256Digest,
    pub summary_redacted: String,
    pub cas_ref: Option<ContentDigest>,
    pub received_ns: i64,
}

/// Canonical resource grant issued by `srxd` `ResourceLeaseBroker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGrant {
    pub grant_id: LeaseId,
    pub owner_worker: String,
    pub cpu_mb: u32,
    pub vram_mb: u32,
    pub priority: u8,
    pub expires_ns: i64,
}

/// Canonical voice vocabulary packet exported by `srx-index` for active dictation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceVocab {
    pub terms: Vec<String>,
    pub aliases: Vec<(String, String)>,
    pub max_terms: u32,
}

/// Canonical filtered DevTools capture summary emitted by `srx-debug`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevToolsCaptureSummary {
    pub capture_id: [u8; 16],
    pub console_error_count: u32,
    pub network_failure_count: u32,
    pub cas_ref: Option<ContentDigest>,
    pub captured_ns: i64,
}

/// Typed tab reference resolved strictly within one workspace UUIDv7 scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TabRef {
    pub workspace_id: [u8; 16],
    pub tab_id: [u8; 16],
}

/// Canonical three-value tool output envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolOutputEnvelope {
    pub ephemeral_cas: Option<ContentDigest>,
    pub durable_summary: String,
    pub metadata_jcs: String,
}

/// Push payload kind encoded inside ciphertext (opaque to `srx-relay`).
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
pub enum PushEventKind {
    Permission = 1,
    Form = 2,
    Turn = 3,
    Plugin = 4,
    Clear = 5,
    IdentitySync = 6,
}

/// Authenticated E2E-encrypted push box (`<= 2,600 B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedPushBox {
    pub version: u8,
    pub box_id: [u8; 16],
    pub device_id: [u8; 16],
    pub sender_node_id: [u8; 32],
    pub sender_ephemeral_x25519: [u8; 32],
    pub nonce: [u8; 12],
    pub expires_ns: i64,
    pub ciphertext: Vec<u8>,
    #[serde(with = "crate::codec::fixed_bytes_64")]
    pub ed25519_sig: [u8; 64],
}

/// Maximum QR pairing ticket lifetime (`120 s`, `INV-SURF-07`).
pub const MAX_PAIRING_TTL_NS: i64 = 120 * 1_000_000_000;
/// Maximum E2E push box lifetime (`14 d`, `FF-090`).
pub const MAX_PUSH_BOX_TTL_NS: i64 = 14 * 24 * 3_600 * 1_000_000_000;
/// Maximum biometric approval receipt lifetime (`120 s`, `FF-091`).
pub const MAX_APPROVAL_TTL_NS: i64 = 120 * 1_000_000_000;
/// Domain tag for `v2` push box AAD binding.
pub const PUSH_V2_AAD_DOMAIN: &[u8] = b"srx.push.v2.aad";
/// Domain tag for `v2` push box Ed25519 signing bytes.
pub const PUSH_V2_SIG_DOMAIN: &[u8] = b"srx.push.v2.sig";
/// Domain tag for `v2` push box HKDF-SHA256 salt.
pub const PUSH_V2_SALT_DOMAIN: &[u8] = b"srx.push.v2.salt";
/// Domain tag for `v2` push box HKDF-SHA256 info.
pub const PUSH_V2_AEAD_INFO: &[u8] = b"srx.push.v2.aead";

fn push_opt_str_le(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => out.push(0),
        Some(s) => {
            let bytes = s.as_bytes();
            let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            out.push(1);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(bytes);
        }
    }
}

/// Computes canonical AAD for an [`EncryptedPushBox`] (`v1` legacy or `v2` domain-bound).
pub fn push_box_aad(push_box: &EncryptedPushBox) -> Vec<u8> {
    if push_box.version == 2 {
        let mut aad = Vec::with_capacity(PUSH_V2_AAD_DOMAIN.len() + 1 + 16 + 32 + 16 + 32 + 12 + 8);
        aad.extend_from_slice(PUSH_V2_AAD_DOMAIN);
        aad.push(push_box.version);
        aad.extend_from_slice(&push_box.box_id);
        aad.extend_from_slice(&push_box.sender_node_id);
        aad.extend_from_slice(&push_box.device_id);
        aad.extend_from_slice(&push_box.sender_ephemeral_x25519);
        aad.extend_from_slice(&push_box.nonce);
        aad.extend_from_slice(&push_box.expires_ns.to_le_bytes());
        return aad;
    }
    let mut aad = Vec::with_capacity(1 + 16 + 32 + 16 + 8);
    aad.push(push_box.version);
    aad.extend_from_slice(&push_box.box_id);
    aad.extend_from_slice(&push_box.sender_node_id);
    aad.extend_from_slice(&push_box.device_id);
    aad.extend_from_slice(&push_box.expires_ns.to_le_bytes());
    aad
}

/// Computes canonical Ed25519 signing bytes for an [`EncryptedPushBox`].
pub fn push_box_signing_bytes(push_box: &EncryptedPushBox) -> Vec<u8> {
    let aad = push_box_aad(push_box);
    if push_box.version == 2 {
        let mut msg =
            Vec::with_capacity(PUSH_V2_SIG_DOMAIN.len() + aad.len() + push_box.ciphertext.len());
        msg.extend_from_slice(PUSH_V2_SIG_DOMAIN);
        msg.extend_from_slice(&aad);
        msg.extend_from_slice(&push_box.ciphertext);
        return msg;
    }
    let mut msg = Vec::with_capacity(aad.len() + push_box.ciphertext.len());
    msg.extend_from_slice(&aad);
    msg.extend_from_slice(&push_box.ciphertext);
    msg
}

/// Computes canonical Ed25519 signing bytes for a [`PairingTicket`].
pub fn pairing_ticket_signing_bytes(ticket: &PairingTicket) -> Vec<u8> {
    let mut out = Vec::with_capacity(11 + 16 + 32 + 1 + 1 + 32 + 8 + 16);
    out.extend_from_slice(b"srx.pair.v1");
    out.extend_from_slice(&ticket.ticket_id);
    out.extend_from_slice(&ticket.host_node_id);
    out.push(ticket.intended_surface as u8);
    out.push(ticket.max_role as u8);
    push_opt_str_le(&mut out, ticket.lan_hint.as_deref());
    push_opt_str_le(&mut out, ticket.relay_hint.as_deref());
    out.extend_from_slice(&ticket.nonce);
    out.extend_from_slice(&ticket.expires_ns.to_le_bytes());
    out
}

/// Computes legacy `v1` signing bytes for a cross-device `PushEventKind::Clear` frame.
pub fn clear_event_signing_bytes(box_id: &[u8; 16]) -> [u8; 28] {
    let mut out = [0u8; 28];
    out[..12].copy_from_slice(b"srx.clear.v1");
    out[12..].copy_from_slice(box_id);
    out
}

/// Computes `v2` signing bytes for a cross-device `Clear` frame bound to sender and expiry.
pub fn clear_event_signing_bytes_v2(
    box_id: &[u8; 16],
    sender_node_id: &[u8; 32],
    expires_ns: i64,
) -> [u8; 68] {
    let mut out = [0u8; 68];
    out[..12].copy_from_slice(b"srx.clear.v2");
    out[12..28].copy_from_slice(box_id);
    out[28..60].copy_from_slice(sender_node_id);
    out[60..68].copy_from_slice(&expires_ns.to_le_bytes());
    out
}

impl EncryptedPushBox {
    /// Returns true when the encoded `postcard` representation fits in [`crate::MAX_PUSH_BOX_BYTES`].
    pub fn encoded_len_within_cap(&self) -> Result<bool, ProtoError> {
        let encoded =
            postcard::to_allocvec(self).map_err(|e| ProtoError::Codec(alloc::format!("{e}")))?;
        Ok(encoded.len() <= crate::MAX_PUSH_BOX_BYTES)
    }
}

/// Route class for compute dispatch.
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
pub enum ComputeClass {
    Build = 1,
    Container = 2,
    Test = 3,
    Eval = 4,
    Gpu = 5,
    Dev = 6,
}

/// Target kind for compute execution.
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
pub enum TargetKind {
    Local = 1,
    Ssh = 2,
    K8s = 3,
    EvalRunner = 4,
    CloudVm = 5,
    MeshPeer = 6,
}

/// Typed non-code hold reason emitted with `HOLD_EXIT_CODE = 75` (`specs/compute.md`, `design/mesh.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HoldReason {
    TransportLost,
    FetchExpired,
    PoolSaturated,
    PlatformUnavailable,
    HostKeyMismatch,
    SpendCapHeld,
    QuotaExhausted,
    CloudProvisionTimeout,
    TransferCapExceeded,
    PolicyDenied,
    DonorPreempted,
    DonorCooldown,
    RelayCapExceeded,
    DirtyWorktree,
}

/// Native platform descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformTag {
    pub os: String,
    pub arch: String,
}

/// Millisecond totals partitioned by active-span bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveSpanBuckets {
    pub llm_ms: u64,
    pub remote_compute_ms: u64,
    pub queue_ms: u64,
    pub human_wait_ms: u64,
    pub local_tool_ms: u64,
}

/// Immutable execution receipt written to `srx-audit.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeReceipt {
    pub receipt_id: [u8; 16],
    pub idempotency_key: IdempotencyKey,
    pub request_digest: ContentDigest,
    pub change_id: ChangeId,
    pub class: ComputeClass,
    pub target_id: String,
    pub target_kind: TargetKind,
    pub platform: PlatformTag,
    pub input_digest: ContentDigest,
    pub output_digest: Option<ContentDigest>,
    pub exit_code: Option<i32>,
    pub availability_hold: bool,
    pub duration_ms: u64,
    pub span_buckets: ActiveSpanBuckets,
    pub cost_micro_usd: u64,
}

/// Shared principal identity trait.
pub trait Principal: Send + Sync {
    fn principal_id(&self) -> &str;
    fn peer_role(&self) -> PeerRole;
}

/// Shared redacted telemetry sink trait.
pub trait TelemetrySink: Send + Sync {
    fn emit_redacted(&self, event_name: &str, cas_ref: Option<ContentDigest>);
}

/// Shared digest signer trait.
pub trait ArtifactSigner: Send + Sync {
    fn sign_digest(&self, namespace: &str, digest: &[u8]) -> Result<Vec<u8>, ProtoError>;
}

/// Maximum nodes permitted inside one [`UiSlotTree`] (`ADR-0015`, `FF-169`).
pub const MAX_UI_SLOT_NODES: usize = 256;
/// Maximum byte length of one text field inside a [`UiSlotNode`].
pub const MAX_UI_SLOT_TEXT_BYTES: usize = 1_024;
/// Maximum serialized byte size of one [`UiSlotTree`] payload (`64 KiB`).
pub const MAX_UI_SLOT_PAYLOAD_BYTES: usize = 64 * 1024;

/// Unified surface-agnostic declarative UI slot node (`ADR-0015`, `FF-169`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum UiSlotNode {
    Heading(String),
    Text(String),
    StatusRow {
        icon_id: String,
        label: String,
        value: String,
    },
    KeyValue {
        key: String,
        value: String,
    },
    Table {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Diagnostic {
        severity: String,
        code: String,
        message: String,
    },
    ActionButton {
        action_id: String,
        label: String,
        destructive: bool,
    },
}

/// Unified declarative UI slot tree rendered natively across all six surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiSlotTree {
    pub schema_version: u16,
    pub plugin_id: String,
    pub slot_id: String,
    pub title: String,
    pub nodes: Vec<UiSlotNode>,
}

/// Three-state CRL freshness passed into `Cedar` `SecurityContext` (`ADR-0015`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PluginCrlState {
    Fresh,
    Stale,
    UnboundLocal,
}

impl PluginCrlState {
    /// Returns the canonical `Cedar` string literal for this CRL state.
    pub const fn as_cedar_str(self) -> &'static str {
        match self {
            Self::Fresh => "Fresh",
            Self::Stale => "Stale",
            Self::UnboundLocal => "UnboundLocal",
        }
    }
}

/// Canonical 11-state plugin lifecycle FSM (`ADR-0015`, `FF-168`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PluginLifecycleState {
    Staged,
    Verified,
    Dormant,
    PendingApproval,
    Active,
    Draining,
    Disabled,
    Quarantined,
    Revoked,
    Uninstalling,
    Purged,
}

impl PluginLifecycleState {
    /// Returns the canonical string identifier stored in `plugins_installed.state`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "Staged",
            Self::Verified => "Verified",
            Self::Dormant => "Dormant",
            Self::PendingApproval => "PendingApproval",
            Self::Active => "Active",
            Self::Draining => "Draining",
            Self::Disabled => "Disabled",
            Self::Quarantined => "Quarantined",
            Self::Revoked => "Revoked",
            Self::Uninstalling => "Uninstalling",
            Self::Purged => "Purged",
        }
    }

    /// Parses a canonical plugin lifecycle state string.
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "Staged" => Some(Self::Staged),
            "Verified" => Some(Self::Verified),
            "Dormant" => Some(Self::Dormant),
            "PendingApproval" => Some(Self::PendingApproval),
            "Active" => Some(Self::Active),
            "Draining" => Some(Self::Draining),
            "Disabled" => Some(Self::Disabled),
            "Quarantined" => Some(Self::Quarantined),
            "Revoked" => Some(Self::Revoked),
            "Uninstalling" => Some(Self::Uninstalling),
            "Purged" => Some(Self::Purged),
            _ => None,
        }
    }
}

/// Discriminator for rows inside `plugin_revocations` (`KERNEL_SCHEMA_VERSION = 5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PluginRevocationTargetKind {
    PluginId,
    BundleDigest,
    SignerKeyPin,
}

impl PluginRevocationTargetKind {
    /// Returns the canonical string identifier stored in `plugin_revocations.target_kind`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PluginId => "PluginId",
            Self::BundleDigest => "BundleDigest",
            Self::SignerKeyPin => "SignerKeyPin",
        }
    }

    /// Parses a canonical revocation target kind string.
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "PluginId" => Some(Self::PluginId),
            "BundleDigest" => Some(Self::BundleDigest),
            "SignerKeyPin" => Some(Self::SignerKeyPin),
            _ => None,
        }
    }
}

/// Summary DTO for one installed plugin (`0x0F01` / `0x0F08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginSummaryDto {
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub scope: String,
    pub state: PluginLifecycleState,
    pub trust_rank: TrustRank,
    pub license_spdx: String,
    pub source_uri: String,
    pub tap_id: Option<String>,
    pub crl_state: PluginCrlState,
}

/// Response payload for `PLUGIN_LIST` (`0x0F01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginListResp {
    pub safe_mode: bool,
    pub plugins: Vec<PluginSummaryDto>,
}

/// Request payload for `PLUGIN_INSTALL` (`0x0F02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginInstallReq {
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub manifest_jcs_sha256: String,
    pub scope: String,
    pub trust_rank: TrustRank,
    pub license_spdx: String,
    pub source_uri: String,
    pub tap_id: Option<String>,
    pub activate: bool,
}

/// Request payload for `PLUGIN_ENABLE`, `PLUGIN_DISABLE`, `PLUGIN_REMOVE`, and `PLUGIN_EXPLAIN`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginActionReq {
    pub plugin_id: String,
}

/// Request payload for `PLUGIN_APPROVE` (`0x0F06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginApproveReq {
    pub repo_root_hash_hex: String,
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub capability_set_sha256: String,
    pub signer_key_pin: Option<String>,
    pub approval_surface: SurfaceKind,
    pub approved_by: String,
    pub principal_kind: String,
}

/// Request payload for `PLUGIN_REVOKE` (`0x0F07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRevokeReq {
    pub target_kind: PluginRevocationTargetKind,
    pub target_value: String,
    pub epoch: u64,
    pub reason: String,
    pub tap_id: String,
    pub expires_ns: Option<i64>,
}

/// Response payload for `PLUGIN_EXPLAIN` (`0x0F08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginExplainResp {
    pub plugin: PluginSummaryDto,
    pub cedar_decision: String,
    pub policy_ids: Vec<String>,
    pub quarantined_reason: Option<String>,
}

/// Response payload for mutating plugin RPC commands (`0x0F02..=0x0F07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginActionResp {
    pub plugin_id: String,
    pub state: PluginLifecycleState,
    pub revoked_count: u64,
}

/// Request payload for `PLUGIN_STATE_PUSH` (`0x0F09`): report a plugin runtime fault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginFaultPushReq {
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub reason: String,
}

/// Response payload for `PLUGIN_STATE_PUSH` (`0x0F09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginFaultPushResp {
    pub plugin_id: String,
    pub crash_count: u32,
    pub quarantined: bool,
    pub state: PluginLifecycleState,
}

/// Request payload for `PLUGIN_UI_SLOT_PATCH` (`0x0F0A`): publish or update a validated `UiSlotTree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginUiSlotPatchReq {
    pub plugin_id: String,
    pub slot: UiSlotTree,
}

/// Response payload for `PLUGIN_UI_SLOT_LIST` (`0x0F0B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginUiSlotListResp {
    pub safe_mode: bool,
    pub slots: Vec<UiSlotTree>,
}

/// Request payload for `PLUGIN_CRL_GOSSIP_INGEST` (`0x0F0C`): verify and ingest signed CRL gossip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginCrlGossipIngestReq {
    pub tap_id: String,
    pub trusted_pubkey_hex: String,
    pub envelope_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_ns: Option<i64>,
}

/// Response payload for `PLUGIN_CRL_GOSSIP_INGEST` (`0x0F0C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginCrlGossipIngestResp {
    pub tap_id: String,
    pub epoch: u64,
    pub revocations_recorded: u64,
    pub plugins_revoked: u64,
}

/// Request payload for `PLUGIN_UI_SLOT_ACTION` (`0x0F0D`): dispatch a slot `ActionButton` click.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginUiSlotActionReq {
    pub plugin_id: String,
    pub slot_id: String,
    pub action_id: String,
    #[serde(default)]
    pub payload_json: Option<String>,
}

/// Response payload for `PLUGIN_UI_SLOT_ACTION` (`0x0F0D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginUiSlotActionResp {
    pub plugin_id: String,
    pub slot_id: String,
    pub action_id: String,
    pub accepted: bool,
    pub message: String,
}

#[cfg(test)]
mod plugin_slot_action_tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn plugin_ui_slot_action_roundtrips_and_denies_unknown_fields() {
        let req = PluginUiSlotActionReq {
            plugin_id: "acme/lint".to_string(),
            slot_id: "main".to_string(),
            action_id: "refresh".to_string(),
            payload_json: Some("{}".to_string()),
        };
        let json = serde_json::to_string(&req).unwrap_or_default();
        let dec: PluginUiSlotActionReq = serde_json::from_str(&json).unwrap_or_else(|e| {
            panic!("decode PluginUiSlotActionReq failed: {e}");
        });
        assert_eq!(dec, req);
        let extra = r#"{"plugin_id":"acme/lint","slot_id":"main","action_id":"refresh","extra":1}"#;
        assert!(serde_json::from_str::<PluginUiSlotActionReq>(extra).is_err());

        let resp = PluginUiSlotActionResp {
            plugin_id: "acme/lint".to_string(),
            slot_id: "main".to_string(),
            action_id: "refresh".to_string(),
            accepted: true,
            message: "ok".to_string(),
        };
        let r_json = serde_json::to_string(&resp).unwrap_or_default();
        let r_dec: PluginUiSlotActionResp = serde_json::from_str(&r_json).unwrap_or_else(|e| {
            panic!("decode PluginUiSlotActionResp failed: {e}");
        });
        assert_eq!(r_dec, resp);
    }
}

/// Maximum encoded plaintext byte length for `PushEventKind::Plugin` (`4`) inside a `2,600 B` box.
pub const MAX_PLUGIN_PUSH_PAYLOAD_BYTES: usize = 2_048;
/// Maximum capability summary buckets carried inside [`PluginPushApprovalCard`].
pub const MAX_PLUGIN_PUSH_BUCKETS: usize = 8;
/// Maximum UTF-8 byte length per capability summary bucket inside [`PluginPushApprovalCard`].
pub const MAX_PLUGIN_PUSH_BUCKET_BYTES: usize = 160;

/// Compact `PushEventKind::Plugin = 4` approval card sealed inside `EncryptedPushBox` (`FF-169`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginPushApprovalCard {
    pub request_id: [u8; 16],
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub license_spdx: String,
    pub trust_rank: TrustRank,
    pub crl_state: PluginCrlState,
    pub bucket_summary: Vec<String>,
    pub expires_ns: i64,
}

/// Returns `true` when any scalar is a control or canonical invisible-format scalar (`ADR-0034`).
fn has_unsafe_push_chars(text: &str) -> bool {
    text.chars().any(crate::unicode::is_invisible_or_control)
}

fn is_valid_push_plugin_id(id: &str) -> bool {
    if id.is_empty()
        || id.len() > 128
        || id.contains("..")
        || id.contains('\\')
        || id.chars().any(char::is_whitespace)
        || has_unsafe_push_chars(id)
    {
        return false;
    }
    let Some((org, name)) = id.split_once('/') else {
        return false;
    };
    !org.is_empty() && !name.is_empty() && !name.contains('/')
}

fn is_valid_push_cas_digest(digest: &str) -> bool {
    if digest.len() > 256 || has_unsafe_push_chars(digest) {
        return false;
    }
    let Some(hex) = digest
        .strip_prefix("blake3:")
        .or_else(|| digest.strip_prefix("sha256:"))
    else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_plugin_push_card(card: &PluginPushApprovalCard) -> Result<(), ProtoError> {
    use alloc::string::ToString;
    if card.request_id == [0u8; 16] || card.expires_ns <= 0 {
        return Err(ProtoError::Codec(
            "plugin push card requires non-zero request_id and positive expires_ns".to_string(),
        ));
    }
    if !is_valid_push_plugin_id(&card.plugin_id) {
        return Err(ProtoError::Codec(
            "invalid plugin_id in push card".to_string(),
        ));
    }
    if !is_valid_push_cas_digest(&card.bundle_cas_digest) {
        return Err(ProtoError::Codec(
            "invalid bundle_cas_digest in push card".to_string(),
        ));
    }
    if card.license_spdx.trim().is_empty()
        || card.license_spdx.len() > 128
        || has_unsafe_push_chars(&card.license_spdx)
    {
        return Err(ProtoError::Codec(
            "invalid license_spdx in push card".to_string(),
        ));
    }
    if card.bucket_summary.len() > MAX_PLUGIN_PUSH_BUCKETS {
        return Err(ProtoError::Codec(
            "plugin push card exceeds bucket count cap".to_string(),
        ));
    }
    for bucket in &card.bucket_summary {
        if bucket.trim().is_empty()
            || bucket.len() > MAX_PLUGIN_PUSH_BUCKET_BYTES
            || has_unsafe_push_chars(bucket)
        {
            return Err(ProtoError::Codec(
                "invalid capability bucket entry in push card".to_string(),
            ));
        }
    }
    Ok(())
}

/// Validates and encodes a [`PluginPushApprovalCard`] with `postcard` under `2,048 B`.
pub fn encode_plugin_push_payload(card: &PluginPushApprovalCard) -> Result<Vec<u8>, ProtoError> {
    use alloc::string::ToString;
    validate_plugin_push_card(card)?;
    let bytes = postcard::to_allocvec(card).map_err(|e| ProtoError::Codec(e.to_string()))?;
    if bytes.len() > MAX_PLUGIN_PUSH_PAYLOAD_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: bytes.len(),
            cap: MAX_PLUGIN_PUSH_PAYLOAD_BYTES,
        });
    }
    Ok(bytes)
}

/// Decodes and validates a [`PluginPushApprovalCard`] from a `PushEventKind::Plugin` payload.
pub fn decode_plugin_push_payload(bytes: &[u8]) -> Result<PluginPushApprovalCard, ProtoError> {
    use alloc::string::ToString;
    if bytes.len() > MAX_PLUGIN_PUSH_PAYLOAD_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: bytes.len(),
            cap: MAX_PLUGIN_PUSH_PAYLOAD_BYTES,
        });
    }
    let (card, trailing): (PluginPushApprovalCard, &[u8]) =
        postcard::take_from_bytes(bytes).map_err(|e| ProtoError::Codec(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(ProtoError::Codec(
            "plugin push payload has trailing bytes".to_string(),
        ));
    }
    validate_plugin_push_card(&card)?;
    Ok(card)
}

#[cfg(test)]
mod plugin_tests {
    use super::*;
    use alloc::{string::ToString, vec};

    #[test]
    fn plugin_cap_and_rpc_constants_match_adr0015() {
        assert_eq!(crate::version::CapFlags::PLUGIN_V1.bits(), 1u64 << 18);
        assert_eq!(crate::version::rpc_kind::PLUGIN_RANGE_START, 0x0F00);
        assert_eq!(crate::version::rpc_kind::PLUGIN_RANGE_END, 0x0FFF);
        assert_eq!(crate::version::rpc_kind::PLUGIN_LIST, 0x0F01);
        assert_eq!(crate::version::rpc_kind::PLUGIN_UI_SLOT_PATCH, 0x0F0A);
    }

    #[test]
    fn ui_slot_tree_and_plugin_enums_roundtrip() {
        let tree = UiSlotTree {
            schema_version: 1,
            plugin_id: "acme/lint".to_string(),
            slot_id: "status".to_string(),
            title: "Lint Summary".to_string(),
            nodes: vec![
                UiSlotNode::Heading("Checks".to_string()),
                UiSlotNode::StatusRow {
                    icon_id: "check".to_string(),
                    label: "STE-100".to_string(),
                    value: "Pass".to_string(),
                },
                UiSlotNode::KeyValue {
                    key: "Rules".to_string(),
                    value: "12".to_string(),
                },
                UiSlotNode::Diagnostic {
                    severity: "warn".to_string(),
                    code: "W01".to_string(),
                    message: "Shorten sentence".to_string(),
                },
                UiSlotNode::ActionButton {
                    action_id: "refresh".to_string(),
                    label: "Refresh".to_string(),
                    destructive: false,
                },
            ],
        };
        let raw = serde_json::to_string(&tree);
        assert!(raw.is_ok());
        if let Ok(json) = raw {
            let decoded: Result<UiSlotTree, _> = serde_json::from_str(&json);
            assert_eq!(decoded.ok().as_ref(), Some(&tree));
        }

        assert_eq!(PluginCrlState::Fresh.as_cedar_str(), "Fresh");
        assert_eq!(PluginCrlState::Stale.as_cedar_str(), "Stale");
        assert_eq!(PluginCrlState::UnboundLocal.as_cedar_str(), "UnboundLocal");
        assert_ne!(
            PluginLifecycleState::Dormant,
            PluginLifecycleState::PendingApproval
        );
        assert_ne!(
            PluginRevocationTargetKind::BundleDigest,
            PluginRevocationTargetKind::SignerKeyPin
        );
    }

    #[test]
    fn ui_density_roundtrip_aliases_and_rejections() {
        assert_eq!(UiDensity::default(), UiDensity::Normal);
        assert_eq!(UiDensity::ALL.len(), 3);
        for d in UiDensity::ALL {
            assert_eq!(UiDensity::from_u8(d.to_u8()), Some(d));
            assert_eq!(UiDensity::parse_str(d.as_str()), Some(d));
            assert_eq!(UiDensity::parse_str(d.label()), Some(d));
            let json = serde_json::to_string(&d);
            assert!(json.is_ok());
            if let Ok(raw) = json {
                assert_eq!(raw, alloc::format!("\"{}\"", d.as_str()));
                let back: Result<UiDensity, _> = serde_json::from_str(&raw);
                assert_eq!(back.ok(), Some(d));
            }
        }
        for bad in 3u8..=u8::MAX {
            assert_eq!(UiDensity::from_u8(bad), None);
        }
        assert_eq!(UiDensity::Compact.cycle(), UiDensity::Normal);
        assert_eq!(UiDensity::Normal.cycle(), UiDensity::Comfortable);
        assert_eq!(UiDensity::Comfortable.cycle(), UiDensity::Compact);

        assert_eq!(UiDensity::parse_str("  COmPaCt "), Some(UiDensity::Compact));
        assert_eq!(
            UiDensity::parse_str("spacious"),
            Some(UiDensity::Comfortable)
        );
        assert_eq!(
            UiDensity::parse_str("Spacious"),
            Some(UiDensity::Comfortable)
        );
        assert_eq!(
            serde_json::from_str::<UiDensity>("\"spacious\"").ok(),
            Some(UiDensity::Comfortable)
        );
        assert_eq!(
            serde_json::from_str::<UiDensity>("\"Spacious\"").ok(),
            Some(UiDensity::Comfortable)
        );
        assert_eq!(
            serde_json::from_str::<UiDensity>("\"Compact\"").ok(),
            Some(UiDensity::Compact)
        );
        assert_eq!(
            serde_json::from_str::<UiDensity>("\"Normal\"").ok(),
            Some(UiDensity::Normal)
        );
        assert_eq!(
            serde_json::from_str::<UiDensity>("\"Comfortable\"").ok(),
            Some(UiDensity::Comfortable)
        );

        // Control, BiDi, and invisible format characters.
        assert_eq!(UiDensity::parse_str("normal\n"), None);
        assert_eq!(UiDensity::parse_str("normal\0"), None);
        assert_eq!(UiDensity::parse_str("normal\u{202E}"), None);
        assert_eq!(UiDensity::parse_str("compact\u{200B}"), None);
        assert_eq!(UiDensity::parse_str("comfortable\u{FEFF}"), None);
        assert_eq!(UiDensity::parse_str("normal\u{E0001}"), None);
        assert_eq!(UiDensity::parse_str("unknown"), None);
    }

    #[test]
    fn ui_effects_yield_roundtrips_and_matches_rpc_code() {
        assert_eq!(crate::version::rpc_kind::CMD_UI_EFFECTS_YIELD, 0x032B);
        let req = UiEffectsYieldRequest {
            seq: 42,
            reclaim_offscreen_targets: true,
            reason: alloc::string::String::from("llm_vram_pressure"),
        };
        let req_json = serde_json::to_string(&req);
        assert!(req_json.is_ok());
        if let Ok(raw) = req_json {
            let back: Result<UiEffectsYieldRequest, _> = serde_json::from_str(&raw);
            assert_eq!(back.ok().as_ref(), Some(&req));
        }
        let ack = UiEffectsYieldAck {
            seq: 42,
            reclaimed_bytes: 8 * 1024 * 1024,
            active_profile: FidelityProfile::Flat,
            effects_paused: true,
        };
        let ack_json = serde_json::to_string(&ack);
        assert!(ack_json.is_ok());
        if let Ok(raw) = ack_json {
            let back: Result<UiEffectsYieldAck, _> = serde_json::from_str(&raw);
            assert_eq!(back.ok().as_ref(), Some(&ack));
        }
    }

    #[test]
    fn plugin_push_card_rejects_malformed_id_digest_invisibles_and_trailing_bytes() {
        let valid = PluginPushApprovalCard {
            request_id: [1u8; 16],
            plugin_id: "acme/lint".to_string(),
            bundle_cas_digest: alloc::format!("blake3:{}", "ab".repeat(32)),
            license_spdx: "Apache-2.0".to_string(),
            trust_rank: TrustRank::VerifiedArtifact,
            crl_state: PluginCrlState::Fresh,
            bucket_summary: vec!["Files: read-only".to_string()],
            expires_ns: 1_900_000_000_000_000_000,
        };
        let encoded = match encode_plugin_push_payload(&valid) {
            Ok(b) => b,
            Err(e) => panic!("valid card must encode: {e}"),
        };
        assert_eq!(
            decode_plugin_push_payload(&encoded).ok(),
            Some(valid.clone())
        );

        let mut with_trailing = encoded;
        with_trailing.push(0xFF);
        assert!(decode_plugin_push_payload(&with_trailing).is_err());

        for bad_id in [
            "/",
            "/lint",
            "acme/",
            "a/b/c",
            "acme\\lint",
            "acme/l\u{E0061}int",
        ] {
            let mut bad = valid.clone();
            bad.plugin_id = bad_id.to_string();
            assert!(encode_plugin_push_payload(&bad).is_err());
        }
        for bad_digest in [
            "blake3:",
            "sha256:short",
            &alloc::format!("blake3:{}", "zz".repeat(32)),
        ] {
            let mut bad = valid.clone();
            bad.bundle_cas_digest = bad_digest.to_string();
            assert!(encode_plugin_push_payload(&bad).is_err());
        }
        for ch in ['\u{00AD}', '\u{2062}', '\u{206A}', '\u{3164}', '\u{FFF9}'] {
            let mut bad = valid.clone();
            bad.license_spdx = alloc::format!("MIT{ch}");
            assert!(
                encode_plugin_push_payload(&bad).is_err(),
                "U+{:04X}",
                ch as u32
            );
        }
        let mut with_filler = valid;
        with_filler.bucket_summary = vec!["Files\u{034F}: ok".to_string()];
        assert!(encode_plugin_push_payload(&with_filler).is_err());
    }

    #[test]
    fn fidelity_profile_six_tier_pure_visual_contract() {
        assert_eq!(FidelityProfile::ALL.len(), 6);
        for (idx, profile) in FidelityProfile::ALL.into_iter().enumerate() {
            assert_eq!(profile.to_u8(), idx as u8);
            assert_eq!(FidelityProfile::from_u8(idx as u8), Some(profile));
            assert_eq!(profile.default_level_pct(), (idx as u8) * 20);
            assert_eq!(profile.default_effect_mix_bps(), (idx as u16) * 2_000);
            assert_eq!(FidelityProfile::parse_str(profile.as_str()), Some(profile));
            assert_eq!(
                FidelityProfile::parse_str(profile.short_code()),
                Some(profile)
            );
        }
        assert_eq!(FidelityProfile::from_u8(6), None);
        // Legacy v0.0.1 string and serde aliases map cleanly; "ultra" fails closed.
        assert_eq!(
            FidelityProfile::parse_str("terminal"),
            Some(FidelityProfile::Plain)
        );
        assert_eq!(
            FidelityProfile::parse_str("embedded"),
            Some(FidelityProfile::Solid)
        );
        assert_eq!(
            FidelityProfile::parse_str("full"),
            Some(FidelityProfile::Layered)
        );
        assert_eq!(FidelityProfile::parse_str("ultra"), None);
        assert_eq!(
            serde_json::from_str::<FidelityProfile>("\"Terminal\"").ok(),
            Some(FidelityProfile::Plain)
        );
        assert_eq!(
            serde_json::from_str::<FidelityProfile>("\"Embedded\"").ok(),
            Some(FidelityProfile::Solid)
        );
        assert_eq!(
            serde_json::from_str::<FidelityProfile>("\"Full\"").ok(),
            Some(FidelityProfile::Layered)
        );
        assert_eq!(
            FidelityProfile::Optical.clamp_for_caps(crate::CapFlags::MORPH_FIDELITY_V1.bits()),
            FidelityProfile::Layered
        );
        assert_eq!(
            FidelityProfile::Optical.clamp_for_caps(crate::CapFlags::MORPH_FIDELITY_V2.bits()),
            FidelityProfile::Optical
        );
    }
}
