//! Protocol constants, versions, capability bits, RPC kind ranges, and errors.

use alloc::string::String;
use bitflags::bitflags;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current wire protocol major version.
pub const PROTO_MAJOR: u16 = 1;

/// Current wire protocol minor version.
pub const PROTO_MINOR: u16 = 1;

/// Frame magic bytes (`"SRX\x01"`).
pub const FRAME_MAGIC: [u8; 4] = [b'S', b'R', b'X', 0x01];

/// Threshold above which payloads move to an `SCM_RIGHTS` ring.
pub const INLINE_PAYLOAD_CAP: usize = 64 * 1024;

/// Hard cap for any unauthenticated handshake frame.
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 4 * 1024;

/// Absolute cap for any single authenticated framed control message.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Hard envelope ceiling for E2E-encrypted mobile push boxes.
pub const MAX_PUSH_BOX_BYTES: usize = 2_600;

/// Socket plane selector.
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
pub enum SocketPlane {
    Client = 1,
    Worker = 2,
    Admin = 3,
}

impl SocketPlane {
    /// Decodes a raw wire plane byte.
    pub const fn from_wire(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Client),
            2 => Some(Self::Worker),
            3 => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Wire protocol version tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtoVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtoVersion {
    /// Returns the current workspace wire version.
    pub const CURRENT: Self = Self {
        major: PROTO_MAJOR,
        minor: PROTO_MINOR,
    };

    /// Negotiates a local worker or CLI session using the `N-1` minor skew rule.
    pub fn negotiate_local_n1(self, peer_min: Self, peer_max: Self) -> Result<Self, ProtoError> {
        Self::negotiate_with_skew(self, peer_min, peer_max, 1)
    }

    /// Negotiates a remote App Store or MDM surface using the `N-4` minor skew rule.
    pub fn negotiate_compat_n4(self, peer_min: Self, peer_max: Self) -> Result<Self, ProtoError> {
        Self::negotiate_with_skew(self, peer_min, peer_max, 4)
    }

    fn negotiate_with_skew(
        local: Self,
        peer_min: Self,
        peer_max: Self,
        max_minor_skew: u16,
    ) -> Result<Self, ProtoError> {
        if peer_min > peer_max || peer_min.major != local.major || peer_max.major != local.major {
            return Err(ProtoError::VersionMismatch {
                peer: peer_max,
                local,
            });
        }
        let lower_bound = local.minor.saturating_sub(max_minor_skew);
        let upper_bound = local.minor.saturating_add(max_minor_skew);
        let high = peer_max.minor.min(upper_bound);
        let low = peer_min.minor.max(lower_bound);
        if low > high || high > local.minor.saturating_add(max_minor_skew) {
            return Err(ProtoError::VersionMismatch {
                peer: peer_max,
                local,
            });
        }
        let chosen_minor = high.min(local.minor);
        if chosen_minor < peer_min.minor {
            return Err(ProtoError::VersionMismatch {
                peer: peer_min,
                local,
            });
        }
        Ok(Self {
            major: local.major,
            minor: chosen_minor,
        })
    }
}

/// Canonical wire, handshake, and IPC errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtoError {
    #[error("invalid frame magic")]
    InvalidMagic,
    #[error("unsupported frame header version: {0}")]
    UnsupportedHeaderVersion(u8),
    #[error("invalid socket plane byte: {0}")]
    InvalidPlane(u8),
    #[error("reserved frame flag bits set: {0:#06x}")]
    ReservedFlagsSet(u16),
    #[error("header checksum mismatch")]
    HeaderChecksumMismatch,
    #[error("payload checksum mismatch")]
    PayloadChecksumMismatch,
    #[error("frame payload length {len} exceeds cap {cap}")]
    FrameTooLarge { len: usize, cap: usize },
    #[error("inline payload length {len} requires SHM_REF above {cap}")]
    InlineCapExceeded { len: usize, cap: usize },
    #[error("truncated frame: need {needed} bytes, have {available}")]
    TruncatedFrame { needed: usize, available: usize },
    #[error("protocol version mismatch: peer {peer:?}, local {local:?}")]
    VersionMismatch {
        peer: ProtoVersion,
        local: ProtoVersion,
    },
    #[error("peer authentication failed: {reason}")]
    PeerAuthFailed { reason: &'static str },
    #[error("capability token invalid or expired")]
    InvalidToken,
    #[error("token plane mismatch: expected {expected:?}, got {actual:?}")]
    PlaneMismatch {
        expected: SocketPlane,
        actual: SocketPlane,
    },
    #[error("fd count {count} exceeds limit {limit}")]
    TooManyFds { count: usize, limit: usize },
    #[error("postcard codec failure: {0}")]
    Codec(String),
    #[error("idempotency key conflict for request digest")]
    IdempotencyConflict,
    #[error("unknown field rejected by strict schema")]
    UnknownField,
    #[error("unsupported required extension tag: {0}")]
    UnsupportedExtension(u16),
    #[error("stream or ring would block due to back-pressure")]
    WouldBlock,
    #[error("non-canonical OID padding bytes rejected")]
    NonCanonicalOid,
    #[error("sequence violation: expected {expected}, got {actual}")]
    SequenceViolation { expected: u64, actual: u64 },
    #[error("PQC envelope downgrade rejected: pinned min v{pinned_min}, offered v{offered}")]
    EnvelopeDowngradeRejected { pinned_min: u16, offered: u16 },
    #[error("io failure: {0}")]
    Io(String),
}

bitflags! {
    /// Capability negotiation bitfield carried in `ClientHello` and `ServerHello`.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    pub struct CapFlags: u64 {
        const EXT_TLV_V1            = 1 << 0;
        const SHM_VIEWPORT_V1       = 1 << 1;
        const THREAD_RAIL_V1        = 1 << 2;
        const PROVENANCE_V1         = 1 << 3;
        const MULTIBUFFER_DIFF_V1   = 1 << 4;
        const MCP_APPS_HOST_V1      = 1 << 5;
        const DRIVE_CONTROL_V1      = 1 << 6;
        const COLLAB_PRESENCE_V1    = 1 << 7;
        const VOICE_DRAFT_V1        = 1 << 8;
        const MOBILE_APPROVAL_V1    = 1 << 9;
        const STYLUS_MARKUP_V1      = 1 << 10;
        const WEB_SHARE_READONLY_V1 = 1 << 11;
        const TV_WALLBOARD_V1       = 1 << 12;
        const PIN_ORDER_V1          = 1 << 13;
        const WEB_TRANSPORT_V1      = 1 << 14;
        const PLAN_V1               = 1 << 15;
        const SWARM_V1              = 1 << 16;
        const PQC_ENVELOPE_V2       = 1 << 17;
        const PLUGIN_V1             = 1 << 18;
        const BLOB_SWARM_V1         = 1 << 19;
        const MARKET_V1             = 1 << 20;
        const AIRGAP_BUNDLE_V1      = 1 << 21;
        const PROXIMITY_V1          = 1 << 22;
        const MORPH_FIDELITY_V1     = 1 << 23;
        const COMPUTE_MESH_V1       = 1 << 24;
        const PIPELINE_INFER_V1     = 1 << 25;
        const IDENTITY_V1           = 1 << 26;
        const PTC_V1                = 1 << 27;
        const QUOTA_POOL_V1         = 1 << 28;
        const SHELL_DRAWER_V1       = 1 << 29;
        const OPENCODE_SYNC_V1      = 1 << 30;
        const COLLAB_LIVE_V1        = 1 << 31;
        const OUTLINER_GRAPH_V1     = 1 << 32;
        const PTC_V2                = 1 << 33;
        const INLINE_EDIT_V1        = 1 << 34;
        const MORPH_FIDELITY_V2     = 1 << 35;
        const OUTLINER_V4_EXT       = 1 << 36;
        const MANDRH_HOST_V1        = 1 << 37;
        const ROAM_PARITY_V1        = 1 << 38;
        const PROTOCOL_WAVE1_V1     = 1 << 39;
        const PROTOCOL_WAVE2_V1     = 1 << 40;
        const REPLAY_TAPE_V2        = 1 << 41;
        const SHADOW_OUTBOX_V1      = 1 << 42;
        const CONTEXT_IR_V1         = 1 << 43;
        const LOCAL_RULES_V1        = 1 << 44;
        const PTY_CURSOR_V1         = 1 << 45;
        const TEAM_SPACES_V1        = 1 << 46;
        const BROWSER_VIEWPORT_V1   = 1 << 47;
        const CHAT_STREAM_V1        = 1 << 48;
        const ASSURANCE_V1          = 1 << 49;
        const SUMMON_DISPATCH_V1    = 1 << 50;
        const WORKFLOW_PARITY_V1    = 1 << 51;
    }
}

/// Official Agent Client Protocol (`agentclientprotocol.com`) integer wire version (`ADR-0035`).
pub const ACP_PROTOCOL_VERSION: u32 = 1;

/// Latest Model Context Protocol wire version negotiated first (`ADR-0035`).
pub const MCP_PROTOCOL_VERSION_LATEST: &str = "2025-11-25";

/// Baseline Model Context Protocol wire version supported as negotiation fallback (`ADR-0035`).
pub const MCP_PROTOCOL_VERSION_FALLBACK: &str = "2025-03-26";

/// Target Language Server Protocol capability version with `3.17` fallback (`ADR-0035`).
pub const LSP_TARGET_VERSION: &str = "3.18";

/// Non-critical extension TLV tag carrying 24 raw bytes (`TraceId(16)` then `SpanId(8)`).
pub const EXT_TAG_TRACE_CTX: u16 = 0x0001;

/// Non-critical extension TLV tag carrying 8 raw little-endian bytes (`u64` request correlation ID).
pub const EXT_TAG_REQ_ID: u16 = 0x0002;

/// Non-critical extension TLV tag identifying an offline `.srx-depot/` bundle session (`ADR-0017`).
pub const EXT_TAG_OFFLINE_DEPOT_ID: u16 = 0x0003;

/// Non-critical extension TLV tag identifying an orthogonal BLE 5 proximity session (`ADR-0018`).
pub const EXT_TAG_PROXIMITY_SESSION: u16 = 0x0004;

/// Non-critical extension TLV tag identifying a compute-mesh job context (`design/mesh.md`).
pub const EXT_TAG_MESH_JOB_CTX: u16 = 0x0005;

/// Non-critical extension TLV tag carrying 40 raw bytes (`srx_id[32]` then `vault_epoch: u64` LE).
pub const EXT_TAG_IDENTITY_CTX: u16 = 0x0006;

/// Non-critical extension TLV tag identifying a Mandrh host attestation quote (`ADR-0033`).
pub const EXT_TAG_MANDRH_ATTEST: u16 = 0x0007;

/// Extension TLV tag carrying per-approval taint provenance (`SRX-ASSURE-03`).
pub const EXT_TAG_ASSURANCE_CARD: u16 = 0x0008;

/// Non-critical extension TLV tag carrying a length-prefixed UTF-8 capability token list (`ADR-0040`).
pub const EXT_TAG_CAP_EXT_V2: u16 = 0x0009;

/// Non-critical extension TLV tag carrying validated raw PNG bytes (`<= 2 MiB`) for `CMD_VIEWPORT_FRAME_PULL`.
pub const EXT_TAG_VIEWPORT_PNG: u16 = 0x000A;

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for proof-carrying review units (`RFC-A`).
pub const EXT_CAP_REVIEW_PROOF_V1: &str = "review_proof_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for cross-repo contracts (`RFC-B`).
pub const EXT_CAP_CONTRACTS_V1: &str = "contracts_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for incident reproducers (`RFC-C1`).
pub const EXT_CAP_REPRO_V1: &str = "repro_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for lexicographic HAVO and taste priors (`RFC-H1`).
pub const EXT_CAP_HAVO_V1: &str = "havo_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for edge ingress and scheduled grants (`ADR-0046`).
pub const EXT_CAP_EDGE_INGRESS_V1: &str = "edge_ingress_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for stateful runtime twins (`RFC-C2`).
pub const EXT_CAP_TWIN_V1: &str = "twin_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for speculative drafts (`RFC-H1B`).
pub const EXT_CAP_SPECULATE_V1: &str = "speculate_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for `Lane 1` checker lifecycle and gated OCC (`RFC-H1C`).
pub const EXT_CAP_CHECKER_LIB_V1: &str = "checker_lib_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for zero-config offline host discovery (`design/autodetect.md`).
pub const EXT_CAP_HOST_DISCOVERY_V1: &str = "host_discovery_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for opt-in offline session usage rollups (`design/autodetect.md`).
pub const EXT_CAP_HOST_USAGE_ROLLUP_V1: &str = "host_usage_rollup_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for reply grounding,
/// typed presentations, condition restarts, memoized PTC replay, and `ToolWhy` (`design/grounding.md`).
pub const EXT_CAP_GROUNDING_V1: &str = "grounding_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for delegated policy envelopes (`RFC-H2`).
pub const EXT_CAP_DELEGATED_POLICY_V1: &str = "delegated_policy_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for cross-company A2A contracts (`RFC-H2`).
pub const EXT_CAP_A2A_CONTRACT_V1: &str = "a2a_contract_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for off-box evolution and LoRA (`RFC-H3`).
pub const EXT_CAP_EVOLUTION_V1: &str = "evolution_v1";

/// UTF-8 capability token negotiated inside `EXT_TAG_CAP_EXT_V2` for quarantined external spatial XR peers (`Prangri ADR-0021`, `P-06 §4`).
pub const EXT_CAP_XR_PEER_V1: &str = "xr_peer_v1";

/// Maximum number of capability tokens inside one `EXT_TAG_CAP_EXT_V2` payload.
pub const CAP_EXT_V2_MAX_TOKENS: usize = 64;

/// Maximum encoded byte length of one `EXT_TAG_CAP_EXT_V2` payload (`4 KiB`).
pub const CAP_EXT_V2_MAX_BYTES: usize = 4 * 1024;

/// Encodes up to [`CAP_EXT_V2_MAX_TOKENS`] non-empty UTF-8 tokens into an `EXT_TAG_CAP_EXT_V2` payload.
pub fn encode_cap_ext_v2(tokens: &[&str]) -> Result<alloc::vec::Vec<u8>, ProtoError> {
    if tokens.len() > CAP_EXT_V2_MAX_TOKENS {
        return Err(ProtoError::Codec(alloc::format!(
            "CAP_EXT_V2 token count {} exceeds max {CAP_EXT_V2_MAX_TOKENS}",
            tokens.len()
        )));
    }
    let mut out = alloc::vec::Vec::with_capacity(2);
    let count = u16::try_from(tokens.len())
        .map_err(|_| ProtoError::Codec(String::from("CAP_EXT_V2 token count overflow")))?;
    out.extend_from_slice(&count.to_le_bytes());
    for token in tokens {
        if token.is_empty() || token.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(ProtoError::Codec(String::from(
                "CAP_EXT_V2 token must be non-empty and free of ASCII control characters",
            )));
        }
        let len = u16::try_from(token.len())
            .map_err(|_| ProtoError::Codec(String::from("CAP_EXT_V2 token length overflow")))?;
        let next_len = out.len().saturating_add(2).saturating_add(token.len());
        if next_len > CAP_EXT_V2_MAX_BYTES {
            return Err(ProtoError::FrameTooLarge {
                len: next_len,
                cap: CAP_EXT_V2_MAX_BYTES,
            });
        }
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(token.as_bytes());
    }
    Ok(out)
}

/// Decodes a length-prefixed UTF-8 token list from an `EXT_TAG_CAP_EXT_V2` payload.
pub fn decode_cap_ext_v2(raw: &[u8]) -> Result<alloc::vec::Vec<String>, ProtoError> {
    if raw.len() > CAP_EXT_V2_MAX_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: raw.len(),
            cap: CAP_EXT_V2_MAX_BYTES,
        });
    }
    if raw.len() < 2 {
        return Err(ProtoError::Codec(String::from(
            "CAP_EXT_V2 payload truncated before token count",
        )));
    }
    let count = usize::from(u16::from_le_bytes([raw[0], raw[1]]));
    if count > CAP_EXT_V2_MAX_TOKENS {
        return Err(ProtoError::Codec(alloc::format!(
            "CAP_EXT_V2 token count {count} exceeds max {CAP_EXT_V2_MAX_TOKENS}"
        )));
    }
    let mut pos = 2usize;
    let mut out = alloc::vec::Vec::with_capacity(count);
    for _ in 0..count {
        if raw.len().saturating_sub(pos) < 2 {
            return Err(ProtoError::Codec(String::from(
                "CAP_EXT_V2 payload truncated before token length",
            )));
        }
        let len = usize::from(u16::from_le_bytes([raw[pos], raw[pos + 1]]));
        pos += 2;
        if raw.len().saturating_sub(pos) < len {
            return Err(ProtoError::Codec(String::from(
                "CAP_EXT_V2 payload truncated inside token bytes",
            )));
        }
        let slice = &raw[pos..pos + len];
        pos += len;
        let token = core::str::from_utf8(slice)
            .map_err(|_| ProtoError::Codec(String::from("CAP_EXT_V2 token is not valid UTF-8")))?;
        if token.is_empty() || token.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(ProtoError::Codec(String::from(
                "CAP_EXT_V2 token must be non-empty and free of ASCII control characters",
            )));
        }
        out.push(String::from(token));
    }
    if pos != raw.len() {
        return Err(ProtoError::Codec(String::from(
            "CAP_EXT_V2 payload contains trailing bytes",
        )));
    }
    Ok(out)
}

/// Typed exit code emitted when a job or turn ends in `AvailabilityHold` (`specs/compute.md`).
pub const HOLD_EXIT_CODE: i32 = 75;

/// Maximum grammar constraint payload size in bytes (`4 KiB`).
pub const MAX_GRAMMAR_BYTES: usize = 4096;

/// Maximum raw UTF-8 prompt payload size accepted on local worker IPC (`4 MiB`).
pub const MAX_WORKER_PROMPT_BYTES: usize = 4 * 1024 * 1024;

/// Partitioned `RpcEnvelope::kind` constants (`0x0000..=0x0FFF`).
pub mod rpc_kind {
    pub const CMD_OPEN_VIEWPORT_SHM: u16 = 0x000A;
    pub const CMD_REBIND_VIEWPORT_SHM: u16 = 0x000B;
    pub const CMD_ADOPT_HANDOVER: u16 = 0x000C;
    // Note: `daemon_rpc.rs` reserves `0x0010..=0x005F` for core daemon, worktree, orchestration, PTY, and pairing RPCs.
    // Note: `daemon_rpc.rs` reserves `0x0060..=0x006F` for schedule, browser, usage, customization, and session-fork RPCs.
    // Note: `daemon_rpc.rs` reserves `0x0070..=0x007F` for subagent, `/learn`, audit export, and diag bundle RPCs.
    // Note: `daemon_rpc.rs` reserves `0x0080..=0x009F` for OpenCode chat, session, inbox, revert, pin-sync, diff-comment, signed-approval, push, voice, auth-ref, and remote-machine RPCs.
    // Note: `daemon_rpc.rs` reserves `0x00A0..=0x00AF` for T3-parity Thread Hub, prompt queue, handoff, and turn checkpoint RPCs.
    // Note: `daemon_rpc.rs` reserves `0x00B0..=0x00B2` for stateless editor open broker and protected-save audit RPCs.
    // Note: `daemon_rpc.rs` reserves `0x00B3..=0x00B6` for OrgMdm quorum overlay, freeze, and rotation RPCs.
    // Note: `daemon_rpc.rs` reserves `0x00B7` for `CMD_POLICY_BUNDLE_RELOAD`.
    // Note: `daemon_rpc.rs` reserves `0x00B8..=0x00BF` for Zed Delta provenance RPCs.
    // Note: `daemon_rpc.rs` reserves `0x00C0..=0x00C1` for IDE state and passive VS Code import preview.
    // Note: `daemon_rpc.rs` reserves `0x00C2..=0x00CD` for Wave 3 shell drawer, file, diff, media, task, and webview RPCs.
    // Note: `daemon_rpc.rs` reserves `0x00CE..=0x00CF` for OpenCode push subscription and P-256 device-approval checks.
    // Note: `daemon_rpc.rs` reserves `0x00D0..=0x00D4` for live collaboration worker RPCs (`CapFlags::COLLAB_LIVE_V1 = 1 << 31`).
    // Note: `daemon_rpc.rs` reserves `0x00D5..=0x00D7` for Cedar-gated inline edit RPCs (`CapFlags::INLINE_EDIT_V1 = 1 << 34`).
    // Note: `daemon_rpc.rs` reserves `0x00D8` for `CMD_MEDIA_RENDER_PREVIEW`.
    // Note: `roam.rs` reserves `0x00D9..=0x00EE` for Pi Roam parity RPCs (`CapFlags::ROAM_PARITY_V1 = 1 << 38`).
    // Note: `daemon_rpc.rs` reserves `0x00EF..=0x00F0` for Design Mode overlay and sourcemap RPCs.
    // Note: `daemon_rpc.rs` reserves `0x00F3` for `CMD_CHAT_BACKEND_LIST` (`CapFlags::CHAT_STREAM_V1 = 1 << 48`) and `0x0350..=0x0353` for chat-agent worker RPCs.
    // Note: `daemon_rpc.rs` reserves `0x00F4..=0x00F6` for deep-link ingress and palette summon (`CapFlags::SUMMON_DISPATCH_V1 = 1 << 50`).
    // Note: `daemon_rpc.rs` reserves `0x00F7..=0x00FC` for host editor daily-loop RPCs.
    pub const CMD_CHAT_BACKEND_LIST: u16 = crate::daemon_rpc::CMD_CHAT_BACKEND_LIST;
    pub const CMD_PALETTE_SUMMON: u16 = crate::daemon_rpc::CMD_PALETTE_SUMMON;
    pub const CMD_DEEP_LINK_DISPATCH: u16 = crate::daemon_rpc::CMD_DEEP_LINK_DISPATCH;
    pub const CMD_PALETTE_QUERY: u16 = crate::daemon_rpc::CMD_PALETTE_QUERY;
    pub const CMD_ROAM_PLACE_LIST: u16 = crate::roam::CMD_ROAM_PLACE_LIST;
    pub const CMD_ROAM_PLACE_UPSERT: u16 = crate::roam::CMD_ROAM_PLACE_UPSERT;
    pub const CMD_ROAM_THING_UPSERT: u16 = crate::roam::CMD_ROAM_THING_UPSERT;
    pub const CMD_ROAM_ROLE_SET: u16 = crate::roam::CMD_ROAM_ROLE_SET;
    pub const CMD_ROAM_INVITE_CREATE: u16 = crate::roam::CMD_ROAM_INVITE_CREATE;
    pub const CMD_ROAM_INVITE_REVOKE: u16 = crate::roam::CMD_ROAM_INVITE_REVOKE;
    pub const CMD_ROAM_INVITE_LIST: u16 = crate::roam::CMD_ROAM_INVITE_LIST;
    pub const CMD_ROAM_PRESENCE_SYNC: u16 = crate::roam::CMD_ROAM_PRESENCE_SYNC;
    pub const CMD_ROAM_READ_MARK: u16 = crate::roam::CMD_ROAM_READ_MARK;
    pub const CMD_ROAM_INBOX_LIST: u16 = crate::roam::CMD_ROAM_INBOX_LIST;
    pub const CMD_ROAM_INBOX_RESPOND: u16 = crate::roam::CMD_ROAM_INBOX_RESPOND;
    pub const CMD_ROAM_STEPS_INFO: u16 = crate::roam::CMD_ROAM_STEPS_INFO;
    pub const CMD_ROAM_CANVAS_OP: u16 = crate::roam::CMD_ROAM_CANVAS_OP;
    pub const CMD_ROAM_HANDOFF_RESET: u16 = crate::roam::CMD_ROAM_HANDOFF_RESET;
    pub const CMD_ROAM_SEARCH_MESSAGES: u16 = crate::roam::CMD_ROAM_SEARCH_MESSAGES;
    pub const CMD_ROAM_ONBOARDING_SYNC: u16 = crate::roam::CMD_ROAM_ONBOARDING_SYNC;
    pub const CMD_ROAM_PLUGIN_LIST: u16 = crate::roam::CMD_ROAM_PLUGIN_LIST;
    pub const CMD_ROAM_PLUGIN_TOGGLE: u16 = crate::roam::CMD_ROAM_PLUGIN_TOGGLE;
    pub const CMD_ROAM_PLUGIN_APPLY: u16 = crate::roam::CMD_ROAM_PLUGIN_APPLY;
    pub const CMD_ROAM_DOCS_READ: u16 = crate::roam::CMD_ROAM_DOCS_READ;
    pub const CMD_ROAM_PLACE_MOVE: u16 = crate::roam::CMD_ROAM_PLACE_MOVE;
    pub const CMD_ROAM_PLACE_ARCHIVE: u16 = crate::roam::CMD_ROAM_PLACE_ARCHIVE;
    pub const CMD_EDITOR_OPEN: u16 = crate::daemon_rpc::CMD_EDITOR_OPEN;
    pub const CMD_EDITOR_WAIT_EVENT: u16 = crate::daemon_rpc::CMD_EDITOR_WAIT_EVENT;
    pub const CMD_EDITOR_AUDIT_SAVE: u16 = crate::daemon_rpc::CMD_EDITOR_AUDIT_SAVE;
    pub const CMD_EDITOR_APPLY: u16 = crate::daemon_rpc::CMD_EDITOR_APPLY;
    pub const CMD_EDITOR_SAVE: u16 = crate::daemon_rpc::CMD_EDITOR_SAVE;
    pub const CMD_EDITOR_UNDO: u16 = crate::daemon_rpc::CMD_EDITOR_UNDO;
    pub const CMD_EDITOR_REVIEW: u16 = crate::daemon_rpc::CMD_EDITOR_REVIEW;
    pub const CMD_EDITOR_COMMIT: u16 = crate::daemon_rpc::CMD_EDITOR_COMMIT;
    pub const CMD_EDITOR_CHUNK: u16 = crate::daemon_rpc::CMD_EDITOR_CHUNK;
    pub const CMD_ORG_MDM_RELOAD: u16 = crate::daemon_rpc::CMD_ORG_MDM_RELOAD;
    pub const CMD_ORG_FREEZE: u16 = crate::daemon_rpc::CMD_ORG_FREEZE;
    pub const CMD_ORG_FREEZE_CLEAR: u16 = crate::daemon_rpc::CMD_ORG_FREEZE_CLEAR;
    pub const CMD_ORG_QUORUM_ROTATE: u16 = crate::daemon_rpc::CMD_ORG_QUORUM_ROTATE;
    pub const CMD_POLICY_BUNDLE_RELOAD: u16 = crate::daemon_rpc::CMD_POLICY_BUNDLE_RELOAD;
    pub const CMD_IDE_STATE: u16 = crate::daemon_rpc::CMD_IDE_STATE;
    pub const CMD_IDE_IMPORT_VSCODE: u16 = crate::daemon_rpc::CMD_IDE_IMPORT_VSCODE;
    pub const CMD_WORKSPACE_FILE_LIST: u16 = crate::daemon_rpc::CMD_WORKSPACE_FILE_LIST;
    pub const CMD_WORKSPACE_FILE_READ: u16 = crate::daemon_rpc::CMD_WORKSPACE_FILE_READ;
    pub const CMD_WORKTREE_DIFF_SUMMARY: u16 = crate::daemon_rpc::CMD_WORKTREE_DIFF_SUMMARY;
    pub const CMD_WORKTREE_DIFF_FILE: u16 = crate::daemon_rpc::CMD_WORKTREE_DIFF_FILE;
    pub const CMD_BROWSER_RESIZE: u16 = crate::daemon_rpc::CMD_BROWSER_RESIZE;
    pub const CMD_BROWSER_INPUT: u16 = crate::daemon_rpc::CMD_BROWSER_INPUT;
    pub const CMD_BROWSER_HISTORY: u16 = crate::daemon_rpc::CMD_BROWSER_HISTORY;
    pub const CMD_SESSION_READ_V2: u16 = crate::daemon_rpc::CMD_SESSION_READ_V2;
    pub const CMD_BROWSER_CLOSE: u16 = crate::daemon_rpc::CMD_BROWSER_CLOSE;
    pub const CMD_MEDIA_STAT_RANGE: u16 = crate::daemon_rpc::CMD_MEDIA_STAT_RANGE;
    pub const CMD_BG_TASKS_SUMMARY: u16 = crate::daemon_rpc::CMD_BG_TASKS_SUMMARY;
    pub const CMD_WEBVIEW_HEALTH: u16 = crate::daemon_rpc::CMD_WEBVIEW_HEALTH;
    pub const CMD_WEBVIEW_RESTART: u16 = crate::daemon_rpc::CMD_WEBVIEW_RESTART;
    pub const CMD_COLLAB_JOIN: u16 = crate::daemon_rpc::CMD_COLLAB_JOIN;
    pub const CMD_COLLAB_LEAVE: u16 = crate::daemon_rpc::CMD_COLLAB_LEAVE;
    pub const CMD_COLLAB_FOLLOW: u16 = crate::daemon_rpc::CMD_COLLAB_FOLLOW;
    pub const CMD_COLLAB_VOICE_STATE: u16 = crate::daemon_rpc::CMD_COLLAB_VOICE_STATE;
    pub const CMD_COLLAB_PEER_CURSORS: u16 = crate::daemon_rpc::CMD_COLLAB_PEER_CURSORS;
    pub const CMD_INLINE_EDIT_START: u16 = crate::daemon_rpc::CMD_INLINE_EDIT_START;
    pub const CMD_INLINE_EDIT_CHUNK: u16 = crate::daemon_rpc::CMD_INLINE_EDIT_CHUNK;
    pub const CMD_INLINE_EDIT_CANCEL: u16 = crate::daemon_rpc::CMD_INLINE_EDIT_CANCEL;
    pub const CMD_DESIGN_OVERLAY_STATE: u16 = crate::daemon_rpc::CMD_DESIGN_OVERLAY_STATE;
    pub const CMD_DESIGN_SOURCEMAP_RESOLVE: u16 = crate::daemon_rpc::CMD_DESIGN_SOURCEMAP_RESOLVE;
    pub const CMD_COLLAB_P2P_INFO: u16 = crate::daemon_rpc::CMD_COLLAB_P2P_INFO;
    pub const CMD_COLLAB_ADD_PEER: u16 = crate::daemon_rpc::CMD_COLLAB_ADD_PEER;

    pub const PROJECT_ACTIVITY_START: u16 = 0x0110;
    pub const PROJECT_ACTIVITY_END: u16 = 0x0113;
    pub const TAB_REF_RESOLVE: u16 = 0x0120;
    pub const PLAN_LIST: u16 = 0x0130;
    pub const PLAN_GET: u16 = 0x0131;
    pub const PLAN_MUTATE: u16 = 0x0132;
    pub const PLAN_PROPOSE: u16 = 0x0133;
    pub const PLAN_DISPATCH: u16 = 0x0134;
    pub const PLAN_SYNC: u16 = 0x0135;
    pub const PLAN_DELTA: u16 = 0x0136;
    pub const PLAN_PROPOSE_APPLY: u16 = 0x0137;
    pub const SWARM_WORK_DISPATCH: u16 = 0x0138;
    pub const SWARM_LOOP_START: u16 = 0x0139;
    pub const SWARM_EVENT_SUBSCRIBE: u16 = 0x013A;
    pub const SWARM_EVENT_PUSH: u16 = 0x013B;

    // Multica v0.19.0 solo workflow parity RPCs (`ADR-0044`, `CapFlags::WORKFLOW_PARITY_V1 = 1 << 51`).
    pub const CMD_DAEMON_DRAIN_RELOAD: u16 = 0x0140;
    pub const CMD_WAKEUP_UPSERT: u16 = 0x0141;
    pub const CMD_WAKEUP_LIST: u16 = 0x0142;
    pub const CMD_WAKEUP_DELETE: u16 = 0x0143;
    pub const CMD_WAKEUP_EXPLAIN: u16 = 0x0144;
    pub const CMD_AUTOPILOT_EXPLAIN: u16 = 0x0145;
    pub const CMD_ENV_CONTROL: u16 = 0x0146;
    pub const CMD_DIFF_COMMENT_SEND: u16 = 0x0147;

    // Edge ingress, scheduled grants, and managed CLI catalog RPCs (`ADR-0046`, `EXT_CAP_EDGE_INGRESS_V1`).
    pub const EDGE_INGRESS_RANGE_START: u16 = 0x0148;
    pub const EDGE_INGRESS_RANGE_END: u16 = 0x0151;
    pub const CMD_GRANT_MINT: u16 = 0x0148;
    pub const CMD_GRANT_LIST: u16 = 0x0149;
    pub const CMD_GRANT_REVOKE: u16 = 0x014A;
    pub const CMD_GRANT_EXPLAIN: u16 = 0x014B;
    pub const CMD_EDGE_ENDPOINT_UPSERT: u16 = 0x014C;
    pub const CMD_EDGE_ENDPOINT_LIST: u16 = 0x014D;
    pub const CMD_EDGE_ENDPOINT_DELETE: u16 = 0x014E;
    pub const CMD_CLI_CATALOG_STATUS: u16 = 0x014F;
    pub const CMD_GRANT_RESERVE: u16 = 0x0150;
    pub const CMD_GRANT_SETTLE: u16 = 0x0151;
    // Fenced session pivot RPCs (`#1488`).
    pub const CMD_SESSION_PIVOT: u16 = 0x0152;
    pub const CMD_SESSION_PIVOT_STATUS: u16 = 0x0153;
    pub const CMD_SESSION_OSC7501: u16 = 0x0154;
    pub const CMD_CONFINEMENT_ACK_RECORD: u16 = 0x0155;

    pub const POLICY_RANGE_START: u16 = 0x0200;
    pub const PREVIEW_PROXY_START: u16 = 0x0210;
    pub const PREVIEW_PROXY_END: u16 = 0x0217;

    pub const AGENT_RANGE_START: u16 = 0x0300;
    // Local-first inference, resource leases, and worker supervision (`0x0310..=0x0328`).
    pub const CMD_LEASE_REQUEST: u16 = 0x0310;
    pub const CMD_LEASE_RELEASE: u16 = 0x0311;
    pub const CMD_LEASE_STATUS: u16 = 0x0312;
    pub const CMD_PRESSURE_UPDATE: u16 = 0x0313;
    pub const CMD_LLM_POOL_SYNC: u16 = 0x0314;
    pub const CMD_AUDIT_ENVELOPE: u16 = 0x0315;
    pub const CMD_BUILD_STATE: u16 = 0x0316;
    pub const CMD_LLM_INFER: u16 = 0x0317;
    pub const CMD_LLM_STATUS: u16 = 0x0318;
    pub const CMD_LLM_ROUTE_EXPLAIN: u16 = 0x0319;
    pub const CMD_LLM_MODEL_IMPORT: u16 = 0x031A;
    pub const CMD_LLM_RESET_QUARANTINE: u16 = 0x031B;
    pub const CMD_LLM_ROLLBACK: u16 = 0x031C;
    pub const CMD_LLM_DOCTOR_LOCAL: u16 = 0x031D;
    pub const CMD_LLM_REGISTER: u16 = 0x031E;
    // Phase 2 worker pipe commands (`srxd::sup` <-> `srx-llm-local`).
    pub const CMD_WORKER_INFER: u16 = 0x031F;
    pub const CMD_WORKER_CANCEL: u16 = 0x0320;
    pub const CMD_WORKER_LEASE_REVOKE: u16 = 0x0321;
    pub const CMD_WORKER_HEADROOM: u16 = 0x0322;
    pub const CMD_WORKER_LOAD: u16 = 0x0323;
    // `srxd` supervision commands (`SocketPlane::Worker` only) and stream cancel.
    pub const CMD_SUP_SPAWN_LLAMA: u16 = 0x0324;
    pub const CMD_SUP_STOP_WORKER: u16 = 0x0325;
    pub const CMD_SUP_VERIFY_PORT: u16 = 0x0326;
    pub const CMD_SUP_SPAWN_LOCAL: u16 = 0x0327;
    pub const CMD_LLM_CANCEL: u16 = 0x0328;
    // UI adaptive fidelity pressure push and Phase-B effects yield (`0x0329..=0x032B`).
    pub const CMD_UI_PRESSURE_SUBSCRIBE: u16 = 0x0329;
    pub const CMD_UI_PRESSURE_PUSH: u16 = 0x032A;
    pub const CMD_UI_EFFECTS_YIELD: u16 = 0x032B;
    // Quota tracking and multi-account pool RPCs (`CapFlags::QUOTA_POOL_V1`, `0x032C..=0x032F`).
    pub const CMD_QUOTA_SUMMARY: u16 = 0x032C;
    pub const CMD_POOL_STATUS: u16 = 0x032D;
    pub const CMD_POOL_ACTION: u16 = 0x032E;
    pub const CMD_LLM_POOL_HYDRATE: u16 = 0x032F;
    /// Writes one `spend_reservations` transition for `srx-llm` (`Worker` llm serve or `Admin`).
    pub const CMD_LLM_SPEND: u16 = 0x0380;
    // Zero-config offline host discovery RPCs (`EXT_CAP_HOST_DISCOVERY_V1`, `0x0381..=0x0382`).
    pub const CMD_HOST_DISCOVERY_STATUS: u16 = crate::discovery::CMD_HOST_DISCOVERY_STATUS;
    pub const CMD_CONFIG_EXPLAIN: u16 = crate::discovery::CMD_CONFIG_EXPLAIN;
    // Opt-in offline session usage rollup RPC (`EXT_CAP_HOST_USAGE_ROLLUP_V1`, `0x0383`).
    pub const CMD_HOST_USAGE_ROLLUP: u16 = crate::discovery::CMD_HOST_USAGE_ROLLUP;
    // Reply grounding, typed inspector, condition restarts, memoized PTC replay, and wire view (`EXT_CAP_GROUNDING_V1`, `0x0384..=0x0389`).
    pub const CMD_REPLY_GROUND_CHECK: u16 = crate::grounding::CMD_REPLY_GROUND_CHECK;
    pub const CMD_AGENT_INSPECT: u16 = crate::grounding::CMD_AGENT_INSPECT;
    pub const CMD_TURN_CONDITION_LIST: u16 = crate::grounding::CMD_TURN_CONDITION_LIST;
    pub const CMD_TURN_RESTART_INVOKE: u16 = crate::grounding::CMD_TURN_RESTART_INVOKE;
    pub const CMD_PTC_REPLAY_RUN: u16 = crate::grounding::CMD_PTC_REPLAY_RUN;
    pub const CMD_SESSION_SHOW_REQUEST: u16 = crate::grounding::CMD_SESSION_SHOW_REQUEST;
    // Programmatic Tool Calling (`Code Mode`, `FF-039`, `0x0330..=0x0339`).
    pub const CMD_PTC_RUN: u16 = crate::ptc::CMD_PTC_RUN;
    pub const CMD_PTC_RESUME: u16 = crate::ptc::CMD_PTC_RESUME;
    pub const CMD_PTC_CANCEL: u16 = crate::ptc::CMD_PTC_CANCEL;
    pub const CMD_PTC_STATUS: u16 = crate::ptc::CMD_PTC_STATUS;
    pub const CMD_PTC_WORKER_START: u16 = crate::ptc::CMD_PTC_WORKER_START;
    pub const CMD_PTC_WORKER_BATCH_REQ: u16 = crate::ptc::CMD_PTC_WORKER_BATCH_REQ;
    pub const CMD_PTC_WORKER_BATCH_REP: u16 = crate::ptc::CMD_PTC_WORKER_BATCH_REP;
    pub const CMD_PTC_WORKER_DONE: u16 = crate::ptc::CMD_PTC_WORKER_DONE;
    pub const CMD_PTC_WORKER_CANCEL: u16 = crate::ptc::CMD_PTC_WORKER_CANCEL;
    pub const CMD_MCP_SEARCH: u16 = crate::ptc::CMD_MCP_SEARCH;
    pub const CMD_MCP_STATUS: u16 = crate::daemon_rpc::CMD_MCP_STATUS;
    pub const CMD_MCP_PROBE: u16 = crate::daemon_rpc::CMD_MCP_PROBE;
    pub const CMD_MCP_GRANT: u16 = crate::daemon_rpc::CMD_MCP_GRANT;
    pub const CMD_MCP_REVOKE: u16 = crate::daemon_rpc::CMD_MCP_REVOKE;
    pub const CMD_MCP_GRANTS_LIST: u16 = crate::daemon_rpc::CMD_MCP_GRANTS_LIST;
    pub const CMD_MCP_CALL: u16 = crate::daemon_rpc::CMD_MCP_CALL;
    // Extended MCP `2025-11-25` RPCs (`CapFlags::PROTOCOL_WAVE1_V1`, `0x0346..=0x034F`, `ADR-0035`).
    pub const MCP_EXT_RANGE_START: u16 = 0x0346;
    pub const MCP_EXT_RANGE_END: u16 = 0x034F;
    pub const CMD_CHAT_WORKER_REGISTER: u16 = crate::daemon_rpc::CMD_CHAT_WORKER_REGISTER;
    pub const CMD_CHAT_WORKER_TURN_START: u16 = crate::daemon_rpc::CMD_CHAT_WORKER_TURN_START;
    pub const CMD_CHAT_WORKER_CANCEL: u16 = crate::daemon_rpc::CMD_CHAT_WORKER_CANCEL;
    pub const CMD_CHAT_WORKER_EVENT: u16 = crate::daemon_rpc::CMD_CHAT_WORKER_EVENT;
    // Live ACP turn, cancel, and permission RPCs (`0x0355..=0x036F`, avoiding `0x0350..=0x0354`).
    pub const ACP_RANGE_START: u16 = 0x0355;
    pub const ACP_RANGE_END: u16 = 0x036F;
    pub const CMD_PROTOCOL_SURFACE_GET: u16 = crate::protocols::CMD_PROTOCOL_SURFACE_GET;
    pub const CMD_PROTOCOL_SURFACE_INGEST: u16 = crate::protocols::CMD_PROTOCOL_SURFACE_INGEST;
    pub const CMD_PROTOCOL_SURFACE_CLEAR_LSP: u16 =
        crate::protocols::CMD_PROTOCOL_SURFACE_CLEAR_LSP;
    pub const CMD_INTERACTION_ENQUEUE: u16 = crate::protocols::CMD_INTERACTION_ENQUEUE;
    pub const CMD_INTERACTION_LIST: u16 = crate::protocols::CMD_INTERACTION_LIST;
    pub const CMD_INTERACTION_DECIDE: u16 = crate::protocols::CMD_INTERACTION_DECIDE;
    // Live DAP debug worker RPCs (`CapFlags::PROTOCOL_WAVE2_V1`, `0x0370..=0x037F`, `ADR-0035`).
    pub const DAP_RANGE_START: u16 = 0x0370;
    pub const DAP_RANGE_END: u16 = 0x037F;
    pub const CMD_DAP_START: u16 = crate::daemon_rpc::CMD_DAP_START;
    pub const CMD_DAP_SET_BREAKPOINTS: u16 = crate::daemon_rpc::CMD_DAP_SET_BREAKPOINTS;
    pub const CMD_DAP_STEP: u16 = crate::daemon_rpc::CMD_DAP_STEP;
    pub const CMD_DAP_STACK_TRACE: u16 = crate::daemon_rpc::CMD_DAP_STACK_TRACE;
    pub const CMD_DAP_VARIABLES: u16 = crate::daemon_rpc::CMD_DAP_VARIABLES;
    pub const CMD_DAP_EVALUATE: u16 = crate::daemon_rpc::CMD_DAP_EVALUATE;
    pub const CMD_DAP_STOP: u16 = crate::daemon_rpc::CMD_DAP_STOP;
    pub const CMD_DAP_WORKER_ERROR: u16 = crate::daemon_rpc::CMD_DAP_WORKER_ERROR;
    pub const PROVENANCE_START: u16 = 0x0410;
    pub const VCS_TIMELINE_START: u16 = 0x0412;
    pub const VCS_STACK_START: u16 = 0x0420;
    pub const REFINERY_START: u16 = 0x0430;
    pub const DIFF_START: u16 = 0x0501;
    pub const THREAD_START: u16 = 0x0601;
    pub const PTY_START: u16 = 0x0701;
    pub const INDEX_RANGE_START: u16 = 0x0800;
    pub const CMD_INDEX_STATUS: u16 = crate::daemon_rpc::CMD_INDEX_STATUS;
    // Outliner Core and lazy `srx-index serve` graph RPCs (`CapFlags::OUTLINER_GRAPH_V1`, `0x0810..=0x0817`; `CapFlags::OUTLINER_V4_EXT`, `0x0818..=0x081F`; `0x0820..=0x082F` reserved).
    pub const CMD_GRAPH_STATUS: u16 = crate::daemon_rpc::CMD_GRAPH_STATUS;
    pub const CMD_GRAPH_REINDEX_PATH: u16 = crate::daemon_rpc::CMD_GRAPH_REINDEX_PATH;
    pub const CMD_GRAPH_PAGE_LIST: u16 = crate::daemon_rpc::CMD_GRAPH_PAGE_LIST;
    pub const CMD_GRAPH_BACKLINKS: u16 = crate::daemon_rpc::CMD_GRAPH_BACKLINKS;
    pub const CMD_GRAPH_RESOLVE_REF: u16 = crate::daemon_rpc::CMD_GRAPH_RESOLVE_REF;
    pub const CMD_GRAPH_QUERY: u16 = crate::daemon_rpc::CMD_GRAPH_QUERY;
    pub const CMD_GRAPH_NEIGHBORS: u16 = crate::daemon_rpc::CMD_GRAPH_NEIGHBORS;
    pub const CMD_OUTLINER_PATCH_FILE: u16 = crate::daemon_rpc::CMD_OUTLINER_PATCH_FILE;
    pub const CMD_GRAPH_DATALOG_QUERY: u16 = crate::daemon_rpc::CMD_GRAPH_DATALOG_QUERY;
    pub const CMD_SRS_DUE_LIST: u16 = crate::daemon_rpc::CMD_SRS_DUE_LIST;
    pub const CMD_SRS_RECORD_REVIEW: u16 = crate::daemon_rpc::CMD_SRS_RECORD_REVIEW;
    pub const CMD_GRAPH_FORCE_LAYOUT: u16 = crate::daemon_rpc::CMD_GRAPH_FORCE_LAYOUT;
    pub const CMD_WHITEBOARD_LOAD: u16 = crate::daemon_rpc::CMD_WHITEBOARD_LOAD;
    pub const CMD_WHITEBOARD_PATCH: u16 = crate::daemon_rpc::CMD_WHITEBOARD_PATCH;
    pub const CMD_PDF_ANNOTATION_LIST: u16 = crate::daemon_rpc::CMD_PDF_ANNOTATION_LIST;
    pub const CMD_PDF_ANNOTATION_UPSERT: u16 = crate::daemon_rpc::CMD_PDF_ANNOTATION_UPSERT;
    pub const CMD_OUTLINER_RENAME_PAGE: u16 = crate::daemon_rpc::CMD_OUTLINER_RENAME_PAGE;
    pub const CMD_OUTLINER_DELETE_PAGE: u16 = crate::daemon_rpc::CMD_OUTLINER_DELETE_PAGE;
    // Async LSP `3.18`/`3.17` RPCs (`0x0830..=0x083F`, avoiding Outliner Core `0x0810..=0x082F`, `ADR-0035`).
    pub const LSP_RANGE_START: u16 = 0x0830;
    pub const LSP_RANGE_END: u16 = 0x083F;
    pub const CMD_LSP_START: u16 = crate::daemon_rpc::CMD_LSP_START;
    pub const CMD_LSP_DID_OPEN: u16 = crate::daemon_rpc::CMD_LSP_DID_OPEN;
    pub const CMD_LSP_DID_CHANGE: u16 = crate::daemon_rpc::CMD_LSP_DID_CHANGE;
    pub const CMD_LSP_HOVER: u16 = crate::daemon_rpc::CMD_LSP_HOVER;
    pub const CMD_LSP_DEFINITION: u16 = crate::daemon_rpc::CMD_LSP_DEFINITION;
    pub const CMD_LSP_COMPLETION: u16 = crate::daemon_rpc::CMD_LSP_COMPLETION;
    pub const CMD_LSP_DIAGNOSTICS: u16 = crate::daemon_rpc::CMD_LSP_DIAGNOSTICS;
    pub const CMD_LSP_CODE_ACTIONS: u16 = crate::daemon_rpc::CMD_LSP_CODE_ACTIONS;
    pub const CMD_LSP_DOC_SYMBOLS: u16 = crate::daemon_rpc::CMD_LSP_DOC_SYMBOLS;
    pub const CMD_LSP_FORMAT: u16 = crate::daemon_rpc::CMD_LSP_FORMAT;
    pub const CMD_LSP_STOP: u16 = crate::daemon_rpc::CMD_LSP_STOP;
    pub const CMD_LSP_REFERENCES: u16 = crate::daemon_rpc::CMD_LSP_REFERENCES;
    pub const CMD_LSP_RENAME: u16 = crate::daemon_rpc::CMD_LSP_RENAME;
    pub const CMD_LSP_SIGNATURE_HELP: u16 = crate::daemon_rpc::CMD_LSP_SIGNATURE_HELP;
    pub const CMD_LSP_INLAY_HINTS: u16 = crate::daemon_rpc::CMD_LSP_INLAY_HINTS;
    pub const CMD_LSP_WORKSPACE_SYMBOLS: u16 = crate::daemon_rpc::CMD_LSP_WORKSPACE_SYMBOLS;
    // SCIP symbol graph RPCs (`0x0840..=0x084F`, `ADR-0035`).
    pub const SCIP_RANGE_START: u16 = 0x0840;
    pub const SCIP_RANGE_END: u16 = 0x084F;
    pub const VERIFY_RANGE_START: u16 = 0x0900;
    pub const CMD_VERIFY_SELF_TEST: u16 = crate::daemon_rpc::CMD_VERIFY_SELF_TEST;
    pub const CMD_VERIFY_STATUS: u16 = crate::daemon_rpc::CMD_VERIFY_STATUS;
    // Opt-in telemetry, OTLP/HTTP JSON, and SARIF RPCs (`0x0930..=0x093F`, `ADR-0035`).
    pub const TELEMETRY_RANGE_START: u16 = 0x0930;
    pub const TELEMETRY_RANGE_END: u16 = 0x093F;
    pub const COLLAB_START: u16 = 0x0A01;
    // Zero-RF air-gap offline bundle operations (`ADR-0017`, `0x0A02..=0x0A08`).
    pub const CMD_BUNDLE_EXPORT: u16 = 0x0A02;
    pub const CMD_BUNDLE_IMPORT: u16 = 0x0A03;
    pub const CMD_BUNDLE_INSPECT: u16 = 0x0A04;
    pub const CMD_BUNDLE_PROMOTE: u16 = 0x0A05;
    pub const CMD_BUNDLE_DISCARD: u16 = 0x0A06;
    pub const CMD_DEPOT_SYNC: u16 = 0x0A07;
    pub const CMD_DOCTOR_AIRGAP: u16 = 0x0A08;
    // Orthogonal BLE 5 proximity mesh operations (`ADR-0018`, `0x0A09..=0x0A0E`).
    pub const CMD_PROXIMITY_ENABLE: u16 = 0x0A09;
    pub const CMD_PROXIMITY_DISABLE: u16 = 0x0A0A;
    pub const CMD_PROXIMITY_STATUS: u16 = 0x0A0B;
    pub const CMD_PROXIMITY_ENQUEUE: u16 = 0x0A0C;
    pub const CMD_PROXIMITY_PAIR: u16 = 0x0A0D;
    pub const CMD_PROXIMITY_WORKER_SYNC: u16 = 0x0A0E;
    // Content-verified blob and torrent distribution (`ADR-0016`, `0x0A10..=0x0A1A`).
    pub const CMD_BLOB_IMPORT: u16 = 0x0A10;
    pub const CMD_BLOB_EXPORT: u16 = 0x0A11;
    pub const CMD_BLOB_FETCH: u16 = 0x0A12;
    pub const CMD_BLOB_SEED: u16 = 0x0A13;
    pub const CMD_BLOB_STATUS: u16 = 0x0A14;
    pub const CMD_BLOB_STOP: u16 = 0x0A15;
    pub const CMD_BLOB_EXPLAIN: u16 = 0x0A16;
    pub const CMD_BLOB_WORKER_FETCH: u16 = 0x0A17;
    pub const CMD_BLOB_WORKER_SEED: u16 = 0x0A18;
    pub const CMD_BLOB_WORKER_PROGRESS: u16 = 0x0A19;
    pub const CMD_BLOB_WORKER_SOFT_UNLOAD: u16 = 0x0A1A;
    // Live collaboration worker-plane pipe IPC (`0x0A1B..=0x0A1D`).
    pub const CMD_COLLAB_WORKER_CURSOR_UPSERT: u16 = 0x0A1B;
    pub const CMD_COLLAB_WORKER_PEER_FOLLOW: u16 = 0x0A1C;
    pub const CMD_COLLAB_WORKER_ERROR: u16 = 0x0A1D;
    pub const CMD_COLLAB_WORKER_P2P_INFO: u16 = 0x0A1E;
    pub const CMD_COLLAB_WORKER_ADD_PEER: u16 = 0x0A1F;
    pub const VOICE_START: u16 = 0x0A20;
    // Quarantined external spatial XR peer RPCs (`Prangri ADR-0021`, `EXT_CAP_XR_PEER_V1`, `0x0A30..=0x0A32`).
    pub const XR_PEER_RANGE_START: u16 = 0x0A30;
    pub const CMD_XR_SCENE_DELTA_GET: u16 = 0x0A30;
    pub const CMD_XR_INTENT_STAGE: u16 = 0x0A31;
    pub const CMD_XR_INTENT_LIST: u16 = 0x0A32;
    pub const XR_PEER_RANGE_END: u16 = 0x0A32;
    // Decentralized compute and inference mesh (`design/mesh.md`, `0x0B00..=0x0B0F`).
    pub const CMD_MESH_ENABLE: u16 = 0x0B00;
    pub const CMD_MESH_DISABLE: u16 = 0x0B01;
    pub const CMD_MESH_STATUS: u16 = 0x0B02;
    pub const CMD_MESH_PAUSE: u16 = 0x0B03;
    pub const CMD_MESH_EVICT: u16 = 0x0B04;
    pub const CMD_MESH_EXPLAIN: u16 = 0x0B05;
    pub const CMD_MESH_DIAG: u16 = 0x0B06;
    pub const CMD_MESH_PROBE_PEERS: u16 = 0x0B07;
    pub const CMD_MESH_TRY_RESERVE: u16 = 0x0B08;
    pub const CMD_MESH_CANCEL_LEASE: u16 = 0x0B09;
    pub const CMD_MESH_SUBMIT_JOB: u16 = 0x0B0A;
    pub const CMD_MESH_STREAM_INFER: u16 = 0x0B0B;
    pub const CMD_MESH_VERIFY_STAGED_BLOB: u16 = 0x0B0C;
    pub const CMD_MESH_LIST_PEERS: u16 = 0x0B0D;
    pub const CMD_MESH_UPDATE_PEER_TRUST: u16 = 0x0B0E;
    pub const CMD_MESH_HEARTBEAT: u16 = 0x0B0F;
    // 0x0BE0..=0x0BFF reserved for srx-dream and RFC-H1B speculative drafts (`EXT_CAP_SPECULATE_V1`).
    pub const DREAM_START: u16 = 0x0BE0;
    pub const CMD_SPECULATE_DRAFT_LIST: u16 = 0x0BE0;
    pub const CMD_SPECULATE_DRAFT_OPEN: u16 = 0x0BE1;
    pub const CMD_SPECULATE_DRAFT_DISCARD: u16 = 0x0BE2;
    pub const CMD_SPECULATE_FREEZE: u16 = 0x0BE3;
    // Off-box GPU LoRA adaptation and non-widening evolution (`RFC-H3`, `EXT_CAP_EVOLUTION_V1`, `0x0BE4..=0x0BE9`).
    pub const EVOLUTION_RANGE_START: u16 = 0x0BE4;
    pub const CMD_LORA_JOB_SUBMIT: u16 = 0x0BE4;
    pub const CMD_LORA_ADAPTER_LIST: u16 = 0x0BE5;
    pub const CMD_LORA_ADAPTER_PROMOTE: u16 = 0x0BE6;
    pub const CMD_EVOLUTION_CANDIDATE_LIST: u16 = 0x0BE7;
    pub const CMD_EVOLUTION_CANDIDATE_PROMOTE: u16 = 0x0BE8;
    pub const CMD_EVOLUTION_FREEZE: u16 = 0x0BE9;
    pub const EVOLUTION_RANGE_END: u16 = 0x0BE9;
    // 0x0BEA..=0x0BFF reserved.
    pub const DESIGN_RANGE_START: u16 = 0x0C00;
    pub const PAIR_START: u16 = 0x0D01;
    pub const APPROVAL_START: u16 = 0x0D10;
    pub const HANDOFF_START: u16 = 0x0D20;
    pub const STYLUS_START: u16 = 0x0D30;
    pub const WEB_SHARE_START: u16 = 0x0D40;
    pub const TV_START: u16 = 0x0D50;
    pub const PUSH_START: u16 = 0x0D60;
    pub const CMD_RELAY_STATUS: u16 = crate::daemon_rpc::CMD_RELAY_STATUS;
    pub const CMD_RELAY_PROBE: u16 = crate::daemon_rpc::CMD_RELAY_PROBE;
    // Mandrh Agentic OS host substrate RPCs (`ADR-0033`, `CapFlags::MANDRH_HOST_V1 = 1 << 37`, `0x0D90..=0x0D9F`).
    pub const MANDRH_RANGE_START: u16 = 0x0D90;
    pub const CMD_MN_HOST_STATUS: u16 = 0x0D90;
    pub const CMD_MN_WORLD_FORK: u16 = 0x0D91;
    pub const CMD_MN_WORLD_COMMIT: u16 = 0x0D92;
    pub const CMD_MN_WORLD_ABORT: u16 = 0x0D93;
    pub const CMD_MN_ATTEST_QUOTE: u16 = 0x0D94;
    pub const CMD_MN_UKI_STATUS: u16 = 0x0D95;
    pub const CMD_MN_UKI_BLESS: u16 = 0x0D96;
    pub const CMD_MN_HOST_STATUS_V2: u16 = 0x0D97;
    pub const CMD_MN_WORLD_FORK_V2: u16 = 0x0D98;
    // Stateful runtime twin RPCs (`RFC-C2`, `EXT_CAP_TWIN_V1`, `0x0D99..=0x0D9C`).
    pub const CMD_MN_TWIN_SPAWN: u16 = 0x0D99;
    pub const CMD_MN_TWIN_REPLAY_STEP: u16 = 0x0D9A;
    pub const CMD_MN_TWIN_SNAPSHOT_DIFF: u16 = 0x0D9B;
    pub const CMD_MN_TWIN_TEARDOWN: u16 = 0x0D9C;
    // 0x0D9D..=0x0D9F reserved.
    pub const MANDRH_RANGE_END: u16 = 0x0D9F;
    // Split-tier browser takeover & Mandrh viewport RPCs (`ADR-0037`, `CapFlags::BROWSER_VIEWPORT_V1 = 1 << 47`, `0x0DA0..=0x0DAF`).
    pub const VIEWPORT_RANGE_START: u16 = 0x0DA0;
    pub const CMD_VIEWPORT_SESSION_OPEN: u16 = 0x0DA0;
    pub const CMD_VIEWPORT_FRAME_PULL: u16 = 0x0DA1;
    pub const CMD_VIEWPORT_INPUT_SEND: u16 = 0x0DA2;
    pub const CMD_VIEWPORT_TAKEOVER_REQUEST: u16 = 0x0DA3;
    pub const CMD_VIEWPORT_TAKEOVER_RESUME: u16 = 0x0DA4;
    pub const CMD_VIEWPORT_SESSION_CLOSE: u16 = 0x0DA5;
    pub const VIEWPORT_RANGE_END: u16 = 0x0DAF;
    // Verified execution, hybrid context, and local rules RPCs (`ADR-0038`, `CapFlags 1 << 41..=44`, `0x0DB0..=0x0DBF`).
    pub const FRONTIER_RANGE_START: u16 = 0x0DB0;
    pub const CMD_REPLAY_BRANCH_FORK: u16 = 0x0DB0;
    pub const CMD_REPLAY_TAPE_INSPECT: u16 = 0x0DB1;
    pub const CMD_OUTBOX_LIST: u16 = 0x0DB2;
    pub const CMD_OUTBOX_PROMOTE: u16 = 0x0DB3;
    pub const CMD_OUTBOX_DISCARD: u16 = 0x0DB4;
    pub const CMD_CONTEXT_IR_EXPORT: u16 = 0x0DB5;
    pub const CMD_CACHE_EXPLAIN: u16 = 0x0DB6;
    pub const CMD_CACHE_LEASE_PIN: u16 = 0x0DB7;
    pub const CMD_RULE_LIST: u16 = 0x0DB8;
    pub const CMD_RULE_INSPECT: u16 = 0x0DB9;
    pub const CMD_RULE_PROMOTE: u16 = 0x0DBA;
    pub const CMD_RULE_QUARANTINE: u16 = 0x0DBB;
    // Causal incident reproducers and counterfactual shadow-corpus replay (`RFC-C1`, `0x0DBC..=0x0DBF`).
    pub const CMD_REPRO_BUNDLE_INGEST: u16 = 0x0DBC;
    pub const CMD_REPRO_RUN_OFFLINE: u16 = 0x0DBD;
    pub const CMD_REPRO_INSPECT: u16 = 0x0DBE;
    pub const CMD_REPRO_SHADOW_REPLAY: u16 = 0x0DBF;
    pub const FRONTIER_RANGE_END: u16 = 0x0DBF;
    // Multi-principal team Spaces RPCs (`ADR-0036`, `CapFlags::TEAM_SPACES_V1 = 1 << 46`, `0x0DC0..=0x0DCF`).
    pub const TEAM_SPACES_RANGE_START: u16 = 0x0DC0;
    pub const CMD_SPACE_CREATE: u16 = 0x0DC0;
    pub const CMD_SPACE_LIST: u16 = 0x0DC1;
    pub const CMD_SPACE_DAG_APPEND: u16 = 0x0DC2;
    pub const CMD_SPACE_DAG_SYNC: u16 = 0x0DC3;
    pub const CMD_SPACE_ROTATE_EPOCH: u16 = 0x0DC4;
    pub const CMD_SPACE_ROLE_GRANT: u16 = 0x0DC5;
    pub const CMD_SPACE_MEMBER_REMOVE: u16 = 0x0DC6;
    pub const CMD_SPACE_APPROVAL_EDIT_CONFIRM: u16 = 0x0DC7;
    pub const TEAM_SPACES_RANGE_END: u16 = 0x0DCF;
    // ReviewUnit, receipt fetch, eval runner, and peer client telemetry RPCs (`ADR-0040`, `0x0DD0..=0x0DDF`).
    pub const REVIEW_RANGE_START: u16 = 0x0DD0;
    pub const CMD_REVIEW_UNIT_GET: u16 = 0x0DD0;
    pub const CMD_REVIEW_UNIT_LIST: u16 = 0x0DD1;
    pub const CMD_REVIEW_DISMISS_FEEDBACK: u16 = 0x0DD2;
    pub const CMD_REVIEW_CONFLICTS_CHECK: u16 = 0x0DD3;
    pub const CMD_RECEIPT_FETCH: u16 = 0x0DD4;
    pub const CMD_EVAL_RUN_START: u16 = 0x0DD5;
    pub const CMD_EVAL_RUN_STATUS: u16 = 0x0DD6;
    pub const CMD_EVAL_RUN_COMPARE: u16 = 0x0DD7;
    pub const CMD_CLIENT_TELEMETRY_PUSH: u16 = 0x0DD8;
    // Proof-carrying ReviewUnit RPCs (`RFC-A`, `design/review.md`).
    pub const CMD_REVIEW_PROOF_GET: u16 = 0x0DD9;
    pub const CMD_REVIEW_DECIDE: u16 = 0x0DDA;
    pub const CMD_REVIEW_FREEZE_AUTOCLEAR: u16 = 0x0DDB;
    // 0x0DDC intentionally unassigned; bounded WalkthroughPayload returns inline in 0x0DD9.
    pub const CMD_REVIEW_QUEUE_STATUS: u16 = 0x0DDD;
    // 0x0DDE..=0x0DDF reserved.
    pub const REVIEW_RANGE_END: u16 = 0x0DDF;
    // Two-way SDLC connector RPCs (`ADR-0040`, `0x0DE0..=0x0DEF`).
    pub const SDLC_RANGE_START: u16 = 0x0DE0;
    pub const CMD_SDLC_CONNECTOR_STATUS: u16 = 0x0DE0;
    pub const CMD_SDLC_WEBHOOK_INGEST: u16 = 0x0DE1;
    pub const CMD_SDLC_ISSUE_SYNC: u16 = 0x0DE2;
    pub const CMD_SDLC_RECEIPT_POST: u16 = 0x0DE3;
    pub const CMD_SDLC_CURSOR_RESET: u16 = 0x0DE4;
    // Cross-repo contracts and Expand-Migrate-Contract DAG RPCs (`RFC-B`, `0x0DE5..=0x0DEA`).
    pub const CMD_CONTRACT_BATCH_CREATE: u16 = 0x0DE5;
    pub const CMD_CONTRACT_BATCH_GET: u16 = 0x0DE6;
    pub const CMD_CONTRACT_BATCH_LIST: u16 = 0x0DE7;
    pub const CMD_CONTRACT_BATCH_VERIFY: u16 = 0x0DE8;
    pub const CMD_CONTRACT_BATCH_ADVANCE: u16 = 0x0DE9;
    pub const CMD_CONTRACT_BATCH_REVERT: u16 = 0x0DEA;
    // 0x0DEB..=0x0DEF reserved.
    pub const SDLC_RANGE_END: u16 = 0x0DEF;
    // Lexicographic HAVO, taste priors, and escape recording RPCs (`RFC-H1`, `EXT_CAP_HAVO_V1`, `0x0DF0..=0x0DF5`).
    pub const HAVO_RANGE_START: u16 = 0x0DF0;
    pub const CMD_HAVO_SUMMARY_GET: u16 = 0x0DF0;
    pub const CMD_HAVO_SAMPLE_REPORT: u16 = 0x0DF1;
    pub const CMD_TASTE_PRIOR_LIST: u16 = 0x0DF2;
    pub const CMD_TASTE_EVENT_RECORD: u16 = 0x0DF3;
    pub const CMD_TASTE_PRIOR_MUTATE: u16 = 0x0DF4;
    pub const CMD_HAVO_ESCAPE_RECORD: u16 = 0x0DF5;
    pub const HAVO_RANGE_END: u16 = 0x0DF5;
    // `Lane 1` `.wasm` checker lifecycle and contention-gated symbol OCC (`RFC-H1C`, `EXT_CAP_CHECKER_LIB_V1`, `0x0DF6..=0x0DF8`).
    pub const CHECKER_RANGE_START: u16 = 0x0DF6;
    pub const CMD_CHECKER_LIB_LIST: u16 = 0x0DF6;
    pub const CMD_CHECKER_LIB_MUTATE: u16 = 0x0DF7;
    pub const CMD_SYMBOL_LEASE_STATUS: u16 = 0x0DF8;
    pub const CHECKER_RANGE_END: u16 = 0x0DF8;
    // Delegated policy envelopes, ratification queues, and A2A contracts (`RFC-H2`, `0x0DF9..=0x0DFF`).
    pub const ENVELOPE_RANGE_START: u16 = 0x0DF9;
    pub const CMD_DELEGATED_ENVELOPE_MINT: u16 = 0x0DF9;
    pub const CMD_DELEGATED_ENVELOPE_LIST: u16 = 0x0DFA;
    pub const CMD_DELEGATED_ENVELOPE_DRY_RUN: u16 = 0x0DFB;
    pub const CMD_DELEGATED_ENVELOPE_REVOKE: u16 = 0x0DFC;
    pub const CMD_RATIFY_PROPOSAL_LIST: u16 = 0x0DFD;
    pub const CMD_RATIFY_PROPOSAL_DECIDE: u16 = 0x0DFE;
    pub const CMD_A2A_NEGOTIATION_STEP: u16 = 0x0DFF;
    pub const ENVELOPE_RANGE_END: u16 = 0x0DFF;
    pub const DRIVE_RANGE_START: u16 = 0x0E00;
    pub const DRIVE_RANGE_END: u16 = 0x0EFF;
    // Unified plugin ecosystem (`ADR-0015`, `FF-169`, `0x0F00..=0x0FFF`).
    pub const PLUGIN_RANGE_START: u16 = 0x0F00;
    pub const PLUGIN_LIST: u16 = 0x0F01;
    pub const PLUGIN_INSTALL: u16 = 0x0F02;
    pub const PLUGIN_ENABLE: u16 = 0x0F03;
    pub const PLUGIN_DISABLE: u16 = 0x0F04;
    pub const PLUGIN_REMOVE: u16 = 0x0F05;
    pub const PLUGIN_APPROVE: u16 = 0x0F06;
    pub const PLUGIN_REVOKE: u16 = 0x0F07;
    pub const PLUGIN_EXPLAIN: u16 = 0x0F08;
    pub const PLUGIN_STATE_PUSH: u16 = 0x0F09;
    pub const PLUGIN_UI_SLOT_PATCH: u16 = 0x0F0A;
    pub const PLUGIN_UI_SLOT_LIST: u16 = 0x0F0B;
    pub const PLUGIN_CRL_GOSSIP_INGEST: u16 = 0x0F0C;
    pub const PLUGIN_UI_SLOT_ACTION: u16 = 0x0F0D;
    // Federated marketplace catalog RPCs (`FF-173`, subrange `0x0F80..=0x0F9F`).
    pub const MARKET_RANGE_START: u16 = 0x0F80;
    pub const MARKET_SEARCH: u16 = 0x0F81;
    pub const MARKET_SHARD_LIST: u16 = 0x0F82;
    pub const MARKET_RANGE_END: u16 = 0x0F9F;
    pub const PLUGIN_RANGE_END: u16 = 0x0FFF;
}

#[cfg(test)]
mod mandrh_reservation_tests {
    use super::{CapFlags, EXT_TAG_MANDRH_ATTEST, rpc_kind};

    #[test]
    fn mandrh_wire_constants_are_disjoint_from_existing_ranges() {
        assert_eq!(CapFlags::MANDRH_HOST_V1.bits(), 1 << 37);
        assert_eq!(EXT_TAG_MANDRH_ATTEST, 0x0007);
        assert_eq!(rpc_kind::MANDRH_RANGE_START, 0x0D90);
        assert_eq!(rpc_kind::MANDRH_RANGE_END, 0x0D9F);
        const {
            assert!(rpc_kind::MANDRH_RANGE_START > rpc_kind::PUSH_START);
            assert!(rpc_kind::MANDRH_RANGE_START > 0x0D8F);
            assert!(rpc_kind::MANDRH_RANGE_END < rpc_kind::DRIVE_RANGE_START);
        };
        let ops = [
            rpc_kind::CMD_MN_HOST_STATUS,
            rpc_kind::CMD_MN_WORLD_FORK,
            rpc_kind::CMD_MN_WORLD_COMMIT,
            rpc_kind::CMD_MN_WORLD_ABORT,
            rpc_kind::CMD_MN_ATTEST_QUOTE,
            rpc_kind::CMD_MN_UKI_STATUS,
            rpc_kind::CMD_MN_UKI_BLESS,
            rpc_kind::CMD_MN_HOST_STATUS_V2,
            rpc_kind::CMD_MN_WORLD_FORK_V2,
        ];
        for (i, &op) in ops.iter().enumerate() {
            assert!((rpc_kind::MANDRH_RANGE_START..=rpc_kind::MANDRH_RANGE_END).contains(&op));
            for &other in &ops[i + 1..] {
                assert_ne!(op, other);
            }
        }
    }

    #[test]
    fn protocols_wave_wire_constants_are_disjoint() {
        assert_eq!(CapFlags::PROTOCOL_WAVE1_V1.bits(), 1 << 39);
        assert_eq!(CapFlags::PROTOCOL_WAVE2_V1.bits(), 1 << 40);
        assert!(!CapFlags::PROTOCOL_WAVE1_V1.intersects(CapFlags::ROAM_PARITY_V1));
        assert!(!CapFlags::PROTOCOL_WAVE2_V1.intersects(CapFlags::PROTOCOL_WAVE1_V1));
        const {
            assert!(rpc_kind::MCP_EXT_RANGE_START > rpc_kind::CMD_MCP_CALL);
            assert!(rpc_kind::MCP_EXT_RANGE_END < 0x0350);
            assert!(rpc_kind::ACP_RANGE_START > 0x0354);
            assert!(rpc_kind::ACP_RANGE_END < rpc_kind::DAP_RANGE_START);
            assert!(rpc_kind::DAP_RANGE_END < rpc_kind::PROVENANCE_START);
            assert!(rpc_kind::LSP_RANGE_START > 0x082F);
            assert!(rpc_kind::LSP_RANGE_END < rpc_kind::SCIP_RANGE_START);
            assert!(rpc_kind::SCIP_RANGE_END < rpc_kind::VERIFY_RANGE_START);
            assert!(rpc_kind::TELEMETRY_RANGE_START > rpc_kind::CMD_VERIFY_STATUS);
            assert!(rpc_kind::TELEMETRY_RANGE_END < rpc_kind::COLLAB_START);
        };
        let surface_ops = [
            rpc_kind::CMD_PROTOCOL_SURFACE_GET,
            rpc_kind::CMD_PROTOCOL_SURFACE_INGEST,
            rpc_kind::CMD_PROTOCOL_SURFACE_CLEAR_LSP,
            rpc_kind::CMD_INTERACTION_ENQUEUE,
            rpc_kind::CMD_INTERACTION_LIST,
            rpc_kind::CMD_INTERACTION_DECIDE,
        ];
        for (i, &op) in surface_ops.iter().enumerate() {
            assert!((rpc_kind::ACP_RANGE_START..=rpc_kind::ACP_RANGE_END).contains(&op));
            for &other in &surface_ops[i + 1..] {
                assert_ne!(op, other);
            }
        }
    }

    #[test]
    fn team_spaces_wire_constants_are_disjoint() {
        assert_eq!(CapFlags::TEAM_SPACES_V1.bits(), 1 << 46);
        assert!(!CapFlags::TEAM_SPACES_V1.intersects(CapFlags::PTY_CURSOR_V1));
        assert!((CapFlags::TEAM_SPACES_V1.bits() & (0b1111u64 << 41)) == 0);
        assert_eq!(rpc_kind::TEAM_SPACES_RANGE_START, 0x0DC0);
        assert_eq!(rpc_kind::TEAM_SPACES_RANGE_END, 0x0DCF);
        const {
            assert!(rpc_kind::TEAM_SPACES_RANGE_START > rpc_kind::MANDRH_RANGE_END);
            assert!(rpc_kind::TEAM_SPACES_RANGE_END < rpc_kind::DRIVE_RANGE_START);
        };
        let ops = [
            rpc_kind::CMD_SPACE_CREATE,
            rpc_kind::CMD_SPACE_LIST,
            rpc_kind::CMD_SPACE_DAG_APPEND,
            rpc_kind::CMD_SPACE_DAG_SYNC,
            rpc_kind::CMD_SPACE_ROTATE_EPOCH,
            rpc_kind::CMD_SPACE_ROLE_GRANT,
            rpc_kind::CMD_SPACE_MEMBER_REMOVE,
            rpc_kind::CMD_SPACE_APPROVAL_EDIT_CONFIRM,
        ];
        for (i, &op) in ops.iter().enumerate() {
            assert!(
                (rpc_kind::TEAM_SPACES_RANGE_START..=rpc_kind::TEAM_SPACES_RANGE_END).contains(&op)
            );
            for &other in &ops[i + 1..] {
                assert_ne!(op, other);
            }
        }
    }

    #[test]
    fn browser_viewport_wire_constants_are_disjoint() {
        assert_eq!(CapFlags::BROWSER_VIEWPORT_V1.bits(), 1 << 47);
        assert!(!CapFlags::BROWSER_VIEWPORT_V1.intersects(CapFlags::TEAM_SPACES_V1));
        assert!(!CapFlags::BROWSER_VIEWPORT_V1.intersects(CapFlags::PTY_CURSOR_V1));
        assert!((CapFlags::BROWSER_VIEWPORT_V1.bits() & (0b1111u64 << 41)) == 0);
        assert_eq!(rpc_kind::VIEWPORT_RANGE_START, 0x0DA0);
        assert_eq!(rpc_kind::VIEWPORT_RANGE_END, 0x0DAF);
        const {
            assert!(rpc_kind::VIEWPORT_RANGE_START > rpc_kind::MANDRH_RANGE_END);
            assert!(rpc_kind::VIEWPORT_RANGE_END < rpc_kind::TEAM_SPACES_RANGE_START);
        };
        let ops = [
            rpc_kind::CMD_VIEWPORT_SESSION_OPEN,
            rpc_kind::CMD_VIEWPORT_FRAME_PULL,
            rpc_kind::CMD_VIEWPORT_INPUT_SEND,
            rpc_kind::CMD_VIEWPORT_TAKEOVER_REQUEST,
            rpc_kind::CMD_VIEWPORT_TAKEOVER_RESUME,
            rpc_kind::CMD_VIEWPORT_SESSION_CLOSE,
        ];
        for (i, &op) in ops.iter().enumerate() {
            assert!((rpc_kind::VIEWPORT_RANGE_START..=rpc_kind::VIEWPORT_RANGE_END).contains(&op));
            for &other in &ops[i + 1..] {
                assert_ne!(op, other);
            }
        }
    }

    #[test]
    fn frontier_wire_constants_are_disjoint() {
        assert_eq!(CapFlags::REPLAY_TAPE_V2.bits(), 1 << 41);
        assert_eq!(CapFlags::SHADOW_OUTBOX_V1.bits(), 1 << 42);
        assert_eq!(CapFlags::CONTEXT_IR_V1.bits(), 1 << 43);
        assert_eq!(CapFlags::LOCAL_RULES_V1.bits(), 1 << 44);
        let mask = CapFlags::REPLAY_TAPE_V2
            | CapFlags::SHADOW_OUTBOX_V1
            | CapFlags::CONTEXT_IR_V1
            | CapFlags::LOCAL_RULES_V1;
        assert_eq!(mask.bits(), 0b1111u64 << 41);
        assert!(!mask.intersects(CapFlags::PROTOCOL_WAVE2_V1));
        assert!(!mask.intersects(CapFlags::PTY_CURSOR_V1));
        assert!(!mask.intersects(CapFlags::TEAM_SPACES_V1));
        assert!(!mask.intersects(CapFlags::BROWSER_VIEWPORT_V1));
        assert_eq!(rpc_kind::FRONTIER_RANGE_START, 0x0DB0);
        assert_eq!(rpc_kind::FRONTIER_RANGE_END, 0x0DBF);
        const {
            assert!(rpc_kind::FRONTIER_RANGE_START > rpc_kind::VIEWPORT_RANGE_END);
            assert!(rpc_kind::FRONTIER_RANGE_END < rpc_kind::TEAM_SPACES_RANGE_START);
        };
        let ops = [
            rpc_kind::CMD_REPLAY_BRANCH_FORK,
            rpc_kind::CMD_REPLAY_TAPE_INSPECT,
            rpc_kind::CMD_OUTBOX_LIST,
            rpc_kind::CMD_OUTBOX_PROMOTE,
            rpc_kind::CMD_OUTBOX_DISCARD,
            rpc_kind::CMD_CONTEXT_IR_EXPORT,
            rpc_kind::CMD_CACHE_EXPLAIN,
            rpc_kind::CMD_CACHE_LEASE_PIN,
            rpc_kind::CMD_RULE_LIST,
            rpc_kind::CMD_RULE_INSPECT,
            rpc_kind::CMD_RULE_PROMOTE,
            rpc_kind::CMD_RULE_QUARANTINE,
            rpc_kind::CMD_REPRO_BUNDLE_INGEST,
            rpc_kind::CMD_REPRO_RUN_OFFLINE,
            rpc_kind::CMD_REPRO_INSPECT,
            rpc_kind::CMD_REPRO_SHADOW_REPLAY,
        ];
        for (i, &op) in ops.iter().enumerate() {
            assert!((rpc_kind::FRONTIER_RANGE_START..=rpc_kind::FRONTIER_RANGE_END).contains(&op));
            for &other in &ops[i + 1..] {
                assert_ne!(op, other);
            }
        }
    }

    #[test]
    fn capflags_assurance_v1_bit_49() {
        assert_eq!(CapFlags::ASSURANCE_V1.bits(), 1u64 << 49);
        assert!(!CapFlags::ASSURANCE_V1.intersects(CapFlags::CHAT_STREAM_V1));
        assert!(!CapFlags::ASSURANCE_V1.intersects(CapFlags::BROWSER_VIEWPORT_V1));
        assert!(!CapFlags::ASSURANCE_V1.intersects(CapFlags::INLINE_EDIT_V1));
        assert!(!CapFlags::ASSURANCE_V1.intersects(CapFlags::COLLAB_LIVE_V1));
    }

    #[test]
    fn ext_cap_host_discovery_v1_and_opcodes() -> Result<(), super::ProtoError> {
        assert_eq!(CapFlags::all().bits() & (!0u64 << 52), 0);
        let encoded = super::encode_cap_ext_v2(&[
            super::EXT_CAP_HOST_DISCOVERY_V1,
            super::EXT_CAP_HOST_USAGE_ROLLUP_V1,
        ])?;
        let decoded = super::decode_cap_ext_v2(&encoded)?;
        assert_eq!(
            decoded,
            alloc::vec![
                alloc::string::String::from("host_discovery_v1"),
                alloc::string::String::from("host_usage_rollup_v1"),
            ]
        );

        assert_eq!(rpc_kind::CMD_HOST_DISCOVERY_STATUS, 0x0381);
        assert_eq!(rpc_kind::CMD_CONFIG_EXPLAIN, 0x0382);
        assert_eq!(rpc_kind::CMD_HOST_USAGE_ROLLUP, 0x0383);
        assert_ne!(rpc_kind::CMD_HOST_DISCOVERY_STATUS, rpc_kind::CMD_LLM_SPEND);
        assert_ne!(rpc_kind::CMD_CONFIG_EXPLAIN, rpc_kind::CMD_LLM_SPEND);
        assert_ne!(rpc_kind::CMD_HOST_USAGE_ROLLUP, rpc_kind::CMD_LLM_SPEND);
        assert!(
            !(rpc_kind::ACP_RANGE_START..=rpc_kind::ACP_RANGE_END)
                .contains(&rpc_kind::CMD_HOST_USAGE_ROLLUP)
        );
        assert!(
            !(rpc_kind::DAP_RANGE_START..=rpc_kind::DAP_RANGE_END)
                .contains(&rpc_kind::CMD_HOST_USAGE_ROLLUP)
        );
        assert!(
            !(rpc_kind::ACP_RANGE_START..=rpc_kind::ACP_RANGE_END)
                .contains(&rpc_kind::CMD_HOST_DISCOVERY_STATUS)
        );
        assert!(
            !(rpc_kind::DAP_RANGE_START..=rpc_kind::DAP_RANGE_END)
                .contains(&rpc_kind::CMD_HOST_DISCOVERY_STATUS)
        );
        assert!(
            !(rpc_kind::ACP_RANGE_START..=rpc_kind::ACP_RANGE_END)
                .contains(&rpc_kind::CMD_CONFIG_EXPLAIN)
        );
        assert!(
            !(rpc_kind::DAP_RANGE_START..=rpc_kind::DAP_RANGE_END)
                .contains(&rpc_kind::CMD_CONFIG_EXPLAIN)
        );
        Ok(())
    }

    #[test]
    fn ext_cap_grounding_v1_and_opcodes() -> Result<(), super::ProtoError> {
        let encoded = super::encode_cap_ext_v2(&[super::EXT_CAP_GROUNDING_V1])?;
        let decoded = super::decode_cap_ext_v2(&encoded)?;
        assert_eq!(
            decoded,
            alloc::vec![alloc::string::String::from("grounding_v1")]
        );

        let ops = [
            rpc_kind::CMD_REPLY_GROUND_CHECK,
            rpc_kind::CMD_AGENT_INSPECT,
            rpc_kind::CMD_TURN_CONDITION_LIST,
            rpc_kind::CMD_TURN_RESTART_INVOKE,
            rpc_kind::CMD_PTC_REPLAY_RUN,
            rpc_kind::CMD_SESSION_SHOW_REQUEST,
        ];
        assert_eq!(ops, [0x0384, 0x0385, 0x0386, 0x0387, 0x0388, 0x0389]);
        for op in ops {
            assert_ne!(op, rpc_kind::CMD_LLM_SPEND);
            assert_ne!(op, rpc_kind::CMD_HOST_USAGE_ROLLUP);
            assert!(!(rpc_kind::ACP_RANGE_START..=rpc_kind::ACP_RANGE_END).contains(&op));
            assert!(!(rpc_kind::DAP_RANGE_START..=rpc_kind::DAP_RANGE_END).contains(&op));
        }
        Ok(())
    }

    #[test]
    fn ext_tag_disjoint_across_version_and_codec() {
        use alloc::collections::BTreeSet;
        let tags = [
            super::EXT_TAG_TRACE_CTX,
            super::EXT_TAG_REQ_ID,
            super::EXT_TAG_OFFLINE_DEPOT_ID,
            super::EXT_TAG_PROXIMITY_SESSION,
            super::EXT_TAG_MESH_JOB_CTX,
            super::EXT_TAG_IDENTITY_CTX,
            super::EXT_TAG_MANDRH_ATTEST,
            super::EXT_TAG_ASSURANCE_CARD,
            super::EXT_TAG_CAP_EXT_V2,
            crate::codec::EXT_TAG_TRACE_ID,
            crate::codec::EXT_TAG_PARENT_SPAN_ID,
            crate::codec::EXT_TAG_CAMPAIGN_ID,
            crate::codec::EXT_TAG_RUN_ID,
        ];
        let unique: BTreeSet<u16> = tags.into_iter().collect();
        assert_eq!(unique.len(), 13);
    }
}
