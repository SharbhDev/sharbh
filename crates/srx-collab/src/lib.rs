#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust convergent CRDT workspaces, `SSHSIG`-signed COBs, `BEP 52` Merkle pointers,
//! WAN framing, blind mailboxes, `/teleport` manifests, and `W-13` offline sync replay
//! (`specs/collab.md` §2.2, `FF-105`, `FF-131`).

pub mod bencode;
#[cfg(feature = "proximity-ble")]
pub mod bluez;
#[cfg(feature = "blob-bt")]
pub mod bt;
pub mod cob;
#[cfg(feature = "compute-mesh")]
pub mod compute;
pub mod crdt;
pub mod crl;
#[cfg(feature = "proximity-ble")]
pub mod dtn;
pub mod identity;
#[cfg(feature = "blob-iroh")]
pub mod iroh;
pub mod live;
pub mod mesh;
#[cfg(feature = "proximity-ble")]
pub mod os_leaf;
pub mod plan;
pub mod soak;
pub mod store;
pub mod swarm;
#[cfg(feature = "collab-live")]
pub mod worker;
pub mod x25519;

use serde::{Deserialize, Serialize};
pub use srx_proto::{
    ChangeId, ConflictPolicy, ContentDigest, EgressTier, IdempotencyKey, SessionId,
    VerificationEnvelope,
};
use std::path::Path;
use thiserror::Error;

pub use cob::{
    MAX_COB_PARENTS, MAX_COB_PAYLOAD_BYTES, MAX_REVIEW_BADGES_PER_CHANGE, PeerRegistry,
    SignedCobStore, sign_cob_op, verify_cob_op,
};
pub use crdt::{
    CrdtDeltaFrame, CrdtOp, IDLE_RSS_COMPACT_BYTES, LocalCrdtStore, MAX_BLOCKED_OPS_PER_DOC,
    MAX_CRDT_KEY_BYTES, MAX_CRDT_VALUE_BYTES, MAX_DELTA_FRAME_BYTES, MAX_DELTA_OPS,
    MAX_EXPANSION_RATIO, MAX_OPS_PER_DOC, MAX_PINS, PINS_DOC_ID,
};
pub use crl::{
    CRL_GOSSIP_DOMAIN, MAX_CRL_FUTURE_SKEW_NS, MAX_CRL_GOSSIP_DIGESTS, MAX_CRL_GOSSIP_REVOKED_IDS,
    MAX_CRL_GOSSIP_SIGNER_PINS, MAX_CRL_GOSSIP_TAPS, MAX_CRL_TTL_NS, PluginCrlGossipCache,
    PluginCrlGossipEnvelope, plugin_crl_signing_digest, sign_plugin_crl_gossip,
    verify_plugin_crl_gossip,
};
pub use identity::{
    BIND_INTENT_DOMAIN, DeviceAddPayload, DeviceRevokePayload, FEDERATION_ID_DOMAIN,
    IDLOG_SIGN_DOMAIN, IdLogDagState, IdentityError, MAX_BYOK_SECRET_BYTES, MAX_DEVICE_LABEL_BYTES,
    MAX_IDLOG_ENTRIES, MAX_IDLOG_PARENTS, MAX_IDLOG_PAYLOAD_BYTES, MAX_RECIPIENT_STANZAS,
    MAX_REVOKE_REASON_BYTES, MAX_VAULT_SNAPSHOT_BYTES, MergedDeviceState, RECOVERY_KIT_PREFIX,
    RecoveryKeySetPayload, SRX_ID_DOMAIN, SRX_ID_TEXT_PREFIX, VAULT_DISPLAY_DOC_ID,
    VAULT_HISTORY_CHUNK_DOMAIN, VAULT_HISTORY_MEMORY_DOC_ID, VAULT_PURGE_CHUNK_DOMAIN,
    VAULT_SECRETS_DOC_ID, VAULT_SECURITY_POLICY_DOC_ID, VAULT_WORKSPACE_DOC_ID,
    VAULT_WRITER_DOMAIN, build_recovery_rotation_checklist, build_recovery_rotation_entry,
    canonical_approval_receipt_digest, compute_entry_hash, compute_history_chunk_hash,
    decode_recovery_kit, derive_recovery_x25519_keypair, derive_recovery_xwing_seed,
    derive_root_ed25519_seed, derive_srx_id, encode_recovery_kit, enforce_min_envelope_ver,
    format_srx_id, merge_id_log_dag, parse_and_validate_did_web, parse_srx_id, sign_bind_intent,
    sign_id_log_entry, sign_vault_header, sign_vault_purge_chunk, validate_and_scrub_history_chunk,
    validate_byok_secret_entry, validate_rfc8628_device_auth, verify_bind_intent,
    verify_id_log_entry, verify_oidc_jwt_with_jwks, verify_policy_vault_apply,
    verify_secrets_jit_unwrap, verify_vault_purge_chunk, verify_vault_writer_sig,
};
#[cfg(feature = "identity-sync")]
pub use identity::{
    VaultCipherEnvelope, open_vault_snapshot, seal_vault_snapshot, unwrap_dek_for_recipient,
    wrap_dek_for_recipients,
};
#[cfg(feature = "identity-pqc")]
pub use identity::{
    XWingKeypair, derive_recovery_xwing_keypair, open_vault_snapshot_v2_xwing,
    seal_vault_snapshot_v2_xwing,
};
pub use live::{
    AudioCallParticipant, AudioCallRoom, ChannelChatMessage, CollabChannel, CollabChannelTree,
    FollowModeState, MAX_CALL_PARTICIPANTS, MAX_CHANNEL_DEPTH, MAX_CHANNEL_MEMBERS,
    MAX_CHANNEL_MESSAGES, MAX_COLLAB_CHANNELS, MAX_FOLLOW_PEERS, PeerCursorState,
    reject_zed_cloud_endpoint,
};
pub use mesh::{
    DEFAULT_MAILBOX_TTL_NS, DEFAULT_TRANSFER_TTL_NS, HaveBlobMessage, HaveBlobRateLimiter,
    LocalAvRoomTransport, LocalMeshTransport, MAX_HAVE_BLOB_PEERS, MAX_HAVE_BLOB_PER_MIN,
    MAX_MAILBOX_ENTRIES_PER_PEER, MAX_TRANSFER_TTL_NS, MAX_WAN_FRAME_BYTES, SdpGlareRole,
    SignedSdpOffer, WAN_FRAME_MAGIC, WAN_HEADER_LEN, WAN_PROTO_MAJOR, WAN_PROTO_MINOR, WanFrame,
    resolve_sdp_glare, sign_sdp_offer, sign_transfer_manifest, validate_proxy_url,
    verify_sdp_offer, verify_transfer_manifest,
};
pub use plan::{
    MAX_HOT_PROSE_SHARDS, MAX_PLAN_SHARD_BYTES, MAX_TOTAL_PLAN_SHARDS, PlanCrEdge, PlanCrNode,
    PlanShardIndex,
};
pub use soak::{CollabSoakStats, MAX_COLLAB_SOAK_CYCLES, run_collab_soak_cycles};
pub use store::{
    BlobManifestFileRow, CollabDb, KernelOfflineSyncReplay, MAX_COLLAB_SNAPSHOT_BYTES,
};
pub use swarm::{
    DEFAULT_PIECE_LENGTH, DiscoveryPolicy, LocalBlobSwarm, MAX_MAGNET_URI_BYTES, MAX_PIECE_LENGTH,
    MAX_SWARM_CAS_ENTRIES, MAX_TORRENT_POINTER_BYTES, MIN_PIECE_LENGTH, ParsedMagnetV2,
    blob_manifest_signing_jcs, build_layer_shard_map, check_v2_peer_wire_support,
    compute_bep52_merkle_root, encode_blob_pointer_toml, parse_blob_pointer_toml,
    parse_magnet_v2_uri, sanitize_url_for_audit, sign_blob_pointer_manifest,
    verify_blob_pointer_manifest, verify_layer_shard,
};
#[cfg(feature = "collab-live")]
pub use worker::{
    CollabLiveEngine, CollabPeerOrigin, DEFAULT_WORKER_IDLE_TTL_SECS, MAX_WORKER_IDLE_TTL_SECS,
    MAX_WORKER_SNAPSHOT_BYTES, SignedDeltaEnvelope, authorize_local_exec, filter_ice_candidates,
    sign_delta_frame,
};
pub use x25519::X25519Key;

/// Opaque Ed25519 peer identity mapped to `Cedar` `Srx::Peer` entities.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerIdentity {
    pub node_id: [u8; 32],
    pub device_label: String,
    pub surface: CollabSurfaceKind,
    pub revoked: bool,
}

/// Surface classification for collaboration peers (`specs/collab.md` §2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CollabSurfaceKind {
    CliTui,
    DesktopGui,
    WebWasm,
    MobilePhone,
    Tablet,
    TvKiosk,
    ClusterNode,
}

/// Git-backed Collaborative Object categories (`Plan` subsumes legacy `Issue` and `Board`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CobKind {
    Doc,
    Plan,
    Review,
}

impl CobKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Doc => "Doc",
            Self::Plan => "Plan",
            Self::Review => "Review",
        }
    }

    pub fn from_str_exact(s: &str) -> Result<Self, CollabError> {
        match s {
            "Doc" => Ok(Self::Doc),
            "Plan" => Ok(Self::Plan),
            "Review" => Ok(Self::Review),
            other => Err(CollabError::Transport(format!(
                "invalid cob kind '{}'",
                sanitize_error_token(other)
            ))),
        }
    }
}

/// Signed Collaborative Object operation payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobOp {
    pub kind: CobKind,
    pub object_id: String,
    pub op_id: [u8; 32],
    pub parent_op_ids: Vec<[u8; 32]>,
    pub change_id: Option<ChangeId>,
    pub author_pubkey: [u8; 32],
    pub payload_cbor: Vec<u8>,
    pub payload_digest: ContentDigest,
    pub sshsig_armor: String,
    pub created_ns: i64,
}

/// Compact `BEP 52` pointer stored in `.srx/blobs/<name>.torrent` (`<= 2048` bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPointer {
    pub name: String,
    pub pieces_root_sha256: [u8; 32],
    pub total_bytes: u64,
    pub piece_length: u32,
    pub private_flag: bool,
    pub public_release: bool,
    pub torrent_bytes: Vec<u8>,
}

/// Blind end-to-end encrypted offline mailbox entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxEntry {
    pub recipient_node_id: [u8; 32],
    pub sender_node_id: [u8; 32],
    pub epoch: u64,
    pub seq: u64,
    pub mls_ciphertext: Vec<u8>,
    pub expires_ns: i64,
}

/// Active transport path selected by the mesh router.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportPath {
    DirectQuic,
    SelfHostedIrohRelay,
    BlindTls443Sni,
    LocalLoopback,
    QueuedOffline,
}

/// Cross-surface manifest for `/teleport` and `/handoff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferManifest {
    pub session_id: SessionId,
    pub source_surface: CollabSurfaceKind,
    pub target_surface: CollabSurfaceKind,
    pub change_id: ChangeId,
    pub crdt_version_hex: String,
    pub pty_last_seq_id: u64,
    pub active_doc_id: Option<String>,
    pub call_room_id: Option<String>,
    pub direction: TransferDirection,
    pub issued_ns: i64,
    pub expires_ns: i64,
    pub sshsig_armor: String,
}

/// Direction of a cross-surface transfer manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Teleport,
    Handoff,
}

/// Outbound mutation kind queued in `sync_queue` inside `srx-kernel.db` (`W-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OfflineMutationKind {
    Issue,
    Doc,
    PullRequest,
}

impl OfflineMutationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "Issue",
            Self::Doc => "Doc",
            Self::PullRequest => "PullRequest",
        }
    }
}

/// Convergent CRDT abstraction (`ADR-0002`, `specs/collab.md` §2.2).
pub trait CrdtStore: Send + Sync {
    fn doc_open(&self, doc_id: &str) -> Result<(), CollabError>;
    fn apply_delta(&self, doc_id: &str, bytes: &[u8]) -> Result<(), CollabError>;
    fn export_delta(&self, doc_id: &str, since_version: &[u8]) -> Result<Vec<u8>, CollabError>;
    fn export_shallow_snapshot(
        &self,
        doc_id: &str,
        change_id: ChangeId,
    ) -> Result<Vec<u8>, CollabError>;
    fn export_interop_json(&self, doc_id: &str) -> Result<Vec<u8>, CollabError>;
    fn compact(&self, doc_id: &str, target_rss_bytes: usize) -> Result<usize, CollabError>;
}

/// Signed review/doc/plan COB store referencing canonical `VerificationEnvelope`.
pub trait CobStore: Send + Sync {
    fn append_signed(&self, op: &CobOp) -> Result<(), CollabError>;
    fn list_ops(&self, kind: CobKind, object_id: &str) -> Result<Vec<CobOp>, CollabError>;
    fn verify_chain(&self, kind: CobKind, object_id: &str) -> Result<(), CollabError>;
    fn attach_review_badge(
        &self,
        change_id: ChangeId,
        envelope: &VerificationEnvelope,
    ) -> Result<(), CollabError>;
}

/// Pure-Rust `BEP 52` Merkle-tree swarm trait enforcing `BEP 27` privacy locks.
pub trait BlobSwarm: Send + Sync {
    fn create_pointer(
        &self,
        file_path: &Path,
        public_release: bool,
    ) -> Result<BlobPointer, CollabError>;
    fn validate_pointer(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<(), CollabError>;
    fn fetch_to_cas(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<[u8; 32], CollabError>;
    fn seed_from_cas(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<(), CollabError>;
}

/// Primary mesh transport trait abstracting relay fallback, mailboxes, and `/teleport`.
pub trait MeshTransport: Send + Sync {
    fn connect(&self, peer: &PeerIdentity, tier: EgressTier) -> Result<TransportPath, CollabError>;
    fn send_frame(
        &self,
        peer: &PeerIdentity,
        channel: u16,
        bytes: &[u8],
    ) -> Result<(), CollabError>;
    fn enqueue_mailbox(&self, entry: &MailboxEntry, tier: EgressTier) -> Result<(), CollabError>;
    fn drain_mailbox(&self, local_node_id: &[u8; 32]) -> Result<Vec<MailboxEntry>, CollabError>;
    fn execute_transfer(&self, manifest: &TransferManifest) -> Result<(), CollabError>;
}

/// Lightweight A/V and data-channel transport trait.
pub trait AvRoomTransport: Send + Sync {
    fn join_room(&self, room_id: &str, peer: &PeerIdentity) -> Result<(), CollabError>;
    fn send_data_channel(
        &self,
        room_id: &str,
        label: &str,
        payload: &[u8],
    ) -> Result<(), CollabError>;
    fn leave_room(&self, room_id: &str) -> Result<(), CollabError>;
}

/// Deterministic offline replay contract over `sync_queue` in `srx-kernel.db` (`W-13`).
pub trait OfflineSyncReplay: Send + Sync {
    fn enqueue_mutation(
        &self,
        kind: OfflineMutationKind,
        idempotency_key: &IdempotencyKey,
        payload_digest: &ContentDigest,
        policy: ConflictPolicy,
    ) -> Result<(), CollabError>;
    fn replay_pending(&self, tier: EgressTier) -> Result<u64, CollabError>;
    fn resolve_conflict(&self, op_id: &[u8; 32], policy: ConflictPolicy)
    -> Result<(), CollabError>;
}

/// Canonical error enum emitted by `srx-collab`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("collab error: {self:?}")]
pub enum CollabError {
    PointerTooLarge {
        bytes: usize,
        max_bytes: usize,
    },
    PrivateFlagMissing,
    PublicDhtDenied {
        tier: EgressTier,
    },
    SignatureInvalid {
        op_id_hex: String,
    },
    PeerRevoked {
        node_id_hex: String,
    },
    RelayDeniedByEgress {
        tier: EgressTier,
    },
    ManifestExpired,
    ProxySchemeRejected {
        scheme: String,
    },
    CrdtRssBudgetExceeded {
        rss_bytes: usize,
        limit_bytes: usize,
    },
    LiveKitFeatureDisabled,
    CycleConflict {
        nodes: Vec<String>,
    },
    GenesisMismatch {
        expected_hex: String,
    },
    ShardLimitExceeded {
        max_shards: usize,
    },
    Storage(String),
    Io(String),
    Transport(String),
}

const SSHSIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----\n";
const SSHSIG_END: &str = "\n-----END SSH SIGNATURE-----";

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hex_decode(input: &str) -> Result<Vec<u8>, CollabError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: "invalid-hex".to_owned(),
        });
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut idx = 0usize;
    while idx < bytes.len() {
        let hi = hex_nibble(bytes[idx])?;
        let lo = hex_nibble(bytes[idx + 1])?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CollabError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CollabError::SignatureInvalid {
            op_id_hex: "invalid-hex-digit".to_owned(),
        }),
    }
}

/// Wraps a 64-byte Ed25519 signature in `SSHSIG` armor framing.
pub(crate) fn encode_sshsig_armor(sig: &[u8; 64]) -> String {
    format!("{SSHSIG_BEGIN}ed25519:{}{SSHSIG_END}", hex_encode(sig))
}

const MAX_ERROR_TOKEN_CHARS: usize = 64;

fn sanitize_error_token(raw: &str) -> String {
    let mut out = String::new();
    for (idx, ch) in raw.chars().enumerate() {
        if idx >= MAX_ERROR_TOKEN_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() || is_invisible_format(ch) {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Decodes a 64-byte Ed25519 signature from `SSHSIG` armor framing.
pub(crate) fn decode_sshsig_armor(armor: &str, op_id_hex: &str) -> Result<[u8; 64], CollabError> {
    if armor
        .chars()
        .any(|c| (c.is_control() && c != '\n') || is_invisible_format(c))
    {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        });
    }
    let trimmed = armor.trim();
    let body = trimmed
        .strip_prefix(SSHSIG_BEGIN)
        .and_then(|s| s.strip_suffix(SSHSIG_END))
        .ok_or_else(|| CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        })?;
    let hex_part = body
        .strip_prefix("ed25519:")
        .ok_or_else(|| CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        })?;
    if hex_part.len() != 128 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        });
    }
    let raw = hex_decode(hex_part).map_err(|_| CollabError::SignatureInvalid {
        op_id_hex: op_id_hex.to_owned(),
    })?;
    raw.try_into().map_err(|_| CollabError::SignatureInvalid {
        op_id_hex: op_id_hex.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        CobKind, CollabError, decode_sshsig_armor, encode_sshsig_armor, is_invisible_format,
    };

    #[test]
    fn cob_kind_from_str_exact_sanitizes_and_bounds_invalid_tokens() {
        assert_eq!(CobKind::from_str_exact("Doc"), Ok(CobKind::Doc));
        assert_eq!(CobKind::from_str_exact("Plan"), Ok(CobKind::Plan));
        assert_eq!(CobKind::from_str_exact("Review"), Ok(CobKind::Review));

        let injected = "Bad\x1b[31m\n\u{202E}\u{3164}Kind";
        let err = CobKind::from_str_exact(injected);
        let Err(CollabError::Transport(msg)) = err else {
            panic!("expected transport error for invalid cob kind");
        };
        assert!(!msg.contains('\x1b'));
        assert!(!msg.contains('\n'));
        assert!(!msg.contains('\u{202E}'));
        assert!(!msg.contains('\u{3164}'));
        assert!(msg.contains("Bad?[31m???Kind"));

        let long_input = "a".repeat(200);
        let Err(CollabError::Transport(long_msg)) = CobKind::from_str_exact(&long_input) else {
            panic!("expected transport error for overlong cob kind");
        };
        assert!(long_msg.ends_with("...'"));
        assert!(long_msg.len() < 120);
    }

    #[test]
    fn invisible_format_blocks_hangul_filler_and_armor_rejects_it() {
        assert!(is_invisible_format('\u{3164}'));
        let sig = [0x5Au8; 64];
        let armor = encode_sshsig_armor(&sig);
        assert_eq!(decode_sshsig_armor(&armor, "op-1"), Ok(sig));

        let poisoned = format!("{armor}\u{3164}");
        assert_eq!(
            decode_sshsig_armor(&poisoned, "op-1"),
            Err(CollabError::SignatureInvalid {
                op_id_hex: "op-1".to_owned(),
            })
        );
    }
}
