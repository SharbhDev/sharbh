#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Orthogonal BLE 5 GATT-only DTN framing, `X25519` + `ChaCha20-Poly1305` sealing,
//! `bao-tree` (`1–4 KiB` leaf) verified SACK resume, TTL guard, aggregated audit rollups,
//! and in-process `RadioAdapter` (`ADR-0018`, `--features proximity-ble`).

use crate::x25519::{BASEPOINT_U9, clamp_scalar, x25519_scalar_mult};
use crate::{
    CollabError, MailboxEntry, PeerRegistry, WanFrame, decode_sshsig_armor, encode_sshsig_armor,
    hex_encode,
};
use bao_tree::BlockSize;
use bao_tree::io::outboard::PreOrderMemOutboard;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Default BLE GATT payload size ceiling (`64 KiB`).
pub const PROXIMITY_DEFAULT_MAX_BYTES: usize = 64 * 1024;
/// Hard BLE GATT payload ceiling requiring `--confirm-large` above `64 KiB` (`256 KiB`).
pub const PROXIMITY_HARD_MAX_BYTES: usize = 256 * 1024;
/// Minimum `bao-tree` leaf size for BLE GATT transfers (`1 KiB`).
pub const PROXIMITY_MIN_LEAF_BYTES: usize = 1_024;
/// Maximum `bao-tree` leaf size for BLE GATT transfers (`4 KiB`).
pub const PROXIMITY_MAX_LEAF_BYTES: usize = 4_096;
/// Maximum BLE GATT attribute payload per fragment (`512 B`, Windows WinRT cap).
pub const PROXIMITY_MAX_ATT_PAYLOAD_BYTES: usize = 512;
/// Default foreground proximity session TTL (`4 h`).
pub const PROXIMITY_DEFAULT_TTL_SECS: u64 = 14_400;
/// Maximum foreground proximity session TTL (`24 h`).
pub const PROXIMITY_MAX_TTL_SECS: u64 = 86_400;
/// Canonical `WanFrame` channel allocated to proximity worker sync (`0x0A0E`).
pub const PROXIMITY_WAN_CHANNEL: u16 = srx_proto::rpc_kind::CMD_PROXIMITY_WORKER_SYNC;
/// Maximum leaves tracked by [`ProximitySackReceiver`] (`512` x `1 KiB` = `512 KiB`).
pub const PROXIMITY_MAX_LEAVES: usize = 512;
/// Maximum serialized `ProximitySealedBox` payload inside a `WanFrame` (`260 KiB`).
pub const PROXIMITY_MAX_FRAME_PAYLOAD_BYTES: usize = PROXIMITY_HARD_MAX_BYTES + 4_096;
/// Maximum payload bytes for the optional BLE L2CAP CoC fast path (`1 MiB`).
pub const PROXIMITY_L2CAP_MAX_BYTES: usize = 1_048_576;
/// Minimum dynamic LE PSM permitted for L2CAP CoC (`0x0080`).
pub const PROXIMITY_L2CAP_PSM_MIN: u16 = 0x0080;
/// Maximum dynamic LE PSM permitted for L2CAP CoC (`0x00FF`).
pub const PROXIMITY_L2CAP_PSM_MAX: u16 = 0x00FF;
/// Minimum L2CAP CoC MTU in bytes.
pub const PROXIMITY_L2CAP_MIN_MTU: u16 = 512;
/// Maximum L2CAP CoC MTU in bytes.
pub const PROXIMITY_L2CAP_MAX_MTU: u16 = 4_096;
/// Filename used for persisted blind DTN spool state inside `--spool-dir`.
pub const PROXIMITY_SPOOL_FILE_NAME: &str = "dtn-spool.bin";
/// Maximum serialized byte size allowed for persisted DTN spool files (`16 MiB`).
pub const PROXIMITY_SPOOL_MAX_DISK_BYTES: usize = 16 * 1024 * 1024;
/// Maximum retained one-time tombstone verifying keys in [`ProximityDtnSpool`].
pub const DTN_MAX_TOMBSTONE_KEYS: usize = 1_024;
/// Maximum retained revoked peer IDs in [`DiscoveryEpochState`].
pub const DTN_MAX_REVOKED_PEERS: usize = 4_096;
/// Maximum framed compressed payload size accepted by [`decompress_dtn_payload`].
pub const DTN_MAX_COMPRESSED_FRAME_BYTES: usize = PROXIMITY_HARD_MAX_BYTES + 5;
const PROXIMITY_SPOOL_FORMAT_VERSION: u8 = 1;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

/// Negotiated BLE transport mode for proximity DTN sync (`ADR-0018`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProximityTransportMode {
    Gatt,
    L2capCoc,
}

impl ProximityTransportMode {
    /// Returns the canonical wire string used by `CMD_PROXIMITY_WORKER_SYNC`.
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Gatt => "gatt",
            Self::L2capCoc => "l2cap_coc",
        }
    }
}

/// Privacy-safe counter snapshot of queued DTN carrier bundles and tombstones.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DtnSpoolTelemetry {
    pub queued_bundles: u32,
    pub control_bundles: u32,
    pub bulk_bundles: u32,
    pub tombstones: u32,
}

/// Advertised L2CAP CoC capabilities for one proximity peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L2capPeerCaps {
    pub supports_l2cap_coc: bool,
    pub psm: u16,
    pub mtu: u16,
    pub max_payload_bytes: usize,
}

/// Effective proximity transport selected after capability negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegotiatedProximityTransport {
    pub mode: ProximityTransportMode,
    pub effective_mtu: u16,
    pub max_payload_bytes: usize,
}

/// Negotiates L2CAP CoC (`<= 1 MiB`) when both peers support valid PSM/MTU, or falls back to GATT (`<= 256 KiB`).
pub fn negotiate_proximity_transport(
    local: &L2capPeerCaps,
    remote: &L2capPeerCaps,
) -> Result<NegotiatedProximityTransport, CollabError> {
    if local.max_payload_bytes == 0
        || remote.max_payload_bytes == 0
        || local.mtu == 0
        || remote.mtu == 0
    {
        return Err(CollabError::Transport(
            "proximity peer caps require non-zero mtu and max_payload_bytes".to_owned(),
        ));
    }
    let local_ok = local.supports_l2cap_coc
        && (PROXIMITY_L2CAP_PSM_MIN..=PROXIMITY_L2CAP_PSM_MAX).contains(&local.psm)
        && (PROXIMITY_L2CAP_MIN_MTU..=PROXIMITY_L2CAP_MAX_MTU).contains(&local.mtu)
        && local.max_payload_bytes > PROXIMITY_HARD_MAX_BYTES;
    let remote_ok = remote.supports_l2cap_coc
        && (PROXIMITY_L2CAP_PSM_MIN..=PROXIMITY_L2CAP_PSM_MAX).contains(&remote.psm)
        && (PROXIMITY_L2CAP_MIN_MTU..=PROXIMITY_L2CAP_MAX_MTU).contains(&remote.mtu)
        && remote.max_payload_bytes > PROXIMITY_HARD_MAX_BYTES;

    if local_ok && remote_ok {
        Ok(NegotiatedProximityTransport {
            mode: ProximityTransportMode::L2capCoc,
            effective_mtu: local.mtu.min(remote.mtu),
            max_payload_bytes: local
                .max_payload_bytes
                .min(remote.max_payload_bytes)
                .min(PROXIMITY_L2CAP_MAX_BYTES),
        })
    } else {
        Ok(NegotiatedProximityTransport {
            mode: ProximityTransportMode::Gatt,
            effective_mtu: local
                .mtu
                .min(remote.mtu)
                .min(PROXIMITY_MAX_ATT_PAYLOAD_BYTES as u16),
            max_payload_bytes: local
                .max_payload_bytes
                .min(remote.max_payload_bytes)
                .min(PROXIMITY_HARD_MAX_BYTES),
        })
    }
}
/// Maximum queued fragments inside [`MockFaultRadioAdapter`].
pub const PROXIMITY_MAX_MOCK_QUEUE: usize = 4_096;

const PROXIMITY_MAX_SEALED_CIPHERTEXT_BYTES: usize = PROXIMITY_HARD_MAX_BYTES + 1_024;
const PROXIMITY_MAX_SSHSIG_ARMOR_BYTES: usize = 2_048;
const PROXIMITY_AEAD_TAG_BYTES: usize = 16;
const PROXIMITY_SIGN_DOMAIN: &[u8] = b"SRX-PROXIMITY-DTN-V1\0";
const PROXIMITY_HKDF_INFO: &[u8] = b"srx.proximity.dtn.x25519.chacha20poly1305.v1";

fn sanitize_change_id_hint(hint: &str) -> String {
    let cleaned: String = hint
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "<change-id>".to_owned()
    } else {
        cleaned
    }
}

struct KeyLen32;
impl KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Constant-time pure-Rust RFC 7748 X25519 key zeroized on drop.
pub struct ProximityX25519Key {
    secret: [u8; 32],
    public: [u8; 32],
}

impl std::fmt::Debug for ProximityX25519Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProximityX25519Key")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Drop for ProximityX25519Key {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl ProximityX25519Key {
    /// Builds a clamped RFC 7748 X25519 key from 32 secret bytes.
    pub fn from_secret_bytes(mut secret: [u8; 32]) -> Self {
        clamp_scalar(&mut secret);
        let public = x25519_scalar_mult(&secret, &BASEPOINT_U9);
        Self { secret, public }
    }

    /// Generates a fresh X25519 key using `ring::rand::SystemRandom`.
    pub fn generate() -> Result<Self, CollabError> {
        let rng = SystemRandom::new();
        let mut raw = Zeroizing::new([0u8; 32]);
        rng.fill(raw.as_mut())
            .map_err(|_| CollabError::Transport("CSPRNG failure generating X25519 key".into()))?;
        Ok(Self::from_secret_bytes(*raw))
    }

    /// Returns the 32-byte little-endian Curve25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// Computes a 32-byte shared secret, rejecting low-order points in constant time.
    pub fn agree_x25519(&self, peer_public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CollabError> {
        let shared = Zeroizing::new(x25519_scalar_mult(&self.secret, peer_public));
        if bool::from(shared.ct_eq(&[0u8; 32])) {
            return Err(CollabError::Transport(
                "rejected low-order X25519 public key".into(),
            ));
        }
        Ok(shared)
    }
}

/// Sealed proximity DTN envelope wrapping a serialized [`MailboxEntry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximitySealedBox {
    pub sender_node_id: [u8; 32],
    pub recipient_node_id: [u8; 32],
    pub sender_ephemeral_x25519: [u8; 32],
    pub nonce: [u8; 12],
    pub epoch: u64,
    pub seq: u64,
    pub expires_ns: i64,
    pub ciphertext: Vec<u8>,
    pub sshsig_armor: String,
}

/// Privacy-safe aggregated audit counters flushed periodically to `srx-audit.db` (`ProximityDtn`).
/// Stores zero MAC addresses, raw beacons, device names, or payloads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityAuditRollup {
    pub dropped_invalid_packets: u64,
    pub handshake_rejects: u64,
    pub size_limit_rejects: u64,
    pub chunks_verified: u64,
    pub chunks_corrupted: u64,
    pub frames_completed: u64,
    pub bytes_synced: u64,
}

impl ProximityAuditRollup {
    /// Serializes the rollup as a compact JSON event string for `AuditCategory::ProximityDtn`.
    pub fn to_rollup_json(&self) -> Result<String, CollabError> {
        serde_json::to_string(&serde_json::json!({
            "event": "proximity_rollup",
            "dropped_invalid_packets": self.dropped_invalid_packets,
            "handshake_rejects": self.handshake_rejects,
            "size_limit_rejects": self.size_limit_rejects,
            "chunks_verified": self.chunks_verified,
            "chunks_corrupted": self.chunks_corrupted,
            "frames_completed": self.frames_completed,
            "bytes_synced": self.bytes_synced,
        }))
        .map_err(|e| CollabError::Transport(format!("serialize rollup: {e}")))
    }

    /// Resets all aggregated counters to zero after flush.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Validates BLE GATT payload size caps and emits offline bundle fallback guidance.
pub fn validate_payload_size(
    len: usize,
    confirm_large: bool,
    change_id_hint: &str,
) -> Result<(), CollabError> {
    if len > PROXIMITY_HARD_MAX_BYTES {
        let safe_hint = sanitize_change_id_hint(change_id_hint);
        return Err(CollabError::Transport(format!(
            "payload {len} bytes exceeds 256 KiB BLE GATT limit; run `srx bundle export --change {safe_hint}`"
        )));
    }
    if len > PROXIMITY_DEFAULT_MAX_BYTES && !confirm_large {
        return Err(CollabError::Transport(format!(
            "payload {len} bytes exceeds 64 KiB default; pass --confirm-large to allow up to 256 KiB"
        )));
    }
    Ok(())
}

fn build_aad(
    sender_node_id: &[u8; 32],
    recipient_node_id: &[u8; 32],
    sender_ephemeral_x25519: &[u8; 32],
    epoch: u64,
    seq: u64,
    expires_ns: i64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PROXIMITY_SIGN_DOMAIN.len() + 120);
    aad.extend_from_slice(PROXIMITY_SIGN_DOMAIN);
    aad.extend_from_slice(sender_node_id);
    aad.extend_from_slice(recipient_node_id);
    aad.extend_from_slice(sender_ephemeral_x25519);
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(&seq.to_le_bytes());
    aad.extend_from_slice(&expires_ns.to_le_bytes());
    aad
}

fn canonical_seal_bytes(sealed: &ProximitySealedBox) -> Vec<u8> {
    let mut out = Vec::with_capacity(140 + sealed.ciphertext.len());
    out.extend_from_slice(PROXIMITY_SIGN_DOMAIN);
    out.extend_from_slice(&sealed.sender_node_id);
    out.extend_from_slice(&sealed.recipient_node_id);
    out.extend_from_slice(&sealed.sender_ephemeral_x25519);
    out.extend_from_slice(&sealed.nonce);
    out.extend_from_slice(&sealed.epoch.to_le_bytes());
    out.extend_from_slice(&sealed.seq.to_le_bytes());
    out.extend_from_slice(&sealed.expires_ns.to_le_bytes());
    out.extend_from_slice(&(sealed.ciphertext.len() as u64).to_le_bytes());
    out.extend_from_slice(&sealed.ciphertext);
    out
}

fn derive_aead_key(
    shared_secret: &[u8; 32],
    nonce: &[u8; 12],
    sender_ephemeral_x25519: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CollabError> {
    let salt = Salt::new(HKDF_SHA256, nonce);
    let prk = salt.extract(shared_secret);
    let info = [
        PROXIMITY_HKDF_INFO,
        sender_ephemeral_x25519.as_slice(),
        recipient_x25519_pk.as_slice(),
    ];
    let okm = prk
        .expand(&info, KeyLen32)
        .map_err(|_| CollabError::Transport("HKDF expand failed".into()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    okm.fill(key.as_mut())
        .map_err(|_| CollabError::Transport("HKDF fill failed".into()))?;
    Ok(key)
}

/// Encrypts and `SSHSIG`-signs a [`MailboxEntry`] inside a [`WanFrame`] (`0x0A0E`).
pub fn seal_proximity_mailbox(
    entry: &MailboxEntry,
    sender_ed25519: &SigningKey,
    recipient_x25519_pk: &[u8; 32],
    confirm_large: bool,
    change_id_hint: &str,
) -> Result<WanFrame, CollabError> {
    if entry.sender_node_id == [0u8; 32] || entry.recipient_node_id == [0u8; 32] {
        return Err(CollabError::Transport(
            "sender and recipient node IDs must be non-zero".into(),
        ));
    }
    if entry.sender_node_id != sender_ed25519.verifying_key().to_bytes() {
        return Err(CollabError::Transport(
            "entry sender_node_id does not match signing key".into(),
        ));
    }
    if entry.expires_ns <= 0 {
        return Err(CollabError::Transport(
            "entry expires_ns must be positive".into(),
        ));
    }
    validate_payload_size(entry.mls_ciphertext.len(), confirm_large, change_id_hint)?;

    let mut plaintext = Zeroizing::new(
        postcard::to_allocvec(entry)
            .map_err(|e| CollabError::Transport(format!("encode MailboxEntry: {e}")))?,
    );
    let ephemeral = ProximityX25519Key::generate()?;
    let ephemeral_pk = ephemeral.public_key();
    let shared = ephemeral.agree_x25519(recipient_x25519_pk)?;

    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| CollabError::Transport("CSPRNG failure generating nonce".into()))?;
    if nonce_bytes == [0u8; 12] {
        return Err(CollabError::Transport("CSPRNG returned zero nonce".into()));
    }

    let aead_key_bytes =
        derive_aead_key(&shared, &nonce_bytes, &ephemeral_pk, recipient_x25519_pk)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, aead_key_bytes.as_ref())
        .map_err(|_| CollabError::Transport("construct AEAD key failed".into()))?;
    let aead_key = LessSafeKey::new(unbound);
    let aad = build_aad(
        &entry.sender_node_id,
        &entry.recipient_node_id,
        &ephemeral_pk,
        entry.epoch,
        entry.seq,
        entry.expires_ns,
    );

    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad.as_slice()),
            &mut *plaintext,
        )
        .map_err(|_| CollabError::Transport("AEAD seal failed".into()))?;

    let mut sealed = ProximitySealedBox {
        sender_node_id: entry.sender_node_id,
        recipient_node_id: entry.recipient_node_id,
        sender_ephemeral_x25519: ephemeral_pk,
        nonce: nonce_bytes,
        epoch: entry.epoch,
        seq: entry.seq,
        expires_ns: entry.expires_ns,
        ciphertext: std::mem::take(&mut *plaintext),
        sshsig_armor: String::new(),
    };
    let sig_bytes = sender_ed25519.sign(&canonical_seal_bytes(&sealed));
    sealed.sshsig_armor = encode_sshsig_armor(&sig_bytes.to_bytes());

    let payload = postcard::to_allocvec(&sealed)
        .map_err(|e| CollabError::Transport(format!("encode ProximitySealedBox: {e}")))?;
    if payload.len() > PROXIMITY_MAX_FRAME_PAYLOAD_BYTES {
        return Err(CollabError::Transport(format!(
            "encoded proximity frame {} bytes exceeds {PROXIMITY_MAX_FRAME_PAYLOAD_BYTES} B limit",
            payload.len()
        )));
    }
    Ok(WanFrame {
        channel: PROXIMITY_WAN_CHANNEL,
        flags: 0,
        payload,
    })
}

/// Verifies pre-paired `PeerRegistry`, `SSHSIG`, TTL, and `X25519`+`ChaCha20-Poly1305` on a [`WanFrame`].
pub fn open_proximity_mailbox(
    frame: &WanFrame,
    recipient_key: &ProximityX25519Key,
    peer_registry: &PeerRegistry,
    now_ns: i64,
    rollup: &mut ProximityAuditRollup,
) -> Result<MailboxEntry, CollabError> {
    if now_ns <= 0 {
        rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
        return Err(CollabError::Transport("invalid now_ns".into()));
    }
    if frame.channel != PROXIMITY_WAN_CHANNEL {
        rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
        return Err(CollabError::Transport(format!(
            "unexpected WAN channel 0x{:04x}",
            frame.channel
        )));
    }
    if frame.flags != 0 {
        rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
        return Err(CollabError::Transport(format!(
            "unexpected WAN frame flags 0x{:02x}",
            frame.flags
        )));
    }
    if frame.payload.len() > PROXIMITY_MAX_FRAME_PAYLOAD_BYTES {
        rollup.size_limit_rejects = rollup.size_limit_rejects.saturating_add(1);
        return Err(CollabError::Transport(format!(
            "proximity frame {} bytes exceeds {PROXIMITY_MAX_FRAME_PAYLOAD_BYTES} B limit",
            frame.payload.len()
        )));
    }
    let (sealed, trailing): (ProximitySealedBox, &[u8]) =
        match postcard::take_from_bytes(&frame.payload) {
            Ok(v) => v,
            Err(e) => {
                rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
                return Err(CollabError::Transport(format!(
                    "decode ProximitySealedBox: {e}"
                )));
            }
        };
    if !trailing.is_empty() {
        rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
        return Err(CollabError::Transport(
            "trailing bytes after ProximitySealedBox".into(),
        ));
    }

    if sealed.sender_node_id == [0u8; 32]
        || sealed.recipient_node_id == [0u8; 32]
        || sealed.sender_ephemeral_x25519 == [0u8; 32]
    {
        rollup.handshake_rejects = rollup.handshake_rejects.saturating_add(1);
        return Err(CollabError::Transport(
            "sender, recipient, and ephemeral keys must be non-zero".into(),
        ));
    }
    if sealed.nonce == [0u8; 12] {
        rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
        return Err(CollabError::Transport("zero nonce rejected".into()));
    }
    if sealed.ciphertext.len() < PROXIMITY_AEAD_TAG_BYTES {
        rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
        return Err(CollabError::Transport("truncated AEAD ciphertext".into()));
    }
    if sealed.ciphertext.len() > PROXIMITY_MAX_SEALED_CIPHERTEXT_BYTES {
        rollup.size_limit_rejects = rollup.size_limit_rejects.saturating_add(1);
        return Err(CollabError::Transport(
            "sealed ciphertext exceeds limit".into(),
        ));
    }
    if sealed.sshsig_armor.len() > PROXIMITY_MAX_SSHSIG_ARMOR_BYTES {
        rollup.handshake_rejects = rollup.handshake_rejects.saturating_add(1);
        return Err(CollabError::Transport(
            "oversized SSHSIG armor rejected".into(),
        ));
    }

    if let Err(err) = peer_registry.check_active(&sealed.sender_node_id) {
        rollup.handshake_rejects = rollup.handshake_rejects.saturating_add(1);
        return Err(err);
    }

    let sender_hex = hex_encode(&sealed.sender_node_id);
    let sig_raw = match decode_sshsig_armor(&sealed.sshsig_armor, &sender_hex) {
        Ok(raw) => raw,
        Err(err) => {
            rollup.handshake_rejects = rollup.handshake_rejects.saturating_add(1);
            return Err(err);
        }
    };
    let vk = match VerifyingKey::from_bytes(&sealed.sender_node_id) {
        Ok(k) if !k.is_weak() => k,
        _ => {
            rollup.handshake_rejects = rollup.handshake_rejects.saturating_add(1);
            return Err(CollabError::SignatureInvalid {
                op_id_hex: sender_hex,
            });
        }
    };
    let sig = Signature::from_bytes(&sig_raw);
    if vk
        .verify_strict(&canonical_seal_bytes(&sealed), &sig)
        .is_err()
    {
        rollup.handshake_rejects = rollup.handshake_rejects.saturating_add(1);
        return Err(CollabError::SignatureInvalid {
            op_id_hex: sender_hex,
        });
    }

    if sealed.expires_ns <= 0 || sealed.expires_ns < now_ns {
        rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
        return Err(CollabError::Transport("proximity mailbox expired".into()));
    }

    let shared = match recipient_key.agree_x25519(&sealed.sender_ephemeral_x25519) {
        Ok(s) => s,
        Err(err) => {
            rollup.handshake_rejects = rollup.handshake_rejects.saturating_add(1);
            return Err(err);
        }
    };
    let aead_key_bytes = derive_aead_key(
        &shared,
        &sealed.nonce,
        &sealed.sender_ephemeral_x25519,
        &recipient_key.public_key(),
    )?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, aead_key_bytes.as_ref())
        .map_err(|_| CollabError::Transport("construct AEAD key failed".into()))?;
    let aead_key = LessSafeKey::new(unbound);
    let aad = build_aad(
        &sealed.sender_node_id,
        &sealed.recipient_node_id,
        &sealed.sender_ephemeral_x25519,
        sealed.epoch,
        sealed.seq,
        sealed.expires_ns,
    );

    let mut buf = Zeroizing::new(sealed.ciphertext);
    let plaintext = match aead_key.open_in_place(
        Nonce::assume_unique_for_key(sealed.nonce),
        Aad::from(aad.as_slice()),
        &mut buf,
    ) {
        Ok(pt) => pt,
        Err(_) => {
            rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
            return Err(CollabError::Transport("AEAD open failed".into()));
        }
    };

    let (entry, pt_trailing): (MailboxEntry, &[u8]) = match postcard::take_from_bytes(plaintext) {
        Ok(e) => e,
        Err(e) => {
            rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
            return Err(CollabError::Transport(format!("decode MailboxEntry: {e}")));
        }
    };
    if !pt_trailing.is_empty() {
        rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
        return Err(CollabError::Transport(
            "trailing bytes inside MailboxEntry plaintext".into(),
        ));
    }

    if entry.sender_node_id != sealed.sender_node_id
        || entry.recipient_node_id != sealed.recipient_node_id
        || entry.epoch != sealed.epoch
        || entry.seq != sealed.seq
        || entry.expires_ns != sealed.expires_ns
    {
        rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
        return Err(CollabError::Transport(
            "inner MailboxEntry header mismatch".into(),
        ));
    }

    if entry.mls_ciphertext.len() > PROXIMITY_HARD_MAX_BYTES {
        rollup.size_limit_rejects = rollup.size_limit_rejects.saturating_add(1);
        return Err(CollabError::Transport(
            "decoded MailboxEntry exceeds 256 KiB cap".into(),
        ));
    }

    rollup.frames_completed = rollup.frames_completed.saturating_add(1);
    rollup.bytes_synced = rollup
        .bytes_synced
        .saturating_add(frame.payload.len() as u64);
    Ok(entry)
}

/// Verified `bao-tree` leaf size options (`1`, `2`, or `4 KiB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafChunkSize {
    Kib1 = 0,
    Kib2 = 1,
    Kib4 = 2,
}

impl LeafChunkSize {
    /// Byte length of each full leaf chunk.
    pub const fn byte_len(self) -> usize {
        match self {
            Self::Kib1 => PROXIMITY_MIN_LEAF_BYTES,
            Self::Kib2 => 2_048,
            Self::Kib4 => PROXIMITY_MAX_LEAF_BYTES,
        }
    }

    /// Corresponding `bao_tree::BlockSize`.
    pub const fn block_size(self) -> BlockSize {
        match self {
            Self::Kib1 => BlockSize::from_chunk_log(0),
            Self::Kib2 => BlockSize::from_chunk_log(1),
            Self::Kib4 => BlockSize::from_chunk_log(2),
        }
    }
}

/// Metadata header committing a chunked transfer to its `bao-tree` root and per-leaf hashes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkTransferManifest {
    pub transfer_id: [u8; 16],
    pub bao_root: [u8; 32],
    pub total_len: u32,
    pub leaf_size: LeafChunkSize,
    pub leaf_hashes: Vec<[u8; 32]>,
}

/// Built `bao-tree` chunked transfer ready for BLE GATT delivery and SACK resume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProximityChunkTransfer {
    pub manifest: ChunkTransferManifest,
    pub leaves: Vec<Vec<u8>>,
}

/// Builds a `bao-tree`-verified chunked transfer over `frame_bytes`.
pub fn build_chunked_transfer(
    transfer_id: [u8; 16],
    frame_bytes: &[u8],
    leaf_size: LeafChunkSize,
) -> Result<ProximityChunkTransfer, CollabError> {
    if transfer_id == [0u8; 16] {
        return Err(CollabError::Transport(
            "transfer_id must be non-zero".into(),
        ));
    }
    let chunk_bytes = leaf_size.byte_len();
    let max_frame_bytes = PROXIMITY_MAX_LEAVES.saturating_mul(chunk_bytes);
    if frame_bytes.len() > max_frame_bytes {
        return Err(CollabError::Transport(format!(
            "chunked transfer {} bytes exceeds leaf budget {max_frame_bytes}",
            frame_bytes.len()
        )));
    }
    let total_len = u32::try_from(frame_bytes.len())
        .map_err(|_| CollabError::Transport("transfer length overflow".into()))?;
    let outboard = PreOrderMemOutboard::create(frame_bytes, leaf_size.block_size());
    let bao_root = *outboard.root.as_bytes();

    let mut leaves = Vec::new();
    let mut leaf_hashes = Vec::new();
    if !frame_bytes.is_empty() {
        for chunk in frame_bytes.chunks(chunk_bytes) {
            let h = *blake3::hash(chunk).as_bytes();
            leaf_hashes.push(h);
            leaves.push(chunk.to_vec());
        }
    }
    if leaves.len() > PROXIMITY_MAX_LEAVES {
        return Err(CollabError::Transport(
            "transfer exceeds PROXIMITY_MAX_LEAVES".into(),
        ));
    }

    Ok(ProximityChunkTransfer {
        manifest: ChunkTransferManifest {
            transfer_id,
            bao_root,
            total_len,
            leaf_size,
            leaf_hashes,
        },
        leaves,
    })
}

/// Bounded SACK receiver verifying each `1–4 KiB` leaf and full `bao-tree` root on completion.
pub struct ProximitySackReceiver {
    manifest: ChunkTransferManifest,
    sack_bits: [u64; 8],
    buffers: Vec<Option<Vec<u8>>>,
}

impl ProximitySackReceiver {
    /// Creates a bounded receiver for `manifest`.
    pub fn new(manifest: ChunkTransferManifest) -> Result<Self, CollabError> {
        if manifest.transfer_id == [0u8; 16] {
            return Err(CollabError::Transport(
                "manifest transfer_id must be non-zero".into(),
            ));
        }
        if manifest.bao_root == [0u8; 32] {
            return Err(CollabError::Transport(
                "manifest bao_root must be non-zero".into(),
            ));
        }
        let leaf_count = manifest.leaf_hashes.len();
        let expected_leaves = if manifest.total_len == 0 {
            0
        } else {
            (manifest.total_len as usize).div_ceil(manifest.leaf_size.byte_len())
        };
        if expected_leaves > PROXIMITY_MAX_LEAVES || leaf_count != expected_leaves {
            return Err(CollabError::Transport(
                "manifest leaf count does not match total_len and leaf_size".into(),
            ));
        }
        if manifest.leaf_hashes.contains(&[0u8; 32]) {
            return Err(CollabError::Transport(
                "manifest contains zero leaf hash".into(),
            ));
        }
        Ok(Self {
            manifest,
            sack_bits: [0u64; 8],
            buffers: vec![None; leaf_count],
        })
    }

    fn expected_leaf_len(&self, index: usize) -> usize {
        let full = self.manifest.leaf_size.byte_len();
        let total = self.manifest.total_len as usize;
        let start = index.saturating_mul(full);
        total.saturating_sub(start).min(full)
    }

    /// Verifies and records one leaf chunk. Returns `Ok(true)` if newly accepted, `Ok(false)` if duplicate.
    pub fn accept_leaf(
        &mut self,
        index: u16,
        data: &[u8],
        rollup: &mut ProximityAuditRollup,
    ) -> Result<bool, CollabError> {
        let idx = usize::from(index);
        if idx >= self.buffers.len() {
            rollup.dropped_invalid_packets = rollup.dropped_invalid_packets.saturating_add(1);
            return Err(CollabError::Transport(format!(
                "leaf index {index} out of bounds"
            )));
        }
        if data.len() != self.expected_leaf_len(idx) {
            rollup.chunks_corrupted = rollup.chunks_corrupted.saturating_add(1);
            return Err(CollabError::Transport(format!(
                "leaf {index} length mismatch"
            )));
        }
        let expected_hash = &self.manifest.leaf_hashes[idx];
        let got_hash = blake3::hash(data);
        if !bool::from(got_hash.as_bytes().ct_eq(expected_hash)) {
            rollup.chunks_corrupted = rollup.chunks_corrupted.saturating_add(1);
            return Err(CollabError::Transport(format!(
                "leaf {index} digest mismatch"
            )));
        }

        let word = idx / 64;
        let bit = 1u64 << (idx % 64);
        if (self.sack_bits[word] & bit) != 0 {
            return Ok(false);
        }
        self.sack_bits[word] |= bit;
        self.buffers[idx] = Some(data.to_vec());
        rollup.chunks_verified = rollup.chunks_verified.saturating_add(1);
        Ok(true)
    }

    /// Returns indices of leaves not yet received and verified.
    pub fn missing_indices(&self) -> Vec<u16> {
        let mut missing = Vec::new();
        for idx in 0..self.buffers.len() {
            let word = idx / 64;
            let bit = 1u64 << (idx % 64);
            if (self.sack_bits[word] & bit) == 0 {
                missing.push(idx as u16);
            }
        }
        missing
    }

    /// Returns `true` when every leaf in the manifest has been verified.
    pub fn is_complete(&self) -> bool {
        self.missing_indices().is_empty()
    }

    /// Reassembles payload bytes and verifies the full `bao-tree` root hash.
    pub fn finalize(&self) -> Result<Vec<u8>, CollabError> {
        if !self.is_complete() {
            return Err(CollabError::Transport(
                "cannot finalize incomplete chunk transfer".into(),
            ));
        }
        let mut out = Vec::with_capacity(self.manifest.total_len as usize);
        for slot in &self.buffers {
            let Some(chunk) = slot.as_ref() else {
                return Err(CollabError::Transport("missing verified leaf chunk".into()));
            };
            out.extend_from_slice(chunk);
        }
        if out.len() != self.manifest.total_len as usize {
            return Err(CollabError::Transport("reassembled length mismatch".into()));
        }
        let outboard = PreOrderMemOutboard::create(&out, self.manifest.leaf_size.block_size());
        if !bool::from(outboard.root.as_bytes().ct_eq(&self.manifest.bao_root)) {
            return Err(CollabError::Transport("bao-tree root mismatch".into()));
        }
        Ok(out)
    }
}

/// Dual monotonic + wall-clock session TTL guard catching host suspend/wake overrun.
#[derive(Clone, Copy, Debug)]
pub struct SessionTtlGuard {
    started_mono: Instant,
    started_wall_ns: i64,
    ttl_secs: u64,
}

impl SessionTtlGuard {
    /// Creates a guard enforcing `1..=86_400` seconds TTL.
    pub fn new(
        started_mono: Instant,
        started_wall_ns: i64,
        ttl_secs: u64,
    ) -> Result<Self, CollabError> {
        if started_wall_ns <= 0 {
            return Err(CollabError::Transport(
                "started_wall_ns must be positive".into(),
            ));
        }
        if ttl_secs == 0 || ttl_secs > PROXIMITY_MAX_TTL_SECS {
            return Err(CollabError::Transport(format!(
                "proximity TTL {ttl_secs}s out of bounds (1..={PROXIMITY_MAX_TTL_SECS})"
            )));
        }
        Ok(Self {
            started_mono,
            started_wall_ns,
            ttl_secs,
        })
    }

    /// Returns `true` when either monotonic or wall-clock elapsed duration meets or exceeds `ttl_secs`.
    pub fn is_expired(&self, now_mono: Instant, now_wall_ns: i64) -> bool {
        if now_wall_ns <= 0 {
            return true;
        }
        let mono_elapsed = now_mono
            .checked_duration_since(self.started_mono)
            .unwrap_or(Duration::ZERO);
        if mono_elapsed >= Duration::from_secs(self.ttl_secs) {
            return true;
        }
        let wall_elapsed_ns = now_wall_ns.saturating_sub(self.started_wall_ns);
        let ttl_ns = i64::try_from(self.ttl_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000_000);
        wall_elapsed_ns >= ttl_ns
    }
}

/// One bounded BLE GATT ATT fragment (`<= 512` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BleAttFragment {
    pub leaf_index: u16,
    pub offset: u16,
    pub payload: Vec<u8>,
}

/// In-process radio adapter trait implemented inside `srx-proximity` (zero intra-binary UDS).
pub trait RadioAdapter: Send {
    /// Sends one BLE GATT ATT fragment (`<= 512` bytes).
    fn send_fragment(&mut self, fragment: BleAttFragment) -> Result<(), CollabError>;
    /// Receives the next available BLE GATT ATT fragment, if any.
    fn recv_fragment(&mut self) -> Result<Option<BleAttFragment>, CollabError>;
}

/// Deterministic fault-injection radio adapter for tests and `--self-test`.
#[derive(Default, Debug)]
pub struct MockFaultRadioAdapter {
    sent_count: usize,
    drop_indices: BTreeSet<usize>,
    tamper_indices: BTreeSet<usize>,
    queue: std::collections::VecDeque<BleAttFragment>,
}

impl MockFaultRadioAdapter {
    /// Creates a clean adapter with no injected faults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops the Nth transmitted fragment (0-indexed).
    pub fn drop_transmission(&mut self, tx_index: usize) {
        self.drop_indices.insert(tx_index);
    }

    /// Flips one byte in the Nth transmitted fragment (0-indexed).
    pub fn tamper_transmission(&mut self, tx_index: usize) {
        self.tamper_indices.insert(tx_index);
    }
}

impl RadioAdapter for MockFaultRadioAdapter {
    fn send_fragment(&mut self, mut fragment: BleAttFragment) -> Result<(), CollabError> {
        if fragment.payload.is_empty() {
            return Err(CollabError::Transport(
                "ATT fragment must not be empty".into(),
            ));
        }
        if fragment.payload.len() > PROXIMITY_MAX_ATT_PAYLOAD_BYTES {
            return Err(CollabError::Transport(format!(
                "ATT fragment {} bytes exceeds {PROXIMITY_MAX_ATT_PAYLOAD_BYTES} B limit",
                fragment.payload.len()
            )));
        }
        if usize::from(fragment.leaf_index) >= PROXIMITY_MAX_LEAVES {
            return Err(CollabError::Transport(
                "ATT fragment leaf_index exceeds PROXIMITY_MAX_LEAVES".into(),
            ));
        }
        if usize::from(fragment.offset).saturating_add(fragment.payload.len())
            > PROXIMITY_MAX_LEAF_BYTES
        {
            return Err(CollabError::Transport(
                "ATT fragment offset + length exceeds PROXIMITY_MAX_LEAF_BYTES".into(),
            ));
        }
        if self.queue.len() >= PROXIMITY_MAX_MOCK_QUEUE {
            return Err(CollabError::Transport(
                "mock radio queue capacity exceeded".into(),
            ));
        }
        let idx = self.sent_count;
        self.sent_count = self.sent_count.saturating_add(1);
        if self.drop_indices.contains(&idx) {
            return Ok(());
        }
        if self.tamper_indices.contains(&idx)
            && let Some(first) = fragment.payload.first_mut()
        {
            *first ^= 0xFF;
        }
        self.queue.push_back(fragment);
        Ok(())
    }

    fn recv_fragment(&mut self) -> Result<Option<BleAttFragment>, CollabError> {
        Ok(self.queue.pop_front())
    }
}

/// Splits one leaf chunk into `<= 512 B` BLE ATT fragments.
pub fn fragment_leaf(leaf_index: u16, leaf: &[u8]) -> Vec<BleAttFragment> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    for chunk in leaf.chunks(PROXIMITY_MAX_ATT_PAYLOAD_BYTES) {
        let Ok(offset_u16) = u16::try_from(offset) else {
            break;
        };
        out.push(BleAttFragment {
            leaf_index,
            offset: offset_u16,
            payload: chunk.to_vec(),
        });
        offset = offset.saturating_add(chunk.len());
    }
    out
}

/// Fixed traffic-analysis-resistant envelope padding buckets (`ADR-0018`).
pub const PROXIMITY_PAD_BUCKETS: &[usize] = &[512, 1_024, 2_048, 4_096, 16_384, 65_536, 262_144];
/// Length prefix (`u32` LE) prepended inside padded proximity envelopes.
pub const PROXIMITY_PAD_LEN_PREFIX_BYTES: usize = 4;
/// Maximum blind store-and-forward bundles retained in [`ProximityDtnSpool`].
pub const DTN_SPOOL_MAX_ENTRIES: usize = 256;
/// Maximum total padded wire bytes retained in [`ProximityDtnSpool`] (`8 MiB`).
pub const DTN_SPOOL_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Minimum spool slots reserved for local-origin bundles against RF-flooding eviction.
pub const DTN_SPOOL_LOCAL_RESERVED_SLOTS: usize = 32;
/// Maximum multi-hop forwarding count permitted across blind DTN carriers.
pub const DTN_MAX_HOPS: u8 = 4;
/// Maximum bundle identifiers retained in the bounded replay-suppression ring.
pub const DTN_MAX_SEEN_IDS: usize = 4_096;
/// Truncated bundle ID prefix length carried in anti-entropy [`DtnHaveSummary`] frames.
pub const DTN_HAVE_PREFIX_BYTES: usize = 8;
/// Maximum bundle or mailbox TTL permitted by DTN spool and X-Wing envelopes (`7 days`).
pub const DTN_MAX_TTL_NS: i64 = 7 * 86_400 * 1_000_000_000;

/// Prefixes `plain` with its 4-byte LE length and zero-pads to the smallest bucket in
/// [`PROXIMITY_PAD_BUCKETS`].
pub fn pad_proximity_envelope(plain: &[u8]) -> Result<Vec<u8>, CollabError> {
    if plain.is_empty() {
        return Err(CollabError::Transport(
            "proximity envelope payload must not be empty".to_owned(),
        ));
    }
    let framed = plain
        .len()
        .checked_add(PROXIMITY_PAD_LEN_PREFIX_BYTES)
        .ok_or_else(|| CollabError::Transport("proximity envelope length overflow".to_owned()))?;
    let Some(&bucket) = PROXIMITY_PAD_BUCKETS.iter().find(|&&b| framed <= b) else {
        return Err(CollabError::Transport(format!(
            "proximity envelope size {framed} exceeds max bucket 262144"
        )));
    };
    let len_u32 = u32::try_from(plain.len())
        .map_err(|_| CollabError::Transport("proximity envelope exceeds u32".to_owned()))?;
    let mut out = vec![0u8; bucket];
    out[0..4].copy_from_slice(&len_u32.to_le_bytes());
    out[4..4 + plain.len()].copy_from_slice(plain);
    Ok(out)
}

/// Validates minimal canonical bucket size and constant-time zero padding, returning inner bytes.
pub fn unpad_proximity_envelope(padded: &[u8]) -> Result<Vec<u8>, CollabError> {
    if !PROXIMITY_PAD_BUCKETS.contains(&padded.len()) {
        return Err(CollabError::Transport(format!(
            "non-canonical proximity envelope bucket size {}",
            padded.len()
        )));
    }
    let inner_len = usize::try_from(u32::from_le_bytes([
        padded[0], padded[1], padded[2], padded[3],
    ]))
    .map_err(|_| CollabError::Transport("envelope length overflow".to_owned()))?;
    let end = inner_len
        .checked_add(PROXIMITY_PAD_LEN_PREFIX_BYTES)
        .ok_or_else(|| CollabError::Transport("envelope end overflow".to_owned()))?;
    if inner_len == 0 || end > padded.len() {
        return Err(CollabError::Transport(format!(
            "invalid inner envelope length {inner_len} for bucket {}",
            padded.len()
        )));
    }
    let minimal_bucket = PROXIMITY_PAD_BUCKETS.iter().copied().find(|&b| end <= b);
    if minimal_bucket != Some(padded.len()) {
        return Err(CollabError::Transport(format!(
            "non-minimal proximity envelope bucket {} for framed length {end}",
            padded.len()
        )));
    }
    if padded[end..].iter().fold(0u8, |acc, &b| acc | b) != 0 {
        return Err(CollabError::Transport(
            "non-zero trailing padding byte rejected".to_owned(),
        ));
    }
    Ok(padded[4..end].to_vec())
}

/// Envelope version for `X-Wing` (`ML-KEM-768` + `X25519` + `ChaCha20-Poly1305`) DTN mailboxes.
pub const PROXIMITY_XWING_VERSION: u8 = 2;
const PROXIMITY_XWING_HKDF_INFO: &[u8] = b"srx.proximity.dtn.xwing.chacha20poly1305.v2";
const PROXIMITY_XWING_SIGN_DOMAIN: &[u8] = b"SRX-PROXIMITY-XWING-V2\0";

/// Hybrid `X-Wing` recipient public key (`ML-KEM-768` encapsulation key + `X25519` public key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XWingRecipientPublicKey {
    pub mlkem768_ek: Vec<u8>,
    pub x25519_pk: [u8; 32],
}

/// Hybrid `X-Wing` recipient secret key zeroized on drop.
pub struct XWingRecipientSecretKey {
    mlkem768_dk: Zeroizing<Vec<u8>>,
    mlkem768_ek: Vec<u8>,
    x25519: ProximityX25519Key,
}

impl std::fmt::Debug for XWingRecipientSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XWingRecipientSecretKey")
            .field("x25519_pk", &self.x25519.public_key())
            .finish_non_exhaustive()
    }
}

impl XWingRecipientSecretKey {
    /// Generates a deterministic hybrid `X-Wing` keypair via `srx-pqc-sys` and `RFC 7748` `X25519`.
    pub fn generate_from_seeds(
        mlkem_seed64: &[u8; srx_sandbox_sys::pqc::PQC_MLKEM768_KEYGEN_SEED_BYTES],
        x25519_secret: [u8; 32],
    ) -> Result<Self, CollabError> {
        if mlkem_seed64.iter().all(|&b| b == 0) {
            return Err(CollabError::Transport(
                "ML-KEM-768 keygen seed must not be all zeros".into(),
            ));
        }
        if x25519_secret == [0u8; 32] {
            return Err(CollabError::Transport(
                "X25519 secret key must not be all zeros".into(),
            ));
        }
        let (ek, dk) = srx_sandbox_sys::pqc::mlkem768_keypair(mlkem_seed64)
            .map_err(|e| CollabError::Transport(e.to_string()))?;
        Ok(Self {
            mlkem768_dk: Zeroizing::new(dk),
            mlkem768_ek: ek,
            x25519: ProximityX25519Key::from_secret_bytes(x25519_secret),
        })
    }

    /// Returns the public component of this hybrid `X-Wing` keypair.
    pub fn public_key(&self) -> XWingRecipientPublicKey {
        XWingRecipientPublicKey {
            mlkem768_ek: self.mlkem768_ek.clone(),
            x25519_pk: self.x25519.public_key(),
        }
    }
}

/// Hybrid `X-Wing` (`ML-KEM-768` + `X25519`) sealed DTN mailbox padded to a fixed bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XWingSealedMailbox {
    pub version: u8,
    pub envelope_id: [u8; 16],
    pub created_ns: i64,
    pub expires_ns: i64,
    pub mlkem768_ct: Vec<u8>,
    pub sender_ephemeral_x25519: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub sender_ed25519_pk: [u8; 32],
    pub sender_sig: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn xwing_aead_aad(
    version: u8,
    envelope_id: &[u8; 16],
    created_ns: i64,
    expires_ns: i64,
    mlkem768_ct: &[u8],
    sender_ephemeral_x25519: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    sender_ed25519_pk: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + 16 + 8 + 8 + mlkem768_ct.len() + 32 + 32 + 32);
    aad.push(version);
    aad.extend_from_slice(envelope_id);
    aad.extend_from_slice(&created_ns.to_le_bytes());
    aad.extend_from_slice(&expires_ns.to_le_bytes());
    aad.extend_from_slice(mlkem768_ct);
    aad.extend_from_slice(sender_ephemeral_x25519);
    aad.extend_from_slice(recipient_x25519_pk);
    aad.extend_from_slice(sender_ed25519_pk);
    aad
}

fn xwing_sig_transcript(mailbox: &XWingSealedMailbox) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        PROXIMITY_XWING_SIGN_DOMAIN.len()
            + 1
            + 16
            + 16
            + mailbox.mlkem768_ct.len()
            + 32
            + 12
            + 4
            + mailbox.ciphertext.len()
            + 32,
    );
    out.extend_from_slice(PROXIMITY_XWING_SIGN_DOMAIN);
    out.push(mailbox.version);
    out.extend_from_slice(&mailbox.envelope_id);
    out.extend_from_slice(&mailbox.created_ns.to_le_bytes());
    out.extend_from_slice(&mailbox.expires_ns.to_le_bytes());
    out.extend_from_slice(&mailbox.mlkem768_ct);
    out.extend_from_slice(&mailbox.sender_ephemeral_x25519);
    out.extend_from_slice(&mailbox.nonce);
    out.extend_from_slice(&(mailbox.ciphertext.len() as u32).to_le_bytes());
    out.extend_from_slice(&mailbox.ciphertext);
    out.extend_from_slice(&mailbox.sender_ed25519_pk);
    out
}

fn derive_xwing_aead_key(
    xwing_ss: &[u8; srx_sandbox_sys::pqc::PQC_XWING_SS_BYTES],
    nonce: &[u8; 12],
    envelope_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, CollabError> {
    let mut salt_buf = Vec::with_capacity(28);
    salt_buf.extend_from_slice(nonce);
    salt_buf.extend_from_slice(envelope_id);
    let salt = Salt::new(HKDF_SHA256, &salt_buf);
    let prk = salt.extract(xwing_ss);
    let okm = prk
        .expand(&[PROXIMITY_XWING_HKDF_INFO], KeyLen32)
        .map_err(|_| CollabError::Transport("HKDF expand failed for X-Wing mailbox".into()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    okm.fill(key.as_mut())
        .map_err(|_| CollabError::Transport("HKDF fill failed for X-Wing mailbox".into()))?;
    Ok(key)
}

/// Seals `plaintext` into a fixed-bucket padded, `Ed25519`-signed hybrid `X-Wing` DTN mailbox.
#[allow(clippy::too_many_arguments)]
pub fn seal_xwing_proximity_mailbox(
    plaintext: &[u8],
    confirm_large: bool,
    recipient: &XWingRecipientPublicKey,
    sender_signing_key: &SigningKey,
    envelope_id: [u8; 16],
    created_ns: i64,
    expires_ns: i64,
    mlkem_encap_seed32: &[u8; srx_sandbox_sys::pqc::PQC_MLKEM768_ENCAP_SEED_BYTES],
) -> Result<XWingSealedMailbox, CollabError> {
    validate_payload_size(plaintext.len(), confirm_large, "xwing-dtn")?;
    if envelope_id == [0u8; 16] {
        return Err(CollabError::Transport(
            "X-Wing envelope_id must not be all zeros".into(),
        ));
    }
    if created_ns <= 0 || expires_ns <= created_ns {
        return Err(CollabError::Transport(
            "X-Wing mailbox TTL expired before creation".into(),
        ));
    }
    if expires_ns.saturating_sub(created_ns) > DTN_MAX_TTL_NS {
        return Err(CollabError::Transport(
            "X-Wing mailbox TTL exceeds maximum 7 days".into(),
        ));
    }
    if recipient.x25519_pk == [0u8; 32] {
        return Err(CollabError::Transport(
            "recipient X25519 public key must not be all zeros".into(),
        ));
    }
    if recipient.mlkem768_ek.len() != srx_sandbox_sys::pqc::PQC_MLKEM768_EK_BYTES {
        return Err(CollabError::Transport(
            "invalid ML-KEM-768 encapsulation key length".into(),
        ));
    }
    if mlkem_encap_seed32.iter().all(|&b| b == 0) {
        return Err(CollabError::Transport(
            "ML-KEM-768 encapsulation seed must not be all zeros".into(),
        ));
    }
    let padded = pad_proximity_envelope(plaintext)?;
    let (mlkem768_ct, ss_m_raw) =
        srx_sandbox_sys::pqc::mlkem768_encapsulate(&recipient.mlkem768_ek, mlkem_encap_seed32)
            .map_err(|e| CollabError::Transport(e.to_string()))?;
    let ss_m = Zeroizing::new(ss_m_raw);
    let ephemeral = ProximityX25519Key::generate()?;
    let ephemeral_pk = ephemeral.public_key();
    let ss_x = ephemeral.agree_x25519(&recipient.x25519_pk)?;
    let xwing_ss = Zeroizing::new(
        srx_sandbox_sys::pqc::xwing_combine(&ss_m, &ss_x, &ephemeral_pk, &recipient.x25519_pk)
            .map_err(|e| CollabError::Transport(e.to_string()))?,
    );

    let sender_ed25519_pk = sender_signing_key.verifying_key().to_bytes();
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| CollabError::Transport("CSPRNG failure generating X-Wing nonce".into()))?;
    let key_bytes = derive_xwing_aead_key(&xwing_ss, &nonce_bytes, &envelope_id)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes.as_ref())
        .map_err(|_| CollabError::Transport("AEAD key init failed".into()))?;
    let aead_key = LessSafeKey::new(unbound);
    let aad = xwing_aead_aad(
        PROXIMITY_XWING_VERSION,
        &envelope_id,
        created_ns,
        expires_ns,
        &mlkem768_ct,
        &ephemeral_pk,
        &recipient.x25519_pk,
        &sender_ed25519_pk,
    );
    let mut in_out = padded;
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad.as_slice()),
            &mut in_out,
        )
        .map_err(|_| CollabError::Transport("X-Wing AEAD seal failed".into()))?;

    let mut mailbox = XWingSealedMailbox {
        version: PROXIMITY_XWING_VERSION,
        envelope_id,
        created_ns,
        expires_ns,
        mlkem768_ct,
        sender_ephemeral_x25519: ephemeral_pk,
        nonce: nonce_bytes,
        ciphertext: in_out,
        sender_ed25519_pk,
        sender_sig: vec![0u8; 64],
    };
    let sig = sender_signing_key.sign(&xwing_sig_transcript(&mailbox));
    mailbox.sender_sig = sig.to_bytes().to_vec();
    Ok(mailbox)
}

/// Opens and authenticates a hybrid `X-Wing` DTN mailbox with replay and TTL enforcement.
pub fn open_xwing_proximity_mailbox(
    mailbox: &XWingSealedMailbox,
    recipient: &XWingRecipientSecretKey,
    now_ns: i64,
    seen_envelopes: &mut BTreeSet<[u8; 16]>,
) -> Result<Vec<u8>, CollabError> {
    if mailbox.version != PROXIMITY_XWING_VERSION {
        return Err(CollabError::Transport(format!(
            "unsupported X-Wing mailbox version {}",
            mailbox.version
        )));
    }
    if now_ns <= 0
        || mailbox.created_ns <= 0
        || mailbox.expires_ns <= mailbox.created_ns
        || now_ns > mailbox.expires_ns
    {
        return Err(CollabError::Transport("X-Wing mailbox TTL expired".into()));
    }
    if mailbox.expires_ns.saturating_sub(mailbox.created_ns) > DTN_MAX_TTL_NS {
        return Err(CollabError::Transport(
            "X-Wing mailbox TTL exceeds maximum 7 days".into(),
        ));
    }
    if mailbox.envelope_id == [0u8; 16] {
        return Err(CollabError::Transport(
            "X-Wing envelope_id must not be all zeros".into(),
        ));
    }
    let valid_ct_bucket = mailbox
        .ciphertext
        .len()
        .checked_sub(PROXIMITY_AEAD_TAG_BYTES)
        .is_some_and(|n| PROXIMITY_PAD_BUCKETS.contains(&n));
    if !valid_ct_bucket {
        return Err(CollabError::Transport(
            "non-canonical X-Wing ciphertext bucket size".into(),
        ));
    }
    if mailbox.mlkem768_ct.len() != srx_sandbox_sys::pqc::PQC_MLKEM768_CT_BYTES {
        return Err(CollabError::Transport(
            "invalid ML-KEM-768 ciphertext length".into(),
        ));
    }
    if mailbox.sender_ephemeral_x25519 == [0u8; 32] {
        return Err(CollabError::Transport(
            "zero ephemeral X25519 key rejected".into(),
        ));
    }
    if seen_envelopes.contains(&mailbox.envelope_id) {
        return Err(CollabError::Transport("replayed X-Wing envelope_id".into()));
    }
    if mailbox.sender_ed25519_pk == [0u8; 32] {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: hex_encode(&mailbox.envelope_id),
        });
    }
    let vk = VerifyingKey::from_bytes(&mailbox.sender_ed25519_pk).map_err(|_| {
        CollabError::SignatureInvalid {
            op_id_hex: hex_encode(&mailbox.envelope_id),
        }
    })?;
    if vk.is_weak() {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: hex_encode(&mailbox.envelope_id),
        });
    }
    let sig_arr: [u8; 64] =
        mailbox
            .sender_sig
            .as_slice()
            .try_into()
            .map_err(|_| CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&mailbox.envelope_id),
            })?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(&xwing_sig_transcript(mailbox), &sig)
        .map_err(|_| CollabError::SignatureInvalid {
            op_id_hex: hex_encode(&mailbox.envelope_id),
        })?;

    let ss_m = Zeroizing::new(
        srx_sandbox_sys::pqc::mlkem768_decapsulate(
            recipient.mlkem768_dk.as_ref(),
            &mailbox.mlkem768_ct,
        )
        .map_err(|e| CollabError::Transport(e.to_string()))?,
    );
    let ss_x = recipient
        .x25519
        .agree_x25519(&mailbox.sender_ephemeral_x25519)?;
    let recipient_x25519_pk = recipient.x25519.public_key();
    let xwing_ss = Zeroizing::new(
        srx_sandbox_sys::pqc::xwing_combine(
            &ss_m,
            &ss_x,
            &mailbox.sender_ephemeral_x25519,
            &recipient_x25519_pk,
        )
        .map_err(|e| CollabError::Transport(e.to_string()))?,
    );

    let key_bytes = derive_xwing_aead_key(&xwing_ss, &mailbox.nonce, &mailbox.envelope_id)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes.as_ref())
        .map_err(|_| CollabError::Transport("AEAD key init failed".into()))?;
    let aead_key = LessSafeKey::new(unbound);
    let aad = xwing_aead_aad(
        mailbox.version,
        &mailbox.envelope_id,
        mailbox.created_ns,
        mailbox.expires_ns,
        &mailbox.mlkem768_ct,
        &mailbox.sender_ephemeral_x25519,
        &recipient_x25519_pk,
        &mailbox.sender_ed25519_pk,
    );
    let mut in_out = Zeroizing::new(mailbox.ciphertext.clone());
    let padded = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(mailbox.nonce),
            Aad::from(aad.as_slice()),
            in_out.as_mut(),
        )
        .map_err(|_| CollabError::Transport("X-Wing AEAD open failed".into()))?;
    let plain = unpad_proximity_envelope(padded)?;
    seen_envelopes.insert(mailbox.envelope_id);
    Ok(plain)
}

/// Computes the domain-separated 32-byte blind DTN bundle identifier for `padded_wire`.
pub fn compute_dtn_bundle_id(padded_wire: &[u8]) -> [u8; 32] {
    blake3::derive_key("srx.proximity.dtn.bundle.v1", padded_wire)
}

/// One opaque, padded store-and-forward bundle held inside [`ProximityDtnSpool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DtnSpoolBundle {
    pub bundle_id: [u8; 32],
    pub hop_count: u8,
    pub max_hops: u8,
    pub expires_ns: i64,
    pub local_origin: bool,
    pub padded_wire: Vec<u8>,
}

/// Compact anti-entropy summary of 8-byte bundle ID prefixes (`<= 2 KiB`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DtnHaveSummary {
    pub prefixes: Vec<[u8; DTN_HAVE_PREFIX_BYTES]>,
}

impl DtnHaveSummary {
    fn prefix_of(bundle_id: &[u8; 32]) -> [u8; DTN_HAVE_PREFIX_BYTES] {
        let mut p = [0u8; DTN_HAVE_PREFIX_BYTES];
        p.copy_from_slice(&bundle_id[..DTN_HAVE_PREFIX_BYTES]);
        p
    }
}

/// Bounded blind multi-hop store-and-forward DTN spool with replay suppression
/// and local-origin DoS eviction protection (`ADR-0018`).
#[derive(Debug, Default)]
pub struct ProximityDtnSpool {
    entries: Vec<DtnSpoolBundle>,
    total_bytes: usize,
    seen_set: BTreeSet<[u8; 32]>,
    seen_order: VecDeque<[u8; 32]>,
    tombstone_keys: BTreeMap<[u8; 32], [u8; 32]>,
    tombstone_key_order: VecDeque<[u8; 32]>,
    tombstoned_ids: BTreeSet<[u8; 32]>,
    tombstone_order: VecDeque<[u8; 32]>,
}

impl ProximityDtnSpool {
    /// Creates an empty blind DTN spool.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of retained bundles.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the spool holds zero bundles.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns total padded wire bytes currently retained.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns a privacy-safe counter snapshot partitioned into `Control`, `Bulk`, and tombstones.
    pub fn telemetry(&self) -> DtnSpoolTelemetry {
        let mut control_bundles = 0u32;
        let mut bulk_bundles = 0u32;
        for entry in &self.entries {
            match classify_bundle_priority(entry) {
                DtnPriorityPool::Control => control_bundles = control_bundles.saturating_add(1),
                DtnPriorityPool::Bulk => bulk_bundles = bulk_bundles.saturating_add(1),
            }
        }
        DtnSpoolTelemetry {
            queued_bundles: u32::try_from(self.entries.len()).unwrap_or(u32::MAX),
            control_bundles,
            bulk_bundles,
            tombstones: u32::try_from(self.tombstoned_ids.len()).unwrap_or(u32::MAX),
        }
    }

    /// Evicts expired bundles (`expires_ns <= now_ns`) and returns how many were dropped.
    pub fn evict_expired(&mut self, now_ns: i64) -> usize {
        let before = self.entries.len();
        let mut removed_bytes = 0usize;
        self.entries.retain(|b| {
            if b.expires_ns <= now_ns {
                removed_bytes = removed_bytes.saturating_add(b.padded_wire.len());
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        before.saturating_sub(self.entries.len())
    }

    fn record_seen(&mut self, id: [u8; 32]) {
        if self.seen_set.insert(id) {
            if self.seen_order.len() >= DTN_MAX_SEEN_IDS
                && let Some(oldest) = self.seen_order.pop_front()
            {
                self.seen_set.remove(&oldest);
            }
            self.seen_order.push_back(id);
        }
    }

    fn evict_one_for_capacity(&mut self, incoming_local: bool) -> bool {
        let local_count = self.entries.iter().filter(|b| b.local_origin).count();
        // Prefer highest hop count, then earliest expiry among non-local entries.
        let non_local_victim = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, b)| !b.local_origin)
            .max_by_key(|(_, b)| (b.hop_count, std::cmp::Reverse(b.expires_ns)))
            .map(|(idx, _)| idx);
        if let Some(idx) = non_local_victim {
            let removed = self.entries.remove(idx);
            self.total_bytes = self.total_bytes.saturating_sub(removed.padded_wire.len());
            return true;
        }
        // Only evict a local-origin bundle when incoming is also local or reserved slots are full.
        if incoming_local || local_count > DTN_SPOOL_LOCAL_RESERVED_SLOTS {
            let local_victim = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, b)| b.expires_ns)
                .map(|(idx, _)| idx);
            if let Some(idx) = local_victim {
                let removed = self.entries.remove(idx);
                self.total_bytes = self.total_bytes.saturating_sub(removed.padded_wire.len());
                return true;
            }
        }
        false
    }

    /// Validates, deduplicates, and stores a padded blind DTN bundle.
    ///
    /// Returns `Ok(true)` when newly inserted, or `Ok(false)` when suppressed as replay or
    /// dropped due to local-origin reservation pressure.
    pub fn insert(&mut self, bundle: DtnSpoolBundle, now_ns: i64) -> Result<bool, CollabError> {
        if now_ns <= 0 {
            return Err(CollabError::Transport(
                "spool insert now_ns must be positive".to_owned(),
            ));
        }
        if !PROXIMITY_PAD_BUCKETS.contains(&bundle.padded_wire.len()) {
            return Err(CollabError::Transport(format!(
                "spool bundle size {} is not a canonical padding bucket",
                bundle.padded_wire.len()
            )));
        }
        if bundle.max_hops == 0 || bundle.max_hops > DTN_MAX_HOPS {
            return Err(CollabError::Transport(format!(
                "spool bundle max_hops {} outside 1..={DTN_MAX_HOPS}",
                bundle.max_hops
            )));
        }
        if bundle.hop_count > bundle.max_hops {
            return Err(CollabError::Transport(format!(
                "spool bundle hop_count {} exceeds max_hops {}",
                bundle.hop_count, bundle.max_hops
            )));
        }
        if bundle.expires_ns <= now_ns {
            return Err(CollabError::Transport(
                "spool bundle is already expired".to_owned(),
            ));
        }
        if bundle.expires_ns.saturating_sub(now_ns) > DTN_MAX_TTL_NS {
            return Err(CollabError::Transport(
                "spool bundle TTL exceeds maximum 7 days".to_owned(),
            ));
        }
        let expected_id = compute_dtn_bundle_id(&bundle.padded_wire);
        if !bool::from(expected_id.ct_eq(&bundle.bundle_id)) {
            return Err(CollabError::Transport(
                "spool bundle_id does not match padded_wire digest".to_owned(),
            ));
        }
        if self.tombstoned_ids.contains(&bundle.bundle_id)
            || self.seen_set.contains(&bundle.bundle_id)
            || self
                .entries
                .iter()
                .any(|b| bool::from(b.bundle_id.ct_eq(&bundle.bundle_id)))
        {
            return Ok(false);
        }

        let _ = self.evict_expired(now_ns);
        let wire_len = bundle.padded_wire.len();
        if !bundle.local_origin {
            let mut local_entries: Vec<(i64, usize)> = self
                .entries
                .iter()
                .filter(|b| b.local_origin)
                .map(|b| (b.expires_ns, b.padded_wire.len()))
                .collect();
            local_entries.sort_unstable_by_key(|&(exp, _)| exp);
            let excess_local = local_entries
                .len()
                .saturating_sub(DTN_SPOOL_LOCAL_RESERVED_SLOTS);
            let protected = &local_entries[excess_local..];
            let protected_count = protected.len();
            let protected_bytes = protected
                .iter()
                .fold(0usize, |acc, &(_, len)| acc.saturating_add(len));
            if protected_count.saturating_add(1) > DTN_SPOOL_MAX_ENTRIES
                || protected_bytes.saturating_add(wire_len) > DTN_SPOOL_MAX_BYTES
            {
                return Ok(false);
            }
        }
        while self.entries.len() >= DTN_SPOOL_MAX_ENTRIES
            || self.total_bytes.saturating_add(wire_len) > DTN_SPOOL_MAX_BYTES
        {
            if !self.evict_one_for_capacity(bundle.local_origin) {
                return Ok(false);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(wire_len);
        self.record_seen(bundle.bundle_id);
        self.entries.push(bundle);
        Ok(true)
    }

    /// Builds a sorted, deduplicated anti-entropy [`DtnHaveSummary`] of live bundles.
    pub fn have_summary(&self, now_ns: i64) -> DtnHaveSummary {
        if now_ns <= 0 {
            return DtnHaveSummary::default();
        }
        let mut set = BTreeSet::new();
        for b in &self.entries {
            if b.expires_ns > now_ns {
                set.insert(DtnHaveSummary::prefix_of(&b.bundle_id));
            }
        }
        DtnHaveSummary {
            prefixes: set.into_iter().take(DTN_SPOOL_MAX_ENTRIES).collect(),
        }
    }

    /// Returns forwarding copies (`hop_count + 1`, `local_origin = false`) for bundles
    /// absent from `peer_have` and strictly below `max_hops`.
    pub fn missing_for_peer(&self, peer_have: &DtnHaveSummary, now_ns: i64) -> Vec<DtnSpoolBundle> {
        if now_ns <= 0 {
            return Vec::new();
        }
        let peer_set: BTreeSet<[u8; DTN_HAVE_PREFIX_BYTES]> = peer_have
            .prefixes
            .iter()
            .take(DTN_SPOOL_MAX_ENTRIES)
            .copied()
            .collect();
        let mut out = Vec::new();
        for b in &self.entries {
            if b.expires_ns <= now_ns || b.hop_count >= b.max_hops {
                continue;
            }
            let prefix = DtnHaveSummary::prefix_of(&b.bundle_id);
            if !peer_set.contains(&prefix) {
                out.push(DtnSpoolBundle {
                    bundle_id: b.bundle_id,
                    hop_count: b.hop_count.saturating_add(1),
                    max_hops: b.max_hops,
                    expires_ns: b.expires_ns,
                    local_origin: false,
                    padded_wire: b.padded_wire.clone(),
                });
            }
        }
        out
    }

    /// Returns missing bundles partitioned with `Control` (`<= 4 KiB`) ahead of `Bulk`.
    pub fn missing_for_peer_prioritized(
        &self,
        peer_have: &DtnHaveSummary,
        now_ns: i64,
    ) -> Vec<DtnSpoolBundle> {
        let missing = self.missing_for_peer(peer_have, now_ns);
        let mut control = Vec::new();
        let mut bulk = Vec::new();
        for b in missing {
            match classify_bundle_priority(&b) {
                DtnPriorityPool::Control => control.push(b),
                DtnPriorityPool::Bulk => bulk.push(b),
            }
        }
        control.extend(bulk);
        control
    }

    /// Registers a one-time Ed25519 verifying key authorized to tombstone `bundle_id`.
    pub fn register_tombstone_key(&mut self, bundle_id: [u8; 32], tombstone_vk: [u8; 32]) {
        if bundle_id == [0u8; 32]
            || !is_valid_ed25519_vk(&tombstone_vk)
            || self.tombstoned_ids.contains(&bundle_id)
        {
            return;
        }
        if !self.tombstone_keys.contains_key(&bundle_id) {
            while self.tombstone_keys.len() >= DTN_MAX_TOMBSTONE_KEYS {
                let Some(oldest) = self.tombstone_key_order.pop_front() else {
                    break;
                };
                self.tombstone_keys.remove(&oldest);
            }
            self.tombstone_key_order.push_back(bundle_id);
        }
        self.tombstone_keys.insert(bundle_id, tombstone_vk);
    }

    /// Verifies and applies a one-time [`DeliveryTombstone`], purging the bundle from the spool.
    pub fn apply_tombstone(&mut self, tombstone: &DeliveryTombstone) -> Result<bool, CollabError> {
        if tombstone.bundle_id == [0u8; 32] || tombstone.delivered_ns <= 0 {
            return Err(CollabError::Transport(
                "delivery tombstone requires non-zero bundle_id and positive delivered_ns"
                    .to_owned(),
            ));
        }
        if !is_valid_ed25519_vk(&tombstone.tombstone_vk) {
            return Err(CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&tombstone.bundle_id),
            });
        }
        let Some(registered_vk) = self.tombstone_keys.get(&tombstone.bundle_id) else {
            return Err(CollabError::Transport(
                "unknown bundle_id for delivery tombstone".to_owned(),
            ));
        };
        if !bool::from(registered_vk.ct_eq(&tombstone.tombstone_vk)) {
            return Err(CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&tombstone.bundle_id),
            });
        }
        let vk = VerifyingKey::from_bytes(&tombstone.tombstone_vk).map_err(|_| {
            CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&tombstone.bundle_id),
            }
        })?;
        let sig_bytes: [u8; 64] = tombstone.signature.as_slice().try_into().map_err(|_| {
            CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&tombstone.bundle_id),
            }
        })?;
        let sig = Signature::from_bytes(&sig_bytes);
        let transcript = tombstone_signing_bytes(tombstone.bundle_id, tombstone.delivered_ns);
        vk.verify_strict(&transcript, &sig)
            .map_err(|_| CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&tombstone.bundle_id),
            })?;

        // Consume one-time tombstone verifying key so the signed tombstone cannot be replayed.
        self.tombstone_keys.remove(&tombstone.bundle_id);
        self.tombstone_key_order
            .retain(|id| *id != tombstone.bundle_id);

        let mut removed_bytes = 0usize;
        self.entries.retain(|b| {
            if b.bundle_id == tombstone.bundle_id {
                removed_bytes = removed_bytes.saturating_add(b.padded_wire.len());
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        if self.tombstoned_ids.insert(tombstone.bundle_id) {
            if self.tombstone_order.len() >= DTN_MAX_TOMBSTONES
                && let Some(oldest) = self.tombstone_order.pop_front()
            {
                self.tombstoned_ids.remove(&oldest);
            }
            self.tombstone_order.push_back(tombstone.bundle_id);
        }
        self.record_seen(tombstone.bundle_id);
        Ok(true)
    }

    /// Returns whether `bundle_id` is currently marked delivered by a verified tombstone.
    pub fn is_tombstoned(&self, bundle_id: &[u8; 32]) -> bool {
        self.tombstoned_ids.contains(bundle_id)
    }

    /// Returns whether `bundle_id` has been seen or tombstoned by this spool.
    pub fn has_seen(&self, bundle_id: &[u8; 32]) -> bool {
        self.seen_set.contains(bundle_id)
    }

    /// Persists the spool atomically as a `0600` non-symlink file inside `dir`.
    pub fn save_to_dir(&self, dir: &std::path::Path) -> Result<std::path::PathBuf, CollabError> {
        use std::io::Write;
        ensure_private_spool_dir(dir)?;
        let dst = dir.join(PROXIMITY_SPOOL_FILE_NAME);
        if let Ok(meta) = std::fs::symlink_metadata(&dst) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CollabError::Transport(
                    "DTN spool destination must not be a symlink or special file".to_owned(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    return Err(CollabError::Transport(
                        "DTN spool destination must not be a hardlink".to_owned(),
                    ));
                }
            }
        }

        let snapshot = PersistedDtnSpool {
            version: PROXIMITY_SPOOL_FORMAT_VERSION,
            entries: self.entries.clone(),
            seen_order: self.seen_order.iter().copied().collect(),
            tombstone_keys: self.tombstone_keys.iter().map(|(k, v)| (*k, *v)).collect(),
            tombstone_order: self.tombstone_order.iter().copied().collect(),
        };
        let encoded = postcard::to_allocvec(&snapshot)
            .map_err(|e| CollabError::Transport(format!("encode DTN spool: {e}")))?;
        if encoded.len() > PROXIMITY_SPOOL_MAX_DISK_BYTES {
            return Err(CollabError::Transport(format!(
                "encoded DTN spool {} bytes exceeds {PROXIMITY_SPOOL_MAX_DISK_BYTES}",
                encoded.len()
            )));
        }

        let mut rand_bytes = [0u8; 12];
        SystemRandom::new().fill(&mut rand_bytes).map_err(|_| {
            CollabError::Transport("CSPRNG failure generating spool temp name".to_owned())
        })?;
        let tmp_name = format!(
            ".dtn-spool.tmp.{}.{}",
            std::process::id(),
            hex_encode(&rand_bytes)
        );
        let tmp_path = dir.join(tmp_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| CollabError::Transport(format!("create temp DTN spool: {e}")))?;
        let write_res = file.write_all(&encoded).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CollabError::Transport(format!("write temp DTN spool: {e}")));
        }

        if let Ok(meta) = std::fs::symlink_metadata(&dst) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(CollabError::Transport(
                    "DTN spool destination became a symlink or special file".to_owned(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(CollabError::Transport(
                        "DTN spool destination became a hardlink".to_owned(),
                    ));
                }
            }
        }
        std::fs::rename(&tmp_path, &dst).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            CollabError::Transport(format!("commit DTN spool file: {e}"))
        })?;
        Ok(dst)
    }

    /// Loads persisted spool state from `dir`, rejecting symlinks/oversize files and pruning expired entries.
    pub fn load_from_dir(dir: &std::path::Path, now_ns: i64) -> Result<Self, CollabError> {
        use std::io::Read;
        if now_ns <= 0 {
            return Err(CollabError::Transport(
                "DTN spool load now_ns must be positive".to_owned(),
            ));
        }
        if dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(CollabError::Transport(
                "DTN spool directory must not contain '..' traversal".to_owned(),
            ));
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CollabError::Transport(
                        "DTN spool directory must be a non-symlink directory".to_owned(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => {
                return Err(CollabError::Transport(format!("stat DTN spool dir: {e}")));
            }
        }

        let src = dir.join(PROXIMITY_SPOOL_FILE_NAME);
        let meta = match std::fs::symlink_metadata(&src) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => {
                return Err(CollabError::Transport(format!("stat DTN spool file: {e}")));
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(CollabError::Transport(
                "DTN spool file must be a regular non-symlink file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return Err(CollabError::Transport(
                    "DTN spool file must not be a hardlink".to_owned(),
                ));
            }
        }
        if meta.len() > PROXIMITY_SPOOL_MAX_DISK_BYTES as u64 {
            return Err(CollabError::Transport(format!(
                "DTN spool file exceeds {PROXIMITY_SPOOL_MAX_DISK_BYTES} bytes"
            )));
        }

        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        let file = opts
            .open(&src)
            .map_err(|e| CollabError::Transport(format!("open DTN spool file: {e}")))?;
        let file_meta = file
            .metadata()
            .map_err(|e| CollabError::Transport(format!("fstat DTN spool file: {e}")))?;
        if !file_meta.file_type().is_file() {
            return Err(CollabError::Transport(
                "opened DTN spool file is not a regular file".to_owned(),
            ));
        }
        if file_meta.len() > PROXIMITY_SPOOL_MAX_DISK_BYTES as u64 {
            return Err(CollabError::Transport(format!(
                "DTN spool file exceeds {PROXIMITY_SPOOL_MAX_DISK_BYTES} bytes"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if file_meta.nlink() > 1 {
                return Err(CollabError::Transport(
                    "opened DTN spool file must not be a hardlink".to_owned(),
                ));
            }
            if (file_meta.dev(), file_meta.ino()) != (meta.dev(), meta.ino()) {
                return Err(CollabError::Transport(
                    "DTN spool file changed between stat and open".to_owned(),
                ));
            }
        }

        let mut bytes = Vec::new();
        file.take((PROXIMITY_SPOOL_MAX_DISK_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| CollabError::Transport(format!("read DTN spool file: {e}")))?;
        if bytes.len() > PROXIMITY_SPOOL_MAX_DISK_BYTES {
            return Err(CollabError::Transport(format!(
                "DTN spool file exceeds {PROXIMITY_SPOOL_MAX_DISK_BYTES} bytes"
            )));
        }

        let (snapshot, rest) = postcard::take_from_bytes::<PersistedDtnSpool>(&bytes)
            .map_err(|e| CollabError::Transport(format!("decode DTN spool file: {e}")))?;
        if !rest.is_empty() {
            return Err(CollabError::Transport(
                "DTN spool file contains trailing bytes".to_owned(),
            ));
        }
        if snapshot.version != PROXIMITY_SPOOL_FORMAT_VERSION {
            return Err(CollabError::Transport(format!(
                "unsupported DTN spool version {}",
                snapshot.version
            )));
        }
        if snapshot.entries.len() > DTN_SPOOL_MAX_ENTRIES {
            return Err(CollabError::Transport(format!(
                "DTN spool entry count {} exceeds {DTN_SPOOL_MAX_ENTRIES}",
                snapshot.entries.len()
            )));
        }
        if snapshot.seen_order.len() > DTN_MAX_SEEN_IDS {
            return Err(CollabError::Transport(format!(
                "DTN spool seen_order length {} exceeds {DTN_MAX_SEEN_IDS}",
                snapshot.seen_order.len()
            )));
        }
        if snapshot.tombstone_keys.len() > DTN_MAX_TOMBSTONE_KEYS {
            return Err(CollabError::Transport(format!(
                "DTN spool tombstone_keys length {} exceeds {DTN_MAX_TOMBSTONE_KEYS}",
                snapshot.tombstone_keys.len()
            )));
        }
        if snapshot.tombstone_order.len() > DTN_MAX_TOMBSTONES {
            return Err(CollabError::Transport(format!(
                "DTN spool tombstone_order length {} exceeds {DTN_MAX_TOMBSTONES}",
                snapshot.tombstone_order.len()
            )));
        }

        let mut spool = Self::new();
        for id in snapshot.tombstone_order {
            if id == [0u8; 32] {
                return Err(CollabError::Transport(
                    "DTN spool contains zero tombstone bundle_id".to_owned(),
                ));
            }
            if spool.tombstoned_ids.insert(id) {
                spool.tombstone_order.push_back(id);
            }
        }
        for (bundle_id, vk) in snapshot.tombstone_keys {
            if bundle_id == [0u8; 32] || !is_valid_ed25519_vk(&vk) {
                return Err(CollabError::Transport(
                    "DTN spool contains invalid tombstone verifying key".to_owned(),
                ));
            }
            spool.register_tombstone_key(bundle_id, vk);
        }

        let mut seen_entry_ids = BTreeSet::new();
        let mut total_bytes = 0usize;
        for entry in &snapshot.entries {
            if entry.max_hops == 0 || entry.max_hops > DTN_MAX_HOPS {
                return Err(CollabError::Transport(
                    "persisted DTN bundle has invalid max_hops".to_owned(),
                ));
            }
            if entry.hop_count > entry.max_hops {
                return Err(CollabError::Transport(
                    "persisted DTN bundle hop_count exceeds max_hops".to_owned(),
                ));
            }
            if !PROXIMITY_PAD_BUCKETS.contains(&entry.padded_wire.len()) {
                return Err(CollabError::Transport(
                    "persisted DTN bundle has non-canonical padding bucket".to_owned(),
                ));
            }
            let expected_id = compute_dtn_bundle_id(&entry.padded_wire);
            if !bool::from(expected_id.ct_eq(&entry.bundle_id)) {
                return Err(CollabError::Transport(
                    "persisted DTN bundle_id does not match padded_wire digest".to_owned(),
                ));
            }
            if entry.expires_ns <= 0 {
                return Err(CollabError::Transport(
                    "persisted DTN bundle has non-positive expires_ns".to_owned(),
                ));
            }
            if entry.expires_ns > now_ns && entry.expires_ns.saturating_sub(now_ns) > DTN_MAX_TTL_NS
            {
                return Err(CollabError::Transport(
                    "persisted DTN bundle TTL exceeds maximum 7 days".to_owned(),
                ));
            }
            if !seen_entry_ids.insert(entry.bundle_id) {
                return Err(CollabError::Transport(
                    "persisted DTN spool contains duplicate bundle_id".to_owned(),
                ));
            }
            if spool.tombstoned_ids.contains(&entry.bundle_id) {
                return Err(CollabError::Transport(
                    "persisted DTN spool resurrects tombstoned bundle".to_owned(),
                ));
            }
            total_bytes = total_bytes
                .checked_add(entry.padded_wire.len())
                .ok_or_else(|| CollabError::Transport("DTN spool byte overflow".to_owned()))?;
            if total_bytes > DTN_SPOOL_MAX_BYTES {
                return Err(CollabError::Transport(format!(
                    "DTN spool total bytes {total_bytes} exceeds {DTN_SPOOL_MAX_BYTES}"
                )));
            }
        }
        spool.entries = snapshot.entries;
        spool.total_bytes = total_bytes;
        for id in snapshot.seen_order {
            spool.record_seen(id);
        }
        let _ = spool.evict_expired(now_ns);
        Ok(spool)
    }
}

fn is_valid_ed25519_vk(vk_bytes: &[u8; 32]) -> bool {
    if vk_bytes.iter().fold(0u8, |acc, &b| acc | b) == 0 {
        return false;
    }
    VerifyingKey::from_bytes(vk_bytes).is_ok_and(|vk| !vk.is_weak())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedDtnSpool {
    version: u8,
    entries: Vec<DtnSpoolBundle>,
    seen_order: Vec<[u8; 32]>,
    tombstone_keys: Vec<([u8; 32], [u8; 32])>,
    tombstone_order: Vec<[u8; 32]>,
}

fn ensure_private_spool_dir(dir: &std::path::Path) -> Result<(), CollabError> {
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CollabError::Transport(
            "DTN spool directory must not contain '..' traversal".to_owned(),
        ));
    }
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(CollabError::Transport(
                    "DTN spool directory must be a regular non-symlink directory".to_owned(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)
                .map_err(|err| CollabError::Transport(format!("create DTN spool dir: {err}")))?;
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|err| CollabError::Transport(format!("stat DTN spool dir: {err}")))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(CollabError::Transport(
                    "DTN spool directory must not be a symlink".to_owned(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(
                    |err| CollabError::Transport(format!("chmod 0700 DTN spool dir: {err}")),
                )?;
            }
        }
        Err(e) => {
            return Err(CollabError::Transport(format!("stat DTN spool dir: {e}")));
        }
    }
    Ok(())
}

/// Maximum allowed decompression expansion ratio for DTN payloads.
pub const DTN_MAX_COMPRESSION_RATIO: usize = 8;
/// Maximum padded wire size classified into the high-priority `Control` pool (`4 KiB`).
pub const DTN_CONTROL_PREEMPT_BYTES: usize = 4_096;
/// Maximum retained delivery tombstone IDs in [`ProximityDtnSpool`].
pub const DTN_MAX_TOMBSTONES: usize = 512;
const DTN_TOMBSTONE_DOMAIN: &[u8] = b"SRX-DTN-TOMBSTONE-V1\0";

/// Priority scheduling pool for split DTN control/bulk forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtnPriorityPool {
    Control,
    Bulk,
}

/// Classifies a DTN bundle into `Control` (`<= 4 KiB`) or `Bulk`.
pub fn classify_bundle_priority(bundle: &DtnSpoolBundle) -> DtnPriorityPool {
    if bundle.padded_wire.len() <= DTN_CONTROL_PREEMPT_BYTES {
        DtnPriorityPool::Control
    } else {
        DtnPriorityPool::Bulk
    }
}

/// Transfers up to `max_bundles` missing bundles from `sender` to `receiver`,
/// preempting `Control` (`<= 4 KiB`) ahead of `Bulk` and skipping tombstoned IDs.
pub fn exchange_dtn_spools_prioritized(
    sender: &ProximityDtnSpool,
    receiver: &mut ProximityDtnSpool,
    now_ns: i64,
    max_bundles: usize,
) -> Result<usize, CollabError> {
    if now_ns <= 0 {
        return Err(CollabError::Transport(
            "DTN spool exchange now_ns must be positive".to_owned(),
        ));
    }
    if max_bundles == 0 {
        return Ok(0);
    }
    let peer_have = receiver.have_summary(now_ns);
    let missing = sender.missing_for_peer_prioritized(&peer_have, now_ns);
    let mut transferred = 0usize;
    for bundle in missing {
        if transferred >= max_bundles {
            break;
        }
        if receiver.is_tombstoned(&bundle.bundle_id) {
            continue;
        }
        if receiver.insert(bundle, now_ns)? {
            transferred += 1;
        }
    }
    Ok(transferred)
}

/// Framed pure-Rust zero-dep compression-before-seal (`mode = 0x01` RLE or `0x00` raw).
pub fn compress_dtn_payload(plain: &[u8]) -> Result<Vec<u8>, CollabError> {
    if plain.is_empty() || plain.len() > PROXIMITY_HARD_MAX_BYTES {
        return Err(CollabError::Transport(format!(
            "DTN compress payload length {} outside 1..={PROXIMITY_HARD_MAX_BYTES}",
            plain.len()
        )));
    }
    let mut rle = Vec::with_capacity(plain.len());
    let mut i = 0usize;
    while i < plain.len() {
        let mut run = 1usize;
        while i + run < plain.len() && run < 130 && plain[i + run] == plain[i] {
            run += 1;
        }
        if run >= 3 {
            rle.push(0x80 | ((run - 3) as u8));
            rle.push(plain[i]);
            i += run;
        } else {
            let start = i;
            let mut lit = 0usize;
            while i + lit < plain.len() && lit < 128 {
                let mut peek = 1usize;
                while i + lit + peek < plain.len()
                    && peek < 3
                    && plain[i + lit + peek] == plain[i + lit]
                {
                    peek += 1;
                }
                if peek >= 3 {
                    break;
                }
                lit += 1;
            }
            if lit == 0 {
                lit = 1;
            }
            rle.push((lit - 1) as u8);
            rle.extend_from_slice(&plain[start..start + lit]);
            i += lit;
        }
    }

    let len_le = u32::try_from(plain.len())
        .map_err(|_| CollabError::Transport("DTN payload length overflow".to_owned()))?
        .to_le_bytes();
    if rle.len() < plain.len() && plain.len() <= rle.len().saturating_mul(DTN_MAX_COMPRESSION_RATIO)
    {
        let mut out = Vec::with_capacity(5 + rle.len());
        out.push(0x01);
        out.extend_from_slice(&len_le);
        out.extend_from_slice(&rle);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(5 + plain.len());
        out.push(0x00);
        out.extend_from_slice(&len_le);
        out.extend_from_slice(plain);
        Ok(out)
    }
}

/// Decompresses a framed DTN payload with strict anti-decompression-bomb bounds (`<= 8x`).
pub fn decompress_dtn_payload(encoded: &[u8]) -> Result<Vec<u8>, CollabError> {
    if encoded.len() > DTN_MAX_COMPRESSED_FRAME_BYTES {
        return Err(CollabError::Transport(format!(
            "DTN compressed frame {} bytes exceeds {DTN_MAX_COMPRESSED_FRAME_BYTES}",
            encoded.len()
        )));
    }
    if encoded.len() < 5 {
        return Err(CollabError::Transport(
            "DTN compressed frame shorter than 5-byte header".to_owned(),
        ));
    }
    let mode = encoded[0];
    let expected_len = usize::try_from(u32::from_le_bytes([
        encoded[1], encoded[2], encoded[3], encoded[4],
    ]))
    .map_err(|_| CollabError::Transport("DTN uncompressed length overflow".to_owned()))?;
    if expected_len == 0 || expected_len > PROXIMITY_HARD_MAX_BYTES {
        return Err(CollabError::Transport(format!(
            "DTN uncompressed length {expected_len} outside 1..={PROXIMITY_HARD_MAX_BYTES}"
        )));
    }
    let body = &encoded[5..];
    match mode {
        0x00 => {
            if body.len() != expected_len {
                return Err(CollabError::Transport(
                    "DTN raw payload length mismatch".to_owned(),
                ));
            }
            Ok(body.to_vec())
        }
        0x01 => {
            if expected_len > body.len().saturating_mul(DTN_MAX_COMPRESSION_RATIO) {
                return Err(CollabError::Transport(format!(
                    "DTN compression ratio exceeds {DTN_MAX_COMPRESSION_RATIO}x limit"
                )));
            }
            let mut out = Vec::with_capacity(expected_len);
            let mut pos = 0usize;
            while pos < body.len() {
                let tag = body[pos];
                pos += 1;
                if (tag & 0x80) != 0 {
                    let count = usize::from(tag & 0x7f) + 3;
                    if pos >= body.len() || out.len().saturating_add(count) > expected_len {
                        return Err(CollabError::Transport(
                            "malformed or oversized DTN RLE run".to_owned(),
                        ));
                    }
                    let byte = body[pos];
                    pos += 1;
                    out.resize(out.len() + count, byte);
                } else {
                    let count = usize::from(tag) + 1;
                    if pos.saturating_add(count) > body.len()
                        || out.len().saturating_add(count) > expected_len
                    {
                        return Err(CollabError::Transport(
                            "malformed or oversized DTN literal block".to_owned(),
                        ));
                    }
                    out.extend_from_slice(&body[pos..pos + count]);
                    pos += count;
                }
            }
            if out.len() != expected_len {
                return Err(CollabError::Transport(
                    "DTN decompressed byte count mismatch".to_owned(),
                ));
            }
            Ok(out)
        }
        _ => Err(CollabError::Transport(format!(
            "unsupported DTN compression mode 0x{mode:02x}"
        ))),
    }
}

/// Revocation-driven rotating discovery key (`K_disc`) epoch state.
pub struct DiscoveryEpochState {
    epoch: u64,
    k_disc: Zeroizing<[u8; 32]>,
    revoked_peers: BTreeSet<[u8; 32]>,
    revoked_order: VecDeque<[u8; 32]>,
}

impl std::fmt::Debug for DiscoveryEpochState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryEpochState")
            .field("epoch", &self.epoch)
            .field("revoked_count", &self.revoked_peers.len())
            .finish_non_exhaustive()
    }
}

impl DiscoveryEpochState {
    /// Initializes epoch `1` from `initial_seed`.
    pub fn new(initial_seed: [u8; 32]) -> Self {
        Self {
            epoch: 1,
            k_disc: Zeroizing::new(initial_seed),
            revoked_peers: BTreeSet::new(),
            revoked_order: VecDeque::new(),
        }
    }

    /// Initializes epoch `1`, rejecting an all-zero `initial_seed`.
    pub fn try_new(initial_seed: [u8; 32]) -> Result<Self, CollabError> {
        if initial_seed.iter().fold(0u8, |acc, &b| acc | b) == 0 {
            return Err(CollabError::Transport(
                "DiscoveryEpochState initial_seed must not be all-zero".to_owned(),
            ));
        }
        Ok(Self::new(initial_seed))
    }

    /// Returns the active discovery epoch.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns whether `peer_id` is currently recorded in the revoked peer set.
    pub fn is_peer_revoked(&self, peer_id: &[u8; 32]) -> bool {
        self.revoked_peers.contains(peer_id)
    }

    /// Derives a truncated 16-byte rotating beacon tag for `time_slot`.
    pub fn beacon_tag(&self, time_slot: u64) -> [u8; 16] {
        let mut msg = [0u8; 48];
        msg[..32].copy_from_slice(self.k_disc.as_ref());
        msg[32..40].copy_from_slice(&self.epoch.to_le_bytes());
        msg[40..48].copy_from_slice(&time_slot.to_le_bytes());
        let mut derived = blake3::derive_key("srx.proximity.dtn.kdisc.v1", &msg);
        msg.zeroize();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&derived[..16]);
        derived.zeroize();
        tag
    }

    /// Verifies a beacon tag in constant time, rejecting zero/stale epochs or zero key material.
    pub fn verify_beacon_tag(&self, epoch: u64, time_slot: u64, tag: &[u8; 16]) -> bool {
        if epoch == 0 || epoch != self.epoch {
            return false;
        }
        if self.k_disc.as_ref().iter().fold(0u8, |acc, &b| acc | b) == 0 {
            return false;
        }
        let expected = self.beacon_tag(time_slot);
        bool::from(expected.ct_eq(tag))
    }

    /// Rotates `K_disc` forward on peer revocation so prior-epoch beacons fail immediately.
    pub fn rotate_on_revocation(
        &mut self,
        revoked_peer_id: [u8; 32],
        fresh_entropy: [u8; 32],
    ) -> u64 {
        if self.revoked_peers.insert(revoked_peer_id) {
            if self.revoked_order.len() >= DTN_MAX_REVOKED_PEERS
                && let Some(oldest) = self.revoked_order.pop_front()
            {
                self.revoked_peers.remove(&oldest);
            }
            self.revoked_order.push_back(revoked_peer_id);
        }
        let next_epoch = self.epoch.saturating_add(1);
        let mut material = [0u8; 104];
        material[..32].copy_from_slice(self.k_disc.as_ref());
        material[32..64].copy_from_slice(&revoked_peer_id);
        material[64..96].copy_from_slice(&fresh_entropy);
        material[96..104].copy_from_slice(&next_epoch.to_le_bytes());
        let mut next_key = blake3::derive_key("srx.proximity.dtn.kdisc.rotate.v1", &material);
        material.zeroize();
        self.k_disc = Zeroizing::new(next_key);
        next_key.zeroize();
        self.epoch = next_epoch;
        next_epoch
    }
}

/// One-time signed delivery tombstone allowing blind carriers to purge delivered bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryTombstone {
    pub bundle_id: [u8; 32],
    pub delivered_ns: i64,
    pub tombstone_vk: [u8; 32],
    pub signature: Vec<u8>,
}

fn tombstone_signing_bytes(bundle_id: [u8; 32], delivered_ns: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(DTN_TOMBSTONE_DOMAIN.len() + 32 + 8);
    out.extend_from_slice(DTN_TOMBSTONE_DOMAIN);
    out.extend_from_slice(&bundle_id);
    out.extend_from_slice(&delivered_ns.to_le_bytes());
    out
}

/// Signs a one-time [`DeliveryTombstone`] for `bundle_id`.
pub fn sign_delivery_tombstone(
    bundle_id: [u8; 32],
    delivered_ns: i64,
    one_time_sk: &SigningKey,
) -> DeliveryTombstone {
    let msg = tombstone_signing_bytes(bundle_id, delivered_ns);
    let sig = one_time_sk.sign(&msg);
    DeliveryTombstone {
        bundle_id,
        delivered_ns,
        tombstone_vk: one_time_sk.verifying_key().to_bytes(),
        signature: sig.to_bytes().to_vec(),
    }
}

// Pure-Rust constant-time RFC 7748 X25519 lives in `crate::x25519`.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CollabSurfaceKind, PeerIdentity};

    #[test]
    fn open_rejects_inner_outer_header_mismatch() -> Result<(), CollabError> {
        let sender_sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let sender_id = sender_sk.verifying_key().to_bytes();
        let recipient_key = ProximityX25519Key::from_secret_bytes([0x72u8; 32]);
        let recipient_id = [0x73u8; 32];
        let mut registry = PeerRegistry::new();
        registry.register(PeerIdentity {
            node_id: sender_id,
            device_label: "peer".to_owned(),
            surface: CollabSurfaceKind::DesktopGui,
            revoked: false,
        });

        let outer_epoch = 10u64;
        let inner_entry = MailboxEntry {
            recipient_node_id: recipient_id,
            sender_node_id: sender_id,
            epoch: outer_epoch + 1,
            seq: 1,
            mls_ciphertext: b"header-mismatch".to_vec(),
            expires_ns: 2_000,
        };
        let mut pt = postcard::to_allocvec(&inner_entry)
            .map_err(|e| CollabError::Transport(e.to_string()))?;
        let eph = ProximityX25519Key::from_secret_bytes([0x74u8; 32]);
        let eph_pk = eph.public_key();
        let rec_pk = recipient_key.public_key();
        let shared = eph.agree_x25519(&rec_pk)?;
        let nonce = [0x75u8; 12];
        let key_bytes = derive_aead_key(&shared, &nonce, &eph_pk, &rec_pk)?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes.as_ref())
            .map_err(|_| CollabError::Transport("unbound".into()))?;
        let aead_key = LessSafeKey::new(unbound);
        let aad = build_aad(&sender_id, &recipient_id, &eph_pk, outer_epoch, 1, 2_000);
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_slice()),
                &mut pt,
            )
            .map_err(|_| CollabError::Transport("seal".into()))?;
        let mut sealed = ProximitySealedBox {
            sender_node_id: sender_id,
            recipient_node_id: recipient_id,
            sender_ephemeral_x25519: eph_pk,
            nonce,
            epoch: outer_epoch,
            seq: 1,
            expires_ns: 2_000,
            ciphertext: pt,
            sshsig_armor: String::new(),
        };
        let sig = sender_sk.sign(&canonical_seal_bytes(&sealed));
        sealed.sshsig_armor = encode_sshsig_armor(&sig.to_bytes());
        let payload =
            postcard::to_allocvec(&sealed).map_err(|e| CollabError::Transport(e.to_string()))?;
        let frame = WanFrame {
            channel: PROXIMITY_WAN_CHANNEL,
            flags: 0,
            payload,
        };
        let mut rollup = ProximityAuditRollup::default();
        assert!(
            open_proximity_mailbox(&frame, &recipient_key, &registry, 1_000, &mut rollup).is_err()
        );
        assert_eq!(rollup.dropped_invalid_packets, 1);
        Ok(())
    }

    #[test]
    fn sanitize_change_id_hint_strips_shell_and_control_chars() {
        assert_eq!(sanitize_change_id_hint("chg-42_a.b"), "chg-42_a.b");
        assert_eq!(sanitize_change_id_hint("chg;rm -rf /\n"), "chgrm-rf");
        assert_eq!(sanitize_change_id_hint("\u{202E}!!!"), "<change-id>");
    }

    #[test]
    fn open_rejects_bad_clock_trailing_bytes_zero_eph_and_weak_sender() -> Result<(), CollabError> {
        let sender_sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let sender_id = sender_sk.verifying_key().to_bytes();
        let recipient_key = ProximityX25519Key::from_secret_bytes([0x62u8; 32]);
        let recipient_id = [0x63u8; 32];
        let mut registry = PeerRegistry::new();
        registry.register(PeerIdentity {
            node_id: sender_id,
            device_label: "peer".to_owned(),
            surface: CollabSurfaceKind::DesktopGui,
            revoked: false,
        });
        let entry = MailboxEntry {
            recipient_node_id: recipient_id,
            sender_node_id: sender_id,
            epoch: 1,
            seq: 1,
            mls_ciphertext: b"ok".to_vec(),
            expires_ns: 2_000,
        };
        let frame = seal_proximity_mailbox(
            &entry,
            &sender_sk,
            &recipient_key.public_key(),
            false,
            "chg-1",
        )?;
        let mut rollup = ProximityAuditRollup::default();

        // Reject now_ns <= 0.
        assert!(open_proximity_mailbox(&frame, &recipient_key, &registry, 0, &mut rollup).is_err());
        assert!(
            open_proximity_mailbox(&frame, &recipient_key, &registry, -1, &mut rollup).is_err()
        );

        // Reject trailing bytes after outer ProximitySealedBox.
        let mut outer_trail = frame.clone();
        outer_trail.payload.push(0xAA);
        assert!(
            open_proximity_mailbox(&outer_trail, &recipient_key, &registry, 1_000, &mut rollup)
                .is_err()
        );

        // Reject trailing bytes inside AEAD plaintext.
        let mut pt =
            postcard::to_allocvec(&entry).map_err(|e| CollabError::Transport(e.to_string()))?;
        pt.push(0xBB);
        let eph = ProximityX25519Key::from_secret_bytes([0x64u8; 32]);
        let eph_pk = eph.public_key();
        let rec_pk = recipient_key.public_key();
        let shared = eph.agree_x25519(&rec_pk)?;
        let nonce = [0x65u8; 12];
        let key_bytes = derive_aead_key(&shared, &nonce, &eph_pk, &rec_pk)?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes.as_ref())
            .map_err(|_| CollabError::Transport("unbound".into()))?;
        let aead_key = LessSafeKey::new(unbound);
        let aad = build_aad(&sender_id, &recipient_id, &eph_pk, 1, 1, 2_000);
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_slice()),
                &mut pt,
            )
            .map_err(|_| CollabError::Transport("seal".into()))?;
        let mut sealed_trail = ProximitySealedBox {
            sender_node_id: sender_id,
            recipient_node_id: recipient_id,
            sender_ephemeral_x25519: eph_pk,
            nonce,
            epoch: 1,
            seq: 1,
            expires_ns: 2_000,
            ciphertext: pt,
            sshsig_armor: String::new(),
        };
        let sig = sender_sk.sign(&canonical_seal_bytes(&sealed_trail));
        sealed_trail.sshsig_armor = encode_sshsig_armor(&sig.to_bytes());
        let trail_frame = WanFrame {
            channel: PROXIMITY_WAN_CHANNEL,
            flags: 0,
            payload: postcard::to_allocvec(&sealed_trail)
                .map_err(|e| CollabError::Transport(e.to_string()))?,
        };
        assert!(
            open_proximity_mailbox(&trail_frame, &recipient_key, &registry, 1_000, &mut rollup)
                .is_err()
        );

        // Reject zero ephemeral X25519 key.
        let mut zero_eph = sealed_trail;
        zero_eph.sender_ephemeral_x25519 = [0u8; 32];
        let zero_eph_frame = WanFrame {
            channel: PROXIMITY_WAN_CHANNEL,
            flags: 0,
            payload: postcard::to_allocvec(&zero_eph)
                .map_err(|e| CollabError::Transport(e.to_string()))?,
        };
        assert!(
            open_proximity_mailbox(
                &zero_eph_frame,
                &recipient_key,
                &registry,
                1_000,
                &mut rollup
            )
            .is_err()
        );

        // Reject weak Ed25519 sender key (order-8 point).
        let mut weak_id = [0u8; 32];
        weak_id[0] = 1;
        registry.register(PeerIdentity {
            node_id: weak_id,
            device_label: "weak".to_owned(),
            surface: CollabSurfaceKind::DesktopGui,
            revoked: false,
        });
        let mut weak_box = zero_eph;
        weak_box.sender_ephemeral_x25519 = eph_pk;
        weak_box.sender_node_id = weak_id;
        let weak_frame = WanFrame {
            channel: PROXIMITY_WAN_CHANNEL,
            flags: 0,
            payload: postcard::to_allocvec(&weak_box)
                .map_err(|e| CollabError::Transport(e.to_string()))?,
        };
        assert!(matches!(
            open_proximity_mailbox(&weak_frame, &recipient_key, &registry, 1_000, &mut rollup),
            Err(CollabError::SignatureInvalid { .. })
        ));
        Ok(())
    }

    #[test]
    fn unpad_rejects_non_minimal_bucket_and_xwing_guards_fail_closed() -> Result<(), CollabError> {
        // Non-minimal bucket (10-byte payload inside 1,024-byte buffer) rejected.
        let mut overpadded = vec![0u8; 1_024];
        overpadded[0..4].copy_from_slice(&10u32.to_le_bytes());
        assert!(unpad_proximity_envelope(&overpadded).is_err());

        // Zero seeds rejected by XWingRecipientSecretKey::generate_from_seeds.
        let good_mlkem = [0x42u8; srx_sandbox_sys::pqc::PQC_MLKEM768_KEYGEN_SEED_BYTES];
        assert!(XWingRecipientSecretKey::generate_from_seeds(&[0u8; 64], [0x24u8; 32]).is_err());
        assert!(XWingRecipientSecretKey::generate_from_seeds(&good_mlkem, [0u8; 32]).is_err());

        let recipient_pk = XWingRecipientPublicKey {
            mlkem768_ek: vec![0x11u8; srx_sandbox_sys::pqc::PQC_MLKEM768_EK_BYTES],
            x25519_pk: [0x22u8; 32],
        };
        let sender_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let encap_seed = [0x44u8; srx_sandbox_sys::pqc::PQC_MLKEM768_ENCAP_SEED_BYTES];
        let now_ns = 1_000_000_000_000i64;

        // seal_xwing_proximity_mailbox rejects zero envelope_id, non-positive created_ns,
        // excessive TTL, zero recipient X25519 pk, wrong ek length, and zero encap seed.
        assert!(
            seal_xwing_proximity_mailbox(
                b"hello",
                false,
                &recipient_pk,
                &sender_sk,
                [0u8; 16],
                now_ns,
                now_ns + 10_000,
                &encap_seed,
            )
            .is_err()
        );
        assert!(
            seal_xwing_proximity_mailbox(
                b"hello",
                false,
                &recipient_pk,
                &sender_sk,
                [1u8; 16],
                0,
                10_000,
                &encap_seed,
            )
            .is_err()
        );
        assert!(
            seal_xwing_proximity_mailbox(
                b"hello",
                false,
                &recipient_pk,
                &sender_sk,
                [1u8; 16],
                now_ns,
                now_ns + DTN_MAX_TTL_NS + 1,
                &encap_seed,
            )
            .is_err()
        );
        let zero_x_pk = XWingRecipientPublicKey {
            x25519_pk: [0u8; 32],
            ..recipient_pk.clone()
        };
        assert!(
            seal_xwing_proximity_mailbox(
                b"hello",
                false,
                &zero_x_pk,
                &sender_sk,
                [1u8; 16],
                now_ns,
                now_ns + 10_000,
                &encap_seed,
            )
            .is_err()
        );
        let short_ek_pk = XWingRecipientPublicKey {
            mlkem768_ek: vec![0x11u8; 10],
            ..recipient_pk
        };
        assert!(
            seal_xwing_proximity_mailbox(
                b"hello",
                false,
                &short_ek_pk,
                &sender_sk,
                [1u8; 16],
                now_ns,
                now_ns + 10_000,
                &encap_seed,
            )
            .is_err()
        );
        let recipient_pk_valid = XWingRecipientPublicKey {
            mlkem768_ek: vec![0x11u8; srx_sandbox_sys::pqc::PQC_MLKEM768_EK_BYTES],
            x25519_pk: [0x22u8; 32],
        };
        assert!(
            seal_xwing_proximity_mailbox(
                b"hello",
                false,
                &recipient_pk_valid,
                &sender_sk,
                [1u8; 16],
                now_ns,
                now_ns + 10_000,
                &[0u8; 32],
            )
            .is_err()
        );

        // open_xwing_proximity_mailbox pre-crypto checks run unconditionally.
        let recipient_sk = XWingRecipientSecretKey {
            mlkem768_dk: Zeroizing::new(vec![0x55u8; srx_sandbox_sys::pqc::PQC_MLKEM768_DK_BYTES]),
            mlkem768_ek: vec![0x11u8; srx_sandbox_sys::pqc::PQC_MLKEM768_EK_BYTES],
            x25519: ProximityX25519Key::from_secret_bytes([0x66u8; 32]),
        };
        let base_box = XWingSealedMailbox {
            version: PROXIMITY_XWING_VERSION,
            envelope_id: [7u8; 16],
            created_ns: now_ns,
            expires_ns: now_ns + 60_000,
            mlkem768_ct: vec![0x77u8; srx_sandbox_sys::pqc::PQC_MLKEM768_CT_BYTES],
            sender_ephemeral_x25519: ProximityX25519Key::from_secret_bytes([0x88u8; 32])
                .public_key(),
            nonce: [0x99u8; 12],
            ciphertext: vec![0xAAu8; 512 + PROXIMITY_AEAD_TAG_BYTES],
            sender_ed25519_pk: sender_sk.verifying_key().to_bytes(),
            sender_sig: vec![0xBBu8; 64],
        };
        let mut seen = BTreeSet::new();
        assert!(open_xwing_proximity_mailbox(&base_box, &recipient_sk, 0, &mut seen).is_err());

        let mut bad_created = base_box.clone();
        bad_created.created_ns = 0;
        assert!(
            open_xwing_proximity_mailbox(&bad_created, &recipient_sk, now_ns, &mut seen).is_err()
        );

        let mut bad_ttl = base_box.clone();
        bad_ttl.expires_ns = now_ns + DTN_MAX_TTL_NS + 1;
        assert!(open_xwing_proximity_mailbox(&bad_ttl, &recipient_sk, now_ns, &mut seen).is_err());

        let mut zero_id = base_box.clone();
        zero_id.envelope_id = [0u8; 16];
        assert!(open_xwing_proximity_mailbox(&zero_id, &recipient_sk, now_ns, &mut seen).is_err());

        let mut bad_bucket = base_box.clone();
        bad_bucket.ciphertext = vec![0xAAu8; 513 + PROXIMITY_AEAD_TAG_BYTES];
        assert!(
            open_xwing_proximity_mailbox(&bad_bucket, &recipient_sk, now_ns, &mut seen).is_err()
        );

        let mut zero_sender = base_box.clone();
        zero_sender.sender_ed25519_pk = [0u8; 32];
        assert!(matches!(
            open_xwing_proximity_mailbox(&zero_sender, &recipient_sk, now_ns, &mut seen),
            Err(CollabError::SignatureInvalid { .. })
        ));

        let mut weak_sender = base_box;
        weak_sender.sender_ed25519_pk = [0u8; 32];
        weak_sender.sender_ed25519_pk[0] = 1;
        assert!(matches!(
            open_xwing_proximity_mailbox(&weak_sender, &recipient_sk, now_ns, &mut seen),
            Err(CollabError::SignatureInvalid { .. })
        ));
        Ok(())
    }

    #[test]
    fn load_from_dir_rejects_tampered_persisted_spool_invariants() -> Result<(), CollabError> {
        let now_ns = 5_000_000_000_000i64;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-dtn-tamper-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| CollabError::Transport(e.to_string()))?;
        let file_path = dir.join(PROXIMITY_SPOOL_FILE_NAME);

        let write_snap = |snap: &PersistedDtnSpool, trailing: &[u8]| -> Result<(), CollabError> {
            let mut bytes = postcard::to_allocvec(snap)
                .map_err(|e| CollabError::Transport(format!("encode: {e}")))?;
            bytes.extend_from_slice(trailing);
            std::fs::write(&file_path, bytes).map_err(|e| CollabError::Transport(e.to_string()))
        };

        let wire = pad_proximity_envelope(b"valid-entry")?;
        let id = compute_dtn_bundle_id(&wire);
        let valid_bundle = DtnSpoolBundle {
            bundle_id: id,
            hop_count: 0,
            max_hops: DTN_MAX_HOPS,
            expires_ns: now_ns + 60_000,
            local_origin: true,
            padded_wire: wire.clone(),
        };
        let valid_snap = PersistedDtnSpool {
            version: PROXIMITY_SPOOL_FORMAT_VERSION,
            entries: vec![valid_bundle.clone()],
            seen_order: vec![id],
            tombstone_keys: Vec::new(),
            tombstone_order: Vec::new(),
        };

        // Sanity: untampered snapshot loads cleanly.
        write_snap(&valid_snap, &[])?;
        assert_eq!(ProximityDtnSpool::load_from_dir(&dir, now_ns)?.len(), 1);

        // Trailing bytes rejected.
        write_snap(&valid_snap, &[0x42])?;
        assert!(ProximityDtnSpool::load_from_dir(&dir, now_ns).is_err());

        // Bad bundle_id digest rejected.
        let mut bad_digest = valid_bundle.clone();
        bad_digest.bundle_id[0] ^= 0xFF;
        write_snap(
            &PersistedDtnSpool {
                version: PROXIMITY_SPOOL_FORMAT_VERSION,
                entries: vec![bad_digest],
                seen_order: Vec::new(),
                tombstone_keys: Vec::new(),
                tombstone_order: Vec::new(),
            },
            &[],
        )?;
        assert!(ProximityDtnSpool::load_from_dir(&dir, now_ns).is_err());

        // Non-bucket padded_wire rejected.
        let mut bad_bucket = valid_bundle.clone();
        bad_bucket.padded_wire = vec![0x11u8; 513];
        bad_bucket.bundle_id = compute_dtn_bundle_id(&bad_bucket.padded_wire);
        write_snap(
            &PersistedDtnSpool {
                version: PROXIMITY_SPOOL_FORMAT_VERSION,
                entries: vec![bad_bucket],
                seen_order: Vec::new(),
                tombstone_keys: Vec::new(),
                tombstone_order: Vec::new(),
            },
            &[],
        )?;
        assert!(ProximityDtnSpool::load_from_dir(&dir, now_ns).is_err());

        // Eternal TTL (> 7 days) rejected.
        let mut eternal = valid_bundle.clone();
        eternal.expires_ns = now_ns + DTN_MAX_TTL_NS + 1;
        write_snap(
            &PersistedDtnSpool {
                version: PROXIMITY_SPOOL_FORMAT_VERSION,
                entries: vec![eternal],
                seen_order: Vec::new(),
                tombstone_keys: Vec::new(),
                tombstone_order: Vec::new(),
            },
            &[],
        )?;
        assert!(ProximityDtnSpool::load_from_dir(&dir, now_ns).is_err());

        // Duplicate bundle_id rejected.
        write_snap(
            &PersistedDtnSpool {
                version: PROXIMITY_SPOOL_FORMAT_VERSION,
                entries: vec![valid_bundle.clone(), valid_bundle.clone()],
                seen_order: Vec::new(),
                tombstone_keys: Vec::new(),
                tombstone_order: Vec::new(),
            },
            &[],
        )?;
        assert!(ProximityDtnSpool::load_from_dir(&dir, now_ns).is_err());

        // Resurrected tombstoned bundle rejected.
        write_snap(
            &PersistedDtnSpool {
                version: PROXIMITY_SPOOL_FORMAT_VERSION,
                entries: vec![valid_bundle],
                seen_order: Vec::new(),
                tombstone_keys: Vec::new(),
                tombstone_order: vec![id],
            },
            &[],
        )?;
        assert!(ProximityDtnSpool::load_from_dir(&dir, now_ns).is_err());

        // Zero and weak tombstone keys rejected.
        let mut weak_vk = [0u8; 32];
        weak_vk[0] = 1;
        for bad_vk in [[0u8; 32], weak_vk] {
            write_snap(
                &PersistedDtnSpool {
                    version: PROXIMITY_SPOOL_FORMAT_VERSION,
                    entries: Vec::new(),
                    seen_order: Vec::new(),
                    tombstone_keys: vec![([0x22u8; 32], bad_vk)],
                    tombstone_order: Vec::new(),
                },
                &[],
            )?;
            assert!(ProximityDtnSpool::load_from_dir(&dir, now_ns).is_err());
        }

        // Oversized seen_order and tombstone_keys rejected.
        write_snap(
            &PersistedDtnSpool {
                version: PROXIMITY_SPOOL_FORMAT_VERSION,
                entries: Vec::new(),
                seen_order: vec![[0x33u8; 32]; DTN_MAX_SEEN_IDS + 1],
                tombstone_keys: Vec::new(),
                tombstone_order: Vec::new(),
            },
            &[],
        )?;
        assert!(ProximityDtnSpool::load_from_dir(&dir, now_ns).is_err());

        let valid_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let valid_vk = valid_sk.verifying_key().to_bytes();
        write_snap(
            &PersistedDtnSpool {
                version: PROXIMITY_SPOOL_FORMAT_VERSION,
                entries: Vec::new(),
                seen_order: Vec::new(),
                tombstone_keys: vec![([0x45u8; 32], valid_vk); DTN_MAX_TOMBSTONE_KEYS + 1],
                tombstone_order: Vec::new(),
            },
            &[],
        )?;
        assert!(ProximityDtnSpool::load_from_dir(&dir, now_ns).is_err());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
