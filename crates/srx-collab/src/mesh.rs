//! WAN 12-byte frame codec, `MeshTransport`, blind mailboxes, `/teleport` manifests,
//! and WebRTC SDP glare resolution (`FF-105`, `CLB-07`, `CLB-08`, `CLB-10`).

use crate::{
    AvRoomTransport, CollabError, EgressTier, MailboxEntry, MeshTransport, PeerIdentity,
    TransferManifest, TransportPath, decode_sshsig_armor, encode_sshsig_armor, hex_encode,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use subtle::ConstantTimeEq;

/// Little-endian 2-byte magic header (`"SR"`, `specs/collab.md` §3.3).
pub const WAN_FRAME_MAGIC: u16 = 0x5352;
/// WAN wire protocol major version.
pub const WAN_PROTO_MAJOR: u8 = 1;
/// WAN wire protocol minor version.
pub const WAN_PROTO_MINOR: u8 = 0;
/// Fixed binary header size (`12` bytes).
pub const WAN_HEADER_LEN: usize = 12;
/// Maximum frame payload size (`512 KiB`, `CLB-10`).
pub const MAX_WAN_FRAME_BYTES: usize = 512 * 1024;
/// Default offline mailbox retention (`14` days in UTC nanoseconds).
pub const DEFAULT_MAILBOX_TTL_NS: i64 = 14 * 86_400 * 1_000_000_000;
/// Default `/teleport` / `/handoff` manifest lifetime (`60 s` in UTC nanoseconds).
pub const DEFAULT_TRANSFER_TTL_NS: i64 = 60 * 1_000_000_000;
/// Maximum permitted `/teleport` / `/handoff` manifest TTL (`10 min` in UTC nanoseconds).
pub const MAX_TRANSFER_TTL_NS: i64 = 10 * DEFAULT_TRANSFER_TTL_NS;
/// Maximum offline mailbox entries queued per recipient peer.
pub const MAX_MAILBOX_ENTRIES_PER_PEER: usize = 1_024;
/// Maximum deduplication keys tracked across offline mailbox deliveries.
pub const MAX_SEEN_MAILBOX_KEYS: usize = 65_536;
/// Maximum framed packets retained in `LocalMeshTransport`.
pub const MAX_SENT_FRAMES_LOG: usize = 4_096;
/// Maximum transfer manifests retained in `LocalMeshTransport`.
pub const MAX_TRANSFERS_LOG: usize = 1_024;
/// Maximum A/V data-channel messages retained in `LocalAvRoomTransport`.
pub const MAX_AV_MESSAGES_LOG: usize = 4_096;
/// Maximum permitted proxy URL length.
pub const MAX_PROXY_URL_BYTES: usize = 2_048;
/// Maximum permitted SDP offer body size (`64 KiB`).
pub const MAX_SDP_BYTES: usize = 64 * 1024;
/// Maximum active rooms tracked in [`LocalAvRoomTransport`].
pub const MAX_AV_ROOMS: usize = 256;
/// Maximum members tracked per room in [`LocalAvRoomTransport`].
pub const MAX_AV_MEMBERS_PER_ROOM: usize = 128;
const MAX_ROOM_OR_LABEL_BYTES: usize = 128;

const TRANSFER_SIGN_DOMAIN: &[u8] = b"SRX-TRANSFER-V1\0";
const SDP_SIGN_DOMAIN: &[u8] = b"srx-sdp-v1\0";

/// Framed binary WAN packet (`magic: u16, major: u8, minor: u8, channel: u16, flags: u16, len: u32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanFrame {
    pub channel: u16,
    pub flags: u16,
    pub payload: Vec<u8>,
}

impl WanFrame {
    /// Encodes `self` into the canonical 12-byte little-endian header plus payload.
    pub fn encode(&self) -> Result<Vec<u8>, CollabError> {
        if self.payload.len() > MAX_WAN_FRAME_BYTES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: self.payload.len(),
                limit_bytes: MAX_WAN_FRAME_BYTES,
            });
        }
        let mut out = Vec::with_capacity(WAN_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&WAN_FRAME_MAGIC.to_le_bytes());
        out.push(WAN_PROTO_MAJOR);
        out.push(WAN_PROTO_MINOR);
        out.extend_from_slice(&self.channel.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes a framed packet safely with zero panics (`CLB-10`).
    pub fn decode(bytes: &[u8]) -> Result<Self, CollabError> {
        if bytes.len() < WAN_HEADER_LEN {
            return Err(CollabError::Transport(
                "truncated WAN frame header".to_owned(),
            ));
        }
        let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
        if magic != WAN_FRAME_MAGIC {
            return Err(CollabError::Transport(format!(
                "invalid WAN frame magic 0x{magic:04x}"
            )));
        }
        let major = bytes[2];
        if major != WAN_PROTO_MAJOR {
            return Err(CollabError::Transport(format!(
                "unsupported WAN proto major {major}"
            )));
        }
        let channel = u16::from_le_bytes([bytes[4], bytes[5]]);
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        let len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if len > MAX_WAN_FRAME_BYTES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: len,
                limit_bytes: MAX_WAN_FRAME_BYTES,
            });
        }
        let expected = WAN_HEADER_LEN.saturating_add(len);
        if bytes.len() != expected {
            return Err(CollabError::Transport(format!(
                "WAN frame length mismatch: got {}, expected {expected}",
                bytes.len()
            )));
        }
        Ok(Self {
            channel,
            flags,
            payload: bytes[WAN_HEADER_LEN..].to_vec(),
        })
    }
}

/// Validates outbound proxy URLs, allowing only `http://`, `https://`, and `socks5://`
/// without userinfo, whitespace, control characters, empty host, or invalid port.
pub fn validate_proxy_url(url: &str) -> Result<(), CollabError> {
    if url.is_empty()
        || url != url.trim()
        || url.len() > MAX_PROXY_URL_BYTES
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
    {
        return Err(CollabError::ProxySchemeRejected {
            scheme: "invalid-proxy-url".to_owned(),
        });
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(CollabError::ProxySchemeRejected {
            scheme: url.to_owned(),
        });
    };
    let lower = scheme.to_ascii_lowercase();
    if !matches!(lower.as_str(), "http" | "https" | "socks5") {
        return Err(CollabError::ProxySchemeRejected { scheme: lower });
    }
    if rest.is_empty() || rest.contains(['\\', '?', '#']) {
        return Err(CollabError::ProxySchemeRejected { scheme: lower });
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(CollabError::ProxySchemeRejected { scheme: lower });
    }
    let (is_ipv6, host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err(CollabError::ProxySchemeRejected { scheme: lower });
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(CollabError::ProxySchemeRejected { scheme: lower });
        }
        if tail.is_empty() {
            (true, ipv6, None)
        } else if let Some(port_str) = tail.strip_prefix(':') {
            (true, ipv6, Some(port_str))
        } else {
            return Err(CollabError::ProxySchemeRejected { scheme: lower });
        }
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return Err(CollabError::ProxySchemeRejected { scheme: lower });
        }
        (false, h, Some(port_str))
    } else {
        (false, authority, None)
    };
    if !is_ipv6
        && (host.is_empty()
            || host.starts_with('.')
            || host.ends_with('.')
            || host.starts_with('-')
            || host.ends_with('-')
            || host.contains("..")
            || host
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'-' | b'.')))
    {
        return Err(CollabError::ProxySchemeRejected { scheme: lower });
    }
    if let Some(port_str) = port_opt {
        if !(1..=5).contains(&port_str.len()) || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CollabError::ProxySchemeRejected { scheme: lower });
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| CollabError::ProxySchemeRejected {
                scheme: lower.clone(),
            })?;
        if port == 0 {
            return Err(CollabError::ProxySchemeRejected { scheme: lower });
        }
    }
    Ok(())
}

fn push_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.push(1);
            buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        None => buf.push(0),
    }
}

fn transfer_signing_bytes(m: &TransferManifest) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160);
    buf.extend_from_slice(TRANSFER_SIGN_DOMAIN);
    buf.extend_from_slice(&m.session_id.0);
    buf.push(m.source_surface as u8);
    buf.push(m.target_surface as u8);
    buf.extend_from_slice(&m.change_id.0);
    buf.extend_from_slice(&(m.crdt_version_hex.len() as u64).to_le_bytes());
    buf.extend_from_slice(m.crdt_version_hex.as_bytes());
    buf.extend_from_slice(&m.pty_last_seq_id.to_le_bytes());
    push_opt_str(&mut buf, m.active_doc_id.as_deref());
    push_opt_str(&mut buf, m.call_room_id.as_deref());
    buf.push(m.direction as u8);
    buf.extend_from_slice(&m.issued_ns.to_le_bytes());
    buf.extend_from_slice(&m.expires_ns.to_le_bytes());
    buf
}

/// Signs a `/teleport` or `/handoff` [`TransferManifest`] with Ed25519 `SSHSIG`.
pub fn sign_transfer_manifest(
    signing_key: &SigningKey,
    mut manifest: TransferManifest,
) -> TransferManifest {
    let sig = signing_key.sign(&transfer_signing_bytes(&manifest));
    manifest.sshsig_armor = encode_sshsig_armor(&sig.to_bytes());
    manifest
}

/// Verifies revocation, expiry, TTL cap, and strict `SSHSIG` armor on a [`TransferManifest`] (`CLB-08`).
pub fn verify_transfer_manifest(
    manifest: &TransferManifest,
    peer: &PeerIdentity,
    now_ns: i64,
) -> Result<(), CollabError> {
    if peer.revoked {
        return Err(CollabError::PeerRevoked {
            node_id_hex: hex_encode(&peer.node_id),
        });
    }
    if now_ns > manifest.expires_ns
        || manifest.expires_ns < manifest.issued_ns
        || manifest.expires_ns.saturating_sub(manifest.issued_ns) > MAX_TRANSFER_TTL_NS
    {
        return Err(CollabError::ManifestExpired);
    }
    let sid_hex = hex_encode(&manifest.session_id.0);
    for field in [
        Some(manifest.crdt_version_hex.as_str()),
        manifest.active_doc_id.as_deref(),
        manifest.call_room_id.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if field.len() > 256
            || field
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(CollabError::Transport(
                "invalid control, BiDi, or oversized transfer manifest field".to_owned(),
            ));
        }
    }
    let vk =
        VerifyingKey::from_bytes(&peer.node_id).map_err(|_| CollabError::SignatureInvalid {
            op_id_hex: sid_hex.clone(),
        })?;
    if vk.is_weak() {
        return Err(CollabError::SignatureInvalid { op_id_hex: sid_hex });
    }
    let sig_bytes = decode_sshsig_armor(&manifest.sshsig_armor, &sid_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&transfer_signing_bytes(manifest), &sig)
        .map_err(|_| CollabError::SignatureInvalid { op_id_hex: sid_hex })
}

/// Deterministic in-memory mesh transport implementing blind mailboxes and `/teleport`.
#[derive(Default)]
pub struct LocalMeshTransport {
    mailboxes: Mutex<BTreeMap<[u8; 32], Vec<MailboxEntry>>>,
    seen_entries: Mutex<BTreeSet<([u8; 32], u64, u64)>>,
    sent_frames: Mutex<Vec<([u8; 32], Vec<u8>)>>,
    transfers: Mutex<Vec<TransferManifest>>,
}

impl LocalMeshTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Prunes expired mailbox entries strictly older than `now_ns`.
    pub fn prune_expired_mailboxes(&self, now_ns: i64) -> Result<usize, CollabError> {
        let mut boxes = self
            .mailboxes
            .lock()
            .map_err(|_| CollabError::Storage("mailbox mutex poisoned".to_owned()))?;
        let mut removed = 0usize;
        for list in boxes.values_mut() {
            let before = list.len();
            list.retain(|e| e.expires_ns >= now_ns);
            removed += before - list.len();
        }
        Ok(removed)
    }

    pub fn sent_frame_count(&self) -> Result<usize, CollabError> {
        Ok(self
            .sent_frames
            .lock()
            .map_err(|_| CollabError::Storage("sent_frames mutex poisoned".to_owned()))?
            .len())
    }
}

impl MeshTransport for LocalMeshTransport {
    fn connect(&self, peer: &PeerIdentity, tier: EgressTier) -> Result<TransportPath, CollabError> {
        if peer.revoked {
            return Err(CollabError::PeerRevoked {
                node_id_hex: hex_encode(&peer.node_id),
            });
        }
        Ok(match tier {
            EgressTier::AirgapLocal => TransportPath::QueuedOffline,
            EgressTier::LanVpnMesh => TransportPath::DirectQuic,
            EgressTier::InternetRelay => TransportPath::SelfHostedIrohRelay,
        })
    }

    fn send_frame(
        &self,
        peer: &PeerIdentity,
        channel: u16,
        bytes: &[u8],
    ) -> Result<(), CollabError> {
        if peer.revoked {
            return Err(CollabError::PeerRevoked {
                node_id_hex: hex_encode(&peer.node_id),
            });
        }
        let frame = WanFrame {
            channel,
            flags: 0,
            payload: bytes.to_vec(),
        };
        let encoded = frame.encode()?;
        let mut frames = self
            .sent_frames
            .lock()
            .map_err(|_| CollabError::Storage("sent_frames mutex poisoned".to_owned()))?;
        if frames.len() >= MAX_SENT_FRAMES_LOG {
            let _ = frames.remove(0);
        }
        frames.push((peer.node_id, encoded));
        Ok(())
    }

    fn enqueue_mailbox(&self, entry: &MailboxEntry, tier: EgressTier) -> Result<(), CollabError> {
        if tier == EgressTier::AirgapLocal {
            return Err(CollabError::RelayDeniedByEgress { tier });
        }
        if entry.mls_ciphertext.is_empty() {
            return Err(CollabError::Transport(
                "mailbox ciphertext must not be empty".to_owned(),
            ));
        }
        if entry.mls_ciphertext.len() > MAX_WAN_FRAME_BYTES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: entry.mls_ciphertext.len(),
                limit_bytes: MAX_WAN_FRAME_BYTES,
            });
        }
        if entry.expires_ns <= 0 {
            return Err(CollabError::ManifestExpired);
        }
        let dedup_key = (entry.sender_node_id, entry.epoch, entry.seq);
        let mut seen = self
            .seen_entries
            .lock()
            .map_err(|_| CollabError::Storage("seen_entries mutex poisoned".to_owned()))?;
        if seen.contains(&dedup_key) {
            return Ok(());
        }
        if seen.len() >= MAX_SEEN_MAILBOX_KEYS {
            return Err(CollabError::Transport(format!(
                "seen mailbox key cap exceeded ({MAX_SEEN_MAILBOX_KEYS})"
            )));
        }
        let mut boxes = self
            .mailboxes
            .lock()
            .map_err(|_| CollabError::Storage("mailbox mutex poisoned".to_owned()))?;
        let bucket = boxes.entry(entry.recipient_node_id).or_default();
        if bucket.len() >= MAX_MAILBOX_ENTRIES_PER_PEER {
            return Err(CollabError::Transport(format!(
                "recipient mailbox cap exceeded ({MAX_MAILBOX_ENTRIES_PER_PEER})"
            )));
        }
        seen.insert(dedup_key);
        bucket.push(entry.clone());
        Ok(())
    }

    fn drain_mailbox(&self, local_node_id: &[u8; 32]) -> Result<Vec<MailboxEntry>, CollabError> {
        let mut boxes = self
            .mailboxes
            .lock()
            .map_err(|_| CollabError::Storage("mailbox mutex poisoned".to_owned()))?;
        Ok(boxes.remove(local_node_id).unwrap_or_default())
    }

    fn execute_transfer(&self, manifest: &TransferManifest) -> Result<(), CollabError> {
        if manifest.expires_ns < manifest.issued_ns
            || manifest.expires_ns.saturating_sub(manifest.issued_ns) > MAX_TRANSFER_TTL_NS
        {
            return Err(CollabError::ManifestExpired);
        }
        if manifest.crdt_version_hex.chars().any(char::is_control) {
            return Err(CollabError::Transport(
                "transfer crdt_version_hex contains control characters".to_owned(),
            ));
        }
        let sid_hex = hex_encode(&manifest.session_id.0);
        let _ = decode_sshsig_armor(&manifest.sshsig_armor, &sid_hex)?;
        let mut transfers = self
            .transfers
            .lock()
            .map_err(|_| CollabError::Storage("transfers mutex poisoned".to_owned()))?;
        if transfers.len() >= MAX_TRANSFERS_LOG {
            let _ = transfers.remove(0);
        }
        transfers.push(manifest.clone());
        Ok(())
    }
}

/// Deterministic WebRTC polite/impolite glare role (`CLB-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdpGlareRole {
    Polite,
    Impolite,
}

/// Resolves SDP offer glare deterministically from peer Ed25519 NodeIDs.
pub fn resolve_sdp_glare(local_node_id: &[u8; 32], remote_node_id: &[u8; 32]) -> SdpGlareRole {
    if local_node_id < remote_node_id {
        SdpGlareRole::Polite
    } else {
        SdpGlareRole::Impolite
    }
}

/// Signed `srx-sdp-v1` offer binding WebRTC DTLS fingerprint to peer Ed25519 NodeID (`CLB-07`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSdpOffer {
    pub room_id: String,
    pub sender_node_id: [u8; 32],
    pub dtls_fingerprint_sha256: [u8; 32],
    pub sdp: String,
    pub signature_hex: String,
}

fn sdp_signing_bytes(offer: &SignedSdpOffer) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96 + offer.sdp.len());
    buf.extend_from_slice(SDP_SIGN_DOMAIN);
    buf.extend_from_slice(&(offer.room_id.len() as u64).to_le_bytes());
    buf.extend_from_slice(offer.room_id.as_bytes());
    buf.extend_from_slice(&offer.sender_node_id);
    buf.extend_from_slice(&offer.dtls_fingerprint_sha256);
    buf.extend_from_slice(&(offer.sdp.len() as u64).to_le_bytes());
    buf.extend_from_slice(offer.sdp.as_bytes());
    buf
}

/// Signs an `srx-sdp-v1` offer with DTLS fingerprint binding.
pub fn sign_sdp_offer(
    signing_key: &SigningKey,
    room_id: &str,
    dtls_fingerprint_sha256: [u8; 32],
    sdp: &str,
) -> SignedSdpOffer {
    let mut offer = SignedSdpOffer {
        room_id: room_id.to_owned(),
        sender_node_id: signing_key.verifying_key().to_bytes(),
        dtls_fingerprint_sha256,
        sdp: sdp.to_owned(),
        signature_hex: String::new(),
    };
    let sig = signing_key.sign(&sdp_signing_bytes(&offer));
    offer.signature_hex = hex_encode(&sig.to_bytes());
    offer
}

/// Verifies an `srx-sdp-v1` offer strict signature and constant-time DTLS fingerprint binding.
pub fn verify_sdp_offer(
    offer: &SignedSdpOffer,
    expected_dtls_fp: &[u8; 32],
) -> Result<(), CollabError> {
    if offer.sdp.len() > MAX_SDP_BYTES {
        return Err(CollabError::CrdtRssBudgetExceeded {
            rss_bytes: offer.sdp.len(),
            limit_bytes: MAX_SDP_BYTES,
        });
    }
    let hex_id = hex_encode(&offer.sender_node_id);
    if !bool::from(offer.dtls_fingerprint_sha256.ct_eq(expected_dtls_fp)) {
        return Err(CollabError::SignatureInvalid { op_id_hex: hex_id });
    }
    let vk = VerifyingKey::from_bytes(&offer.sender_node_id).map_err(|_| {
        CollabError::SignatureInvalid {
            op_id_hex: hex_id.clone(),
        }
    })?;
    if vk.is_weak() {
        return Err(CollabError::SignatureInvalid { op_id_hex: hex_id });
    }
    if offer.signature_hex.len() != 128
        || !offer.signature_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CollabError::SignatureInvalid { op_id_hex: hex_id });
    }
    let sig_bytes = crate::hex_decode(&offer.signature_hex)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CollabError::SignatureInvalid {
            op_id_hex: hex_id.clone(),
        })?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(&sdp_signing_bytes(offer), &sig)
        .map_err(|_| CollabError::SignatureInvalid { op_id_hex: hex_id })
}

fn validate_room_or_label(value: &str, field: &str) -> Result<(), CollabError> {
    if value
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
        || value.trim().is_empty()
        || value.len() > MAX_ROOM_OR_LABEL_BYTES
    {
        return Err(CollabError::Transport(format!("invalid {field}")));
    }
    Ok(())
}

/// Lightweight in-memory A/V room transport with data channels (`ice_servers = []` safe).
#[derive(Default)]
pub struct LocalAvRoomTransport {
    rooms: Mutex<BTreeMap<String, Vec<[u8; 32]>>>,
    messages: Mutex<Vec<(String, String, Vec<u8>)>>,
}

impl LocalAvRoomTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn data_messages(&self) -> Result<Vec<(String, String, Vec<u8>)>, CollabError> {
        Ok(self
            .messages
            .lock()
            .map_err(|_| CollabError::Storage("av messages mutex poisoned".to_owned()))?
            .clone())
    }
}

impl AvRoomTransport for LocalAvRoomTransport {
    fn join_room(&self, room_id: &str, peer: &PeerIdentity) -> Result<(), CollabError> {
        validate_room_or_label(room_id, "room_id")?;
        if peer.revoked {
            return Err(CollabError::PeerRevoked {
                node_id_hex: hex_encode(&peer.node_id),
            });
        }
        let mut rooms = self
            .rooms
            .lock()
            .map_err(|_| CollabError::Storage("av rooms mutex poisoned".to_owned()))?;
        if !rooms.contains_key(room_id) && rooms.len() >= MAX_AV_ROOMS {
            return Err(CollabError::Transport(format!(
                "A/V room count exceeds {MAX_AV_ROOMS}"
            )));
        }
        let members = rooms.entry(room_id.to_owned()).or_default();
        if !members.contains(&peer.node_id) {
            if members.len() >= MAX_AV_MEMBERS_PER_ROOM {
                return Err(CollabError::Transport(format!(
                    "A/V room member count exceeds {MAX_AV_MEMBERS_PER_ROOM}"
                )));
            }
            members.push(peer.node_id);
        }
        Ok(())
    }

    fn send_data_channel(
        &self,
        room_id: &str,
        label: &str,
        payload: &[u8],
    ) -> Result<(), CollabError> {
        validate_room_or_label(room_id, "room_id")?;
        validate_room_or_label(label, "label")?;
        if payload.len() > MAX_WAN_FRAME_BYTES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: payload.len(),
                limit_bytes: MAX_WAN_FRAME_BYTES,
            });
        }
        let mut messages = self
            .messages
            .lock()
            .map_err(|_| CollabError::Storage("av messages mutex poisoned".to_owned()))?;
        if messages.len() >= MAX_AV_MESSAGES_LOG {
            let _ = messages.remove(0);
        }
        messages.push((room_id.to_owned(), label.to_owned(), payload.to_vec()));
        Ok(())
    }

    fn leave_room(&self, room_id: &str) -> Result<(), CollabError> {
        validate_room_or_label(room_id, "room_id")?;
        self.rooms
            .lock()
            .map_err(|_| CollabError::Storage("av rooms mutex poisoned".to_owned()))?
            .remove(room_id);
        Ok(())
    }
}

/// Maximum `HaveBlob(root)` control messages accepted per peer per 60-second window (`ADR-0016`).
pub const MAX_HAVE_BLOB_PER_MIN: usize = 4;
/// Maximum distinct peers tracked simultaneously by [`HaveBlobRateLimiter`].
pub const MAX_HAVE_BLOB_PEERS: usize = 4_096;
const HAVE_BLOB_WINDOW_NS: i64 = 60 * 1_000_000_000;

/// Direct pinned `HashSeq` root advertisement exchanged on active `srx-collab` room streams.
///
/// Replaces room-scoped Bloom-filter gossip (`ADR-0016`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaveBlobMessage {
    pub root_blake3: [u8; 32],
    pub total_bytes: u64,
    pub sender_node_id: [u8; 32],
    pub sent_ns: i64,
}

/// Sliding-window rate limiter capping `HaveBlob` control messages at `4 req/min/peer`.
#[derive(Default)]
pub struct HaveBlobRateLimiter {
    windows: Mutex<BTreeMap<[u8; 32], Vec<i64>>>,
}

impl HaveBlobRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one `HaveBlob` message from `peer_node_id` at `now_ns`, returning `false` when limited.
    pub fn check_and_record(
        &self,
        peer_node_id: [u8; 32],
        now_ns: i64,
    ) -> Result<bool, CollabError> {
        if peer_node_id == [0u8; 32] {
            return Ok(false);
        }
        let mut map = self
            .windows
            .lock()
            .map_err(|_| CollabError::Storage("have_blob limiter poisoned".to_owned()))?;
        let cutoff = now_ns.saturating_sub(HAVE_BLOB_WINDOW_NS);
        if !map.contains_key(&peer_node_id) && map.len() >= MAX_HAVE_BLOB_PEERS {
            map.retain(|_, v| {
                v.retain(|ts| *ts > cutoff);
                !v.is_empty()
            });
            if map.len() >= MAX_HAVE_BLOB_PEERS {
                return Ok(false);
            }
        }
        let history = map.entry(peer_node_id).or_default();
        history.retain(|ts| *ts > cutoff);
        if history.len() >= MAX_HAVE_BLOB_PER_MIN {
            return Ok(false);
        }
        history.push(now_ns);
        Ok(true)
    }
}

#[cfg(test)]
mod mesh_proxy_hardening_tests {
    use super::*;

    #[test]
    fn validate_proxy_url_enforces_strict_ipv6_brackets_host_and_port_syntax() {
        for bad in [
            " http://127.0.0.1:8080",
            "http://[localhost]:8080",
            "http://[not-ipv6]:8080",
            "http://.:8080",
            "http://a..b.com:8080",
            "http://-bad.com:8080",
            "http://proxy.example.com:+8080",
            "http://proxy.example.com:000080",
        ] {
            assert!(
                validate_proxy_url(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
        assert!(validate_proxy_url("http://[::1]:8080").is_ok());
        assert!(validate_proxy_url("socks5://proxy.example.com:1080").is_ok());
    }
}
