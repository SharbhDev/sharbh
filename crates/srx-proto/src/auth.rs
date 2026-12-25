//! Peer identity, capability tokens, handshake messages, and RPC envelopes.

use crate::{CapFlags, MAX_HANDSHAKE_FRAME_BYTES, ProtoError, ProtoVersion, SocketPlane};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

/// Platform-specific peer authentication evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PeerEvidence {
    /// Linux `SO_PEERCRED` values.
    Linux { pid: u32, uid: u32, gid: u32 },
    /// macOS `LOCAL_PEERCRED`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` values.
    MacOs {
        pid: u32,
        uid: u32,
        gid: u32,
        audit_token: [u32; 8],
    },
    /// Windows Named Pipe client PID and token SID bytes.
    Windows { pid: u32, user_sid: Vec<u8> },
}

/// Ephemeral 256-bit capability token delivered only via inherited FD.
#[derive(ZeroizeOnDrop)]
pub struct CapabilityToken([u8; 32]);

impl CapabilityToken {
    /// Constructs a capability token from 32 raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Compares token bytes in constant time.
    pub fn ct_eq(&self, other: &[u8; 32]) -> bool {
        bool::from(self.0.ct_eq(other))
    }
}

impl core::fmt::Debug for CapabilityToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CapabilityToken([REDACTED])")
    }
}

/// Sealed OS-keyring daemon-to-shim reconnect secret.
#[derive(ZeroizeOnDrop)]
pub struct ReconnectSecret([u8; 32]);

impl core::fmt::Debug for ReconnectSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReconnectSecret([REDACTED])")
    }
}

impl ReconnectSecret {
    /// Constructs a reconnect secret from 32 raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Computes `HMAC-SHA256(secret, client_nonce || daemon_nonce)`.
    pub fn compute_challenge_mac(
        &self,
        client_nonce: &[u8; 32],
        daemon_nonce: &[u8; 32],
    ) -> Result<[u8; 32], ProtoError> {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).map_err(|_| {
            ProtoError::PeerAuthFailed {
                reason: "invalid hmac key",
            }
        })?;
        mac.update(client_nonce);
        mac.update(daemon_nonce);
        let digest = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Verifies a presented challenge MAC in constant time.
    pub fn verify_challenge_mac(
        &self,
        client_nonce: &[u8; 32],
        daemon_nonce: &[u8; 32],
        presented_mac: &[u8; 32],
    ) -> Result<bool, ProtoError> {
        let expected = self.compute_challenge_mac(client_nonce, daemon_nonce)?;
        Ok(bool::from(expected.ct_eq(presented_mac)))
    }
}

/// Authentication method presented during handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HandshakeAuth {
    /// Ephemeral capability token delivered over inherited `socketpair` FD.
    CapabilityTokenDigest([u8; 32]),
    /// Request a daemon challenge nonce for `ReconnectSecret` proof.
    ReconnectChallenge,
    /// Same-UID peer-credential-only check for `Client` or `Admin` sockets.
    OsPeerCredOnly,
}

/// Initial unauthenticated client or worker greeting (`<= 4 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHello {
    pub min_ver: ProtoVersion,
    pub max_ver: ProtoVersion,
    pub plane: SocketPlane,
    pub client_nonce: [u8; 32],
    pub client_caps: u64,
    pub auth: HandshakeAuth,
}

/// Daemon greeting or challenge response (`<= 4 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHello {
    pub negotiated: ProtoVersion,
    pub daemon_nonce: [u8; 32],
    pub requires_reconnect_mac: bool,
    pub session_caps: u64,
}

/// Explicit handshake rejection sent before socket close.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reject {
    pub code: u16,
    pub detail: String,
}

/// Discriminated server handshake reply so clients distinguish `ServerHello` from `Reject`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerHandshakeReply {
    Ok(ServerHello),
    Reject(Reject),
}

/// Encodes a handshake message with a 4-byte little-endian length prefix (`<= 4 KiB`).
pub fn encode_handshake_msg<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtoError> {
    let body = postcard::to_allocvec(msg).map_err(|e| ProtoError::Codec(format!("{e}")))?;
    if body.len() > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: body.len(),
            cap: MAX_HANDSHAKE_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(body.len()).map_err(|_| ProtoError::FrameTooLarge {
        len: body.len(),
        cap: MAX_HANDSHAKE_FRAME_BYTES,
    })?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decodes a length-prefixed handshake message with strict bounds and trailing-byte checks.
pub fn decode_handshake_msg<T: DeserializeOwned>(frame: &[u8]) -> Result<T, ProtoError> {
    if frame.len() < 4 {
        return Err(ProtoError::TruncatedFrame {
            needed: 4,
            available: frame.len(),
        });
    }
    let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len,
            cap: MAX_HANDSHAKE_FRAME_BYTES,
        });
    }
    let needed = 4usize.checked_add(len).ok_or(ProtoError::FrameTooLarge {
        len,
        cap: MAX_HANDSHAKE_FRAME_BYTES,
    })?;
    if frame.len() < needed {
        return Err(ProtoError::TruncatedFrame {
            needed,
            available: frame.len(),
        });
    }
    if frame.len() > needed {
        return Err(ProtoError::Codec("trailing handshake frame bytes".into()));
    }
    let (msg, remainder): (T, &[u8]) = postcard::take_from_bytes(&frame[4..needed])
        .map_err(|e| ProtoError::Codec(format!("{e}")))?;
    if !remainder.is_empty() {
        return Err(ProtoError::Codec("trailing handshake bytes".into()));
    }
    Ok(msg)
}

/// Final handshake confirmation. Raw `ReconnectSecret` never crosses the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub negotiated: ProtoVersion,
    /// `HMAC-SHA256(reconnect_secret, client_nonce || daemon_nonce)` when reconnecting.
    pub reconnect_mac: Option<[u8; 32]>,
}

/// Version-enveloped RPC payload preserving `N-1` positional `postcard` skew.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcEnvelope {
    pub proto_version: ProtoVersion,
    /// Stable message kind identifier.
    pub kind: u16,
    /// Positional `postcard` bytes for `proto_major.0` baseline fields.
    pub body_bytes: Vec<u8>,
    /// Optional trailing TLV extension bytes.
    pub ext_bytes: Vec<u8>,
}

/// Authenticated peer context produced by handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerContext {
    pub plane: SocketPlane,
    pub evidence: PeerEvidence,
    pub negotiated: ProtoVersion,
    pub peer_id: String,
    pub same_uid_residual_risk: bool,
}

/// Shared memory ring descriptor passed over `SCM_RIGHTS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShmRingDesc {
    pub ring_id: u64,
    /// `0` = `ByteStreamRing`, `1` = `DoubleBufferedViewportV1`, `2` = `ReadOnlyBulkBlob`.
    pub ring_kind: u8,
    pub byte_len: u64,
    pub slot_count: u32,
    pub slot_bytes: u32,
    pub sealed_flags: u32,
}

/// Hard byte ceiling for one validated shared-memory ring (`256 MiB`).
pub const MAX_SHM_RING_BYTES: u64 = 256 * 1024 * 1024;

impl ShmRingDesc {
    /// Validates ring id, kind, size bounds, and slot geometry before mapping.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.ring_id == 0 {
            return Err(ProtoError::Codec("SHM ring_id must be non-zero".into()));
        }
        if self.ring_kind > 2 {
            return Err(ProtoError::Codec("invalid SHM ring kind".into()));
        }
        if self.byte_len == 0 || self.byte_len > MAX_SHM_RING_BYTES {
            return Err(ProtoError::FrameTooLarge {
                len: usize::try_from(self.byte_len).unwrap_or(usize::MAX),
                cap: usize::try_from(MAX_SHM_RING_BYTES).unwrap_or(usize::MAX),
            });
        }
        if (self.slot_count == 0) != (self.slot_bytes == 0) {
            return Err(ProtoError::Codec(
                "SHM ring slot_count and slot_bytes must both be zero or both non-zero".into(),
            ));
        }
        let slots_total = u64::from(self.slot_count)
            .checked_mul(u64::from(self.slot_bytes))
            .ok_or_else(|| ProtoError::Codec("SHM ring slot geometry overflow".into()))?;
        if slots_total > self.byte_len {
            return Err(ProtoError::Codec("SHM ring slots exceed byte_len".into()));
        }
        if self.ring_kind == 1 && (self.slot_count < 2 || self.slot_bytes == 0) {
            return Err(ProtoError::Codec(
                "double-buffered viewport ring requires >= 2 non-empty slots".into(),
            ));
        }
        Ok(())
    }
}

/// Verifier trait separating OS credential lookup from token policy.
pub trait PeerAuthenticator: Send + Sync {
    /// Authenticates one peer using OS evidence and a presented token digest.
    fn authenticate(
        &self,
        plane: SocketPlane,
        evidence: &PeerEvidence,
        presented_token: &[u8; 32],
    ) -> Result<PeerContext, ProtoError>;
}

const MAX_TOFU_PEER_ID_BYTES: usize = 256;

const fn is_invisible_format(ch: char) -> bool {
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
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Persisted `V1 -> V2` Trust-On-First-Use PQC envelope pin (`ADR-0010` §5, `G17.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcEnvelopeTofuPin {
    peer_id: String,
    min_envelope_version: u16,
}

impl PqcEnvelopeTofuPin {
    /// Creates a new peer pin initialized to envelope version `1`.
    pub fn new_v1(peer_id: impl Into<String>) -> Self {
        Self {
            peer_id: peer_id.into(),
            min_envelope_version: 1,
        }
    }

    /// Reconstructs a persisted pin, rejecting invalid version floors below `1` or invalid `peer_id`.
    pub fn from_persisted(
        peer_id: impl Into<String>,
        min_envelope_version: u16,
    ) -> Result<Self, ProtoError> {
        if min_envelope_version < 1 {
            return Err(ProtoError::PeerAuthFailed {
                reason: "min_envelope_version must be >= 1",
            });
        }
        let peer_id = peer_id.into();
        if peer_id.is_empty()
            || peer_id.len() > MAX_TOFU_PEER_ID_BYTES
            || peer_id.trim() != peer_id
            || peer_id
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(ProtoError::PeerAuthFailed {
                reason: "invalid peer_id",
            });
        }
        Ok(Self {
            peer_id,
            min_envelope_version,
        })
    }

    /// Returns the pinned peer identifier.
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Returns the persisted minimum accepted envelope version.
    pub const fn min_envelope_version(&self) -> u16 {
        self.min_envelope_version
    }

    /// Validates an offered envelope version and ratchets the floor to `2` once `PQC_ENVELOPE_V2` negotiates.
    pub fn verify_and_ratchet(
        &mut self,
        offered_envelope_version: u16,
        session_caps: u64,
    ) -> Result<u16, ProtoError> {
        if offered_envelope_version == 0 || offered_envelope_version < self.min_envelope_version {
            return Err(ProtoError::EnvelopeDowngradeRejected {
                pinned_min: self.min_envelope_version,
                offered: offered_envelope_version,
            });
        }
        if offered_envelope_version >= 2 {
            if (session_caps & CapFlags::PQC_ENVELOPE_V2.bits()) == 0 {
                return Err(ProtoError::PeerAuthFailed {
                    reason: "v2 envelope requires PQC_ENVELOPE_V2 cap",
                });
            }
            self.min_envelope_version = self.min_envelope_version.max(2);
        }
        Ok(self.min_envelope_version)
    }

    /// Resets the floor back to `1` only when an operator explicitly confirms downgrade recovery.
    pub fn operator_reset_to_v1(&mut self, operator_confirmed: bool) -> Result<(), ProtoError> {
        if !operator_confirmed {
            return Err(ProtoError::EnvelopeDowngradeRejected {
                pinned_min: self.min_envelope_version,
                offered: 1,
            });
        }
        self.min_envelope_version = 1;
        Ok(())
    }
}

/// Computes a 48-byte Category 3+ domain-separated `BLAKE3` XOF commitment (`ADR-0010` §5).
pub fn pqc_commitment_blake3_xof(domain: &str, data: &[u8]) -> [u8; 48] {
    let mut hasher = blake3::Hasher::new_derive_key(domain);
    hasher.update(data);
    let mut out = [0u8; 48];
    hasher.finalize_xof().fill(&mut out);
    out
}

#[cfg(test)]
mod auth_hardening_tests {
    use super::*;

    #[test]
    fn rejects_untrimmed_oversized_or_invisible_peer_ids_and_invalid_shm_geometry() {
        assert!(PqcEnvelopeTofuPin::from_persisted(" peer-1 ", 1).is_err());
        assert!(PqcEnvelopeTofuPin::from_persisted("peer\u{202E}1", 1).is_err());
        assert!(PqcEnvelopeTofuPin::from_persisted("peer\u{E0001}1", 1).is_err());
        assert!(PqcEnvelopeTofuPin::from_persisted("a".repeat(300), 1).is_err());

        let zero_id = ShmRingDesc {
            ring_id: 0,
            ring_kind: 0,
            byte_len: 4096,
            slot_count: 0,
            slot_bytes: 0,
            sealed_flags: 0,
        };
        assert!(zero_id.validate().is_err());

        let mismatched_slots = ShmRingDesc {
            ring_id: 1,
            ring_kind: 0,
            byte_len: 4096,
            slot_count: 4,
            slot_bytes: 0,
            sealed_flags: 0,
        };
        assert!(mismatched_slots.validate().is_err());
    }
}
