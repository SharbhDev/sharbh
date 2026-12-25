//! Dual Git 3.0 object identifiers, digest newtypes, and opaque IDs.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};

/// Git object hash algorithm tag.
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
pub enum RepoHashAlgo {
    Sha1 = 1,
    Sha256 = 2,
}

impl RepoHashAlgo {
    /// Returns the exact digest length in bytes.
    pub const fn byte_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// Algorithm-tagged Git object identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Oid {
    pub algo: RepoHashAlgo,
    /// Raw digest bytes. Bytes past `algo.byte_len()` must be zero.
    pub bytes: [u8; 32],
}

#[derive(Serialize)]
struct RawOidRef<'a> {
    algo: RepoHashAlgo,
    bytes: &'a [u8; 32],
}

impl Serialize for Oid {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if !self.is_canonical() {
            return Err(ser::Error::custom("non-canonical OID padding bytes"));
        }
        RawOidRef {
            algo: self.algo,
            bytes: &self.bytes,
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOid {
    algo: RepoHashAlgo,
    bytes: [u8; 32],
}

impl<'de> Deserialize<'de> for Oid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawOid::deserialize(deserializer)?;
        let oid = Self {
            algo: raw.algo,
            bytes: raw.bytes,
        };
        if !oid.is_canonical() {
            return Err(de::Error::custom("non-canonical OID padding bytes"));
        }
        Ok(oid)
    }
}

impl Oid {
    /// Constructs an `Oid` after checking exact digest length.
    pub fn from_slice(algo: RepoHashAlgo, raw: &[u8]) -> Option<Self> {
        if raw.len() != algo.byte_len() {
            return None;
        }
        let mut bytes = [0u8; 32];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self { algo, bytes })
    }

    /// Returns the active digest slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.algo.byte_len()]
    }

    /// Returns true if trailing padding bytes past `algo.byte_len()` are zero.
    pub fn is_canonical(&self) -> bool {
        self.bytes[self.algo.byte_len()..].iter().all(|b| *b == 0)
    }
}

/// Rebase-stable logical change identifier (128-bit opaque value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct ChangeId(pub [u8; 16]);

/// Opaque session identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct SessionId(pub [u8; 16]);

/// Opaque 128-bit wait handle identifier brokered by `srxd` for `srx --wait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct WaitHandleId(pub [u8; 16]);

/// Opaque workspace-group identifier shared by `srxd` and `srx-pty`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct WorkspaceGroupId(pub [u8; 16]);

/// Strictly monotonic stream or PTY output sequence identifier.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[repr(transparent)]
pub struct SeqId(pub u64);

/// Opaque request idempotency key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct IdempotencyKey(pub [u8; 16]);

/// BLAKE3 digest of a canonical payload or CAS artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct ContentDigest(pub [u8; 32]);

impl ContentDigest {
    /// Computes the BLAKE3 digest of `bytes`.
    pub fn compute(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }
}

/// Canonical SHA-256 digest newtype shared across crates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Sha256Digest(pub [u8; 32]);

/// SHA-384 digest for descriptor-pinned tree and file custody records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Sha384Digest(#[serde(with = "crate::codec::fixed_bytes_48")] pub [u8; 48]);

/// Canonical opaque resource lease identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct LeaseId(pub [u8; 16]);

/// 128-bit distributed trace identifier propagated via `EXT_TAG_TRACE_CTX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct TraceId(pub [u8; 16]);

/// 64-bit distributed span identifier propagated via `EXT_TAG_TRACE_CTX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct SpanId(pub [u8; 8]);

/// Exact byte length of `EXT_TAG_TRACE_CTX` raw payload (`TraceId(16)` + `SpanId(8)`).
pub const TRACE_CTX_WIRE_LEN: usize = 24;

/// Exact ASCII byte length of W3C `traceparent` (`00-<32>-<16>-<2>`).
pub const W3C_TRACEPARENT_LEN: usize = 55;

/// Distributed trace context bridged between `EXT_TAG_TRACE_CTX` and W3C `traceparent` (`SEAM-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TraceContext {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub trace_flags: u8,
}

impl TraceContext {
    /// Encodes the 24-byte `EXT_TAG_TRACE_CTX` wire value (`TraceId(16)` then `SpanId(8)`).
    pub fn to_ext_bytes(&self) -> [u8; TRACE_CTX_WIRE_LEN] {
        let mut out = [0u8; TRACE_CTX_WIRE_LEN];
        out[..16].copy_from_slice(&self.trace_id.0);
        out[16..24].copy_from_slice(&self.span_id.0);
        out
    }

    /// Decodes an exact 24-byte `EXT_TAG_TRACE_CTX` payload with default `trace_flags = 0x00`.
    pub fn from_ext_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != TRACE_CTX_WIRE_LEN {
            return None;
        }
        let mut trace_id = [0u8; 16];
        let mut span_id = [0u8; 8];
        trace_id.copy_from_slice(&bytes[..16]);
        span_id.copy_from_slice(&bytes[16..24]);
        if trace_id == [0u8; 16] || span_id == [0u8; 8] {
            return None;
        }
        Some(Self {
            trace_id: TraceId(trace_id),
            span_id: SpanId(span_id),
            trace_flags: 0x00,
        })
    }

    /// Formats this context as a W3C Trace Context version `00` `traceparent` header value.
    pub fn to_traceparent(&self) -> Result<alloc::string::String, &'static str> {
        if self.trace_id.0 == [0u8; 16] {
            return Err("trace_id must not be all zeros");
        }
        if self.span_id.0 == [0u8; 8] {
            return Err("span_id must not be all zeros");
        }
        let mut out = alloc::string::String::with_capacity(W3C_TRACEPARENT_LEN);
        out.push_str("00-");
        push_hex_lower(&mut out, &self.trace_id.0);
        out.push('-');
        push_hex_lower(&mut out, &self.span_id.0);
        out.push('-');
        push_hex_lower(&mut out, &[self.trace_flags]);
        Ok(out)
    }

    /// Parses a strict lowercase W3C Trace Context version `00` `traceparent` string.
    pub fn parse_traceparent(raw: &str) -> Result<Self, &'static str> {
        let bytes = raw.as_bytes();
        if bytes.len() != W3C_TRACEPARENT_LEN {
            return Err("traceparent must be exactly 55 ASCII bytes");
        }
        if &bytes[0..2] != b"00" || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
            return Err("traceparent must use version 00 and hyphen delimiters");
        }
        let mut trace_id = [0u8; 16];
        decode_hex_lower_into(&bytes[3..35], &mut trace_id)?;
        if trace_id == [0u8; 16] {
            return Err("trace_id must not be all zeros");
        }
        let mut span_id = [0u8; 8];
        decode_hex_lower_into(&bytes[36..52], &mut span_id)?;
        if span_id == [0u8; 8] {
            return Err("span_id must not be all zeros");
        }
        let mut flags = [0u8; 1];
        decode_hex_lower_into(&bytes[53..55], &mut flags)?;
        Ok(Self {
            trace_id: TraceId(trace_id),
            span_id: SpanId(span_id),
            trace_flags: flags[0],
        })
    }
}

fn push_hex_lower(out: &mut alloc::string::String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

fn decode_hex_nibble_lower(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err("traceparent must use lowercase hexadecimal digits"),
    }
}

fn decode_hex_lower_into(src: &[u8], dst: &mut [u8]) -> Result<(), &'static str> {
    if src.len() != dst.len() * 2 {
        return Err("invalid hex field length");
    }
    for (idx, slot) in dst.iter_mut().enumerate() {
        let hi = decode_hex_nibble_lower(src[idx * 2])?;
        let lo = decode_hex_nibble_lower(src[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(())
}

/// Normalized child process exit state for PTY supervision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChildExitStatus {
    Running,
    Exited(i32),
    Signaled(i32),
    Reaped,
}

impl ChildExitStatus {
    /// Encodes the exit status as `(tag, code)` for deterministic framing.
    pub const fn to_wire(self) -> (u8, i32) {
        match self {
            Self::Running => (0, 0),
            Self::Exited(code) => (1, code),
            Self::Signaled(sig) => (2, sig),
            Self::Reaped => (3, 0),
        }
    }

    /// Decodes a `(tag, code)` pair into a typed exit status.
    pub const fn from_wire(tag: u8, code: i32) -> Option<Self> {
        match tag {
            0 => Some(Self::Running),
            1 => Some(Self::Exited(code)),
            2 => Some(Self::Signaled(code)),
            3 => Some(Self::Reaped),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EXT_TAG_TRACE_CTX, ExtTlvEntry, decode_ext_tlv, encode_ext_tlv};

    #[test]
    fn trace_context_ext_bytes_and_traceparent_round_trip() -> Result<(), &'static str> {
        let ctx = TraceContext {
            trace_id: TraceId([0x01; 16]),
            span_id: SpanId([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11]),
            trace_flags: 0x01,
        };
        let raw_ext = ctx.to_ext_bytes();
        let decoded_ext = TraceContext::from_ext_bytes(&raw_ext).ok_or("valid 24-byte ext")?;
        assert_eq!(decoded_ext.trace_id, ctx.trace_id);
        assert_eq!(decoded_ext.span_id, ctx.span_id);
        assert_eq!(decoded_ext.trace_flags, 0x00);

        let tp = ctx.to_traceparent()?;
        assert_eq!(tp.len(), W3C_TRACEPARENT_LEN);
        assert_eq!(
            tp,
            "00-01010101010101010101010101010101-0a0b0c0d0e0f1011-01"
        );
        let parsed = TraceContext::parse_traceparent(&tp)?;
        assert_eq!(parsed, ctx);

        let encoded_tlv = encode_ext_tlv(&[ExtTlvEntry {
            tag: EXT_TAG_TRACE_CTX,
            flags: 0,
            value: raw_ext.to_vec(),
        }])
        .map_err(|_| "encode EXT_TAG_TRACE_CTX")?;
        let decoded_tlv = decode_ext_tlv(&encoded_tlv, &[EXT_TAG_TRACE_CTX])
            .map_err(|_| "decode EXT_TAG_TRACE_CTX")?;
        assert_eq!(decoded_tlv.len(), 1);
        assert_eq!(
            TraceContext::from_ext_bytes(&decoded_tlv[0].value),
            Some(decoded_ext)
        );
        assert_eq!(TraceContext::from_ext_bytes(&[0u8; 23]), None);
        assert_eq!(TraceContext::from_ext_bytes(&[0u8; 24]), None);
        assert_eq!(TraceContext::from_ext_bytes(&[1u8; 25]), None);
        let mut zero_trace_ext = [0x01u8; TRACE_CTX_WIRE_LEN];
        zero_trace_ext[..16].fill(0);
        assert_eq!(TraceContext::from_ext_bytes(&zero_trace_ext), None);
        let mut zero_span_ext = [0x01u8; TRACE_CTX_WIRE_LEN];
        zero_span_ext[16..].fill(0);
        assert_eq!(TraceContext::from_ext_bytes(&zero_span_ext), None);
        Ok(())
    }

    #[test]
    fn traceparent_rejects_invalid_variants() {
        let zero_trace = TraceContext {
            trace_id: TraceId([0u8; 16]),
            span_id: SpanId([1u8; 8]),
            trace_flags: 0,
        };
        let zero_span = TraceContext {
            trace_id: TraceId([1u8; 16]),
            span_id: SpanId([0u8; 8]),
            trace_flags: 0,
        };
        assert!(zero_trace.to_traceparent().is_err());
        assert!(zero_span.to_traceparent().is_err());
        assert!(
            TraceContext::parse_traceparent(
                "00-01010101010101010101010101010101-0A0B0C0D0E0F1011-01"
            )
            .is_err()
        );
        assert!(
            TraceContext::parse_traceparent(
                "01-01010101010101010101010101010101-0a0b0c0d0e0f1011-01"
            )
            .is_err()
        );
        assert!(
            TraceContext::parse_traceparent(
                "00-00000000000000000000000000000000-0a0b0c0d0e0f1011-00"
            )
            .is_err()
        );
        assert!(
            TraceContext::parse_traceparent(
                "00-01010101010101010101010101010101-0000000000000000-00"
            )
            .is_err()
        );
        assert!(TraceContext::parse_traceparent("00-short").is_err());
    }
}
