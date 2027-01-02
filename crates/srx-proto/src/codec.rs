//! Binary frame header codec, `ext_bytes` TLV codec, Castagnoli CRC32C, and fixed-array serde helpers.

use crate::{
    FRAME_MAGIC, INLINE_PAYLOAD_CAP, MAX_FRAME_BYTES, MAX_HANDSHAKE_FRAME_BYTES, ProtoError,
    RpcEnvelope, SocketPlane,
};
use alloc::format;
use alloc::vec::Vec;
use bitflags::bitflags;

/// Fixed little-endian binary frame header width in bytes.
pub const FRAME_HEADER_LEN: usize = 28;

/// Current binary frame header format version.
pub const FRAME_HEADER_VERSION: u8 = 1;

/// TLV flag bit marking a mandatory extension that unknown decoders must reject.
pub const EXT_TLV_MUST_UNDERSTAND: u8 = 0x01;

bitflags! {
    /// Defined frame header flag bits (`bits 4..=6` and `8..=15` must stay zero).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    pub struct FrameFlags: u16 {
        const HAS_FD              = 1 << 0;
        const RESPONSE            = 1 << 1;
        const ERROR               = 1 << 2;
        const SHM_REF             = 1 << 3;
        /// Allows inline `SocketPlane::Worker` payloads up to `MAX_FRAME_BYTES` (`handshake == false`).
        const WORKER_LARGE_INLINE = 1 << 7;
    }
}

/// Decoded 28-byte little-endian frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub plane: SocketPlane,
    pub flags: FrameFlags,
    pub payload_len: u32,
    pub seq_id: u64,
    pub payload_crc32c: u32,
    pub header_crc32: u32,
}

/// Tracks strictly monotonic stream sequence identifiers per direction.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StreamSeqTracker {
    next_expected: u64,
}

impl StreamSeqTracker {
    /// Creates a tracker expecting sequence ID `0` first.
    pub const fn new() -> Self {
        Self { next_expected: 0 }
    }

    /// Returns the next expected sequence ID.
    pub const fn next_expected(&self) -> u64 {
        self.next_expected
    }

    /// Validates `actual` against the expected sequence ID without advancing state.
    pub fn check(&self, actual: u64) -> Result<(), ProtoError> {
        if actual != self.next_expected {
            return Err(ProtoError::SequenceViolation {
                expected: self.next_expected,
                actual,
            });
        }
        if self.next_expected.checked_add(1).is_none() {
            return Err(ProtoError::SequenceViolation {
                expected: self.next_expected,
                actual,
            });
        }
        Ok(())
    }

    /// Validates `actual` against the expected sequence ID and advances on match.
    pub fn check_and_advance(&mut self, actual: u64) -> Result<(), ProtoError> {
        self.check(actual)?;
        self.next_expected += 1;
        Ok(())
    }
}

const fn make_crc32c_table() -> [u32; 256] {
    const POLY: u32 = 0x82F6_3B78;
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Pure-Rust Castagnoli (`0x82F6_3B78`) CRC32C lookup-table implementation.
pub fn crc32c_pure(data: &[u8]) -> u32 {
    let mut crc: u32 = !0;
    for &byte in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize];
    }
    !crc
}

fn compute_crc32c(data: &[u8]) -> u32 {
    crc32c_pure(data)
}

const fn make_crc32_ieee_table() -> [u32; 256] {
    const POLY: u32 = 0xEDB8_8320;
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_IEEE_TABLE: [u32; 256] = make_crc32_ieee_table();

/// Pure-Rust IEEE 802.3 (`0xEDB8_8320`) CRC32 lookup-table implementation.
pub fn crc32_ieee_pure(data: &[u8]) -> u32 {
    let mut crc: u32 = !0;
    for &byte in data {
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize];
    }
    !crc
}

fn compute_header_crc32(bytes_0_to_24: &[u8]) -> u32 {
    crc32_ieee_pure(bytes_0_to_24)
}

fn encode_frame_payload(
    plane: SocketPlane,
    flags: FrameFlags,
    seq_id: u64,
    payload: &[u8],
    handshake: bool,
) -> Result<Vec<u8>, ProtoError> {
    if (handshake && flags.contains(FrameFlags::SHM_REF))
        || flags.contains(FrameFlags::SHM_REF | FrameFlags::WORKER_LARGE_INLINE)
    {
        return Err(ProtoError::ReservedFlagsSet(flags.bits()));
    }
    if flags.contains(FrameFlags::WORKER_LARGE_INLINE) {
        if handshake {
            return Err(ProtoError::ReservedFlagsSet(flags.bits()));
        }
        if plane != SocketPlane::Worker {
            return Err(ProtoError::PlaneMismatch {
                expected: SocketPlane::Worker,
                actual: plane,
            });
        }
    }
    let cap = if handshake {
        MAX_HANDSHAKE_FRAME_BYTES
    } else {
        MAX_FRAME_BYTES
    };
    if payload.len() > cap {
        return Err(ProtoError::FrameTooLarge {
            len: payload.len(),
            cap,
        });
    }
    let worker_large =
        flags.contains(FrameFlags::WORKER_LARGE_INLINE) && plane == SocketPlane::Worker;
    if !handshake
        && payload.len() > INLINE_PAYLOAD_CAP
        && !flags.contains(FrameFlags::SHM_REF)
        && !worker_large
    {
        return Err(ProtoError::InlineCapExceeded {
            len: payload.len(),
            cap: INLINE_PAYLOAD_CAP,
        });
    }

    let payload_len = u32::try_from(payload.len()).map_err(|_| ProtoError::FrameTooLarge {
        len: payload.len(),
        cap,
    })?;
    let payload_crc = compute_crc32c(payload);

    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(FRAME_HEADER_VERSION);
    out.push(plane as u8);
    out.extend_from_slice(&flags.bits().to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&seq_id.to_le_bytes());
    out.extend_from_slice(&payload_crc.to_le_bytes());
    let hdr_crc = compute_header_crc32(&out[..24]);
    out.extend_from_slice(&hdr_crc.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encodes one [`RpcEnvelope`] with a 28-byte little-endian header and checksums.
pub fn encode_frame(
    plane: SocketPlane,
    flags: FrameFlags,
    seq_id: u64,
    envelope: &RpcEnvelope,
    handshake: bool,
) -> Result<Vec<u8>, ProtoError> {
    let payload = postcard::to_allocvec(envelope).map_err(|e| ProtoError::Codec(format!("{e}")))?;
    encode_frame_payload(plane, flags, seq_id, &payload, handshake)
}

/// Encodes one `SocketPlane::Worker` [`RpcEnvelope`], setting `WORKER_LARGE_INLINE` above `64 KiB`.
pub fn encode_worker_frame(
    flags: FrameFlags,
    seq_id: u64,
    envelope: &RpcEnvelope,
) -> Result<Vec<u8>, ProtoError> {
    let payload = postcard::to_allocvec(envelope).map_err(|e| ProtoError::Codec(format!("{e}")))?;
    let mut final_flags = flags;
    if payload.len() > INLINE_PAYLOAD_CAP && !final_flags.contains(FrameFlags::SHM_REF) {
        final_flags |= FrameFlags::WORKER_LARGE_INLINE;
    }
    encode_frame_payload(SocketPlane::Worker, final_flags, seq_id, &payload, false)
}

/// Validates the 28-byte frame header before any payload heap allocation.
pub fn decode_frame_header(
    header_bytes: &[u8],
    handshake: bool,
) -> Result<FrameHeader, ProtoError> {
    if header_bytes.len() < FRAME_HEADER_LEN {
        return Err(ProtoError::TruncatedFrame {
            needed: FRAME_HEADER_LEN,
            available: header_bytes.len(),
        });
    }
    if header_bytes[0..4] != FRAME_MAGIC {
        return Err(ProtoError::InvalidMagic);
    }
    if header_bytes[4] != FRAME_HEADER_VERSION {
        return Err(ProtoError::UnsupportedHeaderVersion(header_bytes[4]));
    }
    let plane =
        SocketPlane::from_wire(header_bytes[5]).ok_or(ProtoError::InvalidPlane(header_bytes[5]))?;
    let raw_flags = u16::from_le_bytes([header_bytes[6], header_bytes[7]]);
    let flags = FrameFlags::from_bits(raw_flags).ok_or(ProtoError::ReservedFlagsSet(raw_flags))?;
    let stored_hdr_crc = u32::from_le_bytes([
        header_bytes[24],
        header_bytes[25],
        header_bytes[26],
        header_bytes[27],
    ]);
    let calc_hdr_crc = compute_header_crc32(&header_bytes[..24]);
    if stored_hdr_crc != calc_hdr_crc {
        return Err(ProtoError::HeaderChecksumMismatch);
    }
    if (handshake && flags.contains(FrameFlags::SHM_REF))
        || flags.contains(FrameFlags::SHM_REF | FrameFlags::WORKER_LARGE_INLINE)
    {
        return Err(ProtoError::ReservedFlagsSet(flags.bits()));
    }
    if flags.contains(FrameFlags::WORKER_LARGE_INLINE) {
        if handshake {
            return Err(ProtoError::ReservedFlagsSet(flags.bits()));
        }
        if plane != SocketPlane::Worker {
            return Err(ProtoError::PlaneMismatch {
                expected: SocketPlane::Worker,
                actual: plane,
            });
        }
    }

    let payload_len = u32::from_le_bytes([
        header_bytes[8],
        header_bytes[9],
        header_bytes[10],
        header_bytes[11],
    ]);
    let cap = if handshake {
        MAX_HANDSHAKE_FRAME_BYTES
    } else {
        MAX_FRAME_BYTES
    };
    let len_usize = payload_len as usize;
    if len_usize > cap {
        return Err(ProtoError::FrameTooLarge {
            len: len_usize,
            cap,
        });
    }
    let worker_large =
        flags.contains(FrameFlags::WORKER_LARGE_INLINE) && plane == SocketPlane::Worker;
    if !handshake
        && len_usize > INLINE_PAYLOAD_CAP
        && !flags.contains(FrameFlags::SHM_REF)
        && !worker_large
    {
        return Err(ProtoError::InlineCapExceeded {
            len: len_usize,
            cap: INLINE_PAYLOAD_CAP,
        });
    }

    let seq_id = u64::from_le_bytes([
        header_bytes[12],
        header_bytes[13],
        header_bytes[14],
        header_bytes[15],
        header_bytes[16],
        header_bytes[17],
        header_bytes[18],
        header_bytes[19],
    ]);
    let payload_crc32c = u32::from_le_bytes([
        header_bytes[20],
        header_bytes[21],
        header_bytes[22],
        header_bytes[23],
    ]);

    Ok(FrameHeader {
        plane,
        flags,
        payload_len,
        seq_id,
        payload_crc32c,
        header_crc32: stored_hdr_crc,
    })
}

/// Validates payload length, CRC32C, sequence ID (non-mutating until decode succeeds),
/// and decodes the [`RpcEnvelope`].
pub(crate) fn decode_frame_body(
    hdr: FrameHeader,
    payload: &[u8],
    seq: &mut StreamSeqTracker,
) -> Result<(FrameHeader, RpcEnvelope), ProtoError> {
    let expected_len = hdr.payload_len as usize;
    if payload.len() < expected_len {
        return Err(ProtoError::TruncatedFrame {
            needed: expected_len,
            available: payload.len(),
        });
    }
    if payload.len() != expected_len {
        return Err(ProtoError::Codec("frame payload length mismatch".into()));
    }
    if compute_crc32c(payload) != hdr.payload_crc32c {
        return Err(ProtoError::PayloadChecksumMismatch);
    }
    seq.check(hdr.seq_id)?;
    let (envelope, remainder): (RpcEnvelope, &[u8]) =
        postcard::take_from_bytes(payload).map_err(|e| ProtoError::Codec(format!("{e}")))?;
    if !remainder.is_empty() {
        return Err(ProtoError::Codec("trailing bytes in rpc envelope".into()));
    }
    seq.check_and_advance(hdr.seq_id)?;
    Ok((hdr, envelope))
}

/// Validates header, payload checksum, sequence ID, and decodes the [`RpcEnvelope`].
pub fn decode_frame(
    raw: &[u8],
    handshake: bool,
    seq: &mut StreamSeqTracker,
) -> Result<(FrameHeader, RpcEnvelope), ProtoError> {
    let hdr = decode_frame_header(raw, handshake)?;
    let total_needed = FRAME_HEADER_LEN
        .checked_add(hdr.payload_len as usize)
        .ok_or(ProtoError::FrameTooLarge {
            len: hdr.payload_len as usize,
            cap: if handshake {
                MAX_HANDSHAKE_FRAME_BYTES
            } else {
                MAX_FRAME_BYTES
            },
        })?;
    if raw.len() < total_needed {
        return Err(ProtoError::TruncatedFrame {
            needed: total_needed,
            available: raw.len(),
        });
    }
    decode_frame_body(hdr, &raw[FRAME_HEADER_LEN..total_needed], seq)
}

/// Validates a 28-byte `SocketPlane::Worker` frame header (`handshake == false`).
pub fn decode_worker_frame_header(header_bytes: &[u8]) -> Result<FrameHeader, ProtoError> {
    let hdr = decode_frame_header(header_bytes, false)?;
    if hdr.plane != SocketPlane::Worker {
        return Err(ProtoError::PlaneMismatch {
            expected: SocketPlane::Worker,
            actual: hdr.plane,
        });
    }
    Ok(hdr)
}

/// Validates a `SocketPlane::Worker` header, checksum, sequence ID, and decodes the [`RpcEnvelope`].
pub fn decode_worker_frame(
    raw: &[u8],
    seq: &mut StreamSeqTracker,
) -> Result<(FrameHeader, RpcEnvelope), ProtoError> {
    let hdr = decode_worker_frame_header(raw)?;
    let total_needed = FRAME_HEADER_LEN
        .checked_add(hdr.payload_len as usize)
        .ok_or(ProtoError::FrameTooLarge {
            len: hdr.payload_len as usize,
            cap: MAX_FRAME_BYTES,
        })?;
    if raw.len() < total_needed {
        return Err(ProtoError::TruncatedFrame {
            needed: total_needed,
            available: raw.len(),
        });
    }
    decode_frame_body(hdr, &raw[FRAME_HEADER_LEN..total_needed], seq)
}

/// `no_std` extension TLV tag for a 16-byte distributed trace ID.
pub const EXT_TAG_TRACE_ID: u16 = 0x0010;
/// `no_std` extension TLV tag for an 8-byte parent span ID.
pub const EXT_TAG_PARENT_SPAN_ID: u16 = 0x0011;
/// `no_std` extension TLV tag for a 16-byte campaign ID.
pub const EXT_TAG_CAMPAIGN_ID: u16 = 0x0012;
/// `no_std` extension TLV tag for a 16-byte swarm run ID.
pub const EXT_TAG_RUN_ID: u16 = 0x0013;

/// Known extension TLV tag list for swarm trace correlation.
pub const SWARM_TRACE_KNOWN_TAGS: &[u16] = &[
    crate::version::EXT_TAG_TRACE_CTX,
    EXT_TAG_TRACE_ID,
    EXT_TAG_PARENT_SPAN_ID,
    EXT_TAG_CAMPAIGN_ID,
    EXT_TAG_RUN_ID,
];

/// Typed swarm trace context carried in `RpcEnvelope::ext_bytes` TLV entries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwarmTraceExt {
    pub trace_id: Option<[u8; 16]>,
    pub parent_span_id: Option<[u8; 8]>,
    pub campaign_id: Option<[u8; 16]>,
    pub run_id: Option<[u8; 16]>,
}

impl SwarmTraceExt {
    /// Serializes populated trace fields into `ExtTlvEntry` items.
    pub fn to_tlv_entries(&self) -> Vec<ExtTlvEntry> {
        let mut entries = Vec::new();
        if let Some(id) = self.trace_id {
            entries.push(ExtTlvEntry {
                tag: EXT_TAG_TRACE_ID,
                flags: 0,
                value: id.to_vec(),
            });
        }
        if let Some(id) = self.parent_span_id {
            entries.push(ExtTlvEntry {
                tag: EXT_TAG_PARENT_SPAN_ID,
                flags: 0,
                value: id.to_vec(),
            });
        }
        if let Some(id) = self.campaign_id {
            entries.push(ExtTlvEntry {
                tag: EXT_TAG_CAMPAIGN_ID,
                flags: 0,
                value: id.to_vec(),
            });
        }
        if let Some(id) = self.run_id {
            entries.push(ExtTlvEntry {
                tag: EXT_TAG_RUN_ID,
                flags: 0,
                value: id.to_vec(),
            });
        }
        entries
    }

    /// Parses trace fields from decoded TLV entries and rejects invalid lengths or duplicates.
    pub fn from_tlv_entries(entries: &[ExtTlvEntry]) -> Result<Self, ProtoError> {
        let mut out = Self::default();
        for entry in entries {
            if (entry.flags & !EXT_TLV_MUST_UNDERSTAND) != 0 {
                return Err(ProtoError::Codec("unknown extension TLV flags".into()));
            }
            match entry.tag {
                EXT_TAG_TRACE_ID => {
                    if out.trace_id.is_some() {
                        return Err(ProtoError::Codec("duplicate trace_id TLV tag".into()));
                    }
                    let bytes: [u8; 16] =
                        entry.value.as_slice().try_into().map_err(|_| {
                            ProtoError::Codec("trace_id TLV must be 16 bytes".into())
                        })?;
                    if bytes == [0u8; 16] {
                        return Err(ProtoError::Codec(
                            "trace_id TLV must not be all-zero".into(),
                        ));
                    }
                    out.trace_id = Some(bytes);
                }
                EXT_TAG_PARENT_SPAN_ID => {
                    if out.parent_span_id.is_some() {
                        return Err(ProtoError::Codec("duplicate parent_span_id TLV tag".into()));
                    }
                    let bytes: [u8; 8] = entry.value.as_slice().try_into().map_err(|_| {
                        ProtoError::Codec("parent_span_id TLV must be 8 bytes".into())
                    })?;
                    if bytes == [0u8; 8] {
                        return Err(ProtoError::Codec(
                            "parent_span_id TLV must not be all-zero".into(),
                        ));
                    }
                    out.parent_span_id = Some(bytes);
                }
                EXT_TAG_CAMPAIGN_ID => {
                    if out.campaign_id.is_some() {
                        return Err(ProtoError::Codec("duplicate campaign_id TLV tag".into()));
                    }
                    let bytes: [u8; 16] = entry.value.as_slice().try_into().map_err(|_| {
                        ProtoError::Codec("campaign_id TLV must be 16 bytes".into())
                    })?;
                    if bytes == [0u8; 16] {
                        return Err(ProtoError::Codec(
                            "campaign_id TLV must not be all-zero".into(),
                        ));
                    }
                    out.campaign_id = Some(bytes);
                }
                EXT_TAG_RUN_ID => {
                    if out.run_id.is_some() {
                        return Err(ProtoError::Codec("duplicate run_id TLV tag".into()));
                    }
                    let bytes: [u8; 16] = entry
                        .value
                        .as_slice()
                        .try_into()
                        .map_err(|_| ProtoError::Codec("run_id TLV must be 16 bytes".into()))?;
                    if bytes == [0u8; 16] {
                        return Err(ProtoError::Codec("run_id TLV must not be all-zero".into()));
                    }
                    out.run_id = Some(bytes);
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

/// One typed TLV entry inside `RpcEnvelope::ext_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtTlvEntry {
    pub tag: u16,
    pub flags: u8,
    pub value: Vec<u8>,
}

/// Encodes extension TLV entries as `(tag: u16 LE, flags: u8, len: u32 LE, value)`.
pub fn encode_ext_tlv(entries: &[ExtTlvEntry]) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::new();
    for entry in entries {
        let len = u32::try_from(entry.value.len()).map_err(|_| ProtoError::FrameTooLarge {
            len: entry.value.len(),
            cap: MAX_FRAME_BYTES,
        })?;
        out.extend_from_slice(&entry.tag.to_le_bytes());
        out.push(entry.flags);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&entry.value);
    }
    Ok(out)
}

/// Maximum extension TLV entries allowed in one `ext_bytes` buffer (`FF-125`).
pub const MAX_EXT_TLV_ENTRIES: usize = 64;

/// Decodes extension TLV entries. Rejects unknown critical tags, duplicate tags, extra flags, and excessive entries.
pub fn decode_ext_tlv(raw: &[u8], known_tags: &[u16]) -> Result<Vec<ExtTlvEntry>, ProtoError> {
    if raw.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: raw.len(),
            cap: MAX_FRAME_BYTES,
        });
    }
    let mut out = Vec::new();
    let mut seen_tags: Vec<u16> = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let need_hdr = cursor
            .checked_add(7)
            .ok_or_else(|| ProtoError::Codec("tlv cursor overflow".into()))?;
        if raw.len() < need_hdr {
            return Err(ProtoError::TruncatedFrame {
                needed: need_hdr,
                available: raw.len(),
            });
        }
        let tag = u16::from_le_bytes([raw[cursor], raw[cursor + 1]]);
        let flags = raw[cursor + 2];
        if (flags & !EXT_TLV_MUST_UNDERSTAND) != 0 {
            return Err(ProtoError::Codec("unknown extension TLV flags".into()));
        }
        let len = u32::from_le_bytes([
            raw[cursor + 3],
            raw[cursor + 4],
            raw[cursor + 5],
            raw[cursor + 6],
        ]) as usize;
        let val_start = cursor + 7;
        let val_end = val_start
            .checked_add(len)
            .ok_or_else(|| ProtoError::Codec("tlv length overflow".into()))?;
        if raw.len() < val_end {
            return Err(ProtoError::TruncatedFrame {
                needed: val_end,
                available: raw.len(),
            });
        }
        if seen_tags.len() >= MAX_EXT_TLV_ENTRIES {
            return Err(ProtoError::FrameTooLarge {
                len: seen_tags.len().saturating_add(1),
                cap: MAX_EXT_TLV_ENTRIES,
            });
        }
        if seen_tags.contains(&tag) {
            return Err(ProtoError::Codec("duplicate extension TLV tag".into()));
        }
        seen_tags.push(tag);
        let is_known = known_tags.contains(&tag);
        if !is_known && (flags & EXT_TLV_MUST_UNDERSTAND) != 0 {
            return Err(ProtoError::UnsupportedExtension(tag));
        }
        if is_known {
            out.push(ExtTlvEntry {
                tag,
                flags,
                value: raw[val_start..val_end].to_vec(),
            });
        }
        cursor = val_end;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex_lower(bytes: &[u8]) -> alloc::string::String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = alloc::string::String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_exact<const N: usize>(s: &str) -> Result<[u8; N], &'static str> {
    let raw = s.as_bytes();
    if raw.len() != N * 2 {
        return Err("invalid hex byte length");
    }
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(raw[idx * 2]).ok_or("invalid hex character")?;
        let lo = hex_nibble(raw[idx * 2 + 1]).ok_or("invalid hex character")?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

macro_rules! fixed_bytes_serde {
    ($mod_name:ident, $len:expr) => {
        pub mod $mod_name {
            use super::{decode_hex_exact, encode_hex_lower};
            use core::fmt;
            use serde::{Deserializer, Serializer, de};

            /// Serializes a fixed-length byte array as raw bytes in binary formats or lowercase hex in text formats.
            pub fn serialize<S>(bytes: &[u8; $len], serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                if serializer.is_human_readable() {
                    serializer.serialize_str(&encode_hex_lower(bytes))
                } else {
                    serializer.serialize_bytes(bytes)
                }
            }

            /// Deserializes a fixed-length byte array from raw bytes or lowercase hex.
            pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; $len], D::Error>
            where
                D: Deserializer<'de>,
            {
                struct FixedVisitor;

                impl de::Visitor<'_> for FixedVisitor {
                    type Value = [u8; $len];

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(f, "exactly {} bytes or {} hex chars", $len, $len * 2)
                    }

                    fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
                    }

                    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        decode_hex_exact::<$len>(v).map_err(E::custom)
                    }
                }

                if deserializer.is_human_readable() {
                    deserializer.deserialize_str(FixedVisitor)
                } else {
                    deserializer.deserialize_bytes(FixedVisitor)
                }
            }
        }
    };
}

fixed_bytes_serde!(fixed_bytes_48, 48);
fixed_bytes_serde!(fixed_bytes_64, 64);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProtoVersion;

    #[test]
    fn rejects_conflicting_shm_worker_flags_and_handshake_shm_flag() {
        let env = RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: 1,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        assert!(matches!(
            encode_frame(
                SocketPlane::Worker,
                FrameFlags::SHM_REF | FrameFlags::WORKER_LARGE_INLINE,
                0,
                &env,
                false,
            ),
            Err(ProtoError::ReservedFlagsSet(_))
        ));
        assert!(matches!(
            encode_frame(SocketPlane::Client, FrameFlags::SHM_REF, 0, &env, true),
            Err(ProtoError::ReservedFlagsSet(_))
        ));
    }

    #[test]
    fn swarm_trace_ext_rejects_all_zero_ids_and_unknown_tlv_flags() {
        let zero_trace = [ExtTlvEntry {
            tag: EXT_TAG_TRACE_ID,
            flags: 0,
            value: [0u8; 16].to_vec(),
        }];
        assert!(matches!(
            SwarmTraceExt::from_tlv_entries(&zero_trace),
            Err(ProtoError::Codec(_))
        ));

        let zero_span = [ExtTlvEntry {
            tag: EXT_TAG_PARENT_SPAN_ID,
            flags: 0,
            value: [0u8; 8].to_vec(),
        }];
        assert!(matches!(
            SwarmTraceExt::from_tlv_entries(&zero_span),
            Err(ProtoError::Codec(_))
        ));

        let bad_flag = [ExtTlvEntry {
            tag: EXT_TAG_RUN_ID,
            flags: 0x02,
            value: [1u8; 16].to_vec(),
        }];
        assert!(matches!(
            SwarmTraceExt::from_tlv_entries(&bad_flag),
            Err(ProtoError::Codec(_))
        ));
    }

    #[test]
    fn ext_tag_mandrh_attest_matches_mandrh_7b_header_and_47b_frame() -> Result<(), ProtoError> {
        let mut payload = [0u8; 40];
        payload[..32].fill(0xAB);
        payload[32] = 1; // AttestTier::MeasuredBoot
        payload[33] = 2; // MemSafety::HardwareCap
        payload[34] = 1; // schema_version = 1

        let entry = ExtTlvEntry {
            tag: crate::version::EXT_TAG_MANDRH_ATTEST,
            flags: 0,
            value: payload.to_vec(),
        };
        let wire = encode_ext_tlv(core::slice::from_ref(&entry))?;
        assert_eq!(wire.len(), 47);
        assert_eq!(&wire[..7], &[0x07, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00]);
        assert_eq!(&wire[7..], &payload);

        let decoded = decode_ext_tlv(&wire, &[crate::version::EXT_TAG_MANDRH_ATTEST])?;
        assert_eq!(decoded, alloc::vec![entry]);

        let skipped = decode_ext_tlv(&wire, &[])?;
        assert!(skipped.is_empty());
        Ok(())
    }

    #[test]
    fn shm_ref_frame_roundtrips_100k_viewport_png_tlv() -> Result<(), ProtoError> {
        let mut png = alloc::vec![0xABu8; 100 * 1024];
        png[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
        let entry = ExtTlvEntry {
            tag: crate::version::EXT_TAG_VIEWPORT_PNG,
            flags: 0,
            value: png.clone(),
        };
        let ext_bytes = encode_ext_tlv(core::slice::from_ref(&entry))?;
        let env = RpcEnvelope {
            proto_version: crate::ProtoVersion::CURRENT,
            kind: crate::version::rpc_kind::CMD_VIEWPORT_FRAME_PULL,
            body_bytes: br#"{"byte_len":102400}"#.to_vec(),
            ext_bytes,
        };
        let wire = encode_frame(
            SocketPlane::Client,
            FrameFlags::RESPONSE | FrameFlags::SHM_REF,
            0,
            &env,
            false,
        )?;
        let mut seq = StreamSeqTracker::new();
        let (hdr, decoded) = decode_frame(&wire, false, &mut seq)?;
        assert!(hdr.flags.contains(FrameFlags::RESPONSE));
        assert!(hdr.flags.contains(FrameFlags::SHM_REF));
        let tlvs = decode_ext_tlv(&decoded.ext_bytes, &[crate::version::EXT_TAG_VIEWPORT_PNG])?;
        assert_eq!(tlvs.len(), 1);
        assert_eq!(tlvs[0].value, png);
        Ok(())
    }
}
