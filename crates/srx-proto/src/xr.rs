//! Quarantined `xr_peer_v1` spatial XR peer DTOs, sanitization, and fail-closed `PNXR` v1 codec.
//!
//! Matches `Tantrh/prangri` `crates/pn-seam/src/xr.rs` (`ADR-0021`) byte-for-byte.
//! Enforces `P-06 §4` (zero 3D canvas in Track A), `PN-ASSURE-01..02` label scrubbing,
//! `inv-4-voice-only-mutation` (`Stage` only), and `inv-8-peer-biometric-required` on both
//! encode and decode paths.

use crate::unicode::is_invisible_or_control;
use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::str;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use thiserror::Error;

/// Wire magic bytes identifying a `pn-seam` / `srx-proto` `xr_peer_v1` frame.
pub const XR_FRAME_MAGIC: [u8; 4] = *b"PNXR";

/// Wire format version for `xr_peer_v1` frames.
pub const XR_FRAME_VERSION: u16 = 1;

/// Fixed byte width of the `xr_peer_v1` frame header (`[magic:4][version:u16][kind:u8][reserved:u8]`).
pub const XR_FRAME_HEADER_BYTES: usize = 8;

/// `PN-ASSURE-02` taint tag marking untrusted external telemetry nodes.
pub const XR_TAINT_OVERLAY_TAG: u16 = 0x0008;

/// Maximum visible nodes permitted in one [`XrSceneDeltaV1`] snapshot.
pub const MAX_XR_NODES: usize = 256;

/// Maximum directed edges permitted in one [`XrSceneDeltaV1`] snapshot.
pub const MAX_XR_EDGES: usize = 512;

/// Maximum serialized byte size permitted for one `xr_peer_v1` frame (`64 KiB`).
pub const MAX_XR_FRAME_BYTES: usize = 65_536;

/// Maximum sanitized byte length permitted for a node label or metric label.
pub const MAX_XR_LABEL_BYTES: usize = 128;

/// Maximum sanitized byte length permitted for an intent proposal prompt.
pub const MAX_XR_PROMPT_BYTES: usize = 512;

/// Maximum absolute `Q16.16` coordinate value (`[-16, +16]` meters).
pub const MAX_XR_COORD_Q16: i32 = 16 * 65_536;

/// Maximum valid `pn-core::morph` fidelity tier index (`F0..=F4`).
pub const MAX_XR_FIDELITY_TIER: u8 = 4;

/// Maximum edge weight in basis points (`100.00%`).
pub const MAX_XR_EDGE_WEIGHT_BPS: u16 = 10_000;

/// Typed frame kind byte encoded inside the `xr_peer_v1` header.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
pub enum XrFrameKind {
    SceneDelta = 1,
    IntentProposal = 2,
}

/// Proposal mutation mode enforced by `inv-4-voice-only-mutation`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
pub enum XrProposalMode {
    Stage = 0,
    Confirm = 1,
    Apply = 2,
}

/// Validation and codec errors emitted by `xr_peer_v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum XrError {
    #[error("xr frame exceeds 64 KiB ceiling")]
    FrameTooLarge,
    #[error("xr frame magic does not match PNXR")]
    InvalidMagic,
    #[error("xr frame version is not supported")]
    UnsupportedVersion,
    #[error("xr frame kind or flag byte is invalid")]
    UnknownFrameKind,
    #[error("xr frame contains trailing bytes")]
    TrailingBytes,
    #[error("xr frame is truncated")]
    TruncatedFrame,
    #[error("xr string field is not valid UTF-8")]
    InvalidUtf8,
    #[error("xr scene delta exceeds 256 nodes")]
    TooManyNodes,
    #[error("xr scene delta exceeds 512 edges")]
    TooManyEdges,
    #[error("xr scene delta contains a duplicate node_id")]
    DuplicateNodeId,
    #[error("xr node_id is zero or references an unknown node")]
    InvalidNodeId,
    #[error("xr epoch or proposal_id must be non-zero")]
    InvalidEpoch,
    #[error("xr fidelity tier exceeds F4")]
    InvalidFidelityTier,
    #[error("xr Q16.16 coordinate is outside [-16, +16] meters")]
    CoordinateOutOfRange,
    #[error("xr taint tag must be 0 or 0x0008")]
    InvalidTaintTag,
    #[error("xr edge weight_bps exceeds 10000")]
    InvalidEdgeWeight,
    #[error("xr label exceeds 128 bytes after sanitization")]
    LabelTooLong,
    #[error("xr label is empty after sanitization")]
    EmptyLabel,
    #[error("xr prompt exceeds 512 bytes after sanitization")]
    PromptTooLong,
    #[error("xr prompt is empty after sanitization")]
    EmptyPrompt,
    #[error("xr voice or gesture proposal must use stage mode (inv-4)")]
    VoiceMutationForbidden,
    #[error("xr proposal must require biometric step-up (inv-8)")]
    BiometricStepUpRequired,
    #[error("xr proposal mode byte is unknown")]
    UnknownProposalMode,
}

/// One sanitized, bounded spatial node inside [`XrSceneDeltaV1`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrSceneNodeV1 {
    pub node_id: u32,
    pub label: String,
    pub metric_label: String,
    pub pos_q16: [i32; 3],
    pub taint_tag: u16,
    pub sealed_safety: bool,
}

/// One directed dependency edge inside [`XrSceneDeltaV1`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrSceneEdgeV1 {
    pub from_node: u32,
    pub to_node: u32,
    pub weight_bps: u16,
}

/// Read-only spatial graph snapshot emitted from `Sharbh` `srxd` to an external XR peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrSceneDeltaV1 {
    pub epoch: u64,
    pub fidelity_tier: u8,
    pub sealed_safety: bool,
    pub nodes: Vec<XrSceneNodeV1>,
    pub edges: Vec<XrSceneEdgeV1>,
}

/// Stage-only intent proposal emitted by an external XR peer on voice or gesture input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrIntentProposalV1 {
    pub proposal_id: u64,
    pub target_node_id: u32,
    pub mode: XrProposalMode,
    pub biometric_step_up_required: bool,
    pub prompt: String,
}

fn is_variation_selector(ch: char) -> bool {
    matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn skip_csi<I>(iter: &mut core::iter::Peekable<I>)
where
    I: Iterator<Item = char>,
{
    while let Some(&ch) = iter.peek() {
        if ch.is_ascii() && (0x20..=0x3F).contains(&(ch as u8)) {
            iter.next();
            continue;
        }
        if ch.is_ascii() && (0x40..=0x7E).contains(&(ch as u8)) {
            iter.next();
        }
        break;
    }
}

fn skip_ecma_string<I>(iter: &mut core::iter::Peekable<I>)
where
    I: Iterator<Item = char>,
{
    while let Some(ch) = iter.next() {
        if ch == '\x07' || ch == '\u{009C}' {
            break;
        }
        if ch == '\x1B' && iter.peek() == Some(&'\\') {
            iter.next();
            break;
        }
    }
}

/// Strips ANSI CSI/OSC/DCS/APC/PM/SOS/ESC, C1 controls, C0 controls, BiDi overrides,
/// invisible format scalars, and variation selectors from untrusted XR text.
pub fn scrub_xr_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut iter = raw.chars().peekable();
    while let Some(ch) = iter.next() {
        match ch {
            '\x1B' => match iter.peek().copied() {
                Some('[') => {
                    iter.next();
                    skip_csi(&mut iter);
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    iter.next();
                    skip_ecma_string(&mut iter);
                }
                Some(next) if next.is_ascii() && (0x20..=0x7E).contains(&(next as u8)) => {
                    while let Some(&mid) = iter.peek() {
                        if mid.is_ascii() && (0x20..=0x2F).contains(&(mid as u8)) {
                            iter.next();
                            continue;
                        }
                        if mid.is_ascii() && (0x30..=0x7E).contains(&(mid as u8)) {
                            iter.next();
                        }
                        break;
                    }
                }
                _ => {}
            },
            '\u{009B}' => skip_csi(&mut iter),
            '\u{009D}' | '\u{0090}' | '\u{009F}' | '\u{009E}' | '\u{0098}' => {
                skip_ecma_string(&mut iter);
            }
            _ if is_invisible_or_control(ch) || is_variation_selector(ch) => {}
            _ => out.push(ch),
        }
    }
    out
}

fn validate_label(raw: &str, allow_empty: bool) -> Result<String, XrError> {
    let clean = scrub_xr_text(raw);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return if allow_empty {
            Ok(String::new())
        } else {
            Err(XrError::EmptyLabel)
        };
    }
    if trimmed.len() > MAX_XR_LABEL_BYTES {
        return Err(XrError::LabelTooLong);
    }
    Ok(trimmed.to_owned())
}

fn validate_prompt(raw: &str) -> Result<String, XrError> {
    let clean = scrub_xr_text(raw);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return Err(XrError::EmptyPrompt);
    }
    if trimmed.len() > MAX_XR_PROMPT_BYTES {
        return Err(XrError::PromptTooLong);
    }
    Ok(trimmed.to_owned())
}

fn write_header(out: &mut Vec<u8>, kind: XrFrameKind) {
    out.extend_from_slice(&XR_FRAME_MAGIC);
    out.extend_from_slice(&XR_FRAME_VERSION.to_le_bytes());
    out.push(kind as u8);
    out.push(0);
}

fn write_str(out: &mut Vec<u8>, s: &str) -> Result<(), XrError> {
    let len = u16::try_from(s.len()).map_err(|_| XrError::FrameTooLarge)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], XrError> {
        let end = self.pos.checked_add(n).ok_or(XrError::TruncatedFrame)?;
        if end > self.buf.len() {
            return Err(XrError::TruncatedFrame);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, XrError> {
        Ok(self.take(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, XrError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(XrError::UnknownFrameKind),
        }
    }

    fn read_u16(&mut self) -> Result<u16, XrError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, XrError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, XrError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, XrError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_str(&mut self) -> Result<&'a str, XrError> {
        let len = usize::from(self.read_u16()?);
        let bytes = self.take(len)?;
        str::from_utf8(bytes).map_err(|_| XrError::InvalidUtf8)
    }

    fn read_header(&mut self, expected_kind: XrFrameKind) -> Result<(), XrError> {
        if self.buf.len() > MAX_XR_FRAME_BYTES {
            return Err(XrError::FrameTooLarge);
        }
        let magic = self.take(4)?;
        if magic != XR_FRAME_MAGIC {
            return Err(XrError::InvalidMagic);
        }
        let version = self.read_u16()?;
        if version != XR_FRAME_VERSION {
            return Err(XrError::UnsupportedVersion);
        }
        let kind = self.read_u8()?;
        if kind != expected_kind as u8 {
            return Err(XrError::UnknownFrameKind);
        }
        let reserved = self.read_u8()?;
        if reserved != 0 {
            return Err(XrError::UnknownFrameKind);
        }
        Ok(())
    }

    fn finish(&self) -> Result<(), XrError> {
        if self.pos != self.buf.len() {
            return Err(XrError::TrailingBytes);
        }
        Ok(())
    }
}

fn validate_coord(pos: [i32; 3]) -> Result<(), XrError> {
    for axis in pos {
        if !(-MAX_XR_COORD_Q16..=MAX_XR_COORD_Q16).contains(&axis) {
            return Err(XrError::CoordinateOutOfRange);
        }
    }
    Ok(())
}

fn validate_taint(tag: u16) -> Result<(), XrError> {
    if tag != 0 && tag != XR_TAINT_OVERLAY_TAG {
        return Err(XrError::InvalidTaintTag);
    }
    Ok(())
}

impl XrSceneDeltaV1 {
    /// Validates bounds, scrubs all text fields, and encodes a canonical `xr_peer_v1` frame.
    pub fn sanitize_and_encode(&self) -> Result<Vec<u8>, XrError> {
        if self.epoch == 0 {
            return Err(XrError::InvalidEpoch);
        }
        if self.fidelity_tier > MAX_XR_FIDELITY_TIER {
            return Err(XrError::InvalidFidelityTier);
        }
        if self.nodes.len() > MAX_XR_NODES {
            return Err(XrError::TooManyNodes);
        }
        if self.edges.len() > MAX_XR_EDGES {
            return Err(XrError::TooManyEdges);
        }

        let mut out = Vec::with_capacity(XR_FRAME_HEADER_BYTES + 16);
        write_header(&mut out, XrFrameKind::SceneDelta);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.push(self.fidelity_tier);
        out.push(u8::from(self.sealed_safety));
        let node_count = u16::try_from(self.nodes.len()).map_err(|_| XrError::TooManyNodes)?;
        let edge_count = u16::try_from(self.edges.len()).map_err(|_| XrError::TooManyEdges)?;
        out.extend_from_slice(&node_count.to_le_bytes());
        out.extend_from_slice(&edge_count.to_le_bytes());

        let mut seen = BTreeSet::new();
        for node in &self.nodes {
            if node.node_id == 0 {
                return Err(XrError::InvalidNodeId);
            }
            if !seen.insert(node.node_id) {
                return Err(XrError::DuplicateNodeId);
            }
            validate_coord(node.pos_q16)?;
            validate_taint(node.taint_tag)?;
            let label = validate_label(&node.label, false)?;
            let metric = validate_label(&node.metric_label, true)?;
            out.extend_from_slice(&node.node_id.to_le_bytes());
            for axis in node.pos_q16 {
                out.extend_from_slice(&axis.to_le_bytes());
            }
            out.extend_from_slice(&node.taint_tag.to_le_bytes());
            out.push(u8::from(node.sealed_safety));
            write_str(&mut out, &label)?;
            write_str(&mut out, &metric)?;
            if out.len() > MAX_XR_FRAME_BYTES {
                return Err(XrError::FrameTooLarge);
            }
        }

        for edge in &self.edges {
            if !seen.contains(&edge.from_node) || !seen.contains(&edge.to_node) {
                return Err(XrError::InvalidNodeId);
            }
            if edge.weight_bps > MAX_XR_EDGE_WEIGHT_BPS {
                return Err(XrError::InvalidEdgeWeight);
            }
            out.extend_from_slice(&edge.from_node.to_le_bytes());
            out.extend_from_slice(&edge.to_node.to_le_bytes());
            out.extend_from_slice(&edge.weight_bps.to_le_bytes());
            if out.len() > MAX_XR_FRAME_BYTES {
                return Err(XrError::FrameTooLarge);
            }
        }
        Ok(out)
    }

    /// Decodes, validates bounds, and re-scrubs a framed [`XrSceneDeltaV1`].
    pub fn decode(bytes: &[u8]) -> Result<Self, XrError> {
        let mut r = Reader::new(bytes);
        r.read_header(XrFrameKind::SceneDelta)?;
        let epoch = r.read_u64()?;
        if epoch == 0 {
            return Err(XrError::InvalidEpoch);
        }
        let fidelity_tier = r.read_u8()?;
        if fidelity_tier > MAX_XR_FIDELITY_TIER {
            return Err(XrError::InvalidFidelityTier);
        }
        let sealed_safety = r.read_bool()?;
        let node_count = usize::from(r.read_u16()?);
        let edge_count = usize::from(r.read_u16()?);
        if node_count > MAX_XR_NODES {
            return Err(XrError::TooManyNodes);
        }
        if edge_count > MAX_XR_EDGES {
            return Err(XrError::TooManyEdges);
        }

        let mut seen = BTreeSet::new();
        let mut nodes = Vec::with_capacity(node_count);
        for _ in 0..node_count {
            let node_id = r.read_u32()?;
            if node_id == 0 {
                return Err(XrError::InvalidNodeId);
            }
            if !seen.insert(node_id) {
                return Err(XrError::DuplicateNodeId);
            }
            let pos_q16 = [r.read_i32()?, r.read_i32()?, r.read_i32()?];
            validate_coord(pos_q16)?;
            let taint_tag = r.read_u16()?;
            validate_taint(taint_tag)?;
            let node_sealed = r.read_bool()?;
            let label = validate_label(r.read_str()?, false)?;
            let metric_label = validate_label(r.read_str()?, true)?;
            nodes.push(XrSceneNodeV1 {
                node_id,
                label,
                metric_label,
                pos_q16,
                taint_tag,
                sealed_safety: node_sealed,
            });
        }

        let mut edges = Vec::with_capacity(edge_count);
        for _ in 0..edge_count {
            let from_node = r.read_u32()?;
            let to_node = r.read_u32()?;
            if !seen.contains(&from_node) || !seen.contains(&to_node) {
                return Err(XrError::InvalidNodeId);
            }
            let weight_bps = r.read_u16()?;
            if weight_bps > MAX_XR_EDGE_WEIGHT_BPS {
                return Err(XrError::InvalidEdgeWeight);
            }
            edges.push(XrSceneEdgeV1 {
                from_node,
                to_node,
                weight_bps,
            });
        }

        r.finish()?;
        Ok(Self {
            epoch,
            fidelity_tier,
            sealed_safety,
            nodes,
            edges,
        })
    }
}

impl XrIntentProposalV1 {
    /// Validates `inv-4` (`Stage` only), `inv-8` (biometric step-up), scrubs `prompt`, and encodes.
    pub fn sanitize_and_encode(&self) -> Result<Vec<u8>, XrError> {
        if self.proposal_id == 0 {
            return Err(XrError::InvalidEpoch);
        }
        if self.target_node_id == 0 {
            return Err(XrError::InvalidNodeId);
        }
        if self.mode != XrProposalMode::Stage {
            return Err(XrError::VoiceMutationForbidden);
        }
        if !self.biometric_step_up_required {
            return Err(XrError::BiometricStepUpRequired);
        }
        let prompt = validate_prompt(&self.prompt)?;

        let mut out = Vec::with_capacity(XR_FRAME_HEADER_BYTES + 16 + prompt.len());
        write_header(&mut out, XrFrameKind::IntentProposal);
        out.extend_from_slice(&self.proposal_id.to_le_bytes());
        out.extend_from_slice(&self.target_node_id.to_le_bytes());
        out.push(self.mode as u8);
        out.push(u8::from(self.biometric_step_up_required));
        write_str(&mut out, &prompt)?;
        if out.len() > MAX_XR_FRAME_BYTES {
            return Err(XrError::FrameTooLarge);
        }
        Ok(out)
    }

    /// Decodes, validates `inv-4`/`inv-8`, and re-scrubs a framed [`XrIntentProposalV1`].
    pub fn decode(bytes: &[u8]) -> Result<Self, XrError> {
        let mut r = Reader::new(bytes);
        r.read_header(XrFrameKind::IntentProposal)?;
        let proposal_id = r.read_u64()?;
        if proposal_id == 0 {
            return Err(XrError::InvalidEpoch);
        }
        let target_node_id = r.read_u32()?;
        if target_node_id == 0 {
            return Err(XrError::InvalidNodeId);
        }
        let raw_mode = r.read_u8()?;
        let mode = match raw_mode {
            0 => XrProposalMode::Stage,
            1 | 2 => return Err(XrError::VoiceMutationForbidden),
            _ => return Err(XrError::UnknownProposalMode),
        };
        let biometric_step_up_required = r.read_bool()?;
        if !biometric_step_up_required {
            return Err(XrError::BiometricStepUpRequired);
        }
        let prompt = validate_prompt(r.read_str()?)?;
        r.finish()?;
        Ok(Self {
            proposal_id,
            target_node_id,
            mode,
            biometric_step_up_required,
            prompt,
        })
    }
}

/// Request payload for `CMD_XR_SCENE_DELTA_GET` (`0x0A30`, `EXT_CAP_XR_PEER_V1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrSceneDeltaGetReqV1 {
    pub fidelity_tier: u8,
    pub sealed_safety: bool,
}

/// Response payload for `CMD_XR_SCENE_DELTA_GET` (`0x0A30`, `EXT_CAP_XR_PEER_V1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrSceneDeltaGetRespV1 {
    pub epoch: u64,
    pub pnxr_frame: Vec<u8>,
}

/// Request payload for `CMD_XR_INTENT_STAGE` (`0x0A31`, `EXT_CAP_XR_PEER_V1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrIntentStageReqV1 {
    pub pnxr_frame: Vec<u8>,
}

/// Response payload for `CMD_XR_INTENT_STAGE` (`0x0A31`, `EXT_CAP_XR_PEER_V1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrIntentStageRespV1 {
    pub proposal_id: u64,
    pub target_node_id: u32,
    pub staged_prompt: String,
    pub lane: String,
    pub executed: bool,
    pub biometric_step_up_required: bool,
}

/// Summary of one staged `xr_peer_v1` proposal queued on `Lane::Review`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrStagedProposalSummaryV1 {
    pub proposal_id: u64,
    pub target_node_id: u32,
    pub prompt: String,
    pub biometric_step_up_required: bool,
}

/// Request payload for `CMD_XR_INTENT_LIST` (`0x0A32`, `EXT_CAP_XR_PEER_V1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrIntentListReqV1 {}

/// Response payload for `CMD_XR_INTENT_LIST` (`0x0A32`, `EXT_CAP_XR_PEER_V1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XrIntentListRespV1 {
    pub proposals: Vec<XrStagedProposalSummaryV1>,
}
