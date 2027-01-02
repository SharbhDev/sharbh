//! Opt-in signed `ocpatch-v1` delta updater (`FF-078`).
//!
//! Stays disabled until explicit user opt-in (`UpdaterPolicy::enabled_by_opt_in`).
//! Requires loopback `srx-proxy` routing, pinned Ed25519 manifest signatures over
//! base/patch/target SHA-256 digests, and constant-time hash verification.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Binary magic header for `ocpatch-v1` delta streams.
pub const OCPATCH_V1_MAGIC: &[u8; 8] = b"OCPATCH1";
/// Domain-separation prefix bound into every Ed25519 `ocpatch-v1` manifest signature.
pub const OCPATCH_SIGNING_DOMAIN: &[u8] = b"srx.ocpatch.v1\0";
/// RFC 8878 Zstd frame magic prefix.
pub const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
/// Maximum permitted reconstructed target image size (`128 MiB`).
pub const MAX_OCPATCH_TARGET_BYTES: usize = 128 * 1024 * 1024;
/// Maximum number of delta instructions accepted inside one patch stream.
pub const MAX_OCPATCH_OPS: usize = 65_536;
/// Maximum number of pinned Ed25519 verifying keys allowed in [`UpdaterPolicy`].
pub const MAX_PINNED_UPDATER_KEYS: usize = 64;
/// Schema version for multi-binary [`OcpatchBundleManifest`] files.
pub const OCPATCH_BUNDLE_SCHEMA_VERSION: u32 = 1;
/// Maximum number of binary patch targets inside one [`OcpatchBundleManifest`].
pub const MAX_OCPATCH_BUNDLE_ENTRIES: usize = 64;
/// Maximum aggregate reconstructed byte size across all entries in one bundle (`512 MiB`).
pub const MAX_OCPATCH_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_OCPATCH_BUNDLE_DEPTH: usize = 16;

/// Verification mode for `ocpatch-v1` manifest and payload ingestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcpatchFetchMode<'a> {
    /// Fetch must route through the loopback `srx-proxy` endpoint configured on [`UpdaterPolicy`].
    LoopbackProxy(&'a str),
    /// Air-gapped offline patch bundle loaded from `--from-dir` (skips proxy URL check).
    OfflineFromDir,
}

/// Fail-closed updater configuration (`enabled_by_opt_in = false` by default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdaterPolicy {
    pub enabled_by_opt_in: bool,
    pub proxy_endpoint: String,
    pub pinned_verifying_keys: Vec<[u8; 32]>,
}

impl Default for UpdaterPolicy {
    fn default() -> Self {
        Self {
            enabled_by_opt_in: false,
            proxy_endpoint: "http://127.0.0.1:0".to_owned(),
            pinned_verifying_keys: Vec::new(),
        }
    }
}

impl UpdaterPolicy {
    /// Builds an ephemeral [`UpdaterPolicy`] pinned strictly to verified `TUF` Ed25519 keys.
    ///
    /// Rejects empty, oversized, all-zero, malformed, or small-order weak keys, and
    /// deduplicates valid keys while preserving input order.
    pub fn from_verified_tuf_keys(
        enabled_by_opt_in: bool,
        proxy_endpoint: impl Into<String>,
        tuf_ed25519_keys: &[[u8; 32]],
    ) -> Result<Self, OcpatchError> {
        if tuf_ed25519_keys.is_empty() || tuf_ed25519_keys.len() > MAX_PINNED_UPDATER_KEYS {
            return Err(OcpatchError::InvalidSignature);
        }
        let mut pinned = Vec::with_capacity(tuf_ed25519_keys.len());
        let mut seen = BTreeSet::new();
        for key_bytes in tuf_ed25519_keys {
            if *key_bytes == [0u8; 32] {
                return Err(OcpatchError::InvalidSignature);
            }
            let vk =
                VerifyingKey::from_bytes(key_bytes).map_err(|_| OcpatchError::InvalidSignature)?;
            if vk.is_weak() {
                return Err(OcpatchError::InvalidSignature);
            }
            if seen.insert(*key_bytes) {
                pinned.push(*key_bytes);
            }
        }
        Ok(Self {
            enabled_by_opt_in,
            proxy_endpoint: proxy_endpoint.into(),
            pinned_verifying_keys: pinned,
        })
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    if raw.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, raw.len()));
    }
    let mut out = [0u8; N];
    let bytes = raw.as_bytes();
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| "invalid hex digit".to_owned())?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| "invalid hex digit".to_owned())?;
        out[i] = (hi << 4) | lo;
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

mod hex_32 {
    use super::*;

    pub(super) fn serialize<S: Serializer>(val: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_hex_lower(val))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let raw = String::deserialize(d)?;
        decode_hex_fixed::<32>(&raw).map_err(serde::de::Error::custom)
    }
}

mod hex_64 {
    use super::*;

    pub(super) fn serialize<S: Serializer>(val: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_hex_lower(val))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let raw = String::deserialize(d)?;
        decode_hex_fixed::<64>(&raw).map_err(serde::de::Error::custom)
    }
}

/// Transport compression applied to an `ocpatch-v1` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum OcpatchCompression {
    Identity = 0,
    Zstd = 1,
}

/// Signed release delta manifest verified before any base/patch bytes are applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcpatchManifest {
    pub version: String,
    #[serde(with = "hex_32")]
    pub base_sha256: [u8; 32],
    #[serde(with = "hex_32")]
    pub target_sha256: [u8; 32],
    #[serde(with = "hex_32")]
    pub patch_sha256: [u8; 32],
    pub target_len: u64,
    pub compression: OcpatchCompression,
    #[serde(with = "hex_64")]
    pub ed25519_sig: [u8; 64],
}

/// One target binary entry inside an [`OcpatchBundleManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcpatchBinaryEntry {
    pub rel_path: String,
    pub patch_filename: String,
    pub manifest: OcpatchManifest,
}

/// Multi-binary `ocpatch-v1` delta manifest mapping relative install paths to patch files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcpatchBundleManifest {
    pub schema_version: u32,
    pub version: String,
    pub target: String,
    pub entries: Vec<OcpatchBinaryEntry>,
}

/// One deterministic instruction inside an `OCPATCH1` delta stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaOp {
    Copy { base_offset: u64, len: u32 },
    Insert(Vec<u8>),
}

/// Errors emitted while verifying or applying an `ocpatch-v1` delta update.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum OcpatchError {
    #[error("updater disabled until explicit user opt-in")]
    UpdaterDisabled,
    #[error("delta update fetch must route through loopback srx-proxy: {url}")]
    ProxyRequired { url: String },
    #[error("ed25519 manifest signature verification failed")]
    InvalidSignature,
    #[error("base SHA-256 digest mismatch")]
    BaseDigestMismatch,
    #[error("patch SHA-256 digest mismatch")]
    PatchDigestMismatch,
    #[error("target SHA-256 digest mismatch")]
    TargetDigestMismatch,
    #[error("target size {actual} exceeds cap {max}")]
    TargetTooLarge { actual: u64, max: usize },
    #[error("malformed ocpatch-v1 delta stream: {detail}")]
    InvalidPatch { detail: String },
    #[error("zstd decoder required for zstd-compressed ocpatch-v1 payload")]
    ZstdDecoderUnavailable,
}

/// Pluggable decompressor seam keeping `srx-sandbox` free of native C codecs by default.
pub trait DeltaDecompressor {
    fn decompress(
        &self,
        compression: OcpatchCompression,
        raw: &[u8],
        max_out: usize,
    ) -> Result<Vec<u8>, OcpatchError>;
}

/// Pure-Rust identity-only decompressor that fails closed on Zstd-compressed streams.
#[derive(Debug, Default, Clone, Copy)]
pub struct IdentityDecompressor;

impl DeltaDecompressor for IdentityDecompressor {
    fn decompress(
        &self,
        compression: OcpatchCompression,
        raw: &[u8],
        max_out: usize,
    ) -> Result<Vec<u8>, OcpatchError> {
        let effective_max = max_out.min(MAX_OCPATCH_TARGET_BYTES);
        match compression {
            OcpatchCompression::Identity => {
                if raw.len() > effective_max {
                    return Err(OcpatchError::InvalidPatch {
                        detail: "patch exceeds maximum decompressed cap".to_owned(),
                    });
                }
                Ok(raw.to_vec())
            }
            OcpatchCompression::Zstd => Err(OcpatchError::ZstdDecoderUnavailable),
        }
    }
}

/// Pure-Rust `Identity` and RFC 8878 `Zstd` decompressor backed by `ruzstd`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZstdDeltaDecompressor;

impl DeltaDecompressor for ZstdDeltaDecompressor {
    fn decompress(
        &self,
        compression: OcpatchCompression,
        raw: &[u8],
        max_out: usize,
    ) -> Result<Vec<u8>, OcpatchError> {
        let effective_max = max_out.min(MAX_OCPATCH_TARGET_BYTES);
        match compression {
            OcpatchCompression::Identity => {
                IdentityDecompressor.decompress(compression, raw, effective_max)
            }
            OcpatchCompression::Zstd => {
                if raw.len() > MAX_OCPATCH_TARGET_BYTES {
                    return Err(OcpatchError::InvalidPatch {
                        detail: format!(
                            "compressed zstd patch exceeds cap {MAX_OCPATCH_TARGET_BYTES}"
                        ),
                    });
                }
                if raw.len() < ZSTD_FRAME_MAGIC.len() || raw[..4] != ZSTD_FRAME_MAGIC {
                    return Err(OcpatchError::InvalidPatch {
                        detail: "missing RFC 8878 zstd frame magic".to_owned(),
                    });
                }
                let mut decoder = ruzstd::decoding::StreamingDecoder::new(io::Cursor::new(raw))
                    .map_err(|e| OcpatchError::InvalidPatch {
                        detail: format!("invalid zstd frame header: {e}"),
                    })?;
                let cap = (effective_max as u64).saturating_add(1);
                let mut out = Vec::with_capacity(raw.len().min(effective_max).min(1024 * 1024));
                (&mut decoder)
                    .take(cap)
                    .read_to_end(&mut out)
                    .map_err(|e| OcpatchError::InvalidPatch {
                        detail: format!("zstd decompression failed: {e}"),
                    })?;
                if out.len() > effective_max {
                    return Err(OcpatchError::InvalidPatch {
                        detail: format!("decompressed zstd patch exceeds cap {effective_max}"),
                    });
                }
                let cursor = decoder.into_inner();
                if cursor.position() < raw.len() as u64 {
                    return Err(OcpatchError::InvalidPatch {
                        detail: "trailing bytes after zstd frame".to_owned(),
                    });
                }
                Ok(out)
            }
        }
    }
}

/// Returns the canonical domain-separated bytes signed by the release Ed25519 key.
pub fn ocpatch_manifest_signing_bytes(manifest: &OcpatchManifest) -> Vec<u8> {
    let mut out = Vec::with_capacity(OCPATCH_SIGNING_DOMAIN.len() + 128);
    out.extend_from_slice(OCPATCH_SIGNING_DOMAIN);
    out.extend_from_slice(&(manifest.version.len() as u64).to_le_bytes());
    out.extend_from_slice(manifest.version.as_bytes());
    out.extend_from_slice(&manifest.base_sha256);
    out.extend_from_slice(&manifest.target_sha256);
    out.extend_from_slice(&manifest.patch_sha256);
    out.extend_from_slice(&manifest.target_len.to_le_bytes());
    out.push(manifest.compression as u8);
    out
}

/// Signs an [`OcpatchManifest`] in place with `signing_key`.
pub fn sign_ocpatch_manifest(manifest: &mut OcpatchManifest, signing_key: &SigningKey) {
    let msg = ocpatch_manifest_signing_bytes(manifest);
    let sig: Signature = signing_key.sign(&msg);
    manifest.ed25519_sig = sig.to_bytes();
}

/// Computes SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

const MAX_OCPATCH_VERSION_BYTES: usize = 128;
const MAX_PROXY_URL_BYTES: usize = 2048;
const MAX_PROXY_ENDPOINT_BYTES: usize = 256;

fn sanitize_url_for_error(raw: &str) -> String {
    const MAX_CHARS: usize = 256;
    let mut out = String::new();
    for (idx, ch) in raw.chars().enumerate() {
        if idx >= MAX_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() || crate::broker::is_bidi_or_invisible_control(ch) {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_loopback_proxy_url(url: &str, expected_endpoint: &str) -> bool {
    if url.len() > MAX_PROXY_URL_BYTES
        || expected_endpoint.len() > MAX_PROXY_ENDPOINT_BYTES
        || url.contains('#')
        || url.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || c == '\\'
                || crate::broker::is_bidi_or_invisible_control(c)
        })
        || expected_endpoint.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || c == '\\'
                || crate::broker::is_bidi_or_invisible_control(c)
        })
    {
        return false;
    }
    let expected = expected_endpoint.trim_end_matches('/').to_ascii_lowercase();
    let Some(authority) = expected.strip_prefix("http://") else {
        return false;
    };
    if authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return false;
    }
    let Some((host, port_str)) = authority.rsplit_once(':') else {
        return false;
    };
    if !matches!(host, "127.0.0.1" | "[::1]" | "localhost") {
        return false;
    }
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    if !port_str.parse::<u16>().is_ok_and(|p| p >= 1) {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    let Some(after) = lower.strip_prefix(&expected) else {
        return false;
    };
    if after.starts_with("//")
        || after.contains('#')
        || after.contains("%0a")
        || after.contains("%0d")
        || after.contains("%00")
    {
        return false;
    }
    let path_part = after.split('?').next().unwrap_or(after);
    if path_part.contains("%2e")
        || path_part.contains("%2f")
        || path_part.contains("%5c")
        || path_part.contains("%00")
        || path_part.split('/').any(|seg| seg == "..")
    {
        return false;
    }
    after.is_empty()
        || (after.starts_with('/') && !after.starts_with("//"))
        || after.starts_with('?')
}

/// Verifies opt-in flag, loopback `srx-proxy` fetch URL, and pinned Ed25519 signature.
pub fn verify_ocpatch_manifest(
    policy: &UpdaterPolicy,
    manifest: &OcpatchManifest,
    fetch_via_proxy_url: &str,
) -> Result<(), OcpatchError> {
    verify_ocpatch_manifest_with_mode(
        policy,
        manifest,
        OcpatchFetchMode::LoopbackProxy(fetch_via_proxy_url),
    )
}

/// Verifies opt-in flag, fetch mode constraints, and pinned Ed25519 signature.
pub fn verify_ocpatch_manifest_with_mode(
    policy: &UpdaterPolicy,
    manifest: &OcpatchManifest,
    mode: OcpatchFetchMode<'_>,
) -> Result<(), OcpatchError> {
    if !policy.enabled_by_opt_in {
        return Err(OcpatchError::UpdaterDisabled);
    }
    match mode {
        OcpatchFetchMode::LoopbackProxy(fetch_via_proxy_url) => {
            if !is_loopback_proxy_url(fetch_via_proxy_url, &policy.proxy_endpoint) {
                return Err(OcpatchError::ProxyRequired {
                    url: sanitize_url_for_error(fetch_via_proxy_url),
                });
            }
        }
        OcpatchFetchMode::OfflineFromDir => {}
    }
    if manifest.version.is_empty()
        || manifest.version.len() > MAX_OCPATCH_VERSION_BYTES
        || manifest.version.chars().any(|c| {
            c.is_control() || c.is_whitespace() || crate::broker::is_bidi_or_invisible_control(c)
        })
    {
        return Err(OcpatchError::InvalidPatch {
            detail: "manifest version must be 1..=128 printable non-whitespace bytes".to_owned(),
        });
    }
    if manifest.base_sha256 == [0u8; 32]
        || manifest.target_sha256 == [0u8; 32]
        || manifest.patch_sha256 == [0u8; 32]
    {
        return Err(OcpatchError::InvalidPatch {
            detail: "manifest SHA-256 digests must be non-zero".to_owned(),
        });
    }
    if manifest.target_len > MAX_OCPATCH_TARGET_BYTES as u64 {
        return Err(OcpatchError::TargetTooLarge {
            actual: manifest.target_len,
            max: MAX_OCPATCH_TARGET_BYTES,
        });
    }
    if policy.pinned_verifying_keys.is_empty()
        || policy.pinned_verifying_keys.len() > MAX_PINNED_UPDATER_KEYS
    {
        return Err(OcpatchError::InvalidSignature);
    }
    let msg = ocpatch_manifest_signing_bytes(manifest);
    let sig = Signature::from_bytes(&manifest.ed25519_sig);
    for key_bytes in &policy.pinned_verifying_keys {
        if *key_bytes == [0u8; 32] {
            continue;
        }
        if let Ok(vk) = VerifyingKey::from_bytes(key_bytes)
            && !vk.is_weak()
            && vk.verify_strict(&msg, &sig).is_ok()
        {
            return Ok(());
        }
    }
    Err(OcpatchError::InvalidSignature)
}

/// Deterministically encodes `ops` into an `OCPATCH1` binary stream.
pub fn encode_ocpatch_v1(ops: &[DeltaOp]) -> Result<Vec<u8>, OcpatchError> {
    if ops.len() > MAX_OCPATCH_OPS {
        return Err(OcpatchError::InvalidPatch {
            detail: format!("op count {} exceeds cap {MAX_OCPATCH_OPS}", ops.len()),
        });
    }
    let initial_cap = 12usize
        .saturating_add(ops.len().saturating_mul(12))
        .min(1024 * 1024);
    let mut out = Vec::with_capacity(initial_cap);
    out.extend_from_slice(OCPATCH_V1_MAGIC);
    out.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for op in ops {
        match op {
            DeltaOp::Copy { base_offset, len } => {
                out.push(0x01);
                out.extend_from_slice(&base_offset.to_le_bytes());
                out.extend_from_slice(&len.to_le_bytes());
            }
            DeltaOp::Insert(data) => {
                let len = u32::try_from(data.len()).map_err(|_| OcpatchError::InvalidPatch {
                    detail: "insert chunk exceeds u32".to_owned(),
                })?;
                if out.len().saturating_add(5).saturating_add(data.len()) > MAX_OCPATCH_TARGET_BYTES
                {
                    return Err(OcpatchError::InvalidPatch {
                        detail: format!("encoded patch exceeds cap {MAX_OCPATCH_TARGET_BYTES}"),
                    });
                }
                out.push(0x02);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(data);
            }
        }
        if out.len() > MAX_OCPATCH_TARGET_BYTES {
            return Err(OcpatchError::InvalidPatch {
                detail: format!("encoded patch exceeds cap {MAX_OCPATCH_TARGET_BYTES}"),
            });
        }
    }
    Ok(out)
}

/// Verifies manifest, digests, and applies an `OCPATCH1` delta stream to `base_bytes`.
pub fn apply_ocpatch_v1(
    policy: &UpdaterPolicy,
    manifest: &OcpatchManifest,
    fetch_via_proxy_url: &str,
    base_bytes: &[u8],
    patch_bytes: &[u8],
    decompressor: &dyn DeltaDecompressor,
) -> Result<Vec<u8>, OcpatchError> {
    apply_ocpatch_v1_with_mode(
        policy,
        manifest,
        OcpatchFetchMode::LoopbackProxy(fetch_via_proxy_url),
        base_bytes,
        patch_bytes,
        decompressor,
    )
}

/// Verifies manifest under `mode`, checks digests, and applies an `OCPATCH1` delta stream.
pub fn apply_ocpatch_v1_with_mode(
    policy: &UpdaterPolicy,
    manifest: &OcpatchManifest,
    mode: OcpatchFetchMode<'_>,
    base_bytes: &[u8],
    patch_bytes: &[u8],
    decompressor: &dyn DeltaDecompressor,
) -> Result<Vec<u8>, OcpatchError> {
    verify_ocpatch_manifest_with_mode(policy, manifest, mode)?;
    if patch_bytes.len() > MAX_OCPATCH_TARGET_BYTES {
        return Err(OcpatchError::InvalidPatch {
            detail: format!("patch exceeds cap {MAX_OCPATCH_TARGET_BYTES}"),
        });
    }
    if !bool::from(sha256_bytes(base_bytes).ct_eq(&manifest.base_sha256)) {
        return Err(OcpatchError::BaseDigestMismatch);
    }
    if !bool::from(sha256_bytes(patch_bytes).ct_eq(&manifest.patch_sha256)) {
        return Err(OcpatchError::PatchDigestMismatch);
    }
    let decoded =
        decompressor.decompress(manifest.compression, patch_bytes, MAX_OCPATCH_TARGET_BYTES)?;
    if decoded.len() > MAX_OCPATCH_TARGET_BYTES {
        return Err(OcpatchError::InvalidPatch {
            detail: format!("decompressed patch exceeds cap {MAX_OCPATCH_TARGET_BYTES}"),
        });
    }
    if decoded.len() < 12 || &decoded[0..8] != OCPATCH_V1_MAGIC {
        return Err(OcpatchError::InvalidPatch {
            detail: "bad OCPATCH1 magic header".to_owned(),
        });
    }
    let op_count = u32::from_le_bytes([decoded[8], decoded[9], decoded[10], decoded[11]]) as usize;
    if op_count > MAX_OCPATCH_OPS {
        return Err(OcpatchError::InvalidPatch {
            detail: format!("op count {op_count} exceeds cap {MAX_OCPATCH_OPS}"),
        });
    }

    let expected_len =
        usize::try_from(manifest.target_len).map_err(|_| OcpatchError::TargetTooLarge {
            actual: manifest.target_len,
            max: MAX_OCPATCH_TARGET_BYTES,
        })?;
    let mut target = Vec::with_capacity(expected_len.min(1024 * 1024));
    let mut pos = 12usize;
    for _ in 0..op_count {
        let Some(&tag) = decoded.get(pos) else {
            return Err(OcpatchError::InvalidPatch {
                detail: "truncated op tag".to_owned(),
            });
        };
        pos = pos
            .checked_add(1)
            .ok_or_else(|| OcpatchError::InvalidPatch {
                detail: "op offset overflow".to_owned(),
            })?;
        match tag {
            0x01 => {
                let op_end = pos
                    .checked_add(12)
                    .ok_or_else(|| OcpatchError::InvalidPatch {
                        detail: "COPY header overflow".to_owned(),
                    })?;
                if op_end > decoded.len() {
                    return Err(OcpatchError::InvalidPatch {
                        detail: "truncated COPY op".to_owned(),
                    });
                }
                let off = u64::from_le_bytes([
                    decoded[pos],
                    decoded[pos + 1],
                    decoded[pos + 2],
                    decoded[pos + 3],
                    decoded[pos + 4],
                    decoded[pos + 5],
                    decoded[pos + 6],
                    decoded[pos + 7],
                ]);
                let len = u32::from_le_bytes([
                    decoded[pos + 8],
                    decoded[pos + 9],
                    decoded[pos + 10],
                    decoded[pos + 11],
                ]);
                pos = op_end;
                let start = usize::try_from(off).map_err(|_| OcpatchError::InvalidPatch {
                    detail: "COPY offset overflow".to_owned(),
                })?;
                let end =
                    start
                        .checked_add(len as usize)
                        .ok_or_else(|| OcpatchError::InvalidPatch {
                            detail: "COPY end overflow".to_owned(),
                        })?;
                let slice =
                    base_bytes
                        .get(start..end)
                        .ok_or_else(|| OcpatchError::InvalidPatch {
                            detail: "COPY range out of base bounds".to_owned(),
                        })?;
                if target.len().saturating_add(slice.len()) > expected_len {
                    return Err(OcpatchError::InvalidPatch {
                        detail: "reconstructed target exceeds manifest target_len".to_owned(),
                    });
                }
                target.extend_from_slice(slice);
            }
            0x02 => {
                let len_end = pos
                    .checked_add(4)
                    .ok_or_else(|| OcpatchError::InvalidPatch {
                        detail: "INSERT length overflow".to_owned(),
                    })?;
                if len_end > decoded.len() {
                    return Err(OcpatchError::InvalidPatch {
                        detail: "truncated INSERT length".to_owned(),
                    });
                }
                let len = u32::from_le_bytes([
                    decoded[pos],
                    decoded[pos + 1],
                    decoded[pos + 2],
                    decoded[pos + 3],
                ]) as usize;
                pos = len_end;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| OcpatchError::InvalidPatch {
                        detail: "INSERT end overflow".to_owned(),
                    })?;
                let slice = decoded
                    .get(pos..end)
                    .ok_or_else(|| OcpatchError::InvalidPatch {
                        detail: "truncated INSERT payload".to_owned(),
                    })?;
                pos = end;
                if target.len().saturating_add(slice.len()) > expected_len {
                    return Err(OcpatchError::InvalidPatch {
                        detail: "reconstructed target exceeds manifest target_len".to_owned(),
                    });
                }
                target.extend_from_slice(slice);
            }
            other => {
                return Err(OcpatchError::InvalidPatch {
                    detail: format!("unknown delta op tag 0x{other:02x}"),
                });
            }
        }
    }
    if pos != decoded.len() || target.len() != expected_len {
        return Err(OcpatchError::InvalidPatch {
            detail: "trailing patch bytes or target length mismatch".to_owned(),
        });
    }
    if !bool::from(sha256_bytes(&target).ct_eq(&manifest.target_sha256)) {
        return Err(OcpatchError::TargetDigestMismatch);
    }
    Ok(target)
}

fn is_windows_reserved_segment(seg: &str) -> bool {
    let base = seg.split('.').next().unwrap_or(seg);
    matches!(
        base.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn is_printable_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_OCPATCH_VERSION_BYTES
        && !s.chars().any(|c| {
            c.is_control() || c.is_whitespace() || crate::broker::is_bidi_or_invisible_control(c)
        })
}

fn sanitize_updater_detail(raw: &str) -> String {
    const MAX_LEN: usize = 96;
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in raw
        .chars()
        .filter(|c| !c.is_control() && !crate::broker::is_bidi_or_invisible_control(*c))
        .enumerate()
    {
        if count >= MAX_LEN {
            truncated = true;
            break;
        }
        out.push(ch);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

fn validate_bundle_root_dir(root: &Path, label: &str) -> Result<fs::Metadata, OcpatchError> {
    let raw = root.to_string_lossy();
    if root.as_os_str().is_empty()
        || raw.trim().is_empty()
        || raw.trim() != raw.as_ref()
        || root.components().any(|c| matches!(c, Component::ParentDir))
        || raw
            .chars()
            .any(|c| c.is_control() || crate::broker::is_bidi_or_invisible_control(c))
    {
        return Err(OcpatchError::InvalidPatch {
            detail: format!("unsafe or padded {label} path"),
        });
    }
    let mut root_meta: Option<fs::Metadata> = None;
    for ancestor in root.ancestors() {
        if ancestor.as_os_str().is_empty()
            || ancestor == Path::new("/")
            || ancestor == Path::new(".")
        {
            continue;
        }
        #[cfg(target_os = "macos")]
        if matches!(ancestor.to_str(), Some("/var" | "/tmp" | "/etc")) {
            continue;
        }
        let meta = fs::symlink_metadata(ancestor).map_err(|e| OcpatchError::InvalidPatch {
            detail: format!("cannot stat {label}: {e}"),
        })?;
        if meta.file_type().is_symlink() {
            return Err(OcpatchError::InvalidPatch {
                detail: format!("refusing symlinked {label}"),
            });
        }
        if !meta.file_type().is_dir() {
            return Err(OcpatchError::InvalidPatch {
                detail: format!("{label} must be a directory"),
            });
        }
        if root_meta.is_none() {
            root_meta = Some(meta);
        }
    }
    match root_meta {
        Some(meta) => Ok(meta),
        None => {
            let meta = fs::symlink_metadata(root).map_err(|e| OcpatchError::InvalidPatch {
                detail: format!("cannot stat {label}: {e}"),
            })?;
            if meta.file_type().is_symlink() {
                return Err(OcpatchError::InvalidPatch {
                    detail: format!("refusing symlinked {label}"),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(OcpatchError::InvalidPatch {
                    detail: format!("{label} must be a directory"),
                });
            }
            Ok(meta)
        }
    }
}

fn same_directory(a: &Path, a_meta: &fs::Metadata, b: &Path, b_meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let _ = (a, b);
        (a_meta.dev(), a_meta.ino()) == (b_meta.dev(), b_meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = (a_meta, b_meta);
        match (fs::canonicalize(a), fs::canonicalize(b)) {
            (Ok(ca), Ok(cb)) => ca == cb,
            _ => a == b,
        }
    }
}

fn validate_bundle_rel_path(rel_path: &str) -> Result<String, OcpatchError> {
    if rel_path.is_empty()
        || rel_path.len() > 512
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || rel_path
            .chars()
            .any(|c| c.is_control() || crate::broker::is_bidi_or_invisible_control(c))
    {
        return Err(OcpatchError::InvalidPatch {
            detail: format!(
                "unsafe bundle target path '{}'",
                sanitize_updater_detail(rel_path)
            ),
        });
    }
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() > MAX_OCPATCH_BUNDLE_DEPTH {
        return Err(OcpatchError::InvalidPatch {
            detail: format!("bundle target path exceeds depth {MAX_OCPATCH_BUNDLE_DEPTH}"),
        });
    }
    for seg in &parts {
        if seg.is_empty()
            || *seg == "."
            || *seg == ".."
            || seg.starts_with(' ')
            || seg.ends_with(' ')
            || seg.ends_with('.')
            || is_windows_reserved_segment(seg)
        {
            return Err(OcpatchError::InvalidPatch {
                detail: format!(
                    "unsafe segment '{}' in bundle target path '{}'",
                    sanitize_updater_detail(seg),
                    sanitize_updater_detail(rel_path)
                ),
            });
        }
    }
    Ok(parts.join("/"))
}

fn validate_bundle_patch_filename(filename: &str) -> Result<(), OcpatchError> {
    if filename.is_empty()
        || filename.len() > 255
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains(':')
        || filename.starts_with(' ')
        || filename.ends_with(' ')
        || filename.ends_with('.')
        || filename
            .chars()
            .any(|c| c.is_control() || crate::broker::is_bidi_or_invisible_control(c))
        || is_windows_reserved_segment(filename)
    {
        return Err(OcpatchError::InvalidPatch {
            detail: format!(
                "unsafe bundle patch filename '{}'",
                sanitize_updater_detail(filename)
            ),
        });
    }
    Ok(())
}

/// Validates every metadata entry, signature, path, and aggregate size ceiling of a delta bundle.
///
/// Returns the aggregate reconstructed target byte count on success.
pub fn validate_ocpatch_bundle(
    policy: &UpdaterPolicy,
    bundle: &OcpatchBundleManifest,
    mode: OcpatchFetchMode<'_>,
) -> Result<u64, OcpatchError> {
    if !policy.enabled_by_opt_in {
        return Err(OcpatchError::UpdaterDisabled);
    }
    if bundle.schema_version != OCPATCH_BUNDLE_SCHEMA_VERSION {
        return Err(OcpatchError::InvalidPatch {
            detail: format!(
                "unsupported ocpatch bundle schema_version {} (expected {OCPATCH_BUNDLE_SCHEMA_VERSION})",
                bundle.schema_version
            ),
        });
    }
    if !is_printable_token(&bundle.version) || !is_printable_token(&bundle.target) {
        return Err(OcpatchError::InvalidPatch {
            detail: "bundle version and target must be 1..=128 printable non-whitespace bytes"
                .to_owned(),
        });
    }
    if bundle.entries.is_empty() || bundle.entries.len() > MAX_OCPATCH_BUNDLE_ENTRIES {
        return Err(OcpatchError::InvalidPatch {
            detail: format!(
                "bundle entry count {} must be within 1..={MAX_OCPATCH_BUNDLE_ENTRIES}",
                bundle.entries.len()
            ),
        });
    }

    let mut seen_rel = BTreeSet::new();
    let mut dir_prefixes = BTreeSet::new();
    let mut seen_patches = BTreeSet::new();
    let mut total_target_bytes = 0u64;

    for entry in &bundle.entries {
        let rel = validate_bundle_rel_path(&entry.rel_path)?;
        validate_bundle_patch_filename(&entry.patch_filename)?;
        let folded_rel = rel.to_ascii_lowercase();
        if !seen_rel.insert(folded_rel.clone()) {
            return Err(OcpatchError::InvalidPatch {
                detail: format!(
                    "duplicate or case-colliding bundle target '{}'",
                    sanitize_updater_detail(&rel)
                ),
            });
        }
        let mut prefix = String::new();
        let parts: Vec<&str> = folded_rel.split('/').collect();
        for (idx, seg) in parts.iter().enumerate() {
            if idx > 0 {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if idx + 1 < parts.len() {
                if seen_rel.contains(&prefix) {
                    return Err(OcpatchError::InvalidPatch {
                        detail: format!(
                            "bundle target '{}' conflicts with file '{}'",
                            sanitize_updater_detail(&rel),
                            sanitize_updater_detail(&prefix)
                        ),
                    });
                }
                dir_prefixes.insert(prefix.clone());
            }
        }
        if dir_prefixes.contains(&folded_rel) {
            return Err(OcpatchError::InvalidPatch {
                detail: format!(
                    "bundle target '{}' conflicts with directory prefix",
                    sanitize_updater_detail(&rel)
                ),
            });
        }
        let folded_patch = entry.patch_filename.to_ascii_lowercase();
        if !seen_patches.insert(folded_patch) {
            return Err(OcpatchError::InvalidPatch {
                detail: format!(
                    "duplicate patch filename '{}'",
                    sanitize_updater_detail(&entry.patch_filename)
                ),
            });
        }
        if entry.manifest.version != bundle.version {
            return Err(OcpatchError::InvalidPatch {
                detail: format!(
                    "entry '{}' version '{}' does not match bundle version '{}'",
                    sanitize_updater_detail(&rel),
                    sanitize_updater_detail(&entry.manifest.version),
                    sanitize_updater_detail(&bundle.version)
                ),
            });
        }
        verify_ocpatch_manifest_with_mode(policy, &entry.manifest, mode)?;
        total_target_bytes = total_target_bytes
            .checked_add(entry.manifest.target_len)
            .ok_or(OcpatchError::TargetTooLarge {
                actual: u64::MAX,
                max: MAX_OCPATCH_BUNDLE_BYTES as usize,
            })?;
        if total_target_bytes > MAX_OCPATCH_BUNDLE_BYTES {
            return Err(OcpatchError::TargetTooLarge {
                actual: total_target_bytes,
                max: MAX_OCPATCH_BUNDLE_BYTES as usize,
            });
        }
    }
    Ok(total_target_bytes)
}

fn read_regular_file_nofollow_capped(
    root: &Path,
    rel_path: &str,
    max_bytes: usize,
    label: &str,
) -> Result<(Vec<u8>, bool), OcpatchError> {
    let safe_rel = sanitize_updater_detail(rel_path);
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for (idx, seg) in parts.iter().enumerate() {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| OcpatchError::InvalidPatch {
            detail: format!("cannot stat {label} '{safe_rel}': {e}"),
        })?;
        if meta.file_type().is_symlink() {
            return Err(OcpatchError::InvalidPatch {
                detail: format!("refusing to follow symlink for {label} '{safe_rel}'"),
            });
        }
        if idx + 1 < parts.len() {
            if !meta.file_type().is_dir() {
                return Err(OcpatchError::InvalidPatch {
                    detail: format!("non-directory ancestor for {label} '{safe_rel}'"),
                });
            }
        } else {
            if !meta.file_type().is_file() {
                return Err(OcpatchError::InvalidPatch {
                    detail: format!("{label} '{safe_rel}' must be a regular file"),
                });
            }
            if meta.len() > max_bytes as u64 {
                return Err(OcpatchError::TargetTooLarge {
                    actual: meta.len(),
                    max: max_bytes,
                });
            }
        }
    }
    let meta = fs::symlink_metadata(&cur).map_err(|e| OcpatchError::InvalidPatch {
        detail: format!("cannot stat {label} '{safe_rel}': {e}"),
    })?;
    let file =
        srx_sys::open_regular_read_nofollow(&cur).map_err(|e| OcpatchError::InvalidPatch {
            detail: format!("cannot open {label} '{safe_rel}': {e}"),
        })?;
    let opened_meta = file.metadata().map_err(|e| OcpatchError::InvalidPatch {
        detail: format!("cannot stat opened {label} '{safe_rel}': {e}"),
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(OcpatchError::InvalidPatch {
            detail: format!("{label} '{safe_rel}' must be a regular file"),
        });
    }
    #[cfg(unix)]
    let executable = {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(OcpatchError::InvalidPatch {
                detail: format!("{label} '{safe_rel}' changed during open"),
            });
        }
        (opened_meta.permissions().mode() & 0o100) != 0
    };
    #[cfg(not(unix))]
    let executable = {
        let _ = meta;
        false
    };
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| OcpatchError::InvalidPatch {
            detail: format!("cannot read {label} '{safe_rel}': {e}"),
        })?;
    if buf.len() > max_bytes {
        return Err(OcpatchError::TargetTooLarge {
            actual: buf.len() as u64,
            max: max_bytes,
        });
    }
    Ok((buf, executable))
}

fn ensure_safe_stage_dirs(root: &Path, rel_dir: &str) -> Result<PathBuf, OcpatchError> {
    let safe_dir = sanitize_updater_detail(rel_dir);
    let mut cur = root.to_path_buf();
    for seg in rel_dir.split('/') {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(OcpatchError::InvalidPatch {
                        detail: format!("refusing symlink or non-dir in stage path '{safe_dir}'"),
                    });
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt as _;
                    builder.mode(0o755);
                }
                builder
                    .create(&cur)
                    .map_err(|err| OcpatchError::InvalidPatch {
                        detail: format!("cannot create staging dir '{safe_dir}': {err}"),
                    })?;
            }
            Err(e) => {
                return Err(OcpatchError::InvalidPatch {
                    detail: format!("cannot stat staging dir '{safe_dir}': {e}"),
                });
            }
        }
    }
    Ok(cur)
}

fn write_staged_delta_file(
    staging_root: &Path,
    rel_path: &str,
    bytes: &[u8],
    executable: bool,
) -> Result<(), OcpatchError> {
    let safe_rel = sanitize_updater_detail(rel_path);
    let parent_dir = match rel_path.rsplit_once('/') {
        Some((parent, _)) => ensure_safe_stage_dirs(staging_root, parent)?,
        None => staging_root.to_path_buf(),
    };
    let name = rel_path
        .rsplit_once('/')
        .map(|(_, f)| f)
        .unwrap_or(rel_path);
    let dst = parent_dir.join(name);
    if fs::symlink_metadata(&dst).is_ok() {
        return Err(OcpatchError::InvalidPatch {
            detail: format!("refusing to overwrite existing staged target '{safe_rel}'"),
        });
    }
    let _ = validate_bundle_root_dir(staging_root, "staging_root")?;
    let mode = if executable { 0o755 } else { 0o644 };
    let mut file = srx_sys::open_new_file_nofollow(&dst, mode, "staged target").map_err(|e| {
        OcpatchError::InvalidPatch {
            detail: format!("cannot create staged target '{safe_rel}': {e}"),
        }
    })?;
    file.write_all(bytes)
        .map_err(|e| OcpatchError::InvalidPatch {
            detail: format!("cannot write staged target '{safe_rel}': {e}"),
        })?;
    file.sync_all().map_err(|e| OcpatchError::InvalidPatch {
        detail: format!("cannot sync staged target '{safe_rel}': {e}"),
    })
}

/// Validates and applies every binary delta in `bundle` one file at a time into `staging_root`.
pub fn apply_ocpatch_bundle_v1(
    policy: &UpdaterPolicy,
    bundle: &OcpatchBundleManifest,
    mode: OcpatchFetchMode<'_>,
    base_root: &Path,
    patch_dir: &Path,
    staging_root: &Path,
    decompressor: &dyn DeltaDecompressor,
) -> Result<Vec<String>, OcpatchError> {
    let _ = validate_ocpatch_bundle(policy, bundle, mode)?;
    let base_meta = validate_bundle_root_dir(base_root, "base_root")?;
    let patch_meta = validate_bundle_root_dir(patch_dir, "patch_dir")?;
    let stage_meta = validate_bundle_root_dir(staging_root, "staging_root")?;
    if same_directory(staging_root, &stage_meta, base_root, &base_meta)
        || same_directory(staging_root, &stage_meta, patch_dir, &patch_meta)
    {
        return Err(OcpatchError::InvalidPatch {
            detail: "staging root must be distinct from base_root and patch_dir".to_owned(),
        });
    }
    let mut written = Vec::with_capacity(bundle.entries.len());
    for entry in &bundle.entries {
        let rel = validate_bundle_rel_path(&entry.rel_path)?;
        let (base_bytes, base_exec) = read_regular_file_nofollow_capped(
            base_root,
            &rel,
            MAX_OCPATCH_TARGET_BYTES,
            "base binary",
        )?;
        let (patch_bytes, _) = read_regular_file_nofollow_capped(
            patch_dir,
            &entry.patch_filename,
            MAX_OCPATCH_TARGET_BYTES,
            "patch file",
        )?;
        let target_bytes = apply_ocpatch_v1_with_mode(
            policy,
            &entry.manifest,
            mode,
            &base_bytes,
            &patch_bytes,
            decompressor,
        )?;
        write_staged_delta_file(staging_root, &rel, &target_bytes, base_exec)?;
        written.push(rel);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_manifest_rejects_all_zero_digests_invisibles_and_proxy_fragments() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let policy = UpdaterPolicy {
            enabled_by_opt_in: true,
            proxy_endpoint: "http://127.0.0.1:8080".to_owned(),
            pinned_verifying_keys: vec![sk.verifying_key().to_bytes()],
        };
        let mut manifest = OcpatchManifest {
            version: "0.2.0".to_owned(),
            base_sha256: [0u8; 32],
            target_sha256: sha256_bytes(b"tgt"),
            patch_sha256: sha256_bytes(b"pat"),
            target_len: 3,
            compression: OcpatchCompression::Identity,
            ed25519_sig: [0u8; 64],
        };
        sign_ocpatch_manifest(&mut manifest, &sk);
        assert!(matches!(
            verify_ocpatch_manifest(&policy, &manifest, "http://127.0.0.1:8080/patch"),
            Err(OcpatchError::InvalidPatch { .. })
        ));

        manifest.base_sha256 = sha256_bytes(b"base");
        manifest.version = "0.2.0\u{202E}".to_owned();
        sign_ocpatch_manifest(&mut manifest, &sk);
        assert!(matches!(
            verify_ocpatch_manifest(&policy, &manifest, "http://127.0.0.1:8080/patch"),
            Err(OcpatchError::InvalidPatch { .. })
        ));

        manifest.version = "0.2.0".to_owned();
        sign_ocpatch_manifest(&mut manifest, &sk);
        assert!(matches!(
            verify_ocpatch_manifest(&policy, &manifest, "http://127.0.0.1:8080/patch#frag"),
            Err(OcpatchError::ProxyRequired { .. })
        ));
        assert!(matches!(
            verify_ocpatch_manifest(&policy, &manifest, "http://127.0.0.1:8080//evil"),
            Err(OcpatchError::ProxyRequired { .. })
        ));
        for bad_url in [
            "http://127.0.0.1:8080/patch%0aX-Injected:1",
            "http://127.0.0.1:8080/patch?k=v%0d%0a",
            "http://127.0.0.1:8080/patch?k=%00",
        ] {
            assert!(
                matches!(
                    verify_ocpatch_manifest(&policy, &manifest, bad_url),
                    Err(OcpatchError::ProxyRequired { .. })
                ),
                "expected ProxyRequired for {bad_url:?}"
            );
        }
    }
}
