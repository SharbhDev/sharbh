//! Opt-in signed `ocpatch-v1` delta updater (`FF-078`).
//!
//! Stays disabled until explicit user opt-in (`UpdaterPolicy::enabled_by_opt_in`).
//! Requires loopback `srx-proxy` routing, pinned Ed25519 manifest signatures over
//! base/patch/target SHA-256 digests, and constant-time hash verification.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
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

/// Transport compression applied to an `ocpatch-v1` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OcpatchCompression {
    Identity = 0,
    Zstd = 1,
}

/// Signed release delta manifest verified before any base/patch bytes are applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcpatchManifest {
    pub version: String,
    pub base_sha256: [u8; 32],
    pub target_sha256: [u8; 32],
    pub patch_sha256: [u8; 32],
    pub target_len: u64,
    pub compression: OcpatchCompression,
    pub ed25519_sig: [u8; 64],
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
        match compression {
            OcpatchCompression::Identity => {
                if raw.len() > max_out {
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

fn is_loopback_proxy_url(url: &str, expected_endpoint: &str) -> bool {
    if url.contains('#')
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
    if after.contains('#') {
        return false;
    }
    let path_part = after.split('?').next().unwrap_or(after);
    if path_part.split('/').any(|seg| seg == "..") {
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
    if !policy.enabled_by_opt_in {
        return Err(OcpatchError::UpdaterDisabled);
    }
    if !is_loopback_proxy_url(fetch_via_proxy_url, &policy.proxy_endpoint) {
        return Err(OcpatchError::ProxyRequired {
            url: fetch_via_proxy_url.to_owned(),
        });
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
    verify_ocpatch_manifest(policy, manifest, fetch_via_proxy_url)?;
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
    }
}
