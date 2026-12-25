//! Weight license allowlist, SHA-256 manifest pinning, and offline audio boundary (`FF-107`).

use serde::{Deserialize, Serialize};
use srx_onnx::{OnnxError, OnnxModelKind, OnnxRuntimeGuard};
use srx_proto::EgressTier;
use std::collections::BTreeSet;
use std::path::Path;
use thiserror::Error;

/// Maximum number of pinned companion files allowed in one [`VoiceModelManifest`].
pub const MAX_VOICE_MANIFEST_ARTIFACTS: usize = 32;

/// One companion model file pinned by relative path and SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceModelArtifact {
    pub rel_path: String,
    pub expected_sha256: [u8; 32],
}

/// Declarative offline manifest for one `srx-voice` ONNX model slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceModelManifest {
    pub model_kind: OnnxModelKind,
    pub license: String,
    pub attribution: Option<String>,
    pub artifacts: Vec<VoiceModelArtifact>,
}

/// Errors emitted by `srx-voice` integrity, lease, G2P, and safety gates.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum VoiceError {
    #[error("disallowed model weight license: {license}")]
    DisallowedWeightLicense { license: String },
    #[error("missing required CC-BY-4.0 attribution for model weights")]
    MissingAttribution,
    #[error("audio upload blocked in offline/airgap mode: {detail}")]
    AirgapAudioUploadBlocked { detail: String },
    #[error("ONNX integrity verification failed: {0}")]
    OnnxIntegrity(String),
    #[error("exclusive ResourceGrant lease required before speech activation")]
    LeaseRequired,
    #[error("voice ResourceGrant lease expired")]
    LeaseExpired,
    #[error("half-duplex voice ResourceGrant slot is already busy")]
    LeaseBusy,
    #[error("invalid voice input: {detail}")]
    InvalidInput { detail: String },
    #[error("speaker-ID and voiceprint authentication are banned")]
    SpeakerIdBanned,
    #[error("voice action requires explicit human ApprovalReceipt")]
    ApprovalReceiptRequired,
    #[error("voice ApprovalReceipt is invalid, denied, expired, or digest-mismatched")]
    ApprovalReceiptInvalid,
}

impl From<OnnxError> for VoiceError {
    fn from(err: OnnxError) -> Self {
        Self::OnnxIntegrity(err.to_string())
    }
}

const MAX_ATTRIBUTION_BYTES: usize = 1_024;

fn is_windows_reserved_device_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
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

fn normalize_manifest_rel_path(raw: &str) -> Result<String, VoiceError> {
    if raw.is_empty()
        || raw.len() > 256
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains('\\')
        || raw.contains(':')
        || raw
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(VoiceError::InvalidInput {
            detail: format!("invalid manifest artifact rel_path '{raw}'"),
        });
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(VoiceError::InvalidInput {
                detail: format!("parent traversal rejected in artifact rel_path '{raw}'"),
            });
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(VoiceError::InvalidInput {
                detail: format!("trailing dot or space rejected in artifact rel_path '{raw}'"),
            });
        }
        if is_windows_reserved_device_name(seg) {
            return Err(VoiceError::InvalidInput {
                detail: format!("Windows reserved device name rejected in rel_path '{raw}'"),
            });
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(VoiceError::InvalidInput {
            detail: format!("empty normalized artifact rel_path '{raw}'"),
        });
    }
    Ok(parts.join("/"))
}

/// Allows strictly `MIT`, `Apache-2.0`, or attributed `CC-BY-4.0` external weights (`P-01`).
pub fn validate_weight_license(license: &str, attribution: Option<&str>) -> Result<(), VoiceError> {
    if license.len() > 64
        || license
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(VoiceError::InvalidInput {
            detail: "license must be <= 64 bytes without control characters".to_owned(),
        });
    }
    if let Some(attr) = attribution
        && (attr.len() > MAX_ATTRIBUTION_BYTES
            || attr
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c)))
    {
        return Err(VoiceError::InvalidInput {
            detail: "attribution must be <= 1024 bytes without control characters".to_owned(),
        });
    }
    let trimmed = license.trim();
    match trimmed {
        "MIT" | "Apache-2.0" => Ok(()),
        "CC-BY-4.0" => {
            if attribution.is_some_and(|a| !a.trim().is_empty()) {
                Ok(())
            } else {
                Err(VoiceError::MissingAttribution)
            }
        }
        other => Err(VoiceError::DisallowedWeightLicense {
            license: other.to_owned(),
        }),
    }
}

/// Verifies weight license, rejects `ORT_DYLIB_PATH`, checks `0o700` dir mode, and checks SHA-256.
pub fn verify_voice_manifest(
    manifest: &VoiceModelManifest,
    cache_dir: &Path,
    dir_mode: u32,
    ort_dylib_env: Option<&str>,
) -> Result<(), VoiceError> {
    validate_weight_license(&manifest.license, manifest.attribution.as_deref())?;
    if manifest.model_kind == OnnxModelKind::BgeSmallEnV15 {
        return Err(VoiceError::InvalidInput {
            detail: "model_kind BgeSmallEnV15 is not a voice model slot".to_owned(),
        });
    }
    let expected_license = manifest.model_kind.license();
    if manifest.license.trim() != expected_license {
        return Err(VoiceError::InvalidInput {
            detail: format!(
                "manifest license '{}' does not match model_kind {:?} license '{expected_license}'",
                manifest.license.trim(),
                manifest.model_kind
            ),
        });
    }
    let guard = OnnxRuntimeGuard::new();
    guard.validate_no_env_override(ort_dylib_env)?;
    guard.validate_cache_dir_mode(dir_mode)?;
    guard.verify_cache_dir(cache_dir)?;
    if manifest.artifacts.is_empty() || manifest.artifacts.len() > MAX_VOICE_MANIFEST_ARTIFACTS {
        return Err(VoiceError::InvalidInput {
            detail: format!(
                "voice manifest artifact count {} out of bounds (1..={MAX_VOICE_MANIFEST_ARTIFACTS})",
                manifest.artifacts.len()
            ),
        });
    }
    let mut seen = BTreeSet::new();
    for artifact in &manifest.artifacts {
        let norm_path = normalize_manifest_rel_path(&artifact.rel_path)?;
        if artifact.expected_sha256 == [0u8; 32] {
            return Err(VoiceError::InvalidInput {
                detail: format!("artifact '{norm_path}' has all-zero SHA-256 digest"),
            });
        }
        let norm_key = norm_path.to_ascii_lowercase();
        if !seen.insert(norm_key) {
            return Err(VoiceError::InvalidInput {
                detail: format!("duplicate normalized artifact rel_path '{norm_path}'"),
            });
        }
        let _ = guard.verify_artifact_sha256(cache_dir, &norm_path, &artifact.expected_sha256)?;
    }
    Ok(())
}

/// Enforces zero cloud microphone audio uploads across every egress mode (`AirgapLocal` explicit).
pub fn ensure_offline_audio_boundary(
    egress: EgressTier,
    upload_target: Option<&str>,
) -> Result<(), VoiceError> {
    if let Some(target) = upload_target
        && !target.trim().is_empty()
    {
        let sanitized: String = target
            .chars()
            .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
            .take(128)
            .collect();
        return Err(VoiceError::AirgapAudioUploadBlocked {
            detail: format!("egress={egress:?} target={sanitized}"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_manifest_rel_path_rejects_windows_reserved_device_names() {
        for bad in ["CON", "con.onnx", "models/NUL.json", "sub/COM1.bin", "lpt9"] {
            assert!(
                matches!(
                    normalize_manifest_rel_path(bad),
                    Err(VoiceError::InvalidInput { .. })
                ),
                "expected reserved device path {bad:?} to be rejected"
            );
        }
        assert_eq!(
            normalize_manifest_rel_path("models/console.onnx"),
            Ok("models/console.onnx".to_owned())
        );
    }
}
