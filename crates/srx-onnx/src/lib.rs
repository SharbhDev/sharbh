#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Single `ONNX Runtime` integrity boundary (`specs/agent.md` §1.2.1) and offline embedders.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_sys::{ConfinedDir, NativeFs};
use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use thiserror::Error;

/// Maximum offline artifact size for streaming SHA-256 verification (`2 GiB`).
pub const MAX_ONNX_ARTIFACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Bounded streaming read buffer used for artifact SHA-256 verification (`64 KiB`).
pub const ONNX_STREAM_HASH_BUF_BYTES: usize = 64 * 1024;

/// Rejects multi-file ONNX external-data sidecars (`*.onnx_data`, `*.onnx.data`, `*.data`)
/// under `ADR-0017` single-file Lane A rules.
pub fn is_disallowed_onnx_external_data(rel_path: &str) -> bool {
    let cleaned: String = rel_path
        .chars()
        .filter(|&c| !is_invisible_format(c) && !c.is_control())
        .collect();
    let trimmed = cleaned.trim().trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    lower.ends_with(".onnx_data") || lower.ends_with(".onnx.data") || lower.ends_with(".data")
}
/// Maximum byte length allowed for a workspace-relative ONNX artifact path.
const MAX_ONNX_REL_PATH_BYTES: usize = 256;
/// Required Unix mode for operator-owned offline model cache directories (`0o700`).
pub const REQUIRED_MODEL_DIR_MODE: u32 = 0o700;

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

fn is_windows_reserved_device_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
    matches!(
        stem.to_ascii_uppercase().as_str(),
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

fn validate_cache_root_path(cache_root: &Path) -> Result<(), OnnxError> {
    if cache_root.as_os_str().is_empty()
        || cache_root
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || cache_root
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(OnnxError::ConfinedIo(
            "cache_root must be non-empty without parent traversal or control characters"
                .to_owned(),
        ));
    }
    Ok(())
}
/// Dimension of `BAAI/bge-small-en-v1.5` embeddings.
pub const BGE_SMALL_DIM: usize = 384;
/// Maximum allowed `intra_op_threads` count for ONNX session options.
pub const MAX_INTRA_OP_THREADS: u16 = 64;
/// Maximum UTF-8 byte size accepted by [`OfflineEmbedder::embed_text`].
pub const MAX_EMBED_INPUT_BYTES: usize = 256 * 1024;

/// Supported direct ONNX model slots shared across `srx-index` and `srx-voice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OnnxModelKind {
    BgeSmallEnV15,
    SileroVad,
    ParakeetTdt06bInt8,
    Kokoro82mInt8,
}

impl OnnxModelKind {
    /// Returns the canonical model identifier string.
    pub const fn model_id(self) -> &'static str {
        match self {
            Self::BgeSmallEnV15 => "BAAI/bge-small-en-v1.5",
            Self::SileroVad => "silero-vad",
            Self::ParakeetTdt06bInt8 => "nvidia/parakeet-tdt-0.6b-v2-int8",
            Self::Kokoro82mInt8 => "hexgrad/Kokoro-82M-int8",
        }
    }

    /// Returns the SPDX license tag for external model weights.
    pub const fn license(self) -> &'static str {
        match self {
            Self::BgeSmallEnV15 | Self::SileroVad => "MIT",
            Self::ParakeetTdt06bInt8 => "CC-BY-4.0",
            Self::Kokoro82mInt8 => "Apache-2.0",
        }
    }

    /// Returns the embedding dimension when this model produces text vectors.
    pub const fn embedding_dim(self) -> Option<usize> {
        match self {
            Self::BgeSmallEnV15 => Some(BGE_SMALL_DIM),
            Self::SileroVad | Self::ParakeetTdt06bInt8 | Self::Kokoro82mInt8 => None,
        }
    }

    /// Returns the maximum allowed RSS budget in MiB.
    pub const fn max_rss_mb(self) -> u32 {
        match self {
            Self::BgeSmallEnV15 => 120,
            Self::SileroVad => 32,
            Self::ParakeetTdt06bInt8 => 850,
            Self::Kokoro82mInt8 => 300,
        }
    }
}

/// Safe session options enforcing `enable_cpu_mem_arena = false` (`<= 120 MB` BGE budget).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnnxSessionOptions {
    pub enable_cpu_mem_arena: bool,
    pub intra_op_threads: u16,
}

impl OnnxSessionOptions {
    /// Validates safe ONNX session options enforcing disabled CPU memory arena and bounded threads.
    pub fn validate(&self) -> Result<(), OnnxError> {
        if self.enable_cpu_mem_arena {
            return Err(OnnxError::InvalidSessionOptions(
                "enable_cpu_mem_arena must be false".to_owned(),
            ));
        }
        if self.intra_op_threads == 0 {
            return Err(OnnxError::InvalidSessionOptions(
                "intra_op_threads must be at least 1".to_owned(),
            ));
        }
        if self.intra_op_threads > MAX_INTRA_OP_THREADS {
            return Err(OnnxError::InvalidSessionOptions(format!(
                "intra_op_threads must be at most {MAX_INTRA_OP_THREADS}"
            )));
        }
        Ok(())
    }
}

impl Default for OnnxSessionOptions {
    fn default() -> Self {
        Self {
            enable_cpu_mem_arena: false,
            intra_op_threads: 2,
        }
    }
}

/// Errors emitted by `srx-onnx` integrity checks and embedding providers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OnnxError {
    #[error("untrusted ORT_DYLIB_PATH environment override rejected")]
    UntrustedEnvOverride,
    #[error("insecure model cache directory mode {0:#o}; expected 0o700")]
    InsecureCacheDir(u32),
    #[error("artifact SHA-256 mismatch for {rel_path}")]
    DigestMismatch { rel_path: String },
    #[error("artifact {rel_path} exceeds maximum size of {max_bytes} bytes")]
    ArtifactTooLarge { rel_path: String, max_bytes: u64 },
    #[error("embedding input size {bytes} exceeds maximum of {max_bytes} bytes")]
    InputTooLarge { bytes: usize, max_bytes: usize },
    #[error("model weights are absent for {model_id}")]
    WeightsMissing { model_id: &'static str },
    #[error("confined model IO failed: {0}")]
    ConfinedIo(String),
    #[error("invalid ONNX session options: {0}")]
    InvalidSessionOptions(String),
}

/// Enforces `ORT_DYLIB_PATH` rejection, `0o700` cache dirs, and `O_NOFOLLOW` SHA-256 verification.
#[derive(Debug, Default, Clone, Copy)]
pub struct OnnxRuntimeGuard;

impl OnnxRuntimeGuard {
    /// Creates a new runtime integrity guard.
    pub const fn new() -> Self {
        Self
    }

    /// Rejects any caller-supplied untrusted `ORT_DYLIB_PATH` override.
    pub fn validate_no_env_override(&self, ort_dylib_path: Option<&str>) -> Result<(), OnnxError> {
        if ort_dylib_path.is_some_and(|v| !v.is_empty()) {
            return Err(OnnxError::UntrustedEnvOverride);
        }
        Ok(())
    }

    /// Rejects any caller-supplied untrusted `ORT_DYLIB_PATH` OS string (including non-UTF-8).
    pub fn validate_no_os_env_override(
        &self,
        ort_dylib_path: Option<&OsStr>,
    ) -> Result<(), OnnxError> {
        if ort_dylib_path.is_some_and(|v| !v.is_empty()) {
            return Err(OnnxError::UntrustedEnvOverride);
        }
        Ok(())
    }

    /// Rejects a non-empty `ORT_DYLIB_PATH` variable in the current process environment.
    pub fn validate_process_env(&self) -> Result<(), OnnxError> {
        let val = std::env::var_os("ORT_DYLIB_PATH");
        self.validate_no_os_env_override(val.as_deref())
    }

    /// Verifies that a Unix model cache directory uses strict `0o700` permissions (no special bits).
    pub fn validate_cache_dir_mode(&self, mode: u32) -> Result<(), OnnxError> {
        let perms = mode & 0o7777;
        if perms != REQUIRED_MODEL_DIR_MODE {
            return Err(OnnxError::InsecureCacheDir(perms));
        }
        Ok(())
    }

    /// Verifies that `cache_root` is a real directory (not a symlink) with strict `0o700` mode on Unix.
    pub fn verify_cache_dir(&self, cache_root: &Path) -> Result<(), OnnxError> {
        validate_cache_root_path(cache_root)?;
        let meta = std::fs::symlink_metadata(cache_root)
            .map_err(|e| OnnxError::ConfinedIo(e.to_string()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(OnnxError::ConfinedIo(
                "cache root must be a non-symlink directory".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            self.validate_cache_dir_mode(meta.permissions().mode())?;
        }
        Ok(())
    }

    /// Reads an artifact via `ConfinedDir` + `O_NOFOLLOW` and checks its exact SHA-256 digest.
    pub fn verify_artifact_sha256(
        &self,
        cache_root: &Path,
        rel_path: &str,
        expected_sha256: &[u8; 32],
    ) -> Result<[u8; 32], OnnxError> {
        self.verify_artifact_sha256_bounded(
            cache_root,
            rel_path,
            expected_sha256,
            MAX_ONNX_ARTIFACT_BYTES,
        )
    }

    /// Reads an artifact up to `max_bytes` (failing closed on larger files) and verifies SHA-256.
    pub fn verify_artifact_sha256_bounded(
        &self,
        cache_root: &Path,
        rel_path: &str,
        expected_sha256: &[u8; 32],
        max_bytes: u64,
    ) -> Result<[u8; 32], OnnxError> {
        validate_cache_root_path(cache_root)?;
        if max_bytes == 0 || max_bytes > MAX_ONNX_ARTIFACT_BYTES {
            return Err(OnnxError::ConfinedIo(format!(
                "max_bytes must be between 1 and {MAX_ONNX_ARTIFACT_BYTES}"
            )));
        }
        if rel_path.is_empty()
            || rel_path.len() > MAX_ONNX_REL_PATH_BYTES
            || rel_path.trim().len() != rel_path.len()
            || rel_path.starts_with('/')
            || rel_path.starts_with('\\')
            || rel_path.contains('\\')
            || rel_path.contains(':')
            || rel_path
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
            || rel_path.split('/').any(|seg| {
                seg.is_empty()
                    || seg == "."
                    || seg == ".."
                    || seg.ends_with('.')
                    || seg.ends_with(' ')
                    || is_windows_reserved_device_name(seg)
            })
        {
            return Err(OnnxError::ConfinedIo(
                "rel_path must be safe workspace-relative without control characters".to_owned(),
            ));
        }
        if expected_sha256 == &[0u8; 32] {
            return Err(OnnxError::DigestMismatch {
                rel_path: rel_path.to_owned(),
            });
        }
        if is_disallowed_onnx_external_data(rel_path) {
            return Err(OnnxError::ConfinedIo(
                "multi-file ONNX external-data sidecars are rejected in v0.2.0 Lane A".to_owned(),
            ));
        }
        let root =
            ConfinedDir::open(cache_root).map_err(|e| OnnxError::ConfinedIo(e.to_string()))?;
        let fs = NativeFs;
        let mut file = fs
            .open_read_nofollow_under(&root, rel_path)
            .map_err(|e| OnnxError::ConfinedIo(e.to_string()))?;
        let meta = file
            .metadata()
            .map_err(|e| OnnxError::ConfinedIo(e.to_string()))?;
        if !meta.file_type().is_file() {
            return Err(OnnxError::ConfinedIo(
                "artifact must be a regular file".to_owned(),
            ));
        }
        if meta.len() > max_bytes {
            return Err(OnnxError::ArtifactTooLarge {
                rel_path: rel_path.to_owned(),
                max_bytes,
            });
        }
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; ONNX_STREAM_HASH_BUF_BYTES];
        let mut total = 0u64;
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| OnnxError::ConfinedIo(e.to_string()))?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| OnnxError::ConfinedIo("artifact size overflow".to_owned()))?;
            if total > max_bytes {
                return Err(OnnxError::ArtifactTooLarge {
                    rel_path: rel_path.to_owned(),
                    max_bytes,
                });
            }
            hasher.update(&buf[..n]);
        }
        if total == 0 {
            return Err(OnnxError::ConfinedIo(
                "artifact must not be empty".to_owned(),
            ));
        }
        let digest = hasher.finalize();
        let mut actual = [0u8; 32];
        actual.copy_from_slice(&digest);
        let diff = actual
            .iter()
            .zip(expected_sha256.iter())
            .fold(0u8, |acc, (&a, &b)| acc | (a ^ b));
        if core::hint::black_box(diff) != 0 {
            return Err(OnnxError::DigestMismatch {
                rel_path: rel_path.to_owned(),
            });
        }
        Ok(actual)
    }

    /// Runs env override, session options, cache directory mode, and SHA-256 artifact gates.
    pub fn verify_pinned_model(
        &self,
        cache_root: &Path,
        rel_path: &str,
        expected_sha256: &[u8; 32],
        options: &OnnxSessionOptions,
        ort_dylib_path: Option<&str>,
    ) -> Result<[u8; 32], OnnxError> {
        self.validate_no_env_override(ort_dylib_path)?;
        options.validate()?;
        self.verify_cache_dir(cache_root)?;
        self.verify_artifact_sha256(cache_root, rel_path, expected_sha256)
    }
}

/// First-party embedding trait isolating callers from `ort`.
pub trait EmbeddingProvider: Send + Sync {
    fn model_kind(&self) -> OnnxModelKind;
    fn embedding_dim(&self) -> usize;
    fn is_available(&self) -> bool;
    fn embed_text(&self, text: &str) -> Result<Vec<f32>, OnnxError>;
}

/// Offline mode selector for [`OfflineEmbedder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineEmbedderMode {
    /// Returns [`OnnxError::WeightsMissing`] so `srx-index` degrades to FTS5.
    Unavailable,
    /// Computes deterministic 384-dim L2-normalized feature-hashed vectors offline.
    DeterministicHash384,
}

/// Pure-Rust offline embedding adapter implementing [`EmbeddingProvider`].
#[derive(Debug, Clone, Copy)]
pub struct OfflineEmbedder {
    mode: OfflineEmbedderMode,
}

impl OfflineEmbedder {
    /// Creates an embedder with the given offline mode.
    pub const fn new(mode: OfflineEmbedderMode) -> Self {
        Self { mode }
    }

    /// Creates an unavailable embedder that triggers FTS5-only degradation.
    pub const fn unavailable() -> Self {
        Self::new(OfflineEmbedderMode::Unavailable)
    }

    /// Creates a deterministic pure-Rust 384-dim embedder for offline hybrid RRF tests.
    pub const fn deterministic_hash384() -> Self {
        Self::new(OfflineEmbedderMode::DeterministicHash384)
    }
}

impl EmbeddingProvider for OfflineEmbedder {
    fn model_kind(&self) -> OnnxModelKind {
        OnnxModelKind::BgeSmallEnV15
    }

    fn embedding_dim(&self) -> usize {
        BGE_SMALL_DIM
    }

    fn is_available(&self) -> bool {
        matches!(self.mode, OfflineEmbedderMode::DeterministicHash384)
    }

    fn embed_text(&self, text: &str) -> Result<Vec<f32>, OnnxError> {
        match self.mode {
            OfflineEmbedderMode::Unavailable => Err(OnnxError::WeightsMissing {
                model_id: self.model_kind().model_id(),
            }),
            OfflineEmbedderMode::DeterministicHash384 => {
                if text.len() > MAX_EMBED_INPUT_BYTES {
                    return Err(OnnxError::InputTooLarge {
                        bytes: text.len(),
                        max_bytes: MAX_EMBED_INPUT_BYTES,
                    });
                }
                Ok(hash_embed_384(text))
            }
        }
    }
}

/// Computes SHA-256 over a byte slice.
pub fn compute_sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hash_embed_384(text: &str) -> Vec<f32> {
    let mut vec = vec![0.0_f32; BGE_SMALL_DIM];
    let mut token_count = 0usize;
    for raw in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let token = raw.to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        token_count += 1;
        let h = compute_sha256(token.as_bytes());
        let bucket = u16::from_le_bytes([h[0], h[1]]) as usize % BGE_SMALL_DIM;
        let sign = if h[2] & 1 == 0 { 1.0_f32 } else { -1.0_f32 };
        vec[bucket] += sign;
    }
    if token_count == 0 {
        vec[0] = 1.0_f32;
        return vec;
    }
    let norm_sq: f64 = vec.iter().map(|&v| f64::from(v) * f64::from(v)).sum();
    let norm = norm_sq.sqrt();
    if norm.is_finite() && norm > f64::from(f32::MIN_POSITIVE) {
        for v in &mut vec {
            *v = (f64::from(*v) / norm) as f32;
        }
    } else {
        vec[0] = 1.0_f32;
    }
    vec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_data_detector_strips_invisibles_and_trailing_dots() {
        assert!(is_disallowed_onnx_external_data("model.onnx_data"));
        assert!(is_disallowed_onnx_external_data("model.onnx_data\u{200B}"));
        assert!(is_disallowed_onnx_external_data("model.onnx.data.. "));
        assert!(is_disallowed_onnx_external_data("weights.data\u{E0001}"));
        assert!(!is_disallowed_onnx_external_data("model.onnx"));
    }

    #[test]
    fn windows_reserved_names_and_hangul_filler_rejected() {
        assert!(is_windows_reserved_device_name("CON.onnx"));
        assert!(is_windows_reserved_device_name("nul"));
        assert!(is_windows_reserved_device_name("LPT9.bin"));
        assert!(!is_windows_reserved_device_name("model.onnx"));
        assert!(is_invisible_format('\u{3164}'));
        assert!(is_invisible_format('\u{FFF9}'));
    }
}
