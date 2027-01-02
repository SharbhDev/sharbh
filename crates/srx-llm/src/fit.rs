#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust, zero-dependency GGUF v2/v3 header parser and memory fit predictor (`llmfit` supersession).
//!
//! Performs TOCTOU-safe metadata inspection without loading tensor weights or allocating unbounded
//! arrays for large tokenizer vocabularies.

use crate::{LlmError, estimate_model_mib};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::fs::File;
use std::io::{BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static CAL_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn has_control_or_bidi(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || crate::http::is_bidi_override(c))
}

fn validate_calibration_record(rec: &CalibrationRecord) -> Result<(), LlmError> {
    if rec.model_key.is_empty() || rec.model_key.len() > 512 || has_control_or_bidi(&rec.model_key)
    {
        return Err(LlmError::TransportFailed {
            detail: "calibration record has invalid model_key".to_owned(),
        });
    }
    if rec.device.is_empty() || rec.device.len() > 64 || has_control_or_bidi(&rec.device) {
        return Err(LlmError::TransportFailed {
            detail: "calibration record has invalid device".to_owned(),
        });
    }
    if !rec
        .kv_quant
        .as_deref()
        .is_none_or(|s| s.len() <= 32 && !has_control_or_bidi(s))
    {
        return Err(LlmError::TransportFailed {
            detail: "calibration record has invalid kv_quant".to_owned(),
        });
    }
    if !rec
        .engine_profile
        .as_deref()
        .is_none_or(|s| s.len() <= 32 && !has_control_or_bidi(s))
    {
        return Err(LlmError::TransportFailed {
            detail: "calibration record has invalid engine_profile".to_owned(),
        });
    }
    if !rec
        .observed_decode_tok_per_s
        .is_none_or(|v| v.is_finite() && v > 0.0)
    {
        return Err(LlmError::TransportFailed {
            detail: "calibration record has invalid observed_decode_tok_per_s".to_owned(),
        });
    }
    if !rec
        .observed_ttft_ms
        .is_none_or(|v| v.is_finite() && v >= 0.0)
    {
        return Err(LlmError::TransportFailed {
            detail: "calibration record has invalid observed_ttft_ms".to_owned(),
        });
    }
    Ok(())
}

fn validate_calibration_path(path: &Path) -> Result<(), LlmError> {
    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::http::is_bidi_override(c))
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(LlmError::TransportFailed {
            detail: "calibration path is empty or contains control, bidi, or parent traversal"
                .to_owned(),
        });
    }
    Ok(())
}

const GGUF_MAGIC: &[u8; 4] = b"GGUF";
const MAX_TENSOR_COUNT: u64 = 1_048_576;
const MAX_KV_COUNT: u64 = 65_536;
const MAX_KEY_BYTES: u64 = 1_024;
const MAX_STRING_BYTES: u64 = 1_048_576;
const MAX_ARRAY_LEN: u64 = 1_048_576;
const MAX_ARRAY_NESTING: u8 = 4;
const ONE_MIB_U128: u128 = 1_048_576;
const DENSE_OVERHEAD_MIB: u32 = 256;
const MOE_OVERHEAD_MIB: u32 = 512;
const CTX_LADDER: &[u32] = &[2_048, 4_096, 8_192, 16_384, 32_768];
pub const DEFAULT_BANDWIDTH_GB_S: f64 = 100.0;
const CALIBRATION_SCHEMA_VERSION: u32 = 2;
const MAX_CALIBRATION_RECORDS: usize = 64;
const MAX_CALIBRATION_FILE_BYTES: u64 = 256 * 1024;
const EFFECTIVE_BW_FACTOR: f64 = 0.75;
const MAX_EST_TOK_PER_S: f64 = 10_000.0;
/// Extra ring slots retained above `sliding_window` so shallow LCP rewinds avoid re-prefill.
pub const SWA_RING_SLACK_TOKENS: usize = 128;

/// Parsed metadata subset from a GGUF v2/v3 file header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgufHeaderSummary {
    pub version: u32,
    pub tensor_count: u64,
    pub file_size_bytes: u64,
    pub architecture: String,
    pub name: Option<String>,
    pub file_type: Option<u32>,
    pub quant_label: String,
    pub block_count: Option<u32>,
    pub embedding_length: Option<u32>,
    pub head_count: Option<u32>,
    pub head_count_kv: Option<u32>,
    pub key_length: Option<u32>,
    pub context_length: Option<u32>,
    pub expert_count: Option<u32>,
    pub expert_used_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sliding_window: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sliding_window_pattern: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sliding_window_layers: Option<Vec<bool>>,
}

/// Memory-budget fit verdict for a model at a target context length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FitVerdict {
    FitsComfortably,
    FitsTight,
    TooLarge,
}

/// KV-cache quantization mode used for memory-fit and recommendation sizing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum KvQuantMode {
    /// Uncompressed 16-bit floating-point KV cache (`2` bytes/element; Metal default).
    #[default]
    F16,
    /// Symmetric per-32-element-block 8-bit KV cache (`U8` + `F16` scale; `SRX_LLM_LOCAL_KV_QUANT=q8_0`).
    Q8_0,
    /// Asymmetric per-32-element-block 4-bit KV cache (`4` bits/element + `F16` scale and min; `srx-llm-local` and `llama-server`).
    Q4_0,
}

impl KvQuantMode {
    /// Parses a KV-cache quantization flag (`f16`, `q8_0`, or `q4_0`).
    pub fn parse(raw: &str) -> Result<Self, LlmError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "f16" | "fp16" | "bf16" => Ok(Self::F16),
            "q8_0" | "q8" => Ok(Self::Q8_0),
            "q4_0" | "q4" | "turbo4" => Ok(Self::Q4_0),
            _ => Err(LlmError::TransportFailed {
                detail: format!("invalid kv_quant '{raw}' (expected f16, q8_0, or q4_0)"),
            }),
        }
    }

    /// Returns the canonical uppercase label (`"F16"`, `"Q8_0"`, or `"Q4_0"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::F16 => "F16",
            Self::Q8_0 => "Q8_0",
            Self::Q4_0 => "Q4_0",
        }
    }

    /// Returns K+V cache bytes per token across `layers`, `kv_heads`, and `head_dim`.
    pub fn kv_bytes_per_token(self, layers: u32, kv_heads: u32, head_dim: u32) -> u128 {
        let n_groups: u128 = if head_dim >= 32 && head_dim.is_multiple_of(32) {
            u128::from(head_dim / 32)
        } else {
            1
        };
        let per_vec_bytes = match self {
            Self::F16 => u128::from(head_dim).saturating_mul(2),
            Self::Q8_0 => u128::from(head_dim).saturating_add(n_groups.saturating_mul(2)),
            Self::Q4_0 => {
                u128::from(head_dim.div_ceil(2)).saturating_add(n_groups.saturating_mul(4))
            }
        };
        2u128
            .saturating_mul(u128::from(layers))
            .saturating_mul(u128::from(kv_heads))
            .saturating_mul(per_vec_bytes)
    }
}

/// Memory footprint estimate produced from a GGUF header (or conservative fallback).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FitEstimate {
    pub architecture: String,
    pub quant_label: String,
    pub file_size_bytes: u64,
    pub ctx_tokens: u32,
    pub budget_mib: u32,
    pub weights_mib: u32,
    pub kv_cache_mib: u32,
    pub overhead_mib: u32,
    pub total_mib: u32,
    pub used_header_kv_formula: bool,
    pub recommended_max_ctx: Option<u32>,
    pub verdict: FitVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_tok_per_s: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibrated_rss_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibrated_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_quant: Option<String>,
}

/// One observed peak-RSS and throughput sample persisted in `llm-calibration.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationRecord {
    pub model_key: String,
    pub device: String,
    pub ctx_tokens: u32,
    pub observed_peak_rss_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_decode_tok_per_s: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_ttft_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_quant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_profile: Option<String>,
    pub updated_unix_s: u64,
}

/// Bounded JSON cache of observed per-device headroom and decode measurements.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationStore {
    pub schema_version: u32,
    pub records: Vec<CalibrationRecord>,
}

/// Detected compute accelerator class for local inference sizing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceleratorKind {
    AppleSilicon,
    NvidiaCuda,
    AmdRocm,
    CpuOnly,
}

/// Detected host hardware capacity, bandwidth estimate, and ADR-0011 memory budgets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub chip_name: String,
    pub accelerator: AcceleratorKind,
    pub unified_memory: bool,
    pub total_ram_mib: u32,
    pub vram_mib: Option<u32>,
    pub cpu_cores: u32,
    pub bandwidth_gb_s: f64,
    pub active_build_budget_mib: u32,
    pub idle_budget_mib: u32,
}

/// Target workload profile for offline model recommendation scoring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UseCase {
    Coding,
    EditPredict,
    General,
    Reasoning,
}

impl UseCase {
    /// Parses a CLI use-case name into a [`UseCase`].
    pub fn parse(raw: &str) -> Result<Self, LlmError> {
        match raw.to_ascii_lowercase().as_str() {
            "coding" => Ok(Self::Coding),
            "edit-predict" | "edit_predict" | "fim" => Ok(Self::EditPredict),
            "general" => Ok(Self::General),
            "reasoning" => Ok(Self::Reasoning),
            other => Err(LlmError::TransportFailed {
                detail: format!(
                    "unknown use case '{other}' (expected coding, edit-predict, general, or reasoning)"
                ),
            }),
        }
    }

    /// Returns the default context window in tokens for this workload.
    pub const fn default_ctx(self) -> u32 {
        match self {
            Self::EditPredict => 2_048,
            Self::Coding | Self::General | Self::Reasoning => 8_192,
        }
    }

    /// Returns the kebab-case label for CLI and JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Coding => "coding",
            Self::EditPredict => "edit-predict",
            Self::General => "general",
            Self::Reasoning => "reasoning",
        }
    }
}

/// Quantization tier walked from highest fidelity to smallest footprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuantLevel {
    Q8_0,
    Q6K,
    Q5KM,
    Q4KM,
    Q3KM,
    Q2K,
}

/// Ordered quantization selection ladder from highest quality to smallest size.
pub const QUANT_LADDER: &[QuantLevel] = &[
    QuantLevel::Q8_0,
    QuantLevel::Q6K,
    QuantLevel::Q5KM,
    QuantLevel::Q4KM,
    QuantLevel::Q3KM,
    QuantLevel::Q2K,
];

impl QuantLevel {
    /// Returns the standard GGUF quantization label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Q8_0 => "Q8_0",
            Self::Q6K => "Q6_K",
            Self::Q5KM => "Q5_K_M",
            Self::Q4KM => "Q4_K_M",
            Self::Q3KM => "Q3_K_M",
            Self::Q2K => "Q2_K",
        }
    }

    /// Returns approximate weight bytes per parameter for this quantization tier.
    pub const fn bytes_per_param(self) -> f64 {
        match self {
            Self::Q8_0 => 1.06,
            Self::Q6K => 0.82,
            Self::Q5KM => 0.71,
            Self::Q4KM => 0.58,
            Self::Q3KM => 0.48,
            Self::Q2K => 0.37,
        }
    }

    /// Returns quality score penalty points relative to `Q8_0`.
    pub const fn quality_penalty(self) -> f64 {
        match self {
            Self::Q8_0 => 0.0,
            Self::Q6K => 1.5,
            Self::Q5KM => 3.0,
            Self::Q4KM => 5.0,
            Self::Q3KM => 12.0,
            Self::Q2K => 24.0,
        }
    }
}

/// Static specification for one permissive open-weight local model.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LocalModelSpec {
    pub id: &'static str,
    pub family: &'static str,
    pub license: &'static str,
    pub total_params_b: f64,
    pub active_params_b: f64,
    pub is_moe: bool,
    pub layers: u32,
    pub kv_heads: u32,
    pub head_dim: u32,
    pub max_ctx: u32,
    pub supports_fim: bool,
    pub quality_coding: u8,
    pub quality_general: u8,
    pub quality_reasoning: u8,
}

/// Offline catalog of 14 permissive (`Apache-2.0` / `MIT`) local models for `llmfit` parity.
pub const LOCAL_MODEL_CATALOG: &[LocalModelSpec] = &[
    LocalModelSpec {
        id: "qwen2.5-coder-1.5b-instruct",
        family: "qwen2",
        license: "Apache-2.0",
        total_params_b: 1.54,
        active_params_b: 1.54,
        is_moe: false,
        layers: 28,
        kv_heads: 2,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: true,
        quality_coding: 62,
        quality_general: 55,
        quality_reasoning: 48,
    },
    LocalModelSpec {
        id: "qwen2.5-coder-3b-instruct",
        family: "qwen2",
        license: "Apache-2.0",
        total_params_b: 3.09,
        active_params_b: 3.09,
        is_moe: false,
        layers: 36,
        kv_heads: 2,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: true,
        quality_coding: 74,
        quality_general: 64,
        quality_reasoning: 58,
    },
    LocalModelSpec {
        id: "qwen2.5-coder-7b-instruct",
        family: "qwen2",
        license: "Apache-2.0",
        total_params_b: 7.62,
        active_params_b: 7.62,
        is_moe: false,
        layers: 28,
        kv_heads: 4,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: true,
        quality_coding: 86,
        quality_general: 74,
        quality_reasoning: 70,
    },
    LocalModelSpec {
        id: "qwen2.5-coder-14b-instruct",
        family: "qwen2",
        license: "Apache-2.0",
        total_params_b: 14.77,
        active_params_b: 14.77,
        is_moe: false,
        layers: 48,
        kv_heads: 8,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: true,
        quality_coding: 91,
        quality_general: 81,
        quality_reasoning: 78,
    },
    LocalModelSpec {
        id: "qwen2.5-coder-32b-instruct",
        family: "qwen2",
        license: "Apache-2.0",
        total_params_b: 32.76,
        active_params_b: 32.76,
        is_moe: false,
        layers: 64,
        kv_heads: 8,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: true,
        quality_coding: 95,
        quality_general: 86,
        quality_reasoning: 84,
    },
    LocalModelSpec {
        id: "qwen3-1.7b",
        family: "qwen3",
        license: "Apache-2.0",
        total_params_b: 1.72,
        active_params_b: 1.72,
        is_moe: false,
        layers: 28,
        kv_heads: 8,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: false,
        quality_coding: 60,
        quality_general: 62,
        quality_reasoning: 64,
    },
    LocalModelSpec {
        id: "qwen3-4b",
        family: "qwen3",
        license: "Apache-2.0",
        total_params_b: 4.02,
        active_params_b: 4.02,
        is_moe: false,
        layers: 36,
        kv_heads: 8,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: false,
        quality_coding: 76,
        quality_general: 75,
        quality_reasoning: 78,
    },
    LocalModelSpec {
        id: "qwen3-8b",
        family: "qwen3",
        license: "Apache-2.0",
        total_params_b: 8.19,
        active_params_b: 8.19,
        is_moe: false,
        layers: 36,
        kv_heads: 8,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: false,
        quality_coding: 84,
        quality_general: 83,
        quality_reasoning: 85,
    },
    LocalModelSpec {
        id: "qwen3-14b",
        family: "qwen3",
        license: "Apache-2.0",
        total_params_b: 14.77,
        active_params_b: 14.77,
        is_moe: false,
        layers: 40,
        kv_heads: 8,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: false,
        quality_coding: 89,
        quality_general: 88,
        quality_reasoning: 90,
    },
    LocalModelSpec {
        id: "qwen3-30b-a3b",
        family: "qwen3-moe",
        license: "Apache-2.0",
        total_params_b: 30.5,
        active_params_b: 3.3,
        is_moe: true,
        layers: 48,
        kv_heads: 4,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: false,
        quality_coding: 88,
        quality_general: 87,
        quality_reasoning: 89,
    },
    LocalModelSpec {
        id: "qwen3-32b",
        family: "qwen3",
        license: "Apache-2.0",
        total_params_b: 32.76,
        active_params_b: 32.76,
        is_moe: false,
        layers: 64,
        kv_heads: 8,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: false,
        quality_coding: 93,
        quality_general: 92,
        quality_reasoning: 94,
    },
    LocalModelSpec {
        id: "phi-4-mini-instruct",
        family: "phi3",
        license: "MIT",
        total_params_b: 3.84,
        active_params_b: 3.84,
        is_moe: false,
        layers: 32,
        kv_heads: 8,
        head_dim: 96,
        max_ctx: 32_768,
        supports_fim: false,
        quality_coding: 72,
        quality_general: 73,
        quality_reasoning: 74,
    },
    LocalModelSpec {
        id: "deepseek-r1-distill-qwen-7b",
        family: "qwen2",
        license: "MIT",
        total_params_b: 7.62,
        active_params_b: 7.62,
        is_moe: false,
        layers: 28,
        kv_heads: 4,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: false,
        quality_coding: 78,
        quality_general: 75,
        quality_reasoning: 87,
    },
    LocalModelSpec {
        id: "deepseek-r1-distill-qwen-14b",
        family: "qwen2",
        license: "MIT",
        total_params_b: 14.77,
        active_params_b: 14.77,
        is_moe: false,
        layers: 48,
        kv_heads: 8,
        head_dim: 128,
        max_ctx: 32_768,
        supports_fim: false,
        quality_coding: 85,
        quality_general: 82,
        quality_reasoning: 93,
    },
];

/// Four-axis score breakdown (`0..=100`) produced by [`recommend_models`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    pub total: u8,
    pub memory_fit: u8,
    pub speed: u8,
    pub quality: u8,
    pub context: u8,
}

/// Ranked model recommendation with selected quantization, footprint, and score.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModelRecommendation {
    pub model_id: String,
    pub family: String,
    pub license: String,
    pub is_moe: bool,
    pub total_params_b: f64,
    pub active_params_b: f64,
    pub selected_quant: String,
    pub ctx_tokens: u32,
    pub weights_mib: u32,
    pub kv_cache_mib: u32,
    pub overhead_mib: u32,
    pub total_mib: u32,
    pub budget_mib: u32,
    pub verdict: FitVerdict,
    pub estimated_tok_per_s: f64,
    pub score: ScoreBreakdown,
}

impl CalibrationStore {
    /// Returns an empty calibration store using the current schema version.
    pub fn empty() -> Self {
        Self {
            schema_version: CALIBRATION_SCHEMA_VERSION,
            records: Vec::new(),
        }
    }

    /// Loads a calibration store from `path`, rejecting symlinks, non-regular files, and oversized JSON.
    pub fn load(path: &Path) -> Result<Self, LlmError> {
        validate_calibration_path(path)?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
            && let Ok(pm) = std::fs::symlink_metadata(parent)
            && (pm.file_type().is_symlink() || !pm.file_type().is_dir())
        {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "calibration dir {} must be a non-symlink directory",
                    parent.display()
                ),
            });
        }
        let link_meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty()),
            Err(e) => {
                return Err(LlmError::TransportFailed {
                    detail: format!("stat calibration {}: {e}", path.display()),
                });
            }
        };
        if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "calibration {} must be a regular non-symlink file",
                    path.display()
                ),
            });
        }
        let file = open_calibration_nofollow(path)?;
        let file_meta = file.metadata().map_err(|e| LlmError::TransportFailed {
            detail: format!("metadata calibration {}: {e}", path.display()),
        })?;
        if !file_meta.file_type().is_file() {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "opened calibration {} is not a regular file",
                    path.display()
                ),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (file_meta.dev(), file_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
                return Err(LlmError::TransportFailed {
                    detail: format!(
                        "calibration {} changed between stat and open",
                        path.display()
                    ),
                });
            }
        }
        if file_meta.len() > MAX_CALIBRATION_FILE_BYTES {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "calibration {} exceeds cap {MAX_CALIBRATION_FILE_BYTES} bytes",
                    path.display()
                ),
            });
        }
        let mut buf = Vec::new();
        file.take(MAX_CALIBRATION_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("read calibration {}: {e}", path.display()),
            })?;
        if buf.len() as u64 > MAX_CALIBRATION_FILE_BYTES {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "calibration {} exceeds cap {MAX_CALIBRATION_FILE_BYTES} bytes",
                    path.display()
                ),
            });
        }
        let store: Self = serde_json::from_slice(&buf).map_err(|e| LlmError::TransportFailed {
            detail: format!("parse calibration {}: {e}", path.display()),
        })?;
        if store.schema_version == 0 || store.schema_version > CALIBRATION_SCHEMA_VERSION {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "calibration {} has unsupported schema_version {}",
                    path.display(),
                    store.schema_version
                ),
            });
        }
        if store.records.len() > MAX_CALIBRATION_RECORDS {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "calibration {} exceeds max {MAX_CALIBRATION_RECORDS} records",
                    path.display()
                ),
            });
        }
        for rec in &store.records {
            validate_calibration_record(rec)?;
        }
        Ok(store)
    }

    /// Atomically persists the store to `path` with mode `0600` (and parent mode `0700` on Unix).
    pub fn save(&self, path: &Path) -> Result<(), LlmError> {
        validate_calibration_path(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match std::fs::symlink_metadata(parent) {
            Ok(pm) => {
                if pm.file_type().is_symlink() || !pm.file_type().is_dir() {
                    return Err(LlmError::TransportFailed {
                        detail: format!(
                            "calibration dir {} must be a non-symlink directory",
                            parent.display()
                        ),
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)
                        .map_err(|e| LlmError::TransportFailed {
                            detail: format!("create calibration dir {}: {e}", parent.display()),
                        })?;
                }
                #[cfg(not(unix))]
                {
                    std::fs::create_dir_all(parent).map_err(|e| LlmError::TransportFailed {
                        detail: format!("create calibration dir {}: {e}", parent.display()),
                    })?;
                }
            }
            Err(e) => {
                return Err(LlmError::TransportFailed {
                    detail: format!("stat calibration dir {}: {e}", parent.display()),
                });
            }
        }
        if let Ok(tm) = std::fs::symlink_metadata(path)
            && (tm.file_type().is_symlink() || !tm.file_type().is_file())
        {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "calibration target {} must be a regular non-symlink file",
                    path.display()
                ),
            });
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = CAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".llm-calibration.{}.{nanos}.{seq}.tmp", std::process::id());
        let tmp_path = parent.join(tmp_name);

        let mut normalized = self.clone();
        normalized.schema_version = CALIBRATION_SCHEMA_VERSION;
        if normalized.records.len() > MAX_CALIBRATION_RECORDS {
            normalized
                .records
                .sort_by_key(|r| std::cmp::Reverse(r.updated_unix_s));
            normalized.records.truncate(MAX_CALIBRATION_RECORDS);
        }
        let encoded =
            serde_json::to_vec_pretty(&normalized).map_err(|e| LlmError::TransportFailed {
                detail: format!("serialize calibration: {e}"),
            })?;

        #[cfg(unix)]
        let mut tmp_file = {
            use rustix::fs::{Mode, OFlags, openat};
            let dir_fd = openat(
                rustix::fs::CWD,
                parent,
                OFlags::RDONLY | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("open calibration dir {}: {e}", parent.display()),
            })?;
            let fd = openat(
                &dir_fd,
                tmp_path.file_name().unwrap_or_default(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("create temp calibration {}: {e}", tmp_path.display()),
            })?;
            File::from(fd)
        };
        #[cfg(not(unix))]
        let mut tmp_file = {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            opts.open(&tmp_path)
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("create temp calibration {}: {e}", tmp_path.display()),
                })?
        };
        let write_res = tmp_file
            .write_all(&encoded)
            .and_then(|()| tmp_file.sync_all());
        drop(tmp_file);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(LlmError::TransportFailed {
                detail: format!("write temp calibration {}: {e}", tmp_path.display()),
            });
        }
        if let Ok(tm) = std::fs::symlink_metadata(path)
            && (tm.file_type().is_symlink() || !tm.file_type().is_file())
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "calibration target {} must be a regular non-symlink file",
                    path.display()
                ),
            });
        }
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(LlmError::TransportFailed {
                detail: format!("rename calibration {}: {e}", path.display()),
            });
        }
        Ok(())
    }

    /// Inserts or replaces a record matching `(model_key, device, ctx_tokens, engine_profile, kv_quant)` and enforces LRU cap.
    pub fn upsert(&mut self, rec: CalibrationRecord) {
        self.schema_version = CALIBRATION_SCHEMA_VERSION;
        if let Some(existing) = self.records.iter_mut().find(|r| {
            r.model_key == rec.model_key
                && r.device == rec.device
                && r.ctx_tokens == rec.ctx_tokens
                && r.engine_profile == rec.engine_profile
                && r.kv_quant == rec.kv_quant
        }) {
            *existing = rec;
        } else {
            self.records.push(rec);
        }
        if self.records.len() > MAX_CALIBRATION_RECORDS {
            self.records
                .sort_by_key(|r| std::cmp::Reverse(r.updated_unix_s));
            self.records.truncate(MAX_CALIBRATION_RECORDS);
        }
    }

    /// Finds the best matching record for `(model_key, device, ctx_tokens)`.
    pub fn find(
        &self,
        model_key: &str,
        device: Option<&str>,
        ctx_tokens: u32,
    ) -> Option<&CalibrationRecord> {
        if let Some(dev) = device {
            if let Some(exact) = self
                .records
                .iter()
                .find(|r| r.model_key == model_key && r.device == dev && r.ctx_tokens == ctx_tokens)
            {
                return Some(exact);
            }
            return self
                .records
                .iter()
                .filter(|r| r.model_key == model_key && r.device == dev)
                .max_by_key(|r| r.updated_unix_s);
        }
        if let Some(exact) = self
            .records
            .iter()
            .filter(|r| r.model_key == model_key && r.ctx_tokens == ctx_tokens)
            .max_by_key(|r| r.updated_unix_s)
        {
            return Some(exact);
        }
        self.records
            .iter()
            .filter(|r| r.model_key == model_key)
            .max_by_key(|r| r.updated_unix_s)
    }

    /// Finds the best matching record for `(model_key, device, ctx_tokens, engine_profile)`.
    ///
    /// Legacy records with `engine_profile == None` remain eligible when no profile-specific
    /// mismatch exists; records explicitly tagged with a different profile are excluded.
    pub fn find_for_profile(
        &self,
        model_key: &str,
        device: Option<&str>,
        ctx_tokens: u32,
        engine_profile: Option<&str>,
    ) -> Option<&CalibrationRecord> {
        let profile_ok =
            |r: &&CalibrationRecord| match (engine_profile, r.engine_profile.as_deref()) {
                (Some(want), Some(got)) => got.eq_ignore_ascii_case(want),
                _ => true,
            };
        if let Some(dev) = device {
            if let Some(exact) =
                self.records.iter().filter(profile_ok).find(|r| {
                    r.model_key == model_key && r.device == dev && r.ctx_tokens == ctx_tokens
                })
            {
                return Some(exact);
            }
            return self
                .records
                .iter()
                .filter(profile_ok)
                .filter(|r| r.model_key == model_key && r.device == dev)
                .max_by_key(|r| r.updated_unix_s);
        }
        if let Some(exact) = self
            .records
            .iter()
            .filter(profile_ok)
            .filter(|r| r.model_key == model_key && r.ctx_tokens == ctx_tokens)
            .max_by_key(|r| r.updated_unix_s)
        {
            return Some(exact);
        }
        self.records
            .iter()
            .filter(profile_ok)
            .filter(|r| r.model_key == model_key)
            .max_by_key(|r| r.updated_unix_s)
    }

    /// Finds the best matching record for `(model_key, device, ctx_tokens, kv_quant)`.
    ///
    /// Uncompressed (`F16`) excludes records explicitly tagged `Q8_0` or `Q4_0`; compressed
    /// modes require an exact case-insensitive `kv_quant` match.
    pub fn find_for_kv_quant(
        &self,
        model_key: &str,
        device: Option<&str>,
        ctx_tokens: u32,
        kv_quant: KvQuantMode,
    ) -> Option<&CalibrationRecord> {
        let want = kv_quant.as_str();
        let quant_ok = |r: &&CalibrationRecord| match kv_quant {
            KvQuantMode::F16 => !r.kv_quant.as_deref().is_some_and(|got| {
                got.eq_ignore_ascii_case("Q8_0") || got.eq_ignore_ascii_case("Q4_0")
            }),
            KvQuantMode::Q8_0 | KvQuantMode::Q4_0 => r
                .kv_quant
                .as_deref()
                .is_some_and(|got| got.eq_ignore_ascii_case(want)),
        };
        if let Some(dev) = device {
            if let Some(exact) =
                self.records.iter().filter(quant_ok).find(|r| {
                    r.model_key == model_key && r.device == dev && r.ctx_tokens == ctx_tokens
                })
            {
                return Some(exact);
            }
            return self
                .records
                .iter()
                .filter(quant_ok)
                .filter(|r| r.model_key == model_key && r.device == dev)
                .max_by_key(|r| r.updated_unix_s);
        }
        if let Some(exact) = self
            .records
            .iter()
            .filter(quant_ok)
            .filter(|r| r.model_key == model_key && r.ctx_tokens == ctx_tokens)
            .max_by_key(|r| r.updated_unix_s)
        {
            return Some(exact);
        }
        self.records
            .iter()
            .filter(quant_ok)
            .filter(|r| r.model_key == model_key)
            .max_by_key(|r| r.updated_unix_s)
    }
}

/// Returns the default OS cache path for `llm-calibration.json`.
pub fn default_calibration_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("srx").join("llm-calibration.json"));
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return Some(
                PathBuf::from(home)
                    .join("Library")
                    .join("Caches")
                    .join("srx")
                    .join("llm-calibration.json"),
            );
        }
        None
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return Some(
                PathBuf::from(home)
                    .join(".cache")
                    .join("srx")
                    .join("llm-calibration.json"),
            );
        }
        None
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.is_empty()
        {
            return Some(
                PathBuf::from(local)
                    .join("srx")
                    .join("llm-calibration.json"),
            );
        }
        None
    }
}

/// Derives a stable cache key from a CAS `<sha256>/model.gguf` path or basename + size.
pub fn model_key(path: &Path, file_size_bytes: u64) -> String {
    if let Some(parent_name) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        && parent_name.len() == 64
        && parent_name.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return format!("sha256:{}", parent_name.to_ascii_lowercase());
    }
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    format!("file:{base}:{file_size_bytes}")
}

/// Estimates decode tokens/second from weight size and memory bandwidth (75% efficiency factor).
pub fn estimate_tok_per_s(file_size_bytes: u64, bandwidth_gb_s: f64) -> Option<f64> {
    if file_size_bytes == 0 || !bandwidth_gb_s.is_finite() || bandwidth_gb_s <= 0.0 {
        return None;
    }
    let model_gb = (file_size_bytes as f64) / 1_000_000_000.0;
    let raw = (bandwidth_gb_s * EFFECTIVE_BW_FACTOR) / model_gb;
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    Some((raw.min(MAX_EST_TOK_PER_S) * 100.0).round() / 100.0)
}

/// Computes `(active_build_budget_mib, idle_budget_mib)` aligned with ADR-0011.
pub fn compute_hardware_budgets(
    total_ram_mib: u32,
    vram_mib: Option<u32>,
    unified_memory: bool,
) -> (u32, u32) {
    if let Some(vram) = vram_mib
        && !unified_memory
        && vram > 0
    {
        let active = vram.saturating_mul(85).div_ceil(100).max(1_024);
        let idle = vram.saturating_mul(90).div_ceil(100).max(1_024);
        return (active, idle);
    }
    if total_ram_mib <= 16_384 {
        return (4_608, 6_656);
    }
    let active = total_ram_mib
        .saturating_sub(8_192)
        .min(total_ram_mib.saturating_mul(70) / 100)
        .max(4_608);
    let idle = total_ram_mib
        .saturating_sub(4_096)
        .min(total_ram_mib.saturating_mul(80) / 100)
        .max(6_656);
    (active, idle)
}

/// Infers Apple Silicon unified-memory bandwidth in GB/s from `sysctl` brand and RAM size.
pub fn infer_apple_silicon_bandwidth_gb_s(brand: &str, total_ram_mib: u32) -> f64 {
    let b = brand.to_ascii_lowercase();
    if b.contains("ultra") {
        if b.contains("m5") {
            1_092.0
        } else if b.contains("m4") || b.contains("m3") {
            819.0
        } else {
            800.0
        }
    } else if b.contains("max") {
        if b.contains("m5") {
            if total_ram_mib >= 49_152 {
                614.0
            } else {
                460.0
            }
        } else if b.contains("m4") {
            if total_ram_mib >= 49_152 {
                546.0
            } else {
                410.0
            }
        } else if b.contains("m3") {
            if total_ram_mib >= 49_152 {
                400.0
            } else {
                300.0
            }
        } else {
            400.0
        }
    } else if b.contains("pro") {
        if b.contains("m5") {
            307.0
        } else if b.contains("m4") {
            273.0
        } else if b.contains("m3") {
            150.0
        } else {
            200.0
        }
    } else if b.contains("m5") {
        153.0
    } else if b.contains("m4") {
        120.0
    } else if b.contains("m3") || b.contains("m2") {
        100.0
    } else if b.contains("m1") {
        68.25
    } else {
        DEFAULT_BANDWIDTH_GB_S
    }
}

/// Infers NVIDIA GPU memory bandwidth in GB/s from model name and VRAM size.
pub fn infer_nvidia_bandwidth_gb_s(gpu_name: &str, vram_mib: u32) -> f64 {
    let g = gpu_name.to_ascii_lowercase();
    if g.contains("h200") {
        4_800.0
    } else if g.contains("h100") {
        3_350.0
    } else if g.contains("a100") {
        if vram_mib >= 70_000 { 2_039.0 } else { 1_555.0 }
    } else if g.contains("5090") {
        1_792.0
    } else if g.contains("5080") {
        960.0
    } else if g.contains("5070 ti") {
        896.0
    } else if g.contains("5070") {
        672.0
    } else if g.contains("4090") {
        1_008.0
    } else if g.contains("4080") {
        717.0
    } else if g.contains("4070") {
        504.0
    } else if g.contains("4060") {
        272.0
    } else if g.contains("3090") {
        936.0
    } else if g.contains("3080") {
        760.0
    } else if g.contains("3070") {
        448.0
    } else if g.contains("3060") {
        360.0
    } else if g.contains("l40") {
        864.0
    } else if g.contains("rtx 6000") || g.contains("a6000") {
        if g.contains("ada") || g.contains("rtx 6000") {
            960.0
        } else {
            768.0
        }
    } else if vram_mib >= 48_000 {
        1_000.0
    } else if vram_mib >= 24_000 {
        900.0
    } else if vram_mib >= 16_000 {
        600.0
    } else if vram_mib >= 12_000 {
        400.0
    } else {
        250.0
    }
}

/// Infers AMD GPU memory bandwidth in GB/s from model name and VRAM size.
pub fn infer_amd_bandwidth_gb_s(gpu_name: &str, vram_mib: u32) -> f64 {
    let g = gpu_name.to_ascii_lowercase();
    if g.contains("mi300") {
        5_300.0
    } else if g.contains("7900 xtx") {
        960.0
    } else if g.contains("7900 xt") {
        800.0
    } else if g.contains("9070") {
        640.0
    } else if g.contains("7800") {
        624.0
    } else if g.contains("6900") || g.contains("6800") {
        512.0
    } else if vram_mib >= 24_000 {
        800.0
    } else if vram_mib >= 16_000 {
        600.0
    } else {
        350.0
    }
}

/// Parses `nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits` output.
pub fn parse_nvidia_smi_csv(stdout: &str) -> Option<(String, u32)> {
    let mut count: u32 = 0;
    let mut total_vram: u32 = 0;
    let mut first_name: Option<String> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, ',');
        let name = parts.next()?.trim();
        let mem_raw = parts.next()?.trim();
        let mem_mib = mem_raw.parse::<f64>().ok()?;
        if !mem_mib.is_finite() || mem_mib <= 0.0 {
            continue;
        }
        if first_name.is_none() {
            first_name = Some(name.to_owned());
        }
        total_vram = total_vram.saturating_add(mem_mib.round() as u32);
        count = count.saturating_add(1);
    }
    let name = first_name?;
    let label = if count > 1 {
        format!("{count}x {name}")
    } else {
        name
    };
    Some((label, total_vram))
}

#[cfg(any(target_os = "linux", test))]
const MAX_PROC_MEMINFO_BYTES: u64 = 128 * 1024;

#[cfg(any(target_os = "linux", test))]
fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

/// Parses `MemTotal:` from Linux `/proc/meminfo` into MiB.
pub fn parse_proc_meminfo_total_mib(meminfo: &str) -> Option<u32> {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kib_str = rest.split_whitespace().next()?;
            let kib = kib_str.parse::<u64>().ok()?;
            return u32::try_from(kib / 1_024).ok();
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_rocm_smi_csv(stdout: &str) -> Option<(String, u32)> {
    let mut total_bytes: u64 = 0;
    let mut count: u32 = 0;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.to_ascii_lowercase().starts_with("device,") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if cols.len() >= 2
            && let Ok(bytes) = cols[1].parse::<u64>()
            && bytes > 0
        {
            total_bytes = total_bytes.saturating_add(bytes);
            count = count.saturating_add(1);
        }
    }
    if count == 0 {
        return None;
    }
    let mib = u32::try_from(total_bytes / 1_048_576).ok()?;
    let label = if count > 1 {
        format!("{count}x AMD ROCm GPU")
    } else {
        "AMD ROCm GPU".to_owned()
    };
    Some((label, mib))
}

const PROBE_CMD_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_PROBE_STDOUT_BYTES: usize = 256 * 1024;

fn drain_bounded_stdout<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4_096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                let keep = n.min(remaining);
                if keep > 0 {
                    out.extend_from_slice(&chunk[..keep]);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

fn run_cmd_stdout_bounded(
    bin: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Option<String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout_thread = child
        .stdout
        .take()
        .map(|stdout| std::thread::spawn(move || drain_bounded_stdout(stdout, max_bytes)));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(handle) = stdout_thread {
                        let _ = handle.join();
                    }
                    return None;
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(PROBE_POLL_INTERVAL));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(handle) = stdout_thread {
                    let _ = handle.join();
                }
                return None;
            }
        }
    };

    let stdout = stdout_thread
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    if !status.success() {
        return None;
    }
    String::from_utf8(stdout).ok()
}

fn run_cmd_stdout(bin: &str, args: &[&str]) -> Option<String> {
    run_cmd_stdout_bounded(bin, args, PROBE_CMD_TIMEOUT, MAX_PROBE_STDOUT_BYTES)
}

/// Detects host CPU, unified/discrete memory, and inferred bandwidth without hard failures.
pub fn detect_hardware() -> HardwareProfile {
    let host = srx_sys::detect_host_probes();
    let fallback_cores = host.cpu_cores.max(1);
    let probed_total_ram_mib = host
        .total_ram_bytes
        .and_then(|bytes| u32::try_from(bytes / 1_048_576).ok())
        .filter(|&mib| mib > 0);
    let fallback_total_ram_mib = probed_total_ram_mib.unwrap_or(16_384);

    #[cfg(target_os = "macos")]
    {
        let args = ["-n", "machdep.cpu.brand_string", "hw.memsize", "hw.ncpu"];
        if let Some(out) =
            run_cmd_stdout("/usr/sbin/sysctl", &args).or_else(|| run_cmd_stdout("sysctl", &args))
        {
            let mut lines = out.lines().map(str::trim);
            let brand = lines.next().unwrap_or("Apple Silicon").to_owned();
            let mem_bytes = lines
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or_else(|| u64::from(fallback_total_ram_mib) * 1_048_576);
            let cores = lines
                .next()
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(fallback_cores);
            let total_ram_mib =
                u32::try_from(mem_bytes / 1_048_576).unwrap_or(fallback_total_ram_mib);
            let is_apple = brand.to_ascii_lowercase().contains("apple");
            let (accelerator, unified_memory, bandwidth_gb_s) = if is_apple {
                (
                    AcceleratorKind::AppleSilicon,
                    true,
                    infer_apple_silicon_bandwidth_gb_s(&brand, total_ram_mib),
                )
            } else {
                (AcceleratorKind::CpuOnly, false, 50.0)
            };
            let (active_build_budget_mib, idle_budget_mib) =
                compute_hardware_budgets(total_ram_mib, None, unified_memory);
            return HardwareProfile {
                chip_name: brand,
                accelerator,
                unified_memory,
                total_ram_mib,
                vram_mib: if unified_memory {
                    Some(total_ram_mib)
                } else {
                    None
                },
                cpu_cores: cores,
                bandwidth_gb_s,
                active_build_budget_mib,
                idle_budget_mib,
            };
        }
        let (active_build_budget_mib, idle_budget_mib) =
            compute_hardware_budgets(fallback_total_ram_mib, None, true);
        HardwareProfile {
            chip_name: "macOS (sysctl unavailable)".to_owned(),
            accelerator: AcceleratorKind::AppleSilicon,
            unified_memory: true,
            total_ram_mib: fallback_total_ram_mib,
            vram_mib: Some(fallback_total_ram_mib),
            cpu_cores: fallback_cores,
            bandwidth_gb_s: DEFAULT_BANDWIDTH_GB_S,
            active_build_budget_mib,
            idle_budget_mib,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let total_ram_mib = probed_total_ram_mib
            .or_else(|| {
                read_bounded_utf8(Path::new("/proc/meminfo"), MAX_PROC_MEMINFO_BYTES)
                    .and_then(|s| parse_proc_meminfo_total_mib(&s))
            })
            .unwrap_or(fallback_total_ram_mib);
        if let Some(csv) = run_cmd_stdout(
            "nvidia-smi",
            &[
                "--query-gpu=name,memory.total",
                "--format=csv,noheader,nounits",
            ],
        ) && let Some((name, vram_mib)) = parse_nvidia_smi_csv(&csv)
        {
            let bw = infer_nvidia_bandwidth_gb_s(&name, vram_mib);
            let (active_build_budget_mib, idle_budget_mib) =
                compute_hardware_budgets(total_ram_mib, Some(vram_mib), false);
            return HardwareProfile {
                chip_name: name,
                accelerator: AcceleratorKind::NvidiaCuda,
                unified_memory: false,
                total_ram_mib,
                vram_mib: Some(vram_mib),
                cpu_cores: fallback_cores,
                bandwidth_gb_s: bw,
                active_build_budget_mib,
                idle_budget_mib,
            };
        }
        if let Some(csv) = run_cmd_stdout("rocm-smi", &["--showmeminfo", "vram", "--csv"])
            && let Some((name, vram_mib)) = parse_rocm_smi_csv(&csv)
        {
            let bw = infer_amd_bandwidth_gb_s(&name, vram_mib);
            let (active_build_budget_mib, idle_budget_mib) =
                compute_hardware_budgets(total_ram_mib, Some(vram_mib), false);
            return HardwareProfile {
                chip_name: name,
                accelerator: AcceleratorKind::AmdRocm,
                unified_memory: false,
                total_ram_mib,
                vram_mib: Some(vram_mib),
                cpu_cores: fallback_cores,
                bandwidth_gb_s: bw,
                active_build_budget_mib,
                idle_budget_mib,
            };
        }
        let (active_build_budget_mib, idle_budget_mib) =
            compute_hardware_budgets(total_ram_mib, None, false);
        HardwareProfile {
            chip_name: "Linux CPU".to_owned(),
            accelerator: AcceleratorKind::CpuOnly,
            unified_memory: false,
            total_ram_mib,
            vram_mib: None,
            cpu_cores: fallback_cores,
            bandwidth_gb_s: 50.0,
            active_build_budget_mib,
            idle_budget_mib,
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        if let Some(csv) = run_cmd_stdout(
            "nvidia-smi",
            &[
                "--query-gpu=name,memory.total",
                "--format=csv,noheader,nounits",
            ],
        ) && let Some((name, vram_mib)) = parse_nvidia_smi_csv(&csv)
        {
            let bw = infer_nvidia_bandwidth_gb_s(&name, vram_mib);
            let (active_build_budget_mib, idle_budget_mib) =
                compute_hardware_budgets(fallback_total_ram_mib, Some(vram_mib), false);
            return HardwareProfile {
                chip_name: name,
                accelerator: AcceleratorKind::NvidiaCuda,
                unified_memory: false,
                total_ram_mib: fallback_total_ram_mib,
                vram_mib: Some(vram_mib),
                cpu_cores: fallback_cores,
                bandwidth_gb_s: bw,
                active_build_budget_mib,
                idle_budget_mib,
            };
        }
        let (active_build_budget_mib, idle_budget_mib) =
            compute_hardware_budgets(fallback_total_ram_mib, None, false);
        HardwareProfile {
            chip_name: "CPU".to_owned(),
            accelerator: AcceleratorKind::CpuOnly,
            unified_memory: false,
            total_ram_mib: fallback_total_ram_mib,
            vram_mib: None,
            cpu_cores: fallback_cores,
            bandwidth_gb_s: 50.0,
            active_build_budget_mib,
            idle_budget_mib,
        }
    }
}

fn classify_recommend_verdict(total_mib: u32, budget_mib: u32) -> FitVerdict {
    let total = u128::from(total_mib);
    let budget = u128::from(budget_mib);
    if total.saturating_mul(100) <= budget.saturating_mul(85) {
        FitVerdict::FitsComfortably
    } else if total <= budget {
        FitVerdict::FitsTight
    } else {
        FitVerdict::TooLarge
    }
}

fn spec_footprint_mib_with_kv_quant(
    spec: &LocalModelSpec,
    quant: QuantLevel,
    ctx_tokens: u32,
    kv_quant: KvQuantMode,
) -> (u32, u32, u32, u32) {
    let weight_bytes = (spec.total_params_b * 1_000_000_000.0 * quant.bytes_per_param()).max(0.0);
    let weights_mib = (weight_bytes / (ONE_MIB_U128 as f64)).ceil() as u32;
    let kv_bytes = kv_quant
        .kv_bytes_per_token(spec.layers, spec.kv_heads, spec.head_dim)
        .saturating_mul(u128::from(ctx_tokens));
    let kv_mib = u32::try_from(kv_bytes.div_ceil(ONE_MIB_U128)).unwrap_or(u32::MAX);
    let overhead_mib = if spec.is_moe {
        MOE_OVERHEAD_MIB
    } else {
        DENSE_OVERHEAD_MIB
    };
    let total_mib = weights_mib
        .saturating_add(kv_mib)
        .saturating_add(overhead_mib);
    (weights_mib, kv_mib, overhead_mib, total_mib)
}

fn clamp_score(v: f64) -> u8 {
    v.round().clamp(0.0, 100.0) as u8
}

/// Scores and ranks [`LOCAL_MODEL_CATALOG`] entries for `hw`, `use_case`, and context size.
pub fn recommend_models(
    hw: &HardwareProfile,
    use_case: UseCase,
    ctx_tokens: u32,
    budget_override_mib: Option<u32>,
    idle: bool,
    limit: usize,
) -> Vec<ModelRecommendation> {
    recommend_models_with_kv_quant(
        hw,
        use_case,
        ctx_tokens,
        budget_override_mib,
        idle,
        limit,
        KvQuantMode::F16,
    )
}

/// Scores and ranks [`LOCAL_MODEL_CATALOG`] entries using an explicit [`KvQuantMode`].
pub fn recommend_models_with_kv_quant(
    hw: &HardwareProfile,
    use_case: UseCase,
    ctx_tokens: u32,
    budget_override_mib: Option<u32>,
    idle: bool,
    limit: usize,
    kv_quant: KvQuantMode,
) -> Vec<ModelRecommendation> {
    let budget_mib = budget_override_mib.unwrap_or(if idle {
        hw.idle_budget_mib
    } else {
        hw.active_build_budget_mib
    });
    if budget_mib == 0 || limit == 0 {
        return Vec::new();
    }

    let mut recs = Vec::new();
    for spec in LOCAL_MODEL_CATALOG {
        if use_case == UseCase::EditPredict && !spec.supports_fim {
            continue;
        }
        let effective_ctx = ctx_tokens.max(512).min(spec.max_ctx);

        let mut preferred_comfort = None;
        let mut fallback_fit = None;
        for &quant in QUANT_LADDER {
            let (w, kv, oh, total) =
                spec_footprint_mib_with_kv_quant(spec, quant, effective_ctx, kv_quant);
            let verdict = classify_recommend_verdict(total, budget_mib);
            if preferred_comfort.is_none()
                && matches!(
                    quant,
                    QuantLevel::Q8_0 | QuantLevel::Q6K | QuantLevel::Q5KM | QuantLevel::Q4KM
                )
                && verdict == FitVerdict::FitsComfortably
            {
                preferred_comfort = Some((quant, w, kv, oh, total, verdict));
            }
            if fallback_fit.is_none() && total <= budget_mib {
                fallback_fit = Some((quant, w, kv, oh, total, verdict));
            }
        }
        let Some((quant, weights_mib, kv_cache_mib, overhead_mib, total_mib, verdict)) =
            preferred_comfort.or(fallback_fit)
        else {
            continue;
        };

        // MoE speed depends on active parameters per token, while memory uses total parameters.
        let active_bytes =
            (spec.active_params_b * 1_000_000_000.0 * quant.bytes_per_param()).max(1.0) as u64;
        let estimated_tok_per_s =
            estimate_tok_per_s(active_bytes, hw.bandwidth_gb_s).unwrap_or(0.0);

        let util = (total_mib as f64) / (budget_mib as f64);
        let memory_fit = clamp_score(if verdict == FitVerdict::FitsComfortably {
            90.0 + (1.0 - (util - 0.65).abs()).clamp(0.0, 1.0) * 10.0
        } else {
            65.0 + (1.0 - util).clamp(0.0, 0.15) * 100.0
        });

        let speed_target = if use_case == UseCase::EditPredict {
            60.0
        } else {
            45.0
        };
        let speed = clamp_score((estimated_tok_per_s / speed_target) * 100.0);

        let base_quality = f64::from(match use_case {
            UseCase::Coding | UseCase::EditPredict => spec.quality_coding,
            UseCase::General => spec.quality_general,
            UseCase::Reasoning => spec.quality_reasoning,
        });
        let quality = clamp_score(base_quality - quant.quality_penalty());

        let context = clamp_score(((effective_ctx as f64) / (ctx_tokens.max(512) as f64)) * 100.0);

        let (wq, ws, wm, wc) = match use_case {
            UseCase::EditPredict => (0.25, 0.45, 0.20, 0.10),
            UseCase::Coding => (0.40, 0.25, 0.20, 0.15),
            UseCase::Reasoning => (0.45, 0.20, 0.15, 0.20),
            UseCase::General => (0.35, 0.25, 0.25, 0.15),
        };
        let total_score = clamp_score(
            f64::from(quality) * wq
                + f64::from(speed) * ws
                + f64::from(memory_fit) * wm
                + f64::from(context) * wc,
        );

        recs.push(ModelRecommendation {
            model_id: spec.id.to_owned(),
            family: spec.family.to_owned(),
            license: spec.license.to_owned(),
            is_moe: spec.is_moe,
            total_params_b: spec.total_params_b,
            active_params_b: spec.active_params_b,
            selected_quant: quant.label().to_owned(),
            ctx_tokens: effective_ctx,
            weights_mib,
            kv_cache_mib,
            overhead_mib,
            total_mib,
            budget_mib,
            verdict,
            estimated_tok_per_s,
            score: ScoreBreakdown {
                total: total_score,
                memory_fit,
                speed,
                quality,
                context,
            },
        });
    }

    recs.sort_by(|a, b| {
        Reverse(a.score.total)
            .cmp(&Reverse(b.score.total))
            .then_with(|| Reverse(a.score.quality).cmp(&Reverse(b.score.quality)))
            .then_with(|| a.model_id.cmp(&b.model_id))
    });
    recs.truncate(limit);
    recs
}

/// Loads `cal_path`, upserts one observed measurement for `model_path`, and saves atomically.
pub fn record_calibration(
    cal_path: &Path,
    model_path: &Path,
    device: &str,
    ctx_tokens: u32,
    observed_peak_rss_mib: u32,
    observed_decode_tok_per_s: Option<f64>,
    observed_ttft_ms: Option<f64>,
) -> Result<CalibrationRecord, LlmError> {
    record_calibration_with_kv_quant(
        cal_path,
        model_path,
        device,
        ctx_tokens,
        observed_peak_rss_mib,
        observed_decode_tok_per_s,
        observed_ttft_ms,
        None,
    )
}

/// Loads `cal_path`, upserts one observed measurement with an optional explicit `kv_quant` tag.
#[allow(clippy::too_many_arguments)]
pub fn record_calibration_with_kv_quant(
    cal_path: &Path,
    model_path: &Path,
    device: &str,
    ctx_tokens: u32,
    observed_peak_rss_mib: u32,
    observed_decode_tok_per_s: Option<f64>,
    observed_ttft_ms: Option<f64>,
    kv_quant_override: Option<&str>,
) -> Result<CalibrationRecord, LlmError> {
    validate_calibration_path(model_path)?;
    if device.trim().is_empty() || device.len() > 64 || has_control_or_bidi(device) {
        return Err(LlmError::TransportFailed {
            detail: "calibration device must be 1..=64 bytes without control or bidi characters"
                .to_owned(),
        });
    }
    if ctx_tokens == 0 {
        return Err(LlmError::TransportFailed {
            detail: "calibration ctx_tokens must be greater than zero".to_owned(),
        });
    }
    let meta = std::fs::symlink_metadata(model_path).map_err(|e| LlmError::TransportFailed {
        detail: format!("stat model {}: {e}", model_path.display()),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(LlmError::TransportFailed {
            detail: format!(
                "model {} must be a regular non-symlink file",
                model_path.display()
            ),
        });
    }
    let key = model_key(model_path, meta.len());
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let kv_quant: String = if let Some(raw) = kv_quant_override {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 32 || has_control_or_bidi(trimmed) {
            return Err(LlmError::TransportFailed {
                detail:
                    "calibration kv_quant must be 1..=32 bytes without control or bidi characters"
                        .to_owned(),
            });
        }
        trimmed.to_ascii_uppercase()
    } else if std::env::var("SRX_LLM_LOCAL_KV_QUANT")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("q8_0") || v.eq_ignore_ascii_case("q8"))
    {
        "Q8_0".to_owned()
    } else if device.eq_ignore_ascii_case("metal") {
        "F16".to_owned()
    } else {
        "F32".to_owned()
    };
    let engine_profile = if std::env::var("SRX_LLM_LOCAL_KV_BACKEND")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("legacy"))
    {
        "legacy"
    } else {
        "native"
    };
    let rec = CalibrationRecord {
        model_key: key,
        device: device.to_ascii_lowercase(),
        ctx_tokens,
        observed_peak_rss_mib,
        observed_decode_tok_per_s: observed_decode_tok_per_s.filter(|v| v.is_finite() && *v > 0.0),
        observed_ttft_ms: observed_ttft_ms.filter(|v| v.is_finite() && *v >= 0.0),
        kv_quant: Some(kv_quant),
        engine_profile: Some(engine_profile.to_owned()),
        updated_unix_s: now_s,
    };
    let mut store = CalibrationStore::load(cal_path)?;
    store.upsert(rec.clone());
    store.save(cal_path)?;
    Ok(rec)
}

fn open_regular_nofollow_readonly(path: &Path, label: &str) -> Result<File, LlmError> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, openat};
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = path.file_name().ok_or_else(|| LlmError::TransportFailed {
            detail: format!("{label} path missing file name"),
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("open {label} dir {}: {e}", parent.display()),
        })?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("open {label} {}: {e}", path.display()),
        })?;
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|e| LlmError::TransportFailed {
            detail: format!("open {label} {}: {e}", path.display()),
        })
    }
}

fn open_calibration_nofollow(path: &Path) -> Result<File, LlmError> {
    open_regular_nofollow_readonly(path, "calibration")
}

pub(crate) use srx_proto::is_invisible_or_control as is_unsafe_model_path_char;

/// Opens a regular non-symlink file read-only with `O_NOFOLLOW | O_NONBLOCK` and `fstat` identity checks.
pub fn open_verified_regular_readonly(
    path: &Path,
    label: &str,
) -> Result<(File, std::fs::Metadata), LlmError> {
    if path.as_os_str().is_empty() {
        return Err(LlmError::TransportFailed {
            detail: format!("{label} path must not be empty"),
        });
    }
    if path
        .to_string_lossy()
        .chars()
        .any(is_unsafe_model_path_char)
    {
        return Err(LlmError::TransportFailed {
            detail: format!(
                "{label} path contains control, BiDi override, or invisible characters"
            ),
        });
    }
    let link_meta = std::fs::symlink_metadata(path).map_err(|e| LlmError::TransportFailed {
        detail: format!("stat {label} {}: {e}", path.display()),
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(LlmError::TransportFailed {
            detail: format!(
                "{label} {} must be a regular non-symlink file",
                path.display()
            ),
        });
    }
    let file = open_regular_nofollow_readonly(path, label)?;
    let file_meta = file.metadata().map_err(|e| LlmError::TransportFailed {
        detail: format!("metadata {label} {}: {e}", path.display()),
    })?;
    if !file_meta.file_type().is_file() {
        return Err(LlmError::TransportFailed {
            detail: format!("opened {label} {} is not a regular file", path.display()),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (file_meta.dev(), file_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            return Err(LlmError::TransportFailed {
                detail: format!("{label} {} changed between stat and open", path.display()),
            });
        }
    }
    Ok((file, file_meta))
}

/// Maps standard GGML `LLAMA_FTYPE` IDs to human-readable quantization labels.
pub fn quant_label(file_type: u32) -> &'static str {
    match file_type {
        0 => "F32",
        1 => "F16",
        2 => "Q4_0",
        3 => "Q4_1",
        7 => "Q8_0",
        8 => "Q5_0",
        9 => "Q5_1",
        10 => "Q2_K",
        11 => "Q3_K_S",
        12 => "Q3_K_M",
        13 => "Q3_K_L",
        14 => "Q4_K_S",
        15 => "Q4_K_M",
        16 => "Q5_K_S",
        17 => "Q5_K_M",
        18 => "Q6_K",
        19 => "IQ2_XXS",
        20 => "IQ2_XS",
        21 => "Q2_K_S",
        22 => "IQ3_XS",
        23 => "IQ3_XXS",
        24 => "IQ1_S",
        25 => "IQ4_NL",
        26 => "IQ3_S",
        27 => "IQ3_M",
        28 => "IQ2_S",
        29 => "IQ2_M",
        30 => "IQ4_XS",
        31 => "IQ1_M",
        32 => "BF16",
        _ => "unknown",
    }
}

/// Parses a GGUF v2/v3 file header safely without loading weights or large tokenizer arrays.
pub fn parse_gguf_header(path: &Path) -> Result<GgufHeaderSummary, LlmError> {
    let (file, file_meta) = open_verified_regular_readonly(path, "gguf")?;
    let file_size_bytes = file_meta.len();
    let mut reader = BufReader::new(file);

    let mut magic = [0u8; 4];
    read_exact_err(&mut reader, &mut magic, "gguf magic")?;
    if &magic != GGUF_MAGIC {
        return Err(LlmError::TransportFailed {
            detail: "file is missing 4-byte GGUF magic".to_owned(),
        });
    }
    let version = read_u32(&mut reader, "gguf version")?;
    if !(2..=3).contains(&version) {
        return Err(LlmError::TransportFailed {
            detail: format!("unsupported gguf version {version} (expected 2 or 3)"),
        });
    }
    let tensor_count = read_u64(&mut reader, "gguf tensor_count")?;
    if tensor_count > MAX_TENSOR_COUNT {
        return Err(LlmError::TransportFailed {
            detail: format!("gguf tensor_count {tensor_count} exceeds cap {MAX_TENSOR_COUNT}"),
        });
    }
    let kv_count = read_u64(&mut reader, "gguf kv_count")?;
    if kv_count > MAX_KV_COUNT {
        return Err(LlmError::TransportFailed {
            detail: format!("gguf kv_count {kv_count} exceeds cap {MAX_KV_COUNT}"),
        });
    }

    let mut architecture: Option<String> = None;
    let mut name: Option<String> = None;
    let mut file_type: Option<u32> = None;
    let mut arch_fields: Vec<(String, u32)> = Vec::new();
    let mut arch_bool_arrays: Vec<(String, Vec<bool>)> = Vec::new();

    for _ in 0..kv_count {
        let key = read_string(&mut reader, MAX_KEY_BYTES, "gguf metadata key")?;
        let vtype = read_u32(&mut reader, "gguf metadata value type")?;
        if key == "general.architecture" && vtype == 8 {
            let val = read_string(&mut reader, MAX_KEY_BYTES, "general.architecture")?;
            architecture = Some(val.to_ascii_lowercase());
        } else if key == "general.name" && vtype == 8 {
            let val = read_string(&mut reader, MAX_KEY_BYTES, "general.name")?;
            name = Some(val);
        } else if key == "general.file_type" {
            if let Some(ft) = read_int_as_u32(&mut reader, vtype)? {
                file_type = Some(ft);
            } else {
                skip_value(&mut reader, vtype, 0)?;
            }
        } else if key.ends_with(".attention.sliding_window_pattern") && vtype == 9 {
            if let Some(arr) = read_bool_array_if_bool(&mut reader)? {
                arch_bool_arrays.push((key, arr));
            }
        } else if is_interesting_arch_suffix(&key) {
            if let Some(n) = read_int_as_u32(&mut reader, vtype)? {
                arch_fields.push((key, n));
            } else {
                skip_value(&mut reader, vtype, 0)?;
            }
        } else {
            skip_value(&mut reader, vtype, 0)?;
        }
    }

    let arch = architecture.unwrap_or_else(|| "unknown".to_owned());
    let find_arch_u32 = |suffix: &str| -> Option<u32> {
        let full = format!("{arch}.{suffix}");
        arch_fields
            .iter()
            .find(|(k, _)| *k == full)
            .map(|(_, v)| *v)
            .or_else(|| {
                arch_fields
                    .iter()
                    .find(|(k, _)| k.ends_with(&format!(".{suffix}")))
                    .map(|(_, v)| *v)
            })
    };

    let raw_block_count = find_arch_u32("block_count");
    let block_count = if arch == "nanbeige" {
        let loops = find_arch_u32("num_loops").unwrap_or(1).max(1);
        raw_block_count.map(|b| b.saturating_mul(loops))
    } else if matches!(arch.as_str(), "hy_v3" | "mimo2" | "step35") {
        let nextn = find_arch_u32("nextn_predict_layers").unwrap_or(0);
        raw_block_count.map(|b| if nextn < b { b - nextn } else { b })
    } else {
        raw_block_count
    };
    let embedding_length = find_arch_u32("embedding_length");
    let head_count = find_arch_u32("attention.head_count");
    let head_count_kv = find_arch_u32("attention.head_count_kv");
    let key_length = find_arch_u32("attention.key_length");
    let context_length = find_arch_u32("context_length");
    let expert_count = find_arch_u32("expert_count");
    let expert_used_count = find_arch_u32("expert_used_count");
    let sliding_window = find_arch_u32("attention.sliding_window").filter(|&v| v > 0);
    let sliding_window_pattern = find_arch_u32("attention.sliding_window_pattern")
        .or_else(|| find_arch_u32("attention.sliding_window_type"))
        .filter(|&v| v > 0);
    let swa_bool_full = format!("{arch}.attention.sliding_window_pattern");
    let sliding_window_layers = arch_bool_arrays
        .iter()
        .find(|(k, _)| *k == swa_bool_full)
        .map(|(_, v)| v.clone())
        .or_else(|| {
            arch_bool_arrays
                .iter()
                .find(|(k, _)| k.ends_with(".attention.sliding_window_pattern"))
                .map(|(_, v)| v.clone())
        });

    let q_label = file_type.map_or("unknown", quant_label).to_owned();
    Ok(GgufHeaderSummary {
        version,
        tensor_count,
        file_size_bytes,
        architecture: arch,
        name,
        file_type,
        quant_label: q_label,
        block_count,
        embedding_length,
        head_count,
        head_count_kv,
        key_length,
        context_length,
        expert_count,
        expert_used_count,
        sliding_window,
        sliding_window_pattern,
        sliding_window_layers,
    })
}

/// Computes the canonical `sharbh/spec-tok/v1` SHA-256 digest of a GGUF tokenizer
/// directly from file metadata without loading model weights.
pub fn gguf_header_tokenizer_sha256(path: &Path) -> Result<[u8; 32], LlmError> {
    use sha2::{Digest, Sha256};

    const MAX_TOKENIZER_ENTRIES: u64 = 512_000;
    const MAX_TOKEN_STR_BYTES: u64 = 4_096;
    const MAX_TOKENIZER_TOTAL_BYTES: usize = 32 * 1024 * 1024;

    let read_string_array = |r: &mut BufReader<std::fs::File>,
                             label: &str|
     -> Result<Vec<String>, LlmError> {
        let elem_type = read_u32(r, label)?;
        let count = read_u64(r, label)?;
        if count == 0 {
            return Ok(Vec::new());
        }
        if elem_type != 8 {
            return Err(LlmError::TransportFailed {
                detail: format!("{label} must be a string array (type 8), got {elem_type}"),
            });
        }
        if count > MAX_TOKENIZER_ENTRIES {
            return Err(LlmError::TransportFailed {
                detail: format!("{label} entry count {count} exceeds cap {MAX_TOKENIZER_ENTRIES}"),
            });
        }
        let mut out = Vec::with_capacity((count as usize).min(4_096));
        let mut total_bytes: usize = 0;
        for _ in 0..count {
            let s = read_string(r, MAX_TOKEN_STR_BYTES, label)?;
            total_bytes = total_bytes.saturating_add(s.len());
            if total_bytes > MAX_TOKENIZER_TOTAL_BYTES {
                return Err(LlmError::TransportFailed {
                    detail: format!("{label} exceeds {MAX_TOKENIZER_TOTAL_BYTES} bytes"),
                });
            }
            out.push(s);
        }
        Ok(out)
    };

    let (file, _) = open_verified_regular_readonly(path, "gguf")?;
    let mut reader = BufReader::new(file);
    let mut magic = [0u8; 4];
    read_exact_err(&mut reader, &mut magic, "gguf magic")?;
    if &magic != GGUF_MAGIC {
        return Err(LlmError::TransportFailed {
            detail: "file is missing 4-byte GGUF magic".to_owned(),
        });
    }
    let version = read_u32(&mut reader, "gguf version")?;
    if !(2..=3).contains(&version) {
        return Err(LlmError::TransportFailed {
            detail: format!("unsupported gguf version {version} (expected 2 or 3)"),
        });
    }
    let tensor_count = read_u64(&mut reader, "gguf tensor_count")?;
    if tensor_count > MAX_TENSOR_COUNT {
        return Err(LlmError::TransportFailed {
            detail: format!("gguf tensor_count {tensor_count} exceeds cap {MAX_TENSOR_COUNT}"),
        });
    }
    let kv_count = read_u64(&mut reader, "gguf kv_count")?;
    if kv_count > MAX_KV_COUNT {
        return Err(LlmError::TransportFailed {
            detail: format!("gguf kv_count {kv_count} exceeds cap {MAX_KV_COUNT}"),
        });
    }

    let mut tok_model: Option<String> = None;
    let mut tok_tokens: Option<Vec<String>> = None;
    let mut tok_merges: Option<Vec<String>> = None;
    let mut bos_id: Option<u32> = None;
    let mut eos_id: Option<u32> = None;

    for _ in 0..kv_count {
        let key = read_string(&mut reader, MAX_KEY_BYTES, "gguf metadata key")?;
        let vtype = read_u32(&mut reader, "gguf metadata value type")?;
        match key.as_str() {
            "tokenizer.ggml.model" if vtype == 8 => {
                if tok_model.is_some() {
                    return Err(LlmError::TransportFailed {
                        detail: "duplicate gguf key tokenizer.ggml.model".to_owned(),
                    });
                }
                tok_model = Some(read_string(
                    &mut reader,
                    MAX_KEY_BYTES,
                    "tokenizer.ggml.model",
                )?);
            }
            "tokenizer.ggml.tokens" if vtype == 9 => {
                if tok_tokens.is_some() {
                    return Err(LlmError::TransportFailed {
                        detail: "duplicate gguf key tokenizer.ggml.tokens".to_owned(),
                    });
                }
                tok_tokens = Some(read_string_array(&mut reader, "tokenizer.ggml.tokens")?);
            }
            "tokenizer.ggml.merges" if vtype == 9 => {
                if tok_merges.is_some() {
                    return Err(LlmError::TransportFailed {
                        detail: "duplicate gguf key tokenizer.ggml.merges".to_owned(),
                    });
                }
                tok_merges = Some(read_string_array(&mut reader, "tokenizer.ggml.merges")?);
            }
            "tokenizer.ggml.bos_token_id" => {
                if bos_id.is_some() {
                    return Err(LlmError::TransportFailed {
                        detail: "duplicate gguf key tokenizer.ggml.bos_token_id".to_owned(),
                    });
                }
                if let Some(v) = read_int_as_u32(&mut reader, vtype)? {
                    bos_id = Some(v);
                } else {
                    skip_value(&mut reader, vtype, 0)?;
                }
            }
            "tokenizer.ggml.eos_token_id" => {
                if eos_id.is_some() {
                    return Err(LlmError::TransportFailed {
                        detail: "duplicate gguf key tokenizer.ggml.eos_token_id".to_owned(),
                    });
                }
                if let Some(v) = read_int_as_u32(&mut reader, vtype)? {
                    eos_id = Some(v);
                } else {
                    skip_value(&mut reader, vtype, 0)?;
                }
            }
            _ => skip_value(&mut reader, vtype, 0)?,
        }
    }

    let tokens = tok_tokens.ok_or_else(|| LlmError::TransportFailed {
        detail: "gguf metadata is missing tokenizer.ggml.tokens".to_owned(),
    })?;
    if tokens.is_empty() {
        return Err(LlmError::TransportFailed {
            detail: "gguf tokenizer.ggml.tokens must not be empty".to_owned(),
        });
    }

    let mut hasher = Sha256::new();
    hasher.update(b"sharbh/spec-tok/v1\0");
    let hash_str = |h: &mut Sha256, s: &str| {
        h.update((s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    if let Some(ref model) = tok_model {
        hash_str(&mut hasher, model);
    }
    hasher.update((tokens.len() as u64).to_le_bytes());
    for tok in &tokens {
        hash_str(&mut hasher, tok);
    }
    if let Some(ref merges) = tok_merges {
        hasher.update((merges.len() as u64).to_le_bytes());
        for merge in merges {
            hash_str(&mut hasher, merge);
        }
    }
    if let Some(bos) = bos_id {
        hasher.update(b"bos\0");
        hasher.update(bos.to_le_bytes());
    }
    if let Some(eos) = eos_id {
        hasher.update(b"eos\0");
        hasher.update(eos.to_le_bytes());
    }
    Ok(hasher.finalize().into())
}

/// Computes memory footprint and verdict from a parsed [`GgufHeaderSummary`].
pub fn predict_fit_from_summary(
    summary: &GgufHeaderSummary,
    ctx_tokens: u32,
    budget_mib: u32,
) -> FitEstimate {
    predict_fit_from_summary_with_kv_quant(summary, ctx_tokens, budget_mib, KvQuantMode::F16)
}

/// Computes a [`FitEstimate`] from `summary` using an explicit [`KvQuantMode`].
pub fn predict_fit_from_summary_with_kv_quant(
    summary: &GgufHeaderSummary,
    ctx_tokens: u32,
    budget_mib: u32,
    kv_quant: KvQuantMode,
) -> FitEstimate {
    let (weights_mib, kv_cache_mib, overhead_mib, total_mib, used_header_kv_formula) =
        compute_footprint_with_kv_quant(summary, ctx_tokens, kv_quant);
    let verdict = classify_verdict(total_mib, budget_mib);

    let max_ctx_cap = summary.context_length.filter(|&c| c > 0);
    let mut recommended_max_ctx = None;
    for &candidate in CTX_LADDER {
        let effective = max_ctx_cap.map_or(candidate, |cap| candidate.min(cap));
        let (_, _, _, cand_total, _) =
            compute_footprint_with_kv_quant(summary, effective, kv_quant);
        if cand_total <= budget_mib {
            recommended_max_ctx = Some(match recommended_max_ctx {
                Some(prev) if prev >= effective => prev,
                _ => effective,
            });
        }
    }

    FitEstimate {
        architecture: summary.architecture.clone(),
        quant_label: summary.quant_label.clone(),
        file_size_bytes: summary.file_size_bytes,
        ctx_tokens,
        budget_mib,
        weights_mib,
        kv_cache_mib,
        overhead_mib,
        total_mib,
        used_header_kv_formula,
        recommended_max_ctx,
        verdict,
        estimated_tok_per_s: estimate_tok_per_s(
            effective_active_weight_bytes(summary),
            DEFAULT_BANDWIDTH_GB_S,
        ),
        calibrated_rss_mib: None,
        calibrated_device: None,
        kv_quant: (kv_quant != KvQuantMode::F16).then(|| kv_quant.as_str().to_owned()),
    }
}

/// Parses `path` and computes a [`FitEstimate`] for `ctx_tokens` against `budget_mib`.
pub fn predict_fit(path: &Path, ctx_tokens: u32, budget_mib: u32) -> Result<FitEstimate, LlmError> {
    let summary = parse_gguf_header(path)?;
    Ok(predict_fit_from_summary(&summary, ctx_tokens, budget_mib))
}

/// Parses `path` and applies memory bandwidth and optional observed calibration overrides.
pub fn predict_fit_calibrated(
    path: &Path,
    ctx_tokens: u32,
    budget_mib: u32,
    bandwidth_gb_s: f64,
    device: Option<&str>,
    store: Option<&CalibrationStore>,
) -> Result<FitEstimate, LlmError> {
    predict_fit_calibrated_with_kv_quant(
        path,
        ctx_tokens,
        budget_mib,
        bandwidth_gb_s,
        device,
        KvQuantMode::F16,
        store,
    )
}

/// Parses `path` and applies [`KvQuantMode`], memory bandwidth, and matching calibration records.
pub fn predict_fit_calibrated_with_kv_quant(
    path: &Path,
    ctx_tokens: u32,
    budget_mib: u32,
    bandwidth_gb_s: f64,
    device: Option<&str>,
    kv_quant: KvQuantMode,
    store: Option<&CalibrationStore>,
) -> Result<FitEstimate, LlmError> {
    let summary = parse_gguf_header(path)?;
    let mut est =
        predict_fit_from_summary_with_kv_quant(&summary, ctx_tokens, budget_mib, kv_quant);
    est.estimated_tok_per_s =
        estimate_tok_per_s(effective_active_weight_bytes(&summary), bandwidth_gb_s);
    if let Some(cal) = store {
        let key = model_key(path, summary.file_size_bytes);
        if let Some(rec) = cal.find_for_kv_quant(&key, device, ctx_tokens, kv_quant) {
            est.calibrated_rss_mib = Some(rec.observed_peak_rss_mib);
            est.calibrated_device = Some(rec.device.clone());
            // Fail-safe upper bound: never under-report observed peak RSS.
            est.total_mib = est.total_mib.max(rec.observed_peak_rss_mib);
            est.verdict = classify_verdict(est.total_mib, budget_mib);
            est.estimated_tok_per_s = rec.observed_decode_tok_per_s.or(est.estimated_tok_per_s);
        }
    }
    Ok(est)
}

fn effective_active_weight_bytes(summary: &GgufHeaderSummary) -> u64 {
    if let (Some(total), Some(used)) = (summary.expert_count, summary.expert_used_count)
        && total > 1
        && used > 0
        && used < total
    {
        // Reserve ~10% for shared embeddings, attention, norms, and router weights.
        let active_ratio = 0.10 + 0.90 * (f64::from(used) / f64::from(total));
        return ((summary.file_size_bytes as f64) * active_ratio)
            .ceil()
            .max(1.0) as u64;
    }
    summary.file_size_bytes
}

/// Computes aggregate `(layer * tokens)` across sliding-window and global attention layers.
pub fn effective_kv_layer_tokens(
    summary: &GgufHeaderSummary,
    blocks: u32,
    ctx_tokens: u32,
) -> u128 {
    effective_kv_layer_tokens_for_range(summary, 0, blocks, ctx_tokens)
}

/// Computes aggregate `(layer * tokens)` over `[start_layer..end_layer)` using global layer indices.
pub fn effective_kv_layer_tokens_for_range(
    summary: &GgufHeaderSummary,
    start_layer: u32,
    end_layer: u32,
    ctx_tokens: u32,
) -> u128 {
    if start_layer >= end_layer {
        return 0;
    }
    if let Some(w) = summary.sliding_window.filter(|&v| v > 0) {
        let swa_cap = w
            .saturating_add(SWA_RING_SLACK_TOKENS as u32)
            .min(ctx_tokens);
        if let Some(ref layers) = summary.sliding_window_layers
            && !layers.is_empty()
        {
            let mut total = 0u128;
            for layer_idx in start_layer..end_layer {
                let is_sliding = layers.get(layer_idx as usize).copied().unwrap_or(false);
                total =
                    total.saturating_add(u128::from(if is_sliding { swa_cap } else { ctx_tokens }));
            }
            return total;
        }
        let pattern = summary
            .sliding_window_pattern
            .filter(|&p| p > 0)
            .or_else(|| (summary.architecture == "gemma3").then_some(6))
            .or_else(|| {
                matches!(
                    summary.architecture.as_str(),
                    "olmo2"
                        | "exaone4"
                        | "exaone-moe"
                        | "cohere2"
                        | "llama4"
                        | "mellum"
                        | "afmoe"
                        | "smallthinker"
                        | "cohere2moe"
                        | "ergo"
                        | "muse-glimmer"
                        | "laguna"
                )
                .then_some(4)
            })
            .or_else(|| (summary.architecture == "gpt-oss").then_some(2))
            .or_else(|| (summary.architecture == "ricursive").then_some(5))
            .or_else(|| (summary.architecture == "plamo3").then_some(8));
        let dense_first = matches!(
            summary.architecture.as_str(),
            "smallthinker" | "cohere2moe" | "laguna"
        );
        let mut total = 0u128;
        for layer_idx in start_layer..end_layer {
            let is_sliding = pattern.is_none_or(|p| {
                if dense_first {
                    !layer_idx.is_multiple_of(p)
                } else {
                    !(layer_idx + 1).is_multiple_of(p)
                }
            });
            total = total.saturating_add(u128::from(if is_sliding { swa_cap } else { ctx_tokens }));
        }
        total
    } else {
        u128::from(end_layer - start_layer).saturating_mul(u128::from(ctx_tokens))
    }
}

fn compute_footprint_with_kv_quant(
    summary: &GgufHeaderSummary,
    ctx_tokens: u32,
    kv_quant: KvQuantMode,
) -> (u32, u32, u32, u32, bool) {
    if let (Some(blocks), Some(emb), Some(heads)) = (
        summary.block_count.filter(|&v| v > 0),
        summary.embedding_length.filter(|&v| v > 0),
        summary.head_count.filter(|&v| v > 0),
    ) && let Some(head_dim) = summary
        .key_length
        .filter(|&k| k > 0)
        .or_else(|| (emb / heads > 0).then_some(emb / heads))
    {
        let kv_heads = summary.head_count_kv.filter(|&k| k > 0).unwrap_or(heads);
        let eff_layer_tokens = effective_kv_layer_tokens(summary, blocks, ctx_tokens);
        let kv_bytes = kv_quant
            .kv_bytes_per_token(1, kv_heads, head_dim)
            .saturating_mul(eff_layer_tokens);
        let kv_mib = u32::try_from(kv_bytes.div_ceil(ONE_MIB_U128)).unwrap_or(u32::MAX);
        let weights_mib = u32::try_from(u128::from(summary.file_size_bytes).div_ceil(ONE_MIB_U128))
            .unwrap_or(u32::MAX);
        let overhead_mib = if summary.expert_count.unwrap_or(0) > 1 {
            MOE_OVERHEAD_MIB
        } else {
            DENSE_OVERHEAD_MIB
        };
        let total_mib = weights_mib
            .saturating_add(kv_mib)
            .saturating_add(overhead_mib);
        return (weights_mib, kv_mib, overhead_mib, total_mib, true);
    }

    let total_mib = estimate_model_mib(summary.file_size_bytes, ctx_tokens);
    let weights_mib = u32::try_from(u128::from(summary.file_size_bytes).div_ceil(ONE_MIB_U128))
        .unwrap_or(u32::MAX);
    let kv_mib =
        u32::try_from(u64::from(ctx_tokens.div_ceil(1_024)).saturating_mul(64)).unwrap_or(u32::MAX);
    let overhead_mib = total_mib.saturating_sub(weights_mib.saturating_add(kv_mib));
    (weights_mib, kv_mib, overhead_mib, total_mib, false)
}

fn classify_verdict(total_mib: u32, budget_mib: u32) -> FitVerdict {
    let total = u128::from(total_mib);
    let budget = u128::from(budget_mib);
    if total.saturating_mul(5) <= budget.saturating_mul(4) {
        FitVerdict::FitsComfortably
    } else if total <= budget {
        FitVerdict::FitsTight
    } else {
        FitVerdict::TooLarge
    }
}

fn is_interesting_arch_suffix(key: &str) -> bool {
    key.ends_with(".block_count")
        || key.ends_with(".embedding_length")
        || key.ends_with(".attention.head_count")
        || key.ends_with(".attention.head_count_kv")
        || key.ends_with(".attention.key_length")
        || key.ends_with(".attention.sliding_window")
        || key.ends_with(".attention.sliding_window_pattern")
        || key.ends_with(".attention.sliding_window_type")
        || key.ends_with(".context_length")
        || key.ends_with(".expert_count")
        || key.ends_with(".expert_used_count")
        || key.ends_with(".num_loops")
        || key.ends_with(".nextn_predict_layers")
}

fn read_exact_err<R: Read>(r: &mut R, buf: &mut [u8], label: &str) -> Result<(), LlmError> {
    r.read_exact(buf).map_err(|e| LlmError::TransportFailed {
        detail: format!("read {label}: {e}"),
    })
}

fn read_u32<R: Read>(r: &mut R, label: &str) -> Result<u32, LlmError> {
    let mut b = [0u8; 4];
    read_exact_err(r, &mut b, label)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64<R: Read>(r: &mut R, label: &str) -> Result<u64, LlmError> {
    let mut b = [0u8; 8];
    read_exact_err(r, &mut b, label)?;
    Ok(u64::from_le_bytes(b))
}

fn read_string<R: Read>(r: &mut R, cap: u64, label: &str) -> Result<String, LlmError> {
    let len = read_u64(r, label)?;
    if len > cap {
        return Err(LlmError::TransportFailed {
            detail: format!("{label} length {len} exceeds cap {cap}"),
        });
    }
    let len_usize = usize::try_from(len).map_err(|_| LlmError::TransportFailed {
        detail: format!("{label} length overflow"),
    })?;
    let mut buf = vec![0u8; len_usize];
    read_exact_err(r, &mut buf, label)?;
    String::from_utf8(buf).map_err(|e| LlmError::TransportFailed {
        detail: format!("invalid utf8 in {label}: {e}"),
    })
}

fn read_int_as_u32<R: Read>(r: &mut R, vtype: u32) -> Result<Option<u32>, LlmError> {
    match vtype {
        0 => {
            let mut b = [0u8; 1];
            read_exact_err(r, &mut b, "u8")?;
            Ok(Some(u32::from(b[0])))
        }
        1 => {
            let mut b = [0u8; 1];
            read_exact_err(r, &mut b, "i8")?;
            Ok(u32::try_from(b[0] as i8).ok())
        }
        2 => {
            let mut b = [0u8; 2];
            read_exact_err(r, &mut b, "u16")?;
            Ok(Some(u32::from(u16::from_le_bytes(b))))
        }
        3 => {
            let mut b = [0u8; 2];
            read_exact_err(r, &mut b, "i16")?;
            Ok(u32::try_from(i16::from_le_bytes(b)).ok())
        }
        4 => Ok(Some(read_u32(r, "u32")?)),
        5 => {
            let mut b = [0u8; 4];
            read_exact_err(r, &mut b, "i32")?;
            Ok(u32::try_from(i32::from_le_bytes(b)).ok())
        }
        10 => Ok(u32::try_from(read_u64(r, "u64")?).ok()),
        11 => {
            let mut b = [0u8; 8];
            read_exact_err(r, &mut b, "i64")?;
            Ok(u32::try_from(i64::from_le_bytes(b)).ok())
        }
        _ => Ok(None),
    }
}

fn read_bool_array_if_bool<R: Read + Seek>(r: &mut R) -> Result<Option<Vec<bool>>, LlmError> {
    const MAX_SWA_PATTERN_LEN: u64 = 4_096;
    let elem_type = read_u32(r, "array elem type")?;
    let count = read_u64(r, "array count")?;
    if count > MAX_ARRAY_LEN {
        return Err(LlmError::TransportFailed {
            detail: format!("gguf array length {count} exceeds cap {MAX_ARRAY_LEN}"),
        });
    }
    if elem_type == 7 && count > 0 && count <= MAX_SWA_PATTERN_LEN {
        let len = usize::try_from(count).map_err(|_| LlmError::TransportFailed {
            detail: "gguf bool array length overflow".to_owned(),
        })?;
        let mut raw = vec![0u8; len];
        read_exact_err(r, &mut raw, "bool array")?;
        return Ok(Some(raw.into_iter().map(|b| b != 0).collect()));
    }
    if let Some(sz) = fixed_scalar_bytes(elem_type) {
        let total = count
            .checked_mul(sz)
            .ok_or_else(|| LlmError::TransportFailed {
                detail: "gguf array byte length overflow".to_owned(),
            })?;
        skip_bytes(r, total, "array")?;
        return Ok(None);
    }
    for _ in 0..count {
        skip_value(r, elem_type, 1)?;
    }
    Ok(None)
}

fn fixed_scalar_bytes(vtype: u32) -> Option<u64> {
    match vtype {
        0 | 1 | 7 => Some(1), // u8, i8, bool
        2 | 3 => Some(2),     // u16, i16
        4..=6 => Some(4),     // u32, i32, f32
        10..=12 => Some(8),   // u64, i64, f64
        _ => None,
    }
}

fn skip_bytes<R: Read + Seek>(r: &mut R, len: u64, label: &str) -> Result<(), LlmError> {
    if len == 0 {
        return Ok(());
    }
    let delta = i64::try_from(len).map_err(|_| LlmError::TransportFailed {
        detail: format!("{label} skip overflow"),
    })?;
    r.seek(SeekFrom::Current(delta))
        .map(|_| ())
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("skip {label}: {e}"),
        })
}

fn skip_value<R: Read + Seek>(r: &mut R, vtype: u32, depth: u8) -> Result<(), LlmError> {
    if let Some(n) = fixed_scalar_bytes(vtype) {
        return skip_bytes(r, n, "scalar");
    }
    match vtype {
        8 => {
            let len = read_u64(r, "string len")?;
            if len > MAX_STRING_BYTES {
                return Err(LlmError::TransportFailed {
                    detail: format!("gguf string length {len} exceeds cap {MAX_STRING_BYTES}"),
                });
            }
            skip_bytes(r, len, "string")
        }
        9 => {
            if depth >= MAX_ARRAY_NESTING {
                return Err(LlmError::TransportFailed {
                    detail: "gguf array nesting exceeds cap".to_owned(),
                });
            }
            let elem_type = read_u32(r, "array elem type")?;
            let count = read_u64(r, "array count")?;
            if count > MAX_ARRAY_LEN {
                return Err(LlmError::TransportFailed {
                    detail: format!("gguf array length {count} exceeds cap {MAX_ARRAY_LEN}"),
                });
            }
            if let Some(sz) = fixed_scalar_bytes(elem_type) {
                let total = count
                    .checked_mul(sz)
                    .ok_or_else(|| LlmError::TransportFailed {
                        detail: "gguf array byte length overflow".to_owned(),
                    })?;
                return skip_bytes(r, total, "array");
            }
            for _ in 0..count {
                skip_value(r, elem_type, depth + 1)?;
            }
            Ok(())
        }
        other => Err(LlmError::TransportFailed {
            detail: format!("unknown gguf value type {other}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AcceleratorKind, CalibrationRecord, CalibrationStore, FitVerdict, GgufHeaderSummary,
        HardwareProfile, KvQuantMode, MAX_CALIBRATION_RECORDS, UseCase, compute_hardware_budgets,
        detect_hardware, drain_bounded_stdout, estimate_tok_per_s,
        infer_apple_silicon_bandwidth_gb_s, model_key, parse_gguf_header, parse_nvidia_smi_csv,
        parse_proc_meminfo_total_mib, predict_fit_calibrated, predict_fit_from_summary,
        predict_fit_from_summary_with_kv_quant, quant_label, recommend_models,
        recommend_models_with_kv_quant, run_cmd_stdout_bounded,
    };
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    fn tmp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("srx-fit-{tag}-{}-{nanos}.gguf", std::process::id()))
    }

    fn push_str(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u64).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    fn push_kv_str(out: &mut Vec<u8>, k: &str, v: &str) {
        push_str(out, k);
        out.extend_from_slice(&8u32.to_le_bytes());
        push_str(out, v);
    }

    fn push_kv_u32(out: &mut Vec<u8>, k: &str, v: u32) {
        push_str(out, k);
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn push_kv_str_array(out: &mut Vec<u8>, k: &str, vals: &[&str]) {
        push_str(out, k);
        out.extend_from_slice(&9u32.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&(vals.len() as u64).to_le_bytes());
        for v in vals {
            push_str(out, v);
        }
    }

    fn push_kv_bool_array(out: &mut Vec<u8>, k: &str, vals: &[bool]) {
        push_str(out, k);
        out.extend_from_slice(&9u32.to_le_bytes());
        out.extend_from_slice(&7u32.to_le_bytes());
        out.extend_from_slice(&(vals.len() as u64).to_le_bytes());
        for &v in vals {
            out.push(u8::from(v));
        }
    }

    fn write_synthetic_gguf(
        path: &PathBuf,
        version: u32,
        tensor_count: u64,
        kvs: &[(&str, KvVal<'_>)],
    ) {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&version.to_le_bytes());
        buf.extend_from_slice(&tensor_count.to_le_bytes());
        buf.extend_from_slice(&(kvs.len() as u64).to_le_bytes());
        for (k, v) in kvs {
            match v {
                KvVal::Str(s) => push_kv_str(&mut buf, k, s),
                KvVal::U32(n) => push_kv_u32(&mut buf, k, *n),
                KvVal::StrArr(arr) => push_kv_str_array(&mut buf, k, arr),
                KvVal::BoolArr(arr) => push_kv_bool_array(&mut buf, k, arr),
            }
        }
        std::fs::write(path, &buf).unwrap_or_else(|e| panic!("write gguf: {e}"));
    }

    enum KvVal<'a> {
        Str(&'a str),
        U32(u32),
        StrArr(&'a [&'a str]),
        BoolArr(&'a [bool]),
    }

    #[test]
    fn parses_dense_llama3_8b_header_and_computes_exact_kv_cache() {
        let p = tmp_path("llama3");
        write_synthetic_gguf(
            &p,
            3,
            291,
            &[
                ("general.architecture", KvVal::Str("llama")),
                ("general.name", KvVal::Str("Llama-3-8B-Instruct")),
                ("general.file_type", KvVal::U32(15)),
                ("llama.block_count", KvVal::U32(32)),
                ("llama.embedding_length", KvVal::U32(4096)),
                ("llama.attention.head_count", KvVal::U32(32)),
                ("llama.attention.head_count_kv", KvVal::U32(8)),
                ("llama.context_length", KvVal::U32(8192)),
                (
                    "tokenizer.ggml.tokens",
                    KvVal::StrArr(&["<|bos|>", "hello", "world"]),
                ),
            ],
        );

        let mut summary = parse_gguf_header(&p).unwrap_or_else(|e| panic!("parse: {e}"));
        let _ = std::fs::remove_file(&p);
        assert_eq!(summary.version, 3);
        assert_eq!(summary.tensor_count, 291);
        assert_eq!(summary.architecture, "llama");
        assert_eq!(summary.name.as_deref(), Some("Llama-3-8B-Instruct"));
        assert_eq!(summary.quant_label, "Q4_K_M");
        assert_eq!(quant_label(15), "Q4_K_M");

        // Simulate a 4 GiB Q4_K_M weight file: 4096 + 1024 (8K KV) + 256 (dense) = 5376 MiB.
        summary.file_size_bytes = 4 * 1024 * 1024 * 1024;
        let tight = predict_fit_from_summary(&summary, 8_192, 6_000);
        assert!(tight.used_header_kv_formula);
        assert_eq!(tight.weights_mib, 4_096);
        assert_eq!(tight.kv_cache_mib, 1_024);
        assert_eq!(tight.overhead_mib, 256);
        assert_eq!(tight.total_mib, 5_376);
        assert_eq!(tight.verdict, FitVerdict::FitsTight);
        assert_eq!(tight.recommended_max_ctx, Some(8_192));

        let comfy = predict_fit_from_summary(&summary, 8_192, 7_000);
        assert_eq!(comfy.verdict, FitVerdict::FitsComfortably);

        // At 4800 MiB budget, 8K (5376) is too large, but 2K (4096+256+256=4608) fits.
        let too_large = predict_fit_from_summary(&summary, 8_192, 4_800);
        assert_eq!(too_large.verdict, FitVerdict::TooLarge);
        assert_eq!(too_large.recommended_max_ctx, Some(2_048));
    }

    #[test]
    fn moe_header_uses_512_mib_overhead() {
        let p = tmp_path("moe");
        write_synthetic_gguf(
            &p,
            2,
            512,
            &[
                ("general.architecture", KvVal::Str("qwen2moe")),
                ("general.file_type", KvVal::U32(14)),
                ("qwen2moe.block_count", KvVal::U32(24)),
                ("qwen2moe.embedding_length", KvVal::U32(2048)),
                ("qwen2moe.attention.head_count", KvVal::U32(16)),
                ("qwen2moe.attention.head_count_kv", KvVal::U32(4)),
                ("qwen2moe.expert_count", KvVal::U32(8)),
                ("qwen2moe.expert_used_count", KvVal::U32(2)),
            ],
        );
        let summary = parse_gguf_header(&p).unwrap_or_else(|e| panic!("parse moe: {e}"));
        let _ = std::fs::remove_file(&p);
        assert_eq!(summary.expert_count, Some(8));
        assert_eq!(summary.expert_used_count, Some(2));
        let est = predict_fit_from_summary(&summary, 2_048, 8_192);
        assert!(est.used_header_kv_formula);
        assert_eq!(est.overhead_mib, 512);
    }

    #[test]
    fn moe_header_estimates_active_weight_decode_speed() {
        let size_bytes = 16u64 * 1024 * 1024 * 1024;
        let dense = GgufHeaderSummary {
            version: 3,
            tensor_count: 291,
            file_size_bytes: size_bytes,
            architecture: "llama".to_owned(),
            name: None,
            file_type: Some(15),
            quant_label: "Q4_K_M".to_owned(),
            block_count: Some(32),
            embedding_length: Some(4096),
            head_count: Some(32),
            head_count_kv: Some(8),
            key_length: Some(128),
            context_length: Some(32_768),
            expert_count: None,
            expert_used_count: None,
            sliding_window: None,
            sliding_window_pattern: None,
            sliding_window_layers: None,
        };
        let mut moe = dense.clone();
        moe.architecture = "qwen2moe".to_owned();
        moe.expert_count = Some(8);
        moe.expert_used_count = Some(2);

        let est_dense = predict_fit_from_summary(&dense, 4_096, 24_576);
        let est_moe = predict_fit_from_summary(&moe, 4_096, 24_576);
        assert_eq!(est_moe.weights_mib, est_dense.weights_mib);
        assert_eq!(est_dense.overhead_mib, 256);
        assert_eq!(est_moe.overhead_mib, 512);
        let dense_tps = est_dense
            .estimated_tok_per_s
            .unwrap_or_else(|| panic!("dense tok/s missing"));
        let moe_tps = est_moe
            .estimated_tok_per_s
            .unwrap_or_else(|| panic!("moe tok/s missing"));
        assert!(
            moe_tps > dense_tps * 2.5 && moe_tps < dense_tps * 3.5,
            "expected MoE speed ~3.08x dense, got moe={moe_tps} dense={dense_tps}"
        );

        let mut all_active = moe.clone();
        all_active.expert_used_count = Some(8);
        assert_eq!(
            predict_fit_from_summary(&all_active, 4_096, 24_576).estimated_tok_per_s,
            est_dense.estimated_tok_per_s
        );

        let p_dense = tmp_path("dense-bw");
        let p_moe = tmp_path("moe-bw");
        let dense_kvs = [
            ("general.architecture", KvVal::Str("qwen2moe")),
            ("general.file_type", KvVal::U32(14)),
            ("qwen2moe.block_count", KvVal::U32(24)),
            ("qwen2moe.embedding_length", KvVal::U32(2048)),
            ("qwen2moe.attention.head_count", KvVal::U32(16)),
            ("qwen2moe.attention.head_count_kv", KvVal::U32(4)),
            ("qwen2moe.expert_count", KvVal::U32(8)),
            ("qwen2moe.expert_used_count", KvVal::U32(8)),
        ];
        let moe_kvs = [
            ("general.architecture", KvVal::Str("qwen2moe")),
            ("general.file_type", KvVal::U32(14)),
            ("qwen2moe.block_count", KvVal::U32(24)),
            ("qwen2moe.embedding_length", KvVal::U32(2048)),
            ("qwen2moe.attention.head_count", KvVal::U32(16)),
            ("qwen2moe.attention.head_count_kv", KvVal::U32(4)),
            ("qwen2moe.expert_count", KvVal::U32(8)),
            ("qwen2moe.expert_used_count", KvVal::U32(2)),
        ];
        write_synthetic_gguf(&p_dense, 2, 10_000, &dense_kvs);
        write_synthetic_gguf(&p_moe, 2, 10_000, &moe_kvs);
        let cal_dense = predict_fit_calibrated(&p_dense, 2_048, 8_192, 0.0001, Some("metal"), None)
            .unwrap_or_else(|e| panic!("cal dense: {e}"));
        let cal_moe = predict_fit_calibrated(&p_moe, 2_048, 8_192, 0.0001, Some("metal"), None)
            .unwrap_or_else(|e| panic!("cal moe: {e}"));
        let _ = std::fs::remove_file(&p_dense);
        let _ = std::fs::remove_file(&p_moe);
        let cd_tps = cal_dense
            .estimated_tok_per_s
            .unwrap_or_else(|| panic!("cal dense tok/s missing"));
        let cm_tps = cal_moe
            .estimated_tok_per_s
            .unwrap_or_else(|| panic!("cal moe tok/s missing"));
        assert!(
            cm_tps > cd_tps * 2.5 && cm_tps < cd_tps * 3.5,
            "expected calibrated-path MoE speed ~3.08x dense, got moe={cm_tps} dense={cd_tps}"
        );
    }

    #[test]
    fn qwen3_key_length_overrides_embedding_div_heads() {
        let p = tmp_path("qwen3-kl");
        write_synthetic_gguf(
            &p,
            3,
            399,
            &[
                ("general.architecture", KvVal::Str("qwen3")),
                ("general.file_type", KvVal::U32(15)),
                ("qwen3.block_count", KvVal::U32(36)),
                ("qwen3.embedding_length", KvVal::U32(2560)),
                ("qwen3.attention.head_count", KvVal::U32(32)),
                ("qwen3.attention.head_count_kv", KvVal::U32(8)),
                ("qwen3.attention.key_length", KvVal::U32(128)),
                ("qwen3.context_length", KvVal::U32(32_768)),
            ],
        );
        let summary = parse_gguf_header(&p).unwrap_or_else(|e| panic!("parse qwen3: {e}"));
        let _ = std::fs::remove_file(&p);
        assert_eq!(summary.architecture, "qwen3");
        assert_eq!(summary.key_length, Some(128));
        // 2 * 36 * 8 * 128 * 8192 * 2 bytes = 1_207_959_552 bytes = 1_152 MiB (not 720 MiB).
        let est = predict_fit_from_summary(&summary, 8_192, 8_192);
        assert!(est.used_header_kv_formula);
        assert_eq!(est.kv_cache_mib, 1_152);
    }

    #[test]
    fn rejects_adversarial_and_malformed_headers() {
        // Control char path.
        assert!(parse_gguf_header(&PathBuf::from("/tmp/bad\nname.gguf")).is_err());

        // Bad magic.
        let p = tmp_path("bad-magic");
        std::fs::write(&p, b"NOPE\x03\x00\x00\x00").unwrap_or_default();
        assert!(parse_gguf_header(&p).is_err());
        let _ = std::fs::remove_file(&p);

        // Bad version.
        let p = tmp_path("bad-ver");
        write_synthetic_gguf(&p, 99, 0, &[]);
        assert!(parse_gguf_header(&p).is_err());
        let _ = std::fs::remove_file(&p);

        // Huge tensor_count.
        let p = tmp_path("huge-tensors");
        write_synthetic_gguf(&p, 3, u64::MAX, &[]);
        assert!(parse_gguf_header(&p).is_err());
        let _ = std::fs::remove_file(&p);

        // Huge kv_count.
        let p = tmp_path("huge-kv");
        let mut raw = b"GGUF\x03\x00\x00\x00".to_vec();
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&1_000_000u64.to_le_bytes());
        std::fs::write(&p, &raw).unwrap_or_default();
        assert!(parse_gguf_header(&p).is_err());
        let _ = std::fs::remove_file(&p);

        // Huge string length.
        let p = tmp_path("huge-str");
        let mut raw = b"GGUF\x03\x00\x00\x00".to_vec();
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&p, &raw).unwrap_or_default();
        assert!(parse_gguf_header(&p).is_err());
        let _ = std::fs::remove_file(&p);

        // Truncated file.
        let p = tmp_path("trunc");
        std::fs::write(&p, b"GGUF\x03\x00\x00\x00\x00").unwrap_or_default();
        assert!(parse_gguf_header(&p).is_err());
        let _ = std::fs::remove_file(&p);

        // Symlink.
        #[cfg(unix)]
        {
            let target = tmp_path("target");
            let link = tmp_path("link");
            write_synthetic_gguf(&target, 3, 0, &[]);
            if std::os::unix::fs::symlink(&target, &link).is_ok() {
                assert!(parse_gguf_header(&link).is_err());
                let _ = std::fs::remove_file(&link);
            }
            let _ = std::fs::remove_file(&target);
        }
    }

    #[test]
    fn bandwidth_throughput_scales_with_model_size() {
        assert_eq!(estimate_tok_per_s(2_500_000_000, 100.0), Some(30.0));
        assert_eq!(estimate_tok_per_s(0, 100.0), None);
        assert_eq!(estimate_tok_per_s(1_000_000_000, -5.0), None);
        assert_eq!(estimate_tok_per_s(1_000_000_000, f64::NAN), None);
    }

    #[test]
    fn calibration_store_roundtrip_lru_eviction_and_symlink_rejection() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-cal-{}-{nanos}", std::process::id()));
        let cal_path = dir.join("llm-calibration.json");
        let _ = std::fs::remove_dir_all(&dir);

        let mut store = CalibrationStore::empty();
        for i in 0..=(MAX_CALIBRATION_RECORDS as u64) {
            store.upsert(CalibrationRecord {
                model_key: format!("file:m{i}.gguf:100"),
                device: "metal".to_owned(),
                ctx_tokens: 8_192,
                observed_peak_rss_mib: 1_000 + i as u32,
                observed_decode_tok_per_s: Some(30.0 + i as f64),
                observed_ttft_ms: Some(120.0),
                kv_quant: Some("F16".to_owned()),
                engine_profile: Some("native".to_owned()),
                updated_unix_s: i,
            });
        }
        assert_eq!(store.records.len(), MAX_CALIBRATION_RECORDS);
        assert!(
            store
                .find("file:m0.gguf:100", Some("metal"), 8_192)
                .is_none()
        );
        assert!(
            store
                .find(
                    &format!("file:m{MAX_CALIBRATION_RECORDS}.gguf:100"),
                    Some("metal"),
                    8_192
                )
                .is_some()
        );

        store
            .save(&cal_path)
            .unwrap_or_else(|e| panic!("save calibration: {e}"));
        let reloaded =
            CalibrationStore::load(&cal_path).unwrap_or_else(|e| panic!("load calibration: {e}"));
        assert_eq!(reloaded.schema_version, 2);
        assert_eq!(reloaded.records.len(), MAX_CALIBRATION_RECORDS);

        #[cfg(unix)]
        {
            let link = dir.join("link-cal.json");
            if std::os::unix::fs::symlink(&cal_path, &link).is_ok() {
                assert!(CalibrationStore::load(&link).is_err());
                assert!(reloaded.save(&link).is_err());
                let _ = std::fs::remove_file(&link);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn calibrated_fit_raises_rss_floor_and_overrides_tok_per_s() {
        let p = tmp_path("cal-override");
        write_synthetic_gguf(
            &p,
            3,
            100,
            &[
                ("general.architecture", KvVal::Str("llama")),
                ("general.file_type", KvVal::U32(15)),
                ("llama.block_count", KvVal::U32(8)),
                ("llama.embedding_length", KvVal::U32(512)),
                ("llama.attention.head_count", KvVal::U32(8)),
                ("llama.attention.head_count_kv", KvVal::U32(8)),
            ],
        );
        let meta = std::fs::metadata(&p).unwrap_or_else(|e| panic!("stat: {e}"));
        let key = model_key(&p, meta.len());

        let base = predict_fit_calibrated(&p, 8_192, 4_000, 100.0, Some("metal"), None)
            .unwrap_or_else(|e| panic!("base fit: {e}"));
        assert_eq!(base.verdict, FitVerdict::FitsComfortably);
        assert_eq!(base.calibrated_rss_mib, None);

        let mut store = CalibrationStore::empty();
        store.upsert(CalibrationRecord {
            model_key: key,
            device: "metal".to_owned(),
            ctx_tokens: 8_192,
            observed_peak_rss_mib: 4_500,
            observed_decode_tok_per_s: Some(42.5),
            observed_ttft_ms: Some(150.0),
            kv_quant: Some("F16".to_owned()),
            engine_profile: Some("native".to_owned()),
            updated_unix_s: 1_700_000_000,
        });
        let cal = predict_fit_calibrated(&p, 8_192, 4_000, 100.0, Some("metal"), Some(&store))
            .unwrap_or_else(|e| panic!("calibrated fit: {e}"));
        let _ = std::fs::remove_file(&p);

        assert_eq!(cal.calibrated_rss_mib, Some(4_500));
        assert_eq!(cal.calibrated_device.as_deref(), Some("metal"));
        assert_eq!(cal.total_mib, 4_500);
        assert_eq!(cal.verdict, FitVerdict::TooLarge);
        assert_eq!(cal.estimated_tok_per_s, Some(42.5));

        let sha = "a".repeat(64);
        let cas_path = Path::new("/weights").join(&sha).join("model.gguf");
        assert_eq!(model_key(&cas_path, 123), format!("sha256:{sha}"));
    }

    #[test]
    fn calibration_v1_migrates_cleanly_to_v2_and_filters_profile() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-cal-v2-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cal_path = dir.join("llm-calibration.json");
        let v1_json = r#"{
  "schema_version": 1,
  "records": [
    {
      "model_key": "file:m.gguf:100",
      "device": "metal",
      "ctx_tokens": 8192,
      "observed_peak_rss_mib": 2500,
      "observed_decode_tok_per_s": 60.0,
      "observed_ttft_ms": 90.0,
      "updated_unix_s": 100
    }
  ]
}"#;
        std::fs::write(&cal_path, v1_json).unwrap_or_else(|e| panic!("write v1: {e}"));
        let mut store =
            CalibrationStore::load(&cal_path).unwrap_or_else(|e| panic!("load v1: {e}"));
        assert_eq!(store.schema_version, 1);
        assert_eq!(store.records[0].kv_quant, None);
        assert_eq!(store.records[0].engine_profile, None);
        assert!(
            store
                .find_for_profile("file:m.gguf:100", Some("metal"), 8_192, Some("native"))
                .is_some()
        );

        store.upsert(CalibrationRecord {
            model_key: "file:m.gguf:100".to_owned(),
            device: "metal".to_owned(),
            ctx_tokens: 4_096,
            observed_peak_rss_mib: 4_600,
            observed_decode_tok_per_s: Some(50.0),
            observed_ttft_ms: Some(130.0),
            kv_quant: Some("F32".to_owned()),
            engine_profile: Some("legacy".to_owned()),
            updated_unix_s: 200,
        });
        assert!(
            store
                .find_for_profile("file:m.gguf:100", Some("metal"), 4_096, Some("native"))
                .is_some_and(|r| r.observed_peak_rss_mib == 2_500)
        );
        assert!(
            store
                .find_for_profile("file:m.gguf:100", Some("metal"), 4_096, Some("legacy"))
                .is_some_and(|r| r.observed_peak_rss_mib == 4_600)
        );

        store
            .save(&cal_path)
            .unwrap_or_else(|e| panic!("save v2: {e}"));
        let reloaded =
            CalibrationStore::load(&cal_path).unwrap_or_else(|e| panic!("reload v2: {e}"));
        assert_eq!(reloaded.schema_version, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apple_silicon_bandwidth_and_budgets_match_adr_0011() {
        assert_eq!(
            infer_apple_silicon_bandwidth_gb_s("Apple M5 Max", 36 * 1_024),
            460.0
        );
        assert_eq!(
            infer_apple_silicon_bandwidth_gb_s("Apple M5 Max", 64 * 1_024),
            614.0
        );
        assert_eq!(
            infer_apple_silicon_bandwidth_gb_s("Apple M4 Pro", 24 * 1_024),
            273.0
        );
        assert_eq!(
            infer_apple_silicon_bandwidth_gb_s("Apple M1", 16 * 1_024),
            68.25
        );
        assert_eq!(compute_hardware_budgets(16_384, None, true), (4_608, 6_656));
        let (active_36, idle_36) = compute_hardware_budgets(36 * 1_024, None, true);
        assert_eq!(active_36, 25_804);
        assert_eq!(idle_36, 29_491);
        let (gpu_act, gpu_idle) = compute_hardware_budgets(64 * 1_024, Some(24_576), false);
        assert_eq!(gpu_act, 20_890);
        assert_eq!(gpu_idle, 22_119);
    }

    #[test]
    fn nvidia_smi_csv_and_proc_meminfo_parsers() {
        let csv = "NVIDIA GeForce RTX 4090, 24564\nNVIDIA GeForce RTX 4090, 24564\n";
        assert_eq!(
            parse_nvidia_smi_csv(csv),
            Some(("2x NVIDIA GeForce RTX 4090".to_owned(), 49_128))
        );
        let meminfo = "MemTotal:       32891344 kB\nMemFree:         1234567 kB\n";
        assert_eq!(parse_proc_meminfo_total_mib(meminfo), Some(32_120));
        assert_eq!(parse_nvidia_smi_csv(""), None);
        assert_eq!(parse_proc_meminfo_total_mib("MemFree: 10 kB\n"), None);
        let rocm = "device,VRAM Total Memory (B)\ncard0,25769803776\n";
        assert_eq!(
            super::parse_rocm_smi_csv(rocm),
            Some(("AMD ROCm GPU".to_owned(), 24_576))
        );
    }

    #[test]
    fn recommend_16gb_active_build_selects_3b_4b_coding_models() {
        let hw = HardwareProfile {
            chip_name: "Apple M4".to_owned(),
            accelerator: AcceleratorKind::AppleSilicon,
            unified_memory: true,
            total_ram_mib: 16_384,
            vram_mib: Some(16_384),
            cpu_cores: 10,
            bandwidth_gb_s: 120.0,
            active_build_budget_mib: 4_608,
            idle_budget_mib: 6_656,
        };
        let recs = recommend_models(&hw, UseCase::Coding, 8_192, None, false, 5);
        assert!(!recs.is_empty());
        assert!(recs.iter().all(|r| r.total_mib <= 4_608));
        assert!(
            recs.iter()
                .take(2)
                .any(|r| r.model_id == "qwen2.5-coder-3b-instruct" || r.model_id == "qwen3-4b")
        );
    }

    #[test]
    fn recommend_moe_uses_active_params_for_speed_and_total_for_memory() {
        let hw = HardwareProfile {
            chip_name: "Apple M5 Max".to_owned(),
            accelerator: AcceleratorKind::AppleSilicon,
            unified_memory: true,
            total_ram_mib: 36 * 1_024,
            vram_mib: Some(36 * 1_024),
            cpu_cores: 18,
            bandwidth_gb_s: 460.0,
            active_build_budget_mib: 25_804,
            idle_budget_mib: 29_491,
        };
        let recs = recommend_models(&hw, UseCase::Coding, 8_192, None, false, 20);
        let moe = recs
            .iter()
            .find(|r| r.model_id == "qwen3-30b-a3b")
            .unwrap_or_else(|| panic!("expected qwen3-30b-a3b recommendation"));
        let dense = recs
            .iter()
            .find(|r| r.model_id == "qwen3-32b")
            .unwrap_or_else(|| panic!("expected qwen3-32b recommendation"));
        assert!(moe.is_moe);
        assert!(moe.weights_mib > 10_000);
        assert!(moe.estimated_tok_per_s > dense.estimated_tok_per_s * 5.0);
    }

    #[test]
    fn recommend_edit_predict_filters_to_fim_models() {
        let hw = HardwareProfile {
            chip_name: "Apple M4".to_owned(),
            accelerator: AcceleratorKind::AppleSilicon,
            unified_memory: true,
            total_ram_mib: 16_384,
            vram_mib: Some(16_384),
            cpu_cores: 10,
            bandwidth_gb_s: 120.0,
            active_build_budget_mib: 4_608,
            idle_budget_mib: 6_656,
        };
        let recs = recommend_models(&hw, UseCase::EditPredict, 2_048, None, false, 10);
        assert!(!recs.is_empty());
        assert!(
            recs.iter()
                .all(|r| r.model_id.starts_with("qwen2.5-coder-"))
        );
    }

    #[test]
    fn detect_hardware_returns_sane_profile_on_current_host() {
        let hw = detect_hardware();
        assert!(!hw.chip_name.is_empty());
        assert!(hw.total_ram_mib >= 1_024);
        assert!(hw.cpu_cores >= 1);
        assert!(hw.bandwidth_gb_s > 0.0);
        assert!(hw.active_build_budget_mib > 0);
        assert!(hw.idle_budget_mib >= hw.active_build_budget_mib);
    }

    #[test]
    fn kv_quant_mode_parse_and_kv_bytes_compression() {
        assert_eq!(KvQuantMode::parse("f16").ok(), Some(KvQuantMode::F16));
        assert_eq!(KvQuantMode::parse("FP16").ok(), Some(KvQuantMode::F16));
        assert_eq!(KvQuantMode::parse("q8_0").ok(), Some(KvQuantMode::Q8_0));
        assert_eq!(KvQuantMode::parse("q8").ok(), Some(KvQuantMode::Q8_0));
        assert_eq!(KvQuantMode::parse("q4_0").ok(), Some(KvQuantMode::Q4_0));
        assert_eq!(KvQuantMode::parse("turbo4").ok(), Some(KvQuantMode::Q4_0));
        assert!(KvQuantMode::parse("q2_invalid").is_err());

        let f16 = KvQuantMode::F16.kv_bytes_per_token(36, 8, 128);
        let q8 = KvQuantMode::Q8_0.kv_bytes_per_token(36, 8, 128);
        let q4 = KvQuantMode::Q4_0.kv_bytes_per_token(36, 8, 128);
        assert!(q8 * 100 < f16 * 55, "q8={q8} f16={f16}");
        assert!(q4 * 100 < f16 * 32, "q4={q4} f16={f16}");
    }

    #[test]
    fn predict_fit_q8_0_reduces_kv_and_unlocks_higher_ctx() {
        let summary = GgufHeaderSummary {
            version: 3,
            tensor_count: 0,
            file_size_bytes: 2_450 * 1024 * 1024,
            architecture: "qwen3".to_owned(),
            name: None,
            file_type: None,
            quant_label: "Q4_K_M".to_owned(),
            block_count: Some(36),
            embedding_length: Some(2_560),
            head_count: Some(32),
            head_count_kv: Some(8),
            key_length: Some(128),
            context_length: Some(32_768),
            expert_count: None,
            expert_used_count: None,
            sliding_window: None,
            sliding_window_pattern: None,
            sliding_window_layers: None,
        };
        let f16 = predict_fit_from_summary_with_kv_quant(&summary, 16_384, 4_500, KvQuantMode::F16);
        let q8 = predict_fit_from_summary_with_kv_quant(&summary, 16_384, 4_500, KvQuantMode::Q8_0);
        assert_eq!(f16.kv_quant, None);
        assert_eq!(q8.kv_quant.as_deref(), Some("Q8_0"));
        assert!(
            q8.kv_cache_mib * 100 < f16.kv_cache_mib * 55,
            "q8={} f16={}",
            q8.kv_cache_mib,
            f16.kv_cache_mib
        );
        assert!(q8.recommended_max_ctx > f16.recommended_max_ctx);
    }

    #[test]
    fn recommend_models_q8_0_reduces_kv_cache_mib() {
        let hw = HardwareProfile {
            chip_name: "Apple M4".to_owned(),
            accelerator: AcceleratorKind::AppleSilicon,
            unified_memory: true,
            total_ram_mib: 16_384,
            vram_mib: Some(16_384),
            cpu_cores: 10,
            bandwidth_gb_s: 120.0,
            active_build_budget_mib: 4_608,
            idle_budget_mib: 6_656,
        };
        let f16 = recommend_models_with_kv_quant(
            &hw,
            UseCase::Coding,
            16_384,
            None,
            false,
            10,
            KvQuantMode::F16,
        );
        let q8 = recommend_models_with_kv_quant(
            &hw,
            UseCase::Coding,
            16_384,
            None,
            false,
            10,
            KvQuantMode::Q8_0,
        );
        let mut compared = 0usize;
        for r_f16 in &f16 {
            if let Some(r_q8) = q8
                .iter()
                .find(|r| r.model_id == r_f16.model_id && r.selected_quant == r_f16.selected_quant)
            {
                assert!(r_q8.kv_cache_mib < r_f16.kv_cache_mib);
                compared += 1;
            }
        }
        assert!(compared >= 1, "expected at least one comparable model");
    }

    #[test]
    fn record_and_predict_calibration_isolates_f16_and_q8_0() {
        let model_path = tmp_path("kv-quant-cal");
        write_synthetic_gguf(
            &model_path,
            3,
            100,
            &[
                ("general.architecture", KvVal::Str("llama")),
                ("general.file_type", KvVal::U32(15)),
                ("llama.block_count", KvVal::U32(8)),
                ("llama.embedding_length", KvVal::U32(512)),
                ("llama.attention.head_count", KvVal::U32(8)),
                ("llama.attention.head_count_kv", KvVal::U32(8)),
            ],
        );
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cal_path = std::env::temp_dir().join(format!(
            "srx-fit-kv-cal-{}-{nanos}.json",
            std::process::id()
        ));

        let r_f16 = super::record_calibration_with_kv_quant(
            &cal_path,
            &model_path,
            "metal",
            8_192,
            3_200,
            Some(40.0),
            Some(120.0),
            Some("F16"),
        )
        .unwrap_or_else(|e| panic!("record f16: {e}"));
        let r_q8 = super::record_calibration_with_kv_quant(
            &cal_path,
            &model_path,
            "metal",
            8_192,
            2_600,
            Some(36.0),
            Some(130.0),
            Some("Q8_0"),
        )
        .unwrap_or_else(|e| panic!("record q8_0: {e}"));
        assert_eq!(r_f16.kv_quant.as_deref(), Some("F16"));
        assert_eq!(r_q8.kv_quant.as_deref(), Some("Q8_0"));

        let store = CalibrationStore::load(&cal_path).unwrap_or_else(|e| panic!("load cal: {e}"));
        assert_eq!(store.records.len(), 2);

        let est_f16 = super::predict_fit_calibrated_with_kv_quant(
            &model_path,
            8_192,
            4_500,
            120.0,
            Some("metal"),
            KvQuantMode::F16,
            Some(&store),
        )
        .unwrap_or_else(|e| panic!("predict f16: {e}"));
        let est_q8 = super::predict_fit_calibrated_with_kv_quant(
            &model_path,
            8_192,
            4_500,
            120.0,
            Some("metal"),
            KvQuantMode::Q8_0,
            Some(&store),
        )
        .unwrap_or_else(|e| panic!("predict q8_0: {e}"));

        let _ = std::fs::remove_file(&model_path);
        let _ = std::fs::remove_file(&cal_path);

        assert_eq!(est_f16.calibrated_rss_mib, Some(3_200));
        assert_eq!(est_f16.estimated_tok_per_s, Some(40.0));
        assert_eq!(est_q8.calibrated_rss_mib, Some(2_600));
        assert_eq!(est_q8.estimated_tok_per_s, Some(36.0));
    }

    #[test]
    fn detect_hardware_uses_sys_probes_and_returns_valid_budgets() {
        let profile = super::detect_hardware();
        assert!(profile.cpu_cores >= 1);
        assert!(profile.total_ram_mib > 0);
        assert!(profile.bandwidth_gb_s.is_finite() && profile.bandwidth_gb_s > 0.0);
        assert!(profile.active_build_budget_mib <= profile.idle_budget_mib);
    }

    #[test]
    fn parses_sliding_window_metadata_and_ignores_zero() {
        let p_swa = tmp_path("swa-4096");
        write_synthetic_gguf(
            &p_swa,
            3,
            10,
            &[
                ("general.architecture", KvVal::Str("llama")),
                ("llama.block_count", KvVal::U32(4)),
                ("llama.embedding_length", KvVal::U32(256)),
                ("llama.attention.head_count", KvVal::U32(4)),
                ("llama.attention.head_count_kv", KvVal::U32(2)),
                ("llama.attention.sliding_window", KvVal::U32(4096)),
            ],
        );
        let s_swa = parse_gguf_header(&p_swa).unwrap_or_else(|e| panic!("parse swa: {e}"));
        let _ = std::fs::remove_file(&p_swa);
        assert_eq!(s_swa.sliding_window, Some(4096));

        let p_zero = tmp_path("swa-zero");
        write_synthetic_gguf(
            &p_zero,
            3,
            10,
            &[
                ("general.architecture", KvVal::Str("llama")),
                ("llama.block_count", KvVal::U32(4)),
                ("llama.embedding_length", KvVal::U32(256)),
                ("llama.attention.head_count", KvVal::U32(4)),
                ("llama.attention.head_count_kv", KvVal::U32(2)),
                ("llama.attention.sliding_window", KvVal::U32(0)),
            ],
        );
        let s_zero = parse_gguf_header(&p_zero).unwrap_or_else(|e| panic!("parse swa zero: {e}"));
        let _ = std::fs::remove_file(&p_zero);
        assert_eq!(s_zero.sliding_window, None);
    }

    #[test]
    fn parses_sliding_window_pattern_and_reduces_hybrid_swa_kv_footprint() {
        let p_pat = tmp_path("swa-pat-6");
        write_synthetic_gguf(
            &p_pat,
            3,
            10,
            &[
                ("general.architecture", KvVal::Str("gemma3")),
                ("gemma3.block_count", KvVal::U32(34)),
                ("gemma3.embedding_length", KvVal::U32(2560)),
                ("gemma3.attention.head_count", KvVal::U32(8)),
                ("gemma3.attention.head_count_kv", KvVal::U32(4)),
                ("gemma3.attention.key_length", KvVal::U32(256)),
                ("gemma3.context_length", KvVal::U32(32_768)),
                ("gemma3.attention.sliding_window", KvVal::U32(1024)),
                ("gemma3.attention.sliding_window_pattern", KvVal::U32(6)),
            ],
        );
        let s_pat = parse_gguf_header(&p_pat).unwrap_or_else(|e| panic!("parse pat: {e}"));
        let _ = std::fs::remove_file(&p_pat);
        assert_eq!(s_pat.sliding_window, Some(1024));
        assert_eq!(s_pat.sliding_window_pattern, Some(6));

        let p_type = tmp_path("swa-type-6");
        write_synthetic_gguf(
            &p_type,
            3,
            10,
            &[
                ("general.architecture", KvVal::Str("gemma3")),
                ("gemma3.block_count", KvVal::U32(34)),
                ("gemma3.embedding_length", KvVal::U32(2560)),
                ("gemma3.attention.head_count", KvVal::U32(8)),
                ("gemma3.attention.head_count_kv", KvVal::U32(4)),
                ("gemma3.attention.key_length", KvVal::U32(256)),
                ("gemma3.attention.sliding_window", KvVal::U32(1024)),
                ("gemma3.attention.sliding_window_type", KvVal::U32(6)),
            ],
        );
        let s_type = parse_gguf_header(&p_type).unwrap_or_else(|e| panic!("parse type: {e}"));
        let _ = std::fs::remove_file(&p_type);
        assert_eq!(s_type.sliding_window_pattern, Some(6));

        let mut hybrid = s_pat;
        hybrid.file_size_bytes = 2_400 * 1024 * 1024;
        let mut dense = hybrid.clone();
        dense.sliding_window = None;
        dense.sliding_window_pattern = None;

        let fit_h =
            predict_fit_from_summary_with_kv_quant(&hybrid, 16_384, 3_600, KvQuantMode::F16);
        let fit_d = predict_fit_from_summary_with_kv_quant(&dense, 16_384, 3_600, KvQuantMode::F16);
        assert!(
            fit_h.kv_cache_mib * 4 < fit_d.kv_cache_mib,
            "expected hybrid SWA kv ({}) < 25% of dense ({})",
            fit_h.kv_cache_mib,
            fit_d.kv_cache_mib
        );
        assert!(
            fit_h.recommended_max_ctx > fit_d.recommended_max_ctx,
            "expected hybrid ctx {:?} > dense {:?}",
            fit_h.recommended_max_ctx,
            fit_d.recommended_max_ctx
        );

        let mut mistral_swa = dense.clone();
        mistral_swa.architecture = "mistral".to_owned();
        mistral_swa.sliding_window = Some(4_096);
        mistral_swa.sliding_window_pattern = None;
        let fit_m =
            predict_fit_from_summary_with_kv_quant(&mistral_swa, 16_384, 3_600, KvQuantMode::F16);
        assert!(
            fit_m.kv_cache_mib * 3 < fit_d.kv_cache_mib,
            "expected all-SWA mistral kv ({}) < 33% of dense ({})",
            fit_m.kv_cache_mib,
            fit_d.kv_cache_mib
        );

        let mut olmo2_swa = dense.clone();
        olmo2_swa.architecture = "olmo2".to_owned();
        olmo2_swa.sliding_window = Some(4_096);
        olmo2_swa.sliding_window_pattern = None;
        let eff_olmo = super::effective_kv_layer_tokens_for_range(&olmo2_swa, 0, 8, 16_384);
        assert_eq!(
            eff_olmo,
            6 * (4_096 + super::SWA_RING_SLACK_TOKENS as u128) + 2 * 16_384
        );
        let fit_o =
            predict_fit_from_summary_with_kv_quant(&olmo2_swa, 16_384, 3_600, KvQuantMode::F16);
        assert!(
            fit_o.kv_cache_mib < fit_d.kv_cache_mib,
            "expected olmo2 hybrid SWA kv ({}) < dense ({})",
            fit_o.kv_cache_mib,
            fit_d.kv_cache_mib
        );

        let mut exaone4_swa = dense.clone();
        exaone4_swa.architecture = "exaone4".to_owned();
        exaone4_swa.sliding_window = Some(4_096);
        exaone4_swa.sliding_window_pattern = None;
        let eff_exaone = super::effective_kv_layer_tokens_for_range(&exaone4_swa, 0, 8, 16_384);
        assert_eq!(
            eff_exaone,
            6 * (4_096 + super::SWA_RING_SLACK_TOKENS as u128) + 2 * 16_384
        );

        let mut cohere2_swa = dense.clone();
        cohere2_swa.architecture = "cohere2".to_owned();
        cohere2_swa.sliding_window = Some(4_096);
        cohere2_swa.sliding_window_pattern = None;
        let eff_cohere2 = super::effective_kv_layer_tokens_for_range(&cohere2_swa, 0, 8, 16_384);
        assert_eq!(
            eff_cohere2,
            6 * (4_096 + super::SWA_RING_SLACK_TOKENS as u128) + 2 * 16_384
        );

        let mut llama4_swa = dense.clone();
        llama4_swa.architecture = "llama4".to_owned();
        llama4_swa.sliding_window = Some(8_192);
        llama4_swa.sliding_window_pattern = None;
        let eff_llama4 = super::effective_kv_layer_tokens_for_range(&llama4_swa, 0, 8, 16_384);
        assert_eq!(
            eff_llama4,
            6 * (8_192 + super::SWA_RING_SLACK_TOKENS as u128) + 2 * 16_384
        );

        let mut gpt_oss_swa = dense.clone();
        gpt_oss_swa.architecture = "gpt-oss".to_owned();
        gpt_oss_swa.sliding_window = Some(128);
        gpt_oss_swa.sliding_window_pattern = None;
        let eff_gpt = super::effective_kv_layer_tokens_for_range(&gpt_oss_swa, 0, 8, 16_384);
        assert_eq!(
            eff_gpt,
            4 * (128 + super::SWA_RING_SLACK_TOKENS as u128) + 4 * 16_384
        );

        let mut exaone_moe_swa = dense.clone();
        exaone_moe_swa.architecture = "exaone-moe".to_owned();
        exaone_moe_swa.sliding_window = Some(1_024);
        exaone_moe_swa.sliding_window_pattern = None;
        let eff_exmoe_def =
            super::effective_kv_layer_tokens_for_range(&exaone_moe_swa, 0, 8, 16_384);
        let mut exaone_moe_exp = exaone_moe_swa.clone();
        exaone_moe_exp.sliding_window_pattern = Some(4);
        let eff_exmoe_exp =
            super::effective_kv_layer_tokens_for_range(&exaone_moe_exp, 0, 8, 16_384);
        assert_eq!(
            eff_exmoe_def,
            6 * (1_024 + super::SWA_RING_SLACK_TOKENS as u128) + 2 * 16_384
        );
        assert_eq!(eff_exmoe_def, eff_exmoe_exp);
        let fit_exmoe = predict_fit_from_summary_with_kv_quant(
            &exaone_moe_swa,
            16_384,
            3_600,
            KvQuantMode::F16,
        );
        assert!(
            fit_exmoe.kv_cache_mib < fit_d.kv_cache_mib,
            "expected exaone-moe hybrid SWA kv ({}) < dense ({})",
            fit_exmoe.kv_cache_mib,
            fit_d.kv_cache_mib
        );

        let mut mellum_swa = dense.clone();
        mellum_swa.architecture = "mellum".to_owned();
        mellum_swa.sliding_window = Some(1_024);
        mellum_swa.sliding_window_pattern = None;
        let eff_mellum_def = super::effective_kv_layer_tokens_for_range(&mellum_swa, 0, 8, 16_384);
        let mut mellum_exp = mellum_swa.clone();
        mellum_exp.sliding_window_pattern = Some(4);
        let eff_mellum_exp = super::effective_kv_layer_tokens_for_range(&mellum_exp, 0, 8, 16_384);
        assert_eq!(
            eff_mellum_def,
            6 * (1_024 + super::SWA_RING_SLACK_TOKENS as u128) + 2 * 16_384
        );
        assert_eq!(eff_mellum_def, eff_mellum_exp);
        let fit_mellum =
            predict_fit_from_summary_with_kv_quant(&mellum_swa, 16_384, 3_600, KvQuantMode::F16);
        assert!(
            fit_mellum.kv_cache_mib < fit_d.kv_cache_mib,
            "expected mellum hybrid SWA kv ({}) < dense ({})",
            fit_mellum.kv_cache_mib,
            fit_d.kv_cache_mib
        );

        let mut plamo3_swa = dense.clone();
        plamo3_swa.architecture = "plamo3".to_owned();
        plamo3_swa.sliding_window = Some(1_024);
        plamo3_swa.sliding_window_pattern = None;
        let eff_plamo3_def = super::effective_kv_layer_tokens_for_range(&plamo3_swa, 0, 8, 16_384);
        let mut plamo3_exp = plamo3_swa.clone();
        plamo3_exp.sliding_window_pattern = Some(8);
        let eff_plamo3_exp = super::effective_kv_layer_tokens_for_range(&plamo3_exp, 0, 8, 16_384);
        assert_eq!(
            eff_plamo3_def,
            7 * (1_024 + super::SWA_RING_SLACK_TOKENS as u128) + 16_384
        );
        assert_eq!(eff_plamo3_def, eff_plamo3_exp);
        let fit_plamo3 =
            predict_fit_from_summary_with_kv_quant(&plamo3_swa, 16_384, 3_600, KvQuantMode::F16);
        assert!(
            fit_plamo3.kv_cache_mib < fit_d.kv_cache_mib,
            "expected plamo3 hybrid SWA kv ({}) < dense ({})",
            fit_plamo3.kv_cache_mib,
            fit_d.kv_cache_mib
        );

        let swa_cap_1024 = 1_024 + super::SWA_RING_SLACK_TOKENS as u128;
        let mut afmoe_swa = dense.clone();
        afmoe_swa.architecture = "afmoe".to_owned();
        afmoe_swa.sliding_window = Some(1_024);
        afmoe_swa.sliding_window_pattern = None;
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&afmoe_swa, 0, 2, 16_384),
            2 * swa_cap_1024
        );
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&afmoe_swa, 2, 4, 16_384),
            swa_cap_1024 + 16_384
        );
        for arch in ["smallthinker", "cohere2moe"] {
            let mut df_swa = dense.clone();
            df_swa.architecture = arch.to_owned();
            df_swa.sliding_window = Some(1_024);
            df_swa.sliding_window_pattern = None;
            assert_eq!(
                super::effective_kv_layer_tokens_for_range(&df_swa, 0, 2, 16_384),
                16_384 + swa_cap_1024,
                "{arch} range 0..2 should be global + SWA"
            );
            assert_eq!(
                super::effective_kv_layer_tokens_for_range(&df_swa, 2, 4, 16_384),
                2 * swa_cap_1024,
                "{arch} range 2..4 should be 2 SWA"
            );
        }

        let aion_path = tmp_path("aion-swa-bool-array");
        let aion_pattern = [true, false, true, true];
        write_synthetic_gguf(
            &aion_path,
            3,
            0,
            &[
                ("general.architecture", KvVal::Str("aion")),
                ("aion.block_count", KvVal::U32(4)),
                ("aion.embedding_length", KvVal::U32(1_024)),
                ("aion.attention.head_count", KvVal::U32(8)),
                ("aion.attention.head_count_kv", KvVal::U32(2)),
                ("aion.attention.sliding_window", KvVal::U32(1_024)),
                (
                    "aion.attention.sliding_window_pattern",
                    KvVal::BoolArr(&aion_pattern),
                ),
            ],
        );
        let aion_summary =
            parse_gguf_header(&aion_path).unwrap_or_else(|e| panic!("parse aion header: {e}"));
        let _ = std::fs::remove_file(&aion_path);
        assert_eq!(
            aion_summary.sliding_window_layers.as_deref(),
            Some(&aion_pattern[..])
        );
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&aion_summary, 0, 2, 16_384),
            swa_cap_1024 + 16_384
        );
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&aion_summary, 2, 4, 16_384),
            2 * swa_cap_1024
        );
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&aion_summary, 0, 4, 16_384),
            3 * swa_cap_1024 + 16_384
        );

        let nb_1_path = tmp_path("nanbeige-1loop");
        let nb_3_path = tmp_path("nanbeige-3loop");
        for (p, loops) in [(&nb_1_path, 1u32), (&nb_3_path, 3u32)] {
            write_synthetic_gguf(
                p,
                3,
                0,
                &[
                    ("general.architecture", KvVal::Str("nanbeige")),
                    ("nanbeige.block_count", KvVal::U32(4)),
                    ("nanbeige.num_loops", KvVal::U32(loops)),
                    ("nanbeige.embedding_length", KvVal::U32(1_024)),
                    ("nanbeige.attention.head_count", KvVal::U32(8)),
                    ("nanbeige.attention.head_count_kv", KvVal::U32(2)),
                ],
            );
        }
        let nb_1 =
            parse_gguf_header(&nb_1_path).unwrap_or_else(|e| panic!("parse nb1 header: {e}"));
        let nb_3 =
            parse_gguf_header(&nb_3_path).unwrap_or_else(|e| panic!("parse nb3 header: {e}"));
        let _ = std::fs::remove_file(&nb_1_path);
        let _ = std::fs::remove_file(&nb_3_path);
        assert_eq!(nb_1.block_count, Some(4));
        assert_eq!(nb_3.block_count, Some(12));
        let fit_nb_1 =
            predict_fit_from_summary_with_kv_quant(&nb_1, 16_384, 3_600, KvQuantMode::F16);
        let fit_nb_3 =
            predict_fit_from_summary_with_kv_quant(&nb_3, 16_384, 3_600, KvQuantMode::F16);
        assert_eq!(fit_nb_3.kv_cache_mib, fit_nb_1.kv_cache_mib * 3);

        let ergo_path = tmp_path("ergo-default-swa");
        write_synthetic_gguf(
            &ergo_path,
            3,
            0,
            &[
                ("general.architecture", KvVal::Str("ergo")),
                ("ergo.block_count", KvVal::U32(4)),
                ("ergo.embedding_length", KvVal::U32(1_024)),
                ("ergo.attention.head_count", KvVal::U32(8)),
                ("ergo.attention.head_count_kv", KvVal::U32(2)),
                ("ergo.attention.sliding_window", KvVal::U32(1_024)),
            ],
        );
        let ergo_summary =
            parse_gguf_header(&ergo_path).unwrap_or_else(|e| panic!("parse ergo header: {e}"));
        let _ = std::fs::remove_file(&ergo_path);
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&ergo_summary, 0, 4, 16_384),
            3 * swa_cap_1024 + 16_384
        );

        let beam_pattern = [true, false, true, false];
        let beam_path = tmp_path("beam-bool-swa");
        write_synthetic_gguf(
            &beam_path,
            3,
            0,
            &[
                ("general.architecture", KvVal::Str("beam")),
                ("beam.block_count", KvVal::U32(4)),
                ("beam.embedding_length", KvVal::U32(1_024)),
                ("beam.attention.head_count", KvVal::U32(8)),
                ("beam.attention.head_count_kv", KvVal::U32(2)),
                ("beam.attention.sliding_window", KvVal::U32(1_024)),
                (
                    "beam.attention.sliding_window_pattern",
                    KvVal::BoolArr(&beam_pattern),
                ),
            ],
        );
        let beam_summary =
            parse_gguf_header(&beam_path).unwrap_or_else(|e| panic!("parse beam header: {e}"));
        let _ = std::fs::remove_file(&beam_path);
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&beam_summary, 0, 4, 16_384),
            2 * swa_cap_1024 + 2 * 16_384
        );

        let glimmer_path = tmp_path("muse-glimmer-default-swa");
        write_synthetic_gguf(
            &glimmer_path,
            3,
            0,
            &[
                ("general.architecture", KvVal::Str("muse-glimmer")),
                ("muse-glimmer.block_count", KvVal::U32(4)),
                ("muse-glimmer.embedding_length", KvVal::U32(1_024)),
                ("muse-glimmer.attention.head_count", KvVal::U32(8)),
                ("muse-glimmer.attention.head_count_kv", KvVal::U32(2)),
                ("muse-glimmer.attention.sliding_window", KvVal::U32(1_024)),
            ],
        );
        let glimmer_summary =
            parse_gguf_header(&glimmer_path).unwrap_or_else(|e| panic!("parse glimmer: {e}"));
        let _ = std::fs::remove_file(&glimmer_path);
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&glimmer_summary, 0, 4, 16_384),
            3 * swa_cap_1024 + 16_384
        );

        let hy_path = tmp_path("hy-v3-nextn");
        write_synthetic_gguf(
            &hy_path,
            3,
            0,
            &[
                ("general.architecture", KvVal::Str("hy_v3")),
                ("hy_v3.block_count", KvVal::U32(5)),
                ("hy_v3.nextn_predict_layers", KvVal::U32(2)),
                ("hy_v3.embedding_length", KvVal::U32(1_024)),
                ("hy_v3.attention.head_count", KvVal::U32(8)),
                ("hy_v3.attention.head_count_kv", KvVal::U32(2)),
            ],
        );
        let hy_summary = parse_gguf_header(&hy_path).unwrap_or_else(|e| panic!("parse hy_v3: {e}"));
        let _ = std::fs::remove_file(&hy_path);
        assert_eq!(hy_summary.block_count, Some(3));

        let mimo_path = tmp_path("mimo2-nextn-swa");
        write_synthetic_gguf(
            &mimo_path,
            3,
            0,
            &[
                ("general.architecture", KvVal::Str("mimo2")),
                ("mimo2.block_count", KvVal::U32(5)),
                ("mimo2.nextn_predict_layers", KvVal::U32(2)),
                ("mimo2.embedding_length", KvVal::U32(1_024)),
                ("mimo2.attention.head_count", KvVal::U32(8)),
                ("mimo2.attention.head_count_kv", KvVal::U32(2)),
                ("mimo2.attention.sliding_window", KvVal::U32(1_024)),
                (
                    "mimo2.attention.sliding_window_pattern",
                    KvVal::BoolArr(&[true, false, true, true, false]),
                ),
            ],
        );
        let mimo_summary =
            parse_gguf_header(&mimo_path).unwrap_or_else(|e| panic!("parse mimo2: {e}"));
        let _ = std::fs::remove_file(&mimo_path);
        assert_eq!(mimo_summary.block_count, Some(3));
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&mimo_summary, 0, 3, 16_384),
            2 * swa_cap_1024 + 16_384
        );

        let step_path = tmp_path("step35-nextn-swa");
        write_synthetic_gguf(
            &step_path,
            3,
            0,
            &[
                ("general.architecture", KvVal::Str("step35")),
                ("step35.block_count", KvVal::U32(5)),
                ("step35.nextn_predict_layers", KvVal::U32(2)),
                ("step35.embedding_length", KvVal::U32(1_024)),
                ("step35.attention.head_count", KvVal::U32(8)),
                ("step35.attention.head_count_kv", KvVal::U32(2)),
                ("step35.attention.sliding_window", KvVal::U32(1_024)),
                (
                    "step35.attention.sliding_window_pattern",
                    KvVal::BoolArr(&[true, false, true, true, false]),
                ),
            ],
        );
        let step_summary =
            parse_gguf_header(&step_path).unwrap_or_else(|e| panic!("parse step35: {e}"));
        let _ = std::fs::remove_file(&step_path);
        assert_eq!(step_summary.block_count, Some(3));
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&step_summary, 0, 3, 16_384),
            2 * swa_cap_1024 + 16_384
        );

        let laguna_path = tmp_path("laguna-default-swa");
        write_synthetic_gguf(
            &laguna_path,
            3,
            0,
            &[
                ("general.architecture", KvVal::Str("laguna")),
                ("laguna.block_count", KvVal::U32(4)),
                ("laguna.embedding_length", KvVal::U32(1_024)),
                ("laguna.attention.head_count", KvVal::U32(8)),
                ("laguna.attention.head_count_kv", KvVal::U32(2)),
                ("laguna.attention.sliding_window", KvVal::U32(1_024)),
            ],
        );
        let laguna_summary =
            parse_gguf_header(&laguna_path).unwrap_or_else(|e| panic!("parse laguna: {e}"));
        let _ = std::fs::remove_file(&laguna_path);
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&laguna_summary, 0, 4, 16_384),
            3 * swa_cap_1024 + 16_384
        );

        let ricursive_path = tmp_path("ricursive-default-swa");
        write_synthetic_gguf(
            &ricursive_path,
            3,
            0,
            &[
                ("general.architecture", KvVal::Str("ricursive")),
                ("ricursive.block_count", KvVal::U32(5)),
                ("ricursive.embedding_length", KvVal::U32(1_024)),
                ("ricursive.attention.head_count", KvVal::U32(8)),
                ("ricursive.attention.head_count_kv", KvVal::U32(2)),
                ("ricursive.attention.sliding_window", KvVal::U32(1_024)),
            ],
        );
        let ricursive_summary =
            parse_gguf_header(&ricursive_path).unwrap_or_else(|e| panic!("parse ricursive: {e}"));
        let _ = std::fs::remove_file(&ricursive_path);
        assert_eq!(
            super::effective_kv_layer_tokens_for_range(&ricursive_summary, 0, 5, 16_384),
            4 * swa_cap_1024 + 16_384
        );
    }

    #[test]
    fn drain_bounded_stdout_caps_oversized_probe_output() {
        let payload = vec![b'a'; 16_384];
        let kept = drain_bounded_stdout(payload.as_slice(), 128);
        assert_eq!(kept.len(), 128);
    }

    #[test]
    fn run_cmd_stdout_bounded_returns_none_on_timeout_and_reaps_child() {
        #[cfg(windows)]
        let (bin, args): (String, [&str; 3]) = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            (
                format!(r"{sys_root}\System32\ping.exe"),
                ["-n", "30", "127.0.0.1"],
            )
        };
        #[cfg(not(windows))]
        let (bin, args): (String, [&str; 1]) = ("sleep".to_owned(), ["30"]);

        let started = Instant::now();
        let out = run_cmd_stdout_bounded(&bin, &args, Duration::from_millis(120), 1_024);
        let elapsed = started.elapsed();
        assert!(out.is_none(), "hanging probe must return None on timeout");
        assert!(
            elapsed < Duration::from_secs(5),
            "probe timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn open_verified_regular_readonly_enforces_regular_non_symlink_files() {
        let p = tmp_path("verified-open");
        std::fs::write(&p, b"GGUFtest").unwrap_or_else(|e| panic!("write temp file: {e}"));
        let (_, meta) = super::open_verified_regular_readonly(&p, "gguf")
            .unwrap_or_else(|e| panic!("open regular file: {e}"));
        assert_eq!(meta.len(), 8);

        assert!(super::open_verified_regular_readonly(Path::new(""), "gguf").is_err());
        assert!(
            super::open_verified_regular_readonly(Path::new("/tmp/bad\nname"), "gguf").is_err()
        );
        assert!(
            super::open_verified_regular_readonly(std::env::temp_dir().as_path(), "gguf").is_err()
        );

        #[cfg(unix)]
        {
            let link = tmp_path("verified-open-link");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&p, &link).unwrap_or_else(|e| panic!("create symlink: {e}"));
            let res = super::open_verified_regular_readonly(&link, "gguf");
            let _ = std::fs::remove_file(&link);
            assert!(res.is_err(), "symlink must fail closed");
        }

        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn gguf_header_tokenizer_sha256_rejects_duplicate_and_empty_tokens() {
        let push_tokens_kv = |buf: &mut Vec<u8>, toks: &[&str]| {
            push_str(buf, "tokenizer.ggml.tokens");
            buf.extend_from_slice(&9u32.to_le_bytes());
            buf.extend_from_slice(&8u32.to_le_bytes());
            buf.extend_from_slice(&(toks.len() as u64).to_le_bytes());
            for t in toks {
                push_str(buf, t);
            }
        };

        // Empty tokens array must fail closed.
        let mut empty_buf = Vec::new();
        empty_buf.extend_from_slice(b"GGUF");
        empty_buf.extend_from_slice(&3u32.to_le_bytes());
        empty_buf.extend_from_slice(&0u64.to_le_bytes());
        empty_buf.extend_from_slice(&1u64.to_le_bytes());
        push_tokens_kv(&mut empty_buf, &[]);
        let p_empty = tmp_path("tok-empty");
        std::fs::write(&p_empty, &empty_buf).unwrap_or_else(|e| panic!("write empty gguf: {e}"));
        let res_empty = super::gguf_header_tokenizer_sha256(&p_empty);
        let _ = std::fs::remove_file(&p_empty);
        assert!(res_empty.is_err(), "empty tokens must be rejected");

        // Duplicate tokenizer.ggml.tokens key must fail closed.
        let mut dup_buf = Vec::new();
        dup_buf.extend_from_slice(b"GGUF");
        dup_buf.extend_from_slice(&3u32.to_le_bytes());
        dup_buf.extend_from_slice(&0u64.to_le_bytes());
        dup_buf.extend_from_slice(&2u64.to_le_bytes());
        push_tokens_kv(&mut dup_buf, &["a"]);
        push_tokens_kv(&mut dup_buf, &["b"]);
        let p_dup = tmp_path("tok-dup");
        std::fs::write(&p_dup, &dup_buf).unwrap_or_else(|e| panic!("write dup gguf: {e}"));
        let res_dup = super::gguf_header_tokenizer_sha256(&p_dup);
        let _ = std::fs::remove_file(&p_dup);
        assert!(res_dup.is_err(), "duplicate tokens key must be rejected");
    }

    #[test]
    fn read_bounded_utf8_caps_proc_meminfo_at_128_kib() {
        let p = tmp_path("meminfo-cap");
        let mut content = String::from("MemTotal:       16777216 kB\n");
        while content.len() < 200 * 1024 {
            content.push_str("Cached:         1024 kB\n");
        }
        std::fs::write(&p, content.as_bytes()).unwrap_or_else(|e| panic!("write meminfo: {e}"));
        let bounded = super::read_bounded_utf8(&p, super::MAX_PROC_MEMINFO_BYTES)
            .unwrap_or_else(|| panic!("expected bounded read"));
        let _ = std::fs::remove_file(&p);
        assert_eq!(bounded.len(), 128 * 1024);
        assert_eq!(super::parse_proc_meminfo_total_mib(&bounded), Some(16_384));
    }
}
