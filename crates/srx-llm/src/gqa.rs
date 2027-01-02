#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Unified first-party pure-Rust GQA Transformer decoder over `candle-core` + `candle-nn`.
//!
//! Parameterizes `llama`, `mistral`, `qwen2`, and `qwen3` from GGUF metadata:
//! - Uses quantized `QTensor::embedding(&ids)` to avoid eager `F32` vocabulary dequantization.
//! - Keeps residual/hidden activations in `F32` for `QMetalStorage::fwd` compatibility.
//! - Dispatches `candle_nn::ops::sdpa` on Metal (`F16` static KV) and static `matmul` GQA on CPU.
//! - Shares tied `output.weight` / `token_embd.weight` via `Arc<QTensor>` without duplicate loads.

use crate::kv::{
    KvArena, KvQuant, KvSlot, SLOT_EDIT_MAX_TOKENS, SLOT_FG_MAX_CAP_TOKENS,
    compute_slot1_max_tokens_for_windows, parse_kv_quant_env,
};
use candle_core::quantized::{QMatMul, QTensor, gguf_file};
use candle_core::{D, DType, Device, Module, Tensor};
use srx_proto::{HoldReason, PipelineStagePlan, SpecDraftBatchReq, SpecVerifyBatchResp};
use std::io::{Read, Seek};
use std::sync::Arc;

const DEFAULT_MAX_CONTEXT: usize = 8_192;
const MIN_ROPE_LEN: usize = 2_048;
const ROPE_HEADROOM_TOKENS: usize = 4_096;

/// Hard upper bound on transformer layers accepted by [`ArchSpec::from_gguf`].
pub const MAX_GQA_LAYERS: usize = 256;
/// Hard upper bound on embedding dimension accepted by [`ArchSpec::from_gguf`].
pub const MAX_GQA_EMBEDDING_LENGTH: usize = 65_536;
/// Hard upper bound on attention or KV heads accepted by [`ArchSpec::from_gguf`].
pub const MAX_GQA_HEADS: usize = 1_024;
/// Hard upper bound on per-head dimension accepted by [`ArchSpec::from_gguf`].
pub const MAX_GQA_HEAD_DIM: usize = 4_096;
/// Hard upper bound on sparse MoE experts accepted by [`ArchSpec::from_gguf`].
pub const MAX_GQA_EXPERTS: usize = 512;

/// Long-context RoPE frequency scaling configuration parsed from GGUF metadata.
#[derive(Clone, Debug, PartialEq)]
pub enum RopeScaling {
    None,
    Linear {
        factor: f64,
    },
    Yarn {
        factor: f64,
        orig_ctx: usize,
        beta_fast: f64,
        beta_slow: f64,
        attn_factor: f64,
    },
    LongRope {
        orig_ctx: usize,
        attn_factor: f64,
    },
}

/// Architecture hyperparameters extracted from GGUF metadata.
/// MoE router gating function supported by [`GqaModel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoeGatingFunc {
    Softmax,
    Sigmoid,
    SoftmaxWeight,
}

#[derive(Clone, Debug)]
pub struct ArchSpec {
    pub arch: String,
    pub block_count: usize,
    pub embedding_length: usize,
    pub head_count: usize,
    pub head_count_kv: usize,
    pub head_dim: usize,
    pub rope_dim: usize,
    pub context_length: usize,
    pub rms_norm_eps: f64,
    pub rope_freq_base: f64,
    pub rope_freq_base_local: Option<f64>,
    pub rope_scaling: RopeScaling,
    pub rope_is_neox: bool,
    pub sliding_window: Option<usize>,
    pub sliding_window_pattern: Option<usize>,
    pub embed_scale: f32,
    pub attn_scale_div: f32,
    pub attn_scale_override: Option<f32>,
    pub residual_scale: f32,
    pub logit_scale: f32,
    pub logit_scale_is_mult: bool,
    pub parallel_residual: bool,
    pub expert_count: usize,
    pub expert_used_count: usize,
    pub norm_topk_prob: bool,
    pub expert_gating_func: MoeGatingFunc,
    pub expert_weights_scale: f32,
    pub leading_dense_block_count: usize,
    pub qk_norm_full_proj: bool,
    pub no_rope_layer_step: Option<usize>,
    pub attn_temp_scale: Option<(f32, usize)>,
    pub use_layer_norm: bool,
    pub chunked_attn: bool,
    pub use_post_rope_qk_l2_norm: bool,
    pub use_post_rope_qk_norm: bool,
    pub interleave_moe_layer_step: Option<usize>,
}

pub(crate) fn arch_meta_prefix(arch: &str) -> Option<&'static str> {
    match arch {
        "llama" | "mistral" => Some("llama"),
        "qwen2" => Some("qwen2"),
        "qwen3" => Some("qwen3"),
        "qwen2moe" => Some("qwen2moe"),
        "qwen3moe" => Some("qwen3moe"),
        "qwen2vl" => Some("qwen2vl"),
        "qwen3vl" => Some("qwen3vl"),
        "qwen3vlmoe" => Some("qwen3vlmoe"),
        "phi3" => Some("phi3"),
        "gemma3" => Some("gemma3"),
        "granite" => Some("granite"),
        "granitemoe" => Some("granitemoe"),
        "olmo2" => Some("olmo2"),
        "olmoe" => Some("olmoe"),
        "smollm3" => Some("smollm3"),
        "mistral3" => Some("mistral3"),
        "glm4" => Some("glm4"),
        "glm4moe" => Some("glm4moe"),
        "starcoder2" => Some("starcoder2"),
        "exaone4" => Some("exaone4"),
        "gpt-oss" => Some("gpt-oss"),
        "seed_oss" => Some("seed_oss"),
        "command-r" => Some("command-r"),
        "cohere2" => Some("cohere2"),
        "phimoe" => Some("phimoe"),
        "arcee" => Some("arcee"),
        "llama4" => Some("llama4"),
        "nemotron" => Some("nemotron"),
        "internlm2" => Some("internlm2"),
        "minicpm" => Some("minicpm"),
        "deepseek" => Some("deepseek"),
        "gemma" => Some("gemma"),
        "phi2" => Some("phi2"),
        "stablelm" => Some("stablelm"),
        "exaone" => Some("exaone"),
        "ernie4_5" => Some("ernie4_5"),
        "ernie4_5-moe" => Some("ernie4_5-moe"),
        "exaone-moe" => Some("exaone-moe"),
        "dots1" => Some("dots1"),
        "bailingmoe" => Some("bailingmoe"),
        "bailingmoe2" => Some("bailingmoe2"),
        "hunyuan-dense" => Some("hunyuan-dense"),
        "hunyuan-moe" => Some("hunyuan-moe"),
        "minimax-m2" => Some("minimax-m2"),
        "pangu-embedded" => Some("pangu-embedded"),
        "orion" => Some("orion"),
        "qwen" => Some("qwen"),
        "plamo" => Some("plamo"),
        "xverse" => Some("xverse"),
        "mellum" => Some("mellum"),
        "maincoder" => Some("maincoder"),
        "codeshell" => Some("codeshell"),
        "jais2" => Some("jais2"),
        "gptneox" => Some("gptneox"),
        "olmo" => Some("olmo"),
        "dbrx" => Some("dbrx"),
        "falcon" => Some("falcon"),
        "apertus" => Some("apertus"),
        "plamo3" => Some("plamo3"),
        "arctic" => Some("arctic"),
        "chatglm" => Some("chatglm"),
        "afmoe" => Some("afmoe"),
        "smallthinker" => Some("smallthinker"),
        "cohere2moe" => Some("cohere2moe"),
        "aion" => Some("aion"),
        "flint" => Some("flint"),
        "maion-coder" => Some("maion-coder"),
        "granite_swa" => Some("granite_swa"),
        "bienenelfe1" => Some("bienenelfe1"),
        "kolibri1" => Some("kolibri1"),
        "nanbeige" => Some("nanbeige"),
        "minicpm5_moe" => Some("minicpm5_moe"),
        "ergo" => Some("ergo"),
        "beam" => Some("beam"),
        "bitnet" => Some("bitnet"),
        "maple" => Some("maple"),
        "grovemoe" => Some("grovemoe"),
        "spark2_5" => Some("spark2_5"),
        "hy_v3" => Some("hy_v3"),
        "muse-glimmer" => Some("muse-glimmer"),
        "domynedge" => Some("domynedge"),
        "muse-spark" => Some("muse-spark"),
        "mimo2" => Some("mimo2"),
        "step35" => Some("step35"),
        "laguna" => Some("laguna"),
        "gpt2" => Some("gpt2"),
        "starcoder" => Some("starcoder"),
        "bloom" => Some("bloom"),
        "jais" => Some("jais"),
        "baichuan" => Some("baichuan"),
        "mpt" => Some("mpt"),
        "refact" => Some("refact"),
        "chameleon" => Some("chameleon"),
        "grok" => Some("grok"),
        "ricursive" => Some("ricursive"),
        "hunyuan_vl" => Some("hunyuan_vl"),
        "paddleocr" => Some("paddleocr"),
        "sensenova_u1" => Some("sensenova_u1"),
        "cogvlm" => Some("cogvlm"),
        "talkie" => Some("talkie"),
        _ => None,
    }
}

impl ArchSpec {
    /// Parses supported GGUF architecture metadata (`llama`, `mistral`, `qwen2`, `qwen3`, `qwen2moe`, `qwen3moe`, `qwen2vl`, `qwen3vl`, `qwen3vlmoe`, `hunyuan_vl`, `paddleocr`, `sensenova_u1`, `cogvlm`, `talkie`, `phi3`, `gemma3`, `granite`, `granitemoe`, `olmo2`, `olmoe`, `smollm3`, `mistral3`, `glm4`, `glm4moe`, `starcoder2`, `exaone4`, `gpt-oss`, `seed_oss`, `command-r`, `cohere2`, `phimoe`, `arcee`, `llama4`, `nemotron`, `internlm2`, `minicpm`, `deepseek`, `gemma`, `phi2`, `stablelm`, `exaone`, `ernie4_5`, `ernie4_5-moe`, `exaone-moe`, `dots1`, `bailingmoe`, `bailingmoe2`, `hunyuan-dense`, `hunyuan-moe`, `minimax-m2`, `pangu-embedded`, `orion`, `qwen`, `plamo`, `xverse`, `mellum`, `maincoder`, `codeshell`, `jais2`, `gptneox`, `olmo`, `dbrx`, `falcon`, `apertus`, `plamo3`, `arctic`, `chatglm`, `afmoe`, `smallthinker`, `cohere2moe`, `aion`, `flint`, `maion-coder`, `granite_swa`, `bienenelfe1`, `kolibri1`, `nanbeige`, `minicpm5_moe`, `ergo`, `beam`, `bitnet`, `maple`, `grovemoe`, `spark2_5`, `hy_v3`, `muse-glimmer`, `domynedge`, `muse-spark`, `mimo2`, `step35`, `laguna`, `gpt2`, `starcoder`, `bloom`, `jais`, `baichuan`, `mpt`, `refact`, `chameleon`, `grok`, `ricursive`).
    pub fn from_gguf(arch: &str, ct: &gguf_file::Content) -> candle_core::Result<Self> {
        let Some(prefix) = arch_meta_prefix(arch) else {
            candle_core::bail!("native gqa unsupported architecture: {arch}");
        };

        let raw_expert_count =
            meta_u32(ct, &format!("{prefix}.expert_count")).unwrap_or(0) as usize;
        if matches!(
            arch,
            "olmoe"
                | "glm4moe"
                | "gpt-oss"
                | "phimoe"
                | "llama4"
                | "deepseek"
                | "ernie4_5-moe"
                | "exaone-moe"
                | "dots1"
                | "bailingmoe"
                | "bailingmoe2"
                | "hunyuan-moe"
                | "minimax-m2"
                | "mellum"
                | "dbrx"
                | "arctic"
                | "afmoe"
                | "smallthinker"
                | "cohere2moe"
                | "flint"
                | "maion-coder"
                | "bienenelfe1"
                | "kolibri1"
                | "minicpm5_moe"
                | "ergo"
                | "beam"
                | "maple"
                | "grovemoe"
                | "hy_v3"
                | "muse-spark"
                | "mimo2"
                | "step35"
                | "laguna"
                | "grok"
                | "qwen3vlmoe"
        ) && raw_expert_count <= 1
        {
            candle_core::bail!("{arch} requires expert_count > 1, got {raw_expert_count}");
        }
        if raw_expert_count > MAX_GQA_EXPERTS {
            candle_core::bail!("invalid expert_count={raw_expert_count} (0..={MAX_GQA_EXPERTS})");
        }
        if matches!(
            arch,
            "hunyuan_vl" | "paddleocr" | "sensenova_u1" | "cogvlm" | "talkie"
        ) && raw_expert_count > 1
        {
            candle_core::bail!("{arch} does not support MoE (expert_count={raw_expert_count})");
        }
        let (expert_count, expert_used_count, norm_topk_prob) = if raw_expert_count > 1 {
            let used = meta_u32(ct, &format!("{prefix}.expert_used_count")).unwrap_or(0) as usize;
            if used == 0 || used > raw_expert_count {
                candle_core::bail!(
                    "invalid expert_used_count={used} for expert_count={raw_expert_count}"
                );
            }
            let norm = if matches!(arch, "mimo2" | "grok") {
                true
            } else if matches!(
                arch,
                "flint"
                    | "bienenelfe1"
                    | "kolibri1"
                    | "minicpm5_moe"
                    | "ergo"
                    | "beam"
                    | "muse-spark"
            ) {
                let key = format!("{prefix}.expert_weights_norm");
                meta_bool(ct, &key)
                    .ok_or_else(|| candle_core::Error::Msg(format!("{arch} requires {key}")))?
            } else {
                meta_bool(ct, &format!("{prefix}.norm_topk_prob"))
                    .or_else(|| meta_bool(ct, &format!("{prefix}.expert_weights_norm")))
                    .unwrap_or(matches!(
                        arch,
                        "llama"
                            | "mistral"
                            | "mistral3"
                            | "qwen3"
                            | "qwen3moe"
                            | "qwen3vlmoe"
                            | "granitemoe"
                            | "granite_swa"
                            | "phimoe"
                            | "minicpm"
                            | "ernie4_5-moe"
                            | "hunyuan-moe"
                            | "minimax-m2"
                            | "mellum"
                            | "dbrx"
                            | "arctic"
                            | "smallthinker"
                            | "maion-coder"
                            | "maple"
                            | "grovemoe"
                    ))
            };
            (raw_expert_count, used, norm)
        } else {
            (0, 0, false)
        };

        let raw_block_count = meta_u32_req(ct, &format!("{prefix}.block_count"))? as usize;
        if raw_block_count == 0 || raw_block_count > MAX_GQA_LAYERS {
            candle_core::bail!("invalid block_count={raw_block_count} (1..={MAX_GQA_LAYERS})");
        }
        let block_count = if arch == "nanbeige" {
            let num_loops = meta_u32(ct, "nanbeige.num_loops").unwrap_or(1) as usize;
            if num_loops == 0 {
                candle_core::bail!("invalid nanbeige.num_loops=0");
            }
            let total = raw_block_count.checked_mul(num_loops).ok_or_else(|| {
                candle_core::Error::Msg(format!(
                    "nanbeige logical block_count overflow ({raw_block_count} * {num_loops})"
                ))
            })?;
            if total > MAX_GQA_LAYERS {
                candle_core::bail!(
                    "invalid block_count={total} (1..={MAX_GQA_LAYERS}) from {raw_block_count} * {num_loops}"
                );
            }
            total
        } else if matches!(arch, "hy_v3" | "mimo2" | "step35") {
            let nextn =
                meta_u32(ct, &format!("{prefix}.nextn_predict_layers")).unwrap_or(0) as usize;
            if nextn >= raw_block_count {
                candle_core::bail!(
                    "invalid {prefix}.nextn_predict_layers={nextn} >= block_count={raw_block_count}"
                );
            }
            raw_block_count - nextn
        } else {
            raw_block_count
        };
        let embedding_length = meta_u32_req(ct, &format!("{prefix}.embedding_length"))? as usize;
        if embedding_length == 0 || embedding_length > MAX_GQA_EMBEDDING_LENGTH {
            candle_core::bail!(
                "invalid embedding_length={embedding_length} (1..={MAX_GQA_EMBEDDING_LENGTH})"
            );
        }
        let head_count = meta_u32_req(ct, &format!("{prefix}.attention.head_count"))? as usize;
        let head_count_kv = meta_u32(ct, &format!("{prefix}.attention.head_count_kv"))
            .map(|v| v as usize)
            .unwrap_or(head_count);
        if head_count == 0
            || head_count > MAX_GQA_HEADS
            || head_count_kv == 0
            || head_count_kv > MAX_GQA_HEADS
            || !head_count.is_multiple_of(head_count_kv)
        {
            candle_core::bail!(
                "invalid attention heads head_count={head_count} head_count_kv={head_count_kv}"
            );
        }

        let head_dim = match meta_u32(ct, &format!("{prefix}.attention.key_length")) {
            Some(v) => v as usize,
            None => {
                if !embedding_length.is_multiple_of(head_count) {
                    candle_core::bail!(
                        "embedding_length={embedding_length} not divisible by head_count={head_count}"
                    );
                }
                embedding_length / head_count
            }
        };
        if head_dim == 0 || head_dim > MAX_GQA_HEAD_DIM || !head_dim.is_multiple_of(2) {
            candle_core::bail!("invalid head_dim={head_dim} (2..={MAX_GQA_HEAD_DIM}, even)");
        }
        if let Some(value_len) = meta_u32(ct, &format!("{prefix}.attention.value_length"))
            && value_len as usize != head_dim
        {
            candle_core::bail!(
                "asymmetric attention.value_length={value_len} != head_dim={head_dim} unsupported"
            );
        }
        if head_count.checked_mul(head_dim).is_none() {
            candle_core::bail!("attention output dimension overflow");
        }
        if arch == "cogvlm"
            && (head_count_kv != head_count || head_count * head_dim != embedding_length)
        {
            candle_core::bail!(
                "cogvlm requires MHA with head_count_kv == head_count and head_count * head_dim == embedding_length"
            );
        }
        if arch == "sensenova_u1" {
            if head_dim < 4 || !head_dim.is_multiple_of(4) {
                candle_core::bail!("sensenova_u1 requires head_dim divisible by 4, got {head_dim}");
            }
            let spatial = meta_f32(ct, "sensenova_u1.rope.freq_base_spatial").ok_or_else(|| {
                candle_core::Error::Msg(
                    "sensenova_u1 requires positive sensenova_u1.rope.freq_base_spatial".to_owned(),
                )
            })?;
            if !spatial.is_finite() || spatial <= 0.0 {
                candle_core::bail!(
                    "sensenova_u1 requires positive sensenova_u1.rope.freq_base_spatial"
                );
            }
        }

        let raw_rope_dim = meta_u32(ct, &format!("{prefix}.rope.dimension_count"))
            .map(|v| v as usize)
            .unwrap_or(head_dim);
        let rope_dim = if arch == "step35" {
            if raw_rope_dim < 4 || raw_rope_dim > head_dim || !raw_rope_dim.is_multiple_of(4) {
                candle_core::bail!(
                    "invalid step35 rope_dim={raw_rope_dim} (4..={head_dim}, multiple of 4)"
                );
            }
            raw_rope_dim / 2
        } else if arch == "sensenova_u1" {
            // For 1D text inputs [t, 0, 0, 0], only the temporal half [0..head_dim/2) rotates.
            head_dim / 2
        } else {
            raw_rope_dim
        };
        if rope_dim == 0 || rope_dim > head_dim || !rope_dim.is_multiple_of(2) {
            candle_core::bail!("invalid rope_dim={rope_dim} (2..={head_dim}, even)");
        }
        if matches!(
            arch,
            "dbrx"
                | "falcon"
                | "apertus"
                | "plamo3"
                | "arctic"
                | "smallthinker"
                | "cohere2moe"
                | "flint"
                | "maion-coder"
                | "granite_swa"
                | "bienenelfe1"
                | "kolibri1"
                | "grovemoe"
                | "hy_v3"
                | "chameleon"
                | "grok"
                | "qwen2vl"
                | "qwen3vl"
                | "qwen3vlmoe"
                | "hunyuan_vl"
                | "paddleocr"
                | "cogvlm"
                | "talkie"
        ) && rope_dim != head_dim
        {
            candle_core::bail!(
                "{arch} requires rope_dim == head_dim (got {rope_dim} != {head_dim})"
            );
        }

        let context_length = meta_u32(ct, &format!("{prefix}.context_length"))
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_MAX_CONTEXT)
            .max(1);
        let (use_layer_norm, rms_norm_eps) = if arch == "cohere2moe" {
            let ln_eps = meta_f32(ct, "cohere2moe.attention.layer_norm_epsilon");
            let rms_eps = meta_f32(ct, "cohere2moe.attention.layer_norm_rms_epsilon");
            if ln_eps.is_none() && rms_eps.is_none() {
                candle_core::bail!(
                    "cohere2moe requires layer_norm_epsilon or layer_norm_rms_epsilon"
                );
            }
            let use_ln = rms_eps.is_none_or(|v| v == 0.0);
            let eps = if !use_ln {
                f64::from(rms_eps.unwrap_or_default())
            } else {
                f64::from(ln_eps.ok_or_else(|| {
                    candle_core::Error::Msg(
                        "cohere2moe requires layer_norm_epsilon when layer_norm_rms_epsilon is 0 or absent"
                            .to_owned(),
                    )
                })?)
            };
            (use_ln, eps)
        } else {
            let use_ln = matches!(
                arch,
                "starcoder2"
                    | "command-r"
                    | "cohere2"
                    | "nemotron"
                    | "phi2"
                    | "stablelm"
                    | "orion"
                    | "codeshell"
                    | "jais2"
                    | "gptneox"
                    | "olmo"
                    | "dbrx"
                    | "falcon"
                    | "gpt2"
                    | "starcoder"
                    | "bloom"
                    | "jais"
                    | "mpt"
            );
            let eps = if arch == "granite_swa" {
                meta_f32(ct, "granite_swa.attention.layer_norm_rms_epsilon")
                    .map(f64::from)
                    .ok_or_else(|| {
                        candle_core::Error::Msg(
                            "granite_swa requires granite_swa.attention.layer_norm_rms_epsilon"
                                .to_owned(),
                        )
                    })?
            } else if matches!(arch, "exaone" | "qwen") {
                meta_f32(ct, &format!("{prefix}.attention.layer_norm_rms_epsilon"))
                    .or_else(|| meta_f32(ct, &format!("{prefix}.attention.layer_norm_epsilon")))
                    .map(f64::from)
                    .unwrap_or(1e-5)
            } else {
                let norm_eps_key = if use_ln {
                    format!("{prefix}.attention.layer_norm_epsilon")
                } else {
                    format!("{prefix}.attention.layer_norm_rms_epsilon")
                };
                meta_f32(ct, &norm_eps_key).map(f64::from).unwrap_or(1e-5)
            };
            (use_ln, eps)
        };
        if !rms_norm_eps.is_finite() || rms_norm_eps <= 0.0 {
            candle_core::bail!("invalid rms_norm_eps={rms_norm_eps}");
        }
        let default_rope_base = if arch == "gemma3" {
            1_000_000.0
        } else {
            10_000.0
        };
        let mut rope_freq_base = if arch == "cogvlm" {
            // cogvlm.cpp::get_rope_params forces plain NeoX RoPE with freq_base = 10000.0.
            10_000.0
        } else {
            meta_f32(ct, &format!("{prefix}.rope.freq_base"))
                .map(f64::from)
                .unwrap_or(default_rope_base)
        };
        if !rope_freq_base.is_finite() || rope_freq_base <= 0.0 {
            candle_core::bail!("invalid rope_freq_base={rope_freq_base}");
        }
        if matches!(arch, "hunyuan-dense" | "hunyuan_vl")
            && let Some(alpha) = meta_f32(ct, &format!("{prefix}.rope.scaling.alpha"))
        {
            let alpha_f64 = f64::from(alpha);
            if !alpha_f64.is_finite() || alpha_f64 < 0.0 {
                candle_core::bail!("invalid rope.scaling.alpha={alpha}");
            }
            if alpha_f64 > 0.0 {
                if rope_dim <= 2 {
                    candle_core::bail!(
                        "{arch} rope.scaling.alpha requires rope_dim > 2, got {rope_dim}"
                    );
                }
                let scaled =
                    rope_freq_base * alpha_f64.powf(rope_dim as f64 / (rope_dim - 2) as f64);
                if !scaled.is_finite() || scaled <= 0.0 {
                    candle_core::bail!("invalid scaled rope_freq_base={scaled}");
                }
                rope_freq_base = scaled;
            }
        }
        let sliding_window = if arch == "llama4" {
            match meta_u32(ct, "llama4.attention.sliding_window") {
                Some(0) => None,
                Some(v) => Some(v as usize),
                None => Some(8_192),
            }
        } else if arch == "exaone-moe" {
            match meta_u32(ct, "exaone-moe.attention.sliding_window") {
                Some(v) if v > 0 => Some(v as usize),
                _ => candle_core::bail!("exaone-moe requires attention.sliding_window > 0"),
            }
        } else if arch == "cohere2moe" {
            match meta_u32(ct, "cohere2moe.attention.sliding_window") {
                Some(v) if v > 0 => Some(v as usize),
                _ => candle_core::bail!("cohere2moe requires attention.sliding_window > 0"),
            }
        } else if matches!(
            arch,
            "aion"
                | "flint"
                | "maion-coder"
                | "granite_swa"
                | "bienenelfe1"
                | "kolibri1"
                | "ergo"
                | "beam"
                | "maple"
                | "spark2_5"
                | "muse-glimmer"
                | "domynedge"
                | "muse-spark"
                | "mimo2"
                | "step35"
                | "ricursive"
        ) {
            match meta_u32(ct, &format!("{prefix}.attention.sliding_window")) {
                Some(v) if v > 0 && (arch != "aion" || v <= i32::MAX as u32) => Some(v as usize),
                _ => candle_core::bail!("{arch} requires attention.sliding_window > 0"),
            }
        } else {
            meta_u32(ct, &format!("{prefix}.attention.sliding_window"))
                .and_then(|v| (v > 0).then_some(v as usize))
        };
        if matches!(
            arch,
            "aion"
                | "flint"
                | "maion-coder"
                | "granite_swa"
                | "bienenelfe1"
                | "kolibri1"
                | "beam"
                | "maple"
                | "spark2_5"
                | "domynedge"
                | "muse-spark"
        ) {
            let mask = meta_bool_array_req(
                ct,
                &format!("{prefix}.attention.sliding_window_pattern"),
                block_count,
            )?;
            if arch == "beam" && !mask.iter().any(|&b| b) {
                candle_core::bail!("beam: sliding window pattern has no sliding window layer");
            }
            if arch == "domynedge" {
                let rope_mask =
                    meta_bool_array_req(ct, "domynedge.attention.rope_pattern", block_count)?;
                let n_rot_swa = meta_u32_req(ct, "domynedge.rope.dimension_count_swa")? as usize;
                if n_rot_swa > head_dim || !n_rot_swa.is_multiple_of(2) {
                    candle_core::bail!(
                        "invalid domynedge.rope.dimension_count_swa={n_rot_swa} (0..={head_dim}, even)"
                    );
                }
                if n_rot_swa == 0
                    && mask
                        .iter()
                        .zip(rope_mask.iter())
                        .any(|(&swa, &rp)| swa && rp)
                {
                    candle_core::bail!(
                        "domynedge requires rope.dimension_count_swa > 0 when SWA layers use RoPE"
                    );
                }
                if let Some(k_swa) = meta_u32(ct, "domynedge.attention.key_length_swa")
                    && k_swa as usize != head_dim
                {
                    candle_core::bail!(
                        "domynedge heterogeneous attention.key_length_swa={k_swa} != head_dim={head_dim} unsupported"
                    );
                }
                if let Some(v_swa) = meta_u32(ct, "domynedge.attention.value_length_swa")
                    && v_swa as usize != head_dim
                {
                    candle_core::bail!(
                        "domynedge heterogeneous attention.value_length_swa={v_swa} != head_dim={head_dim} unsupported"
                    );
                }
            }
        }
        if arch == "mimo2" {
            let _ = meta_bool_array_req_prefix(
                ct,
                "mimo2.attention.sliding_window_pattern",
                block_count,
                raw_block_count,
            )?;
            validate_pos_u32_or_array(ct, "mimo2.expert_feed_forward_length")?;
            if let Some(vs) = meta_f32(ct, "mimo2.attention.value_scale")
                && (!vs.is_finite() || vs <= 0.0)
            {
                candle_core::bail!("invalid mimo2.attention.value_scale={vs}");
            }
        }
        if arch == "step35" {
            let _ = meta_bool_array_req_prefix(
                ct,
                "step35.attention.sliding_window_pattern",
                block_count,
                raw_block_count,
            )?;
            validate_pos_u32_or_array(ct, "step35.expert_feed_forward_length")?;
            for key in ["step35.swiglu_clamp_exp", "step35.swiglu_clamp_shexp"] {
                if let Some(clamps) =
                    meta_f32_per_layer_opt_prefix(ct, key, block_count, raw_block_count)?
                {
                    for (idx, &v) in clamps.iter().enumerate() {
                        if v < 0.0 {
                            candle_core::bail!("invalid {key}[{idx}]={v}");
                        }
                    }
                }
            }
        }
        if arch == "chameleon" {
            let _ = parse_opt_strict_bool(ct, "chameleon.swin_norm")?;
        }
        if arch == "grok" {
            validate_pos_u32_or_array(ct, "grok.expert_feed_forward_length")?;
            let _ = parse_attn_logit_softcap(arch, ct)?;
            if let Some(rcap) = meta_f32(ct, "grok.router_logit_softcapping")
                && (!rcap.is_finite() || rcap < 0.0)
            {
                candle_core::bail!("invalid grok.router_logit_softcapping={rcap}");
            }
            if let Some(val) = ct.metadata.get("grok.attention.temperature_length") {
                match val {
                    gguf_file::Value::U8(_)
                    | gguf_file::Value::U16(_)
                    | gguf_file::Value::U32(_)
                    | gguf_file::Value::U64(_) => {}
                    gguf_file::Value::I8(v) if *v >= 0 => {}
                    gguf_file::Value::I16(v) if *v >= 0 => {}
                    gguf_file::Value::I32(v) if *v >= 0 => {}
                    gguf_file::Value::I64(v) if *v >= 0 => {}
                    _ => candle_core::bail!("invalid grok.attention.temperature_length"),
                }
            }
        }
        if arch == "ricursive" {
            let _ = validate_ricursive_swa_and_rope(ct, block_count)?;
            if let Some(clamps) = meta_f32_per_layer_opt_prefix(
                ct,
                "ricursive.swiglu_clamp",
                block_count,
                block_count,
            )? {
                for (idx, &v) in clamps.iter().enumerate() {
                    if v < 0.0 {
                        candle_core::bail!("invalid ricursive.swiglu_clamp[{idx}]={v}");
                    }
                }
            }
            validate_ricursive_uniform_tensor(ct, block_count, "attn_gate.weight")?;
            validate_ricursive_uniform_tensor(ct, block_count, "attn_vres_lambda.weight")?;
        }
        if matches!(arch, "qwen3vl" | "qwen3vlmoe") {
            let _ = validate_opt_nonneg_int(ct, &format!("{prefix}.n_deepstack_layers"))?;
        }
        if arch == "qwen3vlmoe"
            && ct
                .metadata
                .contains_key("qwen3vlmoe.expert_feed_forward_length")
        {
            validate_pos_u32_or_array(ct, "qwen3vlmoe.expert_feed_forward_length")?;
        }
        if arch == "laguna" {
            validate_pos_u32_or_array(ct, "laguna.expert_feed_forward_length")?;
            if let Some(n_rot_swa) = meta_u32(ct, "laguna.rope.dimension_count_swa") {
                let d = n_rot_swa as usize;
                if d == 0 || d > head_dim || !d.is_multiple_of(2) {
                    candle_core::bail!(
                        "invalid laguna.rope.dimension_count_swa={d} (2..={head_dim}, even)"
                    );
                }
            }
        }
        if arch == "muse-spark" {
            let pne = meta_f32(ct, "muse-spark.post_norm_epsilon").ok_or_else(|| {
                candle_core::Error::Msg(
                    "muse-spark requires muse-spark.post_norm_epsilon".to_owned(),
                )
            })?;
            if !pne.is_finite() || pne <= 0.0 {
                candle_core::bail!("invalid muse-spark.post_norm_epsilon={pne}");
            }
            let latent = meta_u32_req(ct, "muse-spark.moe_latent_size")?;
            if latent == 0 {
                candle_core::bail!("invalid muse-spark.moe_latent_size=0");
            }
            let cap = meta_f32(ct, "muse-spark.final_logit_softcapping").ok_or_else(|| {
                candle_core::Error::Msg(
                    "muse-spark requires muse-spark.final_logit_softcapping".to_owned(),
                )
            })?;
            if !cap.is_finite() || cap < 0.0 {
                candle_core::bail!("invalid muse-spark.final_logit_softcapping={cap}");
            }
        }
        if matches!(arch, "ergo" | "muse-glimmer" | "laguna")
            && matches!(
                ct.metadata
                    .get(&format!("{prefix}.attention.sliding_window_pattern")),
                Some(gguf_file::Value::Array(_))
            )
        {
            let _ = meta_bool_array_req(
                ct,
                &format!("{prefix}.attention.sliding_window_pattern"),
                block_count,
            )?;
        }
        if matches!(arch, "beam" | "muse-glimmer")
            && let Some(cap) = meta_f32(ct, &format!("{prefix}.final_logit_softcapping"))
            && (!cap.is_finite() || cap < 0.0)
        {
            candle_core::bail!("invalid {prefix}.final_logit_softcapping={cap}");
        }
        if arch == "minicpm5_moe" {
            let _ = meta_u32_req(ct, "minicpm5_moe.expert_shared_count")?;
        }
        if arch == "bitnet"
            && let Some(val) = ct.metadata.get("bitnet.hidden_activation")
        {
            let s = val.to_string().map_err(|_| {
                candle_core::Error::Msg("invalid bitnet.hidden_activation".to_owned())
            })?;
            let _ = parse_bitnet_hidden_activation(s)?;
        }
        if arch == "maple" {
            let clamps =
                meta_f32_per_layer_req(ct, "maple", "maple.swiglu_clamp_exp", block_count)?;
            for (idx, &v) in clamps.iter().enumerate() {
                if v < 0.0 {
                    candle_core::bail!("invalid maple.swiglu_clamp_exp[{idx}]={v}");
                }
            }
        }
        if arch == "grovemoe" {
            let epg = meta_u32_req(ct, "grovemoe.experts_per_group")? as usize;
            if epg == 0 || !expert_count.is_multiple_of(epg) {
                candle_core::bail!(
                    "invalid grovemoe.experts_per_group={epg} for expert_count={expert_count}"
                );
            }
            let scale = meta_f32(ct, "grovemoe.expert_group_scale").ok_or_else(|| {
                candle_core::Error::Msg("grovemoe requires grovemoe.expert_group_scale".to_owned())
            })?;
            if !scale.is_finite() {
                candle_core::bail!("invalid grovemoe.expert_group_scale={scale}");
            }
        }
        if arch == "granite_swa" {
            if ct
                .metadata
                .contains_key("granite_swa.attention.rope_pattern")
            {
                let _ = meta_bool_array_req(ct, "granite_swa.attention.rope_pattern", block_count)?;
            }
            if let Some(gguf_file::Value::Array(ds)) =
                ct.metadata.get("granite_swa.deepstack_mapping")
                && ds.iter().any(|v| match v {
                    gguf_file::Value::I8(n) => *n >= 0,
                    gguf_file::Value::I16(n) => *n >= 0,
                    gguf_file::Value::I32(n) => *n >= 0,
                    gguf_file::Value::I64(n) => *n >= 0,
                    gguf_file::Value::U8(_)
                    | gguf_file::Value::U16(_)
                    | gguf_file::Value::U32(_)
                    | gguf_file::Value::U64(_) => true,
                    _ => false,
                })
            {
                candle_core::bail!("granite_swa multimodal deepstack_mapping unsupported");
            }
        }
        if matches!(arch, "bienenelfe1" | "kolibri1") {
            if meta_u32(ct, &format!("{prefix}.expert_shared_count")) != Some(1) {
                candle_core::bail!("{arch} requires expert_shared_count == 1");
            }
            if meta_u32(ct, &format!("{prefix}.expert_shared_feed_forward_length")).unwrap_or(0)
                == 0
            {
                candle_core::bail!("{arch} requires expert_shared_feed_forward_length > 0");
            }
        }
        if arch == "flint" {
            let _ = meta_bool_array_req(ct, "flint.attention.rope_pattern", block_count)?;
            let _ = meta_u32_req(ct, "flint.expert_shared_count")?;
        }
        if arch == "maion-coder" {
            let latent = meta_u32_req(ct, "maion-coder.moe_latent_size")?;
            if latent == 0 {
                candle_core::bail!("invalid moe_latent_size=0");
            }
        }
        let chunked_attn = arch == "llama4" && sliding_window.is_some();
        let rope_freq_base_local = if arch == "gemma3" {
            let local = meta_f32(ct, "gemma3.rope.local_freq_base")
                .map(f64::from)
                .unwrap_or(10_000.0);
            if !local.is_finite() || local <= 0.0 {
                candle_core::bail!("invalid rope_freq_base_local={local}");
            }
            Some(local)
        } else if matches!(arch, "aion" | "muse-spark") {
            let key = format!("{prefix}.rope.freq_base_swa");
            let local = meta_f32(ct, &key)
                .ok_or_else(|| candle_core::Error::Msg(format!("{arch} requires {key}")))
                .map(f64::from)?;
            if !local.is_finite() || local <= 0.0 {
                candle_core::bail!("invalid rope_freq_base_local={local}");
            }
            Some(local)
        } else if arch == "domynedge" {
            Some(rope_freq_base)
        } else if arch == "beam" {
            match meta_f32(ct, "beam.rope.freq_base_swa") {
                Some(v) => {
                    let local = f64::from(v);
                    if !local.is_finite() || local <= 0.0 {
                        candle_core::bail!("invalid rope_freq_base_local={local}");
                    }
                    Some(local)
                }
                None => None,
            }
        } else if matches!(
            arch,
            "olmo2"
                | "gpt-oss"
                | "llama4"
                | "mellum"
                | "plamo3"
                | "afmoe"
                | "smallthinker"
                | "cohere2moe"
                | "maple"
                | "spark2_5"
                | "muse-glimmer"
                | "mimo2"
                | "step35"
                | "laguna"
                | "ricursive"
        ) && sliding_window.is_some()
        {
            let local = meta_f32(ct, &format!("{prefix}.rope.freq_base_swa"))
                .map(f64::from)
                .unwrap_or(rope_freq_base);
            if !local.is_finite() || local <= 0.0 {
                candle_core::bail!("invalid rope_freq_base_local={local}");
            }
            Some(local)
        } else {
            None
        };
        let rope_scaling = if arch == "cogvlm" {
            RopeScaling::None
        } else {
            parse_rope_scaling(ct, prefix, context_length)?
        };
        if matches!(arch, "qwen2vl" | "qwen3vl" | "qwen3vlmoe" | "paddleocr") {
            validate_mrope_sections(ct, prefix, head_dim, true)?;
        } else if arch == "hunyuan_vl" {
            validate_mrope_sections(ct, prefix, head_dim, false)?;
        } else if let Some(gguf_file::Value::Array(sections)) = ct
            .metadata
            .get(&format!("{prefix}.rope.dimension_sections"))
            && sections.iter().any(|v| match v {
                gguf_file::Value::U8(n) => *n > 0,
                gguf_file::Value::I8(n) => *n > 0,
                gguf_file::Value::U16(n) => *n > 0,
                gguf_file::Value::I16(n) => *n > 0,
                gguf_file::Value::U32(n) => *n > 0,
                gguf_file::Value::I32(n) => *n > 0,
                gguf_file::Value::U64(n) => *n > 0,
                gguf_file::Value::I64(n) => *n > 0,
                _ => false,
            })
        {
            candle_core::bail!("multimodal M-RoPE rope.dimension_sections unsupported");
        }
        let rope_is_neox = matches!(
            arch,
            "qwen2"
                | "qwen3"
                | "qwen2moe"
                | "qwen3moe"
                | "qwen2vl"
                | "qwen3vl"
                | "qwen3vlmoe"
                | "phi3"
                | "gemma3"
                | "olmo2"
                | "olmoe"
                | "glm4moe"
                | "starcoder2"
                | "exaone4"
                | "gpt-oss"
                | "seed_oss"
                | "phimoe"
                | "nemotron"
                | "gemma"
                | "phi2"
                | "stablelm"
                | "exaone"
                | "exaone-moe"
                | "dots1"
                | "bailingmoe2"
                | "hunyuan-dense"
                | "hunyuan-moe"
                | "minimax-m2"
                | "pangu-embedded"
                | "orion"
                | "qwen"
                | "plamo"
                | "mellum"
                | "codeshell"
                | "jais2"
                | "gptneox"
                | "dbrx"
                | "falcon"
                | "apertus"
                | "plamo3"
                | "afmoe"
                | "smallthinker"
                | "aion"
                | "flint"
                | "maion-coder"
                | "bienenelfe1"
                | "kolibri1"
                | "minicpm5_moe"
                | "beam"
                | "bitnet"
                | "maple"
                | "grovemoe"
                | "spark2_5"
                | "hy_v3"
                | "domynedge"
                | "mimo2"
                | "step35"
                | "laguna"
                | "grok"
                | "ricursive"
                | "hunyuan_vl"
                | "paddleocr"
                | "sensenova_u1"
                | "cogvlm"
                | "talkie"
        );
        let expert_gating_func = match meta_u32(ct, &format!("{prefix}.expert_gating_func")) {
            None | Some(0) => match arch {
                "exaone-moe" | "bailingmoe2" | "flint" | "bienenelfe1" | "kolibri1"
                | "muse-spark" => {
                    candle_core::bail!("{arch} requires expert_gating_func (1..=3)")
                }
                "glm4moe" | "llama4" | "minimax-m2" | "afmoe" | "cohere2moe" | "minicpm5_moe"
                | "ergo" | "beam" | "hy_v3" | "mimo2" | "step35" | "laguna" => {
                    MoeGatingFunc::Sigmoid
                }
                "gpt-oss" => MoeGatingFunc::SoftmaxWeight,
                _ => MoeGatingFunc::Softmax,
            },
            Some(1) => MoeGatingFunc::Softmax,
            Some(2) => MoeGatingFunc::Sigmoid,
            Some(3) => MoeGatingFunc::SoftmaxWeight,
            Some(other) => candle_core::bail!("unsupported expert_gating_func={other}"),
        };
        let expert_weights_scale =
            if matches!(arch, "minicpm5_moe" | "ergo" | "beam" | "muse-spark") {
                let key = format!("{prefix}.expert_weights_scale");
                meta_f32(ct, &key)
                    .ok_or_else(|| candle_core::Error::Msg(format!("{arch} requires {key}")))?
            } else {
                meta_f32(ct, &format!("{prefix}.expert_weights_scale")).unwrap_or(1.0)
            };
        if !expert_weights_scale.is_finite() || expert_weights_scale <= 0.0 {
            candle_core::bail!("invalid expert_weights_scale={expert_weights_scale}");
        }
        let leading_dense_block_count = if matches!(
            arch,
            "cohere2moe" | "flint" | "minicpm5_moe" | "ergo" | "beam" | "laguna"
        ) {
            meta_u32_req(ct, &format!("{prefix}.leading_dense_block_count"))? as usize
        } else {
            meta_u32(ct, &format!("{prefix}.leading_dense_block_count")).unwrap_or(0) as usize
        };
        if leading_dense_block_count > block_count {
            candle_core::bail!(
                "invalid leading_dense_block_count={leading_dense_block_count} > block_count={block_count}"
            );
        }
        if arch == "ergo" {
            let shexp_ff = meta_u32_req(ct, "ergo.expert_shared_feed_forward_length")?;
            if shexp_ff == 0 && leading_dense_block_count < block_count {
                candle_core::bail!("ergo requires expert_shared_feed_forward_length > 0");
            }
        }
        let interleave_moe_layer_step = if arch == "llama4" {
            match meta_u32(ct, "llama4.interleave_moe_layer_step") {
                Some(0) => candle_core::bail!("invalid interleave_moe_layer_step=0"),
                Some(step) => Some(step as usize),
                None => Some(1),
            }
        } else if matches!(arch, "ernie4_5-moe" | "maion-coder") {
            let step = meta_u32_req(ct, &format!("{prefix}.interleave_moe_layer_step"))? as usize;
            if step == 0 {
                candle_core::bail!("invalid interleave_moe_layer_step=0");
            }
            Some(step)
        } else {
            None
        };
        let qk_norm_full_proj = matches!(arch, "olmo2" | "olmoe" | "minimax-m2" | "mpt");
        let sliding_window_pattern =
            if matches!(arch, "ergo" | "muse-glimmer" | "laguna" | "ricursive")
                && matches!(
                    ct.metadata
                        .get(&format!("{prefix}.attention.sliding_window_pattern")),
                    Some(gguf_file::Value::Array(_))
                )
            {
                None
            } else if matches!(
                arch,
                "gemma3"
                    | "olmo2"
                    | "exaone4"
                    | "exaone-moe"
                    | "gpt-oss"
                    | "cohere2"
                    | "llama4"
                    | "mellum"
                    | "plamo3"
                    | "afmoe"
                    | "smallthinker"
                    | "cohere2moe"
                    | "ergo"
                    | "muse-glimmer"
                    | "laguna"
                    | "ricursive"
            ) {
                let raw_pat = meta_u32(ct, &format!("{prefix}.attention.sliding_window_pattern"))
                    .or_else(|| meta_u32(ct, &format!("{prefix}.attention.sliding_window_type")));
                if raw_pat == Some(0) {
                    candle_core::bail!("invalid sliding_window_pattern=0");
                }
                let default_pat = if arch == "gpt-oss" {
                    2
                } else if arch == "ricursive" {
                    5
                } else if arch == "plamo3" {
                    8
                } else if matches!(
                    arch,
                    "olmo2"
                        | "exaone4"
                        | "exaone-moe"
                        | "cohere2"
                        | "llama4"
                        | "mellum"
                        | "afmoe"
                        | "smallthinker"
                        | "cohere2moe"
                        | "aion"
                        | "flint"
                        | "ergo"
                        | "muse-glimmer"
                        | "laguna"
                ) {
                    4
                } else {
                    6
                };
                match raw_pat {
                    Some(p) => Some(p as usize),
                    None if sliding_window.is_some() => Some(default_pat),
                    None => None,
                }
            } else {
                None
            };
        let embed_scale = if matches!(arch, "gemma" | "gemma3" | "afmoe") {
            (embedding_length as f32).sqrt()
        } else if arch == "minicpm" {
            let es = meta_f32(ct, "minicpm.embedding_scale").unwrap_or(12.0);
            if !es.is_finite() || es <= 0.0 {
                candle_core::bail!("invalid embedding_scale={es}");
            }
            es
        } else if arch == "grok" {
            let es = meta_f32(ct, "grok.embedding_scale").unwrap_or(78.383_67_f32);
            if !es.is_finite() || es <= 0.0 {
                candle_core::bail!("invalid embedding_scale={es}");
            }
            es
        } else if arch == "ricursive" {
            let es = meta_f32(ct, "ricursive.embedding_scale").unwrap_or(1.0);
            if !es.is_finite() || es <= 0.0 {
                candle_core::bail!("invalid embedding_scale={es}");
            }
            es
        } else if matches!(arch, "granite" | "granitemoe" | "granite_swa") {
            let es = meta_f32(ct, &format!("{prefix}.embedding_scale")).unwrap_or(1.0);
            if !es.is_finite() || es <= 0.0 {
                candle_core::bail!("invalid embedding_scale={es}");
            }
            es
        } else {
            1.0
        };
        let attn_scale_div = if arch == "gemma3" {
            let div = meta_f32(ct, "gemma3.attention.query_pre_attn_scalar")
                .or_else(|| {
                    meta_u32(ct, "gemma3.attention.query_pre_attn_scalar").map(|v| v as f32)
                })
                .unwrap_or(head_dim as f32);
            if !div.is_finite() || div <= 0.0 {
                candle_core::bail!("invalid query_pre_attn_scalar={div}");
            }
            div
        } else {
            head_dim as f32
        };
        let _ = parse_alibi_max_bias_for_arch(arch, ct, block_count)?;
        let attn_scale_override = if arch == "jais" {
            Some(1.0 / (head_dim as f32))
        } else if arch == "grok" {
            Some(1.0)
        } else if matches!(
            arch,
            "granite"
                | "granitemoe"
                | "granite_swa"
                | "smollm3"
                | "mistral3"
                | "seed_oss"
                | "arcee"
                | "llama4"
                | "minicpm"
                | "deepseek"
                | "apertus"
                | "nanbeige"
        ) {
            match meta_f32(ct, &format!("{prefix}.attention.scale")) {
                Some(s) => {
                    if !s.is_finite() || s <= 0.0 {
                        candle_core::bail!("invalid attention.scale={s}");
                    }
                    Some(s)
                }
                None => None,
            }
        } else {
            None
        };
        let no_rope_layer_step = if arch == "smollm3" {
            match meta_u32(ct, "smollm3.rope.no_rope_layer_step") {
                Some(0) => candle_core::bail!("invalid no_rope_layer_step=0"),
                Some(step) => Some(step as usize),
                None => Some(4),
            }
        } else if arch == "llama4" && sliding_window.is_some() {
            match meta_u32(ct, "llama4.rope.no_rope_layer_step") {
                Some(0) => None,
                Some(step) => Some(step as usize),
                None => sliding_window_pattern,
            }
        } else if arch == "afmoe" && sliding_window.is_some() {
            match meta_u32(ct, "afmoe.rope.no_rope_layer_step") {
                Some(0) => candle_core::bail!("invalid no_rope_layer_step=0"),
                Some(step) => Some(step as usize),
                None => sliding_window_pattern,
            }
        } else if matches!(
            arch,
            "exaone4" | "exaone-moe" | "cohere2" | "smallthinker" | "cohere2moe"
        ) && sliding_window.is_some()
        {
            sliding_window_pattern
        } else {
            None
        };
        let attn_temp_scale = if arch == "mistral3" {
            match meta_f32(ct, "mistral3.attention.temperature_scale") {
                Some(s) if !s.is_finite() || s < 0.0 => {
                    candle_core::bail!("invalid attention.temperature_scale={s}");
                }
                Some(s) if s > 0.0 => {
                    let floor_scale = meta_u32(ct, "mistral3.rope.scaling.original_context_length")
                        .unwrap_or(0) as usize;
                    if floor_scale == 0 {
                        candle_core::bail!(
                            "mistral3 attention.temperature_scale requires rope.scaling.original_context_length > 0"
                        );
                    }
                    Some((s, floor_scale))
                }
                _ => None,
            }
        } else if arch == "llama4"
            && let Some(sw) = sliding_window
            && no_rope_layer_step.is_some()
        {
            match meta_f32(ct, "llama4.attention.temperature_scale") {
                Some(s) if !s.is_finite() || s < 0.0 => {
                    candle_core::bail!("invalid attention.temperature_scale={s}");
                }
                Some(s) if s > 0.0 => Some((s, sw)),
                Some(_) => None,
                None => Some((0.1, sw)),
            }
        } else if arch == "beam" {
            let temp_scale = meta_f32(ct, "beam.attention.temperature_scale").unwrap_or(0.1);
            if !temp_scale.is_finite() || temp_scale == 0.0 {
                candle_core::bail!("beam: attention.temperature_scale must be nonzero");
            }
            let temp_len = meta_u32(ct, "beam.attention.temperature_length").unwrap_or(2_048);
            if temp_len == 0 {
                candle_core::bail!("beam: attention.temperature_length must be positive");
            }
            Some((temp_scale, temp_len as usize))
        } else {
            None
        };
        let use_post_rope_qk_l2_norm = arch == "llama4" && expert_count != 128;
        let use_post_rope_qk_norm = matches!(
            arch,
            "hunyuan-dense" | "hunyuan-moe" | "hunyuan_vl" | "maincoder" | "talkie"
        );
        let residual_scale = if arch == "minicpm" {
            let default_rs = 1.4_f32 / (block_count as f32).sqrt();
            let rs = meta_f32(ct, "minicpm.residual_scale").unwrap_or(default_rs);
            if !rs.is_finite() || rs <= 0.0 {
                candle_core::bail!("invalid residual_scale={rs}");
            }
            rs
        } else if matches!(arch, "granite" | "granitemoe" | "granite_swa") {
            let rs = meta_f32(ct, &format!("{prefix}.residual_scale")).unwrap_or(1.0);
            if !rs.is_finite() || rs <= 0.0 {
                candle_core::bail!("invalid residual_scale={rs}");
            }
            rs
        } else {
            1.0
        };
        let logit_scale = if arch == "minicpm" {
            let default_ls = (embedding_length as f32) / 256.0;
            let ls = meta_f32(ct, "minicpm.logit_scale").unwrap_or(default_ls);
            if !ls.is_finite() || ls <= 0.0 {
                candle_core::bail!("invalid logit_scale={ls}");
            }
            ls
        } else if arch == "cohere2moe" {
            let ls = meta_f32(ct, "cohere2moe.logit_scale").ok_or_else(|| {
                candle_core::Error::Msg("cohere2moe requires cohere2moe.logit_scale".to_owned())
            })?;
            if !ls.is_finite() || ls <= 0.0 {
                candle_core::bail!("invalid logit_scale={ls}");
            }
            ls
        } else if arch == "granite_swa" {
            let ls = meta_f32(ct, "granite_swa.logit_scale").ok_or_else(|| {
                candle_core::Error::Msg("granite_swa requires granite_swa.logit_scale".to_owned())
            })?;
            if !ls.is_finite() || ls <= 0.0 {
                candle_core::bail!("invalid logit_scale={ls}");
            }
            ls
        } else if matches!(arch, "muse-glimmer" | "muse-spark" | "talkie") {
            let key = format!("{prefix}.logit_scale");
            let ls = meta_f32(ct, &key)
                .ok_or_else(|| candle_core::Error::Msg(format!("{arch} requires {key}")))?;
            if !ls.is_finite() || ls <= 0.0 {
                candle_core::bail!("invalid logit_scale={ls}");
            }
            ls
        } else if arch == "grok" {
            let ls = meta_f32(ct, "grok.logit_scale").unwrap_or(0.577_350_26_f32);
            if !ls.is_finite() || ls <= 0.0 {
                candle_core::bail!("invalid logit_scale={ls}");
            }
            ls
        } else if matches!(arch, "granite" | "granitemoe" | "command-r" | "cohere2") {
            let ls = meta_f32(ct, &format!("{prefix}.logit_scale")).unwrap_or(1.0);
            if !ls.is_finite() || ls <= 0.0 {
                candle_core::bail!("invalid logit_scale={ls}");
            }
            ls
        } else {
            1.0
        };
        let logit_scale_is_mult = matches!(
            arch,
            "command-r"
                | "cohere2"
                | "cohere2moe"
                | "muse-glimmer"
                | "muse-spark"
                | "grok"
                | "talkie"
        );
        let parallel_residual = if arch == "gptneox" {
            meta_bool(ct, "gptneox.use_parallel_residual").unwrap_or(true)
        } else {
            matches!(
                arch,
                "command-r" | "cohere2" | "cohere2moe" | "phi2" | "plamo" | "falcon"
            )
        };

        Ok(Self {
            arch: arch.to_owned(),
            block_count,
            embedding_length,
            head_count,
            head_count_kv,
            head_dim,
            rope_dim,
            context_length,
            rms_norm_eps,
            rope_freq_base,
            rope_freq_base_local,
            rope_scaling,
            rope_is_neox,
            sliding_window,
            sliding_window_pattern,
            embed_scale,
            attn_scale_div,
            attn_scale_override,
            residual_scale,
            logit_scale,
            logit_scale_is_mult,
            parallel_residual,
            expert_count,
            expert_used_count,
            norm_topk_prob,
            expert_gating_func,
            expert_weights_scale,
            leading_dense_block_count,
            qk_norm_full_proj,
            no_rope_layer_step,
            attn_temp_scale,
            use_layer_norm,
            chunked_attn,
            use_post_rope_qk_l2_norm,
            use_post_rope_qk_norm,
            interleave_moe_layer_step,
        })
    }

    fn apply_logit_scale(&self, logits: Tensor) -> candle_core::Result<Tensor> {
        if self.logit_scale == 1.0 {
            Ok(logits)
        } else if self.logit_scale_is_mult {
            logits * f64::from(self.logit_scale)
        } else {
            logits * (1.0 / f64::from(self.logit_scale))
        }
    }
}

fn parse_final_logit_softcap(
    spec: &ArchSpec,
    ct: &gguf_file::Content,
) -> candle_core::Result<Option<f32>> {
    if matches!(
        spec.arch.as_str(),
        "beam" | "muse-glimmer" | "muse-spark" | "grok"
    ) {
        let key = format!("{}.final_logit_softcapping", spec.arch);
        match meta_f32(ct, &key) {
            Some(v) if !v.is_finite() || v < 0.0 => {
                candle_core::bail!("invalid {key}={v}");
            }
            Some(v) if v > 0.0 => Ok(Some(v)),
            _ => Ok(None),
        }
    } else {
        Ok(None)
    }
}

fn parse_attn_logit_softcap(
    arch: &str,
    ct: &gguf_file::Content,
) -> candle_core::Result<Option<(f32, f32)>> {
    if arch != "grok" {
        return Ok(None);
    }
    let pre_scale = meta_f32(ct, "grok.attention.output_scale").unwrap_or(0.088_388_35_f32);
    if !pre_scale.is_finite() || pre_scale <= 0.0 {
        candle_core::bail!("invalid grok.attention.output_scale={pre_scale}");
    }
    let softcap = meta_f32(ct, "grok.attention.logit_softcapping").unwrap_or(30.0_f32);
    if !softcap.is_finite() || softcap <= 0.0 {
        candle_core::bail!("invalid grok.attention.logit_softcapping={softcap}");
    }
    Ok(Some((pre_scale, softcap)))
}

fn apply_chameleon_image_token_mask(
    spec: &ArchSpec,
    logits: Tensor,
) -> candle_core::Result<Tensor> {
    const IMG_TOKEN_START: usize = 4;
    const IMG_TOKEN_END: usize = 8_196;
    if spec.arch != "chameleon" {
        return Ok(logits);
    }
    let vocab = logits.dim(D::Minus1)?;
    if vocab < IMG_TOKEN_END {
        return Ok(logits);
    }
    let prefix = logits.narrow(D::Minus1, 0, IMG_TOKEN_START)?;
    let mut mask_shape = logits.dims().to_vec();
    let last_idx = mask_shape.len() - 1;
    mask_shape[last_idx] = IMG_TOKEN_END - IMG_TOKEN_START;
    let suppressed = Tensor::full(-f32::MAX, mask_shape, logits.device())?;
    if vocab == IMG_TOKEN_END {
        Tensor::cat(&[&prefix, &suppressed], D::Minus1)?.contiguous()
    } else {
        let suffix = logits.narrow(D::Minus1, IMG_TOKEN_END, vocab - IMG_TOKEN_END)?;
        Tensor::cat(&[&prefix, &suppressed, &suffix], D::Minus1)?.contiguous()
    }
}

fn apply_final_logit_softcap(logits: Tensor, softcap: Option<f32>) -> candle_core::Result<Tensor> {
    if let Some(cap) = softcap {
        (logits * (1.0 / f64::from(cap)))?.tanh()? * f64::from(cap)
    } else {
        Ok(logits)
    }
}

#[derive(Debug)]
struct LayerNorm {
    weight: Tensor,
    bias: Tensor,
    eps: f32,
}

impl LayerNorm {
    fn from_qtensors(w: QTensor, b: Option<QTensor>, eps: f64) -> candle_core::Result<Self> {
        let weight = w.dequantize(&w.device())?.to_dtype(DType::F32)?;
        if weight.rank() != 1 {
            candle_core::bail!("layer norm weight rank mismatch: {:?}", weight.dims());
        }
        let bias = match b {
            Some(b_q) => {
                let b_t = b_q.dequantize(&b_q.device())?.to_dtype(DType::F32)?;
                if b_t.rank() != 1 || weight.dims() != b_t.dims() {
                    candle_core::bail!(
                        "layer norm shape mismatch: weight {:?}, bias {:?}",
                        weight.dims(),
                        b_t.dims()
                    );
                }
                b_t
            }
            None => Tensor::zeros(weight.dims(), DType::F32, weight.device())?,
        };
        Ok(Self {
            weight,
            bias,
            eps: eps as f32,
        })
    }

    fn unit(len: usize, eps: f64, device: &Device) -> candle_core::Result<Self> {
        Ok(Self {
            weight: Tensor::ones(len, DType::F32, device)?,
            bias: Tensor::zeros(len, DType::F32, device)?,
            eps: eps as f32,
        })
    }

    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        candle_nn::ops::layer_norm(x, &self.weight, &self.bias, self.eps)
    }
}

#[derive(Debug)]
enum QkNorm {
    Rms(RmsNorm),
    Layer(LayerNorm),
    /// Per-head 2D LayerNorm (`[1, n_heads, 1, head_dim]`) with optional bias, used by `command-r`, `stablelm`, and `chameleon`.
    PerHeadLayerNorm {
        weight: Tensor,
        bias: Option<Tensor>,
        eps: f64,
    },
    /// Split-half per-head RMSNorm (`[1, 1, 1, 2, head_dim/2]`), used by `sensenova_u1`.
    SplitHalfRms {
        weight: Tensor,
        eps: f64,
    },
    /// Per-head RMSNorm with scalar gain (`[1, n_heads, 1, 1]`), used by `talkie`.
    PerHeadRmsScalarGain {
        gain: Tensor,
        eps: f64,
    },
}

impl QkNorm {
    fn apply_full_proj(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        match self {
            Self::Rms(rms) => rms.forward(x),
            Self::Layer(ln) => ln.forward(x),
            Self::PerHeadLayerNorm { .. }
            | Self::SplitHalfRms { .. }
            | Self::PerHeadRmsScalarGain { .. } => {
                candle_core::bail!("per-head QK-norm cannot run on full projection")
            }
        }
    }

    fn apply_per_head(
        &self,
        x: &Tensor,
        n_heads: usize,
        seq_len: usize,
        head_dim: usize,
    ) -> candle_core::Result<Tensor> {
        match self {
            Self::Rms(rms) => {
                let flat = x.flatten(0, 2)?;
                rms.forward(&flat)?.reshape((1, n_heads, seq_len, head_dim))
            }
            Self::Layer(_) => {
                candle_core::bail!("full-projection LayerNorm QK-norm cannot run per-head")
            }
            Self::PerHeadLayerNorm { weight, bias, eps } => {
                let mean = x.mean_keepdim(D::Minus1)?;
                let centered = x.broadcast_sub(&mean)?;
                let var = centered.sqr()?.mean_keepdim(D::Minus1)?;
                let inv_std = (var + *eps)?.sqrt()?;
                let out = centered.broadcast_div(&inv_std)?.broadcast_mul(weight)?;
                if let Some(b) = bias {
                    out.broadcast_add(b)
                } else {
                    Ok(out)
                }
            }
            Self::SplitHalfRms { weight, eps } => {
                let (b, h, t, d) = x.dims4()?;
                let half = d / 2;
                let x2 = x.reshape((b, h, t, 2, half))?;
                let mean_sqr = x2.sqr()?.mean_keepdim(4)?;
                let normed = x2.broadcast_div(&(mean_sqr + *eps)?.sqrt()?)?;
                normed.broadcast_mul(weight)?.reshape((b, h, t, d))
            }
            Self::PerHeadRmsScalarGain { gain, eps } => {
                let mean_sqr = x.sqr()?.mean_keepdim(3)?;
                let normed = x.broadcast_div(&(mean_sqr + *eps)?.sqrt()?)?;
                normed.broadcast_mul(gain)
            }
        }
    }
}

#[derive(Debug)]
enum NormLayer {
    Rms(RmsNorm),
    Layer(LayerNorm),
}

impl NormLayer {
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        match self {
            Self::Rms(r) => r.forward(x),
            Self::Layer(l) => l.forward(x),
        }
    }
}

#[derive(Debug)]
struct RmsNorm {
    weight: Tensor,
    bias: Option<Tensor>,
    eps: f32,
}

impl RmsNorm {
    fn from_qtensor(q: QTensor, eps: f64) -> candle_core::Result<Self> {
        Self::from_qtensor_with_bias(q, None, eps)
    }

    fn unit(hidden: usize, eps: f64, device: &Device) -> candle_core::Result<Self> {
        Self::from_weight_tensor(Tensor::ones(hidden, DType::F32, device)?, eps)
    }

    fn from_weight_tensor(weight: Tensor, eps: f64) -> candle_core::Result<Self> {
        if weight.rank() != 1 {
            candle_core::bail!("rms norm weight rank mismatch: {:?}", weight.dims());
        }
        let weight = if weight.dtype() != DType::F32 {
            weight.to_dtype(DType::F32)?
        } else {
            weight
        }
        .contiguous()?;
        Ok(Self {
            weight,
            bias: None,
            eps: eps as f32,
        })
    }

    fn from_qtensor_with_bias(
        q: QTensor,
        b: Option<QTensor>,
        eps: f64,
    ) -> candle_core::Result<Self> {
        let weight = q.dequantize(&q.device())?.to_dtype(DType::F32)?;
        if weight.rank() != 1 {
            candle_core::bail!("rms norm weight rank mismatch: {:?}", weight.dims());
        }
        let bias = match b {
            Some(b_q) => {
                let b_t = b_q.dequantize(&b_q.device())?.to_dtype(DType::F32)?;
                if b_t.rank() != 1 || b_t.dims() != weight.dims() {
                    candle_core::bail!(
                        "rms norm shape mismatch: weight {:?}, bias {:?}",
                        weight.dims(),
                        b_t.dims()
                    );
                }
                Some(b_t)
            }
            None => None,
        };
        Ok(Self {
            weight,
            bias,
            eps: eps as f32,
        })
    }

    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let y = candle_nn::ops::rms_norm(x, &self.weight, self.eps)?;
        match &self.bias {
            Some(b) => y.broadcast_add(b),
            None => Ok(y),
        }
    }
}

#[derive(Debug)]
enum TokenEmbedding {
    Quantized(Arc<QTensor>),
    Dense(Tensor),
}

impl TokenEmbedding {
    fn vocab_size(&self) -> usize {
        match self {
            Self::Quantized(q) => q.shape().dims().first().copied().unwrap_or(0),
            Self::Dense(w) => w.dims().first().copied().unwrap_or(0),
        }
    }

    fn forward(&self, ids: &Tensor) -> candle_core::Result<Tensor> {
        match self {
            Self::Quantized(q) => q.embedding(ids),
            Self::Dense(w) => {
                let mut dims = ids.dims().to_vec();
                dims.push(w.dim(1)?);
                let flat = ids.flatten_all()?;
                w.index_select(&flat, 0)?.reshape(dims)
            }
        }
    }
}

#[derive(Debug)]
enum GateUpProj {
    Fused {
        gate_up: QMatMul,
        inter: usize,
        gate_b: Option<Tensor>,
        up_b: Option<Tensor>,
    },
    Split {
        gate: QMatMul,
        up: QMatMul,
        gate_b: Option<Tensor>,
        up_b: Option<Tensor>,
    },
    NonGated {
        up: QMatMul,
        up_b: Option<Tensor>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum FfnActivation {
    Silu,
    SiluClamped {
        limit: f32,
    },
    SiluPostClamped {
        limit: f32,
    },
    GeluTanh,
    GeluErf,
    Relu,
    ReluSqr,
    Xielu {
        alpha_n: f32,
        alpha_p: f32,
        beta: f32,
        eps: f32,
    },
}

impl FfnActivation {
    fn apply(self, gate: &Tensor) -> candle_core::Result<Tensor> {
        match self {
            Self::Silu => candle_nn::ops::silu(gate),
            Self::SiluClamped { limit } => candle_nn::ops::silu(&gate.minimum(limit)?),
            Self::SiluPostClamped { limit } => candle_nn::ops::silu(gate)?.minimum(limit),
            Self::GeluTanh => gate.gelu(),
            Self::GeluErf => gate.gelu_erf(),
            Self::Relu => gate.relu(),
            Self::ReluSqr => gate.relu()?.sqr(),
            Self::Xielu {
                alpha_n,
                alpha_p,
                beta,
                eps,
            } => {
                let pos_mask = gate.gt(0.0f64)?;
                let beta_x = (gate * f64::from(beta))?;
                let pos = ((gate.sqr()? * f64::from(alpha_p))? + &beta_x)?;
                let neg_cap = f64::from(eps).min(0.0);
                let expm1 = (gate.minimum(neg_cap)?.exp()? - 1.0)?;
                let neg = (((expm1 - gate)? * f64::from(alpha_n))? + &beta_x)?;
                pos_mask.where_cond(&pos, &neg)
            }
        }
    }
}

#[derive(Debug)]
struct DenseFfn {
    gate_up: GateUpProj,
    sub_norm: Option<RmsNorm>,
    down: QMatMul,
    down_b: Option<Tensor>,
    act_scales: Option<Tensor>,
    activation: FfnActivation,
}

impl DenseFfn {
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let seq_len = if x.rank() == 3 { x.dim(1)? } else { 1 };
        let act = match &self.gate_up {
            GateUpProj::Fused {
                gate_up,
                inter,
                gate_b,
                up_b,
            } => {
                let gu = gate_up.forward(x)?;
                let is_single_row = matches!(gu.dims(), [1, 1, _] | [1, _]);
                let gate_raw = gu.narrow(candle_core::D::Minus1, 0, *inter)?;
                let up_raw = gu.narrow(candle_core::D::Minus1, *inter, *inter)?;
                let (gate, up) = if is_single_row {
                    (gate_raw, up_raw)
                } else {
                    (gate_raw.contiguous()?, up_raw.contiguous()?)
                };
                let gate = add_bias(gate, gate_b.as_ref(), seq_len)?;
                let up = add_bias(up, up_b.as_ref(), seq_len)?;
                let up = match self.activation {
                    FfnActivation::SiluClamped { limit }
                    | FfnActivation::SiluPostClamped { limit } => up.clamp(-limit, limit)?,
                    _ => up,
                };
                (self.activation.apply(&gate)? * up)?
            }
            GateUpProj::Split {
                gate,
                up,
                gate_b,
                up_b,
            } => {
                let g_in = add_bias(gate.forward(x)?, gate_b.as_ref(), seq_len)?;
                let g = self.activation.apply(&g_in)?;
                let u = add_bias(up.forward(x)?, up_b.as_ref(), seq_len)?;
                let u = match self.activation {
                    FfnActivation::SiluClamped { limit }
                    | FfnActivation::SiluPostClamped { limit } => u.clamp(-limit, limit)?,
                    _ => u,
                };
                (g * u)?
            }
            GateUpProj::NonGated { up, up_b } => {
                let u = add_bias(up.forward(x)?, up_b.as_ref(), seq_len)?;
                self.activation.apply(&u)?
            }
        };
        let act = if let Some(ref scales) = self.act_scales {
            act.broadcast_div(scales)?
        } else {
            act
        };
        let act = if let Some(ref sn) = self.sub_norm {
            sn.forward(&act.contiguous()?)?
        } else {
            act
        };
        add_bias(self.down.forward(&act)?, self.down_b.as_ref(), seq_len)
    }
}

#[derive(Debug)]
struct SharedExpertFfn {
    ffn: DenseFfn,
    gate_inp: Option<Tensor>,
    post_norm: Option<RmsNorm>,
}

impl SharedExpertFfn {
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let mut out = self.ffn.forward(x)?;
        if let Some(ref pn) = self.post_norm {
            out = pn.forward(&out.contiguous()?)?;
        }
        if let Some(ref gate_inp) = self.gate_inp {
            let g = candle_nn::ops::sigmoid(&x.matmul(gate_inp)?)?;
            out.broadcast_mul(&g)
        } else {
            Ok(out)
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum MoeActivation {
    Silu,
    SiluClamped { limit: f32 },
    SiluPostClamped { limit: f32 },
    GeluTanh,
    GeluTanhNonGated,
    Relu,
    ReluSqrNonGated,
    SwigluOai { alpha: f32, limit: f32 },
}

#[derive(Debug)]
struct AdjugateMoe {
    experts_gate: Vec<QMatMul>,
    experts_up: Vec<QMatMul>,
    experts_down: Vec<QMatMul>,
    experts_per_group: usize,
    group_scale: f32,
}

impl AdjugateMoe {
    fn run_chunk(&self, chunk_idx: usize, x: &Tensor) -> candle_core::Result<Tensor> {
        let g_lin = self.experts_gate[chunk_idx].forward(x)?;
        let u_lin = self.experts_up[chunk_idx].forward(x)?;
        let act = (candle_nn::ops::silu(&g_lin)? * u_lin)?;
        self.experts_down[chunk_idx].forward(&act)
    }
}

#[derive(Debug)]
struct MoeFfn {
    router: QMatMul,
    router_b: Option<Tensor>,
    experts_gate: Vec<QMatMul>,
    experts_gate_b: Option<Vec<Tensor>>,
    experts_up: Vec<QMatMul>,
    experts_up_b: Option<Vec<Tensor>>,
    experts_down: Vec<QMatMul>,
    experts_down_b: Option<Vec<Tensor>>,
    pre_exp_norm: Option<RmsNorm>,
    post_exp_norm: Option<Vec<RmsNorm>>,
    post_exp_scale_norm: Option<(Tensor, RmsNorm)>,
    top_k: usize,
    norm_topk_prob: bool,
    gating_func: MoeGatingFunc,
    activation: MoeActivation,
    exp_probs_b: Option<Vec<f32>>,
    weights_scale: f32,
    shared_expert_avg_scale: f32,
    bias_before_gating: bool,
    select_with_sigmoid: bool,
    adjugate: Option<AdjugateMoe>,
    shared_expert: Option<SharedExpertFfn>,
    latent_down: Option<QMatMul>,
    latent_up: Option<QMatMul>,
}

impl MoeFfn {
    fn select_topk(
        &self,
        scores_row: &[f32],
        probs_row: &[f32],
    ) -> candle_core::Result<Vec<(usize, f32)>> {
        let mut indexed: Vec<(usize, f32, f32)> = Vec::with_capacity(probs_row.len());
        for (idx, &prob) in probs_row.iter().enumerate() {
            let score = match self.exp_probs_b.as_ref() {
                Some(b) => scores_row[idx] + b[idx],
                None => scores_row[idx],
            };
            if !prob.is_finite() || !score.is_finite() {
                candle_core::bail!("non-finite MoE router probability at expert {idx}");
            }
            indexed.push((idx, score, prob));
        }
        indexed.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        indexed.truncate(self.top_k);
        let mut selected: Vec<(usize, f32)> = indexed
            .into_iter()
            .map(|(idx, _, prob)| (idx, prob))
            .collect();
        if self.gating_func == MoeGatingFunc::SoftmaxWeight {
            let max_w = selected
                .iter()
                .map(|(_, w)| *w)
                .fold(f32::NEG_INFINITY, f32::max);
            let mut sum_exp = 0.0f32;
            for (_, w) in &mut selected {
                let e = (*w - max_w).exp();
                *w = e;
                sum_exp += e;
            }
            let denom = sum_exp.max(1.0_f32 / 16_384.0);
            for (_, w) in &mut selected {
                *w /= denom;
            }
        }
        if self.norm_topk_prob {
            let sum: f32 = selected.iter().map(|(_, w)| *w).sum();
            let denom = sum.max(1.0_f32 / 16_384.0);
            for (_, w) in &mut selected {
                *w /= denom;
            }
        }
        if self.weights_scale != 1.0 {
            for (_, w) in &mut selected {
                *w *= self.weights_scale;
            }
        }
        Ok(selected)
    }

    fn run_expert(&self, idx: usize, x: &Tensor) -> candle_core::Result<Tensor> {
        let act = if matches!(
            self.activation,
            MoeActivation::ReluSqrNonGated | MoeActivation::GeluTanhNonGated
        ) {
            let mut u_lin = self.experts_up[idx].forward(x)?;
            if let Some(ref bs) = self.experts_up_b {
                u_lin = u_lin.broadcast_add(&bs[idx])?;
            }
            if matches!(self.activation, MoeActivation::GeluTanhNonGated) {
                u_lin.gelu()?
            } else {
                u_lin.relu()?.sqr()?
            }
        } else {
            let mut g_lin = self.experts_gate[idx].forward(x)?;
            if let Some(ref bs) = self.experts_gate_b {
                g_lin = g_lin.broadcast_add(&bs[idx])?;
            }
            let mut u_lin = self.experts_up[idx].forward(x)?;
            if let Some(ref bs) = self.experts_up_b {
                u_lin = u_lin.broadcast_add(&bs[idx])?;
            }
            match self.activation {
                MoeActivation::Silu => (candle_nn::ops::silu(&g_lin)? * u_lin)?,
                MoeActivation::SiluClamped { limit } => {
                    let g = g_lin.minimum(limit)?;
                    let u = u_lin.clamp(-limit, limit)?;
                    (candle_nn::ops::silu(&g)? * u)?
                }
                MoeActivation::SiluPostClamped { limit } => {
                    let g = candle_nn::ops::silu(&g_lin)?.minimum(limit)?;
                    let u = u_lin.clamp(-limit, limit)?;
                    (g * u)?
                }
                MoeActivation::GeluTanh => (g_lin.gelu()? * u_lin)?,
                MoeActivation::GeluTanhNonGated => unreachable!(),
                MoeActivation::Relu => (g_lin.relu()? * u_lin)?,
                MoeActivation::ReluSqrNonGated => unreachable!(),
                MoeActivation::SwigluOai { alpha, limit } => {
                    let g = g_lin.minimum(limit)?;
                    let u = u_lin.clamp(-limit, limit)?;
                    let sig = candle_nn::ops::sigmoid(&(&g * f64::from(alpha))?)?;
                    ((&g * sig)? * (u + 1.0)?)?
                }
            }
        };
        let mut out = self.experts_down[idx].forward(&act)?;
        if let Some(ref bs) = self.experts_down_b {
            out = out.broadcast_add(&bs[idx])?;
        }
        if let Some(ref norms) = self.post_exp_norm {
            out = norms[idx].forward(&out.contiguous()?)?;
        }
        if let Some((ref scale_w, ref unit_norm)) = self.post_exp_scale_norm {
            out = unit_norm.forward(&out.broadcast_mul(scale_w)?.contiguous()?)?;
        }
        Ok(out)
    }

    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        self.forward_with_router_input(x, x)
    }

    fn forward_with_router_input(
        &self,
        x: &Tensor,
        router_x: &Tensor,
    ) -> candle_core::Result<Tensor> {
        let (batch, seq_len, hidden_dim) = x.dims3()?;
        if batch != 1 || seq_len == 0 {
            candle_core::bail!(
                "MoE forward expects (1, >0, H), got ({batch}, {seq_len}, {hidden_dim})"
            );
        }
        if router_x.dims3()? != (batch, seq_len, hidden_dim) {
            candle_core::bail!(
                "MoE router input shape mismatch: expected ({batch}, {seq_len}, {hidden_dim}), got {:?}",
                router_x.dims()
            );
        }
        let n_expert = self.experts_up.len();
        let x_2d = x.reshape((seq_len, hidden_dim))?;
        let router_2d = router_x.reshape((seq_len, hidden_dim))?;
        let mut logits = self.router.forward(&router_2d)?.to_dtype(DType::F32)?;
        if let Some(ref rb) = self.router_b {
            logits = logits.broadcast_add(rb)?;
        }
        let (logit_rows, logit_cols) = logits.dims2()?;
        if logit_rows != seq_len || logit_cols != n_expert {
            candle_core::bail!(
                "MoE router logits shape mismatch: expected ({seq_len}, {n_expert}), got ({logit_rows}, {logit_cols})"
            );
        }
        let scores_vec = if self.bias_before_gating {
            Some(logits.to_vec2::<f32>()?)
        } else if self.select_with_sigmoid {
            Some(candle_nn::ops::sigmoid(&logits)?.to_vec2::<f32>()?)
        } else {
            None
        };
        let probs = match self.gating_func {
            MoeGatingFunc::Softmax => candle_nn::ops::softmax_last_dim(&logits)?,
            MoeGatingFunc::Sigmoid => candle_nn::ops::sigmoid(&logits)?,
            MoeGatingFunc::SoftmaxWeight => logits,
        };
        let probs_vec = probs.to_vec2::<f32>()?;
        let mut expert_in_2d = match self.latent_down.as_ref() {
            Some(ldown) => ldown.forward(&x_2d)?,
            None => x_2d.clone(),
        };
        if let Some(ref pre_norm) = self.pre_exp_norm {
            expert_in_2d = pre_norm.forward(&expert_in_2d)?;
        }

        let mut out_2d = if seq_len == 1 {
            let scores_row = scores_vec
                .as_ref()
                .map_or(probs_vec[0].as_slice(), |r| r[0].as_slice());
            let selected = self.select_topk(scores_row, &probs_vec[0])?;
            let mut acc: Option<Tensor> = None;
            for (expert_idx, weight) in selected {
                let scaled = (self.run_expert(expert_idx, &expert_in_2d)? * f64::from(weight))?;
                acc = Some(match acc {
                    Some(prev) => (prev + scaled)?,
                    None => scaled,
                });
                if let Some(ref adj) = self.adjugate {
                    let chunk_idx = expert_idx / adj.experts_per_group;
                    let adj_scaled = (adj.run_chunk(chunk_idx, &expert_in_2d)?
                        * f64::from(weight * adj.group_scale))?;
                    acc = Some(match acc {
                        Some(prev) => (prev + adj_scaled)?,
                        None => adj_scaled,
                    });
                }
            }
            acc.ok_or_else(|| candle_core::Error::Msg("MoE selected zero experts".to_owned()))?
        } else {
            let mut groups: std::collections::BTreeMap<usize, Vec<(usize, f32)>> =
                std::collections::BTreeMap::new();
            let mut adj_groups: std::collections::BTreeMap<usize, Vec<(usize, f32)>> =
                std::collections::BTreeMap::new();
            for (tok_pos, row) in probs_vec.iter().enumerate() {
                let scores_row = scores_vec
                    .as_ref()
                    .map_or(row.as_slice(), |r| r[tok_pos].as_slice());
                for (expert_idx, weight) in self.select_topk(scores_row, row)? {
                    groups
                        .entry(expert_idx)
                        .or_default()
                        .push((tok_pos, weight));
                    if let Some(ref adj) = self.adjugate {
                        let chunk_idx = expert_idx / adj.experts_per_group;
                        adj_groups
                            .entry(chunk_idx)
                            .or_default()
                            .push((tok_pos, weight * adj.group_scale));
                    }
                }
            }
            let mut token_accum: Vec<Option<Tensor>> = (0..seq_len).map(|_| None).collect();
            for (expert_idx, assigns) in groups {
                let tok_ids_vec: Vec<u32> = assigns.iter().map(|(pos, _)| *pos as u32).collect();
                let tok_ids = Tensor::from_vec(tok_ids_vec, (assigns.len(),), x.device())?;
                let ex_in = expert_in_2d.index_select(&tok_ids, 0)?;
                let ex_out = self.run_expert(expert_idx, &ex_in)?;
                for (local_row, (tok_pos, weight)) in assigns.into_iter().enumerate() {
                    let row = (ex_out.narrow(0, local_row, 1)? * f64::from(weight))?;
                    token_accum[tok_pos] = Some(match token_accum[tok_pos].take() {
                        Some(prev) => (prev + row)?,
                        None => row,
                    });
                }
            }
            if let Some(ref adj) = self.adjugate {
                for (chunk_idx, assigns) in adj_groups {
                    let tok_ids_vec: Vec<u32> =
                        assigns.iter().map(|(pos, _)| *pos as u32).collect();
                    let tok_ids = Tensor::from_vec(tok_ids_vec, (assigns.len(),), x.device())?;
                    let ex_in = expert_in_2d.index_select(&tok_ids, 0)?;
                    let ex_out = adj.run_chunk(chunk_idx, &ex_in)?;
                    for (local_row, (tok_pos, weight)) in assigns.into_iter().enumerate() {
                        let row = (ex_out.narrow(0, local_row, 1)? * f64::from(weight))?;
                        token_accum[tok_pos] = Some(match token_accum[tok_pos].take() {
                            Some(prev) => (prev + row)?,
                            None => row,
                        });
                    }
                }
            }
            let mut rows = Vec::with_capacity(seq_len);
            for (pos, slot) in token_accum.into_iter().enumerate() {
                rows.push(slot.ok_or_else(|| {
                    candle_core::Error::Msg(format!("MoE produced no output for token {pos}"))
                })?);
            }
            let row_refs: Vec<&Tensor> = rows.iter().collect();
            Tensor::cat(&row_refs, 0)?
        };

        if let Some(ref lup) = self.latent_up {
            out_2d = lup.forward(&out_2d)?;
        }
        if let Some(ref sh) = self.shared_expert {
            out_2d = (out_2d + sh.forward(&x_2d)?)?;
            if self.shared_expert_avg_scale != 1.0 {
                out_2d = (out_2d * f64::from(self.shared_expert_avg_scale))?;
            }
        }
        out_2d.reshape((1, seq_len, hidden_dim))
    }
}

#[derive(Debug)]
enum LayerFfn {
    Dense(DenseFfn),
    Moe(Box<MoeFfn>),
    ArcticDual {
        dense: DenseFfn,
        moe_norm: NormLayer,
        moe: Box<MoeFfn>,
    },
}

impl LayerFfn {
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        match self {
            Self::Dense(d) => d.forward(x),
            Self::Moe(m) => m.forward(x),
            Self::ArcticDual { dense, .. } => dense.forward(x),
        }
    }
}

#[derive(Debug)]
enum QkvProj {
    FusedQkv {
        wqkv: QMatMul,
        bqkv: Option<Tensor>,
        q_dim: usize,
        kv_dim: usize,
    },
    FusedQk {
        wqk: QMatMul,
        bqk: Option<Tensor>,
        wv: QMatMul,
        bv: Option<Tensor>,
        q_dim: usize,
        kv_dim: usize,
    },
    Split {
        wq: QMatMul,
        wk: QMatMul,
        wv: QMatMul,
        bq: Option<Tensor>,
        bk: Option<Tensor>,
        bv: Option<Tensor>,
    },
}

#[derive(Debug)]
struct RopeTables {
    rope_dim: usize,
    cos: Tensor,
    sin: Tensor,
    cos_f16: Option<Tensor>,
    sin_f16: Option<Tensor>,
}

struct RopeSlice {
    rope_dim: usize,
    cos: Tensor,
    sin: Tensor,
    cos_f16: Option<Tensor>,
    sin_f16: Option<Tensor>,
}

impl RopeTables {
    fn new(
        rope_dim: usize,
        freq_base: f64,
        scaling: &RopeScaling,
        freq_factors: Option<&[f32]>,
        max_rope_len: usize,
        device: &Device,
    ) -> candle_core::Result<Self> {
        let (cos, sin) = precompute_rope_tables(
            rope_dim,
            freq_base,
            scaling,
            freq_factors,
            max_rope_len,
            device,
        )?;
        let (cos_f16, sin_f16) = if device.is_metal() {
            (
                Some(cos.to_dtype(DType::F16)?.contiguous()?),
                Some(sin.to_dtype(DType::F16)?.contiguous()?),
            )
        } else {
            (None, None)
        };
        Ok(Self {
            rope_dim,
            cos,
            sin,
            cos_f16,
            sin_f16,
        })
    }

    fn narrow(&self, index_pos: usize, seq_len: usize) -> candle_core::Result<RopeSlice> {
        let cos = self.cos.narrow(0, index_pos, seq_len)?;
        let sin = self.sin.narrow(0, index_pos, seq_len)?;
        let cos_f16 = match self.cos_f16.as_ref() {
            Some(t) => Some(t.narrow(0, index_pos, seq_len)?),
            None => None,
        };
        let sin_f16 = match self.sin_f16.as_ref() {
            Some(t) => Some(t.narrow(0, index_pos, seq_len)?),
            None => None,
        };
        Ok(RopeSlice {
            rope_dim: self.rope_dim,
            cos,
            sin,
            cos_f16,
            sin_f16,
        })
    }
}

fn build_local_rope_tables(
    spec: &ArchSpec,
    ct: &gguf_file::Content,
    max_rope_len: usize,
    has_global_factors: bool,
    device: &Device,
) -> candle_core::Result<Option<RopeTables>> {
    let Some(local_f) = spec.rope_freq_base_local else {
        return Ok(None);
    };
    let local_rope_dim = if spec.arch == "domynedge" {
        meta_u32_req(ct, "domynedge.rope.dimension_count_swa")? as usize
    } else if spec.arch == "step35" {
        meta_u32(ct, "step35.rope.dimension_count")
            .map(|v| v as usize)
            .unwrap_or(spec.head_dim)
    } else if spec.arch == "laguna" {
        meta_u32(ct, "laguna.rope.dimension_count_swa")
            .map(|v| v as usize)
            .unwrap_or(spec.rope_dim)
    } else {
        spec.rope_dim
    };
    if local_rope_dim == 0 {
        return Ok(None);
    }
    let differs_base = (local_f - spec.rope_freq_base).abs() > f64::EPSILON;
    let differs_scaling = spec.rope_scaling != RopeScaling::None;
    let differs_dim = local_rope_dim != spec.rope_dim;
    if differs_base || differs_scaling || has_global_factors || differs_dim {
        let local_scaling = if matches!(spec.arch.as_str(), "spark2_5" | "domynedge" | "ricursive")
        {
            &spec.rope_scaling
        } else {
            &RopeScaling::None
        };
        Ok(Some(RopeTables::new(
            local_rope_dim,
            local_f,
            local_scaling,
            None,
            max_rope_len,
            device,
        )?))
    } else {
        Ok(None)
    }
}

struct AttnMaskPlan {
    k_start: usize,
    cpu_mask: Option<Tensor>,
    metal_attn_mask: Option<Tensor>,
}

#[allow(clippy::too_many_arguments)]
fn build_attn_mask_plan(
    seq_len: usize,
    index_pos: usize,
    kv_len: usize,
    head_dim: usize,
    n_head: usize,
    alibi_max_bias: f32,
    sliding_window: Option<usize>,
    chunked: bool,
    use_metal_sdpa: bool,
    kv_dtype: DType,
    device: &Device,
) -> candle_core::Result<AttnMaskPlan> {
    let k_start = sliding_window.map_or(0, |w| {
        if chunked {
            (index_pos / w) * w
        } else {
            index_pos.saturating_sub(w.saturating_sub(1))
        }
    });
    let eff_kv_len = kv_len - k_start;
    let swa_active = sliding_window.is_some_and(|w| {
        if chunked {
            index_pos / w != (kv_len - 1) / w
        } else {
            kv_len > w
        }
    });

    let cpu_mask = if alibi_max_bias > 0.0 {
        Some(build_additive_alibi_causal_mask_f32(
            seq_len,
            index_pos,
            k_start,
            n_head,
            alibi_max_bias,
            sliding_window,
            chunked,
            device,
        )?)
    } else if seq_len > 1 && !use_metal_sdpa {
        Some(build_additive_causal_mask_f32(
            seq_len,
            index_pos,
            k_start,
            sliding_window,
            chunked,
            device,
        )?)
    } else {
        None
    };
    let metal_attn_mask = if alibi_max_bias == 0.0
        && seq_len > 1
        && use_metal_sdpa
        && (swa_active || metal_sdpa_causal_overruns(head_dim, seq_len, eff_kv_len))
    {
        let m_f32 = build_additive_causal_mask_f32(
            seq_len,
            index_pos,
            k_start,
            sliding_window,
            chunked,
            device,
        )?;
        let m_typed = if m_f32.dtype() != kv_dtype {
            m_f32.to_dtype(kv_dtype)?
        } else {
            m_f32
        };
        Some(m_typed.broadcast_as((1, n_head, seq_len, eff_kv_len))?)
    } else {
        None
    };
    Ok(AttnMaskPlan {
        k_start,
        cpu_mask,
        metal_attn_mask,
    })
}

#[derive(Debug)]
struct GqaLayer {
    qkv: QkvProj,
    wo: QMatMul,
    wo_b: Option<Tensor>,
    attn_gate: Option<QMatMul>,
    attn_gate_b: Option<Tensor>,
    attn_gate_per_head: bool,
    attn_gate_softplus: bool,
    attn_o_norm_per_head: Option<RmsNorm>,
    attn_out_scale: f32,
    attn_sub_norm: Option<NormLayer>,
    attn_sinks: Option<Tensor>,
    attn_vres_mix: Option<f32>,
    embed_skip_scale: Option<f32>,
    q_norm: Option<QkNorm>,
    k_norm: Option<QkNorm>,
    attn_norm: Option<NormLayer>,
    post_attn_norm: Option<NormLayer>,
    ffn_norm: Option<NormLayer>,
    post_ffn_norm: Option<NormLayer>,
    post_ffn_scale_norm: Option<(Tensor, RmsNorm)>,
    attn_resid_scale: Option<Tensor>,
    ffn_resid_scale: Option<Tensor>,
    attn_resid_blend: Option<(f32, f32)>,
    ffn_resid_blend: Option<(f32, f32)>,
    attn_resid_alpha_beta: Option<(Tensor, Tensor)>,
    ffn_resid_alpha_beta: Option<(Tensor, Tensor)>,
    loop_norm: Option<NormLayer>,
    sliding_window: Option<usize>,
    use_local_rope: bool,
    skip_rope: bool,
    qkv_clamp: Option<f32>,
    ffn: LayerFfn,
}

/// First-party pure-Rust quantized GQA decoder shared across Llama, Mistral, Qwen2, Qwen3, Phi3, Gemma3, Granite, GraniteMoE, OLMo 2, OLMoE, SmolLM3, Mistral3, GLM-4, GLM-4-MoE, StarCoder2, EXAONE 4, gpt-oss, Seed-OSS, Command-R, Cohere2, PhiMoE, Arcee, Llama 4, Nemotron, InternLM2, MiniCPM, DeepSeek, Gemma, Phi-2, StableLM, Qwen, PLaMo, XVERSE, Mellum, MainCoder, CodeShell, JAIS-2, GPT-NeoX, OLMo, DBRX, Falcon, Apertus, PLaMo-3, Arctic, ChatGLM, AFMoE, SmallThinker, Cohere2MoE, Aion, Flint, Maion-Coder, Granite-SWA, Bienenelfe-1, Nanbeige, MiniCPM5-MoE, Ergo, Beam, BitNet, Maple, GroveMoE, Spark 2.5, HY-V3, Muse-Glimmer, DomynEdge, Muse-Spark, MiMo2, Step3.5, Laguna, GPT-2, StarCoder, BLOOM, JAIS, Baichuan, MPT, Refact, Chameleon, Grok, and Ricursive (92 architectures total).
#[derive(Debug)]
pub struct GqaModel {
    spec: ArchSpec,
    device: Device,
    tok_embeddings: TokenEmbedding,
    pos_embeddings: Option<TokenEmbedding>,
    embed_norm: Option<NormLayer>,
    layers: Vec<GqaLayer>,
    output_norm: NormLayer,
    lm_head: QMatMul,
    lm_head_b: Option<Tensor>,
    final_logit_softcap: Option<f32>,
    attn_logit_softcap: Option<(f32, f32)>,
    alibi_max_bias: f32,
    rope: RopeTables,
    rope_local: Option<RopeTables>,
    max_rope_len: usize,
}

impl GqaModel {
    /// Loads a quantized GGUF model onto `device` using [`QTensor::embedding`] and shared weights.
    pub fn from_gguf<R: Read + Seek>(
        arch: &str,
        ct: &gguf_file::Content,
        reader: &mut R,
        device: &Device,
    ) -> candle_core::Result<Self> {
        let spec = ArchSpec::from_gguf(arch, ct)?;

        let use_output_as_emb = !ct.tensor_infos.contains_key("token_embd.weight")
            && spec.arch == "codeshell"
            && ct.tensor_infos.contains_key("output.weight");
        let emb_q = ct.tensor(
            reader,
            if use_output_as_emb {
                "output.weight"
            } else {
                "token_embd.weight"
            },
            device,
        )?;
        let emb_arc = Arc::new(emb_q);
        let tok_embeddings = if spec
            .embedding_length
            .is_multiple_of(emb_arc.dtype().block_size())
        {
            TokenEmbedding::Quantized(Arc::clone(&emb_arc))
        } else {
            TokenEmbedding::Dense(emb_arc.dequantize(device)?.to_dtype(DType::F32)?)
        };

        let lm_head = if spec.arch == "bitnet" {
            QMatMul::from_arc(Arc::clone(&emb_arc))?
        } else if !use_output_as_emb && ct.tensor_infos.contains_key("output.weight") {
            QMatMul::from_qtensor(ct.tensor(reader, "output.weight", device)?)?
        } else if matches!(
            spec.arch.as_str(),
            "bienenelfe1"
                | "kolibri1"
                | "ergo"
                | "maple"
                | "muse-glimmer"
                | "muse-spark"
                | "mimo2"
                | "step35"
                | "jais"
                | "baichuan"
                | "talkie"
        ) {
            candle_core::bail!("{} requires output.weight", spec.arch);
        } else {
            QMatMul::from_arc(Arc::clone(&emb_arc))?
        };
        drop(emb_arc);

        let lm_head_b =
            load_opt_output_bias(ct, reader, &spec, Some(tok_embeddings.vocab_size()), device)?;
        let final_logit_softcap = parse_final_logit_softcap(&spec, ct)?;
        let attn_logit_softcap = parse_attn_logit_softcap(&spec.arch, ct)?;
        let alibi_max_bias = parse_alibi_max_bias_for_arch(&spec.arch, ct, spec.block_count)?;
        let output_norm = if spec.arch == "olmo" {
            NormLayer::Layer(LayerNorm::unit(
                spec.embedding_length,
                spec.rms_norm_eps,
                device,
            )?)
        } else if spec.arch == "talkie" {
            NormLayer::Rms(RmsNorm::unit(
                spec.embedding_length,
                spec.rms_norm_eps,
                device,
            )?)
        } else {
            load_norm_layer(
                ct,
                reader,
                "output_norm.weight",
                spec.use_layer_norm,
                if spec.arch == "mpt" {
                    ct.tensor_infos
                        .contains_key("output_norm.bias")
                        .then_some("output_norm.bias")
                } else {
                    matches!(
                        spec.arch.as_str(),
                        "starcoder2"
                            | "phimoe"
                            | "nemotron"
                            | "phi2"
                            | "stablelm"
                            | "orion"
                            | "codeshell"
                            | "jais2"
                            | "gptneox"
                            | "falcon"
                            | "gpt2"
                            | "starcoder"
                            | "bloom"
                            | "jais"
                    )
                    .then_some("output_norm.bias")
                },
                spec.rms_norm_eps,
                device,
            )?
        };

        let max_rope_len = spec.context_length.clamp(
            MIN_ROPE_LEN.min(spec.context_length),
            SLOT_FG_MAX_CAP_TOKENS + ROPE_HEADROOM_TOKENS,
        );
        let rope_factors = load_global_rope_factors(ct, reader, &spec, max_rope_len)?;
        let rope = RopeTables::new(
            spec.rope_dim,
            spec.rope_freq_base,
            &spec.rope_scaling,
            rope_factors.as_deref(),
            max_rope_len,
            device,
        )?;
        let rope_local =
            build_local_rope_tables(&spec, ct, max_rope_len, rope_factors.is_some(), device)?;

        let embed_norm = if matches!(spec.arch.as_str(), "muse-glimmer" | "muse-spark" | "talkie") {
            Some(NormLayer::Rms(RmsNorm::unit(
                spec.embedding_length,
                spec.rms_norm_eps,
                device,
            )?))
        } else if spec.arch == "bloom" {
            Some(load_norm_layer(
                ct,
                reader,
                "token_embd_norm.weight",
                true,
                Some("token_embd_norm.bias"),
                spec.rms_norm_eps,
                device,
            )?)
        } else {
            None
        };
        let pos_embeddings = load_pos_embeddings(ct, reader, &spec, device)?;
        let layers = load_gqa_layers(ct, reader, &spec, 0, spec.block_count, device)?;

        Ok(Self {
            spec,
            device: device.clone(),
            tok_embeddings,
            pos_embeddings,
            embed_norm,
            layers,
            output_norm,
            lm_head,
            lm_head_b,
            final_logit_softcap,
            attn_logit_softcap,
            alibi_max_bias,
            rope,
            rope_local,
            max_rope_len,
        })
    }

    /// Returns the vocabulary size inferred from the token embedding matrix.
    pub fn vocab_size(&self) -> usize {
        self.tok_embeddings.vocab_size()
    }

    /// Returns parsed architecture metadata.
    pub fn spec(&self) -> &ArchSpec {
        &self.spec
    }

    /// Returns the maximum RoPE table length allocated for this model.
    pub fn max_rope_len(&self) -> usize {
        self.max_rope_len
    }

    /// Allocates a lazy two-slot [`KvArena`] using `SRX_LLM_LOCAL_KV_QUANT`.
    pub fn create_kv_arena(&self, weight_bytes: u64, budget_bytes: u64) -> KvArena {
        self.create_kv_arena_with_quant(weight_bytes, budget_bytes, parse_kv_quant_env())
    }

    /// Allocates a lazy two-slot [`KvArena`] bounded by `weight_bytes`, `budget_bytes`, and [`KvQuant`].
    pub fn create_kv_arena_with_quant(
        &self,
        weight_bytes: u64,
        budget_bytes: u64,
        quant: KvQuant,
    ) -> KvArena {
        let kv_dtype = if self.device.is_metal() {
            DType::F16
        } else {
            DType::F32
        };
        let slot0_max = SLOT_EDIT_MAX_TOKENS
            .min(self.spec.context_length)
            .min(self.max_rope_len);
        let layer_windows: Vec<Option<usize>> =
            self.layers.iter().map(|l| l.sliding_window).collect();
        let slot1_max = compute_slot1_max_tokens_for_windows(
            &layer_windows,
            self.spec.head_count_kv,
            self.spec.head_dim,
            kv_dtype,
            quant,
            weight_bytes,
            budget_bytes,
            self.spec.context_length.min(self.max_rope_len),
            self.spec.expert_count > 1,
        );
        KvArena::new_with_quant_and_windows(
            self.spec.block_count,
            self.spec.head_count_kv,
            self.spec.head_dim,
            slot0_max,
            slot1_max,
            kv_dtype,
            quant,
            layer_windows,
            self.device.clone(),
        )
    }

    /// Allocates a single lazy [`KvSlot`] wired with this model's per-layer SWA ring windows.
    pub fn create_kv_slot_with_quant(&self, max_tokens: usize, quant: KvQuant) -> KvSlot {
        let kv_dtype = if self.device.is_metal() {
            DType::F16
        } else {
            DType::F32
        };
        let layer_windows: Vec<Option<usize>> =
            self.layers.iter().map(|l| l.sliding_window).collect();
        let eff_max = max_tokens
            .min(self.spec.context_length)
            .min(self.max_rope_len)
            .max(1);
        KvSlot::new_with_quant_and_windows(
            self.spec.block_count,
            self.spec.head_count_kv,
            self.spec.head_dim,
            eff_max,
            kv_dtype,
            quant,
            layer_windows,
            self.device.clone(),
        )
    }

    /// Runs a non-final prefill chunk into `kv`, skipping `output_norm` and `lm_head`.
    pub fn forward_prefill_chunk(
        &self,
        kv: &mut KvSlot,
        tokens: &[u32],
        index_pos: usize,
    ) -> candle_core::Result<()> {
        let _ = self.forward_hidden(kv, tokens, index_pos)?;
        Ok(())
    }

    /// Runs forward through all layers and returns 1D `[vocab_size]` `F32` logits for the last token.
    pub fn forward_last_logits(
        &self,
        kv: &mut KvSlot,
        tokens: &[u32],
        index_pos: usize,
    ) -> candle_core::Result<Tensor> {
        let h = self.forward_hidden(kv, tokens, index_pos)?;
        let last = h.narrow(1, tokens.len() - 1, 1)?;
        let normed = self.output_norm.forward(&last)?;
        let mut logits = self
            .lm_head
            .forward(&normed)?
            .squeeze(0)?
            .squeeze(0)?
            .to_dtype(DType::F32)?;
        if let Some(ref b) = self.lm_head_b {
            logits = (logits + b)?;
        }
        let logits = self.spec.apply_logit_scale(logits)?;
        let logits = apply_final_logit_softcap(logits, self.final_logit_softcap)?;
        apply_chameleon_image_token_mask(&self.spec, logits)
    }

    /// Runs forward through all layers and returns 2D `[seq_len, vocab_size]` `F32` logits.
    pub fn forward_all_logits(
        &self,
        kv: &mut KvSlot,
        tokens: &[u32],
        index_pos: usize,
    ) -> candle_core::Result<Tensor> {
        let h = self.forward_hidden(kv, tokens, index_pos)?;
        let normed = self.output_norm.forward(&h)?;
        let mut logits = self
            .lm_head
            .forward(&normed)?
            .squeeze(0)?
            .to_dtype(DType::F32)?;
        if let Some(ref b) = self.lm_head_b {
            logits = logits.broadcast_add(b)?;
        }
        let logits = self.spec.apply_logit_scale(logits)?;
        let logits = apply_final_logit_softcap(logits, self.final_logit_softcap)?;
        apply_chameleon_image_token_mask(&self.spec, logits)
    }

    /// Verifies a Phase 1.5 speculative draft batch in one batched target forward pass
    /// and rolls back `kv` to `prefix_len + 1 + accepted_count`.
    pub fn verify_speculative_batch(
        &self,
        kv: &mut KvSlot,
        anchor_token: u32,
        req: &SpecDraftBatchReq,
        local_tokenizer_sha256: &[u8; 32],
        uniform_draws_bps: &[u16],
    ) -> candle_core::Result<SpecVerifyBatchResp> {
        let deny = || SpecVerifyBatchResp {
            session_id: req.session_id,
            round_seq: req.round_seq,
            accepted_count: 0,
            bonus_token: None,
            hold_reason: Some(HoldReason::PolicyDenied),
        };
        if &req.tokenizer_sha256 != local_tokenizer_sha256
            || req.draft_tokens.is_empty()
            || req.draft_tokens.len() != req.draft_probs_bps.len()
            || req.draft_tokens.len() != uniform_draws_bps.len()
            || req.prefix_len as usize != kv.valid_len()
        {
            return Ok(deny());
        }

        let prefix_len = req.prefix_len as usize;
        let k = req.draft_tokens.len();
        let vocab = self.vocab_size();
        if vocab == 0
            || k > usize::from(u16::MAX)
            || (anchor_token as usize) >= vocab
            || req.draft_tokens.iter().any(|&t| (t as usize) >= vocab)
        {
            return Ok(deny());
        }
        let max_ctx = kv.max_tokens().min(self.max_rope_len);
        if prefix_len
            .checked_add(k + 1)
            .is_none_or(|end| end > max_ctx)
        {
            return Ok(deny());
        }
        let mut batch = Vec::with_capacity(k + 1);
        batch.push(anchor_token);
        batch.extend_from_slice(&req.draft_tokens);

        let logits_2d = self.forward_all_logits(kv, &batch, prefix_len)?;
        let (rows, vocab_size) = logits_2d.dims2()?;
        if rows != k + 1 {
            candle_core::bail!("unexpected logits row count {rows} for batch len {}", k + 1);
        }

        if req.draft_tokens.iter().any(|&t| (t as usize) >= vocab_size) {
            kv.commit_tokens(&[], prefix_len);
            return Ok(deny());
        }
        let on_device_probs: Option<Vec<f32>> = logits_2d
            .narrow(0, 0, k)
            .and_then(|draft_logits| candle_nn::ops::softmax_last_dim(&draft_logits))
            .and_then(|probs| {
                let idx = Tensor::new(req.draft_tokens.as_slice(), &self.device)?.unsqueeze(1)?;
                probs.gather(&idx, 1)?.squeeze(1)?.to_vec1::<f32>()
            })
            .ok()
            .filter(|v| v.len() == k);
        let mut target_probs_bps = Vec::with_capacity(k);
        if let Some(probs) = on_device_probs {
            for prob in probs {
                if !prob.is_finite() {
                    candle_core::bail!("non-finite softmax probability in speculative verifier");
                }
                let bps = (prob.clamp(0.0, 1.0) * 10_000.0)
                    .round()
                    .clamp(0.0, 10_000.0) as u16;
                target_probs_bps.push(bps);
            }
        } else {
            for (i, &draft_tok) in req.draft_tokens.iter().enumerate() {
                let draft_id = draft_tok as usize;
                let row = logits_2d.get(i)?.to_vec1::<f32>()?;
                let max_v = row.iter().copied().fold(f32::NEG_INFINITY, f32::max);
                let denom: f32 = row.iter().map(|&v| (v - max_v).exp()).sum();
                if !denom.is_finite() || denom <= 0.0 {
                    candle_core::bail!("non-finite softmax denominator in speculative verifier");
                }
                let prob = ((row[draft_id] - max_v).exp() / denom).clamp(0.0, 1.0);
                let bps = (prob * 10_000.0).round().clamp(0.0, 10_000.0) as u16;
                target_probs_bps.push(bps);
            }
        }

        let (accepted_count, _) = crate::speculative::verify_draft_tokens_bps(
            &req.draft_tokens,
            &req.draft_probs_bps,
            &target_probs_bps,
            None,
            uniform_draws_bps,
        )
        .map_err(candle_core::Error::Msg)?;

        let bonus_row_tensor = logits_2d.get(usize::from(accepted_count))?;
        let bonus_token = match bonus_row_tensor
            .argmax(0)
            .and_then(|t| t.to_scalar::<u32>())
        {
            Ok(tok) => tok,
            Err(_) => {
                let bonus_row = bonus_row_tensor.to_vec1::<f32>()?;
                let (argmax_idx, _) = bonus_row
                    .iter()
                    .copied()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(&b.1))
                    .ok_or_else(|| candle_core::Error::Msg("empty bonus logits row".to_owned()))?;
                u32::try_from(argmax_idx)
                    .map_err(|_| candle_core::Error::Msg("bonus token index overflow".to_owned()))?
            }
        };

        // Roll back KV strictly to anchor + accepted draft tokens.
        kv.commit_tokens(&batch[..=usize::from(accepted_count)], prefix_len);

        Ok(SpecVerifyBatchResp {
            session_id: req.session_id,
            round_seq: req.round_seq,
            accepted_count,
            bonus_token: Some(bonus_token),
            hold_reason: None,
        })
    }

    /// Verifies a Phase 1.5 speculative draft batch with greedy exact-match acceptance
    /// and rolls back `kv` to `prefix_len + 1 + accepted_count`.
    pub fn verify_speculative_batch_greedy(
        &self,
        kv: &mut KvSlot,
        anchor_token: u32,
        req: &SpecDraftBatchReq,
        local_tokenizer_sha256: &[u8; 32],
    ) -> candle_core::Result<SpecVerifyBatchResp> {
        let deny = || SpecVerifyBatchResp {
            session_id: req.session_id,
            round_seq: req.round_seq,
            accepted_count: 0,
            bonus_token: None,
            hold_reason: Some(HoldReason::PolicyDenied),
        };
        if &req.tokenizer_sha256 != local_tokenizer_sha256
            || req.draft_tokens.is_empty()
            || req.draft_tokens.len() != req.draft_probs_bps.len()
            || req.prefix_len as usize != kv.valid_len()
        {
            return Ok(deny());
        }

        let prefix_len = req.prefix_len as usize;
        let k = req.draft_tokens.len();
        let vocab = self.vocab_size();
        if vocab == 0
            || k > usize::from(u16::MAX)
            || (anchor_token as usize) >= vocab
            || req.draft_tokens.iter().any(|&t| (t as usize) >= vocab)
        {
            return Ok(deny());
        }
        let max_ctx = kv.max_tokens().min(self.max_rope_len);
        if prefix_len
            .checked_add(k + 1)
            .is_none_or(|end| end > max_ctx)
        {
            return Ok(deny());
        }
        let mut batch = Vec::with_capacity(k + 1);
        batch.push(anchor_token);
        batch.extend_from_slice(&req.draft_tokens);

        let logits_2d = self.forward_all_logits(kv, &batch, prefix_len)?;
        let (rows, vocab_size) = logits_2d.dims2()?;
        if rows != k + 1 {
            candle_core::bail!("unexpected logits row count {rows} for batch len {}", k + 1);
        }

        let argmax_ids: Option<Vec<u32>> = logits_2d
            .argmax(candle_core::D::Minus1)
            .and_then(|t| t.to_vec1::<u32>())
            .ok()
            .filter(|v| v.len() == rows);
        let row_argmax = |row_idx: usize| -> candle_core::Result<u32> {
            if let Some(ref ids) = argmax_ids {
                return Ok(ids[row_idx]);
            }
            let row = logits_2d.get(row_idx)?.to_vec1::<f32>()?;
            let (idx, _) = row
                .iter()
                .copied()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(&b.1))
                .ok_or_else(|| candle_core::Error::Msg("empty verifier logits row".to_owned()))?;
            u32::try_from(idx)
                .map_err(|_| candle_core::Error::Msg("argmax token index overflow".to_owned()))
        };

        let mut accepted_count: u16 = 0;
        let mut bonus_token: Option<u32> = None;
        for (i, &draft_tok) in req.draft_tokens.iter().enumerate() {
            if (draft_tok as usize) >= vocab_size {
                kv.commit_tokens(&[], prefix_len);
                return Ok(deny());
            }
            let target_tok = row_argmax(i)?;
            if draft_tok == target_tok {
                accepted_count = accepted_count.saturating_add(1);
            } else {
                bonus_token = Some(target_tok);
                break;
            }
        }
        if bonus_token.is_none() {
            bonus_token = Some(row_argmax(usize::from(accepted_count))?);
        }

        kv.commit_tokens(&batch[..=usize::from(accepted_count)], prefix_len);

        Ok(SpecVerifyBatchResp {
            session_id: req.session_id,
            round_seq: req.round_seq,
            accepted_count,
            bonus_token,
            hold_reason: None,
        })
    }

    /// Verifies a self-speculative prompt-lookup draft batch with greedy exact-match acceptance,
    /// rolls back `kv` to `index_pos + 1 + accepted_count`, and returns `(accepted_count, emitted)`
    /// where `emitted` holds accepted draft tokens followed by one greedy bonus token.
    pub fn verify_ngram_draft_greedy(
        &self,
        kv: &mut KvSlot,
        anchor_token: u32,
        draft_tokens: &[u32],
        index_pos: usize,
    ) -> candle_core::Result<(usize, Vec<u32>)> {
        if draft_tokens.is_empty() {
            candle_core::bail!("verify_ngram_draft_greedy called with empty draft");
        }
        let k = draft_tokens.len();
        let vocab = self.vocab_size();
        if vocab == 0
            || (anchor_token as usize) >= vocab
            || draft_tokens.iter().any(|&t| (t as usize) >= vocab)
        {
            candle_core::bail!("ngram draft token id exceeds model vocab size {vocab}");
        }
        let max_ctx = kv.max_tokens().min(self.max_rope_len);
        if index_pos.checked_add(k + 1).is_none_or(|end| end > max_ctx) {
            candle_core::bail!("ngram draft batch at pos {index_pos} exceeds max_ctx {max_ctx}");
        }
        let mut batch = Vec::with_capacity(k + 1);
        batch.push(anchor_token);
        batch.extend_from_slice(draft_tokens);

        let logits_2d = self.forward_all_logits(kv, &batch, index_pos)?;
        let (rows, _) = logits_2d.dims2()?;
        if rows != k + 1 {
            candle_core::bail!("unexpected logits row count {rows} for batch len {}", k + 1);
        }

        let argmax_ids: Option<Vec<u32>> = logits_2d
            .argmax(candle_core::D::Minus1)
            .and_then(|t| t.to_vec1::<u32>())
            .ok()
            .filter(|v| v.len() == rows);
        let row_argmax = |row_idx: usize| -> candle_core::Result<u32> {
            if let Some(ref ids) = argmax_ids {
                return Ok(ids[row_idx]);
            }
            let row = logits_2d.get(row_idx)?.to_vec1::<f32>()?;
            let (idx, _) = row
                .iter()
                .copied()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(&b.1))
                .ok_or_else(|| candle_core::Error::Msg("empty verifier logits row".to_owned()))?;
            u32::try_from(idx)
                .map_err(|_| candle_core::Error::Msg("argmax token index overflow".to_owned()))
        };

        let mut emitted = Vec::with_capacity(k + 1);
        let mut accepted = 0usize;
        for (i, &draft_tok) in draft_tokens.iter().enumerate() {
            let target_tok = row_argmax(i)?;
            if draft_tok == target_tok {
                emitted.push(draft_tok);
                accepted += 1;
            } else {
                emitted.push(target_tok);
                break;
            }
        }
        if accepted == k {
            emitted.push(row_argmax(accepted)?);
        }

        kv.commit_tokens(&batch[..=accepted], index_pos);
        Ok((accepted, emitted))
    }

    fn forward_hidden(
        &self,
        kv: &mut KvSlot,
        tokens: &[u32],
        index_pos: usize,
    ) -> candle_core::Result<Tensor> {
        if tokens.is_empty() {
            candle_core::bail!("forward_hidden called with empty token slice");
        }
        let vocab = self.vocab_size();
        if let Some(&bad_tok) = tokens.iter().find(|&&t| (t as usize) >= vocab) {
            candle_core::bail!("token id {bad_tok} exceeds model vocab size {vocab}");
        }
        let input = Tensor::new(tokens, &self.device)?.unsqueeze(0)?;
        let mut h = self.tok_embeddings.forward(&input)?;
        if h.dtype() != DType::F32 {
            h = h.to_dtype(DType::F32)?;
        }
        h = add_pos_embeddings(
            h,
            self.pos_embeddings.as_ref(),
            index_pos,
            tokens.len(),
            &self.device,
        )?;
        if let Some(ref en) = self.embed_norm {
            h = en.forward(&h)?;
        }
        if self.spec.embed_scale != 1.0 {
            h = (h * f64::from(self.spec.embed_scale))?;
        }
        let x0 = h.clone();
        run_gqa_layers(
            &self.spec,
            &self.device,
            &self.rope,
            self.rope_local.as_ref(),
            self.max_rope_len,
            self.alibi_max_bias,
            self.attn_logit_softcap,
            Some(&x0),
            &self.layers,
            kv,
            h,
            index_pos,
            Some(tokens),
        )
    }
}

/// Validates that `stage` covers a non-empty contiguous layer range inside `spec`.
pub fn validate_stage_plan(
    spec: &ArchSpec,
    stage: &PipelineStagePlan,
) -> candle_core::Result<(usize, usize)> {
    let start = usize::from(stage.start_layer);
    let end = usize::from(stage.end_layer);
    if start >= end || end > spec.block_count {
        candle_core::bail!(
            "invalid pipeline stage range [{start}..{end}) for block_count={}",
            spec.block_count
        );
    }
    Ok((start, end))
}

/// Layer-sliced quantized GQA pipeline stage (`ADR-0022` Phase 2).
///
/// Loads only `[stage.start_layer..stage.end_layer)` and optional embedding / LM head tensors.
#[derive(Debug)]
pub struct GqaStage {
    spec: ArchSpec,
    stage: PipelineStagePlan,
    device: Device,
    tok_embeddings: Option<TokenEmbedding>,
    pos_embeddings: Option<TokenEmbedding>,
    embed_norm: Option<NormLayer>,
    layers: Vec<GqaLayer>,
    output_norm: Option<NormLayer>,
    lm_head: Option<QMatMul>,
    lm_head_b: Option<Tensor>,
    final_logit_softcap: Option<f32>,
    attn_logit_softcap: Option<(f32, f32)>,
    alibi_max_bias: f32,
    rope: RopeTables,
    rope_local: Option<RopeTables>,
    max_rope_len: usize,
}

impl GqaStage {
    /// Loads only the GGUF tensors owned by `stage` onto `device`.
    pub fn from_gguf_stage<R: Read + Seek>(
        arch: &str,
        ct: &gguf_file::Content,
        reader: &mut R,
        stage: PipelineStagePlan,
        device: &Device,
    ) -> candle_core::Result<Self> {
        let spec = ArchSpec::from_gguf(arch, ct)?;
        let (start_layer, end_layer) = validate_stage_plan(&spec, &stage)?;
        if spec.arch == "talkie" && !stage.owns_embedding {
            candle_core::bail!(
                "talkie non-embedding pipeline stage unsupported (requires embd_skip from stage 0)"
            );
        }
        if spec.arch == "ricursive"
            && !stage.owns_embedding
            && ct
                .tensor_infos
                .contains_key("blk.0.attn_vres_lambda.weight")
        {
            candle_core::bail!("ricursive with attn_vres_lambda requires stage owning embeddings");
        }

        let has_explicit_output = ct.tensor_infos.contains_key("output.weight");
        let use_output_as_emb = !ct.tensor_infos.contains_key("token_embd.weight")
            && spec.arch == "codeshell"
            && has_explicit_output;
        let need_emb_tensor = stage.owns_embedding
            || (stage.owns_lm_head
                && (spec.arch == "bitnet" || !has_explicit_output || use_output_as_emb));
        let emb_arc = if need_emb_tensor {
            let emb_name = if use_output_as_emb {
                "output.weight"
            } else {
                "token_embd.weight"
            };
            Some(Arc::new(ct.tensor(reader, emb_name, device)?))
        } else {
            None
        };

        let tok_embeddings = if stage.owns_embedding {
            let emb = emb_arc
                .as_ref()
                .ok_or_else(|| candle_core::Error::Msg("missing token_embd.weight".to_owned()))?;
            if spec
                .embedding_length
                .is_multiple_of(emb.dtype().block_size())
            {
                Some(TokenEmbedding::Quantized(Arc::clone(emb)))
            } else {
                Some(TokenEmbedding::Dense(
                    emb.dequantize(device)?.to_dtype(DType::F32)?,
                ))
            }
        } else {
            None
        };

        let (output_norm, lm_head, lm_head_b) = if stage.owns_lm_head {
            let norm = if spec.arch == "olmo" {
                NormLayer::Layer(LayerNorm::unit(
                    spec.embedding_length,
                    spec.rms_norm_eps,
                    device,
                )?)
            } else if spec.arch == "talkie" {
                NormLayer::Rms(RmsNorm::unit(
                    spec.embedding_length,
                    spec.rms_norm_eps,
                    device,
                )?)
            } else {
                load_norm_layer(
                    ct,
                    reader,
                    "output_norm.weight",
                    spec.use_layer_norm,
                    if spec.arch == "mpt" {
                        ct.tensor_infos
                            .contains_key("output_norm.bias")
                            .then_some("output_norm.bias")
                    } else {
                        matches!(
                            spec.arch.as_str(),
                            "starcoder2"
                                | "phimoe"
                                | "nemotron"
                                | "phi2"
                                | "stablelm"
                                | "orion"
                                | "codeshell"
                                | "jais2"
                                | "gptneox"
                                | "falcon"
                                | "gpt2"
                                | "starcoder"
                                | "bloom"
                                | "jais"
                        )
                        .then_some("output_norm.bias")
                    },
                    spec.rms_norm_eps,
                    device,
                )?
            };
            let expected_vocab = if has_explicit_output {
                ct.tensor_infos
                    .get("output.weight")
                    .and_then(|i| i.shape.dims().first().copied())
            } else {
                tok_embeddings.as_ref().map(TokenEmbedding::vocab_size)
            };
            let head = if spec.arch == "bitnet" {
                let emb = emb_arc.as_ref().ok_or_else(|| {
                    candle_core::Error::Msg("missing tied token_embd.weight".to_owned())
                })?;
                QMatMul::from_arc(Arc::clone(emb))?
            } else if has_explicit_output && !use_output_as_emb {
                QMatMul::from_qtensor(ct.tensor(reader, "output.weight", device)?)?
            } else if matches!(
                spec.arch.as_str(),
                "bienenelfe1"
                    | "kolibri1"
                    | "ergo"
                    | "maple"
                    | "muse-glimmer"
                    | "muse-spark"
                    | "mimo2"
                    | "step35"
                    | "jais"
                    | "baichuan"
                    | "talkie"
            ) {
                candle_core::bail!("{} requires output.weight", spec.arch);
            } else {
                let emb = emb_arc.as_ref().ok_or_else(|| {
                    candle_core::Error::Msg("missing tied token_embd.weight".to_owned())
                })?;
                QMatMul::from_arc(Arc::clone(emb))?
            };
            let head_b = load_opt_output_bias(ct, reader, &spec, expected_vocab, device)?;
            (Some(norm), Some(head), head_b)
        } else {
            (None, None, None)
        };
        drop(emb_arc);
        let final_logit_softcap = if stage.owns_lm_head {
            parse_final_logit_softcap(&spec, ct)?
        } else {
            None
        };
        let attn_logit_softcap = parse_attn_logit_softcap(&spec.arch, ct)?;
        let alibi_max_bias = parse_alibi_max_bias_for_arch(&spec.arch, ct, spec.block_count)?;

        let max_rope_len = spec.context_length.clamp(
            MIN_ROPE_LEN.min(spec.context_length),
            SLOT_FG_MAX_CAP_TOKENS + ROPE_HEADROOM_TOKENS,
        );
        let rope_factors = load_global_rope_factors(ct, reader, &spec, max_rope_len)?;
        let rope = RopeTables::new(
            spec.rope_dim,
            spec.rope_freq_base,
            &spec.rope_scaling,
            rope_factors.as_deref(),
            max_rope_len,
            device,
        )?;
        let rope_local =
            build_local_rope_tables(&spec, ct, max_rope_len, rope_factors.is_some(), device)?;
        let embed_norm = if stage.owns_embedding
            && matches!(spec.arch.as_str(), "muse-glimmer" | "muse-spark" | "talkie")
        {
            Some(NormLayer::Rms(RmsNorm::unit(
                spec.embedding_length,
                spec.rms_norm_eps,
                device,
            )?))
        } else if stage.owns_embedding && spec.arch == "bloom" {
            Some(load_norm_layer(
                ct,
                reader,
                "token_embd_norm.weight",
                true,
                Some("token_embd_norm.bias"),
                spec.rms_norm_eps,
                device,
            )?)
        } else {
            None
        };
        let pos_embeddings = if stage.owns_embedding {
            load_pos_embeddings(ct, reader, &spec, device)?
        } else {
            None
        };
        let layers = load_gqa_layers(ct, reader, &spec, start_layer, end_layer, device)?;

        Ok(Self {
            spec,
            stage,
            device: device.clone(),
            tok_embeddings,
            pos_embeddings,
            embed_norm,
            layers,
            output_norm,
            lm_head,
            lm_head_b,
            final_logit_softcap,
            attn_logit_softcap,
            alibi_max_bias,
            rope,
            rope_local,
            max_rope_len,
        })
    }

    /// Returns parsed architecture metadata.
    pub fn spec(&self) -> &ArchSpec {
        &self.spec
    }

    /// Returns the stage partition metadata.
    pub fn stage(&self) -> &PipelineStagePlan {
        &self.stage
    }

    /// Returns the number of transformer layers held by this stage.
    pub fn local_layer_count(&self) -> usize {
        self.layers.len()
    }

    /// Returns the maximum RoPE table length allocated for this stage.
    pub fn max_rope_len(&self) -> usize {
        self.max_rope_len
    }

    /// Allocates a stage-local lazy two-slot [`KvArena`] using `SRX_LLM_LOCAL_KV_QUANT`.
    pub fn create_kv_arena(&self, weight_bytes: u64, budget_bytes: u64) -> KvArena {
        self.create_kv_arena_with_quant(weight_bytes, budget_bytes, parse_kv_quant_env())
    }

    /// Allocates a stage-local lazy two-slot [`KvArena`] sized for `local_layer_count()`.
    pub fn create_kv_arena_with_quant(
        &self,
        weight_bytes: u64,
        budget_bytes: u64,
        quant: KvQuant,
    ) -> KvArena {
        let kv_dtype = if self.device.is_metal() {
            DType::F16
        } else {
            DType::F32
        };
        let n_layers = self.layers.len();
        let slot0_max = SLOT_EDIT_MAX_TOKENS
            .min(self.spec.context_length)
            .min(self.max_rope_len);
        let layer_windows: Vec<Option<usize>> =
            self.layers.iter().map(|l| l.sliding_window).collect();
        let slot1_max = compute_slot1_max_tokens_for_windows(
            &layer_windows,
            self.spec.head_count_kv,
            self.spec.head_dim,
            kv_dtype,
            quant,
            weight_bytes,
            budget_bytes,
            self.spec.context_length.min(self.max_rope_len),
            self.spec.expert_count > 1,
        );
        KvArena::new_with_quant_and_windows(
            n_layers,
            self.spec.head_count_kv,
            self.spec.head_dim,
            slot0_max,
            slot1_max,
            kv_dtype,
            quant,
            layer_windows,
            self.device.clone(),
        )
    }

    /// Allocates a stage-local lazy [`KvSlot`] wired with this stage's per-layer SWA ring windows.
    pub fn create_kv_slot_with_quant(&self, max_tokens: usize, quant: KvQuant) -> KvSlot {
        let kv_dtype = if self.device.is_metal() {
            DType::F16
        } else {
            DType::F32
        };
        let layer_windows: Vec<Option<usize>> =
            self.layers.iter().map(|l| l.sliding_window).collect();
        let eff_max = max_tokens
            .min(self.spec.context_length)
            .min(self.max_rope_len)
            .max(1);
        KvSlot::new_with_quant_and_windows(
            self.layers.len(),
            self.spec.head_count_kv,
            self.spec.head_dim,
            eff_max,
            kv_dtype,
            quant,
            layer_windows,
            self.device.clone(),
        )
    }

    /// Embeds `tokens` and executes this stage's layer slice, returning `[1, seq_len, hidden]`.
    pub fn forward_tokens_to_hidden(
        &self,
        kv: &mut KvSlot,
        tokens: &[u32],
        index_pos: usize,
    ) -> candle_core::Result<Tensor> {
        let emb = self.tok_embeddings.as_ref().ok_or_else(|| {
            candle_core::Error::Msg("pipeline stage does not own token_embd.weight".to_owned())
        })?;
        if tokens.is_empty() {
            candle_core::bail!("forward_tokens_to_hidden called with empty token slice");
        }
        let vocab = emb.vocab_size();
        if let Some(&bad_tok) = tokens.iter().find(|&&t| (t as usize) >= vocab) {
            candle_core::bail!("token id {bad_tok} exceeds stage vocab size {vocab}");
        }
        let input = Tensor::new(tokens, &self.device)?.unsqueeze(0)?;
        let mut h = emb.forward(&input)?;
        if h.dtype() != DType::F32 {
            h = h.to_dtype(DType::F32)?;
        }
        h = add_pos_embeddings(
            h,
            self.pos_embeddings.as_ref(),
            index_pos,
            tokens.len(),
            &self.device,
        )?;
        if let Some(ref en) = self.embed_norm {
            h = en.forward(&h)?;
        }
        if self.spec.embed_scale != 1.0 {
            h = (h * f64::from(self.spec.embed_scale))?;
        }
        let x0 = h.clone();
        run_gqa_layers(
            &self.spec,
            &self.device,
            &self.rope,
            self.rope_local.as_ref(),
            self.max_rope_len,
            self.alibi_max_bias,
            self.attn_logit_softcap,
            Some(&x0),
            &self.layers,
            kv,
            h,
            index_pos,
            Some(tokens),
        )
    }

    /// Executes this stage's layer slice on incoming `[1, seq_len, hidden]` activations.
    pub fn forward_hidden_to_hidden(
        &self,
        kv: &mut KvSlot,
        hidden: &Tensor,
        index_pos: usize,
    ) -> candle_core::Result<Tensor> {
        let h = if hidden.dtype() != DType::F32 {
            hidden.to_dtype(DType::F32)?
        } else {
            hidden.clone()
        };
        run_gqa_layers(
            &self.spec,
            &self.device,
            &self.rope,
            self.rope_local.as_ref(),
            self.max_rope_len,
            self.alibi_max_bias,
            self.attn_logit_softcap,
            None,
            &self.layers,
            kv,
            h,
            index_pos,
            None,
        )
    }

    /// Projects the last sequence position of `hidden` to 1D `[vocab_size]` `F32` logits.
    pub fn project_last_logits(&self, hidden: &Tensor) -> candle_core::Result<Tensor> {
        let norm = self.output_norm.as_ref().ok_or_else(|| {
            candle_core::Error::Msg("pipeline stage does not own output_norm".to_owned())
        })?;
        let head = self.lm_head.as_ref().ok_or_else(|| {
            candle_core::Error::Msg("pipeline stage does not own lm_head".to_owned())
        })?;
        let (_, seq_len, _) = hidden.dims3()?;
        if seq_len == 0 {
            candle_core::bail!("project_last_logits called with seq_len=0");
        }
        let last = hidden.narrow(1, seq_len - 1, 1)?;
        let normed = norm.forward(&last)?;
        let mut logits = head
            .forward(&normed)?
            .squeeze(0)?
            .squeeze(0)?
            .to_dtype(DType::F32)?;
        if let Some(ref b) = self.lm_head_b {
            logits = (logits + b)?;
        }
        let logits = self.spec.apply_logit_scale(logits)?;
        let logits = apply_final_logit_softcap(logits, self.final_logit_softcap)?;
        apply_chameleon_image_token_mask(&self.spec, logits)
    }

    fn device(&self) -> &Device {
        &self.device
    }
}

/// Wire output emitted by one [`GqaStageSession`] step over `sharbh/tensor/1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageWireOutput {
    NextActivation(Vec<u8>),
    FinalLogits(Vec<u8>),
}

/// Stateful Phase 2 pipeline stage runner exchanging only quantized binary wire frames.
#[derive(Debug)]
pub struct GqaStageSession {
    stage: GqaStage,
    kv: KvSlot,
    group_size: u16,
}

impl GqaStageSession {
    /// Creates a wire-level stage session validating `group_size` and `KvSlot` layer geometry.
    pub fn new(stage: GqaStage, kv: KvSlot, group_size: u16) -> Result<Self, String> {
        if group_size == 0 {
            return Err("group_size must be > 0".to_owned());
        }
        if kv.n_layers() != stage.local_layer_count() {
            return Err(format!(
                "KvSlot layer count {} does not match stage layer count {}",
                kv.n_layers(),
                stage.local_layer_count()
            ));
        }
        Ok(Self {
            stage,
            kv,
            group_size,
        })
    }

    /// Returns the underlying pipeline stage.
    pub fn stage(&self) -> &GqaStage {
        &self.stage
    }

    /// Returns the stage's local KV cache slot.
    pub fn kv(&self) -> &KvSlot {
        &self.kv
    }

    /// Runs the entry stage (`owns_embedding == true`) and emits quantized wire activation bytes.
    pub fn step_entry_tokens_to_wire(
        &mut self,
        tokens: &[u32],
        index_pos: usize,
    ) -> Result<Vec<u8>, String> {
        let hidden = self
            .stage
            .forward_tokens_to_hidden(&mut self.kv, tokens, index_pos)
            .map_err(|e| format!("entry stage forward: {e}"))?;
        self.encode_hidden_wire(&hidden)
    }

    /// Consumes a quantized wire activation from `stage_index - 1` and emits the next wire payload.
    pub fn step_wire_activation(
        &mut self,
        activation_wire: &[u8],
        index_pos: usize,
    ) -> Result<StageWireOutput, String> {
        let block = crate::pipeline::decode_quantized_activation_wire(activation_wire)?;
        let expected_stage = self.stage.stage().stage_index;
        if block.header.stage_index.checked_add(1) != Some(expected_stage) {
            return Err(format!(
                "out-of-order stage activation: got stage {}, expected predecessor of {expected_stage}",
                block.header.stage_index
            ));
        }
        let seq_len = usize::try_from(block.header.seq_len)
            .map_err(|_| "activation seq_len overflow".to_owned())?;
        let hidden_dim = usize::try_from(block.header.hidden_dim)
            .map_err(|_| "activation hidden_dim overflow".to_owned())?;
        let recon = crate::pipeline::dequantize_activation_group_i8(&block)?;
        let hidden = Tensor::from_vec(recon, (1, seq_len, hidden_dim), self.stage.device())
            .map_err(|e| format!("build activation tensor: {e}"))?;
        let out = self
            .stage
            .forward_hidden_to_hidden(&mut self.kv, &hidden, index_pos)
            .map_err(|e| format!("stage {expected_stage} forward: {e}"))?;
        if self.stage.stage().owns_lm_head {
            let logits = self
                .stage
                .project_last_logits(&out)
                .map_err(|e| format!("project final logits: {e}"))?
                .to_vec1::<f32>()
                .map_err(|e| format!("extract final logits: {e}"))?;
            let wire = crate::pipeline::encode_final_logits_wire(expected_stage, &logits)?;
            Ok(StageWireOutput::FinalLogits(wire))
        } else if expected_stage.checked_add(1) == Some(self.stage.stage().stage_count) {
            // Ring topology final remote stage: return only the last position's quantized hidden vector.
            let (_, out_seq, _) = out.dims3().map_err(|e| format!("ring out dims3: {e}"))?;
            if out_seq == 0 {
                return Err("ring final stage emitted empty sequence".to_owned());
            }
            let last = out
                .narrow(1, out_seq - 1, 1)
                .map_err(|e| format!("ring final stage narrow: {e}"))?;
            Ok(StageWireOutput::NextActivation(
                self.encode_hidden_wire(&last)?,
            ))
        } else {
            Ok(StageWireOutput::NextActivation(
                self.encode_hidden_wire(&out)?,
            ))
        }
    }

    /// Projects a Ring-topology final-stage wire activation back to 1D `F32` logits on Stage `0`.
    pub fn project_wire_activation_to_logits(
        &self,
        activation_wire: &[u8],
    ) -> Result<Vec<f32>, String> {
        let plan = self.stage.stage();
        if plan.stage_index != 0 || !plan.owns_lm_head {
            return Err(
                "project_wire_activation_to_logits requires Stage 0 with owns_lm_head".to_owned(),
            );
        }
        let block = crate::pipeline::decode_quantized_activation_wire(activation_wire)?;
        if block.header.stage_index.checked_add(1) != Some(plan.stage_count) {
            return Err(format!(
                "out-of-order ring return: got stage {}, expected final stage {}",
                block.header.stage_index,
                plan.stage_count.saturating_sub(1)
            ));
        }
        let seq_len = usize::try_from(block.header.seq_len)
            .map_err(|_| "activation seq_len overflow".to_owned())?;
        let hidden_dim = usize::try_from(block.header.hidden_dim)
            .map_err(|_| "activation hidden_dim overflow".to_owned())?;
        let recon = crate::pipeline::dequantize_activation_group_i8(&block)?;
        let hidden = Tensor::from_vec(recon, (1, seq_len, hidden_dim), self.stage.device())
            .map_err(|e| format!("build ring return tensor: {e}"))?;
        self.stage
            .project_last_logits(&hidden)
            .map_err(|e| format!("project ring final logits: {e}"))?
            .to_vec1::<f32>()
            .map_err(|e| format!("extract ring final logits: {e}"))
    }

    fn encode_hidden_wire(&self, hidden: &Tensor) -> Result<Vec<u8>, String> {
        let (_, seq_len, hidden_dim) = hidden.dims3().map_err(|e| format!("hidden dims3: {e}"))?;
        let flat = hidden
            .flatten_all()
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(|e| format!("flatten hidden: {e}"))?;
        let seq_u32 =
            u32::try_from(seq_len).map_err(|_| "hidden seq_len exceeds u32::MAX".to_owned())?;
        let hid_u32 =
            u32::try_from(hidden_dim).map_err(|_| "hidden_dim exceeds u32::MAX".to_owned())?;
        let block = crate::pipeline::quantize_activation_group_i8(
            &flat,
            seq_u32,
            hid_u32,
            self.group_size,
            self.stage.stage().stage_index,
        )?;
        crate::pipeline::encode_quantized_activation_wire(&block)
    }

    /// Clears the stage KV cache back to position `0`.
    pub fn reset_kv(&mut self) {
        self.kv.truncate(0);
    }

    /// Handles one `SRXT` local-UDS request frame and produces the response frame.
    pub fn handle_srxt_frame(
        &mut self,
        frame: &crate::pipeline::SrxtFrame,
    ) -> crate::pipeline::SrxtFrame {
        use crate::pipeline::{SrxtFrame, SrxtFrameKind};
        const MAX_STAGE_INIT_BYTES: usize = 4_096;

        let abort = || SrxtFrame {
            kind: SrxtFrameKind::Abort,
            flags: 1,
            payload: br#"{"hold":"PolicyDenied"}"#.to_vec(),
        };

        match frame.kind {
            SrxtFrameKind::StageInit => {
                if frame.payload.len() > MAX_STAGE_INIT_BYTES {
                    return abort();
                }
                let Ok(plan) = serde_json::from_slice::<PipelineStagePlan>(&frame.payload) else {
                    return abort();
                };
                if plan != *self.stage.stage() {
                    return abort();
                }
                self.reset_kv();
                match serde_json::to_vec(&plan) {
                    Ok(canonical) => SrxtFrame {
                        kind: SrxtFrameKind::StageInit,
                        flags: 1,
                        payload: canonical,
                    },
                    Err(_) => abort(),
                }
            }
            SrxtFrameKind::ActivationChunk => {
                let pos = self.kv.valid_len();
                match self.step_wire_activation(&frame.payload, pos) {
                    Ok(StageWireOutput::NextActivation(bytes)) => SrxtFrame {
                        kind: SrxtFrameKind::ActivationChunk,
                        flags: 1,
                        payload: bytes,
                    },
                    Ok(StageWireOutput::FinalLogits(bytes)) => SrxtFrame {
                        kind: SrxtFrameKind::FinalLogits,
                        flags: 1,
                        payload: bytes,
                    },
                    Err(_) => abort(),
                }
            }
            SrxtFrameKind::FinalLogits | SrxtFrameKind::Abort => abort(),
        }
    }
}

/// Validates and binds a private (`0o600`) non-blocking local `SRXT` Unix domain socket.
#[cfg(unix)]
pub fn bind_stage_session_uds(
    sock_path: &std::path::Path,
) -> Result<std::os::unix::net::UnixListener, String> {
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    if sock_path.as_os_str().is_empty()
        || sock_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("invalid stage worker socket path".to_owned());
    }
    match fs::symlink_metadata(sock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("stage worker socket path must not be a symlink".to_owned());
            }
            let _ = fs::remove_file(sock_path);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat stage socket {}: {e}", sock_path.display())),
    }

    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("bind stage socket {}: {e}", sock_path.display()))?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 stage socket: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set stage listener nonblocking: {e}"))?;
    Ok(listener)
}

/// Serves one [`GqaStageSession`] on an already-bound local `SRXT` Unix listener.
#[cfg(unix)]
pub fn serve_stage_session_listener(
    session: &mut GqaStageSession,
    listener: std::os::unix::net::UnixListener,
    sock_path: &std::path::Path,
    shutdown: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    use std::fs;
    use std::io::ErrorKind;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let io_timeout = Duration::from_secs(30);
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(io_timeout));
                let _ = stream.set_write_timeout(Some(io_timeout));
                if let Ok(req) = crate::pipeline::read_srxt_frame(&mut stream) {
                    let resp = session.handle_srxt_frame(&req);
                    let _ = crate::pipeline::write_srxt_frame(&mut stream, &resp);
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }

    let _ = fs::remove_file(sock_path);
    Ok(())
}

/// Serves one [`GqaStageSession`] over a private (`0o600`) local `SRXT` Unix domain socket.
#[cfg(unix)]
pub fn serve_stage_session_uds(
    session: &mut GqaStageSession,
    sock_path: &std::path::Path,
    shutdown: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    let listener = bind_stage_session_uds(sock_path)?;
    serve_stage_session_listener(session, listener, sock_path, shutdown)
}

/// Computes a deterministic SHA-256 digest of a GGUF file's tokenizer vocabulary and merges.
pub fn gguf_tokenizer_sha256(ct: &gguf_file::Content, fallback_vocab: usize) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"sharbh/spec-tok/v1\0");
    let hash_str = |h: &mut Sha256, s: &str| {
        h.update((s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    let meta_u32 = |key: &str| -> Option<u32> {
        match ct.metadata.get(key)? {
            gguf_file::Value::U32(v) => Some(*v),
            gguf_file::Value::I32(v) => u32::try_from(*v).ok(),
            gguf_file::Value::U64(v) => u32::try_from(*v).ok(),
            gguf_file::Value::I64(v) => u32::try_from(*v).ok(),
            _ => None,
        }
    };

    if let Some(gguf_file::Value::Array(tokens)) = ct.metadata.get("tokenizer.ggml.tokens") {
        if let Some(gguf_file::Value::String(model)) = ct.metadata.get("tokenizer.ggml.model") {
            hash_str(&mut hasher, model);
        }
        hasher.update((tokens.len() as u64).to_le_bytes());
        for entry in tokens {
            if let gguf_file::Value::String(tok) = entry {
                hash_str(&mut hasher, tok);
            }
        }
        if let Some(gguf_file::Value::Array(merges)) = ct.metadata.get("tokenizer.ggml.merges") {
            hasher.update((merges.len() as u64).to_le_bytes());
            for entry in merges {
                if let gguf_file::Value::String(merge) = entry {
                    hash_str(&mut hasher, merge);
                }
            }
        }
        if let Some(bos) = meta_u32("tokenizer.ggml.bos_token_id") {
            hasher.update(b"bos\0");
            hasher.update(bos.to_le_bytes());
        }
        if let Some(eos) = meta_u32("tokenizer.ggml.eos_token_id") {
            hasher.update(b"eos\0");
            hasher.update(eos.to_le_bytes());
        }
    } else {
        hasher.update(b"no-tokenizer\0");
        hasher.update((fallback_vocab as u64).to_le_bytes());
    }

    hasher.finalize().into()
}

/// Stateful Phase 1.5 target verifier session serving `SRXM` `SpecDraftVerify` frames.
#[derive(Debug)]
pub struct GqaSpecVerifierSession {
    model: GqaModel,
    kv: KvSlot,
    tokenizer_sha256: [u8; 32],
    active_session_id: Option<[u8; 16]>,
    anchor_token: Option<u32>,
    last_round_seq: u32,
}

impl GqaSpecVerifierSession {
    /// Creates a new speculative verifier session owning `model` and `kv`.
    pub fn new(model: GqaModel, kv: KvSlot, tokenizer_sha256: [u8; 32]) -> Self {
        Self {
            model,
            kv,
            tokenizer_sha256,
            active_session_id: None,
            anchor_token: None,
            last_round_seq: 0,
        }
    }

    /// Returns the loaded target model.
    pub fn model(&self) -> &GqaModel {
        &self.model
    }

    /// Returns the target verifier KV slot.
    pub fn kv(&self) -> &KvSlot {
        &self.kv
    }

    /// Returns the verifier's canonical tokenizer SHA-256 digest.
    pub fn tokenizer_sha256(&self) -> &[u8; 32] {
        &self.tokenizer_sha256
    }

    fn deny_resp(session_id: [u8; 16], round_seq: u32) -> crate::speculative::SrxmSpecFrame {
        let resp = SpecVerifyBatchResp {
            session_id,
            round_seq,
            accepted_count: 0,
            bonus_token: None,
            hold_reason: Some(HoldReason::PolicyDenied),
        };
        crate::speculative::SrxmSpecFrame {
            flags: 0,
            payload: serde_json::to_vec(&resp).unwrap_or_default(),
        }
    }

    /// Handles one `SRXM` `SpecDraftVerify` (`0x07`) request frame and produces the reply.
    pub fn handle_spec_frame(
        &mut self,
        frame: &crate::speculative::SrxmSpecFrame,
    ) -> crate::speculative::SrxmSpecFrame {
        use crate::speculative::{
            SPEC_FLAG_FRONTIER_SYNC, SPEC_FLAG_OK, SPEC_FLAG_VERIFY_BATCH, SPEC_FLAG_VERIFY_GREEDY,
            SrxmSpecFrame, build_frontier_replay, deterministic_spec_draws_bps,
        };
        use srx_proto::TokenFrontierSnapshot;

        match frame.flags {
            SPEC_FLAG_FRONTIER_SYNC => {
                let Ok(snapshot) = serde_json::from_slice::<TokenFrontierSnapshot>(&frame.payload)
                else {
                    self.active_session_id = None;
                    self.anchor_token = None;
                    return Self::deny_resp([0u8; 16], 0);
                };
                let max_ctx = self.kv.max_tokens().min(self.model.max_rope_len());
                let Ok(replay) = build_frontier_replay(&snapshot, &self.tokenizer_sha256, max_ctx)
                else {
                    self.active_session_id = None;
                    self.anchor_token = None;
                    return Self::deny_resp(snapshot.session_id, 0);
                };
                let vocab_size = self.model.vocab_size();
                if replay.is_empty() || replay.iter().any(|&id| (id as usize) >= vocab_size) {
                    self.active_session_id = None;
                    self.anchor_token = None;
                    return Self::deny_resp(snapshot.session_id, 0);
                }
                let Some(&anchor) = replay.last() else {
                    self.active_session_id = None;
                    self.anchor_token = None;
                    return Self::deny_resp(snapshot.session_id, 0);
                };
                self.kv.truncate(0);
                let prefill = &replay[..replay.len() - 1];
                if !prefill.is_empty()
                    && self
                        .model
                        .forward_prefill_chunk(&mut self.kv, prefill, 0)
                        .is_err()
                {
                    self.kv.truncate(0);
                    self.active_session_id = None;
                    self.anchor_token = None;
                    return Self::deny_resp(snapshot.session_id, 0);
                }
                self.active_session_id = Some(snapshot.session_id);
                self.anchor_token = Some(anchor);
                self.last_round_seq = 0;
                let resp = SpecVerifyBatchResp {
                    session_id: snapshot.session_id,
                    round_seq: 0,
                    accepted_count: 0,
                    bonus_token: Some(anchor),
                    hold_reason: None,
                };
                SrxmSpecFrame {
                    flags: SPEC_FLAG_OK,
                    payload: serde_json::to_vec(&resp).unwrap_or_default(),
                }
            }
            SPEC_FLAG_VERIFY_BATCH | SPEC_FLAG_VERIFY_GREEDY => {
                let Ok(req) = serde_json::from_slice::<SpecDraftBatchReq>(&frame.payload) else {
                    return Self::deny_resp([0u8; 16], 0);
                };
                let Some(anchor) = self.anchor_token else {
                    return Self::deny_resp(req.session_id, req.round_seq);
                };
                if self.active_session_id != Some(req.session_id)
                    || req.round_seq <= self.last_round_seq
                {
                    return Self::deny_resp(req.session_id, req.round_seq);
                }
                let result = if frame.flags == SPEC_FLAG_VERIFY_GREEDY {
                    self.model.verify_speculative_batch_greedy(
                        &mut self.kv,
                        anchor,
                        &req,
                        &self.tokenizer_sha256,
                    )
                } else {
                    let draws = deterministic_spec_draws_bps(
                        &req.session_id,
                        req.round_seq,
                        req.draft_tokens.len(),
                    );
                    self.model.verify_speculative_batch(
                        &mut self.kv,
                        anchor,
                        &req,
                        &self.tokenizer_sha256,
                        &draws,
                    )
                };
                let Ok(resp) = result else {
                    return Self::deny_resp(req.session_id, req.round_seq);
                };
                if resp.hold_reason.is_none()
                    && let Some(bonus) = resp.bonus_token
                {
                    self.anchor_token = Some(bonus);
                    self.last_round_seq = req.round_seq;
                    SrxmSpecFrame {
                        flags: SPEC_FLAG_OK,
                        payload: serde_json::to_vec(&resp).unwrap_or_default(),
                    }
                } else {
                    SrxmSpecFrame {
                        flags: 0,
                        payload: serde_json::to_vec(&resp).unwrap_or_default(),
                    }
                }
            }
            _ => Self::deny_resp([0u8; 16], 0),
        }
    }
}

/// Validates and binds a private (`0o600`) non-blocking local `SRXM` speculative verifier socket.
#[cfg(unix)]
pub fn bind_spec_verifier_uds(
    sock_path: &std::path::Path,
) -> Result<std::os::unix::net::UnixListener, String> {
    bind_stage_session_uds(sock_path)
}

/// Serves one [`GqaSpecVerifierSession`] on an already-bound local `SRXM` Unix listener.
#[cfg(unix)]
pub fn serve_spec_verifier_listener(
    session: &mut GqaSpecVerifierSession,
    listener: std::os::unix::net::UnixListener,
    sock_path: &std::path::Path,
    shutdown: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    use std::fs;
    use std::io::ErrorKind;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let io_timeout = Duration::from_secs(30);
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(io_timeout));
                let _ = stream.set_write_timeout(Some(io_timeout));
                if let Ok(req) = crate::speculative::read_spec_srxm_frame(&mut stream) {
                    let resp = session.handle_spec_frame(&req);
                    let _ = crate::speculative::write_spec_srxm_frame(&mut stream, &resp);
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }

    let _ = fs::remove_file(sock_path);
    Ok(())
}

fn load_gqa_layers<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    spec: &ArchSpec,
    start_layer: usize,
    end_layer: usize,
    device: &Device,
) -> candle_core::Result<Vec<GqaLayer>> {
    let arch_prefix = arch_meta_prefix(&spec.arch).ok_or_else(|| {
        candle_core::Error::Msg(format!(
            "native gqa unsupported architecture: {}",
            spec.arch
        ))
    })?;
    let expected_q_dim = spec
        .head_count
        .checked_mul(spec.head_dim)
        .ok_or_else(|| candle_core::Error::Msg("attention q_dim overflow".to_owned()))?;
    let expected_kv_dim = spec
        .head_count_kv
        .checked_mul(spec.head_dim)
        .ok_or_else(|| candle_core::Error::Msg("attention kv_dim overflow".to_owned()))?;
    let expected_qkv_rows = expected_kv_dim
        .checked_mul(2)
        .and_then(|v| expected_q_dim.checked_add(v))
        .ok_or_else(|| candle_core::Error::Msg("attention qkv row count overflow".to_owned()))?;
    let meta_ffn_len =
        meta_u32(ct, &format!("{arch_prefix}.feed_forward_length")).map(|v| v as usize);
    let qkv_clamp = if matches!(spec.arch.as_str(), "olmo" | "dbrx" | "mpt") {
        match meta_f32(ct, &format!("{arch_prefix}.attention.clamp_kqv")) {
            Some(v) if !v.is_finite() || v < 0.0 => {
                candle_core::bail!("invalid {arch_prefix}.attention.clamp_kqv={v}");
            }
            Some(v) if v > 0.0 => Some(v),
            _ => None,
        }
    } else {
        None
    };
    let apertus_xielu = if spec.arch == "apertus" {
        Some((
            meta_f32_per_layer_req(ct, "apertus", "xielu.alpha_n", spec.block_count)?,
            meta_f32_per_layer_req(ct, "apertus", "xielu.alpha_p", spec.block_count)?,
            meta_f32_per_layer_req(ct, "apertus", "xielu.beta", spec.block_count)?,
            meta_f32_per_layer_req(ct, "apertus", "xielu.eps", spec.block_count)?,
        ))
    } else {
        None
    };
    let bitnet_act = if spec.arch == "bitnet" {
        match ct.metadata.get("bitnet.hidden_activation") {
            Some(val) => {
                let s = val.to_string().map_err(|_| {
                    candle_core::Error::Msg("invalid bitnet.hidden_activation".to_owned())
                })?;
                parse_bitnet_hidden_activation(s)?
            }
            None => FfnActivation::Silu,
        }
    } else {
        FfnActivation::Silu
    };
    let maple_swiglu_clamp = if spec.arch == "maple" {
        let clamps =
            meta_f32_per_layer_req(ct, "maple", "maple.swiglu_clamp_exp", spec.block_count)?;
        for (idx, &v) in clamps.iter().enumerate() {
            if v < 0.0 {
                candle_core::bail!("invalid maple.swiglu_clamp_exp[{idx}]={v}");
            }
        }
        Some(clamps)
    } else {
        None
    };
    let step35_clamps = if spec.arch == "step35" {
        let raw_bc = meta_u32_req(ct, "step35.block_count")? as usize;
        let load_clamp = |key: &str| -> candle_core::Result<Option<Vec<f32>>> {
            let opt = meta_f32_per_layer_opt_prefix(ct, key, spec.block_count, raw_bc)?;
            if let Some(ref clamps) = opt {
                for (idx, &v) in clamps.iter().enumerate() {
                    if v < 0.0 {
                        candle_core::bail!("invalid {key}[{idx}]={v}");
                    }
                }
            }
            Ok(opt)
        };
        (
            load_clamp("step35.swiglu_clamp_exp")?,
            load_clamp("step35.swiglu_clamp_shexp")?,
        )
    } else {
        (None, None)
    };
    let chameleon_swin_norm = if spec.arch == "chameleon" {
        parse_opt_strict_bool(ct, "chameleon.swin_norm")?
    } else {
        false
    };
    let ricursive_swiglu_clamp = if spec.arch == "ricursive" {
        let opt = meta_f32_per_layer_opt_prefix(
            ct,
            "ricursive.swiglu_clamp",
            spec.block_count,
            spec.block_count,
        )?;
        if let Some(ref clamps) = opt {
            for (idx, &v) in clamps.iter().enumerate() {
                if v < 0.0 {
                    candle_core::bail!("invalid ricursive.swiglu_clamp[{idx}]={v}");
                }
            }
        }
        opt
    } else {
        None
    };
    let grovemoe_cfg = if spec.arch == "grovemoe" {
        let epg = meta_u32_req(ct, "grovemoe.experts_per_group")? as usize;
        if epg == 0 || !spec.expert_count.is_multiple_of(epg) {
            candle_core::bail!(
                "invalid grovemoe.experts_per_group={epg} for expert_count={}",
                spec.expert_count
            );
        }
        let scale = meta_f32(ct, "grovemoe.expert_group_scale").ok_or_else(|| {
            candle_core::Error::Msg("grovemoe requires grovemoe.expert_group_scale".to_owned())
        })?;
        if !scale.is_finite() {
            candle_core::bail!("invalid grovemoe.expert_group_scale={scale}");
        }
        Some((epg, scale))
    } else {
        None
    };
    let gptneox_act = if spec.arch == "gptneox" {
        match ct.metadata.get("gptneox.hidden_act") {
            Some(gguf_file::Value::String(s)) => match s.to_ascii_lowercase().as_str() {
                "gelu_fast" | "gelu_tanh" | "gelu_new" | "gelu_pytorch_tanh" => {
                    FfnActivation::GeluTanh
                }
                "gelu" | "gelu_erf" => FfnActivation::GeluErf,
                other => candle_core::bail!("unsupported gptneox.hidden_act={other}"),
            },
            Some(_) => candle_core::bail!("unsupported gptneox.hidden_act"),
            None if spec.block_count == 44 && meta_ffn_len == Some(24_576) => {
                FfnActivation::GeluTanh
            }
            None => FfnActivation::GeluErf,
        }
    } else {
        FfnActivation::GeluTanh
    };

    let afmoe_shared_required = if spec.arch == "afmoe" {
        meta_u32_req(ct, "afmoe.expert_shared_count")? > 0
    } else {
        false
    };
    let cohere2moe_shared_required = spec.arch == "cohere2moe"
        && meta_u32(ct, "cohere2moe.expert_shared_count").unwrap_or(0) > 0;
    let minicpm5_shared_required =
        spec.arch == "minicpm5_moe" && meta_u32_req(ct, "minicpm5_moe.expert_shared_count")? > 0;
    let ergo_shexp_inter = if spec.arch == "ergo" {
        meta_u32_req(ct, "ergo.expert_shared_feed_forward_length")? as usize
    } else {
        0
    };
    let muse_spark_cfg = if spec.arch == "muse-spark" {
        let pne = meta_f32(ct, "muse-spark.post_norm_epsilon")
            .ok_or_else(|| {
                candle_core::Error::Msg(
                    "muse-spark requires muse-spark.post_norm_epsilon".to_owned(),
                )
            })
            .map(f64::from)?;
        let latent = meta_u32_req(ct, "muse-spark.moe_latent_size")? as usize;
        if latent == 0 {
            candle_core::bail!("invalid muse-spark.moe_latent_size=0");
        }
        if !pne.is_finite() || pne <= 0.0 {
            candle_core::bail!("invalid muse-spark.post_norm_epsilon={pne}");
        }
        Some((pne, latent))
    } else {
        None
    };
    let mimo2_attn_out_scale = if spec.arch == "mimo2" {
        match meta_f32(ct, "mimo2.attention.value_scale") {
            Some(vs) if !vs.is_finite() || vs <= 0.0 => {
                candle_core::bail!("invalid mimo2.attention.value_scale={vs}");
            }
            Some(vs) => vs,
            None => 1.0,
        }
    } else {
        1.0
    };
    let swa_layer_mask = if matches!(
        spec.arch.as_str(),
        "aion"
            | "flint"
            | "maion-coder"
            | "granite_swa"
            | "bienenelfe1"
            | "kolibri1"
            | "beam"
            | "maple"
            | "spark2_5"
            | "domynedge"
            | "muse-spark"
    ) {
        let mask = meta_bool_array_req(
            ct,
            &format!("{arch_prefix}.attention.sliding_window_pattern"),
            spec.block_count,
        )?;
        if spec.arch == "beam" && !mask.iter().any(|&b| b) {
            candle_core::bail!("beam: sliding window pattern has no sliding window layer");
        }
        Some(mask)
    } else if matches!(spec.arch.as_str(), "mimo2" | "step35") {
        let raw_bc = meta_u32_req(ct, &format!("{arch_prefix}.block_count"))? as usize;
        Some(meta_bool_array_req_prefix(
            ct,
            &format!("{arch_prefix}.attention.sliding_window_pattern"),
            spec.block_count,
            raw_bc,
        )?)
    } else if matches!(spec.arch.as_str(), "ergo" | "muse-glimmer" | "laguna")
        && matches!(
            ct.metadata
                .get(&format!("{arch_prefix}.attention.sliding_window_pattern")),
            Some(gguf_file::Value::Array(_))
        )
    {
        Some(meta_bool_array_req(
            ct,
            &format!("{arch_prefix}.attention.sliding_window_pattern"),
            spec.block_count,
        )?)
    } else if spec.arch == "ricursive" {
        Some(validate_ricursive_swa_and_rope(ct, spec.block_count)?)
    } else {
        None
    };
    let rope_layer_mask = if spec.arch == "flint" {
        Some(meta_bool_array_req(
            ct,
            "flint.attention.rope_pattern",
            spec.block_count,
        )?)
    } else if spec.arch == "domynedge" {
        Some(meta_bool_array_req(
            ct,
            "domynedge.attention.rope_pattern",
            spec.block_count,
        )?)
    } else if spec.arch == "ricursive" {
        swa_layer_mask.clone()
    } else if spec.arch == "granite_swa"
        && ct
            .metadata
            .contains_key("granite_swa.attention.rope_pattern")
    {
        Some(meta_bool_array_req(
            ct,
            "granite_swa.attention.rope_pattern",
            spec.block_count,
        )?)
    } else {
        None
    };
    let granite_swa_shexp_inter = if spec.arch == "granite_swa" {
        meta_u32(ct, "granite_swa.expert_shared_feed_forward_length").unwrap_or(0) as usize
    } else {
        0
    };
    let nanbeige_loop_cfg = if spec.arch == "nanbeige" {
        let n_phys = meta_u32_req(ct, "nanbeige.block_count")? as usize;
        let n_loops = meta_u32(ct, "nanbeige.num_loops").unwrap_or(1) as usize;
        let skip_norm = meta_bool(ct, "nanbeige.skip_loop_final_norm").unwrap_or(false);
        if n_phys == 0 || n_loops == 0 {
            candle_core::bail!("invalid nanbeige loop config n_phys={n_phys} n_loops={n_loops}");
        }
        Some((n_phys, n_loops, skip_norm))
    } else {
        None
    };
    let maion_latent_size = if spec.arch == "maion-coder" {
        let n = meta_u32_req(ct, "maion-coder.moe_latent_size")? as usize;
        if n == 0 {
            candle_core::bail!("invalid moe_latent_size=0");
        }
        Some(n)
    } else {
        None
    };
    let flint_shared_required =
        spec.arch == "flint" && meta_u32_req(ct, "flint.expert_shared_count")? > 0;
    let mut layers = Vec::with_capacity(end_layer.saturating_sub(start_layer));
    for layer_idx in start_layer..end_layer {
        let phys_idx = nanbeige_loop_cfg.map_or(layer_idx, |(n_phys, _, _)| layer_idx % n_phys);
        let pfx = format!("blk.{phys_idx}");
        if spec.arch == "mistral3"
            && ct
                .tensor_infos
                .contains_key(&format!("{pfx}.ffn_norm_ada_down.weight"))
        {
            candle_core::bail!("mistral3 AdaRMSNorm ({pfx}.ffn_norm_ada_down.weight) unsupported");
        }
        let fused_qkv_name = format!("{pfx}.attn_qkv.weight");
        let q_name = format!("{pfx}.attn_q.weight");
        let k_name = format!("{pfx}.attn_k.weight");
        let v_name = format!("{pfx}.attn_v.weight");
        let wo = QMatMul::from_qtensor(ct.tensor(
            reader,
            &format!("{pfx}.attn_output.weight"),
            device,
        )?)?;
        let wo_b = load_opt_f32_bias(ct, reader, &format!("{pfx}.attn_output.bias"), device)?;
        if matches!(
            spec.arch.as_str(),
            "pangu-embedded"
                | "codeshell"
                | "jais2"
                | "gptneox"
                | "gpt2"
                | "starcoder"
                | "bloom"
                | "jais"
        ) && wo_b.is_none()
        {
            candle_core::bail!("{} requires {pfx}.attn_output.bias", spec.arch);
        }
        if let Some(ref b) = wo_b
            && b.dims() != [1, 1, spec.embedding_length]
        {
            candle_core::bail!(
                "{pfx}.attn_output.bias shape mismatch: expected [1, 1, {}], got {:?}",
                spec.embedding_length,
                b.dims()
            );
        }
        let (attn_gate, attn_gate_per_head, attn_gate_softplus) = if matches!(
            spec.arch.as_str(),
            "afmoe" | "minicpm5_moe" | "beam" | "muse-glimmer" | "muse-spark"
        ) {
            let gate_name = format!("{pfx}.attn_gate.weight");
            let gate_info = ct.tensor_infos.get(&gate_name).ok_or_else(|| {
                candle_core::Error::Msg(format!("{} requires {gate_name}", spec.arch))
            })?;
            if gate_info.shape.dims() != [expected_q_dim, spec.embedding_length] {
                candle_core::bail!(
                    "{gate_name} shape mismatch: expected [{expected_q_dim}, {}], got {:?}",
                    spec.embedding_length,
                    gate_info.shape.dims()
                );
            }
            (
                Some(QMatMul::from_qtensor(
                    ct.tensor(reader, &gate_name, device)?,
                )?),
                false,
                false,
            )
        } else if spec.arch == "spark2_5" {
            let gate_name = format!("{pfx}.attn_gate.weight");
            let gate_info = ct
                .tensor_infos
                .get(&gate_name)
                .ok_or_else(|| candle_core::Error::Msg(format!("spark2_5 requires {gate_name}")))?;
            if gate_info.shape.dims() != [spec.head_count, spec.embedding_length] {
                candle_core::bail!(
                    "{gate_name} shape mismatch: expected [{}, {}], got {:?}",
                    spec.head_count,
                    spec.embedding_length,
                    gate_info.shape.dims()
                );
            }
            (
                Some(QMatMul::from_qtensor(
                    ct.tensor(reader, &gate_name, device)?,
                )?),
                true,
                false,
            )
        } else if spec.arch == "step35" {
            let gate_name = format!("{pfx}.attn_gate.weight");
            if let Some(gate_info) = ct.tensor_infos.get(&gate_name) {
                if gate_info.shape.dims() != [spec.head_count, spec.embedding_length] {
                    candle_core::bail!(
                        "{gate_name} shape mismatch: expected [{}, {}], got {:?}",
                        spec.head_count,
                        spec.embedding_length,
                        gate_info.shape.dims()
                    );
                }
                (
                    Some(QMatMul::from_qtensor(
                        ct.tensor(reader, &gate_name, device)?,
                    )?),
                    true,
                    false,
                )
            } else {
                (None, false, false)
            }
        } else if spec.arch == "laguna" {
            let gate_name = format!("{pfx}.attn_gate.weight");
            let gate_info = ct
                .tensor_infos
                .get(&gate_name)
                .ok_or_else(|| candle_core::Error::Msg(format!("laguna requires {gate_name}")))?;
            let dims = gate_info.shape.dims();
            let per_head = if dims == [spec.head_count, spec.embedding_length] {
                true
            } else if dims == [expected_q_dim, spec.embedding_length] {
                false
            } else {
                candle_core::bail!(
                    "{gate_name} shape mismatch: expected [{}, {}] or [{expected_q_dim}, {}], got {dims:?}",
                    spec.head_count,
                    spec.embedding_length,
                    spec.embedding_length
                );
            };
            (
                Some(QMatMul::from_qtensor(
                    ct.tensor(reader, &gate_name, device)?,
                )?),
                per_head,
                true,
            )
        } else if spec.arch == "ricursive" {
            let gate_name = format!("{pfx}.attn_gate.weight");
            if let Some(gate_info) = ct.tensor_infos.get(&gate_name) {
                if gate_info.shape.dims() != [expected_q_dim, spec.embedding_length] {
                    candle_core::bail!(
                        "{gate_name} shape mismatch: expected [{expected_q_dim}, {}], got {:?}",
                        spec.embedding_length,
                        gate_info.shape.dims()
                    );
                }
                (
                    Some(QMatMul::from_qtensor(
                        ct.tensor(reader, &gate_name, device)?,
                    )?),
                    false,
                    false,
                )
            } else {
                (None, false, false)
            }
        } else {
            (None, false, false)
        };
        let attn_vres_mix = if spec.arch == "ricursive" {
            let vres_name = format!("{pfx}.attn_vres_lambda.weight");
            if ct.tensor_infos.contains_key(&vres_name) {
                let raw = ct
                    .tensor(reader, &vres_name, &Device::Cpu)?
                    .dequantize(&Device::Cpu)?
                    .to_dtype(DType::F32)?
                    .flatten_all()?
                    .to_vec1::<f32>()?;
                if raw.len() != 1 || !raw[0].is_finite() {
                    candle_core::bail!(
                        "{vres_name} must contain exactly 1 finite scalar, got {raw:?}"
                    );
                }
                Some(1.0_f32 / (1.0_f32 + (-raw[0]).exp()))
            } else {
                None
            }
        } else {
            None
        };
        let attn_gate_b = if spec.arch == "beam" {
            let gate_b_name = format!("{pfx}.attn_gate.bias");
            let b = ct
                .tensor(reader, &gate_b_name, device)?
                .dequantize(device)?
                .to_dtype(DType::F32)?;
            if b.dims() != [spec.head_count] {
                candle_core::bail!(
                    "{gate_b_name} shape mismatch: expected [{}], got {:?}",
                    spec.head_count,
                    b.dims()
                );
            }
            Some(b.reshape((1, 1, spec.head_count, 1))?.contiguous()?)
        } else {
            None
        };
        let attn_sub_norm = if spec.arch == "bitnet" {
            let sn_name = format!("{pfx}.attn_sub_norm.weight");
            let sn_info = ct
                .tensor_infos
                .get(&sn_name)
                .ok_or_else(|| candle_core::Error::Msg(format!("bitnet requires {sn_name}")))?;
            if sn_info.shape.dims() != [expected_q_dim] {
                candle_core::bail!(
                    "{sn_name} shape mismatch: expected [{expected_q_dim}], got {:?}",
                    sn_info.shape.dims()
                );
            }
            Some(NormLayer::Rms(RmsNorm::from_qtensor(
                ct.tensor(reader, &sn_name, device)?,
                spec.rms_norm_eps,
            )?))
        } else {
            None
        };
        let sinks_name = format!("{pfx}.attn_sinks.weight");
        let attn_sinks = if ct.tensor_infos.contains_key(&sinks_name) {
            let s = ct
                .tensor(reader, &sinks_name, device)?
                .dequantize(device)?
                .to_dtype(DType::F32)?;
            if s.dims() != [spec.head_count] {
                candle_core::bail!(
                    "{sinks_name} shape mismatch: expected [{}], got {:?}",
                    spec.head_count,
                    s.dims()
                );
            }
            Some(s.reshape((1, spec.head_count, 1, 1))?.contiguous()?)
        } else if matches!(spec.arch.as_str(), "gpt-oss" | "flint" | "granite_swa") {
            candle_core::bail!("{} requires {sinks_name}", spec.arch);
        } else {
            None
        };

        let qkv = if spec.arch == "ricursive" {
            if ct.tensor_infos.contains_key(&fused_qkv_name) {
                candle_core::bail!("ricursive requires split attn_q/attn_k/attn_v weights");
            }
            let bq = load_opt_f32_bias(ct, reader, &format!("{pfx}.attn_q.bias"), device)?;
            let bk = load_opt_f32_bias(ct, reader, &format!("{pfx}.attn_k.bias"), device)?;
            let bv = load_opt_f32_bias(ct, reader, &format!("{pfx}.attn_v.bias"), device)?;
            let wq = QMatMul::from_qtensor(ct.tensor(reader, &q_name, device)?)?;
            let wk = QMatMul::from_qtensor(ct.tensor(reader, &k_name, device)?)?;
            let wv = QMatMul::from_qtensor(ct.tensor(reader, &v_name, device)?)?;
            QkvProj::Split {
                wq,
                wk,
                wv,
                bq,
                bk,
                bv,
            }
        } else if let Some(qkv_info) = ct.tensor_infos.get(&fused_qkv_name) {
            let dims = qkv_info.shape.dims();
            if dims != [expected_qkv_rows, spec.embedding_length] {
                candle_core::bail!(
                    "{fused_qkv_name} shape mismatch: expected [{expected_qkv_rows}, {}], got {dims:?}",
                    spec.embedding_length
                );
            }
            let wqkv = QMatMul::from_qtensor(ct.tensor(reader, &fused_qkv_name, device)?)?;
            let bqkv = load_opt_f32_bias(ct, reader, &format!("{pfx}.attn_qkv.bias"), device)?;
            if matches!(
                spec.arch.as_str(),
                "qwen" | "gptneox" | "gpt2" | "starcoder" | "bloom" | "jais"
            ) && bqkv.is_none()
            {
                candle_core::bail!("{} requires {pfx}.attn_qkv.bias", spec.arch);
            }
            if let Some(ref b) = bqkv
                && b.dims() != [1, 1, expected_qkv_rows]
            {
                candle_core::bail!(
                    "{pfx}.attn_qkv.bias shape mismatch: expected [1, 1, {expected_qkv_rows}], got {:?}",
                    b.dims()
                );
            }
            QkvProj::FusedQkv {
                wqkv,
                bqkv,
                q_dim: expected_q_dim,
                kv_dim: expected_kv_dim,
            }
        } else {
            if matches!(
                spec.arch.as_str(),
                "qwen"
                    | "gptneox"
                    | "dbrx"
                    | "falcon"
                    | "plamo3"
                    | "gpt2"
                    | "starcoder"
                    | "bloom"
                    | "jais"
                    | "mpt"
                    | "cogvlm"
            ) {
                candle_core::bail!("{} requires {fused_qkv_name}", spec.arch);
            }
            let bq = load_opt_f32_bias(ct, reader, &format!("{pfx}.attn_q.bias"), device)?;
            let bk = load_opt_f32_bias(ct, reader, &format!("{pfx}.attn_k.bias"), device)?;
            let bv = load_opt_f32_bias(ct, reader, &format!("{pfx}.attn_v.bias"), device)?;

            if bq.is_some() == bk.is_some()
                && bk.is_some() == bv.is_some()
                && let Some((wqkv, row_lens)) =
                    try_load_fused_2d_qmatmul(ct, reader, &[&q_name, &k_name, &v_name], device)?
            {
                let bqkv = match (bq, bk, bv) {
                    (Some(ref q), Some(ref k), Some(ref v)) => {
                        Some(Tensor::cat(&[q, k, v], 2)?.contiguous()?)
                    }
                    _ => None,
                };
                QkvProj::FusedQkv {
                    wqkv,
                    bqkv,
                    q_dim: row_lens[0],
                    kv_dim: row_lens[1],
                }
            } else if bq.is_some() == bk.is_some()
                && let Some((wqk, row_lens)) =
                    try_load_fused_2d_qmatmul(ct, reader, &[&q_name, &k_name], device)?
            {
                let bqk = match (bq, bk) {
                    (Some(ref q), Some(ref k)) => Some(Tensor::cat(&[q, k], 2)?.contiguous()?),
                    _ => None,
                };
                let wv = QMatMul::from_qtensor(ct.tensor(reader, &v_name, device)?)?;
                QkvProj::FusedQk {
                    wqk,
                    bqk,
                    wv,
                    bv,
                    q_dim: row_lens[0],
                    kv_dim: row_lens[1],
                }
            } else {
                let wq = QMatMul::from_qtensor(ct.tensor(reader, &q_name, device)?)?;
                let wk = QMatMul::from_qtensor(ct.tensor(reader, &k_name, device)?)?;
                let wv = QMatMul::from_qtensor(ct.tensor(reader, &v_name, device)?)?;
                QkvProj::Split {
                    wq,
                    wk,
                    wv,
                    bq,
                    bk,
                    bv,
                }
            }
        };

        let q_norm_name = format!("{pfx}.attn_q_norm.weight");
        let k_norm_name = format!("{pfx}.attn_k_norm.weight");
        let (q_norm, k_norm) = if spec.arch == "sensenova_u1" {
            let mut load_split_half = |name: &str| -> candle_core::Result<QkNorm> {
                let info = ct.tensor_infos.get(name).ok_or_else(|| {
                    candle_core::Error::Msg(format!("sensenova_u1 requires {name}"))
                })?;
                if info.shape.dims() != [spec.head_dim] {
                    candle_core::bail!(
                        "{name} shape mismatch: expected [{}], got {:?}",
                        spec.head_dim,
                        info.shape.dims()
                    );
                }
                let w = ct
                    .tensor(reader, name, device)?
                    .dequantize(device)?
                    .to_dtype(DType::F32)?
                    .reshape((1, 1, 1, 2, spec.head_dim / 2))?
                    .contiguous()?;
                Ok(QkNorm::SplitHalfRms {
                    weight: w,
                    eps: spec.rms_norm_eps,
                })
            };
            (
                Some(load_split_half(&q_norm_name)?),
                Some(load_split_half(&k_norm_name)?),
            )
        } else if spec.arch == "talkie" {
            let q_info = ct
                .tensor_infos
                .get(&q_norm_name)
                .ok_or_else(|| candle_core::Error::Msg(format!("talkie requires {q_norm_name}")))?;
            if q_info.shape.dims() != [spec.head_count, 1] {
                candle_core::bail!(
                    "{q_norm_name} shape mismatch: expected [{}, 1], got {:?}",
                    spec.head_count,
                    q_info.shape.dims()
                );
            }
            let gain = ct
                .tensor(reader, &q_norm_name, device)?
                .dequantize(device)?
                .to_dtype(DType::F32)?
                .reshape((1, spec.head_count, 1, 1))?
                .contiguous()?;
            let qn = Some(QkNorm::PerHeadRmsScalarGain {
                gain,
                eps: spec.rms_norm_eps,
            });
            let kn = Some(QkNorm::Rms(RmsNorm::unit(
                spec.head_dim,
                spec.rms_norm_eps,
                device,
            )?));
            (qn, kn)
        } else if spec.arch == "domynedge" {
            let kn_info = ct.tensor_infos.get(&k_norm_name).ok_or_else(|| {
                candle_core::Error::Msg(format!("domynedge requires {k_norm_name}"))
            })?;
            if kn_info.shape.dims() != [spec.head_dim] {
                candle_core::bail!(
                    "{k_norm_name} shape mismatch: expected [{}], got {:?}",
                    spec.head_dim,
                    kn_info.shape.dims()
                );
            }
            let qn = Some(QkNorm::Rms(RmsNorm::unit(
                spec.head_dim,
                spec.rms_norm_eps,
                device,
            )?));
            let kn = Some(QkNorm::Rms(RmsNorm::from_qtensor(
                ct.tensor(reader, &k_norm_name, device)?,
                spec.rms_norm_eps,
            )?));
            (qn, kn)
        } else if spec.arch == "mpt" {
            let has_q = ct.tensor_infos.contains_key(&q_norm_name);
            let has_k = ct.tensor_infos.contains_key(&k_norm_name);
            if has_q != has_k {
                candle_core::bail!(
                    "mpt requires both {q_norm_name} and {k_norm_name} when QK-norm is present"
                );
            }
            if has_q {
                let q_info = ct
                    .tensor_infos
                    .get(&q_norm_name)
                    .ok_or_else(|| candle_core::Error::Msg(format!("missing {q_norm_name}")))?;
                if q_info.shape.dims() != [expected_q_dim] {
                    candle_core::bail!(
                        "{q_norm_name} shape mismatch: expected [{expected_q_dim}], got {:?}",
                        q_info.shape.dims()
                    );
                }
                let k_info = ct
                    .tensor_infos
                    .get(&k_norm_name)
                    .ok_or_else(|| candle_core::Error::Msg(format!("missing {k_norm_name}")))?;
                if k_info.shape.dims() != [expected_kv_dim] {
                    candle_core::bail!(
                        "{k_norm_name} shape mismatch: expected [{expected_kv_dim}], got {:?}",
                        k_info.shape.dims()
                    );
                }
                let q_bias_name = format!("{pfx}.attn_q_norm.bias");
                let k_bias_name = format!("{pfx}.attn_k_norm.bias");
                let qw = ct.tensor(reader, &q_norm_name, device)?;
                let qb = ct
                    .tensor_infos
                    .contains_key(&q_bias_name)
                    .then(|| ct.tensor(reader, &q_bias_name, device))
                    .transpose()?;
                let kw = ct.tensor(reader, &k_norm_name, device)?;
                let kb = ct
                    .tensor_infos
                    .contains_key(&k_bias_name)
                    .then(|| ct.tensor(reader, &k_bias_name, device))
                    .transpose()?;
                (
                    Some(QkNorm::Layer(LayerNorm::from_qtensors(
                        qw,
                        qb,
                        spec.rms_norm_eps,
                    )?)),
                    Some(QkNorm::Layer(LayerNorm::from_qtensors(
                        kw,
                        kb,
                        spec.rms_norm_eps,
                    )?)),
                )
            } else {
                (None, None)
            }
        } else if spec.arch == "chameleon" {
            let q_bias_name = format!("{pfx}.attn_q_norm.bias");
            let k_bias_name = format!("{pfx}.attn_k_norm.bias");
            let qn = load_opt_per_head_layer_norm(
                ct,
                reader,
                &q_norm_name,
                Some(q_bias_name.as_str()),
                spec.head_count,
                spec.head_dim,
                1e-5_f64,
                device,
            )?;
            let kn = load_opt_per_head_layer_norm(
                ct,
                reader,
                &k_norm_name,
                Some(k_bias_name.as_str()),
                spec.head_count_kv,
                spec.head_dim,
                1e-5_f64,
                device,
            )?;
            if qn.is_none() || kn.is_none() {
                candle_core::bail!("chameleon requires {q_norm_name} and {k_norm_name}");
            }
            (qn, kn)
        } else if matches!(spec.arch.as_str(), "command-r" | "stablelm") {
            let qn = load_opt_per_head_layer_norm(
                ct,
                reader,
                &q_norm_name,
                None,
                spec.head_count,
                spec.head_dim,
                spec.rms_norm_eps,
                device,
            )?;
            let kn = load_opt_per_head_layer_norm(
                ct,
                reader,
                &k_norm_name,
                None,
                spec.head_count_kv,
                spec.head_dim,
                spec.rms_norm_eps,
                device,
            )?;
            (qn, kn)
        } else {
            let expected_q_norm_len = if spec.qk_norm_full_proj {
                expected_q_dim
            } else {
                spec.head_dim
            };
            let expected_k_norm_len = if spec.qk_norm_full_proj {
                expected_kv_dim
            } else {
                spec.head_dim
            };
            if let Some(info) = ct.tensor_infos.get(&q_norm_name)
                && info.shape.dims() != [expected_q_norm_len]
            {
                candle_core::bail!(
                    "{q_norm_name} shape mismatch: expected [{expected_q_norm_len}], got {:?}",
                    info.shape.dims()
                );
            }
            if let Some(info) = ct.tensor_infos.get(&k_norm_name)
                && info.shape.dims() != [expected_k_norm_len]
            {
                candle_core::bail!(
                    "{k_norm_name} shape mismatch: expected [{expected_k_norm_len}], got {:?}",
                    info.shape.dims()
                );
            }
            let qn = load_opt_rms_norm(ct, reader, &q_norm_name, spec.rms_norm_eps, device)?
                .map(QkNorm::Rms);
            let kn = load_opt_rms_norm(ct, reader, &k_norm_name, spec.rms_norm_eps, device)?
                .map(QkNorm::Rms);
            if matches!(
                spec.arch.as_str(),
                "exaone4"
                    | "exaone-moe"
                    | "dots1"
                    | "bailingmoe2"
                    | "hunyuan-dense"
                    | "hunyuan-moe"
                    | "hunyuan_vl"
                    | "minimax-m2"
                    | "mellum"
                    | "maincoder"
                    | "apertus"
                    | "plamo3"
                    | "afmoe"
                    | "aion"
                    | "flint"
                    | "maion-coder"
                    | "bienenelfe1"
                    | "kolibri1"
                    | "ergo"
                    | "beam"
                    | "maple"
                    | "grovemoe"
                    | "hy_v3"
                    | "muse-glimmer"
                    | "muse-spark"
                    | "laguna"
                    | "ricursive"
                    | "qwen3vl"
                    | "qwen3vlmoe"
            ) && (qn.is_none() || kn.is_none())
            {
                candle_core::bail!("{} requires {q_norm_name} and {k_norm_name}", spec.arch);
            }
            (qn, kn)
        };

        let (attn_norm, ffn_norm) = if spec.arch == "olmo2" {
            (
                load_opt_rms_norm(
                    ct,
                    reader,
                    &format!("{pfx}.attn_norm.weight"),
                    spec.rms_norm_eps,
                    device,
                )?
                .map(NormLayer::Rms),
                load_opt_rms_norm(
                    ct,
                    reader,
                    &format!("{pfx}.ffn_norm.weight"),
                    spec.rms_norm_eps,
                    device,
                )?
                .map(NormLayer::Rms),
            )
        } else if spec.arch == "mpt" {
            let an_w = format!("{pfx}.attn_norm.weight");
            let an_b = format!("{pfx}.attn_norm.bias");
            let fn_w = format!("{pfx}.ffn_norm.weight");
            let fn_b = format!("{pfx}.ffn_norm.bias");
            (
                Some(load_norm_layer(
                    ct,
                    reader,
                    &an_w,
                    true,
                    ct.tensor_infos.contains_key(&an_b).then_some(an_b.as_str()),
                    spec.rms_norm_eps,
                    device,
                )?),
                Some(load_norm_layer(
                    ct,
                    reader,
                    &fn_w,
                    true,
                    ct.tensor_infos.contains_key(&fn_b).then_some(fn_b.as_str()),
                    spec.rms_norm_eps,
                    device,
                )?),
            )
        } else if spec.arch == "talkie" {
            (
                Some(NormLayer::Rms(RmsNorm::unit(
                    spec.embedding_length,
                    spec.rms_norm_eps,
                    device,
                )?)),
                Some(NormLayer::Rms(RmsNorm::unit(
                    spec.embedding_length,
                    spec.rms_norm_eps,
                    device,
                )?)),
            )
        } else if spec.arch == "exaone4" || (spec.arch == "chameleon" && chameleon_swin_norm) {
            (None, None)
        } else if matches!(
            spec.arch.as_str(),
            "starcoder2"
                | "nemotron"
                | "orion"
                | "codeshell"
                | "jais2"
                | "gptneox"
                | "gpt2"
                | "starcoder"
                | "bloom"
                | "jais"
        ) {
            (
                Some(load_norm_layer(
                    ct,
                    reader,
                    &format!("{pfx}.attn_norm.weight"),
                    true,
                    Some(&format!("{pfx}.attn_norm.bias")),
                    spec.rms_norm_eps,
                    device,
                )?),
                Some(load_norm_layer(
                    ct,
                    reader,
                    &format!("{pfx}.ffn_norm.weight"),
                    true,
                    Some(&format!("{pfx}.ffn_norm.bias")),
                    spec.rms_norm_eps,
                    device,
                )?),
            )
        } else if spec.arch == "phi2" {
            (
                Some(load_norm_layer(
                    ct,
                    reader,
                    &format!("{pfx}.attn_norm.weight"),
                    true,
                    Some(&format!("{pfx}.attn_norm.bias")),
                    spec.rms_norm_eps,
                    device,
                )?),
                None,
            )
        } else if spec.arch == "stablelm" {
            let attn_n = load_norm_layer(
                ct,
                reader,
                &format!("{pfx}.attn_norm.weight"),
                true,
                Some(&format!("{pfx}.attn_norm.bias")),
                spec.rms_norm_eps,
                device,
            )?;
            let ffn_w_name = format!("{pfx}.ffn_norm.weight");
            let ffn_n = if ct.tensor_infos.contains_key(&ffn_w_name) {
                Some(load_norm_layer(
                    ct,
                    reader,
                    &ffn_w_name,
                    true,
                    Some(&format!("{pfx}.ffn_norm.bias")),
                    spec.rms_norm_eps,
                    device,
                )?)
            } else {
                None
            };
            (Some(attn_n), ffn_n)
        } else if matches!(spec.arch.as_str(), "command-r" | "cohere2" | "cohere2moe") {
            (
                Some(load_norm_layer(
                    ct,
                    reader,
                    &format!("{pfx}.attn_norm.weight"),
                    spec.use_layer_norm,
                    None,
                    spec.rms_norm_eps,
                    device,
                )?),
                None,
            )
        } else if spec.arch == "phimoe" {
            (
                Some(load_norm_layer(
                    ct,
                    reader,
                    &format!("{pfx}.attn_norm.weight"),
                    false,
                    Some(&format!("{pfx}.attn_norm.bias")),
                    spec.rms_norm_eps,
                    device,
                )?),
                Some(load_norm_layer(
                    ct,
                    reader,
                    &format!("{pfx}.ffn_norm.weight"),
                    false,
                    Some(&format!("{pfx}.ffn_norm.bias")),
                    spec.rms_norm_eps,
                    device,
                )?),
            )
        } else if matches!(spec.arch.as_str(), "glm4moe" | "gpt-oss" | "seed_oss") {
            (
                Some(NormLayer::Rms(RmsNorm::from_qtensor(
                    ct.tensor(reader, &format!("{pfx}.attn_norm.weight"), device)?,
                    spec.rms_norm_eps,
                )?)),
                Some(NormLayer::Rms(RmsNorm::from_qtensor(
                    ct.tensor(reader, &format!("{pfx}.post_attention_norm.weight"), device)?,
                    spec.rms_norm_eps,
                )?)),
            )
        } else if spec.arch == "dbrx" {
            (
                Some(load_norm_layer(
                    ct,
                    reader,
                    &format!("{pfx}.attn_norm.weight"),
                    true,
                    None,
                    spec.rms_norm_eps,
                    device,
                )?),
                Some(load_norm_layer(
                    ct,
                    reader,
                    &format!("{pfx}.attn_output_norm.weight"),
                    true,
                    None,
                    spec.rms_norm_eps,
                    device,
                )?),
            )
        } else if spec.arch == "falcon" {
            let attn_n = load_norm_layer(
                ct,
                reader,
                &format!("{pfx}.attn_norm.weight"),
                true,
                Some(&format!("{pfx}.attn_norm.bias")),
                spec.rms_norm_eps,
                device,
            )?;
            let n2_w = format!("{pfx}.attn_norm_2.weight");
            let n2_b = format!("{pfx}.attn_norm_2.bias");
            let has_n2_w = ct.tensor_infos.contains_key(&n2_w);
            let has_n2_b = ct.tensor_infos.contains_key(&n2_b);
            if has_n2_w != has_n2_b {
                candle_core::bail!(
                    "falcon requires both {n2_w} and {n2_b} when attn_norm_2 is present"
                );
            }
            if has_n2_w {
                let attn_n2 = load_norm_layer(
                    ct,
                    reader,
                    &n2_w,
                    true,
                    Some(&n2_b),
                    spec.rms_norm_eps,
                    device,
                )?;
                (Some(attn_n2), Some(attn_n))
            } else {
                (Some(attn_n), None)
            }
        } else if spec.arch == "olmo" {
            (
                Some(NormLayer::Layer(LayerNorm::unit(
                    spec.embedding_length,
                    spec.rms_norm_eps,
                    device,
                )?)),
                Some(NormLayer::Layer(LayerNorm::unit(
                    spec.embedding_length,
                    spec.rms_norm_eps,
                    device,
                )?)),
            )
        } else if spec.arch == "plamo" {
            (
                Some(NormLayer::Rms(RmsNorm::from_qtensor(
                    ct.tensor(reader, &format!("{pfx}.attn_norm.weight"), device)?,
                    spec.rms_norm_eps,
                )?)),
                None,
            )
        } else {
            (
                Some(NormLayer::Rms(RmsNorm::from_qtensor(
                    ct.tensor(reader, &format!("{pfx}.attn_norm.weight"), device)?,
                    spec.rms_norm_eps,
                )?)),
                Some(NormLayer::Rms(RmsNorm::from_qtensor(
                    ct.tensor(reader, &format!("{pfx}.ffn_norm.weight"), device)?,
                    spec.rms_norm_eps,
                )?)),
            )
        };

        let is_moe_layer = if let Some(step) = spec.interleave_moe_layer_step {
            spec.expert_count > 1
                && layer_idx >= spec.leading_dense_block_count
                && (layer_idx + 1).is_multiple_of(step)
        } else {
            spec.expert_count > 1
                && layer_idx >= spec.leading_dense_block_count
                && (matches!(
                    spec.arch.as_str(),
                    "glm4moe"
                        | "gpt-oss"
                        | "phimoe"
                        | "deepseek"
                        | "exaone-moe"
                        | "dots1"
                        | "bailingmoe"
                        | "bailingmoe2"
                        | "hunyuan-moe"
                        | "minimax-m2"
                        | "mellum"
                        | "dbrx"
                        | "arctic"
                        | "afmoe"
                        | "smallthinker"
                        | "cohere2moe"
                        | "flint"
                        | "granite_swa"
                        | "bienenelfe1"
                        | "kolibri1"
                        | "minicpm5_moe"
                        | "ergo"
                        | "beam"
                        | "maple"
                        | "grovemoe"
                        | "muse-spark"
                        | "laguna"
                        | "grok"
                ) || ct
                    .tensor_infos
                    .contains_key(&format!("{pfx}.ffn_gate_inp.weight")))
        };
        let ffn = if is_moe_layer {
            let router = QMatMul::from_qtensor(ct.tensor(
                reader,
                &format!("{pfx}.ffn_gate_inp.weight"),
                device,
            )?)?;
            let router_b_name = format!("{pfx}.ffn_gate_inp.bias");
            let router_b = if ct.tensor_infos.contains_key(&router_b_name) {
                let rb = ct
                    .tensor(reader, &router_b_name, device)?
                    .dequantize(device)?
                    .to_dtype(DType::F32)?;
                if rb.dims() != [spec.expert_count] {
                    candle_core::bail!(
                        "{router_b_name} shape mismatch: expected [{}], got {:?}",
                        spec.expert_count,
                        rb.dims()
                    );
                }
                Some(rb.reshape((1, spec.expert_count))?.contiguous()?)
            } else {
                None
            };
            let exp_probs_b_bias = format!("{pfx}.exp_probs_b.bias");
            let exp_probs_b_bare = format!("{pfx}.exp_probs_b");
            let exp_probs_b_name =
                if spec.arch == "hy_v3" && ct.tensor_infos.contains_key(&exp_probs_b_bare) {
                    exp_probs_b_bare
                } else {
                    exp_probs_b_bias
                };
            let exp_probs_b = if ct.tensor_infos.contains_key(&exp_probs_b_name) {
                let b_t = ct
                    .tensor(reader, &exp_probs_b_name, &Device::Cpu)?
                    .dequantize(&Device::Cpu)?
                    .to_dtype(DType::F32)?;
                if b_t.dims() != [spec.expert_count] {
                    candle_core::bail!(
                        "{exp_probs_b_name} shape mismatch: expected [{}], got {:?}",
                        spec.expert_count,
                        b_t.dims()
                    );
                }
                let vals = b_t.to_vec1::<f32>()?;
                if vals.iter().any(|v| !v.is_finite()) {
                    candle_core::bail!("{exp_probs_b_name} contains non-finite value");
                }
                Some(vals)
            } else if matches!(
                spec.arch.as_str(),
                "minimax-m2"
                    | "afmoe"
                    | "bienenelfe1"
                    | "kolibri1"
                    | "minicpm5_moe"
                    | "ergo"
                    | "beam"
                    | "muse-spark"
                    | "laguna"
            ) {
                candle_core::bail!(
                    "{} MoE layer {layer_idx} requires {exp_probs_b_name}",
                    spec.arch
                );
            } else {
                None
            };
            let fused_exps_name = format!("{pfx}.ffn_gate_up_exps.weight");
            let (experts_gate, experts_up, experts_down) = if spec.arch == "ergo"
                || (spec.arch == "grok"
                    && !ct
                        .tensor_infos
                        .contains_key(&format!("{pfx}.ffn_gate_exps.weight")))
            {
                (
                    Vec::new(),
                    load_stacked_expert_qmatmuls(
                        ct,
                        reader,
                        &format!("{pfx}.ffn_up_exps.weight"),
                        spec.expert_count,
                        device,
                    )?,
                    load_stacked_expert_qmatmuls(
                        ct,
                        reader,
                        &format!("{pfx}.ffn_down_exps.weight"),
                        spec.expert_count,
                        device,
                    )?,
                )
            } else if ct.tensor_infos.contains_key(&fused_exps_name) {
                let (g, u) = load_stacked_fused_gate_up_expert_qmatmuls(
                    ct,
                    reader,
                    &fused_exps_name,
                    spec.expert_count,
                    device,
                )?;
                let d = load_stacked_expert_qmatmuls(
                    ct,
                    reader,
                    &format!("{pfx}.ffn_down_exps.weight"),
                    spec.expert_count,
                    device,
                )?;
                (g, u, d)
            } else if ct
                .tensor_infos
                .contains_key(&format!("{pfx}.ffn_gate_exps.weight"))
            {
                (
                    load_stacked_expert_qmatmuls(
                        ct,
                        reader,
                        &format!("{pfx}.ffn_gate_exps.weight"),
                        spec.expert_count,
                        device,
                    )?,
                    load_stacked_expert_qmatmuls(
                        ct,
                        reader,
                        &format!("{pfx}.ffn_up_exps.weight"),
                        spec.expert_count,
                        device,
                    )?,
                    load_stacked_expert_qmatmuls(
                        ct,
                        reader,
                        &format!("{pfx}.ffn_down_exps.weight"),
                        spec.expert_count,
                        device,
                    )?,
                )
            } else {
                let mut g = Vec::with_capacity(spec.expert_count);
                let mut u = Vec::with_capacity(spec.expert_count);
                let mut d = Vec::with_capacity(spec.expert_count);
                for exp in 0..spec.expert_count {
                    g.push(QMatMul::from_qtensor(ct.tensor(
                        reader,
                        &format!("{pfx}.ffn_gate.{exp}.weight"),
                        device,
                    )?)?);
                    u.push(QMatMul::from_qtensor(ct.tensor(
                        reader,
                        &format!("{pfx}.ffn_up.{exp}.weight"),
                        device,
                    )?)?);
                    d.push(QMatMul::from_qtensor(ct.tensor(
                        reader,
                        &format!("{pfx}.ffn_down.{exp}.weight"),
                        device,
                    )?)?);
                }
                (g, u, d)
            };
            let post_exp_norm = if spec.arch == "ergo" {
                let norm_name = format!("{pfx}.ffn_post_exp_norm.weight");
                let t = ct
                    .tensor(reader, &norm_name, device)?
                    .dequantize(device)?
                    .to_dtype(DType::F32)?;
                if t.dims() != [spec.expert_count, spec.embedding_length] {
                    candle_core::bail!(
                        "{norm_name} shape mismatch: expected [{}, {}], got {:?}",
                        spec.expert_count,
                        spec.embedding_length,
                        t.dims()
                    );
                }
                let mut norms = Vec::with_capacity(spec.expert_count);
                for exp in 0..spec.expert_count {
                    let row = t.narrow(0, exp, 1)?.squeeze(0)?.contiguous()?;
                    norms.push(RmsNorm::from_weight_tensor(row, spec.rms_norm_eps)?);
                }
                Some(norms)
            } else {
                None
            };
            let post_exp_scale_norm = if let Some((post_eps, latent)) = muse_spark_cfg {
                let norm_name = format!("{pfx}.ffn_post_exp_norm.weight");
                let w = ct
                    .tensor(reader, &norm_name, device)?
                    .dequantize(device)?
                    .to_dtype(DType::F32)?;
                if w.dims() != [latent] {
                    candle_core::bail!(
                        "{norm_name} shape mismatch: expected [{latent}], got {:?}",
                        w.dims()
                    );
                }
                Some((
                    w.reshape((1, latent))?.contiguous()?,
                    RmsNorm::unit(latent, post_eps, device)?,
                ))
            } else {
                None
            };
            let grok_has_dense = spec.arch == "grok"
                && ct
                    .tensor_infos
                    .contains_key(&format!("{pfx}.ffn_up.weight"));
            let shared_expert = if grok_has_dense {
                let d_up_name = format!("{pfx}.ffn_up.weight");
                let d_gate_name = format!("{pfx}.ffn_gate.weight");
                let d_down_name = format!("{pfx}.ffn_down.weight");
                let gate_up = if ct.tensor_infos.contains_key(&d_gate_name) {
                    load_gate_up_proj(ct, reader, &d_gate_name, &d_up_name, None, None, device)?
                } else {
                    GateUpProj::NonGated {
                        up: QMatMul::from_qtensor(ct.tensor(reader, &d_up_name, device)?)?,
                        up_b: None,
                    }
                };
                let down = QMatMul::from_qtensor(ct.tensor(reader, &d_down_name, device)?)?;
                Some(SharedExpertFfn {
                    ffn: DenseFfn {
                        gate_up,
                        sub_norm: None,
                        down,
                        down_b: None,
                        act_scales: None,
                        activation: FfnActivation::GeluTanh,
                    },
                    gate_inp: None,
                    post_norm: None,
                })
            } else if spec.arch == "ergo" {
                let sh_up_name = format!("{pfx}.ffn_up_shexp.weight");
                let sh_down_name = format!("{pfx}.ffn_down_shexp.weight");
                let sh_norm_name = format!("{pfx}.ffn_post_shexp_norm.weight");
                let up_q = ct.tensor(reader, &sh_up_name, device)?;
                if up_q.shape().dims() != [ergo_shexp_inter, spec.embedding_length] {
                    candle_core::bail!(
                        "{sh_up_name} shape mismatch: expected [{ergo_shexp_inter}, {}], got {:?}",
                        spec.embedding_length,
                        up_q.shape().dims()
                    );
                }
                let down_q = ct.tensor(reader, &sh_down_name, device)?;
                if down_q.shape().dims() != [spec.embedding_length, ergo_shexp_inter] {
                    candle_core::bail!(
                        "{sh_down_name} shape mismatch: expected [{}, {ergo_shexp_inter}], got {:?}",
                        spec.embedding_length,
                        down_q.shape().dims()
                    );
                }
                let post_norm = RmsNorm::from_qtensor(
                    ct.tensor(reader, &sh_norm_name, device)?,
                    spec.rms_norm_eps,
                )?;
                Some(SharedExpertFfn {
                    ffn: DenseFfn {
                        gate_up: GateUpProj::NonGated {
                            up: QMatMul::from_qtensor(up_q)?,
                            up_b: None,
                        },
                        sub_norm: None,
                        down: QMatMul::from_qtensor(down_q)?,
                        down_b: None,
                        act_scales: None,
                        activation: FfnActivation::ReluSqr,
                    },
                    gate_inp: None,
                    post_norm: Some(post_norm),
                })
            } else if spec.arch == "minicpm5_moe" && !minicpm5_shared_required {
                None
            } else if ct
                .tensor_infos
                .contains_key(&format!("{pfx}.ffn_gate_shexp.weight"))
            {
                let sh_gate_name = format!("{pfx}.ffn_gate_shexp.weight");
                let sh_up_name = format!("{pfx}.ffn_up_shexp.weight");
                let sh_gate_up =
                    load_gate_up_proj(ct, reader, &sh_gate_name, &sh_up_name, None, None, device)?;
                let sh_down = QMatMul::from_qtensor(ct.tensor(
                    reader,
                    &format!("{pfx}.ffn_down_shexp.weight"),
                    device,
                )?)?;
                let gate_inp_name = format!("{pfx}.ffn_gate_inp_shexp.weight");
                let gate_inp = if ct.tensor_infos.contains_key(&gate_inp_name) {
                    Some(load_shared_expert_gate(
                        ct,
                        reader,
                        &gate_inp_name,
                        spec.embedding_length,
                        device,
                    )?)
                } else {
                    None
                };
                let sh_act = step35_clamps
                    .1
                    .as_ref()
                    .and_then(|c| c.get(layer_idx).copied())
                    .filter(|&limit| limit > 1e-6)
                    .map_or(FfnActivation::Silu, |limit| {
                        FfnActivation::SiluPostClamped { limit }
                    });
                Some(SharedExpertFfn {
                    ffn: DenseFfn {
                        gate_up: sh_gate_up,
                        sub_norm: None,
                        down: sh_down,
                        down_b: None,
                        act_scales: None,
                        activation: sh_act,
                    },
                    gate_inp,
                    post_norm: None,
                })
            } else if spec.arch == "granite_swa"
                && ct
                    .tensor_infos
                    .contains_key(&format!("{pfx}.ffn_up_shexp.weight"))
            {
                let sh_up_name = format!("{pfx}.ffn_up_shexp.weight");
                let up_info = ct.tensor_infos.get(&sh_up_name).ok_or_else(|| {
                    candle_core::Error::Msg(format!("missing fused {sh_up_name}"))
                })?;
                let dims = up_info.shape.dims();
                if dims.len() != 2
                    || dims[0] == 0
                    || !dims[0].is_multiple_of(2)
                    || dims[1] != spec.embedding_length
                {
                    candle_core::bail!(
                        "fused {sh_up_name} shape mismatch: expected [2*inter, {}], got {dims:?}",
                        spec.embedding_length
                    );
                }
                let inter = dims[0] / 2;
                if granite_swa_shexp_inter > 0 && inter != granite_swa_shexp_inter {
                    candle_core::bail!(
                        "fused {sh_up_name} inter mismatch: expected {granite_swa_shexp_inter}, got {inter}"
                    );
                }
                let sh_gate_up = GateUpProj::Fused {
                    gate_up: QMatMul::from_qtensor(ct.tensor(reader, &sh_up_name, device)?)?,
                    inter,
                    gate_b: None,
                    up_b: None,
                };
                let sh_down = QMatMul::from_qtensor(ct.tensor(
                    reader,
                    &format!("{pfx}.ffn_down_shexp.weight"),
                    device,
                )?)?;
                Some(SharedExpertFfn {
                    ffn: DenseFfn {
                        gate_up: sh_gate_up,
                        sub_norm: None,
                        down: sh_down,
                        down_b: None,
                        act_scales: None,
                        activation: FfnActivation::Silu,
                    },
                    gate_inp: None,
                    post_norm: None,
                })
            } else if spec.arch == "granite_swa" && granite_swa_shexp_inter > 0 {
                candle_core::bail!(
                    "granite_swa MoE layer {layer_idx} requires {pfx}.ffn_up_shexp.weight"
                );
            } else if matches!(
                spec.arch.as_str(),
                "deepseek"
                    | "exaone-moe"
                    | "dots1"
                    | "bailingmoe"
                    | "bailingmoe2"
                    | "hunyuan-moe"
                    | "bienenelfe1"
                    | "kolibri1"
                    | "hy_v3"
                    | "step35"
                    | "laguna"
            ) || afmoe_shared_required
                || cohere2moe_shared_required
                || flint_shared_required
                || minicpm5_shared_required
            {
                candle_core::bail!(
                    "{} MoE layer {layer_idx} requires {pfx}.ffn_gate_shexp.weight",
                    spec.arch
                );
            } else {
                None
            };
            let expert_inter = if let Some(info) = ct.tensor_infos.get(&fused_exps_name) {
                info.shape.dims().get(1).copied().unwrap_or(0) / 2
            } else if let Some(info) = ct.tensor_infos.get(&format!("{pfx}.ffn_gate_exps.weight")) {
                info.shape.dims().get(1).copied().unwrap_or(0)
            } else if let Some(info) = ct.tensor_infos.get(&format!("{pfx}.ffn_up_exps.weight")) {
                info.shape.dims().get(1).copied().unwrap_or(0)
            } else {
                ct.tensor_infos
                    .get(&format!("{pfx}.ffn_gate.0.weight"))
                    .and_then(|info| info.shape.dims().first().copied())
                    .unwrap_or(0)
            };
            let experts_gate_b = load_opt_stacked_expert_biases(
                ct,
                reader,
                &format!("{pfx}.ffn_gate_exps.bias"),
                spec.expert_count,
                expert_inter,
                device,
            )?;
            let experts_up_b = load_opt_stacked_expert_biases(
                ct,
                reader,
                &format!("{pfx}.ffn_up_exps.bias"),
                spec.expert_count,
                expert_inter,
                device,
            )?;
            let (latent_down, latent_up, pre_exp_norm, down_out_dim) = if let Some(latent) =
                maion_latent_size.or(muse_spark_cfg.map(|(_, l)| l))
            {
                let ldown_name = format!("{pfx}.ffn_latent_down.weight");
                let ldown_info = ct.tensor_infos.get(&ldown_name).ok_or_else(|| {
                    candle_core::Error::Msg(format!("{} requires {ldown_name}", spec.arch))
                })?;
                if ldown_info.shape.dims() != [latent, spec.embedding_length] {
                    candle_core::bail!(
                        "{ldown_name} shape mismatch: expected [{latent}, {}], got {:?}",
                        spec.embedding_length,
                        ldown_info.shape.dims()
                    );
                }
                let lup_name = format!("{pfx}.ffn_latent_up.weight");
                let lup_info = ct.tensor_infos.get(&lup_name).ok_or_else(|| {
                    candle_core::Error::Msg(format!("{} requires {lup_name}", spec.arch))
                })?;
                if lup_info.shape.dims() != [spec.embedding_length, latent] {
                    candle_core::bail!(
                        "{lup_name} shape mismatch: expected [{}, {latent}], got {:?}",
                        spec.embedding_length,
                        lup_info.shape.dims()
                    );
                }
                if let Some(info) = ct.tensor_infos.get(&format!("{pfx}.ffn_gate_exps.weight"))
                    && info.shape.dims().get(2).copied() != Some(latent)
                {
                    candle_core::bail!(
                        "{pfx}.ffn_gate_exps.weight inner dim mismatch: expected {latent}, got {:?}",
                        info.shape.dims()
                    );
                }
                if let Some(info) = ct.tensor_infos.get(&format!("{pfx}.ffn_down_exps.weight"))
                    && info.shape.dims().get(1).copied() != Some(latent)
                {
                    candle_core::bail!(
                        "{pfx}.ffn_down_exps.weight outer dim mismatch: expected {latent}, got {:?}",
                        info.shape.dims()
                    );
                }
                let pre_exp_norm = if muse_spark_cfg.is_some() {
                    let pre_name = format!("{pfx}.ffn_pre_exp_norm.weight");
                    let pre_info = ct.tensor_infos.get(&pre_name).ok_or_else(|| {
                        candle_core::Error::Msg(format!("muse-spark requires {pre_name}"))
                    })?;
                    if pre_info.shape.dims() != [latent] {
                        candle_core::bail!(
                            "{pre_name} shape mismatch: expected [{latent}], got {:?}",
                            pre_info.shape.dims()
                        );
                    }
                    Some(RmsNorm::from_qtensor(
                        ct.tensor(reader, &pre_name, device)?,
                        spec.rms_norm_eps,
                    )?)
                } else {
                    None
                };
                (
                    Some(QMatMul::from_qtensor(ct.tensor(
                        reader,
                        &ldown_name,
                        device,
                    )?)?),
                    Some(QMatMul::from_qtensor(
                        ct.tensor(reader, &lup_name, device)?,
                    )?),
                    pre_exp_norm,
                    latent,
                )
            } else {
                (None, None, None, spec.embedding_length)
            };
            let experts_down_b = load_opt_stacked_expert_biases(
                ct,
                reader,
                &format!("{pfx}.ffn_down_exps.bias"),
                spec.expert_count,
                down_out_dim,
                device,
            )?;
            let adjugate = if let Some((epg, group_scale)) = grovemoe_cfg {
                let n_chunk = spec.expert_count / epg;
                let g_name = format!("{pfx}.ffn_gate_chexps.weight");
                let u_name = format!("{pfx}.ffn_up_chexps.weight");
                let d_name = format!("{pfx}.ffn_down_chexps.weight");
                let g_info = ct.tensor_infos.get(&g_name).ok_or_else(|| {
                    candle_core::Error::Msg(format!("grovemoe requires {g_name}"))
                })?;
                let u_info = ct.tensor_infos.get(&u_name).ok_or_else(|| {
                    candle_core::Error::Msg(format!("grovemoe requires {u_name}"))
                })?;
                let d_info = ct.tensor_infos.get(&d_name).ok_or_else(|| {
                    candle_core::Error::Msg(format!("grovemoe requires {d_name}"))
                })?;
                let g_dims = g_info.shape.dims();
                let u_dims = u_info.shape.dims();
                let d_dims = d_info.shape.dims();
                if g_dims.len() != 3 || g_dims[0] != n_chunk || g_dims[2] != spec.embedding_length {
                    candle_core::bail!(
                        "{g_name} shape mismatch: expected [{n_chunk}, >0, {}], got {g_dims:?}",
                        spec.embedding_length
                    );
                }
                let chunk_inter = g_dims[1];
                if u_dims != [n_chunk, chunk_inter, spec.embedding_length] {
                    candle_core::bail!(
                        "{u_name} shape mismatch: expected [{n_chunk}, {chunk_inter}, {}], got {u_dims:?}",
                        spec.embedding_length
                    );
                }
                if d_dims != [n_chunk, spec.embedding_length, chunk_inter] {
                    candle_core::bail!(
                        "{d_name} shape mismatch: expected [{n_chunk}, {}, {chunk_inter}], got {d_dims:?}",
                        spec.embedding_length
                    );
                }
                Some(AdjugateMoe {
                    experts_gate: load_stacked_expert_qmatmuls(
                        ct, reader, &g_name, n_chunk, device,
                    )?,
                    experts_up: load_stacked_expert_qmatmuls(ct, reader, &u_name, n_chunk, device)?,
                    experts_down: load_stacked_expert_qmatmuls(
                        ct, reader, &d_name, n_chunk, device,
                    )?,
                    experts_per_group: epg,
                    group_scale,
                })
            } else {
                None
            };
            let activation = if spec.arch == "ergo" {
                MoeActivation::ReluSqrNonGated
            } else if spec.arch == "grok" {
                if experts_gate.is_empty() {
                    MoeActivation::GeluTanhNonGated
                } else {
                    MoeActivation::GeluTanh
                }
            } else if spec.arch == "smallthinker" {
                MoeActivation::Relu
            } else if spec.arch == "gpt-oss" {
                MoeActivation::SwigluOai {
                    alpha: 1.702,
                    limit: 7.0,
                }
            } else if let Some(ref clamps) = maple_swiglu_clamp {
                let limit = clamps[layer_idx];
                if limit > 1e-6 {
                    MoeActivation::SiluClamped { limit }
                } else {
                    MoeActivation::Silu
                }
            } else if let Some(ref clamps) = step35_clamps.0 {
                let limit = clamps[layer_idx];
                if limit > 1e-6 {
                    MoeActivation::SiluPostClamped { limit }
                } else {
                    MoeActivation::Silu
                }
            } else {
                MoeActivation::Silu
            };
            let shared_expert_avg_scale = if spec.arch == "cohere2moe" {
                0.5
            } else if grok_has_dense {
                std::f32::consts::FRAC_1_SQRT_2
            } else {
                1.0
            };
            let moe = MoeFfn {
                router,
                router_b,
                experts_gate,
                experts_gate_b,
                experts_up,
                experts_up_b,
                experts_down,
                experts_down_b,
                pre_exp_norm,
                post_exp_norm,
                post_exp_scale_norm,
                top_k: spec.expert_used_count,
                norm_topk_prob: spec.norm_topk_prob,
                gating_func: spec.expert_gating_func,
                activation,
                exp_probs_b,
                weights_scale: spec.expert_weights_scale,
                shared_expert_avg_scale,
                bias_before_gating: matches!(spec.arch.as_str(), "bienenelfe1" | "kolibri1"),
                select_with_sigmoid: spec.arch == "grovemoe",
                adjugate,
                shared_expert,
                latent_down,
                latent_up,
            };
            if spec.arch == "arctic" {
                let moe_norm = NormLayer::Rms(RmsNorm::from_qtensor(
                    ct.tensor(reader, &format!("{pfx}.ffn_norm_exps.weight"), device)?,
                    spec.rms_norm_eps,
                )?);
                let dense_gate_up = load_gate_up_proj(
                    ct,
                    reader,
                    &format!("{pfx}.ffn_gate.weight"),
                    &format!("{pfx}.ffn_up.weight"),
                    None,
                    None,
                    device,
                )?;
                let dense_down = QMatMul::from_qtensor(ct.tensor(
                    reader,
                    &format!("{pfx}.ffn_down.weight"),
                    device,
                )?)?;
                LayerFfn::ArcticDual {
                    dense: DenseFfn {
                        gate_up: dense_gate_up,
                        sub_norm: None,
                        down: dense_down,
                        down_b: None,
                        act_scales: None,
                        activation: FfnActivation::Silu,
                    },
                    moe_norm,
                    moe: Box::new(moe),
                }
            } else {
                LayerFfn::Moe(Box::new(moe))
            }
        } else if matches!(
            spec.arch.as_str(),
            "starcoder2"
                | "arcee"
                | "nemotron"
                | "phi2"
                | "codeshell"
                | "jais2"
                | "gptneox"
                | "falcon"
                | "apertus"
                | "ergo"
                | "gpt2"
                | "starcoder"
                | "bloom"
                | "mpt"
        ) {
            let up_name = format!("{pfx}.ffn_up.weight");
            let down_name = format!("{pfx}.ffn_down.weight");
            let up_q = ct.tensor(reader, &up_name, device)?;
            let up_dims = up_q.shape().dims();
            if up_dims.len() != 2 || up_dims[0] == 0 || up_dims[1] != spec.embedding_length {
                candle_core::bail!(
                    "{up_name} shape mismatch: expected [inter, {}], got {up_dims:?}",
                    spec.embedding_length
                );
            }
            let inter = up_dims[0];
            if let Some(expected_inter) = meta_ffn_len
                && expected_inter != inter
            {
                candle_core::bail!(
                    "{up_name} inter mismatch: metadata {arch_prefix}.feed_forward_length={expected_inter}, tensor inter={inter}"
                );
            }
            let down_q = ct.tensor(reader, &down_name, device)?;
            let down_dims = down_q.shape().dims();
            if down_dims != [spec.embedding_length, inter] {
                candle_core::bail!(
                    "{down_name} shape mismatch: expected [{}, {inter}], got {down_dims:?}",
                    spec.embedding_length
                );
            }
            let up_b = load_opt_f32_bias(ct, reader, &format!("{pfx}.ffn_up.bias"), device)?;
            if matches!(
                spec.arch.as_str(),
                "codeshell" | "jais2" | "gptneox" | "gpt2" | "starcoder" | "bloom"
            ) && up_b.is_none()
            {
                candle_core::bail!("{} requires {pfx}.ffn_up.bias", spec.arch);
            }
            if let Some(ref b) = up_b
                && b.dims() != [1, 1, inter]
            {
                candle_core::bail!(
                    "{pfx}.ffn_up.bias shape mismatch: expected [1, 1, {inter}], got {:?}",
                    b.dims()
                );
            }
            let down_b = load_opt_f32_bias(ct, reader, &format!("{pfx}.ffn_down.bias"), device)?;
            if matches!(
                spec.arch.as_str(),
                "codeshell" | "jais2" | "gptneox" | "gpt2" | "starcoder" | "bloom"
            ) && down_b.is_none()
            {
                candle_core::bail!("{} requires {pfx}.ffn_down.bias", spec.arch);
            }
            if let Some(ref b) = down_b
                && b.dims() != [1, 1, spec.embedding_length]
            {
                candle_core::bail!(
                    "{pfx}.ffn_down.bias shape mismatch: expected [1, 1, {}], got {:?}",
                    spec.embedding_length,
                    b.dims()
                );
            }
            let act_scales = if spec.arch == "mpt" {
                let act_name = format!("{pfx}.ffn_act.scales");
                if let Some(info) = ct.tensor_infos.get(&act_name) {
                    if info.shape.dims() != [inter] {
                        candle_core::bail!(
                            "{act_name} shape mismatch: expected [{inter}], got {:?}",
                            info.shape.dims()
                        );
                    }
                    let s = ct
                        .tensor(reader, &act_name, device)?
                        .dequantize(device)?
                        .to_dtype(DType::F32)?;
                    let vals = s.to_device(&Device::Cpu)?.to_vec1::<f32>()?;
                    if vals.iter().any(|&v| !v.is_finite() || v == 0.0) {
                        candle_core::bail!("invalid {act_name}: contains zero or non-finite scale");
                    }
                    Some(s.reshape((1, 1, inter))?.contiguous()?)
                } else {
                    None
                }
            } else {
                None
            };
            LayerFfn::Dense(DenseFfn {
                gate_up: GateUpProj::NonGated {
                    up: QMatMul::from_qtensor(up_q)?,
                    up_b,
                },
                sub_norm: None,
                down: QMatMul::from_qtensor(down_q)?,
                down_b,
                act_scales,
                activation: if matches!(spec.arch.as_str(), "arcee" | "nemotron" | "jais2" | "ergo")
                {
                    FfnActivation::ReluSqr
                } else if spec.arch == "gptneox" {
                    gptneox_act
                } else if spec.arch == "apertus" {
                    let (an, ap, b, e) = apertus_xielu.as_ref().ok_or_else(|| {
                        candle_core::Error::Msg("missing apertus xielu parameters".to_owned())
                    })?;
                    FfnActivation::Xielu {
                        alpha_n: an[layer_idx],
                        alpha_p: ap[layer_idx],
                        beta: b[layer_idx],
                        eps: e[layer_idx],
                    }
                } else {
                    FfnActivation::GeluTanh
                },
            })
        } else {
            let gate_name = format!("{pfx}.ffn_gate.weight");
            let up_name = format!("{pfx}.ffn_up.weight");
            let gate_b_name = format!("{pfx}.ffn_gate.bias");
            let up_b_name = format!("{pfx}.ffn_up.bias");
            let down_b_name = format!("{pfx}.ffn_down.bias");
            let gate_b = load_opt_f32_bias(ct, reader, &gate_b_name, device)?;
            let up_b = load_opt_f32_bias(ct, reader, &up_b_name, device)?;
            let down_b = load_opt_f32_bias(ct, reader, &down_b_name, device)?;
            if spec.arch == "jais" {
                if gate_b.is_none() {
                    candle_core::bail!("jais requires {gate_b_name}");
                }
                if up_b.is_none() {
                    candle_core::bail!("jais requires {up_b_name}");
                }
                if down_b.is_none() {
                    candle_core::bail!("jais requires {down_b_name}");
                }
            }
            if let Some(ref b) = down_b
                && b.dims() != [1, 1, spec.embedding_length]
            {
                candle_core::bail!(
                    "{down_b_name} shape mismatch: expected [1, 1, {}], got {:?}",
                    spec.embedding_length,
                    b.dims()
                );
            }
            if matches!(spec.arch.as_str(), "plamo3" | "chatglm")
                && ct.tensor_infos.contains_key(&gate_name)
            {
                candle_core::bail!("{} requires fused {up_name} without {gate_name}", spec.arch);
            }
            let gate_up = if !ct.tensor_infos.contains_key(&gate_name)
                && let Some(up_info) = ct.tensor_infos.get(&up_name)
            {
                let dims = up_info.shape.dims();
                if dims.len() != 2
                    || dims[0] == 0
                    || !dims[0].is_multiple_of(2)
                    || dims[1] != spec.embedding_length
                {
                    candle_core::bail!(
                        "fused {up_name} shape mismatch: expected [2*inter, {}], got {dims:?}",
                        spec.embedding_length
                    );
                }
                let inter = dims[0] / 2;
                if let Some(expected_inter) = meta_ffn_len
                    && expected_inter != inter
                {
                    candle_core::bail!(
                        "fused {up_name} inter mismatch: metadata {arch_prefix}.feed_forward_length={expected_inter}, tensor inter={inter}"
                    );
                }
                if let Some(ref b) = gate_b
                    && b.dims() != [1, 1, inter]
                {
                    candle_core::bail!(
                        "{gate_b_name} shape mismatch: expected [1, 1, {inter}], got {:?}",
                        b.dims()
                    );
                }
                if let Some(ref b) = up_b
                    && b.dims() != [1, 1, inter]
                {
                    candle_core::bail!(
                        "{up_b_name} shape mismatch: expected [1, 1, {inter}], got {:?}",
                        b.dims()
                    );
                }
                let gate_up = QMatMul::from_qtensor(ct.tensor(reader, &up_name, device)?)?;
                GateUpProj::Fused {
                    gate_up,
                    inter,
                    gate_b,
                    up_b,
                }
            } else {
                load_gate_up_proj(ct, reader, &gate_name, &up_name, gate_b, up_b, device)?
            };
            let sub_norm = if spec.arch == "bitnet" {
                let sn_name = format!("{pfx}.ffn_sub_norm.weight");
                let sn_info = ct
                    .tensor_infos
                    .get(&sn_name)
                    .ok_or_else(|| candle_core::Error::Msg(format!("bitnet requires {sn_name}")))?;
                let down_info = ct
                    .tensor_infos
                    .get(&format!("{pfx}.ffn_down.weight"))
                    .ok_or_else(|| {
                        candle_core::Error::Msg(format!("missing {pfx}.ffn_down.weight"))
                    })?;
                let inter = down_info.shape.dims().get(1).copied().unwrap_or(0);
                if sn_info.shape.dims() != [inter] {
                    candle_core::bail!(
                        "{sn_name} shape mismatch: expected [{inter}], got {:?}",
                        sn_info.shape.dims()
                    );
                }
                Some(RmsNorm::from_qtensor(
                    ct.tensor(reader, &sn_name, device)?,
                    spec.rms_norm_eps,
                )?)
            } else {
                None
            };
            let down = QMatMul::from_qtensor(ct.tensor(
                reader,
                &format!("{pfx}.ffn_down.weight"),
                device,
            )?)?;
            let activation = if spec.arch == "bitnet" {
                bitnet_act
            } else if let Some(ref clamps) = ricursive_swiglu_clamp {
                let limit = clamps[layer_idx];
                if limit > 0.0 {
                    FfnActivation::SiluClamped { limit }
                } else {
                    FfnActivation::Silu
                }
            } else if spec.arch == "spark2_5" {
                FfnActivation::GeluErf
            } else if matches!(spec.arch.as_str(), "gemma" | "gemma3") {
                FfnActivation::GeluTanh
            } else {
                FfnActivation::Silu
            };
            LayerFfn::Dense(DenseFfn {
                gate_up,
                sub_norm,
                down,
                down_b,
                act_scales: None,
                activation,
            })
        };

        let (post_attn_norm, post_ffn_norm, post_ffn_scale_norm) =
            if let Some((post_eps, _)) = muse_spark_cfg {
                let pf_name = format!("{pfx}.post_ffw_norm.weight");
                let pf_w = ct
                    .tensor(reader, &pf_name, device)?
                    .dequantize(device)?
                    .to_dtype(DType::F32)?;
                if pf_w.dims() != [spec.embedding_length] {
                    candle_core::bail!(
                        "{pf_name} shape mismatch: expected [{}], got {:?}",
                        spec.embedding_length,
                        pf_w.dims()
                    );
                }
                (
                    Some(NormLayer::Rms(RmsNorm::unit(
                        spec.embedding_length,
                        post_eps,
                        device,
                    )?)),
                    None,
                    Some((
                        pf_w.reshape((1, 1, spec.embedding_length))?.contiguous()?,
                        RmsNorm::unit(spec.embedding_length, post_eps, device)?,
                    )),
                )
            } else if spec.arch == "chameleon" {
                if chameleon_swin_norm {
                    (
                        Some(NormLayer::Rms(RmsNorm::from_qtensor(
                            ct.tensor(reader, &format!("{pfx}.attn_norm.weight"), device)?,
                            spec.rms_norm_eps,
                        )?)),
                        Some(NormLayer::Rms(RmsNorm::from_qtensor(
                            ct.tensor(reader, &format!("{pfx}.ffn_norm.weight"), device)?,
                            spec.rms_norm_eps,
                        )?)),
                        None,
                    )
                } else {
                    (None, None, None)
                }
            } else if spec.arch == "grok" {
                let pf_layer_out = format!("{pfx}.layer_output_norm.weight");
                let pf_name = if ct.tensor_infos.contains_key(&pf_layer_out) {
                    pf_layer_out
                } else {
                    format!("{pfx}.post_ffw_norm.weight")
                };
                (
                    Some(NormLayer::Rms(RmsNorm::from_qtensor(
                        ct.tensor(reader, &format!("{pfx}.attn_output_norm.weight"), device)?,
                        spec.rms_norm_eps,
                    )?)),
                    Some(NormLayer::Rms(RmsNorm::from_qtensor(
                        ct.tensor(reader, &pf_name, device)?,
                        spec.rms_norm_eps,
                    )?)),
                    None,
                )
            } else if matches!(
                spec.arch.as_str(),
                "olmo2"
                    | "glm4"
                    | "exaone4"
                    | "afmoe"
                    | "maion-coder"
                    | "bienenelfe1"
                    | "kolibri1"
                    | "ergo"
                    | "beam"
                    | "muse-glimmer"
                    | "domynedge"
                    | "ricursive"
            ) {
                let post_eps = if spec.arch == "muse-glimmer" {
                    1e-8_f64
                } else {
                    spec.rms_norm_eps
                };
                (
                    Some(NormLayer::Rms(RmsNorm::from_qtensor(
                        ct.tensor(reader, &format!("{pfx}.post_attention_norm.weight"), device)?,
                        post_eps,
                    )?)),
                    Some(NormLayer::Rms(RmsNorm::from_qtensor(
                        ct.tensor(reader, &format!("{pfx}.post_ffw_norm.weight"), device)?,
                        post_eps,
                    )?)),
                    None,
                )
            } else if spec.arch == "plamo3" {
                let pa_bare = format!("{pfx}.post_attention_norm");
                let pa_wt = format!("{pfx}.post_attention_norm.weight");
                let pa_name = if ct.tensor_infos.contains_key(&pa_bare) {
                    pa_bare
                } else if ct.tensor_infos.contains_key(&pa_wt) {
                    pa_wt
                } else {
                    candle_core::bail!("plamo3 requires {pfx}.post_attention_norm");
                };
                let pf_bare = format!("{pfx}.post_ffw_norm");
                let pf_wt = format!("{pfx}.post_ffw_norm.weight");
                let pf_name = if ct.tensor_infos.contains_key(&pf_bare) {
                    pf_bare
                } else if ct.tensor_infos.contains_key(&pf_wt) {
                    pf_wt
                } else {
                    candle_core::bail!("plamo3 requires {pfx}.post_ffw_norm");
                };
                (
                    Some(NormLayer::Rms(RmsNorm::from_qtensor(
                        ct.tensor(reader, &pa_name, device)?,
                        spec.rms_norm_eps,
                    )?)),
                    Some(NormLayer::Rms(RmsNorm::from_qtensor(
                        ct.tensor(reader, &pf_name, device)?,
                        spec.rms_norm_eps,
                    )?)),
                    None,
                )
            } else if matches!(
                spec.arch.as_str(),
                "glm4moe"
                    | "starcoder2"
                    | "gpt-oss"
                    | "seed_oss"
                    | "nemotron"
                    | "phi2"
                    | "stablelm"
                    | "codeshell"
                    | "jais2"
                    | "gptneox"
                    | "olmo"
                    | "dbrx"
                    | "falcon"
                    | "apertus"
                    | "arctic"
                    | "chatglm"
                    | "smallthinker"
                    | "cohere2moe"
                    | "aion"
                    | "flint"
                    | "granite_swa"
                    | "nanbeige"
                    | "minicpm5_moe"
                    | "bitnet"
                    | "maple"
                    | "grovemoe"
                    | "spark2_5"
                    | "hy_v3"
                    | "mimo2"
                    | "step35"
                    | "laguna"
                    | "gpt2"
                    | "starcoder"
                    | "bloom"
                    | "jais"
                    | "baichuan"
                    | "mpt"
                    | "refact"
            ) {
                // These arches reuse post_attention_norm as pre-FFN norm or are pure pre-norm.
                (None, None, None)
            } else {
                (
                    load_opt_rms_norm(
                        ct,
                        reader,
                        &format!("{pfx}.post_attention_norm.weight"),
                        spec.rms_norm_eps,
                        device,
                    )?
                    .map(NormLayer::Rms),
                    load_opt_rms_norm(
                        ct,
                        reader,
                        &format!("{pfx}.post_ffw_norm.weight"),
                        spec.rms_norm_eps,
                        device,
                    )?
                    .map(NormLayer::Rms),
                    None,
                )
            };
        let swa_dense_first =
            matches!(spec.arch.as_str(), "smallthinker" | "cohere2moe" | "laguna");
        let is_sliding = if let Some(ref mask) = swa_layer_mask {
            mask[layer_idx]
        } else {
            spec.sliding_window_pattern.is_none_or(|p| {
                if swa_dense_first {
                    !layer_idx.is_multiple_of(p)
                } else {
                    !(layer_idx + 1).is_multiple_of(p)
                }
            })
        };
        let sliding_window = if is_sliding {
            spec.sliding_window
        } else {
            None
        };
        let use_local_rope = spec.rope_freq_base_local.is_some() && is_sliding;
        let skip_rope = if matches!(
            spec.arch.as_str(),
            "gpt2" | "starcoder" | "bloom" | "jais" | "mpt" | "refact"
        ) || (spec.arch == "baichuan" && spec.block_count != 32)
        {
            true
        } else if let Some(ref mask) = rope_layer_mask {
            !mask[layer_idx]
        } else if matches!(
            spec.arch.as_str(),
            "maion-coder"
                | "bienenelfe1"
                | "kolibri1"
                | "ergo"
                | "beam"
                | "maple"
                | "muse-glimmer"
                | "muse-spark"
        ) {
            !is_sliding
        } else if spec.arch == "cohere2moe" {
            !is_sliding && layer_idx >= spec.leading_dense_block_count
        } else if spec.arch == "smallthinker" {
            spec.no_rope_layer_step
                .is_some_and(|step| layer_idx.is_multiple_of(step))
        } else {
            spec.no_rope_layer_step
                .is_some_and(|step| (layer_idx + 1).is_multiple_of(step))
        };

        let loop_norm = match nanbeige_loop_cfg {
            Some((n_phys, n_loops, skip_norm))
                if n_loops > 1
                    && !skip_norm
                    && (layer_idx + 1).is_multiple_of(n_phys)
                    && (layer_idx + 1) < spec.block_count =>
            {
                Some(NormLayer::Rms(RmsNorm::from_qtensor(
                    ct.tensor(reader, "output_norm.weight", device)?,
                    spec.rms_norm_eps,
                )?))
            }
            _ => None,
        };

        let (attn_resid_scale, ffn_resid_scale) = if spec.arch == "ergo" {
            let mut load_scale = |name: &str| -> candle_core::Result<Tensor> {
                let s = ct
                    .tensor(reader, name, device)?
                    .dequantize(device)?
                    .to_dtype(DType::F32)?;
                if s.dims() != [spec.embedding_length] {
                    candle_core::bail!(
                        "{name} shape mismatch: expected [{}], got {:?}",
                        spec.embedding_length,
                        s.dims()
                    );
                }
                s.reshape((1, 1, spec.embedding_length))?.contiguous()
            };
            (
                Some(load_scale(&format!("{pfx}.attn_resid_scale.weight"))?),
                Some(load_scale(&format!("{pfx}.ffn_resid_scale.weight"))?),
            )
        } else {
            (None, None)
        };
        let (attn_resid_blend, ffn_resid_blend) = if spec.arch == "beam" {
            let i_attn = (2 * (layer_idx + 1)) as f64;
            let i_ffn = i_attn + 1.0;
            (
                Some((
                    (1.0 / i_attn.sqrt()) as f32,
                    ((i_attn - 1.0) / i_attn).sqrt() as f32,
                )),
                Some((
                    (1.0 / i_ffn.sqrt()) as f32,
                    ((i_ffn - 1.0) / i_ffn).sqrt() as f32,
                )),
            )
        } else {
            (None, None)
        };

        let (attn_resid_alpha_beta, ffn_resid_alpha_beta) = if spec.arch == "muse-spark" {
            let mut load_vec = |name: &str| -> candle_core::Result<Tensor> {
                let s = ct
                    .tensor(reader, name, device)?
                    .dequantize(device)?
                    .to_dtype(DType::F32)?;
                if s.dims() != [spec.embedding_length] {
                    candle_core::bail!(
                        "{name} shape mismatch: expected [{}], got {:?}",
                        spec.embedding_length,
                        s.dims()
                    );
                }
                s.reshape((1, 1, spec.embedding_length))?.contiguous()
            };
            (
                Some((
                    load_vec(&format!("{pfx}.attn_resid_alpha.weight"))?,
                    load_vec(&format!("{pfx}.attn_resid_beta.weight"))?,
                )),
                Some((
                    load_vec(&format!("{pfx}.ffn_resid_alpha.weight"))?,
                    load_vec(&format!("{pfx}.ffn_resid_beta.weight"))?,
                )),
            )
        } else {
            (None, None)
        };
        let attn_o_norm_per_head = if spec.arch == "muse-spark" {
            Some(RmsNorm::unit(spec.head_dim, spec.rms_norm_eps, device)?)
        } else {
            None
        };

        let embed_skip_scale = if spec.arch == "talkie" {
            let scale_name = format!("{pfx}.layer_output_scale.weight");
            let raw = ct
                .tensor(reader, &scale_name, &Device::Cpu)?
                .dequantize(&Device::Cpu)?
                .to_dtype(DType::F32)?;
            if raw.dims() != [1] {
                candle_core::bail!(
                    "{scale_name} shape mismatch: expected [1], got {:?}",
                    raw.dims()
                );
            }
            let v = raw.to_vec1::<f32>()?[0];
            if !v.is_finite() {
                candle_core::bail!("non-finite {scale_name}={v}");
            }
            Some(v)
        } else {
            None
        };

        layers.push(GqaLayer {
            qkv,
            wo,
            wo_b,
            attn_gate,
            attn_gate_b,
            attn_gate_per_head,
            attn_gate_softplus,
            attn_o_norm_per_head,
            attn_out_scale: mimo2_attn_out_scale,
            attn_sub_norm,
            attn_sinks,
            attn_vres_mix,
            embed_skip_scale,
            q_norm,
            k_norm,
            attn_norm,
            post_attn_norm,
            ffn_norm,
            post_ffn_norm,
            post_ffn_scale_norm,
            attn_resid_scale,
            ffn_resid_scale,
            attn_resid_blend,
            ffn_resid_blend,
            attn_resid_alpha_beta,
            ffn_resid_alpha_beta,
            loop_norm,
            sliding_window,
            use_local_rope,
            skip_rope,
            qkv_clamp,
            ffn,
        });
    }
    Ok(layers)
}

#[allow(clippy::too_many_arguments)]
fn run_gqa_layers(
    spec: &ArchSpec,
    device: &Device,
    rope_global: &RopeTables,
    rope_local: Option<&RopeTables>,
    max_rope_len: usize,
    alibi_max_bias: f32,
    attn_logit_softcap: Option<(f32, f32)>,
    x0: Option<&Tensor>,
    layers: &[GqaLayer],
    kv: &mut KvSlot,
    mut h: Tensor,
    index_pos: usize,
    commit_tokens: Option<&[u32]>,
) -> candle_core::Result<Tensor> {
    let (batch, seq_len, hidden_dim) = h.dims3()?;
    if batch != 1 || seq_len == 0 || hidden_dim != spec.embedding_length {
        candle_core::bail!(
            "hidden shape mismatch: expected (1, >0, {}), got ({batch}, {seq_len}, {hidden_dim})",
            spec.embedding_length
        );
    }
    if kv.n_layers() != layers.len()
        || kv.n_kv_head() != spec.head_count_kv
        || kv.head_dim() != spec.head_dim
    {
        candle_core::bail!(
            "kv slot geometry mismatch: expected ({}, {}, {}), got ({}, {}, {})",
            layers.len(),
            spec.head_count_kv,
            spec.head_dim,
            kv.n_layers(),
            kv.n_kv_head(),
            kv.head_dim()
        );
    }
    if index_pos > kv.valid_len() {
        candle_core::bail!(
            "index_pos {index_pos} exceeds committed kv length {}",
            kv.valid_len()
        );
    }
    let kv_len = index_pos
        .checked_add(seq_len)
        .ok_or_else(|| candle_core::Error::Msg("kv_len overflow".to_owned()))?;
    if kv_len > max_rope_len {
        candle_core::bail!(
            "sequence length {kv_len} exceeds precomputed RoPE length {max_rope_len}"
        );
    }
    kv.ensure_capacity_for_step(kv_len, seq_len)?;

    let global_rope = rope_global.narrow(index_pos, seq_len)?;
    let local_rope = match rope_local {
        Some(t) => Some(t.narrow(index_pos, seq_len)?),
        None => None,
    };

    let n_head = spec.head_count;
    let n_kv_head = spec.head_count_kv;
    let head_dim = spec.head_dim;
    let n_rep = n_head / n_kv_head;
    let attn_out_dim = n_head * head_dim;
    let scale = spec
        .attn_scale_override
        .unwrap_or_else(|| 1.0 / spec.attn_scale_div.sqrt());
    let kv_dtype = kv.dtype();

    let has_sinks = layers.iter().any(|l| l.attn_sinks.is_some());
    let has_alibi = alibi_max_bias > 0.0;
    let has_attn_softcap = attn_logit_softcap.is_some();
    let use_metal_sdpa = device.is_metal()
        && is_sdpa_supported_head_dim(spec.head_dim)
        && !has_sinks
        && !has_alibi
        && !has_attn_softcap;
    let need_global_plan = layers.iter().any(|l| l.sliding_window.is_none());
    let need_swa_plan = layers.iter().any(|l| l.sliding_window.is_some());
    let global_plan = if need_global_plan {
        Some(build_attn_mask_plan(
            seq_len,
            index_pos,
            kv_len,
            spec.head_dim,
            n_head,
            alibi_max_bias,
            None,
            false,
            use_metal_sdpa,
            kv_dtype,
            device,
        )?)
    } else {
        None
    };
    let swa_plan = if need_swa_plan {
        Some(build_attn_mask_plan(
            seq_len,
            index_pos,
            kv_len,
            spec.head_dim,
            n_head,
            alibi_max_bias,
            spec.sliding_window,
            spec.chunked_attn,
            use_metal_sdpa,
            kv_dtype,
            device,
        )?)
    } else {
        None
    };

    let q_temp_scale = if let Some((temp_scale, floor_scale)) = spec.attn_temp_scale {
        let mut scales = Vec::with_capacity(seq_len);
        let floor_f64 = floor_scale as f64;
        let ts_f64 = f64::from(temp_scale);
        let offset = if matches!(spec.arch.as_str(), "llama4" | "beam") {
            1.0
        } else {
            0.0
        };
        for i in 0..seq_len {
            let pos = (index_pos + i) as f64;
            let s = if spec.arch == "beam" {
                (ts_f64 * ((pos + offset) / floor_f64).ln_1p()).exp()
            } else {
                (((pos + offset) / floor_f64).floor() + 1.0).ln() * ts_f64 + 1.0
            };
            scales.push(s as f32);
        }
        Some(Tensor::from_vec(scales, (1, 1, seq_len, 1), device)?)
    } else {
        None
    };

    for (layer_idx, layer) in layers.iter().enumerate() {
        let residual = &h;
        let x = match layer.attn_norm.as_ref() {
            Some(an) => an.forward(&h)?,
            None => h.clone(),
        };

        let layer_rope = if layer.use_local_rope {
            local_rope.as_ref().unwrap_or(&global_rope)
        } else {
            &global_rope
        };
        let mask_plan = if layer.sliding_window.is_some() {
            swa_plan.as_ref().or(global_plan.as_ref())
        } else {
            global_plan.as_ref().or(swa_plan.as_ref())
        };
        let Some(mask_plan) = mask_plan else {
            candle_core::bail!("missing attention mask plan for layer {layer_idx}");
        };

        let fast_f16_qk = seq_len == 1
            && use_metal_sdpa
            && kv_dtype == DType::F16
            && layer.q_norm.is_none()
            && layer.k_norm.is_none()
            && layer.attn_vres_mix.is_none()
            && !layer.skip_rope
            && layer.qkv_clamp.is_none()
            && q_temp_scale.is_none()
            && !spec.use_post_rope_qk_l2_norm
            && layer_rope.cos_f16.is_some()
            && layer_rope.sin_f16.is_some()
            && matches!(
                layer.qkv,
                QkvProj::FusedQkv { .. } | QkvProj::FusedQk { .. }
            );

        let (q_ready, k_kv, v_kv) = if fast_f16_qk
            && let (Some(c16), Some(s16)) =
                (layer_rope.cos_f16.as_ref(), layer_rope.sin_f16.as_ref())
        {
            match &layer.qkv {
                QkvProj::FusedQkv {
                    wqkv,
                    bqkv,
                    q_dim,
                    kv_dim,
                } => {
                    let qkv = add_bias(wqkv.forward(&x)?, bqkv.as_ref(), 1)?;
                    let qkv_f16 = qkv.to_dtype(DType::F16)?;
                    let qk_f16 = qkv_f16.narrow(2, 0, q_dim + kv_dim)?.reshape((
                        1,
                        n_head + n_kv_head,
                        1,
                        head_dim,
                    ))?;
                    let qk_rope =
                        apply_rope(&qk_f16, c16, s16, layer_rope.rope_dim, spec.rope_is_neox)?;
                    let q_sdpa = qk_rope.narrow(1, 0, n_head)?;
                    let k_kv = qk_rope.narrow(1, n_head, n_kv_head)?;
                    let v_kv = qkv_f16
                        .narrow(2, q_dim + kv_dim, *kv_dim)?
                        .reshape((1, n_kv_head, 1, head_dim))?;
                    (q_sdpa, k_kv, v_kv)
                }
                QkvProj::FusedQk {
                    wqk,
                    bqk,
                    wv,
                    bv,
                    q_dim,
                    kv_dim,
                } => {
                    let qk = add_bias(wqk.forward(&x)?, bqk.as_ref(), 1)?;
                    let v = add_bias(wv.forward(&x)?, bv.as_ref(), 1)?;
                    let qk_f16 =
                        qk.to_dtype(DType::F16)?
                            .reshape((1, n_head + n_kv_head, 1, head_dim))?;
                    let _ = (q_dim, kv_dim);
                    let qk_rope =
                        apply_rope(&qk_f16, c16, s16, layer_rope.rope_dim, spec.rope_is_neox)?;
                    let q_sdpa = qk_rope.narrow(1, 0, n_head)?;
                    let k_kv = qk_rope.narrow(1, n_head, n_kv_head)?;
                    let v_kv = v
                        .to_dtype(DType::F16)?
                        .reshape((1, n_kv_head, 1, head_dim))?;
                    (q_sdpa, k_kv, v_kv)
                }
                QkvProj::Split { .. } => {
                    unreachable!("fast_f16_qk excludes Split qkv")
                }
            }
        } else {
            let (mut q_lin, mut k_lin, mut v_lin) = match &layer.qkv {
                QkvProj::FusedQkv {
                    wqkv,
                    bqkv,
                    q_dim,
                    kv_dim,
                } => {
                    let qkv = add_bias(wqkv.forward(&x)?, bqkv.as_ref(), seq_len)?;
                    let q_raw = qkv.narrow(2, 0, *q_dim)?;
                    let k_raw = qkv.narrow(2, *q_dim, *kv_dim)?;
                    let v_raw = qkv.narrow(2, *q_dim + *kv_dim, *kv_dim)?;
                    if seq_len == 1 {
                        (q_raw, k_raw, v_raw)
                    } else {
                        (
                            q_raw.contiguous()?,
                            k_raw.contiguous()?,
                            v_raw.contiguous()?,
                        )
                    }
                }
                QkvProj::FusedQk {
                    wqk,
                    bqk,
                    wv,
                    bv,
                    q_dim,
                    kv_dim,
                } => {
                    let qk = add_bias(wqk.forward(&x)?, bqk.as_ref(), seq_len)?;
                    let v_lin = add_bias(wv.forward(&x)?, bv.as_ref(), seq_len)?;
                    let q_raw = qk.narrow(2, 0, *q_dim)?;
                    let k_raw = qk.narrow(2, *q_dim, *kv_dim)?;
                    if seq_len == 1 {
                        (q_raw, k_raw, v_lin)
                    } else {
                        (q_raw.contiguous()?, k_raw.contiguous()?, v_lin)
                    }
                }
                QkvProj::Split {
                    wq,
                    wk,
                    wv,
                    bq,
                    bk,
                    bv,
                } => {
                    let v_in = if let Some(mix) = layer.attn_vres_mix {
                        let inp_vres = x0.ok_or_else(|| {
                            candle_core::Error::Msg(
                                "attn_vres_lambda requires initial embedding tensor x0".to_owned(),
                            )
                        })?;
                        (inp_vres + ((&x - inp_vres)? * f64::from(mix))?)?
                    } else {
                        x.clone()
                    };
                    (
                        add_bias(wq.forward(&x)?, bq.as_ref(), seq_len)?,
                        add_bias(wk.forward(&x)?, bk.as_ref(), seq_len)?,
                        add_bias(wv.forward(&v_in)?, bv.as_ref(), seq_len)?,
                    )
                }
            };

            if let Some(c) = layer.qkv_clamp {
                let lo = -f64::from(c);
                let hi = f64::from(c);
                q_lin = q_lin.clamp(lo, hi)?;
                k_lin = k_lin.clamp(lo, hi)?;
                v_lin = v_lin.clamp(lo, hi)?;
            }

            if spec.qk_norm_full_proj {
                if let Some(ref qn) = layer.q_norm {
                    q_lin = qn.apply_full_proj(&q_lin)?;
                }
                if let Some(ref kn) = layer.k_norm {
                    k_lin = kn.apply_full_proj(&k_lin)?;
                }
            }

            let (mut q, mut k, v) = if seq_len == 1 {
                (
                    q_lin.reshape((1, n_head, 1, head_dim))?,
                    k_lin.reshape((1, n_kv_head, 1, head_dim))?,
                    v_lin.reshape((1, n_kv_head, 1, head_dim))?,
                )
            } else {
                (
                    q_lin
                        .reshape((1, seq_len, n_head, head_dim))?
                        .transpose(1, 2)?
                        .contiguous()?,
                    k_lin
                        .reshape((1, seq_len, n_kv_head, head_dim))?
                        .transpose(1, 2)?
                        .contiguous()?,
                    v_lin
                        .reshape((1, seq_len, n_kv_head, head_dim))?
                        .transpose(1, 2)?
                        .contiguous()?,
                )
            };

            // Qwen3 and Command-R apply per-head QK norm strictly before RoPE.
            if !spec.qk_norm_full_proj && !spec.use_post_rope_qk_norm {
                if let Some(ref qn) = layer.q_norm {
                    q = qn.apply_per_head(&q, n_head, seq_len, head_dim)?;
                }
                if let Some(ref kn) = layer.k_norm {
                    k = kn.apply_per_head(&k, n_kv_head, seq_len, head_dim)?;
                }
            }

            let (mut q, mut k) = if layer.skip_rope {
                (q, k)
            } else {
                (
                    apply_rope(
                        &q,
                        &layer_rope.cos,
                        &layer_rope.sin,
                        layer_rope.rope_dim,
                        spec.rope_is_neox,
                    )?,
                    apply_rope(
                        &k,
                        &layer_rope.cos,
                        &layer_rope.sin,
                        layer_rope.rope_dim,
                        spec.rope_is_neox,
                    )?,
                )
            };
            // Post-RoPE per-head QK norm (Hunyuan-Dense, Hunyuan-MoE).
            if !spec.qk_norm_full_proj && spec.use_post_rope_qk_norm {
                if let Some(ref qn) = layer.q_norm {
                    q = qn.apply_per_head(&q, n_head, seq_len, head_dim)?;
                }
                if let Some(ref kn) = layer.k_norm {
                    k = kn.apply_per_head(&k, n_kv_head, seq_len, head_dim)?;
                }
            }
            if let Some(ref ts) = q_temp_scale
                && (!matches!(spec.arch.as_str(), "llama4" | "beam") || layer.skip_rope)
            {
                q = q.broadcast_mul(ts)?;
            }
            if spec.use_post_rope_qk_l2_norm && !layer.skip_rope {
                let q_var = q.sqr()?.mean_keepdim(D::Minus1)?;
                q = q
                    .broadcast_div(&(q_var + spec.rms_norm_eps)?.sqrt()?)?
                    .contiguous()?;
                let k_var = k.sqr()?.mean_keepdim(D::Minus1)?;
                k = k
                    .broadcast_div(&(k_var + spec.rms_norm_eps)?.sqrt()?)?
                    .contiguous()?;
            }

            let k_kv = if k.dtype() != kv_dtype {
                k.to_dtype(kv_dtype)?
            } else {
                k
            };
            let v_kv = if v.dtype() != kv_dtype {
                v.to_dtype(kv_dtype)?
            } else {
                v
            };
            (q, k_kv, v_kv)
        };

        let (k_view, v_view) =
            kv.append_layer_window(layer_idx, &k_kv, &v_kv, index_pos, mask_plan.k_start)?;

        let attn_out = if use_metal_sdpa {
            let q_sdpa = if q_ready.dtype() != kv_dtype {
                q_ready.to_dtype(kv_dtype)?
            } else {
                q_ready
            };
            let (sdpa_mask, do_causal) = if let Some(ref m) = mask_plan.metal_attn_mask {
                (Some(m), false)
            } else {
                (None, seq_len > 1)
            };
            let y =
                candle_nn::ops::sdpa(&q_sdpa, &k_view, &v_view, sdpa_mask, do_causal, scale, 1.0)?;
            if y.dtype() != DType::F32 {
                y.to_dtype(DType::F32)?
            } else {
                y
            }
        } else {
            let k_f32 = if k_view.dtype() != DType::F32 {
                k_view.to_dtype(DType::F32)?
            } else {
                k_view
            };
            let v_f32 = if v_view.dtype() != DType::F32 {
                v_view.to_dtype(DType::F32)?
            } else {
                v_view
            };
            let k_rep = repeat_kv(&k_f32, n_rep)?;
            let v_rep = repeat_kv(&v_f32, n_rep)?;
            let mut att = if let Some((pre_scale, cap)) = attn_logit_softcap {
                let raw = q_ready.matmul(&k_rep.t()?)?;
                let capped =
                    ((raw * (f64::from(pre_scale) / f64::from(cap)))?.tanh()? * f64::from(cap))?;
                if scale != 1.0 {
                    (capped * f64::from(scale))?
                } else {
                    capped
                }
            } else {
                (q_ready.matmul(&k_rep.t()?)? * f64::from(scale))?
            };
            if let Some(ref mask) = mask_plan.cpu_mask {
                att = att.broadcast_add(mask)?;
            }
            let probs = if let Some(ref sinks) = layer.attn_sinks {
                let eff_kv_len = att.dim(3)?;
                let sink_col = sinks.expand((1, n_head, seq_len, 1))?.contiguous()?;
                let att_with_sink = Tensor::cat(&[&att, &sink_col], 3)?.contiguous()?;
                candle_nn::ops::softmax_last_dim(&att_with_sink)?
                    .narrow(3, 0, eff_kv_len)?
                    .contiguous()?
            } else {
                candle_nn::ops::softmax_last_dim(&att)?
            };
            probs.matmul(&v_rep.contiguous()?)?
        };

        let y = if seq_len == 1 {
            attn_out.reshape((1, 1, attn_out_dim))?
        } else {
            attn_out
                .transpose(1, 2)?
                .contiguous()?
                .reshape((1, seq_len, attn_out_dim))?
        };
        let y = if let Some(ref onorm) = layer.attn_o_norm_per_head {
            let y_h = y.reshape((1, seq_len, n_head, head_dim))?.contiguous()?;
            onorm.forward(&y_h)?.reshape((1, seq_len, attn_out_dim))?
        } else {
            y
        };
        let y = if let Some(ref gate_proj) = layer.attn_gate {
            let raw_gate = gate_proj.forward(&x)?;
            if layer.attn_gate_per_head {
                let gate = gate_activation(&raw_gate, layer.attn_gate_softplus)?
                    .reshape((1, seq_len, n_head, 1))?;
                y.reshape((1, seq_len, n_head, head_dim))?
                    .broadcast_mul(&gate)?
                    .reshape((1, seq_len, attn_out_dim))?
            } else {
                let gate = if let Some(ref gate_b) = layer.attn_gate_b {
                    let biased = raw_gate
                        .reshape((1, seq_len, n_head, head_dim))?
                        .broadcast_add(gate_b)?;
                    gate_activation(&biased, layer.attn_gate_softplus)?.reshape((
                        1,
                        seq_len,
                        attn_out_dim,
                    ))?
                } else {
                    gate_activation(&raw_gate, layer.attn_gate_softplus)?
                };
                (y * gate)?
            }
        } else {
            y
        };
        let y = if let Some(ref sn) = layer.attn_sub_norm {
            sn.forward(&y.contiguous()?)?
        } else {
            y
        };
        let mut proj = add_bias(layer.wo.forward(&y)?, layer.wo_b.as_ref(), seq_len)?;
        if layer.attn_out_scale != 1.0 {
            proj = (proj * f64::from(layer.attn_out_scale))?;
        }
        if let Some(ref pan) = layer.post_attn_norm {
            proj = pan.forward(&proj)?;
        }
        if spec.residual_scale != 1.0 {
            proj = (proj * f64::from(spec.residual_scale))?;
        }
        if spec.parallel_residual || (spec.arch == "stablelm" && layer.ffn_norm.is_none()) {
            let mlp_in = match layer.ffn_norm.as_ref() {
                Some(fnorm) => fnorm.forward(residual)?,
                None => x,
            };
            let mut mlp_out = layer.ffn.forward(&mlp_in)?;
            if spec.residual_scale != 1.0 {
                mlp_out = (mlp_out * f64::from(spec.residual_scale))?;
            }
            h = ((residual + proj)? + mlp_out)?;
        } else {
            let ffn_inp = if let Some((ref alpha, ref beta)) = layer.attn_resid_alpha_beta {
                (residual.broadcast_mul(alpha)? + proj.broadcast_mul(beta)?)?
            } else if let Some((h_s, r_s)) = layer.attn_resid_blend {
                ((proj * f64::from(h_s))? + (residual * f64::from(r_s))?)?
            } else if let Some(ref rs) = layer.attn_resid_scale {
                (proj + residual.broadcast_mul(rs)?)?
            } else {
                (proj + residual)?
            };

            let norm2 = match layer.ffn_norm.as_ref() {
                Some(fnorm) => fnorm.forward(&ffn_inp)?,
                None => ffn_inp.clone(),
            };
            let mut mlp_out = match &layer.ffn {
                LayerFfn::ArcticDual {
                    dense,
                    moe_norm,
                    moe,
                } => {
                    let dense_out = dense.forward(&norm2)?;
                    let moe_in = moe_norm.forward(residual)?;
                    let moe_out = moe.forward(&moe_in)?;
                    (dense_out + moe_out)?
                }
                LayerFfn::Moe(moe) if spec.arch == "smallthinker" => {
                    moe.forward_with_router_input(&norm2, residual)?
                }
                other => other.forward(&norm2)?,
            };
            if let Some((ref scale_w, ref unit_norm)) = layer.post_ffn_scale_norm {
                mlp_out = unit_norm.forward(&mlp_out.broadcast_mul(scale_w)?.contiguous()?)?;
            }
            if let Some(ref pfn) = layer.post_ffn_norm {
                mlp_out = pfn.forward(&mlp_out)?;
            }
            if spec.residual_scale != 1.0 {
                mlp_out = (mlp_out * f64::from(spec.residual_scale))?;
            }
            h = if let Some((ref alpha, ref beta)) = layer.ffn_resid_alpha_beta {
                (ffn_inp.broadcast_mul(alpha)? + mlp_out.broadcast_mul(beta)?)?
            } else if let Some((h_s, r_s)) = layer.ffn_resid_blend {
                ((mlp_out * f64::from(h_s))? + (ffn_inp * f64::from(r_s))?)?
            } else if let Some(ref rs) = layer.ffn_resid_scale {
                (mlp_out + ffn_inp.broadcast_mul(rs)?)?
            } else {
                (mlp_out + &ffn_inp)?
            };
        }
        if let Some(scale) = layer.embed_skip_scale {
            let Some(skip_base) = x0 else {
                candle_core::bail!("layer_output_scale requires embedding stage x0");
            };
            h = (h + (skip_base * f64::from(scale))?)?;
        }
        if let Some(ref lnorm) = layer.loop_norm {
            h = lnorm.forward(&h)?;
        }
    }

    if let Some(toks) = commit_tokens {
        kv.commit_tokens(toks, index_pos);
    } else {
        kv.commit_hidden_positions(seq_len, index_pos);
    }
    Ok(h)
}

fn is_sdpa_supported_head_dim(head_dim: usize) -> bool {
    matches!(head_dim, 32 | 64 | 72 | 80 | 96 | 128 | 256 | 512)
}

/// Returns `true` when `candle-metal-kernels 0.11.1` `steel_attention` with `do_causal = true`
/// computes `kb_lim > params->NK` and reads `K`/`V` past `eff_kv_len`.
fn metal_sdpa_causal_overruns(head_dim: usize, seq_len: usize, eff_kv_len: usize) -> bool {
    if seq_len <= 1 || eff_kv_len < seq_len {
        return false;
    }
    let (bq, bk) = if head_dim == 512 {
        (8usize, 8usize)
    } else if head_dim < 128 {
        (32usize, 32usize)
    } else {
        (32usize, 16usize)
    };
    let nq = seq_len.div_ceil(bq);
    let q_max = nq.saturating_mul(bq).saturating_add(eff_kv_len - seq_len);
    q_max.div_ceil(bk) > eff_kv_len.div_ceil(bk)
}

fn apply_rope(
    x: &Tensor,
    cos: &Tensor,
    sin: &Tensor,
    rope_dim: usize,
    is_neox: bool,
) -> candle_core::Result<Tensor> {
    let (_b, _h, _seq, head_dim) = x.dims4()?;
    if rope_dim == head_dim {
        return if is_neox {
            candle_nn::rotary_emb::rope(x, cos, sin)
        } else {
            candle_nn::rotary_emb::rope_i(x, cos, sin)
        };
    }
    let x_rot = x.narrow(3, 0, rope_dim)?.contiguous()?;
    let x_pass = x.narrow(3, rope_dim, head_dim - rope_dim)?.contiguous()?;
    let rotated = if is_neox {
        candle_nn::rotary_emb::rope(&x_rot, cos, sin)?
    } else {
        candle_nn::rotary_emb::rope_i(&x_rot, cos, sin)?
    };
    Tensor::cat(&[&rotated, &x_pass], 3)
}

fn repeat_kv(x: &Tensor, n_rep: usize) -> candle_core::Result<Tensor> {
    if n_rep == 1 {
        return Ok(x.clone());
    }
    let (b_sz, n_kv_head, seq_len, head_dim) = x.dims4()?;
    x.unsqueeze(2)?
        .expand((b_sz, n_kv_head, n_rep, seq_len, head_dim))?
        .reshape((b_sz, n_kv_head * n_rep, seq_len, head_dim))
}

fn build_additive_causal_mask_f32(
    seq_len: usize,
    index_pos: usize,
    k_start: usize,
    sliding_window: Option<usize>,
    chunked: bool,
    device: &Device,
) -> candle_core::Result<Tensor> {
    if seq_len == 0 {
        candle_core::bail!("causal mask seq_len must be > 0");
    }
    let kv_len = index_pos
        .checked_add(seq_len)
        .ok_or_else(|| candle_core::Error::Msg("causal mask kv_len overflow".to_owned()))?;
    let eff_kv_len = kv_len
        .checked_sub(k_start)
        .ok_or_else(|| candle_core::Error::Msg("causal mask k_start exceeds kv_len".to_owned()))?;
    let total_elems = seq_len
        .checked_mul(eff_kv_len)
        .ok_or_else(|| candle_core::Error::Msg("causal mask element count overflow".to_owned()))?;
    let mut data = vec![0.0f32; total_elems];
    for row in 0..seq_len {
        let q_pos = index_pos + row;
        let min_key = sliding_window.map_or(0, |w| {
            if chunked {
                (q_pos / w) * w
            } else {
                q_pos.saturating_sub(w.saturating_sub(1))
            }
        });
        for col in 0..eff_kv_len {
            let k_pos = k_start + col;
            if k_pos > q_pos || k_pos < min_key {
                data[row * eff_kv_len + col] = f32::NEG_INFINITY;
            }
        }
    }
    Tensor::from_vec(data, (1, 1, seq_len, eff_kv_len), device)
}

fn parse_alibi_max_bias_for_arch(
    arch: &str,
    ct: &gguf_file::Content,
    block_count: usize,
) -> candle_core::Result<f32> {
    let parse_opt = |key: &str, default: f32| -> candle_core::Result<f32> {
        match meta_f32(ct, key) {
            Some(v) if !v.is_finite() || v < 0.0 => {
                candle_core::bail!("invalid {key}={v}");
            }
            Some(v) => Ok(v),
            None => Ok(default),
        }
    };
    match arch {
        "bloom" => Ok(8.0),
        "jais" => parse_opt("jais.attention.max_alibi_bias", 0.0),
        "mpt" => parse_opt("mpt.attention.max_alibi_bias", 0.0),
        "refact" => parse_opt("refact.attention.max_alibi_bias", 8.0),
        "baichuan" => parse_opt(
            "baichuan.attention.max_alibi_bias",
            if block_count == 40 { 8.0 } else { 0.0 },
        ),
        _ => Ok(0.0),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_additive_alibi_causal_mask_f32(
    seq_len: usize,
    index_pos: usize,
    k_start: usize,
    n_head: usize,
    max_bias: f32,
    sliding_window: Option<usize>,
    chunked: bool,
    device: &Device,
) -> candle_core::Result<Tensor> {
    if seq_len == 0 || n_head == 0 {
        candle_core::bail!("alibi mask requires seq_len > 0 and n_head > 0");
    }
    let kv_len = index_pos
        .checked_add(seq_len)
        .ok_or_else(|| candle_core::Error::Msg("alibi mask kv_len overflow".to_owned()))?;
    let eff_kv_len = kv_len
        .checked_sub(k_start)
        .ok_or_else(|| candle_core::Error::Msg("alibi mask k_start exceeds kv_len".to_owned()))?;
    let total_elems = n_head
        .checked_mul(seq_len)
        .and_then(|v| v.checked_mul(eff_kv_len))
        .ok_or_else(|| candle_core::Error::Msg("alibi mask element count overflow".to_owned()))?;
    let n_head_log2 = 1usize << (usize::BITS - 1 - n_head.leading_zeros());
    let m0 = 2.0_f64.powf(-f64::from(max_bias) / (n_head_log2 as f64));
    let m1 = 2.0_f64.powf(-(f64::from(max_bias) * 0.5) / (n_head_log2 as f64));
    let mut data = vec![f32::NEG_INFINITY; total_elems];
    for h in 0..n_head {
        let slope = (if h < n_head_log2 {
            m0.powi((h + 1) as i32)
        } else {
            m1.powi((2 * (h - n_head_log2) + 1) as i32)
        }) as f32;
        let head_off = h * seq_len * eff_kv_len;
        for row in 0..seq_len {
            let q_pos = index_pos + row;
            let min_key = sliding_window.map_or(0, |w| {
                if chunked {
                    (q_pos / w) * w
                } else {
                    q_pos.saturating_sub(w.saturating_sub(1))
                }
            });
            let row_off = head_off + row * eff_kv_len;
            for col in 0..eff_kv_len {
                let k_pos = k_start + col;
                if k_pos <= q_pos && k_pos >= min_key {
                    data[row_off + col] = -slope * ((q_pos - k_pos) as f32);
                }
            }
        }
    }
    Tensor::from_vec(data, (1, n_head, seq_len, eff_kv_len), device)
}

fn parse_rope_scaling(
    ct: &gguf_file::Content,
    prefix: &str,
    context_length: usize,
) -> candle_core::Result<RopeScaling> {
    let raw_factor = meta_f32(ct, &format!("{prefix}.rope.scaling.factor")).map(f64::from);
    if let Some(f) = raw_factor
        && (!f.is_finite() || f <= 0.0)
    {
        candle_core::bail!("invalid rope.scaling.factor={f}");
    }
    let raw_orig_ctx = meta_u32(
        ct,
        &format!("{prefix}.rope.scaling.original_context_length"),
    );
    if raw_orig_ctx == Some(0) {
        candle_core::bail!("invalid rope.scaling.original_context_length=0");
    }
    let orig_ctx = raw_orig_ctx.map(|v| v as usize);
    let raw_attn_factor =
        meta_f32(ct, &format!("{prefix}.rope.scaling.attn_factor")).map(f64::from);
    if let Some(a) = raw_attn_factor
        && (!a.is_finite() || a <= 0.0)
    {
        candle_core::bail!("invalid rope.scaling.attn_factor={a}");
    }
    let scaling_type =
        meta_str(ct, &format!("{prefix}.rope.scaling.type")).map(|s| s.trim().to_ascii_lowercase());
    match scaling_type.as_deref() {
        None => match raw_factor {
            Some(f) if (f - 1.0).abs() > f64::EPSILON => Ok(RopeScaling::Linear { factor: f }),
            _ => Ok(RopeScaling::None),
        },
        Some("") | Some("none") => Ok(RopeScaling::None),
        Some("linear") => {
            let f = raw_factor.unwrap_or(1.0);
            if (f - 1.0).abs() <= f64::EPSILON {
                Ok(RopeScaling::None)
            } else {
                Ok(RopeScaling::Linear { factor: f })
            }
        }
        Some("yarn") => {
            let default_beta_fast = if prefix == "grok" { 8.0 } else { 32.0 };
            let beta_fast = meta_f32(ct, &format!("{prefix}.rope.scaling.beta_fast"))
                .or_else(|| meta_f32(ct, &format!("{prefix}.rope.scaling.yarn_beta_fast")))
                .map(f64::from)
                .unwrap_or(default_beta_fast);
            if !beta_fast.is_finite() || beta_fast <= 0.0 {
                candle_core::bail!("invalid rope.scaling.beta_fast={beta_fast}");
            }
            let beta_slow = meta_f32(ct, &format!("{prefix}.rope.scaling.beta_slow"))
                .or_else(|| meta_f32(ct, &format!("{prefix}.rope.scaling.yarn_beta_slow")))
                .map(f64::from)
                .unwrap_or(1.0);
            if !beta_slow.is_finite() || beta_slow <= 0.0 {
                candle_core::bail!("invalid rope.scaling.beta_slow={beta_slow}");
            }
            Ok(RopeScaling::Yarn {
                factor: raw_factor.unwrap_or(1.0),
                orig_ctx: orig_ctx.unwrap_or(context_length),
                beta_fast,
                beta_slow,
                attn_factor: raw_attn_factor.unwrap_or(1.0),
            })
        }
        Some("longrope") | Some("su") => Ok(RopeScaling::LongRope {
            orig_ctx: orig_ctx.unwrap_or(context_length),
            attn_factor: raw_attn_factor.unwrap_or(1.0),
        }),
        Some(other) => candle_core::bail!("unsupported rope.scaling.type={other}"),
    }
}

fn load_opt_rope_factors<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    name: &str,
    expected_len: usize,
) -> candle_core::Result<Option<Vec<f32>>> {
    if !ct.tensor_infos.contains_key(name) {
        return Ok(None);
    }
    let q = ct.tensor(reader, name, &Device::Cpu)?;
    let t = q.dequantize(&Device::Cpu)?.to_dtype(DType::F32)?;
    if t.dims() != [expected_len] {
        candle_core::bail!(
            "invalid {name} shape {:?} (expected [{expected_len}])",
            t.dims()
        );
    }
    let vals = t.to_vec1::<f32>()?;
    if vals.iter().any(|&v| !v.is_finite() || v <= 0.0) {
        candle_core::bail!("invalid {name} factor value (must be finite and > 0)");
    }
    Ok(Some(vals))
}

fn load_global_rope_factors<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    spec: &ArchSpec,
    max_rope_len: usize,
) -> candle_core::Result<Option<Vec<f32>>> {
    if matches!(spec.arch.as_str(), "pangu-embedded" | "cogvlm") {
        return Ok(None);
    }
    let half_dim = spec.rope_dim / 2;
    let rope_freqs = load_opt_rope_factors(ct, reader, "rope_freqs.weight", half_dim)?;
    let longrope_orig_ctx = match spec.rope_scaling {
        RopeScaling::LongRope { orig_ctx, .. } => orig_ctx,
        _ => spec.context_length,
    };
    let lr_name = if max_rope_len > longrope_orig_ctx
        && ct.tensor_infos.contains_key("rope_factors_long.weight")
    {
        Some("rope_factors_long.weight")
    } else if ct.tensor_infos.contains_key("rope_factors_short.weight") {
        Some("rope_factors_short.weight")
    } else if ct.tensor_infos.contains_key("rope_factors_long.weight") {
        Some("rope_factors_long.weight")
    } else {
        None
    };
    let lr_factors = match lr_name {
        Some(name) => load_opt_rope_factors(ct, reader, name, half_dim)?,
        None => None,
    };
    match (rope_freqs, lr_factors) {
        (Some(a), Some(b)) => Ok(Some(a.iter().zip(b.iter()).map(|(x, y)| x * y).collect())),
        (Some(a), None) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

fn compute_rope_inv_freqs_and_mscale(
    rope_dim: usize,
    freq_base: f64,
    scaling: &RopeScaling,
    freq_factors: Option<&[f32]>,
) -> (Vec<f32>, f64) {
    let half_dim = rope_dim / 2;
    let mut inv_freqs = Vec::with_capacity(half_dim);
    let mscale = match scaling {
        RopeScaling::None => {
            for k in 0..half_dim {
                inv_freqs.push(1.0 / freq_base.powf((2 * k) as f64 / rope_dim as f64));
            }
            1.0
        }
        RopeScaling::Linear { factor } => {
            for k in 0..half_dim {
                let extra = 1.0 / freq_base.powf((2 * k) as f64 / rope_dim as f64);
                inv_freqs.push(extra / factor);
            }
            1.0
        }
        RopeScaling::Yarn {
            factor,
            orig_ctx,
            beta_fast,
            beta_slow,
            attn_factor,
        } => {
            let use_yarn = freq_base > 1.0 && *orig_ctx > 0 && (*factor - 1.0).abs() > f64::EPSILON;
            let corr_dim = |rot: f64| -> f64 {
                (rope_dim as f64) * ((*orig_ctx as f64) / (2.0 * std::f64::consts::PI * rot)).ln()
                    / (2.0 * freq_base.ln())
            };
            let min_c = if use_yarn {
                corr_dim(*beta_fast).floor().max(0.0)
            } else {
                0.0
            };
            let mut max_c = if use_yarn {
                corr_dim(*beta_slow)
                    .ceil()
                    .min(half_dim.saturating_sub(1) as f64)
            } else {
                1.0
            };
            if use_yarn && (max_c - min_c).abs() < f64::EPSILON {
                max_c += 0.001;
            }
            for k in 0..half_dim {
                let extra = 1.0 / freq_base.powf((2 * k) as f64 / rope_dim as f64);
                if use_yarn {
                    let ramp = ((k as f64 - min_c) / (max_c - min_c)).clamp(0.0, 1.0);
                    let extrap = 1.0 - ramp;
                    inv_freqs.push(extra * extrap + (extra / factor) * (1.0 - extrap));
                } else {
                    inv_freqs.push(extra);
                }
            }
            if *factor > 1.0 {
                attn_factor * (0.1 * factor.ln() + 1.0)
            } else {
                *attn_factor
            }
        }
        RopeScaling::LongRope { attn_factor, .. } => {
            for k in 0..half_dim {
                inv_freqs.push(1.0 / freq_base.powf((2 * k) as f64 / rope_dim as f64));
            }
            *attn_factor
        }
    };
    if let Some(factors) = freq_factors {
        for (inv, &div) in inv_freqs.iter_mut().zip(factors.iter()) {
            *inv /= f64::from(div);
        }
    }
    let out: Vec<f32> = inv_freqs.into_iter().map(|v| v as f32).collect();
    (out, mscale)
}

fn precompute_rope_tables(
    head_dim: usize,
    freq_base: f64,
    scaling: &RopeScaling,
    freq_factors: Option<&[f32]>,
    max_seq_len: usize,
    device: &Device,
) -> candle_core::Result<(Tensor, Tensor)> {
    let (inv_freq, mscale) =
        compute_rope_inv_freqs_and_mscale(head_dim, freq_base, scaling, freq_factors);
    let half_dim = inv_freq.len();
    let theta = Tensor::from_vec(inv_freq, (1, half_dim), device)?;
    let positions = Tensor::arange(0u32, max_seq_len as u32, device)?
        .to_dtype(DType::F32)?
        .reshape((max_seq_len, 1))?;
    let freqs = positions.matmul(&theta)?;
    let mut cos = freqs.cos()?;
    let mut sin = freqs.sin()?;
    if (mscale - 1.0).abs() > f64::EPSILON {
        cos = (cos * mscale)?;
        sin = (sin * mscale)?;
    }
    Ok((cos, sin))
}

fn add_bias(t: Tensor, b: Option<&Tensor>, seq_len: usize) -> candle_core::Result<Tensor> {
    let Some(bias) = b else {
        return Ok(t);
    };
    if seq_len == 1 {
        &t + bias
    } else {
        t.broadcast_add(bias)
    }
}

fn load_opt_f32_bias<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    name: &str,
    device: &Device,
) -> candle_core::Result<Option<Tensor>> {
    if !ct.tensor_infos.contains_key(name) {
        return Ok(None);
    }
    let q = ct.tensor(reader, name, device)?;
    let t = q.dequantize(device)?.to_dtype(DType::F32)?;
    let t = match t.dims() {
        [d] => t.reshape((1, 1, *d))?,
        _ => t,
    };
    Ok(Some(t.contiguous()?))
}

fn try_load_fused_2d_qmatmul<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    names: &[&str],
    device: &Device,
) -> candle_core::Result<Option<(QMatMul, Vec<usize>)>> {
    if names.is_empty() {
        return Ok(None);
    }
    let mut infos = Vec::with_capacity(names.len());
    for &name in names {
        let Some(info) = ct.tensor_infos.get(name) else {
            return Ok(None);
        };
        let dims = info.shape.dims();
        if dims.len() != 2 || dims[0] == 0 || dims[1] == 0 {
            return Ok(None);
        }
        infos.push((name, info, dims[0], dims[1]));
    }
    let dtype = infos[0].1.ggml_dtype;
    let in_dim = infos[0].3;
    let block_size = dtype.block_size();
    if block_size == 0 || !in_dim.is_multiple_of(block_size) {
        return Ok(None);
    }
    if infos
        .iter()
        .any(|(_, info, _, d)| info.ggml_dtype != dtype || *d != in_dim)
    {
        return Ok(None);
    }
    let row_bytes = (in_dim / block_size)
        .checked_mul(dtype.type_size())
        .ok_or_else(|| candle_core::Error::Msg("fused tensor row size overflow".to_owned()))?;
    let mut total_rows = 0usize;
    let mut total_bytes = 0usize;
    let mut row_lens = Vec::with_capacity(infos.len());
    for (_, _, rows, _) in &infos {
        total_rows = total_rows
            .checked_add(*rows)
            .ok_or_else(|| candle_core::Error::Msg("fused tensor rows overflow".to_owned()))?;
        let slice_bytes = rows
            .checked_mul(row_bytes)
            .ok_or_else(|| candle_core::Error::Msg("fused tensor byte size overflow".to_owned()))?;
        total_bytes = total_bytes.checked_add(slice_bytes).ok_or_else(|| {
            candle_core::Error::Msg("fused tensor total size overflow".to_owned())
        })?;
        row_lens.push(*rows);
    }
    let file_size = reader.seek(std::io::SeekFrom::End(0))?;
    let mut buf = vec![0u8; total_bytes];
    let mut dst_off = 0usize;
    for (name, info, rows, _) in infos {
        let slice_bytes = rows * row_bytes;
        let tensor_start = ct
            .tensor_data_offset
            .checked_add(info.offset)
            .ok_or_else(|| {
                candle_core::Error::Msg(format!("fused tensor {name} offset overflow"))
            })?;
        if (slice_bytes as u64) > file_size.saturating_sub(tensor_start) {
            candle_core::bail!(
                "fused tensor {name} needs {slice_bytes} bytes at offset {tensor_start}, only {} remaining",
                file_size.saturating_sub(tensor_start)
            );
        }
        reader.seek(std::io::SeekFrom::Start(tensor_start))?;
        reader.read_exact(&mut buf[dst_off..dst_off + slice_bytes])?;
        dst_off += slice_bytes;
    }
    let qt = candle_core::quantized::ggml_file::qtensor_from_ggml(
        dtype,
        &buf,
        vec![total_rows, in_dim],
        device,
    )?;
    let qmm = QMatMul::from_qtensor(qt)?;
    Ok(Some((qmm, row_lens)))
}

fn load_gate_up_proj<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    gate_name: &str,
    up_name: &str,
    gate_b: Option<Tensor>,
    up_b: Option<Tensor>,
    device: &Device,
) -> candle_core::Result<GateUpProj> {
    if let Some((gate_up, row_lens)) =
        try_load_fused_2d_qmatmul(ct, reader, &[gate_name, up_name], device)?
        && row_lens[0] == row_lens[1]
    {
        let inter = row_lens[0];
        if let Some(ref b) = gate_b
            && b.dims() != [1, 1, inter]
        {
            candle_core::bail!(
                "{gate_name} bias shape mismatch: expected [1, 1, {inter}], got {:?}",
                b.dims()
            );
        }
        if let Some(ref b) = up_b
            && b.dims() != [1, 1, inter]
        {
            candle_core::bail!(
                "{up_name} bias shape mismatch: expected [1, 1, {inter}], got {:?}",
                b.dims()
            );
        }
        return Ok(GateUpProj::Fused {
            gate_up,
            inter,
            gate_b,
            up_b,
        });
    }
    let gate_q = ct.tensor(reader, gate_name, device)?;
    let gate_inter = gate_q.shape().dims().first().copied().unwrap_or(0);
    if let Some(ref b) = gate_b
        && b.dims() != [1, 1, gate_inter]
    {
        candle_core::bail!(
            "{gate_name} bias shape mismatch: expected [1, 1, {gate_inter}], got {:?}",
            b.dims()
        );
    }
    let up_q = ct.tensor(reader, up_name, device)?;
    let up_inter = up_q.shape().dims().first().copied().unwrap_or(0);
    if let Some(ref b) = up_b
        && b.dims() != [1, 1, up_inter]
    {
        candle_core::bail!(
            "{up_name} bias shape mismatch: expected [1, 1, {up_inter}], got {:?}",
            b.dims()
        );
    }
    let gate = QMatMul::from_qtensor(gate_q)?;
    let up = QMatMul::from_qtensor(up_q)?;
    Ok(GateUpProj::Split {
        gate,
        up,
        gate_b,
        up_b,
    })
}

fn load_opt_output_bias<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    spec: &ArchSpec,
    expected_vocab: Option<usize>,
    device: &Device,
) -> candle_core::Result<Option<Tensor>> {
    let name = "output.bias";
    if spec.arch == "qwen2vl" {
        // qwen2vl.cpp loads output.bias as optional but does not add it in qwen2vl::graph.
        return Ok(None);
    }
    if !ct.tensor_infos.contains_key(name) {
        if matches!(spec.arch.as_str(), "phimoe" | "phi2") {
            candle_core::bail!("{} requires {name}", spec.arch);
        }
        return Ok(None);
    }
    let b = ct
        .tensor(reader, name, device)?
        .dequantize(device)?
        .to_dtype(DType::F32)?;
    if let Some(vocab) = expected_vocab
        && b.dims() != [vocab]
    {
        candle_core::bail!(
            "{name} shape mismatch: expected [{vocab}], got {:?}",
            b.dims()
        );
    }
    Ok(Some(b))
}

fn load_norm_layer<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    weight_name: &str,
    use_layer_norm: bool,
    bias_name: Option<&str>,
    eps: f64,
    device: &Device,
) -> candle_core::Result<NormLayer> {
    let w = ct.tensor(reader, weight_name, device)?;
    let b = bias_name
        .map(|b_name| ct.tensor(reader, b_name, device))
        .transpose()?;
    if use_layer_norm {
        Ok(NormLayer::Layer(LayerNorm::from_qtensors(w, b, eps)?))
    } else {
        Ok(NormLayer::Rms(RmsNorm::from_qtensor_with_bias(w, b, eps)?))
    }
}

#[allow(clippy::too_many_arguments)]
fn load_opt_per_head_layer_norm<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    name: &str,
    bias_name: Option<&str>,
    n_heads: usize,
    head_dim: usize,
    eps: f64,
    device: &Device,
) -> candle_core::Result<Option<QkNorm>> {
    let Some(info) = ct.tensor_infos.get(name) else {
        return Ok(None);
    };
    if info.shape.dims() != [n_heads, head_dim] {
        candle_core::bail!(
            "{name} shape mismatch: expected [{n_heads}, {head_dim}], got {:?}",
            info.shape.dims()
        );
    }
    let weight = ct
        .tensor(reader, name, device)?
        .dequantize(device)?
        .to_dtype(DType::F32)?
        .reshape((1, n_heads, 1, head_dim))?
        .contiguous()?;
    let bias = match bias_name {
        Some(b_name) if ct.tensor_infos.contains_key(b_name) => {
            let b_info = ct
                .tensor_infos
                .get(b_name)
                .ok_or_else(|| candle_core::Error::Msg(format!("missing {b_name}")))?;
            if b_info.shape.dims() != [n_heads, head_dim] {
                candle_core::bail!(
                    "{b_name} shape mismatch: expected [{n_heads}, {head_dim}], got {:?}",
                    b_info.shape.dims()
                );
            }
            Some(
                ct.tensor(reader, b_name, device)?
                    .dequantize(device)?
                    .to_dtype(DType::F32)?
                    .reshape((1, n_heads, 1, head_dim))?
                    .contiguous()?,
            )
        }
        _ => None,
    };
    Ok(Some(QkNorm::PerHeadLayerNorm { weight, bias, eps }))
}

fn load_opt_rms_norm<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    name: &str,
    eps: f64,
    device: &Device,
) -> candle_core::Result<Option<RmsNorm>> {
    if !ct.tensor_infos.contains_key(name) {
        return Ok(None);
    }
    let q = ct.tensor(reader, name, device)?;
    Ok(Some(RmsNorm::from_qtensor(q, eps)?))
}

fn meta_u32(ct: &gguf_file::Content, key: &str) -> Option<u32> {
    match ct.metadata.get(key)? {
        gguf_file::Value::U8(v) => Some(u32::from(*v)),
        gguf_file::Value::I8(v) => u32::try_from(*v).ok(),
        gguf_file::Value::U16(v) => Some(u32::from(*v)),
        gguf_file::Value::I16(v) => u32::try_from(*v).ok(),
        gguf_file::Value::U32(v) => Some(*v),
        gguf_file::Value::I32(v) => u32::try_from(*v).ok(),
        gguf_file::Value::U64(v) => u32::try_from(*v).ok(),
        gguf_file::Value::I64(v) => u32::try_from(*v).ok(),
        _ => None,
    }
}

fn meta_u32_req(ct: &gguf_file::Content, key: &str) -> candle_core::Result<u32> {
    meta_u32(ct, key)
        .ok_or_else(|| candle_core::Error::Msg(format!("cannot find {key} in metadata")))
}

fn load_shared_expert_gate<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    name: &str,
    hidden_dim: usize,
    device: &Device,
) -> candle_core::Result<Tensor> {
    let t = ct
        .tensor(reader, name, device)?
        .dequantize(device)?
        .to_dtype(DType::F32)?;
    match t.dims() {
        [d] if *d == hidden_dim => t.reshape((hidden_dim, 1)),
        [1, d] if *d == hidden_dim => t.reshape((hidden_dim, 1)),
        dims => candle_core::bail!(
            "invalid shared expert gate {name} shape {dims:?} (expected [{hidden_dim}] or [1, {hidden_dim}])"
        ),
    }
}

fn load_opt_stacked_expert_biases<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    name: &str,
    expected_experts: usize,
    expected_dim: usize,
    device: &Device,
) -> candle_core::Result<Option<Vec<Tensor>>> {
    if !ct.tensor_infos.contains_key(name) {
        return Ok(None);
    }
    let t = ct
        .tensor(reader, name, device)?
        .dequantize(device)?
        .to_dtype(DType::F32)?;
    if t.dims() != [expected_experts, expected_dim] {
        candle_core::bail!(
            "{name} shape mismatch: expected [{expected_experts}, {expected_dim}], got {:?}",
            t.dims()
        );
    }
    let mut rows = Vec::with_capacity(expected_experts);
    for exp in 0..expected_experts {
        rows.push(t.narrow(0, exp, 1)?.contiguous()?);
    }
    Ok(Some(rows))
}

fn load_stacked_expert_qmatmuls<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    name: &str,
    expected_experts: usize,
    device: &Device,
) -> candle_core::Result<Vec<QMatMul>> {
    let info = ct
        .tensor_infos
        .get(name)
        .ok_or_else(|| candle_core::Error::Msg(format!("missing stacked MoE tensor {name}")))?;
    let dims = info.shape.dims();
    if dims.len() != 3 || dims[0] != expected_experts || dims[1] == 0 || dims[2] == 0 {
        candle_core::bail!(
            "invalid stacked MoE tensor {name} shape {dims:?} (expected [{expected_experts}, >0, >0])"
        );
    }
    let block_size = info.ggml_dtype.block_size();
    if block_size == 0 || !dims[2].is_multiple_of(block_size) {
        candle_core::bail!(
            "MoE tensor {name} inner dim {} not divisible by block size {block_size}",
            dims[2]
        );
    }
    let expert_elems = dims[1]
        .checked_mul(dims[2])
        .ok_or_else(|| candle_core::Error::Msg(format!("MoE tensor {name} shape overflow")))?;
    if !expert_elems.is_multiple_of(block_size) {
        candle_core::bail!(
            "MoE tensor {name} expert elements {expert_elems} not divisible by block size {block_size}"
        );
    }
    let expert_bytes = (expert_elems / block_size)
        .checked_mul(info.ggml_dtype.type_size())
        .ok_or_else(|| candle_core::Error::Msg(format!("MoE tensor {name} byte size overflow")))?;
    let total_bytes = expert_bytes
        .checked_mul(expected_experts)
        .ok_or_else(|| candle_core::Error::Msg(format!("MoE tensor {name} total size overflow")))?;
    let tensor_start = ct
        .tensor_data_offset
        .checked_add(info.offset)
        .ok_or_else(|| candle_core::Error::Msg(format!("MoE tensor {name} offset overflow")))?;
    let file_size = reader.seek(std::io::SeekFrom::End(0))?;
    if (total_bytes as u64) > file_size.saturating_sub(tensor_start) {
        candle_core::bail!(
            "MoE tensor {name} needs {total_bytes} bytes at offset {tensor_start}, only {} remaining",
            file_size.saturating_sub(tensor_start)
        );
    }

    reader.seek(std::io::SeekFrom::Start(tensor_start))?;
    let mut buf = vec![0u8; expert_bytes];
    let mut experts = Vec::with_capacity(expected_experts);
    for _ in 0..expected_experts {
        reader.read_exact(&mut buf)?;
        let qt = candle_core::quantized::ggml_file::qtensor_from_ggml(
            info.ggml_dtype,
            &buf,
            vec![dims[1], dims[2]],
            device,
        )?;
        experts.push(QMatMul::from_qtensor(qt)?);
    }
    Ok(experts)
}

fn load_stacked_fused_gate_up_expert_qmatmuls<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    name: &str,
    expected_experts: usize,
    device: &Device,
) -> candle_core::Result<(Vec<QMatMul>, Vec<QMatMul>)> {
    let info = ct
        .tensor_infos
        .get(name)
        .ok_or_else(|| candle_core::Error::Msg(format!("missing stacked MoE tensor {name}")))?;
    let dims = info.shape.dims();
    if dims.len() != 3
        || dims[0] != expected_experts
        || dims[1] == 0
        || !dims[1].is_multiple_of(2)
        || dims[2] == 0
    {
        candle_core::bail!(
            "invalid fused stacked MoE tensor {name} shape {dims:?} (expected [{expected_experts}, even>0, >0])"
        );
    }
    let inter = dims[1] / 2;
    let block_size = info.ggml_dtype.block_size();
    if block_size == 0 || !dims[2].is_multiple_of(block_size) {
        candle_core::bail!(
            "MoE tensor {name} inner dim {} not divisible by block size {block_size}",
            dims[2]
        );
    }
    let half_elems = inter
        .checked_mul(dims[2])
        .ok_or_else(|| candle_core::Error::Msg(format!("MoE tensor {name} shape overflow")))?;
    if !half_elems.is_multiple_of(block_size) {
        candle_core::bail!(
            "MoE tensor {name} half elements {half_elems} not divisible by block size {block_size}"
        );
    }
    let half_bytes = (half_elems / block_size)
        .checked_mul(info.ggml_dtype.type_size())
        .ok_or_else(|| candle_core::Error::Msg(format!("MoE tensor {name} byte size overflow")))?;
    let expert_bytes = half_bytes
        .checked_mul(2)
        .ok_or_else(|| candle_core::Error::Msg(format!("MoE tensor {name} byte size overflow")))?;
    let total_bytes = expert_bytes
        .checked_mul(expected_experts)
        .ok_or_else(|| candle_core::Error::Msg(format!("MoE tensor {name} total size overflow")))?;
    let tensor_start = ct
        .tensor_data_offset
        .checked_add(info.offset)
        .ok_or_else(|| candle_core::Error::Msg(format!("MoE tensor {name} offset overflow")))?;
    let file_size = reader.seek(std::io::SeekFrom::End(0))?;
    if (total_bytes as u64) > file_size.saturating_sub(tensor_start) {
        candle_core::bail!(
            "MoE tensor {name} needs {total_bytes} bytes at offset {tensor_start}, only {} remaining",
            file_size.saturating_sub(tensor_start)
        );
    }

    reader.seek(std::io::SeekFrom::Start(tensor_start))?;
    let mut buf = vec![0u8; expert_bytes];
    let mut gates = Vec::with_capacity(expected_experts);
    let mut ups = Vec::with_capacity(expected_experts);
    for _ in 0..expected_experts {
        reader.read_exact(&mut buf)?;
        let qg = candle_core::quantized::ggml_file::qtensor_from_ggml(
            info.ggml_dtype,
            &buf[..half_bytes],
            vec![inter, dims[2]],
            device,
        )?;
        let qu = candle_core::quantized::ggml_file::qtensor_from_ggml(
            info.ggml_dtype,
            &buf[half_bytes..],
            vec![inter, dims[2]],
            device,
        )?;
        gates.push(QMatMul::from_qtensor(qg)?);
        ups.push(QMatMul::from_qtensor(qu)?);
    }
    Ok((gates, ups))
}

fn meta_f32(ct: &gguf_file::Content, key: &str) -> Option<f32> {
    match ct.metadata.get(key)? {
        gguf_file::Value::F32(v) => Some(*v),
        gguf_file::Value::F64(v) => Some(*v as f32),
        _ => None,
    }
}

fn parse_bitnet_hidden_activation(s: &str) -> candle_core::Result<FfnActivation> {
    match s.to_ascii_lowercase().as_str() {
        "silu" | "swish" => Ok(FfnActivation::Silu),
        "gelu" | "gelu_erf" => Ok(FfnActivation::GeluErf),
        "gelu_tanh" | "gelu_fast" | "gelu_new" | "gelu_pytorch_tanh" => Ok(FfnActivation::GeluTanh),
        "relu" => Ok(FfnActivation::Relu),
        "relu2" | "relu_sqr" | "relu_squared" | "sqr_relu" => Ok(FfnActivation::ReluSqr),
        other => candle_core::bail!("unsupported bitnet.hidden_activation={other}"),
    }
}

fn gate_activation(raw: &Tensor, use_softplus: bool) -> candle_core::Result<Tensor> {
    if use_softplus {
        let abs_neg_exp = raw.abs()?.neg()?.exp()?;
        raw.relu()? + (abs_neg_exp + 1.0)?.log()?
    } else {
        candle_nn::ops::sigmoid(raw)
    }
}

fn load_pos_embeddings<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    spec: &ArchSpec,
    device: &Device,
) -> candle_core::Result<Option<TokenEmbedding>> {
    if !matches!(spec.arch.as_str(), "gpt2" | "starcoder" | "mpt") {
        return Ok(None);
    }
    let name = "position_embd.weight";
    let Some(info) = ct.tensor_infos.get(name) else {
        if spec.arch == "mpt" {
            return Ok(None);
        }
        candle_core::bail!("{} requires {name}", spec.arch);
    };
    let dims = info.shape.dims();
    if dims.len() != 2 || dims[0] == 0 || dims[1] != spec.embedding_length {
        candle_core::bail!(
            "{name} shape mismatch: expected [>0, {}], got {dims:?}",
            spec.embedding_length
        );
    }
    let pe_arc = Arc::new(ct.tensor(reader, name, device)?);
    if spec
        .embedding_length
        .is_multiple_of(pe_arc.dtype().block_size())
    {
        Ok(Some(TokenEmbedding::Quantized(pe_arc)))
    } else {
        Ok(Some(TokenEmbedding::Dense(
            pe_arc.dequantize(device)?.to_dtype(DType::F32)?,
        )))
    }
}

fn add_pos_embeddings(
    h: Tensor,
    pos_embeddings: Option<&TokenEmbedding>,
    index_pos: usize,
    seq_len: usize,
    device: &Device,
) -> candle_core::Result<Tensor> {
    let Some(pe) = pos_embeddings else {
        return Ok(h);
    };
    let end = index_pos
        .checked_add(seq_len)
        .ok_or_else(|| candle_core::Error::Msg("position index overflow".to_owned()))?;
    let pos_rows = pe.vocab_size();
    if end > pos_rows {
        candle_core::bail!(
            "position range [{index_pos}..{end}) exceeds position_embd.weight rows {pos_rows}"
        );
    }
    let pos_ids: Vec<u32> = (index_pos..end).map(|p| p as u32).collect();
    let pos_tensor = Tensor::new(pos_ids.as_slice(), device)?.unsqueeze(0)?;
    let mut pos_h = pe.forward(&pos_tensor)?;
    if pos_h.dtype() != DType::F32 {
        pos_h = pos_h.to_dtype(DType::F32)?;
    }
    h + pos_h
}

fn validate_pos_u32_or_array(ct: &gguf_file::Content, key: &str) -> candle_core::Result<()> {
    let val = ct
        .metadata
        .get(key)
        .ok_or_else(|| candle_core::Error::Msg(format!("missing required {key}")))?;
    let is_pos_int = |v: &gguf_file::Value| match v {
        gguf_file::Value::U8(n) => *n > 0,
        gguf_file::Value::U16(n) => *n > 0,
        gguf_file::Value::U32(n) => *n > 0,
        gguf_file::Value::U64(n) => *n > 0,
        gguf_file::Value::I8(n) => *n > 0,
        gguf_file::Value::I16(n) => *n > 0,
        gguf_file::Value::I32(n) => *n > 0,
        gguf_file::Value::I64(n) => *n > 0,
        _ => false,
    };
    let valid = match val {
        gguf_file::Value::Array(arr) => !arr.is_empty() && arr.iter().all(is_pos_int),
        other => is_pos_int(other),
    };
    if !valid {
        candle_core::bail!("invalid {key}");
    }
    Ok(())
}

fn gguf_nonneg_usize(v: &gguf_file::Value) -> Option<usize> {
    match v {
        gguf_file::Value::U8(n) => Some(usize::from(*n)),
        gguf_file::Value::U16(n) => Some(usize::from(*n)),
        gguf_file::Value::U32(n) => usize::try_from(*n).ok(),
        gguf_file::Value::U64(n) => usize::try_from(*n).ok(),
        gguf_file::Value::I8(n) => usize::try_from(*n).ok(),
        gguf_file::Value::I16(n) => usize::try_from(*n).ok(),
        gguf_file::Value::I32(n) => usize::try_from(*n).ok(),
        gguf_file::Value::I64(n) => usize::try_from(*n).ok(),
        _ => None,
    }
}

fn validate_opt_nonneg_int(
    ct: &gguf_file::Content,
    key: &str,
) -> candle_core::Result<Option<usize>> {
    let Some(val) = ct.metadata.get(key) else {
        return Ok(None);
    };
    let Some(parsed) = gguf_nonneg_usize(val) else {
        candle_core::bail!("invalid {key}");
    };
    Ok(Some(parsed))
}

fn validate_mrope_sections(
    ct: &gguf_file::Content,
    prefix: &str,
    head_dim: usize,
    required: bool,
) -> candle_core::Result<()> {
    let key = format!("{prefix}.rope.dimension_sections");
    let Some(val) = ct.metadata.get(&key) else {
        if required {
            candle_core::bail!("{prefix} requires {key}");
        }
        return Ok(());
    };
    let mut sections = [0_usize; 4];
    match val {
        gguf_file::Value::Array(arr) => {
            if arr.is_empty() || arr.len() > 4 {
                candle_core::bail!("invalid {key}: expected 1..=4 elements, got {}", arr.len());
            }
            for (idx, item) in arr.iter().enumerate() {
                let Some(v) = gguf_nonneg_usize(item) else {
                    candle_core::bail!("invalid {key}[{idx}]");
                };
                sections[idx] = v;
            }
        }
        other => {
            let Some(v) = gguf_nonneg_usize(other) else {
                candle_core::bail!("invalid {key}");
            };
            sections = [v; 4];
        }
    }
    if required && sections[0] == 0 && sections[1] == 0 && sections[2] == 0 {
        candle_core::bail!("invalid {key}: at least one of sections[0..3] must be positive");
    }
    let sect_dims = sections
        .iter()
        .try_fold(0_usize, |acc, &s| acc.checked_add(s))
        .ok_or_else(|| candle_core::Error::Msg(format!("invalid {key}: section sum overflow")))?;
    if sect_dims > head_dim {
        candle_core::bail!("invalid {key}: sum {sect_dims} exceeds head_dim={head_dim}");
    }
    Ok(())
}

fn meta_f32_per_layer_opt_prefix(
    ct: &gguf_file::Content,
    key: &str,
    keep_len: usize,
    max_len: usize,
) -> candle_core::Result<Option<Vec<f32>>> {
    let Some(val) = ct.metadata.get(key) else {
        return Ok(None);
    };
    match val {
        gguf_file::Value::F32(v) if v.is_finite() => Ok(Some(vec![*v; keep_len])),
        gguf_file::Value::F64(v) if (*v as f32).is_finite() => Ok(Some(vec![*v as f32; keep_len])),
        gguf_file::Value::F32(_) | gguf_file::Value::F64(_) => {
            candle_core::bail!("invalid {key}: non-finite scalar")
        }
        gguf_file::Value::Array(vals) => {
            if vals.len() != keep_len && vals.len() != max_len {
                if keep_len == max_len {
                    candle_core::bail!(
                        "invalid {key}: expected {keep_len} values, got {}",
                        vals.len()
                    );
                }
                candle_core::bail!(
                    "invalid {key}: expected {keep_len} or {max_len} values, got {}",
                    vals.len()
                );
            }
            let mut out = Vec::with_capacity(keep_len);
            for (idx, item) in vals.iter().take(keep_len).enumerate() {
                let v = match item {
                    gguf_file::Value::F32(v) => *v,
                    gguf_file::Value::F64(v) => *v as f32,
                    _ => candle_core::bail!("invalid {key}[{idx}]: expected float"),
                };
                if !v.is_finite() {
                    candle_core::bail!("invalid {key}[{idx}]: non-finite value");
                }
                out.push(v);
            }
            Ok(Some(out))
        }
        _ => candle_core::bail!("invalid {key}: expected float or float array"),
    }
}

fn meta_f32_per_layer_req(
    ct: &gguf_file::Content,
    arch: &str,
    key: &str,
    block_count: usize,
) -> candle_core::Result<Vec<f32>> {
    let val = ct
        .metadata
        .get(key)
        .ok_or_else(|| candle_core::Error::Msg(format!("{arch} requires {key}")))?;
    match val {
        gguf_file::Value::F32(v) if v.is_finite() => Ok(vec![*v; block_count]),
        gguf_file::Value::F64(v) if (*v as f32).is_finite() => Ok(vec![*v as f32; block_count]),
        gguf_file::Value::F32(_) | gguf_file::Value::F64(_) => {
            candle_core::bail!("invalid {key}: non-finite scalar")
        }
        gguf_file::Value::Array(vals) => {
            if vals.len() != block_count {
                candle_core::bail!(
                    "invalid {key}: expected {block_count} values, got {}",
                    vals.len()
                );
            }
            let mut out = Vec::with_capacity(block_count);
            for (idx, item) in vals.iter().enumerate() {
                let v = match item {
                    gguf_file::Value::F32(v) => *v,
                    gguf_file::Value::F64(v) => *v as f32,
                    _ => candle_core::bail!("invalid {key}[{idx}]: expected float"),
                };
                if !v.is_finite() {
                    candle_core::bail!("invalid {key}[{idx}]: non-finite value");
                }
                out.push(v);
            }
            Ok(out)
        }
        _ => candle_core::bail!("invalid {key}: expected float or float array"),
    }
}

fn meta_bool(ct: &gguf_file::Content, key: &str) -> Option<bool> {
    match ct.metadata.get(key)? {
        gguf_file::Value::Bool(v) => Some(*v),
        _ => None,
    }
}

fn parse_opt_strict_bool(ct: &gguf_file::Content, key: &str) -> candle_core::Result<bool> {
    match ct.metadata.get(key) {
        None => Ok(false),
        Some(gguf_file::Value::Bool(v)) => Ok(*v),
        Some(_) => candle_core::bail!("invalid {key}: expected bool"),
    }
}

fn validate_ricursive_swa_and_rope(
    ct: &gguf_file::Content,
    block_count: usize,
) -> candle_core::Result<Vec<bool>> {
    let swa_key = "ricursive.attention.sliding_window_pattern";
    let swa_mask = match ct.metadata.get(swa_key) {
        Some(gguf_file::Value::Array(_)) => meta_bool_array_req(ct, swa_key, block_count)?,
        Some(_) => candle_core::bail!("invalid {swa_key}: expected bool array"),
        None => (0..block_count)
            .map(|i| !(i + 1).is_multiple_of(5))
            .collect(),
    };
    if !swa_mask.iter().any(|&b| b) {
        candle_core::bail!("ricursive: no sliding window layer");
    }
    let rope_key = "ricursive.attention.rope_pattern";
    match ct.metadata.get(rope_key) {
        None => {}
        Some(gguf_file::Value::Bool(b)) => {
            if let Some(il) = swa_mask.iter().position(|&swa| swa != *b) {
                candle_core::bail!(
                    "ricursive: layer {il} rope_pattern={b} disagrees with sliding_window_pattern={}",
                    swa_mask[il]
                );
            }
        }
        Some(gguf_file::Value::Array(_)) => {
            let rope_mask = meta_bool_array_req(ct, rope_key, block_count)?;
            for (il, (&rp, &swa)) in rope_mask.iter().zip(swa_mask.iter()).enumerate() {
                if rp != swa {
                    candle_core::bail!(
                        "ricursive: layer {il} rope_pattern={rp} disagrees with sliding_window_pattern={swa}"
                    );
                }
            }
        }
        Some(_) => candle_core::bail!("invalid {rope_key}: expected bool or bool array"),
    }
    Ok(swa_mask)
}

fn validate_ricursive_uniform_tensor(
    ct: &gguf_file::Content,
    block_count: usize,
    suffix: &str,
) -> candle_core::Result<()> {
    let first_present = ct.tensor_infos.contains_key(&format!("blk.0.{suffix}"));
    for il in 1..block_count {
        let present = ct.tensor_infos.contains_key(&format!("blk.{il}.{suffix}"));
        if present != first_present {
            candle_core::bail!(
                "ricursive: {suffix} must be present in all layers or none (layers 0 and {il} differ)"
            );
        }
    }
    Ok(())
}

fn meta_bool_array_req(
    ct: &gguf_file::Content,
    key: &str,
    expected_len: usize,
) -> candle_core::Result<Vec<bool>> {
    meta_bool_array_req_prefix(ct, key, expected_len, expected_len)
}

fn meta_bool_array_req_prefix(
    ct: &gguf_file::Content,
    key: &str,
    keep_len: usize,
    max_len: usize,
) -> candle_core::Result<Vec<bool>> {
    let val = ct
        .metadata
        .get(key)
        .ok_or_else(|| candle_core::Error::Msg(format!("missing required bool array {key}")))?;
    let gguf_file::Value::Array(arr) = val else {
        candle_core::bail!("invalid {key}: expected array");
    };
    if arr.len() != keep_len && arr.len() != max_len {
        if keep_len == max_len {
            candle_core::bail!(
                "invalid {key}: expected {keep_len} values, got {}",
                arr.len()
            );
        }
        candle_core::bail!(
            "invalid {key}: expected {keep_len} or {max_len} values, got {}",
            arr.len()
        );
    }
    let mut out = Vec::with_capacity(keep_len);
    for (idx, item) in arr.iter().take(keep_len).enumerate() {
        let b = match item {
            gguf_file::Value::Bool(v) => *v,
            gguf_file::Value::U8(0)
            | gguf_file::Value::I8(0)
            | gguf_file::Value::U32(0)
            | gguf_file::Value::I32(0) => false,
            gguf_file::Value::U8(1)
            | gguf_file::Value::I8(1)
            | gguf_file::Value::U32(1)
            | gguf_file::Value::I32(1) => true,
            _ => candle_core::bail!("invalid {key}[{idx}]: expected bool or 0/1"),
        };
        out.push(b);
    }
    Ok(out)
}

fn meta_str<'a>(ct: &'a gguf_file::Content, key: &str) -> Option<&'a str> {
    match ct.metadata.get(key)? {
        gguf_file::Value::String(v) => Some(v.as_str()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_chameleon_spec() -> ArchSpec {
        ArchSpec {
            arch: "chameleon".to_owned(),
            block_count: 1,
            embedding_length: 16,
            head_count: 2,
            head_count_kv: 2,
            head_dim: 8,
            rope_dim: 8,
            context_length: 32,
            rms_norm_eps: 1e-5,
            rope_freq_base: 10_000.0,
            rope_freq_base_local: None,
            rope_scaling: RopeScaling::None,
            rope_is_neox: false,
            sliding_window: None,
            sliding_window_pattern: None,
            embed_scale: 1.0,
            attn_scale_div: 8.0,
            attn_scale_override: None,
            residual_scale: 1.0,
            logit_scale: 1.0,
            logit_scale_is_mult: false,
            parallel_residual: false,
            expert_count: 0,
            expert_used_count: 0,
            norm_topk_prob: false,
            expert_gating_func: MoeGatingFunc::Softmax,
            expert_weights_scale: 1.0,
            leading_dense_block_count: 0,
            qk_norm_full_proj: false,
            no_rope_layer_step: None,
            attn_temp_scale: None,
            use_layer_norm: false,
            chunked_attn: false,
            use_post_rope_qk_l2_norm: false,
            use_post_rope_qk_norm: false,
            interleave_moe_layer_step: None,
        }
    }

    #[test]
    fn chameleon_image_token_mask_suppresses_range_4_to_8196() {
        let spec = minimal_chameleon_spec();
        let dev = Device::Cpu;
        let vocab = 8_200usize;
        let base: Vec<f32> = (0..vocab).map(|i| i as f32 * 0.01 - 10.0).collect();

        let logits_1d = Tensor::from_vec(base.clone(), vocab, &dev)
            .unwrap_or_else(|e| panic!("tensor 1d: {e}"));
        let masked_1d = apply_chameleon_image_token_mask(&spec, logits_1d)
            .unwrap_or_else(|e| panic!("mask 1d: {e}"))
            .to_vec1::<f32>()
            .unwrap_or_else(|e| panic!("vec 1d: {e}"));
        assert_eq!(masked_1d.len(), vocab);
        for (idx, &v) in masked_1d.iter().enumerate() {
            if (4..8_196).contains(&idx) {
                assert_eq!(v, -f32::MAX, "1d idx={idx} not suppressed");
            } else {
                assert_eq!(v, base[idx], "1d idx={idx} unexpectedly modified");
            }
        }

        let mut base_2d = base.clone();
        base_2d.extend(base.iter().map(|v| v + 3.0));
        let logits_2d = Tensor::from_vec(base_2d.clone(), (2, vocab), &dev)
            .unwrap_or_else(|e| panic!("tensor 2d: {e}"));
        let masked_2d = apply_chameleon_image_token_mask(&spec, logits_2d)
            .unwrap_or_else(|e| panic!("mask 2d: {e}"))
            .to_vec2::<f32>()
            .unwrap_or_else(|e| panic!("vec 2d: {e}"));
        for row in 0..2 {
            for idx in [0, 3, 4, 100, 8_195, 8_196, 8_199] {
                let got = masked_2d[row][idx];
                if (4..8_196).contains(&idx) {
                    assert_eq!(got, -f32::MAX, "2d row={row} idx={idx}");
                } else {
                    assert_eq!(got, base_2d[row * vocab + idx], "2d row={row} idx={idx}");
                }
            }
        }

        let small = Tensor::from_vec(vec![1.0_f32; 16], 16, &dev)
            .unwrap_or_else(|e| panic!("small tensor: {e}"));
        let unmasked = apply_chameleon_image_token_mask(&spec, small)
            .unwrap_or_else(|e| panic!("unmasked: {e}"))
            .to_vec1::<f32>()
            .unwrap_or_else(|e| panic!("unmasked vec: {e}"));
        assert!(unmasked.iter().all(|&v| v == 1.0));
    }
}
