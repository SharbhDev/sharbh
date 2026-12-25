#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Two-slot volatile KV-cache arena for the native pure-Rust GQA decoder.
//!
//! Preallocates per-layer `[1, n_kv_head, capacity, head_dim]` tensors (`F16` on Metal, `F32` on
//! CPU) updated in place via `Tensor::slice_set` to eliminate per-token `Tensor::cat` copies.
//! Provides `O(1)` longest-common-prefix truncation and `Slot 0` / `Slot 1` isolation between
//! `EditPredict` and foreground intents.

use crate::{KvResidencyStats, ModelIntent};
use candle_core::{DType, Device, Tensor};

/// Slot reserved for low-latency `EditPredict` completions (`<= 2K` context).
pub const SLOT_EDIT_PREDICT: usize = 0;

/// Slot reserved for foreground intents (`Quick`, `Standard`, `LocalPrivate`, `Verify`).
pub const SLOT_FOREGROUND: usize = 1;

/// Maximum token capacity for `Slot 0` (`EditPredict`).
pub const SLOT_EDIT_MAX_TOKENS: usize = 2_048;

/// Default foreground token capacity when budget permits.
pub const SLOT_FG_DEFAULT_MAX_TOKENS: usize = 8_192;

/// Hard upper bound for `Slot 1` foreground capacity.
pub const SLOT_FG_MAX_CAP_TOKENS: usize = 14_336;

/// Hard upper bound on transformer layers allowed in a single KV slot.
pub const MAX_KV_LAYERS: usize = 256;

/// Hard safety cap on bytes allocated by a single KV slot (`16 GiB`).
pub const MAX_KV_SLOT_BYTES: u64 = 16 * 1024 * 1024 * 1024;

const INITIAL_SLOT_CAPACITY: usize = 512;
const OVERHEAD_RESERVE_BYTES: u64 = 256 * 1024 * 1024;
const MOE_OVERHEAD_RESERVE_BYTES: u64 = 512 * 1024 * 1024;
const MIN_SLOT_TOKENS: usize = 512;

/// KV-cache element quantization mode for the native GQA arena.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KvQuant {
    /// Native compute dtype (`F16` on Metal, `F32` on CPU).
    #[default]
    Uncompressed,
    /// Symmetric per-head-token 8-bit quantization (`U8` shifted by `+128` plus per-token scale).
    Q8_0,
    /// Symmetric per-head-token 4-bit nibble-packed quantization (two 4-bit lanes per `U8` plus per-token scale).
    Q4_0,
}

impl KvQuant {
    /// Parses a KV quantization mode string (`q8_0`/`q8` or `q4_0`/`q4`; anything else selects `Uncompressed`).
    pub fn parse_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "q8_0" | "q8" => Self::Q8_0,
            "q4_0" | "q4" => Self::Q4_0,
            _ => Self::Uncompressed,
        }
    }
}

/// Selects KV quantization mode from `SRX_LLM_LOCAL_KV_QUANT` (defaults to `Uncompressed`).
pub fn parse_kv_quant_env() -> KvQuant {
    std::env::var("SRX_LLM_LOCAL_KV_QUANT")
        .map(|v| KvQuant::parse_str(&v))
        .unwrap_or(KvQuant::Uncompressed)
}

fn bytes_per_token(
    n_layers: usize,
    n_kv_head: usize,
    head_dim: usize,
    kv_dtype: DType,
    quant: KvQuant,
) -> Option<u64> {
    let effective_quant = if quant == KvQuant::Q4_0 && !head_dim.is_multiple_of(2) {
        KvQuant::Q8_0
    } else {
        quant
    };
    let per_vec_bytes: u64 = match effective_quant {
        KvQuant::Uncompressed => (head_dim as u64).checked_mul(kv_dtype.size_in_bytes() as u64)?,
        KvQuant::Q8_0 => (head_dim as u64).checked_add(kv_dtype.size_in_bytes() as u64)?,
        KvQuant::Q4_0 => ((head_dim / 2) as u64).checked_add(kv_dtype.size_in_bytes() as u64)?,
    };
    (2u64)
        .checked_mul(n_layers as u64)?
        .checked_mul(n_kv_head as u64)?
        .checked_mul(per_vec_bytes)
}

fn quantize_q8_0(t: &Tensor, scale_dtype: DType) -> candle_core::Result<(Tensor, Tensor)> {
    let t_f32 = if t.dtype() == DType::F32 {
        t.clone()
    } else {
        t.to_dtype(DType::F32)?
    };
    let min_scale = if scale_dtype == DType::F16 {
        6.5e-5f32
    } else {
        1e-8f32
    };
    let abs_max = t_f32.abs()?.max_keepdim(3)?;
    let scale_f32 = (abs_max / 127.0)?.clamp(min_scale, f32::MAX)?;
    let q_u8 = (t_f32
        .broadcast_div(&scale_f32)?
        .round()?
        .clamp(-127.0f32, 127.0f32)?
        + 128.0)?
        .to_dtype(DType::U8)?
        .contiguous()?;
    let scale = if scale_dtype == DType::F32 {
        scale_f32.contiguous()?
    } else {
        scale_f32.to_dtype(scale_dtype)?.contiguous()?
    };
    Ok((q_u8, scale))
}

fn dequantize_q8_0(q_u8: &Tensor, scale: &Tensor, out_dtype: DType) -> candle_core::Result<Tensor> {
    let centered = (q_u8.to_dtype(out_dtype)? - 128.0)?;
    centered.broadcast_mul(scale)
}

fn quantize_q4_0(t: &Tensor, scale_dtype: DType) -> candle_core::Result<(Tensor, Tensor)> {
    let t_f32 = if t.dtype() == DType::F32 {
        t.clone()
    } else {
        t.to_dtype(DType::F32)?
    };
    let (b, h, s, d) = t_f32.dims4()?;
    if !d.is_multiple_of(2) {
        candle_core::bail!("q4_0 kv requires even head_dim, got {d}");
    }
    let half_d = d / 2;
    let min_scale = if scale_dtype == DType::F16 {
        6.5e-5f32
    } else {
        1e-8f32
    };
    let abs_max = t_f32.abs()?.max_keepdim(3)?;
    let scale_f32 = (abs_max / 7.0)?.clamp(min_scale, f32::MAX)?;
    let q_f32 = (t_f32
        .broadcast_div(&scale_f32)?
        .round()?
        .clamp(-7.0f32, 7.0f32)?
        + 8.0)?;
    let pairs = q_f32.reshape((b, h, s, half_d, 2))?;
    let lo = pairs.narrow(4, 0, 1)?.squeeze(4)?;
    let hi = pairs.narrow(4, 1, 1)?.squeeze(4)?;
    let packed_u8 = ((hi * 16.0)? + lo)?.to_dtype(DType::U8)?.contiguous()?;
    let scale = if scale_dtype == DType::F32 {
        scale_f32.contiguous()?
    } else {
        scale_f32.to_dtype(scale_dtype)?.contiguous()?
    };
    Ok((packed_u8, scale))
}

fn dequantize_q4_0(
    packed_u8: &Tensor,
    scale: &Tensor,
    out_dtype: DType,
) -> candle_core::Result<Tensor> {
    let (b, h, s, half_d) = packed_u8.dims4()?;
    let p_f32 = packed_u8.to_dtype(DType::F32)?;
    let hi = (p_f32.clone() / 16.0)?.floor()?;
    let lo = (p_f32 - (&hi * 16.0)?)?;
    let pairs = Tensor::cat(&[&lo.unsqueeze(4)?, &hi.unsqueeze(4)?], 4)?;
    let q_f32 = pairs.reshape((b, h, s, half_d * 2))?;
    let centered = (q_f32 - 8.0)?;
    let centered_out = if out_dtype == DType::F32 {
        centered
    } else {
        centered.to_dtype(out_dtype)?
    };
    centered_out.broadcast_mul(scale)
}

/// Computes a memory-bounded `Slot 1` maximum token count from model geometry and host budget.
pub fn compute_slot1_max_tokens(
    n_layers: usize,
    n_kv_head: usize,
    head_dim: usize,
    kv_dtype: DType,
    weight_bytes: u64,
    budget_bytes: u64,
    model_context_length: usize,
) -> usize {
    compute_slot1_max_tokens_with_quant(
        n_layers,
        n_kv_head,
        head_dim,
        kv_dtype,
        KvQuant::Uncompressed,
        weight_bytes,
        budget_bytes,
        model_context_length,
    )
}

/// Computes a memory-bounded `Slot 1` maximum token count accounting for [`KvQuant`].
#[allow(clippy::too_many_arguments)]
pub fn compute_slot1_max_tokens_with_quant(
    n_layers: usize,
    n_kv_head: usize,
    head_dim: usize,
    kv_dtype: DType,
    quant: KvQuant,
    weight_bytes: u64,
    budget_bytes: u64,
    model_context_length: usize,
) -> usize {
    compute_slot1_max_tokens_for_model(
        n_layers,
        n_kv_head,
        head_dim,
        kv_dtype,
        quant,
        weight_bytes,
        budget_bytes,
        model_context_length,
        false,
    )
}

/// Computes a memory-bounded `Slot 1` maximum token count for dense (`256 MiB`) or MoE (`512 MiB`) models.
#[allow(clippy::too_many_arguments)]
pub fn compute_slot1_max_tokens_for_model(
    n_layers: usize,
    n_kv_head: usize,
    head_dim: usize,
    kv_dtype: DType,
    quant: KvQuant,
    weight_bytes: u64,
    budget_bytes: u64,
    model_context_length: usize,
    is_moe: bool,
) -> usize {
    let model_ctx = model_context_length.max(1);
    let hard_cap = model_ctx.min(SLOT_FG_MAX_CAP_TOKENS);
    let min_tokens = MIN_SLOT_TOKENS.min(hard_cap);

    let Some(bytes_per_tok) = bytes_per_token(n_layers, n_kv_head, head_dim, kv_dtype, quant)
    else {
        return SLOT_FG_DEFAULT_MAX_TOKENS.min(hard_cap);
    };
    if bytes_per_tok == 0 {
        return SLOT_FG_DEFAULT_MAX_TOKENS.min(hard_cap);
    }

    let overhead = if is_moe {
        MOE_OVERHEAD_RESERVE_BYTES
    } else {
        OVERHEAD_RESERVE_BYTES
    };
    let slot0_tokens = SLOT_EDIT_MAX_TOKENS.min(model_ctx) as u64;
    let slot0_bytes = slot0_tokens.saturating_mul(bytes_per_tok);
    let reserved = weight_bytes
        .saturating_add(overhead)
        .saturating_add(slot0_bytes);
    let remaining = budget_bytes.saturating_sub(reserved);
    let fit_tokens = usize::try_from(remaining / bytes_per_tok).unwrap_or(hard_cap);
    fit_tokens.clamp(min_tokens, hard_cap)
}

#[derive(Debug)]
struct LayerKv {
    k: Tensor,
    v: Tensor,
    k_scale: Option<Tensor>,
    v_scale: Option<Tensor>,
}

/// One preallocated, volatile per-layer KV-cache slot paired with its committed token prefix.
#[derive(Debug)]
pub struct KvSlot {
    n_layers: usize,
    n_kv_head: usize,
    head_dim: usize,
    max_tokens: usize,
    capacity: usize,
    valid_len: usize,
    dtype: DType,
    quant: KvQuant,
    device: Device,
    layers: Vec<LayerKv>,
    tokens: Vec<u32>,
}

impl KvSlot {
    /// Creates an empty uncompressed slot with lazy buffer allocation capped at `max_tokens`.
    pub fn new(
        n_layers: usize,
        n_kv_head: usize,
        head_dim: usize,
        max_tokens: usize,
        dtype: DType,
        device: Device,
    ) -> Self {
        Self::new_with_quant(
            n_layers,
            n_kv_head,
            head_dim,
            max_tokens,
            dtype,
            KvQuant::Uncompressed,
            device,
        )
    }

    /// Creates an empty slot with lazy buffer allocation and explicit [`KvQuant`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_quant(
        n_layers: usize,
        n_kv_head: usize,
        head_dim: usize,
        max_tokens: usize,
        dtype: DType,
        quant: KvQuant,
        device: Device,
    ) -> Self {
        let quant = if quant == KvQuant::Q4_0 && !head_dim.is_multiple_of(2) {
            KvQuant::Q8_0
        } else {
            quant
        };
        Self {
            n_layers,
            n_kv_head,
            head_dim,
            max_tokens: max_tokens.max(1),
            capacity: 0,
            valid_len: 0,
            dtype,
            quant,
            device,
            layers: Vec::new(),
            tokens: Vec::new(),
        }
    }

    /// Ensures backing layer buffers can hold at least `needed_len` tokens.
    pub fn ensure_capacity(&mut self, needed_len: usize) -> candle_core::Result<()> {
        if self.n_layers == 0 || self.n_layers > MAX_KV_LAYERS {
            candle_core::bail!(
                "kv n_layers {} out of bounds (1..={MAX_KV_LAYERS})",
                self.n_layers
            );
        }
        if self.n_kv_head == 0 || self.head_dim == 0 {
            candle_core::bail!(
                "kv geometry must be positive (n_kv_head={}, head_dim={})",
                self.n_kv_head,
                self.head_dim
            );
        }
        if needed_len > self.max_tokens {
            candle_core::bail!(
                "kv length {needed_len} exceeds slot max {}",
                self.max_tokens
            );
        }
        if needed_len == 0 {
            return Ok(());
        }
        if needed_len <= self.capacity && !self.layers.is_empty() {
            return Ok(());
        }

        let target = needed_len.max(INITIAL_SLOT_CAPACITY.min(self.max_tokens));
        let new_cap = target
            .checked_next_power_of_two()
            .unwrap_or(self.max_tokens)
            .min(self.max_tokens)
            .max(needed_len);

        let total_bytes = bytes_per_token(
            self.n_layers,
            self.n_kv_head,
            self.head_dim,
            self.dtype,
            self.quant,
        )
        .and_then(|v| v.checked_mul(new_cap as u64))
        .ok_or_else(|| candle_core::Error::Msg("kv allocation size overflow".to_owned()))?;
        if total_bytes > MAX_KV_SLOT_BYTES {
            candle_core::bail!(
                "kv allocation {total_bytes} bytes exceeds safety cap {MAX_KV_SLOT_BYTES}"
            );
        }

        let mut next_layers = Vec::with_capacity(self.n_layers);
        for layer_idx in 0..self.n_layers {
            let (k, v, k_scale, v_scale) = match self.quant {
                KvQuant::Uncompressed => (
                    Tensor::zeros(
                        (1, self.n_kv_head, new_cap, self.head_dim),
                        self.dtype,
                        &self.device,
                    )?,
                    Tensor::zeros(
                        (1, self.n_kv_head, new_cap, self.head_dim),
                        self.dtype,
                        &self.device,
                    )?,
                    None,
                    None,
                ),
                KvQuant::Q8_0 => (
                    Tensor::zeros(
                        (1, self.n_kv_head, new_cap, self.head_dim),
                        DType::U8,
                        &self.device,
                    )?,
                    Tensor::zeros(
                        (1, self.n_kv_head, new_cap, self.head_dim),
                        DType::U8,
                        &self.device,
                    )?,
                    Some(Tensor::zeros(
                        (1, self.n_kv_head, new_cap, 1),
                        self.dtype,
                        &self.device,
                    )?),
                    Some(Tensor::zeros(
                        (1, self.n_kv_head, new_cap, 1),
                        self.dtype,
                        &self.device,
                    )?),
                ),
                KvQuant::Q4_0 => (
                    Tensor::zeros(
                        (1, self.n_kv_head, new_cap, self.head_dim / 2),
                        DType::U8,
                        &self.device,
                    )?,
                    Tensor::zeros(
                        (1, self.n_kv_head, new_cap, self.head_dim / 2),
                        DType::U8,
                        &self.device,
                    )?,
                    Some(Tensor::zeros(
                        (1, self.n_kv_head, new_cap, 1),
                        self.dtype,
                        &self.device,
                    )?),
                    Some(Tensor::zeros(
                        (1, self.n_kv_head, new_cap, 1),
                        self.dtype,
                        &self.device,
                    )?),
                ),
            };
            if self.valid_len > 0
                && let Some(old) = self.layers.get(layer_idx)
            {
                let old_k = old.k.narrow(2, 0, self.valid_len)?.contiguous()?;
                let old_v = old.v.narrow(2, 0, self.valid_len)?.contiguous()?;
                k.slice_set(&old_k, 2, 0)?;
                v.slice_set(&old_v, 2, 0)?;
                if let (Some(new_ks), Some(old_ks)) = (&k_scale, &old.k_scale) {
                    let s = old_ks.narrow(2, 0, self.valid_len)?.contiguous()?;
                    new_ks.slice_set(&s, 2, 0)?;
                }
                if let (Some(new_vs), Some(old_vs)) = (&v_scale, &old.v_scale) {
                    let s = old_vs.narrow(2, 0, self.valid_len)?.contiguous()?;
                    new_vs.slice_set(&s, 2, 0)?;
                }
            }
            next_layers.push(LayerKv {
                k,
                v,
                k_scale,
                v_scale,
            });
        }
        self.layers = next_layers;
        self.capacity = new_cap;
        Ok(())
    }

    /// Writes `k` and `v` at `offset` in place and returns views covering `[0..offset + seq_len]`.
    pub fn append_layer(
        &mut self,
        layer_idx: usize,
        k: &Tensor,
        v: &Tensor,
        offset: usize,
    ) -> candle_core::Result<(Tensor, Tensor)> {
        self.append_layer_window(layer_idx, k, v, offset, 0)
    }

    /// Writes `k` and `v` at `offset` and returns views over `[view_start..offset + seq_len]`.
    ///
    /// Narrows quantized buffers before dequantizing so out-of-window prefix tokens are skipped.
    pub fn append_layer_window(
        &mut self,
        layer_idx: usize,
        k: &Tensor,
        v: &Tensor,
        offset: usize,
        view_start: usize,
    ) -> candle_core::Result<(Tensor, Tensor)> {
        if k.dtype() != self.dtype || v.dtype() != self.dtype {
            candle_core::bail!(
                "kv dtype mismatch: expected {:?}, got k={:?} v={:?}",
                self.dtype,
                k.dtype(),
                v.dtype()
            );
        }
        let (kb, kh, k_seq, kd) = k.dims4()?;
        let (vb, vh, v_seq, vd) = v.dims4()?;
        if kb != 1
            || vb != 1
            || kh != self.n_kv_head
            || vh != self.n_kv_head
            || kd != self.head_dim
            || vd != self.head_dim
            || k_seq == 0
            || k_seq != v_seq
        {
            candle_core::bail!(
                "kv tensor shape mismatch: expected (1, {}, >0, {}), got k=({kb}, {kh}, {k_seq}, {kd}) v=({vb}, {vh}, {v_seq}, {vd})",
                self.n_kv_head,
                self.head_dim
            );
        }
        let end = offset
            .checked_add(k_seq)
            .ok_or_else(|| candle_core::Error::Msg("kv offset overflow".to_owned()))?;
        if end > self.capacity {
            candle_core::bail!(
                "kv write end {end} exceeds allocated capacity {}",
                self.capacity
            );
        }
        if view_start > end {
            candle_core::bail!("kv view_start {view_start} exceeds write end {end}");
        }
        let view_len = end - view_start;
        let Some(layer) = self.layers.get(layer_idx) else {
            candle_core::bail!("kv layer index {layer_idx} out of range");
        };
        match self.quant {
            KvQuant::Uncompressed => {
                let k_src = k.contiguous()?;
                let v_src = v.contiguous()?;
                layer.k.slice_set(&k_src, 2, offset)?;
                layer.v.slice_set(&v_src, 2, offset)?;
                let k_view = layer.k.narrow(2, view_start, view_len)?;
                let v_view = layer.v.narrow(2, view_start, view_len)?;
                Ok((k_view, v_view))
            }
            KvQuant::Q8_0 => {
                let (Some(k_scale_buf), Some(v_scale_buf)) = (&layer.k_scale, &layer.v_scale)
                else {
                    candle_core::bail!("q8_0 kv layer {layer_idx} missing scale buffer");
                };
                let (q_k, s_k) = quantize_q8_0(k, self.dtype)?;
                let (q_v, s_v) = quantize_q8_0(v, self.dtype)?;
                layer.k.slice_set(&q_k, 2, offset)?;
                layer.v.slice_set(&q_v, 2, offset)?;
                k_scale_buf.slice_set(&s_k, 2, offset)?;
                v_scale_buf.slice_set(&s_v, 2, offset)?;
                let k_q_view = layer.k.narrow(2, view_start, view_len)?;
                let v_q_view = layer.v.narrow(2, view_start, view_len)?;
                let k_s_view = k_scale_buf.narrow(2, view_start, view_len)?;
                let v_s_view = v_scale_buf.narrow(2, view_start, view_len)?;
                Ok((
                    dequantize_q8_0(&k_q_view, &k_s_view, self.dtype)?,
                    dequantize_q8_0(&v_q_view, &v_s_view, self.dtype)?,
                ))
            }
            KvQuant::Q4_0 => {
                let (Some(k_scale_buf), Some(v_scale_buf)) = (&layer.k_scale, &layer.v_scale)
                else {
                    candle_core::bail!("q4_0 kv layer {layer_idx} missing scale buffer");
                };
                let (q_k, s_k) = quantize_q4_0(k, self.dtype)?;
                let (q_v, s_v) = quantize_q4_0(v, self.dtype)?;
                layer.k.slice_set(&q_k, 2, offset)?;
                layer.v.slice_set(&q_v, 2, offset)?;
                k_scale_buf.slice_set(&s_k, 2, offset)?;
                v_scale_buf.slice_set(&s_v, 2, offset)?;
                let k_q_view = layer.k.narrow(2, view_start, view_len)?;
                let v_q_view = layer.v.narrow(2, view_start, view_len)?;
                let k_s_view = k_scale_buf.narrow(2, view_start, view_len)?;
                let v_s_view = v_scale_buf.narrow(2, view_start, view_len)?;
                Ok((
                    dequantize_q4_0(&k_q_view, &k_s_view, self.dtype)?,
                    dequantize_q4_0(&v_q_view, &v_s_view, self.dtype)?,
                ))
            }
        }
    }

    /// Atomically updates the committed logical token prefix after all layers finish forward.
    pub fn commit_tokens(&mut self, new_tokens: &[u32], expected_offset: usize) {
        let limit = self.capacity.min(self.max_tokens);
        let keep = expected_offset.min(self.tokens.len()).min(limit);
        self.tokens.truncate(keep);
        let avail = limit.saturating_sub(keep);
        self.tokens
            .extend_from_slice(&new_tokens[..new_tokens.len().min(avail)]);
        self.valid_len = self.tokens.len();
    }

    /// Advances committed KV length for intermediate pipeline stages without token IDs.
    pub fn commit_hidden_positions(&mut self, seq_len: usize, expected_offset: usize) {
        let limit = self.capacity.min(self.max_tokens);
        let keep = expected_offset.min(self.valid_len).min(limit);
        self.tokens.truncate(keep.min(self.tokens.len()));
        self.valid_len = keep.saturating_add(seq_len).min(limit);
    }

    /// Returns the length of the leading token prefix matching `prompt_ids`.
    pub fn longest_common_prefix(&self, prompt_ids: &[u32]) -> usize {
        self.tokens
            .iter()
            .zip(prompt_ids.iter())
            .take_while(|(a, b)| a == b)
            .count()
    }

    /// Rewinds the logical prefix length in `O(1)` without releasing preallocated buffers.
    pub fn truncate(&mut self, new_len: usize) {
        let clamped = new_len.min(self.valid_len);
        self.valid_len = clamped;
        self.tokens.truncate(clamped);
    }

    /// Releases all backing KV buffers and clears the committed token prefix.
    pub fn clear(&mut self) {
        self.layers.clear();
        self.capacity = 0;
        self.valid_len = 0;
        self.tokens.clear();
    }

    /// Returns total allocated tensor bytes across all layers in this slot.
    pub fn allocated_bytes(&self) -> u64 {
        if self.layers.is_empty() || self.capacity == 0 {
            return 0;
        }
        bytes_per_token(
            self.layers.len(),
            self.n_kv_head,
            self.head_dim,
            self.dtype,
            self.quant,
        )
        .unwrap_or(0)
        .saturating_mul(self.capacity as u64)
    }

    /// Returns the committed valid token count.
    pub fn valid_len(&self) -> usize {
        self.valid_len
    }

    /// Returns the configured hard maximum token capacity.
    pub fn max_tokens(&self) -> usize {
        self.max_tokens
    }

    /// Returns the element storage dtype (`F16` on Metal, `F32` on CPU).
    pub fn dtype(&self) -> DType {
        self.dtype
    }

    /// Returns the configured layer count.
    pub fn n_layers(&self) -> usize {
        self.n_layers
    }

    /// Returns the configured KV head count.
    pub fn n_kv_head(&self) -> usize {
        self.n_kv_head
    }

    /// Returns the configured per-head dimension.
    pub fn head_dim(&self) -> usize {
        self.head_dim
    }

    /// Returns the configured quantization mode.
    pub fn quant(&self) -> KvQuant {
        self.quant
    }

    /// Returns the telemetry label for this slot's KV element dtype.
    pub fn quant_label(&self) -> &'static str {
        match self.quant {
            KvQuant::Q8_0 => return "Q8_0",
            KvQuant::Q4_0 => return "Q4_0",
            KvQuant::Uncompressed => {}
        }
        match self.dtype {
            DType::F16 => "F16",
            DType::BF16 => "BF16",
            _ => "F32",
        }
    }
}

/// Two-slot KV-cache arena isolating `EditPredict` (`Slot 0`) from foreground intents (`Slot 1`).
#[derive(Debug)]
pub struct KvArena {
    slots: [KvSlot; 2],
    last_active_slot: usize,
}

impl KvArena {
    /// Creates a new uncompressed two-slot KV arena sized for `slot0_max_tokens` and `slot1_max_tokens`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        n_layers: usize,
        n_kv_head: usize,
        head_dim: usize,
        slot0_max_tokens: usize,
        slot1_max_tokens: usize,
        dtype: DType,
        device: Device,
    ) -> Self {
        Self::new_with_quant(
            n_layers,
            n_kv_head,
            head_dim,
            slot0_max_tokens,
            slot1_max_tokens,
            dtype,
            KvQuant::Uncompressed,
            device,
        )
    }

    /// Creates a new two-slot KV arena with explicit [`KvQuant`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_quant(
        n_layers: usize,
        n_kv_head: usize,
        head_dim: usize,
        slot0_max_tokens: usize,
        slot1_max_tokens: usize,
        dtype: DType,
        quant: KvQuant,
        device: Device,
    ) -> Self {
        let slot0 = KvSlot::new_with_quant(
            n_layers,
            n_kv_head,
            head_dim,
            slot0_max_tokens,
            dtype,
            quant,
            device.clone(),
        );
        let slot1 = KvSlot::new_with_quant(
            n_layers,
            n_kv_head,
            head_dim,
            slot1_max_tokens,
            dtype,
            quant,
            device,
        );
        Self {
            slots: [slot0, slot1],
            last_active_slot: SLOT_FOREGROUND,
        }
    }

    /// Maps an inference intent to its dedicated KV slot.
    pub const fn slot_for_intent(intent: ModelIntent) -> usize {
        match intent {
            ModelIntent::EditPredict => SLOT_EDIT_PREDICT,
            _ => SLOT_FOREGROUND,
        }
    }

    /// Creates an isolated lazy ephemeral slot matching this arena's geometry, dtype, and quant.
    pub fn new_ephemeral_slot(&self, max_tokens: usize) -> KvSlot {
        let proto = &self.slots[SLOT_FOREGROUND];
        KvSlot::new_with_quant(
            proto.n_layers,
            proto.n_kv_head,
            proto.head_dim,
            max_tokens,
            proto.dtype,
            proto.quant,
            proto.device.clone(),
        )
    }

    /// Returns a mutable reference to `slot_id` and records it as the last active slot.
    pub fn slot_mut(&mut self, slot_id: usize) -> &mut KvSlot {
        let clamped = if slot_id == SLOT_EDIT_PREDICT {
            SLOT_EDIT_PREDICT
        } else {
            SLOT_FOREGROUND
        };
        self.last_active_slot = clamped;
        &mut self.slots[clamped]
    }

    /// Clears one slot and releases its backing buffers.
    pub fn clear_slot(&mut self, slot_id: usize) {
        let clamped = if slot_id == SLOT_EDIT_PREDICT {
            SLOT_EDIT_PREDICT
        } else {
            SLOT_FOREGROUND
        };
        self.slots[clamped].clear();
    }

    /// Clears both slots and releases all backing KV buffers.
    pub fn clear_all(&mut self) {
        self.slots[0].clear();
        self.slots[1].clear();
    }

    /// Returns aggregate KV residency telemetry across both slots.
    pub fn stats(&self) -> KvResidencyStats {
        let bytes = self.slots[0]
            .allocated_bytes()
            .saturating_add(self.slots[1].allocated_bytes());
        KvResidencyStats {
            kv_cache_bytes: bytes,
            kv_quant: self.slots[self.last_active_slot].quant_label().to_owned(),
            slot_id: self.last_active_slot as u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        KvArena, KvSlot, SLOT_EDIT_MAX_TOKENS, SLOT_EDIT_PREDICT, SLOT_FG_MAX_CAP_TOKENS,
        SLOT_FOREGROUND, compute_slot1_max_tokens,
    };
    use crate::ModelIntent;
    use candle_core::{DType, Device, Tensor};

    #[test]
    fn compute_slot1_bounds_qwen3_4b_under_active_build_budget() {
        // Qwen3-4B: 36 layers, 8 kv heads, 128 head_dim, F16 = 147,456 bytes/token.
        // Under 4.5 GiB active-build cap with 2.4 GiB weights, Slot 1 must stay bounded.
        let budget = (4_500u64) * 1024 * 1024;
        let weights = (2_450u64) * 1024 * 1024;
        let slot1 = compute_slot1_max_tokens(36, 8, 128, DType::F16, weights, budget, 32_768);
        assert!(slot1 < SLOT_FG_MAX_CAP_TOKENS, "got {slot1}");
        let total_kv_bytes = (SLOT_EDIT_MAX_TOKENS + slot1) as u64 * (2 * 36 * 8 * 128 * 2);
        assert!(
            weights + total_kv_bytes + 256 * 1024 * 1024 <= budget,
            "exceeded budget: weights={weights} kv={total_kv_bytes} budget={budget}"
        );

        // Qwen2.5-3B: 36 layers, 2 kv heads, 128 head_dim, F16 = 36,864 bytes/token.
        let qwen2_slot1 =
            compute_slot1_max_tokens(36, 2, 128, DType::F16, 2_000 * 1024 * 1024, budget, 32_768);
        assert_eq!(qwen2_slot1, SLOT_FG_MAX_CAP_TOKENS);
    }

    #[test]
    fn kv_slot_growth_lcp_truncate_and_clear() {
        let dev = Device::Cpu;
        let mut slot = KvSlot::new(1, 2, 4, 1_024, DType::F32, dev.clone());
        assert_eq!(slot.allocated_bytes(), 0);

        assert!(slot.ensure_capacity(3).is_ok());
        let initial_bytes = slot.allocated_bytes();
        assert!(initial_bytes > 0);

        let k1 = Tensor::ones((1, 2, 3, 4), DType::F32, &dev).unwrap_or_else(|e| panic!("k1: {e}"));
        let v1 = Tensor::ones((1, 2, 3, 4), DType::F32, &dev).unwrap_or_else(|e| panic!("v1: {e}"));
        let (kv, vv) = slot
            .append_layer(0, &k1, &v1, 0)
            .unwrap_or_else(|e| panic!("append: {e}"));
        assert_eq!(kv.dims(), &[1, 2, 3, 4]);
        assert_eq!(vv.dims(), &[1, 2, 3, 4]);
        slot.commit_tokens(&[10, 20, 30], 0);
        assert_eq!(slot.valid_len(), 3);
        assert_eq!(slot.longest_common_prefix(&[10, 20, 99]), 2);

        // Geometric growth preserves previously committed prefix tokens.
        assert!(slot.ensure_capacity(600).is_ok());
        assert!(slot.allocated_bytes() > initial_bytes);
        assert_eq!(slot.longest_common_prefix(&[10, 20, 30, 40]), 3);

        // O(1) truncate rewinds logical length without freeing buffers.
        let bytes_before_trunc = slot.allocated_bytes();
        slot.truncate(2);
        assert_eq!(slot.valid_len(), 2);
        assert_eq!(slot.allocated_bytes(), bytes_before_trunc);
        assert_eq!(slot.longest_common_prefix(&[10, 20, 30]), 2);

        // Over-limit request fails cleanly.
        assert!(slot.ensure_capacity(1_025).is_err());

        // Clear releases all tensor allocations.
        slot.clear();
        assert_eq!(slot.valid_len(), 0);
        assert_eq!(slot.allocated_bytes(), 0);
    }

    #[test]
    fn kv_arena_isolates_edit_predict_and_foreground_slots() {
        let mut arena = KvArena::new(1, 1, 4, 256, 512, DType::F32, Device::Cpu);
        assert_eq!(
            KvArena::slot_for_intent(ModelIntent::EditPredict),
            SLOT_EDIT_PREDICT
        );
        assert_eq!(
            KvArena::slot_for_intent(ModelIntent::Quick),
            SLOT_FOREGROUND
        );

        let fg = arena.slot_mut(SLOT_FOREGROUND);
        assert!(fg.ensure_capacity(4).is_ok());
        fg.commit_tokens(&[1, 2, 3, 4], 0);

        let edit = arena.slot_mut(SLOT_EDIT_PREDICT);
        assert!(edit.ensure_capacity(2).is_ok());
        edit.commit_tokens(&[9, 8], 0);

        // Foreground slot remains intact after EditPredict runs in Slot 0.
        assert_eq!(arena.slot_mut(SLOT_FOREGROUND).valid_len(), 4);
        assert_eq!(arena.slot_mut(SLOT_EDIT_PREDICT).valid_len(), 2);
        assert!(arena.stats().kv_cache_bytes > 0);

        arena.clear_all();
        assert_eq!(arena.stats().kv_cache_bytes, 0);
    }

    #[test]
    fn compute_slot1_moe_reserves_512_mib_overhead() {
        let budget = (4_500u64) * 1024 * 1024;
        let weights = (2_450u64) * 1024 * 1024;
        let dense = super::compute_slot1_max_tokens_for_model(
            36,
            8,
            128,
            DType::F16,
            super::KvQuant::Uncompressed,
            weights,
            budget,
            32_768,
            false,
        );
        let moe = super::compute_slot1_max_tokens_for_model(
            36,
            8,
            128,
            DType::F16,
            super::KvQuant::Uncompressed,
            weights,
            budget,
            32_768,
            true,
        );
        let bytes_per_tok =
            super::bytes_per_token(36, 8, 128, DType::F16, super::KvQuant::Uncompressed)
                .unwrap_or_else(|| panic!("bytes_per_token overflow"));
        let expected_delta = ((super::MOE_OVERHEAD_RESERVE_BYTES - super::OVERHEAD_RESERVE_BYTES)
            / bytes_per_tok) as usize;
        assert!(moe < dense, "expected moe ({moe}) < dense ({dense})");
        assert!(
            dense - moe >= expected_delta && dense - moe <= expected_delta + 1,
            "expected delta in [{expected_delta}, {}], got {}",
            expected_delta + 1,
            dense - moe
        );
    }

    #[test]
    fn compute_slot1_q8_0_nearly_doubles_qwen3_4b_context_budget() {
        let budget = (4_500u64) * 1024 * 1024;
        let weights = (2_450u64) * 1024 * 1024;
        let uncompressed =
            compute_slot1_max_tokens(36, 8, 128, DType::F16, weights, budget, 32_768);
        let q8 = super::compute_slot1_max_tokens_with_quant(
            36,
            8,
            128,
            DType::F16,
            super::KvQuant::Q8_0,
            weights,
            budget,
            32_768,
        );
        assert!(uncompressed < SLOT_FG_MAX_CAP_TOKENS);
        assert_eq!(q8, SLOT_FG_MAX_CAP_TOKENS);
        let f32_unc = super::bytes_per_token(36, 8, 128, DType::F32, super::KvQuant::Uncompressed)
            .unwrap_or_else(|| panic!("f32_unc overflow"));
        let f32_q8 = super::bytes_per_token(36, 8, 128, DType::F32, super::KvQuant::Q8_0)
            .unwrap_or_else(|| panic!("f32_q8 overflow"));
        assert!(f32_q8 * 3 < f32_unc);

        let tight_budget = (3_200u64) * 1024 * 1024;
        let t_unc = compute_slot1_max_tokens(36, 8, 128, DType::F16, weights, tight_budget, 32_768);
        let t_q8 = super::compute_slot1_max_tokens_with_quant(
            36,
            8,
            128,
            DType::F16,
            super::KvQuant::Q8_0,
            weights,
            tight_budget,
            32_768,
        );
        let t_q4 = super::compute_slot1_max_tokens_with_quant(
            36,
            8,
            128,
            DType::F16,
            super::KvQuant::Q4_0,
            weights,
            tight_budget,
            32_768,
        );
        assert!(
            t_q4 > t_q8 && t_q8 > t_unc,
            "expected q4 ({t_q4}) > q8 ({t_q8}) > unc ({t_unc})"
        );
    }

    #[test]
    fn kv_slot_q8_0_roundtrip_growth_truncate_and_ephemeral() {
        #[cfg(feature = "local-infer-metal")]
        let (dev, dtype, tol) = (
            Device::new_metal(0).unwrap_or(Device::Cpu),
            DType::F16,
            0.03f32,
        );
        #[cfg(not(feature = "local-infer-metal"))]
        let (dev, dtype, tol) = (Device::Cpu, DType::F32, 0.025f32);

        let mut unc_slot = KvSlot::new(1, 2, 4, 1_024, dtype, dev.clone());
        let mut q8_slot =
            KvSlot::new_with_quant(1, 2, 4, 1_024, dtype, super::KvQuant::Q8_0, dev.clone());
        assert_eq!(q8_slot.quant_label(), "Q8_0");
        assert!(unc_slot.ensure_capacity(2).is_ok());
        assert!(q8_slot.ensure_capacity(2).is_ok());
        if dtype == DType::F32 {
            assert!(q8_slot.allocated_bytes() * 2 <= unc_slot.allocated_bytes());
        } else {
            assert!(q8_slot.allocated_bytes() < unc_slot.allocated_bytes());
        }

        // Token 0 is all zeros (must stay exact 0.0); token 1 spans [-2.0, 2.0].
        let vals: Vec<f32> = vec![
            0.0, 0.0, 0.0, 0.0, -2.0, -0.5, 0.75, 2.0, 0.0, 0.0, 0.0, 0.0, 1.25, -1.5, 0.1, -0.9,
        ];
        let k_in = Tensor::from_vec(vals.clone(), (1, 2, 2, 4), &dev)
            .unwrap_or_else(|e| panic!("k_in: {e}"))
            .to_dtype(dtype)
            .unwrap_or_else(|e| panic!("k_in cast: {e}"));
        let v_in = k_in.clone();

        let (k_out, _) = q8_slot
            .append_layer(0, &k_in, &v_in, 0)
            .unwrap_or_else(|e| panic!("q8 append: {e}"));
        q8_slot.commit_tokens(&[11, 22], 0);
        let got: Vec<f32> = k_out
            .to_dtype(DType::F32)
            .unwrap_or_else(|e| panic!("k_out f32: {e}"))
            .flatten_all()
            .unwrap_or_else(|e| panic!("k_out flat: {e}"))
            .to_vec1()
            .unwrap_or_else(|e| panic!("k_out vec: {e}"));
        for (idx, (a, b)) in vals.iter().zip(got.iter()).enumerate() {
            if *a == 0.0 {
                assert_eq!(*b, 0.0, "zero element {idx} drifted to {b}");
            } else {
                assert!((a - b).abs() < tol, "idx {idx}: {a} vs {b} (tol {tol})");
            }
        }

        // Geometric growth must preserve quantized values and scales.
        assert!(q8_slot.ensure_capacity(600).is_ok());
        let extra =
            Tensor::ones((1, 2, 1, 4), dtype, &dev).unwrap_or_else(|e| panic!("extra: {e}"));
        let (k_after, _) = q8_slot
            .append_layer(0, &extra, &extra, 2)
            .unwrap_or_else(|e| panic!("q8 append after grow: {e}"));
        let got_after: Vec<f32> = k_after
            .narrow(2, 0, 2)
            .unwrap_or_else(|e| panic!("narrow: {e}"))
            .to_dtype(DType::F32)
            .unwrap_or_else(|e| panic!("f32: {e}"))
            .flatten_all()
            .unwrap_or_else(|e| panic!("flat: {e}"))
            .to_vec1()
            .unwrap_or_else(|e| panic!("vec: {e}"));
        for (idx, (a, b)) in vals.iter().zip(got_after.iter()).enumerate() {
            assert!((a - b).abs() < tol, "post-grow idx {idx}: {a} vs {b}");
        }

        // O(1) truncate keeps allocated capacity intact.
        let bytes_before = q8_slot.allocated_bytes();
        q8_slot.truncate(1);
        assert_eq!(q8_slot.valid_len(), 1);
        assert_eq!(q8_slot.allocated_bytes(), bytes_before);

        // Ephemeral slot preserves Q8_0 mode.
        let arena = KvArena::new_with_quant(1, 2, 4, 128, 256, dtype, super::KvQuant::Q8_0, dev);
        let eph = arena.new_ephemeral_slot(64);
        assert_eq!(eph.quant(), super::KvQuant::Q8_0);
        assert_eq!(eph.quant_label(), "Q8_0");
    }

    #[test]
    fn kv_slot_q4_0_roundtrip_growth_truncate_and_ephemeral() {
        #[cfg(feature = "local-infer-metal")]
        let (dev, dtype, tol) = (
            Device::new_metal(0).unwrap_or(Device::Cpu),
            DType::F16,
            0.20f32,
        );
        #[cfg(not(feature = "local-infer-metal"))]
        let (dev, dtype, tol) = (Device::Cpu, DType::F32, 0.20f32);

        let mut unc_slot = KvSlot::new(1, 2, 4, 1_024, dtype, dev.clone());
        let mut q8_slot =
            KvSlot::new_with_quant(1, 2, 4, 1_024, dtype, super::KvQuant::Q8_0, dev.clone());
        let mut q4_slot =
            KvSlot::new_with_quant(1, 2, 4, 1_024, dtype, super::KvQuant::Q4_0, dev.clone());
        assert_eq!(q4_slot.quant_label(), "Q4_0");
        assert!(unc_slot.ensure_capacity(2).is_ok());
        assert!(q8_slot.ensure_capacity(2).is_ok());
        assert!(q4_slot.ensure_capacity(2).is_ok());
        assert!(
            q4_slot.allocated_bytes() < q8_slot.allocated_bytes()
                && q8_slot.allocated_bytes() < unc_slot.allocated_bytes(),
            "expected q4 ({}) < q8 ({}) < unc ({})",
            q4_slot.allocated_bytes(),
            q8_slot.allocated_bytes(),
            unc_slot.allocated_bytes()
        );

        let f16_unc = super::bytes_per_token(36, 8, 128, DType::F16, super::KvQuant::Uncompressed)
            .unwrap_or_else(|| panic!("f16_unc overflow"));
        let f16_q4 = super::bytes_per_token(36, 8, 128, DType::F16, super::KvQuant::Q4_0)
            .unwrap_or_else(|| panic!("f16_q4 overflow"));
        assert!(f16_q4 * 7 < f16_unc * 2);

        let f32_unc = super::bytes_per_token(36, 8, 128, DType::F32, super::KvQuant::Uncompressed)
            .unwrap_or_else(|| panic!("f32_unc overflow"));
        let f32_q4 = super::bytes_per_token(36, 8, 128, DType::F32, super::KvQuant::Q4_0)
            .unwrap_or_else(|| panic!("f32_q4 overflow"));
        assert!(f32_q4 * 7 < f32_unc);

        // Odd head_dim falls back cleanly to Q8_0 without panicking.
        let odd_slot =
            KvSlot::new_with_quant(1, 2, 5, 128, dtype, super::KvQuant::Q4_0, dev.clone());
        assert_eq!(odd_slot.quant(), super::KvQuant::Q8_0);
        assert_eq!(odd_slot.quant_label(), "Q8_0");

        let vals: Vec<f32> = vec![
            0.0, 0.0, 0.0, 0.0, -1.5, -0.5, 0.75, 1.5, 0.0, 0.0, 0.0, 0.0, 1.25, -1.0, 0.25, -0.75,
        ];
        let k_in = Tensor::from_vec(vals.clone(), (1, 2, 2, 4), &dev)
            .unwrap_or_else(|e| panic!("k_in: {e}"))
            .to_dtype(dtype)
            .unwrap_or_else(|e| panic!("k_in cast: {e}"));
        let v_in = k_in.clone();

        let (k_out, _) = q4_slot
            .append_layer(0, &k_in, &v_in, 0)
            .unwrap_or_else(|e| panic!("q4 append: {e}"));
        q4_slot.commit_tokens(&[11, 22], 0);
        let got: Vec<f32> = k_out
            .to_dtype(DType::F32)
            .unwrap_or_else(|e| panic!("k_out f32: {e}"))
            .flatten_all()
            .unwrap_or_else(|e| panic!("k_out flat: {e}"))
            .to_vec1()
            .unwrap_or_else(|e| panic!("k_out vec: {e}"));
        for (idx, (a, b)) in vals.iter().zip(got.iter()).enumerate() {
            if *a == 0.0 {
                assert_eq!(*b, 0.0, "zero element {idx} drifted to {b}");
            } else {
                assert!((a - b).abs() <= tol, "idx {idx}: {a} vs {b} (tol {tol})");
            }
        }

        // Geometric growth must preserve packed nibble values and scales.
        assert!(q4_slot.ensure_capacity(600).is_ok());
        let extra =
            Tensor::ones((1, 2, 1, 4), dtype, &dev).unwrap_or_else(|e| panic!("extra: {e}"));
        let (k_after, _) = q4_slot
            .append_layer(0, &extra, &extra, 2)
            .unwrap_or_else(|e| panic!("q4 append after grow: {e}"));
        let got_after: Vec<f32> = k_after
            .narrow(2, 0, 2)
            .unwrap_or_else(|e| panic!("narrow: {e}"))
            .to_dtype(DType::F32)
            .unwrap_or_else(|e| panic!("f32: {e}"))
            .flatten_all()
            .unwrap_or_else(|e| panic!("flat: {e}"))
            .to_vec1()
            .unwrap_or_else(|e| panic!("vec: {e}"));
        for (idx, (a, b)) in vals.iter().zip(got_after.iter()).enumerate() {
            assert!((a - b).abs() <= tol, "post-grow idx {idx}: {a} vs {b}");
        }

        // O(1) truncate keeps allocated capacity intact.
        let bytes_before = q4_slot.allocated_bytes();
        q4_slot.truncate(1);
        assert_eq!(q4_slot.valid_len(), 1);
        assert_eq!(q4_slot.allocated_bytes(), bytes_before);

        // Ephemeral slot preserves Q4_0 mode.
        let arena = KvArena::new_with_quant(1, 2, 4, 128, 256, dtype, super::KvQuant::Q4_0, dev);
        let eph = arena.new_ephemeral_slot(64);
        assert_eq!(eph.quant(), super::KvQuant::Q4_0);
        assert_eq!(eph.quant_label(), "Q4_0");
    }

    #[test]
    fn append_layer_window_narrows_before_dequant_for_all_quants() {
        let dev = Device::Cpu;
        let dtype = DType::F32;
        for quant in [
            super::KvQuant::Uncompressed,
            super::KvQuant::Q8_0,
            super::KvQuant::Q4_0,
        ] {
            let mut slot = KvSlot::new_with_quant(1, 2, 4, 64, dtype, quant, dev.clone());
            slot.ensure_capacity(5)
                .unwrap_or_else(|e| panic!("ensure_capacity {quant:?}: {e}"));
            let vals: Vec<f32> = (0..40).map(|i| (i as f32 - 19.5) * 0.125).collect();
            let k_all =
                Tensor::from_vec(vals, (1, 2, 5, 4), &dev).unwrap_or_else(|e| panic!("k_all: {e}"));
            let v_all = (&k_all * -0.5).unwrap_or_else(|e| panic!("v_all: {e}"));

            let (k_full, v_full) = slot
                .append_layer(0, &k_all, &v_all, 0)
                .unwrap_or_else(|e| panic!("append full {quant:?}: {e}"));
            let k_ref = k_full
                .narrow(2, 2, 3)
                .and_then(|t| t.contiguous()?.flatten_all()?.to_vec1::<f32>())
                .unwrap_or_else(|e| panic!("k_ref {quant:?}: {e}"));
            let v_ref = v_full
                .narrow(2, 2, 3)
                .and_then(|t| t.contiguous()?.flatten_all()?.to_vec1::<f32>())
                .unwrap_or_else(|e| panic!("v_ref {quant:?}: {e}"));

            let k_tail = k_all
                .narrow(2, 4, 1)
                .unwrap_or_else(|e| panic!("k_tail: {e}"));
            let v_tail = v_all
                .narrow(2, 4, 1)
                .unwrap_or_else(|e| panic!("v_tail: {e}"));
            let (k_win, v_win) = slot
                .append_layer_window(0, &k_tail, &v_tail, 4, 2)
                .unwrap_or_else(|e| panic!("append win {quant:?}: {e}"));
            assert_eq!(k_win.dims4().ok(), Some((1, 2, 3, 4)));
            assert_eq!(v_win.dims4().ok(), Some((1, 2, 3, 4)));

            let k_got = k_win
                .contiguous()
                .and_then(|t| t.flatten_all()?.to_vec1::<f32>())
                .unwrap_or_else(|e| panic!("k_got {quant:?}: {e}"));
            let v_got = v_win
                .contiguous()
                .and_then(|t| t.flatten_all()?.to_vec1::<f32>())
                .unwrap_or_else(|e| panic!("v_got {quant:?}: {e}"));
            for (idx, (a, b)) in k_ref.iter().zip(k_got.iter()).enumerate() {
                assert_eq!(*a, *b, "{quant:?} k idx {idx}: {a} vs {b}");
            }
            for (idx, (a, b)) in v_ref.iter().zip(v_got.iter()).enumerate() {
                assert_eq!(*a, *b, "{quant:?} v idx {idx}: {a} vs {b}");
            }
            assert!(slot.append_layer_window(0, &k_tail, &v_tail, 4, 6).is_err());
        }
    }
}

#[cfg(test)]
mod kv_hardening_tests {
    use super::*;

    #[test]
    fn commit_tokens_and_hidden_positions_never_exceed_allocated_capacity() {
        let mut slot = KvSlot::new(1, 2, 4, 1_024, DType::F32, Device::Cpu);
        // Before any allocation, committing must stay bounded at capacity (0).
        slot.commit_tokens(&[1, 2, 3], 0);
        assert_eq!(slot.valid_len(), 0);
        slot.commit_hidden_positions(4, 0);
        assert_eq!(slot.valid_len(), 0);

        assert!(slot.ensure_capacity(10).is_ok());
        // Committing more than allocated capacity (512) must clamp and never break growth.
        let oversize = vec![7u32; 900];
        slot.commit_tokens(&oversize, 0);
        assert_eq!(slot.valid_len(), 512);
        assert!(slot.ensure_capacity(700).is_ok());
        assert_eq!(slot.valid_len(), 512);
    }

    #[test]
    fn odd_head_dim_q4_bytes_per_token_matches_q8_fallback() {
        let q4_odd = bytes_per_token(4, 2, 5, DType::F16, KvQuant::Q4_0);
        let q8_odd = bytes_per_token(4, 2, 5, DType::F16, KvQuant::Q8_0);
        assert_eq!(q4_odd, q8_odd);
    }
}
