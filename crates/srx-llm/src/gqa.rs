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
    compute_slot1_max_tokens_for_model, parse_kv_quant_env,
};
use candle_core::quantized::{QMatMul, QTensor, gguf_file};
use candle_core::{DType, Device, Module, Tensor};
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

/// Architecture hyperparameters extracted from GGUF metadata.
#[derive(Clone, Debug)]
pub struct ArchSpec {
    pub arch: String,
    pub block_count: usize,
    pub embedding_length: usize,
    pub head_count: usize,
    pub head_count_kv: usize,
    pub head_dim: usize,
    pub context_length: usize,
    pub rms_norm_eps: f64,
    pub rope_freq_base: f64,
    pub rope_is_neox: bool,
    pub sliding_window: Option<usize>,
    pub expert_count: usize,
    pub expert_used_count: usize,
    pub norm_topk_prob: bool,
}

impl ArchSpec {
    /// Parses supported GGUF architecture metadata (`llama`, `mistral`, `qwen2`, `qwen3`, `qwen2moe`, `qwen3moe`).
    pub fn from_gguf(arch: &str, ct: &gguf_file::Content) -> candle_core::Result<Self> {
        let prefix = match arch {
            "llama" | "mistral" => "llama",
            "qwen2" => "qwen2",
            "qwen3" => "qwen3",
            "qwen2moe" => "qwen2moe",
            "qwen3moe" => "qwen3moe",
            other => candle_core::bail!("native gqa unsupported architecture: {other}"),
        };

        let raw_expert_count =
            meta_u32(ct, &format!("{prefix}.expert_count")).unwrap_or(0) as usize;
        if raw_expert_count > MAX_GQA_EXPERTS {
            candle_core::bail!("invalid expert_count={raw_expert_count} (0..={MAX_GQA_EXPERTS})");
        }
        let (expert_count, expert_used_count, norm_topk_prob) = if raw_expert_count > 1 {
            let used = meta_u32(ct, &format!("{prefix}.expert_used_count")).unwrap_or(0) as usize;
            if used == 0 || used > raw_expert_count {
                candle_core::bail!(
                    "invalid expert_used_count={used} for expert_count={raw_expert_count}"
                );
            }
            let norm = meta_bool(ct, &format!("{prefix}.norm_topk_prob"))
                .or_else(|| meta_bool(ct, &format!("{prefix}.expert_weights_norm")))
                .unwrap_or(matches!(arch, "llama" | "mistral" | "qwen3" | "qwen3moe"));
            (raw_expert_count, used, norm)
        } else {
            (0, 0, false)
        };

        let block_count = meta_u32_req(ct, &format!("{prefix}.block_count"))? as usize;
        if block_count == 0 || block_count > MAX_GQA_LAYERS {
            candle_core::bail!("invalid block_count={block_count} (1..={MAX_GQA_LAYERS})");
        }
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

        if let Some(rope_dim) = meta_u32(ct, &format!("{prefix}.rope.dimension_count"))
            && rope_dim as usize != head_dim
        {
            candle_core::bail!(
                "partial RoPE unsupported (rope_dim={rope_dim}, head_dim={head_dim})"
            );
        }

        let context_length = meta_u32(ct, &format!("{prefix}.context_length"))
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_MAX_CONTEXT)
            .max(1);
        let rms_norm_eps = meta_f32(ct, &format!("{prefix}.attention.layer_norm_rms_epsilon"))
            .map(f64::from)
            .unwrap_or(1e-5);
        if !rms_norm_eps.is_finite() || rms_norm_eps <= 0.0 {
            candle_core::bail!("invalid rms_norm_eps={rms_norm_eps}");
        }
        let rope_freq_base = meta_f32(ct, &format!("{prefix}.rope.freq_base"))
            .map(f64::from)
            .unwrap_or(10_000.0);
        if !rope_freq_base.is_finite() || rope_freq_base <= 0.0 {
            candle_core::bail!("invalid rope_freq_base={rope_freq_base}");
        }
        let rope_is_neox = matches!(arch, "qwen2" | "qwen3" | "qwen2moe" | "qwen3moe");
        let sliding_window = meta_u32(ct, &format!("{prefix}.attention.sliding_window"))
            .and_then(|v| (v > 0).then_some(v as usize));

        Ok(Self {
            arch: arch.to_owned(),
            block_count,
            embedding_length,
            head_count,
            head_count_kv,
            head_dim,
            context_length,
            rms_norm_eps,
            rope_freq_base,
            rope_is_neox,
            sliding_window,
            expert_count,
            expert_used_count,
            norm_topk_prob,
        })
    }
}

#[derive(Debug)]
struct RmsNorm {
    weight: Tensor,
    eps: f32,
}

impl RmsNorm {
    fn from_qtensor(q: QTensor, eps: f64) -> candle_core::Result<Self> {
        let weight = q.dequantize(&q.device())?.to_dtype(DType::F32)?;
        Ok(Self {
            weight,
            eps: eps as f32,
        })
    }

    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        candle_nn::ops::rms_norm(x, &self.weight, self.eps)
    }
}

#[derive(Debug)]
enum TokenEmbedding {
    Quantized(Arc<QTensor>),
    Dense(Tensor),
}

impl TokenEmbedding {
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
struct DenseFfn {
    gate: QMatMul,
    up: QMatMul,
    down: QMatMul,
}

impl DenseFfn {
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let gate = candle_nn::ops::silu(&self.gate.forward(x)?)?;
        let up = self.up.forward(x)?;
        self.down.forward(&(gate * up)?)
    }
}

#[derive(Debug)]
struct SharedExpertFfn {
    ffn: DenseFfn,
    gate_inp: Option<Tensor>,
}

impl SharedExpertFfn {
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let out = self.ffn.forward(x)?;
        if let Some(ref gate_inp) = self.gate_inp {
            let g = candle_nn::ops::sigmoid(&x.matmul(gate_inp)?)?;
            out.broadcast_mul(&g)
        } else {
            Ok(out)
        }
    }
}

#[derive(Debug)]
struct MoeFfn {
    router: QMatMul,
    experts_gate: Vec<QMatMul>,
    experts_up: Vec<QMatMul>,
    experts_down: Vec<QMatMul>,
    top_k: usize,
    norm_topk_prob: bool,
    shared_expert: Option<SharedExpertFfn>,
}

impl MoeFfn {
    fn select_topk(&self, row: &[f32]) -> candle_core::Result<Vec<(usize, f32)>> {
        let mut indexed: Vec<(usize, f32)> = Vec::with_capacity(row.len());
        for (idx, &prob) in row.iter().enumerate() {
            if !prob.is_finite() {
                candle_core::bail!("non-finite MoE router probability at expert {idx}");
            }
            indexed.push((idx, prob));
        }
        indexed.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        indexed.truncate(self.top_k);
        if self.norm_topk_prob {
            let sum: f32 = indexed.iter().map(|(_, w)| *w).sum();
            if !sum.is_finite() {
                candle_core::bail!("non-finite MoE top-k probability sum");
            }
            if sum > 0.0 {
                for (_, w) in &mut indexed {
                    *w /= sum;
                }
            }
        }
        Ok(indexed)
    }

    fn run_expert(&self, idx: usize, x: &Tensor) -> candle_core::Result<Tensor> {
        let gate = candle_nn::ops::silu(&self.experts_gate[idx].forward(x)?)?;
        let up = self.experts_up[idx].forward(x)?;
        self.experts_down[idx].forward(&(gate * up)?)
    }

    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let (batch, seq_len, hidden_dim) = x.dims3()?;
        if batch != 1 || seq_len == 0 {
            candle_core::bail!(
                "MoE forward expects (1, >0, H), got ({batch}, {seq_len}, {hidden_dim})"
            );
        }
        let n_expert = self.experts_gate.len();
        let x_2d = x.reshape((seq_len, hidden_dim))?;
        let logits = self.router.forward(&x_2d)?.to_dtype(DType::F32)?;
        let (logit_rows, logit_cols) = logits.dims2()?;
        if logit_rows != seq_len || logit_cols != n_expert {
            candle_core::bail!(
                "MoE router logits shape mismatch: expected ({seq_len}, {n_expert}), got ({logit_rows}, {logit_cols})"
            );
        }
        let probs = candle_nn::ops::softmax_last_dim(&logits)?;
        let probs_vec = probs.to_vec2::<f32>()?;

        let mut out_2d = if seq_len == 1 {
            let selected = self.select_topk(&probs_vec[0])?;
            let mut acc: Option<Tensor> = None;
            for (expert_idx, weight) in selected {
                let scaled = (self.run_expert(expert_idx, &x_2d)? * f64::from(weight))?;
                acc = Some(match acc {
                    Some(prev) => (prev + scaled)?,
                    None => scaled,
                });
            }
            acc.ok_or_else(|| candle_core::Error::Msg("MoE selected zero experts".to_owned()))?
        } else {
            let mut groups: std::collections::BTreeMap<usize, Vec<(usize, f32)>> =
                std::collections::BTreeMap::new();
            for (tok_pos, row) in probs_vec.iter().enumerate() {
                for (expert_idx, weight) in self.select_topk(row)? {
                    groups
                        .entry(expert_idx)
                        .or_default()
                        .push((tok_pos, weight));
                }
            }
            let mut token_accum: Vec<Option<Tensor>> = (0..seq_len).map(|_| None).collect();
            for (expert_idx, assigns) in groups {
                let tok_ids_vec: Vec<u32> = assigns.iter().map(|(pos, _)| *pos as u32).collect();
                let tok_ids = Tensor::from_vec(tok_ids_vec, (assigns.len(),), x.device())?;
                let ex_in = x_2d.index_select(&tok_ids, 0)?;
                let ex_out = self.run_expert(expert_idx, &ex_in)?;
                for (local_row, (tok_pos, weight)) in assigns.into_iter().enumerate() {
                    let row = (ex_out.narrow(0, local_row, 1)? * f64::from(weight))?;
                    token_accum[tok_pos] = Some(match token_accum[tok_pos].take() {
                        Some(prev) => (prev + row)?,
                        None => row,
                    });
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

        if let Some(ref sh) = self.shared_expert {
            out_2d = (out_2d + sh.forward(&x_2d)?)?;
        }
        out_2d.reshape((1, seq_len, hidden_dim))
    }
}

#[derive(Debug)]
enum LayerFfn {
    Dense(DenseFfn),
    Moe(MoeFfn),
}

impl LayerFfn {
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        match self {
            Self::Dense(d) => d.forward(x),
            Self::Moe(m) => m.forward(x),
        }
    }
}

#[derive(Debug)]
struct GqaLayer {
    wq: QMatMul,
    wk: QMatMul,
    wv: QMatMul,
    wo: QMatMul,
    bq: Option<Tensor>,
    bk: Option<Tensor>,
    bv: Option<Tensor>,
    q_norm: Option<RmsNorm>,
    k_norm: Option<RmsNorm>,
    attn_norm: RmsNorm,
    ffn_norm: RmsNorm,
    ffn: LayerFfn,
}

/// First-party pure-Rust quantized GQA decoder shared across Llama, Mistral, Qwen2, and Qwen3.
#[derive(Debug)]
pub struct GqaModel {
    spec: ArchSpec,
    device: Device,
    tok_embeddings: TokenEmbedding,
    layers: Vec<GqaLayer>,
    output_norm: RmsNorm,
    lm_head: QMatMul,
    cos: Tensor,
    sin: Tensor,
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

        let emb_q = ct.tensor(reader, "token_embd.weight", device)?;
        let emb_arc = Arc::new(emb_q);
        let tok_embeddings = if spec
            .embedding_length
            .is_multiple_of(emb_arc.dtype().block_size())
        {
            TokenEmbedding::Quantized(Arc::clone(&emb_arc))
        } else {
            TokenEmbedding::Dense(emb_arc.dequantize(device)?.to_dtype(DType::F32)?)
        };

        let lm_head = if ct.tensor_infos.contains_key("output.weight") {
            QMatMul::from_qtensor(ct.tensor(reader, "output.weight", device)?)?
        } else {
            QMatMul::from_arc(Arc::clone(&emb_arc))?
        };
        drop(emb_arc);

        let output_norm = RmsNorm::from_qtensor(
            ct.tensor(reader, "output_norm.weight", device)?,
            spec.rms_norm_eps,
        )?;

        let max_rope_len = spec.context_length.clamp(
            MIN_ROPE_LEN.min(spec.context_length),
            SLOT_FG_MAX_CAP_TOKENS + ROPE_HEADROOM_TOKENS,
        );
        let (cos, sin) =
            precompute_rope_tables(spec.head_dim, spec.rope_freq_base, max_rope_len, device)?;

        let layers = load_gqa_layers(ct, reader, &spec, 0, spec.block_count, device)?;

        Ok(Self {
            spec,
            device: device.clone(),
            tok_embeddings,
            layers,
            output_norm,
            lm_head,
            cos,
            sin,
            max_rope_len,
        })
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
        let slot1_max = compute_slot1_max_tokens_for_model(
            self.spec.block_count,
            self.spec.head_count_kv,
            self.spec.head_dim,
            kv_dtype,
            quant,
            weight_bytes,
            budget_bytes,
            self.spec.context_length.min(self.max_rope_len),
            self.spec.expert_count > 1,
        );
        KvArena::new_with_quant(
            self.spec.block_count,
            self.spec.head_count_kv,
            self.spec.head_dim,
            slot0_max,
            slot1_max,
            kv_dtype,
            quant,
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
        self.lm_head
            .forward(&normed)?
            .squeeze(0)?
            .squeeze(0)?
            .to_dtype(DType::F32)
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
        self.lm_head
            .forward(&normed)?
            .squeeze(0)?
            .to_dtype(DType::F32)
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

        let mut target_probs_bps = Vec::with_capacity(k);
        for (i, &draft_tok) in req.draft_tokens.iter().enumerate() {
            let draft_id = draft_tok as usize;
            if draft_id >= vocab_size {
                kv.commit_tokens(&[], prefix_len);
                return Ok(deny());
            }
            let row = logits_2d.get(i)?.to_vec1::<f32>()?;
            if !row.iter().all(|v| v.is_finite()) {
                kv.truncate(prefix_len);
                candle_core::bail!("non-finite logits row in speculative verifier");
            }
            let max_v = row.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            let denom: f32 = row.iter().map(|&v| (v - max_v).exp()).sum();
            if !denom.is_finite() || denom <= 0.0 {
                kv.truncate(prefix_len);
                candle_core::bail!("non-finite softmax denominator in speculative verifier");
            }
            let prob = ((row[draft_id] - max_v).exp() / denom).clamp(0.0, 1.0);
            let bps = (prob * 10_000.0).round().clamp(0.0, 10_000.0) as u16;
            target_probs_bps.push(bps);
        }

        let (accepted_count, _) = match crate::speculative::verify_draft_tokens_bps(
            &req.draft_tokens,
            &req.draft_probs_bps,
            &target_probs_bps,
            None,
            uniform_draws_bps,
        ) {
            Ok(v) => v,
            Err(e) => {
                kv.truncate(prefix_len);
                return Err(candle_core::Error::Msg(e));
            }
        };

        let bonus_row = logits_2d
            .get(usize::from(accepted_count))?
            .to_vec1::<f32>()?;
        if !bonus_row.iter().all(|v| v.is_finite()) {
            kv.truncate(prefix_len);
            candle_core::bail!("non-finite bonus logits row in speculative verifier");
        }
        let (argmax_idx, _) = bonus_row
            .iter()
            .copied()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .ok_or_else(|| {
                kv.truncate(prefix_len);
                candle_core::Error::Msg("empty bonus logits row".to_owned())
            })?;
        let bonus_token = u32::try_from(argmax_idx)
            .map_err(|_| candle_core::Error::Msg("bonus token index overflow".to_owned()))?;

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

    fn forward_hidden(
        &self,
        kv: &mut KvSlot,
        tokens: &[u32],
        index_pos: usize,
    ) -> candle_core::Result<Tensor> {
        if tokens.is_empty() {
            candle_core::bail!("forward_hidden called with empty token slice");
        }
        let input = Tensor::new(tokens, &self.device)?.unsqueeze(0)?;
        let mut h = self.tok_embeddings.forward(&input)?;
        if h.dtype() != DType::F32 {
            h = h.to_dtype(DType::F32)?;
        }
        run_gqa_layers(
            &self.spec,
            &self.device,
            &self.cos,
            &self.sin,
            self.max_rope_len,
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
    layers: Vec<GqaLayer>,
    output_norm: Option<RmsNorm>,
    lm_head: Option<QMatMul>,
    cos: Tensor,
    sin: Tensor,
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

        let has_explicit_output = ct.tensor_infos.contains_key("output.weight");
        let need_emb_tensor = stage.owns_embedding || (stage.owns_lm_head && !has_explicit_output);
        let emb_arc = if need_emb_tensor {
            Some(Arc::new(ct.tensor(reader, "token_embd.weight", device)?))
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

        let (output_norm, lm_head) = if stage.owns_lm_head {
            let norm = RmsNorm::from_qtensor(
                ct.tensor(reader, "output_norm.weight", device)?,
                spec.rms_norm_eps,
            )?;
            let head = if has_explicit_output {
                QMatMul::from_qtensor(ct.tensor(reader, "output.weight", device)?)?
            } else {
                let emb = emb_arc.as_ref().ok_or_else(|| {
                    candle_core::Error::Msg("missing tied token_embd.weight".to_owned())
                })?;
                QMatMul::from_arc(Arc::clone(emb))?
            };
            (Some(norm), Some(head))
        } else {
            (None, None)
        };
        drop(emb_arc);

        let max_rope_len = spec.context_length.clamp(
            MIN_ROPE_LEN.min(spec.context_length),
            SLOT_FG_MAX_CAP_TOKENS + ROPE_HEADROOM_TOKENS,
        );
        let (cos, sin) =
            precompute_rope_tables(spec.head_dim, spec.rope_freq_base, max_rope_len, device)?;
        let layers = load_gqa_layers(ct, reader, &spec, start_layer, end_layer, device)?;

        Ok(Self {
            spec,
            stage,
            device: device.clone(),
            tok_embeddings,
            layers,
            output_norm,
            lm_head,
            cos,
            sin,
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
        let slot1_max = compute_slot1_max_tokens_for_model(
            n_layers,
            self.spec.head_count_kv,
            self.spec.head_dim,
            kv_dtype,
            quant,
            weight_bytes,
            budget_bytes,
            self.spec.context_length.min(self.max_rope_len),
            self.spec.expert_count > 1,
        );
        KvArena::new_with_quant(
            n_layers,
            self.spec.head_count_kv,
            self.spec.head_dim,
            slot0_max,
            slot1_max,
            kv_dtype,
            quant,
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
        let input = Tensor::new(tokens, &self.device)?.unsqueeze(0)?;
        let mut h = emb.forward(&input)?;
        if h.dtype() != DType::F32 {
            h = h.to_dtype(DType::F32)?;
        }
        run_gqa_layers(
            &self.spec,
            &self.device,
            &self.cos,
            &self.sin,
            self.max_rope_len,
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
            &self.cos,
            &self.sin,
            self.max_rope_len,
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
        head.forward(&normed)?
            .squeeze(0)?
            .squeeze(0)?
            .to_dtype(DType::F32)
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
        if seq_len == 0 || hidden_dim != self.stage.spec().embedding_length {
            return Err(format!(
                "activation geometry mismatch: seq_len={seq_len} hidden_dim={hidden_dim} expected_hidden={}",
                self.stage.spec().embedding_length
            ));
        }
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
        } else {
            Ok(StageWireOutput::NextActivation(
                self.encode_hidden_wire(&out)?,
            ))
        }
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

fn is_unsafe_uds_path_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Validates and binds a private (`0o600`) non-blocking local `SRXT` Unix domain socket.
#[cfg(unix)]
pub fn bind_stage_session_uds(
    sock_path: &std::path::Path,
) -> Result<std::os::unix::net::UnixListener, String> {
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;

    if sock_path.as_os_str().is_empty()
        || sock_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || sock_path
            .to_string_lossy()
            .chars()
            .any(is_unsafe_uds_path_char)
    {
        return Err("invalid stage worker socket path".to_owned());
    }
    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|e| format!("stat stage socket parent {}: {e}", parent.display()))?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(
                "stage worker socket parent must be a real non-symlink directory".to_owned(),
            );
        }
    }
    match fs::symlink_metadata(sock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(
                    "stage worker socket path must not overwrite a symlink or non-socket file"
                        .to_owned(),
                );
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

fn load_gqa_layers<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    spec: &ArchSpec,
    start_layer: usize,
    end_layer: usize,
    device: &Device,
) -> candle_core::Result<Vec<GqaLayer>> {
    let mut layers = Vec::with_capacity(end_layer.saturating_sub(start_layer));
    for layer_idx in start_layer..end_layer {
        let pfx = format!("blk.{layer_idx}");
        let wq =
            QMatMul::from_qtensor(ct.tensor(reader, &format!("{pfx}.attn_q.weight"), device)?)?;
        let wk =
            QMatMul::from_qtensor(ct.tensor(reader, &format!("{pfx}.attn_k.weight"), device)?)?;
        let wv =
            QMatMul::from_qtensor(ct.tensor(reader, &format!("{pfx}.attn_v.weight"), device)?)?;
        let wo = QMatMul::from_qtensor(ct.tensor(
            reader,
            &format!("{pfx}.attn_output.weight"),
            device,
        )?)?;

        let bq = load_opt_f32_tensor(ct, reader, &format!("{pfx}.attn_q.bias"), device)?;
        let bk = load_opt_f32_tensor(ct, reader, &format!("{pfx}.attn_k.bias"), device)?;
        let bv = load_opt_f32_tensor(ct, reader, &format!("{pfx}.attn_v.bias"), device)?;

        let q_norm = load_opt_rms_norm(
            ct,
            reader,
            &format!("{pfx}.attn_q_norm.weight"),
            spec.rms_norm_eps,
            device,
        )?;
        let k_norm = load_opt_rms_norm(
            ct,
            reader,
            &format!("{pfx}.attn_k_norm.weight"),
            spec.rms_norm_eps,
            device,
        )?;

        let attn_norm = RmsNorm::from_qtensor(
            ct.tensor(reader, &format!("{pfx}.attn_norm.weight"), device)?,
            spec.rms_norm_eps,
        )?;
        let ffn_norm = RmsNorm::from_qtensor(
            ct.tensor(reader, &format!("{pfx}.ffn_norm.weight"), device)?,
            spec.rms_norm_eps,
        )?;

        let ffn = if spec.expert_count > 1
            && ct
                .tensor_infos
                .contains_key(&format!("{pfx}.ffn_gate_inp.weight"))
        {
            let router = QMatMul::from_qtensor(ct.tensor(
                reader,
                &format!("{pfx}.ffn_gate_inp.weight"),
                device,
            )?)?;
            let (experts_gate, experts_up, experts_down) = if ct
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
            let shared_expert = if ct
                .tensor_infos
                .contains_key(&format!("{pfx}.ffn_gate_shexp.weight"))
            {
                let sh_gate = QMatMul::from_qtensor(ct.tensor(
                    reader,
                    &format!("{pfx}.ffn_gate_shexp.weight"),
                    device,
                )?)?;
                let sh_up = QMatMul::from_qtensor(ct.tensor(
                    reader,
                    &format!("{pfx}.ffn_up_shexp.weight"),
                    device,
                )?)?;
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
                Some(SharedExpertFfn {
                    ffn: DenseFfn {
                        gate: sh_gate,
                        up: sh_up,
                        down: sh_down,
                    },
                    gate_inp,
                })
            } else {
                None
            };
            LayerFfn::Moe(MoeFfn {
                router,
                experts_gate,
                experts_up,
                experts_down,
                top_k: spec.expert_used_count,
                norm_topk_prob: spec.norm_topk_prob,
                shared_expert,
            })
        } else {
            let gate = QMatMul::from_qtensor(ct.tensor(
                reader,
                &format!("{pfx}.ffn_gate.weight"),
                device,
            )?)?;
            let up = QMatMul::from_qtensor(ct.tensor(
                reader,
                &format!("{pfx}.ffn_up.weight"),
                device,
            )?)?;
            let down = QMatMul::from_qtensor(ct.tensor(
                reader,
                &format!("{pfx}.ffn_down.weight"),
                device,
            )?)?;
            LayerFfn::Dense(DenseFfn { gate, up, down })
        };

        layers.push(GqaLayer {
            wq,
            wk,
            wv,
            wo,
            bq,
            bk,
            bv,
            q_norm,
            k_norm,
            attn_norm,
            ffn_norm,
            ffn,
        });
    }
    Ok(layers)
}

#[allow(clippy::too_many_arguments)]
fn run_gqa_layers(
    spec: &ArchSpec,
    device: &Device,
    cos_table: &Tensor,
    sin_table: &Tensor,
    max_rope_len: usize,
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
    kv.ensure_capacity(kv_len)?;

    let cos = cos_table.narrow(0, index_pos, seq_len)?;
    let sin = sin_table.narrow(0, index_pos, seq_len)?;

    let n_head = spec.head_count;
    let n_kv_head = spec.head_count_kv;
    let head_dim = spec.head_dim;
    let n_rep = n_head / n_kv_head;
    let attn_out_dim = n_head * head_dim;
    let scale = 1.0 / (head_dim as f32).sqrt();
    let kv_dtype = kv.dtype();

    let k_start = spec
        .sliding_window
        .map_or(0, |w| index_pos.saturating_sub(w.saturating_sub(1)));
    let eff_kv_len = kv_len - k_start;
    let swa_active = spec.sliding_window.is_some_and(|w| kv_len > w);

    let use_metal_sdpa = device.is_metal() && is_sdpa_supported_head_dim(spec.head_dim);
    let cpu_mask = if seq_len > 1 && !use_metal_sdpa {
        Some(build_additive_causal_mask_f32(
            seq_len,
            index_pos,
            k_start,
            spec.sliding_window,
            device,
        )?)
    } else {
        None
    };
    let metal_swa_mask = if seq_len > 1 && use_metal_sdpa && swa_active {
        let m_f32 = build_additive_causal_mask_f32(
            seq_len,
            index_pos,
            k_start,
            spec.sliding_window,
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

    for (layer_idx, layer) in layers.iter().enumerate() {
        let residual = &h;
        let x = layer.attn_norm.forward(&h)?;

        let mut q = layer.wq.forward(&x)?;
        let mut k = layer.wk.forward(&x)?;
        let mut v = layer.wv.forward(&x)?;

        if let Some(ref b) = layer.bq {
            q = q.broadcast_add(b)?;
        }
        if let Some(ref b) = layer.bk {
            k = k.broadcast_add(b)?;
        }
        if let Some(ref b) = layer.bv {
            v = v.broadcast_add(b)?;
        }

        let (mut q, mut k, v) = if seq_len == 1 {
            (
                q.reshape((1, n_head, 1, head_dim))?,
                k.reshape((1, n_kv_head, 1, head_dim))?,
                v.reshape((1, n_kv_head, 1, head_dim))?,
            )
        } else {
            (
                q.reshape((1, seq_len, n_head, head_dim))?
                    .transpose(1, 2)?
                    .contiguous()?,
                k.reshape((1, seq_len, n_kv_head, head_dim))?
                    .transpose(1, 2)?
                    .contiguous()?,
                v.reshape((1, seq_len, n_kv_head, head_dim))?
                    .transpose(1, 2)?
                    .contiguous()?,
            )
        };

        // Qwen3 applies per-head QK RMSNorm strictly before RoPE.
        if let Some(ref qn) = layer.q_norm {
            let q_flat = q.flatten(0, 2)?;
            q = qn
                .forward(&q_flat)?
                .reshape((1, n_head, seq_len, head_dim))?;
        }
        if let Some(ref kn) = layer.k_norm {
            let k_flat = k.flatten(0, 2)?;
            k = kn
                .forward(&k_flat)?
                .reshape((1, n_kv_head, seq_len, head_dim))?;
        }

        let q = apply_rope(&q, &cos, &sin, spec.rope_is_neox)?;
        let k = apply_rope(&k, &cos, &sin, spec.rope_is_neox)?;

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

        let (k_view, v_view) =
            kv.append_layer_window(layer_idx, &k_kv, &v_kv, index_pos, k_start)?;

        let attn_out = if use_metal_sdpa {
            let q_sdpa = if q.dtype() != kv_dtype {
                q.to_dtype(kv_dtype)?
            } else {
                q
            };
            let (sdpa_mask, do_causal) = if let Some(ref m) = metal_swa_mask {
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
            let mut att = (q.matmul(&k_rep.t()?)? * f64::from(scale))?;
            if let Some(ref mask) = cpu_mask {
                att = att.broadcast_add(mask)?;
            }
            let probs = candle_nn::ops::softmax_last_dim(&att)?;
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
        let proj = layer.wo.forward(&y)?;
        h = (proj + residual)?;

        let mlp_residual = &h;
        let norm2 = layer.ffn_norm.forward(&h)?;
        let mlp_out = layer.ffn.forward(&norm2)?;
        h = (mlp_out + mlp_residual)?;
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

fn apply_rope(
    x: &Tensor,
    cos: &Tensor,
    sin: &Tensor,
    is_neox: bool,
) -> candle_core::Result<Tensor> {
    if is_neox {
        candle_nn::rotary_emb::rope(x, cos, sin)
    } else {
        candle_nn::rotary_emb::rope_i(x, cos, sin)
    }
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
        let min_key = sliding_window.map_or(0, |w| q_pos.saturating_sub(w.saturating_sub(1)));
        for col in 0..eff_kv_len {
            let k_pos = k_start + col;
            if k_pos > q_pos || k_pos < min_key {
                data[row * eff_kv_len + col] = f32::NEG_INFINITY;
            }
        }
    }
    Tensor::from_vec(data, (1, 1, seq_len, eff_kv_len), device)
}

fn precompute_rope_tables(
    head_dim: usize,
    freq_base: f64,
    max_seq_len: usize,
    device: &Device,
) -> candle_core::Result<(Tensor, Tensor)> {
    let inv_freq: Vec<f32> = (0..head_dim)
        .step_by(2)
        .map(|i| (1.0 / freq_base.powf(i as f64 / head_dim as f64)) as f32)
        .collect();
    let half_dim = inv_freq.len();
    let theta = Tensor::from_vec(inv_freq, (1, half_dim), device)?;
    let positions = Tensor::arange(0u32, max_seq_len as u32, device)?
        .to_dtype(DType::F32)?
        .reshape((max_seq_len, 1))?;
    let freqs = positions.matmul(&theta)?;
    Ok((freqs.cos()?, freqs.sin()?))
}

fn load_opt_f32_tensor<R: Read + Seek>(
    ct: &gguf_file::Content,
    reader: &mut R,
    name: &str,
    device: &Device,
) -> candle_core::Result<Option<Tensor>> {
    if !ct.tensor_infos.contains_key(name) {
        return Ok(None);
    }
    let q = ct.tensor(reader, name, device)?;
    Ok(Some(q.dequantize(device)?.to_dtype(DType::F32)?))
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

fn meta_f32(ct: &gguf_file::Content, key: &str) -> Option<f32> {
    match ct.metadata.get(key)? {
        gguf_file::Value::F32(v) => Some(*v),
        gguf_file::Value::F64(v) => Some(*v as f32),
        _ => None,
    }
}

fn meta_bool(ct: &gguf_file::Content, key: &str) -> Option<bool> {
    match ct.metadata.get(key)? {
        gguf_file::Value::Bool(v) => Some(*v),
        _ => None,
    }
}

#[cfg(test)]
mod gqa_hardening_tests {
    use super::*;

    #[test]
    fn uds_path_char_guard_blocks_control_bidi_and_unicode_tags() {
        assert!(is_unsafe_uds_path_char('\0'));
        assert!(is_unsafe_uds_path_char('\u{202E}'));
        assert!(is_unsafe_uds_path_char('\u{E0061}'));
        assert!(is_unsafe_uds_path_char('\u{034F}'));
        assert!(!is_unsafe_uds_path_char('a'));
        assert!(!is_unsafe_uds_path_char('/'));
    }

    #[cfg(unix)]
    #[test]
    fn bind_stage_session_uds_refuses_regular_file_symlink_and_unsafe_paths() {
        let dir = std::env::temp_dir().join(format!("srx-gqa-uds-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("create temp dir: {e}");
        }

        // Must refuse to overwrite an existing regular file and leave it untouched.
        let reg = dir.join("important.dat");
        if let Err(e) = std::fs::write(&reg, b"keep-me") {
            panic!("write reg: {e}");
        }
        assert!(bind_stage_session_uds(&reg).is_err());
        assert_eq!(
            std::fs::read(&reg).ok().as_deref(),
            Some(b"keep-me".as_slice())
        );

        // Must reject parent traversal and Unicode Tag characters.
        assert!(bind_stage_session_uds(&dir.join("../escape.sock")).is_err());
        assert!(bind_stage_session_uds(&dir.join("bad\u{E0061}.sock")).is_err());

        // Must reject symlink parent directory.
        let sym_parent = dir.join("sym_dir");
        if let Err(e) = std::os::unix::fs::symlink(&dir, &sym_parent) {
            panic!("symlink parent: {e}");
        }
        assert!(bind_stage_session_uds(&sym_parent.join("stage.sock")).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
