#![cfg(feature = "local-infer")]
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Wave 3 parity and two-slot KV tests for the native pure-Rust GQA decoder (`gqa.rs` + `kv.rs`).

use candle_core::quantized::{GgmlDType, QTensor, gguf_file};
use candle_core::{DType, Device, Tensor};
use srx_llm::LlmError;
use srx_llm::gguf_engine::{KvBackend, LoadedGgufModel};
use srx_llm::kv::{KvQuant, SLOT_EDIT_PREDICT, SLOT_FOREGROUND};
use srx_llm::{
    CacheMissReason, CacheRetention, CancelToken, GrammarConstraint, ModelIntent, WorkerInferReq,
};
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_nanos() % 1_000_000_000) as u64)
        .unwrap_or(0);
    let pid = std::process::id();
    let dir = PathBuf::from(format!("/tmp/srx-gqa-{tag}-{pid}-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    dir
}

fn tiny_vocab_values(vocab_size: usize) -> (Vec<gguf_file::Value>, Vec<gguf_file::Value>) {
    let mut vocab = vec![
        "<|bos|>".to_owned(),
        "<|eos|>".to_owned(),
        "h".to_owned(),
        "e".to_owned(),
        "l".to_owned(),
        "o".to_owned(),
        "_".to_owned(),
        "w".to_owned(),
        "r".to_owned(),
        "d".to_owned(),
        "t".to_owned(),
        "i".to_owned(),
        "a".to_owned(),
    ];
    while vocab.len() < vocab_size {
        vocab.push(format!("x{}", vocab.len()));
    }
    let vals = vocab.into_iter().map(gguf_file::Value::String).collect();
    let types = (0..vocab_size)
        .map(|i| gguf_file::Value::I32(if i < 2 { 3 } else { 1 }))
        .collect();
    (vals, types)
}

fn det_q8(rows: usize, cols: usize, seed: f32) -> QTensor {
    det_q8_amp(rows, cols, seed, 0.08)
}

fn det_q8_amp(rows: usize, cols: usize, seed: f32, amp: f32) -> QTensor {
    let len = rows * cols;
    let data: Vec<f32> = (0..len)
        .map(|i| (((i as f32) * 0.17 + seed).sin()) * amp)
        .collect();
    let t = Tensor::from_vec(data, (rows, cols), &Device::Cpu)
        .unwrap_or_else(|e| panic!("det_q8 tensor: {e}"));
    QTensor::quantize(&t, GgmlDType::Q8_0).unwrap_or_else(|e| panic!("quantize Q8_0: {e}"))
}

fn norm_f32(len: usize, seed: f32) -> QTensor {
    let data: Vec<f32> = (0..len)
        .map(|i| 1.0 + (((i as f32) * 0.11 + seed).cos()) * 0.05)
        .collect();
    let t =
        Tensor::from_vec(data, len, &Device::Cpu).unwrap_or_else(|e| panic!("norm tensor: {e}"));
    QTensor::quantize(&t, GgmlDType::F32).unwrap_or_else(|e| panic!("quantize F32: {e}"))
}

fn bias_f32(len: usize, seed: f32) -> QTensor {
    let data: Vec<f32> = (0..len)
        .map(|i| (((i as f32) * 0.23 + seed).sin()) * 0.03)
        .collect();
    let t =
        Tensor::from_vec(data, len, &Device::Cpu).unwrap_or_else(|e| panic!("bias tensor: {e}"));
    QTensor::quantize(&t, GgmlDType::F32).unwrap_or_else(|e| panic!("quantize F32: {e}"))
}

fn write_synthetic_gguf(path: &Path, arch: &str) {
    write_synthetic_gguf_with_swa(path, arch, None, 0.08);
}

fn write_synthetic_gguf_with_swa(
    path: &Path,
    arch: &str,
    sliding_window: Option<u32>,
    qk_amp: f32,
) {
    const VOCAB: usize = 64;
    const HEAD_DIM: usize = 32;
    const HEADS: usize = 2;
    const KV_HEADS: usize = 1;
    const Q_DIM: usize = HEADS * HEAD_DIM; // 64
    const KV_DIM: usize = KV_HEADS * HEAD_DIM; // 32
    let hidden: usize = if arch == "qwen3" { 32 } else { 64 };
    let inter: usize = 128;

    let (vocab_vals, token_types) = tiny_vocab_values(VOCAB);
    let prefix = match arch {
        "llama" | "mistral" => "llama",
        "qwen2" => "qwen2",
        "qwen3" => "qwen3",
        other => panic!("unexpected arch {other}"),
    };

    let mut metadata: Vec<(String, gguf_file::Value)> = vec![
        (
            "general.architecture".to_owned(),
            gguf_file::Value::String(arch.to_owned()),
        ),
        (
            format!("{prefix}.attention.head_count"),
            gguf_file::Value::U32(HEADS as u32),
        ),
        (
            format!("{prefix}.attention.head_count_kv"),
            gguf_file::Value::U32(KV_HEADS as u32),
        ),
        (format!("{prefix}.block_count"), gguf_file::Value::U32(1)),
        (
            format!("{prefix}.embedding_length"),
            gguf_file::Value::U32(hidden as u32),
        ),
        (
            format!("{prefix}.context_length"),
            gguf_file::Value::U32(256),
        ),
        (
            format!("{prefix}.attention.layer_norm_rms_epsilon"),
            gguf_file::Value::F32(1e-5),
        ),
        (
            format!("{prefix}.rope.freq_base"),
            gguf_file::Value::F32(10_000.0),
        ),
        (
            "tokenizer.ggml.model".to_owned(),
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        (
            "tokenizer.ggml.pre".to_owned(),
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        (
            "tokenizer.ggml.tokens".to_owned(),
            gguf_file::Value::Array(vocab_vals),
        ),
        (
            "tokenizer.ggml.merges".to_owned(),
            gguf_file::Value::Array(Vec::new()),
        ),
        (
            "tokenizer.ggml.token_type".to_owned(),
            gguf_file::Value::Array(token_types),
        ),
        (
            "tokenizer.ggml.bos_token_id".to_owned(),
            gguf_file::Value::U32(0),
        ),
        (
            "tokenizer.ggml.eos_token_id".to_owned(),
            gguf_file::Value::U32(1),
        ),
    ];
    if arch == "llama" {
        metadata.push((
            "llama.rope.dimension_count".to_owned(),
            gguf_file::Value::U32(HEAD_DIM as u32),
        ));
    }
    if arch == "qwen3" {
        metadata.push(("general.dtype".to_owned(), gguf_file::Value::U32(0)));
        metadata.push((
            "qwen3.attention.key_length".to_owned(),
            gguf_file::Value::U32(HEAD_DIM as u32),
        ));
    }
    if let Some(w) = sliding_window {
        metadata.push((
            format!("{prefix}.attention.sliding_window"),
            gguf_file::Value::U32(w),
        ));
    }
    let metadata_refs: Vec<(&str, &gguf_file::Value)> =
        metadata.iter().map(|(k, v)| (k.as_str(), v)).collect();

    let mut named: Vec<(&str, QTensor)> = vec![
        ("token_embd.weight", det_q8(VOCAB, hidden, 0.1)),
        ("output_norm.weight", norm_f32(hidden, 0.2)),
        ("blk.0.attn_norm.weight", norm_f32(hidden, 0.3)),
        ("blk.0.ffn_norm.weight", norm_f32(hidden, 0.4)),
        (
            "blk.0.attn_q.weight",
            det_q8_amp(Q_DIM, hidden, 0.5, qk_amp),
        ),
        (
            "blk.0.attn_k.weight",
            det_q8_amp(KV_DIM, hidden, 0.6, qk_amp),
        ),
        ("blk.0.attn_v.weight", det_q8(KV_DIM, hidden, 0.7)),
        ("blk.0.attn_output.weight", det_q8(hidden, Q_DIM, 0.8)),
        ("blk.0.ffn_gate.weight", det_q8(inter, hidden, 0.9)),
        ("blk.0.ffn_up.weight", det_q8(inter, hidden, 1.0)),
        ("blk.0.ffn_down.weight", det_q8(hidden, inter, 1.1)),
    ];
    // Omit output.weight for qwen3 to test tied token_embd.weight Arc sharing.
    if arch != "qwen3" {
        named.push(("output.weight", det_q8(VOCAB, hidden, 0.15)));
    }
    if arch == "qwen2" {
        named.push(("blk.0.attn_q.bias", bias_f32(Q_DIM, 2.1)));
        named.push(("blk.0.attn_k.bias", bias_f32(KV_DIM, 2.2)));
        named.push(("blk.0.attn_v.bias", bias_f32(KV_DIM, 2.3)));
    }
    if arch == "qwen3" {
        named.push(("blk.0.attn_q_norm.weight", norm_f32(HEAD_DIM, 3.1)));
        named.push(("blk.0.attn_k_norm.weight", norm_f32(HEAD_DIM, 3.2)));
    }

    let tensor_refs: Vec<(&str, &QTensor)> = named.iter().map(|(k, v)| (*k, v)).collect();
    let mut file =
        std::fs::File::create(path).unwrap_or_else(|e| panic!("create {}: {e}", path.display()));
    gguf_file::write(&mut file, &metadata_refs, &tensor_refs)
        .unwrap_or_else(|e| panic!("write gguf {}: {e}", path.display()));
}

fn max_abs_diff(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len(), "logit length mismatch");
    let mut max_d = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        assert!(x.is_finite(), "native logit non-finite: {x}");
        assert!(y.is_finite(), "legacy logit non-finite: {y}");
        max_d = max_d.max((x - y).abs());
    }
    max_d
}

fn argmax_slice(xs: &[f32]) -> usize {
    let mut best_i = 0usize;
    let mut best_v = f32::NEG_INFINITY;
    for (i, &v) in xs.iter().enumerate() {
        if v > best_v {
            best_v = v;
            best_i = i;
        }
    }
    best_i
}

#[test]
fn gqa_native_matches_legacy_across_llama_qwen2_qwen3() {
    let dir = temp_dir("parity");
    let tol = if cfg!(feature = "local-infer-metal") {
        1.5e-2f32
    } else {
        1e-3f32
    };

    for arch in ["llama", "qwen2", "qwen3"] {
        let gguf_path = dir.join(format!("{arch}.gguf"));
        write_synthetic_gguf(&gguf_path, arch);

        let mut native = LoadedGgufModel::load_with_backend(&gguf_path, KvBackend::Native)
            .unwrap_or_else(|e| panic!("load native {arch}: {e}"));
        let mut legacy = LoadedGgufModel::load_with_backend(&gguf_path, KvBackend::Legacy)
            .unwrap_or_else(|e| panic!("load legacy {arch}: {e}"));
        assert_eq!(native.backend_label(), "native");
        assert_eq!(legacy.backend_label(), "legacy");

        // 1. Prefill index_pos == 0, seq_len == 5.
        let p0 = [2u32, 3, 4, 5, 6];
        let n0 = native
            .forward_raw_logits(&p0, 0, SLOT_FOREGROUND)
            .and_then(|t| {
                t.to_vec1::<f32>()
                    .map_err(|e| srx_llm::LlmError::TransportFailed {
                        detail: e.to_string(),
                    })
            })
            .unwrap_or_else(|e| panic!("native p0 {arch}: {e}"));
        let l0 = legacy
            .forward_raw_logits(&p0, 0, SLOT_FOREGROUND)
            .and_then(|t| {
                t.to_vec1::<f32>()
                    .map_err(|e| srx_llm::LlmError::TransportFailed {
                        detail: e.to_string(),
                    })
            })
            .unwrap_or_else(|e| panic!("legacy p0 {arch}: {e}"));
        let d0 = max_abs_diff(&n0, &l0);
        assert!(d0 < tol, "{arch} prefill p0 max_abs_diff={d0} >= {tol}");

        // 2. Chunked / suffix prefill index_pos == 5, seq_len == 4 (rectangular mask on Metal SDPA).
        let p1 = [7u32, 8, 9, 10];
        let n1 = native
            .forward_raw_logits(&p1, 5, SLOT_FOREGROUND)
            .and_then(|t| {
                t.to_vec1::<f32>()
                    .map_err(|e| srx_llm::LlmError::TransportFailed {
                        detail: e.to_string(),
                    })
            })
            .unwrap_or_else(|e| panic!("native p1 {arch}: {e}"));
        let l1 = legacy
            .forward_raw_logits(&p1, 5, SLOT_FOREGROUND)
            .and_then(|t| {
                t.to_vec1::<f32>()
                    .map_err(|e| srx_llm::LlmError::TransportFailed {
                        detail: e.to_string(),
                    })
            })
            .unwrap_or_else(|e| panic!("legacy p1 {arch}: {e}"));
        let d1 = max_abs_diff(&n1, &l1);
        assert!(
            d1 < tol,
            "{arch} suffix prefill p1 max_abs_diff={d1} >= {tol}"
        );

        // 3. Single-token decode index_pos == 9, seq_len == 1 (vector SDPA on Metal).
        let p2 = [11u32];
        let n2 = native
            .forward_raw_logits(&p2, 9, SLOT_FOREGROUND)
            .and_then(|t| {
                t.to_vec1::<f32>()
                    .map_err(|e| srx_llm::LlmError::TransportFailed {
                        detail: e.to_string(),
                    })
            })
            .unwrap_or_else(|e| panic!("native p2 {arch}: {e}"));
        let l2 = legacy
            .forward_raw_logits(&p2, 9, SLOT_FOREGROUND)
            .and_then(|t| {
                t.to_vec1::<f32>()
                    .map_err(|e| srx_llm::LlmError::TransportFailed {
                        detail: e.to_string(),
                    })
            })
            .unwrap_or_else(|e| panic!("legacy p2 {arch}: {e}"));
        let d2 = max_abs_diff(&n2, &l2);
        assert!(d2 < tol, "{arch} decode p2 max_abs_diff={d2} >= {tol}");

        eprintln!(
            "gqa_parity[{arch}/{}]: d0={d0:.6} d1={d1:.6} d2={d2:.6}",
            native.device_label()
        );

        if !cfg!(feature = "local-infer-metal") {
            assert_eq!(argmax_slice(&n0), argmax_slice(&l0), "{arch} p0 argmax");
            assert_eq!(argmax_slice(&n1), argmax_slice(&l1), "{arch} p1 argmax");
            assert_eq!(argmax_slice(&n2), argmax_slice(&l2), "{arch} p2 argmax");
        }

        // Verify greedy generate_stream runs cleanly on both and matches token-for-token on CPU.
        native.clear_kv_cache();
        legacy.clear_kv_cache();
        let req = WorkerInferReq {
            req_id: 1,
            model_label: arch.to_owned(),
            prompt: "hello".to_owned(),
            max_tokens: 4,
            grammar: GrammarConstraint::None,
            intent: ModelIntent::EditPredict,
            cache_retention: CacheRetention::Default,
            trace_ctx: None,
        };
        let mut n_text = String::new();
        let mut l_text = String::new();
        native
            .generate_stream(&req, &CancelToken::new(), |ch| {
                n_text.push_str(&ch.text_delta)
            })
            .unwrap_or_else(|e| panic!("native stream {arch}: {e}"));
        legacy
            .generate_stream(&req, &CancelToken::new(), |ch| {
                l_text.push_str(&ch.text_delta)
            })
            .unwrap_or_else(|e| panic!("legacy stream {arch}: {e}"));
        if !cfg!(feature = "local-infer-metal") {
            assert_eq!(n_text, l_text, "{arch} greedy stream mismatch");
        }
    }

    // Smoke-check tensor dtype import wasn't unused warning on Metal.
    let _ = DType::F32;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn native_partial_prefix_lcp_rewind_and_two_slot_isolation() {
    let dir = temp_dir("slots");
    let gguf_path = dir.join("llama.gguf");
    write_synthetic_gguf(&gguf_path, "llama");

    let mut model = LoadedGgufModel::load_with_backend(&gguf_path, KvBackend::Native)
        .unwrap_or_else(|e| panic!("load native llama: {e}"));

    let run =
        |m: &mut LoadedGgufModel, req_id: u64, prompt: &str, intent: ModelIntent, max_tok: u32| {
            let mut text = String::new();
            let mut usage = None;
            m.generate_stream(
                &WorkerInferReq {
                    req_id,
                    model_label: "llama".to_owned(),
                    prompt: prompt.to_owned(),
                    max_tokens: max_tok,
                    grammar: GrammarConstraint::None,
                    intent,
                    cache_retention: CacheRetention::Default,
                    trace_ctx: None,
                },
                &CancelToken::new(),
                |ch| {
                    text.push_str(&ch.text_delta);
                    if let Some(u) = ch.usage {
                        usage = Some(u);
                    }
                },
            )
            .unwrap_or_else(|e| panic!("run {req_id}: {e}"));
            (
                text,
                usage.unwrap_or_else(|| panic!("missing usage {req_id}")),
            )
        };

    // Baseline cold run of "hello_there".
    let (cold_text, cold_usage) = run(&mut model, 1, "hello_there", ModelIntent::Quick, 4);
    assert_eq!(cold_usage.cached_input_tokens, 0);
    model.clear_kv_cache();
    assert_eq!(model.kv_stats().map(|s| s.kv_cache_bytes), Some(0));

    // Turn 1: populate Slot 1 with "hello_world".
    let (_, u1) = run(&mut model, 2, "hello_world", ModelIntent::Quick, 3);
    assert_eq!(u1.cached_input_tokens, 0);

    // Turn 2: diverging prompt "hello_there" reuses leading "hello_" prefix via O(1) truncate.
    let (warm_text, u2) = run(&mut model, 3, "hello_there", ModelIntent::Quick, 4);
    assert!(
        u2.cached_input_tokens > 0 && u2.cached_input_tokens < u2.input_tokens,
        "expected partial LCP reuse, got {u2:?}"
    );
    assert_eq!(
        warm_text, cold_text,
        "partial LCP output drifted from cold run"
    );

    // Turn 3: exact-match prompt rewinds 1 token (pos = matched - 1).
    let (exact_text, u3) = run(&mut model, 4, "hello_there", ModelIntent::Quick, 4);
    assert_eq!(
        u3.cached_input_tokens,
        u3.input_tokens.saturating_sub(1),
        "expected exact-match 1-token rewind, got {u3:?}"
    );
    assert_eq!(
        exact_text, cold_text,
        "exact rewind output drifted from cold run"
    );

    // Turn 4: EditPredict runs on Slot 0 without evicting Slot 1.
    let (_, _) = run(&mut model, 5, "edit", ModelIntent::EditPredict, 2);
    assert_eq!(
        model.kv_stats().map(|s| s.slot_id),
        Some(SLOT_EDIT_PREDICT as u8)
    );

    // Turn 5: foreground continuation on Slot 1 still reuses warm prefix!
    let (_, u5) = run(&mut model, 6, "hello_therea", ModelIntent::Quick, 2);
    assert!(
        u5.cached_input_tokens > 0,
        "expected Slot 1 preserved after EditPredict on Slot 0, got {u5:?}"
    );

    model.clear_kv_cache();
    assert_eq!(model.kv_stats().map(|s| s.kv_cache_bytes), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cache_retention_none_preserves_slot1_kv_and_prefix_hit() {
    let dir = temp_dir("ephemeral");
    let gguf_path = dir.join("llama.gguf");
    write_synthetic_gguf(&gguf_path, "llama");

    let mut model = LoadedGgufModel::load_with_backend(&gguf_path, KvBackend::Native)
        .unwrap_or_else(|e| panic!("load native llama: {e}"));

    let run = |m: &mut LoadedGgufModel,
               req_id: u64,
               prompt: &str,
               retention: CacheRetention,
               max_tok: u32| {
        let mut text = String::new();
        let mut usage = None;
        m.generate_stream(
            &WorkerInferReq {
                req_id,
                model_label: "llama".to_owned(),
                prompt: prompt.to_owned(),
                max_tokens: max_tok,
                grammar: GrammarConstraint::None,
                intent: ModelIntent::Quick,
                cache_retention: retention,
                trace_ctx: None,
            },
            &CancelToken::new(),
            |ch| {
                text.push_str(&ch.text_delta);
                if let Some(u) = ch.usage {
                    usage = Some(u);
                }
            },
        )
        .unwrap_or_else(|e| panic!("run {req_id}: {e}"));
        (
            text,
            usage.unwrap_or_else(|| panic!("missing usage {req_id}")),
        )
    };

    // Turn 1: warm Slot 1 with a shared prefix.
    let (_, u1) = run(&mut model, 1, "hello_world", CacheRetention::Default, 2);
    assert_eq!(u1.cached_input_tokens, 0);
    assert_eq!(u1.cache_miss_reason, None);

    // Turn 2: ephemeral /btw query uses an isolated scratch slot and leaves Slot 1 intact.
    let (_, u2) = run(&mut model, 2, "zzzz_btw_query", CacheRetention::None, 2);
    assert_eq!(u2.cached_input_tokens, 0);
    assert_eq!(
        u2.cache_miss_reason,
        Some(CacheMissReason::CacheRetentionNone)
    );

    // Turn 3: extending Turn 1's prompt hits the untouched warm prefix in Slot 1.
    let (_, u3) = run(&mut model, 3, "hello_worlda", CacheRetention::Default, 2);
    assert_eq!(
        u3.cached_input_tokens, u1.input_tokens,
        "expected Slot 1 prefix preserved after CacheRetention::None, got u3={u3:?} vs u1={u1:?}"
    );
    assert_eq!(u3.cache_miss_reason, None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gqa_q8_0_kv_matches_uncompressed_generation_and_reduces_bytes() {
    let dir = temp_dir("q8-0");
    for arch in ["llama", "qwen2", "qwen3"] {
        let gguf_path = dir.join(format!("{arch}.gguf"));
        write_synthetic_gguf(&gguf_path, arch);

        let mut unc = LoadedGgufModel::load_with_backend_and_quant(
            &gguf_path,
            KvBackend::Native,
            KvQuant::Uncompressed,
        )
        .unwrap_or_else(|e| panic!("load unc {arch}: {e}"));
        let mut q8 = LoadedGgufModel::load_with_backend_and_quant(
            &gguf_path,
            KvBackend::Native,
            KvQuant::Q8_0,
        )
        .unwrap_or_else(|e| panic!("load q8 {arch}: {e}"));

        let run = |m: &mut LoadedGgufModel, req_id: u64, prompt: &str| {
            let mut text = String::new();
            let mut usage = None;
            m.generate_stream(
                &WorkerInferReq {
                    req_id,
                    model_label: arch.to_owned(),
                    prompt: prompt.to_owned(),
                    max_tokens: 4,
                    grammar: GrammarConstraint::None,
                    intent: ModelIntent::Quick,
                    cache_retention: CacheRetention::Default,
                    trace_ctx: None,
                },
                &CancelToken::new(),
                |ch| {
                    text.push_str(&ch.text_delta);
                    if let Some(u) = ch.usage {
                        usage = Some(u);
                    }
                },
            )
            .unwrap_or_else(|e| panic!("run {arch} req {req_id}: {e}"));
            (
                text,
                usage.unwrap_or_else(|| panic!("missing usage {arch} req {req_id}")),
            )
        };

        let (unc_t1, unc_u1) = run(&mut unc, 1, "hello_world");
        let (q8_t1, q8_u1) = run(&mut q8, 1, "hello_world");
        assert_eq!(q8_t1, unc_t1, "{arch} turn1 greedy mismatch");

        let (unc_t2, unc_u2) = run(&mut unc, 2, "hello_worlda");
        let (q8_t2, q8_u2) = run(&mut q8, 2, "hello_worlda");
        assert_eq!(q8_t2, unc_t2, "{arch} turn2 greedy mismatch");
        assert_eq!(q8_u2.cached_input_tokens, q8_u1.input_tokens);
        assert_eq!(unc_u2.cached_input_tokens, unc_u1.input_tokens);

        let unc_stats = unc
            .kv_stats()
            .unwrap_or_else(|| panic!("missing unc kv_stats {arch}"));
        let q8_stats = q8
            .kv_stats()
            .unwrap_or_else(|| panic!("missing q8 kv_stats {arch}"));
        assert_eq!(q8_stats.kv_quant, "Q8_0");
        assert!(
            q8_stats.kv_cache_bytes < unc_stats.kv_cache_bytes,
            "{arch}: expected q8 bytes < unc ({} vs {})",
            q8_stats.kv_cache_bytes,
            unc_stats.kv_cache_bytes
        );
        if unc_stats.kv_quant == "F32" {
            assert!(q8_stats.kv_cache_bytes * 2 < unc_stats.kv_cache_bytes);
        } else {
            assert!(q8_stats.kv_cache_bytes * 2 < unc_stats.kv_cache_bytes * 11 / 10);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gqa_q4_0_kv_runs_cleanly_across_arches_and_reduces_bytes() {
    let dir = temp_dir("q4-0");
    for arch in ["llama", "qwen2", "qwen3"] {
        let gguf_path = dir.join(format!("{arch}.gguf"));
        write_synthetic_gguf(&gguf_path, arch);

        let unc = LoadedGgufModel::load_with_backend_and_quant(
            &gguf_path,
            KvBackend::Native,
            KvQuant::Uncompressed,
        )
        .unwrap_or_else(|e| panic!("load unc {arch}: {e}"));
        let mut q8 = LoadedGgufModel::load_with_backend_and_quant(
            &gguf_path,
            KvBackend::Native,
            KvQuant::Q8_0,
        )
        .unwrap_or_else(|e| panic!("load q8 {arch}: {e}"));
        let mut q4 = LoadedGgufModel::load_with_backend_and_quant(
            &gguf_path,
            KvBackend::Native,
            KvQuant::Q4_0,
        )
        .unwrap_or_else(|e| panic!("load q4 {arch}: {e}"));

        let run = |m: &mut LoadedGgufModel, req_id: u64, prompt: &str| {
            let mut text = String::new();
            let mut usage = None;
            m.generate_stream(
                &WorkerInferReq {
                    req_id,
                    model_label: arch.to_owned(),
                    prompt: prompt.to_owned(),
                    max_tokens: 4,
                    grammar: GrammarConstraint::None,
                    intent: ModelIntent::Quick,
                    cache_retention: CacheRetention::Default,
                    trace_ctx: None,
                },
                &CancelToken::new(),
                |ch| {
                    text.push_str(&ch.text_delta);
                    if let Some(u) = ch.usage {
                        usage = Some(u);
                    }
                },
            )
            .unwrap_or_else(|e| panic!("run {arch} req {req_id}: {e}"));
            (
                text,
                usage.unwrap_or_else(|| panic!("missing usage {arch} req {req_id}")),
            )
        };

        let (q4_t1, q4_u1) = run(&mut q4, 1, "hello_world");
        let (q4_t2, q4_u2) = run(&mut q4, 2, "hello_worlda");
        assert!(!q4_t1.is_empty(), "{arch} q4 turn1 empty");
        assert!(!q4_t2.is_empty(), "{arch} q4 turn2 empty");
        assert_eq!(q4_u2.cached_input_tokens, q4_u1.input_tokens);

        // Warm Q8_0 and Uncompressed lazily so allocated_bytes are comparable.
        let mut unc = unc;
        let _ = run(&mut unc, 1, "hello_world");
        let _ = run(&mut q8, 1, "hello_world");

        let unc_stats = unc
            .kv_stats()
            .unwrap_or_else(|| panic!("missing unc kv_stats {arch}"));
        let q8_stats = q8
            .kv_stats()
            .unwrap_or_else(|| panic!("missing q8 kv_stats {arch}"));
        let q4_stats = q4
            .kv_stats()
            .unwrap_or_else(|| panic!("missing q4 kv_stats {arch}"));
        assert_eq!(q4_stats.kv_quant, "Q4_0");
        assert!(
            q4_stats.kv_cache_bytes < q8_stats.kv_cache_bytes
                && q8_stats.kv_cache_bytes < unc_stats.kv_cache_bytes,
            "{arch}: expected q4 ({}) < q8 ({}) < unc ({})",
            q4_stats.kv_cache_bytes,
            q8_stats.kv_cache_bytes,
            unc_stats.kv_cache_bytes
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn write_minimal_gguf_with_arch(path: &std::path::Path, arch: &str) {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"GGUF");
    buf.extend_from_slice(&3u32.to_le_bytes()); // version 3
    buf.extend_from_slice(&0u64.to_le_bytes()); // tensor_count = 0
    buf.extend_from_slice(&1u64.to_le_bytes()); // kv_count = 1
    let key = b"general.architecture";
    buf.extend_from_slice(&(key.len() as u64).to_le_bytes());
    buf.extend_from_slice(key);
    buf.extend_from_slice(&8u32.to_le_bytes()); // GGUF_TYPE_STRING
    buf.extend_from_slice(&(arch.len() as u64).to_le_bytes());
    buf.extend_from_slice(arch.as_bytes());
    if buf.len() < 128 {
        buf.resize(128, 0);
    }
    std::fs::write(path, buf).unwrap_or_else(|e| panic!("write minimal gguf: {e}"));
}

#[test]
fn gguf_load_fast_fails_unsupported_arch_with_typed_error() {
    let dir = temp_dir("unsupported-arch");
    let gguf_path = dir.join("gemma2.gguf");
    write_minimal_gguf_with_arch(&gguf_path, "gemma2");

    let res = LoadedGgufModel::load(&gguf_path);
    assert!(
        matches!(res, Err(LlmError::UnsupportedModelArch { ref arch }) if arch == "gemma2"),
        "expected UnsupportedModelArch(gemma2), got {:?}",
        res.err()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gqa_sliding_window_masks_tokens_outside_window_and_matches_chunked_decode() {
    use srx_llm::gqa::GqaModel;
    use srx_llm::kv::KvSlot;

    let dir = temp_dir("sliding-window");
    let swa_path = dir.join("mistral-swa.gguf");
    let full_path = dir.join("mistral-full.gguf");
    // Use moderate Q/K amplitude so softmax does not saturate to one-hot on CPU F32.
    write_synthetic_gguf_with_swa(&swa_path, "mistral", Some(3), 0.015);
    write_synthetic_gguf_with_swa(&full_path, "mistral", None, 0.015);

    #[cfg(feature = "local-infer-metal")]
    let device = Device::new_metal(0).unwrap_or(Device::Cpu);
    #[cfg(not(feature = "local-infer-metal"))]
    let device = Device::Cpu;
    let kv_dtype = if device.is_metal() {
        DType::F16
    } else {
        DType::F32
    };

    let load_gqa = |p: &Path| {
        let mut f = std::fs::File::open(p).unwrap_or_else(|e| panic!("open {}: {e}", p.display()));
        let ct = gguf_file::Content::read(&mut f)
            .unwrap_or_else(|e| panic!("read gguf {}: {e}", p.display()));
        GqaModel::from_gguf("mistral", &ct, &mut f, &device)
            .unwrap_or_else(|e| panic!("load GqaModel {}: {e}", p.display()))
    };

    let swa_model = load_gqa(&swa_path);
    let full_model = load_gqa(&full_path);
    assert_eq!(swa_model.spec().sliding_window, Some(3));
    assert_eq!(full_model.spec().sliding_window, None);

    let new_slot = |m: &GqaModel| {
        let s = m.spec();
        KvSlot::new(
            s.block_count,
            s.head_count_kv,
            s.head_dim,
            32,
            kv_dtype,
            device.clone(),
        )
    };

    let seq_a = [2u32, 3, 4, 5, 6, 7];
    let seq_b = [12u32, 3, 4, 5, 6, 7];

    // 1. Single-call prefill vs chunked prefill + decode under SWA.
    let mut slot_single_a = new_slot(&swa_model);
    let logits_swa_single = swa_model
        .forward_last_logits(&mut slot_single_a, &seq_a, 0)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("swa single a: {e}"));

    let mut slot_chunked_a = new_slot(&swa_model);
    swa_model
        .forward_prefill_chunk(&mut slot_chunked_a, &seq_a[..4], 0)
        .unwrap_or_else(|e| panic!("swa chunk a[..4]: {e}"));
    let _ = swa_model
        .forward_last_logits(&mut slot_chunked_a, &seq_a[4..5], 4)
        .unwrap_or_else(|e| panic!("swa chunk a[4..5]: {e}"));
    let logits_swa_chunked = swa_model
        .forward_last_logits(&mut slot_chunked_a, &seq_a[5..6], 5)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("swa chunk a[5..6]: {e}"));

    let diff_chunk = max_abs_diff(&logits_swa_single, &logits_swa_chunked);
    assert!(
        diff_chunk < 2e-3,
        "SWA single vs chunked max_abs_diff too large: {diff_chunk}"
    );

    // 2. 1-layer strict window invariance: token 0 is outside window 3 for position 5.
    let mut slot_single_b = new_slot(&swa_model);
    let logits_swa_mutated = swa_model
        .forward_last_logits(&mut slot_single_b, &seq_b, 0)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("swa single b: {e}"));
    let diff_swa_inv = max_abs_diff(&logits_swa_single, &logits_swa_mutated);
    assert!(
        diff_swa_inv < 2e-3,
        "SWA failed to mask token 0 outside window 3: {diff_swa_inv}"
    );

    let mut slot_chunked_b = new_slot(&swa_model);
    swa_model
        .forward_prefill_chunk(&mut slot_chunked_b, &seq_b[..4], 0)
        .unwrap_or_else(|e| panic!("swa chunk b[..4]: {e}"));
    let _ = swa_model
        .forward_last_logits(&mut slot_chunked_b, &seq_b[4..5], 4)
        .unwrap_or_else(|e| panic!("swa chunk b[4..5]: {e}"));
    let logits_swa_chunked_b = swa_model
        .forward_last_logits(&mut slot_chunked_b, &seq_b[5..6], 5)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("swa chunk b[5..6]: {e}"));
    let diff_swa_chunk_inv = max_abs_diff(&logits_swa_single, &logits_swa_chunked_b);
    assert!(
        diff_swa_chunk_inv < 2e-3,
        "SWA chunked decode failed to mask token 0 outside window 3: {diff_swa_chunk_inv}"
    );

    // 2b. Rectangular SWA chunked prefill (index_pos > 0, seq_len > 1, k_start > 0).
    let mut slot_rect_a = new_slot(&swa_model);
    swa_model
        .forward_prefill_chunk(&mut slot_rect_a, &seq_a[..3], 0)
        .unwrap_or_else(|e| panic!("swa rect a[..3]: {e}"));
    let logits_swa_rect_a = swa_model
        .forward_last_logits(&mut slot_rect_a, &seq_a[3..6], 3)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("swa rect a[3..6]: {e}"));
    let diff_rect = max_abs_diff(&logits_swa_single, &logits_swa_rect_a);
    assert!(
        diff_rect < 2e-3,
        "SWA rectangular chunked prefill max_abs_diff too large: {diff_rect}"
    );

    // 3. Control: non-SWA model must respond strongly to token 0.
    let mut slot_full_a = new_slot(&full_model);
    let logits_full_a = full_model
        .forward_last_logits(&mut slot_full_a, &seq_a, 0)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("full single a: {e}"));
    let mut slot_full_b = new_slot(&full_model);
    let logits_full_b = full_model
        .forward_last_logits(&mut slot_full_b, &seq_b, 0)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("full single b: {e}"));
    let diff_full = max_abs_diff(&logits_full_a, &logits_full_b);
    assert!(
        diff_full > 1e-2,
        "control non-SWA model unexpectedly insensitive to token 0: {diff_full}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gqa_sliding_window_quantized_kv_matches_single_and_chunked() {
    use srx_llm::gqa::GqaModel;
    use srx_llm::kv::KvSlot;

    let dir = temp_dir("sliding-window-quant");
    let swa_path = dir.join("mistral-swa.gguf");
    write_synthetic_gguf_with_swa(&swa_path, "mistral", Some(3), 0.015);

    #[cfg(feature = "local-infer-metal")]
    let device = Device::new_metal(0).unwrap_or(Device::Cpu);
    #[cfg(not(feature = "local-infer-metal"))]
    let device = Device::Cpu;
    let kv_dtype = if device.is_metal() {
        DType::F16
    } else {
        DType::F32
    };

    let mut f = std::fs::File::open(&swa_path).unwrap_or_else(|e| panic!("open swa: {e}"));
    let ct = gguf_file::Content::read(&mut f).unwrap_or_else(|e| panic!("read swa gguf: {e}"));
    let swa_model = GqaModel::from_gguf("mistral", &ct, &mut f, &device)
        .unwrap_or_else(|e| panic!("load swa GqaModel: {e}"));

    let seq_a = [2u32, 3, 4, 5, 6, 7];
    let seq_b = [12u32, 3, 4, 5, 6, 7];

    for quant in [KvQuant::Q8_0, KvQuant::Q4_0] {
        let new_slot = || {
            let s = swa_model.spec();
            KvSlot::new_with_quant(
                s.block_count,
                s.head_count_kv,
                s.head_dim,
                32,
                kv_dtype,
                quant,
                device.clone(),
            )
        };

        let mut slot_single_a = new_slot();
        let logits_single_a = swa_model
            .forward_last_logits(&mut slot_single_a, &seq_a, 0)
            .and_then(|t| t.to_vec1::<f32>())
            .unwrap_or_else(|e| panic!("swa {quant:?} single a: {e}"));

        let mut slot_chunked_a = new_slot();
        swa_model
            .forward_prefill_chunk(&mut slot_chunked_a, &seq_a[..4], 0)
            .unwrap_or_else(|e| panic!("swa {quant:?} chunk a[..4]: {e}"));
        let _ = swa_model
            .forward_last_logits(&mut slot_chunked_a, &seq_a[4..5], 4)
            .unwrap_or_else(|e| panic!("swa {quant:?} chunk a[4..5]: {e}"));
        let logits_chunked_a = swa_model
            .forward_last_logits(&mut slot_chunked_a, &seq_a[5..6], 5)
            .and_then(|t| t.to_vec1::<f32>())
            .unwrap_or_else(|e| panic!("swa {quant:?} chunk a[5..6]: {e}"));

        // Q4_0 + F16 Metal matmul ordering adds ~2e-3 rounding noise across chunk splits.
        let tol = if quant == KvQuant::Q4_0 { 4e-3 } else { 2e-3 };
        let diff_chunk = max_abs_diff(&logits_single_a, &logits_chunked_a);
        assert!(
            diff_chunk < tol,
            "SWA {quant:?} single vs chunked max_abs_diff too large: {diff_chunk} (tol {tol})"
        );

        let mut slot_single_b = new_slot();
        let logits_single_b = swa_model
            .forward_last_logits(&mut slot_single_b, &seq_b, 0)
            .and_then(|t| t.to_vec1::<f32>())
            .unwrap_or_else(|e| panic!("swa {quant:?} single b: {e}"));
        let diff_inv = max_abs_diff(&logits_single_a, &logits_single_b);
        assert!(
            diff_inv < tol,
            "SWA {quant:?} failed out-of-window prefix invariance: {diff_inv} (tol {tol})"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gqa_mha_defaults_head_count_kv_when_omitted() {
    use srx_llm::gqa::GqaModel;
    use srx_llm::kv::KvSlot;

    const VOCAB: usize = 64;
    const HEAD_DIM: usize = 32;
    const HEADS: usize = 2;
    const Q_DIM: usize = HEADS * HEAD_DIM; // 64
    const HIDDEN: usize = 64;
    const INTER: usize = 128;

    let dir = temp_dir("mha-default-kv");
    let path = dir.join("llama-mha.gguf");
    let (vocab_vals, token_types) = tiny_vocab_values(VOCAB);

    // Intentionally omit `llama.attention.head_count_kv` per GGUF MHA convention.
    let metadata: Vec<(String, gguf_file::Value)> = vec![
        (
            "general.architecture".to_owned(),
            gguf_file::Value::String("llama".to_owned()),
        ),
        (
            "llama.attention.head_count".to_owned(),
            gguf_file::Value::U32(HEADS as u32),
        ),
        ("llama.block_count".to_owned(), gguf_file::Value::U32(1)),
        (
            "llama.embedding_length".to_owned(),
            gguf_file::Value::U32(HIDDEN as u32),
        ),
        ("llama.context_length".to_owned(), gguf_file::Value::U32(64)),
        (
            "llama.attention.layer_norm_rms_epsilon".to_owned(),
            gguf_file::Value::F32(1e-5),
        ),
        (
            "llama.rope.freq_base".to_owned(),
            gguf_file::Value::F32(10_000.0),
        ),
        (
            "llama.rope.dimension_count".to_owned(),
            gguf_file::Value::U32(HEAD_DIM as u32),
        ),
        (
            "tokenizer.ggml.model".to_owned(),
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        (
            "tokenizer.ggml.pre".to_owned(),
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        (
            "tokenizer.ggml.tokens".to_owned(),
            gguf_file::Value::Array(vocab_vals),
        ),
        (
            "tokenizer.ggml.merges".to_owned(),
            gguf_file::Value::Array(Vec::new()),
        ),
        (
            "tokenizer.ggml.token_type".to_owned(),
            gguf_file::Value::Array(token_types),
        ),
        (
            "tokenizer.ggml.bos_token_id".to_owned(),
            gguf_file::Value::U32(0),
        ),
        (
            "tokenizer.ggml.eos_token_id".to_owned(),
            gguf_file::Value::U32(1),
        ),
    ];
    let metadata_refs: Vec<(&str, &gguf_file::Value)> =
        metadata.iter().map(|(k, v)| (k.as_str(), v)).collect();
    let named: Vec<(&str, QTensor)> = vec![
        ("token_embd.weight", det_q8(VOCAB, HIDDEN, 0.1)),
        ("output_norm.weight", norm_f32(HIDDEN, 0.2)),
        ("blk.0.attn_norm.weight", norm_f32(HIDDEN, 0.3)),
        ("blk.0.ffn_norm.weight", norm_f32(HIDDEN, 0.4)),
        ("blk.0.attn_q.weight", det_q8(Q_DIM, HIDDEN, 0.5)),
        ("blk.0.attn_k.weight", det_q8(Q_DIM, HIDDEN, 0.6)),
        ("blk.0.attn_v.weight", det_q8(Q_DIM, HIDDEN, 0.7)),
        ("blk.0.attn_output.weight", det_q8(HIDDEN, Q_DIM, 0.8)),
        ("blk.0.ffn_gate.weight", det_q8(INTER, HIDDEN, 0.9)),
        ("blk.0.ffn_up.weight", det_q8(INTER, HIDDEN, 1.0)),
        ("blk.0.ffn_down.weight", det_q8(HIDDEN, INTER, 1.1)),
        ("output.weight", det_q8(VOCAB, HIDDEN, 0.15)),
    ];
    let tensor_refs: Vec<(&str, &QTensor)> = named.iter().map(|(k, v)| (*k, v)).collect();
    let mut file =
        std::fs::File::create(&path).unwrap_or_else(|e| panic!("create {}: {e}", path.display()));
    gguf_file::write(&mut file, &metadata_refs, &tensor_refs)
        .unwrap_or_else(|e| panic!("write gguf {}: {e}", path.display()));
    drop(file);

    #[cfg(feature = "local-infer-metal")]
    let device = Device::new_metal(0).unwrap_or(Device::Cpu);
    #[cfg(not(feature = "local-infer-metal"))]
    let device = Device::Cpu;
    let kv_dtype = if device.is_metal() {
        DType::F16
    } else {
        DType::F32
    };

    let mut reader =
        std::fs::File::open(&path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let ct = gguf_file::Content::read(&mut reader)
        .unwrap_or_else(|e| panic!("read gguf {}: {e}", path.display()));
    let model = GqaModel::from_gguf("llama", &ct, &mut reader, &device)
        .unwrap_or_else(|e| panic!("load MHA GqaModel: {e}"));
    assert_eq!(model.spec().head_count, HEADS);
    assert_eq!(model.spec().head_count_kv, HEADS);

    let mut slot = KvSlot::new(
        model.spec().block_count,
        model.spec().head_count_kv,
        model.spec().head_dim,
        16,
        kv_dtype,
        device.clone(),
    );
    let logits = model
        .forward_last_logits(&mut slot, &[2u32, 3, 4], 0)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("MHA forward: {e}"));
    assert_eq!(logits.len(), VOCAB);
    assert!(logits.iter().all(|v| v.is_finite()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gqa_rejects_indivisible_embedding_and_asymmetric_value_length() {
    use srx_llm::gqa::ArchSpec;

    let dir = temp_dir("gqa-meta-guards");
    let cases = [
        (
            "indivisible.gguf",
            vec![
                (
                    "general.architecture".to_owned(),
                    gguf_file::Value::String("llama".to_owned()),
                ),
                ("llama.block_count".to_owned(), gguf_file::Value::U32(1)),
                (
                    "llama.attention.head_count".to_owned(),
                    gguf_file::Value::U32(4),
                ),
                (
                    "llama.embedding_length".to_owned(),
                    gguf_file::Value::U32(30),
                ),
            ],
            "not divisible",
        ),
        (
            "asymmetric.gguf",
            vec![
                (
                    "general.architecture".to_owned(),
                    gguf_file::Value::String("llama".to_owned()),
                ),
                ("llama.block_count".to_owned(), gguf_file::Value::U32(1)),
                (
                    "llama.attention.head_count".to_owned(),
                    gguf_file::Value::U32(2),
                ),
                (
                    "llama.embedding_length".to_owned(),
                    gguf_file::Value::U32(64),
                ),
                (
                    "llama.attention.key_length".to_owned(),
                    gguf_file::Value::U32(32),
                ),
                (
                    "llama.attention.value_length".to_owned(),
                    gguf_file::Value::U32(16),
                ),
            ],
            "asymmetric",
        ),
    ];

    for (name, metadata, expected_substr) in cases {
        let path = dir.join(name);
        let meta_refs: Vec<(&str, &gguf_file::Value)> =
            metadata.iter().map(|(k, v)| (k.as_str(), v)).collect();
        let mut out = std::fs::File::create(&path)
            .unwrap_or_else(|e| panic!("create {}: {e}", path.display()));
        gguf_file::write(&mut out, &meta_refs, &[])
            .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));

        let mut reader =
            std::fs::File::open(&path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
        let ct = gguf_file::Content::read(&mut reader)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let err = match ArchSpec::from_gguf("llama", &ct) {
            Ok(spec) => {
                panic!("{name}: expected error containing '{expected_substr}', got {spec:?}")
            }
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains(expected_substr),
            "{name}: expected '{expected_substr}' in error '{msg}'"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn native_generate_stream_stops_cleanly_at_slot_context_cap_preserving_kv() {
    const VOCAB: usize = 64;
    const HEAD_DIM: usize = 32;
    const HEADS: usize = 2;
    const KV_HEADS: usize = 1;
    const Q_DIM: usize = HEADS * HEAD_DIM;
    const KV_DIM: usize = KV_HEADS * HEAD_DIM;
    const HIDDEN: usize = 64;
    const INTER: usize = 128;
    const CTX_LEN: u32 = 8;

    let dir = temp_dir("context-cap");
    let path = dir.join("llama-ctx8.gguf");
    let (vocab_vals, token_types) = tiny_vocab_values(VOCAB);

    let metadata: Vec<(String, gguf_file::Value)> = vec![
        (
            "general.architecture".to_owned(),
            gguf_file::Value::String("llama".to_owned()),
        ),
        (
            "llama.attention.head_count".to_owned(),
            gguf_file::Value::U32(HEADS as u32),
        ),
        (
            "llama.attention.head_count_kv".to_owned(),
            gguf_file::Value::U32(KV_HEADS as u32),
        ),
        ("llama.block_count".to_owned(), gguf_file::Value::U32(1)),
        (
            "llama.embedding_length".to_owned(),
            gguf_file::Value::U32(HIDDEN as u32),
        ),
        (
            "llama.context_length".to_owned(),
            gguf_file::Value::U32(CTX_LEN),
        ),
        (
            "llama.attention.layer_norm_rms_epsilon".to_owned(),
            gguf_file::Value::F32(1e-5),
        ),
        (
            "llama.rope.freq_base".to_owned(),
            gguf_file::Value::F32(10_000.0),
        ),
        (
            "llama.rope.dimension_count".to_owned(),
            gguf_file::Value::U32(HEAD_DIM as u32),
        ),
        (
            "tokenizer.ggml.model".to_owned(),
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        (
            "tokenizer.ggml.pre".to_owned(),
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        (
            "tokenizer.ggml.tokens".to_owned(),
            gguf_file::Value::Array(vocab_vals),
        ),
        (
            "tokenizer.ggml.merges".to_owned(),
            gguf_file::Value::Array(Vec::new()),
        ),
        (
            "tokenizer.ggml.token_type".to_owned(),
            gguf_file::Value::Array(token_types),
        ),
        (
            "tokenizer.ggml.bos_token_id".to_owned(),
            gguf_file::Value::U32(0),
        ),
        (
            "tokenizer.ggml.eos_token_id".to_owned(),
            gguf_file::Value::U32(1),
        ),
    ];
    let metadata_refs: Vec<(&str, &gguf_file::Value)> =
        metadata.iter().map(|(k, v)| (k.as_str(), v)).collect();

    // Constant embeddings + zero residual projections + lm_head biased strongly to token 2 ("h")
    // so greedy decode never hits EOS (1) early and deterministically reaches CTX_LEN.
    let emb_t = Tensor::from_vec(vec![1.0f32; VOCAB * HIDDEN], (VOCAB, HIDDEN), &Device::Cpu)
        .unwrap_or_else(|e| panic!("emb tensor: {e}"));
    let emb_q =
        QTensor::quantize(&emb_t, GgmlDType::Q8_0).unwrap_or_else(|e| panic!("emb quantize: {e}"));
    let mut lm_data = vec![-1.0f32; VOCAB * HIDDEN];
    for elem in &mut lm_data[2 * HIDDEN..3 * HIDDEN] {
        *elem = 1.0;
    }
    let lm_t = Tensor::from_vec(lm_data, (VOCAB, HIDDEN), &Device::Cpu)
        .unwrap_or_else(|e| panic!("lm tensor: {e}"));
    let lm_q =
        QTensor::quantize(&lm_t, GgmlDType::Q8_0).unwrap_or_else(|e| panic!("lm quantize: {e}"));
    let ones_norm = |len: usize| {
        let t = Tensor::from_vec(vec![1.0f32; len], len, &Device::Cpu)
            .unwrap_or_else(|e| panic!("ones norm: {e}"));
        QTensor::quantize(&t, GgmlDType::F32).unwrap_or_else(|e| panic!("ones norm q: {e}"))
    };
    let zeros_q8 = |rows: usize, cols: usize| {
        let t = Tensor::from_vec(vec![0.0f32; rows * cols], (rows, cols), &Device::Cpu)
            .unwrap_or_else(|e| panic!("zeros tensor: {e}"));
        QTensor::quantize(&t, GgmlDType::Q8_0).unwrap_or_else(|e| panic!("zeros q8: {e}"))
    };

    let named: Vec<(&str, QTensor)> = vec![
        ("token_embd.weight", emb_q),
        ("output.weight", lm_q),
        ("output_norm.weight", ones_norm(HIDDEN)),
        ("blk.0.attn_norm.weight", ones_norm(HIDDEN)),
        ("blk.0.ffn_norm.weight", ones_norm(HIDDEN)),
        ("blk.0.attn_q.weight", zeros_q8(Q_DIM, HIDDEN)),
        ("blk.0.attn_k.weight", zeros_q8(KV_DIM, HIDDEN)),
        ("blk.0.attn_v.weight", zeros_q8(KV_DIM, HIDDEN)),
        ("blk.0.attn_output.weight", zeros_q8(HIDDEN, Q_DIM)),
        ("blk.0.ffn_gate.weight", zeros_q8(INTER, HIDDEN)),
        ("blk.0.ffn_up.weight", zeros_q8(INTER, HIDDEN)),
        ("blk.0.ffn_down.weight", zeros_q8(HIDDEN, INTER)),
    ];
    let tensor_refs: Vec<(&str, &QTensor)> = named.iter().map(|(k, v)| (*k, v)).collect();
    let mut file =
        std::fs::File::create(&path).unwrap_or_else(|e| panic!("create {}: {e}", path.display()));
    gguf_file::write(&mut file, &metadata_refs, &tensor_refs)
        .unwrap_or_else(|e| panic!("write gguf {}: {e}", path.display()));

    let mut model = LoadedGgufModel::load_with_backend(&path, KvBackend::Native)
        .unwrap_or_else(|e| panic!("load ctx8 native: {e}"));
    let cancel = CancelToken::new();

    // 1. Default retention hits CTX_LEN cleanly (< max_tokens) and preserves Slot 1 KV cache.
    let mut done1 = Vec::new();
    model
        .generate_stream(
            &WorkerInferReq {
                req_id: 1,
                model_label: "ctx8".to_owned(),
                prompt: "hello".to_owned(),
                max_tokens: 32,
                grammar: GrammarConstraint::None,
                intent: ModelIntent::Quick,
                cache_retention: CacheRetention::Default,
                trace_ctx: None,
            },
            &cancel,
            |ch| {
                if ch.done {
                    done1.push(ch);
                }
            },
        )
        .unwrap_or_else(|e| panic!("run1 failed: {e}"));
    assert_eq!(done1.len(), 1, "expected exactly one terminal chunk");
    let u1 = done1[0]
        .usage
        .as_ref()
        .unwrap_or_else(|| panic!("missing usage on run1"));
    assert!(
        u1.output_tokens > 0 && u1.output_tokens < 32,
        "expected clean stop at context cap (< 32), got {}",
        u1.output_tokens
    );
    assert!(
        model.kv_stats().is_some_and(|s| s.kv_cache_bytes > 0),
        "expected Slot 1 KV cache preserved after context-cap stop"
    );

    // 2. Repeating the prompt reuses the preserved Slot 1 prefix.
    let mut done2 = Vec::new();
    model
        .generate_stream(
            &WorkerInferReq {
                req_id: 2,
                model_label: "ctx8".to_owned(),
                prompt: "hello".to_owned(),
                max_tokens: 2,
                grammar: GrammarConstraint::None,
                intent: ModelIntent::Quick,
                cache_retention: CacheRetention::Default,
                trace_ctx: None,
            },
            &cancel,
            |ch| {
                if ch.done {
                    done2.push(ch);
                }
            },
        )
        .unwrap_or_else(|e| panic!("run2 failed: {e}"));
    assert_eq!(done2.len(), 1);
    let u2 = done2[0]
        .usage
        .as_ref()
        .unwrap_or_else(|| panic!("missing usage on run2"));
    assert!(
        u2.cached_input_tokens > 0,
        "expected prefix cache hit on preserved Slot 1, got {}",
        u2.cached_input_tokens
    );

    // 3. Ephemeral CacheRetention::None clamps slot cap to max_rope_len and stops cleanly.
    let mut done3 = Vec::new();
    model
        .generate_stream(
            &WorkerInferReq {
                req_id: 3,
                model_label: "ctx8".to_owned(),
                prompt: "hello".to_owned(),
                max_tokens: 32,
                grammar: GrammarConstraint::None,
                intent: ModelIntent::Quick,
                cache_retention: CacheRetention::None,
                trace_ctx: None,
            },
            &cancel,
            |ch| {
                if ch.done {
                    done3.push(ch);
                }
            },
        )
        .unwrap_or_else(|e| panic!("run3 failed: {e}"));
    assert_eq!(done3.len(), 1);
    let u3 = done3[0]
        .usage
        .as_ref()
        .unwrap_or_else(|| panic!("missing usage on run3"));
    assert!(
        u3.output_tokens > 0 && u3.output_tokens < 32,
        "expected ephemeral stop at max_rope_len (< 32), got {}",
        u3.output_tokens
    );
    assert_eq!(
        u3.cache_miss_reason,
        Some(CacheMissReason::CacheRetentionNone)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gqa_qwen2moe_1d_shared_expert_gate_and_stacked_block_guard() {
    use srx_llm::gqa::GqaModel;
    use srx_llm::kv::KvSlot;
    use std::io::Cursor;

    const VOCAB: usize = 32;
    const HEAD_DIM: usize = 32;
    const HEADS: usize = 2;
    const HEADS_KV: usize = 1;
    const Q_DIM: usize = HEADS * HEAD_DIM;
    const KV_DIM: usize = HEADS_KV * HEAD_DIM;
    const HIDDEN: usize = 32;
    const INTER: usize = 32;
    const EXPERTS: usize = 2;
    const TOP_K: usize = 1;
    const CONTEXT: usize = 32;

    let det_q8_3d = |d0: usize, d1: usize, d2: usize, seed: f32| -> QTensor {
        let len = d0 * d1 * d2;
        let data: Vec<f32> = (0..len)
            .map(|i| (((i as f32) * 0.17 + seed).sin()) * 0.05)
            .collect();
        let t = Tensor::from_vec(data, (d0, d1, d2), &Device::Cpu)
            .unwrap_or_else(|e| panic!("det_q8_3d tensor: {e}"));
        QTensor::quantize(&t, GgmlDType::Q8_0).unwrap_or_else(|e| panic!("quantize 3d Q8_0: {e}"))
    };

    let build_gguf = |gate_2d: bool| -> Vec<u8> {
        let metadata: Vec<(&str, gguf_file::Value)> = vec![
            (
                "general.architecture",
                gguf_file::Value::String("qwen2moe".to_owned()),
            ),
            ("qwen2moe.block_count", gguf_file::Value::U32(1)),
            (
                "qwen2moe.embedding_length",
                gguf_file::Value::U32(HIDDEN as u32),
            ),
            (
                "qwen2moe.attention.head_count",
                gguf_file::Value::U32(HEADS as u32),
            ),
            (
                "qwen2moe.attention.head_count_kv",
                gguf_file::Value::U32(HEADS_KV as u32),
            ),
            (
                "qwen2moe.attention.key_length",
                gguf_file::Value::U32(HEAD_DIM as u32),
            ),
            (
                "qwen2moe.context_length",
                gguf_file::Value::U32(CONTEXT as u32),
            ),
            (
                "qwen2moe.attention.layer_norm_rms_epsilon",
                gguf_file::Value::F32(1e-5),
            ),
            ("qwen2moe.rope.freq_base", gguf_file::Value::F32(10_000.0)),
            (
                "qwen2moe.expert_count",
                gguf_file::Value::U32(EXPERTS as u32),
            ),
            (
                "qwen2moe.expert_used_count",
                gguf_file::Value::U32(TOP_K as u32),
            ),
        ];
        let metadata_refs: Vec<(&str, &gguf_file::Value)> =
            metadata.iter().map(|(k, v)| (*k, v)).collect();

        let gate_vals: Vec<f32> = (0..HIDDEN)
            .map(|i| (((i as f32) * 0.29 + 0.7).sin()) * 0.1)
            .collect();
        let gate_tensor = if gate_2d {
            Tensor::from_vec(gate_vals, (1, HIDDEN), &Device::Cpu)
        } else {
            Tensor::from_vec(gate_vals, HIDDEN, &Device::Cpu)
        }
        .unwrap_or_else(|e| panic!("shared gate tensor: {e}"));
        let gate_q = QTensor::quantize(&gate_tensor, GgmlDType::F32)
            .unwrap_or_else(|e| panic!("shared gate quantize: {e}"));

        let owned_tensors: Vec<(&str, QTensor)> = vec![
            ("token_embd.weight", det_q8(VOCAB, HIDDEN, 0.1)),
            ("output_norm.weight", norm_f32(HIDDEN, 0.2)),
            ("output.weight", det_q8(VOCAB, HIDDEN, 0.3)),
            ("blk.0.attn_norm.weight", norm_f32(HIDDEN, 0.4)),
            ("blk.0.ffn_norm.weight", norm_f32(HIDDEN, 0.5)),
            ("blk.0.attn_q.weight", det_q8(Q_DIM, HIDDEN, 0.6)),
            ("blk.0.attn_k.weight", det_q8(KV_DIM, HIDDEN, 0.7)),
            ("blk.0.attn_v.weight", det_q8(KV_DIM, HIDDEN, 0.8)),
            ("blk.0.attn_output.weight", det_q8(HIDDEN, Q_DIM, 0.9)),
            ("blk.0.ffn_gate_inp.weight", det_q8(EXPERTS, HIDDEN, 1.0)),
            (
                "blk.0.ffn_gate_exps.weight",
                det_q8_3d(EXPERTS, INTER, HIDDEN, 1.1),
            ),
            (
                "blk.0.ffn_up_exps.weight",
                det_q8_3d(EXPERTS, INTER, HIDDEN, 1.2),
            ),
            (
                "blk.0.ffn_down_exps.weight",
                det_q8_3d(EXPERTS, HIDDEN, INTER, 1.3),
            ),
            ("blk.0.ffn_gate_shexp.weight", det_q8(INTER, HIDDEN, 2.0)),
            ("blk.0.ffn_up_shexp.weight", det_q8(INTER, HIDDEN, 2.1)),
            ("blk.0.ffn_down_shexp.weight", det_q8(HIDDEN, INTER, 2.2)),
            ("blk.0.ffn_gate_inp_shexp.weight", gate_q),
        ];
        let tensor_refs: Vec<(&str, &QTensor)> =
            owned_tensors.iter().map(|(name, t)| (*name, t)).collect();
        let mut writer = Cursor::new(Vec::new());
        gguf_file::write(&mut writer, &metadata_refs, &tensor_refs)
            .unwrap_or_else(|e| panic!("write qwen2moe gguf: {e}"));
        writer.into_inner()
    };

    #[cfg(feature = "local-infer-metal")]
    let device = Device::new_metal(0).unwrap_or(Device::Cpu);
    #[cfg(not(feature = "local-infer-metal"))]
    let device = Device::Cpu;
    let kv_dtype = if device.is_metal() {
        DType::F16
    } else {
        DType::F32
    };

    let bytes_1d = build_gguf(false);
    let bytes_2d = build_gguf(true);

    let mut c1 = Cursor::new(bytes_1d.as_slice());
    let ct1 = gguf_file::Content::read(&mut c1).unwrap_or_else(|e| panic!("read 1d gguf: {e}"));
    let model_1d = GqaModel::from_gguf("qwen2moe", &ct1, &mut c1, &device)
        .unwrap_or_else(|e| panic!("load 1d qwen2moe: {e}"));

    let mut c2 = Cursor::new(bytes_2d.as_slice());
    let ct2 = gguf_file::Content::read(&mut c2).unwrap_or_else(|e| panic!("read 2d gguf: {e}"));
    let model_2d = GqaModel::from_gguf("qwen2moe", &ct2, &mut c2, &device)
        .unwrap_or_else(|e| panic!("load 2d qwen2moe: {e}"));

    let mut kv_1d = KvSlot::new(1, HEADS_KV, HEAD_DIM, CONTEXT, kv_dtype, device.clone());
    let mut kv_2d = KvSlot::new(1, HEADS_KV, HEAD_DIM, CONTEXT, kv_dtype, device.clone());

    let p1 = model_1d
        .forward_last_logits(&mut kv_1d, &[2, 3, 4], 0)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("prefill 1d: {e}"));
    let p2 = model_2d
        .forward_last_logits(&mut kv_2d, &[2, 3, 4], 0)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("prefill 2d: {e}"));
    let p_diff = max_abs_diff(&p1, &p2);
    assert!(
        p_diff < 1e-4,
        "1D vs 2D shared-expert gate prefill drift: {p_diff}"
    );

    let d1 = model_1d
        .forward_last_logits(&mut kv_1d, &[5], 3)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("decode 1d: {e}"));
    let d2 = model_2d
        .forward_last_logits(&mut kv_2d, &[5], 3)
        .and_then(|t| t.to_vec1::<f32>())
        .unwrap_or_else(|e| panic!("decode 2d: {e}"));
    let d_diff = max_abs_diff(&d1, &d2);
    assert!(
        d_diff < 1e-4,
        "1D vs 2D shared-expert gate decode drift: {d_diff}"
    );

    // Patch blk.0.ffn_gate_exps.weight dims from [2, 32, 32] to [2, 64, 16] so total
    // elements (1024) stay divisible by Q8_0 block_size (32) while inner dim (16) does not.
    let mut bad_bytes = bytes_1d;
    let needle_name = b"blk.0.ffn_gate_exps.weight";
    let mut pattern = Vec::with_capacity(8 + needle_name.len() + 4 + 24);
    pattern.extend_from_slice(&(needle_name.len() as u64).to_le_bytes());
    pattern.extend_from_slice(needle_name);
    pattern.extend_from_slice(&3u32.to_le_bytes());
    pattern.extend_from_slice(&32u64.to_le_bytes());
    pattern.extend_from_slice(&32u64.to_le_bytes());
    pattern.extend_from_slice(&2u64.to_le_bytes());
    let pos = bad_bytes
        .windows(pattern.len())
        .position(|w| w == pattern.as_slice())
        .unwrap_or_else(|| panic!("tensor info header for blk.0.ffn_gate_exps.weight not found"));
    let ne_off = pos + 8 + needle_name.len() + 4;
    bad_bytes[ne_off..ne_off + 8].copy_from_slice(&16u64.to_le_bytes());
    bad_bytes[ne_off + 8..ne_off + 16].copy_from_slice(&64u64.to_le_bytes());

    let mut c_bad = Cursor::new(bad_bytes.as_slice());
    let ct_bad = gguf_file::Content::read(&mut c_bad)
        .unwrap_or_else(|e| panic!("read patched gguf header: {e}"));
    let Err(err) = GqaModel::from_gguf("qwen2moe", &ct_bad, &mut c_bad, &device) else {
        panic!("non-block-aligned stacked MoE inner dim must fail");
    };
    assert!(
        err.to_string().contains("not divisible by block size"),
        "unexpected error: {err}"
    );
}

#[test]
fn gguf_load_rejects_symlink_and_directory_fail_closed() {
    let dir = temp_dir("open-guard");
    let gguf_path = dir.join("llama.gguf");
    write_synthetic_gguf(&gguf_path, "llama");

    let dir_res = LoadedGgufModel::load(&dir);
    assert!(
        matches!(dir_res, Err(LlmError::TransportFailed { .. })),
        "directory load must fail closed, got {:?}",
        dir_res.err()
    );

    #[cfg(unix)]
    {
        let link_path = dir.join("llama-link.gguf");
        std::os::unix::fs::symlink(&gguf_path, &link_path)
            .unwrap_or_else(|e| panic!("symlink gguf: {e}"));
        let sym_res = LoadedGgufModel::load(&link_path);
        assert!(
            matches!(sym_res, Err(LlmError::TransportFailed { .. })),
            "symlink gguf load must fail closed, got {:?}",
            sym_res.err()
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gqa_head_dim_128_short_seq_quantized_kv_avoids_metal_sdpa_overrun() {
    use srx_llm::gqa::GqaModel;

    const VOCAB: usize = 64;
    const HEAD_DIM: usize = 128;
    const HEADS: usize = 2;
    const KV_HEADS: usize = 1;
    const Q_DIM: usize = HEADS * HEAD_DIM;
    const KV_DIM: usize = KV_HEADS * HEAD_DIM;
    const HIDDEN: usize = 256;
    const INTER: usize = 256;

    let (vocab_vals, token_types) = tiny_vocab_values(VOCAB);
    let metadata: Vec<(&str, gguf_file::Value)> = vec![
        (
            "general.architecture",
            gguf_file::Value::String("qwen2".to_owned()),
        ),
        (
            "qwen2.attention.head_count",
            gguf_file::Value::U32(HEADS as u32),
        ),
        (
            "qwen2.attention.head_count_kv",
            gguf_file::Value::U32(KV_HEADS as u32),
        ),
        ("qwen2.block_count", gguf_file::Value::U32(1)),
        (
            "qwen2.embedding_length",
            gguf_file::Value::U32(HIDDEN as u32),
        ),
        ("qwen2.context_length", gguf_file::Value::U32(256)),
        (
            "qwen2.attention.layer_norm_rms_epsilon",
            gguf_file::Value::F32(1e-5),
        ),
        ("qwen2.rope.freq_base", gguf_file::Value::F32(10_000.0)),
        (
            "tokenizer.ggml.model",
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        (
            "tokenizer.ggml.pre",
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        ("tokenizer.ggml.tokens", gguf_file::Value::Array(vocab_vals)),
        ("tokenizer.ggml.merges", gguf_file::Value::Array(Vec::new())),
        (
            "tokenizer.ggml.token_type",
            gguf_file::Value::Array(token_types),
        ),
        ("tokenizer.ggml.bos_token_id", gguf_file::Value::U32(0)),
        ("tokenizer.ggml.eos_token_id", gguf_file::Value::U32(1)),
    ];
    let metadata_refs: Vec<(&str, &gguf_file::Value)> =
        metadata.iter().map(|(k, v)| (*k, v)).collect();
    let named: Vec<(&str, QTensor)> = vec![
        ("token_embd.weight", det_q8(VOCAB, HIDDEN, 0.1)),
        ("output.weight", det_q8(VOCAB, HIDDEN, 0.15)),
        ("output_norm.weight", norm_f32(HIDDEN, 0.2)),
        ("blk.0.attn_norm.weight", norm_f32(HIDDEN, 0.3)),
        ("blk.0.ffn_norm.weight", norm_f32(HIDDEN, 0.4)),
        ("blk.0.attn_q.weight", det_q8(Q_DIM, HIDDEN, 0.5)),
        ("blk.0.attn_k.weight", det_q8(KV_DIM, HIDDEN, 0.6)),
        ("blk.0.attn_v.weight", det_q8(KV_DIM, HIDDEN, 0.7)),
        ("blk.0.attn_output.weight", det_q8(HIDDEN, Q_DIM, 0.8)),
        ("blk.0.attn_q.bias", bias_f32(Q_DIM, 2.1)),
        ("blk.0.attn_k.bias", bias_f32(KV_DIM, 2.2)),
        ("blk.0.attn_v.bias", bias_f32(KV_DIM, 2.3)),
        ("blk.0.ffn_gate.weight", det_q8(INTER, HIDDEN, 0.9)),
        ("blk.0.ffn_up.weight", det_q8(INTER, HIDDEN, 1.0)),
        ("blk.0.ffn_down.weight", det_q8(HIDDEN, INTER, 1.1)),
    ];
    let tensor_refs: Vec<(&str, &QTensor)> = named.iter().map(|(k, v)| (*k, v)).collect();
    let mut buf = Vec::new();
    let mut writer = std::io::Cursor::new(&mut buf);
    gguf_file::write(&mut writer, &metadata_refs, &tensor_refs)
        .unwrap_or_else(|e| panic!("write head_dim=128 gguf: {e}"));

    #[cfg(feature = "local-infer-metal")]
    let device = Device::new_metal(0).unwrap_or(Device::Cpu);
    #[cfg(not(feature = "local-infer-metal"))]
    let device = Device::Cpu;

    let mut cur = std::io::Cursor::new(buf.as_slice());
    let ct = gguf_file::Content::read(&mut cur).unwrap_or_else(|e| panic!("read gguf: {e}"));
    let model = GqaModel::from_gguf("qwen2", &ct, &mut cur, &device)
        .unwrap_or_else(|e| panic!("load qwen2 head_dim=128: {e}"));

    let prompt: Vec<u32> = (2..16).collect();
    let mut ref_prefill = Vec::new();
    let mut ref_decode = Vec::new();
    for quant in [KvQuant::Uncompressed, KvQuant::Q8_0, KvQuant::Q4_0] {
        let mut arena =
            model.create_kv_arena_with_quant(buf.len() as u64, 512 * 1024 * 1024, quant);
        let slot = arena.slot_mut(SLOT_EDIT_PREDICT);
        let p_logits = model
            .forward_last_logits(slot, &prompt, 0)
            .and_then(|t| t.to_dtype(DType::F32)?.to_vec1::<f32>())
            .unwrap_or_else(|e| panic!("prefill {quant:?}: {e}"));
        assert!(
            p_logits.iter().all(|v| v.is_finite()),
            "{quant:?} short seq=14 prefill produced non-finite logit"
        );
        let d_logits = model
            .forward_last_logits(slot, &[16], prompt.len())
            .and_then(|t| t.to_dtype(DType::F32)?.to_vec1::<f32>())
            .unwrap_or_else(|e| panic!("decode {quant:?}: {e}"));
        assert!(
            d_logits.iter().all(|v| v.is_finite()),
            "{quant:?} decode after seq=14 prefill produced non-finite logit"
        );
        match quant {
            KvQuant::Uncompressed => {
                ref_prefill = p_logits;
                ref_decode = d_logits;
            }
            KvQuant::Q8_0 => {
                let p_diff = max_abs_diff(&p_logits, &ref_prefill);
                let d_diff = max_abs_diff(&d_logits, &ref_decode);
                assert!(
                    p_diff < 0.25 && d_diff < 0.25,
                    "Q8_0 head_dim=128 drift: prefill={p_diff}, decode={d_diff}"
                );
            }
            KvQuant::Q4_0 => {}
        }
    }
}

#[test]
fn gqa_fused_qkv_and_gate_up_match_split_across_prefill_and_decode() {
    use candle_transformers::models::quantized_qwen2;
    use srx_llm::gqa::GqaModel;

    fn det_q4(rows: usize, cols: usize, seed: f32) -> QTensor {
        let len = rows * cols;
        let data: Vec<f32> = (0..len)
            .map(|i| (((i as f32) * 0.17 + seed).sin()) * 0.08)
            .collect();
        let t = Tensor::from_vec(data, (rows, cols), &Device::Cpu)
            .unwrap_or_else(|e| panic!("det_q4 tensor: {e}"));
        QTensor::quantize(&t, GgmlDType::Q4_0).unwrap_or_else(|e| panic!("quantize Q4_0: {e}"))
    }

    const VOCAB: usize = 64;
    const HEAD_DIM: usize = 32;
    const HEADS: usize = 2;
    const KV_HEADS: usize = 1;
    const Q_DIM: usize = HEADS * HEAD_DIM;
    const KV_DIM: usize = KV_HEADS * HEAD_DIM;
    const HIDDEN: usize = 64;
    const INTER: usize = 128;

    let (vocab_vals, token_types) = tiny_vocab_values(VOCAB);
    let metadata: Vec<(&str, gguf_file::Value)> = vec![
        (
            "general.architecture",
            gguf_file::Value::String("qwen2".to_owned()),
        ),
        (
            "qwen2.attention.head_count",
            gguf_file::Value::U32(HEADS as u32),
        ),
        (
            "qwen2.attention.head_count_kv",
            gguf_file::Value::U32(KV_HEADS as u32),
        ),
        ("qwen2.block_count", gguf_file::Value::U32(1)),
        (
            "qwen2.embedding_length",
            gguf_file::Value::U32(HIDDEN as u32),
        ),
        ("qwen2.context_length", gguf_file::Value::U32(256)),
        (
            "qwen2.attention.layer_norm_rms_epsilon",
            gguf_file::Value::F32(1e-5),
        ),
        ("qwen2.rope.freq_base", gguf_file::Value::F32(10_000.0)),
        (
            "tokenizer.ggml.model",
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        (
            "tokenizer.ggml.pre",
            gguf_file::Value::String("gpt2".to_owned()),
        ),
        ("tokenizer.ggml.tokens", gguf_file::Value::Array(vocab_vals)),
        ("tokenizer.ggml.merges", gguf_file::Value::Array(Vec::new())),
        (
            "tokenizer.ggml.token_type",
            gguf_file::Value::Array(token_types),
        ),
        ("tokenizer.ggml.bos_token_id", gguf_file::Value::U32(0)),
        ("tokenizer.ggml.eos_token_id", gguf_file::Value::U32(1)),
    ];
    let metadata_refs: Vec<(&str, &gguf_file::Value)> =
        metadata.iter().map(|(k, v)| (*k, v)).collect();

    #[cfg(feature = "local-infer-metal")]
    let (device, tol) = (Device::new_metal(0).unwrap_or(Device::Cpu), 1e-2f32);
    #[cfg(not(feature = "local-infer-metal"))]
    let (device, tol) = (Device::Cpu, 1e-3f32);

    // Case 1: FusedQkv (Q8_0/Q8_0/Q8_0) + FusedGateUp (Q8_0/Q8_0).
    // Case 2: Mixed-quant FusedQk (Q8_0/Q8_0 + Q4_0 V) + SplitGateUp (Q8_0 + Q4_0 up).
    for mixed in [false, true] {
        let named: Vec<(&str, QTensor)> = vec![
            ("token_embd.weight", det_q8(VOCAB, HIDDEN, 0.1)),
            ("output.weight", det_q8(VOCAB, HIDDEN, 0.15)),
            ("output_norm.weight", norm_f32(HIDDEN, 0.2)),
            ("blk.0.attn_norm.weight", norm_f32(HIDDEN, 0.3)),
            ("blk.0.ffn_norm.weight", norm_f32(HIDDEN, 0.4)),
            ("blk.0.attn_q.weight", det_q8(Q_DIM, HIDDEN, 0.5)),
            ("blk.0.attn_k.weight", det_q8(KV_DIM, HIDDEN, 0.6)),
            (
                "blk.0.attn_v.weight",
                if mixed {
                    det_q4(KV_DIM, HIDDEN, 0.7)
                } else {
                    det_q8(KV_DIM, HIDDEN, 0.7)
                },
            ),
            ("blk.0.attn_output.weight", det_q8(HIDDEN, Q_DIM, 0.8)),
            ("blk.0.attn_q.bias", bias_f32(Q_DIM, 2.1)),
            ("blk.0.attn_k.bias", bias_f32(KV_DIM, 2.2)),
            ("blk.0.attn_v.bias", bias_f32(KV_DIM, 2.3)),
            ("blk.0.ffn_gate.weight", det_q8(INTER, HIDDEN, 0.9)),
            (
                "blk.0.ffn_up.weight",
                if mixed {
                    det_q4(INTER, HIDDEN, 1.0)
                } else {
                    det_q8(INTER, HIDDEN, 1.0)
                },
            ),
            ("blk.0.ffn_down.weight", det_q8(HIDDEN, INTER, 1.1)),
        ];
        let tensor_refs: Vec<(&str, &QTensor)> = named.iter().map(|(k, v)| (*k, v)).collect();
        let mut buf = Vec::new();
        let mut writer = std::io::Cursor::new(&mut buf);
        gguf_file::write(&mut writer, &metadata_refs, &tensor_refs)
            .unwrap_or_else(|e| panic!("write fused gguf mixed={mixed}: {e}"));

        let mut c_native = std::io::Cursor::new(buf.as_slice());
        let ct_native =
            gguf_file::Content::read(&mut c_native).unwrap_or_else(|e| panic!("read native: {e}"));
        let native = GqaModel::from_gguf("qwen2", &ct_native, &mut c_native, &device)
            .unwrap_or_else(|e| panic!("load native mixed={mixed}: {e}"));
        let mut arena = native.create_kv_arena_with_quant(
            buf.len() as u64,
            512 * 1024 * 1024,
            KvQuant::Uncompressed,
        );
        let slot = arena.slot_mut(SLOT_EDIT_PREDICT);

        let mut c_leg = std::io::Cursor::new(buf.as_slice());
        let ct_leg =
            gguf_file::Content::read(&mut c_leg).unwrap_or_else(|e| panic!("read legacy: {e}"));
        let mut legacy = quantized_qwen2::ModelWeights::from_gguf(ct_leg, &mut c_leg, &device)
            .unwrap_or_else(|e| panic!("load legacy mixed={mixed}: {e}"));

        let prompt = [2u32, 3, 4, 5, 6];
        let n_prefill = native
            .forward_last_logits(slot, &prompt, 0)
            .and_then(|t| t.to_dtype(DType::F32)?.to_vec1::<f32>())
            .unwrap_or_else(|e| panic!("native prefill mixed={mixed}: {e}"));
        let l_in = Tensor::new(prompt.as_slice(), &device)
            .and_then(|t| t.unsqueeze(0))
            .unwrap_or_else(|e| panic!("legacy input: {e}"));
        let l_prefill = legacy
            .forward(&l_in, 0)
            .and_then(|t| {
                t.squeeze(0)?
                    .squeeze(0)?
                    .to_dtype(DType::F32)?
                    .to_vec1::<f32>()
            })
            .unwrap_or_else(|e| panic!("legacy prefill mixed={mixed}: {e}"));
        let p_diff = max_abs_diff(&n_prefill, &l_prefill);
        assert!(
            p_diff < tol,
            "mixed={mixed} prefill diff {p_diff} >= tol {tol}"
        );

        let n_decode = native
            .forward_last_logits(slot, &[7], prompt.len())
            .and_then(|t| t.to_dtype(DType::F32)?.to_vec1::<f32>())
            .unwrap_or_else(|e| panic!("native decode mixed={mixed}: {e}"));
        let l_dec_in = Tensor::new(&[7u32][..], &device)
            .and_then(|t| t.unsqueeze(0))
            .unwrap_or_else(|e| panic!("legacy decode input: {e}"));
        let l_decode = legacy
            .forward(&l_dec_in, prompt.len())
            .and_then(|t| {
                t.squeeze(0)?
                    .squeeze(0)?
                    .to_dtype(DType::F32)?
                    .to_vec1::<f32>()
            })
            .unwrap_or_else(|e| panic!("legacy decode mixed={mixed}: {e}"));
        let d_diff = max_abs_diff(&n_decode, &l_decode);
        assert!(
            d_diff < tol,
            "mixed={mixed} decode diff {d_diff} >= tol {tol}"
        );
    }
}

#[test]
fn gqa_verify_ngram_draft_greedy_matches_token_by_token_greedy_and_kv_prefix() {
    use srx_llm::gqa::GqaModel;

    let dir = temp_dir("ngram-verify");
    let gguf_path = dir.join("qwen2.gguf");
    write_synthetic_gguf(&gguf_path, "qwen2");
    let mut f_ref = std::fs::File::open(&gguf_path).unwrap_or_else(|e| panic!("open gguf: {e}"));
    let ct_ref = gguf_file::Content::read(&mut f_ref).unwrap_or_else(|e| panic!("read gguf: {e}"));

    #[cfg(feature = "local-infer-metal")]
    let device = Device::new_metal(0).unwrap_or(Device::Cpu);
    #[cfg(not(feature = "local-infer-metal"))]
    let device = Device::Cpu;

    let model = GqaModel::from_gguf("qwen2", &ct_ref, &mut f_ref, &device)
        .unwrap_or_else(|e| panic!("load qwen2: {e}"));
    let vocab = model.vocab_size();
    let wrong_tok = |tok: u32| (tok + 1) % (vocab as u32);
    let prompt = [2u32, 3, 4, 5, 6];

    let argmax_id = |logits: Tensor| -> u32 {
        let vals = logits
            .to_dtype(DType::F32)
            .and_then(|t| t.to_vec1::<f32>())
            .unwrap_or_else(|e| panic!("logits f32: {e}"));
        let (idx, _) = vals
            .iter()
            .copied()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .unwrap_or_else(|| panic!("empty logits"));
        idx as u32
    };

    // Ground truth: 8 tokens of token-by-token greedy decode.
    let mut ref_arena = model.create_kv_arena(64, 64);
    let ref_slot = ref_arena.slot_mut(1);
    let mut truth = Vec::with_capacity(8);
    let mut pos = 0usize;
    let first_logits = model
        .forward_last_logits(ref_slot, &prompt, pos)
        .unwrap_or_else(|e| panic!("ref prefill: {e}"));
    pos += prompt.len();
    let mut next = argmax_id(first_logits);
    truth.push(next);
    for _ in 1..8 {
        let logits = model
            .forward_last_logits(ref_slot, &[next], pos)
            .unwrap_or_else(|e| panic!("ref decode: {e}"));
        pos += 1;
        next = argmax_id(logits);
        truth.push(next);
    }

    // Speculative verification across partial, full, and zero-match drafts + continuation.
    let mut spec_arena = model.create_kv_arena(64, 64);
    let spec_slot = spec_arena.slot_mut(1);
    let mut spos = 0usize;
    let sp_logits = model
        .forward_last_logits(spec_slot, &prompt, spos)
        .unwrap_or_else(|e| panic!("spec prefill: {e}"));
    spos += prompt.len();
    let anchor0 = argmax_id(sp_logits);
    assert_eq!(anchor0, truth[0]);
    let mut got = vec![anchor0];

    // 1. Partial match: [truth[1], truth[2], wrong] -> accept 2, emit [truth[1], truth[2], truth[3]].
    let (acc1, em1) = model
        .verify_ngram_draft_greedy(
            spec_slot,
            anchor0,
            &[truth[1], truth[2], wrong_tok(truth[3])],
            spos,
        )
        .unwrap_or_else(|e| panic!("verify partial: {e}"));
    assert_eq!(acc1, 2);
    assert_eq!(em1, vec![truth[1], truth[2], truth[3]]);
    spos += 1 + acc1;
    assert_eq!(spec_slot.valid_len(), spos);
    got.extend_from_slice(&em1);

    // 2. Full match: [truth[4], truth[5]] -> accept 2, emit [truth[4], truth[5], truth[6]].
    let (acc2, em2) = model
        .verify_ngram_draft_greedy(spec_slot, truth[3], &[truth[4], truth[5]], spos)
        .unwrap_or_else(|e| panic!("verify full: {e}"));
    assert_eq!(acc2, 2);
    assert_eq!(em2, vec![truth[4], truth[5], truth[6]]);
    spos += 1 + acc2;
    assert_eq!(spec_slot.valid_len(), spos);
    got.extend_from_slice(&em2);

    // 3. Zero match: [wrong] -> accept 0, emit [truth[7]].
    let (acc3, em3) = model
        .verify_ngram_draft_greedy(spec_slot, truth[6], &[wrong_tok(truth[7])], spos)
        .unwrap_or_else(|e| panic!("verify zero: {e}"));
    assert_eq!(acc3, 0);
    assert_eq!(em3, vec![truth[7]]);
    spos += 1 + acc3;
    assert_eq!(spec_slot.valid_len(), spos);
    got.extend_from_slice(&em3);

    assert_eq!(got, truth);

    let _ = std::fs::remove_dir_all(&dir);
}
