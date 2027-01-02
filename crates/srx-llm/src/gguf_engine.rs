#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust quantized GGUF inference engine (`candle-core` + `candle-transformers` + `llguidance`).
//!
//! Offline-only: zero `hf-hub`, zero `reqwest`, zero `onig`. Loads local GGUF files from disk and
//! masks logits per token with `llguidance::Constraint`.

use crate::gqa::GqaModel;
use crate::kv::{KvArena, KvQuant, KvSlot, SLOT_EDIT_PREDICT, parse_kv_quant_env};
use crate::{
    CacheMissReason, CacheRetention, CancelToken, GrammarConstraint, KvResidencyStats, LlmError,
    LlmUsage, ModelIntent, StreamChunk, WorkerInferReq,
};
use candle_core::quantized::gguf_file;
use candle_core::quantized::tokenizer::TokenizerFromGguf;
use candle_core::{DType, Device, Tensor};
use candle_transformers::models::{quantized_llama, quantized_qwen2, quantized_qwen3};
use llguidance::api::TopLevelGrammar;
use llguidance::toktrie::{ApproximateTokEnv, SimpleVob, TokEnv, TokRxInfo, TokTrie};
use llguidance::{Constraint, ParserFactory, token_bytes_from_tokenizer_json};
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use tokenizers::Tokenizer;

const STUB_GGUF_MAX_BYTES: u64 = 64;
const MAX_RAW_PROMPT_BYTES: usize = 512 * 1024;
const EDIT_PREDICT_MAX_PROMPT_TOKENS: usize = 2_048;
const DEFAULT_MAX_PROMPT_TOKENS: usize = 8_192;
const MAX_DECODE_TOKENS: u32 = 4_096;
const MAX_GRAMMAR_CACHE: usize = 32;
const MAX_GRAMMAR_BYTES: usize = 256 * 1024;
const PREFILL_CHUNK_TOKENS: usize = 128;
const INSTRUCT_EOT_TOKENS: &[&str] = &[
    "<|eot_id|>",
    "<|im_end|>",
    "<|endoftext|>",
    "<|end_of_text|>",
    "<end_of_turn>",
    "<|end|>",
    "[|endofturn|]",
    "<|return|>",
    "<seed:eos>",
    "<|END_OF_TURN_TOKEN|>",
    "<|eot|>",
    "<｜end▁of▁sentence｜>",
];

fn is_supported_gguf_arch(arch: &str) -> bool {
    matches!(
        arch,
        "llama"
            | "mistral"
            | "qwen2"
            | "qwen3"
            | "qwen2moe"
            | "qwen3moe"
            | "phi3"
            | "gemma3"
            | "granite"
            | "granitemoe"
            | "olmo2"
            | "olmoe"
            | "smollm3"
            | "mistral3"
            | "glm4"
            | "glm4moe"
            | "starcoder2"
            | "exaone4"
            | "gpt-oss"
            | "seed_oss"
            | "command-r"
            | "cohere2"
            | "phimoe"
            | "arcee"
            | "llama4"
            | "nemotron"
            | "internlm2"
            | "minicpm"
            | "deepseek"
            | "gemma"
            | "phi2"
            | "stablelm"
            | "exaone"
            | "ernie4_5"
            | "ernie4_5-moe"
            | "exaone-moe"
            | "dots1"
            | "bailingmoe"
            | "bailingmoe2"
            | "hunyuan-dense"
            | "hunyuan-moe"
            | "minimax-m2"
            | "pangu-embedded"
            | "orion"
            | "qwen"
            | "plamo"
            | "xverse"
            | "mellum"
            | "maincoder"
            | "codeshell"
            | "jais2"
            | "gptneox"
            | "olmo"
            | "dbrx"
            | "falcon"
            | "apertus"
            | "plamo3"
            | "arctic"
            | "chatglm"
            | "afmoe"
            | "smallthinker"
            | "cohere2moe"
            | "aion"
            | "flint"
            | "maion-coder"
            | "granite_swa"
            | "bienenelfe1"
            | "nanbeige"
            | "minicpm5_moe"
            | "ergo"
            | "beam"
            | "bitnet"
            | "maple"
            | "grovemoe"
            | "spark2_5"
            | "hy_v3"
            | "muse-glimmer"
            | "domynedge"
            | "muse-spark"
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
            | "chameleon"
            | "grok"
            | "ricursive"
    )
}

/// Returns `true` when `path` is missing or smaller than a real GGUF file (`< 64` bytes).
///
/// Callers must gate stub execution behind `--stub-engine` (`Disposition::TestStubOnly`);
/// without that flag, `srx-llm-local` fails closed instead of falling back to `LocalStubEngine`.
/// Any real GGUF (`>= 64` bytes), symlink, special file, or unsafe path stays off the stub
/// shortcut and fails closed in [`LoadedGgufModel::load`].
pub fn is_stub_gguf_path(path: &Path) -> bool {
    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .chars()
            .any(crate::fit::is_unsafe_model_path_char)
    {
        return false;
    }
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                false
            } else {
                meta.len() < STUB_GGUF_MAX_BYTES
            }
        }
    }
}

/// Whitespace allowed between JSON tokens: at most 20 characters per run. The `llguidance` default
/// (`whitespace_flexible: true`) allows an unbounded run, and greedy decoding can then emit spaces until
/// `max_tokens` (`{"answer":` followed only by whitespace).
pub const JSON_WHITESPACE_PATTERN: &str = r"[\x20\x0A\x0D\x09]{1,20}";

/// Adds the bounded whitespace rule unless the schema sets its own `x-guidance` options.
fn with_bounded_json_whitespace(mut schema: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = schema.as_object_mut() {
        obj.entry("x-guidance").or_insert_with(
            || serde_json::json!({ "whitespace_pattern": JSON_WHITESPACE_PATTERN }),
        );
    }
    schema
}

/// Compiles a [`GrammarConstraint`] into an `llguidance` [`TopLevelGrammar`].
pub fn compile_top_level_grammar(
    grammar: &GrammarConstraint,
) -> Result<Option<TopLevelGrammar>, LlmError> {
    match grammar {
        GrammarConstraint::None => Ok(None),
        GrammarConstraint::JsonObject => {
            let schema = serde_json::json!({ "type": "object" });
            Ok(Some(TopLevelGrammar::from_json_schema(
                with_bounded_json_whitespace(schema),
            )))
        }
        GrammarConstraint::JsonSchema(raw) => {
            if raw.is_empty() || raw.len() > MAX_GRAMMAR_BYTES || raw.contains('\0') {
                return Err(LlmError::GrammarRejected);
            }
            let val: serde_json::Value =
                serde_json::from_str(raw).map_err(|_| LlmError::GrammarRejected)?;
            if !matches!(
                val,
                serde_json::Value::Object(_) | serde_json::Value::Bool(_)
            ) {
                return Err(LlmError::GrammarRejected);
            }
            Ok(Some(TopLevelGrammar::from_json_schema(
                with_bounded_json_whitespace(val),
            )))
        }
        GrammarConstraint::Ebnf(raw) => {
            if raw.trim().is_empty() || raw.len() > MAX_GRAMMAR_BYTES || raw.contains('\0') {
                return Err(LlmError::GrammarRejected);
            }
            TopLevelGrammar::from_lark_or_grammar_list(raw)
                .map(Some)
                .map_err(|_| LlmError::GrammarRejected)
        }
    }
}

/// Byte-level trace result from evaluating a JSON schema with `llguidance` (no GGUF needed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrammarTraceOutcome {
    pub accepted: bool,
    pub accepted_bytes: usize,
    pub total_bytes: usize,
}

/// Validates raw UTF-8 bytes against a Lark/EBNF grammar using `llguidance`.
pub fn trace_ebnf_grammar_bytes(
    grammar: &str,
    input: &[u8],
) -> Result<GrammarTraceOutcome, String> {
    let env = ApproximateTokEnv::single_byte_env();
    let mut factory =
        ParserFactory::new_simple(&env).map_err(|e| format!("create llguidance factory: {e}"))?;
    factory.quiet();
    let tlg = compile_top_level_grammar(&GrammarConstraint::Ebnf(grammar.to_owned()))
        .map_err(|e| format!("compile grammar: {e:?}"))?
        .ok_or_else(|| "grammar constraint resolved to none".to_owned())?;
    let mut matcher = llguidance::Matcher::new(factory.create_parser(tlg));
    let mut toks = env.tokenize_bytes(input);
    let total_bytes = toks.len();
    if let Some(&eos) = env.tok_trie().eos_tokens().first() {
        toks.push(eos);
    }
    let n = matcher
        .validate_tokens(&toks)
        .map_err(|e| format!("validate tokens: {e}"))?;
    let accepted = n == toks.len();
    Ok(GrammarTraceOutcome {
        accepted,
        accepted_bytes: n.min(total_bytes),
        total_bytes,
    })
}

/// Validates raw UTF-8 bytes against a JSON schema using a single-byte `TokTrie` and `llguidance`.
pub fn trace_json_schema_bytes(schema: &str, input: &[u8]) -> Result<GrammarTraceOutcome, String> {
    let env = ApproximateTokEnv::single_byte_env();
    let mut factory =
        ParserFactory::new_simple(&env).map_err(|e| format!("create llguidance factory: {e}"))?;
    factory.quiet();
    let tlg = compile_top_level_grammar(&GrammarConstraint::JsonSchema(schema.to_owned()))
        .map_err(|e| format!("compile grammar: {e:?}"))?
        .ok_or_else(|| "grammar constraint resolved to none".to_owned())?;
    let mut matcher = llguidance::Matcher::new(factory.create_parser(tlg));
    let toks = env.tokenize_bytes(input);
    let n = matcher
        .validate_tokens(&toks)
        .map_err(|e| format!("validate tokens: {e}"))?;
    let accepted = n == toks.len();
    Ok(GrammarTraceOutcome {
        accepted,
        accepted_bytes: n,
        total_bytes: toks.len(),
    })
}

/// Backend selector controlling native pure-Rust GQA vs legacy `candle-transformers` weights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvBackend {
    Native,
    Legacy,
}

/// Reads `SRX_LLM_LOCAL_KV_BACKEND` (`"legacy"` selects legacy fallback; default is `Native`).
pub fn selected_kv_backend() -> KvBackend {
    match std::env::var("SRX_LLM_LOCAL_KV_BACKEND") {
        Ok(v) if v.eq_ignore_ascii_case("legacy") => KvBackend::Legacy,
        _ => KvBackend::Native,
    }
}

/// Supported quantized GGUF model families in pure Rust.
pub enum QuantizedModel {
    Native { model: Box<GqaModel>, kv: KvArena },
    Llama(quantized_llama::ModelWeights),
    Qwen2(quantized_qwen2::ModelWeights),
    Qwen3(quantized_qwen3::ModelWeights),
}

impl QuantizedModel {
    fn clear_kv_cache(&mut self) {
        match self {
            Self::Native { kv, .. } => kv.clear_all(),
            Self::Llama(m) => m.clear_kv_cache(),
            Self::Qwen2(m) => m.clear_kv_cache(),
            Self::Qwen3(m) => m.clear_kv_cache(),
        }
    }

    fn backend_label(&self) -> &'static str {
        match self {
            Self::Native { .. } => "native",
            Self::Llama(_) | Self::Qwen2(_) | Self::Qwen3(_) => "legacy",
        }
    }

    fn legacy_forward(&mut self, input: &Tensor, index_pos: usize) -> candle_core::Result<Tensor> {
        match self {
            Self::Native { .. } => {
                candle_core::bail!("legacy_forward called on native backend")
            }
            Self::Llama(m) => m.forward(input, index_pos),
            Self::Qwen2(m) => m.forward(input, index_pos),
            Self::Qwen3(m) => m.forward(input, index_pos),
        }
    }
}

/// Detected instruct chat template style inferred from the embedded GGUF vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChatTemplateStyle {
    ChatMl,
    Llama3,
    Llama4,
    DeepSeek3,
    Glm4,
    Harmony,
    Phi3,
    Gemma,
    Granite,
    Olmo,
    Exaone,
    SeedOss,
    CommandR,
    Mistral,
    MiniCpm,
    Raw,
}

/// Resident quantized GGUF model paired with its embedded tokenizer and `llguidance` factory.
pub struct LoadedGgufModel {
    pub arch: String,
    device: Device,
    model: QuantizedModel,
    tokenizer: Tokenizer,
    parser_factory: ParserFactory,
    grammar_cache: Vec<(GrammarConstraint, Constraint)>,
    cached_prompt_ids: Vec<u32>,
    eos_token: u32,
    stop_tokens: Vec<u32>,
    bos_token: Option<u32>,
    chat_template: ChatTemplateStyle,
    has_think_tags: bool,
    pub vocab_size: usize,
    pub weight_bytes: u64,
}

impl LoadedGgufModel {
    /// Loads a local quantized GGUF file using the environment-selected [`KvBackend`].
    pub fn load(path: &Path) -> Result<Self, LlmError> {
        Self::load_with_backend(path, selected_kv_backend())
    }

    /// Loads a local quantized GGUF file with an explicit [`KvBackend`] and env-selected [`KvQuant`].
    pub fn load_with_backend(path: &Path, backend: KvBackend) -> Result<Self, LlmError> {
        Self::load_with_backend_and_quant(path, backend, parse_kv_quant_env())
    }

    /// Loads a local quantized GGUF file with explicit [`KvBackend`] and [`KvQuant`].
    pub fn load_with_backend_and_quant(
        path: &Path,
        backend: KvBackend,
        quant: KvQuant,
    ) -> Result<Self, LlmError> {
        let (mut file, file_meta) = crate::fit::open_verified_regular_readonly(path, "gguf")?;
        let weight_bytes = file_meta.len();
        let ct = gguf_file::Content::read(&mut file).map_err(|e| LlmError::TransportFailed {
            detail: format!("parse gguf header {}: {e}", path.display()),
        })?;

        let arch = ct
            .metadata
            .get("general.architecture")
            .and_then(|v| v.to_string().ok())
            .map(|s| s.to_ascii_lowercase())
            .ok_or_else(|| LlmError::TransportFailed {
                detail: "gguf missing general.architecture metadata".to_owned(),
            })?;
        if !is_supported_gguf_arch(&arch) {
            return Err(LlmError::UnsupportedModelArch { arch });
        }

        let tokenizer = Tokenizer::from_gguf(&ct).map_err(|e| LlmError::TransportFailed {
            detail: format!("load gguf tokenizer: {e}"),
        })?;

        let tok_json_str = tokenizer
            .to_string(false)
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("serialize tokenizer json: {e}"),
            })?;
        let tok_json: serde_json::Value =
            serde_json::from_str(&tok_json_str).map_err(|e| LlmError::TransportFailed {
                detail: format!("parse serialized tokenizer json: {e}"),
            })?;
        let mut token_bytes =
            token_bytes_from_tokenizer_json(&tok_json).map_err(|e| LlmError::TransportFailed {
                detail: format!("extract toktrie token bytes: {e}"),
            })?;

        let tok_vocab = tokenizer.get_vocab_size(true);
        if token_bytes.len() < tok_vocab {
            token_bytes.resize(tok_vocab, Vec::new());
        }
        if token_bytes.is_empty() {
            return Err(LlmError::TransportFailed {
                detail: "gguf tokenizer contains zero tokens".to_owned(),
            });
        }
        let vocab_size = token_bytes.len();
        let vocab_u32 = u32::try_from(vocab_size).map_err(|_| LlmError::TransportFailed {
            detail: "gguf vocabulary size exceeds u32".to_owned(),
        })?;

        let raw_eos = ct
            .metadata
            .get("tokenizer.ggml.eos_token_id")
            .and_then(gguf_meta_to_u32)
            .unwrap_or(0);
        let eos_token = raw_eos.min(vocab_u32.saturating_sub(1));
        let (stop_tokens, tok_end_of_turn) = collect_stop_tokens(&tokenizer, eos_token, vocab_u32);
        let (chat_template, has_think_tags) = detect_chat_template(&tokenizer, vocab_u32);
        let bos_token = ct
            .metadata
            .get("tokenizer.ggml.bos_token_id")
            .and_then(gguf_meta_to_u32)
            .filter(|&id| id < vocab_u32);

        let info = TokRxInfo {
            vocab_size: vocab_u32,
            tok_eos: eos_token,
            tok_bos: bos_token,
            tok_pad: None,
            tok_unk: None,
            tok_end_of_turn,
        };
        let trie = TokTrie::from(&info, &token_bytes);
        let tok_env: TokEnv = Arc::new(ApproximateTokEnv::new(trie));
        let mut parser_factory =
            ParserFactory::new_simple(&tok_env).map_err(|e| LlmError::TransportFailed {
                detail: format!("create llguidance factory: {e}"),
            })?;
        parser_factory.quiet();

        let device = select_device();
        let (device, model) = if device.is_metal() {
            let warmup_tok = bos_token.unwrap_or(eos_token);
            let metal_res =
                load_weights_on_device(&arch, ct, &mut file, &device, backend, quant, weight_bytes)
                    .and_then(|mut w| {
                        prewarm_model(&mut w, &device, warmup_tok)?;
                        Ok(w)
                    });
            match metal_res {
                Ok(w) => (device, w),
                Err(err @ LlmError::UnsupportedModelArch { .. }) => return Err(err),
                Err(err) => {
                    eprintln!("srx-llm-local: metal warmup failed ({err}); falling back to cpu");
                    file.seek(SeekFrom::Start(0))
                        .map_err(|e| LlmError::TransportFailed {
                            detail: format!("rewind gguf {}: {e}", path.display()),
                        })?;
                    let cpu_ct = gguf_file::Content::read(&mut file).map_err(|e| {
                        LlmError::TransportFailed {
                            detail: format!("reparse gguf header {}: {e}", path.display()),
                        }
                    })?;
                    let cpu_dev = Device::Cpu;
                    let w = load_weights_on_device(
                        &arch,
                        cpu_ct,
                        &mut file,
                        &cpu_dev,
                        backend,
                        quant,
                        weight_bytes,
                    )?;
                    (cpu_dev, w)
                }
            }
        } else {
            let w = load_weights_on_device(
                &arch,
                ct,
                &mut file,
                &device,
                backend,
                quant,
                weight_bytes,
            )?;
            (device, w)
        };

        Ok(Self {
            arch,
            device,
            model,
            tokenizer,
            parser_factory,
            grammar_cache: Vec::new(),
            cached_prompt_ids: Vec::new(),
            eos_token,
            stop_tokens,
            bos_token,
            chat_template,
            has_think_tags,
            vocab_size,
            weight_bytes,
        })
    }

    /// Runs greedy autoregressive decoding with optional per-token `llguidance` grammar masking.
    pub fn generate_stream(
        &mut self,
        req: &WorkerInferReq,
        cancel: &CancelToken,
        mut on_chunk: impl FnMut(StreamChunk),
    ) -> Result<(), LlmError> {
        let mut constraint = self.get_or_build_constraint(&req.grammar)?;

        if req.prompt.len() > MAX_RAW_PROMPT_BYTES {
            return Err(LlmError::TransportFailed {
                detail: format!("prompt exceeds {MAX_RAW_PROMPT_BYTES} byte cap"),
            });
        }
        let formatted = format_instruct_prompt(
            self.chat_template,
            self.has_think_tags,
            req.intent,
            &req.grammar,
            req.prompt.as_str(),
        );
        let encoding = self
            .tokenizer
            .encode(formatted.as_ref(), true)
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("tokenize prompt: {e}"),
            })?;
        let mut prompt_ids: Vec<u32> = encoding.get_ids().to_vec();
        let slot_id = KvArena::slot_for_intent(req.intent);
        let prompt_cap = match &mut self.model {
            QuantizedModel::Native { model, kv } => kv
                .slot_mut(slot_id)
                .max_tokens()
                .min(model.max_rope_len())
                .saturating_sub(1)
                .max(1),
            _ => {
                if req.intent == ModelIntent::EditPredict {
                    EDIT_PREDICT_MAX_PROMPT_TOKENS
                } else {
                    DEFAULT_MAX_PROMPT_TOKENS
                }
            }
        };
        if prompt_ids.len() > prompt_cap {
            let drain_len = prompt_ids.len() - prompt_cap;
            let head_keep = (prompt_cap / 4).min(512).min(prompt_ids.len());
            let end = head_keep.saturating_add(drain_len).min(prompt_ids.len());
            prompt_ids.drain(head_keep..end);
        }
        if prompt_ids.is_empty() {
            prompt_ids.push(self.bos_token.unwrap_or(self.eos_token));
        }

        let input_tokens = u32::try_from(prompt_ids.len()).unwrap_or(u32::MAX);
        let max_steps = req.max_tokens.clamp(1, MAX_DECODE_TOKENS) as usize;
        let ngram_enabled = ngram_draft_enabled();
        let ephemeral_mode = req.cache_retention == CacheRetention::None;
        let is_native = matches!(&self.model, QuantizedModel::Native { .. });
        let mut drafter =
            (ngram_enabled && is_native).then(|| BufferNgramDrafter::new(&prompt_ids));
        let mut ephemeral_slot: Option<KvSlot> = None;

        let (reused_tokens, mut pos, mut pending_tokens, cache_miss_reason, slot_token_limit): (
            usize,
            usize,
            Vec<u32>,
            Option<CacheMissReason>,
            Option<usize>,
        ) = if ephemeral_mode {
            let limit = match &mut self.model {
                QuantizedModel::Native { model, kv } => {
                    let rope_cap = model.max_rope_len().max(1);
                    let cap = prompt_ids
                        .len()
                        .saturating_add(max_steps)
                        .min(rope_cap)
                        .max(1);
                    ephemeral_slot = Some(kv.new_ephemeral_slot(cap));
                    Some(cap)
                }
                legacy => {
                    legacy.clear_kv_cache();
                    self.cached_prompt_ids.clear();
                    None
                }
            };
            (
                0,
                0,
                prompt_ids,
                Some(CacheMissReason::CacheRetentionNone),
                limit,
            )
        } else {
            match &mut self.model {
                QuantizedModel::Native { model, kv } => {
                    let rope_cap = model.max_rope_len();
                    let slot = kv.slot_mut(slot_id);
                    let limit = Some(slot.max_tokens().min(rope_cap));
                    let had_prior = slot.valid_len() > 0;
                    let lcp = slot.longest_common_prefix(&prompt_ids);
                    let desired = if lcp == prompt_ids.len() && lcp > 0 {
                        lcp - 1
                    } else {
                        lcp
                    };
                    let reused = slot.truncate_for_reuse(desired);
                    let miss = if reused == 0 && had_prior {
                        Some(CacheMissReason::PrefixChanged)
                    } else {
                        None
                    };
                    (reused, reused, prompt_ids[reused..].to_vec(), miss, limit)
                }
                _ => {
                    let had_prior = !self.cached_prompt_ids.is_empty();
                    if had_prior
                        && prompt_ids.len() > self.cached_prompt_ids.len()
                        && prompt_ids.starts_with(&self.cached_prompt_ids)
                    {
                        let reused = self.cached_prompt_ids.len();
                        (reused, reused, prompt_ids[reused..].to_vec(), None, None)
                    } else {
                        self.model.clear_kv_cache();
                        self.cached_prompt_ids.clear();
                        let miss = if had_prior {
                            Some(CacheMissReason::PrefixChanged)
                        } else {
                            None
                        };
                        (0, 0, prompt_ids, miss, None)
                    }
                }
            }
        };
        let cached_input_tokens = u32::try_from(reused_tokens).unwrap_or(u32::MAX);

        let mut output_tokens = 0u32;
        let mut seq = 0u64;
        let mut emitted_done = false;
        let mut decoder = IncrementalDecoder::new();

        let res: Result<(), LlmError> = (|| {
            while pending_tokens.len() > PREFILL_CHUNK_TOKENS {
                if cancel.is_cancelled() {
                    return Err(LlmError::StreamCancelled);
                }
                let chunk: Vec<u32> = pending_tokens.drain(..PREFILL_CHUNK_TOKENS).collect();
                if let Err(e) =
                    self.forward_prefill_chunk(slot_id, ephemeral_slot.as_mut(), &chunk, pos)
                {
                    if !ephemeral_mode {
                        self.clear_active_slot(slot_id);
                    }
                    return Err(e);
                }
                pos = pos.saturating_add(chunk.len());
            }

            for step_idx in 0..max_steps {
                if cancel.is_cancelled() {
                    return Err(LlmError::StreamCancelled);
                }

                if let Some(ref mut c) = constraint {
                    let step_res = c.compute_mask().map_err(|_| LlmError::GrammarRejected)?;
                    if step_res.is_stop() {
                        break;
                    }
                    let sampled: Option<u32> = if step_res.unconditional_splice().is_some() {
                        // Grammar unconditionally forces token(s); skip GPU forward and logit readback.
                        None
                    } else if let Some(ref mask) = step_res.sample_mask {
                        if mask.num_set() == 1 {
                            // Single allowed token; skip GPU forward and logit readback.
                            let Some(only) =
                                mask.first_bit_set().and_then(|v| u32::try_from(v).ok())
                            else {
                                break;
                            };
                            Some(only)
                        } else {
                            if slot_token_limit
                                .is_some_and(|lim| pos.saturating_add(pending_tokens.len()) > lim)
                            {
                                break;
                            }
                            let logits = match self.forward_last_logits(
                                slot_id,
                                ephemeral_slot.as_mut(),
                                &pending_tokens,
                                pos,
                            ) {
                                Ok(t) => t,
                                Err(e) => {
                                    if !ephemeral_mode {
                                        self.clear_active_slot(slot_id);
                                    }
                                    return Err(e);
                                }
                            };
                            pos = pos.saturating_add(pending_tokens.len());
                            pending_tokens.clear();
                            let Some(tok) = pick_argmax_tensor_vob(&logits, mask)? else {
                                break;
                            };
                            Some(tok)
                        }
                    } else {
                        if slot_token_limit
                            .is_some_and(|lim| pos.saturating_add(pending_tokens.len()) > lim)
                        {
                            break;
                        }
                        let logits = match self.forward_last_logits(
                            slot_id,
                            ephemeral_slot.as_mut(),
                            &pending_tokens,
                            pos,
                        ) {
                            Ok(t) => t,
                            Err(e) => {
                                if !ephemeral_mode {
                                    self.clear_active_slot(slot_id);
                                }
                                return Err(e);
                            }
                        };
                        pos = pos.saturating_add(pending_tokens.len());
                        pending_tokens.clear();
                        Some(pick_argmax_tensor(&logits)?)
                    };
                    let commit = c
                        .commit_token(sampled)
                        .map_err(|_| LlmError::GrammarRejected)?;
                    let emitted: Vec<u32> = if !commit.ff_tokens.is_empty() {
                        commit.ff_tokens
                    } else if let Some(tok) = sampled {
                        vec![tok]
                    } else {
                        Vec::new()
                    };
                    if emitted.is_empty() {
                        if commit.stop {
                            break;
                        }
                        continue;
                    }
                    let hit_stop = emitted.iter().any(|&t| self.is_stop_token(t));
                    let visible: Vec<u32> = emitted
                        .iter()
                        .copied()
                        .take_while(|&t| !self.is_stop_token(t))
                        .collect();
                    output_tokens = output_tokens
                        .saturating_add(u32::try_from(emitted.len()).unwrap_or(u32::MAX));
                    seq = seq.saturating_add(1);
                    let is_last = commit.stop
                        || hit_stop
                        || output_tokens >= max_steps as u32
                        || step_idx + 1 == max_steps;
                    let text_delta = decoder.push_and_take(&self.tokenizer, &visible, is_last);
                    if is_last {
                        emitted_done = true;
                        on_chunk(StreamChunk {
                            seq,
                            text_delta,
                            done: true,
                            usage: Some(LlmUsage {
                                input_tokens,
                                cached_input_tokens,
                                cache_creation_input_tokens: 0,
                                output_tokens,
                                cache_miss_reason,
                                estimated_usd_micros: 0,
                            }),
                        });
                        break;
                    }
                    on_chunk(StreamChunk {
                        seq,
                        text_delta,
                        done: false,
                        usage: None,
                    });
                    pending_tokens.extend_from_slice(&emitted);
                } else {
                    let remaining = max_steps.saturating_sub(output_tokens as usize);
                    if remaining == 0 {
                        break;
                    }
                    let slot_draft_cap = slot_token_limit.map_or(NGRAM_MAX_DRAFT_TOKENS, |lim| {
                        lim.saturating_sub(pos.saturating_add(1))
                    });
                    let max_draft = remaining
                        .saturating_sub(1)
                        .min(NGRAM_MAX_DRAFT_TOKENS)
                        .min(slot_draft_cap);
                    let draft = if let Some(ref d) = drafter
                        && pending_tokens.len() == 1
                        && max_draft > 0
                    {
                        d.propose(max_draft, &self.stop_tokens)
                    } else {
                        Vec::new()
                    };
                    if !draft.is_empty() {
                        let anchor = pending_tokens[0];
                        let (accepted, emitted) = match self.verify_ngram_draft_greedy(
                            slot_id,
                            ephemeral_slot.as_mut(),
                            anchor,
                            &draft,
                            pos,
                        ) {
                            Ok(pair) => pair,
                            Err(e) => {
                                if !ephemeral_mode {
                                    self.clear_active_slot(slot_id);
                                }
                                return Err(e);
                            }
                        };
                        pos = pos.saturating_add(1 + accepted);
                        pending_tokens.clear();
                        if let Some(ref mut d) = drafter {
                            d.record_outcome(accepted);
                        }
                        let hit_stop = emitted.iter().any(|&t| self.is_stop_token(t));
                        let visible: Vec<u32> = emitted
                            .iter()
                            .copied()
                            .take_while(|&t| !self.is_stop_token(t))
                            .collect();
                        if visible.is_empty() {
                            break;
                        }
                        output_tokens = output_tokens
                            .saturating_add(u32::try_from(visible.len()).unwrap_or(u32::MAX));
                        if let Some(ref mut d) = drafter {
                            d.push_tokens(&visible);
                        }
                        seq = seq.saturating_add(1);
                        let reached_slot_cap =
                            slot_token_limit.is_some_and(|lim| pos.saturating_add(1) > lim);
                        let is_last =
                            hit_stop || (output_tokens as usize) >= max_steps || reached_slot_cap;
                        let text_delta = decoder.push_and_take(&self.tokenizer, &visible, is_last);
                        if is_last {
                            emitted_done = true;
                            on_chunk(StreamChunk {
                                seq,
                                text_delta,
                                done: true,
                                usage: Some(LlmUsage {
                                    input_tokens,
                                    cached_input_tokens,
                                    cache_creation_input_tokens: 0,
                                    output_tokens,
                                    cache_miss_reason,
                                    estimated_usd_micros: 0,
                                }),
                            });
                            break;
                        }
                        on_chunk(StreamChunk {
                            seq,
                            text_delta,
                            done: false,
                            usage: None,
                        });
                        if let Some(&bonus) = visible.last() {
                            pending_tokens.push(bonus);
                        }
                        continue;
                    }
                    if let Some(ref mut d) = drafter {
                        d.tick_cooldown();
                    }
                    if slot_token_limit
                        .is_some_and(|lim| pos.saturating_add(pending_tokens.len()) > lim)
                    {
                        break;
                    }
                    let logits = match self.forward_last_logits(
                        slot_id,
                        ephemeral_slot.as_mut(),
                        &pending_tokens,
                        pos,
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            if !ephemeral_mode {
                                self.clear_active_slot(slot_id);
                            }
                            return Err(e);
                        }
                    };
                    pos = pos.saturating_add(pending_tokens.len());
                    pending_tokens.clear();
                    let next_tok = pick_argmax_tensor(&logits)?;
                    if self.is_stop_token(next_tok) {
                        break;
                    }
                    output_tokens = output_tokens.saturating_add(1);
                    if let Some(ref mut d) = drafter {
                        d.push_tokens(&[next_tok]);
                    }
                    seq = seq.saturating_add(1);
                    let reached_slot_cap =
                        slot_token_limit.is_some_and(|lim| pos.saturating_add(1) > lim);
                    let is_last = (output_tokens as usize) >= max_steps || reached_slot_cap;
                    let text_delta = decoder.push_and_take(&self.tokenizer, &[next_tok], is_last);
                    if is_last {
                        emitted_done = true;
                        on_chunk(StreamChunk {
                            seq,
                            text_delta,
                            done: true,
                            usage: Some(LlmUsage {
                                input_tokens,
                                cached_input_tokens,
                                cache_creation_input_tokens: 0,
                                output_tokens,
                                cache_miss_reason,
                                estimated_usd_micros: 0,
                            }),
                        });
                        break;
                    }
                    on_chunk(StreamChunk {
                        seq,
                        text_delta,
                        done: false,
                        usage: None,
                    });
                    pending_tokens.push(next_tok);
                }
            }

            if !emitted_done {
                let tail = decoder.push_and_take(&self.tokenizer, &[], true);
                seq = seq.saturating_add(1);
                on_chunk(StreamChunk {
                    seq,
                    text_delta: tail,
                    done: true,
                    usage: Some(LlmUsage {
                        input_tokens,
                        cached_input_tokens,
                        cache_creation_input_tokens: 0,
                        output_tokens,
                        cache_miss_reason,
                        estimated_usd_micros: 0,
                    }),
                });
            }
            Ok(())
        })();

        if ephemeral_mode && !is_native {
            self.model.clear_kv_cache();
            self.cached_prompt_ids.clear();
        }
        res
    }

    fn forward_prefill_chunk(
        &mut self,
        slot_id: usize,
        ephemeral: Option<&mut KvSlot>,
        tokens: &[u32],
        index_pos: usize,
    ) -> Result<(), LlmError> {
        match &mut self.model {
            QuantizedModel::Native { model, kv } => {
                let slot = match ephemeral {
                    Some(eph) => eph,
                    None => kv.slot_mut(slot_id),
                };
                model
                    .forward_prefill_chunk(slot, tokens, index_pos)
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("native prefill chunk failed: {e}"),
                    })
            }
            _ => {
                let _ = self.forward_last_logits(slot_id, ephemeral, tokens, index_pos)?;
                Ok(())
            }
        }
    }

    /// Runs a raw forward pass and returns 1D `[vocab_size]` `F32` logits for the last token.
    pub fn forward_raw_logits(
        &mut self,
        tokens: &[u32],
        index_pos: usize,
        slot_id: usize,
    ) -> Result<Tensor, LlmError> {
        self.forward_last_logits(slot_id, None, tokens, index_pos)?
            .to_dtype(DType::F32)
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("cast logits to f32: {e}"),
            })
    }

    fn forward_last_logits(
        &mut self,
        slot_id: usize,
        ephemeral: Option<&mut KvSlot>,
        tokens: &[u32],
        index_pos: usize,
    ) -> Result<Tensor, LlmError> {
        match &mut self.model {
            QuantizedModel::Native { model, kv } => {
                let slot = match ephemeral {
                    Some(eph) => eph,
                    None => kv.slot_mut(slot_id),
                };
                model
                    .forward_last_logits(slot, tokens, index_pos)
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("native model forward failed: {e}"),
                    })
            }
            legacy => {
                let input = Tensor::new(tokens, &self.device)
                    .and_then(|t| t.unsqueeze(0))
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("build input tensor: {e}"),
                    })?;
                let out = legacy.legacy_forward(&input, index_pos).map_err(|e| {
                    LlmError::TransportFailed {
                        detail: format!("model forward failed: {e}"),
                    }
                })?;
                self.cached_prompt_ids.extend_from_slice(tokens);
                slice_last_logits(out)
            }
        }
    }

    fn verify_ngram_draft_greedy(
        &mut self,
        slot_id: usize,
        ephemeral: Option<&mut KvSlot>,
        anchor_token: u32,
        draft_tokens: &[u32],
        index_pos: usize,
    ) -> Result<(usize, Vec<u32>), LlmError> {
        match &mut self.model {
            QuantizedModel::Native { model, kv } => {
                let slot = match ephemeral {
                    Some(eph) => eph,
                    None => kv.slot_mut(slot_id),
                };
                model
                    .verify_ngram_draft_greedy(slot, anchor_token, draft_tokens, index_pos)
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("native ngram draft verify failed: {e}"),
                    })
            }
            _ => Err(LlmError::TransportFailed {
                detail: "ngram draft verify requires native GqaModel".to_owned(),
            }),
        }
    }

    fn clear_active_slot(&mut self, slot_id: usize) {
        match &mut self.model {
            QuantizedModel::Native { kv, .. } => kv.clear_slot(slot_id),
            legacy => {
                legacy.clear_kv_cache();
                self.cached_prompt_ids.clear();
            }
        }
    }

    /// Returns the active compute device label (`"metal"` or `"cpu"`).
    pub fn device_label(&self) -> &'static str {
        match self.device {
            Device::Metal(_) => "metal",
            _ => "cpu",
        }
    }

    /// Returns the active KV/decoder backend label (`"native"` or `"legacy"`).
    pub fn backend_label(&self) -> &'static str {
        self.model.backend_label()
    }

    /// Returns live KV-cache residency telemetry for the native backend.
    pub fn kv_stats(&self) -> Option<KvResidencyStats> {
        match &self.model {
            QuantizedModel::Native { kv, .. } => Some(kv.stats()),
            _ => None,
        }
    }

    /// Clears the model KV cache to reclaim idle attention memory.
    pub fn clear_kv_cache(&mut self) {
        self.model.clear_kv_cache();
        self.cached_prompt_ids.clear();
    }

    fn get_or_build_constraint(
        &mut self,
        grammar: &GrammarConstraint,
    ) -> Result<Option<Constraint>, LlmError> {
        if matches!(grammar, GrammarConstraint::None) {
            return Ok(None);
        }
        if let Some(pos) = self.grammar_cache.iter().position(|(k, _)| k == grammar) {
            let entry = self.grammar_cache.remove(pos);
            let cloned = entry.1.deep_clone();
            self.grammar_cache.push(entry);
            return Ok(Some(cloned));
        }
        let Some(tlg) = compile_top_level_grammar(grammar)? else {
            return Ok(None);
        };
        let parser = self
            .parser_factory
            .create_parser(tlg)
            .map_err(|_| LlmError::GrammarRejected)?;
        let mut c = Constraint::new(parser);
        c.start_without_prompt();
        if self.grammar_cache.len() >= MAX_GRAMMAR_CACHE {
            self.grammar_cache.remove(0);
        }
        self.grammar_cache.push((grammar.clone(), c.deep_clone()));
        Ok(Some(c))
    }

    fn is_stop_token(&self, id: u32) -> bool {
        id == self.eos_token || self.stop_tokens.contains(&id)
    }
}

/// Collects EOS and well-known instruct end-of-turn stop token IDs within `vocab_u32`.
fn collect_stop_tokens(
    tokenizer: &Tokenizer,
    eos_token: u32,
    vocab_u32: u32,
) -> (Vec<u32>, Option<u32>) {
    let mut stops = vec![eos_token];
    let mut eot: Option<u32> = None;
    for tok in INSTRUCT_EOT_TOKENS {
        if let Some(id) = tokenizer.token_to_id(tok)
            && id < vocab_u32
        {
            if !stops.contains(&id) {
                stops.push(id);
            }
            if id != eos_token && eot.is_none() {
                eot = Some(id);
            }
        }
    }
    (stops, eot)
}

/// Detects `ChatML`, `Llama-3`, `Llama-4`, `DeepSeek3`, `Glm4`, `Harmony`, `Phi3`, `Olmo`, `Gemma`, `Granite`, `Exaone`, `SeedOss`, `CommandR`, `Mistral`, `MiniCpm`, or raw prompt style from embedded tokenizer special tokens.
fn detect_chat_template(tokenizer: &Tokenizer, vocab_u32: u32) -> (ChatTemplateStyle, bool) {
    let has_tok = |t: &str| tokenizer.token_to_id(t).is_some_and(|id| id < vocab_u32);
    let has_think = has_tok("<think>") && has_tok("</think>");
    if has_tok("<|im_start|>") && has_tok("<|im_end|>") {
        (ChatTemplateStyle::ChatMl, has_think)
    } else if has_tok("<|start_header_id|>")
        && has_tok("<|end_header_id|>")
        && has_tok("<|eot_id|>")
    {
        (ChatTemplateStyle::Llama3, has_think)
    } else if has_tok("<|header_start|>") && has_tok("<|header_end|>") && has_tok("<|eot|>") {
        (ChatTemplateStyle::Llama4, has_think)
    } else if has_tok("<｜User｜>")
        && has_tok("<｜Assistant｜>")
        && has_tok("<｜end▁of▁sentence｜>")
    {
        (ChatTemplateStyle::DeepSeek3, has_think)
    } else if has_tok("[gMASK]")
        && has_tok("<sop>")
        && has_tok("<|user|>")
        && has_tok("<|assistant|>")
    {
        (ChatTemplateStyle::Glm4, has_think)
    } else if has_tok("<|start|>")
        && has_tok("<|channel|>")
        && has_tok("<|message|>")
        && has_tok("<|end|>")
    {
        (ChatTemplateStyle::Harmony, has_think)
    } else if has_tok("<|user|>") && has_tok("<|assistant|>") && has_tok("<|end|>") {
        (ChatTemplateStyle::Phi3, has_think)
    } else if has_tok("<|user|>") && has_tok("<|assistant|>") && has_tok("<|endoftext|>") {
        (ChatTemplateStyle::Olmo, has_think)
    } else if has_tok("<start_of_turn>") && has_tok("<end_of_turn>") {
        (ChatTemplateStyle::Gemma, has_think)
    } else if has_tok("<|start_of_role|>")
        && has_tok("<|end_of_role|>")
        && has_tok("<|end_of_text|>")
    {
        (ChatTemplateStyle::Granite, has_think)
    } else if has_tok("[|user|]") && has_tok("[|assistant|]") && has_tok("[|endofturn|]") {
        (ChatTemplateStyle::Exaone, has_think)
    } else if has_tok("<seed:bos>") && has_tok("<seed:eos>") {
        (ChatTemplateStyle::SeedOss, has_think)
    } else if has_tok("<|START_OF_TURN_TOKEN|>")
        && has_tok("<|USER_TOKEN|>")
        && has_tok("<|CHATBOT_TOKEN|>")
        && has_tok("<|END_OF_TURN_TOKEN|>")
    {
        (ChatTemplateStyle::CommandR, has_think)
    } else if has_tok("[INST]") && has_tok("[/INST]") {
        (ChatTemplateStyle::Mistral, has_think)
    } else if has_tok("<用户>") && has_tok("<AI>") {
        (ChatTemplateStyle::MiniCpm, has_think)
    } else {
        (ChatTemplateStyle::Raw, has_think)
    }
}

/// Wraps prompts in the detected instruct template while keeping `EditPredict` and pre-wrapped prompts raw.
fn format_instruct_prompt<'a>(
    style: ChatTemplateStyle,
    has_think_tags: bool,
    intent: ModelIntent,
    grammar: &GrammarConstraint,
    prompt: &'a str,
) -> std::borrow::Cow<'a, str> {
    if intent == ModelIntent::EditPredict {
        return std::borrow::Cow::Borrowed(prompt);
    }
    match style {
        ChatTemplateStyle::Raw => std::borrow::Cow::Borrowed(prompt),
        ChatTemplateStyle::ChatMl => {
            if prompt.contains("<|im_start|>") {
                std::borrow::Cow::Borrowed(prompt)
            } else if has_think_tags && !matches!(grammar, GrammarConstraint::None) {
                std::borrow::Cow::Owned(format!(
                    "<|im_start|>user\n{prompt}<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n"
                ))
            } else {
                std::borrow::Cow::Owned(format!(
                    "<|im_start|>user\n{prompt}<|im_end|>\n<|im_start|>assistant\n"
                ))
            }
        }
        ChatTemplateStyle::Llama3 => {
            if prompt.contains("<|start_header_id|>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!(
                    "<|start_header_id|>user<|end_header_id|>\n\n{prompt}<|eot_id|><|start_header_id|>assistant<|end_header_id|>\n\n"
                ))
            }
        }
        ChatTemplateStyle::Llama4 => {
            if prompt.contains("<|header_start|>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!(
                    "<|header_start|>user<|header_end|>\n\n{prompt}<|eot|><|header_start|>assistant<|header_end|>\n\n"
                ))
            }
        }
        ChatTemplateStyle::DeepSeek3 => {
            if prompt.contains("<｜User｜>") {
                std::borrow::Cow::Borrowed(prompt)
            } else if has_think_tags && !matches!(grammar, GrammarConstraint::None) {
                std::borrow::Cow::Owned(format!(
                    "<｜User｜>{prompt}<｜Assistant｜><think>\n\n</think>\n"
                ))
            } else {
                std::borrow::Cow::Owned(format!("<｜User｜>{prompt}<｜Assistant｜>"))
            }
        }
        ChatTemplateStyle::Phi3 => {
            if prompt.contains("<|user|>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!("<|user|>\n{prompt}<|end|>\n<|assistant|>\n"))
            }
        }
        ChatTemplateStyle::Gemma => {
            if prompt.contains("<start_of_turn>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!(
                    "<start_of_turn>user\n{prompt}<end_of_turn>\n<start_of_turn>model\n"
                ))
            }
        }
        ChatTemplateStyle::Granite => {
            if prompt.contains("<|start_of_role|>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!(
                    "<|start_of_role|>user<|end_of_role|>{prompt}<|end_of_text|>\n<|start_of_role|>assistant<|end_of_role|>"
                ))
            }
        }
        ChatTemplateStyle::Olmo => {
            if prompt.contains("<|user|>") || prompt.contains("<|assistant|>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!("<|user|>\n{prompt}\n<|assistant|>\n"))
            }
        }
        ChatTemplateStyle::Exaone => {
            if prompt.contains("[|user|]") || prompt.contains("[|assistant|]") {
                std::borrow::Cow::Borrowed(prompt)
            } else if has_think_tags
                && matches!(
                    grammar,
                    GrammarConstraint::JsonSchema(_) | GrammarConstraint::Ebnf(_)
                )
            {
                std::borrow::Cow::Owned(format!(
                    "[|user|]{prompt}\n[|assistant|]<think>\n</think>\n"
                ))
            } else {
                std::borrow::Cow::Owned(format!("[|user|]{prompt}\n[|assistant|]"))
            }
        }
        ChatTemplateStyle::Mistral => {
            if prompt.contains("[INST]") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!("[INST] {prompt} [/INST]"))
            }
        }
        ChatTemplateStyle::Glm4 => {
            if prompt.contains("[gMASK]") || prompt.contains("<|user|>") {
                std::borrow::Cow::Borrowed(prompt)
            } else if has_think_tags && !matches!(grammar, GrammarConstraint::None) {
                std::borrow::Cow::Owned(format!(
                    "[gMASK]<sop><|user|>\n{prompt}<|assistant|>\n<think>\n\n</think>\n"
                ))
            } else {
                std::borrow::Cow::Owned(format!("[gMASK]<sop><|user|>\n{prompt}<|assistant|>\n"))
            }
        }
        ChatTemplateStyle::Harmony => {
            if prompt.contains("<|start|>") || prompt.contains("<|message|>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!(
                    "<|start|>user<|message|>{prompt}<|end|><|start|>assistant"
                ))
            }
        }
        ChatTemplateStyle::SeedOss => {
            if prompt.contains("<seed:bos>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!(
                    "<seed:bos>user\n{prompt}<seed:eos><seed:bos>assistant\n"
                ))
            }
        }
        ChatTemplateStyle::CommandR => {
            if prompt.contains("<|START_OF_TURN_TOKEN|>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!(
                    "<|START_OF_TURN_TOKEN|><|USER_TOKEN|>{prompt}<|END_OF_TURN_TOKEN|><|START_OF_TURN_TOKEN|><|CHATBOT_TOKEN|>"
                ))
            }
        }
        ChatTemplateStyle::MiniCpm => {
            if prompt.contains("<用户>") {
                std::borrow::Cow::Borrowed(prompt)
            } else {
                std::borrow::Cow::Owned(format!("<用户>{prompt}<AI>"))
            }
        }
    }
}

const NGRAM_MIN_LEN: usize = 3;
const NGRAM_MAX_LEN: usize = 5;
const NGRAM_MAX_DRAFT_TOKENS: usize = 4;
const NGRAM_SEARCH_WINDOW: usize = 4_096;
const NGRAM_MISS_COOLDOWN: usize = 4;

fn parse_ngram_draft_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    )
}

fn ngram_draft_enabled() -> bool {
    std::env::var("SRX_LLM_LOCAL_NGRAM_DRAFT")
        .map(|v| parse_ngram_draft_flag(&v))
        .unwrap_or(false)
}

/// Zero-RAM prompt-lookup self-speculative drafter over recent prompt and output token IDs.
struct BufferNgramDrafter {
    history: Vec<u32>,
    cooldown: usize,
}

impl BufferNgramDrafter {
    fn new(prompt_ids: &[u32]) -> Self {
        let start = prompt_ids.len().saturating_sub(NGRAM_SEARCH_WINDOW);
        Self {
            history: prompt_ids[start..].to_vec(),
            cooldown: 0,
        }
    }

    fn push_tokens(&mut self, tokens: &[u32]) {
        self.history.extend_from_slice(tokens);
        if self.history.len() > NGRAM_SEARCH_WINDOW * 2 {
            let drain = self.history.len() - NGRAM_SEARCH_WINDOW;
            self.history.drain(..drain);
        }
    }

    fn propose(&self, max_draft: usize, stop_tokens: &[u32]) -> Vec<u32> {
        let cap = max_draft.min(NGRAM_MAX_DRAFT_TOKENS);
        if self.cooldown > 0 || cap == 0 || self.history.len() <= NGRAM_MIN_LEN {
            return Vec::new();
        }
        let max_n = NGRAM_MAX_LEN.min(self.history.len() - 1);
        let search_start = self.history.len().saturating_sub(NGRAM_SEARCH_WINDOW);
        for n in (NGRAM_MIN_LEN..=max_n).rev() {
            let needle_start = self.history.len() - n;
            let needle = &self.history[needle_start..];
            for idx in (search_start..needle_start).rev() {
                if &self.history[idx..idx + n] == needle {
                    let follow = idx + n;
                    let mut out = Vec::with_capacity(cap);
                    for &tok in self.history[follow..].iter().take(cap) {
                        if stop_tokens.contains(&tok) {
                            break;
                        }
                        out.push(tok);
                    }
                    if !out.is_empty() {
                        return out;
                    }
                }
            }
        }
        Vec::new()
    }

    fn record_outcome(&mut self, accepted: usize) {
        self.cooldown = if accepted == 0 {
            NGRAM_MISS_COOLDOWN
        } else {
            0
        };
    }

    fn tick_cooldown(&mut self) {
        self.cooldown = self.cooldown.saturating_sub(1);
    }
}

const WINDOW_COMPACT_THRESHOLD: usize = 24;
const WINDOW_CONTEXT_TOKENS: usize = 4;

fn decode_token_slice(tokenizer: &Tokenizer, ids: &[u32]) -> String {
    tokenizer
        .decode(ids, true)
        .or_else(|_| tokenizer.decode(ids, false))
        .unwrap_or_default()
}

/// Buffers incomplete multi-byte UTF-8 sequences with O(1)-amortized sliding-window decoding.
struct IncrementalDecoder {
    ids: Vec<u32>,
    window_start: usize,
    emitted_tokens: usize,
    window_prefix_text: String,
    total_emitted_bytes: usize,
}

impl IncrementalDecoder {
    fn new() -> Self {
        Self {
            ids: Vec::new(),
            window_start: 0,
            emitted_tokens: 0,
            window_prefix_text: String::new(),
            total_emitted_bytes: 0,
        }
    }

    fn push_and_take(&mut self, tokenizer: &Tokenizer, new_ids: &[u32], flush: bool) -> String {
        self.ids.extend_from_slice(new_ids);
        if self.ids.is_empty() {
            return String::new();
        }
        let window = decode_token_slice(tokenizer, &self.ids[self.window_start..]);
        if !flush && window.ends_with('\u{FFFD}') {
            return String::new();
        }
        if let Some(delta_slice) = window.strip_prefix(&self.window_prefix_text) {
            let delta = delta_slice.to_owned();
            self.emitted_tokens = self.ids.len();
            self.total_emitted_bytes = self.total_emitted_bytes.saturating_add(delta.len());
            if !delta.is_empty()
                && self.emitted_tokens.saturating_sub(self.window_start) >= WINDOW_COMPACT_THRESHOLD
            {
                let next_start = self.emitted_tokens.saturating_sub(WINDOW_CONTEXT_TOKENS);
                let candidate_prefix =
                    decode_token_slice(tokenizer, &self.ids[next_start..self.emitted_tokens]);
                if !candidate_prefix.ends_with('\u{FFFD}') {
                    self.window_start = next_start;
                    self.window_prefix_text = candidate_prefix;
                } else {
                    self.window_prefix_text = window;
                }
            } else {
                self.window_prefix_text = window;
            }
            return delta;
        }
        // Fallback when a special token or normalizer alters prefix text across the window anchor.
        let decoded = decode_token_slice(tokenizer, &self.ids);
        if decoded.len() <= self.total_emitted_bytes {
            return String::new();
        }
        let delta = if decoded.is_char_boundary(self.total_emitted_bytes) {
            let out = decoded[self.total_emitted_bytes..].to_owned();
            self.total_emitted_bytes = decoded.len();
            out
        } else if flush {
            let mut start = self.total_emitted_bytes.min(decoded.len());
            while start > 0 && !decoded.is_char_boundary(start) {
                start -= 1;
            }
            let out = decoded[start..].to_owned();
            self.total_emitted_bytes = decoded.len();
            out
        } else {
            return String::new();
        };
        self.emitted_tokens = self.ids.len();
        self.window_start = self.emitted_tokens.saturating_sub(WINDOW_CONTEXT_TOKENS);
        self.window_prefix_text = decode_token_slice(tokenizer, &self.ids[self.window_start..]);
        delta
    }
}

/// Returns the recommended GPU/unified-memory working-set budget in MiB.
pub fn recommended_working_set_mib() -> u32 {
    #[cfg(target_os = "macos")]
    {
        if let Ok(total_bytes) = srx_sys::total_memory_bytes() {
            let two_thirds = total_bytes.saturating_mul(2) / 3;
            let mib = two_thirds / (1024 * 1024);
            return u32::try_from(mib.max(1_024)).unwrap_or(u32::MAX);
        }
    }
    10_240
}

fn slice_last_logits(out: Tensor) -> Result<Tensor, LlmError> {
    let squeezed = match out.dims() {
        [_b, _seq, _vocab] => {
            let s_len = out.dim(1).map_err(|e| LlmError::TransportFailed {
                detail: format!("read seq dim: {e}"),
            })?;
            out.get(0).and_then(|t| t.get(s_len.saturating_sub(1)))
        }
        [_b, _vocab] => out.get(0),
        [_vocab] => Ok(out),
        other => {
            return Err(LlmError::TransportFailed {
                detail: format!("unexpected logits shape {other:?}"),
            });
        }
    };
    squeezed.map_err(|e| LlmError::TransportFailed {
        detail: format!("slice logits: {e}"),
    })
}

fn load_weights_on_device(
    arch: &str,
    ct: gguf_file::Content,
    file: &mut File,
    device: &Device,
    backend: KvBackend,
    quant: KvQuant,
    weight_bytes: u64,
) -> Result<QuantizedModel, LlmError> {
    let prefix = match arch {
        "llama" | "mistral" => Some("llama"),
        "qwen2" => Some("qwen2"),
        "qwen3" => Some("qwen3"),
        "qwen2moe" => Some("qwen2moe"),
        "qwen3moe" => Some("qwen3moe"),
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
        _ => None,
    };
    let n_expert = prefix
        .and_then(|p| ct.metadata.get(&format!("{p}.expert_count")))
        .and_then(gguf_meta_to_u32)
        .unwrap_or(0);
    if prefix.is_some()
        && (backend == KvBackend::Native
            || matches!(
                arch,
                "phi3"
                    | "gemma3"
                    | "qwen2moe"
                    | "qwen3moe"
                    | "granite"
                    | "granitemoe"
                    | "olmo2"
                    | "olmoe"
                    | "smollm3"
                    | "mistral3"
                    | "glm4"
                    | "glm4moe"
                    | "starcoder2"
                    | "exaone4"
                    | "gpt-oss"
                    | "seed_oss"
                    | "command-r"
                    | "cohere2"
                    | "phimoe"
                    | "arcee"
                    | "llama4"
                    | "nemotron"
                    | "internlm2"
                    | "minicpm"
                    | "deepseek"
                    | "gemma"
                    | "phi2"
                    | "stablelm"
                    | "exaone"
                    | "ernie4_5"
                    | "ernie4_5-moe"
                    | "exaone-moe"
                    | "dots1"
                    | "bailingmoe"
                    | "bailingmoe2"
                    | "hunyuan-dense"
                    | "hunyuan-moe"
                    | "minimax-m2"
                    | "pangu-embedded"
                    | "orion"
                    | "qwen"
                    | "plamo"
                    | "xverse"
                    | "mellum"
                    | "maincoder"
                    | "codeshell"
                    | "jais2"
                    | "gptneox"
                    | "olmo"
                    | "dbrx"
                    | "falcon"
                    | "apertus"
                    | "plamo3"
                    | "arctic"
                    | "chatglm"
                    | "afmoe"
                    | "smallthinker"
                    | "cohere2moe"
                    | "aion"
                    | "flint"
                    | "maion-coder"
                    | "granite_swa"
                    | "bienenelfe1"
                    | "nanbeige"
                    | "minicpm5_moe"
                    | "ergo"
                    | "beam"
                    | "bitnet"
                    | "maple"
                    | "grovemoe"
                    | "spark2_5"
                    | "hy_v3"
                    | "muse-glimmer"
                    | "domynedge"
                    | "muse-spark"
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
            )
            || n_expert > 1)
    {
        let model = GqaModel::from_gguf(arch, &ct, file, device).map_err(|e| {
            LlmError::TransportFailed {
                detail: format!("load native gqa weights ({arch}): {e}"),
            }
        })?;
        let hw_budget_mib = crate::fit::detect_hardware().active_build_budget_mib;
        let budget_mib = if hw_budget_mib > 0 {
            hw_budget_mib
        } else {
            recommended_working_set_mib()
        };
        let budget_bytes = u64::from(budget_mib) * 1024 * 1024;
        let kv = model.create_kv_arena_with_quant(weight_bytes, budget_bytes, quant);
        return Ok(QuantizedModel::Native {
            model: Box::new(model),
            kv,
        });
    }
    match arch {
        "llama" | "mistral" => {
            let w = quantized_llama::ModelWeights::from_gguf(ct, file, device).map_err(|e| {
                LlmError::TransportFailed {
                    detail: format!("load llama gguf weights: {e}"),
                }
            })?;
            Ok(QuantizedModel::Llama(w))
        }
        "qwen2" => {
            let w = quantized_qwen2::ModelWeights::from_gguf(ct, file, device).map_err(|e| {
                LlmError::TransportFailed {
                    detail: format!("load qwen2 gguf weights: {e}"),
                }
            })?;
            Ok(QuantizedModel::Qwen2(w))
        }
        "qwen3" => {
            let w = quantized_qwen3::ModelWeights::from_gguf(ct, file, device).map_err(|e| {
                LlmError::TransportFailed {
                    detail: format!("load qwen3 gguf weights: {e}"),
                }
            })?;
            Ok(QuantizedModel::Qwen3(w))
        }
        other => Err(LlmError::UnsupportedModelArch {
            arch: other.to_owned(),
        }),
    }
}

fn prewarm_model(model: &mut QuantizedModel, device: &Device, token: u32) -> Result<(), LlmError> {
    if let QuantizedModel::Native { model: gqa, kv } = model {
        let slot0 = kv.slot_mut(SLOT_EDIT_PREDICT);
        let max_tok = slot0.max_tokens();
        gqa.forward_prefill_chunk(slot0, &[token, token], 0)
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("prewarm native prefill failed: {e}"),
            })?;
        let out = if max_tok >= 5 {
            // Compile rectangular sdpa_full (index_pos > 0, seq_len > 1).
            let _ = gqa
                .forward_last_logits(slot0, &[token, token], 2)
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("prewarm native chunked prefill failed: {e}"),
                })?;
            // Compile sdpa_vector single-token decode.
            let _ = gqa.forward_last_logits(slot0, &[token], 4).map_err(|e| {
                LlmError::TransportFailed {
                    detail: format!("prewarm native decode failed: {e}"),
                }
            })?;
            // Verify O(1) KV rewind path.
            slot0.truncate(2);
            gqa.forward_last_logits(slot0, &[token], 2)
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("prewarm native rewind failed: {e}"),
                })?
        } else {
            gqa.forward_last_logits(slot0, &[token], 2)
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("prewarm native decode failed: {e}"),
                })?
        };
        let _ = out
            .to_dtype(DType::F32)
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("materialize native prewarm logits: {e}"),
            })?;
        kv.clear_all();
        return Ok(());
    }

    // Pass 1: 2-token prefill compiles causal mask, masked_fill, and prefill kernels.
    let prefill = Tensor::new(&[token, token], device)
        .and_then(|t| t.unsqueeze(0))
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("build prewarm prefill tensor: {e}"),
        })?;
    let _ = model
        .legacy_forward(&prefill, 0)
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("prewarm prefill forward failed: {e}"),
        })?;

    // Pass 2: 1-token decode at index_pos=2 compiles KV-cache concat and decode kernels.
    let decode = Tensor::new(&[token], device)
        .and_then(|t| t.unsqueeze(0))
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("build prewarm decode tensor: {e}"),
        })?;
    let out = model
        .legacy_forward(&decode, 2)
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("prewarm decode forward failed: {e}"),
        })?;
    let flat = slice_last_logits(out)?;
    let _ = flat
        .to_dtype(DType::F32)
        .and_then(|t| t.to_vec1::<f32>())
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("materialize prewarm logits: {e}"),
        })?;
    model.clear_kv_cache();
    Ok(())
}

fn select_device() -> Device {
    if std::env::var("SRX_LLM_DEVICE")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("cpu"))
    {
        return Device::Cpu;
    }
    #[cfg(feature = "local-infer-metal")]
    {
        Device::new_metal(0).unwrap_or(Device::Cpu)
    }
    #[cfg(not(feature = "local-infer-metal"))]
    {
        Device::Cpu
    }
}

fn gguf_meta_to_u32(v: &gguf_file::Value) -> Option<u32> {
    match v {
        gguf_file::Value::U8(x) => Some(u32::from(*x)),
        gguf_file::Value::I8(x) => u32::try_from(*x).ok(),
        gguf_file::Value::U16(x) => Some(u32::from(*x)),
        gguf_file::Value::I16(x) => u32::try_from(*x).ok(),
        gguf_file::Value::U32(x) => Some(*x),
        gguf_file::Value::I32(x) => u32::try_from(*x).ok(),
        gguf_file::Value::U64(x) => u32::try_from(*x).ok(),
        gguf_file::Value::I64(x) => u32::try_from(*x).ok(),
        _ => None,
    }
}

fn pick_argmax_tensor_vob(logits: &Tensor, mask: &SimpleVob) -> Result<Option<u32>, LlmError> {
    if mask.num_set() == 0 {
        return Ok(None);
    }
    // Fast path: 4-byte on-device argmax; if globally maximal token is grammar-allowed,
    // it is guaranteed to be the exact constrained greedy argmax without a full-vocab CPU copy.
    if let Ok(top) = pick_argmax_tensor(logits)
        && (top as usize) < mask.len()
        && mask.is_allowed(top)
    {
        return Ok(Some(top));
    }
    let logit_vec = logits
        .to_dtype(DType::F32)
        .and_then(|t| t.to_vec1::<f32>())
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("extract logits: {e}"),
        })?;
    Ok(pick_argmax_vob(&logit_vec, mask))
}

fn pick_argmax_vob(logits: &[f32], mask: &SimpleVob) -> Option<u32> {
    let mut best_id: Option<u32> = None;
    let mut best_val = f32::NEG_INFINITY;
    mask.iter_set_entries(|idx| {
        let Some(&val) = logits.get(idx) else {
            return;
        };
        if val.is_nan() {
            return;
        }
        let Ok(id) = u32::try_from(idx) else {
            return;
        };
        if best_id.is_none() || val > best_val {
            best_val = val;
            best_id = Some(id);
        }
    });
    best_id
}

fn pick_argmax_tensor(logits: &Tensor) -> Result<u32, LlmError> {
    if let Ok(id) = logits.argmax(0).and_then(|t| t.to_scalar::<u32>()) {
        return Ok(id);
    }
    let logit_vec = logits
        .to_dtype(DType::F32)
        .and_then(|t| t.to_vec1::<f32>())
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("extract logits: {e}"),
        })?;
    pick_argmax_masked(&logit_vec, |_| true).ok_or_else(|| LlmError::TransportFailed {
        detail: "no valid argmax token".to_owned(),
    })
}

fn pick_argmax_masked(logits: &[f32], allow: impl Fn(u32) -> bool) -> Option<u32> {
    let mut best_id: Option<u32> = None;
    let mut best_val = f32::NEG_INFINITY;
    for (idx, &val) in logits.iter().enumerate() {
        let Ok(id) = u32::try_from(idx) else {
            break;
        };
        if !allow(id) || val.is_nan() {
            continue;
        }
        if best_id.is_none() || val > best_val {
            best_val = val;
            best_id = Some(id);
        }
    }
    best_id
}

/// [`LoadedGgufModel`] bound to an exclusive [`crate::ResourceLease`].
///
/// Field declaration order guarantees `model` drops and frees weight buffers before `lease`
/// releases the broker slot.
pub struct LeasedGgufModel<B: crate::WeightLeaseBroker + ?Sized = dyn crate::WeightLeaseBroker> {
    model: LoadedGgufModel,
    lease: crate::ResourceLease<B>,
}

impl<B: crate::WeightLeaseBroker + ?Sized> LeasedGgufModel<B> {
    /// Acquires an exclusive broker lease and loads `path` with the env-selected [`KvBackend`].
    pub fn load(
        path: &Path,
        broker: Arc<B>,
        holder_id: crate::WeightHolderId,
        required_bytes: u64,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<Self, LlmError> {
        Self::load_with_backend_and_quant(
            path,
            selected_kv_backend(),
            parse_kv_quant_env(),
            broker,
            holder_id,
            required_bytes,
            ttl_ns,
            now_ns,
        )
    }

    /// Acquires an exclusive broker lease before calling [`LoadedGgufModel::load_with_backend_and_quant`].
    #[allow(clippy::too_many_arguments)]
    pub fn load_with_backend_and_quant(
        path: &Path,
        backend: KvBackend,
        quant: KvQuant,
        broker: Arc<B>,
        holder_id: crate::WeightHolderId,
        required_bytes: u64,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<Self, LlmError> {
        let model_label = path.display().to_string();
        let lease = crate::ResourceLease::acquire_local_weights(
            broker,
            holder_id,
            model_label,
            required_bytes,
            ttl_ns,
            now_ns,
        )?;
        let model = LoadedGgufModel::load_with_backend_and_quant(path, backend, quant)?;
        Ok(Self { model, lease })
    }

    /// Returns a shared reference to the resident model.
    pub fn model(&self) -> &LoadedGgufModel {
        &self.model
    }

    /// Returns a mutable reference to the resident model.
    pub fn model_mut(&mut self) -> &mut LoadedGgufModel {
        &mut self.model
    }

    /// Returns the exclusive broker lease holding this model's slot.
    pub fn lease(&self) -> &crate::ResourceLease<B> {
        &self.lease
    }

    /// Drops the model buffers first and then releases the broker slot explicitly.
    pub fn unload(self, now_ns: i64) -> Result<(), LlmError> {
        let Self { model, lease } = self;
        drop(model);
        lease.release(now_ns)
    }
}

#[cfg(test)]
mod json_whitespace_tests {
    use super::compile_top_level_grammar;
    use crate::GrammarConstraint;
    use llguidance::toktrie::{ApproximateTokEnv, TokEnv, TokenId};
    use llguidance::{Matcher, ParserFactory};

    /// Schema the bench harness builds (`synthesize_json_schema`).
    const SCHEMA: &str = r#"{"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],"additionalProperties":false}"#;

    fn bytes(env: &TokEnv, b: &[u8]) -> Vec<TokenId> {
        env.tokenize_bytes(b)
    }

    /// Returns how many of `reply`'s single-byte tokens the compiled grammar accepts.
    fn accepted_len(schema: &str, reply: &[u8]) -> (usize, usize) {
        let env = ApproximateTokEnv::single_byte_env();
        let mut factory =
            ParserFactory::new_simple(&env).unwrap_or_else(|e| panic!("factory: {e}"));
        factory.quiet();
        let tlg = compile_top_level_grammar(&GrammarConstraint::JsonSchema(schema.to_owned()))
            .unwrap_or_else(|e| panic!("compile: {e:?}"))
            .unwrap_or_else(|| panic!("no grammar"));
        let mut m = Matcher::new(factory.create_parser(tlg));
        let toks = bytes(&env, reply);
        let n = m
            .validate_tokens(&toks)
            .unwrap_or_else(|e| panic!("validate: {e}"));
        (n, toks.len())
    }

    fn reply_with_spaces(n: usize) -> Vec<u8> {
        let mut r = br#"{"answer":"#.to_vec();
        r.extend(std::iter::repeat_n(b' ', n));
        r.extend_from_slice(br#""3"}"#);
        r
    }

    #[test]
    fn json_schema_grammar_accepts_normal_whitespace() {
        for reply in [
            &br#"{"answer":"3"}"#[..],
            br#"{"answer": "3"}"#,
            br#"{ "answer" : "3" }"#,
        ] {
            let (n, len) = accepted_len(SCHEMA, reply);
            assert_eq!(n, len, "rejected {}", String::from_utf8_lossy(reply));
        }
        let (n, len) = accepted_len(SCHEMA, &reply_with_spaces(20));
        assert_eq!(n, len);
    }

    #[test]
    fn json_schema_grammar_bounds_whitespace_runs() {
        // Unbounded whitespace let a model emit spaces until max_tokens (`{"answer":` + 245 spaces).
        let (n, len) = accepted_len(SCHEMA, &reply_with_spaces(64));
        assert!(n < len, "grammar accepted a 64-space run");
    }

    #[test]
    fn json_schema_x_guidance_override_is_kept() {
        let flexible = r#"{"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],"additionalProperties":false,"x-guidance":{"whitespace_flexible":true}}"#;
        let (n, len) = accepted_len(flexible, &reply_with_spaces(64));
        assert_eq!(n, len, "caller x-guidance must override the default");
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ChatTemplateStyle, IncrementalDecoder, LoadedGgufModel, collect_stop_tokens,
        detect_chat_template, format_instruct_prompt, pick_argmax_tensor, pick_argmax_vob,
    };
    use crate::{GrammarConstraint, ModelIntent};
    use candle_core::{Device, Tensor};
    use llguidance::toktrie::SimpleVob;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokenizers::Tokenizer;
    use tokenizers::decoders::byte_level::ByteLevel as ByteLevelDecoder;
    use tokenizers::models::bpe::{BPE, Vocab};
    use tokenizers::pre_tokenizers::byte_level::ByteLevel as ByteLevelPreTok;

    #[test]
    fn gguf_load_rejects_control_char_path_dir_and_symlink() {
        assert!(LoadedGgufModel::load(Path::new("/tmp/bad\nmodel.gguf")).is_err());
        assert!(LoadedGgufModel::load(Path::new("")).is_err());
        assert!(LoadedGgufModel::load(Path::new("/tmp/bad\u{202E}model.gguf")).is_err());
        assert!(LoadedGgufModel::load(Path::new("/tmp/bad\u{200B}model.gguf")).is_err());
        assert!(!super::is_stub_gguf_path(Path::new(
            "/tmp/bad\u{202E}model.gguf"
        )));

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("sx-gguf-h-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(()) = std::fs::create_dir_all(&dir) else {
            return;
        };
        assert!(LoadedGgufModel::load(&dir).is_err());
        assert!(super::is_stub_gguf_path(&dir.join("missing.gguf")));
        let tiny = dir.join("tiny.gguf");
        assert!(std::fs::write(&tiny, [0u8; 8]).is_ok());
        assert!(super::is_stub_gguf_path(&tiny));

        #[cfg(unix)]
        {
            let target = dir.join("real.gguf");
            let link = dir.join("link.gguf");
            if std::fs::write(&target, vec![0u8; 128]).is_ok()
                && std::os::unix::fs::symlink(&target, &link).is_ok()
            {
                assert!(LoadedGgufModel::load(&link).is_err());
                assert!(!super::is_stub_gguf_path(&link));
            }
            let tiny_link = dir.join("tiny-link.gguf");
            assert!(std::os::unix::fs::symlink(&tiny, &tiny_link).is_ok());
            assert!(!super::is_stub_gguf_path(&tiny_link));
            let dangling = dir.join("dangling.gguf");
            assert!(std::os::unix::fs::symlink(dir.join("absent.gguf"), &dangling).is_ok());
            assert!(!super::is_stub_gguf_path(&dangling));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_stop_tokens_detects_eot_and_im_end() {
        let mut vocab = Vocab::default();
        vocab.insert("<|bos|>".to_owned(), 0u32);
        vocab.insert("<|eos|>".to_owned(), 1u32);
        vocab.insert("<|eot_id|>".to_owned(), 2u32);
        vocab.insert("<|im_end|>".to_owned(), 3u32);
        let model = BPE::new(vocab, Vec::new());
        let tok = Tokenizer::new(model);

        let (stops, eot) = collect_stop_tokens(&tok, 1, 4);
        assert_eq!(stops, vec![1, 2, 3]);
        assert_eq!(eot, Some(2));
        let mut g_stop_vocab = Vocab::default();
        g_stop_vocab.insert("hi".to_owned(), 0u32);
        g_stop_vocab.insert("<|end_of_text|>".to_owned(), 1u32);
        let g_stop_tok = Tokenizer::new(BPE::new(g_stop_vocab, Vec::new()));
        let (g_stops, g_eot) = collect_stop_tokens(&g_stop_tok, 0, 2);
        assert_eq!(g_stops, vec![0, 1]);
        assert_eq!(g_eot, Some(1));
        let mut ex_stop_vocab = Vocab::default();
        ex_stop_vocab.insert("hi".to_owned(), 0u32);
        ex_stop_vocab.insert("[|endofturn|]".to_owned(), 1u32);
        let ex_stop_tok = Tokenizer::new(BPE::new(ex_stop_vocab, Vec::new()));
        let (ex_stops, ex_eot) = collect_stop_tokens(&ex_stop_tok, 0, 2);
        assert_eq!(ex_stops, vec![0, 1]);
        assert_eq!(ex_eot, Some(1));
        let mut h_stop_vocab = Vocab::default();
        h_stop_vocab.insert("hi".to_owned(), 0u32);
        h_stop_vocab.insert("<|return|>".to_owned(), 1u32);
        h_stop_vocab.insert("<seed:eos>".to_owned(), 2u32);
        let h_stop_tok = Tokenizer::new(BPE::new(h_stop_vocab, Vec::new()));
        let (h_stops, h_eot) = collect_stop_tokens(&h_stop_tok, 0, 3);
        assert_eq!(h_stops, vec![0, 1, 2]);
        assert_eq!(h_eot, Some(1));
    }

    #[test]
    fn incremental_decoder_buffers_split_utf8() {
        // GPT-2 ByteLevel encoding of U+00E9 ('é' = [0xC3, 0xA9]) is 'Ã' + '©'.
        let mut vocab = Vocab::default();
        vocab.insert("a".to_owned(), 0u32);
        vocab.insert("Ã".to_owned(), 1u32);
        vocab.insert("©".to_owned(), 2u32);
        vocab.insert("b".to_owned(), 3u32);
        let model = BPE::new(vocab, Vec::new());
        let mut tok = Tokenizer::new(model);
        tok.with_pre_tokenizer(Some(ByteLevelPreTok::default()));
        tok.with_decoder(Some(ByteLevelDecoder::default()));

        let mut dec = IncrementalDecoder::new();
        assert_eq!(dec.push_and_take(&tok, &[0], false), "a");
        assert_eq!(dec.push_and_take(&tok, &[1], false), "");
        assert_eq!(dec.push_and_take(&tok, &[2], false), "é");
        assert_eq!(dec.push_and_take(&tok, &[3], true), "b");
    }

    #[test]
    fn incremental_decoder_matches_full_decode_across_long_stream_and_multibyte_utf8() {
        let mut vocab = Vocab::default();
        vocab.insert("fn".to_owned(), 0u32);
        vocab.insert("Ġmain".to_owned(), 1u32);
        vocab.insert("()".to_owned(), 2u32);
        vocab.insert("Ġcaf".to_owned(), 3u32);
        vocab.insert("Ã".to_owned(), 4u32);
        vocab.insert("©".to_owned(), 5u32);
        vocab.insert("Ġ".to_owned(), 6u32);
        vocab.insert("ok".to_owned(), 7u32);
        // 3-byte UTF-8 '✓' ([0xE2, 0x9C, 0x93]) in GPT-2 ByteLevel alphabet.
        vocab.insert("â".to_owned(), 8u32);
        vocab.insert("ľ".to_owned(), 9u32);
        vocab.insert("ĵ".to_owned(), 10u32);
        let model = BPE::new(vocab, Vec::new());
        let mut tok = Tokenizer::new(model);
        tok.with_pre_tokenizer(Some(ByteLevelPreTok::default()));
        tok.with_decoder(Some(ByteLevelDecoder::default()));

        let pattern = [0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let mut all_ids = Vec::with_capacity(pattern.len() * 8);
        for _ in 0..8 {
            all_ids.extend_from_slice(&pattern);
        }
        let mut dec = IncrementalDecoder::new();
        let mut streamed = String::new();
        for (i, &id) in all_ids.iter().enumerate() {
            let flush = i + 1 == all_ids.len();
            streamed.push_str(&dec.push_and_take(&tok, &[id], flush));
        }
        let expected = tok
            .decode(&all_ids, true)
            .unwrap_or_else(|e| panic!("full decode: {e}"));
        assert_eq!(streamed, expected);
        assert!(dec.window_start > 0, "expected sliding window compaction");
    }

    #[test]
    fn detect_chat_template_chatml_llama3_phi3_gemma_and_raw() {
        let mut chatml_vocab = Vocab::default();
        chatml_vocab.insert("<|im_start|>".to_owned(), 0u32);
        chatml_vocab.insert("<|im_end|>".to_owned(), 1u32);
        chatml_vocab.insert("<think>".to_owned(), 2u32);
        chatml_vocab.insert("</think>".to_owned(), 3u32);
        let chatml_tok = Tokenizer::new(BPE::new(chatml_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&chatml_tok, 4),
            (ChatTemplateStyle::ChatMl, true)
        );

        let mut llama_vocab = Vocab::default();
        llama_vocab.insert("<|start_header_id|>".to_owned(), 0u32);
        llama_vocab.insert("<|end_header_id|>".to_owned(), 1u32);
        llama_vocab.insert("<|eot_id|>".to_owned(), 2u32);
        let llama_tok = Tokenizer::new(BPE::new(llama_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&llama_tok, 3),
            (ChatTemplateStyle::Llama3, false)
        );

        let mut llama4_vocab = Vocab::default();
        llama4_vocab.insert("<|header_start|>".to_owned(), 0u32);
        llama4_vocab.insert("<|header_end|>".to_owned(), 1u32);
        llama4_vocab.insert("<|eot|>".to_owned(), 2u32);
        let llama4_tok = Tokenizer::new(BPE::new(llama4_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&llama4_tok, 3),
            (ChatTemplateStyle::Llama4, false)
        );

        let mut ds3_vocab = Vocab::default();
        ds3_vocab.insert("<｜User｜>".to_owned(), 0u32);
        ds3_vocab.insert("<｜Assistant｜>".to_owned(), 1u32);
        ds3_vocab.insert("<｜end▁of▁sentence｜>".to_owned(), 2u32);
        let ds3_tok = Tokenizer::new(BPE::new(ds3_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&ds3_tok, 3),
            (ChatTemplateStyle::DeepSeek3, false)
        );
        let mut ds3_think_vocab = Vocab::default();
        ds3_think_vocab.insert("<｜User｜>".to_owned(), 0u32);
        ds3_think_vocab.insert("<｜Assistant｜>".to_owned(), 1u32);
        ds3_think_vocab.insert("<｜end▁of▁sentence｜>".to_owned(), 2u32);
        ds3_think_vocab.insert("<think>".to_owned(), 3u32);
        ds3_think_vocab.insert("</think>".to_owned(), 4u32);
        let ds3_think_tok = Tokenizer::new(BPE::new(ds3_think_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&ds3_think_tok, 5),
            (ChatTemplateStyle::DeepSeek3, true)
        );
        assert!(super::INSTRUCT_EOT_TOKENS.contains(&"<｜end▁of▁sentence｜>"));
        assert!(super::INSTRUCT_EOT_TOKENS.contains(&"<|eot|>"));

        let mut phi3_vocab = Vocab::default();
        phi3_vocab.insert("<|user|>".to_owned(), 0u32);
        phi3_vocab.insert("<|assistant|>".to_owned(), 1u32);
        phi3_vocab.insert("<|end|>".to_owned(), 2u32);
        phi3_vocab.insert("<|endoftext|>".to_owned(), 3u32);
        let phi3_tok = Tokenizer::new(BPE::new(phi3_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&phi3_tok, 4),
            (ChatTemplateStyle::Phi3, false)
        );

        let mut olmo_vocab = Vocab::default();
        olmo_vocab.insert("<|user|>".to_owned(), 0u32);
        olmo_vocab.insert("<|assistant|>".to_owned(), 1u32);
        olmo_vocab.insert("<|endoftext|>".to_owned(), 2u32);
        let olmo_tok = Tokenizer::new(BPE::new(olmo_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&olmo_tok, 3),
            (ChatTemplateStyle::Olmo, false)
        );

        let mut gemma_vocab = Vocab::default();
        gemma_vocab.insert("<start_of_turn>".to_owned(), 0u32);
        gemma_vocab.insert("<end_of_turn>".to_owned(), 1u32);
        let gemma_tok = Tokenizer::new(BPE::new(gemma_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&gemma_tok, 2),
            (ChatTemplateStyle::Gemma, false)
        );

        let mut granite_vocab = Vocab::default();
        granite_vocab.insert("<|start_of_role|>".to_owned(), 0u32);
        granite_vocab.insert("<|end_of_role|>".to_owned(), 1u32);
        granite_vocab.insert("<|end_of_text|>".to_owned(), 2u32);
        let granite_tok = Tokenizer::new(BPE::new(granite_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&granite_tok, 3),
            (ChatTemplateStyle::Granite, false)
        );

        let mut mistral_vocab = Vocab::default();
        mistral_vocab.insert("[INST]".to_owned(), 0u32);
        mistral_vocab.insert("[/INST]".to_owned(), 1u32);
        let mistral_tok = Tokenizer::new(BPE::new(mistral_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&mistral_tok, 2),
            (ChatTemplateStyle::Mistral, false)
        );

        let mut glm4_vocab = Vocab::default();
        glm4_vocab.insert("[gMASK]".to_owned(), 0u32);
        glm4_vocab.insert("<sop>".to_owned(), 1u32);
        glm4_vocab.insert("<|user|>".to_owned(), 2u32);
        glm4_vocab.insert("<|assistant|>".to_owned(), 3u32);
        glm4_vocab.insert("<|endoftext|>".to_owned(), 4u32);
        glm4_vocab.insert("<think>".to_owned(), 5u32);
        glm4_vocab.insert("</think>".to_owned(), 6u32);
        let glm4_tok = Tokenizer::new(BPE::new(glm4_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&glm4_tok, 7),
            (ChatTemplateStyle::Glm4, true)
        );

        let mut exaone_vocab = Vocab::default();
        exaone_vocab.insert("[|user|]".to_owned(), 0u32);
        exaone_vocab.insert("[|assistant|]".to_owned(), 1u32);
        exaone_vocab.insert("[|endofturn|]".to_owned(), 2u32);
        exaone_vocab.insert("<think>".to_owned(), 3u32);
        exaone_vocab.insert("</think>".to_owned(), 4u32);
        let exaone_tok = Tokenizer::new(BPE::new(exaone_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&exaone_tok, 5),
            (ChatTemplateStyle::Exaone, true)
        );

        let mut harmony_vocab = Vocab::default();
        harmony_vocab.insert("<|start|>".to_owned(), 0u32);
        harmony_vocab.insert("<|channel|>".to_owned(), 1u32);
        harmony_vocab.insert("<|message|>".to_owned(), 2u32);
        harmony_vocab.insert("<|end|>".to_owned(), 3u32);
        harmony_vocab.insert("<|user|>".to_owned(), 4u32);
        harmony_vocab.insert("<|assistant|>".to_owned(), 5u32);
        let harmony_tok = Tokenizer::new(BPE::new(harmony_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&harmony_tok, 6),
            (ChatTemplateStyle::Harmony, false)
        );

        let mut seed_vocab = Vocab::default();
        seed_vocab.insert("<seed:bos>".to_owned(), 0u32);
        seed_vocab.insert("<seed:eos>".to_owned(), 1u32);
        let seed_tok = Tokenizer::new(BPE::new(seed_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&seed_tok, 2),
            (ChatTemplateStyle::SeedOss, false)
        );

        let mut command_r_vocab = Vocab::default();
        command_r_vocab.insert("<|START_OF_TURN_TOKEN|>".to_owned(), 0u32);
        command_r_vocab.insert("<|USER_TOKEN|>".to_owned(), 1u32);
        command_r_vocab.insert("<|CHATBOT_TOKEN|>".to_owned(), 2u32);
        command_r_vocab.insert("<|END_OF_TURN_TOKEN|>".to_owned(), 3u32);
        let command_r_tok = Tokenizer::new(BPE::new(command_r_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&command_r_tok, 4),
            (ChatTemplateStyle::CommandR, false)
        );
        assert!(super::INSTRUCT_EOT_TOKENS.contains(&"<|END_OF_TURN_TOKEN|>"));

        let mut minicpm_vocab = Vocab::default();
        minicpm_vocab.insert("<用户>".to_owned(), 0u32);
        minicpm_vocab.insert("<AI>".to_owned(), 1u32);
        let minicpm_tok = Tokenizer::new(BPE::new(minicpm_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&minicpm_tok, 2),
            (ChatTemplateStyle::MiniCpm, false)
        );

        let mut minicpm_chatml_vocab = Vocab::default();
        minicpm_chatml_vocab.insert("<|im_start|>".to_owned(), 0u32);
        minicpm_chatml_vocab.insert("<|im_end|>".to_owned(), 1u32);
        minicpm_chatml_vocab.insert("<用户>".to_owned(), 2u32);
        minicpm_chatml_vocab.insert("<AI>".to_owned(), 3u32);
        let minicpm_chatml_tok = Tokenizer::new(BPE::new(minicpm_chatml_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&minicpm_chatml_tok, 4),
            (ChatTemplateStyle::ChatMl, false)
        );

        let mut raw_vocab = Vocab::default();
        raw_vocab.insert("hi".to_owned(), 0u32);
        let raw_tok = Tokenizer::new(BPE::new(raw_vocab, Vec::new()));
        assert_eq!(
            detect_chat_template(&raw_tok, 1),
            (ChatTemplateStyle::Raw, false)
        );
    }

    #[test]
    fn format_instruct_prompt_respects_edit_predict_qwen3_grammar_and_idempotency() {
        let json_g = GrammarConstraint::JsonObject;

        // EditPredict stays raw regardless of chat template.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::ChatMl,
                true,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );

        // ChatML + Qwen3 <think> tags suppresses empty think block for grammar-constrained calls.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::ChatMl,
                true,
                ModelIntent::Quick,
                &json_g,
                "return json"
            ),
            "<|im_start|>user\nreturn json<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n"
        );
        // Unconstrained ChatML omits the empty think block.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::ChatMl,
                true,
                ModelIntent::Quick,
                &GrammarConstraint::None,
                "hello"
            ),
            "<|im_start|>user\nhello<|im_end|>\n<|im_start|>assistant\n"
        );
        // Idempotent when already wrapped.
        let pre = "<|im_start|>user\nhi<|im_end|>\n<|im_start|>assistant\n";
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::ChatMl,
                true,
                ModelIntent::Quick,
                &json_g,
                pre
            ),
            pre
        );

        // Llama-3 wrapping and idempotency.
        let wrapped_l3 = format_instruct_prompt(
            ChatTemplateStyle::Llama3,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(
            wrapped_l3,
            "<|start_header_id|>user<|end_header_id|>\n\nhi<|eot_id|><|start_header_id|>assistant<|end_header_id|>\n\n"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Llama3,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_l3
            ),
            wrapped_l3
        );

        // Llama-4 wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Llama4,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_l4 = format_instruct_prompt(
            ChatTemplateStyle::Llama4,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(
            wrapped_l4,
            "<|header_start|>user<|header_end|>\n\nhi<|eot|><|header_start|>assistant<|header_end|>\n\n"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Llama4,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_l4
            ),
            wrapped_l4
        );

        // DeepSeek3 wrapping, grammar <think> suppression, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::DeepSeek3,
                true,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_ds3 = format_instruct_prompt(
            ChatTemplateStyle::DeepSeek3,
            false,
            ModelIntent::Quick,
            &GrammarConstraint::None,
            "hi",
        );
        assert_eq!(wrapped_ds3, "<｜User｜>hi<｜Assistant｜>");
        let wrapped_ds3_g = format_instruct_prompt(
            ChatTemplateStyle::DeepSeek3,
            true,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(
            wrapped_ds3_g,
            "<｜User｜>hi<｜Assistant｜><think>\n\n</think>\n"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::DeepSeek3,
                true,
                ModelIntent::Quick,
                &json_g,
                &wrapped_ds3_g
            ),
            wrapped_ds3_g
        );

        // Phi3 wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Phi3,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_phi3 = format_instruct_prompt(
            ChatTemplateStyle::Phi3,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(wrapped_phi3, "<|user|>\nhi<|end|>\n<|assistant|>\n");
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Phi3,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_phi3
            ),
            wrapped_phi3
        );

        // Gemma wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Gemma,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_gemma = format_instruct_prompt(
            ChatTemplateStyle::Gemma,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(
            wrapped_gemma,
            "<start_of_turn>user\nhi<end_of_turn>\n<start_of_turn>model\n"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Gemma,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_gemma
            ),
            wrapped_gemma
        );

        // Granite wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Granite,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_granite = format_instruct_prompt(
            ChatTemplateStyle::Granite,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(
            wrapped_granite,
            "<|start_of_role|>user<|end_of_role|>hi<|end_of_text|>\n<|start_of_role|>assistant<|end_of_role|>"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Granite,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_granite
            ),
            wrapped_granite
        );

        // Olmo wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Olmo,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_olmo = format_instruct_prompt(
            ChatTemplateStyle::Olmo,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(wrapped_olmo, "<|user|>\nhi\n<|assistant|>\n");
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Olmo,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_olmo
            ),
            wrapped_olmo
        );
        let pre_asst = "<|assistant|>\npartial";
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Olmo,
                false,
                ModelIntent::Quick,
                &json_g,
                pre_asst
            ),
            pre_asst
        );

        // Mistral wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Mistral,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_mistral = format_instruct_prompt(
            ChatTemplateStyle::Mistral,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(wrapped_mistral, "[INST] hi [/INST]");
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Mistral,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_mistral
            ),
            wrapped_mistral
        );

        // Glm4 wrapping, EditPredict raw preservation, grammar <think> suppression, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Glm4,
                true,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_glm4_g = format_instruct_prompt(
            ChatTemplateStyle::Glm4,
            true,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(
            wrapped_glm4_g,
            "[gMASK]<sop><|user|>\nhi<|assistant|>\n<think>\n\n</think>\n"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Glm4,
                true,
                ModelIntent::Quick,
                &GrammarConstraint::None,
                "hi"
            ),
            "[gMASK]<sop><|user|>\nhi<|assistant|>\n"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Glm4,
                true,
                ModelIntent::Quick,
                &json_g,
                &wrapped_glm4_g
            ),
            wrapped_glm4_g
        );

        // Exaone wrapping, EditPredict raw preservation, schema/EBNF <think> suppression, and idempotency.
        let schema_g = GrammarConstraint::JsonSchema(r#"{"type":"object"}"#.to_owned());
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Exaone,
                true,
                ModelIntent::EditPredict,
                &schema_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_ex_g = format_instruct_prompt(
            ChatTemplateStyle::Exaone,
            true,
            ModelIntent::Quick,
            &schema_g,
            "hi",
        );
        assert_eq!(wrapped_ex_g, "[|user|]hi\n[|assistant|]<think>\n</think>\n");
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Exaone,
                true,
                ModelIntent::Quick,
                &GrammarConstraint::None,
                "hi"
            ),
            "[|user|]hi\n[|assistant|]"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Exaone,
                true,
                ModelIntent::Quick,
                &schema_g,
                &wrapped_ex_g
            ),
            wrapped_ex_g
        );

        // Harmony wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Harmony,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_harm = format_instruct_prompt(
            ChatTemplateStyle::Harmony,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(
            wrapped_harm,
            "<|start|>user<|message|>hi<|end|><|start|>assistant"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::Harmony,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_harm
            ),
            wrapped_harm
        );

        // SeedOss wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::SeedOss,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_seed = format_instruct_prompt(
            ChatTemplateStyle::SeedOss,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(
            wrapped_seed,
            "<seed:bos>user\nhi<seed:eos><seed:bos>assistant\n"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::SeedOss,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_seed
            ),
            wrapped_seed
        );

        // CommandR wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::CommandR,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_cmdr = format_instruct_prompt(
            ChatTemplateStyle::CommandR,
            false,
            ModelIntent::Quick,
            &json_g,
            "hi",
        );
        assert_eq!(
            wrapped_cmdr,
            "<|START_OF_TURN_TOKEN|><|USER_TOKEN|>hi<|END_OF_TURN_TOKEN|><|START_OF_TURN_TOKEN|><|CHATBOT_TOKEN|>"
        );
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::CommandR,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_cmdr
            ),
            wrapped_cmdr
        );

        // MiniCpm wrapping, EditPredict raw preservation, and idempotency.
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::MiniCpm,
                false,
                ModelIntent::EditPredict,
                &json_g,
                "fn main() {}"
            ),
            "fn main() {}"
        );
        let wrapped_minicpm = format_instruct_prompt(
            ChatTemplateStyle::MiniCpm,
            false,
            ModelIntent::Quick,
            &json_g,
            "hello",
        );
        assert_eq!(wrapped_minicpm, "<用户>hello<AI>");
        assert_eq!(
            format_instruct_prompt(
                ChatTemplateStyle::MiniCpm,
                false,
                ModelIntent::Quick,
                &json_g,
                &wrapped_minicpm
            ),
            wrapped_minicpm
        );
    }

    #[test]
    fn pick_argmax_vob_selects_best_allowed_and_ignores_nan() {
        let logits = vec![10.0, f32::NAN, 2.5, 9.0, 4.0];
        let mut mask = SimpleVob::alloc(logits.len());
        mask.allow_token(1);
        mask.allow_token(2);
        mask.allow_token(4);
        assert_eq!(pick_argmax_vob(&logits, &mask), Some(4));

        let empty = SimpleVob::alloc(logits.len());
        assert_eq!(pick_argmax_vob(&logits, &empty), None);
    }

    #[test]
    fn pick_argmax_tensor_matches_cpu_argmax() {
        let t = Tensor::from_vec(vec![-1.0f32, 0.5, 3.25, 2.0], 4, &Device::Cpu)
            .unwrap_or_else(|e| panic!("tensor: {e}"));
        let id = pick_argmax_tensor(&t).unwrap_or_else(|e| panic!("argmax: {e}"));
        assert_eq!(id, 2);
    }

    #[test]
    fn pick_argmax_tensor_vob_uses_fast_path_and_falls_back_when_masked() {
        let t = Tensor::from_vec(vec![-1.0f32, 0.5, 3.25, 2.0], 4, &Device::Cpu)
            .unwrap_or_else(|e| panic!("tensor: {e}"));

        // Top token allowed -> fast path returns top token.
        let mut allow_top = SimpleVob::alloc(4);
        allow_top.allow_token(2);
        allow_top.allow_token(3);
        assert_eq!(
            super::pick_argmax_tensor_vob(&t, &allow_top).ok(),
            Some(Some(2))
        );

        // Top token disallowed -> falls back to best allowed token.
        let mut disallow_top = SimpleVob::alloc(4);
        disallow_top.allow_token(0);
        disallow_top.allow_token(3);
        assert_eq!(
            super::pick_argmax_tensor_vob(&t, &disallow_top).ok(),
            Some(Some(3))
        );

        // Empty mask -> returns None.
        let empty = SimpleVob::alloc(4);
        assert_eq!(super::pick_argmax_tensor_vob(&t, &empty).ok(), Some(None));

        // Padded logits wider than mask -> bounds check prevents panic and falls back cleanly.
        let wider = Tensor::from_vec(vec![0.1f32, 1.5, 0.2, 0.3, 9.9], 5, &Device::Cpu)
            .unwrap_or_else(|e| panic!("tensor: {e}"));
        let mut short_mask = SimpleVob::alloc(3);
        short_mask.allow_token(0);
        short_mask.allow_token(1);
        assert_eq!(
            super::pick_argmax_tensor_vob(&wider, &short_mask).ok(),
            Some(Some(1))
        );
    }

    #[test]
    fn ptc_js_v1_lark_grammar_accepts_corpus_and_rejects_disallowed_syntax() {
        for (idx, src) in crate::ptc_grammar::PTC_JS_V1_PARITY_CORPUS
            .iter()
            .enumerate()
        {
            let res = super::trace_ebnf_grammar_bytes(
                crate::ptc_grammar::PTC_JS_V1_LARK_GRAMMAR,
                src.as_bytes(),
            )
            .unwrap_or_else(|e| panic!("grammar error on valid corpus #{idx}: {e}"));
            assert!(
                res.accepted,
                "expected valid corpus #{idx} to be accepted, got {res:?}\n{src}"
            );
        }
        for (idx, src) in crate::ptc_grammar::PTC_JS_V1_REJECT_CORPUS
            .iter()
            .enumerate()
        {
            let res = super::trace_ebnf_grammar_bytes(
                crate::ptc_grammar::PTC_JS_V1_LARK_GRAMMAR,
                src.as_bytes(),
            )
            .unwrap_or_else(|e| panic!("grammar error on reject corpus #{idx}: {e}"));
            assert!(
                !res.accepted,
                "expected reject corpus #{idx} to be rejected, got {res:?}\n{src}"
            );
        }
    }

    #[test]
    fn buffer_ngram_drafter_prefers_longest_most_recent_match_and_cools_down() {
        let stop = [99u32];
        // Older 3-gram [1,2,3]->[10,11], newer 4-gram [0,1,2,3]->[20,21,22,99,23].
        let mut d = super::BufferNgramDrafter::new(&[
            1, 2, 3, 10, 11, 0, 1, 2, 3, 20, 21, 22, 99, 23, 0, 1, 2, 3,
        ]);
        assert_eq!(d.propose(4, &stop), vec![20, 21, 22]);
        assert_eq!(d.propose(2, &stop), vec![20, 21]);

        // Zero acceptance activates cooldown; ticks restore proposals.
        d.record_outcome(0);
        assert!(d.propose(4, &stop).is_empty());
        for _ in 0..super::NGRAM_MISS_COOLDOWN {
            d.tick_cooldown();
        }
        assert_eq!(d.propose(4, &stop), vec![20, 21, 22]);

        // Positive acceptance clears cooldown immediately.
        d.record_outcome(0);
        assert!(d.propose(4, &stop).is_empty());
        d.record_outcome(2);
        assert_eq!(d.propose(4, &stop), vec![20, 21, 22]);

        // History remains bounded across long streams.
        let flood = vec![7u32; super::NGRAM_SEARCH_WINDOW * 3];
        d.push_tokens(&flood);
        assert!(d.history.len() <= super::NGRAM_SEARCH_WINDOW * 2);

        // Opt-in flag defaults off and accepts explicit truthy tokens only.
        for on in ["1", "true", "ON", " yes "] {
            assert!(
                super::parse_ngram_draft_flag(on),
                "expected true for {on:?}"
            );
        }
        for off in ["", "0", "false", "off", "no"] {
            assert!(
                !super::parse_ngram_draft_flag(off),
                "expected false for {off:?}"
            );
        }
    }

    #[test]
    fn compile_top_level_grammar_bounds_size_nul_empty_and_non_schema_json() {
        assert!(
            matches!(
                super::compile_top_level_grammar(&GrammarConstraint::None),
                Ok(None)
            ),
            "None grammar should compile to Ok(None)"
        );
        assert!(
            matches!(
                super::compile_top_level_grammar(&GrammarConstraint::JsonObject),
                Ok(Some(_))
            ),
            "JsonObject should compile"
        );
        assert!(
            matches!(
                super::compile_top_level_grammar(&GrammarConstraint::JsonSchema(
                    r#"{"type":"object","properties":{"ok":{"type":"boolean"}}}"#.to_owned()
                )),
                Ok(Some(_))
            ),
            "valid object JSON schema should compile"
        );
        let bool_schema = GrammarConstraint::JsonSchema("true".to_owned());
        assert!(
            matches!(super::compile_top_level_grammar(&bool_schema), Ok(Some(_))),
            "boolean JSON schema should compile"
        );
        assert!(
            matches!(
                super::compile_top_level_grammar(&GrammarConstraint::Ebnf(
                    "start: \"ok\"".to_owned()
                )),
                Ok(Some(_))
            ),
            "valid Lark grammar should compile"
        );

        let oversized = " ".repeat(super::MAX_GRAMMAR_BYTES + 1);
        for bad in [
            GrammarConstraint::JsonSchema(String::new()),
            GrammarConstraint::JsonSchema("null".to_owned()),
            GrammarConstraint::JsonSchema("[1, 2, 3]".to_owned()),
            GrammarConstraint::JsonSchema("42".to_owned()),
            GrammarConstraint::JsonSchema("\"not-a-schema\"".to_owned()),
            GrammarConstraint::JsonSchema("{\"type\":\"object\"}\0".to_owned()),
            GrammarConstraint::JsonSchema(oversized.clone()),
            GrammarConstraint::Ebnf(String::new()),
            GrammarConstraint::Ebnf("   \n\t ".to_owned()),
            GrammarConstraint::Ebnf("start: \"ok\"\0".to_owned()),
            GrammarConstraint::Ebnf(oversized),
        ] {
            assert!(
                matches!(
                    super::compile_top_level_grammar(&bad),
                    Err(crate::LlmError::GrammarRejected)
                ),
                "grammar should be rejected: {bad:?}"
            );
        }
    }
}
