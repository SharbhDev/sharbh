#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Feature-gated (`local-infer`) crash-isolated `srx-llm-local` worker binary.
//!
//! All diagnostics go exclusively to `stderr`; `stdout` carries binary `srx_proto` worker frames.

use llguidance::api::TopLevelGrammar;
use srx_llm::gguf_engine::{
    LoadedGgufModel, compile_top_level_grammar, is_stub_gguf_path, recommended_working_set_mib,
    selected_kv_backend,
};
use srx_llm::ipc::{
    WorkerEvent, WorkerRequest, decode_worker_request, encode_worker_event, read_raw_worker_frame,
};
use srx_llm::kv::{KvQuant, parse_kv_quant_env};
use srx_llm::{
    CancelToken, GrammarConstraint, LeaseRevokeAck, LlmError, ModelIntent, StreamChunk,
    WorkerInferReq,
};
use srx_proto::rpc_kind::{
    CMD_WORKER_CANCEL, CMD_WORKER_HEADROOM, CMD_WORKER_INFER, CMD_WORKER_LEASE_REVOKE,
    CMD_WORKER_LOAD,
};
use srx_proto::{LlmDiagLevel, LlmDiagSink, StreamSeqTracker, is_invisible_or_control};
use srx_sandbox_sys::MappedWeightFile;
use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Write};
use std::panic::AssertUnwindSafe;
use std::path::{Component, Path};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, stdin, stdout};
use tokio::sync::mpsc;

const TOOL_ENVELOPE_DELIM: &str = "<<<SRX_TOOL_JSON>>>";
const MAX_MODEL_PATH_BYTES: usize = 4_096;
const MAX_ACTIVE_STREAMS: usize = 64;

fn validate_model_path(raw: &str) -> Result<&Path, String> {
    if raw.trim().is_empty() {
        return Err("model_path cannot be empty".to_owned());
    }
    if raw.len() > MAX_MODEL_PATH_BYTES {
        return Err(format!(
            "model_path exceeds {MAX_MODEL_PATH_BYTES} byte limit"
        ));
    }
    if raw.chars().any(is_invisible_or_control) {
        return Err("model_path contains control or bidi override characters".to_owned());
    }
    let path = Path::new(raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("model_path must not contain parent traversal".to_owned());
    }
    Ok(path)
}

/// First-party trait seam wrapping a local inference backend (future `mistralrs-core` / pure-Rust engine).
trait LocalInferEngine: Send + Sync + 'static {
    fn compile_grammar(
        &self,
        grammar: &GrammarConstraint,
    ) -> Result<Option<TopLevelGrammar>, LlmError>;
    fn generate_tokens(&self, req: &WorkerInferReq) -> Vec<String>;
}

/// Clean-room local engine implementation validating `llguidance` grammars and split-envelope output.
struct LocalStubEngine;

impl LocalInferEngine for LocalStubEngine {
    fn compile_grammar(
        &self,
        grammar: &GrammarConstraint,
    ) -> Result<Option<TopLevelGrammar>, LlmError> {
        compile_top_level_grammar(grammar)
    }

    fn generate_tokens(&self, req: &WorkerInferReq) -> Vec<String> {
        let tail = match &req.grammar {
            GrammarConstraint::None => format!("{TOOL_ENVELOPE_DELIM}{{\"ok\":true}}"),
            GrammarConstraint::JsonObject | GrammarConstraint::JsonSchema(_) => {
                "{\"ok\":true}".to_owned()
            }
            GrammarConstraint::Ebnf(_) => "ok".to_owned(),
        };
        let mut tokens = vec![format!("local({}) ", req.model_label), "ready ".to_owned()];
        // Emit bounded deterministic chunks so `Cancel` preempts cleanly within <= 50 ms.
        let steps = req.max_tokens.clamp(1, 32) as usize;
        for i in 0..steps {
            if i + 1 == steps {
                tokens.push(tail.clone());
            } else {
                tokens.push(".".to_owned());
            }
        }
        tokens
    }
}

/// Model slot shared by async request tasks and the blocking generator.
///
/// Async tasks wait with `lock().await`, so a wait never occupies a runtime worker while the
/// generator holds the slot and waits on chunk channel capacity. The generator uses
/// `blocking_lock` inside `spawn_blocking`.
type ModelSlot = Arc<tokio::sync::Mutex<Option<LoadedGgufModel>>>;

struct OutMsg {
    kind: u16,
    req_id: Option<u64>,
    event: WorkerEvent,
}

struct WorkerState {
    engine: Arc<dyn LocalInferEngine>,
    out_tx: mpsc::Sender<OutMsg>,
    mapped: Mutex<Option<MappedWeightFile>>,
    loaded_model: ModelSlot,
    load_epoch: AtomicU64,
    active_streams: Mutex<HashMap<u64, CancelToken>>,
    slot1_fg: Mutex<HashMap<u64, CancelToken>>,
    kv_quant: KvQuant,
    allow_stub_engine: bool,
}

struct StreamCleanupGuard {
    state: Arc<WorkerState>,
    stream_id: u64,
    cancel: CancelToken,
}

impl Drop for StreamCleanupGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.state.active_streams.lock()
            && g.get(&self.stream_id)
                .is_some_and(|tok| Arc::ptr_eq(tok.notify_handle(), self.cancel.notify_handle()))
        {
            g.remove(&self.stream_id);
        }
        if let Ok(mut fg) = self.state.slot1_fg.lock()
            && fg
                .get(&self.stream_id)
                .is_some_and(|tok| Arc::ptr_eq(tok.notify_handle(), self.cancel.notify_handle()))
        {
            fg.remove(&self.stream_id);
        }
    }
}

type KvTelemetry = (Option<String>, Option<String>, Option<u64>);

fn collect_kv_telemetry(model: Option<&LoadedGgufModel>) -> KvTelemetry {
    match model {
        Some(m) => {
            let stats = m.kv_stats();
            (
                Some(m.backend_label().to_owned()),
                stats.as_ref().map(|s| s.kv_quant.clone()),
                stats.as_ref().map(|s| s.kv_cache_bytes),
            )
        }
        None => (None, None, None),
    }
}

impl WorkerState {
    async fn send(&self, kind: u16, req_id: Option<u64>, event: WorkerEvent) {
        let _ = self
            .out_tx
            .send(OutMsg {
                kind,
                req_id,
                event,
            })
            .await;
    }

    async fn send_load_superseded(&self, req_id: u64) {
        self.send(
            CMD_WORKER_LOAD,
            Some(req_id),
            WorkerEvent::Error {
                code: "load_superseded".to_owned(),
                message: "load superseded by newer load or lease revoke".to_owned(),
            },
        )
        .await;
    }

    async fn emit_headroom(&self, used_mib: u32, active_device: Option<String>, kv: KvTelemetry) {
        self.send(
            CMD_WORKER_HEADROOM,
            None,
            WorkerEvent::HeadroomReport {
                metal_recommended_mib: recommended_working_set_mib(),
                used_mib,
                active_device,
                kv_backend: kv.0,
                kv_quant: kv.1,
                kv_cache_bytes: kv.2,
            },
        )
        .await;
    }
}

fn parse_cli_kv_quant<I, S>(args: I) -> Result<Option<KvQuant>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        let raw_opt = if s == "--kv-quant" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --kv-quant".to_owned())?;
            Some(val.as_ref().to_owned())
        } else {
            s.strip_prefix("--kv-quant=").map(ToOwned::to_owned)
        };
        if let Some(raw) = raw_opt {
            if raw.chars().any(is_invisible_or_control) {
                return Err(
                    "invalid --kv-quant value: contains control or bidi override characters"
                        .to_owned(),
                );
            }
            let normalized = raw.trim().to_ascii_lowercase();
            let parsed = match normalized.as_str() {
                "f16" | "fp16" | "f32" | "uncompressed" | "none" => KvQuant::Uncompressed,
                "q8_0" | "q8" => KvQuant::Q8_0,
                "q4_0" | "q4" => KvQuant::Q4_0,
                _ => {
                    return Err(format!(
                        "invalid --kv-quant value '{raw}'; expected f16, q8_0, or q4_0"
                    ));
                }
            };
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

fn parse_cli_stub_engine<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().any(|arg| arg.as_ref() == "--stub-engine")
}

struct StderrDiagSink;

impl LlmDiagSink for StderrDiagSink {
    fn emit(&self, level: LlmDiagLevel, component: &'static str, message: &str) {
        let mut clean = String::with_capacity(message.len());
        for ch in message.chars() {
            if is_invisible_or_control(ch) {
                clean.push(' ');
            } else {
                clean.push(ch);
            }
        }
        let prefix = match level {
            LlmDiagLevel::Warn => "warn",
            LlmDiagLevel::Error => "error",
        };
        let _ = writeln!(std::io::stderr(), "{component} [{prefix}]: {clean}");
    }
}

fn emit_local_diag(level: LlmDiagLevel, message: &str) {
    StderrDiagSink.emit(level, "srx-llm-local", message);
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    let kv_quant = match parse_cli_kv_quant(cli_args.iter().map(String::as_str)) {
        Ok(Some(q)) => q,
        Ok(None) => parse_kv_quant_env(),
        Err(err) => {
            emit_local_diag(LlmDiagLevel::Error, &err);
            return ExitCode::FAILURE;
        }
    };
    let allow_stub_engine = parse_cli_stub_engine(cli_args.iter().map(String::as_str));
    if allow_stub_engine {
        emit_local_diag(
            LlmDiagLevel::Warn,
            "stub engine enabled via --stub-engine (Disposition::TestStubOnly)",
        );
    }
    let (out_tx, mut out_rx) = mpsc::channel::<OutMsg>(128);
    let writer_task = tokio::spawn(async move {
        let mut out = stdout();
        let mut send_seq = 0u64;
        while let Some(msg) = out_rx.recv().await {
            let Ok(frame) = encode_worker_event(msg.kind, msg.req_id, send_seq, &msg.event) else {
                emit_local_diag(
                    LlmDiagLevel::Error,
                    &format!("failed to encode frame kind={:#06x}", msg.kind),
                );
                break;
            };
            if out.write_all(&frame).await.is_err() || out.flush().await.is_err() {
                break;
            }
            send_seq = send_seq.saturating_add(1);
        }
    });

    let state = Arc::new(WorkerState {
        engine: Arc::new(LocalStubEngine),
        out_tx,
        mapped: Mutex::new(None),
        loaded_model: Arc::new(tokio::sync::Mutex::new(None)),
        load_epoch: AtomicU64::new(0),
        active_streams: Mutex::new(HashMap::new()),
        slot1_fg: Mutex::new(HashMap::new()),
        kv_quant,
        allow_stub_engine,
    });

    let mut input = stdin();
    let mut recv_seq = StreamSeqTracker::new();
    while let Ok(frame) = read_raw_worker_frame(&mut input).await {
        let (req_id, req) = match decode_worker_request(&frame, &mut recv_seq) {
            Ok(pair) => pair,
            Err(LlmError::PromptTooLarge { bytes, cap_bytes }) => {
                state
                    .send(
                        CMD_WORKER_INFER,
                        None,
                        WorkerEvent::Error {
                            code: "prompt_too_large".to_owned(),
                            message: format!("payload {bytes} exceeds cap {cap_bytes}"),
                        },
                    )
                    .await;
                continue;
            }
            Err(err) => {
                emit_local_diag(LlmDiagLevel::Error, &format!("bad request frame: {err}"));
                break;
            }
        };

        match req {
            WorkerRequest::Load { model_path } => {
                let my_epoch = state
                    .load_epoch
                    .fetch_add(1, Ordering::AcqRel)
                    .wrapping_add(1);
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let p = match validate_model_path(&model_path) {
                        Ok(path) => path,
                        Err(message) => {
                            st.send(
                                CMD_WORKER_LOAD,
                                Some(req_id),
                                WorkerEvent::Error {
                                    code: "load_failed".to_owned(),
                                    message,
                                },
                            )
                            .await;
                            return;
                        }
                    };
                    let (slot, used_mib, active_device, kv_telemetry) = if !is_stub_gguf_path(p) {
                        match fs::symlink_metadata(p) {
                            Ok(meta)
                                if meta.file_type().is_symlink() || !meta.file_type().is_file() =>
                            {
                                st.send(
                                    CMD_WORKER_LOAD,
                                    Some(req_id),
                                    WorkerEvent::Error {
                                        code: "load_failed".to_owned(),
                                        message: "refusing symlink or non-regular model file"
                                            .to_owned(),
                                    },
                                )
                                .await;
                                return;
                            }
                            Ok(_) => {}
                            Err(err) => {
                                st.send(
                                    CMD_WORKER_LOAD,
                                    Some(req_id),
                                    WorkerEvent::Error {
                                        code: "load_failed".to_owned(),
                                        message: err.to_string(),
                                    },
                                )
                                .await;
                                return;
                            }
                        }
                        let mapped_opt = match MappedWeightFile::open_readonly(p) {
                            Ok(mapped) => Some(mapped),
                            Err(err) => {
                                emit_local_diag(
                                    LlmDiagLevel::Error,
                                    &format!("mmap failed for {}: {err}", p.display()),
                                );
                                st.send(
                                    CMD_WORKER_LOAD,
                                    Some(req_id),
                                    WorkerEvent::Error {
                                        code: "load_failed".to_owned(),
                                        message: err.to_string(),
                                    },
                                )
                                .await;
                                return;
                            }
                        };
                        let model_buf = p.to_path_buf();
                        let kv_quant = st.kv_quant;
                        let loaded_res = tokio::task::spawn_blocking(move || {
                            LoadedGgufModel::load_with_backend_and_quant(
                                &model_buf,
                                selected_kv_backend(),
                                kv_quant,
                            )
                        })
                        .await;
                        match loaded_res {
                            Ok(Ok(model)) => {
                                if st.load_epoch.load(Ordering::Acquire) != my_epoch {
                                    drop(model);
                                    drop(mapped_opt);
                                    st.send_load_superseded(req_id).await;
                                    return;
                                }
                                if let Some(ref mapped) = mapped_opt {
                                    let _ = mapped.reclaim_clean_pages();
                                }
                                let mib = (model.weight_bytes / (1024 * 1024)).max(1) as u32;
                                let dev_label = model.device_label().to_owned();
                                let kv_tel = collect_kv_telemetry(Some(&model));
                                emit_local_diag(
                                    LlmDiagLevel::Warn,
                                    &format!(
                                        "loaded gguf arch={} backend={} device={} vocab={} bytes={}",
                                        model.arch,
                                        model.backend_label(),
                                        dev_label,
                                        model.vocab_size,
                                        model.weight_bytes
                                    ),
                                );
                                let mut slot = st.loaded_model.lock().await;
                                if st.load_epoch.load(Ordering::Acquire) != my_epoch {
                                    drop(slot);
                                    drop(model);
                                    drop(mapped_opt);
                                    st.send_load_superseded(req_id).await;
                                    return;
                                }
                                if let Ok(mut g) = st.mapped.lock() {
                                    *g = mapped_opt;
                                }
                                *slot = Some(model);
                                (slot, mib, Some(dev_label), kv_tel)
                            }
                            Ok(Err(err)) => {
                                emit_local_diag(
                                    LlmDiagLevel::Error,
                                    &format!("gguf load failed for {}: {err}", p.display()),
                                );
                                let mut slot = st.loaded_model.lock().await;
                                if st.load_epoch.load(Ordering::Acquire) == my_epoch {
                                    *slot = None;
                                    if let Ok(mut g) = st.mapped.lock() {
                                        *g = None;
                                    }
                                }
                                drop(slot);
                                let code = match &err {
                                    LlmError::UnsupportedModelArch { .. } => {
                                        "unsupported_model_arch"
                                    }
                                    _ => "load_failed",
                                };
                                st.send(
                                    CMD_WORKER_LOAD,
                                    Some(req_id),
                                    WorkerEvent::Error {
                                        code: code.to_owned(),
                                        message: err.to_string(),
                                    },
                                )
                                .await;
                                return;
                            }
                            Err(join_err) => {
                                emit_local_diag(
                                    LlmDiagLevel::Error,
                                    &format!("gguf load task failed: {join_err}"),
                                );
                                st.send(
                                    CMD_WORKER_LOAD,
                                    Some(req_id),
                                    WorkerEvent::Error {
                                        code: "load_failed".to_owned(),
                                        message: join_err.to_string(),
                                    },
                                )
                                .await;
                                return;
                            }
                        }
                    } else {
                        if !st.allow_stub_engine {
                            st.send(
                                CMD_WORKER_LOAD,
                                Some(req_id),
                                WorkerEvent::Error {
                                    code: "load_failed".to_owned(),
                                    message: "refusing stub fallback for missing or tiny (<64 B) GGUF file without --stub-engine".to_owned(),
                                },
                            )
                            .await;
                            return;
                        }
                        let mapped_opt = match fs::symlink_metadata(p) {
                            Ok(meta)
                                if meta.file_type().is_symlink() || !meta.file_type().is_file() =>
                            {
                                st.send(
                                    CMD_WORKER_LOAD,
                                    Some(req_id),
                                    WorkerEvent::Error {
                                        code: "load_failed".to_owned(),
                                        message: "refusing symlink or non-regular model file"
                                            .to_owned(),
                                    },
                                )
                                .await;
                                return;
                            }
                            Ok(_) => match MappedWeightFile::open_readonly(p) {
                                Ok(mapped) => Some(mapped),
                                Err(err) => {
                                    emit_local_diag(
                                        LlmDiagLevel::Error,
                                        &format!("mmap failed for {}: {err}", p.display()),
                                    );
                                    st.send(
                                        CMD_WORKER_LOAD,
                                        Some(req_id),
                                        WorkerEvent::Error {
                                            code: "load_failed".to_owned(),
                                            message: err.to_string(),
                                        },
                                    )
                                    .await;
                                    return;
                                }
                            },
                            Err(err) if err.kind() == ErrorKind::NotFound => None,
                            Err(err) => {
                                st.send(
                                    CMD_WORKER_LOAD,
                                    Some(req_id),
                                    WorkerEvent::Error {
                                        code: "load_failed".to_owned(),
                                        message: err.to_string(),
                                    },
                                )
                                .await;
                                return;
                            }
                        };
                        if st.load_epoch.load(Ordering::Acquire) != my_epoch {
                            drop(mapped_opt);
                            st.send_load_superseded(req_id).await;
                            return;
                        }
                        let mut slot = st.loaded_model.lock().await;
                        if st.load_epoch.load(Ordering::Acquire) != my_epoch {
                            drop(slot);
                            drop(mapped_opt);
                            st.send_load_superseded(req_id).await;
                            return;
                        }
                        *slot = None;
                        let mib = mapped_opt
                            .as_ref()
                            .map(|m| (m.len() / (1024 * 1024)) as u32)
                            .unwrap_or(0);
                        if let Ok(mut g) = st.mapped.lock() {
                            *g = mapped_opt;
                        }
                        (slot, mib, Some("stub".to_owned()), (None, None, None))
                    };
                    // Report while still holding the slot. A hard revoke takes the slot after
                    // it bumps the epoch, so its zero headroom report follows this one.
                    st.emit_headroom(used_mib, active_device, kv_telemetry)
                        .await;
                    st.send(
                        CMD_WORKER_LOAD,
                        Some(req_id),
                        WorkerEvent::LoadAck { ok: true },
                    )
                    .await;
                    drop(slot);
                });
            }
            WorkerRequest::Cancel { req_id: target_id } => {
                let removed = state
                    .active_streams
                    .lock()
                    .ok()
                    .and_then(|mut g| g.remove(&target_id));
                if let Some(tok) = removed {
                    tok.cancel();
                    state
                        .send(
                            CMD_WORKER_INFER,
                            Some(target_id),
                            WorkerEvent::Error {
                                code: "stream_cancelled".to_owned(),
                                message: "stream cancelled".to_owned(),
                            },
                        )
                        .await;
                    state
                        .send(
                            CMD_WORKER_CANCEL,
                            Some(req_id),
                            WorkerEvent::CancelAck { ok: true },
                        )
                        .await;
                } else {
                    state
                        .send(
                            CMD_WORKER_CANCEL,
                            Some(req_id),
                            WorkerEvent::CancelAck { ok: false },
                        )
                        .await;
                }
            }
            WorkerRequest::LeaseRevoke { revoke } => {
                let reclaim_mapped = |unmap: bool| {
                    let Ok(mut g) = state.mapped.lock() else {
                        return false;
                    };
                    if let Some(ref mapped) = *g {
                        let _ = mapped.reclaim_clean_pages();
                    }
                    if unmap {
                        *g = None;
                    }
                    true
                };
                let (reclaimed, headroom_after_revoke) = if revoke.grace_ms > 0 {
                    // Bump the epoch before taking the slot: a Load that takes the slot
                    // later sees the new epoch and bails out without committing.
                    state.load_epoch.fetch_add(1, Ordering::AcqRel);
                    // Cancel streams so that a generator holding the slot exits. This stdin
                    // loop then waits for the slot; the generator's cancel checks bound the
                    // wait, and the FIFO lock also waits behind tasks queued earlier.
                    if let Ok(mut fg) = state.slot1_fg.lock() {
                        fg.clear();
                    }
                    if let Ok(mut g) = state.active_streams.lock() {
                        for (_, tok) in g.drain() {
                            tok.cancel();
                        }
                    }
                    // Clear the mapping and the model under one slot guard, as Load commits
                    // them, so no Load can leave a mapping without a model.
                    let mut slot = state.loaded_model.lock().await;
                    let reclaimed = reclaim_mapped(true);
                    *slot = None;
                    drop(slot);
                    (reclaimed, Some((None, (None, None, None))))
                } else {
                    // Advisory reclaim under Elevated pressure: drop clean pages and erase idle
                    // KV cache without interrupting streams or unloading weights. It never
                    // unmaps, so it does not need the slot guard to stay consistent with Load.
                    let reclaimed = reclaim_mapped(false);
                    let is_idle = state
                        .active_streams
                        .lock()
                        .map(|g| g.is_empty())
                        .unwrap_or(false);
                    // Never wait here: this stdin loop must stay free to read Cancel and hard
                    // revoke while a generator holds the slot for a whole generation.
                    let headroom = match state.loaded_model.try_lock() {
                        Ok(mut guard) => {
                            if is_idle && let Some(model) = guard.as_mut() {
                                model.clear_kv_cache();
                            }
                            let dev = guard.as_ref().map(|m| m.device_label().to_owned());
                            Some((dev, collect_kv_telemetry(guard.as_ref())))
                        }
                        // The slot is busy (generator, Load, or Infer probe), so this advisory
                        // reclaim skips the KV clear and keeps the last headroom report.
                        Err(_) => None,
                    };
                    (reclaimed, headroom)
                };
                if let Some((dev_after_revoke, kv_after_revoke)) = headroom_after_revoke {
                    state
                        .emit_headroom(0, dev_after_revoke, kv_after_revoke)
                        .await;
                }
                state
                    .send(
                        CMD_WORKER_LEASE_REVOKE,
                        Some(req_id),
                        WorkerEvent::LeaseRevokeAck {
                            ack: LeaseRevokeAck {
                                grant_id: revoke.grant_id,
                                released: reclaimed,
                            },
                        },
                    )
                    .await;
            }
            WorkerRequest::Infer { req: infer } => {
                let st = Arc::clone(&state);
                let stream_id = if infer.req_id != 0 {
                    infer.req_id
                } else {
                    req_id
                };
                let cancel = CancelToken::new();
                let reject_reason = match st.active_streams.lock() {
                    Ok(g) => {
                        if g.contains_key(&stream_id) {
                            Some(format!("duplicate active stream_id {stream_id}"))
                        } else if g.len() >= MAX_ACTIVE_STREAMS {
                            Some(format!("active stream cap {MAX_ACTIVE_STREAMS} reached"))
                        } else {
                            None
                        }
                    }
                    Err(_) => Some("active streams lock poisoned".to_owned()),
                };
                if let Some(message) = reject_reason {
                    st.send(
                        CMD_WORKER_INFER,
                        Some(stream_id),
                        WorkerEvent::Error {
                            code: "invalid_request".to_owned(),
                            message,
                        },
                    )
                    .await;
                    continue;
                }
                // Two-slot priority scheduling: Slot 0 (EditPredict <= 2K) preempts all Slot 1 streams.
                if infer.intent == ModelIntent::EditPredict {
                    let preempted: Vec<(u64, CancelToken)> = st
                        .slot1_fg
                        .lock()
                        .ok()
                        .map(|mut g| g.drain().collect())
                        .unwrap_or_default();
                    for (fg_id, fg_tok) in preempted {
                        let removed = st
                            .active_streams
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&fg_id));
                        if removed.is_some() {
                            fg_tok.cancel();
                            st.send(
                                CMD_WORKER_INFER,
                                Some(fg_id),
                                WorkerEvent::Error {
                                    code: "stream_cancelled".to_owned(),
                                    message: "preempted by EditPredict".to_owned(),
                                },
                            )
                            .await;
                        }
                    }
                } else if let Ok(mut g) = st.slot1_fg.lock() {
                    g.insert(stream_id, cancel.clone());
                }
                if let Ok(mut g) = st.active_streams.lock() {
                    g.insert(stream_id, cancel.clone());
                }

                tokio::spawn(async move {
                    let _cleanup = StreamCleanupGuard {
                        state: Arc::clone(&st),
                        stream_id,
                        cancel: cancel.clone(),
                    };
                    let has_real_model = st.loaded_model.lock().await.is_some();
                    if has_real_model {
                        let (chunk_tx, mut chunk_rx) = mpsc::channel::<StreamChunk>(32);
                        let model_arc = Arc::clone(&st.loaded_model);
                        let infer_cloned = infer.clone();
                        let cancel_cloned = cancel.clone();
                        let gen_task = tokio::task::spawn_blocking(move || {
                            let mut guard = model_arc.blocking_lock();
                            let Some(model) = guard.as_mut() else {
                                return Err(LlmError::TransportFailed {
                                    detail: "model unloaded before inference".to_owned(),
                                });
                            };
                            let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
                                model.generate_stream(&infer_cloned, &cancel_cloned, |chunk| {
                                    let _ = chunk_tx.blocking_send(chunk);
                                })
                            }));
                            match res {
                                Ok(gen_res) => gen_res?,
                                Err(payload) => {
                                    // tokio Mutex has no poisoning: unload a model that the panic
                                    // may have left half-updated, under the same guard.
                                    *guard = None;
                                    std::panic::resume_unwind(payload)
                                }
                            }
                            let kv_tel = collect_kv_telemetry(Some(model));
                            let total_bytes =
                                model.weight_bytes.saturating_add(kv_tel.2.unwrap_or(0));
                            let used_mib = (total_bytes / (1024 * 1024)).max(1) as u32;
                            let dev_label = model.device_label().to_owned();
                            Ok((used_mib, Some(dev_label), kv_tel))
                        });

                        let mut sent_done = false;
                        let mut pending_done: Option<StreamChunk> = None;
                        while let Some(chunk) = chunk_rx.recv().await {
                            if cancel.is_cancelled() {
                                break;
                            }
                            if chunk.done {
                                pending_done = Some(chunk);
                                break;
                            }
                            st.send(
                                CMD_WORKER_INFER,
                                Some(stream_id),
                                WorkerEvent::Chunk { chunk },
                            )
                            .await;
                        }
                        drop(chunk_rx);
                        let gen_res = gen_task.await;
                        if let Some(done_chunk) = pending_done
                            && !cancel.is_cancelled()
                        {
                            if let Ok(Ok((used_mib, active_device, kv_tel))) = &gen_res {
                                st.emit_headroom(*used_mib, active_device.clone(), kv_tel.clone())
                                    .await;
                            }
                            let still_owned = st
                                .active_streams
                                .lock()
                                .ok()
                                .and_then(|mut g| g.remove(&stream_id))
                                .is_some();
                            if still_owned {
                                st.send(
                                    CMD_WORKER_INFER,
                                    Some(stream_id),
                                    WorkerEvent::Chunk { chunk: done_chunk },
                                )
                                .await;
                            }
                            sent_done = true;
                        }
                        if !sent_done && !cancel.is_cancelled() {
                            let (code, message) = match gen_res {
                                Ok(Err(LlmError::GrammarRejected)) => (
                                    "grammar_rejected".to_owned(),
                                    "grammar rejected by llguidance".to_owned(),
                                ),
                                Ok(Err(LlmError::StreamCancelled)) => {
                                    ("stream_cancelled".to_owned(), "stream cancelled".to_owned())
                                }
                                Ok(Err(err)) => ("llm_unavailable".to_owned(), err.to_string()),
                                Err(join_err) => {
                                    ("llm_unavailable".to_owned(), join_err.to_string())
                                }
                                Ok(Ok(_)) => (
                                    "llm_unavailable".to_owned(),
                                    "stream ended without terminal chunk".to_owned(),
                                ),
                            };
                            let still_owned = st
                                .active_streams
                                .lock()
                                .ok()
                                .and_then(|mut g| g.remove(&stream_id))
                                .is_some();
                            if still_owned {
                                st.send(
                                    CMD_WORKER_INFER,
                                    Some(stream_id),
                                    WorkerEvent::Error { code, message },
                                )
                                .await;
                            }
                        }
                        return;
                    }

                    if let Err(err) = st.engine.compile_grammar(&infer.grammar) {
                        let still_owned = st
                            .active_streams
                            .lock()
                            .ok()
                            .and_then(|mut g| g.remove(&stream_id))
                            .is_some();
                        if still_owned {
                            st.send(
                                CMD_WORKER_INFER,
                                Some(stream_id),
                                WorkerEvent::Error {
                                    code: "grammar_rejected".to_owned(),
                                    message: err.to_string(),
                                },
                            )
                            .await;
                        }
                        return;
                    }

                    let tokens = st.engine.generate_tokens(&infer);
                    let total = tokens.len();
                    for (idx, piece) in tokens.into_iter().enumerate() {
                        if cancel.is_cancelled() {
                            return;
                        }
                        let is_last = idx + 1 == total;
                        if is_last {
                            let still_owned = st
                                .active_streams
                                .lock()
                                .ok()
                                .and_then(|mut g| g.remove(&stream_id))
                                .is_some();
                            if still_owned {
                                st.send(
                                    CMD_WORKER_INFER,
                                    Some(stream_id),
                                    WorkerEvent::Chunk {
                                        chunk: StreamChunk {
                                            seq: (idx + 1) as u64,
                                            text_delta: piece,
                                            done: true,
                                            usage: None,
                                        },
                                    },
                                )
                                .await;
                            }
                            return;
                        }
                        st.send(
                            CMD_WORKER_INFER,
                            Some(stream_id),
                            WorkerEvent::Chunk {
                                chunk: StreamChunk {
                                    seq: (idx + 1) as u64,
                                    text_delta: piece,
                                    done: false,
                                    usage: None,
                                },
                            },
                        )
                        .await;
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                        }
                    }
                });
            }
        }
    }

    drop(state);
    let _ = writer_task.await;
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn parse_cli_kv_quant_handles_flags_and_absence() {
        assert_eq!(
            parse_cli_kv_quant(["--kv-quant", "q8_0"]),
            Ok(Some(KvQuant::Q8_0))
        );
        assert_eq!(
            parse_cli_kv_quant(["--kv-quant=q8_0"]),
            Ok(Some(KvQuant::Q8_0))
        );
        assert_eq!(
            parse_cli_kv_quant(["--kv-quant", "q4_0"]),
            Ok(Some(KvQuant::Q4_0))
        );
        assert_eq!(
            parse_cli_kv_quant(["--kv-quant=q4"]),
            Ok(Some(KvQuant::Q4_0))
        );
        assert_eq!(
            parse_cli_kv_quant(["--kv-quant", "f16"]),
            Ok(Some(KvQuant::Uncompressed))
        );
        assert_eq!(
            parse_cli_kv_quant(["--model", "foo.gguf", "--kv-quant", "q8_0"]),
            Ok(Some(KvQuant::Q8_0))
        );
        assert_eq!(parse_cli_kv_quant(["--model", "foo.gguf"]), Ok(None));
        assert!(parse_cli_kv_quant(["--kv-quant"]).is_err());
        assert!(parse_cli_kv_quant(["--kv-quant=fp8"]).is_err());
        assert!(parse_cli_kv_quant(["--kv-quant=q8_0\n"]).is_err());
        assert!(parse_cli_kv_quant(["--kv-quant=\u{202E}q8_0"]).is_err());
        for ch in ['\u{00AD}', '\u{200B}', '\u{3164}', '\u{FFF9}', '\u{E0001}'] {
            let arg = format!("--kv-quant={ch}q8_0");
            assert!(
                parse_cli_kv_quant([arg.as_str()]).is_err(),
                "expected --kv-quant rejection for U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn parse_cli_stub_engine_requires_explicit_flag() {
        assert!(!parse_cli_stub_engine(std::iter::empty::<&str>()));
        assert!(!parse_cli_stub_engine(["--kv-quant", "q8_0"]));
        assert!(!parse_cli_stub_engine(["--stub-engine=true"]));
        assert!(parse_cli_stub_engine(["--stub-engine"]));
        assert!(parse_cli_stub_engine([
            "--kv-quant",
            "q4_0",
            "--stub-engine"
        ]));
    }

    #[test]
    fn validate_model_path_rejects_bidi_control_and_traversal() {
        assert!(validate_model_path("").is_err());
        assert!(validate_model_path("   ").is_err());
        assert!(validate_model_path("../weights/model.gguf").is_err());
        assert!(validate_model_path("/models/bad\nname.gguf").is_err());
        assert!(validate_model_path("/models/bad\u{202E}name.gguf").is_err());
        for ch in ['\u{00AD}', '\u{200B}', '\u{3164}', '\u{FFF9}', '\u{E0001}'] {
            let path = format!("/models/bad{ch}name.gguf");
            assert!(
                validate_model_path(&path).is_err(),
                "expected model path rejection for U+{:04X}",
                ch as u32
            );
        }
        assert!(validate_model_path("/models/qwen2.5-coder-3b-instruct-q4_k_m.gguf").is_ok());
    }

    /// Models the Infer lock pattern on a one-worker runtime. It does not run the real GGUF
    /// path: a synthetic blocking generator holds the `ModelSlot` and waits on a bounded chunk
    /// channel, and another async task waits for the same slot. The drain task must still get
    /// the worker, or the generator never releases. A variant of this test with a
    /// `std::sync::Mutex` slot times out (checked by hand).
    /// The bin target needs `--features local-infer`.
    #[test]
    fn model_slot_waiter_leaves_worker_free_for_chunk_drain() -> Result<(), Box<dyn Error>> {
        const CHUNKS: u32 = 8;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()?;
        let slot: ModelSlot = Arc::new(tokio::sync::Mutex::new(None));
        let (done_tx, done_rx) = std::sync::mpsc::channel::<(u32, bool)>();
        rt.spawn(async move {
            let (chunk_tx, mut chunk_rx) = mpsc::channel::<u32>(1);
            let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
            let gen_slot = Arc::clone(&slot);
            let generator = tokio::task::spawn_blocking(move || {
                let _guard = gen_slot.blocking_lock();
                let _ = held_tx.send(());
                for i in 0..CHUNKS {
                    if chunk_tx.blocking_send(i).is_err() {
                        break;
                    }
                }
            });
            let _ = held_rx.await;
            let waiter_slot = Arc::clone(&slot);
            let (parking_tx, parking_rx) = tokio::sync::oneshot::channel::<()>();
            let waiter = tokio::spawn(async move {
                let _ = parking_tx.send(());
                waiter_slot.lock().await.is_some()
            });
            // The only worker runs the waiter from this send to its first `Pending`, so this
            // task resumes only after the waiter parks on the slot (or blocks the worker).
            let _ = parking_rx.await;
            let mut received = 0u32;
            while chunk_rx.recv().await.is_some() {
                received += 1;
            }
            let _ = generator.await;
            let loaded = waiter.await.unwrap_or(true);
            let _ = done_tx.send((received, loaded));
        });
        let outcome = done_rx.recv_timeout(Duration::from_secs(5));
        rt.shutdown_background();
        let (received, loaded) =
            outcome.map_err(|_| "worker starved: chunk drain never ran while slot was held")?;
        assert_eq!(received, CHUNKS);
        assert!(!loaded);
        Ok(())
    }
}
