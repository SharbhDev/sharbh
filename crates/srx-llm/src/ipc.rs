//! Bidirectional `srx_proto` worker-pipe framing for `0x031F..=0x0323` (`CMD_WORKER_*`).

use crate::{
    GrammarConstraint, LeaseRevoke, LeaseRevokeAck, LlmError, StreamChunk, WorkerInferReq,
};
use serde::{Deserialize, Serialize};
use srx_proto::rpc_kind::{
    CMD_WORKER_CANCEL, CMD_WORKER_HEADROOM, CMD_WORKER_INFER, CMD_WORKER_LEASE_REVOKE,
    CMD_WORKER_LOAD,
};
use srx_proto::{
    EXT_TAG_REQ_ID, EXT_TAG_TRACE_CTX, ErrorPayload, ExtTlvEntry, FRAME_HEADER_LEN, FrameFlags,
    HeadroomReport, MAX_FRAME_BYTES, MAX_GRAMMAR_BYTES, MAX_WORKER_PROMPT_BYTES, ProtoVersion,
    RpcEnvelope, StreamSeqTracker, decode_ext_tlv, decode_worker_frame, decode_worker_frame_header,
    encode_ext_tlv, encode_worker_frame,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

/// Outbound request framed on `CMD_WORKER_*` (`0x031F..=0x0323`) toward `srx-llm-local`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerRequest {
    Load { model_path: String },
    Infer { req: WorkerInferReq },
    Cancel { req_id: u64 },
    LeaseRevoke { revoke: LeaseRevoke },
}

/// Inbound event framed on `CMD_WORKER_*` (`0x031F..=0x0323`) from `srx-llm-local`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerEvent {
    Chunk {
        chunk: StreamChunk,
    },
    Error {
        code: String,
        message: String,
    },
    CancelAck {
        ok: bool,
    },
    LoadAck {
        ok: bool,
    },
    LeaseRevokeAck {
        ack: LeaseRevokeAck,
    },
    HeadroomReport {
        metal_recommended_mib: u32,
        used_mib: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_device: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kv_backend: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kv_quant: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kv_cache_bytes: Option<u64>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadReqBody {
    model_path: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelReqBody {
    req_id: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OkRespBody {
    ok: bool,
}

/// Maximum UTF-8 byte length permitted for `WorkerRequest::Load::model_path`.
pub const MAX_WORKER_MODEL_PATH_BYTES: usize = 4_096;
const MAX_WORKER_ERROR_CODE_BYTES: usize = 128;
const MAX_WORKER_ERROR_MESSAGE_BYTES: usize = 4_096;

fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Validates a worker `model_path` against empty, oversized, traversal, control, and BiDi inputs.
pub fn validate_worker_model_path(model_path: &str) -> Result<(), LlmError> {
    if model_path.trim().is_empty() || model_path != model_path.trim() {
        return Err(LlmError::TransportFailed {
            detail: "worker model_path must not be empty or have surrounding whitespace".to_owned(),
        });
    }
    if model_path.len() > MAX_WORKER_MODEL_PATH_BYTES {
        return Err(LlmError::TransportFailed {
            detail: format!(
                "worker model_path length {} exceeds cap {MAX_WORKER_MODEL_PATH_BYTES}",
                model_path.len()
            ),
        });
    }
    if model_path
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_bidi_override(c))
    {
        return Err(LlmError::TransportFailed {
            detail: "worker model_path contains control or BiDi override characters".to_owned(),
        });
    }
    if std::path::Path::new(model_path)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(LlmError::TransportFailed {
            detail: "worker model_path must not contain parent directory traversal".to_owned(),
        });
    }
    Ok(())
}

fn sanitize_error_field(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c.is_control() || is_bidi_override(c) {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}

/// Enforces `MAX_WORKER_PROMPT_BYTES` (`4 MiB`) and `MAX_GRAMMAR_BYTES` (`4 KiB`).
pub fn validate_worker_infer_caps(req: &WorkerInferReq) -> Result<(), LlmError> {
    if req.prompt.len() > MAX_WORKER_PROMPT_BYTES {
        return Err(LlmError::PromptTooLarge {
            bytes: req.prompt.len(),
            cap_bytes: MAX_WORKER_PROMPT_BYTES,
        });
    }
    let grammar_bytes = match &req.grammar {
        GrammarConstraint::JsonSchema(s) | GrammarConstraint::Ebnf(s) => s.len(),
        GrammarConstraint::None | GrammarConstraint::JsonObject => 0,
    };
    if grammar_bytes > MAX_GRAMMAR_BYTES {
        return Err(LlmError::PromptTooLarge {
            bytes: grammar_bytes,
            cap_bytes: MAX_GRAMMAR_BYTES,
        });
    }
    Ok(())
}

/// Encodes `EXT_TAG_REQ_ID` TLV bytes.
fn encode_worker_ext_tlv(req_id: u64, trace_ctx: Option<[u8; 24]>) -> Vec<u8> {
    let mut entries = Vec::with_capacity(2);
    entries.push(ExtTlvEntry {
        tag: EXT_TAG_REQ_ID,
        flags: 0,
        value: req_id.to_le_bytes().to_vec(),
    });
    if let Some(ctx) = trace_ctx {
        entries.push(ExtTlvEntry {
            tag: EXT_TAG_TRACE_CTX,
            flags: 0,
            value: ctx.to_vec(),
        });
    }
    encode_ext_tlv(&entries).unwrap_or_default()
}

/// Extracts `EXT_TAG_REQ_ID` and optional `EXT_TAG_TRACE_CTX` from TLV bytes.
fn extract_worker_ext_tlv(ext_bytes: &[u8]) -> (u64, Option<[u8; 24]>) {
    if ext_bytes.is_empty() {
        return (0, None);
    }
    let Ok(entries) = decode_ext_tlv(ext_bytes, &[EXT_TAG_REQ_ID, EXT_TAG_TRACE_CTX]) else {
        return (0, None);
    };
    let mut req_id = 0u64;
    let mut trace_ctx = None;
    for entry in entries {
        if entry.tag == EXT_TAG_REQ_ID
            && let Ok(arr) = <[u8; 8]>::try_from(entry.value.as_slice())
        {
            req_id = u64::from_le_bytes(arr);
        } else if entry.tag == EXT_TAG_TRACE_CTX
            && let Ok(arr) = <[u8; 24]>::try_from(entry.value.as_slice())
        {
            trace_ctx = Some(arr);
        }
    }
    (req_id, trace_ctx)
}

/// Encodes one [`WorkerRequest`] into a binary `srx_proto` worker frame (enforcing prompt/grammar caps).
pub fn encode_worker_request(
    req_id: u64,
    seq_id: u64,
    req: &WorkerRequest,
) -> Result<Vec<u8>, LlmError> {
    let (kind, body_bytes) = match req {
        WorkerRequest::Load { model_path } => {
            validate_worker_model_path(model_path)?;
            (
                CMD_WORKER_LOAD,
                serde_json::to_vec(&LoadReqBody {
                    model_path: model_path.clone(),
                }),
            )
        }
        WorkerRequest::Infer { req: infer } => {
            validate_worker_infer_caps(infer)?;
            (CMD_WORKER_INFER, serde_json::to_vec(infer))
        }
        WorkerRequest::Cancel { req_id: target_id } => (
            CMD_WORKER_CANCEL,
            serde_json::to_vec(&CancelReqBody { req_id: *target_id }),
        ),
        WorkerRequest::LeaseRevoke { revoke } => {
            (CMD_WORKER_LEASE_REVOKE, serde_json::to_vec(revoke))
        }
    };
    let body_bytes = body_bytes.map_err(|e| LlmError::TransportFailed {
        detail: format!("encode worker request: {e}"),
    })?;
    let trace_ctx = match req {
        WorkerRequest::Infer { req: infer } => infer.trace_ctx,
        _ => None,
    };
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        body_bytes,
        ext_bytes: encode_worker_ext_tlv(req_id, trace_ctx),
    };
    encode_worker_frame(FrameFlags::empty(), seq_id, &env).map_err(|e| LlmError::TransportFailed {
        detail: format!("encode worker frame: {e}"),
    })
}

/// Decodes one binary `srx_proto` worker frame into `(req_id, WorkerRequest)` (enforcing prompt/grammar caps).
pub fn decode_worker_request(
    frame: &[u8],
    recv_seq: &mut StreamSeqTracker,
) -> Result<(u64, WorkerRequest), LlmError> {
    let (_hdr, env) =
        decode_worker_frame(frame, recv_seq).map_err(|e| LlmError::TransportFailed {
            detail: format!("decode worker request frame: {e}"),
        })?;
    let (req_id, tlv_trace_ctx) = extract_worker_ext_tlv(&env.ext_bytes);
    let parsed = match env.kind {
        CMD_WORKER_LOAD => {
            let body: LoadReqBody =
                serde_json::from_slice(&env.body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("decode CMD_WORKER_LOAD: {e}"),
                })?;
            validate_worker_model_path(&body.model_path)?;
            WorkerRequest::Load {
                model_path: body.model_path,
            }
        }
        CMD_WORKER_INFER => {
            let mut infer: WorkerInferReq =
                serde_json::from_slice(&env.body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("decode CMD_WORKER_INFER: {e}"),
                })?;
            if infer.trace_ctx.is_none() {
                infer.trace_ctx = tlv_trace_ctx;
            }
            validate_worker_infer_caps(&infer)?;
            WorkerRequest::Infer { req: infer }
        }
        CMD_WORKER_CANCEL => {
            let body: CancelReqBody =
                serde_json::from_slice(&env.body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("decode CMD_WORKER_CANCEL: {e}"),
                })?;
            WorkerRequest::Cancel {
                req_id: body.req_id,
            }
        }
        CMD_WORKER_LEASE_REVOKE => {
            let revoke: LeaseRevoke =
                serde_json::from_slice(&env.body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("decode CMD_WORKER_LEASE_REVOKE: {e}"),
                })?;
            WorkerRequest::LeaseRevoke { revoke }
        }
        other => {
            return Err(LlmError::TransportFailed {
                detail: format!("unsupported worker request kind {other:#06x}"),
            });
        }
    };
    Ok((req_id, parsed))
}

/// Encodes one [`WorkerEvent`] into a binary `srx_proto` worker frame.
pub fn encode_worker_event(
    kind: u16,
    req_id: Option<u64>,
    seq_id: u64,
    event: &WorkerEvent,
) -> Result<Vec<u8>, LlmError> {
    let (flags, body_bytes) = match event {
        WorkerEvent::Chunk { chunk } => (FrameFlags::RESPONSE, serde_json::to_vec(chunk)),
        WorkerEvent::Error { code, message } => (
            FrameFlags::RESPONSE | FrameFlags::ERROR,
            serde_json::to_vec(&ErrorPayload {
                code: code.clone(),
                message: message.clone(),
            }),
        ),
        WorkerEvent::CancelAck { ok } | WorkerEvent::LoadAck { ok } => (
            FrameFlags::RESPONSE,
            serde_json::to_vec(&OkRespBody { ok: *ok }),
        ),
        WorkerEvent::LeaseRevokeAck { ack } => (FrameFlags::RESPONSE, serde_json::to_vec(ack)),
        WorkerEvent::HeadroomReport {
            metal_recommended_mib,
            used_mib,
            active_device,
            kv_backend,
            kv_quant,
            kv_cache_bytes,
        } => (
            FrameFlags::empty(),
            serde_json::to_vec(&HeadroomReport {
                metal_recommended_mib: *metal_recommended_mib,
                used_mib: *used_mib,
                active_device: active_device.clone(),
                kv_backend: kv_backend.clone(),
                kv_quant: kv_quant.clone(),
                kv_cache_bytes: *kv_cache_bytes,
            }),
        ),
    };
    let body_bytes = body_bytes.map_err(|e| LlmError::TransportFailed {
        detail: format!("encode worker event: {e}"),
    })?;
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        body_bytes,
        ext_bytes: req_id
            .map(|id| encode_worker_ext_tlv(id, None))
            .unwrap_or_default(),
    };
    encode_worker_frame(flags, seq_id, &env).map_err(|e| LlmError::TransportFailed {
        detail: format!("encode worker event frame: {e}"),
    })
}

/// Decodes one binary `srx_proto` worker event frame into `(kind, req_id, WorkerEvent)`.
pub fn decode_worker_event(
    frame: &[u8],
    recv_seq: &mut StreamSeqTracker,
) -> Result<(u16, Option<u64>, WorkerEvent), LlmError> {
    let (hdr, env) =
        decode_worker_frame(frame, recv_seq).map_err(|e| LlmError::TransportFailed {
            detail: format!("decode worker event frame: {e}"),
        })?;
    let (req_id_val, _trace_ctx) = extract_worker_ext_tlv(&env.ext_bytes);
    let req_id = if env.ext_bytes.is_empty() {
        None
    } else {
        Some(req_id_val)
    };
    if hdr.flags.contains(FrameFlags::ERROR) {
        let payload: ErrorPayload =
            serde_json::from_slice(&env.body_bytes).unwrap_or_else(|_| ErrorPayload {
                code: "worker_error".to_owned(),
                message: String::from_utf8_lossy(&env.body_bytes).into_owned(),
            });
        return Ok((
            env.kind,
            req_id,
            WorkerEvent::Error {
                code: sanitize_error_field(&payload.code, MAX_WORKER_ERROR_CODE_BYTES),
                message: sanitize_error_field(&payload.message, MAX_WORKER_ERROR_MESSAGE_BYTES),
            },
        ));
    }
    let event = match env.kind {
        CMD_WORKER_INFER => {
            let chunk: StreamChunk =
                serde_json::from_slice(&env.body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("decode CMD_WORKER_INFER chunk: {e}"),
                })?;
            WorkerEvent::Chunk { chunk }
        }
        CMD_WORKER_CANCEL => {
            let ok_body: OkRespBody =
                serde_json::from_slice(&env.body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("decode CMD_WORKER_CANCEL ack: {e}"),
                })?;
            WorkerEvent::CancelAck { ok: ok_body.ok }
        }
        CMD_WORKER_LOAD => {
            let ok_body: OkRespBody =
                serde_json::from_slice(&env.body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("decode CMD_WORKER_LOAD ack: {e}"),
                })?;
            WorkerEvent::LoadAck { ok: ok_body.ok }
        }
        CMD_WORKER_LEASE_REVOKE => {
            let ack: LeaseRevokeAck =
                serde_json::from_slice(&env.body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("decode CMD_WORKER_LEASE_REVOKE ack: {e}"),
                })?;
            WorkerEvent::LeaseRevokeAck { ack }
        }
        CMD_WORKER_HEADROOM => {
            let rep: HeadroomReport =
                serde_json::from_slice(&env.body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("decode CMD_WORKER_HEADROOM: {e}"),
                })?;
            WorkerEvent::HeadroomReport {
                metal_recommended_mib: rep.metal_recommended_mib,
                used_mib: rep.used_mib,
                active_device: rep.active_device,
                kv_backend: rep.kv_backend,
                kv_quant: rep.kv_quant,
                kv_cache_bytes: rep.kv_cache_bytes,
            }
        }
        other => {
            return Err(LlmError::TransportFailed {
                detail: format!("unsupported worker event kind {other:#06x}"),
            });
        }
    };
    Ok((env.kind, req_id, event))
}

type StreamWaiters = Arc<Mutex<HashMap<u64, mpsc::Sender<Result<StreamChunk, LlmError>>>>>;
type OneshotWaiters = Arc<Mutex<HashMap<u64, oneshot::Sender<WorkerEvent>>>>;

/// Reads one complete length-checked `srx_proto` worker frame from `reader`.
pub async fn read_raw_worker_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, LlmError> {
    let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
    reader
        .read_exact(&mut hdr_buf)
        .await
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("read worker header: {e}"),
        })?;
    let hdr = decode_worker_frame_header(&hdr_buf).map_err(|e| LlmError::TransportFailed {
        detail: format!("invalid worker header: {e}"),
    })?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(hdr.payload_len as usize)
        .ok_or_else(|| LlmError::TransportFailed {
            detail: "worker frame length overflow".to_owned(),
        })?;
    if total_len > MAX_FRAME_BYTES {
        return Err(LlmError::TransportFailed {
            detail: format!("worker frame {total_len} exceeds {MAX_FRAME_BYTES}"),
        });
    }
    let mut frame = vec![0u8; total_len];
    frame[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
    reader
        .read_exact(&mut frame[FRAME_HEADER_LEN..])
        .await
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("read worker payload: {e}"),
        })?;
    Ok(frame)
}

type KvTelemetrySnapshot = (Option<String>, Option<String>, Option<u64>);

/// Async multiplexed client over `srx-llm-local`'s `stdin`/`stdout` pipes.
#[derive(Clone)]
pub struct WorkerPipeClient {
    out_tx: mpsc::Sender<(u64, WorkerRequest)>,
    next_req_id: Arc<AtomicU64>,
    pending_streams: StreamWaiters,
    pending_oneshot: OneshotWaiters,
    last_headroom: Arc<Mutex<Option<(u32, u32)>>>,
    last_device: Arc<Mutex<Option<String>>>,
    last_kv_telemetry: Arc<Mutex<KvTelemetrySnapshot>>,
}

impl WorkerPipeClient {
    /// Starts dedicated reader and writer tasks over `reader` (child `stdout`) and `writer` (child `stdin`).
    pub fn new<R, W>(mut reader: R, mut writer: W) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (out_tx, mut out_rx) = mpsc::channel::<(u64, WorkerRequest)>(64);
        let pending_streams: StreamWaiters = Arc::new(Mutex::new(HashMap::new()));
        let pending_oneshot: OneshotWaiters = Arc::new(Mutex::new(HashMap::new()));
        let last_headroom: Arc<Mutex<Option<(u32, u32)>>> = Arc::new(Mutex::new(None));
        let last_device: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let last_kv_telemetry: Arc<Mutex<KvTelemetrySnapshot>> =
            Arc::new(Mutex::new((None, None, None)));

        tokio::spawn(async move {
            let mut send_seq = 0u64;
            while let Some((req_id, req)) = out_rx.recv().await {
                let Ok(frame) = encode_worker_request(req_id, send_seq, &req) else {
                    break;
                };
                if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
                send_seq = send_seq.saturating_add(1);
            }
        });

        let streams_bg = Arc::clone(&pending_streams);
        let oneshot_bg = Arc::clone(&pending_oneshot);
        let headroom_bg = Arc::clone(&last_headroom);
        let device_bg = Arc::clone(&last_device);
        let kv_bg = Arc::clone(&last_kv_telemetry);
        tokio::spawn(async move {
            let mut recv_seq = StreamSeqTracker::new();
            while let Ok(frame) = read_raw_worker_frame(&mut reader).await {
                let Ok((kind, req_id_opt, event)) = decode_worker_event(&frame, &mut recv_seq)
                else {
                    break;
                };
                match (kind, event) {
                    (
                        CMD_WORKER_HEADROOM,
                        WorkerEvent::HeadroomReport {
                            metal_recommended_mib,
                            used_mib,
                            active_device,
                            kv_backend,
                            kv_quant,
                            kv_cache_bytes,
                        },
                    ) => {
                        if let Ok(mut g) = headroom_bg.lock() {
                            *g = Some((metal_recommended_mib, used_mib));
                        }
                        if let Ok(mut g) = device_bg.lock() {
                            *g = active_device;
                        }
                        if let Ok(mut g) = kv_bg.lock() {
                            *g = (kv_backend, kv_quant, kv_cache_bytes);
                        }
                    }
                    (CMD_WORKER_INFER, WorkerEvent::Chunk { chunk }) => {
                        if let Some(rid) = req_id_opt {
                            let is_done = chunk.done;
                            let tx_opt = streams_bg.lock().ok().and_then(|mut g| {
                                if is_done {
                                    g.remove(&rid)
                                } else {
                                    g.get(&rid).cloned()
                                }
                            });
                            if let Some(tx) = tx_opt {
                                let _ = tx.send(Ok(chunk)).await;
                            }
                        }
                    }
                    (CMD_WORKER_INFER, WorkerEvent::Error { code, message }) => {
                        if let Some(rid) = req_id_opt {
                            let tx_opt = streams_bg.lock().ok().and_then(|mut g| g.remove(&rid));
                            if let Some(tx) = tx_opt {
                                let err = map_worker_error(&code, &message);
                                let _ = tx.send(Err(err)).await;
                            }
                        }
                    }
                    (_, other) => {
                        if let Some(rid) = req_id_opt
                            && let Some(tx) =
                                oneshot_bg.lock().ok().and_then(|mut g| g.remove(&rid))
                        {
                            let _ = tx.send(other);
                        }
                    }
                }
            }
            if let Ok(mut g) = streams_bg.lock() {
                for (_, tx) in g.drain() {
                    let _ = tx.try_send(Err(LlmError::TransportFailed {
                        detail: "worker pipe closed".to_owned(),
                    }));
                }
            }
            if let Ok(mut g) = oneshot_bg.lock() {
                g.clear();
            }
        });

        Self {
            out_tx,
            next_req_id: Arc::new(AtomicU64::new(1)),
            pending_streams,
            pending_oneshot,
            last_headroom,
            last_device,
            last_kv_telemetry,
        }
    }

    /// Loads `model_path` into the worker (`CMD_WORKER_LOAD` `0x0323`).
    pub async fn load(&self, model_path: String) -> Result<bool, LlmError> {
        match self
            .call_oneshot(WorkerRequest::Load { model_path })
            .await?
        {
            WorkerEvent::LoadAck { ok } => Ok(ok),
            WorkerEvent::Error { code, message } => Err(map_worker_error(&code, &message)),
            _ => Err(LlmError::TransportFailed {
                detail: "unexpected reply for CMD_WORKER_LOAD".to_owned(),
            }),
        }
    }

    /// Starts a streaming inference call (`CMD_WORKER_INFER` `0x031F`).
    pub async fn infer_stream(
        &self,
        mut req: WorkerInferReq,
    ) -> Result<(u64, mpsc::Receiver<Result<StreamChunk, LlmError>>), LlmError> {
        validate_worker_infer_caps(&req)?;
        let req_id = if req.req_id == 0 {
            self.next_req_id.fetch_add(1, Ordering::Relaxed)
        } else {
            req.req_id
        };
        req.req_id = req_id;
        let (tx, rx) = mpsc::channel(64);
        if let Ok(mut g) = self.pending_streams.lock() {
            g.insert(req_id, tx);
        }
        if self
            .out_tx
            .send((req_id, WorkerRequest::Infer { req }))
            .await
            .is_err()
        {
            if let Ok(mut g) = self.pending_streams.lock() {
                g.remove(&req_id);
            }
            return Err(LlmError::TransportFailed {
                detail: "worker pipe writer closed".to_owned(),
            });
        }
        Ok((req_id, rx))
    }

    /// Cancels an active `CMD_WORKER_INFER` stream (`CMD_WORKER_CANCEL` `0x0320`).
    pub async fn cancel(&self, target_req_id: u64) -> Result<bool, LlmError> {
        match self
            .call_oneshot(WorkerRequest::Cancel {
                req_id: target_req_id,
            })
            .await?
        {
            WorkerEvent::CancelAck { ok } => Ok(ok),
            WorkerEvent::Error { code, message } => Err(map_worker_error(&code, &message)),
            _ => Err(LlmError::TransportFailed {
                detail: "unexpected reply for CMD_WORKER_CANCEL".to_owned(),
            }),
        }
    }

    /// Revokes the active memory/GPU lease (`CMD_WORKER_LEASE_REVOKE` `0x0321`).
    pub async fn lease_revoke(&self, revoke: LeaseRevoke) -> Result<LeaseRevokeAck, LlmError> {
        match self
            .call_oneshot(WorkerRequest::LeaseRevoke { revoke })
            .await?
        {
            WorkerEvent::LeaseRevokeAck { ack } => Ok(ack),
            WorkerEvent::Error { code, message } => Err(map_worker_error(&code, &message)),
            _ => Err(LlmError::TransportFailed {
                detail: "unexpected reply for CMD_WORKER_LEASE_REVOKE".to_owned(),
            }),
        }
    }

    /// Returns the latest `(metal_recommended_mib, used_mib)` emitted by `CMD_WORKER_HEADROOM`.
    pub fn last_headroom(&self) -> Option<(u32, u32)> {
        self.last_headroom.lock().ok().and_then(|g| *g)
    }

    /// Returns the latest active compute device (`"metal"`, `"cpu"`, or `"stub"`) emitted by `CMD_WORKER_HEADROOM`.
    pub fn last_device(&self) -> Option<String> {
        self.last_device.lock().ok().and_then(|g| g.clone())
    }

    /// Returns the latest `(kv_backend, kv_quant, kv_cache_bytes)` emitted by `CMD_WORKER_HEADROOM`.
    pub fn last_kv_telemetry(&self) -> KvTelemetrySnapshot {
        self.last_kv_telemetry
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or((None, None, None))
    }

    async fn call_oneshot(&self, req: WorkerRequest) -> Result<WorkerEvent, LlmError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut g) = self.pending_oneshot.lock() {
            g.insert(req_id, tx);
        }
        if self.out_tx.send((req_id, req)).await.is_err() {
            if let Ok(mut g) = self.pending_oneshot.lock() {
                g.remove(&req_id);
            }
            return Err(LlmError::TransportFailed {
                detail: "worker pipe writer closed".to_owned(),
            });
        }
        rx.await.map_err(|_| LlmError::TransportFailed {
            detail: "worker pipe closed before reply".to_owned(),
        })
    }
}

fn map_worker_error(code: &str, message: &str) -> LlmError {
    match code {
        "stream_cancelled" => LlmError::StreamCancelled,
        "prompt_too_large" => LlmError::PromptTooLarge {
            bytes: 0,
            cap_bytes: MAX_WORKER_PROMPT_BYTES,
        },
        "unsupported_model_arch" => LlmError::UnsupportedModelArch {
            arch: message
                .strip_prefix("unsupported GGUF architecture: ")
                .unwrap_or(message)
                .to_owned(),
        },
        "grammar_rejected" => LlmError::GrammarRejected,
        _ => LlmError::TransportFailed {
            detail: format!("{code}: {message}"),
        },
    }
}

#[cfg(test)]
mod ipc_hardening_tests {
    use super::*;

    #[test]
    fn model_path_and_error_sanitizer_block_whitespace_tags_and_ansi() {
        assert!(validate_worker_model_path("   ").is_err());
        assert!(validate_worker_model_path(" /models/a.gguf").is_err());
        assert!(validate_worker_model_path("/models/a\u{E0061}.gguf").is_err());
        assert!(validate_worker_model_path("/models/a.gguf").is_ok());

        let clean = sanitize_error_field("\x1b[31merr\x1b[0m \x1b]0;t\x07msg\u{E0061}", 64);
        assert_eq!(clean, "err msg");
    }
}
