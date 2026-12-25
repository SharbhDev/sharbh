//! Async `srxd` `worker.sock` client for streaming `CMD_LLM_INFER` without linking `srx-llm`.

#![cfg(unix)]

use crate::AgentError;
use srx_proto::rpc_kind::{CMD_LLM_CANCEL, CMD_LLM_INFER};
use srx_proto::{
    ClientHello, EXT_TAG_REQ_ID, EXT_TAG_TRACE_CTX, ErrorPayload, ExtTlvEntry, FRAME_HEADER_LEN,
    FrameFlags, HandshakeAuth, LlmInferChunk, LlmInferRequest, MAX_FRAME_BYTES, MAX_GRAMMAR_BYTES,
    MAX_HANDSHAKE_FRAME_BYTES, MAX_WORKER_PROMPT_BYTES, ProtoVersion, Ready, RpcEnvelope,
    ServerHandshakeReply, SocketPlane, SpanId, StreamSeqTracker, TraceId, decode_ext_tlv,
    decode_handshake_msg, decode_worker_frame, decode_worker_frame_header, encode_ext_tlv,
    encode_handshake_msg, encode_worker_frame,
};
use std::collections::HashMap;
use std::os::unix::fs::FileTypeExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, oneshot};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CANCEL_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_STREAMS: usize = 256;
const MAX_PENDING_ONESHOTS: usize = 256;
const MAX_ERROR_DETAIL_BYTES: usize = 512;

#[derive(Debug, Clone)]
struct OutboundFrame {
    flags: FrameFlags,
    env: RpcEnvelope,
}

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
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_safe_env_dir(val: &std::ffi::OsStr) -> bool {
    if val.is_empty() {
        return false;
    }
    let path = Path::new(val);
    if !path.is_absolute() {
        return false;
    }
    let lossy = path.to_string_lossy();
    if lossy != lossy.trim()
        || lossy
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return false;
    }
    !path.components().any(|c| matches!(c, Component::ParentDir))
}

fn validate_socket_path(path: &Path) -> Result<(), AgentError> {
    if path.as_os_str().is_empty() {
        return Err(AgentError::TransportFailed {
            detail: "worker socket path cannot be empty".to_owned(),
        });
    }
    let lossy = path.to_string_lossy();
    if lossy != lossy.trim()
        || lossy
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(AgentError::TransportFailed {
            detail: "worker socket path contains control, invisible, or padded whitespace"
                .to_owned(),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AgentError::TransportFailed {
            detail: "worker socket path must not contain parent traversal".to_owned(),
        });
    }
    Ok(())
}

fn sanitize_error_detail(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_ERROR_DETAIL_BYTES));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() || is_invisible_format(ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

fn truncate_detail(s: String) -> String {
    let clean = sanitize_error_detail(&s);
    if clean.len() <= MAX_ERROR_DETAIL_BYTES {
        return clean;
    }
    let mut end = MAX_ERROR_DETAIL_BYTES;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = clean[..end].to_owned();
    out.push_str("...");
    out
}

/// Resolves the default `srxd` `worker.sock` path using the same rules as `srxd`.
pub fn default_worker_sock() -> PathBuf {
    let state_dir =
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| is_safe_env_dir(v)) {
            PathBuf::from(xdg).join("srx/daemon")
        } else if let Some(home) = std::env::var_os("HOME").filter(|v| is_safe_env_dir(v)) {
            PathBuf::from(home).join(".local/state/srx/daemon")
        } else {
            std::env::temp_dir().join("srx-daemon")
        };
    state_dir.join("worker.sock")
}

type PendingStreams = Arc<Mutex<HashMap<u64, mpsc::Sender<Result<LlmInferChunk, AgentError>>>>>;
type PendingOneshots = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Vec<u8>, AgentError>>>>>;

struct OneshotGuard {
    pending: PendingOneshots,
    req_id: u64,
}

impl Drop for OneshotGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.pending.lock() {
            g.remove(&self.req_id);
        }
    }
}

/// Multiplexed Unix-socket IPC client dispatching `CMD_LLM_INFER` streams to `srxd`.
#[derive(Clone)]
pub struct AgentIpcClient {
    out_tx: mpsc::Sender<OutboundFrame>,
    next_req_id: Arc<AtomicU64>,
    pending_streams: PendingStreams,
    pending_oneshots: PendingOneshots,
}

impl AgentIpcClient {
    /// Connects to `sock_path`, completes the 3-step `SocketPlane::Worker` handshake, and starts I/O tasks.
    pub async fn connect(sock_path: PathBuf) -> Result<Self, AgentError> {
        validate_socket_path(&sock_path)?;
        if let Some(parent) = sock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let parent_meta =
                std::fs::symlink_metadata(parent).map_err(|e| AgentError::TransportFailed {
                    detail: truncate_detail(format!("stat {}: {e}", parent.display())),
                })?;
            if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
                return Err(AgentError::TransportFailed {
                    detail: "worker socket parent directory must be a non-symlink directory"
                        .to_owned(),
                });
            }
        }
        let sock_meta =
            std::fs::symlink_metadata(&sock_path).map_err(|e| AgentError::TransportFailed {
                detail: truncate_detail(format!("stat {}: {e}", sock_path.display())),
            })?;
        if sock_meta.file_type().is_symlink() || !sock_meta.file_type().is_socket() {
            return Err(AgentError::TransportFailed {
                detail: "worker socket path must be a non-symlink unix socket".to_owned(),
            });
        }
        let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, UnixStream::connect(&sock_path))
            .await
            .map_err(|_| AgentError::TransportFailed {
                detail: format!("connect {} timed out", sock_path.display()),
            })?
            .map_err(|e| AgentError::TransportFailed {
                detail: format!("connect {}: {e}", sock_path.display()),
            })?;
        let (mut reader, mut writer) = stream.into_split();

        let hello = ClientHello {
            min_ver: ProtoVersion::CURRENT,
            max_ver: ProtoVersion::CURRENT,
            plane: SocketPlane::Worker,
            client_nonce: fresh_nonce(),
            client_caps: 0,
            auth: HandshakeAuth::OsPeerCredOnly,
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, write_handshake(&mut writer, &hello))
            .await
            .map_err(|_| AgentError::TransportFailed {
                detail: "handshake write hello timed out".to_owned(),
            })??;
        let reply: ServerHandshakeReply =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, read_handshake(&mut reader))
                .await
                .map_err(|_| AgentError::TransportFailed {
                    detail: "handshake read reply timed out".to_owned(),
                })??;
        let negotiated = match reply {
            ServerHandshakeReply::Ok(sh) => {
                if sh.negotiated != ProtoVersion::CURRENT {
                    return Err(AgentError::TransportFailed {
                        detail: format!(
                            "handshake version mismatch: expected {:?}, got {:?}",
                            ProtoVersion::CURRENT,
                            sh.negotiated
                        ),
                    });
                }
                if sh.daemon_nonce == [0u8; 32] || sh.daemon_nonce == hello.client_nonce {
                    return Err(AgentError::TransportFailed {
                        detail: "handshake rejected: zero or reflected daemon_nonce".to_owned(),
                    });
                }
                sh.negotiated
            }
            ServerHandshakeReply::Reject(rej) => {
                return Err(AgentError::TransportFailed {
                    detail: truncate_detail(format!(
                        "handshake rejected ({}): {}",
                        rej.code, rej.detail
                    )),
                });
            }
        };
        let ready = Ready {
            negotiated,
            reconnect_mac: None,
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, write_handshake(&mut writer, &ready))
            .await
            .map_err(|_| AgentError::TransportFailed {
                detail: "handshake write ready timed out".to_owned(),
            })??;

        let (out_tx, mut out_rx) = mpsc::channel::<OutboundFrame>(64);
        let pending_streams: PendingStreams = Arc::new(Mutex::new(HashMap::new()));
        let pending_reader = Arc::clone(&pending_streams);
        let pending_oneshots: PendingOneshots = Arc::new(Mutex::new(HashMap::new()));
        let pending_oneshots_reader = Arc::clone(&pending_oneshots);

        tokio::spawn(async move {
            let mut send_seq = 0u64;
            while let Some(item) = out_rx.recv().await {
                let Ok(frame) = encode_worker_frame(item.flags, send_seq, &item.env) else {
                    continue;
                };
                if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
                send_seq = send_seq.saturating_add(1);
            }
        });

        tokio::spawn(async move {
            let mut recv_seq = StreamSeqTracker::new();
            let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
            loop {
                if reader.read_exact(&mut hdr_buf).await.is_err() {
                    break;
                }
                let Ok(hdr) = decode_worker_frame_header(&hdr_buf) else {
                    break;
                };
                let Some(total_len) = FRAME_HEADER_LEN.checked_add(hdr.payload_len as usize) else {
                    break;
                };
                if total_len > MAX_FRAME_BYTES {
                    break;
                }
                let mut frame = vec![0u8; total_len];
                frame[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
                if reader
                    .read_exact(&mut frame[FRAME_HEADER_LEN..])
                    .await
                    .is_err()
                {
                    break;
                }
                let Ok((fhdr, env)) = decode_worker_frame(&frame, &mut recv_seq) else {
                    break;
                };
                if !fhdr.flags.contains(FrameFlags::RESPONSE)
                    && !fhdr.flags.contains(FrameFlags::ERROR)
                {
                    continue;
                }
                let Some(req_id) = extract_req_id(&env.ext_bytes) else {
                    continue;
                };
                let oneshot_tx = pending_oneshots_reader
                    .lock()
                    .ok()
                    .and_then(|mut g| g.remove(&req_id));
                if let Some(tx) = oneshot_tx {
                    if fhdr.flags.contains(FrameFlags::ERROR) {
                        let detail = truncate_detail(
                            serde_json::from_slice::<ErrorPayload>(&env.body_bytes)
                                .map(|e| format!("{}: {}", e.code, e.message))
                                .unwrap_or_else(|_| {
                                    String::from_utf8_lossy(&env.body_bytes).into_owned()
                                }),
                        );
                        let _ = tx.send(Err(AgentError::TransportFailed { detail }));
                    } else {
                        let _ = tx.send(Ok(env.body_bytes));
                    }
                    continue;
                }
                if fhdr.flags.contains(FrameFlags::ERROR) {
                    let detail = truncate_detail(
                        serde_json::from_slice::<ErrorPayload>(&env.body_bytes)
                            .map(|e| format!("{}: {}", e.code, e.message))
                            .unwrap_or_else(|_| {
                                String::from_utf8_lossy(&env.body_bytes).into_owned()
                            }),
                    );
                    let tx_opt = pending_reader
                        .lock()
                        .ok()
                        .and_then(|mut g| g.remove(&req_id));
                    if let Some(tx) = tx_opt {
                        let _ = tokio::time::timeout(
                            STREAM_SEND_TIMEOUT,
                            tx.send(Err(AgentError::TransportFailed { detail })),
                        )
                        .await;
                    }
                    continue;
                }
                let decoded =
                    serde_json::from_slice::<LlmInferChunk>(&env.body_bytes).map_err(|e| {
                        AgentError::TransportFailed {
                            detail: truncate_detail(format!("decode LlmInferChunk: {e}")),
                        }
                    });
                let is_done = decoded.as_ref().is_ok_and(|c| c.chunk.done) || decoded.is_err();
                let tx_opt = pending_reader.lock().ok().and_then(|mut g| {
                    if is_done {
                        g.remove(&req_id)
                    } else {
                        g.get(&req_id).cloned()
                    }
                });
                if let Some(tx) = tx_opt {
                    match tx.try_send(decoded) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            if !is_done && let Ok(mut g) = pending_reader.lock() {
                                g.remove(&req_id);
                            }
                        }
                        Err(mpsc::error::TrySendError::Full(val)) => {
                            let send_res =
                                tokio::time::timeout(STREAM_SEND_TIMEOUT, tx.send(val)).await;
                            if (send_res.is_err() || send_res.is_ok_and(|r| r.is_err()))
                                && !is_done
                                && let Ok(mut g) = pending_reader.lock()
                            {
                                g.remove(&req_id);
                            }
                        }
                    }
                }
            }
            if let Ok(mut g) = pending_reader.lock() {
                for (_, tx) in g.drain() {
                    let _ = tx.try_send(Err(AgentError::TransportFailed {
                        detail: "worker socket closed".to_owned(),
                    }));
                }
            }
            if let Ok(mut g) = pending_oneshots_reader.lock() {
                for (_, tx) in g.drain() {
                    let _ = tx.send(Err(AgentError::TransportFailed {
                        detail: "worker socket closed".to_owned(),
                    }));
                }
            }
        });

        Ok(Self {
            out_tx,
            next_req_id: Arc::new(AtomicU64::new(1)),
            pending_streams,
            pending_oneshots,
        })
    }

    /// Sends `CMD_LLM_INFER` over `worker.sock` and returns a stream receiver for chunks.
    pub async fn infer_stream(
        &self,
        req: LlmInferRequest,
        trace_ctx: Option<(TraceId, SpanId)>,
    ) -> Result<mpsc::Receiver<Result<LlmInferChunk, AgentError>>, AgentError> {
        self.infer_stream_with_id(req, trace_ctx)
            .await
            .map(|(_, rx)| rx)
    }

    /// Sends `CMD_LLM_INFER` over `worker.sock` and returns `(req_id, rx)` so callers can cancel.
    pub async fn infer_stream_with_id(
        &self,
        mut req: LlmInferRequest,
        trace_ctx: Option<(TraceId, SpanId)>,
    ) -> Result<(u64, mpsc::Receiver<Result<LlmInferChunk, AgentError>>), AgentError> {
        if req.prompt.len() > MAX_WORKER_PROMPT_BYTES
            || req
                .grammar_json
                .as_ref()
                .is_some_and(|g| g.len() > MAX_GRAMMAR_BYTES)
        {
            return Err(AgentError::TransportFailed {
                detail: "prompt_too_large".to_owned(),
            });
        }
        if req.req_id == u64::MAX {
            return Err(AgentError::TransportFailed {
                detail: "invalid req_id u64::MAX".to_owned(),
            });
        }
        let caller_req_id = req.req_id;
        let req_id = if caller_req_id == 0 {
            let mut candidate = self.next_req_id.fetch_add(1, Ordering::Relaxed);
            if candidate == 0 || candidate == u64::MAX {
                candidate = self.next_req_id.fetch_add(1, Ordering::Relaxed);
            }
            if candidate == 0 || candidate == u64::MAX {
                return Err(AgentError::TransportFailed {
                    detail: "req_id space exhausted".to_owned(),
                });
            }
            candidate
        } else {
            caller_req_id
        };
        req.req_id = req_id;

        let body_bytes = serde_json::to_vec(&req).map_err(|e| AgentError::TransportFailed {
            detail: format!("encode LlmInferRequest: {e}"),
        })?;
        let mut tlv_entries = vec![ExtTlvEntry {
            tag: EXT_TAG_REQ_ID,
            flags: 0,
            value: req_id.to_le_bytes().to_vec(),
        }];
        if let Some((trace_id, span_id)) = trace_ctx {
            let mut ctx = Vec::with_capacity(24);
            ctx.extend_from_slice(&trace_id.0);
            ctx.extend_from_slice(&span_id.0);
            tlv_entries.push(ExtTlvEntry {
                tag: EXT_TAG_TRACE_CTX,
                flags: 0,
                value: ctx,
            });
        }
        let ext_bytes = encode_ext_tlv(&tlv_entries).map_err(|e| AgentError::TransportFailed {
            detail: format!("encode ext tlv: {e}"),
        })?;
        if FRAME_HEADER_LEN
            .saturating_add(body_bytes.len())
            .saturating_add(ext_bytes.len())
            .saturating_add(64)
            > MAX_FRAME_BYTES
        {
            return Err(AgentError::TransportFailed {
                detail: "frame exceeds MAX_FRAME_BYTES".to_owned(),
            });
        }

        let (tx, rx) = mpsc::channel(64);
        {
            let mut streams =
                self.pending_streams
                    .lock()
                    .map_err(|_| AgentError::TransportFailed {
                        detail: "pending stream map poisoned".to_owned(),
                    })?;
            let oneshots =
                self.pending_oneshots
                    .lock()
                    .map_err(|_| AgentError::TransportFailed {
                        detail: "pending oneshot map poisoned".to_owned(),
                    })?;
            if streams.len() >= MAX_PENDING_STREAMS {
                return Err(AgentError::TransportFailed {
                    detail: "too many pending inference streams".to_owned(),
                });
            }
            if streams.contains_key(&req_id) || oneshots.contains_key(&req_id) {
                return Err(AgentError::TransportFailed {
                    detail: format!("duplicate active req_id {req_id}"),
                });
            }
            if caller_req_id != 0 {
                self.next_req_id
                    .fetch_max(caller_req_id.saturating_add(1), Ordering::Relaxed);
            }
            streams.insert(req_id, tx);
        }
        if self
            .out_tx
            .send(OutboundFrame {
                flags: FrameFlags::WORKER_LARGE_INLINE,
                env: RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: CMD_LLM_INFER,
                    body_bytes,
                    ext_bytes,
                },
            })
            .await
            .is_err()
        {
            if let Ok(mut g) = self.pending_streams.lock() {
                g.remove(&req_id);
            }
            return Err(AgentError::TransportFailed {
                detail: "worker socket writer closed".to_owned(),
            });
        }
        Ok((req_id, rx))
    }

    /// Sends `CMD_LLM_CANCEL` for an active inference stream started by [`Self::infer_stream_with_id`].
    pub async fn cancel_infer(&self, target_req_id: u64) -> Result<bool, AgentError> {
        let (tx, rx) = oneshot::channel();
        let cancel_rpc_id = {
            let streams = self
                .pending_streams
                .lock()
                .map_err(|_| AgentError::TransportFailed {
                    detail: "pending stream map poisoned".to_owned(),
                })?;
            let mut oneshots =
                self.pending_oneshots
                    .lock()
                    .map_err(|_| AgentError::TransportFailed {
                        detail: "pending oneshot map poisoned".to_owned(),
                    })?;
            if oneshots.len() >= MAX_PENDING_ONESHOTS {
                return Err(AgentError::TransportFailed {
                    detail: "too many pending control RPCs".to_owned(),
                });
            }
            let mut chosen = None;
            for _ in 0..1024 {
                let id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
                if id != 0
                    && id != u64::MAX
                    && !streams.contains_key(&id)
                    && !oneshots.contains_key(&id)
                {
                    chosen = Some(id);
                    break;
                }
            }
            let Some(id) = chosen else {
                return Err(AgentError::TransportFailed {
                    detail: "unable to allocate unique cancel req_id".to_owned(),
                });
            };
            oneshots.insert(id, tx);
            id
        };
        let _guard = OneshotGuard {
            pending: Arc::clone(&self.pending_oneshots),
            req_id: cancel_rpc_id,
        };

        let body_bytes = serde_json::to_vec(&serde_json::json!({ "req_id": target_req_id }))
            .map_err(|e| AgentError::TransportFailed {
                detail: format!("encode CMD_LLM_CANCEL: {e}"),
            })?;
        let ext_bytes = encode_ext_tlv(&[ExtTlvEntry {
            tag: EXT_TAG_REQ_ID,
            flags: 0,
            value: cancel_rpc_id.to_le_bytes().to_vec(),
        }])
        .map_err(|e| AgentError::TransportFailed {
            detail: format!("encode ext tlv: {e}"),
        })?;

        self.out_tx
            .send(OutboundFrame {
                flags: FrameFlags::empty(),
                env: RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: CMD_LLM_CANCEL,
                    body_bytes,
                    ext_bytes,
                },
            })
            .await
            .map_err(|_| AgentError::TransportFailed {
                detail: "worker socket writer closed".to_owned(),
            })?;

        let reply_bytes = tokio::time::timeout(CANCEL_RPC_TIMEOUT, rx)
            .await
            .map_err(|_| AgentError::TransportFailed {
                detail: "cancel RPC timed out".to_owned(),
            })?
            .map_err(|_| AgentError::TransportFailed {
                detail: "worker socket closed before cancel reply".to_owned(),
            })??;
        let val: serde_json::Value =
            serde_json::from_slice(&reply_bytes).map_err(|e| AgentError::TransportFailed {
                detail: format!("decode CMD_LLM_CANCEL reply: {e}"),
            })?;
        Ok(val
            .get("cancelled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false))
    }
}

fn extract_req_id(ext_bytes: &[u8]) -> Option<u64> {
    if ext_bytes.is_empty() {
        return None;
    }
    let entries = decode_ext_tlv(ext_bytes, &[EXT_TAG_REQ_ID]).ok()?;
    let entry = entries.into_iter().find(|e| e.tag == EXT_TAG_REQ_ID)?;
    let arr: [u8; 8] = entry.value.as_slice().try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

async fn write_handshake<T: serde::Serialize>(
    writer: &mut OwnedWriteHalf,
    msg: &T,
) -> Result<(), AgentError> {
    let bytes = encode_handshake_msg(msg).map_err(|e| AgentError::TransportFailed {
        detail: e.to_string(),
    })?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| AgentError::TransportFailed {
            detail: e.to_string(),
        })?;
    writer
        .flush()
        .await
        .map_err(|e| AgentError::TransportFailed {
            detail: e.to_string(),
        })?;
    Ok(())
}

async fn read_handshake<T: serde::de::DeserializeOwned>(
    reader: &mut OwnedReadHalf,
) -> Result<T, AgentError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| AgentError::TransportFailed {
            detail: e.to_string(),
        })?;
    let body_len = u32::from_le_bytes(len_buf) as usize;
    if body_len > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(AgentError::TransportFailed {
            detail: "handshake frame exceeds 4 KiB".to_owned(),
        });
    }
    let total = 4usize
        .checked_add(body_len)
        .ok_or_else(|| AgentError::TransportFailed {
            detail: "handshake length overflow".to_owned(),
        })?;
    let mut buf = vec![0u8; total];
    buf[..4].copy_from_slice(&len_buf);
    reader
        .read_exact(&mut buf[4..])
        .await
        .map_err(|e| AgentError::TransportFailed {
            detail: e.to_string(),
        })?;
    decode_handshake_msg(&buf).map_err(|e| AgentError::TransportFailed {
        detail: e.to_string(),
    })
}

fn fresh_nonce() -> [u8; 32] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut out = [0u8; 32];
    for i in 0..4usize {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(i);
        h.write_u32(std::process::id());
        h.write_u128(nanos);
        out[i * 8..(i + 1) * 8].copy_from_slice(&h.finish().to_le_bytes());
    }
    if out == [0u8; 32] {
        out[0] = 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn env_dir_and_socket_path_reject_invisibles_and_padding() {
        assert!(is_safe_env_dir(OsStr::new("/tmp/srx-state")));
        assert!(!is_safe_env_dir(OsStr::new(" /tmp/srx-state")));
        assert!(!is_safe_env_dir(OsStr::new("/tmp/srx\u{202E}state")));
        assert!(!is_safe_env_dir(OsStr::new("/tmp/srx\u{E0001}state")));
        assert!(validate_socket_path(Path::new("/tmp/worker.sock")).is_ok());
        assert!(validate_socket_path(Path::new(" /tmp/worker.sock")).is_err());
        assert!(validate_socket_path(Path::new("/tmp/worker\u{200B}.sock")).is_err());
        assert!(validate_socket_path(Path::new("/tmp/worker\u{E0020}.sock")).is_err());
    }

    #[test]
    fn truncate_detail_strips_ansi_controls_and_invisibles() {
        let dirty = "\x1b[31merr\x1b[0m \x1b]0;title\x07ok\u{202E}\u{E0041}\x00!".to_owned();
        assert_eq!(truncate_detail(dirty), "err ok!");
    }

    #[tokio::test]
    async fn connect_rejects_regular_file_and_symlink_socket() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!(
            "srx-agent-ipc-guard-{}-{}",
            std::process::id(),
            fresh_nonce()[0]
        ));
        std::fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let reg = base.join("not-a-sock");
        std::fs::write(&reg, b"x").map_err(|e| e.to_string())?;
        let link = base.join("link.sock");
        std::os::unix::fs::symlink(&reg, &link).map_err(|e| e.to_string())?;

        let reg_res = AgentIpcClient::connect(reg.clone()).await;
        let link_res = AgentIpcClient::connect(link.clone()).await;
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&reg);
        let _ = std::fs::remove_dir(&base);

        assert!(reg_res.is_err());
        assert!(link_res.is_err());
        Ok(())
    }
}
