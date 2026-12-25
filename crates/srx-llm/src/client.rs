//! Async `srxd` `worker.sock` client for `srx-llm serve` and `srx-llm status --json`.

#![cfg(unix)]

use crate::ipc::validate_worker_infer_caps;
use crate::{LlmError, StreamChunk, WorkerInferReq};
use srx_proto::rpc_kind::CMD_WORKER_INFER;
use srx_proto::{
    ClientHello, EXT_TAG_REQ_ID, ErrorPayload, ExtTlvEntry, FRAME_HEADER_LEN, FrameFlags,
    HandshakeAuth, MAX_FRAME_BYTES, MAX_HANDSHAKE_FRAME_BYTES, ProtoVersion, Ready, RpcEnvelope,
    ServerHandshakeReply, SocketPlane, StreamSeqTracker, decode_ext_tlv, decode_handshake_msg,
    decode_worker_frame, decode_worker_frame_header, encode_ext_tlv, encode_handshake_msg,
    encode_worker_frame,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, oneshot};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_RPCS: usize = 256;

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<WorkerFrame>>>>;
type PendingStreamMap = Arc<Mutex<HashMap<u64, mpsc::Sender<WorkerFrame>>>>;

struct PendingGuard {
    pending: PendingMap,
    req_id: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.pending.lock() {
            g.remove(&self.req_id);
        }
    }
}

struct StreamPendingGuard {
    pending_streams: PendingStreamMap,
    req_id: u64,
}

impl Drop for StreamPendingGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.pending_streams.lock() {
            g.remove(&self.req_id);
        }
    }
}

/// Active streaming `CMD_WORKER_INFER` handle tied to one correlated `req_id`.
pub struct WorkerInferStream {
    pub req_id: u64,
    pub rx: mpsc::Receiver<WorkerFrame>,
    _guard: StreamPendingGuard,
}

/// Outbound frame queued to the `worker.sock` writer task.
#[derive(Debug, Clone)]
pub struct WorkerFrame {
    pub flags: FrameFlags,
    pub env: RpcEnvelope,
}

/// Multiplexed async client speaking raw `encode_worker_frame` on `srxd`'s `worker.sock`.
#[derive(Clone)]
pub struct SrxdWorkerClient {
    out_tx: mpsc::Sender<WorkerFrame>,
    next_req_id: Arc<AtomicU64>,
    pending: PendingMap,
    pending_streams: PendingStreamMap,
}

impl SrxdWorkerClient {
    /// Connects to `worker_sock`, completes the 3-step handshake, and starts reader/writer tasks.
    ///
    /// Returns `(client, inbound_rx)` where `inbound_rx` receives forwarded requests and daemon pushes.
    pub async fn connect(
        worker_sock: &Path,
    ) -> Result<(Self, mpsc::Receiver<WorkerFrame>), LlmError> {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        use std::path::Component;
        if worker_sock.as_os_str().is_empty()
            || worker_sock
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            || worker_sock
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(LlmError::TransportFailed {
                detail: "worker_sock path is empty or contains traversal, control, or invisible characters"
                    .to_owned(),
            });
        }
        if let Some(parent) = worker_sock.parent() {
            for ancestor in parent.ancestors() {
                if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
                    continue;
                }
                if let Ok(ameta) = std::fs::symlink_metadata(ancestor)
                    && ameta.file_type().is_symlink()
                {
                    return Err(LlmError::TransportFailed {
                        detail: format!(
                            "worker socket ancestor {} must not be a symlink",
                            ancestor.display()
                        ),
                    });
                }
            }
        }
        let meta =
            std::fs::symlink_metadata(worker_sock).map_err(|e| LlmError::TransportFailed {
                detail: format!("stat worker socket {}: {e}", worker_sock.display()),
            })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "worker socket {} must be a non-symlink unix socket",
                    worker_sock.display()
                ),
            });
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(LlmError::TransportFailed {
                detail: format!(
                    "worker socket {} must not be group or world accessible",
                    worker_sock.display()
                ),
            });
        }
        let (mut reader, mut writer) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let stream =
                UnixStream::connect(worker_sock)
                    .await
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("connect {}: {e}", worker_sock.display()),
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
            write_handshake(&mut writer, &hello).await?;
            let reply: ServerHandshakeReply = read_handshake(&mut reader).await?;
            let negotiated = match reply {
                ServerHandshakeReply::Ok(sh) => sh.negotiated,
                ServerHandshakeReply::Reject(rej) => {
                    return Err(LlmError::PermissionDenied { status: rej.code });
                }
            };
            let ready = Ready {
                negotiated,
                reconnect_mac: None,
            };
            write_handshake(&mut writer, &ready).await?;
            Ok((reader, writer))
        })
        .await
        .map_err(|_| LlmError::TransportFailed {
            detail: "worker socket handshake timed out".to_owned(),
        })??;

        let (out_tx, mut out_rx) = mpsc::channel::<WorkerFrame>(64);
        let (in_tx, in_rx) = mpsc::channel::<WorkerFrame>(64);
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_reader = Arc::clone(&pending);
        let pending_streams: PendingStreamMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_streams_reader = Arc::clone(&pending_streams);

        tokio::spawn(async move {
            let mut send_seq = 0u64;
            while let Some(item) = out_rx.recv().await {
                let Ok(frame) = encode_worker_frame(item.flags, send_seq, &item.env) else {
                    break;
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
                let wf = WorkerFrame {
                    flags: fhdr.flags,
                    env,
                };
                if wf.flags.contains(FrameFlags::RESPONSE)
                    && let Some(req_id) = extract_req_id(&wf.env.ext_bytes)
                {
                    let waiter = pending_reader
                        .lock()
                        .ok()
                        .and_then(|mut g| g.remove(&req_id));
                    if let Some(tx) = waiter {
                        let _ = tx.send(wf);
                        continue;
                    }
                    let is_terminal = wf.flags.contains(FrameFlags::ERROR)
                        || (wf.env.kind == CMD_WORKER_INFER
                            && serde_json::from_slice::<StreamChunk>(&wf.env.body_bytes)
                                .is_ok_and(|c| c.done));
                    let stream_tx = pending_streams_reader.lock().ok().and_then(|mut g| {
                        if is_terminal {
                            g.remove(&req_id)
                        } else {
                            g.get(&req_id).cloned()
                        }
                    });
                    if let Some(tx) = stream_tx {
                        if tx.send(wf).await.is_err()
                            && !is_terminal
                            && let Ok(mut g) = pending_streams_reader.lock()
                        {
                            g.remove(&req_id);
                        }
                        continue;
                    }
                }
                if in_tx.send(wf).await.is_err() {
                    break;
                }
            }
            if let Ok(mut g) = pending_reader.lock() {
                g.clear();
            }
            if let Ok(mut g) = pending_streams_reader.lock() {
                g.clear();
            }
        });

        Ok((
            Self {
                out_tx,
                next_req_id: Arc::new(AtomicU64::new(1)),
                pending,
                pending_streams,
            },
            in_rx,
        ))
    }

    /// Sends one correlated JSON RPC and awaits its single reply frame.
    pub async fn call_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        kind: u16,
        req: &Req,
    ) -> Result<Resp, LlmError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let body_bytes = serde_json::to_vec(req).map_err(|e| LlmError::TransportFailed {
            detail: format!("encode rpc: {e}"),
        })?;
        let ext_bytes = encode_req_id(req_id);
        validate_outbound_frame_budget(&body_bytes, &ext_bytes)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut g = self.pending.lock().map_err(|_| LlmError::TransportFailed {
                detail: "pending rpc map poisoned".to_owned(),
            })?;
            if g.len() >= MAX_PENDING_RPCS {
                return Err(LlmError::TransportFailed {
                    detail: "too many pending worker RPCs".to_owned(),
                });
            }
            g.insert(req_id, tx);
        }
        let _guard = PendingGuard {
            pending: Arc::clone(&self.pending),
            req_id,
        };
        self.out_tx
            .send(WorkerFrame {
                flags: FrameFlags::empty(),
                env: RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind,
                    body_bytes,
                    ext_bytes,
                },
            })
            .await
            .map_err(|_| LlmError::TransportFailed {
                detail: "worker socket writer closed".to_owned(),
            })?;
        let reply = rx.await.map_err(|_| LlmError::TransportFailed {
            detail: "worker socket closed before reply".to_owned(),
        })?;
        if reply.flags.contains(FrameFlags::ERROR) {
            let err_msg = serde_json::from_slice::<ErrorPayload>(&reply.env.body_bytes)
                .map(|e| format!("{}: {}", e.code, e.message))
                .unwrap_or_else(|_| String::from_utf8_lossy(&reply.env.body_bytes).into_owned());
            return Err(LlmError::TransportFailed { detail: err_msg });
        }
        serde_json::from_slice(&reply.env.body_bytes).map_err(|e| LlmError::TransportFailed {
            detail: format!("decode rpc reply: {e}"),
        })
    }

    /// Sends one streaming `CMD_WORKER_INFER` request and returns its correlated chunk stream.
    pub async fn call_worker_infer_stream(
        &self,
        mut req: WorkerInferReq,
    ) -> Result<WorkerInferStream, LlmError> {
        validate_worker_infer_caps(&req)?;
        let pipe_req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        req.req_id = pipe_req_id;
        let body_bytes = serde_json::to_vec(&req).map_err(|e| LlmError::TransportFailed {
            detail: format!("encode worker infer: {e}"),
        })?;
        let ext_bytes = encode_req_id(pipe_req_id);
        validate_outbound_frame_budget(&body_bytes, &ext_bytes)?;
        let (tx, rx) = mpsc::channel(64);
        {
            let mut g = self
                .pending_streams
                .lock()
                .map_err(|_| LlmError::TransportFailed {
                    detail: "pending stream map poisoned".to_owned(),
                })?;
            if g.len() >= MAX_PENDING_RPCS {
                return Err(LlmError::TransportFailed {
                    detail: "too many pending worker streams".to_owned(),
                });
            }
            g.insert(pipe_req_id, tx);
        }
        let guard = StreamPendingGuard {
            pending_streams: Arc::clone(&self.pending_streams),
            req_id: pipe_req_id,
        };
        self.out_tx
            .send(WorkerFrame {
                flags: FrameFlags::empty(),
                env: RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: CMD_WORKER_INFER,
                    body_bytes,
                    ext_bytes,
                },
            })
            .await
            .map_err(|_| LlmError::TransportFailed {
                detail: "worker socket writer closed".to_owned(),
            })?;
        Ok(WorkerInferStream {
            req_id: pipe_req_id,
            rx,
            _guard: guard,
        })
    }

    /// Sends a raw response or error frame back to `srxd`.
    pub async fn send_frame(&self, frame: WorkerFrame) -> Result<(), LlmError> {
        self.out_tx
            .send(frame)
            .await
            .map_err(|_| LlmError::TransportFailed {
                detail: "worker socket writer closed".to_owned(),
            })
    }
}

/// Extracts `EXT_TAG_REQ_ID` if present in `ext_bytes`.
const fn is_invisible_format(ch: char) -> bool {
    crate::http::is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn validate_outbound_frame_budget(body_bytes: &[u8], ext_bytes: &[u8]) -> Result<(), LlmError> {
    let est = FRAME_HEADER_LEN
        .saturating_add(body_bytes.len())
        .saturating_add(ext_bytes.len());
    if est > MAX_FRAME_BYTES {
        return Err(LlmError::TransportFailed {
            detail: format!("outbound worker RPC exceeds {MAX_FRAME_BYTES} byte frame limit"),
        });
    }
    Ok(())
}

pub fn extract_req_id(ext_bytes: &[u8]) -> Option<u64> {
    if ext_bytes.is_empty() {
        return None;
    }
    let entries = decode_ext_tlv(ext_bytes, &[EXT_TAG_REQ_ID]).ok()?;
    let entry = entries.into_iter().find(|e| e.tag == EXT_TAG_REQ_ID)?;
    if entry.flags != 0 {
        return None;
    }
    let arr: [u8; 8] = entry.value.as_slice().try_into().ok()?;
    let id = u64::from_le_bytes(arr);
    (id != 0).then_some(id)
}

/// Encodes `EXT_TAG_REQ_ID` into `RpcEnvelope::ext_bytes`.
pub fn encode_req_id(req_id: u64) -> Vec<u8> {
    encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_REQ_ID,
        flags: 0,
        value: req_id.to_le_bytes().to_vec(),
    }])
    .unwrap_or_default()
}

async fn write_handshake<T: serde::Serialize>(
    writer: &mut OwnedWriteHalf,
    msg: &T,
) -> Result<(), LlmError> {
    let bytes = encode_handshake_msg(msg).map_err(|e| LlmError::TransportFailed {
        detail: e.to_string(),
    })?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| LlmError::TransportFailed {
            detail: e.to_string(),
        })?;
    writer
        .flush()
        .await
        .map_err(|e| LlmError::TransportFailed {
            detail: e.to_string(),
        })?;
    Ok(())
}

async fn read_handshake<T: serde::de::DeserializeOwned>(
    reader: &mut OwnedReadHalf,
) -> Result<T, LlmError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| LlmError::TransportFailed {
            detail: e.to_string(),
        })?;
    let body_len = u32::from_le_bytes(len_buf) as usize;
    if body_len > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(LlmError::TransportFailed {
            detail: "handshake frame exceeds 4 KiB".to_owned(),
        });
    }
    let total = 4usize
        .checked_add(body_len)
        .ok_or_else(|| LlmError::TransportFailed {
            detail: "handshake length overflow".to_owned(),
        })?;
    let mut buf = vec![0u8; total];
    buf[..4].copy_from_slice(&len_buf);
    reader
        .read_exact(&mut buf[4..])
        .await
        .map_err(|e| LlmError::TransportFailed {
            detail: e.to_string(),
        })?;
    decode_handshake_msg(&buf).map_err(|e| LlmError::TransportFailed {
        detail: e.to_string(),
    })
}

fn fresh_nonce() -> [u8; 32] {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut out = [0u8; 32];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(&mut out).is_ok()
        {
            if out == [0u8; 32] {
                out[0] = 1;
            }
            return out;
        }
    }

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

    #[test]
    fn extract_req_id_rejects_zero_and_nonzero_flags() {
        assert_eq!(extract_req_id(&encode_req_id(42)), Some(42));
        assert_eq!(extract_req_id(&encode_req_id(0)), None);
        let flagged = encode_ext_tlv(&[ExtTlvEntry {
            tag: EXT_TAG_REQ_ID,
            flags: 1,
            value: 7u64.to_le_bytes().to_vec(),
        }])
        .unwrap_or_default();
        assert_eq!(extract_req_id(&flagged), None);
    }

    #[test]
    fn outbound_frame_budget_rejects_oversized_payload() {
        assert!(validate_outbound_frame_budget(&[0u8; 64], &[]).is_ok());
        assert!(validate_outbound_frame_budget(&vec![0u8; MAX_FRAME_BYTES], &[]).is_err());
    }
}
