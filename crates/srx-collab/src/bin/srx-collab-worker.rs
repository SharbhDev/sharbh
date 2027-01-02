#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Isolated `srx-collab-worker` binary (`required-features = ["collab-live"]`).
//!
//! Runs Sharbh's clean-room `Apache-2.0` CRDT and AV signaling engine outside `srxd`
//! and `srx-ui`. Fails closed under `airgap-local` or forbidden cloud/SSRF relay URLs
//! and exits cleanly with `0 MiB` RSS after `--idle-timeout-s` or `CMD_COLLAB_LEAVE`.

use srx_collab::worker::{
    CollabIrohNode, CollabLiveEngine, CollabWireFrame, DEFAULT_WORKER_IDLE_TTL_SECS,
    MAX_WORKER_IDLE_TTL_SECS,
};
use srx_collab::{CollabSurfaceKind, MAX_FOLLOW_PEERS, PeerCursorState, PeerIdentity};
use srx_proto::rpc_kind::{
    CMD_COLLAB_FOLLOW, CMD_COLLAB_JOIN, CMD_COLLAB_LEAVE, CMD_COLLAB_PEER_CURSORS,
    CMD_COLLAB_VOICE_STATE, CMD_COLLAB_WORKER_ADD_PEER, CMD_COLLAB_WORKER_CURSOR_UPSERT,
    CMD_COLLAB_WORKER_ERROR, CMD_COLLAB_WORKER_P2P_INFO, CMD_COLLAB_WORKER_PEER_FOLLOW,
};
use srx_proto::{
    CollabFollowReq, CollabFollowResp, CollabJoinResp, CollabLeaveReq, CollabLeaveResp,
    CollabPeerCursorDto, CollabPeerCursorsReq, CollabPeerCursorsResp, CollabVoiceStateReq,
    CollabVoiceStateResp, CollabWorkerAck, CollabWorkerAddPeerReq, CollabWorkerError,
    CollabWorkerP2pInfoResp, CollabWorkerPeerFollowReq, EgressTier, FRAME_HEADER_LEN, FrameFlags,
    ProtoVersion, RpcEnvelope, StreamSeqTracker, decode_worker_frame, decode_worker_frame_header,
    encode_worker_frame, is_invisible_or_control,
};
use std::io::{self, ErrorKind, Read, Write};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_COLLAB_WORKER_FRAME_BYTES: usize = 1_048_576;
const MAX_PEER_ADDR_JSON_BYTES: usize = 8_192;
const MAX_DEVICE_LABEL_BYTES: usize = 128;

struct WorkerCli {
    egress: EgressTier,
    relay_url: Option<String>,
    room_id: String,
    idle_timeout_s: u64,
    stdio_ipc: bool,
    local_node_id: [u8; 32],
    iroh_p2p: bool,
    peer_addrs_json: Vec<String>,
}

fn validate_clean_arg(raw: &str, flag: &str) -> Result<(), String> {
    validate_clean_arg_capped(raw, flag, 2048)
}

fn validate_clean_arg_capped(raw: &str, flag: &str, max_bytes: usize) -> Result<(), String> {
    if raw.trim().is_empty() || raw.len() > max_bytes || raw.chars().any(is_invisible_or_control) {
        return Err(format!("invalid {flag} value"));
    }
    Ok(())
}

fn parse_node_id_hex(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--local-node-id must be 64 ASCII hex characters".to_owned());
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "invalid hex".to_owned())?;
        out[idx] = u8::from_str_radix(s, 16).map_err(|_| "invalid hex".to_owned())?;
    }
    if out == [0u8; 32] {
        return Err("--local-node-id must not be all zeros".to_owned());
    }
    Ok(out)
}

fn print_help() {
    println!("srx-collab-worker - Isolated pure-Rust live collaboration worker");
    println!();
    println!("USAGE:");
    println!(
        "  srx-collab-worker [--egress airgap-local|lan-vpn-mesh|internet-relay] [--relay-url <url>] [--room-id <id>] [--idle-timeout-s <secs>] [--stdio-ipc] [--local-node-id <64-hex>] [--iroh-p2p] [--peer-addr-json <json>]"
    );
    println!("  srx-collab-worker --help");
    println!("  srx-collab-worker --version");
}

const DEFAULT_LOCAL_NODE_ID: [u8; 32] = [1u8; 32];

fn parse_args() -> Result<Option<WorkerCli>, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut egress = EgressTier::AirgapLocal;
    let mut relay_url: Option<String> = None;
    let mut room_id = "default".to_owned();
    let mut idle_timeout_s = DEFAULT_WORKER_IDLE_TTL_SECS;
    let mut stdio_ipc = false;
    let mut local_node_id = DEFAULT_LOCAL_NODE_ID;
    let mut local_node_id_explicit = false;
    let mut iroh_p2p = false;
    let mut peer_addrs_json = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_help();
                return Ok(None);
            }
            "--version" | "-V" => {
                println!("srx-collab-worker {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--stdio-ipc" => {
                stdio_ipc = true;
                i += 1;
            }
            "--iroh-p2p" => {
                iroh_p2p = true;
                i += 1;
            }
            "--peer-addr-json" => {
                let val = args
                    .get(i + 1)
                    .ok_or("missing value for --peer-addr-json")?;
                validate_clean_arg_capped(val, "--peer-addr-json", MAX_PEER_ADDR_JSON_BYTES)?;
                if peer_addrs_json.len() >= MAX_FOLLOW_PEERS {
                    return Err(format!(
                        "too many --peer-addr-json entries (max {MAX_FOLLOW_PEERS})"
                    ));
                }
                peer_addrs_json.push(val.clone());
                i += 2;
            }
            "--local-node-id" => {
                let val = args.get(i + 1).ok_or("missing value for --local-node-id")?;
                validate_clean_arg(val, "--local-node-id")?;
                local_node_id = parse_node_id_hex(val)?;
                local_node_id_explicit = true;
                i += 2;
            }
            "--egress" => {
                let val = args.get(i + 1).ok_or("missing value for --egress")?;
                validate_clean_arg(val, "--egress")?;
                egress = match val.as_str() {
                    "airgap-local" => EgressTier::AirgapLocal,
                    "lan-vpn-mesh" => EgressTier::LanVpnMesh,
                    "internet-relay" => EgressTier::InternetRelay,
                    _ => return Err("unknown --egress tier".to_owned()),
                };
                i += 2;
            }
            "--relay-url" => {
                let val = args.get(i + 1).ok_or("missing value for --relay-url")?;
                validate_clean_arg(val, "--relay-url")?;
                if val.starts_with('-') {
                    return Err("invalid --relay-url value".to_owned());
                }
                relay_url = Some(val.clone());
                i += 2;
            }
            "--room-id" => {
                let val = args.get(i + 1).ok_or("missing value for --room-id")?;
                validate_clean_arg(val, "--room-id")?;
                if val.starts_with('-') {
                    return Err("invalid --room-id value".to_owned());
                }
                room_id = val.clone();
                i += 2;
            }
            "--idle-timeout-s" => {
                let val = args
                    .get(i + 1)
                    .ok_or("missing value for --idle-timeout-s")?;
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| "invalid --idle-timeout-s integer".to_owned())?;
                if parsed == 0 || parsed > MAX_WORKER_IDLE_TTL_SECS {
                    return Err(format!(
                        "--idle-timeout-s must be in 1..={MAX_WORKER_IDLE_TTL_SECS}"
                    ));
                }
                idle_timeout_s = parsed;
                i += 2;
            }
            _ => return Err("unexpected argument".to_owned()),
        }
    }

    if iroh_p2p {
        if !local_node_id_explicit {
            return Err("--iroh-p2p requires an explicit non-default --local-node-id".to_owned());
        }
        if local_node_id == DEFAULT_LOCAL_NODE_ID || local_node_id == [0u8; 32] {
            return Err("--iroh-p2p rejects default or all-zero --local-node-id".to_owned());
        }
    }

    Ok(Some(WorkerCli {
        egress,
        relay_url,
        room_id,
        idle_timeout_s,
        stdio_ipc,
        local_node_id,
        iroh_p2p,
        peer_addrs_json,
    }))
}

fn emit_frame(next_tx_seq: &mut u64, kind: u16, body: Vec<u8>) -> Result<(), String> {
    let seq = *next_tx_seq;
    *next_tx_seq = next_tx_seq.saturating_add(1);
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        ext_bytes: Vec::new(),
        body_bytes: body,
    };
    let wire = encode_worker_frame(FrameFlags::empty(), seq, &env)
        .map_err(|e| format!("encode_worker_frame: {e}"))?;
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&wire)
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("write stdout frame: {e}"))
}

fn emit_json<T: serde::Serialize>(next_tx_seq: &mut u64, kind: u16, val: &T) -> Result<(), String> {
    let body = serde_json::to_vec(val).map_err(|e| format!("serialize frame: {e}"))?;
    emit_frame(next_tx_seq, kind, body)
}

fn emit_err(next_tx_seq: &mut u64, message: impl Into<String>) -> Result<(), String> {
    emit_json(
        next_tx_seq,
        CMD_COLLAB_WORKER_ERROR,
        &CollabWorkerError {
            message: message.into(),
        },
    )
}

fn read_worker_frame<R: Read>(
    reader: &mut R,
    tracker: &mut StreamSeqTracker,
) -> Result<Option<RpcEnvelope>, String> {
    let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
    let mut filled = 0usize;
    while filled < FRAME_HEADER_LEN {
        match reader.read(&mut hdr_buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err("truncated WorkerPipe frame header".to_owned()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read WorkerPipe frame header: {e}")),
        }
    }
    let hdr = decode_worker_frame_header(&hdr_buf)
        .map_err(|e| format!("decode_worker_frame_header: {e}"))?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(hdr.payload_len as usize)
        .ok_or("WorkerPipe frame length overflow")?;
    if total_len > MAX_COLLAB_WORKER_FRAME_BYTES {
        return Err(format!(
            "WorkerPipe frame length {total_len} exceeds {MAX_COLLAB_WORKER_FRAME_BYTES}"
        ));
    }
    let mut frame_buf = vec![0u8; total_len];
    frame_buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
    if hdr.payload_len > 0 {
        reader
            .read_exact(&mut frame_buf[FRAME_HEADER_LEN..])
            .map_err(|e| format!("read WorkerPipe frame body: {e}"))?;
    }
    let (_hdr, env) = decode_worker_frame(&frame_buf, tracker)
        .map_err(|e| format!("decode_worker_frame: {e}"))?;
    Ok(Some(env))
}

fn parse_and_register_peer(
    raw_json: &str,
    device_label: &str,
    local_node_id: [u8; 32],
    engine: &Arc<Mutex<CollabLiveEngine>>,
    p2p_node: Option<&CollabIrohNode>,
    peers: &mut Vec<iroh::EndpointAddr>,
) -> Result<(), String> {
    if raw_json.is_empty()
        || raw_json.len() > MAX_PEER_ADDR_JSON_BYTES
        || raw_json.chars().any(is_invisible_or_control)
    {
        return Err("invalid endpoint_addr_json".to_owned());
    }
    if device_label.trim().is_empty()
        || device_label.len() > MAX_DEVICE_LABEL_BYTES
        || device_label.chars().any(is_invisible_or_control)
    {
        return Err("invalid device_label".to_owned());
    }
    let addr: iroh::EndpointAddr =
        serde_json::from_str(raw_json).map_err(|e| format!("bad endpoint_addr_json: {e}"))?;
    let peer_id = *addr.id.as_bytes();
    if peer_id == [0u8; 32] {
        return Err("peer node_id must not be all zeros".to_owned());
    }
    if peer_id == local_node_id {
        return Err("cannot add local peer as remote peer".to_owned());
    }
    if !peers.iter().any(|p| p.id == addr.id) && peers.len() >= MAX_FOLLOW_PEERS {
        return Err(format!("peer cap exceeded ({MAX_FOLLOW_PEERS})"));
    }
    {
        let mut eng = engine
            .lock()
            .map_err(|_| "collab engine lock poisoned".to_owned())?;
        eng.register_peer(PeerIdentity {
            node_id: peer_id,
            device_label: device_label.to_owned(),
            surface: CollabSurfaceKind::DesktopGui,
            revoked: false,
        });
    }
    if let Some(node) = p2p_node {
        node.add_peer_addr(addr.clone());
    }
    if let Some(existing) = peers.iter_mut().find(|p| p.id == addr.id) {
        *existing = addr;
    } else {
        peers.push(addr);
    }
    Ok(())
}

fn broadcast_p2p_frame(
    rt: Option<&tokio::runtime::Runtime>,
    p2p_node: Option<&CollabIrohNode>,
    peers: &[iroh::EndpointAddr],
    frame: &CollabWireFrame,
) {
    let (Some(rt), Some(node)) = (rt, p2p_node) else {
        return;
    };
    for addr in peers {
        let _ = rt.block_on(node.send_frame(addr.clone(), frame));
    }
}

fn shutdown_p2p(rt: Option<tokio::runtime::Runtime>, p2p_node: Option<CollabIrohNode>) {
    if let (Some(rt), Some(node)) = (rt, p2p_node) {
        let _ = rt.block_on(node.shutdown());
    }
}

fn run_stdio_ipc(
    cli: &WorkerCli,
    local_node_id: [u8; 32],
    secret_key: Option<iroh::SecretKey>,
) -> ExitCode {
    let mut raw_engine = CollabLiveEngine::new(local_node_id, cli.egress);
    if let Err(err) = raw_engine.join_room(&cli.room_id, cli.relay_url.as_deref(), cli.egress) {
        eprintln!("srx-collab-worker: join refused: {err}");
        return ExitCode::from(1);
    }
    let local_peer = PeerIdentity {
        node_id: local_node_id,
        device_label: "local".to_owned(),
        surface: CollabSurfaceKind::DesktopGui,
        revoked: false,
    };
    raw_engine.register_peer(local_peer.clone());
    if let Some(room) = raw_engine.active_room.as_mut()
        && let Err(err) = room.join(&local_peer)
    {
        eprintln!("srx-collab-worker: local audio room join failed: {err}");
        return ExitCode::from(1);
    }

    let engine = Arc::new(Mutex::new(raw_engine));
    let mut rt: Option<tokio::runtime::Runtime> = None;
    let mut p2p_node: Option<CollabIrohNode> = None;
    let mut peers: Vec<iroh::EndpointAddr> = Vec::new();

    if cli.iroh_p2p {
        let sk = secret_key.unwrap_or_else(|| iroh::SecretKey::from_bytes(&local_node_id));
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(err) => {
                eprintln!("srx-collab-worker: tokio runtime init failed: {err}");
                return ExitCode::from(1);
            }
        };
        let node = match runtime.block_on(CollabIrohNode::bind(
            cli.egress,
            cli.relay_url.as_deref(),
            sk,
            engine.clone(),
        )) {
            Ok(n) => n,
            Err(err) => {
                eprintln!("srx-collab-worker: iroh bind failed: {err}");
                return ExitCode::from(1);
            }
        };
        rt = Some(runtime);
        p2p_node = Some(node);
        for (idx, raw_peer) in cli.peer_addrs_json.iter().enumerate() {
            if let Err(err) = parse_and_register_peer(
                raw_peer,
                &format!("peer-{idx}"),
                local_node_id,
                &engine,
                p2p_node.as_ref(),
                &mut peers,
            ) {
                eprintln!("srx-collab-worker: invalid --peer-addr-json: {err}");
                shutdown_p2p(rt, p2p_node);
                return ExitCode::from(2);
            }
        }
    }

    let mut next_tx_seq = 0u64;
    let mut rx_tracker = StreamSeqTracker::new();
    let ready = CollabJoinResp {
        joined: true,
        room_id: cli.room_id.clone(),
        peer_count: u32::try_from(peers.len().saturating_add(1)).unwrap_or(u32::MAX),
    };
    if let Err(err) = emit_json(&mut next_tx_seq, CMD_COLLAB_JOIN, &ready) {
        eprintln!("srx-collab-worker: ready emit failed: {err}");
        shutdown_p2p(rt, p2p_node);
        return ExitCode::from(1);
    }

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    loop {
        let env = match read_worker_frame(&mut reader, &mut rx_tracker) {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(err) => {
                let _ = emit_err(&mut next_tx_seq, err);
                shutdown_p2p(rt, p2p_node);
                return ExitCode::from(1);
            }
        };

        let send_res = match env.kind {
            CMD_COLLAB_FOLLOW => match serde_json::from_slice::<CollabFollowReq>(&env.body_bytes) {
                Ok(req) => {
                    let follow_res = match engine.lock() {
                        Ok(mut eng) => match req.target_node_id {
                            None => {
                                eng.follow.unfollow();
                                Ok(None)
                            }
                            Some(target) => {
                                eng.follow.start_following(target).map(|()| Some(target))
                            }
                        },
                        Err(_) => {
                            let _ = emit_err(&mut next_tx_seq, "collab engine lock poisoned");
                            shutdown_p2p(rt, p2p_node);
                            return ExitCode::from(1);
                        }
                    };
                    match follow_res {
                        Ok(target) => {
                            broadcast_p2p_frame(
                                rt.as_ref(),
                                p2p_node.as_ref(),
                                &peers,
                                &CollabWireFrame::Follow {
                                    follower_node_id: local_node_id,
                                    target_node_id: target,
                                },
                            );
                            emit_json(
                                &mut next_tx_seq,
                                CMD_COLLAB_FOLLOW,
                                &CollabFollowResp {
                                    following_node_id: target,
                                },
                            )
                        }
                        Err(err) => emit_err(&mut next_tx_seq, err.to_string()),
                    }
                }
                Err(err) => emit_err(&mut next_tx_seq, format!("bad CollabFollowReq: {err}")),
            },
            CMD_COLLAB_VOICE_STATE => {
                match serde_json::from_slice::<CollabVoiceStateReq>(&env.body_bytes) {
                    Ok(req) => {
                        if req.room_id != cli.room_id {
                            emit_err(
                                &mut next_tx_seq,
                                "room_id does not match active collaboration room",
                            )
                        } else {
                            let voice_res = match engine.lock() {
                                Ok(mut eng) => match eng.active_room.as_mut() {
                                    Some(room) => room
                                        .set_deafened(&local_node_id, req.deafened)
                                        .and_then(|()| {
                                            if !req.deafened {
                                                room.set_muted(&local_node_id, req.muted)
                                            } else {
                                                Ok(())
                                            }
                                        })
                                        .map(|()| {
                                            let p = room.participants().get(&local_node_id);
                                            (
                                                p.is_some_and(|v| v.muted),
                                                p.is_some_and(|v| v.deafened),
                                            )
                                        })
                                        .map_err(|e| e.to_string()),
                                    None => Err("no active collaboration room".to_owned()),
                                },
                                Err(_) => {
                                    let _ =
                                        emit_err(&mut next_tx_seq, "collab engine lock poisoned");
                                    shutdown_p2p(rt, p2p_node);
                                    return ExitCode::from(1);
                                }
                            };
                            match voice_res {
                                Ok((muted, deafened)) => {
                                    broadcast_p2p_frame(
                                        rt.as_ref(),
                                        p2p_node.as_ref(),
                                        &peers,
                                        &CollabWireFrame::Voice {
                                            node_id: local_node_id,
                                            muted,
                                            deafened,
                                        },
                                    );
                                    emit_json(
                                        &mut next_tx_seq,
                                        CMD_COLLAB_VOICE_STATE,
                                        &CollabVoiceStateResp { muted, deafened },
                                    )
                                }
                                Err(err) => emit_err(&mut next_tx_seq, err),
                            }
                        }
                    }
                    Err(err) => {
                        emit_err(&mut next_tx_seq, format!("bad CollabVoiceStateReq: {err}"))
                    }
                }
            }
            CMD_COLLAB_PEER_CURSORS => {
                match serde_json::from_slice::<CollabPeerCursorsReq>(&env.body_bytes) {
                    Ok(req) => {
                        if req.room_id != cli.room_id {
                            emit_err(
                                &mut next_tx_seq,
                                "room_id does not match active collaboration room",
                            )
                        } else {
                            let cursors = match engine.lock() {
                                Ok(eng) => eng
                                    .follow
                                    .cursors()
                                    .values()
                                    .filter(|c| req.doc_id.as_deref().is_none_or(|d| c.doc_id == d))
                                    .map(|c| CollabPeerCursorDto {
                                        node_id: c.node_id,
                                        device_label: c.device_label.clone(),
                                        doc_id: c.doc_id.clone(),
                                        line: u32::try_from(c.line).unwrap_or(u32::MAX),
                                        col: u32::try_from(c.col).unwrap_or(u32::MAX),
                                        updated_lamport: c.updated_lamport,
                                    })
                                    .collect(),
                                Err(_) => {
                                    let _ =
                                        emit_err(&mut next_tx_seq, "collab engine lock poisoned");
                                    shutdown_p2p(rt, p2p_node);
                                    return ExitCode::from(1);
                                }
                            };
                            emit_json(
                                &mut next_tx_seq,
                                CMD_COLLAB_PEER_CURSORS,
                                &CollabPeerCursorsResp { cursors },
                            )
                        }
                    }
                    Err(err) => {
                        emit_err(&mut next_tx_seq, format!("bad CollabPeerCursorsReq: {err}"))
                    }
                }
            }
            CMD_COLLAB_WORKER_CURSOR_UPSERT => {
                match serde_json::from_slice::<CollabPeerCursorDto>(&env.body_bytes) {
                    Ok(dto) => {
                        let cursor = PeerCursorState {
                            node_id: dto.node_id,
                            device_label: dto.device_label,
                            doc_id: dto.doc_id,
                            line: dto.line as usize,
                            col: dto.col as usize,
                            selection_end: None,
                            updated_lamport: dto.updated_lamport,
                        };
                        let res = match engine.lock() {
                            Ok(mut eng) => eng.follow.update_cursor(cursor.clone()),
                            Err(_) => {
                                let _ = emit_err(&mut next_tx_seq, "collab engine lock poisoned");
                                shutdown_p2p(rt, p2p_node);
                                return ExitCode::from(1);
                            }
                        };
                        match res {
                            Ok(ok) => {
                                if ok && cursor.node_id == local_node_id {
                                    broadcast_p2p_frame(
                                        rt.as_ref(),
                                        p2p_node.as_ref(),
                                        &peers,
                                        &CollabWireFrame::Cursor(cursor),
                                    );
                                }
                                emit_json(
                                    &mut next_tx_seq,
                                    CMD_COLLAB_WORKER_CURSOR_UPSERT,
                                    &CollabWorkerAck { ok },
                                )
                            }
                            Err(err) => emit_err(&mut next_tx_seq, err.to_string()),
                        }
                    }
                    Err(err) => {
                        emit_err(&mut next_tx_seq, format!("bad CollabPeerCursorDto: {err}"))
                    }
                }
            }
            CMD_COLLAB_WORKER_PEER_FOLLOW => {
                match serde_json::from_slice::<CollabWorkerPeerFollowReq>(&env.body_bytes) {
                    Ok(req) => {
                        if let Ok(mut eng) = engine.lock() {
                            eng.follow
                                .set_peer_follow(req.follower_node_id, req.target_node_id);
                        }
                        emit_json(
                            &mut next_tx_seq,
                            CMD_COLLAB_WORKER_PEER_FOLLOW,
                            &CollabWorkerAck { ok: true },
                        )
                    }
                    Err(err) => emit_err(
                        &mut next_tx_seq,
                        format!("bad CollabWorkerPeerFollowReq: {err}"),
                    ),
                }
            }
            CMD_COLLAB_WORKER_P2P_INFO => {
                let addr_json = match p2p_node.as_ref() {
                    Some(node) => serde_json::to_string(&node.addr()).ok(),
                    None => None,
                };
                emit_json(
                    &mut next_tx_seq,
                    CMD_COLLAB_WORKER_P2P_INFO,
                    &CollabWorkerP2pInfoResp {
                        p2p_active: p2p_node.is_some(),
                        endpoint_addr_json: addr_json,
                        connected_peers: u32::try_from(peers.len()).unwrap_or(u32::MAX),
                    },
                )
            }
            CMD_COLLAB_WORKER_ADD_PEER => {
                match serde_json::from_slice::<CollabWorkerAddPeerReq>(&env.body_bytes) {
                    Ok(req) => {
                        if p2p_node.is_none() {
                            emit_err(&mut next_tx_seq, "iroh p2p is not enabled on this worker")
                        } else {
                            match parse_and_register_peer(
                                &req.endpoint_addr_json,
                                &req.device_label,
                                local_node_id,
                                &engine,
                                p2p_node.as_ref(),
                                &mut peers,
                            ) {
                                Ok(()) => emit_json(
                                    &mut next_tx_seq,
                                    CMD_COLLAB_WORKER_ADD_PEER,
                                    &CollabWorkerAck { ok: true },
                                ),
                                Err(err) => emit_err(&mut next_tx_seq, err),
                            }
                        }
                    }
                    Err(err) => emit_err(
                        &mut next_tx_seq,
                        format!("bad CollabWorkerAddPeerReq: {err}"),
                    ),
                }
            }
            CMD_COLLAB_LEAVE => match serde_json::from_slice::<CollabLeaveReq>(&env.body_bytes) {
                Ok(req) => {
                    if req.room_id != cli.room_id {
                        emit_err(
                            &mut next_tx_seq,
                            "room_id does not match active collaboration room",
                        )
                    } else {
                        if let Ok(mut eng) = engine.lock() {
                            eng.leave_room();
                        }
                        let _ = emit_json(
                            &mut next_tx_seq,
                            CMD_COLLAB_LEAVE,
                            &CollabLeaveResp {
                                left: true,
                                idle_reap_started: true,
                            },
                        );
                        shutdown_p2p(rt, p2p_node);
                        return ExitCode::SUCCESS;
                    }
                }
                Err(err) => emit_err(&mut next_tx_seq, format!("bad CollabLeaveReq: {err}")),
            },
            other => emit_err(&mut next_tx_seq, format!("unsupported opcode: {other:#x}")),
        };
        if let Err(err) = send_res {
            eprintln!("srx-collab-worker: ipc emit failed: {err}");
            shutdown_p2p(rt, p2p_node);
            return ExitCode::from(1);
        }
    }

    if let Ok(mut eng) = engine.lock() {
        eng.leave_room();
    }
    shutdown_p2p(rt, p2p_node);
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("srx-collab-worker: {msg}");
            return ExitCode::from(2);
        }
    };

    if cli.iroh_p2p && !cli.stdio_ipc {
        eprintln!(
            "srx-collab-worker: --iroh-p2p requires --stdio-ipc (standalone room mode does not host an iroh transport)"
        );
        return ExitCode::from(2);
    }

    if cli.stdio_ipc {
        if cli.iroh_p2p {
            if cli.local_node_id == DEFAULT_LOCAL_NODE_ID || cli.local_node_id == [0u8; 32] {
                eprintln!(
                    "srx-collab-worker: --iroh-p2p rejects default or all-zero --local-node-id"
                );
                return ExitCode::from(2);
            }
            let sk = iroh::SecretKey::from_bytes(&cli.local_node_id);
            let pub_id = *sk.public().as_bytes();
            return run_stdio_ipc(&cli, pub_id, Some(sk));
        }
        return run_stdio_ipc(&cli, cli.local_node_id, None);
    }

    let mut engine = CollabLiveEngine::new(cli.local_node_id, cli.egress);
    if let Err(err) = engine.join_room(&cli.room_id, cli.relay_url.as_deref(), cli.egress) {
        eprintln!("srx-collab-worker: join refused: {err}");
        return ExitCode::from(1);
    }

    let deadline = Instant::now() + Duration::from_secs(cli.idle_timeout_s);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    engine.leave_room();
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_cli_arg_and_node_id_validators_fail_closed() {
        let too_long = "a".repeat(2049);
        for bad in [
            "",
            "   ",
            "room\u{202E}1",
            "tag\u{E0001}",
            too_long.as_str(),
        ] {
            assert!(
                validate_clean_arg(bad, "--room-id").is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(validate_clean_arg("room-01", "--room-id").is_ok());

        let zeros = "0".repeat(64);
        assert!(parse_node_id_hex(&zeros).is_err());
        assert!(parse_node_id_hex("abcd").is_err());
    }
}
