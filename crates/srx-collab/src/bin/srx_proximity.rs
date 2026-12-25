#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Lazy desktop BLE 5 proximity worker (`ADR-0018`, `required-features = ["proximity-ble"]`).

use ed25519_dalek::SigningKey;
use srx_collab::dtn::{
    DtnSpoolTelemetry, L2capPeerCaps, LeafChunkSize, MockFaultRadioAdapter,
    PROXIMITY_DEFAULT_TTL_SECS, PROXIMITY_L2CAP_MAX_BYTES, PROXIMITY_L2CAP_MAX_MTU,
    PROXIMITY_L2CAP_PSM_MIN, PROXIMITY_MAX_TTL_SECS, ProximityAuditRollup, ProximityDtnSpool,
    ProximitySackReceiver, ProximityTransportMode, ProximityX25519Key, RadioAdapter,
    SessionTtlGuard, build_chunked_transfer, fragment_leaf, negotiate_proximity_transport,
    open_proximity_mailbox, seal_proximity_mailbox,
};
use srx_collab::{CollabSurfaceKind, MailboxEntry, PeerIdentity, PeerRegistry, WanFrame};
use std::path::{Component, Path};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_CLI_ARGS: usize = 32;
const DISCLOSURE: &str = "OS 0x2A00 Device Name may expose host name during foreground BLE session. Stopping srx-proximity stops Sharbh listeners only, not OS Bluetooth controller power.";

const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_for_stderr(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    let mut count = 0usize;
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.next() == Some(']');
                    while let Some(next) = chars.next() {
                        if is_osc && next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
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
        if is_invisible_format(ch) || ch.is_control() {
            continue;
        }
        out.push(ch);
        count += 1;
        if count >= 64 {
            break;
        }
    }
    out
}

fn is_valid_cli_path(raw: &str) -> bool {
    !raw.is_empty()
        && raw == raw.trim()
        && raw.len() <= 512
        && !raw
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
        && !Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

fn print_help() {
    println!("srx-proximity - Isolated desktop BLE 5 GATT proximity worker");
    println!();
    println!("{DISCLOSURE}");
    println!();
    println!("USAGE:");
    println!(
        "  srx-proximity [--ttl <secs>] [--adapter <mock|bluez|corebluetooth|winrt|os-leaf>] [--transport <auto|gatt|l2cap>] [--spool-dir <path>] [--self-test] [--probe] [--worker-sock <path> --session-id <id> [--sync-once]] [--json]"
    );
    println!("  srx-proximity --probe [--json]");
    println!("  srx-proximity --help");
    println!("  srx-proximity --version");
}

fn now_wall_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1)
}

fn run_worker_sync_round(
    worker_sock: &str,
    session_id: &str,
    rollup: &ProximityAuditRollup,
    spool_telemetry: Option<DtnSpoolTelemetry>,
    transport_mode: ProximityTransportMode,
) -> Result<serde_json::Value, String> {
    #[cfg(unix)]
    {
        use ring::rand::{SecureRandom, SystemRandom};
        use std::io::{Read, Write};
        use std::os::unix::fs::FileTypeExt;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        const MAX_WORKER_RESP_FRAME_BYTES: usize = 1024 * 1024;
        if !is_valid_cli_path(worker_sock) {
            return Err(
                "worker socket path must be 1..=512 trimmed bytes without traversal or invisibles"
                    .to_owned(),
            );
        }
        let sock_path = Path::new(worker_sock);
        let meta =
            std::fs::symlink_metadata(sock_path).map_err(|e| format!("stat worker socket: {e}"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err("worker socket must be a non-symlink Unix domain socket".to_owned());
        }
        let mut stream =
            UnixStream::connect(sock_path).map_err(|e| format!("connect worker socket: {e}"))?;
        let timeout = Some(Duration::from_secs(5));
        let _ = stream.set_read_timeout(timeout);
        let _ = stream.set_write_timeout(timeout);

        let rng = SystemRandom::new();
        let mut client_nonce = [0u8; 32];
        rng.fill(&mut client_nonce)
            .map_err(|_| "CSPRNG failure generating worker nonce".to_owned())?;
        let hello = srx_proto::ClientHello {
            min_ver: srx_proto::ProtoVersion::CURRENT,
            max_ver: srx_proto::ProtoVersion::CURRENT,
            plane: srx_proto::SocketPlane::Worker,
            client_nonce,
            client_caps: srx_proto::CapFlags::PROXIMITY_V1.bits(),
            auth: srx_proto::HandshakeAuth::OsPeerCredOnly,
        };
        let hello_bytes = srx_proto::encode_handshake_msg(&hello)
            .map_err(|e| format!("encode ClientHello: {e}"))?;
        stream
            .write_all(&hello_bytes)
            .and_then(|()| stream.flush())
            .map_err(|e| format!("write ClientHello: {e}"))?;

        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .map_err(|e| format!("read ServerHello length: {e}"))?;
        let reply_len = u32::from_le_bytes(len_buf) as usize;
        if reply_len > srx_proto::MAX_HANDSHAKE_FRAME_BYTES {
            return Err("worker ServerHello exceeds 4 KiB limit".to_owned());
        }
        let mut reply_buf = vec![0u8; 4 + reply_len];
        reply_buf[..4].copy_from_slice(&len_buf);
        stream
            .read_exact(&mut reply_buf[4..])
            .map_err(|e| format!("read ServerHello body: {e}"))?;
        let sh =
            match srx_proto::decode_handshake_msg::<srx_proto::ServerHandshakeReply>(&reply_buf)
                .map_err(|e| format!("decode ServerHandshakeReply: {e}"))?
            {
                srx_proto::ServerHandshakeReply::Ok(sh) => sh,
                srx_proto::ServerHandshakeReply::Reject(r) => {
                    return Err(format!(
                        "worker handshake rejected ({}): {}",
                        r.code, r.detail
                    ));
                }
            };

        let ready = srx_proto::Ready {
            negotiated: sh.negotiated,
            reconnect_mac: None,
        };
        let ready_bytes =
            srx_proto::encode_handshake_msg(&ready).map_err(|e| format!("encode Ready: {e}"))?;
        stream
            .write_all(&ready_bytes)
            .and_then(|()| stream.flush())
            .map_err(|e| format!("write Ready: {e}"))?;

        let tel = spool_telemetry.unwrap_or_default();
        let payload = serde_json::json!({
            "session_id": session_id,
            "frames_sent": rollup.chunks_verified,
            "frames_received": rollup.chunks_verified,
            "bytes_synced": rollup.bytes_synced,
            "leaves_verified": rollup.chunks_verified,
            "peer_errors": rollup.dropped_invalid_packets.saturating_add(rollup.handshake_rejects).saturating_add(rollup.size_limit_rejects).saturating_add(rollup.chunks_corrupted),
            "transport_mode": transport_mode.as_wire_str(),
            "spool_queued": tel.queued_bundles,
            "spool_control": tel.control_bundles,
            "spool_bulk": tel.bulk_bundles,
            "spool_tombstones": tel.tombstones,
        });
        let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let env = srx_proto::RpcEnvelope {
            proto_version: sh.negotiated,
            kind: srx_proto::rpc_kind::CMD_PROXIMITY_WORKER_SYNC,
            body_bytes: body,
            ext_bytes: Vec::new(),
        };
        let frame = srx_proto::encode_worker_frame(srx_proto::FrameFlags::empty(), 0, &env)
            .map_err(|e| format!("encode worker sync frame: {e}"))?;
        stream
            .write_all(&frame)
            .and_then(|()| stream.flush())
            .map_err(|e| format!("write worker sync frame: {e}"))?;

        let mut hdr_buf = [0u8; srx_proto::FRAME_HEADER_LEN];
        stream
            .read_exact(&mut hdr_buf)
            .map_err(|e| format!("read worker response header: {e}"))?;
        let hdr = srx_proto::decode_worker_frame_header(&hdr_buf)
            .map_err(|e| format!("decode worker response header: {e}"))?;
        let total_len = srx_proto::FRAME_HEADER_LEN
            .checked_add(hdr.payload_len as usize)
            .ok_or_else(|| "worker response length overflow".to_owned())?;
        if total_len > MAX_WORKER_RESP_FRAME_BYTES {
            return Err("worker response frame exceeds 1 MiB limit".to_owned());
        }
        let mut resp_frame = vec![0u8; total_len];
        resp_frame[..srx_proto::FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
        if hdr.payload_len > 0 {
            stream
                .read_exact(&mut resp_frame[srx_proto::FRAME_HEADER_LEN..])
                .map_err(|e| format!("read worker response body: {e}"))?;
        }
        let mut rx_seq = srx_proto::StreamSeqTracker::new();
        let (_resp_hdr, resp_env) = srx_proto::decode_worker_frame(&resp_frame, &mut rx_seq)
            .map_err(|e| format!("decode worker response frame: {e}"))?;
        serde_json::from_slice(&resp_env.body_bytes)
            .map_err(|e| format!("decode worker sync resp: {e}"))
    }
    #[cfg(not(unix))]
    {
        let _ = (
            worker_sock,
            session_id,
            rollup,
            spool_telemetry,
            transport_mode,
        );
        Err("worker socket sync requires unix domain sockets".to_owned())
    }
}

fn run_mock_round_rollup(ttl_secs: u64) -> Result<(SessionTtlGuard, ProximityAuditRollup), String> {
    let now_ns = now_wall_ns();
    let guard =
        SessionTtlGuard::new(Instant::now(), now_ns, ttl_secs).map_err(|e| e.to_string())?;

    let sender_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let sender_node_id = sender_sk.verifying_key().to_bytes();
    let recipient_key = ProximityX25519Key::from_secret_bytes([0x22u8; 32]);
    let recipient_node_id = [0x33u8; 32];

    let mut registry = PeerRegistry::new();
    registry.register(PeerIdentity {
        node_id: sender_node_id,
        device_label: "peer-a".to_owned(),
        surface: CollabSurfaceKind::DesktopGui,
        revoked: false,
    });

    let entry = MailboxEntry {
        recipient_node_id,
        sender_node_id,
        epoch: 1,
        seq: 1,
        mls_ciphertext: vec![0x5Au8; 2_500],
        expires_ns: now_ns.saturating_add(60_000_000_000),
    };
    let frame = seal_proximity_mailbox(
        &entry,
        &sender_sk,
        &recipient_key.public_key(),
        false,
        "self-test",
    )
    .map_err(|e| e.to_string())?;
    let wire = frame.encode().map_err(|e| e.to_string())?;

    let xfer = build_chunked_transfer([0x01u8; 16], &wire, LeafChunkSize::Kib1)
        .map_err(|e| e.to_string())?;
    let mut rx = ProximitySackReceiver::new(xfer.manifest.clone()).map_err(|e| e.to_string())?;
    let mut adapter = MockFaultRadioAdapter::new();
    adapter.drop_transmission(0);
    let mut rollup = ProximityAuditRollup::default();

    for (idx, leaf) in xfer.leaves.iter().enumerate() {
        for frag in fragment_leaf(idx as u16, leaf) {
            adapter.send_fragment(frag).map_err(|e| e.to_string())?;
        }
    }
    let mut reassembled = vec![Vec::<u8>::new(); xfer.leaves.len()];
    while let Some(frag) = adapter.recv_fragment().map_err(|e| e.to_string())? {
        let Some(slot) = reassembled.get_mut(usize::from(frag.leaf_index)) else {
            return Err("received fragment with out-of-bounds leaf index".to_owned());
        };
        if usize::from(frag.offset) == slot.len() {
            slot.extend_from_slice(&frag.payload);
        }
    }
    for (idx, buf) in reassembled.iter().enumerate() {
        if buf.len() == xfer.leaves[idx].len() {
            let _ = rx.accept_leaf(idx as u16, buf, &mut rollup);
        }
    }
    for missing in rx.missing_indices() {
        let leaf = &xfer.leaves[usize::from(missing)];
        let _ = rx
            .accept_leaf(missing, leaf, &mut rollup)
            .map_err(|e| e.to_string())?;
    }

    let decoded_wire = rx.finalize().map_err(|e| e.to_string())?;
    let decoded_frame = WanFrame::decode(&decoded_wire).map_err(|e| e.to_string())?;
    let opened = open_proximity_mailbox(
        &decoded_frame,
        &recipient_key,
        &registry,
        now_ns,
        &mut rollup,
    )
    .map_err(|e| e.to_string())?;
    if opened != entry {
        return Err("self-test round-trip mismatch".to_owned());
    }
    if guard.is_expired(Instant::now(), now_wall_ns()) {
        return Err("self-test session TTL expired unexpectedly".to_owned());
    }
    Ok((guard, rollup))
}

fn roundtrip_spool_dir(spool_dir: Option<&str>) -> Result<Option<DtnSpoolTelemetry>, String> {
    let Some(raw) = spool_dir else {
        return Ok(None);
    };
    let path = Path::new(raw);
    let now_ns = now_wall_ns();
    let spool = ProximityDtnSpool::load_from_dir(path, now_ns).map_err(|e| e.to_string())?;
    let _ = spool.save_to_dir(path).map_err(|e| e.to_string())?;
    Ok(Some(spool.telemetry()))
}

fn resolve_mock_transport_mode(transport_arg: &str) -> Result<ProximityTransportMode, String> {
    match transport_arg {
        "auto" | "gatt" => Ok(ProximityTransportMode::Gatt),
        "l2cap" => {
            let caps = L2capPeerCaps {
                supports_l2cap_coc: true,
                psm: PROXIMITY_L2CAP_PSM_MIN,
                mtu: PROXIMITY_L2CAP_MAX_MTU,
                max_payload_bytes: PROXIMITY_L2CAP_MAX_BYTES,
            };
            let negotiated =
                negotiate_proximity_transport(&caps, &caps).map_err(|e| e.to_string())?;
            Ok(negotiated.mode)
        }
        other => Err(format!(
            "unsupported transport `{}`",
            sanitize_for_stderr(other)
        )),
    }
}

fn run_self_test(
    ttl_secs: u64,
    spool_dir: Option<&str>,
    transport_mode: ProximityTransportMode,
    json: bool,
) -> Result<(), String> {
    let (_guard, rollup) = run_mock_round_rollup(ttl_secs)?;
    let spool_telemetry = roundtrip_spool_dir(spool_dir)?;
    if json {
        let mut report = serde_json::json!({
            "status": "ok",
            "adapter": "mock",
            "transport_mode": transport_mode.as_wire_str(),
            "disclosure": DISCLOSURE,
            "rollup": rollup,
        });
        if let Some(tel) = spool_telemetry {
            report["spool_entries"] = serde_json::json!(tel.queued_bundles);
            report["spool_control"] = serde_json::json!(tel.control_bundles);
            report["spool_bulk"] = serde_json::json!(tel.bulk_bundles);
            report["spool_tombstones"] = serde_json::json!(tel.tombstones);
        }
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        println!(
            "OK: srx-proximity self-test passed (chunks_verified={}, bytes_synced={})",
            rollup.chunks_verified, rollup.bytes_synced
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() > MAX_CLI_ARGS {
        eprintln!("error: too many arguments (max {MAX_CLI_ARGS})");
        return ExitCode::FAILURE;
    }
    if args
        .iter()
        .any(|a| a.chars().any(|c| c.is_control() || is_invisible_format(c)))
    {
        eprintln!("error: control or invisible characters rejected in CLI arguments");
        return ExitCode::FAILURE;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("srx-proximity {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let mut ttl_secs = PROXIMITY_DEFAULT_TTL_SECS;
    let mut ttl_seen = false;
    let mut adapter = "mock".to_owned();
    let mut adapter_seen = false;
    let mut transport = "auto".to_owned();
    let mut transport_seen = false;
    let mut self_test = false;
    let mut probe = false;
    let mut sync_once = false;
    let mut worker_sock: Option<String> = None;
    let mut session_id: Option<String> = None;
    let mut spool_dir: Option<String> = None;
    let mut json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--ttl" => {
                if ttl_seen {
                    eprintln!("error: duplicate --ttl flag");
                    return ExitCode::FAILURE;
                }
                ttl_seen = true;
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("error: missing value for --ttl");
                    return ExitCode::FAILURE;
                };
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    eprintln!("error: --ttl must be ASCII digits in 1..={PROXIMITY_MAX_TTL_SECS}");
                    return ExitCode::FAILURE;
                }
                match raw.parse::<u64>() {
                    Ok(v) if (1..=PROXIMITY_MAX_TTL_SECS).contains(&v) => ttl_secs = v,
                    _ => {
                        eprintln!("error: --ttl must be 1..={PROXIMITY_MAX_TTL_SECS} seconds");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--adapter" => {
                if adapter_seen {
                    eprintln!("error: duplicate --adapter flag");
                    return ExitCode::FAILURE;
                }
                adapter_seen = true;
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("error: missing value for --adapter");
                    return ExitCode::FAILURE;
                };
                if !matches!(
                    raw.as_str(),
                    "mock" | "bluez" | "corebluetooth" | "winrt" | "os-leaf"
                ) {
                    eprintln!("error: unsupported adapter `{}`", sanitize_for_stderr(raw));
                    return ExitCode::FAILURE;
                }
                adapter = raw.clone();
                i += 2;
            }
            "--transport" => {
                if transport_seen {
                    eprintln!("error: duplicate --transport flag");
                    return ExitCode::FAILURE;
                }
                transport_seen = true;
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("error: missing value for --transport");
                    return ExitCode::FAILURE;
                };
                if !matches!(raw.as_str(), "auto" | "gatt" | "l2cap") {
                    eprintln!(
                        "error: unsupported transport `{}`",
                        sanitize_for_stderr(raw)
                    );
                    return ExitCode::FAILURE;
                }
                transport = raw.clone();
                i += 2;
            }
            "--self-test" => {
                self_test = true;
                i += 1;
            }
            "--probe" => {
                probe = true;
                i += 1;
            }
            "--sync-once" => {
                sync_once = true;
                i += 1;
            }
            "--worker-sock" => {
                if worker_sock.is_some() {
                    eprintln!("error: duplicate --worker-sock flag");
                    return ExitCode::FAILURE;
                }
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("error: missing value for --worker-sock");
                    return ExitCode::FAILURE;
                };
                if !is_valid_cli_path(raw) {
                    eprintln!(
                        "error: --worker-sock must be 1..=512 trimmed bytes without traversal"
                    );
                    return ExitCode::FAILURE;
                }
                worker_sock = Some(raw.clone());
                i += 2;
            }
            "--session-id" => {
                if session_id.is_some() {
                    eprintln!("error: duplicate --session-id flag");
                    return ExitCode::FAILURE;
                }
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("error: missing value for --session-id");
                    return ExitCode::FAILURE;
                };
                if raw.is_empty()
                    || raw.len() > 128
                    || !raw
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    eprintln!(
                        "error: --session-id must be 1..=128 ASCII alphanumeric, '-', or '_' bytes"
                    );
                    return ExitCode::FAILURE;
                }
                session_id = Some(raw.clone());
                i += 2;
            }
            "--spool-dir" => {
                if spool_dir.is_some() {
                    eprintln!("error: duplicate --spool-dir flag");
                    return ExitCode::FAILURE;
                }
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("error: missing value for --spool-dir");
                    return ExitCode::FAILURE;
                };
                if !is_valid_cli_path(raw) {
                    eprintln!("error: --spool-dir must be 1..=512 trimmed bytes without traversal");
                    return ExitCode::FAILURE;
                }
                spool_dir = Some(raw.clone());
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => {
                eprintln!("error: unknown argument `{}`", sanitize_for_stderr(other));
                return ExitCode::FAILURE;
            }
        }
    }

    if probe && self_test {
        eprintln!("error: --probe and --self-test cannot be combined");
        return ExitCode::FAILURE;
    }
    if worker_sock.is_some() != session_id.is_some() {
        eprintln!("error: --worker-sock and --session-id must be provided together");
        return ExitCode::FAILURE;
    }
    if sync_once && worker_sock.is_none() {
        eprintln!("error: --sync-once requires --worker-sock and --session-id");
        return ExitCode::FAILURE;
    }
    if (probe || self_test) && (worker_sock.is_some() || sync_once) {
        eprintln!("error: --probe/--self-test cannot be combined with worker sync flags");
        return ExitCode::FAILURE;
    }

    if probe {
        let info = srx_sandbox_sys::proximity::probe_proximity_os_leaf();
        if json {
            let report = serde_json::json!({
                "backend": info.backend,
                "max_att_bytes": info.max_att_bytes,
                "requires_tcc_usage_description": info.requires_tcc_usage_description,
                "controller_stays_powered_on_stop": info.controller_stays_powered_on_stop,
                "live_session_ready": info.live_session_ready,
                "framework_available": info.framework_available,
                "authorization": info.authorization,
                "disclosure": DISCLOSURE,
            });
            return match serde_json::to_string_pretty(&report) {
                Ok(text) => {
                    println!("{text}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {}", sanitize_for_stderr(&e.to_string()));
                    ExitCode::FAILURE
                }
            };
        }
        println!(
            "backend={:?} max_att_bytes={} requires_tcc_usage_description={} controller_stays_powered_on_stop={} live_session_ready={} framework_available={} authorization={:?}",
            info.backend,
            info.max_att_bytes,
            info.requires_tcc_usage_description,
            info.controller_stays_powered_on_stop,
            info.live_session_ready,
            info.framework_available,
            info.authorization
        );
        println!("{DISCLOSURE}");
        return ExitCode::SUCCESS;
    }

    if self_test {
        if adapter == "corebluetooth" {
            let (available, auth) = srx_sandbox_sys::proximity::probe_macos_corebluetooth();
            if !available {
                eprintln!(
                    "error: CoreBluetooth framework unavailable on this host (fail closed; no silent fallback)"
                );
            } else if matches!(
                auth,
                srx_sandbox_sys::proximity::ProximityOsAuthorization::Denied
                    | srx_sandbox_sys::proximity::ProximityOsAuthorization::Restricted
            ) {
                eprintln!(
                    "error: CoreBluetooth TCC authorization is {auth:?} (fail closed; no silent fallback)"
                );
            } else {
                eprintln!(
                    "error: live CoreBluetooth adapter requires foreground session stream binding (auth={auth:?}; fail closed)"
                );
            }
            return ExitCode::FAILURE;
        }
        if adapter == "winrt" {
            let (available, auth) = srx_sandbox_sys::proximity::probe_windows_winrt_gatt();
            if !available {
                eprintln!(
                    "error: Windows WinRT GATT runtime unavailable on this host (fail closed; no silent fallback)"
                );
            } else {
                eprintln!(
                    "error: live WinRT GATT adapter requires foreground session stream binding (auth={auth:?}; fail closed)"
                );
            }
            return ExitCode::FAILURE;
        }
        if adapter != "mock" {
            eprintln!("error: --self-test is permitted only with --adapter mock");
            return ExitCode::FAILURE;
        }
        let transport_mode = match resolve_mock_transport_mode(&transport) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("error: {}", sanitize_for_stderr(&e));
                return ExitCode::FAILURE;
            }
        };
        return match run_self_test(ttl_secs, spool_dir.as_deref(), transport_mode, json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {}", sanitize_for_stderr(&e));
                ExitCode::FAILURE
            }
        };
    }

    if let (Some(sock), Some(sid)) = (worker_sock.as_deref(), session_id.as_deref()) {
        if adapter == "bluez" {
            return match srx_collab::bluez::probe_system_bluez_service() {
                Ok(true) => {
                    eprintln!(
                        "error: live BlueZ Profile1 registration loop requires privileged host session setup (fail closed; no silent fallback)"
                    );
                    ExitCode::FAILURE
                }
                Ok(false) => {
                    eprintln!(
                        "error: org.bluez is not running on system D-Bus (fail closed; no silent fallback)"
                    );
                    ExitCode::FAILURE
                }
                Err(e) => {
                    eprintln!("error: {}", sanitize_for_stderr(&e.to_string()));
                    ExitCode::FAILURE
                }
            };
        }
        if adapter == "corebluetooth" {
            let (available, auth) = srx_sandbox_sys::proximity::probe_macos_corebluetooth();
            if !available {
                eprintln!(
                    "error: CoreBluetooth framework unavailable on this host (fail closed; no silent fallback)"
                );
            } else if matches!(
                auth,
                srx_sandbox_sys::proximity::ProximityOsAuthorization::Denied
                    | srx_sandbox_sys::proximity::ProximityOsAuthorization::Restricted
            ) {
                eprintln!(
                    "error: CoreBluetooth TCC authorization is {auth:?} (fail closed; no silent fallback)"
                );
            } else {
                eprintln!(
                    "error: live CoreBluetooth adapter requires foreground session stream binding (auth={auth:?}; fail closed)"
                );
            }
            return ExitCode::FAILURE;
        }
        if adapter == "winrt" {
            let (available, auth) = srx_sandbox_sys::proximity::probe_windows_winrt_gatt();
            if !available {
                eprintln!(
                    "error: Windows WinRT GATT runtime unavailable on this host (fail closed; no silent fallback)"
                );
            } else {
                eprintln!(
                    "error: live WinRT GATT adapter requires foreground session stream binding (auth={auth:?}; fail closed)"
                );
            }
            return ExitCode::FAILURE;
        }
        if adapter != "mock" {
            eprintln!(
                "error: live `{adapter}` adapter requires configured host BLE session socket (fail closed; no silent fallback)"
            );
            return ExitCode::FAILURE;
        }
        let (guard, rollup) = match run_mock_round_rollup(ttl_secs) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {}", sanitize_for_stderr(&e));
                return ExitCode::FAILURE;
            }
        };
        let transport_mode = match resolve_mock_transport_mode(&transport) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("error: {}", sanitize_for_stderr(&e));
                return ExitCode::FAILURE;
            }
        };
        if sync_once {
            let spool_telemetry = match roundtrip_spool_dir(spool_dir.as_deref()) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {}", sanitize_for_stderr(&e));
                    return ExitCode::FAILURE;
                }
            };
            return match run_worker_sync_round(sock, sid, &rollup, spool_telemetry, transport_mode)
            {
                Ok(mut resp) => {
                    resp["transport_mode"] = serde_json::json!(transport_mode.as_wire_str());
                    if let Some(tel) = spool_telemetry {
                        resp["spool_entries"] = serde_json::json!(tel.queued_bundles);
                    }
                    if json {
                        if let Ok(text) = serde_json::to_string_pretty(&resp) {
                            println!("{text}");
                        }
                    } else {
                        println!("OK: srx-proximity worker sync-once completed");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {}", sanitize_for_stderr(&e));
                    ExitCode::FAILURE
                }
            };
        }
        loop {
            if guard.is_expired(Instant::now(), now_wall_ns()) {
                return ExitCode::SUCCESS;
            }
            let spool_telemetry = roundtrip_spool_dir(spool_dir.as_deref()).ok().flatten();
            match run_worker_sync_round(sock, sid, &rollup, spool_telemetry, transport_mode) {
                Ok(resp) if resp["should_stop"] == serde_json::Value::Bool(true) => {
                    return ExitCode::SUCCESS;
                }
                Ok(_) => {}
                Err(_) => return ExitCode::SUCCESS,
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    match adapter.as_str() {
        "bluez" => match srx_collab::bluez::probe_system_bluez_service() {
            Ok(true) => {
                eprintln!(
                    "error: live BlueZ Profile1 adapter requires --worker-sock and --session-id (fail closed; no silent fallback)"
                );
                ExitCode::FAILURE
            }
            Ok(false) => {
                eprintln!(
                    "error: org.bluez is not running on system D-Bus (fail closed; no silent fallback)"
                );
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("error: {}", sanitize_for_stderr(&e.to_string()));
                ExitCode::FAILURE
            }
        },
        "corebluetooth" => {
            let (available, auth) = srx_sandbox_sys::proximity::probe_macos_corebluetooth();
            if !available {
                eprintln!(
                    "error: CoreBluetooth framework unavailable on this host (fail closed; no silent fallback)"
                );
            } else if matches!(
                auth,
                srx_sandbox_sys::proximity::ProximityOsAuthorization::Denied
                    | srx_sandbox_sys::proximity::ProximityOsAuthorization::Restricted
            ) {
                eprintln!(
                    "error: CoreBluetooth TCC authorization is {auth:?} (fail closed; no silent fallback)"
                );
            } else {
                eprintln!(
                    "error: live CoreBluetooth adapter requires --worker-sock and --session-id with foreground session binding (auth={auth:?}; fail closed)"
                );
            }
            ExitCode::FAILURE
        }
        "winrt" => {
            let (available, auth) = srx_sandbox_sys::proximity::probe_windows_winrt_gatt();
            if !available {
                eprintln!(
                    "error: Windows WinRT GATT runtime unavailable on this host (fail closed; no silent fallback)"
                );
            } else {
                eprintln!(
                    "error: live WinRT GATT adapter requires --worker-sock and --session-id with foreground session binding (auth={auth:?}; fail closed)"
                );
            }
            ExitCode::FAILURE
        }
        "os-leaf" => {
            eprintln!(
                "error: live `{adapter}` adapter requires configured host BLE session socket (fail closed; no silent fallback)"
            );
            ExitCode::FAILURE
        }
        "mock" => {
            eprintln!(
                "error: mock adapter runs only with --self-test or --worker-sock/--session-id"
            );
            ExitCode::FAILURE
        }
        other => {
            eprintln!(
                "error: unsupported adapter `{}`",
                sanitize_for_stderr(other)
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_and_path_guards_strip_ansi_and_block_unicode_tags() {
        assert!(is_invisible_format('\u{E0001}'));
        assert!(is_invisible_format('\u{E007F}'));
        assert_eq!(
            sanitize_for_stderr("\x1b[31merr\x1b]0;title\x07\u{202E}\u{E0041}ok"),
            "errok"
        );
        assert!(!is_valid_cli_path(" /tmp/a.sock"));
        assert!(!is_valid_cli_path("/tmp/a.sock "));
        assert!(!is_valid_cli_path("/tmp/../a.sock"));
        assert!(!is_valid_cli_path("/tmp/a\u{E0041}.sock"));
        assert!(is_valid_cli_path("/tmp/srx-worker.sock"));
    }
}
