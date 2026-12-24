#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Lazy, sandboxed `srx-blob` worker binary (`ADR-0016`, `required-features = ["blob-iroh"]`).
//!
//! Keeps `rustls` and `iroh` completely out of `srxd`. Supports `--mode iroh-private`
//! (authenticated `iroh-blobs` transfers over framed `WorkerPipe` IPC) and fails closed
//! on `--mode bt-public` until Phase 5 `--features blob-bt` ships a compliant peer-wire engine.

use iroh::EndpointAddr;
use srx_collab::iroh::IrohBlobNode;
#[cfg(not(feature = "blob-bt"))]
use srx_proto::BlobError;
use srx_proto::rpc_kind::{
    CMD_BLOB_WORKER_FETCH, CMD_BLOB_WORKER_PROGRESS, CMD_BLOB_WORKER_SEED,
    CMD_BLOB_WORKER_SOFT_UNLOAD,
};
use srx_proto::{
    BlobAuditCounters, BlobSeedResponse, BlobStageState, BlobWorkerFetchRequest,
    BlobWorkerProgress, BlobWorkerSeedRequest, EXT_TAG_TRACE_CTX, FRAME_HEADER_LEN, FrameFlags,
    ProtoVersion, RpcEnvelope, SeedSessionStats, StagedBlobFile, StagedBlobReport,
    StreamSeqTracker, decode_ext_tlv, decode_worker_frame, decode_worker_frame_header,
    encode_worker_frame,
};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const MAX_BLOB_WORKER_FRAME_BYTES: usize = 1_048_576;
const MAX_IDLE_TIMEOUT_SECS: u64 = 86_400;

const fn is_invisible_cli_char(ch: char) -> bool {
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

fn sanitize_cli_arg(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_cli_char(*c))
        .collect();
    if cleaned.len() <= 128 {
        return cleaned;
    }
    let mut end = 128;
    while !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_owned()
}

fn validate_cli_dir(raw: &str, flag: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if raw.is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_cli_char(c))
    {
        return Err(format!("invalid {flag} directory path"));
    }
    Ok(path.to_path_buf())
}

struct BlobCli {
    mode: String,
    staging_dir: PathBuf,
    cas_dir: PathBuf,
    seed_oneshot: Option<String>,
    idle_timeout_s: u64,
}

fn print_help() {
    println!("srx-blob - Isolated content-verified blob worker");
    println!();
    println!("USAGE:");
    println!(
        "  srx-blob --mode iroh-private --staging-dir <path> --cas-dir <path> [--seed-oneshot <hex>] [--idle-timeout-s <secs>]"
    );
    println!("  srx-blob --help");
    println!("  srx-blob --version");
}

fn parse_args() -> Result<Option<BlobCli>, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(None);
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("srx-blob {}", env!("CARGO_PKG_VERSION"));
        return Ok(None);
    }
    let mut mode = "iroh-private".to_owned();
    let mut staging_dir: Option<PathBuf> = None;
    let mut cas_dir: Option<PathBuf> = None;
    let mut seed_oneshot: Option<String> = None;
    let mut idle_timeout_s = 300u64;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                let val = args.get(i + 1).ok_or("missing value for --mode")?;
                mode = val.clone();
                i += 2;
            }
            "--staging-dir" => {
                let val = args.get(i + 1).ok_or("missing value for --staging-dir")?;
                staging_dir = Some(validate_cli_dir(val, "--staging-dir")?);
                i += 2;
            }
            "--cas-dir" => {
                let val = args.get(i + 1).ok_or("missing value for --cas-dir")?;
                cas_dir = Some(validate_cli_dir(val, "--cas-dir")?);
                i += 2;
            }
            "--seed-oneshot" => {
                let val = args.get(i + 1).ok_or("missing value for --seed-oneshot")?;
                if val.len() != 64
                    || !val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    || !val.bytes().any(|b| b != b'0')
                {
                    return Err(
                        "invalid --seed-oneshot digest: expected 64-char non-zero lowercase hex"
                            .to_owned(),
                    );
                }
                seed_oneshot = Some(val.clone());
                i += 2;
            }
            "--idle-timeout-s" => {
                let val = args
                    .get(i + 1)
                    .ok_or("missing value for --idle-timeout-s")?;
                idle_timeout_s = val
                    .parse()
                    .map_err(|_| format!("invalid --idle-timeout-s '{}'", sanitize_cli_arg(val)))?;
                if idle_timeout_s == 0 || idle_timeout_s > MAX_IDLE_TIMEOUT_SECS {
                    return Err(format!(
                        "--idle-timeout-s must be 1..={MAX_IDLE_TIMEOUT_SECS}"
                    ));
                }
                i += 2;
            }
            other => return Err(format!("unknown flag '{}'", sanitize_cli_arg(other))),
        }
    }
    let staging_dir = staging_dir.ok_or("missing required --staging-dir")?;
    let cas_dir = cas_dir.ok_or("missing required --cas-dir")?;
    Ok(Some(BlobCli {
        mode,
        staging_dir,
        cas_dir,
        seed_oneshot,
        idle_timeout_s,
    }))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected 64-hex digest".to_owned());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot =
            u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "invalid hex".to_owned())?;
    }
    Ok(out)
}

fn extract_trace_ctx_hex(ext_bytes: &[u8]) -> Option<String> {
    if ext_bytes.is_empty() {
        return None;
    }
    let entries = decode_ext_tlv(ext_bytes, &[EXT_TAG_TRACE_CTX]).ok()?;
    entries
        .into_iter()
        .find(|e| e.tag == EXT_TAG_TRACE_CTX)
        .map(|e| hex_lower(&e.value))
}

fn emit_frame(
    next_tx_seq: &mut u64,
    flags: FrameFlags,
    kind: u16,
    ext_bytes: &[u8],
    body: Vec<u8>,
) -> Result<(), String> {
    let seq = *next_tx_seq;
    *next_tx_seq = next_tx_seq.saturating_add(1);
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        ext_bytes: ext_bytes.to_vec(),
        body_bytes: body,
    };
    let wire =
        encode_worker_frame(flags, seq, &env).map_err(|e| format!("encode_worker_frame: {e}"))?;
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&wire)
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("write stdout frame: {e}"))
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
            Err(e) => return Err(format!("read WorkerPipe header: {e}")),
        }
    }
    let hdr = decode_worker_frame_header(&hdr_buf)
        .map_err(|e| format!("decode_worker_frame_header: {e}"))?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(hdr.payload_len as usize)
        .ok_or("WorkerPipe frame length overflow")?;
    if total_len > MAX_BLOB_WORKER_FRAME_BYTES {
        return Err("stdin worker frame exceeds 1 MiB limit".to_owned());
    }
    let mut frame_buf = vec![0u8; total_len];
    frame_buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
    if hdr.payload_len > 0 {
        reader
            .read_exact(&mut frame_buf[FRAME_HEADER_LEN..])
            .map_err(|e| format!("read WorkerPipe body: {e}"))?;
    }
    let (_hdr, env) = decode_worker_frame(&frame_buf, tracker)
        .map_err(|e| format!("decode_worker_frame: {e}"))?;
    Ok(Some(env))
}

async fn handle_worker_fetch(
    req: BlobWorkerFetchRequest,
    ext_bytes: &[u8],
    next_tx_seq: &mut u64,
) -> Result<(), String> {
    let remote_addr: EndpointAddr = serde_json::from_str(&req.peer_addr_json)
        .map_err(|e| format!("parse EndpointAddr JSON: {e}"))?;
    let hash = decode_hex_32(&req.manifest.digests.iroh_blake3)?;
    let staging_dir = PathBuf::from(&req.staging_dir);
    let iroh_store_dir = staging_dir.join(".iroh-fetch");
    let slot_path = staging_dir.join("0.part");

    let node = IrohBlobNode::start(&iroh_store_dir)
        .await
        .map_err(|e| format!("start iroh fetch node: {e}"))?;
    let fetch_res = node
        .fetch_to_staging_slot(hash, remote_addr, &slot_path)
        .await;
    let _ = node.shutdown().await;
    let _ = std::fs::remove_dir_all(&iroh_store_dir);

    let bytes_written = fetch_res.map_err(|e| format!("iroh fetch failed: {e}"))?;

    let progress = BlobWorkerProgress {
        transfer_id: req.transfer_id,
        state: BlobStageState::Staged,
        bytes_done: bytes_written,
        total_bytes: req.manifest.total_bytes,
        peers: 1,
    };
    let progress_body =
        serde_json::to_vec(&progress).map_err(|e| format!("encode progress: {e}"))?;
    emit_frame(
        next_tx_seq,
        FrameFlags::empty(),
        CMD_BLOB_WORKER_PROGRESS,
        ext_bytes,
        progress_body,
    )?;

    let report = StagedBlobReport {
        transfer_id: req.transfer_id,
        manifest: req.manifest,
        staging_dir: req.staging_dir,
        files: vec![StagedBlobFile {
            file_idx: 0,
            rel_path: req.rel_path,
            byte_len: bytes_written,
            staging_slot: slot_path.to_string_lossy().into_owned(),
        }],
        audit: BlobAuditCounters {
            dht_packets_sent: 0,
            pex_peers_exchanged: 0,
            lsd_packets_sent: 0,
            ssrf_tracker_blocks: 0,
            byzantine_pieces_dropped: 0,
            egress_enforcement: "iroh_minimal".to_owned(),
            tracker_hosts_sanitized: Vec::new(),
        },
    };
    let report_body = serde_json::to_vec(&report).map_err(|e| format!("encode report: {e}"))?;
    emit_frame(
        next_tx_seq,
        FrameFlags::RESPONSE,
        CMD_BLOB_WORKER_FETCH,
        ext_bytes,
        report_body,
    )?;
    Ok(())
}

async fn handle_worker_seed(
    req: BlobWorkerSeedRequest,
    staging_dir: &Path,
    ext_bytes: &[u8],
    next_tx_seq: &mut u64,
    mut rx_tracker: StreamSeqTracker,
) -> Result<(), String> {
    let started = Instant::now();
    let iroh_store_dir = staging_dir.join(".iroh-seed");
    let node = IrohBlobNode::start(&iroh_store_dir)
        .await
        .map_err(|e| format!("start iroh seed node: {e}"))?;
    let imported = node
        .import_file(Path::new(&req.cas_file_path))
        .await
        .map_err(|e| format!("iroh import CAS file: {e}"))?;
    let imported_hex = hex_lower(&imported);
    if imported_hex != req.iroh_blake3 {
        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&iroh_store_dir);
        return Err(format!(
            "BLAKE3 mismatch on seed import: expected {}, got {imported_hex}",
            req.iroh_blake3
        ));
    }

    let endpoint_addr_json = serde_json::to_string(&node.endpoint_addr())
        .map_err(|e| format!("serialize EndpointAddr: {e}"))?;
    let trace_ctx_hex = extract_trace_ctx_hex(ext_bytes);
    let reply = BlobSeedResponse {
        root_digest: req.root_digest.clone(),
        iroh_blake3: imported_hex,
        endpoint_addr_json,
        pid: std::process::id(),
        trace_ctx_hex,
        stats: None,
    };
    let reply_body = serde_json::to_vec(&reply).map_err(|e| format!("encode seed reply: {e}"))?;
    emit_frame(
        next_tx_seq,
        FrameFlags::RESPONSE,
        CMD_BLOB_WORKER_SEED,
        ext_bytes,
        reply_body,
    )?;

    let (unload_tx, unload_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let _stdin_task = tokio::task::spawn_blocking(move || {
        let mut stdin = io::stdin().lock();
        loop {
            match read_worker_frame(&mut stdin, &mut rx_tracker) {
                Ok(Some(env)) if env.kind == CMD_BLOB_WORKER_SOFT_UNLOAD => {
                    let _ = unload_tx.send(env.ext_bytes);
                    break;
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => {
                    let _ = unload_tx.send(Vec::new());
                    break;
                }
            }
        }
    });

    let wait_secs = u64::from(req.idle_timeout_s.clamp(1, 3600));
    let stop_ext = tokio::select! {
        res = unload_rx => res.unwrap_or_default(),
        _ = tokio::signal::ctrl_c() => ext_bytes.to_vec(),
        _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => ext_bytes.to_vec(),
    };

    let _ = node.shutdown().await;
    let _ = std::fs::remove_dir_all(&iroh_store_dir);

    let emit_ext = if stop_ext.is_empty() {
        ext_bytes
    } else {
        &stop_ext
    };
    let _stats = SeedSessionStats {
        root_digest: req.root_digest,
        bytes_uploaded: 0,
        peers_served: 0,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    };
    let progress = BlobWorkerProgress {
        transfer_id: [0u8; 16],
        state: BlobStageState::Stopped,
        bytes_done: 0,
        total_bytes: 0,
        peers: 0,
    };
    let progress_body =
        serde_json::to_vec(&progress).map_err(|e| format!("encode stop progress: {e}"))?;
    emit_frame(
        next_tx_seq,
        FrameFlags::empty(),
        CMD_BLOB_WORKER_PROGRESS,
        emit_ext,
        progress_body,
    )?;
    Ok(())
}

async fn run_worker_pipe_loop(staging_dir: &Path) -> Result<(), String> {
    let mut rx_tracker = StreamSeqTracker::new();
    let mut next_tx_seq = 0u64;
    let env = {
        let mut stdin = io::stdin().lock();
        read_worker_frame(&mut stdin, &mut rx_tracker)?
    };
    let Some(env) = env else {
        return Ok(());
    };
    match env.kind {
        CMD_BLOB_WORKER_FETCH => {
            let req: BlobWorkerFetchRequest = serde_json::from_slice(&env.body_bytes)
                .map_err(|e| format!("decode BlobWorkerFetchRequest: {e}"))?;
            handle_worker_fetch(req, &env.ext_bytes, &mut next_tx_seq).await
        }
        CMD_BLOB_WORKER_SEED => {
            let req: BlobWorkerSeedRequest = serde_json::from_slice(&env.body_bytes)
                .map_err(|e| format!("decode BlobWorkerSeedRequest: {e}"))?;
            handle_worker_seed(
                req,
                staging_dir,
                &env.ext_bytes,
                &mut next_tx_seq,
                rx_tracker,
            )
            .await
        }
        CMD_BLOB_WORKER_SOFT_UNLOAD => {
            let progress = BlobWorkerProgress {
                transfer_id: [0u8; 16],
                state: BlobStageState::Stopped,
                bytes_done: 0,
                total_bytes: 0,
                peers: 0,
            };
            let body =
                serde_json::to_vec(&progress).map_err(|e| format!("encode progress: {e}"))?;
            emit_frame(
                &mut next_tx_seq,
                FrameFlags::empty(),
                CMD_BLOB_WORKER_PROGRESS,
                &env.ext_bytes,
                body,
            )
        }
        other => Err(format!("unsupported WorkerPipe opcode {other:#06x}")),
    }
}

#[cfg(feature = "blob-bt")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BtWorkerFileHint {
    rel_path: String,
    byte_len: u64,
    #[serde(default)]
    pieces_root_hex: Option<String>,
    #[serde(default)]
    piece_hashes_hex: Vec<String>,
}

#[cfg(feature = "blob-bt")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BtWorkerPeerHint {
    #[serde(default)]
    peers: Vec<std::net::SocketAddr>,
    #[serde(default)]
    trackers: Vec<String>,
    #[serde(default)]
    piece_hashes_hex: Vec<String>,
    #[serde(default)]
    files: Vec<BtWorkerFileHint>,
    #[serde(default)]
    seed_after: bool,
    #[serde(default)]
    allow_loopback_for_tests: bool,
}

#[cfg(feature = "blob-bt")]
const DEFAULT_WORKER_MAX_FETCH_BYTES: u64 = 16 * 1024 * 1024 * 1024;

#[cfg(feature = "blob-bt")]
fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("stat {label}: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} exceeds maximum size ({} > {max_bytes})",
            meta.len()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| format!("open {label}: {e}"))?;
    let opened_meta = file.metadata().map_err(|e| format!("fstat {label}: {e}"))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!("{label} changed between stat and open"));
        }
    }
    if opened_meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} exceeds maximum size ({} > {max_bytes})",
            opened_meta.len()
        ));
    }
    let mut buf = Vec::with_capacity(
        usize::try_from(opened_meta.len())
            .unwrap_or(0)
            .min(max_bytes),
    );
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("{label} exceeds maximum size ({max_bytes})"));
    }
    Ok(buf)
}

#[cfg(feature = "blob-bt")]
fn write_new_private_file(path: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let pmeta =
            std::fs::symlink_metadata(parent).map_err(|e| format!("stat {label} parent: {e}"))?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(format!(
                "{label} parent must be a real non-symlink directory"
            ));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("create {label}: {e}"))?;
    let meta = match f.metadata() {
        Ok(m) => m,
        Err(e) => {
            drop(f);
            let _ = std::fs::remove_file(path);
            return Err(format!("fstat {label}: {e}"));
        }
    };
    if !meta.file_type().is_file() {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(format!("{label} is not a regular file"));
    }
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_data()) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(format!("write {label}: {e}"));
    }
    Ok(())
}

#[cfg(feature = "blob-bt")]
async fn run_bt_worker_pipe_loop(staging_dir: &Path) -> Result<(), String> {
    let mut rx_tracker = StreamSeqTracker::new();
    let mut next_tx_seq = 0u64;
    let env = {
        let mut stdin = io::stdin().lock();
        read_worker_frame(&mut stdin, &mut rx_tracker)?
    };
    let Some(env) = env else {
        return Ok(());
    };
    if env.kind == CMD_BLOB_WORKER_SOFT_UNLOAD {
        let progress = BlobWorkerProgress {
            transfer_id: [0u8; 16],
            state: BlobStageState::Stopped,
            bytes_done: 0,
            total_bytes: 0,
            peers: 0,
        };
        let body = serde_json::to_vec(&progress).map_err(|e| format!("encode progress: {e}"))?;
        return emit_frame(
            &mut next_tx_seq,
            FrameFlags::empty(),
            CMD_BLOB_WORKER_PROGRESS,
            &env.ext_bytes,
            body,
        );
    }
    if env.kind == CMD_BLOB_WORKER_SEED {
        let req: BlobWorkerSeedRequest = serde_json::from_slice(&env.body_bytes)
            .map_err(|e| format!("decode BlobWorkerSeedRequest: {e}"))?;
        let info_hash_v2 = decode_hex_32(&req.root_digest)?;
        let (seed_files, endpoint_extra) = if !req.files.is_empty() {
            let mut sfiles = Vec::with_capacity(req.files.len());
            let mut meta = Vec::with_capacity(req.files.len());
            for f in &req.files {
                let sf = srx_collab::bt::BtSeedFile::from_local_file(
                    f.rel_path.clone(),
                    PathBuf::from(&f.cas_file_path),
                    srx_proto::MIN_BLOB_PIECE_LENGTH,
                )
                .map_err(|e| format!("prepare multi-file bt seed '{}': {e}", f.rel_path))?;
                if sf.byte_len != f.byte_len {
                    return Err(format!(
                        "seed file '{}' length mismatch ({} != {})",
                        f.rel_path, sf.byte_len, f.byte_len
                    ));
                }
                meta.push(serde_json::json!({
                    "rel_path": sf.rel_path,
                    "byte_len": sf.byte_len,
                    "pieces_root": sf.pieces_root.map(|r| hex_lower(&r)),
                }));
                sfiles.push(sf);
            }
            (sfiles, Some(meta))
        } else {
            let cas_path = PathBuf::from(&req.cas_file_path);
            let raw_name = cas_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("blob.bin");
            let rel_path = srx_collab::bencode::validate_torrent_rel_path(raw_name)
                .unwrap_or_else(|_| "blob.bin".to_owned());
            let seed_file = srx_collab::bt::BtSeedFile::from_local_file(
                rel_path,
                cas_path,
                srx_proto::MIN_BLOB_PIECE_LENGTH,
            )
            .map_err(|e| format!("prepare bt seed file: {e}"))?;
            (vec![seed_file], None)
        };
        let pieces_root_hex = if endpoint_extra.is_none() {
            seed_files[0].pieces_root.map(|r| hex_lower(&r))
        } else {
            None
        };
        let mut raw_server = srx_collab::bt::BtSeedServer::new(
            info_hash_v2,
            srx_proto::MIN_BLOB_PIECE_LENGTH,
            seed_files,
        )
        .map_err(|e| format!("init bt seed server: {e}"))?;
        let mut ut_metadata_enabled = false;
        if let Some(meta_path) = &req.torrent_meta_cas_path {
            let raw_torrent = read_bounded_regular_file(
                Path::new(meta_path),
                srx_collab::bencode::MAX_BENCODE_METADATA_BYTES,
                "torrent_meta_cas_path",
            )?;
            let raw_info = srx_collab::bencode::extract_bep52_raw_info_dict(&raw_torrent)
                .map_err(|e| format!("extract BEP 52 info dict: {e}"))?;
            raw_server = raw_server
                .with_raw_info_dict(raw_info)
                .map_err(|e| format!("attach ut_metadata info dict: {e}"))?;
            ut_metadata_enabled = true;
        }
        let server = std::sync::Arc::new(raw_server);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind bt seed listener: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("bt seed local_addr: {e}"))?;
        let endpoint_addr_json = match endpoint_extra {
            Some(files_meta) => serde_json::json!({
                "peers": [local_addr.to_string()],
                "info_hash_v2": req.root_digest,
                "files": files_meta,
                "ut_metadata": ut_metadata_enabled,
            })
            .to_string(),
            None => serde_json::json!({
                "peers": [local_addr.to_string()],
                "info_hash_v2": req.root_digest,
                "pieces_root": pieces_root_hex,
                "ut_metadata": ut_metadata_enabled,
            })
            .to_string(),
        };
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let max_peers = if req.oneshot { 1 } else { 64 };
        let mut serve_handle = tokio::spawn({
            let s = std::sync::Arc::clone(&server);
            async move {
                s.serve_listener(
                    listener,
                    srx_collab::bt::BtSeedConfig {
                        max_peers,
                        ..srx_collab::bt::BtSeedConfig::default()
                    },
                    shutdown_rx,
                )
                .await
            }
        });
        let resp = BlobSeedResponse {
            root_digest: req.root_digest,
            iroh_blake3: req.iroh_blake3,
            pid: std::process::id(),
            endpoint_addr_json,
            trace_ctx_hex: extract_trace_ctx_hex(&env.ext_bytes),
            stats: None,
        };
        let resp_body = serde_json::to_vec(&resp).map_err(|e| format!("encode seed resp: {e}"))?;
        emit_frame(
            &mut next_tx_seq,
            FrameFlags::RESPONSE,
            CMD_BLOB_WORKER_SEED,
            &env.ext_bytes,
            resp_body,
        )?;

        let mut stdin_task = tokio::task::spawn_blocking(move || {
            let mut stdin = io::stdin().lock();
            read_worker_frame(&mut stdin, &mut rx_tracker)
        });
        let idle = Duration::from_secs(u64::from(req.idle_timeout_s.min(300)));
        let mut unload_ext: Option<Vec<u8>> = None;
        let mut serve_done = false;
        tokio::select! {
            stdin_res = &mut stdin_task => {
                if let Ok(Ok(Some(unload_env))) = stdin_res
                    && unload_env.kind == CMD_BLOB_WORKER_SOFT_UNLOAD
                {
                    unload_ext = Some(unload_env.ext_bytes);
                }
            }
            _ = tokio::time::sleep(idle) => {}
            _ = &mut serve_handle => {
                serve_done = true;
            }
        }
        let _ = shutdown_tx.send(true);
        if !serve_done {
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut serve_handle).await;
        }
        if let Some(ext) = unload_ext {
            let progress = BlobWorkerProgress {
                transfer_id: [0u8; 16],
                state: BlobStageState::Stopped,
                bytes_done: 0,
                total_bytes: 0,
                peers: 0,
            };
            let body =
                serde_json::to_vec(&progress).map_err(|e| format!("encode progress: {e}"))?;
            emit_frame(
                &mut next_tx_seq,
                FrameFlags::empty(),
                CMD_BLOB_WORKER_PROGRESS,
                &ext,
                body,
            )?;
        }
        return Ok(());
    }
    if env.kind != CMD_BLOB_WORKER_FETCH {
        return Err(format!(
            "bt-public mode supports FETCH, SEED, and SOFT_UNLOAD only (got {:#06x})",
            env.kind
        ));
    }
    let req: BlobWorkerFetchRequest = serde_json::from_slice(&env.body_bytes)
        .map_err(|e| format!("decode BlobWorkerFetchRequest: {e}"))?;
    let hint: BtWorkerPeerHint = serde_json::from_str(&req.peer_addr_json)
        .map_err(|e| format!("decode BtWorkerPeerHint: {e}"))?;
    if hint.allow_loopback_for_tests
        && !(cfg!(debug_assertions)
            && std::env::var("SRX_BLOB_BT_ALLOW_LOOPBACK").as_deref() == Ok("1"))
    {
        return Err("loopback peer override rejected in bt-public mode".to_owned());
    }
    let root = decode_hex_32(&req.manifest.digests.btmh_sha256)?;
    let cfg = srx_collab::bt::BtSessionConfig {
        private: req.manifest.private,
        ssrf_policy: srx_sandbox::SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: hint.allow_loopback_for_tests,
        udp_trackers_enabled: !req.manifest.private,
        seed_after: hint.seed_after,
        ..srx_collab::bt::BtSessionConfig::default()
    };

    let mut all_peers = hint.peers.clone();
    let mut extra_ssrf_blocks = 0u64;
    let mut sanitized_trackers = Vec::new();
    for tracker_url in &hint.trackers {
        match srx_collab::bt::announce_tracker_checked(
            tracker_url,
            root,
            *b"-SRX001-000000000000",
            6881,
            req.manifest.total_bytes,
            &cfg,
        )
        .await
        {
            Ok(ann) => {
                sanitized_trackers.push(ann.sanitized_url);
                extra_ssrf_blocks = extra_ssrf_blocks.saturating_add(ann.ssrf_peers_blocked);
                for peer in ann.peers {
                    if !all_peers.contains(&peer) {
                        all_peers.push(peer);
                    }
                }
            }
            Err(_) => {
                extra_ssrf_blocks = extra_ssrf_blocks.saturating_add(1);
                sanitized_trackers.push(srx_collab::sanitize_url_for_audit(tracker_url));
            }
        }
    }

    let mut report_manifest = req.manifest.clone();
    let (bytes_downloaded, staged_files, mut audit) = if req.fetch_metadata_via_ut_metadata {
        let meta_outcome = srx_collab::bt::fetch_bep52_metadata_from_peers(root, &all_peers, &cfg)
            .await
            .map_err(|e| format!("bt ut_metadata fetch failed: {e}"))?;
        if meta_outcome.parsed.private {
            return Err("ut_metadata returned private torrent for public bare magnet".to_owned());
        }
        let max_bytes = req
            .max_fetch_bytes
            .unwrap_or(DEFAULT_WORKER_MAX_FETCH_BYTES);
        if meta_outcome.parsed.total_bytes == 0 || meta_outcome.parsed.total_bytes > max_bytes {
            return Err(format!(
                "ut_metadata total_bytes {} outside 1..={max_bytes}",
                meta_outcome.parsed.total_bytes
            ));
        }
        if req.manifest.total_bytes > 0
            && meta_outcome.parsed.total_bytes != req.manifest.total_bytes
        {
            return Err(format!(
                "ut_metadata total_bytes mismatch ({} != {})",
                meta_outcome.parsed.total_bytes, req.manifest.total_bytes
            ));
        }
        let meta_out_path = staging_dir.join(".ut_metadata.bencode");
        write_new_private_file(
            &meta_out_path,
            &meta_outcome.raw_info,
            "ut_metadata staging",
        )?;
        let specs: Vec<srx_collab::bt::BtTorrentFileSpec> = meta_outcome
            .parsed
            .files
            .iter()
            .map(|f| srx_collab::bt::BtTorrentFileSpec {
                rel_path: f.rel_path.clone(),
                byte_len: f.byte_len,
                pieces_root: f.pieces_root,
                piece_hashes: Vec::new(),
            })
            .collect();
        let mut outcome = srx_collab::bt::BtLeechClient::fetch_torrent_files_to_staging_dir(
            root,
            meta_outcome.parsed.piece_length,
            &specs,
            &all_peers,
            staging_dir,
            &cfg,
        )
        .await
        .map_err(|e| format!("bt ut_metadata multi-file fetch failed: {e}"))?;
        extra_ssrf_blocks = extra_ssrf_blocks.saturating_add(meta_outcome.ssrf_blocks);
        outcome.audit.byzantine_pieces_dropped = outcome
            .audit
            .byzantine_pieces_dropped
            .saturating_add(meta_outcome.byzantine_metadata_drops);
        let root_hex = hex_lower(&root);
        let file_count = u32::try_from(meta_outcome.parsed.files.len())
            .map_err(|_| "ut_metadata file count overflow".to_owned())?;
        report_manifest.name = meta_outcome.parsed.name;
        report_manifest.private = false;
        report_manifest.total_bytes = meta_outcome.parsed.total_bytes;
        report_manifest.piece_length = meta_outcome.parsed.piece_length;
        report_manifest.file_count = file_count;
        report_manifest.digests.btmh_sha256 = root_hex.clone();
        report_manifest.digests.iroh_blake3 = root_hex;
        let report_files = outcome
            .files
            .into_iter()
            .map(|sf| StagedBlobFile {
                file_idx: sf.file_idx,
                rel_path: sf.rel_path,
                byte_len: sf.byte_len,
                staging_slot: sf.staging_slot.to_string_lossy().into_owned(),
            })
            .collect();
        (outcome.bytes_downloaded, report_files, outcome.audit)
    } else if !hint.files.is_empty() {
        if hint.files.len() != req.manifest.file_count as usize {
            return Err(format!(
                "file hint count mismatch: expected {}, got {}",
                req.manifest.file_count,
                hint.files.len()
            ));
        }
        let total_hint_bytes = hint
            .files
            .iter()
            .try_fold(0u64, |acc, f| acc.checked_add(f.byte_len))
            .ok_or_else(|| "file hint total_bytes overflow".to_owned())?;
        if total_hint_bytes != req.manifest.total_bytes {
            return Err(format!(
                "file hint byte sum mismatch: expected {}, got {total_hint_bytes}",
                req.manifest.total_bytes
            ));
        }
        let mut specs = Vec::with_capacity(hint.files.len());
        for f in &hint.files {
            let pieces_root = match f.pieces_root_hex.as_deref() {
                Some(h) => Some(decode_hex_32(h)?),
                None => None,
            };
            let mut f_hashes = Vec::with_capacity(f.piece_hashes_hex.len());
            for h in &f.piece_hashes_hex {
                f_hashes.push(decode_hex_32(h)?);
            }
            specs.push(srx_collab::bt::BtTorrentFileSpec {
                rel_path: f.rel_path.clone(),
                byte_len: f.byte_len,
                pieces_root,
                piece_hashes: f_hashes,
            });
        }
        let outcome = srx_collab::bt::BtLeechClient::fetch_torrent_files_to_staging_dir(
            root,
            req.manifest.piece_length,
            &specs,
            &all_peers,
            staging_dir,
            &cfg,
        )
        .await
        .map_err(|e| format!("bt multi-file fetch failed: {e}"))?;
        let report_files = outcome
            .files
            .into_iter()
            .map(|sf| StagedBlobFile {
                file_idx: sf.file_idx,
                rel_path: sf.rel_path,
                byte_len: sf.byte_len,
                staging_slot: sf.staging_slot.to_string_lossy().into_owned(),
            })
            .collect();
        (outcome.bytes_downloaded, report_files, outcome.audit)
    } else {
        let mut piece_hashes = Vec::with_capacity(hint.piece_hashes_hex.len());
        for h in &hint.piece_hashes_hex {
            piece_hashes.push(decode_hex_32(h)?);
        }
        let slot_path = staging_dir.join("0.part");
        let mut extra_byzantine_drops = 0u64;
        if piece_hashes.is_empty() && req.manifest.total_bytes > 0 {
            let layer_outcome = srx_collab::bt::fetch_bep52_piece_layer_from_peers(
                root,
                req.manifest.total_bytes,
                req.manifest.piece_length,
                &all_peers,
                &cfg,
            )
            .await
            .map_err(|e| format!("bt piece-layer fetch failed: {e}"))?;
            extra_ssrf_blocks = extra_ssrf_blocks.saturating_add(layer_outcome.ssrf_blocks);
            extra_byzantine_drops =
                extra_byzantine_drops.saturating_add(layer_outcome.byzantine_hash_drops);
            piece_hashes = layer_outcome.piece_hashes;
        }
        let mut outcome = srx_collab::bt::BtLeechClient::fetch_file_to_staging_slot(
            root,
            &piece_hashes,
            req.manifest.total_bytes,
            req.manifest.piece_length,
            &all_peers,
            &slot_path,
            &cfg,
        )
        .await
        .map_err(|e| format!("bt fetch failed: {e}"))?;
        outcome.audit.byzantine_pieces_dropped = outcome
            .audit
            .byzantine_pieces_dropped
            .saturating_add(extra_byzantine_drops);
        let report_files = vec![StagedBlobFile {
            file_idx: 0,
            rel_path: req.rel_path,
            byte_len: outcome.bytes_downloaded,
            staging_slot: slot_path.to_string_lossy().into_owned(),
        }];
        (outcome.bytes_downloaded, report_files, outcome.audit)
    };

    audit.ssrf_tracker_blocks = audit.ssrf_tracker_blocks.saturating_add(extra_ssrf_blocks);
    audit.tracker_hosts_sanitized.extend(sanitized_trackers);

    let progress = BlobWorkerProgress {
        transfer_id: req.transfer_id,
        state: BlobStageState::Staged,
        bytes_done: bytes_downloaded,
        total_bytes: report_manifest.total_bytes,
        peers: all_peers.len() as u32,
    };
    let p_body = serde_json::to_vec(&progress).map_err(|e| format!("encode progress: {e}"))?;
    emit_frame(
        &mut next_tx_seq,
        FrameFlags::empty(),
        CMD_BLOB_WORKER_PROGRESS,
        &env.ext_bytes,
        p_body,
    )?;

    let report = StagedBlobReport {
        transfer_id: req.transfer_id,
        manifest: report_manifest,
        staging_dir: staging_dir.to_string_lossy().into_owned(),
        files: staged_files,
        audit,
    };
    let r_body = serde_json::to_vec(&report).map_err(|e| format!("encode report: {e}"))?;
    emit_frame(
        &mut next_tx_seq,
        FrameFlags::RESPONSE,
        CMD_BLOB_WORKER_FETCH,
        &env.ext_bytes,
        r_body,
    )
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::from(2);
        }
    };

    if cli.mode == "bt-public" {
        #[cfg(not(feature = "blob-bt"))]
        {
            let err = BlobError::V2WirePeersUnsupported;
            let encoded =
                serde_json::to_string(&err).unwrap_or_else(|_| "v2_wire_peers_unsupported".into());
            eprintln!("ERROR: {encoded}");
            return ExitCode::from(3);
        }
        #[cfg(feature = "blob-bt")]
        {
            if let Err(err) = run_bt_worker_pipe_loop(&cli.staging_dir).await {
                eprintln!("ERROR: {err}");
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
    }
    if cli.mode != "iroh-private" {
        eprintln!("ERROR: unsupported mode '{}'", sanitize_cli_arg(&cli.mode));
        return ExitCode::from(2);
    }

    if let Some(_hex) = cli.seed_oneshot {
        let node = match IrohBlobNode::start(&cli.cas_dir).await {
            Ok(n) => n,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return ExitCode::FAILURE;
            }
        };
        let wait = Duration::from_secs(cli.idle_timeout_s.min(300));
        let _ = tokio::time::timeout(wait, tokio::signal::ctrl_c()).await;
        let _ = node.shutdown().await;
        return ExitCode::SUCCESS;
    }

    if let Err(err) = run_worker_pipe_loop(&cli.staging_dir).await {
        eprintln!("ERROR: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(all(test, feature = "blob-bt"))]
mod tests {
    use super::*;

    #[test]
    fn private_file_write_and_bounded_read_reject_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-collab-blob-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let target = dir.join("blob.bin");
        if let Err(e) = write_new_private_file(&target, b"hello", "blob") {
            panic!("write failed: {e}");
        }
        assert_eq!(
            read_bounded_regular_file(&target, 16, "blob").ok(),
            Some(b"hello".to_vec())
        );
        assert!(read_bounded_regular_file(&target, 2, "blob").is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.bin");
            if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
                panic!("symlink failed: {e}");
            }
            assert!(read_bounded_regular_file(&link, 16, "blob").is_err());

            let link_dir = dir.join("link-dir");
            if let Err(e) = std::os::unix::fs::symlink(&dir, &link_dir) {
                panic!("symlink dir failed: {e}");
            }
            assert!(write_new_private_file(&link_dir.join("new.bin"), b"x", "blob").is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
