#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Lazy, sandboxed `srx-blob` worker binary (`ADR-0016`, `required-features = ["blob-iroh"]`).
//!
//! Keeps `rustls` and `iroh` completely out of `srxd`. Supports `--mode iroh-private`
//! (authenticated `iroh-blobs` transfers over framed `WorkerPipe` IPC) and fails closed
//! on `--mode bt-public` until Phase 5 `--features blob-bt` ships a compliant peer-wire engine.

use iroh::EndpointAddr;
use srx_collab::iroh::{HaveBlobAdvertisement, HaveBlobInventory, IrohBlobNode};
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
const MAX_CLI_DIR_BYTES: usize = 4_096;
const MAX_ANCHOR_CAS_SCAN_ENTRIES: usize = srx_collab::iroh::MAX_HAVE_BLOB_INVENTORY * 4;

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
        || raw.len() > MAX_CLI_DIR_BYTES
        || raw.starts_with('-')
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_cli_char(c))
    {
        return Err(format!("invalid {flag} directory path"));
    }
    Ok(path.to_path_buf())
}

fn validate_distinct_non_symlink_dirs(cas_dir: &Path, staging_dir: &Path) -> Result<(), String> {
    let cas_meta =
        std::fs::symlink_metadata(cas_dir).map_err(|e| format!("stat --cas-dir: {e}"))?;
    if cas_meta.file_type().is_symlink() || !cas_meta.file_type().is_dir() {
        return Err("--cas-dir must be a regular non-symlink directory".to_owned());
    }
    match std::fs::symlink_metadata(staging_dir) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.file_type().is_dir() {
                return Err("--staging-dir must be a regular non-symlink directory".to_owned());
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            std::fs::create_dir_all(staging_dir)
                .map_err(|err| format!("create --staging-dir: {err}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(staging_dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|err| format!("chmod --staging-dir 0700: {err}"))?;
            }
            let post = std::fs::symlink_metadata(staging_dir)
                .map_err(|err| format!("stat --staging-dir: {err}"))?;
            if post.file_type().is_symlink() || !post.file_type().is_dir() {
                return Err("--staging-dir must be a regular non-symlink directory".to_owned());
            }
        }
        Err(e) => return Err(format!("stat --staging-dir: {e}")),
    }
    let canon_cas =
        std::fs::canonicalize(cas_dir).map_err(|e| format!("canonicalize --cas-dir: {e}"))?;
    let canon_staging = std::fs::canonicalize(staging_dir)
        .map_err(|e| format!("canonicalize --staging-dir: {e}"))?;
    if canon_staging == canon_cas || canon_staging.starts_with(&canon_cas) {
        return Err("--staging-dir must not equal or reside inside --cas-dir".to_owned());
    }
    Ok(())
}

struct BlobCli {
    mode: String,
    staging_dir: PathBuf,
    cas_dir: PathBuf,
    seed_oneshot: Option<String>,
    anchor: bool,
    idle_timeout_s: Option<u64>,
    allowed_peers: Vec<[u8; 32]>,
}

fn print_help() {
    println!("srx-blob - Isolated content-verified blob worker");
    println!();
    println!("USAGE:");
    println!(
        "  srx-blob --mode iroh-private --staging-dir <path> --cas-dir <path> [--seed-oneshot <hex> | --anchor] [--allow-peer <hex>...] [--idle-timeout-s <secs>]"
    );
    println!("  srx-blob --help");
    println!("  srx-blob --version");
}

fn parse_lower_hex_32(raw: &str, flag: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64
        || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || !raw.bytes().any(|b| b != b'0')
    {
        return Err(format!(
            "invalid {flag} digest: expected 64-char non-zero lowercase hex"
        ));
    }
    decode_hex_32(raw)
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
    let mut anchor = false;
    let mut idle_timeout_s: Option<u64> = None;
    let mut allowed_peers: Vec<[u8; 32]> = Vec::new();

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
                let _ = parse_lower_hex_32(val, "--seed-oneshot")?;
                seed_oneshot = Some(val.clone());
                i += 2;
            }
            "--anchor" => {
                anchor = true;
                i += 1;
            }
            "--allow-peer" => {
                let val = args.get(i + 1).ok_or("missing value for --allow-peer")?;
                if allowed_peers.len() >= srx_collab::MAX_HAVE_BLOB_PEERS {
                    return Err(format!(
                        "--allow-peer count exceeds {}",
                        srx_collab::MAX_HAVE_BLOB_PEERS
                    ));
                }
                let peer = parse_lower_hex_32(val, "--allow-peer")?;
                if !allowed_peers.contains(&peer) {
                    allowed_peers.push(peer);
                }
                i += 2;
            }
            "--idle-timeout-s" => {
                let val = args
                    .get(i + 1)
                    .ok_or("missing value for --idle-timeout-s")?;
                let parsed: u64 = val
                    .parse()
                    .map_err(|_| format!("invalid --idle-timeout-s '{}'", sanitize_cli_arg(val)))?;
                if parsed == 0 || parsed > MAX_IDLE_TIMEOUT_SECS {
                    return Err(format!(
                        "--idle-timeout-s must be 1..={MAX_IDLE_TIMEOUT_SECS}"
                    ));
                }
                idle_timeout_s = Some(parsed);
                i += 2;
            }
            other => return Err(format!("unknown flag '{}'", sanitize_cli_arg(other))),
        }
    }
    if anchor && seed_oneshot.is_some() {
        return Err("--anchor and --seed-oneshot are mutually exclusive".to_owned());
    }
    if (anchor || seed_oneshot.is_some()) && mode != "iroh-private" {
        return Err("--anchor and --seed-oneshot require --mode iroh-private".to_owned());
    }
    let staging_dir = staging_dir.ok_or("missing required --staging-dir")?;
    let cas_dir = cas_dir.ok_or("missing required --cas-dir")?;
    Ok(Some(BlobCli {
        mode,
        staging_dir,
        cas_dir,
        seed_oneshot,
        anchor,
        idle_timeout_s,
        allowed_peers,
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

const MAX_IROH_BUNDLE_INDEX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IrohBundleFileEntry {
    file_idx: u32,
    rel_path: String,
    byte_len: u64,
    blake3_hex: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IrohBundleIndex {
    schema_version: u32,
    manifest_root: String,
    files: Vec<IrohBundleFileEntry>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IrohMultiFilePeerHint {
    endpoint_addr: EndpointAddr,
    bundle_index_blake3: String,
    #[serde(default)]
    #[allow(dead_code)]
    torrent_meta_blake3: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    file_count: Option<u32>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IrohRoomDiscoveryHint {
    room_peers: Vec<EndpointAddr>,
}

fn validate_room_peers(room_peers: &[EndpointAddr]) -> Result<(), String> {
    if room_peers.is_empty() {
        return Err("room_peers discovery list must not be empty".to_owned());
    }
    if room_peers.len() > srx_proto::MAX_HAVE_BLOB_CANDIDATE_PEERS {
        return Err(format!(
            "room_peers count {} exceeds {}",
            room_peers.len(),
            srx_proto::MAX_HAVE_BLOB_CANDIDATE_PEERS
        ));
    }
    Ok(())
}

async fn handle_worker_fetch(
    req: BlobWorkerFetchRequest,
    ext_bytes: &[u8],
    next_tx_seq: &mut u64,
) -> Result<(), String> {
    let staging_dir = PathBuf::from(&req.staging_dir);
    let iroh_store_dir = staging_dir.join(".iroh-fetch");

    let (bytes_written, staged_files) = if req.manifest.file_count > 1 {
        if req.manifest.file_count > srx_proto::MAX_BLOB_FILE_COUNT {
            return Err(format!(
                "manifest file_count {} exceeds {}",
                req.manifest.file_count,
                srx_proto::MAX_BLOB_FILE_COUNT
            ));
        }
        let direct_hint = serde_json::from_str::<IrohMultiFilePeerHint>(&req.peer_addr_json).ok();
        let room_hint = if direct_hint.is_none() {
            let parsed: IrohRoomDiscoveryHint = serde_json::from_str(&req.peer_addr_json)
                .map_err(|e| format!("parse IrohMultiFilePeerHint or room_peers JSON: {e}"))?;
            validate_room_peers(&parsed.room_peers)?;
            Some(parsed)
        } else {
            None
        };
        let expected_empty_b3 = hex_lower(blake3::hash(&[]).as_bytes());
        let node = IrohBlobNode::start(&iroh_store_dir)
            .await
            .map_err(|e| format!("start iroh fetch node: {e}"))?;
        let fetch_res = async {
            let (peer_addr, index_hash) = if let Some(hint) = direct_hint {
                let idx_h = decode_hex_32(&hint.bundle_index_blake3)?;
                (hint.endpoint_addr, idx_h)
            } else if let Some(rh) = room_hint {
                let manifest_root = decode_hex_32(&req.manifest.digests.btmh_sha256)?;
                let (peer, reply) = node
                    .discover_blob_peer(&rh.room_peers, manifest_root)
                    .await
                    .map_err(|e| format!("have_blob room discovery failed: {e}"))?
                    .ok_or_else(|| {
                        "no room peer advertised requested multi-file root".to_owned()
                    })?;
                if reply.total_bytes != req.manifest.total_bytes {
                    return Err(format!(
                        "have_blob total_bytes mismatch ({} != {})",
                        reply.total_bytes, req.manifest.total_bytes
                    ));
                }
                if let Some(fc) = reply.file_count
                    && fc != req.manifest.file_count
                {
                    return Err(format!(
                        "have_blob file_count mismatch ({fc} != {})",
                        req.manifest.file_count
                    ));
                }
                let idx_h = reply.bundle_index_blake3.ok_or_else(|| {
                    "have_blob multi-file reply missing bundle_index_blake3".to_owned()
                })?;
                (peer, idx_h)
            } else {
                return Err("missing peer hint for multi-file iroh fetch".to_owned());
            };
            let index_slot = iroh_store_dir.join("bundle-index.json");
            let _ = node
                .fetch_to_staging_slot(index_hash, peer_addr.clone(), &index_slot)
                .await
                .map_err(|e| format!("iroh fetch bundle index: {e}"))?;
            let index_raw = read_bounded_regular_file(
                &index_slot,
                MAX_IROH_BUNDLE_INDEX_BYTES,
                "bundle-index.json",
            )?;
            let index: IrohBundleIndex = serde_json::from_slice(&index_raw)
                .map_err(|e| format!("decode IrohBundleIndex: {e}"))?;
            if index.schema_version != 1
                || index.manifest_root != req.manifest.digests.btmh_sha256
                || index.files.len() != req.manifest.file_count as usize
            {
                return Err("iroh bundle index header mismatch".to_owned());
            }
            let mut total = 0u64;
            for (idx, entry) in index.files.iter().enumerate() {
                if entry.file_idx != idx as u32 {
                    return Err("iroh bundle index non-contiguous file_idx".to_owned());
                }
                let _ = srx_collab::bencode::validate_torrent_rel_path(&entry.rel_path)
                    .map_err(|e| format!("invalid bundle rel_path: {e}"))?;
                let _ = decode_hex_32(&entry.blake3_hex)?;
                total = total
                    .checked_add(entry.byte_len)
                    .ok_or_else(|| "iroh bundle total_bytes overflow".to_owned())?;
            }
            if total != req.manifest.total_bytes {
                return Err(format!(
                    "iroh bundle total_bytes mismatch ({total} != {})",
                    req.manifest.total_bytes
                ));
            }
            if let Some(meta_b3_hex) = &req.manifest.torrent_meta_blake3 {
                let meta_hash = decode_hex_32(meta_b3_hex)?;
                let meta_slot = staging_dir.join(".torrent_meta.bencode");
                let written = node
                    .fetch_to_staging_slot(meta_hash, peer_addr.clone(), &meta_slot)
                    .await
                    .map_err(|e| format!("iroh fetch companion torrent meta: {e}"))?;
                if written == 0 || written > srx_collab::bencode::MAX_BENCODE_METADATA_BYTES as u64
                {
                    return Err("companion torrent meta size out of bounds".to_owned());
                }
            }
            let mut out_files = Vec::with_capacity(index.files.len());
            for (idx, entry) in index.files.iter().enumerate() {
                let slot_path = staging_dir.join(format!("{idx}.part"));
                if entry.byte_len == 0 {
                    if entry.blake3_hex != expected_empty_b3 {
                        return Err("empty bundle entry has non-empty BLAKE3 digest".to_owned());
                    }
                    write_new_private_file(&slot_path, &[], "empty staging slot")?;
                } else {
                    let f_hash = decode_hex_32(&entry.blake3_hex)?;
                    let written = node
                        .fetch_to_staging_slot(f_hash, peer_addr.clone(), &slot_path)
                        .await
                        .map_err(|e| format!("iroh fetch file {idx}: {e}"))?;
                    if written != entry.byte_len {
                        return Err(format!(
                            "iroh file {idx} length mismatch ({written} != {})",
                            entry.byte_len
                        ));
                    }
                }
                out_files.push(StagedBlobFile {
                    file_idx: entry.file_idx,
                    rel_path: entry.rel_path.clone(),
                    byte_len: entry.byte_len,
                    staging_slot: slot_path.to_string_lossy().into_owned(),
                });
            }
            Ok::<(u64, Vec<StagedBlobFile>), String>((total, out_files))
        }
        .await;
        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&iroh_store_dir);
        fetch_res?
    } else {
        let direct_addr = serde_json::from_str::<EndpointAddr>(&req.peer_addr_json).ok();
        let room_hint = if direct_addr.is_none() {
            let parsed: IrohRoomDiscoveryHint = serde_json::from_str(&req.peer_addr_json)
                .map_err(|e| format!("parse EndpointAddr or room_peers JSON: {e}"))?;
            validate_room_peers(&parsed.room_peers)?;
            Some(parsed)
        } else {
            None
        };
        let hash = decode_hex_32(&req.manifest.digests.iroh_blake3)?;
        let slot_path = staging_dir.join("0.part");

        let node = IrohBlobNode::start(&iroh_store_dir)
            .await
            .map_err(|e| format!("start iroh fetch node: {e}"))?;
        let fetch_res = async {
            let remote_addr = if let Some(addr) = direct_addr {
                addr
            } else if let Some(rh) = room_hint {
                let (peer, reply) = node
                    .discover_blob_peer(&rh.room_peers, hash)
                    .await
                    .map_err(|e| format!("have_blob room discovery failed: {e}"))?
                    .ok_or_else(|| "no room peer advertised requested blob root".to_owned())?;
                if req.manifest.total_bytes != 0 && reply.total_bytes != req.manifest.total_bytes {
                    return Err(format!(
                        "have_blob total_bytes mismatch ({} != {})",
                        reply.total_bytes, req.manifest.total_bytes
                    ));
                }
                peer
            } else {
                return Err("missing peer hint for iroh fetch".to_owned());
            };
            node.fetch_to_staging_slot(hash, remote_addr, &slot_path)
                .await
                .map_err(|e| format!("iroh fetch failed: {e}"))
        }
        .await;
        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&iroh_store_dir);

        let written = fetch_res?;
        (
            written,
            vec![StagedBlobFile {
                file_idx: 0,
                rel_path: req.rel_path,
                byte_len: written,
                staging_slot: slot_path.to_string_lossy().into_owned(),
            }],
        )
    };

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
        files: staged_files,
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
    let inventory = std::sync::Arc::new(HaveBlobInventory::new());
    let node = IrohBlobNode::start_with_have_blob(
        &iroh_store_dir,
        inventory.clone(),
        None,
        iroh::RelayMode::Disabled,
    )
    .await
    .map_err(|e| format!("start iroh seed node: {e}"))?;
    let (reply_b3, endpoint_addr_json) = if !req.files.is_empty() {
        if req.files.len() > srx_proto::MAX_BLOB_FILE_COUNT as usize {
            let _ = node.shutdown().await;
            let _ = std::fs::remove_dir_all(&iroh_store_dir);
            return Err(format!(
                "seed file count {} exceeds {}",
                req.files.len(),
                srx_proto::MAX_BLOB_FILE_COUNT
            ));
        }
        let prep_res = async {
            let empty_b3_hex = hex_lower(blake3::hash(&[]).as_bytes());
            let mut entries = Vec::with_capacity(req.files.len());
            let mut total_bytes = 0u64;
            for (idx, f) in req.files.iter().enumerate() {
                let clean_rel = srx_collab::bencode::validate_torrent_rel_path(&f.rel_path)
                    .map_err(|e| format!("invalid seed rel_path: {e}"))?;
                let cas_path = Path::new(&f.cas_file_path);
                let meta = std::fs::symlink_metadata(cas_path)
                    .map_err(|e| format!("stat seed CAS file: {e}"))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err("seed CAS file must be a regular non-symlink file".to_owned());
                }
                if meta.len() != f.byte_len {
                    return Err(format!(
                        "seed CAS file '{clean_rel}' length mismatch ({} != {})",
                        meta.len(),
                        f.byte_len
                    ));
                }
                total_bytes = total_bytes
                    .checked_add(f.byte_len)
                    .ok_or_else(|| "seed total_bytes overflow".to_owned())?;
                let blake3_hex = if f.byte_len == 0 {
                    empty_b3_hex.clone()
                } else {
                    let h = node
                        .import_file(cas_path)
                        .await
                        .map_err(|e| format!("iroh import CAS file '{clean_rel}': {e}"))?;
                    hex_lower(&h)
                };
                entries.push(IrohBundleFileEntry {
                    file_idx: idx as u32,
                    rel_path: clean_rel,
                    byte_len: f.byte_len,
                    blake3_hex,
                });
            }
            let meta_hash = if let Some(meta_path) = &req.torrent_meta_cas_path {
                Some(
                    node.import_file(Path::new(meta_path))
                        .await
                        .map_err(|e| format!("iroh import companion torrent meta: {e}"))?,
                )
            } else {
                None
            };
            let meta_b3_hex = meta_hash.as_ref().map(|mh| hex_lower(mh));
            let index = IrohBundleIndex {
                schema_version: 1,
                manifest_root: req.root_digest.clone(),
                files: entries,
            };
            let index_bytes =
                serde_json::to_vec(&index).map_err(|e| format!("encode IrohBundleIndex: {e}"))?;
            if index_bytes.len() > MAX_IROH_BUNDLE_INDEX_BYTES {
                return Err("iroh bundle index exceeds 4 MiB cap".to_owned());
            }
            let index_path = iroh_store_dir.join("bundle-index.json");
            write_new_private_file(&index_path, &index_bytes, "bundle-index.json")?;
            let index_hash = node
                .import_file(&index_path)
                .await
                .map_err(|e| format!("iroh import bundle index: {e}"))?;
            let bundle_index_blake3 = hex_lower(&index_hash);
            let root_digest_bytes = decode_hex_32(&req.root_digest)?;
            let adv = HaveBlobAdvertisement {
                root_blake3: root_digest_bytes,
                total_bytes,
                bundle_index_blake3: Some(index_hash),
                torrent_meta_blake3: meta_hash,
                file_count: Some(req.files.len() as u32),
            };
            inventory
                .insert(adv.clone())
                .map_err(|e| format!("register have_blob root: {e}"))?;
            if index_hash != root_digest_bytes {
                let mut idx_adv = adv;
                idx_adv.root_blake3 = index_hash;
                inventory
                    .insert(idx_adv)
                    .map_err(|e| format!("register have_blob index: {e}"))?;
            }
            let addr_json = serde_json::json!({
                "endpoint_addr": node.endpoint_addr(),
                "bundle_index_blake3": bundle_index_blake3,
                "torrent_meta_blake3": meta_b3_hex,
                "file_count": req.files.len() as u32,
            })
            .to_string();
            Ok::<(String, String), String>((bundle_index_blake3, addr_json))
        }
        .await;
        match prep_res {
            Ok(pair) => pair,
            Err(e) => {
                let _ = node.shutdown().await;
                let _ = std::fs::remove_dir_all(&iroh_store_dir);
                return Err(e);
            }
        }
    } else {
        let imported = match node.import_file(Path::new(&req.cas_file_path)).await {
            Ok(h) => h,
            Err(e) => {
                let _ = node.shutdown().await;
                let _ = std::fs::remove_dir_all(&iroh_store_dir);
                return Err(format!("iroh import CAS file: {e}"));
            }
        };
        let imported_hex = hex_lower(&imported);
        if imported_hex != req.iroh_blake3 {
            let _ = node.shutdown().await;
            let _ = std::fs::remove_dir_all(&iroh_store_dir);
            return Err(format!(
                "BLAKE3 mismatch on seed import: expected {}, got {imported_hex}",
                req.iroh_blake3
            ));
        }
        let total_bytes = match std::fs::symlink_metadata(&req.cas_file_path) {
            Ok(m) => m.len(),
            Err(e) => {
                let _ = node.shutdown().await;
                let _ = std::fs::remove_dir_all(&iroh_store_dir);
                return Err(format!("stat seed CAS file: {e}"));
            }
        };
        let adv = HaveBlobAdvertisement {
            root_blake3: imported,
            total_bytes,
            bundle_index_blake3: None,
            torrent_meta_blake3: None,
            file_count: Some(1),
        };
        if let Err(e) = inventory.insert(adv.clone()) {
            let _ = node.shutdown().await;
            let _ = std::fs::remove_dir_all(&iroh_store_dir);
            return Err(format!("register have_blob root: {e}"));
        }
        if let Ok(root_digest_bytes) = decode_hex_32(&req.root_digest)
            && root_digest_bytes != imported
        {
            let mut root_adv = adv;
            root_adv.root_blake3 = root_digest_bytes;
            if let Err(e) = inventory.insert(root_adv) {
                let _ = node.shutdown().await;
                let _ = std::fs::remove_dir_all(&iroh_store_dir);
                return Err(format!("register have_blob manifest root: {e}"));
            }
        }
        let addr_json = serde_json::to_string(&node.endpoint_addr())
            .map_err(|e| format!("serialize EndpointAddr: {e}"))?;
        (imported_hex, addr_json)
    };

    let trace_ctx_hex = extract_trace_ctx_hex(ext_bytes);
    let reply = BlobSeedResponse {
        root_digest: req.root_digest.clone(),
        iroh_blake3: reply_b3,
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
    #[serde(default)]
    resume_checkpoint_path: Option<String>,
    #[serde(default)]
    resume_checkpoint_dir: Option<String>,
}

#[cfg(feature = "blob-bt")]
async fn wait_cancel_rx(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(feature = "blob-bt")]
fn count_resumed_bytes_in_dir(
    checkpoint_dir: &Path,
    expected_info_hash_hex: &str,
    file_count_hint: usize,
    total_bytes_cap: u64,
) -> u64 {
    use subtle::ConstantTimeEq;

    let mut sum = 0u64;
    let max_idx = file_count_hint
        .max(1)
        .min(srx_proto::MAX_BLOB_FILE_COUNT as usize);
    let mut seen_names = std::collections::BTreeSet::new();
    let mut seen_file_indices = std::collections::BTreeSet::new();
    let mut tally = |cp: srx_collab::bt::BtFastResumeCheckpoint| {
        if cp.info_hash_v2_hex.len() == expected_info_hash_hex.len()
            && bool::from(
                cp.info_hash_v2_hex
                    .as_bytes()
                    .ct_eq(expected_info_hash_hex.as_bytes()),
            )
            && seen_file_indices.insert(cp.file_idx)
        {
            let file_done = (cp.completed_pieces.len() as u64)
                .saturating_mul(u64::from(cp.piece_length))
                .min(cp.total_bytes);
            sum = sum.saturating_add(file_done);
        }
    };
    for idx in 0..max_idx {
        let name = format!(".resume-{idx}.json");
        let path = checkpoint_dir.join(&name);
        if let Ok(Some(cp)) = srx_collab::bt::load_fast_resume_checkpoint(&path) {
            tally(cp);
            seen_names.insert(name);
        }
    }
    if let Ok(rd) = std::fs::read_dir(checkpoint_dir) {
        let mut extra_seen = 0usize;
        for entry in rd.flatten() {
            if extra_seen >= srx_proto::MAX_BLOB_FILE_COUNT as usize {
                break;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if !name.starts_with(".resume-")
                || !name.ends_with(".json")
                || seen_names.contains(name)
            {
                continue;
            }
            extra_seen += 1;
            if let Ok(Some(cp)) = srx_collab::bt::load_fast_resume_checkpoint(&entry.path()) {
                tally(cp);
            }
        }
    }
    if total_bytes_cap > 0 {
        sum.min(total_bytes_cap)
    } else {
        sum
    }
}

#[cfg(feature = "blob-bt")]
#[allow(clippy::too_many_arguments)]
fn emit_soft_unload_stopped_frame(
    next_tx_seq: &mut u64,
    transfer_id: [u8; 16],
    bytes_done: u64,
    total_bytes: u64,
    peers: u32,
    unload_ext_rx: &mut tokio::sync::oneshot::Receiver<Vec<u8>>,
    default_ext: &[u8],
) -> Result<(), String> {
    let stop_ext = unload_ext_rx.try_recv().unwrap_or_default();
    let emit_ext = if stop_ext.is_empty() {
        default_ext
    } else {
        &stop_ext
    };
    let progress = BlobWorkerProgress {
        transfer_id,
        state: BlobStageState::Stopped,
        bytes_done,
        total_bytes,
        peers,
    };
    let p_body = serde_json::to_vec(&progress).map_err(|e| format!("encode progress: {e}"))?;
    emit_frame(
        next_tx_seq,
        FrameFlags::empty(),
        CMD_BLOB_WORKER_PROGRESS,
        emit_ext,
        p_body,
    )
}

#[cfg(feature = "blob-bt")]
const DEFAULT_WORKER_MAX_FETCH_BYTES: u64 = 16 * 1024 * 1024 * 1024;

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

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let (unload_ext_tx, mut unload_ext_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    // Listen for cooperative CMD_BLOB_WORKER_SOFT_UNLOAD without cancelling on stdin EOF
    // (existing callers drop stdin immediately after sending CMD_BLOB_WORKER_FETCH).
    let _stdin_task = tokio::task::spawn_blocking(move || {
        let mut stdin = io::stdin().lock();
        loop {
            match read_worker_frame(&mut stdin, &mut rx_tracker) {
                Ok(Some(u_env)) if u_env.kind == CMD_BLOB_WORKER_SOFT_UNLOAD => {
                    let _ = unload_ext_tx.send(u_env.ext_bytes);
                    let _ = cancel_tx.send(true);
                    break;
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
    });

    let mut report_manifest = req.manifest.clone();
    let mut meta_cancel_rx = cancel_rx.clone();
    let (bytes_downloaded, staged_files, mut audit) = if req.fetch_metadata_via_ut_metadata {
        use subtle::ConstantTimeEq;
        let checkpoint_dir = match &hint.resume_checkpoint_dir {
            Some(d) => validate_cli_dir(d, "resume_checkpoint_dir")?,
            None => staging_dir.to_path_buf(),
        };
        let meta_out_path = staging_dir.join(".ut_metadata.bencode");
        let (parsed, pending_raw_info, meta_ssrf_blocks, meta_byzantine_drops) =
            match std::fs::symlink_metadata(&meta_out_path) {
                Ok(_) => {
                    let existing = read_bounded_regular_file(
                        &meta_out_path,
                        srx_collab::bencode::MAX_BENCODE_METADATA_BYTES,
                        "ut_metadata staging",
                    )?;
                    let p = srx_collab::bencode::parse_bep52_info_dict(&existing)
                        .map_err(|e| format!("cached ut_metadata parse failed: {e}"))?;
                    if !bool::from(p.btmh_sha256.ct_eq(&root)) {
                        return Err(
                            "cached .ut_metadata.bencode hash mismatch against target btmh"
                                .to_owned(),
                        );
                    }
                    (p, None, 0u64, 0u64)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let meta_res = tokio::select! {
                        biased;
                        _ = wait_cancel_rx(&mut meta_cancel_rx) => {
                            return emit_soft_unload_stopped_frame(
                                &mut next_tx_seq,
                                req.transfer_id,
                                0,
                                req.manifest.total_bytes,
                                all_peers.len() as u32,
                                &mut unload_ext_rx,
                                &env.ext_bytes,
                            );
                        }
                        res = srx_collab::bt::fetch_bep52_metadata_from_peers(root, &all_peers, &cfg) => res,
                    };
                    let meta_outcome =
                        meta_res.map_err(|err| format!("bt ut_metadata fetch failed: {err}"))?;
                    (
                        meta_outcome.parsed,
                        Some(meta_outcome.raw_info),
                        meta_outcome.ssrf_blocks,
                        meta_outcome.byzantine_metadata_drops,
                    )
                }
                Err(e) => {
                    return Err(format!("stat cached ut_metadata staging: {e}"));
                }
            };
        if parsed.private {
            return Err("ut_metadata returned private torrent for public bare magnet".to_owned());
        }
        let max_bytes = req
            .max_fetch_bytes
            .unwrap_or(DEFAULT_WORKER_MAX_FETCH_BYTES);
        if parsed.total_bytes == 0 || parsed.total_bytes > max_bytes {
            return Err(format!(
                "ut_metadata total_bytes {} outside 1..={max_bytes}",
                parsed.total_bytes
            ));
        }
        if req.manifest.total_bytes > 0 && parsed.total_bytes != req.manifest.total_bytes {
            return Err(format!(
                "ut_metadata total_bytes mismatch ({} != {})",
                parsed.total_bytes, req.manifest.total_bytes
            ));
        }
        if parsed.files.is_empty() || parsed.files.len() > srx_proto::MAX_BLOB_FILE_COUNT as usize {
            return Err(format!(
                "ut_metadata file count {} outside 1..={}",
                parsed.files.len(),
                srx_proto::MAX_BLOB_FILE_COUNT
            ));
        }
        if let Some(raw_info) = pending_raw_info.as_deref() {
            write_new_private_file(&meta_out_path, raw_info, "ut_metadata staging")?;
        }
        let root_hex = hex_lower(&root);
        let specs: Vec<srx_collab::bt::BtTorrentFileSpec> = parsed
            .files
            .iter()
            .map(|f| srx_collab::bt::BtTorrentFileSpec {
                rel_path: f.rel_path.clone(),
                byte_len: f.byte_len,
                pieces_root: f.pieces_root,
                piece_hashes: Vec::new(),
            })
            .collect();
        let fetch_res =
            srx_collab::bt::BtLeechClient::fetch_torrent_files_to_staging_dir_resumable(
                root,
                parsed.piece_length,
                &specs,
                &all_peers,
                staging_dir,
                &cfg,
                srx_collab::bt::BtMultiFileResumeOptions {
                    checkpoint_dir: &checkpoint_dir,
                    cancel: Some(cancel_rx.clone()),
                },
            )
            .await;
        let mut outcome = match fetch_res {
            Ok(o) => o,
            Err(_) if *cancel_rx.borrow() => {
                let bytes_done = count_resumed_bytes_in_dir(
                    &checkpoint_dir,
                    &root_hex,
                    parsed.files.len(),
                    parsed.total_bytes,
                );
                return emit_soft_unload_stopped_frame(
                    &mut next_tx_seq,
                    req.transfer_id,
                    bytes_done,
                    parsed.total_bytes,
                    all_peers.len() as u32,
                    &mut unload_ext_rx,
                    &env.ext_bytes,
                );
            }
            Err(e) => return Err(format!("bt ut_metadata multi-file fetch failed: {e}")),
        };
        extra_ssrf_blocks = extra_ssrf_blocks.saturating_add(meta_ssrf_blocks);
        outcome.audit.byzantine_pieces_dropped = outcome
            .audit
            .byzantine_pieces_dropped
            .saturating_add(meta_byzantine_drops);
        let file_count = u32::try_from(parsed.files.len())
            .map_err(|_| "ut_metadata file count overflow".to_owned())?;
        report_manifest.name = parsed.name;
        report_manifest.private = false;
        report_manifest.total_bytes = parsed.total_bytes;
        report_manifest.piece_length = parsed.piece_length;
        report_manifest.file_count = file_count;
        report_manifest.digests.btmh_sha256 = root_hex.clone();
        report_manifest.digests.iroh_blake3 = root_hex;
        let staged_total = outcome.total_bytes_staged();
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
        (staged_total, report_files, outcome.audit)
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
        let checkpoint_dir = match &hint.resume_checkpoint_dir {
            Some(d) => validate_cli_dir(d, "resume_checkpoint_dir")?,
            None => staging_dir.to_path_buf(),
        };
        let fetch_res =
            srx_collab::bt::BtLeechClient::fetch_torrent_files_to_staging_dir_resumable(
                root,
                req.manifest.piece_length,
                &specs,
                &all_peers,
                staging_dir,
                &cfg,
                srx_collab::bt::BtMultiFileResumeOptions {
                    checkpoint_dir: &checkpoint_dir,
                    cancel: Some(cancel_rx.clone()),
                },
            )
            .await;
        let outcome = match fetch_res {
            Ok(o) => o,
            Err(_) if *cancel_rx.borrow() => {
                let root_hex = hex_lower(&root);
                let bytes_done = count_resumed_bytes_in_dir(
                    &checkpoint_dir,
                    &root_hex,
                    hint.files.len(),
                    req.manifest.total_bytes,
                );
                return emit_soft_unload_stopped_frame(
                    &mut next_tx_seq,
                    req.transfer_id,
                    bytes_done,
                    req.manifest.total_bytes,
                    all_peers.len() as u32,
                    &mut unload_ext_rx,
                    &env.ext_bytes,
                );
            }
            Err(e) => return Err(format!("bt multi-file fetch failed: {e}")),
        };
        let staged_total = outcome.total_bytes_staged();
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
        (staged_total, report_files, outcome.audit)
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
        let checkpoint_path = match &hint.resume_checkpoint_path {
            Some(p) => validate_cli_dir(p, "resume_checkpoint_path")?,
            None => staging_dir.join(".resume-0.json"),
        };
        let fetch_res = srx_collab::bt::BtLeechClient::fetch_file_to_staging_slot_resumable(
            root,
            &piece_hashes,
            req.manifest.total_bytes,
            req.manifest.piece_length,
            &all_peers,
            &slot_path,
            &cfg,
            srx_collab::bt::BtResumeOptions {
                file_idx: 0,
                checkpoint_path: &checkpoint_path,
                cancel: Some(cancel_rx.clone()),
            },
        )
        .await;
        let mut outcome = match fetch_res {
            Ok(o) => o,
            Err(_) if *cancel_rx.borrow() => {
                let done_pieces = srx_collab::bt::load_fast_resume_checkpoint(&checkpoint_path)
                    .ok()
                    .flatten()
                    .map(|cp| cp.completed_pieces.len() as u64)
                    .unwrap_or(0);
                let bytes_done = done_pieces
                    .saturating_mul(u64::from(req.manifest.piece_length))
                    .min(req.manifest.total_bytes);
                return emit_soft_unload_stopped_frame(
                    &mut next_tx_seq,
                    req.transfer_id,
                    bytes_done,
                    req.manifest.total_bytes,
                    all_peers.len() as u32,
                    &mut unload_ext_rx,
                    &env.ext_bytes,
                );
            }
            Err(e) => return Err(format!("bt fetch failed: {e}")),
        };
        outcome.audit.byzantine_pieces_dropped = outcome
            .audit
            .byzantine_pieces_dropped
            .saturating_add(extra_byzantine_drops);
        let staged_total = outcome.total_bytes_staged();
        let report_files = vec![StagedBlobFile {
            file_idx: 0,
            rel_path: req.rel_path,
            byte_len: staged_total,
            staging_slot: slot_path.to_string_lossy().into_owned(),
        }];
        (staged_total, report_files, outcome.audit)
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

async fn wait_for_shutdown_signal(timeout_secs: Option<u64>) {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let term_fut = async {
            if let Some(ref mut s) = sigterm {
                let _ = s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        if let Some(secs) = timeout_secs {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term_fut => {}
                _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
            }
        } else {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term_fut => {}
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Some(secs) = timeout_secs {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

fn cli_allowlist(allowed_peers: &[[u8; 32]]) -> Option<std::collections::BTreeSet<[u8; 32]>> {
    if allowed_peers.is_empty() {
        None
    } else {
        Some(allowed_peers.iter().copied().collect())
    }
}

fn emit_readiness_json(val: &serde_json::Value) -> Result<(), String> {
    let line = serde_json::to_string(val).map_err(|e| format!("encode readiness json: {e}"))?;
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(line.as_bytes())
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("write readiness line: {e}"))
}

async fn run_seed_oneshot_mode(cli: &BlobCli, target_hex: &str) -> Result<(), String> {
    validate_distinct_non_symlink_dirs(&cli.cas_dir, &cli.staging_dir)?;
    let expected = parse_lower_hex_32(target_hex, "--seed-oneshot")?;
    let blob_path = cli.cas_dir.join(target_hex);
    let meta = std::fs::symlink_metadata(&blob_path)
        .map_err(|e| format!("stat seed-oneshot CAS blob: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("seed-oneshot CAS blob must be a regular non-symlink file".to_owned());
    }
    let total_bytes = meta.len();

    let iroh_store_dir = cli.staging_dir.join(".iroh-oneshot");
    let inventory = std::sync::Arc::new(HaveBlobInventory::new());
    let node = IrohBlobNode::start_with_have_blob(
        &iroh_store_dir,
        inventory.clone(),
        cli_allowlist(&cli.allowed_peers),
        iroh::RelayMode::Disabled,
    )
    .await
    .map_err(|e| format!("start iroh seed-oneshot node: {e}"))?;

    let prep_res = async {
        let imported = node
            .import_file(&blob_path)
            .await
            .map_err(|e| format!("import CAS blob: {e}"))?;
        if imported != expected {
            return Err(format!(
                "BLAKE3 mismatch on seed-oneshot import: expected {target_hex}, got {}",
                hex_lower(&imported)
            ));
        }
        inventory
            .insert(HaveBlobAdvertisement {
                root_blake3: imported,
                total_bytes,
                bundle_index_blake3: None,
                torrent_meta_blake3: None,
                file_count: Some(1),
            })
            .map_err(|e| format!("register have_blob root: {e}"))?;
        let ready = serde_json::json!({
            "mode": "seed-oneshot",
            "root_blake3": target_hex,
            "total_bytes": total_bytes,
            "endpoint_addr": node.endpoint_addr(),
        });
        emit_readiness_json(&ready)
    }
    .await;

    if let Err(e) = prep_res {
        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&iroh_store_dir);
        return Err(e);
    }

    let timeout_secs = cli.idle_timeout_s.unwrap_or(300).min(MAX_IDLE_TIMEOUT_SECS);
    wait_for_shutdown_signal(Some(timeout_secs)).await;
    let _ = node.shutdown().await;
    let _ = std::fs::remove_dir_all(&iroh_store_dir);
    Ok(())
}

async fn run_anchor_mode(cli: &BlobCli) -> Result<(), String> {
    validate_distinct_non_symlink_dirs(&cli.cas_dir, &cli.staging_dir)?;
    let mut candidates: Vec<(String, [u8; 32], PathBuf, u64)> = Vec::new();
    let entries = std::fs::read_dir(&cli.cas_dir).map_err(|e| format!("read --cas-dir: {e}"))?;
    for entry_res in entries.take(MAX_ANCHOR_CAS_SCAN_ENTRIES) {
        let entry = entry_res.map_err(|e| format!("read --cas-dir entry: {e}"))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(digest) = parse_lower_hex_32(name_str, "cas entry") else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        candidates.push((name_str.to_owned(), digest, path, meta.len()));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates.truncate(srx_collab::iroh::MAX_HAVE_BLOB_INVENTORY);

    let iroh_store_dir = cli.staging_dir.join(".iroh-anchor");
    let inventory = std::sync::Arc::new(HaveBlobInventory::new());
    let node = IrohBlobNode::start_with_have_blob(
        &iroh_store_dir,
        inventory.clone(),
        cli_allowlist(&cli.allowed_peers),
        iroh::RelayMode::Disabled,
    )
    .await
    .map_err(|e| format!("start iroh anchor node: {e}"))?;

    let prep_res = async {
        let mut roots = Vec::with_capacity(candidates.len());
        for (name_hex, expected, path, total_bytes) in candidates {
            let imported = node
                .import_file(&path)
                .await
                .map_err(|e| format!("anchor import {name_hex}: {e}"))?;
            if imported != expected {
                return Err(format!(
                    "BLAKE3 mismatch on anchor import: expected {name_hex}, got {}",
                    hex_lower(&imported)
                ));
            }
            inventory
                .insert(HaveBlobAdvertisement {
                    root_blake3: imported,
                    total_bytes,
                    bundle_index_blake3: None,
                    torrent_meta_blake3: None,
                    file_count: Some(1),
                })
                .map_err(|e| format!("register anchor root {name_hex}: {e}"))?;
            roots.push(name_hex);
        }
        let ready = serde_json::json!({
            "mode": "anchor",
            "seeded_count": roots.len(),
            "roots": roots,
            "endpoint_addr": node.endpoint_addr(),
        });
        emit_readiness_json(&ready)
    }
    .await;

    if let Err(e) = prep_res {
        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&iroh_store_dir);
        return Err(e);
    }

    wait_for_shutdown_signal(cli.idle_timeout_s).await;
    let _ = node.shutdown().await;
    let _ = std::fs::remove_dir_all(&iroh_store_dir);
    Ok(())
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

    if cli.anchor {
        if let Err(err) = run_anchor_mode(&cli).await {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    if let Some(ref target_hex) = cli.seed_oneshot {
        if let Err(err) = run_seed_oneshot_mode(&cli, target_hex).await {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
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
