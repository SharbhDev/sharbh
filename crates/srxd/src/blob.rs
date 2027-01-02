#![forbid(unsafe_code)]

//! `srxd` blob supervision runtime, exit-before-verify promotion, pre-flight quota/fit checks,
//! independent worker crash quarantine, egress-tightening aborts, and ClientPlane RPC handlers
//! (`ADR-0016`, `design/blobs.md`).

use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use srx_kernel::collab::bencode::{
    Bep52FileEntry, Bep52TorrentHints, MAX_BENCODE_METADATA_BYTES, MAX_TORRENT_PATH_DEPTH,
    ParsedBep52Torrent, bep52_piece_leaves, bep52_piece_pad, compute_bep52_file_piece_hashes,
    compute_bep52_merkle_root_from_pieces, compute_bep52_piece_hash, encode_bep52_torrent_v2,
    extract_bep52_torrent_hints, parse_bep52_info_dict, parse_bep52_torrent,
    validate_file_list_collisions, validate_torrent_rel_path,
};
use srx_kernel::collab::{
    blob_manifest_signing_jcs, compute_bep52_merkle_root, parse_blob_pointer_toml,
    parse_magnet_v2_uri, sanitize_url_for_audit, sign_blob_pointer_manifest,
    verify_blob_pointer_manifest,
};
use srx_kernel::{
    AuditCategory, AuditLedger, AuditOutboxEntry, BlobConfig, OutboxSeq, ResourceLeaseBroker,
    ResourcePriority, ResourceRequest, WorkerId, to_jcs,
};
use srx_policy::{CedarPolicyEngine, PolicyContext, PolicyRequest, PolicyVerdict};
use srx_proto::rpc_kind::{
    CMD_BLOB_WORKER_FETCH, CMD_BLOB_WORKER_PROGRESS, CMD_BLOB_WORKER_SEED,
    CMD_BLOB_WORKER_SOFT_UNLOAD,
};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, BLOB_POINTER_SCHEMA_VERSION, BlobArtifactKind,
    BlobAuditCounters, BlobCheckoutFile, BlobDigestSet, BlobError, BlobExplainRequest,
    BlobExplainResponse, BlobExportRequest, BlobExportResponse, BlobFetchRequest,
    BlobFetchResponse, BlobHints, BlobImportRequest, BlobPointerManifest, BlobSeedRequest,
    BlobSeedResponse, BlobStageState, BlobStatusRequest, BlobStatusResponse, BlobStopRequest,
    BlobSwarmSummary, BlobWorkerFetchRequest, BlobWorkerMode, BlobWorkerSeedFile,
    BlobWorkerSeedRequest, EXT_TAG_TRACE_CTX, EgressTier, FRAME_HEADER_LEN, FrameFlags,
    MAX_BLOB_FILE_COUNT, MAX_BLOB_POINTER_BYTES, MIN_BLOB_PIECE_LENGTH, ProtoVersion, RpcEnvelope,
    SandboxTier, SessionId, SoftUnloadRequest, StagedBlobFile, StagedBlobReport, StreamSeqTracker,
    SurfaceKind, TrustRank, WORKER_ID_BLOB_BT_BYTES, WORKER_ID_BLOB_IROH_BYTES, decode_ext_tlv,
    decode_worker_frame, decode_worker_frame_header, encode_worker_frame,
};
use srx_sandbox_sys::{
    ChildProcessHandle, JailPlan, apply_nocache_hint, flush_and_drop_page_cache,
    spawn_confined_process, terminate_process_group,
};
use srx_store::collab::{BlobManifestFileRow, CollabDb};
use srx_store::{AuditStore, KernelStore};
use srx_sys::{OsClock, SystemClock};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{ChildStdin, ChildStdout};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_ACTIVE_FETCHES: usize = 64;
const MAX_ACTIVE_SEEDERS: usize = 64;
const MAX_TRACKED_WORKERS: usize = 64;
const MAX_AUDIT_TRACKER_HOSTS: usize = 32;
const MAX_SINGLE_FILE_MERKLE_MEM_BYTES: usize = 64 * 1024 * 1024;
const MAX_SAFETENSORS_STAGED_FILES: usize = 517;
const MAX_SAFETENSORS_STAGED_FILENAME_BYTES: usize = 128;
const MIN_SAFETENSORS_SHARD_BYTES: u64 = 8;
const MAX_SAFETENSORS_JSON_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TORRENT_META_BYTES: u64 = 10 * 1024 * 1024;
const MAX_WEBSEED_PIECE_LENGTH: u32 = 4 * 1024 * 1024;
const MAX_PROXY_IO_BYTES: u64 = 64 * 1024;
const MAX_WEBSEED_URL_BYTES: usize = 2_048;
const MAX_WEBSEED_MIRRORS: usize = 8;
const WEBSEED_PROXY_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_EXTRA_TRUSTED_BLOB_KEYS: usize = 64;
const BLOB_SIGNING_KEY_FILENAME: &str = "blob_signing.key";

fn has_control_or_bidi_blob(s: &str) -> bool {
    s.chars().any(srx_proto::is_invisible_or_control)
}

fn count_stripped_hints(
    trackers: &[String],
    webseeds: &[String],
    allowed_webseed_hosts: &[String],
) -> u32 {
    let stripped_webseeds = webseeds
        .iter()
        .filter(|ws| {
            select_allowlisted_webseeds(std::slice::from_ref(*ws), allowed_webseed_hosts).is_empty()
        })
        .count();
    u32::try_from(trackers.len().saturating_add(stripped_webseeds)).unwrap_or(u32::MAX)
}

fn collect_regular_files_no_symlinks(
    top_name: &str,
    dir: &Path,
    prefix: &[String],
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    if depth > MAX_TORRENT_PATH_DEPTH {
        return Err(format!(
            "import directory depth exceeds {MAX_TORRENT_PATH_DEPTH}"
        ));
    }
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir).map_err(|e| format!("read import dir: {e}"))? {
        let entry = entry_res.map_err(|e| format!("read import dir entry: {e}"))?;
        entries.push(entry);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("stat import entry: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("import directory must not contain symlinks".to_owned());
        }
        let name_os = entry.file_name();
        let Some(name_str) = name_os.to_str() else {
            return Err("import directory entry name is not valid UTF-8".to_owned());
        };
        if name_str.is_empty() || name_str.contains('/') {
            return Err(format!("invalid import entry name '{name_str}'"));
        }
        let mut next_prefix = prefix.to_vec();
        next_prefix.push(name_str.to_owned());
        if meta.file_type().is_dir() {
            collect_regular_files_no_symlinks(top_name, &path, &next_prefix, depth + 1, out)?;
        } else if meta.file_type().is_file() {
            if out.len() >= MAX_BLOB_FILE_COUNT as usize {
                return Err(format!(
                    "import directory file count exceeds {MAX_BLOB_FILE_COUNT}"
                ));
            }
            let rel = format!("{top_name}/{}", next_prefix.join("/"));
            let clean_rel = validate_torrent_rel_path(&rel).map_err(|e| e.to_string())?;
            out.push((clean_rel, path));
        } else {
            return Err("import directory contains non-regular filesystem entry".to_owned());
        }
    }
    Ok(())
}

fn cmp_bep52_rel_path(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ai = a.split('/').map(str::as_bytes);
    let mut bi = b.split('/').map(str::as_bytes);
    loop {
        match (ai.next(), bi.next()) {
            (Some(x), Some(y)) => {
                let ord = x.cmp(y);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, None) => return std::cmp::Ordering::Equal,
        }
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn parse_local_torrent_for_fetch(
    path: &Path,
) -> Result<(ParsedBep52Torrent, [u8; 32], Bep52TorrentHints), BlobError> {
    validate_clean_path(path, "torrent file")?;
    let (file, fmeta) = open_read_nofollow_nonblock(path, "torrent file")?;
    if fmeta.len() > MAX_TORRENT_META_BYTES {
        return Err(BlobError::QuotaExceeded {
            requested_bytes: fmeta.len(),
            cap_bytes: MAX_TORRENT_META_BYTES,
        });
    }
    let mut raw = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0).min(1024 * 1024));
    file.take(MAX_TORRENT_META_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| BlobError::Io(format!("read torrent file: {e}")))?;
    if raw.len() as u64 > MAX_TORRENT_META_BYTES {
        return Err(BlobError::QuotaExceeded {
            requested_bytes: raw.len() as u64,
            cap_bytes: MAX_TORRENT_META_BYTES,
        });
    }
    let parsed = parse_bep52_torrent(&raw).map_err(|e| BlobError::InvalidPath(e.to_string()))?;
    let hints =
        extract_bep52_torrent_hints(&raw).map_err(|e| BlobError::InvalidPath(e.to_string()))?;
    let meta_b3 = *blake3::hash(&raw).as_bytes();
    Ok((parsed, meta_b3, hints))
}

/// Resolves `srx-proxy` from validated `SRX_PROXY_BIN` override or `srx_sys::resolve_helper_bin`.
pub fn resolve_proxy_bin() -> Result<PathBuf, String> {
    if let Some(raw) = std::env::var_os("SRX_PROXY_BIN").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(raw);
        if srx_sys::is_safe_helper_file(&candidate) {
            return Ok(candidate);
        }
        return Err(format!(
            "SRX_PROXY_BIN '{}' is missing, a symlink, or not a safe executable",
            candidate.display()
        ));
    }
    srx_sys::resolve_helper_bin("srx-proxy").ok_or_else(|| {
        "srx-proxy binary not found; build with `cargo build -p srx-sandbox --features proxy --bin srx-proxy`"
            .to_owned()
    })
}

/// Builds a confined [`JailPlan`] for `srx-proxy --hub-fetch-json` restricting writes strictly to
/// `staging_dir` and denying network under `EgressTier::AirgapLocal`.
pub fn build_webseed_proxy_jail_plan(
    bin_path: &Path,
    spec_path: &Path,
    staging_dir: &Path,
    egress_tier: EgressTier,
    use_seatbelt: bool,
) -> JailPlan {
    let mut read_only_mounts = Vec::new();
    if let Some(bin_parent) = bin_path.parent()
        && !bin_parent.as_os_str().is_empty()
    {
        read_only_mounts.push(bin_parent.to_string_lossy().into_owned());
    }
    let allow_net = egress_tier != EgressTier::AirgapLocal;
    JailPlan {
        worktree_root: staging_dir.to_string_lossy().into_owned(),
        read_only_mounts,
        writable_dirs: vec![staging_dir.to_string_lossy().into_owned()],
        command: vec![
            bin_path.to_string_lossy().into_owned(),
            "--hub-fetch-json".to_owned(),
            spec_path.to_string_lossy().into_owned(),
        ],
        clean_env: BTreeMap::new(),
        deny_network: !allow_net,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: None,
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: false,
        stdio_piped: true,
        use_seatbelt_if_available: use_seatbelt,
        inherit_handles: Vec::new(),
        allow_debugger: false,
    }
}

fn canonicalize_webseed_host(raw: &str) -> Result<String, BlobError> {
    if raw.is_empty()
        || raw.len() > 253
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
    {
        return Err(BlobError::InvalidPath("invalid webseed host".to_owned()));
    }
    if raw.contains(['/', '\\', '?', '#', '@', '*']) {
        return Err(BlobError::InvalidPath(
            "webseed host contains forbidden delimiter".to_owned(),
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.is_empty() || inner.contains('%') {
            return Err(BlobError::InvalidPath(
                "invalid IPv6 host in webseed URL".to_owned(),
            ));
        }
        let ip = inner
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| BlobError::InvalidPath("invalid IPv6 host in webseed URL".to_owned()))?;
        return Ok(format!("[{ip}]"));
    }
    if lower.contains(':')
        || lower.starts_with('.')
        || lower.ends_with('.')
        || lower.contains("..")
        || !lower
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(BlobError::InvalidPath("invalid webseed host".to_owned()));
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels
        .iter()
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return Err(BlobError::InvalidPath(
            "invalid webseed host label".to_owned(),
        ));
    }
    if let Ok(ip) = lower.parse::<std::net::Ipv4Addr>() {
        if lower != ip.to_string() {
            return Err(BlobError::InvalidPath(
                "non-canonical IPv4 host in webseed URL".to_owned(),
            ));
        }
    } else if labels.iter().all(|l| {
        l.bytes().all(|b| b.is_ascii_digit())
            || l.strip_prefix("0x")
                .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return Err(BlobError::InvalidPath(
            "non-canonical numeric IPv4 host in webseed URL".to_owned(),
        ));
    }
    Ok(lower)
}

fn validate_webseed_port(port_str: &str) -> Result<u16, BlobError> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(BlobError::InvalidPath("invalid webseed port".to_owned()));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| BlobError::InvalidPath("invalid webseed port".to_owned()))?;
    if port == 0 {
        return Err(BlobError::InvalidPath(
            "webseed port must be non-zero".to_owned(),
        ));
    }
    Ok(port)
}

fn extract_https_host_and_path(raw: &str) -> Result<(String, String), BlobError> {
    if raw.is_empty()
        || raw.len() > MAX_WEBSEED_URL_BYTES
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
    {
        return Err(BlobError::InvalidPath("invalid webseed URL".to_owned()));
    }
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| BlobError::InvalidPath("webseed URL missing scheme".to_owned()))?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(BlobError::InvalidPath(
            "webseed URL must use https://".to_owned(),
        ));
    }
    if rest.contains(['\\', '?', '#']) {
        return Err(BlobError::InvalidPath(
            "webseed URL must not contain backslash, query, or fragment".to_owned(),
        ));
    }
    let (authority, tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(BlobError::InvalidPath(
            "webseed URL authority must be non-empty without userinfo".to_owned(),
        ));
    }
    let host_raw = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, port_tail)) = after_open.split_once(']') else {
            return Err(BlobError::InvalidPath(
                "unterminated IPv6 host in webseed URL".to_owned(),
            ));
        };
        if !port_tail.is_empty() {
            let port_str = port_tail
                .strip_prefix(':')
                .ok_or_else(|| BlobError::InvalidPath("invalid IPv6 port".to_owned()))?;
            let _ = validate_webseed_port(port_str)?;
        }
        canonicalize_webseed_host(&format!("[{ipv6}]"))?
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.contains(':') || h.is_empty() {
            return Err(BlobError::InvalidPath(
                "invalid webseed host or port".to_owned(),
            ));
        }
        let _ = validate_webseed_port(port_str)?;
        canonicalize_webseed_host(h)?
    } else {
        canonicalize_webseed_host(authority)?
    };
    let path_lower = tail.to_ascii_lowercase();
    if path_lower.contains("%2e")
        || path_lower.contains("%2f")
        || path_lower.contains("%5c")
        || path_lower.contains("%00")
    {
        return Err(BlobError::InvalidPath(
            "webseed URL path contains forbidden percent-encoding".to_owned(),
        ));
    }
    if tail.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(BlobError::InvalidPath(
            "webseed URL path must not contain dot segments".to_owned(),
        ));
    }
    Ok((host_raw, tail.to_owned()))
}

fn percent_encode_path_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn resolve_bep19_file_url(
    base_url: &str,
    rel_path: &str,
    multi_file: bool,
) -> Result<String, BlobError> {
    let _ = extract_https_host_and_path(base_url)?;
    let clean_rel =
        validate_torrent_rel_path(rel_path).map_err(|e| BlobError::InvalidPath(e.to_string()))?;
    let encoded_rel = clean_rel
        .split('/')
        .map(percent_encode_path_segment)
        .collect::<Vec<_>>()
        .join("/");
    let url = if multi_file {
        format!("{}/{}", base_url.trim_end_matches('/'), encoded_rel)
    } else if base_url.ends_with('/') {
        format!("{base_url}{encoded_rel}")
    } else {
        base_url.to_owned()
    };
    let _ = extract_https_host_and_path(&url)?;
    Ok(url)
}

fn select_allowlisted_webseeds(candidates: &[String], allowed_hosts: &[String]) -> Vec<String> {
    if allowed_hosts.is_empty() {
        return Vec::new();
    }
    let allowed: BTreeSet<String> = allowed_hosts
        .iter()
        .filter_map(|h| canonicalize_webseed_host(h).ok())
        .collect();
    if allowed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw in candidates {
        if out.len() >= MAX_WEBSEED_MIRRORS {
            break;
        }
        let Ok((host, _)) = extract_https_host_and_path(raw) else {
            continue;
        };
        if allowed.contains(&host) && !out.contains(raw) {
            out.push(raw.clone());
        }
    }
    out
}

fn peer_hint_has_no_swarm_peers(peer_addr_json: Option<&str>) -> bool {
    let Some(raw) = peer_addr_json else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return false;
    };
    if map.contains_key("id") || map.contains_key("endpoint_addr") {
        return false;
    }
    if let Some(serde_json::Value::Array(arr)) = map.get("room_peers")
        && !arr.is_empty()
    {
        return false;
    }
    let peers_empty = match map.get("peers") {
        None => true,
        Some(serde_json::Value::Array(arr)) => arr.is_empty(),
        Some(_) => return false,
    };
    let trackers_empty = match map.get("trackers") {
        None => true,
        Some(serde_json::Value::Array(arr)) => arr.is_empty(),
        Some(_) => return false,
    };
    peers_empty && trackers_empty
}

fn classify_proxy_webseed_error(stderr: &str) -> BlobError {
    let trimmed = stderr.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("airgap") {
        return BlobError::PolicyDenied(trimmed.to_owned());
    }
    if lower.contains("ssrf")
        || lower.contains("loopback")
        || lower.contains("link-local")
        || lower.contains("private")
        || lower.contains("disallowed ip")
    {
        return BlobError::SsrfBlocked(trimmed.to_owned());
    }
    BlobError::Io(if trimmed.is_empty() {
        "srx-proxy webseed fetch failed".to_owned()
    } else {
        trimmed.to_owned()
    })
}

fn write_private_new_file(path: &Path, bytes: &[u8], label: &str) -> Result<(), BlobError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| BlobError::Io(format!("create {label}: {e}")))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_data())
        .map_err(|e| BlobError::Io(format!("write {label}: {e}")))
}

fn build_webseed_file_plan(
    manifest: &BlobPointerManifest,
    expected_bep52_files: Option<&[Bep52FileEntry]>,
    parsed_piece_layers: Option<&BTreeMap<[u8; 32], Vec<[u8; 32]>>>,
    cas_root: &Path,
) -> Option<Vec<(Bep52FileEntry, Vec<String>)>> {
    if !is_valid_piece_length(manifest.piece_length)
        || manifest.piece_length > MAX_WEBSEED_PIECE_LENGTH
    {
        return None;
    }
    let piece_len_u64 = u64::from(manifest.piece_length);
    let resolve_from = |files: &[Bep52FileEntry], layers: &BTreeMap<[u8; 32], Vec<[u8; 32]>>| {
        if files.is_empty()
            || files.len() > MAX_BLOB_FILE_COUNT as usize
            || u32::try_from(files.len()).ok()? != manifest.file_count
        {
            return None;
        }
        let mut sum_bytes = 0u64;
        let mut out = Vec::with_capacity(files.len());
        for entry in files {
            validate_torrent_rel_path(&entry.rel_path).ok()?;
            sum_bytes = sum_bytes.checked_add(entry.byte_len)?;
            if entry.byte_len == 0 {
                out.push((entry.clone(), Vec::new()));
                continue;
            }
            let root = entry.pieces_root?;
            let expected_pieces = entry.byte_len.div_ceil(piece_len_u64);
            let hashes: Vec<String> = if let Some(layer) = layers.get(&root) {
                layer.iter().map(|h| hex_lower(h)).collect()
            } else if entry.byte_len <= piece_len_u64 {
                vec![hex_lower(&root)]
            } else {
                return None;
            };
            if hashes.is_empty() || hashes.len() as u64 != expected_pieces {
                return None;
            }
            out.push((entry.clone(), hashes));
        }
        if sum_bytes != manifest.total_bytes {
            return None;
        }
        Some(out)
    };

    if let (Some(files), Some(layers)) = (expected_bep52_files, parsed_piece_layers) {
        return resolve_from(files, layers);
    }
    if manifest.file_count == 1 && manifest.total_bytes > 0 && manifest.total_bytes <= piece_len_u64
    {
        let root_bytes = decode_hex_32(&manifest.digests.btmh_sha256).ok()?;
        let root_hex = hex_lower(&root_bytes);
        let clean_name = validate_torrent_rel_path(&manifest.name).ok()?;
        return Some(vec![(
            Bep52FileEntry {
                rel_path: clean_name,
                byte_len: manifest.total_bytes,
                pieces_root: Some(root_bytes),
            },
            vec![root_hex],
        )]);
    }
    if let Some(meta_b3_hex) = &manifest.torrent_meta_blake3 {
        if meta_b3_hex.len() != 64
            || !meta_b3_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let expected_meta = decode_hex_32(meta_b3_hex).ok()?;
        let meta_path = cas_root.join(meta_b3_hex);
        let (f, fmeta) = open_read_nofollow_nonblock(&meta_path, "companion torrent").ok()?;
        if fmeta.len() > MAX_TORRENT_META_BYTES {
            return None;
        }
        let mut raw = Vec::new();
        f.take(MAX_TORRENT_META_BYTES.saturating_add(1))
            .read_to_end(&mut raw)
            .ok()?;
        if raw.len() as u64 > MAX_TORRENT_META_BYTES {
            return None;
        }
        if !ct_eq_32(blake3::hash(&raw).as_bytes(), &expected_meta) {
            return None;
        }
        let parsed = parse_bep52_torrent(&raw).ok()?;
        if parsed.piece_length != manifest.piece_length {
            return None;
        }
        let expected_root = decode_hex_32(&manifest.digests.btmh_sha256).ok()?;
        if !ct_eq_32(&parsed.btmh_sha256, &expected_root) {
            return None;
        }
        return resolve_from(&parsed.files, &parsed.piece_layers);
    }
    None
}

#[cfg(unix)]
use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

const MAX_BLOB_PATH_BYTES: usize = 4_096;

fn is_invisible_format(c: char) -> bool {
    srx_proto::unicode::is_invisible_or_control(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0000}'..='\u{E007F}' | '\u{E0100}'..='\u{E01EF}')
}

fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_clean_path(path: &Path, label: &str) -> Result<(), BlobError> {
    let raw = path
        .to_str()
        .ok_or_else(|| BlobError::InvalidPath(format!("{label} must be valid UTF-8")))?;
    if raw.trim().is_empty() {
        return Err(BlobError::InvalidPath(format!("{label} must not be empty")));
    }
    if raw.trim_start().starts_with('-') {
        return Err(BlobError::InvalidPath(format!(
            "{label} must not start with '-'"
        )));
    }
    if raw.len() > MAX_BLOB_PATH_BYTES {
        return Err(BlobError::InvalidPath(format!(
            "{label} exceeds maximum path length ({MAX_BLOB_PATH_BYTES} bytes)"
        )));
    }
    if raw.chars().any(is_invisible_format) {
        return Err(BlobError::InvalidPath(format!(
            "{label} contains control or invisible characters"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(BlobError::InvalidPath(format!(
            "{label} must not contain parent traversal"
        )));
    }
    if path.components().any(|c| {
        matches!(
            c,
            Component::Normal(seg) if seg.to_str().is_some_and(is_windows_reserved_stem)
        )
    }) {
        return Err(BlobError::InvalidPath(format!(
            "{label} uses a Windows reserved device name"
        )));
    }
    Ok(())
}

fn ensure_non_symlink_dir(dir: &Path, label: &str) -> Result<(), BlobError> {
    validate_clean_path(dir, label)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(BlobError::InvalidPath(format!(
                    "{label} must be a regular non-symlink directory"
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|err| BlobError::Io(format!("create {label}: {err}")))?;
            let meta = fs::symlink_metadata(dir)
                .map_err(|err| BlobError::Io(format!("stat {label}: {err}")))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(BlobError::InvalidPath(format!(
                    "{label} must be a regular non-symlink directory"
                )));
            }
            Ok(())
        }
        Err(e) => Err(BlobError::Io(format!("stat {label}: {e}"))),
    }
}

fn open_read_nofollow_nonblock(
    path: &Path,
    label: &str,
) -> Result<(fs::File, fs::Metadata), BlobError> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| BlobError::Io(format!("stat {label}: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(BlobError::InvalidPath(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| BlobError::Io(format!("open {label}: {e}")))?;
    let fmeta = file
        .metadata()
        .map_err(|e| BlobError::Io(format!("fstat {label}: {e}")))?;
    if !fmeta.file_type().is_file() {
        return Err(BlobError::InvalidPath(format!(
            "{label} must be a regular file"
        )));
    }
    Ok((file, fmeta))
}

fn write_atomic_private_file(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    label: &str,
) -> Result<(), BlobError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| BlobError::InvalidPath(format!("{label} has no parent directory")))?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(BlobError::InvalidPath(format!(
            "{label} must not be a symlink or directory"
        )));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| BlobError::InvalidPath(format!("{label} has invalid filename")))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}", Uuid::now_v7()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
        let _ = UNIX_O_NOFOLLOW;
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut tmp = opts
        .open(&tmp_path)
        .map_err(|e| BlobError::Io(format!("create temp {label}: {e}")))?;
    let write_res = tmp
        .write_all(bytes)
        .and_then(|()| tmp.sync_all())
        .map_err(|e| BlobError::Io(format!("write temp {label}: {e}")));
    drop(tmp);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BlobError::Io(format!("rename temp {label}: {e}")));
    }
    Ok(())
}

fn is_valid_piece_length(piece_len: u32) -> bool {
    (MIN_BLOB_PIECE_LENGTH..=srx_proto::MAX_BLOB_PIECE_LENGTH).contains(&piece_len)
        && piece_len.is_power_of_two()
}

fn validate_hex_field(s: &str, label: &str) -> Result<[u8; 32], BlobError> {
    decode_hex_32(s)
        .map_err(|_| BlobError::InvalidPath(format!("{label} must be 64-hex non-zero lowercase")))
}

fn has_single_hardlink(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.nlink() == 1
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn move_verified_slot_to_dest(slot_path: &Path, dest: &Path, label: &str) -> Result<(), BlobError> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(BlobError::InvalidPath(format!(
                "{label} destination must not be a symlink or directory"
            )));
        }
        // If an identical content-addressed regular file already exists, remove the redundant slot.
        #[cfg(not(unix))]
        {
            fs::remove_file(slot_path)
                .map_err(|e| BlobError::Io(format!("remove duplicate {label}: {e}")))?;
            return Ok(());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(slot_path, fs::Permissions::from_mode(0o400))
            .map_err(|e| BlobError::Io(format!("chmod 0400 {label}: {e}")))?;
    }
    fs::rename(slot_path, dest).map_err(|e| BlobError::Io(format!("atomic rename to {label}: {e}")))
}

/// Resolves `srx-blob` from validated `SRX_BLOB_BIN` override or `srx_sys::resolve_helper_bin`.
pub fn resolve_blob_worker_bin() -> Result<PathBuf, String> {
    if let Some(raw) = std::env::var_os("SRX_BLOB_BIN").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(raw);
        if srx_sys::is_safe_helper_file(&candidate) {
            return Ok(candidate);
        }
        return Err(format!(
            "SRX_BLOB_BIN '{}' is missing, a symlink, or not a safe executable",
            candidate.display()
        ));
    }
    srx_sys::resolve_helper_bin("srx-blob")
        .ok_or_else(|| "srx-blob worker binary not found; build with `cargo build -p srx-collab --features blob-iroh --bin srx-blob`".to_owned())
}

/// Builds a confined [`JailPlan`] for `srx-blob` keeping `cas_dir` and binary directory read-only,
/// `staging_dir` as the sole writable root, and enforcing `EgressTier::AirgapLocal` deny-network.
pub fn build_worker_jail_plan(
    mode: BlobWorkerMode,
    bin_path: &Path,
    cas_dir: &Path,
    staging_dir: &Path,
    egress_tier: EgressTier,
    use_seatbelt: bool,
) -> JailPlan {
    let mode_str = match mode {
        BlobWorkerMode::IrohPrivate => "iroh-private",
        BlobWorkerMode::BtPublic => "bt-public",
    };
    let mut read_only_mounts = vec![cas_dir.to_string_lossy().into_owned()];
    if let Some(bin_parent) = bin_path.parent()
        && !bin_parent.as_os_str().is_empty()
    {
        read_only_mounts.push(bin_parent.to_string_lossy().into_owned());
    }
    let allow_net = egress_tier != EgressTier::AirgapLocal;
    let mut clean_env = BTreeMap::new();
    if cfg!(debug_assertions)
        && !use_seatbelt
        && mode == BlobWorkerMode::BtPublic
        && std::env::var("SRX_BLOB_BT_ALLOW_LOOPBACK").as_deref() == Ok("1")
    {
        clean_env.insert("SRX_BLOB_BT_ALLOW_LOOPBACK".to_owned(), "1".to_owned());
    }
    JailPlan {
        worktree_root: staging_dir.to_string_lossy().into_owned(),
        read_only_mounts,
        writable_dirs: vec![staging_dir.to_string_lossy().into_owned()],
        command: vec![
            bin_path.to_string_lossy().into_owned(),
            "--mode".to_owned(),
            mode_str.to_owned(),
            "--staging-dir".to_owned(),
            staging_dir.to_string_lossy().into_owned(),
            "--cas-dir".to_owned(),
            cas_dir.to_string_lossy().into_owned(),
        ],
        clean_env,
        deny_network: !allow_net,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: allow_net,
        allow_network_inbound: allow_net,
        allow_udp: allow_net,
        allow_unix_socket_dir: None,
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: false,
        stdio_piped: true,
        use_seatbelt_if_available: use_seatbelt,
        inherit_handles: Vec::new(),
        allow_debugger: false,
    }
}

fn send_worker_frame<W: Write>(
    writer: &mut W,
    next_tx_seq: &mut u64,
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
    let wire = encode_worker_frame(FrameFlags::empty(), seq, &env)
        .map_err(|e| format!("encode_worker_frame: {e}"))?;
    writer
        .write_all(&wire)
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write WorkerPipe frame: {e}"))
}

fn recv_worker_frame<R: Read>(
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
        .filter(|&n| n <= srx_proto::MAX_FRAME_BYTES)
        .ok_or("WorkerPipe frame length exceeds MAX_FRAME_BYTES")?;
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

struct ActiveSeeder {
    root_digest: String,
    worker_id: [u8; 16],
    lease_grant_id: Option<Uuid>,
    handle: ChildProcessHandle,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    next_tx_seq: u64,
    rx_tracker: StreamSeqTracker,
    staging_dir: PathBuf,
}

impl ActiveSeeder {
    fn shutdown(&mut self, deadline_ms: u64, ext_bytes: &[u8]) -> bool {
        let mut clean = false;
        if let Some(mut stdin) = self.stdin.take() {
            let body = serde_json::to_vec(&SoftUnloadRequest { deadline_ms }).unwrap_or_default();
            let _ = send_worker_frame(
                &mut stdin,
                &mut self.next_tx_seq,
                CMD_BLOB_WORKER_SOFT_UNLOAD,
                ext_bytes,
                body,
            );
            drop(stdin);
        }
        let bounded_ms = deadline_ms.clamp(100, 60_000);
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(bounded_ms))
            .unwrap_or_else(Instant::now);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.handle.try_wait() {
                clean = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if !clean {
            let _ = terminate_process_group(&mut self.handle, Duration::from_millis(250));
        }
        if let Some(mut stdout) = self.stdout.take() {
            while let Ok(Some(_)) = recv_worker_frame(&mut stdout, &mut self.rx_tracker) {}
        }
        let _ = srx_sys::remove_dir_all_nofollow(&self.staging_dir, "blob staging dir");
        clean
    }
}

const CRASH_QUARANTINE_LIMIT: usize = 5;
const CRASH_WINDOW_NS: i64 = 60 * 1_000_000_000;
const DEFAULT_WEIGHT_QUOTA_GIB: u32 = 16;
const DEFAULT_CTX_TOKENS: u32 = 8_192;
const VERIFY_BUF_BYTES: usize = 64 * 1024;

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn egress_rank(tier: EgressTier) -> u8 {
    match tier {
        EgressTier::AirgapLocal => 0,
        EgressTier::LanVpnMesh => 1,
        EgressTier::InternetRelay => 2,
    }
}

/// Estimates conservative runtime memory footprint (`MiB`) matching `srx-llm::cas::estimate_model_mib`.
pub fn estimate_model_mib(file_size_bytes: u64, ctx_tokens: u32) -> u32 {
    let weights_mib = file_size_bytes
        .saturating_mul(5)
        .div_ceil(4)
        .div_ceil(1024 * 1024);
    let kv_mib = u64::from(ctx_tokens.div_ceil(1024)).saturating_mul(64);
    u32::try_from(weights_mib.saturating_add(kv_mib)).unwrap_or(u32::MAX)
}

struct BackgroundIoLeaseGuard<'a> {
    runtime: &'a BlobRuntime,
    grant_id: Option<Uuid>,
}

impl BackgroundIoLeaseGuard<'_> {
    fn disarm(&mut self) -> Option<Uuid> {
        self.grant_id.take()
    }
}

impl Drop for BackgroundIoLeaseGuard<'_> {
    fn drop(&mut self) {
        if let Some(gid) = self.grant_id.take() {
            self.runtime
                .release_background_io_lease(Some(gid), SystemClock.now_ns());
        }
    }
}

/// Daemon-resident coordinator for content-verified blob distribution (zero `rustls`/`iroh`).
pub struct BlobRuntime {
    state_dir: PathBuf,
    config: BlobConfig,
    collab_db: CollabDb,
    kernel_db: Option<Arc<Mutex<KernelStore>>>,
    active_fetches: Mutex<BTreeMap<String, BlobSwarmSummary>>,
    crash_windows: Mutex<BTreeMap<[u8; 16], Vec<i64>>>,
    active_workers: Mutex<Vec<ChildProcessHandle>>,
    active_seeders: Mutex<BTreeMap<String, ActiveSeeder>>,
}

impl BlobRuntime {
    /// Opens `<state_dir>/srx-collab.db` and removes orphaned staging slots under
    /// `<state_dir>/blobs/.staging/`.
    pub fn open(state_dir: PathBuf, config: BlobConfig) -> Result<Self, String> {
        Self::open_inner(state_dir, config, None)
    }

    /// Opens `<state_dir>/srx-collab.db` wired to `kernel_db`'s [`ResourceLeaseBroker`]
    /// so blob workers hold preemptible `BackgroundIo` (`0`) leases.
    pub fn open_with_broker(
        state_dir: PathBuf,
        config: BlobConfig,
        kernel_db: Arc<Mutex<KernelStore>>,
    ) -> Result<Self, String> {
        Self::open_inner(state_dir, config, Some(kernel_db))
    }

    fn open_inner(
        state_dir: PathBuf,
        config: BlobConfig,
        kernel_db: Option<Arc<Mutex<KernelStore>>>,
    ) -> Result<Self, String> {
        validate_clean_path(&state_dir, "state_dir").map_err(|e| format!("{e:?}"))?;
        if let Ok(meta) = fs::symlink_metadata(&state_dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err("state_dir must be a regular non-symlink directory".to_owned());
        }
        let collab_path = state_dir.join("srx-collab.db");
        let collab_db = CollabDb::open(&collab_path)
            .map_err(|e| crate::boot_db_open_message(&collab_path, e))?;
        let runtime = Self {
            state_dir,
            config,
            collab_db,
            kernel_db,
            active_fetches: Mutex::new(BTreeMap::new()),
            crash_windows: Mutex::new(BTreeMap::new()),
            active_workers: Mutex::new(Vec::new()),
            active_seeders: Mutex::new(BTreeMap::new()),
        };
        let _ = runtime.gc_orphan_staging()?;
        Ok(runtime)
    }

    /// Returns the configured `CMD_BLOB_WORKER_SOFT_UNLOAD` grace period clamped to `100..=5000 ms`.
    pub fn soft_unload_grace_ms(&self) -> u64 {
        u64::from(self.config.soft_unload_grace_ms).clamp(100, 5_000)
    }

    /// Returns the number of active tracked seeder worker processes.
    pub fn active_seeder_count(&self) -> usize {
        self.active_seeders.lock().map(|map| map.len()).unwrap_or(0)
    }

    /// Returns the configured tighten-only `[collab.blob] anchor_peers` Ed25519 peer IDs.
    pub fn anchor_peers(&self) -> &[String] {
        &self.config.anchor_peers
    }

    fn acquire_background_io_lease(
        &self,
        worker_id: [u8; 16],
        ttl_secs: u64,
        now_ns: i64,
    ) -> Result<Option<Uuid>, BlobError> {
        let Some(kernel_db) = &self.kernel_db else {
            return Ok(None);
        };
        let req = ResourceRequest {
            holder_id: WorkerId(Uuid::from_bytes(worker_id)),
            task_id: None,
            priority: ResourcePriority::BackgroundIo,
            cpu_rss_bytes: self.config.ring_buffer_bytes,
            gpu_vram_bytes: 0,
            codec_slots: 0,
            ttl_ns: i64::try_from(ttl_secs.clamp(60, 86_400))
                .unwrap_or(300)
                .saturating_mul(1_000_000_000),
            parent_grant_id: None,
            enqueued_ns: now_ns,
            pid: None,
            single_gpu_cap: false,
        };
        let grant = {
            let kernel = kernel_db
                .lock()
                .map_err(|_| BlobError::Io("kernel_db mutex poisoned".to_owned()))?;
            kernel
                .request_slot(&req, now_ns)
                .map_err(|e| BlobError::Io(format!("request BackgroundIo lease: {e}")))?
        };
        match grant {
            Some(g) => Ok(Some(g.grant_id)),
            None => Err(BlobError::PolicyDenied(
                "BackgroundIo resource lease denied by broker under memory pressure".to_owned(),
            )),
        }
    }

    fn release_background_io_lease(&self, grant_id: Option<Uuid>, now_ns: i64) {
        let (Some(kernel_db), Some(gid)) = (&self.kernel_db, grant_id) else {
            return;
        };
        if let Ok(kernel) = kernel_db.lock() {
            let _ = kernel.release_slot(gid, now_ns);
        }
    }

    fn verify_confined_staging_slot(&self, slot_path: &Path) -> Result<PathBuf, BlobError> {
        validate_clean_path(slot_path, "staging slot")?;
        let staging_root = self.staging_root();
        let staging_meta = fs::symlink_metadata(&staging_root)
            .map_err(|e| BlobError::Io(format!("stat staging root: {e}")))?;
        if staging_meta.file_type().is_symlink() || !staging_meta.file_type().is_dir() {
            return Err(BlobError::InvalidPath(
                "staging root must be a regular non-symlink directory".to_owned(),
            ));
        }
        let slot_meta = fs::symlink_metadata(slot_path)
            .map_err(|e| BlobError::Io(format!("stat staging slot: {e}")))?;
        if slot_meta.file_type().is_symlink() || !slot_meta.file_type().is_file() {
            return Err(BlobError::InvalidPath(
                "staging slot must be a regular non-symlink file".to_owned(),
            ));
        }
        let parent = slot_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| BlobError::InvalidPath("staging slot missing parent".to_owned()))?;
        let file_name = slot_path
            .file_name()
            .ok_or_else(|| BlobError::InvalidPath("staging slot missing filename".to_owned()))?;
        let staging_root_canon = fs::canonicalize(&staging_root)
            .map_err(|e| BlobError::Io(format!("canonicalize staging root: {e}")))?;
        let parent_canon = fs::canonicalize(parent)
            .map_err(|e| BlobError::Io(format!("canonicalize staging slot parent: {e}")))?;
        if !parent_canon.starts_with(&staging_root_canon) {
            return Err(BlobError::InvalidPath(
                "staging slot escapes staging root".to_owned(),
            ));
        }
        // Reject symlinks on every component strictly beneath staging_root.
        let rel = slot_path
            .strip_prefix(&staging_root)
            .or_else(|_| slot_path.strip_prefix(&staging_root_canon))
            .map_err(|_| {
                BlobError::InvalidPath("staging slot must be under staging root".to_owned())
            })?;
        let base_for_walk = if slot_path.starts_with(&staging_root) {
            &staging_root
        } else {
            &staging_root_canon
        };
        let mut cur = base_for_walk.to_path_buf();
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                return Err(BlobError::InvalidPath(
                    "staging slot contains non-normal component".to_owned(),
                ));
            };
            cur.push(seg);
            let m = fs::symlink_metadata(&cur)
                .map_err(|e| BlobError::Io(format!("stat staging path component: {e}")))?;
            if m.file_type().is_symlink() {
                return Err(BlobError::InvalidPath(
                    "staging slot path contains symlink component".to_owned(),
                ));
            }
        }
        Ok(parent_canon.join(file_name))
    }

    /// Unified platform data directory for general CAS blobs (`<state_dir>/blobs`).
    pub fn blobs_dir(&self) -> PathBuf {
        self.state_dir.join("blobs")
    }

    /// Flat staging root directory (`<state_dir>/blobs/.staging`).
    pub fn staging_root(&self) -> PathBuf {
        self.blobs_dir().join(".staging")
    }

    /// Unified platform data directory for `WeightCasStore` (`<state_dir>/weights`).
    pub fn weights_dir(&self) -> PathBuf {
        self.state_dir.join("weights")
    }

    /// Removes orphaned entries under `<state_dir>/blobs/.staging/` without following symlinks.
    pub fn gc_orphan_staging(&self) -> Result<usize, String> {
        let root = self.staging_root();
        let meta = match fs::symlink_metadata(&root) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(format!("stat staging root: {e}")),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err("staging root must be a regular non-symlink directory".to_owned());
        }
        let mut removed = 0usize;
        let entries = fs::read_dir(&root).map_err(|e| format!("read staging root: {e}"))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("read staging entry: {e}"))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| format!("stat staging entry: {e}"))?;
            if ft.is_dir() && !ft.is_symlink() {
                fs::remove_dir_all(&path).map_err(|e| format!("rm orphan staging dir: {e}"))?;
            } else {
                fs::remove_file(&path).map_err(|e| format!("rm orphan staging file: {e}"))?;
            }
            removed += 1;
        }
        Ok(removed)
    }

    /// Pre-flight policy, quota, and conservative LLM fit check before spawning downloads.
    pub fn preflight_fetch(
        &self,
        total_bytes: u64,
        is_model_gguf: bool,
        weight_quota_gib: Option<u32>,
        host_total_bytes: Option<u64>,
    ) -> Result<(), BlobError> {
        if !self.config.enabled {
            return Err(BlobError::PolicyDenied(
                "blob distribution disabled by [collab.blob] enabled = false".to_owned(),
            ));
        }
        if total_bytes > self.config.max_fetch_bytes {
            return Err(BlobError::QuotaExceeded {
                requested_bytes: total_bytes,
                cap_bytes: self.config.max_fetch_bytes,
            });
        }
        if total_bytes > self.config.cas_quota_bytes {
            return Err(BlobError::QuotaExceeded {
                requested_bytes: total_bytes,
                cap_bytes: self.config.cas_quota_bytes,
            });
        }
        if is_model_gguf {
            let q_bytes = u64::from(weight_quota_gib.unwrap_or(DEFAULT_WEIGHT_QUOTA_GIB))
                .saturating_mul(1_073_741_824);
            if total_bytes > q_bytes {
                return Err(BlobError::QuotaExceeded {
                    requested_bytes: total_bytes,
                    cap_bytes: q_bytes,
                });
            }
            if let Some(host_bytes) = host_total_bytes {
                let est_bytes = u64::from(estimate_model_mib(total_bytes, DEFAULT_CTX_TOKENS))
                    .saturating_mul(1_048_576);
                if est_bytes > host_bytes {
                    return Err(BlobError::QuotaExceeded {
                        requested_bytes: est_bytes,
                        cap_bytes: host_bytes,
                    });
                }
            }
        }
        Ok(())
    }

    /// Registers an active fetch keyed by `root_digest`. Returns `false` if already in flight.
    pub fn begin_fetch_dedup(&self, summary: BlobSwarmSummary) -> Result<bool, String> {
        if summary.name.is_empty()
            || summary.name.len() > 256
            || summary.name.chars().any(is_invisible_format)
        {
            return Err("invalid fetch summary name".to_owned());
        }
        let _ = decode_hex_32(&summary.root_digest).map_err(|e| format!("{e:?}"))?;
        let mut map = self
            .active_fetches
            .lock()
            .map_err(|_| "active_fetches poisoned".to_owned())?;
        if map.contains_key(&summary.root_digest) {
            return Ok(false);
        }
        if map.len() >= MAX_ACTIVE_FETCHES {
            return Err(format!("active fetch limit ({MAX_ACTIVE_FETCHES}) reached"));
        }
        map.insert(summary.root_digest.clone(), summary);
        Ok(true)
    }

    /// Marks an in-flight fetch completed/stopped.
    pub fn finish_fetch(&self, root_digest: &str) {
        if let Ok(mut map) = self.active_fetches.lock() {
            map.remove(root_digest);
        }
    }

    /// Registers a spawned worker handle for egress-tightening termination.
    pub fn register_worker(&self, handle: ChildProcessHandle) -> Result<(), String> {
        self.active_workers
            .lock()
            .map_err(|_| "active_workers poisoned".to_owned())?
            .push(handle);
        Ok(())
    }

    /// Immediately terminates active blob workers when `EgressTier` tightens.
    pub fn on_egress_tier_tightened(&self, old: EgressTier, new: EgressTier) -> usize {
        if egress_rank(new) >= egress_rank(old) {
            return 0;
        }
        let mut killed = 0usize;
        if let Ok(mut workers) = self.active_workers.lock() {
            for mut handle in workers.drain(..) {
                let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
                killed += 1;
            }
        }
        let drained_seeders: Vec<ActiveSeeder> = self
            .active_seeders
            .lock()
            .map(|mut seeders| std::mem::take(&mut *seeders).into_values().collect())
            .unwrap_or_default();
        let now_ns = SystemClock.now_ns();
        for mut seeder in drained_seeders {
            let _ = terminate_process_group(&mut seeder.handle, Duration::from_millis(250));
            let _ = fs::remove_dir_all(&seeder.staging_dir);
            self.release_background_io_lease(seeder.lease_grant_id, now_ns);
            killed += 1;
        }
        if let Ok(mut fetches) = self.active_fetches.lock() {
            fetches.clear();
        }
        killed
    }

    /// Records a worker crash keyed independently by `worker_id` (`5` crashes in `60 s`).
    pub fn record_worker_crash(&self, worker_id: [u8; 16], now_ns: i64) -> Result<bool, String> {
        if worker_id == [0u8; 16] {
            return Err("zero worker_id is invalid".to_owned());
        }
        let mut map = self
            .crash_windows
            .lock()
            .map_err(|_| "crash_windows poisoned".to_owned())?;
        let cutoff = now_ns.saturating_sub(CRASH_WINDOW_NS);
        if !map.contains_key(&worker_id) && map.len() >= MAX_TRACKED_WORKERS {
            map.retain(|_, ts_list| {
                ts_list.retain(|ts| *ts > cutoff);
                !ts_list.is_empty()
            });
            if map.len() >= MAX_TRACKED_WORKERS {
                return Err(format!(
                    "tracked worker crash limit ({MAX_TRACKED_WORKERS}) reached"
                ));
            }
        }
        let history = map.entry(worker_id).or_default();
        history.retain(|ts| *ts > cutoff);
        history.push(now_ns);
        Ok(history.len() >= CRASH_QUARANTINE_LIMIT)
    }

    /// Returns `true` when `worker_id` is currently quarantined (`>= 5` crashes in `60 s`).
    pub fn is_quarantined(&self, worker_id: [u8; 16], now_ns: i64) -> bool {
        let Ok(mut map) = self.crash_windows.lock() else {
            return true;
        };
        let Some(history) = map.get_mut(&worker_id) else {
            return false;
        };
        let cutoff = now_ns.saturating_sub(CRASH_WINDOW_NS);
        history.retain(|ts| *ts > cutoff);
        history.len() >= CRASH_QUARANTINE_LIMIT
    }

    /// Exit-before-verify promotion (`ADR-0016`): ensures `worker` has exited (reaped) before
    /// verifying all staged files in one cache-bypassed pass, applying `0400`, moving atomically
    /// into `<state_dir>/blobs/blake3/<hex>`, persisting `srx-collab.db` file-tree rows, and
    /// appending `AuditCategory::BlobTransfer` to `srx-audit.db`.
    pub fn promote_staged_blob(
        &self,
        worker: Option<&mut ChildProcessHandle>,
        report: &StagedBlobReport,
        audit: &AuditStore,
        now_ns: i64,
    ) -> Result<Vec<PathBuf>, BlobError> {
        self.promote_staged_blob_with_bep52_files(worker, report, None, true, audit, now_ns)
    }

    fn promote_staged_blob_with_bep52_files(
        &self,
        worker: Option<&mut ChildProcessHandle>,
        report: &StagedBlobReport,
        expected_bep52_files: Option<&[Bep52FileEntry]>,
        verify_aggregate_blake3: bool,
        audit: &AuditStore,
        now_ns: i64,
    ) -> Result<Vec<PathBuf>, BlobError> {
        if let Some(handle) = worker
            && handle
                .try_wait()
                .map_err(|e| BlobError::Io(format!("check worker exit: {e}")))?
                .is_none()
        {
            terminate_process_group(handle, Duration::from_millis(500))
                .map_err(|e| BlobError::Io(format!("reap worker before verify: {e}")))?;
        }

        if report.files.is_empty() || report.files.len() > srx_proto::MAX_BLOB_FILE_COUNT as usize {
            return Err(BlobError::InvalidPath(format!(
                "staged file count must be 1..={}",
                srx_proto::MAX_BLOB_FILE_COUNT
            )));
        }
        if report.manifest.file_count as usize != report.files.len() {
            return Err(BlobError::PointerEquivocation);
        }
        if let Some(expected_files) = expected_bep52_files
            && report.files.len() != expected_files.len()
        {
            return Err(BlobError::PointerEquivocation);
        }
        if !is_valid_piece_length(report.manifest.piece_length) {
            return Err(BlobError::InvalidPath(
                "invalid manifest piece_length".to_owned(),
            ));
        }
        let max_bytes = self.config.max_fetch_bytes.min(self.config.cas_quota_bytes);
        if report.manifest.total_bytes > max_bytes {
            return Err(BlobError::QuotaExceeded {
                requested_bytes: report.manifest.total_bytes,
                cap_bytes: max_bytes,
            });
        }

        let manifest_root_bytes =
            validate_hex_field(&report.manifest.digests.btmh_sha256, "btmh_sha256")?;
        let _ = validate_hex_field(&report.manifest.digests.iroh_blake3, "iroh_blake3")?;
        if let Some(expected_sha) = &report.manifest.digests.file_sha256 {
            let _ = validate_hex_field(expected_sha, "file_sha256")?;
        }
        let meta_b3 = match &report.manifest.torrent_meta_blake3 {
            Some(h) => Some(validate_hex_field(h, "torrent_meta_blake3")?),
            None => None,
        };

        ensure_non_symlink_dir(&self.blobs_dir(), "blobs dir")?;
        let cas_root = self.blobs_dir().join("blake3");
        ensure_non_symlink_dir(&cas_root, "CAS dir")?;

        struct VerifiedSlot {
            slot_path: PathBuf,
            file_idx: u32,
            clean_rel: String,
            file_bytes: u64,
            file_digest: [u8; 32],
            dest: PathBuf,
        }

        let mut verified: Vec<VerifiedSlot> = Vec::with_capacity(report.files.len());
        let mut seen_idxs = BTreeSet::new();
        let mut seen_rel_lower = BTreeSet::new();
        let mut whole_b3 = blake3::Hasher::new();
        let mut whole_sha = Sha256::new();
        let mut total_bytes = 0u64;
        let single_file = report.files.len() == 1;

        // Phase 1: confine, open without following symlinks, and verify all staged files before
        // promoting any file into CAS.
        for sf in &report.files {
            if !seen_idxs.insert(sf.file_idx) {
                for v in &verified {
                    let _ = fs::remove_file(&v.slot_path);
                }
                return Err(BlobError::InvalidPath(
                    "duplicate staged file_idx".to_owned(),
                ));
            }
            let clean_rel = match validate_torrent_rel_path(&sf.rel_path) {
                Ok(r) => r,
                Err(e) => {
                    for v in &verified {
                        let _ = fs::remove_file(&v.slot_path);
                    }
                    return Err(BlobError::InvalidPath(e.to_string()));
                }
            };
            if !seen_rel_lower.insert(clean_rel.to_ascii_lowercase()) {
                for v in &verified {
                    let _ = fs::remove_file(&v.slot_path);
                }
                return Err(BlobError::InvalidPath(
                    "duplicate or case-colliding staged rel_path".to_owned(),
                ));
            }
            let expected_entry = match expected_bep52_files {
                Some(expected_files) => {
                    let Some(exp) = expected_files.get(sf.file_idx as usize) else {
                        for v in &verified {
                            let _ = fs::remove_file(&v.slot_path);
                        }
                        return Err(BlobError::PointerEquivocation);
                    };
                    if clean_rel != exp.rel_path || sf.byte_len != exp.byte_len {
                        for v in &verified {
                            let _ = fs::remove_file(&v.slot_path);
                        }
                        return Err(BlobError::PointerEquivocation);
                    }
                    Some(exp)
                }
                None => None,
            };
            let slot_path = match self.verify_confined_staging_slot(Path::new(&sf.staging_slot)) {
                Ok(p) => p,
                Err(e) => {
                    for v in &verified {
                        let _ = fs::remove_file(&v.slot_path);
                    }
                    return Err(e);
                }
            };
            let (mut f, fmeta) = match open_read_nofollow_nonblock(&slot_path, "staging slot") {
                Ok(res) => res,
                Err(e) => {
                    for v in &verified {
                        let _ = fs::remove_file(&v.slot_path);
                    }
                    return Err(e);
                }
            };
            if !has_single_hardlink(&fmeta) {
                for v in &verified {
                    let _ = fs::remove_file(&v.slot_path);
                }
                return Err(BlobError::InvalidPath(
                    "staging slot must not be hard-linked".to_owned(),
                ));
            }
            let _ = apply_nocache_hint(&f);

            let piece_len = report.manifest.piece_length as usize;
            let piece_leaves = bep52_piece_leaves(sf.byte_len, report.manifest.piece_length);
            let mut file_b3 = blake3::Hasher::new();
            let mut buf = [0u8; VERIFY_BUF_BYTES];
            let mut file_bytes = 0u64;
            let mut piece_acc: Vec<u8> = if expected_entry.is_some() {
                Vec::with_capacity(piece_len.min(1024 * 1024))
            } else {
                Vec::new()
            };
            let mut file_piece_hashes: Vec<[u8; 32]> = Vec::new();
            let mut raw_single = if single_file && expected_entry.is_none() {
                Vec::with_capacity(
                    usize::try_from(sf.byte_len)
                        .unwrap_or(0)
                        .min(16 * 1024 * 1024),
                )
            } else {
                Vec::new()
            };
            let read_res = (|| -> Result<(), BlobError> {
                loop {
                    let n = f
                        .read(&mut buf)
                        .map_err(|e| BlobError::Io(format!("read staging slot: {e}")))?;
                    if n == 0 {
                        break;
                    }
                    file_bytes = file_bytes
                        .checked_add(n as u64)
                        .ok_or(BlobError::PointerEquivocation)?;
                    let next_total = total_bytes
                        .checked_add(file_bytes)
                        .ok_or(BlobError::PointerEquivocation)?;
                    if file_bytes > max_bytes || next_total > max_bytes {
                        return Err(BlobError::QuotaExceeded {
                            requested_bytes: file_bytes.max(next_total),
                            cap_bytes: max_bytes,
                        });
                    }
                    if file_bytes > sf.byte_len {
                        return Err(BlobError::PointerEquivocation);
                    }
                    file_b3.update(&buf[..n]);
                    whole_b3.update(&buf[..n]);
                    whole_sha.update(&buf[..n]);
                    if expected_entry.is_some() {
                        let mut cursor = &buf[..n];
                        while !cursor.is_empty() {
                            let need = piece_len - piece_acc.len();
                            let take = need.min(cursor.len());
                            piece_acc.extend_from_slice(&cursor[..take]);
                            cursor = &cursor[take..];
                            if piece_acc.len() == piece_len {
                                file_piece_hashes
                                    .push(compute_bep52_piece_hash(&piece_acc, piece_leaves));
                                piece_acc.clear();
                            }
                        }
                    } else if single_file
                        && raw_single.len() + n <= MAX_SINGLE_FILE_MERKLE_MEM_BYTES
                    {
                        raw_single.extend_from_slice(&buf[..n]);
                    }
                }
                if expected_entry.is_some() && !piece_acc.is_empty() {
                    file_piece_hashes.push(compute_bep52_piece_hash(&piece_acc, piece_leaves));
                    piece_acc.clear();
                }
                Ok(())
            })();
            let _ = flush_and_drop_page_cache(&f, 0, file_bytes);
            drop(f);

            if let Err(e) = read_res {
                let _ = fs::remove_file(&slot_path);
                for v in &verified {
                    let _ = fs::remove_file(&v.slot_path);
                }
                return Err(e);
            }
            if file_bytes != sf.byte_len {
                let _ = fs::remove_file(&slot_path);
                for v in &verified {
                    let _ = fs::remove_file(&v.slot_path);
                }
                return Err(BlobError::PointerEquivocation);
            }

            let file_digest = *file_b3.finalize().as_bytes();
            let digest_hex = hex_lower(&file_digest);
            if let Some(exp) = expected_entry {
                let root_ok = if file_bytes == 0 {
                    exp.pieces_root.is_none() && file_piece_hashes.is_empty()
                } else if let Some(exp_root) = exp.pieces_root {
                    let actual_root = compute_bep52_merkle_root_from_pieces(
                        &file_piece_hashes,
                        &bep52_piece_pad(report.manifest.piece_length),
                    );
                    ct_eq_32(&actual_root, &exp_root)
                } else {
                    false
                };
                if !root_ok {
                    let _ = fs::remove_file(&slot_path);
                    for v in &verified {
                        let _ = fs::remove_file(&v.slot_path);
                    }
                    return Err(BlobError::PointerEquivocation);
                }
            } else if single_file {
                if digest_hex != report.manifest.digests.iroh_blake3 {
                    let _ = fs::remove_file(&slot_path);
                    return Err(BlobError::PointerEquivocation);
                }
                if (raw_single.len() as u64 == file_bytes) || file_bytes == 0 {
                    let actual_merkle = compute_bep52_merkle_root(&raw_single, piece_len);
                    if !ct_eq_32(&actual_merkle, &manifest_root_bytes) {
                        let _ = fs::remove_file(&slot_path);
                        return Err(BlobError::PointerEquivocation);
                    }
                }
            }

            total_bytes = total_bytes
                .checked_add(file_bytes)
                .ok_or(BlobError::PointerEquivocation)?;
            verified.push(VerifiedSlot {
                slot_path,
                file_idx: sf.file_idx,
                clean_rel,
                file_bytes,
                file_digest,
                dest: cas_root.join(&digest_hex),
            });
        }

        let agg_b3 = hex_lower(whole_b3.finalize().as_bytes());
        let agg_sha = hex_lower(&whole_sha.finalize());
        let sha_mismatch = report
            .manifest
            .digests
            .file_sha256
            .as_deref()
            .is_some_and(|expected_sha| agg_sha != expected_sha);
        let b3_mismatch = verify_aggregate_blake3 && agg_b3 != report.manifest.digests.iroh_blake3;
        if total_bytes != report.manifest.total_bytes || b3_mismatch || sha_mismatch {
            for v in &verified {
                let _ = fs::remove_file(&v.slot_path);
            }
            return Err(BlobError::PointerEquivocation);
        }

        // Phase 2: promote all verified files into CAS.
        let mut db_rows = Vec::with_capacity(verified.len());
        let mut promoted = Vec::with_capacity(verified.len());
        for v in verified {
            move_verified_slot_to_dest(&v.slot_path, &v.dest, "CAS")?;
            db_rows.push(BlobManifestFileRow {
                manifest_root: manifest_root_bytes,
                file_idx: v.file_idx,
                rel_path: v.clean_rel,
                byte_len: v.file_bytes,
                cas_digest: v.file_digest,
                torrent_meta_blake3: meta_b3,
            });
            promoted.push(v.dest);
        }

        self.collab_db
            .put_blob_manifest_files(&db_rows)
            .map_err(|e| BlobError::Io(format!("persist blob_manifest_files: {e}")))?;

        let sanitized_hosts: Vec<String> = report
            .audit
            .tracker_hosts_sanitized
            .iter()
            .take(MAX_AUDIT_TRACKER_HOSTS)
            .map(|h| sanitize_url_for_audit(h))
            .collect();
        let ext_val = serde_json::json!({
            "manifest_name": report.manifest.name,
            "iroh_blake3": report.manifest.digests.iroh_blake3,
            "dht_packets_sent": report.audit.dht_packets_sent,
            "pex_peers_exchanged": report.audit.pex_peers_exchanged,
            "lsd_packets_sent": report.audit.lsd_packets_sent,
            "ssrf_tracker_blocks": report.audit.ssrf_tracker_blocks,
            "byzantine_pieces_dropped": report.audit.byzantine_pieces_dropped,
            "egress_enforcement": report.audit.egress_enforcement,
            "tracker_hosts_sanitized": sanitized_hosts,
        });
        let ext_jcs = to_jcs(&ext_val).map_err(|e| BlobError::Io(format!("ext_jcs: {e}")))?;
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(1),
            event_id: Uuid::now_v7(),
            category: AuditCategory::BlobTransfer,
            actor: "srxd".to_owned(),
            payload_jcs: ext_jcs,
            created_ns: now_ns,
        };
        audit
            .append_idempotent(&entry)
            .map_err(|e| BlobError::Io(format!("append blob audit: {e}")))?;

        Ok(promoted)
    }

    /// Imports a local regular file or directory tree into `<state_dir>/blobs/blake3/<hex>` and
    /// returns its canonical `BEP 52` pointer manifest.
    pub fn import_local_artifact(
        &self,
        req: &BlobImportRequest,
    ) -> Result<BlobPointerManifest, String> {
        let src = Path::new(&req.source_path);
        validate_clean_path(src, "import source").map_err(|e| format!("{e:?}"))?;
        let clean_name = validate_torrent_rel_path(&req.name).map_err(|e| e.to_string())?;
        let byte_cap = self.config.max_fetch_bytes.min(self.config.cas_quota_bytes);
        let src_meta = fs::symlink_metadata(src).map_err(|e| format!("stat import source: {e}"))?;
        if src_meta.file_type().is_symlink() {
            return Err("import source must not be a symlink".to_owned());
        }
        if src_meta.file_type().is_dir() {
            if clean_name.contains('/') {
                return Err("directory import name must be a single path segment".to_owned());
            }
            let mut discovered = Vec::new();
            collect_regular_files_no_symlinks(&clean_name, src, &[], 0, &mut discovered)?;
            if discovered.is_empty() {
                return Err("import directory contains zero regular files".to_owned());
            }
            discovered.sort_by(|a, b| cmp_bep52_rel_path(&a.0, &b.0));

            ensure_non_symlink_dir(&self.blobs_dir(), "blobs dir").map_err(|e| format!("{e:?}"))?;
            let cas_root = self.blobs_dir().join("blake3");
            ensure_non_symlink_dir(&cas_root, "CAS dir").map_err(|e| format!("{e:?}"))?;

            let mut total_bytes = 0u64;
            let mut whole_b3 = blake3::Hasher::new();
            let mut whole_sha = Sha256::new();
            let mut bep52_entries = Vec::with_capacity(discovered.len());
            let mut piece_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
            let mut file_digests: Vec<([u8; 32], u64, String)> =
                Vec::with_capacity(discovered.len());

            for (rel, path) in &discovered {
                let (file, fmeta) = open_read_nofollow_nonblock(path, "import source file")
                    .map_err(|e| format!("{e:?}"))?;
                let remaining = byte_cap.saturating_sub(total_bytes);
                if fmeta.len() > remaining {
                    return Err(format!(
                        "import directory exceeds quota ({} > {byte_cap} bytes)",
                        total_bytes.saturating_add(fmeta.len())
                    ));
                }
                let mut bytes = Vec::with_capacity(
                    usize::try_from(fmeta.len())
                        .unwrap_or(0)
                        .min(16 * 1024 * 1024),
                );
                file.take(remaining.saturating_add(1))
                    .read_to_end(&mut bytes)
                    .map_err(|e| format!("read import file '{rel}': {e}"))?;
                if bytes.len() as u64 > remaining {
                    return Err(format!("import directory exceeds quota ({byte_cap} bytes)"));
                }
                total_bytes = total_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| "import total_bytes overflow".to_owned())?;
                whole_b3.update(&bytes);
                whole_sha.update(&bytes);

                let file_b3 = *blake3::hash(&bytes).as_bytes();
                let b3_hex = hex_lower(&file_b3);
                let dest = cas_root.join(&b3_hex);
                match fs::symlink_metadata(&dest) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                            return Err(
                                "CAS destination must be a regular non-symlink file".to_owned()
                            );
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        write_atomic_private_file(&dest, &bytes, 0o400, "CAS blob")
                            .map_err(|err| format!("{err:?}"))?;
                    }
                    Err(e) => return Err(format!("stat CAS destination: {e}")),
                }

                let (pieces_root, piece_hashes) =
                    compute_bep52_file_piece_hashes(&bytes, MIN_BLOB_PIECE_LENGTH)
                        .map_err(|e| format!("compute_bep52_file_piece_hashes: {e}"))?;
                if let Some(root) = pieces_root
                    && piece_hashes.len() > 1
                {
                    piece_layers.insert(root, piece_hashes);
                }
                bep52_entries.push(Bep52FileEntry {
                    rel_path: rel.clone(),
                    byte_len: bytes.len() as u64,
                    pieces_root,
                });
                file_digests.push((file_b3, bytes.len() as u64, rel.clone()));
            }

            validate_file_list_collisions(&bep52_entries).map_err(|e| e.to_string())?;
            let torrent_bytes = encode_bep52_torrent_v2(
                &clean_name,
                req.private,
                MIN_BLOB_PIECE_LENGTH,
                &bep52_entries,
                &piece_layers,
            )
            .map_err(|e| format!("encode_bep52_torrent_v2: {e}"))?;
            let parsed = parse_bep52_torrent(&torrent_bytes)
                .map_err(|e| format!("self-verify imported dir torrent: {e}"))?;
            let info_hash_v2 = parsed.btmh_sha256;
            let meta_b3 = *blake3::hash(&torrent_bytes).as_bytes();
            let meta_dest = cas_root.join(hex_lower(&meta_b3));
            match fs::symlink_metadata(&meta_dest) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(
                            "CAS torrent metadata destination must be a regular non-symlink file"
                                .to_owned(),
                        );
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    write_atomic_private_file(
                        &meta_dest,
                        &torrent_bytes,
                        0o400,
                        "CAS torrent metadata blob",
                    )
                    .map_err(|err| format!("{err:?}"))?;
                }
                Err(e) => return Err(format!("stat CAS torrent metadata destination: {e}")),
            }

            let db_rows: Vec<BlobManifestFileRow> = file_digests
                .into_iter()
                .enumerate()
                .map(
                    |(idx, (cas_digest, byte_len, rel_path))| BlobManifestFileRow {
                        manifest_root: info_hash_v2,
                        file_idx: idx as u32,
                        rel_path,
                        byte_len,
                        cas_digest,
                        torrent_meta_blake3: Some(meta_b3),
                    },
                )
                .collect();
            self.collab_db
                .put_blob_manifest_files(&db_rows)
                .map_err(|e| format!("persist import manifest rows: {e}"))?;

            let file_count = u32::try_from(db_rows.len())
                .map_err(|_| "import file count exceeds u32".to_owned())?;
            let mut manifest = BlobPointerManifest {
                schema_version: BLOB_POINTER_SCHEMA_VERSION,
                name: clean_name,
                private: req.private,
                total_bytes,
                piece_length: MIN_BLOB_PIECE_LENGTH,
                file_count,
                artifact_kind: req.artifact_kind,
                digests: BlobDigestSet {
                    btmh_sha256: hex_lower(&info_hash_v2),
                    iroh_blake3: hex_lower(whole_b3.finalize().as_bytes()),
                    btih_sha1: None,
                    file_sha256: Some(hex_lower(&whole_sha.finalize())),
                },
                torrent_meta_blake3: Some(hex_lower(&meta_b3)),
                hints: BlobHints::default(),
                sshsig: None,
            };
            let _ = blob_manifest_signing_jcs(&manifest).map_err(|e| e.to_string())?;
            if req.sign_sshsig {
                let sk = self.load_or_create_signing_key()?;
                sign_blob_pointer_manifest(&mut manifest, &sk)
                    .map_err(|e| format!("sign pointer manifest: {e}"))?;
            }
            return Ok(manifest);
        }
        let (file, fmeta) =
            open_read_nofollow_nonblock(src, "import source").map_err(|e| format!("{e:?}"))?;
        if fmeta.len() > byte_cap {
            return Err(format!(
                "import source exceeds quota ({} > {byte_cap} bytes)",
                fmeta.len()
            ));
        }
        let mut bytes = Vec::with_capacity(
            usize::try_from(fmeta.len())
                .unwrap_or(0)
                .min(16 * 1024 * 1024),
        );
        file.take(byte_cap.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read import source: {e}"))?;
        if bytes.len() as u64 > byte_cap {
            return Err(format!("import source exceeds quota ({byte_cap} bytes)"));
        }

        let b3 = *blake3::hash(&bytes).as_bytes();
        let merkle = if bytes.is_empty() {
            compute_bep52_merkle_root(&bytes, MIN_BLOB_PIECE_LENGTH as usize)
        } else {
            let (root_opt, _) = compute_bep52_file_piece_hashes(&bytes, MIN_BLOB_PIECE_LENGTH)
                .map_err(|e| format!("compute_bep52_file_piece_hashes: {e}"))?;
            root_opt.unwrap_or_else(|| {
                compute_bep52_merkle_root(&bytes, MIN_BLOB_PIECE_LENGTH as usize)
            })
        };
        let sha_hex = hex_lower(&Sha256::digest(&bytes));
        let b3_hex = hex_lower(&b3);
        let merkle_hex = hex_lower(&merkle);

        ensure_non_symlink_dir(&self.blobs_dir(), "blobs dir").map_err(|e| format!("{e:?}"))?;
        let cas_root = self.blobs_dir().join("blake3");
        ensure_non_symlink_dir(&cas_root, "CAS dir").map_err(|e| format!("{e:?}"))?;
        let dest = cas_root.join(&b3_hex);
        match fs::symlink_metadata(&dest) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err("CAS destination must be a regular non-symlink file".to_owned());
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                write_atomic_private_file(&dest, &bytes, 0o400, "CAS blob")
                    .map_err(|err| format!("{err:?}"))?;
            }
            Err(e) => return Err(format!("stat CAS destination: {e}")),
        }

        let row = BlobManifestFileRow {
            manifest_root: merkle,
            file_idx: 0,
            rel_path: clean_name.clone(),
            byte_len: bytes.len() as u64,
            cas_digest: b3,
            torrent_meta_blake3: None,
        };
        self.collab_db
            .put_blob_manifest_files(&[row])
            .map_err(|e| format!("persist import manifest row: {e}"))?;

        let mut manifest = BlobPointerManifest {
            schema_version: BLOB_POINTER_SCHEMA_VERSION,
            name: clean_name,
            private: req.private,
            total_bytes: bytes.len() as u64,
            piece_length: MIN_BLOB_PIECE_LENGTH,
            file_count: 1,
            artifact_kind: req.artifact_kind,
            digests: BlobDigestSet {
                btmh_sha256: merkle_hex,
                iroh_blake3: b3_hex,
                btih_sha1: None,
                file_sha256: Some(sha_hex),
            },
            torrent_meta_blake3: None,
            hints: BlobHints::default(),
            sshsig: None,
        };
        let _ = blob_manifest_signing_jcs(&manifest).map_err(|e| e.to_string())?;
        if req.sign_sshsig {
            let sk = self.load_or_create_signing_key()?;
            sign_blob_pointer_manifest(&mut manifest, &sk)
                .map_err(|e| format!("sign pointer manifest: {e}"))?;
        }
        Ok(manifest)
    }

    /// Exports a deterministic `BEP 52` `.torrent` file from persisted `srx-collab.db` rows.
    pub fn export_torrent(&self, req: &BlobExportRequest) -> Result<BlobExportResponse, String> {
        let root = decode_hex_32(&req.name).map_err(|e| format!("{e:?}"))?;
        let out_path = Path::new(&req.out_path);
        validate_clean_path(out_path, "export out_path").map_err(|e| format!("{e:?}"))?;
        if let Ok(meta) = fs::symlink_metadata(out_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err("export out_path must not be a symlink or directory".to_owned());
        }
        let rows = self
            .collab_db
            .list_blob_manifest_files(&root)
            .map_err(|e| format!("list_blob_manifest_files: {e}"))?;
        if rows.is_empty() {
            return Err("manifest not found in srx-collab.db".to_owned());
        }
        let torrent_name = if rows.len() > 1 {
            let first_prefix = rows[0].rel_path.split('/').next().unwrap_or("");
            if !first_prefix.is_empty()
                && rows.iter().all(|r| {
                    r.rel_path.starts_with(first_prefix)
                        && r.rel_path.as_bytes().get(first_prefix.len()) == Some(&b'/')
                })
            {
                first_prefix
            } else {
                rows[0]
                    .rel_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&rows[0].rel_path)
            }
        } else {
            rows[0]
                .rel_path
                .rsplit('/')
                .next()
                .unwrap_or(&rows[0].rel_path)
        };
        let cas_root = self.blobs_dir().join("blake3");
        let byte_cap = self.config.max_fetch_bytes;
        let mut files = Vec::with_capacity(rows.len());
        let mut piece_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
        for r in &rows {
            if r.byte_len == 0 {
                files.push(Bep52FileEntry {
                    rel_path: r.rel_path.clone(),
                    byte_len: 0,
                    pieces_root: None,
                });
                continue;
            }
            let cas_path = cas_root.join(hex_lower(&r.cas_digest));
            let (file, fmeta) =
                open_read_nofollow_nonblock(&cas_path, "CAS blob").map_err(|e| format!("{e:?}"))?;
            if fmeta.len() > byte_cap {
                return Err(format!(
                    "CAS blob exceeds export cap ({} > {byte_cap} bytes)",
                    fmeta.len()
                ));
            }
            let mut bytes = Vec::with_capacity(
                usize::try_from(fmeta.len())
                    .unwrap_or(0)
                    .min(16 * 1024 * 1024),
            );
            file.take(byte_cap.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|e| format!("read CAS blob: {e}"))?;
            if bytes.len() as u64 > byte_cap {
                return Err(format!("CAS blob exceeds export cap ({byte_cap} bytes)"));
            }
            let (pieces_root, piece_hashes) =
                compute_bep52_file_piece_hashes(&bytes, MIN_BLOB_PIECE_LENGTH)
                    .map_err(|e| format!("compute_bep52_file_piece_hashes: {e}"))?;
            if let Some(file_root) = pieces_root
                && piece_hashes.len() > 1
            {
                piece_layers.insert(file_root, piece_hashes);
            }
            files.push(Bep52FileEntry {
                rel_path: r.rel_path.clone(),
                byte_len: r.byte_len,
                pieces_root,
            });
        }
        let torrent_bytes = encode_bep52_torrent_v2(
            torrent_name,
            !req.public,
            MIN_BLOB_PIECE_LENGTH,
            &files,
            &piece_layers,
        )
        .map_err(|e| format!("encode_bep52_torrent_v2: {e}"))?;
        let parsed = parse_bep52_torrent(&torrent_bytes)
            .map_err(|e| format!("self-verify exported torrent: {e}"))?;
        write_atomic_private_file(out_path, &torrent_bytes, 0o600, ".torrent")
            .map_err(|e| format!("{e:?}"))?;
        Ok(BlobExportResponse {
            out_path: req.out_path.clone(),
            bytes: torrent_bytes.len() as u64,
            btmh_sha256: hex_lower(&parsed.btmh_sha256),
        })
    }

    fn read_existing_signing_key(&self) -> Result<Option<SigningKey>, String> {
        let blobs_dir = self.blobs_dir();
        match fs::symlink_metadata(&blobs_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err("blobs dir must be a regular non-symlink directory".to_owned());
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("stat blobs dir: {e}")),
        }
        let key_path = blobs_dir.join(BLOB_SIGNING_KEY_FILENAME);
        let pre = match fs::symlink_metadata(&key_path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("stat blob signing key: {e}")),
        };
        if pre.file_type().is_symlink() || !pre.file_type().is_file() {
            return Err("blob signing key must be a regular non-symlink file".to_owned());
        }
        if pre.len() != 32 {
            return Err("corrupt blob signing key length".to_owned());
        }
        let (file, post) = open_read_nofollow_nonblock(&key_path, "blob signing key")
            .map_err(|e| format!("{e:?}"))?;
        if !post.file_type().is_file() || post.len() != 32 {
            return Err("corrupt blob signing key metadata".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
                return Err("blob signing key changed during open".to_owned());
            }
            if post.nlink() != 1 {
                return Err("blob signing key must not be hard-linked".to_owned());
            }
            if (post.mode() & 0o077) != 0 {
                return Err("blob signing key permissions must be owner-only (0600)".to_owned());
            }
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(32));
        file.take(33)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read blob signing key: {e}"))?;
        if raw.len() != 32 {
            return Err("corrupt blob signing key length".to_owned());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw);
        if seed.iter().all(|&b| b == 0) {
            return Err("blob signing key must not be all zeros".to_owned());
        }
        let sk = SigningKey::from_bytes(&seed);
        if sk.verifying_key().is_weak() {
            return Err("blob signing key is a weak Ed25519 key".to_owned());
        }
        Ok(Some(sk))
    }

    /// Loads or creates the host `0o600` Ed25519 blob pointer signing key.
    pub fn load_or_create_signing_key(&self) -> Result<SigningKey, String> {
        ensure_non_symlink_dir(&self.blobs_dir(), "blobs dir").map_err(|e| format!("{e:?}"))?;
        if let Some(sk) = self.read_existing_signing_key()? {
            return Ok(sk);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| format!("CSPRNG failed: {e}"))?;
        if seed.iter().all(|&b| b == 0) {
            return Err("CSPRNG produced zero signing key".to_owned());
        }
        let sk = SigningKey::from_bytes(&seed);
        if sk.verifying_key().is_weak() {
            return Err("CSPRNG produced weak Ed25519 signing key".to_owned());
        }
        let key_path = self.blobs_dir().join(BLOB_SIGNING_KEY_FILENAME);
        if let Err(err) = write_private_new_file(&key_path, seed.as_ref(), "blob signing key") {
            if let Ok(Some(existing)) = self.read_existing_signing_key() {
                return Ok(existing);
            }
            return Err(format!("{err:?}"));
        }
        Ok(sk)
    }

    /// Returns the host blob signing [`VerifyingKey`] without creating a key on disk.
    pub fn signing_verifying_key(&self) -> Result<Option<VerifyingKey>, String> {
        self.read_existing_signing_key()
            .map(|opt| opt.map(|sk| sk.verifying_key()))
    }

    /// Verifies a pointer manifest `SSHSIG` against `extra_trusted_keys` plus the host key.
    pub fn verify_pointer_sshsig(
        &self,
        manifest: &BlobPointerManifest,
        extra_trusted_keys: &[VerifyingKey],
    ) -> Result<(), BlobError> {
        if extra_trusted_keys.len() > MAX_EXTRA_TRUSTED_BLOB_KEYS {
            return Err(BlobError::PointerEquivocation);
        }
        if extra_trusted_keys
            .iter()
            .any(|vk| vk.to_bytes() == [0u8; 32] || vk.is_weak())
        {
            return Err(BlobError::PointerEquivocation);
        }
        let mut allowed = extra_trusted_keys.to_vec();
        if let Some(local_vk) = self.signing_verifying_key().map_err(BlobError::Io)? {
            allowed.push(local_vk);
        }
        if allowed.is_empty() {
            return Err(BlobError::PointerEquivocation);
        }
        verify_blob_pointer_manifest(manifest, &allowed).map_err(|_| BlobError::PointerEquivocation)
    }

    /// Evaluates `Cedar` `inv-12a..12d` for a target and counts stripped advisory hints.
    pub fn explain_target(
        &self,
        req: &BlobExplainRequest,
        egress_tier: EgressTier,
        policy: &CedarPolicyEngine,
        now_ns: i64,
    ) -> Result<BlobExplainResponse, String> {
        self.explain_target_with_context(req, "User", false, &[], egress_tier, policy, now_ns)
    }

    /// Evaluates `Cedar` `inv-12a..12d` with caller principal, approval flag, and trusted keys.
    #[allow(clippy::too_many_arguments)]
    pub fn explain_target_with_context(
        &self,
        req: &BlobExplainRequest,
        principal_type: &str,
        human_approved: bool,
        extra_trusted_keys: &[VerifyingKey],
        egress_tier: EgressTier,
        policy: &CedarPolicyEngine,
        now_ns: i64,
    ) -> Result<BlobExplainResponse, String> {
        let lower = req.target.to_ascii_lowercase();
        let sanitized_target = sanitize_url_for_audit(&req.target);
        if !matches!(principal_type, "User" | "Agent" | "Worker") {
            return Ok(BlobExplainResponse {
                target: sanitized_target,
                egress_tier,
                allowed: false,
                reason: "invalid_principal_type".to_owned(),
                stripped_hints: 0,
            });
        }
        if req.target.is_empty()
            || req.target.len() > MAX_WEBSEED_URL_BYTES
            || has_control_or_bidi_blob(&req.target)
        {
            return Ok(BlobExplainResponse {
                target: sanitized_target,
                egress_tier,
                allowed: false,
                reason: "invalid_target".to_owned(),
                stripped_hints: 0,
            });
        }
        let (is_public, stripped_hints, pinned_allowlist_match, source_trust_rank) =
            if lower.ends_with(".toml") && fs::symlink_metadata(&req.target).is_ok() {
                let path = Path::new(&req.target);
                let Ok((file, fmeta)) = open_read_nofollow_nonblock(path, "pointer manifest")
                else {
                    return Ok(BlobExplainResponse {
                        target: sanitized_target,
                        egress_tier,
                        allowed: false,
                        reason: "invalid_blob_pointer: unreadable or symlink".to_owned(),
                        stripped_hints: 0,
                    });
                };
                if fmeta.len() > MAX_BLOB_POINTER_BYTES as u64 {
                    return Ok(BlobExplainResponse {
                        target: sanitized_target,
                        egress_tier,
                        allowed: false,
                        reason: "invalid_blob_pointer: oversized".to_owned(),
                        stripped_hints: 0,
                    });
                }
                let mut raw_bytes = Vec::new();
                if file
                    .take(MAX_BLOB_POINTER_BYTES as u64 + 1)
                    .read_to_end(&mut raw_bytes)
                    .is_err()
                    || raw_bytes.len() > MAX_BLOB_POINTER_BYTES
                {
                    return Ok(BlobExplainResponse {
                        target: sanitized_target,
                        egress_tier,
                        allowed: false,
                        reason: "invalid_blob_pointer: read error or oversized".to_owned(),
                        stripped_hints: 0,
                    });
                }
                let Ok(raw_str) = std::str::from_utf8(&raw_bytes) else {
                    return Ok(BlobExplainResponse {
                        target: sanitized_target,
                        egress_tier,
                        allowed: false,
                        reason: "invalid_blob_pointer: invalid UTF-8".to_owned(),
                        stripped_hints: 0,
                    });
                };
                let manifest = match parse_blob_pointer_toml(raw_str) {
                    Ok(m) => m,
                    Err(e) => {
                        return Ok(BlobExplainResponse {
                            target: sanitized_target,
                            egress_tier,
                            allowed: false,
                            reason: format!("invalid_blob_pointer: {e}"),
                            stripped_hints: 0,
                        });
                    }
                };
                let stripped = count_stripped_hints(
                    &manifest.hints.trackers,
                    &manifest.hints.webseeds,
                    &self.config.allowed_webseed_hosts,
                );
                let verified = manifest.sshsig.is_some()
                    && self
                        .verify_pointer_sshsig(&manifest, extra_trusted_keys)
                        .is_ok();
                let rank = if verified {
                    TrustRank::VerifiedArtifact
                } else {
                    TrustRank::RepoUnverified
                };
                (!manifest.private, stripped, verified, rank)
            } else if lower.ends_with(".torrent") && fs::symlink_metadata(&req.target).is_ok() {
                match parse_local_torrent_for_fetch(Path::new(&req.target)) {
                    Ok((parsed, _, hints)) => {
                        let stripped = count_stripped_hints(
                            &hints.trackers,
                            &hints.webseeds,
                            &self.config.allowed_webseed_hosts,
                        );
                        (!parsed.private, stripped, false, TrustRank::RepoUnverified)
                    }
                    Err(e) => {
                        return Ok(BlobExplainResponse {
                            target: sanitized_target,
                            egress_tier,
                            allowed: false,
                            reason: format!("invalid_torrent: {e:?}"),
                            stripped_hints: 0,
                        });
                    }
                }
            } else if lower.starts_with("magnet:") {
                match srx_kernel::collab::parse_magnet_v2_uri(&req.target) {
                    Ok(parsed) => {
                        let stripped = count_stripped_hints(
                            &parsed.trackers,
                            &parsed.webseeds,
                            &self.config.allowed_webseed_hosts,
                        );
                        (true, stripped, false, TrustRank::RepoUnverified)
                    }
                    Err(e) => {
                        return Ok(BlobExplainResponse {
                            target: sanitized_target,
                            egress_tier,
                            allowed: false,
                            reason: format!("invalid_magnet_v2: {e}"),
                            stripped_hints: 0,
                        });
                    }
                }
            } else {
                let is_pub = lower.starts_with("https://") || lower.starts_with("http://");
                let count = lower
                    .split_once('?')
                    .map(|(_, query)| {
                        query
                            .split('&')
                            .filter(|part| part.starts_with("tr=") || part.starts_with("ws="))
                            .count()
                    })
                    .unwrap_or(0);
                (
                    is_pub,
                    u32::try_from(count).unwrap_or(u32::MAX),
                    false,
                    TrustRank::RepoUnverified,
                )
            };

        let ctx = PolicyContext {
            session_id: SessionId([0u8; 16]),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank,
            action_risk: ActionRisk::ExternalMutation,
            human_approved,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            has_verified_tier3_override: false,
            pinned_allowlist_match,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::Cli,
            peer_role: "operator".to_owned(),
            peer_verified: false,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            expected_source_digest: None,
            declassification: None,
        };
        let decision = policy
            .evaluate_with_blob_attrs(
                &PolicyRequest {
                    principal_type: principal_type.to_owned(),
                    principal_id: "operator".to_owned(),
                    action: "FetchBlob".to_owned(),
                    resource_type: "Repo".to_owned(),
                    resource_id: sanitized_target.clone(),
                    context: ctx,
                },
                is_public,
                now_ns,
            )
            .map_err(|e| format!("policy explain failed: {e}"))?;
        let (allowed, reason) = match decision.verdict {
            PolicyVerdict::Permit => (true, "permitted".to_owned()),
            PolicyVerdict::RequireApproval { advice_reason } => (false, advice_reason),
            PolicyVerdict::RequireDeclassification { rule_id, .. } => (false, rule_id),
            PolicyVerdict::Forbid { rule_id } => (false, rule_id),
        };
        Ok(BlobExplainResponse {
            target: sanitized_target,
            egress_tier,
            allowed,
            reason,
            stripped_hints,
        })
    }

    /// Returns active blob swarm summaries (in-flight fetches and active seeders).
    pub fn status(&self, req: &BlobStatusRequest) -> BlobStatusResponse {
        let mut active: Vec<BlobSwarmSummary> = self
            .active_fetches
            .lock()
            .map(|m| {
                m.values()
                    .filter(|s| req.name.as_deref().is_none_or(|n| s.name == n))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if let Ok(seeders) = self.active_seeders.lock() {
            for s in seeders.values() {
                if req.name.as_deref().is_some_and(|n| n != s.root_digest) {
                    continue;
                }
                if active.iter().any(|a| a.root_digest == s.root_digest) {
                    continue;
                }
                active.push(BlobSwarmSummary {
                    name: s.root_digest.clone(),
                    root_digest: s.root_digest.clone(),
                    mode: if s.worker_id == WORKER_ID_BLOB_BT_BYTES {
                        BlobWorkerMode::BtPublic
                    } else {
                        BlobWorkerMode::IrohPrivate
                    },
                    state: BlobStageState::Seeding,
                    bytes_done: 0,
                    total_bytes: 0,
                    peers: 0,
                });
            }
        }
        BlobStatusResponse { active }
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_respawn_seeder_after_fetch(
        &self,
        req: &BlobFetchRequest,
        resp: &mut BlobFetchResponse,
        mode: BlobWorkerMode,
        egress_tier: EgressTier,
        ext_bytes: &[u8],
        now_ns: i64,
        use_seatbelt: bool,
    ) -> Result<(), BlobError> {
        if !req.seed_after || req.to_model {
            return Ok(());
        }
        let seed_public = !resp.manifest.private && mode == BlobWorkerMode::BtPublic;
        let seed_resp = self.seed_via_worker(
            &BlobSeedRequest {
                name: resp.manifest.digests.btmh_sha256.clone(),
                oneshot: false,
                idle_timeout_s: self.config.private_seed_idle_timeout_s.clamp(1, 3600),
                public: seed_public,
            },
            egress_tier,
            ext_bytes,
            now_ns,
            use_seatbelt,
        )?;
        resp.seed_session = Some(seed_resp);
        Ok(())
    }

    /// Stops a tracked active blob transfer or seeder by name or digest.
    pub fn stop(&self, req: &BlobStopRequest) {
        let _ = self.soft_unload_seeder(&req.id, self.soft_unload_grace_ms(), &[]);
        if let Ok(mut map) = self.active_fetches.lock() {
            map.retain(|k, v| k != &req.id && v.name != req.id);
        }
    }

    /// Gracefully sends `CMD_BLOB_WORKER_SOFT_UNLOAD` to a tracked seeder, waiting up to
    /// `deadline_ms` before falling back to process-group termination.
    pub fn soft_unload_seeder(&self, id: &str, deadline_ms: u64, ext_bytes: &[u8]) -> bool {
        let removed = self.active_seeders.lock().ok().and_then(|mut map| {
            let key = map
                .iter()
                .find(|(k, v)| k.as_str() == id || v.root_digest == id)
                .map(|(k, _)| k.clone())?;
            map.remove(&key)
        });
        let Some(mut seeder) = removed else {
            return false;
        };
        let clean = seeder.shutdown(deadline_ms, ext_bytes);
        self.finish_fetch(&seeder.root_digest);
        self.release_background_io_lease(seeder.lease_grant_id, SystemClock.now_ns());
        clean
    }

    /// Gracefully soft-unloads active seeders matching `revoked_worker_ids`, releasing their
    /// `BackgroundIo` leases after exit.
    pub fn soft_unload_seeders_for_workers(
        &self,
        revoked_worker_ids: &[[u8; 16]],
        deadline_ms: Option<u64>,
        ext_bytes: &[u8],
        now_ns: i64,
    ) -> usize {
        if revoked_worker_ids.is_empty() {
            return 0;
        }
        let drained: Vec<ActiveSeeder> = self
            .active_seeders
            .lock()
            .map(|mut map| {
                let keys: Vec<String> = map
                    .iter()
                    .filter(|(_, v)| revoked_worker_ids.contains(&v.worker_id))
                    .map(|(k, _)| k.clone())
                    .collect();
                keys.into_iter().filter_map(|k| map.remove(&k)).collect()
            })
            .unwrap_or_default();
        let grace_ms = deadline_ms.unwrap_or_else(|| self.soft_unload_grace_ms());
        let count = drained.len();
        for mut seeder in drained {
            let _ = seeder.shutdown(grace_ms, ext_bytes);
            self.finish_fetch(&seeder.root_digest);
            self.release_background_io_lease(seeder.lease_grant_id, now_ns);
        }
        count
    }

    /// Gracefully soft-unloads all active seeders and releases their `BackgroundIo` leases.
    pub fn soft_unload_all_seeders(
        &self,
        deadline_ms: Option<u64>,
        ext_bytes: &[u8],
        now_ns: i64,
    ) -> usize {
        let drained: Vec<ActiveSeeder> = self
            .active_seeders
            .lock()
            .map(|mut map| std::mem::take(&mut *map).into_values().collect())
            .unwrap_or_default();
        let grace_ms = deadline_ms.unwrap_or_else(|| self.soft_unload_grace_ms());
        let count = drained.len();
        for mut seeder in drained {
            let _ = seeder.shutdown(grace_ms, ext_bytes);
            self.finish_fetch(&seeder.root_digest);
            self.release_background_io_lease(seeder.lease_grant_id, now_ns);
        }
        count
    }

    /// Spawns a confined `srx-blob --mode iroh-private` seeder for a persisted manifest root
    /// or direct CAS `iroh_blake3` digest and returns its serialized `EndpointAddr`.
    pub fn seed_via_worker(
        &self,
        req: &BlobSeedRequest,
        egress_tier: EgressTier,
        ext_bytes: &[u8],
        now_ns: i64,
        use_seatbelt: bool,
    ) -> Result<BlobSeedResponse, BlobError> {
        if !self.config.enabled {
            return Err(BlobError::PolicyDenied(
                "blob distribution disabled by [collab.blob] enabled = false".to_owned(),
            ));
        }
        if egress_tier == EgressTier::AirgapLocal {
            return Err(BlobError::PolicyDenied(
                "seeding denied under EgressTier::AirgapLocal".to_owned(),
            ));
        }
        let (mode, worker_id) = if req.public {
            if egress_tier != EgressTier::InternetRelay {
                return Err(BlobError::PolicyDenied(
                    "public swarm seeding requires EgressTier::InternetRelay".to_owned(),
                ));
            }
            (BlobWorkerMode::BtPublic, WORKER_ID_BLOB_BT_BYTES)
        } else {
            (BlobWorkerMode::IrohPrivate, WORKER_ID_BLOB_IROH_BYTES)
        };
        if self.is_quarantined(worker_id, now_ns) {
            return Err(BlobError::WorkerQuarantined);
        }

        if self
            .active_seeders
            .lock()
            .map_err(|_| BlobError::Io("active_seeders poisoned".to_owned()))?
            .len()
            >= MAX_ACTIVE_SEEDERS
        {
            return Err(BlobError::Io(format!(
                "active seeder limit ({MAX_ACTIVE_SEEDERS}) reached"
            )));
        }

        ensure_non_symlink_dir(&self.blobs_dir(), "blobs dir")?;
        let cas_root = self.blobs_dir().join("blake3");
        ensure_non_symlink_dir(&cas_root, "CAS dir")?;
        let (root_digest, iroh_blake3, cas_file_path, seed_files, torrent_meta_cas_path) =
            if let Ok(root_bytes) = decode_hex_32(&req.name) {
                let rows = self
                    .collab_db
                    .list_blob_manifest_files(&root_bytes)
                    .map_err(|e| BlobError::Io(format!("list_blob_manifest_files: {e}")))?;
                if let Some(first) = rows.first() {
                    let b3_hex = hex_lower(&first.cas_digest);
                    let path = cas_root.join(&b3_hex);
                    let meta = fs::symlink_metadata(&path)
                        .map_err(|e| BlobError::Io(format!("stat CAS blob: {e}")))?;
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(BlobError::InvalidPath(
                            "CAS blob must be a regular non-symlink file".to_owned(),
                        ));
                    }
                    let multi_files = if rows.len() > 1 {
                        let mut out = Vec::with_capacity(rows.len());
                        for r in &rows {
                            let r_hex = hex_lower(&r.cas_digest);
                            let r_path = cas_root.join(&r_hex);
                            let r_meta = fs::symlink_metadata(&r_path)
                                .map_err(|e| BlobError::Io(format!("stat CAS blob: {e}")))?;
                            if r_meta.file_type().is_symlink() || !r_meta.file_type().is_file() {
                                return Err(BlobError::InvalidPath(
                                    "CAS blob must be a regular non-symlink file".to_owned(),
                                ));
                            }
                            out.push(BlobWorkerSeedFile {
                                rel_path: r.rel_path.clone(),
                                byte_len: r.byte_len,
                                cas_file_path: r_path.to_string_lossy().into_owned(),
                            });
                        }
                        out
                    } else {
                        Vec::new()
                    };
                    let meta_cas_path = if let Some(meta_b3) = first.torrent_meta_blake3 {
                        let mp = cas_root.join(hex_lower(&meta_b3));
                        let ok = fs::symlink_metadata(&mp)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());
                        ok.then(|| mp.to_string_lossy().into_owned())
                    } else {
                        None
                    };
                    (req.name.clone(), b3_hex, path, multi_files, meta_cas_path)
                } else {
                    let path = cas_root.join(&req.name);
                    let meta = fs::symlink_metadata(&path).map_err(|_| {
                        BlobError::InvalidPath("manifest root or CAS digest not found".to_owned())
                    })?;
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(BlobError::InvalidPath(
                            "CAS blob must be a regular non-symlink file".to_owned(),
                        ));
                    }
                    (req.name.clone(), req.name.clone(), path, Vec::new(), None)
                }
            } else {
                return Err(BlobError::InvalidPath(
                "seed target must be a 64-hex non-zero lowercase btmh_sha256 or iroh_blake3 digest"
                    .to_owned(),
            ));
            };

        let mut lease_guard = BackgroundIoLeaseGuard {
            runtime: self,
            grant_id: self.acquire_background_io_lease(
                worker_id,
                u64::from(req.idle_timeout_s).max(60),
                now_ns,
            )?,
        };

        let bin_path = resolve_blob_worker_bin().map_err(BlobError::Io)?;
        ensure_non_symlink_dir(&self.staging_root(), "staging root")?;
        let staging_dir = self.staging_root().join(format!("seed-{}", Uuid::now_v7()));
        ensure_non_symlink_dir(&staging_dir, "seed staging dir")?;

        let plan = build_worker_jail_plan(
            mode,
            &bin_path,
            &cas_root,
            &staging_dir,
            egress_tier,
            use_seatbelt,
        );
        let mut handle = spawn_confined_process(&plan).map_err(|e| {
            let _ = fs::remove_dir_all(&staging_dir);
            BlobError::Io(format!("spawn srx-blob seeder: {e}"))
        })?;
        let Some(mut stdin) = handle.take_stdin() else {
            let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(BlobError::Io("srx-blob stdin pipe missing".to_owned()));
        };
        let Some(mut stdout) = handle.take_stdout() else {
            let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(BlobError::Io("srx-blob stdout pipe missing".to_owned()));
        };

        let mut next_tx_seq = 0u64;
        let mut rx_tracker = StreamSeqTracker::new();
        let w_req = BlobWorkerSeedRequest {
            root_digest: root_digest.clone(),
            iroh_blake3,
            cas_file_path: cas_file_path.to_string_lossy().into_owned(),
            oneshot: req.oneshot,
            idle_timeout_s: req.idle_timeout_s,
            files: seed_files,
            torrent_meta_cas_path,
        };
        let body = serde_json::to_vec(&w_req)
            .map_err(|e| BlobError::Io(format!("encode BlobWorkerSeedRequest: {e}")))?;
        if let Err(e) = send_worker_frame(
            &mut stdin,
            &mut next_tx_seq,
            CMD_BLOB_WORKER_SEED,
            ext_bytes,
            body,
        ) {
            let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
            let _ = fs::remove_dir_all(&staging_dir);
            let _ = self.record_worker_crash(worker_id, now_ns);
            return Err(BlobError::Io(e));
        }

        let resp_env = match recv_worker_frame(&mut stdout, &mut rx_tracker) {
            Ok(Some(env)) if env.kind == CMD_BLOB_WORKER_SEED => env,
            Ok(Some(other)) => {
                let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(BlobError::Io(format!(
                    "unexpected srx-blob reply kind {:#06x}",
                    other.kind
                )));
            }
            Ok(None) => {
                let exit_code = handle.wait().ok();
                if mode == BlobWorkerMode::BtPublic && exit_code == Some(3) {
                    let _ = fs::remove_dir_all(&staging_dir);
                    return Err(BlobError::V2WirePeersUnsupported);
                }
                if exit_code.is_none() {
                    let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
                }
                let _ = fs::remove_dir_all(&staging_dir);
                let _ = self.record_worker_crash(worker_id, now_ns);
                return Err(BlobError::Io(
                    "srx-blob exited before seed reply".to_owned(),
                ));
            }
            Err(e) => {
                let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
                let _ = fs::remove_dir_all(&staging_dir);
                let _ = self.record_worker_crash(worker_id, now_ns);
                return Err(BlobError::Io(e));
            }
        };

        let mut resp: BlobSeedResponse = serde_json::from_slice(&resp_env.body_bytes)
            .map_err(|e| BlobError::Io(format!("decode BlobSeedResponse: {e}")))?;
        if resp.trace_ctx_hex.is_none() {
            resp.trace_ctx_hex = extract_trace_ctx_hex(&resp_env.ext_bytes);
        }

        let prev_seeder = self.active_seeders.lock().ok().and_then(|mut seeders| {
            seeders.insert(
                root_digest.clone(),
                ActiveSeeder {
                    root_digest: root_digest.clone(),
                    worker_id,
                    lease_grant_id: lease_guard.disarm(),
                    handle,
                    stdin: Some(stdin),
                    stdout: Some(stdout),
                    next_tx_seq,
                    rx_tracker,
                    staging_dir,
                },
            )
        });
        if let Some(mut old) = prev_seeder {
            let _ = old.shutdown(self.soft_unload_grace_ms(), ext_bytes);
            self.release_background_io_lease(old.lease_grant_id, now_ns);
        }
        Ok(resp)
    }

    /// Spawns a confined `srx-blob --mode iroh-private` fetcher, enforces exit-before-verify
    /// (`chmod 0400`, single-pass `BLAKE3` + `BEP 52` + optional `SHA-256` verify, `srx-audit.db`
    /// append), and returns promoted CAS coordinates or `staged_model_path` for `to_model`.
    pub fn fetch_via_worker(
        &self,
        req: &BlobFetchRequest,
        egress_tier: EgressTier,
        audit_db: &Mutex<AuditStore>,
        ext_bytes: &[u8],
        now_ns: i64,
        use_seatbelt: bool,
    ) -> Result<BlobFetchResponse, BlobError> {
        if egress_tier == EgressTier::AirgapLocal {
            return Err(BlobError::PolicyDenied(
                "remote swarm fetch denied under EgressTier::AirgapLocal".to_owned(),
            ));
        }

        let mut expected_bep52_files: Option<Vec<Bep52FileEntry>> = None;
        let mut parsed_piece_layers: Option<BTreeMap<[u8; 32], Vec<[u8; 32]>>> = None;
        let mut torrent_webseeds: Vec<String> = Vec::new();
        let mut magnet_ut_metadata_mode = false;
        let mut magnet_root_bytes: Option<[u8; 32]> = None;
        let verify_aggregate_blake3 = !(req.target.ends_with(".torrent")
            || req.target.to_ascii_lowercase().starts_with("magnet:?"));
        let manifest = if req.target.ends_with(".torrent") {
            let (parsed, meta_b3, hints) = parse_local_torrent_for_fetch(Path::new(&req.target))?;
            let parsed_root_hex = hex_lower(&parsed.btmh_sha256);
            let meta_b3_hex = hex_lower(&meta_b3);
            torrent_webseeds = hints.webseeds.clone();
            let m = if let Some(inline) = req.manifest.clone() {
                if inline.digests.btmh_sha256 != parsed_root_hex
                    || inline.total_bytes != parsed.total_bytes
                    || inline.piece_length != parsed.piece_length
                    || inline.file_count as usize != parsed.files.len()
                    || inline.private != parsed.private
                {
                    return Err(BlobError::PointerEquivocation);
                }
                inline
            } else {
                let file_count = u32::try_from(parsed.files.len()).map_err(|_| {
                    BlobError::InvalidPath("torrent file count overflow".to_owned())
                })?;
                BlobPointerManifest {
                    schema_version: BLOB_POINTER_SCHEMA_VERSION,
                    name: parsed.name,
                    private: parsed.private,
                    total_bytes: parsed.total_bytes,
                    piece_length: parsed.piece_length,
                    file_count,
                    artifact_kind: if req.to_model {
                        BlobArtifactKind::ModelGguf
                    } else {
                        BlobArtifactKind::Dataset
                    },
                    digests: BlobDigestSet {
                        btmh_sha256: parsed_root_hex,
                        iroh_blake3: meta_b3_hex.clone(),
                        btih_sha1: parsed.btih_sha1.map(|h| hex_lower(&h)),
                        file_sha256: None,
                    },
                    torrent_meta_blake3: Some(meta_b3_hex),
                    hints: BlobHints {
                        trackers: hints.trackers,
                        webseeds: hints.webseeds,
                    },
                    sshsig: None,
                }
            };
            parsed_piece_layers = Some(parsed.piece_layers);
            expected_bep52_files = Some(parsed.files);
            m
        } else if req.target.to_ascii_lowercase().starts_with("magnet:?") {
            let parsed = parse_magnet_v2_uri(&req.target)
                .map_err(|e| BlobError::InvalidPath(e.to_string()))?;
            if parsed.total_bytes == Some(0) {
                return Err(BlobError::InvalidPath(
                    "BEP 52 magnet xl length must be positive".to_owned(),
                ));
            }
            let root_bytes = decode_hex_32(&parsed.btmh_sha256)?;
            let clean_name =
                validate_torrent_rel_path(parsed.display_name.as_deref().unwrap_or("magnet.bin"))
                    .map_err(|e| BlobError::InvalidPath(e.to_string()))?;
            if let Some(xl) = parsed.total_bytes {
                let m = if let Some(inline) = req.manifest.clone() {
                    if inline.digests.btmh_sha256 != parsed.btmh_sha256
                        || inline.total_bytes != xl
                        || inline.file_count != 1
                        || inline.private
                        || inline.name != clean_name
                    {
                        return Err(BlobError::PointerEquivocation);
                    }
                    inline
                } else {
                    BlobPointerManifest {
                        schema_version: BLOB_POINTER_SCHEMA_VERSION,
                        name: clean_name.clone(),
                        private: false,
                        total_bytes: xl,
                        piece_length: MIN_BLOB_PIECE_LENGTH,
                        file_count: 1,
                        artifact_kind: if req.to_model {
                            BlobArtifactKind::ModelGguf
                        } else {
                            BlobArtifactKind::Dataset
                        },
                        digests: BlobDigestSet {
                            btmh_sha256: parsed.btmh_sha256.clone(),
                            iroh_blake3: parsed.btmh_sha256.clone(),
                            btih_sha1: parsed.btih_sha1,
                            file_sha256: None,
                        },
                        torrent_meta_blake3: None,
                        hints: BlobHints {
                            trackers: parsed.trackers,
                            webseeds: parsed.webseeds,
                        },
                        sshsig: None,
                    }
                };
                expected_bep52_files = Some(vec![Bep52FileEntry {
                    rel_path: clean_name,
                    byte_len: xl,
                    pieces_root: Some(root_bytes),
                }]);
                m
            } else {
                if req.to_model {
                    return Err(BlobError::InvalidPath(
                        "to_model requires explicit manifest or .torrent with pinned digest"
                            .to_owned(),
                    ));
                }
                magnet_ut_metadata_mode = true;
                magnet_root_bytes = Some(root_bytes);
                if let Some(inline) = req.manifest.clone() {
                    if inline.digests.btmh_sha256 != parsed.btmh_sha256
                        || inline.private
                        || inline.total_bytes != 0
                        || inline.file_count != 0
                    {
                        return Err(BlobError::PointerEquivocation);
                    }
                    inline
                } else {
                    BlobPointerManifest {
                        schema_version: BLOB_POINTER_SCHEMA_VERSION,
                        name: clean_name,
                        private: false,
                        total_bytes: 0,
                        piece_length: MIN_BLOB_PIECE_LENGTH,
                        file_count: 0,
                        artifact_kind: BlobArtifactKind::Dataset,
                        digests: BlobDigestSet {
                            btmh_sha256: parsed.btmh_sha256.clone(),
                            iroh_blake3: parsed.btmh_sha256.clone(),
                            btih_sha1: parsed.btih_sha1,
                            file_sha256: None,
                        },
                        torrent_meta_blake3: None,
                        hints: BlobHints {
                            trackers: parsed.trackers,
                            webseeds: parsed.webseeds,
                        },
                        sshsig: None,
                    }
                }
            }
        } else if let Some(m) = req.manifest.clone() {
            m
        } else if req.target.ends_with(".toml") {
            let path = Path::new(&req.target);
            validate_clean_path(path, "pointer manifest")?;
            let (file, fmeta) = open_read_nofollow_nonblock(path, "pointer manifest")?;
            if fmeta.len() > MAX_BLOB_POINTER_BYTES as u64 {
                return Err(BlobError::PointerOversized);
            }
            let mut raw_bytes = Vec::with_capacity(
                usize::try_from(fmeta.len())
                    .unwrap_or(0)
                    .min(MAX_BLOB_POINTER_BYTES),
            );
            file.take(MAX_BLOB_POINTER_BYTES as u64 + 1)
                .read_to_end(&mut raw_bytes)
                .map_err(|e| BlobError::Io(format!("read pointer manifest: {e}")))?;
            if raw_bytes.len() > MAX_BLOB_POINTER_BYTES {
                return Err(BlobError::PointerOversized);
            }
            let raw = std::str::from_utf8(&raw_bytes)
                .map_err(|e| BlobError::InvalidPath(format!("pointer manifest UTF-8: {e}")))?;
            parse_blob_pointer_toml(raw).map_err(|e| BlobError::InvalidPath(e.to_string()))?
        } else {
            return Err(BlobError::InvalidPath(
                "fetch requires inline manifest or .srx/blobs/<name>.toml pointer path".to_owned(),
            ));
        };

        if !is_valid_piece_length(manifest.piece_length) {
            return Err(BlobError::InvalidPath(
                "invalid manifest piece_length".to_owned(),
            ));
        }
        let _ = validate_hex_field(&manifest.digests.btmh_sha256, "btmh_sha256")?;
        let _ = validate_hex_field(&manifest.digests.iroh_blake3, "iroh_blake3")?;
        if let Some(ref s) = manifest.digests.file_sha256 {
            let _ = validate_hex_field(s, "file_sha256")?;
        }

        let (mode, worker_id) = if manifest.private {
            (BlobWorkerMode::IrohPrivate, WORKER_ID_BLOB_IROH_BYTES)
        } else {
            if !self.config.enabled {
                return Err(BlobError::PolicyDenied(
                    "public swarms disabled by [collab.blob] enabled = false".to_owned(),
                ));
            }
            if egress_tier != EgressTier::InternetRelay {
                return Err(BlobError::PolicyDenied(
                    "public swarm fetch requires EgressTier::InternetRelay".to_owned(),
                ));
            }
            (BlobWorkerMode::BtPublic, WORKER_ID_BLOB_BT_BYTES)
        };

        if self.is_quarantined(worker_id, now_ns) {
            return Err(BlobError::WorkerQuarantined);
        }

        let mut webseed_candidates = torrent_webseeds;
        for ws in &manifest.hints.webseeds {
            if !webseed_candidates.contains(ws) {
                webseed_candidates.push(ws.clone());
            }
        }
        let allowlisted_webseeds =
            select_allowlisted_webseeds(&webseed_candidates, &self.config.allowed_webseed_hosts);
        if peer_hint_has_no_swarm_peers(req.peer_addr_json.as_deref())
            && !allowlisted_webseeds.is_empty()
            && !magnet_ut_metadata_mode
        {
            if !self.config.enabled {
                return Err(BlobError::PolicyDenied(
                    "blob distribution disabled by [collab.blob] enabled = false".to_owned(),
                ));
            }
            let cas_root = self.blobs_dir().join("blake3");
            if let Some(webseed_files) = build_webseed_file_plan(
                &manifest,
                expected_bep52_files.as_deref(),
                parsed_piece_layers.as_ref(),
                &cas_root,
            ) {
                let is_model =
                    manifest.artifact_kind == BlobArtifactKind::ModelGguf || req.to_model;
                self.preflight_fetch(manifest.total_bytes, is_model, None, None)?;
                let root_digest = manifest.digests.btmh_sha256.clone();
                let summary = BlobSwarmSummary {
                    name: manifest.name.clone(),
                    root_digest: root_digest.clone(),
                    mode,
                    state: BlobStageState::Staging,
                    bytes_done: 0,
                    total_bytes: manifest.total_bytes,
                    peers: 1,
                };
                if !self.begin_fetch_dedup(summary).map_err(BlobError::Io)? {
                    return Err(BlobError::Io(format!(
                        "fetch already active for root {root_digest}"
                    )));
                }
                let staging_dir = self
                    .staging_root()
                    .join(format!("webseed-{}", Uuid::now_v7()));
                let res = self.fetch_via_webseed_proxy(
                    &manifest,
                    &webseed_files,
                    &allowlisted_webseeds,
                    expected_bep52_files.as_deref(),
                    verify_aggregate_blake3,
                    req.to_model,
                    egress_tier,
                    audit_db,
                    ext_bytes,
                    now_ns,
                    use_seatbelt,
                    &staging_dir,
                );
                let _ = fs::remove_dir_all(&staging_dir);
                self.finish_fetch(&root_digest);
                let mut fetch_resp = res?;
                self.maybe_respawn_seeder_after_fetch(
                    req,
                    &mut fetch_resp,
                    mode,
                    egress_tier,
                    ext_bytes,
                    now_ns,
                    use_seatbelt,
                )?;
                return Ok(fetch_resp);
            }
        }

        let Some(peer_addr_json) = req.peer_addr_json.clone() else {
            return Err(BlobError::V2WirePeersUnsupported);
        };

        let is_model = manifest.artifact_kind == BlobArtifactKind::ModelGguf || req.to_model;
        if !magnet_ut_metadata_mode {
            self.preflight_fetch(manifest.total_bytes, is_model, None, None)?;
        }

        let root_digest = manifest.digests.btmh_sha256.clone();
        let summary = BlobSwarmSummary {
            name: manifest.name.clone(),
            root_digest: root_digest.clone(),
            mode,
            state: BlobStageState::Staging,
            bytes_done: 0,
            total_bytes: manifest.total_bytes,
            peers: 1,
        };
        let inserted = self.begin_fetch_dedup(summary).map_err(BlobError::Io)?;
        if !inserted {
            return Err(BlobError::Io(format!(
                "fetch already active for root {root_digest}"
            )));
        }

        let staging_dir = self
            .staging_root()
            .join(format!("fetch-{}", Uuid::now_v7()));
        let res = (|| -> Result<BlobFetchResponse, BlobError> {
            let _lease_guard = BackgroundIoLeaseGuard {
                runtime: self,
                grant_id: self.acquire_background_io_lease(worker_id, 300, now_ns)?,
            };
            ensure_non_symlink_dir(&self.blobs_dir(), "blobs dir")?;
            let cas_root = self.blobs_dir().join("blake3");
            ensure_non_symlink_dir(&cas_root, "CAS dir")?;
            ensure_non_symlink_dir(&self.staging_root(), "staging root")?;
            ensure_non_symlink_dir(&staging_dir, "fetch staging dir")?;
            let bin_path = resolve_blob_worker_bin().map_err(BlobError::Io)?;

            let plan = build_worker_jail_plan(
                mode,
                &bin_path,
                &cas_root,
                &staging_dir,
                egress_tier,
                use_seatbelt,
            );
            let mut handle = spawn_confined_process(&plan)
                .map_err(|e| BlobError::Io(format!("spawn srx-blob fetcher: {e}")))?;
            let Some(mut stdin) = handle.take_stdin() else {
                let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
                return Err(BlobError::Io("srx-blob stdin pipe missing".to_owned()));
            };
            let Some(mut stdout) = handle.take_stdout() else {
                let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
                return Err(BlobError::Io("srx-blob stdout pipe missing".to_owned()));
            };

            let transfer_id = *Uuid::now_v7().as_bytes();
            let clean_rel = validate_torrent_rel_path(&manifest.name)
                .map_err(|e| BlobError::InvalidPath(e.to_string()))?;
            let w_req = BlobWorkerFetchRequest {
                transfer_id,
                manifest: manifest.clone(),
                peer_addr_json,
                staging_dir: staging_dir.to_string_lossy().into_owned(),
                rel_path: clean_rel,
                fetch_metadata_via_ut_metadata: magnet_ut_metadata_mode,
                max_fetch_bytes: Some(self.config.max_fetch_bytes.min(self.config.cas_quota_bytes)),
            };
            let body = serde_json::to_vec(&w_req)
                .map_err(|e| BlobError::Io(format!("encode BlobWorkerFetchRequest: {e}")))?;
            let mut next_tx_seq = 0u64;
            send_worker_frame(
                &mut stdin,
                &mut next_tx_seq,
                CMD_BLOB_WORKER_FETCH,
                ext_bytes,
                body,
            )
            .map_err(|e| {
                let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
                let _ = self.record_worker_crash(worker_id, now_ns);
                BlobError::Io(e)
            })?;
            drop(stdin);

            let mut rx_tracker = StreamSeqTracker::new();
            let mut final_report: Option<StagedBlobReport> = None;
            let mut echoed_trace: Option<String> = None;
            while let Some(env) = recv_worker_frame(&mut stdout, &mut rx_tracker).map_err(|e| {
                let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
                let _ = self.record_worker_crash(worker_id, now_ns);
                BlobError::Io(e)
            })? {
                if echoed_trace.is_none() {
                    echoed_trace = extract_trace_ctx_hex(&env.ext_bytes);
                }
                match env.kind {
                    CMD_BLOB_WORKER_PROGRESS => {}
                    CMD_BLOB_WORKER_FETCH => {
                        let report: StagedBlobReport = serde_json::from_slice(&env.body_bytes)
                            .map_err(|e| BlobError::Io(format!("decode StagedBlobReport: {e}")))?;
                        final_report = Some(report);
                        break;
                    }
                    other => {
                        let _ = terminate_process_group(&mut handle, Duration::from_millis(250));
                        return Err(BlobError::Io(format!(
                            "unexpected srx-blob frame kind {other:#06x}"
                        )));
                    }
                }
            }
            drop(stdout);

            let exit_code = handle
                .wait()
                .map_err(|e| BlobError::Io(format!("wait srx-blob exit: {e}")))?;
            if exit_code == 3 && mode == BlobWorkerMode::BtPublic {
                return Err(BlobError::V2WirePeersUnsupported);
            }
            if exit_code != 0 {
                let _ = self.record_worker_crash(worker_id, now_ns);
                return Err(BlobError::Io(format!(
                    "srx-blob exited with status {exit_code}"
                )));
            }
            let Some(report) = final_report else {
                let _ = self.record_worker_crash(worker_id, now_ns);
                return Err(BlobError::Io(
                    "srx-blob exited without StagedBlobReport".to_owned(),
                ));
            };
            // Never let the untrusted worker substitute its own manifest digests or bounds.
            if magnet_ut_metadata_mode {
                let expected_root = magnet_root_bytes.ok_or(BlobError::PointerEquivocation)?;
                let meta_path = staging_dir.join(".ut_metadata.bencode");
                let (mf, mmeta) = open_read_nofollow_nonblock(&meta_path, "ut_metadata staging")?;
                if !has_single_hardlink(&mmeta)
                    || mmeta.len() == 0
                    || mmeta.len() > MAX_BENCODE_METADATA_BYTES as u64
                {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    return Err(BlobError::PointerEquivocation);
                }
                let mut raw_info = Vec::with_capacity(
                    usize::try_from(mmeta.len())
                        .unwrap_or(0)
                        .min(MAX_BENCODE_METADATA_BYTES),
                );
                mf.take(MAX_BENCODE_METADATA_BYTES as u64 + 1)
                    .read_to_end(&mut raw_info)
                    .map_err(|e| BlobError::Io(format!("read ut_metadata staging: {e}")))?;
                let _ = fs::remove_file(&meta_path);
                if raw_info.is_empty() || raw_info.len() > MAX_BENCODE_METADATA_BYTES {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    return Err(BlobError::PointerEquivocation);
                }
                let actual_hash: [u8; 32] = Sha256::digest(&raw_info).into();
                if !ct_eq_32(&actual_hash, &expected_root) {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    return Err(BlobError::PointerEquivocation);
                }
                let parsed_info = parse_bep52_info_dict(&raw_info).map_err(|_| {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    BlobError::PointerEquivocation
                })?;
                if parsed_info.private || parsed_info.total_bytes == 0 {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    return Err(BlobError::PointerEquivocation);
                }
                self.preflight_fetch(parsed_info.total_bytes, is_model, None, None)?;
                if report.transfer_id != transfer_id
                    || report.manifest.digests.btmh_sha256 != manifest.digests.btmh_sha256
                    || report.manifest.private
                    || report.manifest.total_bytes != parsed_info.total_bytes
                    || report.manifest.piece_length != parsed_info.piece_length
                    || report.manifest.file_count as usize != parsed_info.files.len()
                    || report.manifest.name != parsed_info.name
                {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    return Err(BlobError::PointerEquivocation);
                }
                expected_bep52_files = Some(parsed_info.files);
            } else if report.transfer_id != transfer_id
                || report.manifest.digests != manifest.digests
                || report.manifest.total_bytes != manifest.total_bytes
                || report.manifest.piece_length != manifest.piece_length
                || report.manifest.file_count != manifest.file_count
                || report.manifest.name != manifest.name
            {
                let _ = self.record_worker_crash(worker_id, now_ns);
                return Err(BlobError::PointerEquivocation);
            }

            if mode == BlobWorkerMode::IrohPrivate
                && manifest.file_count > 1
                && expected_bep52_files.is_none()
                && let Some(meta_b3_hex) = &manifest.torrent_meta_blake3
            {
                let expected_meta_b3 = validate_hex_field(meta_b3_hex, "torrent_meta_blake3")?;
                let expected_btmh =
                    validate_hex_field(&manifest.digests.btmh_sha256, "btmh_sha256")?;
                let meta_path = staging_dir.join(".torrent_meta.bencode");
                let (mf, mmeta) = open_read_nofollow_nonblock(&meta_path, "companion torrent")?;
                if !has_single_hardlink(&mmeta)
                    || mmeta.len() == 0
                    || mmeta.len() > MAX_BENCODE_METADATA_BYTES as u64
                {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    return Err(BlobError::PointerEquivocation);
                }
                let mut raw_torrent = Vec::with_capacity(
                    usize::try_from(mmeta.len())
                        .unwrap_or(0)
                        .min(MAX_BENCODE_METADATA_BYTES),
                );
                mf.take(MAX_BENCODE_METADATA_BYTES as u64 + 1)
                    .read_to_end(&mut raw_torrent)
                    .map_err(|e| BlobError::Io(format!("read companion torrent: {e}")))?;
                if raw_torrent.is_empty() || raw_torrent.len() > MAX_BENCODE_METADATA_BYTES {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    return Err(BlobError::PointerEquivocation);
                }
                if !ct_eq_32(blake3::hash(&raw_torrent).as_bytes(), &expected_meta_b3) {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    return Err(BlobError::PointerEquivocation);
                }
                let parsed = parse_bep52_torrent(&raw_torrent).map_err(|_| {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    BlobError::PointerEquivocation
                })?;
                if !ct_eq_32(&parsed.btmh_sha256, &expected_btmh)
                    || parsed.total_bytes != manifest.total_bytes
                    || parsed.piece_length != manifest.piece_length
                    || parsed.files.len() != manifest.file_count as usize
                    || parsed.private != manifest.private
                {
                    let _ = self.record_worker_crash(worker_id, now_ns);
                    return Err(BlobError::PointerEquivocation);
                }
                move_verified_slot_to_dest(
                    &meta_path,
                    &cas_root.join(meta_b3_hex),
                    "companion torrent CAS",
                )?;
                expected_bep52_files = Some(parsed.files);
            }

            // Acquire audit_db lock only after worker exit during fast promotion/audit append.
            let audit_guard = audit_db
                .lock()
                .map_err(|_| BlobError::Io("audit_db poisoned".to_owned()))?;

            if req.to_model {
                let (staged_model, checkout_files) = self.verify_staged_to_model_path(
                    &report,
                    expected_bep52_files.as_deref(),
                    verify_aggregate_blake3,
                    &audit_guard,
                    now_ns,
                )?;
                return Ok(BlobFetchResponse {
                    manifest: report.manifest,
                    cas_dir: cas_root.to_string_lossy().into_owned(),
                    files: checkout_files,
                    staged_model_path: Some(staged_model.to_string_lossy().into_owned()),
                    trace_ctx_hex: echoed_trace,
                    seed_session: None,
                });
            }

            let promoted = self.promote_staged_blob_with_bep52_files(
                Some(&mut handle),
                &report,
                expected_bep52_files.as_deref(),
                verify_aggregate_blake3,
                &audit_guard,
                now_ns,
            )?;
            drop(audit_guard);
            let files: Vec<BlobCheckoutFile> = report
                .files
                .iter()
                .zip(promoted.iter())
                .map(|(sf, dest)| BlobCheckoutFile {
                    rel_path: sf.rel_path.clone(),
                    cas_digest: dest
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    byte_len: sf.byte_len,
                })
                .collect();

            Ok(BlobFetchResponse {
                manifest: report.manifest,
                cas_dir: cas_root.to_string_lossy().into_owned(),
                files,
                staged_model_path: None,
                trace_ctx_hex: echoed_trace,
                seed_session: None,
            })
        })();

        let _ = fs::remove_dir_all(&staging_dir);
        self.finish_fetch(&root_digest);
        let mut fetch_resp = res?;
        self.maybe_respawn_seeder_after_fetch(
            req,
            &mut fetch_resp,
            mode,
            egress_tier,
            ext_bytes,
            now_ns,
            use_seatbelt,
        )?;
        Ok(fetch_resp)
    }

    /// Verifies staged `to_model` artifacts (single-file GGUF or single/multi-file safetensors
    /// bundle) after worker exit and atomically stages them under `staging_root()` for
    /// `WeightCasStore` promotion (`CMD_LLM_MODEL_IMPORT`).
    pub fn verify_staged_to_model_path(
        &self,
        report: &StagedBlobReport,
        expected_bep52_files: Option<&[Bep52FileEntry]>,
        verify_aggregate_blake3: bool,
        audit: &AuditStore,
        now_ns: i64,
    ) -> Result<(PathBuf, Vec<BlobCheckoutFile>), BlobError> {
        if report.files.is_empty() || report.manifest.file_count as usize != report.files.len() {
            return Err(BlobError::InvalidPath(
                "to_model fetch file count does not match manifest".to_owned(),
            ));
        }
        if !is_valid_piece_length(report.manifest.piece_length) {
            return Err(BlobError::InvalidPath(
                "invalid manifest piece_length".to_owned(),
            ));
        }
        let max_bytes = self.config.max_fetch_bytes.min(self.config.cas_quota_bytes);
        if report.manifest.total_bytes > max_bytes {
            return Err(BlobError::QuotaExceeded {
                requested_bytes: report.manifest.total_bytes,
                cap_bytes: max_bytes,
            });
        }
        let manifest_root_bytes =
            validate_hex_field(&report.manifest.digests.btmh_sha256, "btmh_sha256")?;
        let _ = validate_hex_field(&report.manifest.digests.iroh_blake3, "iroh_blake3")?;
        if let Some(ref s) = report.manifest.digests.file_sha256 {
            let _ = validate_hex_field(s, "file_sha256")?;
        }

        let is_safetensors_bundle = report.files.len() > 1
            || report.files[0]
                .rel_path
                .to_ascii_lowercase()
                .ends_with(".safetensors");
        if !is_safetensors_bundle {
            let sf = &report.files[0];
            let clean_rel = validate_torrent_rel_path(&sf.rel_path)
                .map_err(|e| BlobError::InvalidPath(e.to_string()))?;
            let expected_entry = match expected_bep52_files {
                Some([exp]) if exp.rel_path == clean_rel && exp.byte_len == sf.byte_len => {
                    Some(exp)
                }
                Some(_) => return Err(BlobError::PointerEquivocation),
                None => None,
            };
            let slot_path = self.verify_confined_staging_slot(Path::new(&sf.staging_slot))?;
            let (mut f, fmeta) = open_read_nofollow_nonblock(&slot_path, "staging slot")?;
            if !has_single_hardlink(&fmeta) {
                return Err(BlobError::InvalidPath(
                    "staging slot must not be hard-linked".to_owned(),
                ));
            }
            let _ = apply_nocache_hint(&f);
            let mut b3 = blake3::Hasher::new();
            let mut sha = Sha256::new();
            let mut raw = Vec::new();
            let mut buf = [0u8; VERIFY_BUF_BYTES];
            let mut total = 0u64;
            let piece_len = report.manifest.piece_length as usize;
            let piece_leaves = bep52_piece_leaves(sf.byte_len, report.manifest.piece_length);
            let mut piece_acc: Vec<u8> = Vec::new();
            let mut piece_hashes: Vec<[u8; 32]> = Vec::new();
            let read_res = (|| -> Result<(), BlobError> {
                loop {
                    let n = f
                        .read(&mut buf)
                        .map_err(|e| BlobError::Io(format!("read staging slot: {e}")))?;
                    if n == 0 {
                        break;
                    }
                    total = total
                        .checked_add(n as u64)
                        .ok_or(BlobError::PointerEquivocation)?;
                    if total > max_bytes {
                        return Err(BlobError::QuotaExceeded {
                            requested_bytes: total,
                            cap_bytes: max_bytes,
                        });
                    }
                    if total > sf.byte_len || total > report.manifest.total_bytes {
                        return Err(BlobError::PointerEquivocation);
                    }
                    b3.update(&buf[..n]);
                    sha.update(&buf[..n]);
                    if expected_entry.is_some() {
                        let mut cursor = &buf[..n];
                        while !cursor.is_empty() {
                            let take = (piece_len - piece_acc.len()).min(cursor.len());
                            piece_acc.extend_from_slice(&cursor[..take]);
                            cursor = &cursor[take..];
                            if piece_acc.len() == piece_len {
                                piece_hashes
                                    .push(compute_bep52_piece_hash(&piece_acc, piece_leaves));
                                piece_acc.clear();
                            }
                        }
                    } else if raw.len() + n <= MAX_SINGLE_FILE_MERKLE_MEM_BYTES {
                        raw.extend_from_slice(&buf[..n]);
                    }
                }
                if !piece_acc.is_empty() {
                    piece_hashes.push(compute_bep52_piece_hash(&piece_acc, piece_leaves));
                }
                Ok(())
            })();
            let _ = flush_and_drop_page_cache(&f, 0, total);
            drop(f);
            if let Err(e) = read_res {
                let _ = fs::remove_file(&slot_path);
                return Err(e);
            }

            let b3_hex = hex_lower(b3.finalize().as_bytes());
            let sha_hex = hex_lower(&sha.finalize());
            let check_b3 = expected_entry.is_none() || verify_aggregate_blake3;
            if total != sf.byte_len
                || total != report.manifest.total_bytes
                || (check_b3 && b3_hex != report.manifest.digests.iroh_blake3)
            {
                let _ = fs::remove_file(&slot_path);
                return Err(BlobError::PointerEquivocation);
            }
            if let Some(exp) = expected_entry {
                let root_ok = if total == 0 {
                    exp.pieces_root.is_none() && piece_hashes.is_empty()
                } else if let Some(exp_root) = exp.pieces_root {
                    let actual_root = compute_bep52_merkle_root_from_pieces(
                        &piece_hashes,
                        &bep52_piece_pad(report.manifest.piece_length),
                    );
                    ct_eq_32(&actual_root, &exp_root)
                } else {
                    false
                };
                if !root_ok {
                    let _ = fs::remove_file(&slot_path);
                    return Err(BlobError::PointerEquivocation);
                }
            } else if (raw.len() as u64 == total) || total == 0 {
                let merkle = compute_bep52_merkle_root(&raw, report.manifest.piece_length as usize);
                if merkle != manifest_root_bytes {
                    let _ = fs::remove_file(&slot_path);
                    return Err(BlobError::PointerEquivocation);
                }
            }
            if let Some(expected_sha) = &report.manifest.digests.file_sha256
                && &sha_hex != expected_sha
            {
                let _ = fs::remove_file(&slot_path);
                return Err(BlobError::PointerEquivocation);
            }

            let staging_root = self.staging_root();
            ensure_non_symlink_dir(&staging_root, "staging root")?;
            let dest = staging_root.join(format!("verified-{b3_hex}.gguf"));
            move_verified_slot_to_dest(&slot_path, &dest, "staged model")?;

            let ext_val = serde_json::json!({
                "manifest_name": report.manifest.name,
                "iroh_blake3": b3_hex,
                "to_model": true,
                "egress_enforcement": report.audit.egress_enforcement,
            });
            let ext_jcs = to_jcs(&ext_val).map_err(|e| BlobError::Io(format!("ext_jcs: {e}")))?;
            let entry = AuditOutboxEntry {
                outbox_seq: OutboxSeq(1),
                event_id: Uuid::now_v7(),
                category: AuditCategory::BlobTransfer,
                actor: "srxd".to_owned(),
                payload_jcs: ext_jcs,
                created_ns: now_ns,
            };
            audit
                .append_idempotent(&entry)
                .map_err(|e| BlobError::Io(format!("append blob audit: {e}")))?;
            return Ok((
                dest,
                vec![BlobCheckoutFile {
                    rel_path: clean_rel,
                    cas_digest: b3_hex,
                    byte_len: total,
                }],
            ));
        }

        if report.files.len() > MAX_SAFETENSORS_STAGED_FILES {
            return Err(BlobError::InvalidPath(format!(
                "safetensors bundle file count {} exceeds {MAX_SAFETENSORS_STAGED_FILES}",
                report.files.len()
            )));
        }
        if let Some(exp) = expected_bep52_files
            && exp.len() != report.files.len()
        {
            return Err(BlobError::PointerEquivocation);
        }

        struct VerifiedModelFile {
            slot_path: PathBuf,
            leaf_name: String,
            clean_rel: String,
            file_bytes: u64,
            file_b3_hex: String,
        }

        let mut verified: Vec<VerifiedModelFile> = Vec::with_capacity(report.files.len());
        let mut seen_idxs = BTreeSet::new();
        let mut seen_leaf_lower = BTreeSet::new();
        let mut shared_prefix: Option<Option<String>> = None;
        let mut shard_count = 0usize;
        let mut has_index = false;
        let mut whole_b3 = blake3::Hasher::new();
        let mut whole_sha = Sha256::new();
        let mut total_bytes = 0u64;
        let single_file = report.files.len() == 1;
        if !single_file
            && expected_bep52_files.is_none()
            && !verify_aggregate_blake3
            && report.manifest.digests.file_sha256.is_none()
        {
            return Err(BlobError::PointerEquivocation);
        }
        let piece_len = report.manifest.piece_length as usize;

        let cleanup_verified = |items: &[VerifiedModelFile]| {
            for v in items {
                let _ = fs::remove_file(&v.slot_path);
            }
        };

        for (pos, sf) in report.files.iter().enumerate() {
            if !seen_idxs.insert(sf.file_idx) {
                cleanup_verified(&verified);
                return Err(BlobError::InvalidPath(
                    "duplicate staged file_idx".to_owned(),
                ));
            }
            let (clean_rel, leaf_name) =
                match extract_safetensors_bundle_leaf(&sf.rel_path, &mut shared_prefix) {
                    Ok(pair) => pair,
                    Err(e) => {
                        cleanup_verified(&verified);
                        return Err(e);
                    }
                };
            if !seen_leaf_lower.insert(leaf_name.to_ascii_lowercase()) {
                cleanup_verified(&verified);
                return Err(BlobError::InvalidPath(format!(
                    "duplicate safetensors bundle filename: {leaf_name}"
                )));
            }
            if leaf_name.ends_with(".safetensors") {
                shard_count += 1;
            }
            if leaf_name == "model.safetensors.index.json" {
                has_index = true;
            }
            let expected_entry = match expected_bep52_files {
                Some(exp_list) => {
                    let exp = &exp_list[pos];
                    if exp.rel_path != clean_rel || exp.byte_len != sf.byte_len {
                        cleanup_verified(&verified);
                        return Err(BlobError::PointerEquivocation);
                    }
                    Some(exp)
                }
                None => None,
            };

            let slot_path = match self.verify_confined_staging_slot(Path::new(&sf.staging_slot)) {
                Ok(p) => p,
                Err(e) => {
                    cleanup_verified(&verified);
                    return Err(e);
                }
            };
            let (mut f, fmeta) = match open_read_nofollow_nonblock(&slot_path, "staging slot") {
                Ok(pair) => pair,
                Err(e) => {
                    cleanup_verified(&verified);
                    return Err(e);
                }
            };
            if !has_single_hardlink(&fmeta) {
                cleanup_verified(&verified);
                return Err(BlobError::InvalidPath(
                    "staging slot must not be hard-linked".to_owned(),
                ));
            }
            let _ = apply_nocache_hint(&f);

            let hash_pieces = expected_entry.is_some() || single_file;
            let piece_leaves = bep52_piece_leaves(sf.byte_len, report.manifest.piece_length);
            let mut file_b3 = blake3::Hasher::new();
            let mut buf = [0u8; VERIFY_BUF_BYTES];
            let mut file_bytes = 0u64;
            let mut piece_acc: Vec<u8> = if hash_pieces {
                Vec::with_capacity(piece_len.min(1024 * 1024))
            } else {
                Vec::new()
            };
            let mut file_piece_hashes: Vec<[u8; 32]> = Vec::new();
            let read_res = (|| -> Result<(), BlobError> {
                loop {
                    let n = f
                        .read(&mut buf)
                        .map_err(|e| BlobError::Io(format!("read staging slot: {e}")))?;
                    if n == 0 {
                        break;
                    }
                    file_bytes = file_bytes
                        .checked_add(n as u64)
                        .ok_or(BlobError::PointerEquivocation)?;
                    let next_total = total_bytes
                        .checked_add(file_bytes)
                        .ok_or(BlobError::PointerEquivocation)?;
                    if file_bytes > max_bytes || next_total > max_bytes {
                        return Err(BlobError::QuotaExceeded {
                            requested_bytes: file_bytes.max(next_total),
                            cap_bytes: max_bytes,
                        });
                    }
                    if file_bytes > sf.byte_len {
                        return Err(BlobError::PointerEquivocation);
                    }
                    file_b3.update(&buf[..n]);
                    whole_b3.update(&buf[..n]);
                    whole_sha.update(&buf[..n]);
                    if hash_pieces {
                        let mut cursor = &buf[..n];
                        while !cursor.is_empty() {
                            let need = piece_len - piece_acc.len();
                            let take = need.min(cursor.len());
                            piece_acc.extend_from_slice(&cursor[..take]);
                            cursor = &cursor[take..];
                            if piece_acc.len() == piece_len {
                                file_piece_hashes
                                    .push(compute_bep52_piece_hash(&piece_acc, piece_leaves));
                                piece_acc.clear();
                            }
                        }
                    }
                }
                if hash_pieces && !piece_acc.is_empty() {
                    file_piece_hashes.push(compute_bep52_piece_hash(&piece_acc, piece_leaves));
                    piece_acc.clear();
                }
                Ok(())
            })();
            let _ = flush_and_drop_page_cache(&f, 0, file_bytes);
            drop(f);
            if let Err(e) = read_res {
                let _ = fs::remove_file(&slot_path);
                cleanup_verified(&verified);
                return Err(e);
            }
            if file_bytes != sf.byte_len {
                let _ = fs::remove_file(&slot_path);
                cleanup_verified(&verified);
                return Err(BlobError::PointerEquivocation);
            }
            if leaf_name.ends_with(".safetensors") && file_bytes < MIN_SAFETENSORS_SHARD_BYTES {
                let _ = fs::remove_file(&slot_path);
                cleanup_verified(&verified);
                return Err(BlobError::InvalidPath(
                    "safetensors shard must be at least 8 bytes".to_owned(),
                ));
            }
            if leaf_name.ends_with(".json") && file_bytes > MAX_SAFETENSORS_JSON_BYTES {
                let _ = fs::remove_file(&slot_path);
                cleanup_verified(&verified);
                return Err(BlobError::InvalidPath(format!(
                    "safetensors metadata file {leaf_name} exceeds 64 MiB cap"
                )));
            }
            if let Some(exp) = expected_entry {
                let root_ok = if file_bytes == 0 {
                    exp.pieces_root.is_none() && file_piece_hashes.is_empty()
                } else if let Some(exp_root) = exp.pieces_root {
                    let actual_root = compute_bep52_merkle_root_from_pieces(
                        &file_piece_hashes,
                        &bep52_piece_pad(report.manifest.piece_length),
                    );
                    ct_eq_32(&actual_root, &exp_root)
                } else {
                    false
                };
                if !root_ok {
                    let _ = fs::remove_file(&slot_path);
                    cleanup_verified(&verified);
                    return Err(BlobError::PointerEquivocation);
                }
            } else if single_file {
                let actual_root = compute_bep52_merkle_root_from_pieces(
                    &file_piece_hashes,
                    &bep52_piece_pad(report.manifest.piece_length),
                );
                if !ct_eq_32(&actual_root, &manifest_root_bytes) {
                    let _ = fs::remove_file(&slot_path);
                    cleanup_verified(&verified);
                    return Err(BlobError::PointerEquivocation);
                }
            }

            total_bytes = total_bytes.saturating_add(file_bytes);
            verified.push(VerifiedModelFile {
                slot_path,
                leaf_name,
                clean_rel,
                file_bytes,
                file_b3_hex: hex_lower(file_b3.finalize().as_bytes()),
            });
        }

        if shard_count == 0 {
            cleanup_verified(&verified);
            return Err(BlobError::InvalidPath(
                "safetensors bundle must include at least one .safetensors shard".to_owned(),
            ));
        }
        if shard_count > 1 && !has_index {
            cleanup_verified(&verified);
            return Err(BlobError::InvalidPath(
                "multi-shard safetensors bundle requires model.safetensors.index.json".to_owned(),
            ));
        }
        if total_bytes != report.manifest.total_bytes {
            cleanup_verified(&verified);
            return Err(BlobError::PointerEquivocation);
        }
        if verify_aggregate_blake3 {
            let expected_b3 = decode_hex_32(&report.manifest.digests.iroh_blake3)?;
            let actual_b3 = *whole_b3.finalize().as_bytes();
            if !ct_eq_32(&actual_b3, &expected_b3) {
                cleanup_verified(&verified);
                return Err(BlobError::PointerEquivocation);
            }
        }
        if let Some(expected_sha_hex) = &report.manifest.digests.file_sha256 {
            let expected_sha = decode_hex_32(expected_sha_hex)?;
            let mut actual_sha = [0u8; 32];
            actual_sha.copy_from_slice(&whole_sha.finalize());
            if !ct_eq_32(&actual_sha, &expected_sha) {
                cleanup_verified(&verified);
                return Err(BlobError::PointerEquivocation);
            }
        }

        let staging_root = self.staging_root();
        ensure_non_symlink_dir(&staging_root, "staging root")?;
        let bundle_dir = staging_root.join(format!(
            "verified-bundle-{}",
            report.manifest.digests.iroh_blake3
        ));
        let tmp_bundle = staging_root.join(format!(
            ".verified-bundle-{}-{}.tmp",
            report.manifest.digests.iroh_blake3,
            Uuid::now_v7()
        ));
        if let Err(e) = ensure_non_symlink_dir(&tmp_bundle, "temp verified bundle dir") {
            cleanup_verified(&verified);
            return Err(e);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = fs::set_permissions(&tmp_bundle, fs::Permissions::from_mode(0o700)) {
                let _ = fs::remove_dir_all(&tmp_bundle);
                cleanup_verified(&verified);
                return Err(BlobError::Io(format!(
                    "chmod temp verified bundle dir: {e}"
                )));
            }
        }

        let mut checkout_files = Vec::with_capacity(verified.len());
        for (idx, v) in verified.iter().enumerate() {
            if let Err(e) = move_verified_slot_to_dest(
                &v.slot_path,
                &tmp_bundle.join(&v.leaf_name),
                "staged model bundle file",
            ) {
                for rem in &verified[idx..] {
                    let _ = fs::remove_file(&rem.slot_path);
                }
                let _ = fs::remove_dir_all(&tmp_bundle);
                return Err(e);
            }
            checkout_files.push(BlobCheckoutFile {
                rel_path: v.clean_rel.clone(),
                cas_digest: v.file_b3_hex.clone(),
                byte_len: v.file_bytes,
            });
        }
        if let Ok(meta) = fs::symlink_metadata(&bundle_dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                let _ = fs::remove_dir_all(&tmp_bundle);
                return Err(BlobError::InvalidPath(
                    "verified bundle dir must be a regular non-symlink directory".to_owned(),
                ));
            }
            if let Err(e) = fs::remove_dir_all(&bundle_dir) {
                let _ = fs::remove_dir_all(&tmp_bundle);
                return Err(BlobError::Io(format!(
                    "clear stale verified bundle dir: {e}"
                )));
            }
        }
        if let Err(e) = fs::rename(&tmp_bundle, &bundle_dir) {
            let _ = fs::remove_dir_all(&tmp_bundle);
            return Err(BlobError::Io(format!("commit verified bundle dir: {e}")));
        }

        let ext_val = serde_json::json!({
            "manifest_name": report.manifest.name,
            "iroh_blake3": report.manifest.digests.iroh_blake3,
            "to_model": true,
            "bundle_files": verified.len(),
            "egress_enforcement": report.audit.egress_enforcement,
        });
        let ext_jcs = match to_jcs(&ext_val) {
            Ok(j) => j,
            Err(e) => {
                let _ = fs::remove_dir_all(&bundle_dir);
                cleanup_verified(&verified);
                return Err(BlobError::Io(format!("ext_jcs: {e}")));
            }
        };
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(1),
            event_id: Uuid::now_v7(),
            category: AuditCategory::BlobTransfer,
            actor: "srxd".to_owned(),
            payload_jcs: ext_jcs,
            created_ns: now_ns,
        };
        if let Err(e) = audit.append_idempotent(&entry) {
            let _ = fs::remove_dir_all(&bundle_dir);
            cleanup_verified(&verified);
            return Err(BlobError::Io(format!("append blob audit: {e}")));
        }
        Ok((bundle_dir, checkout_files))
    }

    #[allow(clippy::too_many_arguments)]
    fn fetch_via_webseed_proxy(
        &self,
        manifest: &BlobPointerManifest,
        webseed_files: &[(Bep52FileEntry, Vec<String>)],
        allowlisted_webseeds: &[String],
        expected_bep52_files: Option<&[Bep52FileEntry]>,
        verify_aggregate_blake3: bool,
        to_model: bool,
        egress_tier: EgressTier,
        audit_db: &Mutex<AuditStore>,
        ext_bytes: &[u8],
        now_ns: i64,
        use_seatbelt: bool,
        staging_dir: &Path,
    ) -> Result<BlobFetchResponse, BlobError> {
        if webseed_files.is_empty() || webseed_files.len() > MAX_BLOB_FILE_COUNT as usize {
            return Err(BlobError::InvalidPath(format!(
                "webseed file count must be in 1..={MAX_BLOB_FILE_COUNT}"
            )));
        }
        ensure_non_symlink_dir(&self.blobs_dir(), "blobs dir")?;
        let cas_root = self.blobs_dir().join("blake3");
        ensure_non_symlink_dir(&cas_root, "CAS dir")?;
        ensure_non_symlink_dir(&self.staging_root(), "staging root")?;
        ensure_non_symlink_dir(staging_dir, "webseed staging dir")?;
        let proxy_bin = resolve_proxy_bin().map_err(BlobError::Io)?;
        let tier_str = match egress_tier {
            EgressTier::AirgapLocal => {
                return Err(BlobError::PolicyDenied(
                    "webseed fetch denied under EgressTier::AirgapLocal".to_owned(),
                ));
            }
            EgressTier::LanVpnMesh => "lan_vpn_mesh",
            EgressTier::InternetRelay => "internet_relay",
        };
        let multi_file = webseed_files.len() > 1;
        let mut staged_files = Vec::with_capacity(webseed_files.len());
        let mut audit_webseeds = Vec::new();

        for (idx, (entry, piece_hashes_hex)) in webseed_files.iter().enumerate() {
            let slot_path = staging_dir.join(format!("{idx}.part"));
            let file_idx = u32::try_from(idx)
                .map_err(|_| BlobError::InvalidPath("webseed file index overflow".to_owned()))?;
            if entry.byte_len == 0 {
                write_private_new_file(&slot_path, &[], "empty webseed slot")?;
                staged_files.push(StagedBlobFile {
                    file_idx,
                    rel_path: entry.rel_path.clone(),
                    byte_len: 0,
                    staging_slot: slot_path.to_string_lossy().into_owned(),
                });
                continue;
            }
            let root_bytes = entry
                .pieces_root
                .ok_or_else(|| BlobError::InvalidPath("missing pieces_root".to_owned()))?;
            let root_hex = hex_lower(&root_bytes);

            let mut file_ok = false;
            let mut last_err: Option<BlobError> = None;
            for ws_base in allowlisted_webseeds {
                let _ = fs::remove_file(&slot_path);
                let file_url = resolve_bep19_file_url(ws_base, &entry.rel_path, multi_file)?;
                let (host, path_prefix) = extract_https_host_and_path(&file_url)?;
                let spec_val = serde_json::json!({
                    "mode": "webseed",
                    "egress_tier": tier_str,
                    "allow_lan_rfc1918": false,
                    "allowlist": [{
                        "scheme": "https",
                        "host": host,
                        "path_prefix": path_prefix,
                        "credential_slot": "",
                        "account_handle_header": null,
                        "require_cedar_permit": false,
                        "max_redirects": 5
                    }],
                    "redirect_host_allowlist": [],
                    "max_redirects": 5,
                    "url": file_url,
                    "dest_path": slot_path.to_string_lossy(),
                    "expected_bytes": entry.byte_len,
                    "piece_length": manifest.piece_length,
                    "piece_hashes": piece_hashes_hex,
                    "expected_merkle_root": root_hex
                });
                let spec_bytes = serde_json::to_vec(&spec_val)
                    .map_err(|e| BlobError::Io(format!("encode webseed spec: {e}")))?;
                let spec_path = staging_dir.join(format!(".webseed-spec-{idx}.json"));
                let _ = fs::remove_file(&spec_path);
                write_private_new_file(&spec_path, &spec_bytes, "webseed spec")?;

                let plan = build_webseed_proxy_jail_plan(
                    &proxy_bin,
                    &spec_path,
                    staging_dir,
                    egress_tier,
                    use_seatbelt,
                );
                let spawn_res = spawn_confined_process(&plan);
                let mut handle = match spawn_res {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = fs::remove_file(&spec_path);
                        let _ = fs::remove_file(&slot_path);
                        return Err(BlobError::Io(format!("spawn srx-proxy webseed: {e}")));
                    }
                };
                let stdout_reader = handle.take_stdout().and_then(|out| {
                    std::thread::Builder::new()
                        .name("srxd-webseed-out".to_owned())
                        .spawn(move || {
                            let mut buf = Vec::new();
                            let _ = out.take(MAX_PROXY_IO_BYTES).read_to_end(&mut buf);
                            buf
                        })
                        .ok()
                });
                let stderr_reader = handle.take_stderr().and_then(|err| {
                    std::thread::Builder::new()
                        .name("srxd-webseed-err".to_owned())
                        .spawn(move || {
                            let mut buf = Vec::new();
                            let _ = err.take(MAX_PROXY_IO_BYTES).read_to_end(&mut buf);
                            buf
                        })
                        .ok()
                });
                let deadline = Instant::now() + WEBSEED_PROXY_TIMEOUT;
                let mut timed_out = false;
                let exit_code = loop {
                    match handle.try_wait() {
                        Ok(Some(code)) => break code,
                        Ok(None) => {
                            if Instant::now() >= deadline {
                                timed_out = true;
                                let _ = terminate_process_group(
                                    &mut handle,
                                    Duration::from_millis(250),
                                );
                                break -1;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => {
                            let _ =
                                terminate_process_group(&mut handle, Duration::from_millis(250));
                            break -1;
                        }
                    }
                };
                if let Some(t) = stdout_reader {
                    let _ = t.join();
                }
                let stderr_buf = stderr_reader
                    .and_then(|t| t.join().ok())
                    .unwrap_or_default();
                let _ = fs::remove_file(&spec_path);
                if audit_webseeds.len() < MAX_AUDIT_TRACKER_HOSTS {
                    audit_webseeds.push(sanitize_url_for_audit(&file_url));
                }
                if !timed_out && exit_code == 0 {
                    file_ok = true;
                    break;
                }
                let _ = fs::remove_file(&slot_path);
                if timed_out {
                    last_err = Some(BlobError::Io("srx-proxy webseed timed out".to_owned()));
                } else {
                    let stderr_text = String::from_utf8_lossy(&stderr_buf);
                    last_err = Some(classify_proxy_webseed_error(&stderr_text));
                }
            }
            if !file_ok {
                return Err(last_err.unwrap_or_else(|| {
                    BlobError::Io("all allowlisted webseed mirrors failed".to_owned())
                }));
            }
            staged_files.push(StagedBlobFile {
                file_idx,
                rel_path: entry.rel_path.clone(),
                byte_len: entry.byte_len,
                staging_slot: slot_path.to_string_lossy().into_owned(),
            });
        }

        let report = StagedBlobReport {
            transfer_id: *Uuid::now_v7().as_bytes(),
            manifest: manifest.clone(),
            staging_dir: staging_dir.to_string_lossy().into_owned(),
            files: staged_files,
            audit: BlobAuditCounters {
                dht_packets_sent: 0,
                pex_peers_exchanged: 0,
                lsd_packets_sent: 0,
                ssrf_tracker_blocks: 0,
                byzantine_pieces_dropped: 0,
                egress_enforcement: "srx_proxy_webseed_checked".to_owned(),
                tracker_hosts_sanitized: audit_webseeds,
            },
        };
        let echoed_trace = extract_trace_ctx_hex(ext_bytes);
        let audit_guard = audit_db
            .lock()
            .map_err(|_| BlobError::Io("audit_db poisoned".to_owned()))?;
        if to_model {
            let (staged_model, checkout_files) = self.verify_staged_to_model_path(
                &report,
                expected_bep52_files,
                verify_aggregate_blake3,
                &audit_guard,
                now_ns,
            )?;
            return Ok(BlobFetchResponse {
                manifest: report.manifest,
                cas_dir: cas_root.to_string_lossy().into_owned(),
                files: checkout_files,
                staged_model_path: Some(staged_model.to_string_lossy().into_owned()),
                trace_ctx_hex: echoed_trace,
                seed_session: None,
            });
        }
        let promoted = self.promote_staged_blob_with_bep52_files(
            None,
            &report,
            expected_bep52_files,
            verify_aggregate_blake3,
            &audit_guard,
            now_ns,
        )?;
        let files = report
            .files
            .iter()
            .zip(promoted.iter())
            .map(|(sf, dest)| BlobCheckoutFile {
                rel_path: sf.rel_path.clone(),
                cas_digest: dest
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                byte_len: sf.byte_len,
            })
            .collect();
        Ok(BlobFetchResponse {
            manifest: report.manifest,
            cas_dir: cas_root.to_string_lossy().into_owned(),
            files,
            staged_model_path: None,
            trace_ctx_hex: echoed_trace,
            seed_session: None,
        })
    }
}

fn extract_safetensors_bundle_leaf(
    rel_path: &str,
    shared_prefix: &mut Option<Option<String>>,
) -> Result<(String, String), BlobError> {
    let clean_rel =
        validate_torrent_rel_path(rel_path).map_err(|e| BlobError::InvalidPath(e.to_string()))?;
    let parts: Vec<&str> = clean_rel.split('/').collect();
    let (prefix, leaf) = match parts.as_slice() {
        [leaf] => (None, *leaf),
        [dir, leaf] => (Some((*dir).to_owned()), *leaf),
        _ => {
            return Err(BlobError::InvalidPath(
                "safetensors bundle path depth must be 1 or 2".to_owned(),
            ));
        }
    };
    if let Some(prev) = shared_prefix.as_ref() {
        if prev != &prefix {
            return Err(BlobError::InvalidPath(
                "mixed top-level directories in safetensors bundle".to_owned(),
            ));
        }
    } else {
        *shared_prefix = Some(prefix);
    }
    if leaf.is_empty()
        || leaf.len() > MAX_SAFETENSORS_STAGED_FILENAME_BYTES
        || leaf.starts_with('.')
        || leaf.contains("..")
        || !leaf
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(BlobError::InvalidPath(format!(
            "invalid safetensors bundle filename: {leaf}"
        )));
    }
    let is_shard = leaf.ends_with(".safetensors") && leaf.len() > ".safetensors".len();
    let is_allowed_json = matches!(
        leaf,
        "model.safetensors.index.json"
            | "config.json"
            | "tokenizer.json"
            | "tokenizer_config.json"
            | "generation_config.json"
    );
    if !is_shard && !is_allowed_json {
        return Err(BlobError::InvalidPath(format!(
            "unsupported file in to_model safetensors bundle: {leaf}"
        )));
    }
    let leaf_owned = leaf.to_owned();
    Ok((clean_rel, leaf_owned))
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], BlobError> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BlobError::InvalidPath(
            "expected 64-hex lowercase digest".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| BlobError::InvalidPath("invalid hex byte".to_owned()))?;
    }
    if out.iter().all(|&b| b == 0) {
        return Err(BlobError::InvalidPath("zero digest rejected".to_owned()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_bep19_file_url_handles_single_and_multi_file_paths() {
        assert_eq!(
            resolve_bep19_file_url("https://cdn.example/weights/model.bin", "model.bin", false)
                .ok(),
            Some("https://cdn.example/weights/model.bin".to_owned())
        );
        assert_eq!(
            resolve_bep19_file_url("https://cdn.example/weights/", "my model.bin", false).ok(),
            Some("https://cdn.example/weights/my%20model.bin".to_owned())
        );
        assert_eq!(
            resolve_bep19_file_url("https://cdn.example/bundle", "dir/a b.bin", true).ok(),
            Some("https://cdn.example/bundle/dir/a%20b.bin".to_owned())
        );
        assert!(resolve_bep19_file_url("http://cdn.example/a.bin", "a.bin", false).is_err());
        assert!(resolve_bep19_file_url("https://user@cdn.example/a.bin", "a.bin", false).is_err());
        assert!(resolve_bep19_file_url("https://cdn.example/", "../escape", false).is_err());
    }

    #[test]
    fn select_allowlisted_webseeds_enforces_exact_https_hosts() {
        let candidates = vec![
            "https://CDN.EXAMPLE/model.bin".to_owned(),
            "https://cdn.example/model.bin".to_owned(),
            "https://CDN.EXAMPLE/model.bin".to_owned(),
            "http://cdn.example/insecure.bin".to_owned(),
            "https://evil.example/model.bin".to_owned(),
            "https://user:pw@cdn.example/model.bin".to_owned(),
        ];
        let allowed = vec!["cdn.example".to_owned()];
        assert_eq!(
            select_allowlisted_webseeds(&candidates, &allowed),
            vec![
                "https://CDN.EXAMPLE/model.bin".to_owned(),
                "https://cdn.example/model.bin".to_owned(),
            ]
        );
        assert!(select_allowlisted_webseeds(&candidates, &[]).is_empty());
    }

    #[test]
    fn extract_https_host_and_path_rejects_query_traversal_and_bad_hosts() {
        assert_eq!(
            extract_https_host_and_path("https://[2001:0DB8::1]:443/weights/a.bin").ok(),
            Some(("[2001:db8::1]".to_owned(), "/weights/a.bin".to_owned()))
        );
        for bad in [
            "https://cdn.example/dir?token=secret",
            "https://cdn.example/dir#frag",
            "https://cdn.example/a/../b",
            "https://cdn.example/a/./b",
            "https://cdn.example/a/%2e%2e/b",
            "https://cdn.example/a/%2E/b",
            "https://cdn.example/a%2fb",
            "https://cdn.example/a%5cb",
            "https://cdn.example/a%00b",
            "https://0x7f000001/a.bin",
            "https://2130706433/a.bin",
            "https://0177.0.0.1/a.bin",
            "https://127.1/a.bin",
            "https://cdn.example:0443/a.bin",
            "https://cdn.example:/a.bin",
            "https://[::1%eth0]/a.bin",
            "https://[:::]//a.bin",
            "https://-bad.example/a.bin",
        ] {
            assert!(
                extract_https_host_and_path(bad).is_err(),
                "expected URL to be rejected: {bad}"
            );
        }
        assert!(
            resolve_bep19_file_url("https://cdn.example/dir?token=secret", "a.bin", true).is_err()
        );
        assert!(resolve_bep19_file_url("https://cdn.example/dir#frag", "a.bin", true).is_err());
    }

    #[test]
    fn select_allowlisted_webseeds_canonicalizes_ipv6_and_caps_mirrors() {
        let candidates = vec!["https://[2001:0DB8::1]/model.bin".to_owned()];
        let allowed = vec!["[2001:db8::1]".to_owned()];
        assert_eq!(
            select_allowlisted_webseeds(&candidates, &allowed),
            candidates
        );

        let many: Vec<String> = (0..(MAX_WEBSEED_MIRRORS + 4))
            .map(|i| format!("https://cdn.example/m{i}/model.bin"))
            .collect();
        let selected = select_allowlisted_webseeds(&many, &["cdn.example".to_owned()]);
        assert_eq!(selected.len(), MAX_WEBSEED_MIRRORS);
    }

    #[test]
    fn build_webseed_file_plan_validates_piece_len_counts_totals_and_meta_hex() {
        let root = [0x11u8; 32];
        let root_hex = hex_lower(&root);
        let cas_dir = std::env::temp_dir().join(format!("srxd-ws-plan-{}", Uuid::now_v7()));
        let make_manifest =
            |piece_length: u32, total_bytes: u64, meta: Option<String>| BlobPointerManifest {
                schema_version: BLOB_POINTER_SCHEMA_VERSION,
                name: "model.bin".to_owned(),
                private: false,
                total_bytes,
                piece_length,
                file_count: 1,
                artifact_kind: BlobArtifactKind::Dataset,
                digests: BlobDigestSet {
                    btmh_sha256: root_hex.clone(),
                    iroh_blake3: hex_lower(&[0x22u8; 32]),
                    btih_sha1: None,
                    file_sha256: None,
                },
                torrent_meta_blake3: meta,
                hints: BlobHints::default(),
                sshsig: None,
            };

        // Non-power-of-two piece length must be rejected.
        let bad_pl = make_manifest(20_000, 1024, None);
        assert!(build_webseed_file_plan(&bad_pl, None, None, &cas_dir).is_none());

        // Mismatched piece hash count must be rejected.
        let multi = make_manifest(16_384, 32_768, None);
        let files = vec![Bep52FileEntry {
            rel_path: "model.bin".to_owned(),
            byte_len: 32_768,
            pieces_root: Some(root),
        }];
        let mut layers = BTreeMap::new();
        layers.insert(root, vec![[0x33u8; 32]]);
        assert!(build_webseed_file_plan(&multi, Some(&files), Some(&layers), &cas_dir).is_none());

        // Mismatched total_bytes must be rejected.
        layers.insert(root, vec![[0x33u8; 32], [0x44u8; 32]]);
        let wrong_total = make_manifest(16_384, 16_384, None);
        assert!(
            build_webseed_file_plan(&wrong_total, Some(&files), Some(&layers), &cas_dir).is_none()
        );

        // Valid plan succeeds.
        let ok_plan = build_webseed_file_plan(&multi, Some(&files), Some(&layers), &cas_dir);
        assert_eq!(ok_plan.as_ref().map(|v| v.len()), Some(1));
        assert_eq!(
            ok_plan
                .as_ref()
                .and_then(|v| v.first())
                .map(|(_, h)| h.len()),
            Some(2)
        );

        // Path traversal torrent_meta_blake3 must be rejected before touching filesystem.
        let traversal = make_manifest(16_384, 32_768, Some("../../etc/passwd".to_owned()));
        assert!(build_webseed_file_plan(&traversal, None, None, &cas_dir).is_none());
    }

    #[test]
    fn adr0034_blob_unicode_guard_rejects_fillers_and_tag_chars() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{180E}',
            '\u{2028}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            assert!(
                has_control_or_bidi_blob(&format!("https://t.example/{ch}a")),
                "blob guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!has_control_or_bidi_blob(
            "https://tracker.example/announce"
        ));
    }

    #[test]
    fn path_hardening_rejects_unicode_tags_and_variation_selectors() {
        assert!(validate_clean_path(Path::new("/tmp/a\u{E0001}b"), "test").is_err());
        assert!(validate_clean_path(Path::new("/tmp/a\u{FE0F}b"), "test").is_err());
    }

    #[test]
    fn path_hardening_rejects_blank_and_windows_reserved_segments() {
        for bad in [
            "   ",
            "/tmp/CONIN$/blob",
            "/tmp/CONOUT$",
            "/tmp/NUL",
            "/tmp/COM0/x",
            "/tmp/LPT0.torrent",
            "/tmp/CON .bin",
        ] {
            assert!(
                validate_clean_path(Path::new(bad), "test").is_err(),
                "expected rejection for path {bad:?}"
            );
        }
        assert!(validate_clean_path(Path::new("/tmp/console-01.torrent"), "test").is_ok());
    }

    #[test]
    fn path_hardening_rejects_oversized_dash_prefixed_and_vs_supplement_paths() {
        let oversized = format!("/tmp/{}", "a".repeat(MAX_BLOB_PATH_BYTES));
        for bad in [
            "-slot",
            "  --state-dir",
            "/tmp/a\u{E0100}b",
            oversized.as_str(),
        ] {
            assert!(
                validate_clean_path(Path::new(bad), "test").is_err(),
                "expected rejection for path {bad:?}"
            );
        }
    }
}
