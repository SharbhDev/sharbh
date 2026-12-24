#![forbid(unsafe_code)]

//! `srxd` blob supervision runtime, exit-before-verify promotion, pre-flight quota/fit checks,
//! independent worker crash quarantine, egress-tightening aborts, and ClientPlane RPC handlers
//! (`ADR-0016`, `design/blobs.md`).

use sha2::{Digest, Sha256};
use srx_collab::bencode::{
    Bep52FileEntry, ParsedBep52Torrent, compute_bep52_file_piece_hashes,
    compute_bep52_merkle_root_from_pieces, compute_bep52_piece_hash, encode_bep52_torrent_v2,
    parse_bep52_torrent, validate_torrent_rel_path,
};
use srx_collab::{
    BlobManifestFileRow, CollabDb, blob_manifest_signing_jcs, compute_bep52_merkle_root,
    parse_blob_pointer_toml, parse_magnet_v2_uri, sanitize_url_for_audit,
};
use srx_kernel::{AuditCategory, AuditLedger, AuditOutboxEntry, BlobConfig, OutboxSeq, to_jcs};
use srx_policy::{CedarPolicyEngine, PolicyContext, PolicyRequest, PolicyVerdict};
use srx_proto::rpc_kind::{
    CMD_BLOB_WORKER_FETCH, CMD_BLOB_WORKER_PROGRESS, CMD_BLOB_WORKER_SEED,
    CMD_BLOB_WORKER_SOFT_UNLOAD,
};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, BLOB_POINTER_SCHEMA_VERSION, BlobArtifactKind,
    BlobCheckoutFile, BlobDigestSet, BlobError, BlobExplainRequest, BlobExplainResponse,
    BlobExportRequest, BlobExportResponse, BlobFetchRequest, BlobFetchResponse, BlobHints,
    BlobImportRequest, BlobPointerManifest, BlobSeedRequest, BlobSeedResponse, BlobStageState,
    BlobStatusRequest, BlobStatusResponse, BlobStopRequest, BlobSwarmSummary,
    BlobWorkerFetchRequest, BlobWorkerMode, BlobWorkerSeedRequest, EXT_TAG_TRACE_CTX, EgressTier,
    FRAME_HEADER_LEN, FrameFlags, MAX_BLOB_POINTER_BYTES, MIN_BLOB_PIECE_LENGTH, ProtoVersion,
    RpcEnvelope, SandboxTier, SessionId, SoftUnloadRequest, StagedBlobReport, StreamSeqTracker,
    SurfaceKind, TrustRank, WORKER_ID_BLOB_BT_BYTES, WORKER_ID_BLOB_IROH_BYTES, decode_ext_tlv,
    decode_worker_frame, decode_worker_frame_header, encode_worker_frame,
};
use srx_sandbox_sys::{
    ChildProcessHandle, JailPlan, apply_nocache_hint, flush_and_drop_page_cache,
    spawn_confined_process, terminate_process_group,
};
use srx_store::AuditStore;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{ChildStdin, ChildStdout};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

const DEFAULT_SOFT_UNLOAD_DEADLINE_MS: u64 = 2_000;
const MAX_ACTIVE_FETCHES: usize = 64;
const MAX_ACTIVE_SEEDERS: usize = 64;
const MAX_TRACKED_WORKERS: usize = 64;
const MAX_AUDIT_TRACKER_HOSTS: usize = 32;
const MAX_SINGLE_FILE_MERKLE_MEM_BYTES: usize = 64 * 1024 * 1024;
const MAX_TORRENT_META_BYTES: u64 = 10 * 1024 * 1024;

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn parse_local_torrent_for_fetch(path: &Path) -> Result<(ParsedBep52Torrent, [u8; 32]), BlobError> {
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
    let meta_b3 = *blake3::hash(&raw).as_bytes();
    Ok((parsed, meta_b3))
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

fn is_invisible_format(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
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
        )
}

fn validate_clean_path(path: &Path, label: &str) -> Result<(), BlobError> {
    if path.as_os_str().is_empty() {
        return Err(BlobError::InvalidPath(format!("{label} must not be empty")));
    }
    let raw = path.to_string_lossy();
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
        .ok_or("WorkerPipe frame length overflow")?;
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
        let deadline = Instant::now() + Duration::from_millis(deadline_ms.max(100));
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
        let _ = fs::remove_dir_all(&self.staging_dir);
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

/// Daemon-resident coordinator for content-verified blob distribution (zero `rustls`/`iroh`).
pub struct BlobRuntime {
    state_dir: PathBuf,
    config: BlobConfig,
    collab_db: CollabDb,
    active_fetches: Mutex<BTreeMap<String, BlobSwarmSummary>>,
    crash_windows: Mutex<BTreeMap<[u8; 16], Vec<i64>>>,
    active_workers: Mutex<Vec<ChildProcessHandle>>,
    active_seeders: Mutex<BTreeMap<String, ActiveSeeder>>,
}

impl BlobRuntime {
    /// Opens `<state_dir>/srx-collab.db` and removes orphaned staging slots under
    /// `<state_dir>/blobs/.staging/`.
    pub fn open(state_dir: PathBuf, config: BlobConfig) -> Result<Self, String> {
        validate_clean_path(&state_dir, "state_dir").map_err(|e| format!("{e:?}"))?;
        if let Ok(meta) = fs::symlink_metadata(&state_dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err("state_dir must be a regular non-symlink directory".to_owned());
        }
        let collab_path = state_dir.join("srx-collab.db");
        let collab_db =
            CollabDb::open(&collab_path).map_err(|e| format!("open srx-collab.db: {e}"))?;
        let runtime = Self {
            state_dir,
            config,
            collab_db,
            active_fetches: Mutex::new(BTreeMap::new()),
            crash_windows: Mutex::new(BTreeMap::new()),
            active_workers: Mutex::new(Vec::new()),
            active_seeders: Mutex::new(BTreeMap::new()),
        };
        let _ = runtime.gc_orphan_staging()?;
        Ok(runtime)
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
        if let Ok(mut seeders) = self.active_seeders.lock() {
            for (_key, mut seeder) in std::mem::take(&mut *seeders) {
                let _ = terminate_process_group(&mut seeder.handle, Duration::from_millis(250));
                let _ = fs::remove_dir_all(&seeder.staging_dir);
                killed += 1;
            }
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
        self.promote_staged_blob_with_bep52_files(worker, report, None, audit, now_ns)
    }

    fn promote_staged_blob_with_bep52_files(
        &self,
        worker: Option<&mut ChildProcessHandle>,
        report: &StagedBlobReport,
        expected_bep52_files: Option<&[Bep52FileEntry]>,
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
                                file_piece_hashes.push(compute_bep52_piece_hash(&piece_acc));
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
                    file_piece_hashes.push(compute_bep52_piece_hash(&piece_acc));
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
                    let actual_root = compute_bep52_merkle_root_from_pieces(&file_piece_hashes);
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
        let b3_mismatch =
            expected_bep52_files.is_none() && agg_b3 != report.manifest.digests.iroh_blake3;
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

    /// Imports a local regular file into `<state_dir>/blobs/blake3/<hex>` and returns its manifest.
    pub fn import_local_artifact(
        &self,
        req: &BlobImportRequest,
    ) -> Result<BlobPointerManifest, String> {
        let src = Path::new(&req.source_path);
        validate_clean_path(src, "import source").map_err(|e| format!("{e:?}"))?;
        let clean_name = validate_torrent_rel_path(&req.name).map_err(|e| e.to_string())?;
        let byte_cap = self.config.max_fetch_bytes.min(self.config.cas_quota_bytes);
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

        let manifest = BlobPointerManifest {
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
        let torrent_name = rows[0]
            .rel_path
            .rsplit('/')
            .next()
            .unwrap_or(&rows[0].rel_path);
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
            true,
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

    /// Evaluates `Cedar` `inv-12a..12d` for a target and counts stripped advisory hints.
    pub fn explain_target(
        &self,
        req: &BlobExplainRequest,
        egress_tier: EgressTier,
        policy: &CedarPolicyEngine,
        now_ns: i64,
    ) -> Result<BlobExplainResponse, String> {
        let lower = req.target.to_ascii_lowercase();
        let is_public = lower.starts_with("magnet:")
            || lower.starts_with("https://")
            || lower.starts_with("http://");
        let ctx = PolicyContext {
            session_id: SessionId([0u8; 16]),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: TrustRank::RepoUnverified,
            action_risk: ActionRisk::ExternalMutation,
            human_approved: false,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            has_verified_tier3_override: false,
            pinned_allowlist_match: false,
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
                    principal_type: "User".to_owned(),
                    principal_id: "operator".to_owned(),
                    action: "FetchBlob".to_owned(),
                    resource_type: "Repo".to_owned(),
                    resource_id: sanitize_url_for_audit(&req.target),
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
        let stripped_hints = if lower.starts_with("magnet:") {
            match srx_collab::parse_magnet_v2_uri(&req.target) {
                Ok(parsed) => {
                    u32::try_from(parsed.trackers.len().saturating_add(parsed.webseeds.len()))
                        .unwrap_or(u32::MAX)
                }
                Err(e) => {
                    return Ok(BlobExplainResponse {
                        target: sanitize_url_for_audit(&req.target),
                        egress_tier,
                        allowed: false,
                        reason: format!("invalid_magnet_v2: {e}"),
                        stripped_hints: 0,
                    });
                }
            }
        } else {
            let count = lower
                .split_once('?')
                .map(|(_, query)| {
                    query
                        .split('&')
                        .filter(|part| part.starts_with("tr=") || part.starts_with("ws="))
                        .count()
                })
                .unwrap_or(0);
            u32::try_from(count).unwrap_or(u32::MAX)
        };
        Ok(BlobExplainResponse {
            target: sanitize_url_for_audit(&req.target),
            egress_tier,
            allowed,
            reason,
            stripped_hints,
        })
    }

    /// Returns active blob swarm summaries.
    pub fn status(&self, req: &BlobStatusRequest) -> BlobStatusResponse {
        let active = self
            .active_fetches
            .lock()
            .map(|m| {
                m.values()
                    .filter(|s| req.name.as_deref().is_none_or(|n| s.name == n))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        BlobStatusResponse { active }
    }

    /// Stops a tracked active blob transfer or seeder by name or digest.
    pub fn stop(&self, req: &BlobStopRequest) {
        let _ = self.soft_unload_seeder(&req.id, DEFAULT_SOFT_UNLOAD_DEADLINE_MS, &[]);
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
        clean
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
        let (root_digest, iroh_blake3, cas_file_path) =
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
                    (req.name.clone(), b3_hex, path)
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
                    (req.name.clone(), req.name.clone(), path)
                }
            } else {
                return Err(BlobError::InvalidPath(
                "seed target must be a 64-hex non-zero lowercase btmh_sha256 or iroh_blake3 digest"
                    .to_owned(),
            ));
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

        if let Ok(mut seeders) = self.active_seeders.lock() {
            seeders.insert(
                root_digest.clone(),
                ActiveSeeder {
                    root_digest: root_digest.clone(),
                    handle,
                    stdin: Some(stdin),
                    stdout: Some(stdout),
                    next_tx_seq,
                    rx_tracker,
                    staging_dir,
                },
            );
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
        let manifest = if req.target.ends_with(".torrent") {
            let (parsed, meta_b3) = parse_local_torrent_for_fetch(Path::new(&req.target))?;
            let parsed_root_hex = hex_lower(&parsed.btmh_sha256);
            let meta_b3_hex = hex_lower(&meta_b3);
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
                    hints: BlobHints::default(),
                    sshsig: None,
                }
            };
            expected_bep52_files = Some(parsed.files);
            m
        } else if req.target.to_ascii_lowercase().starts_with("magnet:?") {
            let parsed = parse_magnet_v2_uri(&req.target)
                .map_err(|e| BlobError::InvalidPath(e.to_string()))?;
            let Some(xl) = parsed.total_bytes.filter(|&n| n > 0) else {
                return Err(BlobError::InvalidPath(
                    "BEP 52 magnet fetch requires positive xl length".to_owned(),
                ));
            };
            let root_bytes = decode_hex_32(&parsed.btmh_sha256)?;
            let clean_name =
                validate_torrent_rel_path(parsed.display_name.as_deref().unwrap_or("magnet.bin"))
                    .map_err(|e| BlobError::InvalidPath(e.to_string()))?;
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

        let Some(peer_addr_json) = req.peer_addr_json.clone() else {
            return Err(BlobError::V2WirePeersUnsupported);
        };

        let is_model = manifest.artifact_kind == BlobArtifactKind::ModelGguf || req.to_model;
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
                rel_path: clean_rel.clone(),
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
            if report.transfer_id != transfer_id
                || report.manifest.digests != manifest.digests
                || report.manifest.total_bytes != manifest.total_bytes
                || report.manifest.piece_length != manifest.piece_length
                || report.manifest.file_count != manifest.file_count
                || report.manifest.name != manifest.name
            {
                let _ = self.record_worker_crash(worker_id, now_ns);
                return Err(BlobError::PointerEquivocation);
            }

            // Acquire audit_db lock only after worker exit during fast promotion/audit append.
            let audit_guard = audit_db
                .lock()
                .map_err(|_| BlobError::Io("audit_db poisoned".to_owned()))?;

            if req.to_model {
                let staged_model =
                    self.verify_staged_to_model_path(&report, &audit_guard, now_ns)?;
                return Ok(BlobFetchResponse {
                    manifest: report.manifest,
                    cas_dir: cas_root.to_string_lossy().into_owned(),
                    files: vec![BlobCheckoutFile {
                        rel_path: clean_rel,
                        cas_digest: manifest.digests.iroh_blake3,
                        byte_len: manifest.total_bytes,
                    }],
                    staged_model_path: Some(staged_model.to_string_lossy().into_owned()),
                    trace_ctx_hex: echoed_trace,
                });
            }

            let promoted = self.promote_staged_blob_with_bep52_files(
                Some(&mut handle),
                &report,
                expected_bep52_files.as_deref(),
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
            })
        })();

        let _ = fs::remove_dir_all(&staging_dir);
        self.finish_fetch(&root_digest);
        res
    }

    fn verify_staged_to_model_path(
        &self,
        report: &StagedBlobReport,
        audit: &AuditStore,
        now_ns: i64,
    ) -> Result<PathBuf, BlobError> {
        if report.files.len() != 1 || report.manifest.file_count != 1 {
            return Err(BlobError::InvalidPath(
                "to_model fetch requires exactly one GGUF file".to_owned(),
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
        let sf = &report.files[0];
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
                if raw.len() + n <= MAX_SINGLE_FILE_MERKLE_MEM_BYTES {
                    raw.extend_from_slice(&buf[..n]);
                }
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
        if total != sf.byte_len
            || total != report.manifest.total_bytes
            || b3_hex != report.manifest.digests.iroh_blake3
        {
            let _ = fs::remove_file(&slot_path);
            return Err(BlobError::PointerEquivocation);
        }
        if (raw.len() as u64 == total) || total == 0 {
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
        Ok(dest)
    }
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
