#![forbid(unsafe_code)]

//! Pure-Rust CLI commands for content-verified blob and torrent distribution (`ADR-0016`).

use clap::{Subcommand, ValueEnum};
use srx_kernel::collab::bencode::{
    Bep52FileEntry, Bep52TorrentHints, MAX_TORRENT_PATH_DEPTH, MAX_TORRENT_TRACKER_HINTS,
    compute_bep52_file_piece_hashes, encode_bep52_torrent_v2_with_hints,
    extract_bep52_torrent_hints, parse_bep52_torrent, validate_torrent_rel_path,
};
use srx_kernel::collab::sanitize_url_for_audit;
use srx_policy::{CedarPolicyEngine, PolicyContext, PolicyRequest, PolicyVerdict};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, BlobArtifactKind, BlobExplainResponse, BlobFetchRequest,
    EgressTier, SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(any(unix, test))]
use srx_kernel::collab::encode_blob_pointer_toml;
#[cfg(any(unix, test))]
use srx_proto::{BLOB_POINTER_SCHEMA_VERSION, BlobDigestSet, BlobHints, BlobPointerManifest};
#[cfg(any(unix, test))]
use srx_sys::{CowClone, NativeCowClone, SysError};
#[cfg(any(unix, test))]
use std::collections::BTreeSet;

#[cfg(unix)]
use srx_proto::{
    BlobExplainRequest, BlobExportRequest, BlobExportResponse, BlobFetchResponse,
    BlobImportRequest, BlobSeedRequest, BlobSeedResponse, BlobStatusRequest, BlobStatusResponse,
    BlobStopRequest, ModelImportRequest, ModelImportResponse, SocketPlane, rpc_kind,
};

/// Maximum `.torrent` file size accepted by offline `srx blob inspect-torrent` (`10 MiB`).
const MAX_INSPECT_TORRENT_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum cumulative source bytes hashed by offline `srx blob create-torrent` (`256 MiB`).
const MAX_OFFLINE_CREATE_TORRENT_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum `--peer` hints accepted per CLI invocation.
const MAX_CLI_PEER_HINTS: usize = 64;
/// Maximum UTF-8 byte length accepted for an explicit CLI `--tracker` URL.
const MAX_CLI_TRACKER_URL_BYTES: usize = 2_048;
/// Maximum byte length accepted for one inline or `@file` `--room-peer` JSON entry (`16 KiB`).
const MAX_ROOM_PEER_FILE_BYTES: u64 = 16 * 1024;
/// Maximum allowed idle shutdown timeout for `srx blob anchor` (`24 h`).
const MAX_ANCHOR_IDLE_TIMEOUT_SECS: u64 = 86_400;
/// Maximum UTF-8 byte length accepted for anchor directory and binary paths.
const MAX_ANCHOR_PATH_BYTES: usize = 4_096;
/// Maximum UTF-8 byte length accepted for a `--room-peer` `EndpointAddr.id`.
const MAX_ROOM_PEER_ID_BYTES: usize = 128;
/// Maximum entries accepted in a `--room-peer` `EndpointAddr.addrs` array.
const MAX_ROOM_PEER_ADDRS: usize = 32;
/// Maximum byte length accepted when reading user `config.toml` for anchor hints (`256 KiB`).
const MAX_USER_CONFIG_TOML_BYTES: u64 = 256 * 1024;

static NEXT_BLOB_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_unsafe_blob_char(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn validate_parent_not_symlink(parent: &Path, label: &str) -> Result<(), String> {
    let mut cur = Some(parent);
    while let Some(ancestor) = cur {
        if ancestor.as_os_str().is_empty() || ancestor == Path::new(".") {
            break;
        }
        #[cfg(target_os = "macos")]
        let skip_os_symlink = matches!(ancestor.to_str(), Some("/var" | "/tmp" | "/etc"));
        #[cfg(not(target_os = "macos"))]
        let skip_os_symlink = false;
        if !skip_os_symlink
            && let Ok(meta) = fs::symlink_metadata(ancestor)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(format!(
                "{label} parent directory must be a non-symlink directory"
            ));
        }
        cur = ancestor.parent();
    }
    Ok(())
}

fn open_regular_nofollow_checked(
    path: &Path,
    max_bytes: Option<u64>,
    label: &str,
) -> Result<(fs::File, fs::Metadata), String> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.trim().is_empty()
        || raw.len() > MAX_ANCHOR_PATH_BYTES
        || raw.trim_start().starts_with('-')
        || raw.chars().any(is_unsafe_blob_char)
    {
        return Err(format!(
            "{label} path is empty, oversized, starts with '-', or contains unsafe characters"
        ));
    }
    let pre = fs::symlink_metadata(path).map_err(|e| format!("stat {label}: {e}"))?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    if let Some(cap) = max_bytes
        && pre.len() > cap
    {
        return Err(format!(
            "{label} size {} exceeds {cap} byte limit",
            pre.len()
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|e| format!("open {label}: {e}"))?;
    let post = file
        .metadata()
        .map_err(|e| format!("metadata {label}: {e}"))?;
    if !post.file_type().is_file() {
        return Err(format!("opened {label} is not a regular file"));
    }
    if let Some(cap) = max_bytes
        && post.len() > cap
    {
        return Err(format!(
            "{label} size {} exceeds {cap} byte limit",
            post.len()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return Err(format!("{label} changed between stat and open"));
        }
    }
    Ok((file, post))
}

fn is_valid_tracker_authority(authority: &str) -> bool {
    if authority.is_empty()
        || !authority.is_ascii()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('%')
    {
        return false;
    }
    let is_valid_port = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && !(p.len() > 1 && p.starts_with('0'))
            && p.parse::<u16>().ok().is_some_and(|n| n > 0)
    };
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_str, rest)) = after_open.split_once(']') else {
            return false;
        };
        if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return match rest {
            "" => true,
            _ => rest.strip_prefix(':').is_some_and(is_valid_port),
        };
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port_str) = port_opt
        && !is_valid_port(port_str)
    {
        return false;
    }
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.starts_with('-')
        && !host.ends_with('-')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

#[cfg(any(unix, test))]
fn validate_cli_tracker_hint(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CLI_TRACKER_URL_BYTES
        || trimmed.contains('\\')
        || trimmed
            .chars()
            .any(|c| is_unsafe_blob_char(c) || c.is_whitespace())
    {
        return Err("invalid CLI tracker URL hint".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("udp://"))
        .ok_or_else(|| "tracker URL hint must use http://, https://, or udp://".to_owned())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if !is_valid_tracker_authority(authority) {
        return Err("tracker URL hint must have a valid authority without userinfo".to_owned());
    }
    Ok(trimmed.to_owned())
}

fn validate_cli_webseed_hint(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw.len() > MAX_CLI_TRACKER_URL_BYTES
        || raw
            .chars()
            .any(|c| is_unsafe_blob_char(c) || c.is_whitespace())
    {
        return Err("invalid CLI webseed URL hint".to_owned());
    }
    let lower = raw.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .ok_or_else(|| "webseed URL hint must use https://".to_owned())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if rest.contains('\\') || !is_valid_tracker_authority(authority) {
        return Err("webseed URL hint must have a valid authority without userinfo".to_owned());
    }
    Ok(raw.to_owned())
}

/// Validates and merges CLI `--webseed` hints into `req.manifest.hints.webseeds`.
pub fn merge_cli_webseed_hints(
    req: &mut BlobFetchRequest,
    webseeds: &[String],
) -> Result<(), String> {
    if webseeds.is_empty() {
        return Ok(());
    }
    let mut validated = Vec::with_capacity(webseeds.len().min(MAX_TORRENT_TRACKER_HINTS));
    for ws in webseeds {
        let clean = validate_cli_webseed_hint(ws)?;
        if validated.len() < MAX_TORRENT_TRACKER_HINTS && !validated.contains(&clean) {
            validated.push(clean);
        }
    }
    if let Some(manifest) = req.manifest.as_mut() {
        for clean in validated {
            if manifest.hints.webseeds.len() >= MAX_TORRENT_TRACKER_HINTS {
                break;
            }
            if !manifest.hints.webseeds.contains(&clean) {
                manifest.hints.webseeds.push(clean);
            }
        }
    }
    Ok(())
}

#[cfg(any(unix, test))]
fn validate_cli_peer_hints(peers: &[std::net::SocketAddr]) -> Result<(), String> {
    if peers.len() > MAX_CLI_PEER_HINTS {
        return Err(format!(
            "peer hint count {} exceeds {MAX_CLI_PEER_HINTS} cap",
            peers.len()
        ));
    }
    for peer in peers {
        if peer.port() == 0 || peer.ip().is_unspecified() {
            return Err("peer hint must specify a non-unspecified IP and non-zero port".to_owned());
        }
    }
    Ok(())
}

/// Artifact classification selector for `srx blob import --kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BlobKindArg {
    Dataset,
    ModelGguf,
    Cache,
    Archive,
}

impl From<BlobKindArg> for BlobArtifactKind {
    fn from(v: BlobKindArg) -> Self {
        match v {
            BlobKindArg::Dataset => Self::Dataset,
            BlobKindArg::ModelGguf => Self::ModelGguf,
            BlobKindArg::Cache => Self::Cache,
            BlobKindArg::Archive => Self::Archive,
        }
    }
}

/// Deployment profile format rendered by `srx blob anchor --print-profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AnchorProfileKind {
    Systemd,
    Compose,
}

/// Subcommands under `srx blob`.
#[derive(Debug, Subcommand)]
pub enum BlobCommand {
    /// Import a local regular file into the Sharbh content-addressed blob store.
    Import {
        /// Path to the local regular file to import.
        source: PathBuf,
        /// Logical artifact name for the pointer manifest.
        #[arg(long)]
        name: String,
        /// Artifact kind classification.
        #[arg(long, value_enum, default_value_t = BlobKindArg::Dataset)]
        kind: BlobKindArg,
        /// Mark the manifest as public instead of private.
        #[arg(long)]
        public: bool,
        /// Request an SSHSIG signature on the generated pointer manifest.
        #[arg(long)]
        sign: bool,
        /// Write the returned pointer manifest TOML to this path.
        #[arg(long)]
        write_pointer: Option<PathBuf>,
        /// Override srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Export a deterministic BEP 52 `.torrent` file from a persisted manifest root.
    Export {
        /// 64-hex BEP 52 manifest root digest.
        name: String,
        /// Destination path for the `.torrent` file.
        #[arg(long)]
        out: PathBuf,
        /// Omit `info.private = 1` so the exported torrent is public.
        #[arg(long)]
        public: bool,
        /// Override srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Fetch a content-verified blob pointer, manifest, or magnet target via srxd.
    Fetch {
        /// Target manifest path, digest, or magnet URI.
        target: String,
        /// Route imported GGUF artifact into `WeightCasStore`.
        #[arg(long)]
        to_model: bool,
        /// Seed verified content after fetch completes.
        #[arg(long)]
        seed_after: bool,
        /// Check out verified CAS files into a local directory via NativeCowClone.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Serialized `iroh::EndpointAddr` JSON for direct peer fetch.
        #[arg(long)]
        peer_addr_json: Option<String>,
        /// Explicit BitTorrent v2 peer `ip:port` hint (repeatable).
        #[arg(long = "peer")]
        peers: Vec<std::net::SocketAddr>,
        /// Explicit HTTP(S) tracker announce URL hint (repeatable).
        #[arg(long = "tracker")]
        trackers: Vec<String>,
        /// Explicit HTTPS BEP 19 WebSeed URL hint (repeatable).
        #[arg(long = "webseed")]
        webseeds: Vec<String>,
        /// Room peer `EndpointAddr` JSON or `@<path>` for authenticated `HaveBlob` discovery (repeatable).
        #[arg(long = "room-peer")]
        room_peers: Vec<String>,
        /// Override srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Seed a verified blob manifest via srxd.
    Seed {
        /// Logical artifact name or root digest.
        name: String,
        /// Exit after serving one complete transfer.
        #[arg(long)]
        oneshot: bool,
        /// Idle timeout in seconds before auto-stop.
        #[arg(long, default_value_t = 300)]
        idle_timeout_s: u32,
        /// Seed over public `BEP 52` BitTorrent v2 (`bt-public`) instead of `iroh-private`.
        #[arg(long)]
        public: bool,
        /// Override srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List active blob transfers tracked by srxd.
    Status {
        /// Optional artifact name filter.
        #[arg(long)]
        name: Option<String>,
        /// Override srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Stop an active blob transfer by name or root digest.
    Stop {
        /// Transfer name or root digest.
        id: String,
        /// Override srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Explain Cedar policy evaluation and hint stripping for a blob target.
    Explain {
        /// Target manifest path, digest, or magnet URI.
        target: String,
        /// Override srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Inspect and validate a local BEP 52 `.torrent` file offline.
    InspectTorrent {
        /// Path to the local `.torrent` file to inspect.
        path: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Create a canonical BEP 52 `.torrent` file offline from a local file or directory.
    CreateTorrent {
        /// Source regular file or directory path.
        source: PathBuf,
        /// Destination `.torrent` file path.
        #[arg(long)]
        out: PathBuf,
        /// Override torrent `info.name`.
        #[arg(long)]
        name: Option<String>,
        /// Power-of-two BEP 52 piece length (`16 KiB..=16 MiB`).
        #[arg(long, default_value_t = srx_proto::MIN_BLOB_PIECE_LENGTH)]
        piece_length: u32,
        /// Omit `info.private = 1` so the torrent is public.
        #[arg(long)]
        public: bool,
        /// Advisory HTTP(S) tracker URL (repeatable).
        #[arg(long = "tracker")]
        trackers: Vec<String>,
        /// Advisory HTTPS WebSeed URL (repeatable).
        #[arg(long = "webseed")]
        webseeds: Vec<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Generate a canonical BEP 52 `magnet:?` v2 URI offline from a local `.torrent` file.
    Magnet {
        /// Path to the local `.torrent` file.
        path: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify a `.srx/blobs/<name>.toml` pointer manifest SSHSIG signature offline.
    Verify {
        /// Path to the local `.toml` pointer manifest.
        path: PathBuf,
        /// Trusted 64-hex Ed25519 verifying key (repeatable).
        #[arg(long = "pubkey-hex", required = true)]
        pubkeys_hex: Vec<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run a headless `iroh-private` team seed anchor (`srx-blob --anchor`) over a CAS directory.
    Anchor {
        /// Override read-only CAS directory (defaults to `<state_dir>/blobs/blake3`).
        #[arg(long)]
        cas_dir: Option<PathBuf>,
        /// Override writable staging directory (defaults to `<state_dir>/blobs/.staging/anchor`).
        #[arg(long)]
        staging_dir: Option<PathBuf>,
        /// Trusted 64-hex Ed25519 peer ID allowed to query `HaveBlob` (repeatable).
        #[arg(long = "allow-peer")]
        allow_peers: Vec<String>,
        /// Optional idle shutdown timeout in seconds (`1..=86400`).
        #[arg(long)]
        idle_timeout_s: Option<u64>,
        /// Explicit path to the `srx-blob` worker binary.
        #[arg(long)]
        bin: Option<PathBuf>,
        /// Override srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Print a hardened non-root deployment profile (`systemd` or `compose`) and exit.
        #[arg(long, value_enum)]
        print_profile: Option<AnchorProfileKind>,
    },
}

fn validate_lower_hex_32_nonzero(raw: &str, label: &str) -> Result<String, String> {
    if raw.len() != 64
        || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || !raw.bytes().any(|b| b != b'0')
    {
        return Err(format!(
            "invalid {label}: expected 64-char non-zero lowercase hex"
        ));
    }
    Ok(raw.to_owned())
}

fn is_unsafe_room_peer_file_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || srx_proto::is_invisible_format(c)
}

fn validate_anchor_dir_path(path: &Path, label: &str) -> Result<String, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| format!("{label} path must be valid UTF-8"))?;
    if raw.is_empty()
        || raw.len() > MAX_ANCHOR_PATH_BYTES
        || raw.starts_with('-')
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.chars().any(is_unsafe_blob_char)
    {
        return Err(format!("{label} path is empty or contains unsafe segments"));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!("{label} must be a regular non-symlink directory"));
    }
    Ok(raw.to_owned())
}

/// Validates repeatable `--room-peer` JSON values or `@<path>` files and encodes
/// `{"room_peers":[...]}` for authenticated `HAVE_BLOB_ALPN` discovery.
pub fn build_room_peers_hint_json(room_peers: &[String]) -> Result<Option<String>, String> {
    if room_peers.is_empty() {
        return Ok(None);
    }
    if room_peers.len() > srx_proto::MAX_HAVE_BLOB_CANDIDATE_PEERS {
        return Err(format!(
            "--room-peer count {} exceeds {}",
            room_peers.len(),
            srx_proto::MAX_HAVE_BLOB_CANDIDATE_PEERS
        ));
    }
    let mut addrs = Vec::with_capacity(room_peers.len());
    let mut seen_ids = std::collections::BTreeSet::new();
    for entry in room_peers {
        let raw_json = if let Some(path_str) = entry.strip_prefix('@') {
            let (file, _) = open_regular_nofollow_checked(
                Path::new(path_str),
                Some(MAX_ROOM_PEER_FILE_BYTES),
                "room-peer file",
            )?;
            let mut buf = Vec::new();
            file.take(MAX_ROOM_PEER_FILE_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| format!("read room-peer file: {e}"))?;
            if buf.len() as u64 > MAX_ROOM_PEER_FILE_BYTES {
                return Err("room-peer file exceeds size limit".to_owned());
            }
            let text = String::from_utf8(buf)
                .map_err(|_| "room-peer file must be valid UTF-8".to_owned())?;
            if text.chars().any(is_unsafe_room_peer_file_char) {
                return Err("room-peer file contains unsafe control or BiDi characters".to_owned());
            }
            text
        } else {
            if entry.len() as u64 > MAX_ROOM_PEER_FILE_BYTES
                || entry.chars().any(is_unsafe_blob_char)
            {
                return Err("invalid inline --room-peer JSON value".to_owned());
            }
            entry.clone()
        };
        let val: serde_json::Value = serde_json::from_str(raw_json.trim())
            .map_err(|e| format!("invalid --room-peer JSON: {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| "--room-peer JSON must be an object".to_owned())?;
        let addr_val = if let Some(inner) = obj.get("endpoint_addr") {
            inner
        } else {
            &val
        };
        let addr_obj = addr_val
            .as_object()
            .ok_or_else(|| "--room-peer endpoint_addr must be a JSON object".to_owned())?;
        let id = addr_obj.get("id").and_then(|v| v.as_str()).ok_or_else(|| {
            "--room-peer EndpointAddr must include non-empty string 'id'".to_owned()
        })?;
        if id.is_empty()
            || id.len() > MAX_ROOM_PEER_ID_BYTES
            || id
                .chars()
                .any(|c| c.is_whitespace() || is_unsafe_blob_char(c))
        {
            return Err("invalid --room-peer EndpointAddr 'id'".to_owned());
        }
        if let Some(peer_addrs) = addr_obj.get("addrs") {
            let arr = peer_addrs.as_array().ok_or_else(|| {
                "--room-peer EndpointAddr 'addrs' must be a JSON array".to_owned()
            })?;
            if arr.len() > MAX_ROOM_PEER_ADDRS {
                return Err(format!(
                    "--room-peer EndpointAddr 'addrs' length {} exceeds {MAX_ROOM_PEER_ADDRS}",
                    arr.len()
                ));
            }
        }
        if seen_ids.insert(id.to_owned()) {
            addrs.push(addr_val.clone());
        }
    }
    Ok(Some(serde_json::json!({ "room_peers": addrs }).to_string()))
}

/// Validates and builds the exact `argv` passed to `srx-blob --mode iroh-private --anchor`.
pub fn build_anchor_worker_args(
    cas_dir: &Path,
    staging_dir: &Path,
    allow_peers: &[String],
    idle_timeout_s: Option<u64>,
) -> Result<Vec<String>, String> {
    let cas_str = validate_anchor_dir_path(cas_dir, "--cas-dir")?;
    let staging_str = validate_anchor_dir_path(staging_dir, "--staging-dir")?;
    if cas_dir == staging_dir || staging_dir.starts_with(cas_dir) {
        return Err("--staging-dir must not equal or reside inside --cas-dir".to_owned());
    }
    if allow_peers.len() > srx_kernel::collab::MAX_HAVE_BLOB_PEERS {
        return Err(format!(
            "--allow-peer count {} exceeds {}",
            allow_peers.len(),
            srx_kernel::collab::MAX_HAVE_BLOB_PEERS
        ));
    }
    if let Some(secs) = idle_timeout_s
        && (secs == 0 || secs > MAX_ANCHOR_IDLE_TIMEOUT_SECS)
    {
        return Err(format!(
            "--idle-timeout-s must be 1..={MAX_ANCHOR_IDLE_TIMEOUT_SECS}"
        ));
    }
    let mut dedup_peers: Vec<String> = Vec::with_capacity(allow_peers.len());
    for peer in allow_peers {
        let valid = validate_lower_hex_32_nonzero(peer, "--allow-peer")?;
        if !dedup_peers.contains(&valid) {
            dedup_peers.push(valid);
        }
    }
    let mut argv = vec![
        "--mode".to_owned(),
        "iroh-private".to_owned(),
        "--anchor".to_owned(),
        "--staging-dir".to_owned(),
        staging_str,
        "--cas-dir".to_owned(),
        cas_str,
    ];
    if let Some(secs) = idle_timeout_s {
        argv.push("--idle-timeout-s".to_owned());
        argv.push(secs.to_string());
    }
    for peer in dedup_peers {
        argv.push("--allow-peer".to_owned());
        argv.push(peer);
    }
    Ok(argv)
}

fn build_anchor_child_env(
    parent: &std::collections::BTreeMap<String, String>,
) -> std::collections::BTreeMap<String, String> {
    const ALLOWED_KEYS: &[&str] = &[
        "PATH",
        "HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "USER",
        "LOGNAME",
        "SYSTEMROOT",
        "COMSPEC",
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
    ];
    let mut filtered = std::collections::BTreeMap::new();
    for key in ALLOWED_KEYS {
        if let Some(val) = parent.get(*key) {
            filtered.insert((*key).to_owned(), val.clone());
        }
    }
    srx_sandbox_sys::scrub_child_env(&filtered)
}

fn resolve_anchor_bin(explicit: Option<&Path>) -> Result<PathBuf, String> {
    let explicit_or_env = if let Some(p) = explicit {
        Some(p.to_path_buf())
    } else {
        std::env::var_os("SRX_BLOB_BIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let candidate = if let Some(path) = explicit_or_env {
        let raw = path
            .to_str()
            .ok_or_else(|| "srx-blob path must be valid UTF-8".to_owned())?;
        if raw.is_empty()
            || raw.len() > MAX_ANCHOR_PATH_BYTES
            || raw.starts_with('-')
            || path.components().any(|c| matches!(c, Component::ParentDir))
            || raw.chars().any(is_unsafe_blob_char)
        {
            return Err("invalid srx-blob binary path".to_owned());
        }
        if !srx_sys::is_safe_helper_file(&path) {
            return Err("srx-blob binary must be a regular non-symlink safe executable".to_owned());
        }
        path
    } else {
        srx_sys::resolve_helper_bin("srx-blob").ok_or_else(|| {
            "srx-blob worker binary not found; build with cargo build -p srx-collab --features blob-iroh --bin srx-blob".to_owned()
        })?
    };
    Ok(candidate)
}

fn validate_profile_path(path: &Path, label: &str) -> Result<String, String> {
    let raw = validate_anchor_dir_path(path, label)?;
    if raw.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ':' | '%' | '\\' | '$' | '`' | ';' | '|' | '&'
            )
    }) {
        return Err(format!(
            "{label} path contains characters disallowed in deployment profiles"
        ));
    }
    Ok(raw)
}

/// Renders a hardened, non-root deployment profile (`systemd` or `compose`) for `srx-blob --anchor`.
pub fn render_anchor_deployment_profile(
    kind: AnchorProfileKind,
    cas_dir: &Path,
    staging_dir: &Path,
    allow_peers: &[String],
    idle_timeout_s: Option<u64>,
    bin: Option<&Path>,
) -> Result<String, String> {
    let cas_str = validate_profile_path(cas_dir, "--cas-dir")?;
    let staging_str = validate_profile_path(staging_dir, "--staging-dir")?;
    let bin_str = match bin {
        Some(p) => validate_profile_path(p, "--bin")?,
        None => "/usr/local/bin/srx-blob".to_owned(),
    };
    let worker_args = build_anchor_worker_args(cas_dir, staging_dir, allow_peers, idle_timeout_s)?;
    let mut dedup_peers = Vec::new();
    let mut iter = worker_args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--allow-peer"
            && let Some(peer) = iter.next()
        {
            dedup_peers.push(peer.clone());
        }
    }

    match kind {
        AnchorProfileKind::Systemd => {
            let mut exec_parts = Vec::with_capacity(worker_args.len() + 1);
            exec_parts.push(bin_str);
            exec_parts.extend(worker_args);
            let exec_start = exec_parts.join(" ");
            Ok(format!(
                "[Unit]\n\
Description=Sharbh Headless Private Blob Anchor\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
DynamicUser=yes\n\
StateDirectory=srx-blob-anchor\n\
ExecStart={exec_start}\n\
Restart=on-failure\n\
RestartSec=5s\n\
NoNewPrivileges=yes\n\
PrivateTmp=yes\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectControlGroups=yes\n\
LockPersonality=yes\n\
MemoryDenyWriteExecute=yes\n\
RestrictNamespaces=yes\n\
RestrictRealtime=yes\n\
RestrictSUIDSGID=yes\n\
CapabilityBoundingSet=\n\
AmbientCapabilities=\n\
ReadOnlyPaths={cas_str}\n\
ReadWritePaths={staging_str}\n\
UMask=0077\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
            ))
        }
        AnchorProfileKind::Compose => {
            let mut out = format!(
                "services:\n\
  srx-blob-anchor:\n\
    image: ghcr.io/tantrh/srx-blob:latest\n\
    user: \"65532:65532\"\n\
    read_only: true\n\
    cap_drop:\n\
      - ALL\n\
    security_opt:\n\
      - no-new-privileges:true\n\
    restart: unless-stopped\n\
    volumes:\n\
      - \"{cas_str}:/var/lib/srx/blobs/blake3:ro\"\n\
      - \"{staging_str}:/var/lib/srx/blobs/.staging/anchor:rw\"\n\
    command:\n\
      - \"--mode\"\n\
      - \"iroh-private\"\n\
      - \"--anchor\"\n\
      - \"--staging-dir\"\n\
      - \"/var/lib/srx/blobs/.staging/anchor\"\n\
      - \"--cas-dir\"\n\
      - \"/var/lib/srx/blobs/blake3\"\n"
            );
            if let Some(secs) = idle_timeout_s {
                out.push_str(&format!(
                    "      - \"--idle-timeout-s\"\n      - \"{secs}\"\n"
                ));
            }
            for peer in dedup_peers {
                out.push_str(&format!("      - \"--allow-peer\"\n      - \"{peer}\"\n"));
            }
            Ok(out)
        }
    }
}

#[cfg(unix)]
fn default_user_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("srx/config.toml"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home).join(".config/srx/config.toml"));
    }
    None
}

/// Checks whether a user `config.toml` defines at least one valid `[collab.blob] anchor_peers` entry.
/// Returns `false` when the file is missing, a symlink, oversized, unreadable, or invalid.
pub fn has_configured_anchor_peers_at(config_path: &Path) -> bool {
    let Ok((file, _)) =
        open_regular_nofollow_checked(config_path, Some(MAX_USER_CONFIG_TOML_BYTES), "config.toml")
    else {
        return false;
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_USER_CONFIG_TOML_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_USER_CONFIG_TOML_BYTES
    {
        return false;
    }
    let Ok(raw) = String::from_utf8(buf) else {
        return false;
    };
    let Ok(jcs) = srx_kernel::toml_to_jcs(&raw) else {
        return false;
    };
    let Ok(cfg) = srx_kernel::ConfigResolver::resolve_blob(
        &srx_kernel::DefaultConfigResolver,
        None,
        None,
        None,
        Some(&jcs),
        false,
    ) else {
        return false;
    };
    !cfg.anchor_peers.is_empty()
}

fn run_blob_anchor(
    cas_dir: Option<PathBuf>,
    staging_dir: Option<PathBuf>,
    allow_peers: &[String],
    idle_timeout_s: Option<u64>,
    bin: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    print_profile: Option<AnchorProfileKind>,
) -> ExitCode {
    let sdir = resolve_state_dir(state_dir);
    let cas = cas_dir.unwrap_or_else(|| sdir.join("blobs").join("blake3"));
    let staging = staging_dir.unwrap_or_else(|| sdir.join("blobs").join(".staging").join("anchor"));
    if let Some(profile_kind) = print_profile {
        return match render_anchor_deployment_profile(
            profile_kind,
            &cas,
            &staging,
            allow_peers,
            idle_timeout_s,
            bin.as_deref(),
        ) {
            Ok(rendered) => {
                print!("{rendered}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if let Err(e) = validate_anchor_dir_path(&cas, "--cas-dir") {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = validate_anchor_dir_path(&staging, "--staging-dir") {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    let staging_existed = match fs::symlink_metadata(&staging) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.file_type().is_dir() {
                eprintln!("error: --staging-dir must be a regular non-symlink directory");
                return ExitCode::FAILURE;
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            eprintln!("error: stat staging dir: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !staging_existed {
        if let Err(e) = fs::create_dir_all(&staging) {
            eprintln!("error: create staging dir: {e}");
            return ExitCode::FAILURE;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)) {
                eprintln!("error: chmod staging dir 0700: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    match fs::symlink_metadata(&staging) {
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {}
        _ => {
            eprintln!("error: --staging-dir must be a regular non-symlink directory");
            return ExitCode::FAILURE;
        }
    }
    match fs::symlink_metadata(&cas) {
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {}
        _ => {
            eprintln!(
                "error: --cas-dir must be an existing non-symlink directory: {}",
                cas.display()
            );
            return ExitCode::FAILURE;
        }
    }
    let (Ok(canon_cas), Ok(canon_staging)) = (fs::canonicalize(&cas), fs::canonicalize(&staging))
    else {
        eprintln!("error: failed to canonicalize --cas-dir or --staging-dir");
        return ExitCode::FAILURE;
    };
    if canon_staging == canon_cas || canon_staging.starts_with(&canon_cas) {
        eprintln!("error: --staging-dir must not equal or reside inside --cas-dir");
        return ExitCode::FAILURE;
    }
    let bin_path = match resolve_anchor_bin(bin.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let argv = match build_anchor_worker_args(&cas, &staging, allow_peers, idle_timeout_s) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let parent_env: std::collections::BTreeMap<String, String> = std::env::vars().collect();
    let clean_env = build_anchor_child_env(&parent_env);
    match std::process::Command::new(&bin_path)
        .env_clear()
        .envs(&clean_env)
        .args(&argv)
        .status()
    {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => match status.code().and_then(|c| u8::try_from(c).ok()) {
            Some(code) => ExitCode::from(code),
            None => ExitCode::FAILURE,
        },
        Err(e) => {
            eprintln!("error: spawn srx-blob anchor: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Offline verification report returned by [`verify_pointer_offline`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BlobVerifyReport {
    pub path: String,
    pub name: String,
    pub private: bool,
    pub total_bytes: u64,
    pub file_count: u32,
    pub btmh_sha256: String,
    pub iroh_blake3: String,
    pub verified: bool,
}

/// Parses and verifies a local `.srx/blobs/<name>.toml` pointer manifest SSHSIG offline.
pub fn verify_pointer_offline(
    path: &Path,
    pubkeys_hex: &[String],
) -> Result<BlobVerifyReport, String> {
    if pubkeys_hex.is_empty() || pubkeys_hex.len() > MAX_CLI_PEER_HINTS {
        return Err(format!(
            "pubkey-hex count {} outside 1..={MAX_CLI_PEER_HINTS}",
            pubkeys_hex.len()
        ));
    }
    let mut keys = Vec::with_capacity(pubkeys_hex.len());
    for raw_hex in pubkeys_hex {
        if raw_hex.len() != 64
            || !raw_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("pubkey-hex must be 64 lowercase hex characters".to_owned());
        }
        let mut pk = [0u8; 32];
        for (i, slot) in pk.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&raw_hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| "invalid pubkey-hex byte".to_owned())?;
        }
        if pk == [0u8; 32] {
            return Err("zero pubkey-hex rejected".to_owned());
        }
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk)
            .map_err(|e| format!("invalid Ed25519 pubkey: {e}"))?;
        if vk.is_weak() {
            return Err("weak Ed25519 pubkey rejected".to_owned());
        }
        keys.push(vk);
    }
    let (file, _) = open_regular_nofollow_checked(
        path,
        Some(srx_proto::MAX_BLOB_POINTER_BYTES as u64),
        "pointer manifest",
    )?;
    let mut raw_bytes = Vec::new();
    let cap = srx_proto::MAX_BLOB_POINTER_BYTES as u64 + 1;
    file.take(cap)
        .read_to_end(&mut raw_bytes)
        .map_err(|e| format!("read pointer manifest: {e}"))?;
    if raw_bytes.len() > srx_proto::MAX_BLOB_POINTER_BYTES {
        return Err(format!(
            "pointer manifest exceeds {} byte limit",
            srx_proto::MAX_BLOB_POINTER_BYTES
        ));
    }
    let raw = std::str::from_utf8(&raw_bytes)
        .map_err(|e| format!("pointer manifest invalid UTF-8: {e}"))?;
    let manifest = srx_kernel::collab::parse_blob_pointer_toml(raw)
        .map_err(|e| format!("invalid pointer manifest: {e}"))?;
    srx_kernel::collab::verify_blob_pointer_manifest(&manifest, &keys)
        .map_err(|e| format!("SSHSIG verification failed: {e}"))?;
    Ok(BlobVerifyReport {
        path: path.to_string_lossy().into_owned(),
        name: manifest.name,
        private: manifest.private,
        total_bytes: manifest.total_bytes,
        file_count: manifest.file_count,
        btmh_sha256: manifest.digests.btmh_sha256,
        iroh_blake3: manifest.digests.iroh_blake3,
        verified: true,
    })
}

/// One validated file entry reported by `srx blob inspect-torrent`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TorrentInspectFile {
    pub rel_path: String,
    pub byte_len: u64,
    pub pieces_root: Option<String>,
}

/// Offline inspection report returned by [`inspect_torrent_offline`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TorrentInspectReport {
    pub name: String,
    pub private: bool,
    pub piece_length: u32,
    pub total_bytes: u64,
    pub file_count: usize,
    pub btmh_sha256: String,
    pub btih_sha1: Option<String>,
    pub piece_layer_files: usize,
    pub trackers: Vec<String>,
    pub webseeds: Vec<String>,
    pub files: Vec<TorrentInspectFile>,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Validates and writes a canonical `.srx/blobs/<name>.toml` pointer file without following
/// symlinks or allowing parent-directory traversal.
#[cfg(any(unix, test))]
pub fn write_pointer_toml_file(
    path: &Path,
    manifest: &BlobPointerManifest,
) -> Result<usize, String> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.to_string_lossy().chars().any(is_unsafe_blob_char)
    {
        return Err("pointer path must be non-empty, safe, and must not contain '..'".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("pointer target must be a regular non-symlink file".to_owned());
    }
    let toml_text =
        encode_blob_pointer_toml(manifest).map_err(|e| format!("encode pointer TOML: {e}"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    validate_parent_not_symlink(parent, "pointer")?;
    fs::create_dir_all(parent).map_err(|e| format!("create pointer parent dir: {e}"))?;
    validate_parent_not_symlink(parent, "pointer")?;

    let seq = NEXT_BLOB_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".srx-pointer-{}-{}-{seq}", std::process::id(), now_ns());
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> Result<usize, String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("create temp pointer file: {e}"))?;
        std::io::Write::write_all(&mut f, toml_text.as_bytes())
            .map_err(|e| format!("write temp pointer file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("sync temp pointer file: {e}"))?;
        drop(f);
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err("pointer target changed to non-regular file".to_owned());
        }
        fs::rename(&tmp_path, path).map_err(|e| format!("rename pointer file: {e}"))?;
        Ok(toml_text.len())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn read_torrent_file_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let (file, _) =
        open_regular_nofollow_checked(path, Some(MAX_INSPECT_TORRENT_BYTES), "torrent file")?;
    let mut raw = Vec::new();
    file.take(MAX_INSPECT_TORRENT_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read torrent file: {e}"))?;
    if raw.len() as u64 > MAX_INSPECT_TORRENT_BYTES {
        return Err(format!(
            "torrent file exceeded {} byte limit while reading",
            MAX_INSPECT_TORRENT_BYTES
        ));
    }
    Ok(raw)
}

/// Parses and validates a local `BEP 52` `.torrent` file offline with strict size and symlink
/// guards.
pub fn inspect_torrent_offline(path: &Path) -> Result<TorrentInspectReport, String> {
    let raw = read_torrent_file_bounded(path)?;
    let parsed = parse_bep52_torrent(&raw).map_err(|e| format!("invalid BEP 52 torrent: {e}"))?;
    let hints =
        extract_bep52_torrent_hints(&raw).map_err(|e| format!("invalid torrent hints: {e}"))?;
    let files = parsed
        .files
        .into_iter()
        .map(|f| TorrentInspectFile {
            rel_path: f.rel_path,
            byte_len: f.byte_len,
            pieces_root: f.pieces_root.map(|r| hex_lower(&r)),
        })
        .collect::<Vec<_>>();
    Ok(TorrentInspectReport {
        name: parsed.name,
        private: parsed.private,
        piece_length: parsed.piece_length,
        total_bytes: parsed.total_bytes,
        file_count: files.len(),
        btmh_sha256: hex_lower(&parsed.btmh_sha256),
        btih_sha1: parsed.btih_sha1.map(|h| hex_lower(&h)),
        piece_layer_files: parsed.piece_layers.len(),
        trackers: hints
            .trackers
            .iter()
            .map(|u| sanitize_url_for_audit(u))
            .collect(),
        webseeds: hints
            .webseeds
            .iter()
            .map(|u| sanitize_url_for_audit(u))
            .collect(),
        files,
    })
}

/// Builds an inline [`BlobFetchRequest`] from a local `BEP 52` `.torrent` file merged with
/// explicit `--peer` and `--tracker` CLI hints.
#[cfg(any(unix, test))]
pub fn build_bt_fetch_request_from_torrent(
    torrent_path: &Path,
    peers: &[std::net::SocketAddr],
    trackers: &[String],
    seed_after: bool,
    to_model: bool,
) -> Result<BlobFetchRequest, String> {
    validate_cli_peer_hints(peers)?;
    let mut validated_trackers = Vec::with_capacity(trackers.len().min(MAX_TORRENT_TRACKER_HINTS));
    for t in trackers {
        validated_trackers.push(validate_cli_tracker_hint(t)?);
    }
    let raw = read_torrent_file_bounded(torrent_path)?;
    let parsed = parse_bep52_torrent(&raw).map_err(|e| format!("invalid BEP 52 torrent: {e}"))?;
    let torrent_hints =
        extract_bep52_torrent_hints(&raw).map_err(|e| format!("invalid torrent hints: {e}"))?;

    let mut merged_trackers = Vec::new();
    for t in validated_trackers
        .iter()
        .chain(torrent_hints.trackers.iter())
    {
        if merged_trackers.len() >= MAX_TORRENT_TRACKER_HINTS {
            break;
        }
        if !merged_trackers.contains(t) {
            merged_trackers.push(t.clone());
        }
    }

    let meta_b3 = hex_lower(blake3::hash(&raw).as_bytes());
    let file_count = u32::try_from(parsed.files.len())
        .map_err(|_| "torrent file count exceeds u32".to_owned())?;
    let manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: parsed.name,
        private: parsed.private,
        total_bytes: parsed.total_bytes,
        piece_length: parsed.piece_length,
        file_count,
        artifact_kind: if to_model {
            BlobArtifactKind::ModelGguf
        } else {
            BlobArtifactKind::Dataset
        },
        digests: BlobDigestSet {
            btmh_sha256: hex_lower(&parsed.btmh_sha256),
            iroh_blake3: meta_b3.clone(),
            btih_sha1: parsed.btih_sha1.map(|h| hex_lower(&h)),
            file_sha256: None,
        },
        torrent_meta_blake3: Some(meta_b3),
        hints: BlobHints {
            trackers: merged_trackers.clone(),
            webseeds: torrent_hints.webseeds,
        },
        sshsig: None,
    };

    let mut file_hints = Vec::with_capacity(parsed.files.len());
    for f in &parsed.files {
        let (pieces_root_hex, piece_hashes_hex) = match f.pieces_root {
            Some(root) => {
                let root_hex = hex_lower(&root);
                let hashes = if let Some(layer) = parsed.piece_layers.get(&root) {
                    layer.iter().map(|h| hex_lower(h)).collect()
                } else if f.byte_len.div_ceil(u64::from(parsed.piece_length)) == 1 {
                    vec![root_hex.clone()]
                } else {
                    Vec::new()
                };
                (Some(root_hex), hashes)
            }
            None => (None, Vec::new()),
        };
        let mut entry = serde_json::Map::new();
        entry.insert("rel_path".to_owned(), serde_json::json!(f.rel_path));
        entry.insert("byte_len".to_owned(), serde_json::json!(f.byte_len));
        if let Some(rh) = pieces_root_hex {
            entry.insert("pieces_root_hex".to_owned(), serde_json::json!(rh));
        }
        if !piece_hashes_hex.is_empty() {
            entry.insert(
                "piece_hashes_hex".to_owned(),
                serde_json::json!(piece_hashes_hex),
            );
        }
        file_hints.push(serde_json::Value::Object(entry));
    }

    let peer_addr_json = serde_json::json!({
        "peers": peers.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "trackers": merged_trackers,
        "files": file_hints,
        "seed_after": seed_after,
    })
    .to_string();

    Ok(BlobFetchRequest {
        target: torrent_path.to_string_lossy().into_owned(),
        to_model,
        seed_after,
        approval_receipt_id: None,
        peer_addr_json: Some(peer_addr_json),
        manifest: Some(manifest),
    })
}

/// Builds an inline [`BlobFetchRequest`] from a `BEP 52` `magnet:?` v2 URI merged with explicit
/// `--peer` and `--tracker` CLI hints.
#[cfg(any(unix, test))]
pub fn build_bt_fetch_request_from_magnet(
    magnet_uri: &str,
    peers: &[std::net::SocketAddr],
    trackers: &[String],
    seed_after: bool,
    to_model: bool,
) -> Result<BlobFetchRequest, String> {
    validate_cli_peer_hints(peers)?;
    let mut validated_trackers = Vec::with_capacity(trackers.len().min(MAX_TORRENT_TRACKER_HINTS));
    for t in trackers {
        validated_trackers.push(validate_cli_tracker_hint(t)?);
    }
    let parsed = srx_kernel::collab::parse_magnet_v2_uri(magnet_uri)
        .map_err(|e| format!("invalid BEP 52 magnet URI: {e}"))?;
    if parsed.total_bytes == Some(0) {
        return Err("BEP 52 magnet &xl= length must be positive".to_owned());
    }
    let (total_bytes, file_count) = match parsed.total_bytes {
        Some(xl) => (xl, 1),
        None => (0, 0),
    };
    let clean_name =
        validate_torrent_rel_path(parsed.display_name.as_deref().unwrap_or("magnet.bin"))
            .map_err(|e| format!("invalid magnet display name: {e}"))?;

    let mut merged_trackers = Vec::new();
    for t in validated_trackers.iter().chain(parsed.trackers.iter()) {
        if merged_trackers.len() >= MAX_TORRENT_TRACKER_HINTS {
            break;
        }
        if !merged_trackers.contains(t) {
            merged_trackers.push(t.clone());
        }
    }

    let manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: clean_name,
        private: false,
        total_bytes,
        piece_length: srx_proto::MIN_BLOB_PIECE_LENGTH,
        file_count,
        artifact_kind: if to_model {
            BlobArtifactKind::ModelGguf
        } else {
            BlobArtifactKind::Dataset
        },
        digests: BlobDigestSet {
            btmh_sha256: parsed.btmh_sha256.clone(),
            iroh_blake3: parsed.btmh_sha256,
            btih_sha1: parsed.btih_sha1,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints {
            trackers: merged_trackers.clone(),
            webseeds: parsed.webseeds,
        },
        sshsig: None,
    };

    let peer_addr_json = serde_json::json!({
        "peers": peers.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "trackers": merged_trackers,
        "piece_hashes_hex": [],
        "seed_after": seed_after,
    })
    .to_string();

    Ok(BlobFetchRequest {
        target: magnet_uri.to_owned(),
        to_model,
        seed_after,
        approval_receipt_id: None,
        peer_addr_json: Some(peer_addr_json),
        manifest: Some(manifest),
    })
}

fn format_inspect_text(report: &TorrentInspectReport) -> String {
    format!(
        "name={} private={} piece_length={} total_bytes={} files={} piece_layer_files={} trackers={} webseeds={} btmh_sha256={} btih_sha1={}",
        report.name,
        report.private,
        report.piece_length,
        report.total_bytes,
        report.file_count,
        report.piece_layer_files,
        report.trackers.len(),
        report.webseeds.len(),
        report.btmh_sha256,
        report.btih_sha1.as_deref().unwrap_or("none")
    )
}

fn collect_cli_source_files(
    top_name: &str,
    dir: &Path,
    prefix: &[String],
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    if depth > MAX_TORRENT_PATH_DEPTH {
        return Err(format!(
            "source directory depth exceeds {MAX_TORRENT_PATH_DEPTH}"
        ));
    }
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir).map_err(|e| format!("read source dir: {e}"))? {
        entries.push(entry_res.map_err(|e| format!("read source dir entry: {e}"))?);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("stat source entry: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("source directory must not contain symlinks".to_owned());
        }
        let name_os = entry.file_name();
        let Some(name_str) = name_os.to_str() else {
            return Err("source entry name is not valid UTF-8".to_owned());
        };
        if name_str.is_empty() || name_str.contains('/') {
            return Err(format!("invalid source entry name '{name_str}'"));
        }
        let mut next_prefix = prefix.to_vec();
        next_prefix.push(name_str.to_owned());
        if meta.file_type().is_dir() {
            collect_cli_source_files(top_name, &path, &next_prefix, depth + 1, out)?;
        } else if meta.file_type().is_file() {
            if out.len() >= srx_proto::MAX_BLOB_FILE_COUNT as usize {
                return Err(format!(
                    "source file count exceeds {}",
                    srx_proto::MAX_BLOB_FILE_COUNT
                ));
            }
            let rel = format!("{top_name}/{}", next_prefix.join("/"));
            let clean_rel = validate_torrent_rel_path(&rel).map_err(|e| e.to_string())?;
            out.push((clean_rel, path));
        } else {
            return Err("source directory contains non-regular filesystem entry".to_owned());
        }
    }
    Ok(())
}

fn cmp_bep52_segments(a: &str, b: &str) -> std::cmp::Ordering {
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

fn write_atomic_bytes_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.to_string_lossy().chars().any(is_unsafe_blob_char)
    {
        return Err("output path must be non-empty, safe, and must not contain '..'".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("output target must be a regular non-symlink file".to_owned());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    validate_parent_not_symlink(parent, "output")?;
    fs::create_dir_all(parent).map_err(|e| format!("create output parent dir: {e}"))?;
    validate_parent_not_symlink(parent, "output")?;
    let seq = NEXT_BLOB_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".srx-torrent-{}-{}-{seq}",
        std::process::id(),
        now_ns()
    ));
    let write_res = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("create temp torrent file: {e}"))?;
        std::io::Write::write_all(&mut f, bytes)
            .map_err(|e| format!("write temp torrent file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("sync temp torrent file: {e}"))?;
        drop(f);
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err("output target changed to non-regular file".to_owned());
        }
        fs::rename(&tmp_path, path).map_err(|e| format!("rename torrent file: {e}"))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Creates a canonical, self-verified `BEP 52` `.torrent` file offline from a local file or
/// directory tree.
pub fn create_torrent_offline(
    source: &Path,
    out: &Path,
    name: Option<&str>,
    piece_length: u32,
    private: bool,
    trackers: &[String],
    webseeds: &[String],
) -> Result<TorrentInspectReport, String> {
    if source.as_os_str().is_empty()
        || source.to_string_lossy().chars().any(is_unsafe_blob_char)
        || out.as_os_str().is_empty()
        || out.to_string_lossy().chars().any(is_unsafe_blob_char)
    {
        return Err("source and output paths must be non-empty and safe".to_owned());
    }
    let meta = fs::symlink_metadata(source).map_err(|e| format!("stat source: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("source path must not be a symlink".to_owned());
    }
    let default_name = source
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "unable to derive UTF-8 torrent name from source path".to_owned())?;
    let raw_name = name.unwrap_or(default_name);
    let clean_name =
        validate_torrent_rel_path(raw_name).map_err(|e| format!("invalid torrent name: {e}"))?;
    if clean_name.contains('/') {
        return Err("torrent name must be a single path segment".to_owned());
    }

    let mut targets = Vec::new();
    if meta.file_type().is_file() {
        targets.push((clean_name.clone(), source.to_path_buf()));
    } else if meta.file_type().is_dir() {
        collect_cli_source_files(&clean_name, source, &[], 0, &mut targets)?;
        if targets.is_empty() {
            return Err("source directory contains zero regular files".to_owned());
        }
        targets.sort_by(|a, b| cmp_bep52_segments(&a.0, &b.0));
    } else {
        return Err("source path must be a regular file or directory".to_owned());
    }

    let mut entries = Vec::with_capacity(targets.len());
    let mut piece_layers = std::collections::BTreeMap::new();
    let mut total_read = 0u64;
    for (rel_path, path) in targets {
        let remaining = MAX_OFFLINE_CREATE_TORRENT_BYTES.saturating_sub(total_read);
        let (file, _) = open_regular_nofollow_checked(&path, Some(remaining), &rel_path)?;
        let mut bytes = Vec::new();
        file.take(remaining.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read '{rel_path}': {e}"))?;
        if bytes.len() as u64 > remaining {
            return Err(format!(
                "source payload exceeds {MAX_OFFLINE_CREATE_TORRENT_BYTES} byte limit"
            ));
        }
        total_read = total_read.saturating_add(bytes.len() as u64);
        let (pieces_root, piece_hashes) = compute_bep52_file_piece_hashes(&bytes, piece_length)
            .map_err(|e| format!("hash '{rel_path}': {e}"))?;
        if let Some(root) = pieces_root
            && piece_hashes.len() > 1
        {
            piece_layers.insert(root, piece_hashes);
        }
        entries.push(Bep52FileEntry {
            rel_path,
            byte_len: bytes.len() as u64,
            pieces_root,
        });
    }

    let hints = Bep52TorrentHints {
        trackers: trackers.to_vec(),
        webseeds: webseeds.to_vec(),
    };
    let torrent_bytes = encode_bep52_torrent_v2_with_hints(
        &clean_name,
        private,
        piece_length,
        &entries,
        &piece_layers,
        &hints,
    )
    .map_err(|e| format!("encode BEP 52 torrent: {e}"))?;
    let _ = parse_bep52_torrent(&torrent_bytes)
        .map_err(|e| format!("self-verify BEP 52 torrent: {e}"))?;
    write_atomic_bytes_no_symlink(out, &torrent_bytes)?;
    inspect_torrent_offline(out)
}

fn percent_encode_unreserved(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Formats and self-checks a canonical `BEP 52` `magnet:?` v2 URI from a local `.torrent` file.
pub fn format_magnet_v2_from_torrent(path: &Path) -> Result<String, String> {
    let raw = read_torrent_file_bounded(path)?;
    let parsed = parse_bep52_torrent(&raw).map_err(|e| format!("invalid BEP 52 torrent: {e}"))?;
    let hints =
        extract_bep52_torrent_hints(&raw).map_err(|e| format!("invalid torrent hints: {e}"))?;
    let mut uri = format!(
        "magnet:?xt=urn:btmh:1220{}&dn={}&xl={}",
        hex_lower(&parsed.btmh_sha256),
        percent_encode_unreserved(&parsed.name),
        parsed.total_bytes
    );
    for tr in &hints.trackers {
        uri.push_str("&tr=");
        uri.push_str(&percent_encode_unreserved(tr));
    }
    for ws in &hints.webseeds {
        uri.push_str("&ws=");
        uri.push_str(&percent_encode_unreserved(ws));
    }
    let _ = srx_kernel::collab::parse_magnet_v2_uri(&uri)
        .map_err(|e| format!("generated magnet failed validation: {e}"))?;
    Ok(uri)
}

fn resolve_state_dir(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(crate::default_state_dir)
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn print_json_or_text<T: serde::Serialize>(
    value: &T,
    json: bool,
    text_fallback: impl FnOnce() -> String,
) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(value) {
            Ok(rendered) => {
                println!("{rendered}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: failed to serialize output JSON: {e}");
                ExitCode::FAILURE
            }
        }
    } else {
        println!("{}", text_fallback());
        ExitCode::SUCCESS
    }
}

/// Offline fallback for `srx blob explain` when `srxd` is not running.
pub fn explain_offline(target: &str) -> Result<BlobExplainResponse, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.chars().any(is_unsafe_blob_char) {
        return Err("target must be non-empty and free of control/invisible characters".to_owned());
    }
    let policy =
        CedarPolicyEngine::new([0u8; 32]).map_err(|e| format!("load baseline policy: {e}"))?;
    let lower = trimmed.to_ascii_lowercase();
    let is_magnet = lower.starts_with("magnet:");
    let is_public = is_magnet || lower.starts_with("https://") || lower.starts_with("http://");
    let egress_tier = EgressTier::AirgapLocal;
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
                resource_id: sanitize_url_for_audit(trimmed),
                context: ctx,
            },
            is_public,
            now_ns(),
        )
        .map_err(|e| format!("offline policy explain failed: {e}"))?;
    let (allowed, reason) = match decision.verdict {
        PolicyVerdict::Permit => (true, "permitted".to_owned()),
        PolicyVerdict::RequireApproval { advice_reason } => (false, advice_reason),
        PolicyVerdict::RequireDeclassification { rule_id, .. } => (false, rule_id),
        PolicyVerdict::Forbid { rule_id } => (false, rule_id),
    };
    let stripped_hints = if is_magnet {
        match srx_kernel::collab::parse_magnet_v2_uri(trimmed) {
            Ok(parsed) => {
                u32::try_from(parsed.trackers.len().saturating_add(parsed.webseeds.len()))
                    .unwrap_or(u32::MAX)
            }
            Err(e) => {
                return Ok(BlobExplainResponse {
                    target: sanitize_url_for_audit(trimmed),
                    egress_tier,
                    allowed: false,
                    reason: format!("invalid_magnet_v2: {e}"),
                    stripped_hints: 0,
                });
            }
        }
    } else {
        u32::from(lower.contains("tr="))
    };
    Ok(BlobExplainResponse {
        target: sanitize_url_for_audit(trimmed),
        egress_tier,
        allowed,
        reason,
        stripped_hints,
    })
}

/// Checks out CAS-stored blob files into `dst_dir` via a symlink-rejecting `NativeCowClone::clone_tree`
/// pass from a temporary materialization directory (`ADR-0016`).
#[cfg(any(unix, test))]
pub fn checkout_cas_files_cow(
    cas_dir: &Path,
    files: &[(String, String)],
    dst_dir: &Path,
) -> Result<usize, SysError> {
    if files.is_empty() {
        return Ok(0);
    }
    if cas_dir.as_os_str().is_empty()
        || cas_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || cas_dir.to_string_lossy().chars().any(is_unsafe_blob_char)
        || dst_dir.as_os_str().is_empty()
        || dst_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || dst_dir.to_string_lossy().chars().any(is_unsafe_blob_char)
    {
        return Err(SysError::PathTraversal(
            "CAS and destination paths must be non-empty, safe, and must not contain '..'"
                .to_owned(),
        ));
    }
    let parent = dst_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    validate_parent_not_symlink(parent, "checkout").map_err(SysError::PathTraversal)?;
    fs::create_dir_all(parent).map_err(|e| SysError::Io(format!("create checkout parent: {e}")))?;
    validate_parent_not_symlink(parent, "checkout").map_err(SysError::PathTraversal)?;
    let seq = NEXT_BLOB_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_name = format!(
        ".srx-blob-checkout-{}-{}-{seq}",
        std::process::id(),
        now_ns()
    );
    let stage_dir = parent.join(stage_name);
    #[cfg(unix)]
    let stage_create = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&stage_dir)
    };
    #[cfg(not(unix))]
    let stage_create = fs::create_dir(&stage_dir);
    stage_create.map_err(|e| SysError::Io(format!("create checkout stage: {e}")))?;

    let result = (|| -> Result<usize, SysError> {
        let mut seen_rel = BTreeSet::new();
        for (rel_path, digest_hex) in files {
            let clean_rel = validate_torrent_rel_path(rel_path)
                .map_err(|e| SysError::PathTraversal(e.to_string()))?;
            if !seen_rel.insert(clean_rel.to_ascii_lowercase()) {
                return Err(SysError::PathTraversal(format!(
                    "duplicate or case-colliding checkout relative path: {clean_rel}"
                )));
            }
            if digest_hex.len() != 64
                || !digest_hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(SysError::PathTraversal(
                    "CAS digest must be 64 lowercase hex chars".to_owned(),
                ));
            }
            let src_file = cas_dir.join(digest_hex);
            let (mut src, _) = open_regular_nofollow_checked(&src_file, None, "CAS blob")
                .map_err(SysError::PathTraversal)?;
            let staged_dest = stage_dir.join(&clean_rel);
            if let Some(p) = staged_dest.parent() {
                fs::create_dir_all(p)
                    .map_err(|e| SysError::Io(format!("create stage subdir: {e}")))?;
            }
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(
                    crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock(),
                );
            }
            let mut dst = opts
                .open(&staged_dest)
                .map_err(|e| SysError::Io(format!("create staged blob {digest_hex}: {e}")))?;
            std::io::copy(&mut src, &mut dst)
                .map_err(|e| SysError::Io(format!("stage CAS blob {digest_hex}: {e}")))?;
            dst.sync_all()
                .map_err(|e| SysError::Io(format!("sync staged blob {digest_hex}: {e}")))?;
        }
        let stage_str = stage_dir
            .to_str()
            .ok_or_else(|| SysError::PathTraversal("non-UTF-8 stage path".to_owned()))?;
        let dst_str = dst_dir
            .to_str()
            .ok_or_else(|| SysError::PathTraversal("non-UTF-8 destination path".to_owned()))?;
        NativeCowClone.clone_tree(stage_str, dst_str)?;
        Ok(files.len())
    })();

    let _ = fs::remove_dir_all(&stage_dir);
    result
}

/// Dispatches `srx blob <subcommand>`.
pub fn cmd_blob(cmd: BlobCommand) -> ExitCode {
    #[cfg(not(unix))]
    {
        match cmd {
            BlobCommand::Explain { target, json, .. } => {
                return match explain_offline(&target) {
                    Ok(resp) => print_json_or_text(&resp, json, || {
                        format!(
                            "target={} egress={:?} allowed={} reason={} stripped_hints={}",
                            resp.target,
                            resp.egress_tier,
                            resp.allowed,
                            resp.reason,
                            resp.stripped_hints
                        )
                    }),
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            BlobCommand::InspectTorrent { path, json } => {
                return match inspect_torrent_offline(&path) {
                    Ok(report) => {
                        print_json_or_text(&report, json, || format_inspect_text(&report))
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            BlobCommand::CreateTorrent {
                source,
                out,
                name,
                piece_length,
                public,
                trackers,
                webseeds,
                json,
            } => {
                return match create_torrent_offline(
                    &source,
                    &out,
                    name.as_deref(),
                    piece_length,
                    !public,
                    &trackers,
                    &webseeds,
                ) {
                    Ok(report) => {
                        print_json_or_text(&report, json, || format_inspect_text(&report))
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            BlobCommand::Magnet { path, json } => {
                return match format_magnet_v2_from_torrent(&path) {
                    Ok(magnet) => {
                        let btmh = inspect_torrent_offline(&path)
                            .map(|r| r.btmh_sha256)
                            .unwrap_or_default();
                        let val = serde_json::json!({
                            "magnet": magnet,
                            "btmh_sha256": btmh,
                        });
                        print_json_or_text(&val, json, || magnet.clone())
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            BlobCommand::Verify {
                path,
                pubkeys_hex,
                json,
            } => {
                return match verify_pointer_offline(&path, &pubkeys_hex) {
                    Ok(report) => print_json_or_text(&report, json, || {
                        format!(
                            "verified={} name={} private={} total_bytes={} file_count={} btmh_sha256={}",
                            report.verified,
                            report.name,
                            report.private,
                            report.total_bytes,
                            report.file_count,
                            report.btmh_sha256
                        )
                    }),
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            BlobCommand::Anchor {
                cas_dir,
                staging_dir,
                allow_peers,
                idle_timeout_s,
                bin,
                state_dir,
                print_profile,
            } => {
                return run_blob_anchor(
                    cas_dir,
                    staging_dir,
                    &allow_peers,
                    idle_timeout_s,
                    bin,
                    state_dir,
                    print_profile,
                );
            }
            _ => {}
        }
        eprintln!("error: srxd blob RPC is currently supported on Unix hosts only");
        ExitCode::FAILURE
    }

    #[cfg(unix)]
    match cmd {
        BlobCommand::Import {
            source,
            name,
            kind,
            public,
            sign,
            write_pointer,
            state_dir,
            json,
        } => {
            let req = BlobImportRequest {
                source_path: source.to_string_lossy().into_owned(),
                name,
                private: !public,
                artifact_kind: kind.into(),
                sign_sshsig: sign,
            };
            let sdir = resolve_state_dir(state_dir);
            match crate::client::rpc_call_structured::<_, BlobPointerManifest>(
                &sdir,
                SocketPlane::Client,
                rpc_kind::CMD_BLOB_IMPORT,
                &req,
            ) {
                Ok(manifest) => {
                    if let Some(pointer_path) = write_pointer
                        && let Err(e) = write_pointer_toml_file(&pointer_path, &manifest)
                    {
                        eprintln!("error: failed to write pointer manifest: {e}");
                        return ExitCode::FAILURE;
                    }
                    if !public
                        && !default_user_config_path()
                            .is_some_and(|p| has_configured_anchor_peers_at(&p))
                    {
                        eprintln!(
                            "warning: [collab.blob] anchor_peers has no peer IDs. Run `srx blob anchor --print-profile systemd` to configure a private team anchor."
                        );
                    }
                    print_json_or_text(&manifest, json, || {
                        format!(
                            "imported {} bytes={} btmh_sha256={} iroh_blake3={}",
                            manifest.name,
                            manifest.total_bytes,
                            manifest.digests.btmh_sha256,
                            manifest.digests.iroh_blake3
                        )
                    })
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BlobCommand::Export {
            name,
            out,
            public,
            state_dir,
            json,
        } => {
            let req = BlobExportRequest {
                name,
                out_path: out.to_string_lossy().into_owned(),
                public,
            };
            let sdir = resolve_state_dir(state_dir);
            match crate::client::rpc_call_structured::<_, BlobExportResponse>(
                &sdir,
                SocketPlane::Client,
                rpc_kind::CMD_BLOB_EXPORT,
                &req,
            ) {
                Ok(resp) => print_json_or_text(&resp, json, || {
                    format!(
                        "exported {} ({} bytes, btmh_sha256={})",
                        resp.out_path, resp.bytes, resp.btmh_sha256
                    )
                }),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BlobCommand::Fetch {
            target,
            to_model,
            seed_after,
            out,
            peer_addr_json,
            peers,
            trackers,
            webseeds,
            room_peers,
            state_dir,
            json,
        } => {
            if !room_peers.is_empty()
                && (peer_addr_json.is_some()
                    || !peers.is_empty()
                    || !trackers.is_empty()
                    || !webseeds.is_empty())
            {
                eprintln!(
                    "error: --room-peer cannot be combined with --peer-addr-json, --peer, --tracker, or --webseed"
                );
                return ExitCode::FAILURE;
            }
            let effective_peer_addr_json = if !room_peers.is_empty() {
                match build_room_peers_hint_json(&room_peers) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                peer_addr_json
            };
            let mut req = if effective_peer_addr_json.is_none() && target.ends_with(".torrent") {
                match build_bt_fetch_request_from_torrent(
                    Path::new(&target),
                    &peers,
                    &trackers,
                    seed_after,
                    to_model,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else if effective_peer_addr_json.is_none()
                && target.to_ascii_lowercase().starts_with("magnet:?")
            {
                match build_bt_fetch_request_from_magnet(
                    &target, &peers, &trackers, seed_after, to_model,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                let effective_hint = if effective_peer_addr_json.is_none()
                    && (!peers.is_empty() || !trackers.is_empty())
                {
                    if let Err(e) = validate_cli_peer_hints(&peers) {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                    let mut valid_trackers = Vec::new();
                    for t in &trackers {
                        match validate_cli_tracker_hint(t) {
                            Ok(clean) => {
                                if valid_trackers.len() < MAX_TORRENT_TRACKER_HINTS
                                    && !valid_trackers.contains(&clean)
                                {
                                    valid_trackers.push(clean);
                                }
                            }
                            Err(e) => {
                                eprintln!("error: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    Some(
                        serde_json::json!({
                            "peers": peers.iter().map(ToString::to_string).collect::<Vec<_>>(),
                            "trackers": valid_trackers,
                            "seed_after": seed_after,
                        })
                        .to_string(),
                    )
                } else {
                    effective_peer_addr_json
                };
                BlobFetchRequest {
                    target,
                    to_model,
                    seed_after,
                    approval_receipt_id: None,
                    peer_addr_json: effective_hint,
                    manifest: None,
                }
            };
            if let Err(e) = merge_cli_webseed_hints(&mut req, &webseeds) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            let sdir = resolve_state_dir(state_dir);
            let resp = match crate::client::rpc_call_structured::<_, BlobFetchResponse>(
                &sdir,
                SocketPlane::Client,
                rpc_kind::CMD_BLOB_FETCH,
                &req,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if to_model && let Some(staged_path) = resp.staged_model_path.clone() {
                let model_req = ModelImportRequest {
                    source_path: staged_path.clone(),
                    move_from_staging: Some(staged_path),
                };
                if let Err(e) = crate::client::rpc_call_structured::<_, ModelImportResponse>(
                    &sdir,
                    SocketPlane::Client,
                    rpc_kind::CMD_LLM_MODEL_IMPORT,
                    &model_req,
                ) {
                    eprintln!("error: failed to promote staged model into WeightCasStore: {e}");
                    return ExitCode::FAILURE;
                }
            }
            if let Some(dst_dir) = out {
                let pairs: Vec<(String, String)> = resp
                    .files
                    .iter()
                    .map(|f| (f.rel_path.clone(), f.cas_digest.clone()))
                    .collect();
                if let Err(e) = checkout_cas_files_cow(Path::new(&resp.cas_dir), &pairs, &dst_dir) {
                    eprintln!("error: CoW checkout failed: {e}");
                    return ExitCode::FAILURE;
                }
            }
            print_json_or_text(&resp, json, || {
                let mut line = format!(
                    "fetched {} ({} files, btmh_sha256={})",
                    resp.manifest.name,
                    resp.files.len(),
                    resp.manifest.digests.btmh_sha256
                );
                if let Some(seed) = &resp.seed_session {
                    line.push_str(&format!(
                        "; seeding pid={} addr={}",
                        seed.pid, seed.endpoint_addr_json
                    ));
                }
                line
            })
        }
        BlobCommand::Seed {
            name,
            oneshot,
            idle_timeout_s,
            public,
            state_dir,
            json,
        } => {
            let req = BlobSeedRequest {
                name,
                oneshot,
                idle_timeout_s,
                public,
            };
            let sdir = resolve_state_dir(state_dir);
            match crate::client::rpc_call_structured::<_, BlobSeedResponse>(
                &sdir,
                SocketPlane::Client,
                rpc_kind::CMD_BLOB_SEED,
                &req,
            ) {
                Ok(resp) => print_json_or_text(&resp, json, || {
                    format!(
                        "seeding {} pid={} addr={}",
                        resp.root_digest, resp.pid, resp.endpoint_addr_json
                    )
                }),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BlobCommand::Status {
            name,
            state_dir,
            json,
        } => {
            let req = BlobStatusRequest { name };
            let sdir = resolve_state_dir(state_dir);
            match crate::client::rpc_call_structured::<_, BlobStatusResponse>(
                &sdir,
                SocketPlane::Client,
                rpc_kind::CMD_BLOB_STATUS,
                &req,
            ) {
                Ok(resp) => print_json_or_text(&resp, json, || {
                    if resp.active.is_empty() {
                        "no active blob transfers".to_owned()
                    } else {
                        resp.active
                            .iter()
                            .map(|s| {
                                format!(
                                    "{} state={:?} {}/{} bytes peers={}",
                                    s.name, s.state, s.bytes_done, s.total_bytes, s.peers
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    }
                }),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BlobCommand::Stop {
            id,
            state_dir,
            json,
        } => {
            let req = BlobStopRequest { id };
            let sdir = resolve_state_dir(state_dir);
            match crate::client::rpc_call_structured::<_, serde_json::Value>(
                &sdir,
                SocketPlane::Client,
                rpc_kind::CMD_BLOB_STOP,
                &req,
            ) {
                Ok(val) => print_json_or_text(&val, json, || "stopped".to_owned()),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BlobCommand::Explain {
            target,
            state_dir,
            json,
        } => {
            let req = BlobExplainRequest {
                target: target.clone(),
            };
            let sdir = resolve_state_dir(state_dir);
            let resp = match crate::client::rpc_call_structured::<_, BlobExplainResponse>(
                &sdir,
                SocketPlane::Client,
                rpc_kind::CMD_BLOB_EXPLAIN,
                &req,
            ) {
                Ok(r) => r,
                Err(rpc_err) if rpc_err.code.is_none() => match explain_offline(&target) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            print_json_or_text(&resp, json, || {
                format!(
                    "target={} egress={:?} allowed={} reason={} stripped_hints={}",
                    resp.target, resp.egress_tier, resp.allowed, resp.reason, resp.stripped_hints
                )
            })
        }
        BlobCommand::InspectTorrent { path, json } => match inspect_torrent_offline(&path) {
            Ok(report) => print_json_or_text(&report, json, || format_inspect_text(&report)),
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        BlobCommand::CreateTorrent {
            source,
            out,
            name,
            piece_length,
            public,
            trackers,
            webseeds,
            json,
        } => match create_torrent_offline(
            &source,
            &out,
            name.as_deref(),
            piece_length,
            !public,
            &trackers,
            &webseeds,
        ) {
            Ok(report) => print_json_or_text(&report, json, || format_inspect_text(&report)),
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        BlobCommand::Magnet { path, json } => match format_magnet_v2_from_torrent(&path) {
            Ok(magnet) => {
                let btmh = inspect_torrent_offline(&path)
                    .map(|r| r.btmh_sha256)
                    .unwrap_or_default();
                let val = serde_json::json!({
                    "magnet": magnet,
                    "btmh_sha256": btmh,
                });
                print_json_or_text(&val, json, || magnet.clone())
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        BlobCommand::Verify {
            path,
            pubkeys_hex,
            json,
        } => match verify_pointer_offline(&path, &pubkeys_hex) {
            Ok(report) => print_json_or_text(&report, json, || {
                format!(
                    "verified={} name={} private={} total_bytes={} file_count={} btmh_sha256={}",
                    report.verified,
                    report.name,
                    report.private,
                    report.total_bytes,
                    report.file_count,
                    report.btmh_sha256
                )
            }),
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        BlobCommand::Anchor {
            cas_dir,
            staging_dir,
            allow_peers,
            idle_timeout_s,
            bin,
            state_dir,
            print_profile,
        } => run_blob_anchor(
            cas_dir,
            staging_dir,
            &allow_peers,
            idle_timeout_s,
            bin,
            state_dir,
            print_profile,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cli;
    use clap::Parser;

    #[test]
    fn blob_cli_parses_all_subcommands() {
        let import = Cli::try_parse_from([
            "srx",
            "blob",
            "import",
            "data.bin",
            "--name",
            "eval-set",
            "--kind",
            "model-gguf",
            "--write-pointer",
            ".srx/blobs/eval-set.toml",
            "--json",
        ]);
        assert!(import.is_ok());

        let export = Cli::try_parse_from([
            "srx",
            "blob",
            "export",
            &"aa".repeat(32),
            "--out",
            "out.torrent",
            "--public",
        ]);
        assert!(export.is_ok());
        assert!(
            Cli::try_parse_from([
                "srx",
                "blob",
                "create-torrent",
                "dataset",
                "--out",
                "dataset.torrent",
                "--public",
                "--tracker",
                "http://trk.example/ann",
                "--webseed",
                "https://cdn.example/dataset",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["srx", "blob", "magnet", "dataset.torrent", "--json"]).is_ok()
        );
        assert!(
            Cli::try_parse_from(["srx", "blob", "anchor", "--print-profile", "systemd"]).is_ok()
        );
        assert!(
            Cli::try_parse_from(["srx", "blob", "anchor", "--print-profile", "compose"]).is_ok()
        );

        let fetch = Cli::try_parse_from([
            "srx",
            "blob",
            "fetch",
            "eval-set",
            "--to-model",
            "--seed-after",
            "--out",
            "checkout-dir",
            "--peer-addr-json",
            "{}",
        ]);
        assert!(fetch.is_ok());

        let fetch_torrent = Cli::try_parse_from([
            "srx",
            "blob",
            "fetch",
            "model.torrent",
            "--peer",
            "127.0.0.1:6881",
            "--tracker",
            "http://trk.example/announce",
            "--webseed",
            "https://cdn.example/models/",
        ]);
        assert!(fetch_torrent.is_ok());

        let seed = Cli::try_parse_from([
            "srx",
            "blob",
            "seed",
            "eval-set",
            "--public",
            "--oneshot",
            "--idle-timeout-s",
            "60",
        ]);
        assert!(seed.is_ok());
        assert!(
            Cli::try_parse_from([
                "srx",
                "blob",
                "fetch",
                &format!("magnet:?xt=urn:btmh:1220{}&xl=16384", "ab".repeat(32)),
                "--peer",
                "127.0.0.1:6881",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "srx",
                "blob",
                "fetch",
                "eval-set",
                "--room-peer",
                r#"{"id":"node-1"}"#,
                "--seed-after",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "srx",
                "blob",
                "anchor",
                "--allow-peer",
                &"ab".repeat(32),
                "--idle-timeout-s",
                "60",
            ])
            .is_ok()
        );

        assert!(Cli::try_parse_from(["srx", "blob", "status"]).is_ok());
        assert!(Cli::try_parse_from(["srx", "blob", "stop", "eval-set"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "srx",
                "blob",
                "explain",
                "magnet:?xt=urn:btmh:1220aa&tr=https://t.example/a?tok=secret"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["srx", "blob", "inspect-torrent", "data.torrent", "--json"])
                .is_ok()
        );
    }

    #[test]
    fn checkout_cas_files_cow_clones_and_rejects_traversal() {
        let root = std::env::temp_dir().join(format!(
            "srx-blob-cow-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cas_dir = root.join("cas");
        let dst_dir = root.join("out");
        assert!(fs::create_dir_all(&cas_dir).is_ok());

        let payload = b"sharbh-cow-blob-payload";
        let digest = blake3::hash(payload).to_hex().to_string();
        assert!(fs::write(cas_dir.join(&digest), payload).is_ok());

        let count = checkout_cas_files_cow(
            &cas_dir,
            &[("sub/data.bin".to_owned(), digest.clone())],
            &dst_dir,
        );
        assert!(matches!(count, Ok(1)));
        let read_back = fs::read(dst_dir.join("sub/data.bin"));
        assert!(matches!(read_back, Ok(b) if b == payload));

        let bad =
            checkout_cas_files_cow(&cas_dir, &[("../escape.bin".to_owned(), digest)], &dst_dir);
        assert!(bad.is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn explain_offline_denies_public_magnet_and_strips_tracker_hint() {
        let valid_v2 = format!(
            "magnet:?xt=urn:btmh:1220{}&tr=https://trk.example/announce?token=secret",
            "ab".repeat(32)
        );
        let resp = match explain_offline(&valid_v2) {
            Ok(r) => r,
            Err(e) => panic!("explain_offline failed: {e}"),
        };
        assert_eq!(resp.egress_tier, EgressTier::AirgapLocal);
        assert!(!resp.allowed);
        assert_eq!(resp.stripped_hints, 1);
        assert!(!resp.target.contains("secret"));

        let v1_only = format!("magnet:?xt=urn:btih:{}", "cd".repeat(20));
        let v1_resp = match explain_offline(&v1_only) {
            Ok(r) => r,
            Err(e) => panic!("explain_offline v1 failed: {e}"),
        };
        assert!(!v1_resp.allowed);
        assert!(v1_resp.reason.starts_with("invalid_magnet_v2:"));
    }

    #[test]
    fn inspect_torrent_offline_and_write_pointer_round_trip() {
        use srx_kernel::collab::bencode::{Bep52FileEntry, encode_bep52_torrent_v2};
        use srx_kernel::collab::parse_blob_pointer_toml;
        use srx_proto::{BLOB_POINTER_SCHEMA_VERSION, BlobDigestSet, BlobHints};
        use std::collections::BTreeMap;

        let root = std::env::temp_dir().join(format!(
            "srx-blob-inspect-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        assert!(fs::create_dir_all(&root).is_ok());

        let pieces_root = [0x33u8; 32];
        let mut layers = BTreeMap::new();
        layers.insert(pieces_root, vec![[0x11u8; 32], [0x22u8; 32]]);
        let torrent_bytes = match encode_bep52_torrent_v2(
            "weights",
            true,
            16_384,
            &[Bep52FileEntry {
                rel_path: "weights/model.bin".to_owned(),
                byte_len: 32_768,
                pieces_root: Some(pieces_root),
            }],
            &layers,
        ) {
            Ok(b) => b,
            Err(e) => panic!("encode_bep52_torrent_v2 failed: {e}"),
        };
        let torrent_path = root.join("weights.torrent");
        assert!(fs::write(&torrent_path, &torrent_bytes).is_ok());

        let report = match inspect_torrent_offline(&torrent_path) {
            Ok(r) => r,
            Err(e) => panic!("inspect_torrent_offline failed: {e}"),
        };
        assert_eq!(report.name, "weights");
        assert!(report.private);
        assert_eq!(report.piece_length, 16_384);
        assert_eq!(report.total_bytes, 32_768);
        assert_eq!(report.file_count, 1);
        assert_eq!(report.piece_layer_files, 1);
        assert!(report.btih_sha1.is_none());
        assert_eq!(report.files[0].rel_path, "weights/model.bin");
        assert_eq!(
            report.files[0].pieces_root.as_deref(),
            Some("33".repeat(32).as_str())
        );

        #[cfg(unix)]
        {
            let link_path = root.join("weights-link.torrent");
            assert!(std::os::unix::fs::symlink(&torrent_path, &link_path).is_ok());
            assert!(inspect_torrent_offline(&link_path).is_err());
        }

        let manifest = BlobPointerManifest {
            schema_version: BLOB_POINTER_SCHEMA_VERSION,
            name: "weights".to_owned(),
            private: true,
            total_bytes: 32_768,
            piece_length: 16_384,
            file_count: 1,
            artifact_kind: BlobArtifactKind::Dataset,
            digests: BlobDigestSet {
                btmh_sha256: report.btmh_sha256.clone(),
                iroh_blake3: "aa".repeat(32),
                btih_sha1: None,
                file_sha256: None,
            },
            torrent_meta_blake3: None,
            hints: BlobHints::default(),
            sshsig: None,
        };
        let ptr_path = root.join("pointers/weights.toml");
        let written = write_pointer_toml_file(&ptr_path, &manifest);
        assert!(matches!(written, Ok(n) if n > 0));
        let raw_ptr = fs::read_to_string(&ptr_path).unwrap_or_default();
        let parsed_ptr = match parse_blob_pointer_toml(&raw_ptr) {
            Ok(m) => m,
            Err(e) => panic!("parse_blob_pointer_toml failed: {e}"),
        };
        assert_eq!(parsed_ptr.digests.btmh_sha256, report.btmh_sha256);

        let traversal = root.join("../escape.toml");
        assert!(write_pointer_toml_file(&traversal, &manifest).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_bt_fetch_request_from_torrent_extracts_files_and_trackers() {
        use srx_kernel::collab::bencode::{BencodeValue, encode_bencode};
        use std::collections::BTreeMap;

        let root = std::env::temp_dir().join(format!(
            "srx-blob-fetch-torrent-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        assert!(fs::create_dir_all(&root).is_ok());

        let pieces_root = [0x44u8; 32];
        let mut leaf_meta = BTreeMap::new();
        leaf_meta.insert(b"length".to_vec(), BencodeValue::Int(32_768));
        leaf_meta.insert(
            b"pieces root".to_vec(),
            BencodeValue::Bytes(pieces_root.to_vec()),
        );
        let mut leaf = BTreeMap::new();
        leaf.insert(Vec::new(), BencodeValue::Dict(leaf_meta));
        let mut tree = BTreeMap::new();
        tree.insert(b"weights.bin".to_vec(), BencodeValue::Dict(leaf));
        let mut info = BTreeMap::new();
        info.insert(b"file tree".to_vec(), BencodeValue::Dict(tree));
        info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"bundle".to_vec()));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
        let mut layers = BTreeMap::new();
        let mut concat = Vec::with_capacity(64);
        concat.extend_from_slice(&[0x11u8; 32]);
        concat.extend_from_slice(&[0x22u8; 32]);
        layers.insert(pieces_root.to_vec(), BencodeValue::Bytes(concat));
        let mut doc = BTreeMap::new();
        doc.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(b"http://trk1.example/announce?tok=s1".to_vec()),
        );
        doc.insert(b"info".to_vec(), BencodeValue::Dict(info));
        doc.insert(b"piece layers".to_vec(), BencodeValue::Dict(layers));
        doc.insert(
            b"url-list".to_vec(),
            BencodeValue::Bytes(b"https://cdn.example/weights".to_vec()),
        );

        let torrent_path = root.join("bundle.torrent");
        assert!(fs::write(&torrent_path, encode_bencode(&BencodeValue::Dict(doc))).is_ok());

        let report = match inspect_torrent_offline(&torrent_path) {
            Ok(r) => r,
            Err(e) => panic!("inspect failed: {e}"),
        };
        assert_eq!(report.trackers, vec!["http://trk1.example/announce"]);
        assert_eq!(report.webseeds, vec!["https://cdn.example/weights"]);

        let peer: std::net::SocketAddr = "93.184.216.34:6881"
            .parse()
            .unwrap_or_else(|e| panic!("parse peer: {e}"));
        let req = match build_bt_fetch_request_from_torrent(
            &torrent_path,
            &[peer],
            &["http://trk0.example/announce".to_owned()],
            false,
            true,
        ) {
            Ok(r) => r,
            Err(e) => panic!("build_bt_fetch_request_from_torrent failed: {e}"),
        };
        assert!(req.to_model);
        let manifest = req.manifest.unwrap_or_else(|| panic!("missing manifest"));
        assert_eq!(manifest.name, "bundle");
        assert_eq!(manifest.artifact_kind, BlobArtifactKind::ModelGguf);
        assert_eq!(manifest.file_count, 1);
        assert_eq!(manifest.hints.trackers.len(), 2);
        assert_eq!(manifest.hints.webseeds, vec!["https://cdn.example/weights"]);
        let hint_json = req
            .peer_addr_json
            .unwrap_or_else(|| panic!("missing peer_addr_json"));
        let hint_val: serde_json::Value =
            serde_json::from_str(&hint_json).unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(hint_val["peers"][0], "93.184.216.34:6881");
        assert_eq!(hint_val["files"][0]["rel_path"], "weights.bin");
        assert_eq!(
            hint_val["files"][0]["piece_hashes_hex"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );

        #[cfg(unix)]
        {
            let link_path = root.join("bundle-link.torrent");
            assert!(std::os::unix::fs::symlink(&torrent_path, &link_path).is_ok());
            assert!(
                build_bt_fetch_request_from_torrent(&link_path, &[], &[], false, false).is_err()
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_bt_fetch_request_from_magnet_validates_xl_and_merges_trackers() {
        let root_hex = "ab".repeat(32);
        let uri = format!(
            "magnet:?xt=urn:btmh:1220{root_hex}&dn=weights.bin&xl=81920&tr=http%3A%2F%2Ftrk1.example%2Fann"
        );
        let peer: std::net::SocketAddr = "93.184.216.34:6881"
            .parse()
            .unwrap_or_else(|e| panic!("parse peer: {e}"));
        let req = match build_bt_fetch_request_from_magnet(
            &uri,
            &[peer],
            &[
                "http://trk0.example/ann".to_owned(),
                "http://trk1.example/ann".to_owned(),
            ],
            false,
            false,
        ) {
            Ok(r) => r,
            Err(e) => panic!("build_bt_fetch_request_from_magnet failed: {e}"),
        };
        let manifest = req.manifest.unwrap_or_else(|| panic!("missing manifest"));
        assert_eq!(manifest.name, "weights.bin");
        assert!(!manifest.private);
        assert_eq!(manifest.total_bytes, 81_920);
        assert_eq!(manifest.digests.btmh_sha256, root_hex);
        assert_eq!(
            manifest.hints.trackers,
            vec!["http://trk0.example/ann", "http://trk1.example/ann"]
        );
        let hint_val: serde_json::Value =
            serde_json::from_str(&req.peer_addr_json.unwrap_or_default())
                .unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(hint_val["peers"][0], "93.184.216.34:6881");
        assert_eq!(
            hint_val["piece_hashes_hex"].as_array().map(Vec::len),
            Some(0)
        );

        let missing_xl = format!("magnet:?xt=urn:btmh:1220{root_hex}&dn=weights.bin");
        let bare_req = build_bt_fetch_request_from_magnet(&missing_xl, &[], &[], false, false)
            .unwrap_or_else(|e| panic!("bare magnet without xl should succeed: {e}"));
        let bare_manifest = bare_req
            .manifest
            .unwrap_or_else(|| panic!("missing bare magnet manifest"));
        assert_eq!(bare_manifest.total_bytes, 0);
        assert_eq!(bare_manifest.file_count, 0);

        let zero_xl = format!("magnet:?xt=urn:btmh:1220{root_hex}&dn=weights.bin&xl=0");
        assert!(build_bt_fetch_request_from_magnet(&zero_xl, &[], &[], false, false).is_err());

        let v1_only = format!("magnet:?xt=urn:btih:{}&xl=16384", "cd".repeat(20));
        assert!(build_bt_fetch_request_from_magnet(&v1_only, &[], &[], false, false).is_err());
    }

    #[test]
    fn create_torrent_offline_directory_and_magnet_round_trip() {
        let root = std::env::temp_dir().join(format!(
            "srx-blob-create-magnet-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let src_dir = root.join("sub");
        assert!(fs::create_dir_all(&src_dir).is_ok());
        let data = vec![0x5Au8; 32_768];
        assert!(fs::write(src_dir.join("a.bin"), &data).is_ok());
        assert!(fs::write(src_dir.join("empty.txt"), []).is_ok());

        let out_torrent = root.join("sub.torrent");
        let report = match create_torrent_offline(
            &src_dir,
            &out_torrent,
            None,
            16_384,
            false,
            &["http://trk.example/announce".to_owned()],
            &["https://cdn.example/sub".to_owned()],
        ) {
            Ok(r) => r,
            Err(e) => panic!("create_torrent_offline failed: {e}"),
        };
        assert_eq!(report.name, "sub");
        assert!(!report.private);
        assert_eq!(report.file_count, 2);
        assert_eq!(report.total_bytes, 32_768);
        assert_eq!(report.trackers, vec!["http://trk.example/announce"]);
        assert_eq!(report.webseeds, vec!["https://cdn.example/sub"]);

        let uri = match format_magnet_v2_from_torrent(&out_torrent) {
            Ok(u) => u,
            Err(e) => panic!("format_magnet_v2_from_torrent failed: {e}"),
        };
        let parsed = match srx_kernel::collab::parse_magnet_v2_uri(&uri) {
            Ok(p) => p,
            Err(e) => panic!("parse_magnet_v2_uri failed: {e}"),
        };
        assert_eq!(parsed.btmh_sha256, report.btmh_sha256);
        assert_eq!(parsed.total_bytes, Some(32_768));
        assert_eq!(parsed.trackers, vec!["http://trk.example/announce"]);
        assert_eq!(parsed.webseeds, vec!["https://cdn.example/sub"]);

        #[cfg(unix)]
        {
            let link = src_dir.join("evil-link");
            assert!(std::os::unix::fs::symlink(src_dir.join("a.bin"), &link).is_ok());
            assert!(
                create_torrent_offline(
                    &src_dir,
                    &root.join("bad.torrent"),
                    None,
                    16_384,
                    true,
                    &[],
                    &[]
                )
                .is_err()
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blob_cli_hardening_rejects_bad_hints_uppercase_digests_dups_and_symlink_parents() {
        let root_hex = "ab".repeat(32);
        let uri = format!("magnet:?xt=urn:btmh:1220{root_hex}&dn=weights.bin&xl=81920");

        for bad_tracker in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://trk.example/ann\u{202E}",
            "https://user:pass@trk.example/ann",
        ] {
            assert!(
                build_bt_fetch_request_from_magnet(
                    &uri,
                    &[],
                    &[bad_tracker.to_owned()],
                    false,
                    false
                )
                .is_err(),
                "expected invalid tracker refusal for {bad_tracker:?}"
            );
        }

        let unspec: std::net::SocketAddr = "0.0.0.0:6881"
            .parse()
            .unwrap_or_else(|e| panic!("parse: {e}"));
        let zero_port: std::net::SocketAddr = "127.0.0.1:0"
            .parse()
            .unwrap_or_else(|e| panic!("parse: {e}"));
        let ok_peer: std::net::SocketAddr = "93.184.216.34:6881"
            .parse()
            .unwrap_or_else(|e| panic!("parse: {e}"));
        assert!(build_bt_fetch_request_from_magnet(&uri, &[unspec], &[], false, false).is_err());
        assert!(build_bt_fetch_request_from_magnet(&uri, &[zero_port], &[], false, false).is_err());
        assert!(
            build_bt_fetch_request_from_magnet(&uri, &[ok_peer; 65], &[], false, false).is_err()
        );

        let root = std::env::temp_dir().join(format!(
            "srx-blob-hard-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cas_dir = root.join("cas");
        let dst_dir = root.join("out");
        assert!(fs::create_dir_all(&cas_dir).is_ok());

        let payload = b"hardening-test-payload";
        let digest = blake3::hash(payload).to_hex().to_string();
        assert!(fs::write(cas_dir.join(&digest), payload).is_ok());

        // Uppercase digest rejected.
        assert!(
            checkout_cas_files_cow(
                &cas_dir,
                &[("a.bin".to_owned(), digest.to_ascii_uppercase())],
                &dst_dir
            )
            .is_err()
        );
        // Duplicate relative path rejected.
        assert!(
            checkout_cas_files_cow(
                &cas_dir,
                &[
                    ("a.bin".to_owned(), digest.clone()),
                    ("a.bin".to_owned(), digest.clone()),
                ],
                &dst_dir
            )
            .is_err()
        );
        // Parent traversal in dst_dir rejected.
        assert!(
            checkout_cas_files_cow(
                &cas_dir,
                &[("a.bin".to_owned(), digest.clone())],
                &root.join("sub/../escape")
            )
            .is_err()
        );

        // Build a minimal valid torrent for torrent-hint rejection check.
        let src_file = root.join("sample.bin");
        assert!(fs::write(&src_file, payload).is_ok());
        let torrent_path = root.join("sample.torrent");
        assert!(
            create_torrent_offline(&src_file, &torrent_path, None, 16_384, true, &[], &[]).is_ok()
        );
        assert!(
            build_bt_fetch_request_from_torrent(
                &torrent_path,
                &[],
                &["file:///etc/passwd".to_owned()],
                false,
                false
            )
            .is_err()
        );
        assert!(
            build_bt_fetch_request_from_torrent(&torrent_path, &[unspec], &[], false, false)
                .is_err()
        );

        let manifest = BlobPointerManifest {
            schema_version: BLOB_POINTER_SCHEMA_VERSION,
            name: "sample".to_owned(),
            private: true,
            total_bytes: payload.len() as u64,
            piece_length: 16_384,
            file_count: 1,
            artifact_kind: BlobArtifactKind::Dataset,
            digests: BlobDigestSet {
                btmh_sha256: digest.clone(),
                iroh_blake3: digest.clone(),
                btih_sha1: None,
                file_sha256: None,
            },
            torrent_meta_blake3: None,
            hints: BlobHints::default(),
            sshsig: None,
        };
        assert!(write_pointer_toml_file(&root.join("bad\u{202E}.toml"), &manifest).is_err());

        #[cfg(unix)]
        {
            let link_digest = "ff".repeat(32);
            assert!(
                std::os::unix::fs::symlink(cas_dir.join(&digest), cas_dir.join(&link_digest))
                    .is_ok()
            );
            assert!(
                checkout_cas_files_cow(
                    &cas_dir,
                    &[("a.bin".to_owned(), link_digest)],
                    &root.join("out-sym")
                )
                .is_err()
            );

            let real_dir = root.join("real-dir");
            assert!(fs::create_dir_all(&real_dir).is_ok());
            let sym_dir = root.join("sym-dir");
            assert!(std::os::unix::fs::symlink(&real_dir, &sym_dir).is_ok());
            assert!(write_pointer_toml_file(&sym_dir.join("ptr.toml"), &manifest).is_err());
            assert!(
                write_pointer_toml_file(&sym_dir.join("nested/sub/ptr.toml"), &manifest).is_err()
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn merge_cli_webseed_hints_validates_and_deduplicates() {
        let digest = "ab".repeat(32);
        let mut req = BlobFetchRequest {
            target: "model.torrent".to_owned(),
            to_model: false,
            seed_after: false,
            approval_receipt_id: None,
            peer_addr_json: None,
            manifest: Some(BlobPointerManifest {
                schema_version: BLOB_POINTER_SCHEMA_VERSION,
                name: "model.bin".to_owned(),
                private: false,
                total_bytes: 16_384,
                piece_length: 16_384,
                file_count: 1,
                artifact_kind: BlobArtifactKind::Dataset,
                digests: BlobDigestSet {
                    btmh_sha256: digest.clone(),
                    iroh_blake3: digest,
                    btih_sha1: None,
                    file_sha256: None,
                },
                torrent_meta_blake3: None,
                hints: BlobHints {
                    trackers: Vec::new(),
                    webseeds: vec!["https://cdn.example/a".to_owned()],
                },
                sshsig: None,
            }),
        };
        assert!(
            merge_cli_webseed_hints(
                &mut req,
                &[
                    "https://cdn.example/a".to_owned(),
                    "https://cdn.example/b".to_owned()
                ]
            )
            .is_ok()
        );
        assert_eq!(
            req.manifest
                .as_ref()
                .map(|m| m.hints.webseeds.clone())
                .unwrap_or_default(),
            vec![
                "https://cdn.example/a".to_owned(),
                "https://cdn.example/b".to_owned()
            ]
        );
        assert!(
            merge_cli_webseed_hints(&mut req, &["http://insecure.example/a".to_owned()]).is_err()
        );
        assert!(
            merge_cli_webseed_hints(&mut req, &["https://user:pw@cdn.example/a".to_owned()])
                .is_err()
        );
        assert!(
            merge_cli_webseed_hints(&mut req, &["https://cdn.example/a\n".to_owned()]).is_err()
        );
    }

    #[test]
    fn verify_pointer_offline_accepts_valid_and_rejects_tamper_wrong_key_and_symlink() {
        let root = std::env::temp_dir().join(format!(
            "srx-blob-verify-{}-{}",
            std::process::id(),
            now_ns()
        ));
        assert!(fs::create_dir_all(&root).is_ok());
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
        let wrong_sk = ed25519_dalek::SigningKey::from_bytes(&[0x43u8; 32]);
        let pub_hex = hex_lower(sk.verifying_key().as_bytes());
        let wrong_hex = hex_lower(wrong_sk.verifying_key().as_bytes());

        assert!(
            Cli::try_parse_from([
                "srx",
                "blob",
                "verify",
                "eval.toml",
                "--pubkey-hex",
                &pub_hex,
                "--json"
            ])
            .is_ok()
        );

        let digest = "ab".repeat(32);
        let mut manifest = BlobPointerManifest {
            schema_version: BLOB_POINTER_SCHEMA_VERSION,
            name: "eval-corpus".to_owned(),
            private: true,
            total_bytes: 32_768,
            piece_length: 16_384,
            file_count: 1,
            artifact_kind: BlobArtifactKind::Dataset,
            digests: BlobDigestSet {
                btmh_sha256: digest.clone(),
                iroh_blake3: digest,
                btih_sha1: None,
                file_sha256: None,
            },
            torrent_meta_blake3: None,
            hints: BlobHints {
                trackers: vec!["https://tracker.example/announce".to_owned()],
                webseeds: Vec::new(),
            },
            sshsig: None,
        };
        assert!(srx_kernel::collab::sign_blob_pointer_manifest(&mut manifest, &sk).is_ok());
        let signed_path = root.join("signed.toml");
        assert!(write_pointer_toml_file(&signed_path, &manifest).is_ok());

        let rep = verify_pointer_offline(&signed_path, std::slice::from_ref(&pub_hex))
            .unwrap_or_else(|e| panic!("verify_pointer_offline: {e}"));
        assert!(rep.verified);
        assert_eq!(rep.name, "eval-corpus");

        // Wrong key fails closed.
        assert!(verify_pointer_offline(&signed_path, &[wrong_hex]).is_err());

        // Tampered total_bytes fails closed.
        let mut tampered = manifest;
        tampered.total_bytes = 65_536;
        let tampered_path = root.join("tampered.toml");
        assert!(write_pointer_toml_file(&tampered_path, &tampered).is_ok());
        assert!(verify_pointer_offline(&tampered_path, std::slice::from_ref(&pub_hex)).is_err());

        // Invalid pubkey formats fail closed.
        assert!(verify_pointer_offline(&signed_path, &[]).is_err());
        assert!(verify_pointer_offline(&signed_path, &["00".repeat(32)]).is_err());
        assert!(verify_pointer_offline(&signed_path, &["AB".repeat(32)]).is_err());

        // Symlink pointer rejected.
        #[cfg(unix)]
        {
            let link_path = root.join("link.toml");
            assert!(std::os::unix::fs::symlink(&signed_path, &link_path).is_ok());
            assert!(verify_pointer_offline(&link_path, &[pub_hex]).is_err());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_room_peers_hint_json_unwraps_anchor_and_rejects_bad_inputs() {
        let root = std::env::temp_dir().join(format!(
            "srx-blob-room-peers-{}-{}",
            std::process::id(),
            now_ns()
        ));
        assert!(fs::create_dir_all(&root).is_ok());
        assert_eq!(build_room_peers_hint_json(&[]), Ok(None));

        let anchor_file = root.join("anchor.json");
        assert!(
            fs::write(
                &anchor_file,
                r#"{"mode":"anchor","seeded_count":1,"endpoint_addr":{"id":"node-a","addrs":[]}}"#,
            )
            .is_ok()
        );
        let inline = r#"{"id":"node-b","addrs":[]}"#.to_owned();
        let file_arg = format!("@{}", anchor_file.display());
        let encoded = build_room_peers_hint_json(&[inline, file_arg])
            .unwrap_or_else(|e| panic!("build_room_peers_hint_json: {e}"))
            .unwrap_or_else(|| panic!("expected Some hint json"));
        let val: serde_json::Value =
            serde_json::from_str(&encoded).unwrap_or_else(|e| panic!("decode hint: {e}"));
        let arr = val
            .get("room_peers")
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("missing room_peers array: {val}"));
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0].get("id").and_then(|v| v.as_str()), Some("node-b"));
        assert_eq!(arr[1].get("id").and_then(|v| v.as_str()), Some("node-a"));

        assert!(build_room_peers_hint_json(&[r#"{"addrs":[]}"#.to_owned()]).is_err());
        assert!(build_room_peers_hint_json(&["not-json".to_owned()]).is_err());
        let too_many: Vec<String> = (0..=srx_proto::MAX_HAVE_BLOB_CANDIDATE_PEERS)
            .map(|i| format!(r#"{{"id":"node-{i}"}}"#))
            .collect();
        assert!(build_room_peers_hint_json(&too_many).is_err());

        #[cfg(unix)]
        {
            let link = root.join("anchor-link.json");
            assert!(std::os::unix::fs::symlink(&anchor_file, &link).is_ok());
            assert!(build_room_peers_hint_json(&[format!("@{}", link.display())]).is_err());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_anchor_worker_args_validates_paths_peers_and_timeout() {
        let p1 = "ab".repeat(32);
        let p2 = "cd".repeat(32);
        let argv = build_anchor_worker_args(
            Path::new("cas"),
            Path::new("staging"),
            &[p1.clone(), p2.clone(), p1.clone()],
            Some(60),
        )
        .unwrap_or_else(|e| panic!("build_anchor_worker_args: {e}"));
        assert_eq!(
            argv,
            vec![
                "--mode",
                "iroh-private",
                "--anchor",
                "--staging-dir",
                "staging",
                "--cas-dir",
                "cas",
                "--idle-timeout-s",
                "60",
                "--allow-peer",
                &p1,
                "--allow-peer",
                &p2,
            ]
        );

        assert!(
            build_anchor_worker_args(Path::new("../escape"), Path::new("staging"), &[], None)
                .is_err()
        );
        assert!(
            build_anchor_worker_args(
                Path::new("cas"),
                Path::new("staging"),
                &["00".repeat(32)],
                None,
            )
            .is_err()
        );
        assert!(
            build_anchor_worker_args(
                Path::new("cas"),
                Path::new("staging"),
                &["AB".repeat(32)],
                None,
            )
            .is_err()
        );
        assert!(
            build_anchor_worker_args(Path::new("cas"), Path::new("staging"), &[], Some(0)).is_err()
        );
        assert!(
            build_anchor_worker_args(
                Path::new("cas"),
                Path::new("staging"),
                &[],
                Some(MAX_ANCHOR_IDLE_TIMEOUT_SECS + 1),
            )
            .is_err()
        );
        assert!(
            build_anchor_worker_args(Path::new("-cas"), Path::new("staging"), &[], None).is_err()
        );
        assert!(
            build_anchor_worker_args(Path::new("cas"), Path::new("--staging"), &[], None).is_err()
        );
        let long_path = "a".repeat(MAX_ANCHOR_PATH_BYTES + 1);
        assert!(
            build_anchor_worker_args(Path::new(&long_path), Path::new("staging"), &[], None)
                .is_err()
        );
        assert!(build_anchor_worker_args(Path::new("cas"), Path::new("cas"), &[], None).is_err());
        assert!(
            build_anchor_worker_args(Path::new("cas"), Path::new("cas/staging"), &[], None)
                .is_err()
        );
    }

    #[test]
    fn build_anchor_child_env_strips_secrets_and_loader_vars() {
        let mut parent = std::collections::BTreeMap::new();
        parent.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
        parent.insert("HOME".to_owned(), "/tmp/home".to_owned());
        parent.insert("TMPDIR".to_owned(), "/tmp".to_owned());
        parent.insert("LD_PRELOAD".to_owned(), "/evil.so".to_owned());
        parent.insert("DYLD_INSERT_LIBRARIES".to_owned(), "/evil.dylib".to_owned());
        parent.insert("OPENAI_API_KEY".to_owned(), "sk-secret".to_owned());
        parent.insert("AWS_SECRET_ACCESS_KEY".to_owned(), "aws-secret".to_owned());
        parent.insert("SRX_AUTH_TOKEN".to_owned(), "tok-secret".to_owned());

        let clean = build_anchor_child_env(&parent);
        assert_eq!(clean.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
        assert_eq!(clean.get("HOME").map(String::as_str), Some("/tmp/home"));
        assert_eq!(clean.get("TMPDIR").map(String::as_str), Some("/tmp"));
        assert!(!clean.contains_key("LD_PRELOAD"));
        assert!(!clean.contains_key("DYLD_INSERT_LIBRARIES"));
        assert!(!clean.contains_key("OPENAI_API_KEY"));
        assert!(!clean.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!clean.contains_key("SRX_AUTH_TOKEN"));
    }

    #[test]
    fn resolve_anchor_bin_rejects_unsafe_paths_and_accepts_safe_executable() {
        assert!(resolve_anchor_bin(Some(Path::new("-evil"))).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let root = std::env::temp_dir().join(format!(
                "srx-anchor-bin-test-{}-{}",
                std::process::id(),
                now_ns()
            ));
            assert!(fs::create_dir_all(&root).is_ok());

            let safe_bin = root.join("srx-blob");
            assert!(fs::write(&safe_bin, b"#!/bin/sh\n").is_ok());
            assert!(fs::set_permissions(&safe_bin, fs::Permissions::from_mode(0o700)).is_ok());
            assert_eq!(resolve_anchor_bin(Some(&safe_bin)), Ok(safe_bin.clone()));

            let non_exec = root.join("non-exec");
            assert!(fs::write(&non_exec, b"data").is_ok());
            assert!(fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o600)).is_ok());
            assert!(resolve_anchor_bin(Some(&non_exec)).is_err());

            let world_write = root.join("world-write");
            assert!(fs::write(&world_write, b"#!/bin/sh\n").is_ok());
            assert!(fs::set_permissions(&world_write, fs::Permissions::from_mode(0o777)).is_ok());
            assert!(resolve_anchor_bin(Some(&world_write)).is_err());

            let sym = root.join("srx-blob-link");
            assert!(std::os::unix::fs::symlink(&safe_bin, &sym).is_ok());
            assert!(resolve_anchor_bin(Some(&sym)).is_err());

            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn build_room_peers_hint_json_hardens_ids_addrs_files_and_dedups() {
        let root = std::env::temp_dir().join(format!(
            "srx-blob-room-peers-harden-{}-{}",
            std::process::id(),
            now_ns()
        ));
        assert!(fs::create_dir_all(&root).is_ok());

        let pretty = root.join("pretty.json");
        assert!(
            fs::write(
                &pretty,
                "{\n\t\"endpoint_addr\": {\n\t\t\"id\": \"node-p\",\n\t\t\"addrs\": []\n\t}\n}\n",
            )
            .is_ok()
        );
        let dup = r#"{"id":"node-p","addrs":[]}"#.to_owned();
        let encoded = build_room_peers_hint_json(&[format!("@{}", pretty.display()), dup])
            .unwrap_or_else(|e| panic!("pretty+dup: {e}"))
            .unwrap_or_else(|| panic!("expected Some hint"));
        let parsed: serde_json::Value =
            serde_json::from_str(&encoded).unwrap_or_else(|e| panic!("decode: {e}"));
        let arr = parsed
            .get("room_peers")
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("missing room_peers"));
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0].get("id").and_then(|v| v.as_str()), Some("node-p"));

        let bidi = root.join("bidi.json");
        assert!(fs::write(&bidi, "{\"id\":\"node\u{202E}a\"}").is_ok());
        assert!(build_room_peers_hint_json(&[format!("@{}", bidi.display())]).is_err());

        let ctrl = root.join("ctrl.json");
        assert!(fs::write(&ctrl, "{\"id\":\"node\u{0007}a\"}").is_ok());
        assert!(build_room_peers_hint_json(&[format!("@{}", ctrl.display())]).is_err());

        assert!(build_room_peers_hint_json(&[r#"{"id":"bad id"}"#.to_owned()]).is_err());
        let long_id = "x".repeat(MAX_ROOM_PEER_ID_BYTES + 1);
        assert!(build_room_peers_hint_json(&[format!(r#"{{"id":"{long_id}"}}"#)]).is_err());

        let many_addrs: Vec<serde_json::Value> = (0..=MAX_ROOM_PEER_ADDRS)
            .map(|i| serde_json::json!({ "Ip": format!("127.0.0.1:{}", 9000 + i) }))
            .collect();
        let oversized_addrs =
            serde_json::json!({ "id": "node-z", "addrs": many_addrs }).to_string();
        assert!(build_room_peers_hint_json(&[oversized_addrs]).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn render_anchor_deployment_profile_systemd_and_compose_and_rejects_injection() {
        let p1 = "ab".repeat(32);
        let p2 = "cd".repeat(32);
        let cas = Path::new("/var/lib/srx/cas");
        let stage = Path::new("/var/lib/srx/stage");
        let bin = Path::new("/opt/srx/srx-blob");

        let systemd = render_anchor_deployment_profile(
            AnchorProfileKind::Systemd,
            cas,
            stage,
            &[p1.clone(), p2.clone(), p1.clone()],
            Some(600),
            Some(bin),
        )
        .unwrap_or_else(|e| panic!("systemd profile: {e}"));
        assert!(systemd.contains("DynamicUser=yes"));
        assert!(systemd.contains("ProtectSystem=strict"));
        assert!(systemd.contains("NoNewPrivileges=yes"));
        assert!(systemd.contains("ReadOnlyPaths=/var/lib/srx/cas"));
        assert!(systemd.contains("ReadWritePaths=/var/lib/srx/stage"));
        assert!(systemd.contains("ExecStart=/opt/srx/srx-blob "));
        assert!(systemd.contains("--idle-timeout-s 600"));
        assert_eq!(systemd.matches(&format!("--allow-peer {p1}")).count(), 1);
        assert!(systemd.contains(&format!("--allow-peer {p2}")));

        let compose = render_anchor_deployment_profile(
            AnchorProfileKind::Compose,
            cas,
            stage,
            &[p1.clone(), p1.clone()],
            Some(300),
            None,
        )
        .unwrap_or_else(|e| panic!("compose profile: {e}"));
        assert!(compose.contains("read_only: true"));
        assert!(compose.contains("no-new-privileges:true"));
        assert!(compose.contains("- ALL"));
        assert!(compose.contains("/var/lib/srx/cas:/var/lib/srx/blobs/blake3:ro"));
        assert!(compose.contains("/var/lib/srx/stage:/var/lib/srx/blobs/.staging/anchor:rw"));
        assert_eq!(compose.matches(&p1).count(), 1);
        assert!(compose.contains("\"--idle-timeout-s\"\n      - \"300\""));

        for bad_path in [
            "/var/lib/srx cas",
            "/var/lib/srx:cas",
            "/var/lib/%i/cas",
            "/var/lib/\"cas\"",
            "/var/lib/../cas",
            "/var/lib/cas\nevil",
        ] {
            assert!(
                render_anchor_deployment_profile(
                    AnchorProfileKind::Systemd,
                    Path::new(bad_path),
                    stage,
                    &[],
                    None,
                    None,
                )
                .is_err(),
                "expected bad path rejected: {bad_path:?}"
            );
        }
        assert!(
            render_anchor_deployment_profile(
                AnchorProfileKind::Compose,
                cas,
                stage,
                &["00".repeat(32)],
                None,
                None,
            )
            .is_err()
        );
        assert!(
            render_anchor_deployment_profile(
                AnchorProfileKind::Compose,
                cas,
                stage,
                &[],
                Some(0),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn has_configured_anchor_peers_at_parses_valid_and_fails_safe() {
        let root = std::env::temp_dir().join(format!(
            "srx-blob-anchor-cfg-{}-{}",
            std::process::id(),
            now_ns()
        ));
        assert!(fs::create_dir_all(&root).is_ok());

        let missing = root.join("missing.toml");
        assert!(!has_configured_anchor_peers_at(&missing));

        let empty_cfg = root.join("empty.toml");
        assert!(fs::write(&empty_cfg, "[collab.blob]\nenabled = true\n").is_ok());
        assert!(!has_configured_anchor_peers_at(&empty_cfg));

        let peer = "ab".repeat(32);
        let valid_cfg = root.join("valid.toml");
        assert!(
            fs::write(
                &valid_cfg,
                format!("[collab.blob]\nanchor_peers = [\"{peer}\"]\n"),
            )
            .is_ok()
        );
        assert!(has_configured_anchor_peers_at(&valid_cfg));

        let bad_cfg = root.join("bad.toml");
        assert!(
            fs::write(
                &bad_cfg,
                format!("[collab.blob]\nanchor_peers = [\"{}\"]\n", "AB".repeat(32)),
            )
            .is_ok()
        );
        assert!(!has_configured_anchor_peers_at(&bad_cfg));

        #[cfg(unix)]
        {
            let link = root.join("link.toml");
            assert!(std::os::unix::fs::symlink(&valid_cfg, &link).is_ok());
            assert!(!has_configured_anchor_peers_at(&link));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blob_char_guards_match_canonical_invisible_scalars_and_allow_peer_whitespace() {
        for allowed in ['\n', '\r', '\t'] {
            assert!(!is_unsafe_room_peer_file_char(allowed));
        }
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{180E}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            assert!(
                is_unsafe_blob_char(ch),
                "expected unsafe blob char for U+{:04X}",
                ch as u32
            );
            assert!(
                is_unsafe_room_peer_file_char(ch),
                "expected unsafe room peer file char for U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn blob_cli_rejects_tag_chars_smuggled_trackers_case_collisions_and_uppercase_schemes() {
        let root_hex = "ab".repeat(32);
        let uri = format!("magnet:?xt=urn:btmh:1220{root_hex}&dn=weights.bin&xl=81920");

        for bad_tracker in [
            "https://evil.example\\@good.example/ann",
            "https://trk%2f.example/ann",
            "https://:8080/ann",
            "https://trk.example:0/ann",
            "https://trk.example:notaport/ann",
            "https://trk.example/ann\u{E0001}",
            "https://trk.example/ann\u{FE0F}",
            "https://[not-ipv6]:8080/ann",
        ] {
            assert!(
                build_bt_fetch_request_from_magnet(
                    &uri,
                    &[],
                    &[bad_tracker.to_owned()],
                    false,
                    false
                )
                .is_err(),
                "expected invalid tracker refusal for {bad_tracker:?}"
            );
        }

        assert!(
            build_bt_fetch_request_from_magnet(
                &uri,
                &[],
                &["https://[2001:db8::1]:8443/announce".to_owned()],
                false,
                false
            )
            .is_ok()
        );

        let upper_v1 = format!("MAGNET:?xt=urn:btih:{}", "cd".repeat(20));
        let upper_resp = match explain_offline(&upper_v1) {
            Ok(r) => r,
            Err(e) => panic!("explain_offline uppercase magnet failed: {e}"),
        };
        assert!(!upper_resp.allowed);
        assert!(upper_resp.reason.starts_with("invalid_magnet_v2:"));

        let upper_http = match explain_offline("HTTP://mirror.example/model.gguf") {
            Ok(r) => r,
            Err(e) => panic!("explain_offline uppercase http failed: {e}"),
        };
        assert!(!upper_http.allowed);

        assert!(explain_offline("").is_err());
        assert!(explain_offline("https://mirror.example/a\u{E0001}").is_err());

        let root = std::env::temp_dir().join(format!(
            "srx-blob-case-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cas_dir = root.join("cas");
        assert!(fs::create_dir_all(&cas_dir).is_ok());
        let payload = b"case-collision-payload";
        let digest = blake3::hash(payload).to_hex().to_string();
        assert!(fs::write(cas_dir.join(&digest), payload).is_ok());

        assert!(
            checkout_cas_files_cow(
                &cas_dir,
                &[
                    ("sub/Model.bin".to_owned(), digest.clone()),
                    ("sub/model.bin".to_owned(), digest),
                ],
                &root.join("out")
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blob_webseed_authority_path_checks_and_vs_supplement_fail_closed() {
        assert!(is_unsafe_blob_char('\u{E0100}'));
        assert!(is_unsafe_blob_char('\u{E01EF}'));

        for bad_webseed in [
            "https://[bad::ip]/x",
            "https://example.com:0/x",
            "https://example.com:0443/x",
            "https://[::1]:+443/x",
            "https://-bad.example/x",
            "https://host%20.example/x",
        ] {
            assert!(
                validate_cli_webseed_hint(bad_webseed).is_err(),
                "expected webseed rejection for {bad_webseed}"
            );
        }
        assert!(validate_cli_webseed_hint("https://cdn.example.com:443/blob").is_ok());
        assert!(validate_cli_webseed_hint("https://[::1]:8443/blob").is_ok());

        for bad_path in ["   ", "-evil", "  -evil", "a\u{E0100}b"] {
            assert!(
                open_regular_nofollow_checked(Path::new(bad_path), None, "test").is_err(),
                "expected path rejection for {bad_path:?}"
            );
        }
        let oversized = "a".repeat(MAX_ANCHOR_PATH_BYTES + 1);
        assert!(open_regular_nofollow_checked(Path::new(&oversized), None, "test").is_err());
    }
}
