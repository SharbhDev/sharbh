//! `srx hub` subcommands for signed snapshot verification, isolated sync/pull, and `UserPinned` checks.

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use srx_kernel::collab::bencode::{bep52_piece_pad, compute_bep52_merkle_root_from_pieces};
use srx_policy::hub::{HubVerifyOptions, authorize_user_pinned_weight, verify_static_hub_snapshot};
use srx_proto::{
    CANONICAL_CHAT_TEMPLATE_OVERRIDE, HUB_DEFAULT_TAP_ID, HUB_MAX_DISPLAY_SHARD_ROWS,
    HUB_MAX_SNAPSHOT_BYTES, HUB_PROVENANCE_SCHEMA_VERSION, HUB_WEIGHT_CHUNK_BYTES,
    HubArtifactClass, HubTrustTier, TufClientState, TufRootMetadata, UserPinnedWeightRequest,
    WeightProvenance,
};
use srx_sandbox::{DEFAULT_MAX_REDIRECTS, PinnedAllowRule};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_ROOT_BYTES: usize = 256 * 1024;
const MAX_STATE_BYTES: usize = 64 * 1024;
const MAX_PROVENANCE_BYTES: usize = 64 * 1024;
const MAX_HUB_URL_BYTES: usize = 2048;
const MAX_REDIRECT_HOST_BYTES: usize = 253;
const MAX_REDIRECT_HOSTS: usize = 16;
const MAX_PROXY_ERROR_CHARS: usize = 512;
const MAX_PROXY_SUMMARY_BYTES: usize = 64 * 1024;
const MAX_PROXY_STDERR_BYTES: usize = 64 * 1024;
const HUB_PROXY_FETCH_TIMEOUT: Duration = Duration::from_secs(300);
const HUB_PROXY_POLL_INTERVAL: Duration = Duration::from_millis(10);
const BEP52_BLOCK_BYTES: u32 = 16 * 1024;
const MAX_WEBSEED_PIECE_BYTES: u32 = HUB_WEIGHT_CHUNK_BYTES;
const MAX_WEBSEED_PIECES: usize = 1_048_576;

/// Compiled-in live Trinity Ed25519 TUF root v1 (`hub.sharbh.dev`, `hub.shulni.dev`, `hub.prangri.dev`).
/// Contains public keys only; never store private signing seeds in source control.
pub use srx_policy::hub::DEFAULT_TRINITY_TUF_ROOT_JSON;

/// Parses the compiled-in live Trinity Ed25519 TUF root metadata.
pub fn default_trinity_tuf_root() -> Result<TufRootMetadata, String> {
    srx_policy::hub::default_trinity_tuf_root().map_err(|e| e.to_string())
}

fn load_or_default_root(root_path: Option<&Path>) -> Result<TufRootMetadata, String> {
    match root_path {
        Some(path) => {
            let root_bytes = read_regular_bounded(path, MAX_ROOT_BYTES, "root")?;
            serde_json::from_slice(&root_bytes).map_err(|e| format!("invalid TUF root JSON: {e}"))
        }
        None => default_trinity_tuf_root(),
    }
}

/// Boxed arguments for `srx hub webseed-pull` to keep `clap` subcommand enum size small.
#[derive(Args, Debug, Clone)]
pub struct HubWebseedPullArgs {
    /// Remote HTTPS BEP 19 WebSeed URL.
    #[arg(long)]
    pub url: String,
    /// Exact expected byte size of the artifact (> 0).
    #[arg(long)]
    pub bytes: u64,
    /// Power-of-two BEP 52 piece length in 16384..=4194304 bytes.
    #[arg(long, default_value_t = BEP52_BLOCK_BYTES)]
    pub piece_length: u32,
    /// Repeatable 64-character lowercase hex BEP 52 piece Merkle root hash.
    #[arg(long = "piece-hash", required = true)]
    pub piece_hashes: Vec<String>,
    /// Exact 64-character lowercase hex full-file BEP 52 Merkle root.
    #[arg(long)]
    pub merkle_root: String,
    /// Destination file path for the verified artifact (0400).
    #[arg(long)]
    pub dest: PathBuf,
    /// Outbound egress tier (airgap_local, lan_vpn_mesh, internet_relay).
    #[arg(long, default_value = "airgap_local")]
    pub egress_tier: String,
    /// Allow RFC 1918 LAN IPs (valid only with --egress-tier lan_vpn_mesh).
    #[arg(long)]
    pub allow_lan_rfc1918: bool,
    /// Require TLS 1.3 X25519MLKEM768 via srx-proxy (fails closed unless pqc-tls archive is linked).
    #[arg(long)]
    pub pqc_strict_tls: bool,
    /// Repeatable allowlisted HTTPS CDN redirect hostname (unauthenticated).
    #[arg(long = "redirect-host")]
    pub redirect_hosts: Vec<String>,
    /// Optional environment variable name holding a Bearer token.
    #[arg(long)]
    pub auth_bearer_env: Option<String>,
    /// Optional explicit path to the isolated srx-proxy binary.
    #[arg(long)]
    pub proxy_bin: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Boxed arguments for `srx hub inspect` to keep `clap` subcommand enum size small.
#[derive(Args, Debug, Clone)]
pub struct HubInspectArgs {
    /// Manifest identifier inside the verified snapshot (for example, skills/ste100-check).
    #[arg(long)]
    pub id: String,
    /// Path to the serialized StaticHubSnapshot JSON file (<= 2 MiB; defaults to cached tap snapshot).
    #[arg(long)]
    pub snapshot: Option<PathBuf>,
    /// Path to the pinned TufRootMetadata JSON file (defaults to compiled-in Trinity root-1).
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Tap identifier used to resolve cached snapshots and format coordinates.
    #[arg(long)]
    pub tap: Option<String>,
    /// Optional Trinity brand preset for tap id (sharbh, shulni, prangri).
    #[arg(long)]
    pub brand: Option<String>,
    /// Override Sharbh state directory used for default cached snapshot lookup.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Optional Unix epoch seconds override for deterministic verification.
    #[arg(long)]
    pub now_utc: Option<i64>,
    /// Enable Phase 4 WASI 0.3 plugin manifests (enforces WasiCapabilityProof).
    #[arg(long)]
    pub allow_wasi_plugins: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Boxed arguments for `srx hub pull` to keep `clap` subcommand enum size small.
#[derive(Args, Debug, Clone)]
pub struct HubPullArgs {
    /// Path to the verified local StaticHubSnapshot JSON file (<= 2 MiB; defaults to cached tap snapshot).
    #[arg(long)]
    pub snapshot: Option<PathBuf>,
    /// Path to the pinned TufRootMetadata JSON file (defaults to compiled-in Trinity root-1).
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Tap identifier used to resolve cached snapshots.
    #[arg(long)]
    pub tap: Option<String>,
    /// Optional Trinity brand preset for tap id (sharbh, shulni, prangri).
    #[arg(long)]
    pub brand: Option<String>,
    /// Override Sharbh state directory used for default cached snapshot lookup.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Manifest identifier inside the verified snapshot.
    #[arg(long)]
    pub id: String,
    /// Destination file path for the verified artifact (0400).
    #[arg(long)]
    pub dest: PathBuf,
    /// Optional destination path for sibling WeightProvenance JSON (model_weight only, 0400).
    #[arg(long)]
    pub provenance_out: Option<PathBuf>,
    /// Mirror entry index inside manifest.mirrors.
    #[arg(long, default_value_t = 0)]
    pub mirror_index: usize,
    /// Outbound egress tier (airgap_local, lan_vpn_mesh, internet_relay).
    #[arg(long, default_value = "airgap_local")]
    pub egress_tier: String,
    /// Allow RFC 1918 LAN IPs (valid only with --egress-tier lan_vpn_mesh).
    #[arg(long)]
    pub allow_lan_rfc1918: bool,
    /// Require TLS 1.3 X25519MLKEM768 via srx-proxy (fails closed unless pqc-tls archive is linked).
    #[arg(long)]
    pub pqc_strict_tls: bool,
    /// Repeatable allowlisted HTTPS CDN redirect hostname (unauthenticated).
    #[arg(long = "redirect-host")]
    pub redirect_hosts: Vec<String>,
    /// Optional environment variable name holding a Bearer token.
    #[arg(long)]
    pub auth_bearer_env: Option<String>,
    /// Optional explicit path to the isolated srx-proxy binary.
    #[arg(long)]
    pub proxy_bin: Option<PathBuf>,
    /// Optional Unix epoch seconds override for deterministic verification.
    #[arg(long)]
    pub now_utc: Option<i64>,
    /// Enable Phase 4 WASI 0.3 plugin manifests (enforces WasiCapabilityProof).
    #[arg(long)]
    pub allow_wasi_plugins: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Boxed arguments for `srx hub search` to keep `clap` subcommand enum size small.
#[derive(Args, Debug, Clone)]
pub struct HubSearchArgs {
    /// Path to the serialized StaticHubSnapshot JSON file (<= 2 MiB; required unless --via-daemon).
    #[arg(long)]
    pub snapshot: Option<PathBuf>,
    /// Path to the pinned TufRootMetadata JSON file (required unless --via-daemon).
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Case-insensitive substring query across id, class, version, and license_spdx.
    #[arg(long, default_value = "")]
    pub query: String,
    /// Optional artifact class filter (model_weight, skill, cedar_policy_pack, theme, eval_smoke_suite, wasi_plugin).
    #[arg(long)]
    pub class: Option<String>,
    /// Tap identifier used to format copyable `<tap>/<id>@<version>` coordinates.
    #[arg(long)]
    pub tap: Option<String>,
    /// Optional Trinity brand preset for tap id (sharbh, shulni, prangri).
    #[arg(long)]
    pub brand: Option<String>,
    /// Optional committed display shard identifier (used with --via-daemon).
    #[arg(long)]
    pub shard: Option<String>,
    /// Include tombstoned takedowns when querying a display shard via srxd.
    #[arg(long)]
    pub include_tombstone: bool,
    /// Override srxd state directory (used with --via-daemon).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Query live srxd over MARKET_SEARCH (0x0F81) IPC instead of reading files directly.
    #[arg(long)]
    pub via_daemon: bool,
    /// Maximum rows to return (1..=100).
    #[arg(long, default_value_t = 25)]
    pub limit: usize,
    /// Optional Unix epoch seconds override for deterministic verification.
    #[arg(long)]
    pub now_utc: Option<i64>,
    /// Enable Phase 4 WASI 0.3 plugin manifests (enforces WasiCapabilityProof).
    #[arg(long)]
    pub allow_wasi_plugins: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}
/// Boxed arguments for `srx hub sync` to keep `clap` subcommand enum size small.
#[derive(Args, Debug, Clone)]
pub struct HubSyncArgs {
    /// Remote HTTPS URL of the signed StaticHubSnapshot JSON.
    #[arg(long)]
    pub url: Option<String>,
    /// Optional Trinity brand preset for snapshot URL (sharbh, shulni, prangri, or all).
    #[arg(long)]
    pub brand: Option<String>,
    /// Path to the pinned TufRootMetadata JSON file (defaults to compiled-in Trinity root-1).
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Destination path for the verified snapshot (0400; defaults to <state_dir>/hub/snapshot.json or taps/<brand>/snapshot.json).
    #[arg(long)]
    pub dest: Option<PathBuf>,
    /// Override Sharbh state directory used for default --dest cache path.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Optional path to persist monotonic TufClientState for rollback defense.
    #[arg(long)]
    pub state: Option<PathBuf>,
    /// Outbound egress tier (airgap_local, lan_vpn_mesh, internet_relay).
    #[arg(long, default_value = "airgap_local")]
    pub egress_tier: String,
    /// Allow RFC 1918 LAN IPs (valid only with --egress-tier lan_vpn_mesh).
    #[arg(long)]
    pub allow_lan_rfc1918: bool,
    /// Require TLS 1.3 X25519MLKEM768 via srx-proxy (fails closed unless pqc-tls archive is linked).
    #[arg(long)]
    pub pqc_strict_tls: bool,
    /// Repeatable allowlisted HTTPS CDN redirect hostname (unauthenticated).
    #[arg(long = "redirect-host")]
    pub redirect_hosts: Vec<String>,
    /// Optional environment variable name holding a Bearer token.
    #[arg(long)]
    pub auth_bearer_env: Option<String>,
    /// Optional explicit path to the isolated srx-proxy binary.
    #[arg(long)]
    pub proxy_bin: Option<PathBuf>,
    /// Optional Unix epoch seconds override for deterministic verification.
    #[arg(long)]
    pub now_utc: Option<i64>,
    /// Enable Phase 4 WASI 0.3 plugin manifests (enforces WasiCapabilityProof).
    #[arg(long)]
    pub allow_wasi_plugins: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrinityHubBrand {
    Sharbh,
    Shulni,
    Prangri,
}

impl TrinityHubBrand {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sharbh" => Ok(Self::Sharbh),
            "shulni" => Ok(Self::Shulni),
            "prangri" => Ok(Self::Prangri),
            other => Err(format!(
                "unknown --brand '{other}' (expected sharbh, shulni, or prangri)"
            )),
        }
    }

    const fn default_snapshot_url(self) -> &'static str {
        match self {
            Self::Sharbh => "https://hub.sharbh.dev/snapshot.json",
            Self::Shulni => "https://hub.shulni.dev/snapshot.json",
            Self::Prangri => "https://hub.prangri.dev/snapshot.json",
        }
    }

    const fn default_tap_id(self) -> &'static str {
        match self {
            Self::Sharbh => HUB_DEFAULT_TAP_ID,
            Self::Shulni => "shulni",
            Self::Prangri => "prangri",
        }
    }
}

fn resolve_sync_brands(
    url: Option<&str>,
    brand: Option<&str>,
    dest: Option<&Path>,
    state: Option<&Path>,
) -> Result<Option<Vec<TrinityHubBrand>>, String> {
    if brand.is_some_and(|b| b.trim().eq_ignore_ascii_case("all")) {
        if url.is_some() {
            return Err("pass either --url or --brand, not both".to_owned());
        }
        if dest.is_some() {
            return Err(
                "--dest cannot be combined with --brand all; use --state-dir instead".to_owned(),
            );
        }
        if state.is_some() {
            return Err(
                "--state cannot be combined with --brand all; per-tap state files are managed under --state-dir"
                    .to_owned(),
            );
        }
        return Ok(Some(vec![
            TrinityHubBrand::Sharbh,
            TrinityHubBrand::Shulni,
            TrinityHubBrand::Prangri,
        ]));
    }
    Ok(None)
}

fn resolve_sync_url(url: Option<&str>, brand: Option<&str>) -> Result<String, String> {
    match (url, brand) {
        (Some(_), Some(_)) => Err("pass either --url or --brand, not both".to_owned()),
        (Some(u), None) => Ok(u.to_owned()),
        (None, Some(b)) => Ok(TrinityHubBrand::parse(b)?.default_snapshot_url().to_owned()),
        (None, None) => Err("--url or --brand is required".to_owned()),
    }
}

fn resolve_search_tap(tap: Option<&str>, brand: Option<&str>) -> Result<String, String> {
    match (tap, brand) {
        (Some(_), Some(_)) => Err("pass either --tap or --brand, not both".to_owned()),
        (Some(t), None) => {
            if !is_valid_tap_id(t) {
                return Err(format!("invalid tap id '{t}'"));
            }
            Ok(t.to_owned())
        }
        (None, Some(b)) => Ok(TrinityHubBrand::parse(b)?.default_tap_id().to_owned()),
        (None, None) => Ok(HUB_DEFAULT_TAP_ID.to_owned()),
    }
}

/// Boxed arguments for `srx hub status` to keep `clap` subcommand enum size small.
#[derive(Args, Debug, Clone)]
pub struct HubStatusArgs {
    /// Optional Trinity brand preset (sharbh, shulni, prangri, or all; defaults to all three).
    #[arg(long)]
    pub brand: Option<String>,
    /// Optional explicit tap identifier (mutually exclusive with --brand).
    #[arg(long)]
    pub tap: Option<String>,
    /// Path to the pinned TufRootMetadata JSON file (defaults to compiled-in Trinity root-1).
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Override Sharbh state directory used for cached snapshot lookup.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Optional Unix epoch seconds override for deterministic verification.
    #[arg(long)]
    pub now_utc: Option<i64>,
    /// Enable Phase 4 WASI 0.3 plugin manifests (enforces WasiCapabilityProof).
    #[arg(long)]
    pub allow_wasi_plugins: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct TapStatusRow {
    tap: String,
    brand: Option<String>,
    state: &'static str,
    snapshot_path: String,
    client_state_path: String,
    has_client_state: bool,
    root_version: Option<u64>,
    timestamp_version: Option<u64>,
    snapshot_version: Option<u64>,
    revocation_epoch: Option<u64>,
    earliest_expires_utc_secs: Option<i64>,
    manifest_count: usize,
    class_counts: BTreeMap<String, usize>,
    error: Option<String>,
    sync_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct HubStatusSummary {
    status: &'static str,
    state_dir: String,
    cached_taps: usize,
    missing_taps: usize,
    invalid_taps: usize,
    total_manifests: usize,
    taps: Vec<TapStatusRow>,
}

fn resolve_status_targets(
    brand: Option<&str>,
    tap: Option<&str>,
) -> Result<Vec<(String, Option<&'static str>)>, String> {
    if brand.is_some() && tap.is_some() {
        return Err("pass either --tap or --brand, not both".to_owned());
    }
    if let Some(raw_tap) = tap {
        if !is_valid_tap_id(raw_tap) {
            return Err(format!("invalid tap id '{raw_tap}'"));
        }
        let brand_slug = match raw_tap {
            "hub" => Some("sharbh"),
            "shulni" => Some("shulni"),
            "prangri" => Some("prangri"),
            _ => None,
        };
        return Ok(vec![(raw_tap.to_owned(), brand_slug)]);
    }
    match brand {
        None => Ok(vec![
            ("hub".to_owned(), Some("sharbh")),
            ("shulni".to_owned(), Some("shulni")),
            ("prangri".to_owned(), Some("prangri")),
        ]),
        Some(raw) if raw.trim().eq_ignore_ascii_case("all") => Ok(vec![
            ("hub".to_owned(), Some("sharbh")),
            ("shulni".to_owned(), Some("shulni")),
            ("prangri".to_owned(), Some("prangri")),
        ]),
        Some(raw) => {
            let parsed = TrinityHubBrand::parse(raw)?;
            let brand_slug = match parsed {
                TrinityHubBrand::Sharbh => "sharbh",
                TrinityHubBrand::Shulni => "shulni",
                TrinityHubBrand::Prangri => "prangri",
            };
            Ok(vec![(parsed.default_tap_id().to_owned(), Some(brand_slug))])
        }
    }
}

fn reject_symlink_cache_ancestors(state_dir: &Path, tap: &str) -> Result<(), String> {
    let hub_dir = state_dir.join("hub");
    let taps_dir = hub_dir.join("taps");
    let tap_dir = taps_dir.join(tap);
    let mut checks = vec![state_dir.to_path_buf(), hub_dir];
    if tap != HUB_DEFAULT_TAP_ID {
        checks.push(taps_dir);
        checks.push(tap_dir);
    }
    for dir in checks {
        match std::fs::symlink_metadata(&dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "cannot stat cache directory {}: {err}",
                    crate::audit::sanitize_terminal_text(&dir.to_string_lossy())
                ));
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(format!(
                    "cache directory {} must be a real non-symlink directory",
                    crate::audit::sanitize_terminal_text(&dir.to_string_lossy())
                ));
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

fn inspect_cached_tap_status(
    state_dir: &Path,
    tap: &str,
    brand: Option<&'static str>,
    root: Option<&Path>,
    now_utc: Option<i64>,
    allow_wasi_plugins: bool,
) -> TapStatusRow {
    let snap_path = cached_hub_snapshot_path(state_dir, tap);
    let client_state_path = snap_path.with_file_name("client-state.json");
    let sync_command = match brand {
        Some(b) => format!("srx hub sync --brand {b} --egress-tier internet_relay"),
        None => format!("srx hub sync --tap {tap} --egress-tier internet_relay"),
    };
    let mut row = TapStatusRow {
        tap: tap.to_owned(),
        brand: brand.map(str::to_owned),
        state: "missing",
        snapshot_path: snap_path.to_string_lossy().into_owned(),
        client_state_path: client_state_path.to_string_lossy().into_owned(),
        has_client_state: false,
        root_version: None,
        timestamp_version: None,
        snapshot_version: None,
        revocation_epoch: None,
        earliest_expires_utc_secs: None,
        manifest_count: 0,
        class_counts: BTreeMap::new(),
        error: None,
        sync_command,
    };
    if let Err(err) = reject_symlink_cache_ancestors(state_dir, tap) {
        row.state = "invalid";
        row.error = Some(err);
        return row;
    }
    let has_client_state = match std::fs::symlink_metadata(&client_state_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            row.state = "invalid";
            row.error = Some(format!("cannot stat cached client-state: {err}"));
            return row;
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            row.state = "invalid";
            row.error = Some("cached client-state must be a regular non-symlink file".to_owned());
            return row;
        }
        Ok(_) => true,
    };
    row.has_client_state = has_client_state;
    match std::fs::symlink_metadata(&snap_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            row.state = "invalid";
            row.error = Some(format!("cannot stat cached snapshot: {err}"));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            row.state = "invalid";
            row.error = Some("cached snapshot must be a regular non-symlink file".to_owned());
        }
        Ok(_) => {
            let state_opt = has_client_state.then_some(client_state_path.as_path());
            match verify_from_files_opt(&snap_path, root, state_opt, now_utc, allow_wasi_plugins) {
                Ok(verified) => {
                    row.state = "cached";
                    row.root_version = Some(verified.root.version);
                    row.timestamp_version = Some(verified.timestamp.version);
                    row.snapshot_version = Some(verified.snapshot.version);
                    row.revocation_epoch = Some(verified.revocation.epoch);
                    row.earliest_expires_utc_secs = Some(
                        verified
                            .root
                            .expires_utc_secs
                            .min(verified.timestamp.expires_utc_secs)
                            .min(verified.snapshot.expires_utc_secs)
                            .min(verified.revocation.expires_utc_secs),
                    );
                    row.manifest_count = verified.manifests.len();
                    for entry in verified.manifests.values() {
                        let cls = class_label(&entry.manifest.class).to_owned();
                        *row.class_counts.entry(cls).or_insert(0) += 1;
                    }
                }
                Err(err) => {
                    row.state = "invalid";
                    row.error = Some(err);
                }
            }
        }
    }
    row
}

/// Boxed arguments for `srx hub diff` to keep `clap` subcommand enum size small.
#[derive(Args, Debug, Clone)]
pub struct HubDiffArgs {
    /// Path to the baseline (older) signed StaticHubSnapshot JSON file (defaults to cached tap snapshot).
    #[arg(long)]
    pub old_snapshot: Option<PathBuf>,
    /// Tap identifier used to resolve the cached baseline snapshot.
    #[arg(long)]
    pub tap: Option<String>,
    /// Optional Trinity brand preset for cached baseline tap (sharbh, shulni, prangri).
    #[arg(long)]
    pub brand: Option<String>,
    /// Override Sharbh state directory used for default cached baseline snapshot lookup.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Path to the candidate (newer) signed StaticHubSnapshot JSON file.
    #[arg(long)]
    pub new_snapshot: PathBuf,
    /// Optional TufRootMetadata JSON path (defaults to the compiled-in live Trinity TUF root).
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Optional Unix epoch seconds override for deterministic verification.
    #[arg(long)]
    pub now_utc: Option<i64>,
    /// Enable Phase 4 WASI 0.3 plugin manifests (enforces WasiCapabilityProof).
    #[arg(long)]
    pub allow_wasi_plugins: bool,
    /// Permit inspecting a snapshot rollback without failing closed.
    #[arg(long)]
    pub allow_rollback: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DiffManifestEntry {
    id: String,
    class: String,
    version: String,
    license_spdx: String,
    byte_size: u64,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DiffUpdatedEntry {
    id: String,
    class: String,
    old_version: String,
    new_version: String,
    old_license_spdx: String,
    new_license_spdx: String,
    old_byte_size: u64,
    new_byte_size: u64,
    old_sha256: String,
    new_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct HubSnapshotDiff {
    status: &'static str,
    rollback_detected: bool,
    old_snapshot_version: u64,
    new_snapshot_version: u64,
    old_timestamp_version: u64,
    new_timestamp_version: u64,
    old_revocation_epoch: u64,
    new_revocation_epoch: u64,
    added: Vec<DiffManifestEntry>,
    removed: Vec<DiffManifestEntry>,
    updated: Vec<DiffUpdatedEntry>,
    revoked_keys_added: Vec<String>,
    revoked_manifests_added: Vec<String>,
}

fn diff_verified_snapshots(
    old: &srx_policy::hub::VerifiedHubSnapshot,
    new: &srx_policy::hub::VerifiedHubSnapshot,
    allow_rollback: bool,
) -> Result<HubSnapshotDiff, String> {
    let rollback_detected = new.snapshot.version < old.snapshot.version
        || new.timestamp.version < old.timestamp.version
        || new.revocation.epoch < old.revocation.epoch;
    if rollback_detected && !allow_rollback {
        return Err(format!(
            "rollback detected (snapshot v{}->v{}, timestamp v{}->v{}, revocation e{}->e{}); pass --allow-rollback for forensic diff",
            old.snapshot.version,
            new.snapshot.version,
            old.timestamp.version,
            new.timestamp.version,
            old.revocation.epoch,
            new.revocation.epoch
        ));
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut updated = Vec::new();

    for (id, old_entry) in &old.manifests {
        match new.manifests.get(id) {
            None => {
                let m = &old_entry.manifest;
                removed.push(DiffManifestEntry {
                    id: m.id.clone(),
                    class: class_label(&m.class).to_owned(),
                    version: m.version.clone(),
                    license_spdx: m.license_spdx.clone(),
                    byte_size: m.byte_size,
                    sha256: m.sha256.clone(),
                });
            }
            Some(new_entry) => {
                let o = &old_entry.manifest;
                let n = &new_entry.manifest;
                if o.version != n.version
                    || o.sha256 != n.sha256
                    || o.byte_size != n.byte_size
                    || o.license_spdx != n.license_spdx
                {
                    updated.push(DiffUpdatedEntry {
                        id: n.id.clone(),
                        class: class_label(&n.class).to_owned(),
                        old_version: o.version.clone(),
                        new_version: n.version.clone(),
                        old_license_spdx: o.license_spdx.clone(),
                        new_license_spdx: n.license_spdx.clone(),
                        old_byte_size: o.byte_size,
                        new_byte_size: n.byte_size,
                        old_sha256: o.sha256.clone(),
                        new_sha256: n.sha256.clone(),
                    });
                }
            }
        }
    }

    for (id, new_entry) in &new.manifests {
        if !old.manifests.contains_key(id) {
            let m = &new_entry.manifest;
            added.push(DiffManifestEntry {
                id: m.id.clone(),
                class: class_label(&m.class).to_owned(),
                version: m.version.clone(),
                license_spdx: m.license_spdx.clone(),
                byte_size: m.byte_size,
                sha256: m.sha256.clone(),
            });
        }
    }

    let old_keys: BTreeSet<&str> = old
        .revocation
        .revoked_key_ids
        .iter()
        .map(String::as_str)
        .collect();
    let revoked_keys_added: Vec<String> = new
        .revocation
        .revoked_key_ids
        .iter()
        .filter(|k| !old_keys.contains(k.as_str()))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let old_manifests: BTreeSet<&str> = old
        .revocation
        .revoked_manifest_sha256s
        .iter()
        .map(String::as_str)
        .collect();
    let revoked_manifests_added: Vec<String> = new
        .revocation
        .revoked_manifest_sha256s
        .iter()
        .filter(|d| !old_manifests.contains(d.as_str()))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    Ok(HubSnapshotDiff {
        status: "diffed",
        rollback_detected,
        old_snapshot_version: old.snapshot.version,
        new_snapshot_version: new.snapshot.version,
        old_timestamp_version: old.timestamp.version,
        new_timestamp_version: new.timestamp.version,
        old_revocation_epoch: old.revocation.epoch,
        new_revocation_epoch: new.revocation.epoch,
        added,
        removed,
        updated,
        revoked_keys_added,
        revoked_manifests_added,
    })
}

static STATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static STAGE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Subcommand)]
pub enum HubAction {
    /// Verify a static signed Sharbh Hub snapshot against a pinned TUF root offline.
    Verify {
        /// Path to the serialized StaticHubSnapshot JSON file (<= 2 MiB).
        #[arg(long)]
        snapshot: PathBuf,
        /// Path to the pinned TufRootMetadata JSON file (defaults to compiled-in Trinity root-1).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Optional path to persist monotonic TufClientState for rollback defense.
        #[arg(long)]
        state: Option<PathBuf>,
        /// Optional Unix epoch seconds override for deterministic verification.
        #[arg(long)]
        now_utc: Option<i64>,
        /// Enable Phase 4 WASI 0.3 plugin manifests (enforces WasiCapabilityProof).
        #[arg(long)]
        allow_wasi_plugins: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify and list manifests inside a static signed Sharbh Hub snapshot.
    List {
        /// Path to the serialized StaticHubSnapshot JSON file (<= 2 MiB; defaults to cached tap snapshot).
        #[arg(long)]
        snapshot: Option<PathBuf>,
        /// Path to the pinned TufRootMetadata JSON file (defaults to compiled-in Trinity root-1).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Tap identifier used to resolve cached snapshots.
        #[arg(long)]
        tap: Option<String>,
        /// Optional Trinity brand preset for tap id (sharbh, shulni, prangri).
        #[arg(long)]
        brand: Option<String>,
        /// Override Sharbh state directory used for default cached snapshot lookup.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional artifact class filter (model_weight, skill, cedar_policy_pack, theme, eval_smoke_suite, wasi_plugin).
        #[arg(long)]
        class: Option<String>,
        /// Optional Unix epoch seconds override for deterministic verification.
        #[arg(long)]
        now_utc: Option<i64>,
        /// Enable Phase 4 WASI 0.3 plugin manifests (enforces WasiCapabilityProof).
        #[arg(long)]
        allow_wasi_plugins: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify and inspect one manifest inside a signed Sharbh Hub snapshot.
    Inspect(Box<HubInspectArgs>),
    /// Report offline verification health across cached Trinity hub taps.
    Status(Box<HubStatusArgs>),
    /// Verify and search manifests in memory or via srxd IPC with copyable srx plugin add commands (FF-173).
    Search(Box<HubSearchArgs>),
    /// List committed marketplace display shards over srxd IPC (0x0F82, FF-173).
    Shards {
        /// Override srxd state directory (defaults to Sharbh state dir).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Validate a per-invocation UserPinned passive ModelWeight specification.
    PinCheck {
        /// Immutable HTTPS mirror URL ending in .gguf or .safetensors.
        #[arg(long)]
        url: String,
        /// Exact 40-character lowercase hex Git commit OID.
        #[arg(long)]
        commit: String,
        /// Exact 64-character lowercase hex SHA-256 digest of the weight file.
        #[arg(long)]
        sha256: String,
        /// Exact expected byte size of the weight file.
        #[arg(long)]
        bytes: u64,
        /// Closed P-13 SPDX license identifier (e.g. Apache-2.0, MIT, CC-BY-4.0).
        #[arg(long)]
        license: String,
        /// Enforce OrgMdm policy ceiling (blocks UserPinned unsigned weights).
        #[arg(long)]
        org_mdm: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Fetch a remote StaticHubSnapshot via isolated srx-proxy and verify it before installing.
    Sync(Box<HubSyncArgs>),
    /// Verify a local snapshot and download a signed artifact via isolated srx-proxy.
    Pull(Box<HubPullArgs>),
    /// Download a digest-pinned unsigned passive ModelWeight via isolated srx-proxy (UserPinned).
    PinPull {
        /// Immutable HTTPS mirror URL ending in .gguf or .safetensors.
        #[arg(long)]
        url: String,
        /// Exact 40-character lowercase hex Git commit OID.
        #[arg(long)]
        commit: String,
        /// Exact 64-character lowercase hex SHA-256 digest of the weight file.
        #[arg(long)]
        sha256: String,
        /// Exact expected byte size of the weight file (> 0).
        #[arg(long)]
        bytes: u64,
        /// Closed P-13 SPDX license identifier (e.g. Apache-2.0, MIT, CC-BY-4.0).
        #[arg(long)]
        license: String,
        /// Destination file path for the verified weight (0400).
        #[arg(long)]
        dest: PathBuf,
        /// Optional destination path for sibling WeightProvenance JSON (0400, UserPinned).
        #[arg(long)]
        provenance_out: Option<PathBuf>,
        /// Enforce OrgMdm policy ceiling (blocks UserPinned unsigned weights).
        #[arg(long)]
        org_mdm: bool,
        /// Outbound egress tier (airgap_local, lan_vpn_mesh, internet_relay).
        #[arg(long, default_value = "airgap_local")]
        egress_tier: String,
        /// Allow RFC 1918 LAN IPs (valid only with --egress-tier lan_vpn_mesh).
        #[arg(long)]
        allow_lan_rfc1918: bool,
        /// Require TLS 1.3 X25519MLKEM768 via srx-proxy (fails closed unless pqc-tls archive is linked).
        #[arg(long)]
        pqc_strict_tls: bool,
        /// Repeatable allowlisted HTTPS CDN redirect hostname (unauthenticated).
        #[arg(long = "redirect-host")]
        redirect_hosts: Vec<String>,
        /// Optional environment variable name holding a Bearer token.
        #[arg(long)]
        auth_bearer_env: Option<String>,
        /// Optional explicit path to the isolated srx-proxy binary.
        #[arg(long)]
        proxy_bin: Option<PathBuf>,
        /// Optional Unix epoch seconds override for ingested_utc_secs.
        #[arg(long)]
        now_utc: Option<i64>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Download a BEP 19 WebSeed artifact with BEP 52 SHA-256 Merkle verification via isolated srx-proxy.
    WebseedPull(Box<HubWebseedPullArgs>),
    /// Verify and diff two signed StaticHubSnapshot files offline with rollback detection.
    Diff(Box<HubDiffArgs>),
}

#[derive(Debug, Serialize)]
struct VerifySummary {
    status: &'static str,
    root_version: u64,
    timestamp_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
    manifest_count: usize,
    classes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ManifestRow {
    id: String,
    class: String,
    version: String,
    license_spdx: String,
    byte_size: u64,
    sha256: String,
    mirrors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SearchRow {
    coordinate: String,
    id: String,
    class: String,
    version: String,
    license_spdx: String,
    trust_tier: &'static str,
    byte_size: u64,
    sha256: String,
    install_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct InspectSummary {
    status: &'static str,
    tap: String,
    coordinate: String,
    id: String,
    class: String,
    version: String,
    license_spdx: String,
    trust_tier: &'static str,
    byte_size: u64,
    sha256: String,
    root_version: u64,
    timestamp_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
    mirrors: Vec<String>,
    install_command: String,
    pull_command: String,
}

#[derive(Debug, Serialize)]
struct PinCheckSummary {
    status: &'static str,
    trust_tier: &'static str,
    policy_trust_rank: &'static str,
    mirror_url: String,
    commit_oid: String,
    sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProxyHubFetchSpec {
    pub(crate) mode: &'static str,
    pub(crate) egress_tier: &'static str,
    pub(crate) allow_lan_rfc1918: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) pqc_strict_tls: bool,
    pub(crate) allowlist: Vec<PinnedAllowRule>,
    pub(crate) redirect_host_allowlist: Vec<PinnedAllowRule>,
    pub(crate) max_redirects: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) auth_bearer_env: Option<String>,
    pub(crate) url: String,
    pub(crate) dest_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) max_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expected_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expected_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) chunk_size: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) chunk_sha256s: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) piece_length: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) piece_hashes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expected_merkle_root: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ProxyFetchSummary {
    pub(crate) mode: String,
    pub(crate) dest_path: String,
    pub(crate) sha256: String,
    pub(crate) bytes_written: u64,
    #[serde(default)]
    pub(crate) chunks_verified: usize,
    #[serde(default)]
    pub(crate) chunks_resumed: usize,
    pub(crate) redirects_followed: u8,
    pub(crate) final_origin: String,
}

#[derive(Debug, Serialize)]
struct SyncSummary {
    status: &'static str,
    dest_path: String,
    root_version: u64,
    timestamp_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
    manifest_count: usize,
    bytes_written: u64,
    sha256: String,
    redirects_followed: u8,
    final_origin: String,
}

#[derive(Debug, Serialize)]
struct PullSummary {
    status: &'static str,
    id: String,
    class: String,
    dest_path: String,
    provenance_path: Option<String>,
    sha256: String,
    bytes_written: u64,
    chunks_verified: usize,
    chunks_resumed: usize,
    redirects_followed: u8,
    final_origin: String,
}

struct SyncParams<'a> {
    url: &'a str,
    root: Option<&'a Path>,
    dest: &'a Path,
    state: Option<&'a Path>,
    egress_tier: &'a str,
    allow_lan_rfc1918: bool,
    pqc_strict_tls: bool,
    redirect_hosts: &'a [String],
    auth_bearer_env: Option<&'a str>,
    now_utc: Option<i64>,
    allow_wasi_plugins: bool,
}

#[derive(Debug, Serialize)]
struct PinPullSummary {
    status: &'static str,
    trust_tier: &'static str,
    policy_trust_rank: &'static str,
    dest_path: String,
    provenance_path: Option<String>,
    commit_oid: String,
    sha256: String,
    bytes_written: u64,
    chunks_verified: usize,
    chunks_resumed: usize,
    redirects_followed: u8,
    final_origin: String,
}

struct PinPullParams<'a> {
    url: &'a str,
    commit: &'a str,
    sha256: &'a str,
    bytes: u64,
    license: &'a str,
    dest: &'a Path,
    provenance_out: Option<&'a Path>,
    org_mdm: bool,
    egress_tier: &'a str,
    allow_lan_rfc1918: bool,
    pqc_strict_tls: bool,
    redirect_hosts: &'a [String],
    auth_bearer_env: Option<&'a str>,
    now_utc: Option<i64>,
}

#[derive(Debug, Serialize)]
struct WebseedPullSummary {
    status: &'static str,
    dest_path: String,
    merkle_root: String,
    piece_length: u32,
    bytes_written: u64,
    chunks_verified: usize,
    chunks_resumed: usize,
    redirects_followed: u8,
    final_origin: String,
}

struct WebseedPullParams<'a> {
    url: &'a str,
    bytes: u64,
    piece_length: u32,
    piece_hashes: &'a [String],
    merkle_root: &'a str,
    dest: &'a Path,
    egress_tier: &'a str,
    allow_lan_rfc1918: bool,
    pqc_strict_tls: bool,
    redirect_hosts: &'a [String],
    auth_bearer_env: Option<&'a str>,
}

struct PullParams<'a> {
    snapshot: &'a Path,
    root: Option<&'a Path>,
    id: &'a str,
    dest: &'a Path,
    provenance_out: Option<&'a Path>,
    mirror_index: usize,
    egress_tier: &'a str,
    allow_lan_rfc1918: bool,
    pqc_strict_tls: bool,
    redirect_hosts: &'a [String],
    auth_bearer_env: Option<&'a str>,
    now_utc: Option<i64>,
    allow_wasi_plugins: bool,
}

fn current_utc_secs() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_secs()).unwrap_or(i64::MAX)
}

fn class_label(class: &HubArtifactClass) -> &str {
    class.as_str()
}

fn parse_artifact_class(raw: &str) -> Result<HubArtifactClass, String> {
    match raw.trim() {
        "model_weight" => Ok(HubArtifactClass::ModelWeight),
        "skill" => Ok(HubArtifactClass::Skill),
        "cedar_policy_pack" => Ok(HubArtifactClass::CedarPolicyPack),
        "theme" => Ok(HubArtifactClass::Theme),
        "eval_smoke_suite" => Ok(HubArtifactClass::EvalSmokeSuite),
        "wasi_plugin" => Ok(HubArtifactClass::WasiPlugin),
        other => Err(format!("unknown artifact class '{other}'")),
    }
}

pub(crate) fn is_valid_tap_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

fn validate_manifest_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 256 {
        return Err("manifest id must be 1..=256 bytes".to_owned());
    }
    if id
        .chars()
        .any(|c| c.is_control() || crate::audit::is_unsafe_path_char(c))
    {
        return Err("manifest id contains control or BiDi characters".to_owned());
    }
    Ok(())
}

fn sanitize_dest_filename(raw: &str) -> Option<String> {
    let trimmed = raw
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.len() > 128 {
        return None;
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '.' | '-' | '_'))
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        None
    } else {
        Some(clean)
    }
}

fn derive_pull_dest_filename(id: &str, mirrors: &[String]) -> String {
    mirrors
        .first()
        .and_then(|url| sanitize_dest_filename(url))
        .or_else(|| sanitize_dest_filename(id))
        .unwrap_or_else(|| "artifact.bin".to_owned())
}

fn format_pull_command(tap: &str, id: &str, dest_name: &str) -> String {
    let tap_flag = match tap {
        "hub" => "--brand sharbh".to_owned(),
        "shulni" => "--brand shulni".to_owned(),
        "prangri" => "--brand prangri".to_owned(),
        other => format!("--tap {other}"),
    };
    format!("srx hub pull {tap_flag} --id {id} --dest ./{dest_name} --egress-tier internet_relay")
}

fn validate_search_query(query: &str) -> Result<(), String> {
    if query.len() > 256 {
        return Err("search query exceeds 256 bytes".to_owned());
    }
    if query
        .chars()
        .any(|c| c.is_control() || crate::audit::is_unsafe_path_char(c))
    {
        return Err("search query contains control or BiDi characters".to_owned());
    }
    Ok(())
}

fn search_verified_manifests(
    verified: &srx_policy::hub::VerifiedHubSnapshot,
    query: &str,
    class_filter: Option<&HubArtifactClass>,
    tap_id: &str,
    limit: usize,
) -> Vec<SearchRow> {
    let q = query.trim().to_ascii_lowercase();
    let mut ranked: Vec<(u8, String, SearchRow)> = Vec::new();
    for entry in verified.manifests.values() {
        let m = &entry.manifest;
        if class_filter.is_some_and(|c| &m.class != c) {
            continue;
        }
        let id_l = m.id.to_ascii_lowercase();
        let rank = if q.is_empty() || id_l == q {
            0
        } else if id_l.starts_with(&q) {
            1
        } else if id_l.contains(&q) {
            2
        } else if m.class.as_str().to_ascii_lowercase().contains(&q)
            || m.version.to_ascii_lowercase().contains(&q)
            || m.license_spdx.to_ascii_lowercase().contains(&q)
        {
            3
        } else {
            continue;
        };
        let coordinate = format!("{tap_id}/{}@{}", m.id, m.version);
        let install_command = format!("srx plugin add {coordinate}");
        ranked.push((
            rank,
            m.id.clone(),
            SearchRow {
                coordinate,
                id: m.id.clone(),
                class: class_label(&m.class).to_owned(),
                version: m.version.clone(),
                license_spdx: m.license_spdx.clone(),
                trust_tier: "signed_manifest",
                byte_size: m.byte_size,
                sha256: m.sha256.clone(),
                install_command,
            },
        ));
    }
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    ranked
        .into_iter()
        .take(limit)
        .map(|(_, _, row)| row)
        .collect()
}

fn is_unsafe_hub_char(c: char) -> bool {
    crate::audit::is_unsafe_path_char(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0000}'..='\u{E007F}')
}

fn validate_hub_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path.to_string_lossy().chars().any(is_unsafe_hub_char)
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "{label} path is empty, contains control/BiDi characters, or traverses '..'"
        ));
    }
    Ok(())
}

fn validate_hub_ancestors_not_symlink(dir: &Path, label: &str) -> Result<(), String> {
    let mut cur = Some(dir);
    while let Some(ancestor) = cur {
        if ancestor.as_os_str().is_empty() || ancestor == Path::new(".") {
            break;
        }
        #[cfg(target_os = "macos")]
        let skip_os_symlink = matches!(ancestor.to_str(), Some("/var" | "/tmp" | "/etc"));
        #[cfg(not(target_os = "macos"))]
        let skip_os_symlink = false;
        if !skip_os_symlink
            && let Ok(meta) = std::fs::symlink_metadata(ancestor)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(format!(
                "{label} parent must be a regular non-symlink directory"
            ));
        }
        cur = ancestor.parent();
    }
    Ok(())
}

pub(crate) fn read_regular_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    validate_hub_path(path, label)?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {label} {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} size {} exceeds limit {max_bytes}",
            meta.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open {label} {}: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened {label} {}: {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!("{label} changed during open"));
        }
    }
    let mut out = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read {label} {}: {e}", path.display()))?;
    if out.len() > max_bytes {
        return Err(format!(
            "{label} size {} exceeds limit {max_bytes}",
            out.len()
        ));
    }
    Ok(out)
}

fn load_client_state(path: Option<&Path>) -> Result<TufClientState, String> {
    let Some(state_path) = path else {
        return Ok(TufClientState::default());
    };
    match std::fs::symlink_metadata(state_path) {
        Ok(_) => {
            let bytes = read_regular_bounded(state_path, MAX_STATE_BYTES, "client state")?;
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid client state JSON: {e}"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TufClientState::default()),
        Err(e) => Err(format!("cannot stat client state: {e}")),
    }
}

fn validate_output_target(path: &Path, label: &str) -> Result<PathBuf, String> {
    validate_hub_path(path, label)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    validate_hub_ancestors_not_symlink(parent, label)?;
    let pmeta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot stat {label} parent directory: {e}"))?;
    if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
        return Err(format!(
            "{label} parent must be a regular non-symlink directory"
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "{label} target must not be a symlink or non-regular file"
        ));
    }
    Ok(parent.to_path_buf())
}

fn write_bytes_atomic_mode(
    path: &Path,
    bytes: &[u8],
    mode_unix: u32,
    max_bytes: usize,
    label: &str,
) -> Result<(), String> {
    if bytes.len() > max_bytes {
        return Err(format!(
            "{label} size {} exceeds limit {max_bytes}",
            bytes.len()
        ));
    }
    let parent = validate_output_target(path, label)?;
    let seq = STATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".srx-hub.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let write_res: Result<(), String> = (|| {
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("create temp {label} file: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp {label} file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp {label} file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode_unix))
                .map_err(|e| format!("chmod temp {label} file: {e}"))?;
        }
        #[cfg(not(unix))]
        let _ = mode_unix;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "{label} target changed to symlink or non-regular file"
        ));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename {label}: {e}"));
    }
    Ok(())
}

fn write_client_state_atomic(path: &Path, state: &TufClientState) -> Result<(), String> {
    let bytes =
        serde_json::to_vec_pretty(state).map_err(|e| format!("serialize client state: {e}"))?;
    write_bytes_atomic_mode(path, &bytes, 0o600, MAX_STATE_BYTES, "client state")
}

pub(crate) fn cached_hub_snapshot_path(state_dir: &Path, tap: &str) -> PathBuf {
    if tap == HUB_DEFAULT_TAP_ID {
        state_dir.join("hub").join("snapshot.json")
    } else {
        state_dir
            .join("hub")
            .join("taps")
            .join(tap)
            .join("snapshot.json")
    }
}

fn resolve_cached_snapshot_path(
    snapshot: Option<&Path>,
    tap: &str,
    state_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(p) = snapshot {
        return Ok(p.to_path_buf());
    }
    let sd = state_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::default_state_dir);
    reject_symlink_cache_ancestors(&sd, tap)?;
    let candidate = cached_hub_snapshot_path(&sd, tap);
    match std::fs::symlink_metadata(&candidate) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => Ok(candidate),
        Ok(_) => Err(format!(
            "cached snapshot for tap '{tap}' at {} must be a regular non-symlink file",
            crate::audit::sanitize_terminal_text(&candidate.to_string_lossy())
        )),
        _ => {
            let hint_brand = match tap {
                "hub" => "sharbh",
                other => other,
            };
            Err(format!(
                "no cached snapshot for tap '{tap}' at {}; pass --snapshot, or run `srx hub sync --brand {hint_brand} --egress-tier internet_relay`",
                crate::audit::sanitize_terminal_text(&candidate.to_string_lossy())
            ))
        }
    }
}

fn ensure_private_dir_nosymlink(dir: &Path, label: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!("{label} must be a real non-symlink directory"));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            let created = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = std::fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(dir)
            };
            #[cfg(not(unix))]
            let created = std::fs::create_dir(dir);
            created.map_err(|err| format!("create {label}: {err}"))?;
            Ok(())
        }
        Err(e) => Err(format!("stat {label}: {e}")),
    }
}

pub(crate) fn ensure_hub_cache_dir(state_dir: &Path, tap: &str) -> Result<PathBuf, String> {
    if !is_valid_tap_id(tap) {
        return Err(format!("invalid tap id '{tap}'"));
    }
    validate_hub_path(state_dir, "state directory")?;
    validate_hub_ancestors_not_symlink(state_dir, "state directory")?;
    if !state_dir.exists() {
        std::fs::create_dir_all(state_dir).map_err(|e| format!("create state directory: {e}"))?;
    }
    validate_hub_ancestors_not_symlink(state_dir, "state directory")?;
    let hub_dir = state_dir.join("hub");
    ensure_private_dir_nosymlink(&hub_dir, "hub cache directory")?;
    if tap == HUB_DEFAULT_TAP_ID {
        return Ok(hub_dir);
    }
    let taps_dir = hub_dir.join("taps");
    ensure_private_dir_nosymlink(&taps_dir, "hub taps directory")?;
    let tap_dir = taps_dir.join(tap);
    ensure_private_dir_nosymlink(&tap_dir, "hub tap directory")?;
    Ok(tap_dir)
}

pub(crate) fn persist_verified_hub_snapshot(
    state_dir: &Path,
    tap: &str,
    snap_bytes: &[u8],
) -> Result<PathBuf, String> {
    let dir = ensure_hub_cache_dir(state_dir, tap)?;
    let dest = dir.join("snapshot.json");
    write_bytes_atomic_mode(
        &dest,
        snap_bytes,
        0o400,
        HUB_MAX_SNAPSHOT_BYTES,
        "cached hub snapshot",
    )?;
    Ok(dest)
}

pub(crate) fn parse_hub_egress_tier(
    raw: &str,
    allow_lan_rfc1918: bool,
) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "airgap_local" => Err(
            "airgap_local_denied: outbound Hub fetch blocked under AirgapLocal; pass --egress-tier internet_relay or lan_vpn_mesh"
                .to_owned(),
        ),
        "lan_vpn_mesh" => Ok("lan_vpn_mesh"),
        "internet_relay" => {
            if allow_lan_rfc1918 {
                return Err(
                    "--allow-lan-rfc1918 is permitted only with --egress-tier lan_vpn_mesh"
                        .to_owned(),
                );
            }
            Ok("internet_relay")
        }
        other => Err(format!(
            "unknown --egress-tier '{other}' (expected airgap_local, lan_vpn_mesh, or internet_relay)"
        )),
    }
}

fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > MAX_REDIRECT_HOST_BYTES
        || !host.is_ascii()
        || host.starts_with('.')
        || host.ends_with('.')
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn validate_port_str(port: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Hub URL port is invalid".to_owned());
    }
    let parsed: u16 = port
        .parse()
        .map_err(|_| "Hub URL port is out of range".to_owned())?;
    if parsed == 0 {
        return Err("Hub URL port must be greater than zero".to_owned());
    }
    Ok(parsed)
}

fn has_path_traversal_segment(path: &str) -> bool {
    path.split('/').any(|seg| {
        let lower = seg.to_ascii_lowercase();
        matches!(lower.as_str(), ".." | "%2e%2e" | "%2e." | ".%2e")
            || lower.contains("%2f")
            || lower.contains("%5c")
            || lower.contains("%00")
            || lower.contains("%252e")
    })
}

pub(crate) fn parse_https_allow_rule(raw_url: &str) -> Result<PinnedAllowRule, String> {
    if raw_url.is_empty()
        || raw_url.len() > MAX_HUB_URL_BYTES
        || raw_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_unsafe_hub_char(c))
    {
        return Err("Hub URL is empty, too long, or contains invalid characters".to_owned());
    }
    let Some(rest) = raw_url.strip_prefix("https://") else {
        return Err("Hub URL must use https:// scheme".to_owned());
    };
    let (authority, path_part) = match rest.find(['/', '?', '#']) {
        Some(idx) => rest.split_at(idx),
        None => (rest, "/"),
    };
    if authority.contains('@')
        || authority.contains('\\')
        || path_part.contains('#')
        || path_part.contains('\\')
    {
        return Err("Hub URL must not contain credentials, backslash, or fragment".to_owned());
    }
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_lit, tail)) = after_open.split_once(']') else {
            return Err("Hub URL IPv6 host is missing closing ']'".to_owned());
        };
        if ip_lit.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("Hub URL IPv6 host literal is invalid".to_owned());
        }
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return Err("Hub URL IPv6 authority is invalid".to_owned());
            };
            let _ = validate_port_str(port)?;
        }
        ip_lit
    } else {
        let h = match authority.split_once(':') {
            Some((h, port)) => {
                let _ = validate_port_str(port)?;
                h
            }
            None => authority,
        };
        if h.parse::<std::net::Ipv4Addr>().is_err() && !is_valid_dns_hostname(h) {
            return Err("Hub URL host is invalid".to_owned());
        }
        h
    };
    let clean_path = path_part.split(['?', '#']).next().unwrap_or("/");
    if has_path_traversal_segment(clean_path) {
        return Err("Hub URL path must not contain traversal segments".to_owned());
    }
    let path_prefix = if clean_path.is_empty() {
        "/".to_owned()
    } else if clean_path.starts_with('/') {
        clean_path.to_owned()
    } else {
        format!("/{clean_path}")
    };
    Ok(PinnedAllowRule {
        scheme: "https".to_owned(),
        host: host.to_ascii_lowercase(),
        path_prefix,
        credential_slot: String::new(),
        account_handle_header: None,
        require_cedar_permit: false,
        max_redirects: DEFAULT_MAX_REDIRECTS,
    })
}

fn parse_redirect_host_rule(host: &str) -> Result<PinnedAllowRule, String> {
    if !is_valid_dns_hostname(host) {
        return Err(format!("invalid --redirect-host '{host}'"));
    }
    Ok(PinnedAllowRule {
        scheme: "https".to_owned(),
        host: host.to_ascii_lowercase(),
        path_prefix: "/".to_owned(),
        credential_slot: String::new(),
        account_handle_header: None,
        require_cedar_permit: false,
        max_redirects: DEFAULT_MAX_REDIRECTS,
    })
}

fn parse_redirect_host_allowlist(hosts: &[String]) -> Result<Vec<PinnedAllowRule>, String> {
    if hosts.len() > MAX_REDIRECT_HOSTS {
        return Err(format!(
            "too many --redirect-host entries ({} > {MAX_REDIRECT_HOSTS})",
            hosts.len()
        ));
    }
    let mut out = Vec::with_capacity(hosts.len());
    for host in hosts {
        out.push(parse_redirect_host_rule(host)?);
    }
    Ok(out)
}

fn validate_env_var_name(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err("auth_bearer_env must not be empty".to_owned());
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!("invalid --auth-bearer-env name '{name}'"));
    }
    Ok(())
}

fn decode_sha256_lower(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64
        || !bytes
            .iter()
            .all(|b| matches!(*b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("{label} must be 64 lowercase hex characters"));
    }
    let hex_val = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            _ => b - b'a' + 10,
        }
    };
    let mut out = [0u8; 32];
    for (idx, dst) in out.iter_mut().enumerate() {
        *dst = (hex_val(bytes[idx * 2]) << 4) | hex_val(bytes[idx * 2 + 1]);
    }
    Ok(out)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn resolve_proxy_bin(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        validate_hub_path(path, "proxy-bin")?;
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("cannot stat proxy-bin {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("proxy-bin must be a regular non-symlink file".to_owned());
        }
        return Ok(path.to_path_buf());
    }
    let bin_name = if cfg!(windows) {
        "srx-proxy.exe"
    } else {
        "srx-proxy"
    };
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if std::fs::symlink_metadata(&sibling)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        {
            return Ok(sibling);
        }
    }
    Ok(PathBuf::from(bin_name))
}

struct BoundedProxyOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
}

fn drain_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(cap).read_to_end(&mut buf);
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        (buf, true)
    } else {
        (buf, false)
    }
}

fn run_proxy_command_bounded(cmd: &mut Command) -> Result<BoundedProxyOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "stdout pipe missing".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "stderr pipe missing".to_owned())?;
    let stdout_handle =
        std::thread::spawn(move || drain_bounded_stream(stdout_pipe, MAX_PROXY_SUMMARY_BYTES));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_stream(stderr_pipe, MAX_PROXY_STDERR_BYTES));

    let deadline = Instant::now() + HUB_PROXY_FETCH_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "srx-proxy timed out after {}s",
                        HUB_PROXY_FETCH_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(HUB_PROXY_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("wait failed: {e}"));
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let (stderr, _) = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    Ok(BoundedProxyOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

pub(crate) fn invoke_srx_proxy_hub_fetch(
    proxy_bin: Option<&Path>,
    spec_dir: &Path,
    spec: &ProxyHubFetchSpec,
) -> Result<ProxyFetchSummary, String> {
    let bin = resolve_proxy_bin(proxy_bin)?;
    validate_hub_path(spec_dir, "spec-dir")?;
    let dir_meta = std::fs::symlink_metadata(spec_dir)
        .map_err(|e| format!("cannot stat spec-dir {}: {e}", spec_dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err("spec-dir must be a regular non-symlink directory".to_owned());
    }
    let seq = STAGE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let spec_path = spec_dir.join(format!(
        ".srx-hub-fetch.spec.{}.{seq}.{}.json",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let spec_bytes =
        serde_json::to_vec(spec).map_err(|e| format!("serialize srx-proxy fetch spec: {e}"))?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let write_res: Result<(), String> = (|| {
        let mut f = opts
            .open(&spec_path)
            .map_err(|e| format!("create temp fetch spec: {e}"))?;
        f.write_all(&spec_bytes)
            .map_err(|e| format!("write temp fetch spec: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp fetch spec: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&spec_path);
        return Err(err);
    }
    let mut cmd = Command::new(&bin);
    cmd.arg("--hub-fetch-json").arg(&spec_path);
    let output_res = run_proxy_command_bounded(&mut cmd);
    let _ = std::fs::remove_file(&spec_path);
    let output = output_res.map_err(|e| format!("failed to run {}: {e}", bin.display()))?;
    if !output.status.success() {
        let raw_err = String::from_utf8_lossy(&output.stderr);
        let sanitized = crate::audit::sanitize_terminal_text(raw_err.trim());
        let clipped: String = sanitized.chars().take(MAX_PROXY_ERROR_CHARS).collect();
        return Err(if clipped.is_empty() {
            format!("srx-proxy exited with status {}", output.status)
        } else {
            clipped
        });
    }
    if output.stdout_truncated || output.stdout.len() > MAX_PROXY_SUMMARY_BYTES {
        return Err(format!(
            "srx-proxy summary JSON exceeds {MAX_PROXY_SUMMARY_BYTES} byte limit ({} B)",
            output.stdout.len()
        ));
    }
    serde_json::from_slice::<ProxyFetchSummary>(&output.stdout)
        .map_err(|e| format!("invalid srx-proxy summary JSON: {e}"))
}

fn run_hub_sync_with<F>(params: &SyncParams<'_>, fetcher: F) -> Result<SyncSummary, String>
where
    F: FnOnce(&ProxyHubFetchSpec) -> Result<ProxyFetchSummary, String>,
{
    let tier = parse_hub_egress_tier(params.egress_tier, params.allow_lan_rfc1918)?;
    let allow_rule = parse_https_allow_rule(params.url)?;
    let redirect_host_allowlist = parse_redirect_host_allowlist(params.redirect_hosts)?;
    if let Some(env_name) = params.auth_bearer_env {
        validate_env_var_name(env_name)?;
    }
    let parent = validate_output_target(params.dest, "destination")?;
    if let Some(root_path) = params.root {
        validate_hub_path(root_path, "root")?;
    }
    if let Some(state_path) = params.state {
        validate_hub_path(state_path, "client state")?;
    }
    let seq = STAGE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let staged_path = parent.join(format!(
        ".srx-hub-snapshot.stage.{}.{seq}.json",
        std::process::id()
    ));
    let spec = ProxyHubFetchSpec {
        mode: "artifact",
        egress_tier: tier,
        allow_lan_rfc1918: params.allow_lan_rfc1918,
        pqc_strict_tls: params.pqc_strict_tls,
        allowlist: vec![allow_rule],
        redirect_host_allowlist,
        max_redirects: DEFAULT_MAX_REDIRECTS,
        auth_bearer_env: params.auth_bearer_env.map(str::to_owned),
        url: params.url.to_owned(),
        dest_path: staged_path.to_string_lossy().into_owned(),
        max_bytes: Some(HUB_MAX_SNAPSHOT_BYTES as u64),
        expected_sha256: None,
        expected_bytes: None,
        chunk_size: None,
        chunk_sha256s: Vec::new(),
        piece_length: None,
        piece_hashes: Vec::new(),
        expected_merkle_root: None,
    };
    let fetched = match fetcher(&spec) {
        Ok(res) => res,
        Err(err) => {
            let _ = std::fs::remove_file(&staged_path);
            return Err(err);
        }
    };
    let verified = match verify_from_files_opt(
        &staged_path,
        params.root,
        params.state,
        params.now_utc,
        params.allow_wasi_plugins,
    ) {
        Ok(v) => v,
        Err(err) => {
            let _ = std::fs::remove_file(&staged_path);
            return Err(format!("hub snapshot rejected: {err}"));
        }
    };
    if let Err(err) = std::fs::rename(&staged_path, params.dest) {
        let _ = std::fs::remove_file(&staged_path);
        return Err(format!("rename verified snapshot: {err}"));
    }
    if let Some(state_path) = params.state {
        write_client_state_atomic(state_path, &verified.next_client_state)?;
    }
    Ok(SyncSummary {
        status: "synced",
        dest_path: params.dest.to_string_lossy().into_owned(),
        root_version: verified.root.version,
        timestamp_version: verified.timestamp.version,
        snapshot_version: verified.snapshot.version,
        revocation_epoch: verified.revocation.epoch,
        manifest_count: verified.manifests.len(),
        bytes_written: fetched.bytes_written,
        sha256: fetched.sha256,
        redirects_followed: fetched.redirects_followed,
        final_origin: fetched.final_origin,
    })
}

fn run_hub_pull_with<F>(params: &PullParams<'_>, fetcher: F) -> Result<PullSummary, String>
where
    F: FnOnce(&ProxyHubFetchSpec) -> Result<ProxyFetchSummary, String>,
{
    let verified = verify_from_files_opt(
        params.snapshot,
        params.root,
        None,
        params.now_utc,
        params.allow_wasi_plugins,
    )
    .map_err(|err| format!("hub snapshot rejected: {err}"))?;
    let Some(entry) = verified.manifests.get(params.id) else {
        return Err(format!("manifest '{}' not found in snapshot", params.id));
    };
    let manifest = &entry.manifest;
    let Some(mirror) = manifest.mirrors.get(params.mirror_index) else {
        return Err(format!(
            "mirror index {} out of range ({} mirrors)",
            params.mirror_index,
            manifest.mirrors.len()
        ));
    };
    if params.provenance_out.is_some() && manifest.class != HubArtifactClass::ModelWeight {
        return Err("--provenance-out is permitted only for model_weight manifests".to_owned());
    }
    let _ = validate_output_target(params.dest, "destination")?;
    if let Some(prov_path) = params.provenance_out {
        let _ = validate_output_target(prov_path, "provenance-out")?;
    }
    let tier = parse_hub_egress_tier(params.egress_tier, params.allow_lan_rfc1918)?;
    let allow_rule = parse_https_allow_rule(&mirror.url)?;
    let redirect_host_allowlist = parse_redirect_host_allowlist(params.redirect_hosts)?;
    if let Some(env_name) = params.auth_bearer_env {
        validate_env_var_name(env_name)?;
    }
    let spec = if manifest.chunk_size > 0 {
        ProxyHubFetchSpec {
            mode: "weight",
            egress_tier: tier,
            allow_lan_rfc1918: params.allow_lan_rfc1918,
            pqc_strict_tls: params.pqc_strict_tls,
            allowlist: vec![allow_rule],
            redirect_host_allowlist,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            auth_bearer_env: params.auth_bearer_env.map(str::to_owned),
            url: mirror.url.clone(),
            dest_path: params.dest.to_string_lossy().into_owned(),
            max_bytes: None,
            expected_sha256: Some(manifest.sha256.clone()),
            expected_bytes: Some(manifest.byte_size),
            chunk_size: Some(manifest.chunk_size),
            chunk_sha256s: manifest.chunk_sha256s.clone(),
            piece_length: None,
            piece_hashes: Vec::new(),
            expected_merkle_root: None,
        }
    } else {
        ProxyHubFetchSpec {
            mode: "artifact",
            egress_tier: tier,
            allow_lan_rfc1918: params.allow_lan_rfc1918,
            pqc_strict_tls: params.pqc_strict_tls,
            allowlist: vec![allow_rule],
            redirect_host_allowlist,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            auth_bearer_env: params.auth_bearer_env.map(str::to_owned),
            url: mirror.url.clone(),
            dest_path: params.dest.to_string_lossy().into_owned(),
            max_bytes: Some(manifest.byte_size),
            expected_sha256: Some(manifest.sha256.clone()),
            expected_bytes: None,
            chunk_size: None,
            chunk_sha256s: Vec::new(),
            piece_length: None,
            piece_hashes: Vec::new(),
            expected_merkle_root: None,
        }
    };
    let fetched = fetcher(&spec)?;
    if fetched.sha256 != manifest.sha256 {
        return Err(format!(
            "downloaded digest mismatch: expected {}, got {}",
            manifest.sha256, fetched.sha256
        ));
    }
    if fetched.bytes_written != manifest.byte_size {
        return Err(format!(
            "downloaded size mismatch: expected {}, got {}",
            manifest.byte_size, fetched.bytes_written
        ));
    }
    let provenance_path = if let Some(prov_path) = params.provenance_out {
        let prov = WeightProvenance {
            schema_version: HUB_PROVENANCE_SCHEMA_VERSION,
            weight_sha256: manifest.sha256.clone(),
            manifest_sha256: Some(entry.manifest_sha256.clone()),
            dsse_key_id: entry.verified_key_ids.first().cloned(),
            mirror_origin: fetched.final_origin.clone(),
            commit_oid: mirror.commit_oid.clone(),
            license_spdx: manifest.license_spdx.clone(),
            trust_rank: HubTrustTier::SignedManifest,
            ingested_utc_secs: params.now_utc.unwrap_or_else(current_utc_secs),
            chat_template_override: manifest
                .canonical_chat_template
                .clone()
                .unwrap_or_else(|| CANONICAL_CHAT_TEMPLATE_OVERRIDE.to_owned()),
        };
        let bytes =
            serde_json::to_vec_pretty(&prov).map_err(|e| format!("serialize provenance: {e}"))?;
        write_bytes_atomic_mode(prov_path, &bytes, 0o400, MAX_PROVENANCE_BYTES, "provenance")?;
        Some(prov_path.to_string_lossy().into_owned())
    } else {
        None
    };
    Ok(PullSummary {
        status: "pulled",
        id: manifest.id.clone(),
        class: class_label(&manifest.class).to_owned(),
        dest_path: params.dest.to_string_lossy().into_owned(),
        provenance_path,
        sha256: fetched.sha256,
        bytes_written: fetched.bytes_written,
        chunks_verified: fetched.chunks_verified,
        chunks_resumed: fetched.chunks_resumed,
        redirects_followed: fetched.redirects_followed,
        final_origin: fetched.final_origin,
    })
}

fn run_hub_pin_pull_with<F>(
    params: &PinPullParams<'_>,
    fetcher: F,
) -> Result<PinPullSummary, String>
where
    F: FnOnce(&ProxyHubFetchSpec) -> Result<ProxyFetchSummary, String>,
{
    let req = UserPinnedWeightRequest {
        mirror_url: params.url.to_owned(),
        commit_oid: params.commit.to_owned(),
        expected_sha256: params.sha256.to_owned(),
        expected_bytes: params.bytes,
        license_spdx: params.license.to_owned(),
    };
    let _tier = authorize_user_pinned_weight(HubArtifactClass::ModelWeight, &req, params.org_mdm)
        .map_err(|err| format!("user_pinned rejected: {err}"))?;
    let _ = validate_output_target(params.dest, "destination")?;
    if let Some(prov_path) = params.provenance_out {
        let _ = validate_output_target(prov_path, "provenance-out")?;
    }
    let tier = parse_hub_egress_tier(params.egress_tier, params.allow_lan_rfc1918)?;
    let allow_rule = parse_https_allow_rule(params.url)?;
    let redirect_host_allowlist = parse_redirect_host_allowlist(params.redirect_hosts)?;
    if let Some(env_name) = params.auth_bearer_env {
        validate_env_var_name(env_name)?;
    }
    let chunk_size = u32::try_from(params.bytes.min(u64::from(HUB_WEIGHT_CHUNK_BYTES)))
        .unwrap_or(HUB_WEIGHT_CHUNK_BYTES);
    let spec = ProxyHubFetchSpec {
        mode: "weight",
        egress_tier: tier,
        allow_lan_rfc1918: params.allow_lan_rfc1918,
        pqc_strict_tls: params.pqc_strict_tls,
        allowlist: vec![allow_rule],
        redirect_host_allowlist,
        max_redirects: DEFAULT_MAX_REDIRECTS,
        auth_bearer_env: params.auth_bearer_env.map(str::to_owned),
        url: params.url.to_owned(),
        dest_path: params.dest.to_string_lossy().into_owned(),
        max_bytes: None,
        expected_sha256: Some(params.sha256.to_owned()),
        expected_bytes: Some(params.bytes),
        chunk_size: Some(chunk_size),
        chunk_sha256s: Vec::new(),
        piece_length: None,
        piece_hashes: Vec::new(),
        expected_merkle_root: None,
    };
    let fetched = fetcher(&spec)?;
    if fetched.sha256 != params.sha256 {
        return Err(format!(
            "downloaded digest mismatch: expected {}, got {}",
            params.sha256, fetched.sha256
        ));
    }
    if fetched.bytes_written != params.bytes {
        return Err(format!(
            "downloaded size mismatch: expected {}, got {}",
            params.bytes, fetched.bytes_written
        ));
    }
    let provenance_path = if let Some(prov_path) = params.provenance_out {
        let prov = WeightProvenance {
            schema_version: HUB_PROVENANCE_SCHEMA_VERSION,
            weight_sha256: params.sha256.to_owned(),
            manifest_sha256: None,
            dsse_key_id: None,
            mirror_origin: fetched.final_origin.clone(),
            commit_oid: Some(params.commit.to_owned()),
            license_spdx: params.license.to_owned(),
            trust_rank: HubTrustTier::UserPinned,
            ingested_utc_secs: params.now_utc.unwrap_or_else(current_utc_secs),
            chat_template_override: CANONICAL_CHAT_TEMPLATE_OVERRIDE.to_owned(),
        };
        let bytes =
            serde_json::to_vec_pretty(&prov).map_err(|e| format!("serialize provenance: {e}"))?;
        write_bytes_atomic_mode(prov_path, &bytes, 0o400, MAX_PROVENANCE_BYTES, "provenance")?;
        Some(prov_path.to_string_lossy().into_owned())
    } else {
        None
    };
    Ok(PinPullSummary {
        status: "pulled",
        trust_tier: "user_pinned",
        policy_trust_rank: "RepoUnverified",
        dest_path: params.dest.to_string_lossy().into_owned(),
        provenance_path,
        commit_oid: params.commit.to_owned(),
        sha256: fetched.sha256,
        bytes_written: fetched.bytes_written,
        chunks_verified: fetched.chunks_verified,
        chunks_resumed: fetched.chunks_resumed,
        redirects_followed: fetched.redirects_followed,
        final_origin: fetched.final_origin,
    })
}

fn run_hub_webseed_pull_with<F>(
    params: &WebseedPullParams<'_>,
    fetcher: F,
) -> Result<WebseedPullSummary, String>
where
    F: FnOnce(&ProxyHubFetchSpec) -> Result<ProxyFetchSummary, String>,
{
    if params.bytes == 0 {
        return Err("expected --bytes must be greater than zero".to_owned());
    }
    if !(BEP52_BLOCK_BYTES..=MAX_WEBSEED_PIECE_BYTES).contains(&params.piece_length)
        || !params.piece_length.is_power_of_two()
    {
        return Err(format!(
            "WebSeed piece_length {} must be power of 2 in {BEP52_BLOCK_BYTES}..={MAX_WEBSEED_PIECE_BYTES}",
            params.piece_length
        ));
    }
    let expected_pieces_u64 = params.bytes.div_ceil(u64::from(params.piece_length));
    let expected_pieces = usize::try_from(expected_pieces_u64)
        .map_err(|_| "WebSeed piece count overflow".to_owned())?;
    if expected_pieces > MAX_WEBSEED_PIECES {
        return Err(format!(
            "WebSeed piece count {expected_pieces} exceeds limit {MAX_WEBSEED_PIECES}"
        ));
    }
    if expected_pieces == 0 || params.piece_hashes.len() != expected_pieces {
        return Err(format!(
            "WebSeed expected {expected_pieces} piece hashes, got {}",
            params.piece_hashes.len()
        ));
    }
    let mut decoded_pieces = Vec::with_capacity(expected_pieces);
    for (idx, raw) in params.piece_hashes.iter().enumerate() {
        decoded_pieces.push(decode_sha256_lower(raw, &format!("piece hash {idx}"))?);
    }
    let expected_root = decode_sha256_lower(params.merkle_root, "--merkle-root")?;
    let computed_root = compute_bep52_merkle_root_from_pieces(
        &decoded_pieces,
        &bep52_piece_pad(params.piece_length),
    );
    if !ct_eq_32(&computed_root, &expected_root) {
        return Err(
            "BEP 52 merkle root mismatch: piece hashes do not reduce to --merkle-root".to_owned(),
        );
    }
    let _ = validate_output_target(params.dest, "destination")?;
    let tier = parse_hub_egress_tier(params.egress_tier, params.allow_lan_rfc1918)?;
    let allow_rule = parse_https_allow_rule(params.url)?;
    let redirect_host_allowlist = parse_redirect_host_allowlist(params.redirect_hosts)?;
    if let Some(env_name) = params.auth_bearer_env {
        validate_env_var_name(env_name)?;
    }
    let spec = ProxyHubFetchSpec {
        mode: "webseed",
        egress_tier: tier,
        allow_lan_rfc1918: params.allow_lan_rfc1918,
        pqc_strict_tls: params.pqc_strict_tls,
        allowlist: vec![allow_rule],
        redirect_host_allowlist,
        max_redirects: DEFAULT_MAX_REDIRECTS,
        auth_bearer_env: params.auth_bearer_env.map(str::to_owned),
        url: params.url.to_owned(),
        dest_path: params.dest.to_string_lossy().into_owned(),
        max_bytes: None,
        expected_sha256: None,
        expected_bytes: Some(params.bytes),
        chunk_size: None,
        chunk_sha256s: Vec::new(),
        piece_length: Some(params.piece_length),
        piece_hashes: params.piece_hashes.to_vec(),
        expected_merkle_root: Some(params.merkle_root.to_owned()),
    };
    let fetched = fetcher(&spec)?;
    if fetched.mode != "webseed" {
        return Err(format!(
            "srx-proxy returned unexpected mode '{}'",
            fetched.mode
        ));
    }
    let fetched_root = decode_sha256_lower(&fetched.sha256, "downloaded merkle root")?;
    if !ct_eq_32(&fetched_root, &expected_root) {
        return Err(format!(
            "downloaded merkle root mismatch: expected {}, got {}",
            params.merkle_root, fetched.sha256
        ));
    }
    if fetched.bytes_written != params.bytes {
        return Err(format!(
            "downloaded size mismatch: expected {}, got {}",
            params.bytes, fetched.bytes_written
        ));
    }
    if fetched.chunks_verified != expected_pieces {
        return Err(format!(
            "downloaded piece count mismatch: expected {expected_pieces}, got {}",
            fetched.chunks_verified
        ));
    }
    if fetched.chunks_resumed > expected_pieces {
        return Err(format!(
            "downloaded resumed piece count out of range: {} > {expected_pieces}",
            fetched.chunks_resumed
        ));
    }
    Ok(WebseedPullSummary {
        status: "pulled",
        dest_path: params.dest.to_string_lossy().into_owned(),
        merkle_root: fetched.sha256,
        piece_length: params.piece_length,
        bytes_written: fetched.bytes_written,
        chunks_verified: fetched.chunks_verified,
        chunks_resumed: fetched.chunks_resumed,
        redirects_followed: fetched.redirects_followed,
        final_origin: fetched.final_origin,
    })
}

pub(crate) fn verify_from_files_opt(
    snapshot_path: &Path,
    root_path: Option<&Path>,
    state_path: Option<&Path>,
    now_utc: Option<i64>,
    allow_wasi_plugins: bool,
) -> Result<srx_policy::hub::VerifiedHubSnapshot, String> {
    let snap_bytes = read_regular_bounded(snapshot_path, HUB_MAX_SNAPSHOT_BYTES, "snapshot")?;
    let root = load_or_default_root(root_path)?;
    let state = load_client_state(state_path)?;
    let now = now_utc.unwrap_or_else(current_utc_secs);
    verify_static_hub_snapshot(
        &snap_bytes,
        &root,
        &state,
        now,
        HubVerifyOptions { allow_wasi_plugins },
    )
    .map_err(|e| e.to_string())
}

fn print_json<T: Serialize>(value: &T) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: failed to format JSON: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Dispatches offline `srx hub` subcommands.
pub fn cmd_hub(action: HubAction) -> ExitCode {
    match action {
        HubAction::Verify {
            snapshot,
            root,
            state,
            now_utc,
            allow_wasi_plugins,
            json,
        } => {
            let verified = match verify_from_files_opt(
                &snapshot,
                root.as_deref(),
                state.as_deref(),
                now_utc,
                allow_wasi_plugins,
            ) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: hub snapshot rejected: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(ref state_path) = state
                && let Err(err) = write_client_state_atomic(state_path, &verified.next_client_state)
            {
                eprintln!("error: cannot persist hub client state: {err}");
                return ExitCode::FAILURE;
            }
            let classes_set: BTreeSet<&str> = verified
                .manifests
                .values()
                .map(|m| class_label(&m.manifest.class))
                .collect();
            let summary = VerifySummary {
                status: "verified",
                root_version: verified.root.version,
                timestamp_version: verified.timestamp.version,
                snapshot_version: verified.snapshot.version,
                revocation_epoch: verified.revocation.epoch,
                manifest_count: verified.manifests.len(),
                classes: classes_set.into_iter().map(str::to_owned).collect(),
            };
            if json {
                return print_json(&summary);
            }
            println!(
                "hub snapshot verified: root=v{} timestamp=v{} snapshot=v{} revocation=e{} manifests={}",
                summary.root_version,
                summary.timestamp_version,
                summary.snapshot_version,
                summary.revocation_epoch,
                summary.manifest_count
            );
            ExitCode::SUCCESS
        }
        HubAction::List {
            snapshot,
            root,
            tap,
            brand,
            state_dir,
            class,
            now_utc,
            allow_wasi_plugins,
            json,
        } => {
            let tap = match resolve_search_tap(tap.as_deref(), brand.as_deref()) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let filter = match class.as_deref() {
                Some(raw) => match parse_artifact_class(raw) {
                    Ok(c) => Some(c),
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let cached_path =
                match resolve_cached_snapshot_path(snapshot.as_deref(), &tap, state_dir.as_deref())
                {
                    Ok(p) => p,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                };
            let verified = match verify_from_files_opt(
                &cached_path,
                root.as_deref(),
                None,
                now_utc,
                allow_wasi_plugins,
            ) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: hub snapshot rejected: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let rows: Vec<ManifestRow> = verified
                .manifests
                .values()
                .filter(|m| filter.as_ref().is_none_or(|c| &m.manifest.class == c))
                .map(|m| ManifestRow {
                    id: m.manifest.id.clone(),
                    class: class_label(&m.manifest.class).to_owned(),
                    version: m.manifest.version.clone(),
                    license_spdx: m.manifest.license_spdx.clone(),
                    byte_size: m.manifest.byte_size,
                    sha256: m.manifest.sha256.clone(),
                    mirrors: m.manifest.mirrors.iter().map(|l| l.url.clone()).collect(),
                })
                .collect();
            if json {
                return print_json(&rows);
            }
            for row in &rows {
                println!(
                    "{} [{}] v{} {} {}B {}",
                    crate::audit::sanitize_terminal_text(&row.id),
                    row.class,
                    crate::audit::sanitize_terminal_text(&row.version),
                    crate::audit::sanitize_terminal_text(&row.license_spdx),
                    row.byte_size,
                    row.sha256
                );
            }
            ExitCode::SUCCESS
        }
        HubAction::Inspect(args) => {
            let HubInspectArgs {
                id,
                snapshot,
                root,
                tap,
                brand,
                state_dir,
                now_utc,
                allow_wasi_plugins,
                json,
            } = *args;
            if let Err(err) = validate_manifest_id(&id) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            let tap = match resolve_search_tap(tap.as_deref(), brand.as_deref()) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let cached_path =
                match resolve_cached_snapshot_path(snapshot.as_deref(), &tap, state_dir.as_deref())
                {
                    Ok(p) => p,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                };
            let verified = match verify_from_files_opt(
                &cached_path,
                root.as_deref(),
                None,
                now_utc,
                allow_wasi_plugins,
            ) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: hub snapshot rejected: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let Some(entry) = verified.manifests.get(&id) else {
                eprintln!(
                    "error: manifest '{}' not found in tap '{tap}' snapshot v{}",
                    crate::audit::sanitize_terminal_text(&id),
                    verified.snapshot.version
                );
                return ExitCode::FAILURE;
            };
            let m = &entry.manifest;
            let mirrors: Vec<String> = m.mirrors.iter().map(|l| l.url.clone()).collect();
            let coordinate = format!("{tap}/{}@{}", m.id, m.version);
            let install_command = format!("srx plugin add {coordinate}");
            let dest_name = derive_pull_dest_filename(&m.id, &mirrors);
            let pull_command = format_pull_command(&tap, &m.id, &dest_name);
            let summary = InspectSummary {
                status: "ok",
                tap,
                coordinate,
                id: m.id.clone(),
                class: class_label(&m.class).to_owned(),
                version: m.version.clone(),
                license_spdx: m.license_spdx.clone(),
                trust_tier: "signed_manifest",
                byte_size: m.byte_size,
                sha256: m.sha256.clone(),
                root_version: verified.root.version,
                timestamp_version: verified.timestamp.version,
                snapshot_version: verified.snapshot.version,
                revocation_epoch: verified.revocation.epoch,
                mirrors,
                install_command,
                pull_command,
            };
            if json {
                return print_json(&summary);
            }
            println!(
                "coordinate: {}",
                crate::audit::sanitize_terminal_text(&summary.coordinate)
            );
            println!("id: {}", crate::audit::sanitize_terminal_text(&summary.id));
            println!("class: {}", summary.class);
            println!(
                "version: {}",
                crate::audit::sanitize_terminal_text(&summary.version)
            );
            println!(
                "license_spdx: {}",
                crate::audit::sanitize_terminal_text(&summary.license_spdx)
            );
            println!("trust_tier: {}", summary.trust_tier);
            println!("byte_size: {}", summary.byte_size);
            println!("sha256: {}", summary.sha256);
            println!(
                "snapshot: root=v{} timestamp=v{} snapshot=v{} revocation=e{}",
                summary.root_version,
                summary.timestamp_version,
                summary.snapshot_version,
                summary.revocation_epoch
            );
            for mirror in &summary.mirrors {
                println!("mirror: {}", crate::audit::sanitize_terminal_text(mirror));
            }
            println!(
                "install: {}",
                crate::audit::sanitize_terminal_text(&summary.install_command)
            );
            println!(
                "pull: {}",
                crate::audit::sanitize_terminal_text(&summary.pull_command)
            );
            ExitCode::SUCCESS
        }
        HubAction::Search(args) => {
            let HubSearchArgs {
                snapshot,
                root,
                query,
                class,
                tap,
                brand,
                shard,
                include_tombstone,
                state_dir,
                via_daemon,
                limit,
                now_utc,
                allow_wasi_plugins,
                json,
            } = *args;
            let tap = match resolve_search_tap(tap.as_deref(), brand.as_deref()) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(err) = validate_search_query(&query) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            if limit == 0 || limit > HUB_MAX_DISPLAY_SHARD_ROWS {
                eprintln!("error: limit must be 1..={HUB_MAX_DISPLAY_SHARD_ROWS}");
                return ExitCode::FAILURE;
            }
            let filter = match class.as_deref() {
                Some(raw) => match parse_artifact_class(raw) {
                    Ok(c) => Some(c),
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            if via_daemon {
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let req = srx_proto::MarketSearchReq {
                    query,
                    class,
                    facet: None,
                    tap: Some(tap),
                    shard_id: shard,
                    limit: u16::try_from(limit).ok(),
                    include_tombstone,
                };
                let resp: srx_proto::MarketSearchResp = match crate::client::rpc_call(
                    &dir,
                    srx_proto::SocketPlane::Client,
                    srx_proto::rpc_kind::MARKET_SEARCH,
                    &req,
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        eprintln!("error: marketplace daemon search failed: {err}");
                        return ExitCode::FAILURE;
                    }
                };
                if json {
                    return print_json(&resp);
                }
                for row in &resp.rows {
                    let install = row
                        .install_command
                        .as_deref()
                        .map(crate::audit::sanitize_terminal_text)
                        .unwrap_or_else(|| "(install disabled)".to_owned());
                    println!(
                        "{} [{}] {} {} {} -> {}",
                        crate::audit::sanitize_terminal_text(&row.coordinate),
                        crate::audit::sanitize_terminal_text(&row.class),
                        crate::audit::sanitize_terminal_text(&row.trust_tier),
                        crate::audit::sanitize_terminal_text(&row.status),
                        crate::audit::sanitize_terminal_text(&row.license_spdx),
                        install
                    );
                }
                return ExitCode::SUCCESS;
            }
            let cached_path =
                match resolve_cached_snapshot_path(snapshot.as_deref(), &tap, state_dir.as_deref())
                {
                    Ok(p) => p,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                };
            let verified = match verify_from_files_opt(
                &cached_path,
                root.as_deref(),
                None,
                now_utc,
                allow_wasi_plugins,
            ) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: hub snapshot rejected: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let rows = search_verified_manifests(&verified, &query, filter.as_ref(), &tap, limit);
            if json {
                return print_json(&rows);
            }
            for row in &rows {
                println!(
                    "{} [{}] {} {} -> {}",
                    crate::audit::sanitize_terminal_text(&row.coordinate),
                    row.class,
                    crate::audit::sanitize_terminal_text(&row.license_spdx),
                    row.trust_tier,
                    crate::audit::sanitize_terminal_text(&row.install_command)
                );
            }
            ExitCode::SUCCESS
        }
        HubAction::Shards { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(crate::default_state_dir);
            let resp: srx_proto::MarketShardListResp = match crate::client::rpc_call_empty(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::rpc_kind::MARKET_SHARD_LIST,
            ) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("error: marketplace shard list failed: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if json {
                return print_json(&resp);
            }
            println!(
                "Snapshot v{} | CRL epoch {} | Shards: {}",
                resp.snapshot_version,
                resp.revocation_epoch,
                resp.shards.len()
            );
            for s in &resp.shards {
                println!(
                    "  {} facet={} page={} rows={} gzip={}B sha256={}",
                    crate::audit::sanitize_terminal_text(&s.shard_id),
                    crate::audit::sanitize_terminal_text(&s.facet),
                    s.page,
                    s.row_count,
                    s.gzip_bytes,
                    crate::audit::sanitize_terminal_text(&s.sha256)
                );
            }
            ExitCode::SUCCESS
        }
        HubAction::PinCheck {
            url,
            commit,
            sha256,
            bytes,
            license,
            org_mdm,
            json,
        } => {
            let req = UserPinnedWeightRequest {
                mirror_url: url,
                commit_oid: commit,
                expected_sha256: sha256,
                expected_bytes: bytes,
                license_spdx: license,
            };
            match authorize_user_pinned_weight(HubArtifactClass::ModelWeight, &req, org_mdm) {
                Ok(_tier) => {
                    let summary = PinCheckSummary {
                        status: "allowed",
                        trust_tier: "user_pinned",
                        policy_trust_rank: "RepoUnverified",
                        mirror_url: req.mirror_url,
                        commit_oid: req.commit_oid,
                        sha256: req.expected_sha256,
                    };
                    if json {
                        return print_json(&summary);
                    }
                    println!(
                        "user_pinned allowed (policy_trust_rank=RepoUnverified): {}@{}",
                        summary.mirror_url, summary.commit_oid
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: user_pinned rejected: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        HubAction::Sync(args) => {
            let HubSyncArgs {
                url,
                brand,
                root,
                dest,
                state_dir,
                state,
                egress_tier,
                allow_lan_rfc1918,
                pqc_strict_tls,
                redirect_hosts,
                auth_bearer_env,
                proxy_bin,
                now_utc,
                allow_wasi_plugins,
                json,
            } = *args;
            match resolve_sync_brands(
                url.as_deref(),
                brand.as_deref(),
                dest.as_deref(),
                state.as_deref(),
            ) {
                Ok(Some(brands)) => {
                    let sd = state_dir.unwrap_or_else(crate::default_state_dir);
                    let mut summaries = Vec::with_capacity(brands.len());
                    for b in brands {
                        let tap = b.default_tap_id();
                        let tap_dir = match ensure_hub_cache_dir(&sd, tap) {
                            Ok(dir) => dir,
                            Err(err) => {
                                eprintln!("error: {err}");
                                return ExitCode::FAILURE;
                            }
                        };
                        let tap_dest = tap_dir.join("snapshot.json");
                        let tap_state = tap_dir.join("client-state.json");
                        let tap_url = b.default_snapshot_url();
                        let params = SyncParams {
                            url: tap_url,
                            root: root.as_deref(),
                            dest: &tap_dest,
                            state: Some(&tap_state),
                            egress_tier: &egress_tier,
                            allow_lan_rfc1918,
                            pqc_strict_tls,
                            redirect_hosts: &redirect_hosts,
                            auth_bearer_env: auth_bearer_env.as_deref(),
                            now_utc,
                            allow_wasi_plugins,
                        };
                        match run_hub_sync_with(&params, |spec| {
                            invoke_srx_proxy_hub_fetch(proxy_bin.as_deref(), &tap_dir, spec)
                        }) {
                            Ok(summary) => summaries.push((tap, summary)),
                            Err(err) => {
                                eprintln!("error: sync [{tap}] failed: {err}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    if json {
                        let json_rows: Vec<&SyncSummary> =
                            summaries.iter().map(|(_, s)| s).collect();
                        return print_json(&json_rows);
                    }
                    for (tap, summary) in summaries {
                        println!(
                            "hub snapshot synced [tap={tap}]: dest={} root=v{} timestamp=v{} snapshot=v{} revocation=e{} manifests={} bytes={}",
                            crate::audit::sanitize_terminal_text(&summary.dest_path),
                            summary.root_version,
                            summary.timestamp_version,
                            summary.snapshot_version,
                            summary.revocation_epoch,
                            summary.manifest_count,
                            summary.bytes_written
                        );
                    }
                    return ExitCode::SUCCESS;
                }
                Ok(None) => {}
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            }
            let url = match resolve_sync_url(url.as_deref(), brand.as_deref()) {
                Ok(u) => u,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let dest = match dest {
                Some(p) => p,
                None => {
                    let tap = match brand.as_deref() {
                        Some(raw) => match TrinityHubBrand::parse(raw) {
                            Ok(b) => b.default_tap_id(),
                            Err(err) => {
                                eprintln!("error: {err}");
                                return ExitCode::FAILURE;
                            }
                        },
                        None => HUB_DEFAULT_TAP_ID,
                    };
                    let sd = state_dir.unwrap_or_else(crate::default_state_dir);
                    match ensure_hub_cache_dir(&sd, tap) {
                        Ok(dir) => dir.join("snapshot.json"),
                        Err(err) => {
                            eprintln!("error: {err}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            };
            let params = SyncParams {
                url: &url,
                root: root.as_deref(),
                dest: &dest,
                state: state.as_deref(),
                egress_tier: &egress_tier,
                allow_lan_rfc1918,
                pqc_strict_tls,
                redirect_hosts: &redirect_hosts,
                auth_bearer_env: auth_bearer_env.as_deref(),
                now_utc,
                allow_wasi_plugins,
            };
            let spec_dir = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            match run_hub_sync_with(&params, |spec| {
                invoke_srx_proxy_hub_fetch(proxy_bin.as_deref(), spec_dir, spec)
            }) {
                Ok(summary) => {
                    if json {
                        return print_json(&summary);
                    }
                    println!(
                        "hub snapshot synced: dest={} root=v{} timestamp=v{} snapshot=v{} revocation=e{} manifests={} bytes={}",
                        crate::audit::sanitize_terminal_text(&summary.dest_path),
                        summary.root_version,
                        summary.timestamp_version,
                        summary.snapshot_version,
                        summary.revocation_epoch,
                        summary.manifest_count,
                        summary.bytes_written
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        HubAction::Pull(args) => {
            let HubPullArgs {
                snapshot,
                root,
                tap,
                brand,
                state_dir,
                id,
                dest,
                provenance_out,
                mirror_index,
                egress_tier,
                allow_lan_rfc1918,
                pqc_strict_tls,
                redirect_hosts,
                auth_bearer_env,
                proxy_bin,
                now_utc,
                allow_wasi_plugins,
                json,
            } = *args;
            let tap = match resolve_search_tap(tap.as_deref(), brand.as_deref()) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let cached_path =
                match resolve_cached_snapshot_path(snapshot.as_deref(), &tap, state_dir.as_deref())
                {
                    Ok(p) => p,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                };
            let params = PullParams {
                snapshot: &cached_path,
                root: root.as_deref(),
                id: &id,
                dest: &dest,
                provenance_out: provenance_out.as_deref(),
                mirror_index,
                egress_tier: &egress_tier,
                allow_lan_rfc1918,
                pqc_strict_tls,
                redirect_hosts: &redirect_hosts,
                auth_bearer_env: auth_bearer_env.as_deref(),
                now_utc,
                allow_wasi_plugins,
            };
            let spec_dir = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            match run_hub_pull_with(&params, |spec| {
                invoke_srx_proxy_hub_fetch(proxy_bin.as_deref(), spec_dir, spec)
            }) {
                Ok(summary) => {
                    if json {
                        return print_json(&summary);
                    }
                    println!(
                        "hub artifact pulled: id={} class={} dest={} bytes={} sha256={}",
                        crate::audit::sanitize_terminal_text(&summary.id),
                        summary.class,
                        crate::audit::sanitize_terminal_text(&summary.dest_path),
                        summary.bytes_written,
                        summary.sha256
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        HubAction::PinPull {
            url,
            commit,
            sha256,
            bytes,
            license,
            dest,
            provenance_out,
            org_mdm,
            egress_tier,
            allow_lan_rfc1918,
            pqc_strict_tls,
            redirect_hosts,
            auth_bearer_env,
            proxy_bin,
            now_utc,
            json,
        } => {
            let params = PinPullParams {
                url: &url,
                commit: &commit,
                sha256: &sha256,
                bytes,
                license: &license,
                dest: &dest,
                provenance_out: provenance_out.as_deref(),
                org_mdm,
                egress_tier: &egress_tier,
                allow_lan_rfc1918,
                pqc_strict_tls,
                redirect_hosts: &redirect_hosts,
                auth_bearer_env: auth_bearer_env.as_deref(),
                now_utc,
            };
            let spec_dir = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            match run_hub_pin_pull_with(&params, |spec| {
                invoke_srx_proxy_hub_fetch(proxy_bin.as_deref(), spec_dir, spec)
            }) {
                Ok(summary) => {
                    if json {
                        return print_json(&summary);
                    }
                    println!(
                        "user_pinned weight pulled (policy_trust_rank=RepoUnverified): dest={} bytes={} sha256={}",
                        crate::audit::sanitize_terminal_text(&summary.dest_path),
                        summary.bytes_written,
                        summary.sha256
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        HubAction::WebseedPull(args) => {
            let HubWebseedPullArgs {
                url,
                bytes,
                piece_length,
                piece_hashes,
                merkle_root,
                dest,
                egress_tier,
                allow_lan_rfc1918,
                pqc_strict_tls,
                redirect_hosts,
                auth_bearer_env,
                proxy_bin,
                json,
            } = *args;
            let params = WebseedPullParams {
                url: &url,
                bytes,
                piece_length,
                piece_hashes: &piece_hashes,
                merkle_root: &merkle_root,
                dest: &dest,
                egress_tier: &egress_tier,
                allow_lan_rfc1918,
                pqc_strict_tls,
                redirect_hosts: &redirect_hosts,
                auth_bearer_env: auth_bearer_env.as_deref(),
            };
            let spec_dir = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            match run_hub_webseed_pull_with(&params, |spec| {
                invoke_srx_proxy_hub_fetch(proxy_bin.as_deref(), spec_dir, spec)
            }) {
                Ok(summary) => {
                    if json {
                        return print_json(&summary);
                    }
                    println!(
                        "webseed artifact pulled: dest={} bytes={} pieces={} merkle_root={}",
                        crate::audit::sanitize_terminal_text(&summary.dest_path),
                        summary.bytes_written,
                        summary.chunks_verified,
                        summary.merkle_root
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        HubAction::Status(args) => {
            let HubStatusArgs {
                brand,
                tap,
                root,
                state_dir,
                now_utc,
                allow_wasi_plugins,
                json,
            } = *args;
            let targets = match resolve_status_targets(brand.as_deref(), tap.as_deref()) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let sd = state_dir.unwrap_or_else(crate::default_state_dir);
            let mut rows = Vec::with_capacity(targets.len());
            let mut cached_taps = 0usize;
            let mut missing_taps = 0usize;
            let mut invalid_taps = 0usize;
            let mut total_manifests = 0usize;
            for (tap_id, brand_slug) in targets {
                let row = inspect_cached_tap_status(
                    &sd,
                    &tap_id,
                    brand_slug,
                    root.as_deref(),
                    now_utc,
                    allow_wasi_plugins,
                );
                match row.state {
                    "cached" => {
                        cached_taps += 1;
                        total_manifests += row.manifest_count;
                    }
                    "missing" => missing_taps += 1,
                    _ => invalid_taps += 1,
                }
                rows.push(row);
            }
            let summary = HubStatusSummary {
                status: if invalid_taps == 0 { "ok" } else { "degraded" },
                state_dir: sd.to_string_lossy().into_owned(),
                cached_taps,
                missing_taps,
                invalid_taps,
                total_manifests,
                taps: rows,
            };
            if json {
                let _ = print_json(&summary);
                return if summary.invalid_taps == 0 {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                };
            }
            println!(
                "hub cache status: {} (cached={} missing={} invalid={} manifests={})",
                summary.status,
                summary.cached_taps,
                summary.missing_taps,
                summary.invalid_taps,
                summary.total_manifests
            );
            for row in &summary.taps {
                match row.state {
                    "cached" => println!(
                        "  [cached] tap={} root=v{} snapshot=v{} revocation=e{} manifests={} client_state={} path={}",
                        crate::audit::sanitize_terminal_text(&row.tap),
                        row.root_version.unwrap_or(0),
                        row.snapshot_version.unwrap_or(0),
                        row.revocation_epoch.unwrap_or(0),
                        row.manifest_count,
                        if row.has_client_state { "yes" } else { "no" },
                        crate::audit::sanitize_terminal_text(&row.snapshot_path)
                    ),
                    "missing" => println!(
                        "  [missing] tap={} path={} sync=`{}`",
                        crate::audit::sanitize_terminal_text(&row.tap),
                        crate::audit::sanitize_terminal_text(&row.snapshot_path),
                        crate::audit::sanitize_terminal_text(&row.sync_command)
                    ),
                    _ => println!(
                        "  [invalid] tap={} path={} error={}",
                        crate::audit::sanitize_terminal_text(&row.tap),
                        crate::audit::sanitize_terminal_text(&row.snapshot_path),
                        crate::audit::sanitize_terminal_text(
                            row.error.as_deref().unwrap_or("unknown error")
                        )
                    ),
                }
            }
            if summary.invalid_taps == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        HubAction::Diff(args) => {
            let HubDiffArgs {
                old_snapshot,
                tap,
                brand,
                state_dir,
                new_snapshot,
                root,
                now_utc,
                allow_wasi_plugins,
                allow_rollback,
                json,
            } = *args;
            if old_snapshot.is_some() && (tap.is_some() || brand.is_some()) {
                eprintln!("error: pass either --old-snapshot or --tap/--brand, not both");
                return ExitCode::FAILURE;
            }
            let tap = match resolve_search_tap(tap.as_deref(), brand.as_deref()) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let old_path = match resolve_cached_snapshot_path(
                old_snapshot.as_deref(),
                &tap,
                state_dir.as_deref(),
            ) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let old_verified = match verify_from_files_opt(
                &old_path,
                root.as_deref(),
                None,
                now_utc,
                allow_wasi_plugins,
            ) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: old snapshot rejected: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let new_verified = match verify_from_files_opt(
                &new_snapshot,
                root.as_deref(),
                None,
                now_utc,
                allow_wasi_plugins,
            ) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: new snapshot rejected: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let diff = match diff_verified_snapshots(&old_verified, &new_verified, allow_rollback) {
                Ok(d) => d,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if json {
                return print_json(&diff);
            }
            println!(
                "hub snapshot diff: snapshot=v{}->v{} revocation=e{}->e{} added={} removed={} updated={} revoked_keys=+{} revoked_manifests=+{}{}",
                diff.old_snapshot_version,
                diff.new_snapshot_version,
                diff.old_revocation_epoch,
                diff.new_revocation_epoch,
                diff.added.len(),
                diff.removed.len(),
                diff.updated.len(),
                diff.revoked_keys_added.len(),
                diff.revoked_manifests_added.len(),
                if diff.rollback_detected {
                    " [ROLLBACK]"
                } else {
                    ""
                }
            );
            for item in &diff.added {
                println!(
                    "+ {} [{}] v{} {}",
                    crate::audit::sanitize_terminal_text(&item.id),
                    item.class,
                    crate::audit::sanitize_terminal_text(&item.version),
                    item.sha256
                );
            }
            for item in &diff.removed {
                println!(
                    "- {} [{}] v{} {}",
                    crate::audit::sanitize_terminal_text(&item.id),
                    item.class,
                    crate::audit::sanitize_terminal_text(&item.version),
                    item.sha256
                );
            }
            for item in &diff.updated {
                println!(
                    "~ {} [{}] v{}->v{} {}->{}",
                    crate::audit::sanitize_terminal_text(&item.id),
                    item.class,
                    crate::audit::sanitize_terminal_text(&item.old_version),
                    crate::audit::sanitize_terminal_text(&item.new_version),
                    item.old_sha256,
                    item.new_sha256
                );
            }
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn hub_cli_parses_classes_and_enforces_pin_check_guards() {
        assert_eq!(
            parse_artifact_class("model_weight").ok(),
            Some(HubArtifactClass::ModelWeight)
        );
        assert_eq!(
            parse_artifact_class("cedar_policy_pack").ok(),
            Some(HubArtifactClass::CedarPolicyPack)
        );
        assert!(parse_artifact_class("unknown").is_err());

        let ok = cmd_hub(HubAction::PinCheck {
            url: "https://huggingface.co/org/repo/resolve/aaaa/model.gguf".to_owned(),
            commit: "a".repeat(40),
            sha256: "b".repeat(64),
            bytes: 4096,
            license: "Apache-2.0".to_owned(),
            org_mdm: false,
            json: true,
        });
        assert_eq!(ok, ExitCode::SUCCESS);

        let mdm = cmd_hub(HubAction::PinCheck {
            url: "https://huggingface.co/org/repo/resolve/aaaa/model.gguf".to_owned(),
            commit: "a".repeat(40),
            sha256: "b".repeat(64),
            bytes: 4096,
            license: "Apache-2.0".to_owned(),
            org_mdm: true,
            json: false,
        });
        assert_eq!(mdm, ExitCode::FAILURE);

        let floating = cmd_hub(HubAction::PinCheck {
            url: "https://huggingface.co/org/repo/resolve/main/model.gguf".to_owned(),
            commit: "main".to_owned(),
            sha256: "b".repeat(64),
            bytes: 4096,
            license: "MIT".to_owned(),
            org_mdm: false,
            json: false,
        });
        assert_eq!(floating, ExitCode::FAILURE);
    }

    #[test]
    fn hub_cli_state_roundtrip_and_bounded_reads() {
        let tmp = std::env::temp_dir().join(format!("srx-hub-cli-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let state_path = tmp.join("state.json");
        assert_eq!(
            load_client_state(Some(&state_path)).unwrap_or_else(|e| panic!("default state: {e}")),
            TufClientState::default()
        );
        let mut st = TufClientState {
            root_version: 2,
            timestamp_version: 9,
            snapshot_version: 5,
            revocation_epoch: 3,
            targets_versions: Default::default(),
        };
        st.targets_versions.insert(HubArtifactClass::ModelWeight, 4);
        write_client_state_atomic(&state_path, &st).unwrap_or_else(|e| panic!("write state: {e}"));
        assert_eq!(
            load_client_state(Some(&state_path)).unwrap_or_else(|e| panic!("reload state: {e}")),
            st
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&state_path)
                .unwrap_or_else(|e| panic!("stat: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let big = tmp.join("big.json");
        std::fs::write(&big, vec![b'x'; 1024]).unwrap_or_else(|e| panic!("write big: {e}"));
        assert!(read_regular_bounded(&big, 512, "big").is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn hub_search_ranks_results_emits_plugin_add_and_rejects_bad_inputs() {
        use ed25519_dalek::SigningKey;
        use srx_policy::hub::{
            HubSnapshotSigningKeys, HubSnapshotVersions, build_signed_hub_snapshot, mirror_locator,
            sha256_hex_lower,
        };
        use srx_proto::{
            HUB_SNAPSHOT_SCHEMA_VERSION, HubManifest, TufRevocationMetadata, TufRoleDelegation,
        };
        use std::collections::BTreeMap;

        let key_hex = |sk: &SigningKey| -> String {
            sk.verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let root_sk = SigningKey::from_bytes(&[1u8; 32]);
        let ts_sk = SigningKey::from_bytes(&[2u8; 32]);
        let snap_sk = SigningKey::from_bytes(&[3u8; 32]);
        let rev_sk = SigningKey::from_bytes(&[4u8; 32]);
        let skill_sk = SigningKey::from_bytes(&[5u8; 32]);
        let theme_sk = SigningKey::from_bytes(&[6u8; 32]);

        let mut keys = BTreeMap::new();
        keys.insert("r".to_owned(), key_hex(&root_sk));
        keys.insert("t".to_owned(), key_hex(&ts_sk));
        keys.insert("s".to_owned(), key_hex(&snap_sk));
        keys.insert("v".to_owned(), key_hex(&rev_sk));
        keys.insert("sk".to_owned(), key_hex(&skill_sk));
        keys.insert("th".to_owned(), key_hex(&theme_sk));
        let mut targets = BTreeMap::new();
        targets.insert(
            HubArtifactClass::Skill,
            TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["sk".to_owned()],
            },
        );
        targets.insert(
            HubArtifactClass::Theme,
            TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["th".to_owned()],
            },
        );
        let root = TufRootMetadata {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            version: 1,
            expires_utc_secs: 2_000_000_000,
            keys,
            root: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["r".to_owned()],
            },
            timestamp: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["t".to_owned()],
            },
            snapshot: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["s".to_owned()],
            },
            revocation: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["v".to_owned()],
            },
            targets,
        };
        let rev = TufRevocationMetadata {
            epoch: 1,
            expires_utc_secs: 2_000_000_000,
            revoked_key_ids: vec![],
            revoked_manifest_sha256s: vec![],
        };
        let m1 = HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "skills/lint".to_owned(),
            class: HubArtifactClass::Skill,
            version: "1.2.0".to_owned(),
            license_spdx: "MIT".to_owned(),
            sha256: sha256_hex_lower(b"lint"),
            byte_size: 128,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![mirror_locator(
                "https://hub.sharbh.dev/skills/lint.tar",
                None,
                "r2",
            )],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        };
        let m2 = HubManifest {
            id: "skills/lint-extra".to_owned(),
            version: "0.3.0".to_owned(),
            sha256: sha256_hex_lower(b"lint-extra"),
            mirrors: vec![mirror_locator(
                "https://hub.sharbh.dev/skills/lint-extra.tar",
                None,
                "r2",
            )],
            ..m1.clone()
        };
        let m3 = HubManifest {
            id: "themes/aranya".to_owned(),
            class: HubArtifactClass::Theme,
            version: "2.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(b"aranya"),
            mirrors: vec![mirror_locator(
                "https://hub.sharbh.dev/themes/aranya.toml",
                None,
                "r2",
            )],
            ..m1.clone()
        };
        let mut target_keys = BTreeMap::new();
        target_keys.insert(HubArtifactClass::Skill, vec![("sk", &skill_sk)]);
        target_keys.insert(HubArtifactClass::Theme, vec![("th", &theme_sk)]);
        let mut tvers = BTreeMap::new();
        tvers.insert(HubArtifactClass::Skill, 1);
        tvers.insert(HubArtifactClass::Theme, 1);
        let snap = build_signed_hub_snapshot(
            &root,
            &rev,
            &[m1, m2, m3],
            &HubSnapshotVersions {
                generated_utc_secs: 1_800_000_000,
                expires_utc_secs: 2_000_000_000,
                timestamp_version: 1,
                snapshot_version: 1,
                targets_versions: tvers,
            },
            &HubSnapshotSigningKeys {
                root: vec![("r", &root_sk)],
                timestamp: vec![("t", &ts_sk)],
                snapshot: vec![("s", &snap_sk)],
                revocation: vec![("v", &rev_sk)],
                targets: target_keys,
            },
        )
        .unwrap_or_else(|e| panic!("build snap: {e}"));

        let snap_bytes = serde_json::to_vec(&snap).unwrap_or_else(|e| panic!("snap json: {e}"));
        let verified = verify_static_hub_snapshot(
            &snap_bytes,
            &root,
            &TufClientState::default(),
            1_900_000_000,
            HubVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("verify snap: {e}"));

        let rows = search_verified_manifests(&verified, "skills/lint", None, "hub", 10);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].id, "skills/lint");
        assert_eq!(
            rows[0].install_command,
            "srx plugin add hub/skills/lint@1.2.0"
        );
        assert_eq!(rows[1].id, "skills/lint-extra");

        let limited =
            search_verified_manifests(&verified, "", Some(&HubArtifactClass::Theme), "hub", 1);
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].id, "themes/aranya");

        let tmp = std::env::temp_dir().join(format!("srx-hub-search-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let snap_path = tmp.join("snap.json");
        let root_path = tmp.join("root.json");
        std::fs::write(&snap_path, &snap_bytes).unwrap_or_else(|e| panic!("write snap: {e}"));
        std::fs::write(
            &root_path,
            serde_json::to_vec(&root).unwrap_or_else(|e| panic!("root json: {e}")),
        )
        .unwrap_or_else(|e| panic!("write root: {e}"));

        assert_eq!(
            cmd_hub(HubAction::Search(Box::new(HubSearchArgs {
                snapshot: Some(snap_path.clone()),
                root: Some(root_path.clone()),
                query: "lint".to_owned(),
                class: Some("skill".to_owned()),
                tap: Some("hub".to_owned()),
                brand: None,
                shard: None,
                include_tombstone: false,
                state_dir: None,
                via_daemon: false,
                limit: 10,
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: true,
            }))),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_hub(HubAction::Search(Box::new(HubSearchArgs {
                snapshot: Some(snap_path.clone()),
                root: Some(root_path.clone()),
                query: "lint".to_owned(),
                class: None,
                tap: Some("../evil".to_owned()),
                brand: None,
                shard: None,
                include_tombstone: false,
                state_dir: None,
                via_daemon: false,
                limit: 10,
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: false,
            }))),
            ExitCode::FAILURE
        );
        assert_eq!(
            cmd_hub(HubAction::Search(Box::new(HubSearchArgs {
                snapshot: Some(snap_path),
                root: Some(root_path),
                query: "lint\u{202e}".to_owned(),
                class: None,
                tap: Some("hub".to_owned()),
                brand: None,
                shard: None,
                include_tombstone: false,
                state_dir: None,
                via_daemon: false,
                limit: 10,
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: false,
            }))),
            ExitCode::FAILURE
        );
        assert_eq!(
            cmd_hub(HubAction::Search(Box::new(HubSearchArgs {
                snapshot: None,
                root: None,
                query: String::new(),
                class: None,
                tap: Some("hub".to_owned()),
                brand: None,
                shard: None,
                include_tombstone: false,
                state_dir: Some(tmp.join("empty-state")),
                via_daemon: false,
                limit: 10,
                now_utc: None,
                allow_wasi_plugins: false,
                json: false,
            }))),
            ExitCode::FAILURE
        );
        // Zero-flag cached lookup works for both default tap ("hub") and per-tap brand ("shulni").
        let cache_state = tmp.join("cached-state");
        let raw_snap =
            std::fs::read(tmp.join("snap.json")).unwrap_or_else(|e| panic!("read snap: {e}"));
        let hub_cached = persist_verified_hub_snapshot(&cache_state, "hub", &raw_snap)
            .unwrap_or_else(|e| panic!("persist hub cache: {e}"));
        assert_eq!(hub_cached, cache_state.join("hub").join("snapshot.json"));
        let shulni_cached = persist_verified_hub_snapshot(&cache_state, "shulni", &raw_snap)
            .unwrap_or_else(|e| panic!("persist shulni cache: {e}"));
        assert_eq!(
            shulni_cached,
            cache_state
                .join("hub")
                .join("taps")
                .join("shulni")
                .join("snapshot.json")
        );
        assert_eq!(
            cmd_hub(HubAction::Search(Box::new(HubSearchArgs {
                snapshot: None,
                root: Some(tmp.join("root.json")),
                query: "lint".to_owned(),
                class: None,
                tap: None,
                brand: None,
                shard: None,
                include_tombstone: false,
                state_dir: Some(cache_state.clone()),
                via_daemon: false,
                limit: 10,
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: true,
            }))),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_hub(HubAction::Search(Box::new(HubSearchArgs {
                snapshot: None,
                root: Some(tmp.join("root.json")),
                query: "lint".to_owned(),
                class: None,
                tap: None,
                brand: Some("shulni".to_owned()),
                shard: None,
                include_tombstone: false,
                state_dir: Some(cache_state.clone()),
                via_daemon: false,
                limit: 10,
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: true,
            }))),
            ExitCode::SUCCESS
        );
        let missing_dir = tmp.join("no-srxd-here");
        assert_eq!(
            cmd_hub(HubAction::Search(Box::new(HubSearchArgs {
                snapshot: None,
                root: None,
                query: "lint".to_owned(),
                class: None,
                tap: Some("hub".to_owned()),
                brand: None,
                shard: None,
                include_tombstone: false,
                state_dir: Some(missing_dir.clone()),
                via_daemon: true,
                limit: 10,
                now_utc: None,
                allow_wasi_plugins: false,
                json: false,
            }))),
            ExitCode::FAILURE
        );
        assert_eq!(
            cmd_hub(HubAction::List {
                snapshot: None,
                root: Some(tmp.join("root.json")),
                tap: None,
                brand: Some("shulni".to_owned()),
                state_dir: Some(cache_state.clone()),
                class: Some("skill".to_owned()),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: true,
            }),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_hub(HubAction::Inspect(Box::new(HubInspectArgs {
                id: "skills/lint".to_owned(),
                snapshot: None,
                root: Some(tmp.join("root.json")),
                tap: None,
                brand: Some("shulni".to_owned()),
                state_dir: Some(cache_state.clone()),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: false,
            }))),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_hub(HubAction::Inspect(Box::new(HubInspectArgs {
                id: "skills/lint".to_owned(),
                snapshot: None,
                root: Some(tmp.join("root.json")),
                tap: None,
                brand: Some("shulni".to_owned()),
                state_dir: Some(cache_state.clone()),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: true,
            }))),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_hub(HubAction::Inspect(Box::new(HubInspectArgs {
                id: "skills/missing".to_owned(),
                snapshot: None,
                root: Some(tmp.join("root.json")),
                tap: None,
                brand: Some("shulni".to_owned()),
                state_dir: Some(cache_state.clone()),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: false,
            }))),
            ExitCode::FAILURE
        );
        assert_eq!(
            cmd_hub(HubAction::Inspect(Box::new(HubInspectArgs {
                id: "skills/lint".to_owned(),
                snapshot: None,
                root: Some(tmp.join("root.json")),
                tap: Some("hub".to_owned()),
                brand: Some("shulni".to_owned()),
                state_dir: Some(cache_state.clone()),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: false,
            }))),
            ExitCode::FAILURE
        );
        assert!(resolve_cached_snapshot_path(None, "prangri", Some(&cache_state)).is_err());
        let explicit = resolve_cached_snapshot_path(
            Some(&tmp.join("snap.json")),
            "shulni",
            Some(&cache_state),
        )
        .unwrap_or_else(|e| panic!("explicit snapshot path: {e}"));
        assert_eq!(explicit, tmp.join("snap.json"));
        let hub_resolved = resolve_cached_snapshot_path(None, "hub", Some(&cache_state))
            .unwrap_or_else(|e| panic!("hub cached path: {e}"));
        assert_eq!(hub_resolved, cache_state.join("hub").join("snapshot.json"));
        #[cfg(unix)]
        {
            let sym_state = tmp.join("symlink-state");
            let sym_dir = sym_state.join("hub").join("taps").join("prangri");
            std::fs::create_dir_all(&sym_dir).unwrap_or_else(|e| panic!("mkdir sym_dir: {e}"));
            let sym_snap = sym_dir.join("snapshot.json");
            std::os::unix::fs::symlink(tmp.join("snap.json"), &sym_snap)
                .unwrap_or_else(|e| panic!("symlink snap: {e}"));
            assert!(matches!(
                resolve_cached_snapshot_path(None, "prangri", Some(&sym_state)),
                Err(ref err) if err.contains("non-symlink")
            ));
        }
        assert_eq!(
            format_pull_command("shulni", "skills/lint", "lint.md"),
            "srx hub pull --brand shulni --id skills/lint --dest ./lint.md --egress-tier internet_relay"
        );
        assert_eq!(
            format_pull_command("custom", "skills/lint", "lint.md"),
            "srx hub pull --tap custom --id skills/lint --dest ./lint.md --egress-tier internet_relay"
        );
        let default_targets = resolve_status_targets(None, None)
            .unwrap_or_else(|e| panic!("default status targets: {e}"));
        assert_eq!(default_targets.len(), 3);
        let all_targets = resolve_status_targets(Some("all"), None)
            .unwrap_or_else(|e| panic!("all status targets: {e}"));
        assert_eq!(all_targets, default_targets);
        assert!(resolve_status_targets(Some("shulni"), Some("hub")).is_err());
        assert!(resolve_status_targets(None, Some("../evil")).is_err());
        let status_state = tmp.join("status-state");
        let _ = persist_verified_hub_snapshot(&status_state, "shulni", &raw_snap)
            .unwrap_or_else(|e| panic!("persist shulni status snap: {e}"));
        assert_eq!(
            cmd_hub(HubAction::Status(Box::new(HubStatusArgs {
                brand: None,
                tap: None,
                root: Some(tmp.join("root.json")),
                state_dir: Some(status_state.clone()),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: true,
            }))),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_hub(HubAction::Status(Box::new(HubStatusArgs {
                brand: Some("shulni".to_owned()),
                tap: None,
                root: Some(tmp.join("root.json")),
                state_dir: Some(status_state.clone()),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: false,
            }))),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_hub(HubAction::Diff(Box::new(HubDiffArgs {
                old_snapshot: None,
                tap: None,
                brand: Some("shulni".to_owned()),
                state_dir: Some(status_state.clone()),
                new_snapshot: tmp.join("snap.json"),
                root: Some(tmp.join("root.json")),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                allow_rollback: false,
                json: true,
            }))),
            ExitCode::SUCCESS
        );
        // Reject conflicting --old-snapshot + --brand flags.
        assert_eq!(
            cmd_hub(HubAction::Diff(Box::new(HubDiffArgs {
                old_snapshot: Some(tmp.join("snap.json")),
                tap: None,
                brand: Some("shulni".to_owned()),
                state_dir: Some(status_state.clone()),
                new_snapshot: tmp.join("snap.json"),
                root: Some(tmp.join("root.json")),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                allow_rollback: false,
                json: true,
            }))),
            ExitCode::FAILURE
        );
        // Corrupted client-state.json beside valid cached snapshot marks status invalid.
        let cs_path = status_state
            .join("hub")
            .join("taps")
            .join("shulni")
            .join("client-state.json");
        std::fs::write(&cs_path, b"{corrupt client state")
            .unwrap_or_else(|e| panic!("write corrupt client-state: {e}"));
        let cs_row = inspect_cached_tap_status(
            &status_state,
            "shulni",
            Some("shulni"),
            Some(&tmp.join("root.json")),
            Some(1_900_000_000),
            false,
        );
        assert_eq!(cs_row.state, "invalid");
        let _ = std::fs::remove_file(&cs_path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tmp.join("outside-tap");
            std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
            std::fs::copy(tmp.join("snap.json"), outside.join("snapshot.json"))
                .unwrap_or_else(|e| panic!("copy snap: {e}"));
            let sym_state = tmp.join("sym-ancestor-state");
            let sym_taps = sym_state.join("hub").join("taps");
            std::fs::create_dir_all(&sym_taps).unwrap_or_else(|e| panic!("mkdir sym_taps: {e}"));
            symlink(&outside, sym_taps.join("shulni"))
                .unwrap_or_else(|e| panic!("symlink tap dir: {e}"));
            let sym_row = inspect_cached_tap_status(
                &sym_state,
                "shulni",
                Some("shulni"),
                Some(&tmp.join("root.json")),
                Some(1_900_000_000),
                false,
            );
            assert_eq!(sym_row.state, "invalid");
            assert!(resolve_cached_snapshot_path(None, "shulni", Some(&sym_state)).is_err());

            let sym_cs_state = tmp.join("sym-cs-state");
            let _ = persist_verified_hub_snapshot(&sym_cs_state, "shulni", &raw_snap)
                .unwrap_or_else(|e| panic!("persist sym_cs_state: {e}"));
            symlink(
                tmp.join("snap.json"),
                sym_cs_state
                    .join("hub")
                    .join("taps")
                    .join("shulni")
                    .join("client-state.json"),
            )
            .unwrap_or_else(|e| panic!("symlink client-state: {e}"));
            let sym_cs_row = inspect_cached_tap_status(
                &sym_cs_state,
                "shulni",
                Some("shulni"),
                Some(&tmp.join("root.json")),
                Some(1_900_000_000),
                false,
            );
            assert_eq!(sym_cs_row.state, "invalid");
        }
        let corrupt_dir = status_state.join("hub").join("taps").join("prangri");
        std::fs::create_dir_all(&corrupt_dir).unwrap_or_else(|e| panic!("mkdir corrupt: {e}"));
        std::fs::write(corrupt_dir.join("snapshot.json"), b"{bad json")
            .unwrap_or_else(|e| panic!("write corrupt: {e}"));
        assert_eq!(
            cmd_hub(HubAction::Status(Box::new(HubStatusArgs {
                brand: Some("prangri".to_owned()),
                tap: None,
                root: Some(tmp.join("root.json")),
                state_dir: Some(status_state),
                now_utc: Some(1_900_000_000),
                allow_wasi_plugins: false,
                json: false,
            }))),
            ExitCode::FAILURE
        );
        #[cfg(unix)]
        {
            let sym_status_state = tmp.join("symlink-state");
            assert_eq!(
                cmd_hub(HubAction::Status(Box::new(HubStatusArgs {
                    brand: Some("prangri".to_owned()),
                    tap: None,
                    root: Some(tmp.join("root.json")),
                    state_dir: Some(sym_status_state),
                    now_utc: Some(1_900_000_000),
                    allow_wasi_plugins: false,
                    json: true,
                }))),
                ExitCode::FAILURE
            );
        }
        assert_eq!(
            cmd_hub(HubAction::Shards {
                state_dir: Some(missing_dir),
                json: false,
            }),
            ExitCode::FAILURE
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn hub_sync_stages_verifies_persists_state_and_rejects_tamper_without_clobbering_dest() {
        use ed25519_dalek::SigningKey;
        use srx_policy::hub::{
            HubSnapshotSigningKeys, HubSnapshotVersions, build_signed_hub_snapshot, mirror_locator,
            sha256_hex_lower,
        };
        use srx_proto::{
            HUB_SNAPSHOT_SCHEMA_VERSION, HubManifest, TufRevocationMetadata, TufRoleDelegation,
        };
        use std::collections::BTreeMap;

        let key_hex = |sk: &SigningKey| -> String {
            sk.verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert("k".to_owned(), key_hex(&sk));
        let deleg = TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["k".to_owned()],
        };
        let mut targets = BTreeMap::new();
        targets.insert(HubArtifactClass::Skill, deleg.clone());
        let root = TufRootMetadata {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            version: 1,
            expires_utc_secs: 2_000_000_000,
            keys,
            root: deleg.clone(),
            timestamp: deleg.clone(),
            snapshot: deleg.clone(),
            revocation: deleg,
            targets,
        };
        let rev = TufRevocationMetadata {
            epoch: 1,
            expires_utc_secs: 2_000_000_000,
            revoked_key_ids: vec![],
            revoked_manifest_sha256s: vec![],
        };
        let manifest = HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "skills/sync-demo".to_owned(),
            class: HubArtifactClass::Skill,
            version: "1.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(b"sync-demo"),
            byte_size: 9,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![mirror_locator(
                "https://hub.sharbh.dev/skills/sync-demo.tar",
                None,
                "r2",
            )],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        };
        let mut target_keys = BTreeMap::new();
        target_keys.insert(HubArtifactClass::Skill, vec![("k", &sk)]);
        let mut tvers = BTreeMap::new();
        tvers.insert(HubArtifactClass::Skill, 1);
        let snap = build_signed_hub_snapshot(
            &root,
            &rev,
            &[manifest],
            &HubSnapshotVersions {
                generated_utc_secs: 1_800_000_000,
                expires_utc_secs: 2_000_000_000,
                timestamp_version: 2,
                snapshot_version: 3,
                targets_versions: tvers,
            },
            &HubSnapshotSigningKeys {
                root: vec![("k", &sk)],
                timestamp: vec![("k", &sk)],
                snapshot: vec![("k", &sk)],
                revocation: vec![("k", &sk)],
                targets: target_keys,
            },
        )
        .unwrap_or_else(|e| panic!("build snap: {e}"));
        let snap_bytes = serde_json::to_vec(&snap).unwrap_or_else(|e| panic!("snap json: {e}"));
        let snap_sha = sha256_hex_lower(&snap_bytes);

        let tmp = std::env::temp_dir().join(format!("srx-hub-sync-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let root_path = tmp.join("root.json");
        let dest_path = tmp.join("snapshot.json");
        let state_path = tmp.join("state.json");
        std::fs::write(
            &root_path,
            serde_json::to_vec(&root).unwrap_or_else(|e| panic!("root json: {e}")),
        )
        .unwrap_or_else(|e| panic!("write root: {e}"));

        let redirect_hosts = vec!["cdn.sharbh.dev".to_owned()];
        let params = SyncParams {
            url: "https://hub.sharbh.dev/snapshots/latest.json",
            root: Some(&root_path),
            dest: &dest_path,
            state: Some(&state_path),
            egress_tier: "internet_relay",
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            redirect_hosts: &redirect_hosts,
            auth_bearer_env: None,
            now_utc: Some(1_900_000_000),
            allow_wasi_plugins: false,
        };
        let summary = run_hub_sync_with(&params, |spec| {
            assert_eq!(spec.mode, "artifact");
            assert_eq!(spec.egress_tier, "internet_relay");
            assert_eq!(spec.max_bytes, Some(HUB_MAX_SNAPSHOT_BYTES as u64));
            assert_eq!(spec.allowlist[0].host, "hub.sharbh.dev");
            assert_eq!(spec.allowlist[0].path_prefix, "/snapshots/latest.json");
            assert_eq!(spec.redirect_host_allowlist[0].host, "cdn.sharbh.dev");
            std::fs::write(&spec.dest_path, &snap_bytes)
                .map_err(|e| format!("fake write staged: {e}"))?;
            Ok(ProxyFetchSummary {
                mode: "artifact".to_owned(),
                dest_path: spec.dest_path.clone(),
                sha256: snap_sha.clone(),
                bytes_written: snap_bytes.len() as u64,
                chunks_verified: 0,
                chunks_resumed: 0,
                redirects_followed: 1,
                final_origin: "https://cdn.sharbh.dev".to_owned(),
            })
        })
        .unwrap_or_else(|e| panic!("sync failed: {e}"));
        assert_eq!(summary.snapshot_version, 3);
        assert_eq!(summary.manifest_count, 1);
        assert_eq!(std::fs::read(&dest_path).unwrap_or_default(), snap_bytes);
        let state_before = std::fs::read(&state_path).unwrap_or_default();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&state_path)
                .unwrap_or_else(|e| panic!("stat state: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Tampered snapshot must fail without clobbering dest/state or leaving stage files.
        let err = run_hub_sync_with(&params, |spec| {
            std::fs::write(&spec.dest_path, b"{\"tampered\":true}")
                .map_err(|e| format!("fake write tamper: {e}"))?;
            Ok(ProxyFetchSummary {
                mode: "artifact".to_owned(),
                dest_path: spec.dest_path.clone(),
                sha256: sha256_hex_lower(b"{\"tampered\":true}"),
                bytes_written: 17,
                chunks_verified: 0,
                chunks_resumed: 0,
                redirects_followed: 0,
                final_origin: "https://hub.sharbh.dev".to_owned(),
            })
        });
        assert!(err.is_err());
        assert_eq!(std::fs::read(&dest_path).unwrap_or_default(), snap_bytes);
        assert_eq!(std::fs::read(&state_path).unwrap_or_default(), state_before);
        let leftovers: Vec<_> = std::fs::read_dir(&tmp)
            .unwrap_or_else(|e| panic!("read_dir: {e}"))
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".srx-hub-snapshot.stage.")
            })
            .collect();
        assert!(leftovers.is_empty(), "expected no leftover stage files");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn hub_pull_verifies_snapshot_builds_weight_spec_and_writes_0400_provenance() {
        use ed25519_dalek::SigningKey;
        use srx_policy::hub::{
            HubSnapshotSigningKeys, HubSnapshotVersions, build_signed_hub_snapshot, mirror_locator,
            sha256_hex_lower,
        };
        use srx_proto::{
            HUB_SNAPSHOT_SCHEMA_VERSION, HubManifest, TufRevocationMetadata, TufRoleDelegation,
        };
        use std::collections::BTreeMap;

        let key_hex = |sk: &SigningKey| -> String {
            sk.verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert("wk".to_owned(), key_hex(&sk));
        let deleg = TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["wk".to_owned()],
        };
        let mut targets = BTreeMap::new();
        targets.insert(HubArtifactClass::ModelWeight, deleg.clone());
        targets.insert(HubArtifactClass::Skill, deleg.clone());
        let root = TufRootMetadata {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            version: 1,
            expires_utc_secs: 2_000_000_000,
            keys,
            root: deleg.clone(),
            timestamp: deleg.clone(),
            snapshot: deleg.clone(),
            revocation: deleg,
            targets,
        };
        let rev = TufRevocationMetadata {
            epoch: 1,
            expires_utc_secs: 2_000_000_000,
            revoked_key_ids: vec![],
            revoked_manifest_sha256s: vec![],
        };
        let chunk0 = b"GGUF000011112222";
        let chunk1 = b"tail99";
        let mut full = Vec::new();
        full.extend_from_slice(chunk0);
        full.extend_from_slice(chunk1);
        let full_sha = sha256_hex_lower(&full);
        let commit_oid = "a".repeat(40);
        let weight_manifest = HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "weights/demo-q4".to_owned(),
            class: HubArtifactClass::ModelWeight,
            version: "1.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: full_sha.clone(),
            byte_size: full.len() as u64,
            chunk_size: 16,
            chunk_sha256s: vec![sha256_hex_lower(chunk0), sha256_hex_lower(chunk1)],
            mirrors: vec![mirror_locator(
                "https://huggingface.co/org/demo/resolve/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/demo.gguf",
                Some(&commit_oid),
                "hf",
            )],
            canonical_chat_template: Some("sharbh-chat-v2".to_owned()),
            is_blind_holdout: false,
            wasi_capability_proof: None,
        };
        let skill_manifest = HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "skills/lint".to_owned(),
            class: HubArtifactClass::Skill,
            version: "0.1.0".to_owned(),
            license_spdx: "MIT".to_owned(),
            sha256: sha256_hex_lower(b"skill"),
            byte_size: 5,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![mirror_locator(
                "https://hub.sharbh.dev/skills/lint.tar",
                None,
                "r2",
            )],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        };
        let mut target_keys = BTreeMap::new();
        target_keys.insert(HubArtifactClass::ModelWeight, vec![("wk", &sk)]);
        target_keys.insert(HubArtifactClass::Skill, vec![("wk", &sk)]);
        let mut tvers = BTreeMap::new();
        tvers.insert(HubArtifactClass::ModelWeight, 1);
        tvers.insert(HubArtifactClass::Skill, 1);
        let snap = build_signed_hub_snapshot(
            &root,
            &rev,
            &[weight_manifest, skill_manifest],
            &HubSnapshotVersions {
                generated_utc_secs: 1_800_000_000,
                expires_utc_secs: 2_000_000_000,
                timestamp_version: 1,
                snapshot_version: 1,
                targets_versions: tvers,
            },
            &HubSnapshotSigningKeys {
                root: vec![("wk", &sk)],
                timestamp: vec![("wk", &sk)],
                snapshot: vec![("wk", &sk)],
                revocation: vec![("wk", &sk)],
                targets: target_keys,
            },
        )
        .unwrap_or_else(|e| panic!("build snap: {e}"));

        let tmp = std::env::temp_dir().join(format!("srx-hub-pull-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let root_path = tmp.join("root.json");
        let snap_path = tmp.join("snap.json");
        let dest_path = tmp.join("demo.gguf");
        let prov_path = tmp.join("provenance.json");
        std::fs::write(
            &root_path,
            serde_json::to_vec(&root).unwrap_or_else(|e| panic!("root json: {e}")),
        )
        .unwrap_or_else(|e| panic!("write root: {e}"));
        std::fs::write(
            &snap_path,
            serde_json::to_vec(&snap).unwrap_or_else(|e| panic!("snap json: {e}")),
        )
        .unwrap_or_else(|e| panic!("write snap: {e}"));

        let params = PullParams {
            snapshot: &snap_path,
            root: Some(&root_path),
            id: "weights/demo-q4",
            dest: &dest_path,
            provenance_out: Some(&prov_path),
            mirror_index: 0,
            egress_tier: "internet_relay",
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            redirect_hosts: &[],
            auth_bearer_env: None,
            now_utc: Some(1_900_000_000),
            allow_wasi_plugins: false,
        };
        let pulled = run_hub_pull_with(&params, |spec| {
            assert_eq!(spec.mode, "weight");
            assert_eq!(spec.chunk_size, Some(16));
            assert_eq!(spec.chunk_sha256s.len(), 2);
            assert_eq!(spec.expected_bytes, Some(full.len() as u64));
            assert_eq!(spec.expected_sha256.as_deref(), Some(full_sha.as_str()));
            assert_eq!(spec.allowlist[0].host, "huggingface.co");
            Ok(ProxyFetchSummary {
                mode: "weight".to_owned(),
                dest_path: spec.dest_path.clone(),
                sha256: full_sha.clone(),
                bytes_written: full.len() as u64,
                chunks_verified: 2,
                chunks_resumed: 0,
                redirects_followed: 1,
                final_origin: "https://cas.huggingface.co".to_owned(),
            })
        })
        .unwrap_or_else(|e| panic!("pull failed: {e}"));
        assert_eq!(pulled.chunks_verified, 2);
        assert!(pulled.provenance_path.is_some());
        let prov: WeightProvenance = serde_json::from_slice(
            &std::fs::read(&prov_path).unwrap_or_else(|e| panic!("read prov: {e}")),
        )
        .unwrap_or_else(|e| panic!("parse prov: {e}"));
        assert_eq!(prov.weight_sha256, full_sha);
        assert_eq!(prov.trust_rank, HubTrustTier::SignedManifest);
        assert_eq!(prov.dsse_key_id.as_deref(), Some("wk"));
        assert!(prov.manifest_sha256.is_some());
        assert_eq!(prov.commit_oid.as_deref(), Some(commit_oid.as_str()));
        assert_eq!(prov.chat_template_override, "sharbh-chat-v2");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&prov_path)
                .unwrap_or_else(|e| panic!("stat prov: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o400);
        }

        // --provenance-out rejected on non-weight class (skill).
        let skill_params = PullParams {
            id: "skills/lint",
            ..params
        };
        assert!(run_hub_pull_with(&skill_params, |_| Err("must not fetch".to_owned())).is_err());

        // Digest mismatch from fetcher rejected fail-closed.
        let bad_digest = run_hub_pull_with(&params, |spec| {
            Ok(ProxyFetchSummary {
                mode: "weight".to_owned(),
                dest_path: spec.dest_path.clone(),
                sha256: "0".repeat(64),
                bytes_written: full.len() as u64,
                chunks_verified: 2,
                chunks_resumed: 0,
                redirects_followed: 0,
                final_origin: "https://huggingface.co".to_owned(),
            })
        });
        assert!(bad_digest.is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn hub_pin_pull_authorizes_fetches_writes_0400_user_pinned_provenance_and_blocks_mdm() {
        let tmp = std::env::temp_dir().join(format!("srx-hub-pin-pull-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let dest = tmp.join("model.gguf");
        let prov_path = tmp.join("provenance.json");
        let commit = "c".repeat(40);
        let sha = "d".repeat(64);
        let url = format!("https://huggingface.co/org/demo/resolve/{commit}/model.gguf");
        let redirect_hosts = vec!["cas.huggingface.co".to_owned()];

        let params = PinPullParams {
            url: &url,
            commit: &commit,
            sha256: &sha,
            bytes: 4096,
            license: "Apache-2.0",
            dest: &dest,
            provenance_out: Some(&prov_path),
            org_mdm: false,
            egress_tier: "internet_relay",
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            redirect_hosts: &redirect_hosts,
            auth_bearer_env: None,
            now_utc: Some(1_900_000_000),
        };
        let summary = run_hub_pin_pull_with(&params, |spec| {
            assert_eq!(spec.mode, "weight");
            assert_eq!(spec.expected_bytes, Some(4096));
            assert_eq!(spec.expected_sha256.as_deref(), Some(sha.as_str()));
            assert_eq!(spec.chunk_size, Some(4096));
            assert!(spec.chunk_sha256s.is_empty());
            assert_eq!(spec.allowlist[0].host, "huggingface.co");
            assert_eq!(spec.redirect_host_allowlist[0].host, "cas.huggingface.co");
            Ok(ProxyFetchSummary {
                mode: "weight".to_owned(),
                dest_path: spec.dest_path.clone(),
                sha256: sha.clone(),
                bytes_written: 4096,
                chunks_verified: 1,
                chunks_resumed: 0,
                redirects_followed: 1,
                final_origin: "https://cas.huggingface.co".to_owned(),
            })
        })
        .unwrap_or_else(|e| panic!("pin-pull failed: {e}"));
        assert_eq!(summary.trust_tier, "user_pinned");
        assert_eq!(summary.policy_trust_rank, "RepoUnverified");
        assert!(summary.provenance_path.is_some());

        let prov: WeightProvenance = serde_json::from_slice(
            &std::fs::read(&prov_path).unwrap_or_else(|e| panic!("read prov: {e}")),
        )
        .unwrap_or_else(|e| panic!("parse prov: {e}"));
        assert_eq!(prov.weight_sha256, sha);
        assert_eq!(prov.trust_rank, HubTrustTier::UserPinned);
        assert_eq!(prov.manifest_sha256, None);
        assert_eq!(prov.dsse_key_id, None);
        assert_eq!(prov.commit_oid.as_deref(), Some(commit.as_str()));
        assert_eq!(
            prov.chat_template_override,
            CANONICAL_CHAT_TEMPLATE_OVERRIDE
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&prov_path)
                .unwrap_or_else(|e| panic!("stat prov: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o400);
        }

        // Remove provenance file so fail-closed tests assert it is not written.
        let _ = std::fs::remove_file(&prov_path);

        // --org-mdm blocks before calling fetcher.
        let mdm = PinPullParams {
            org_mdm: true,
            ..params
        };
        assert!(run_hub_pin_pull_with(&mdm, |_| Err("must not fetch".to_owned())).is_err());

        // Floating commit ("main") blocks before calling fetcher.
        let floating = PinPullParams {
            commit: "main",
            ..params
        };
        assert!(run_hub_pin_pull_with(&floating, |_| Err("must not fetch".to_owned())).is_err());

        // Executable .wasm URL blocks before calling fetcher.
        let wasm_url = format!("https://hub.sharbh.dev/objects/{commit}/echo.wasm");
        let wasm = PinPullParams {
            url: &wasm_url,
            ..params
        };
        assert!(run_hub_pin_pull_with(&wasm, |_| Err("must not fetch".to_owned())).is_err());

        // Default airgap_local blocks with airgap_local_denied before calling fetcher.
        let airgap = PinPullParams {
            egress_tier: "airgap_local",
            ..params
        };
        let err_airgap = run_hub_pin_pull_with(&airgap, |_| Err("must not fetch".to_owned()));
        assert!(
            err_airgap
                .err()
                .is_some_and(|e| e.contains("airgap_local_denied"))
        );

        // Digest mismatch fails closed without writing provenance.json.
        let mismatch = run_hub_pin_pull_with(&params, |spec| {
            Ok(ProxyFetchSummary {
                mode: "weight".to_owned(),
                dest_path: spec.dest_path.clone(),
                sha256: "0".repeat(64),
                bytes_written: 4096,
                chunks_verified: 1,
                chunks_resumed: 0,
                redirects_followed: 0,
                final_origin: "https://huggingface.co".to_owned(),
            })
        });
        assert!(mismatch.is_err());
        assert!(!prov_path.exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn hub_webseed_pull_validates_bep52_merkle_root_spec_and_fail_closed_guards() {
        let hex32 = |d: &[u8; 32]| -> String { d.iter().map(|b| format!("{b:02x}")).collect() };
        let tmp = std::env::temp_dir().join(format!("srx-hub-webseed-pull-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let dest = tmp.join("blob.bin");

        let p0: [u8; 32] = Sha256::digest(b"piece-zero").into();
        let p1: [u8; 32] = Sha256::digest(b"piece-one").into();
        let p2: [u8; 32] = Sha256::digest(b"piece-two").into();

        // 2-piece Merkle root happy path + serialized ProxyHubFetchSpec shape check.
        let root2 = hex32(&compute_bep52_merkle_root_from_pieces(
            &[p0, p1],
            &bep52_piece_pad(BEP52_BLOCK_BYTES),
        ));
        let pieces2 = vec![hex32(&p0), hex32(&p1)];
        let redirects = vec!["cdn.sharbh.dev".to_owned()];
        let params2 = WebseedPullParams {
            url: "https://hub.sharbh.dev/webseed/blob.bin",
            bytes: u64::from(BEP52_BLOCK_BYTES) + 128,
            piece_length: BEP52_BLOCK_BYTES,
            piece_hashes: &pieces2,
            merkle_root: &root2,
            dest: &dest,
            egress_tier: "internet_relay",
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            redirect_hosts: &redirects,
            auth_bearer_env: None,
        };
        let summary2 = run_hub_webseed_pull_with(&params2, |spec| {
            let v = serde_json::to_value(spec).map_err(|e| format!("encode spec: {e}"))?;
            assert_eq!(
                v.get("mode").and_then(serde_json::Value::as_str),
                Some("webseed")
            );
            assert_eq!(
                v.get("expected_bytes").and_then(serde_json::Value::as_u64),
                Some(params2.bytes)
            );
            assert_eq!(
                v.get("piece_length").and_then(serde_json::Value::as_u64),
                Some(u64::from(BEP52_BLOCK_BYTES))
            );
            assert_eq!(
                v.get("expected_merkle_root")
                    .and_then(serde_json::Value::as_str),
                Some(root2.as_str())
            );
            assert_eq!(
                v.get("piece_hashes")
                    .and_then(serde_json::Value::as_array)
                    .map(Vec::len),
                Some(2)
            );
            assert!(v.get("max_bytes").is_none());
            assert!(v.get("expected_sha256").is_none());
            assert!(v.get("chunk_size").is_none());
            assert!(v.get("chunk_sha256s").is_none());
            Ok(ProxyFetchSummary {
                mode: "webseed".to_owned(),
                dest_path: spec.dest_path.clone(),
                sha256: root2.clone(),
                bytes_written: params2.bytes,
                chunks_verified: 2,
                chunks_resumed: 0,
                redirects_followed: 1,
                final_origin: "https://cdn.sharbh.dev".to_owned(),
            })
        })
        .unwrap_or_else(|e| panic!("webseed-pull 2-piece failed: {e}"));
        assert_eq!(summary2.merkle_root, root2);
        assert_eq!(summary2.chunks_verified, 2);

        // 3-piece odd count pads leaf layer to 4 with [0u8; 32].
        let expected_pair0: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(p0);
            h.update(p1);
            h.finalize().into()
        };
        let expected_pair1: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(p2);
            h.update([0u8; 32]);
            h.finalize().into()
        };
        let expected_root3: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(expected_pair0);
            h.update(expected_pair1);
            h.finalize().into()
        };
        let root3 = hex32(&expected_root3);
        let pieces3 = vec![hex32(&p0), hex32(&p1), hex32(&p2)];
        let params3 = WebseedPullParams {
            bytes: u64::from(BEP52_BLOCK_BYTES) * 2 + 1,
            piece_hashes: &pieces3,
            merkle_root: &root3,
            ..params2
        };
        let summary3 = run_hub_webseed_pull_with(&params3, |spec| {
            Ok(ProxyFetchSummary {
                mode: "webseed".to_owned(),
                dest_path: spec.dest_path.clone(),
                sha256: root3.clone(),
                bytes_written: params3.bytes,
                chunks_verified: 3,
                chunks_resumed: 0,
                redirects_followed: 0,
                final_origin: "https://hub.sharbh.dev".to_owned(),
            })
        })
        .unwrap_or_else(|e| panic!("webseed-pull 3-piece failed: {e}"));
        assert_eq!(summary3.chunks_verified, 3);

        // Pre-flight rejections must never invoke fetcher.
        let airgap = WebseedPullParams {
            egress_tier: "airgap_local",
            ..params2
        };
        assert!(
            run_hub_webseed_pull_with(&airgap, |_| Err("must not fetch".to_owned()))
                .err()
                .is_some_and(|e| e.contains("airgap_local_denied"))
        );

        let bad_root = "0".repeat(64);
        let mismatch_root = WebseedPullParams {
            merkle_root: &bad_root,
            ..params2
        };
        assert!(
            run_hub_webseed_pull_with(&mismatch_root, |_| Err("must not fetch".to_owned()))
                .err()
                .is_some_and(|e| e.contains("merkle root"))
        );

        let bad_count = WebseedPullParams {
            piece_hashes: &pieces2[..1],
            ..params2
        };
        assert!(
            run_hub_webseed_pull_with(&bad_count, |_| Err("must not fetch".to_owned())).is_err()
        );

        let bad_piece_len = WebseedPullParams {
            piece_length: 20_000,
            ..params2
        };
        assert!(
            run_hub_webseed_pull_with(&bad_piece_len, |_| Err("must not fetch".to_owned()))
                .err()
                .is_some_and(|e| e.contains("power of 2"))
        );

        let zero_bytes = WebseedPullParams {
            bytes: 0,
            ..params2
        };
        assert!(
            run_hub_webseed_pull_with(&zero_bytes, |_| Err("must not fetch".to_owned())).is_err()
        );

        let insecure_url = WebseedPullParams {
            url: "http://hub.sharbh.dev/webseed/blob.bin",
            ..params2
        };
        assert!(
            run_hub_webseed_pull_with(&insecure_url, |_| Err("must not fetch".to_owned()))
                .err()
                .is_some_and(|e| e.contains("https://"))
        );

        // Post-fetch mismatches fail closed.
        assert!(
            run_hub_webseed_pull_with(&params2, |spec| {
                Ok(ProxyFetchSummary {
                    mode: "webseed".to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: "f".repeat(64),
                    bytes_written: params2.bytes,
                    chunks_verified: 2,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://hub.sharbh.dev".to_owned(),
                })
            })
            .is_err()
        );
        assert!(
            run_hub_webseed_pull_with(&params2, |spec| {
                Ok(ProxyFetchSummary {
                    mode: "webseed".to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: root2.clone(),
                    bytes_written: params2.bytes - 1,
                    chunks_verified: 2,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://hub.sharbh.dev".to_owned(),
                })
            })
            .is_err()
        );
        assert!(
            run_hub_webseed_pull_with(&params2, |spec| {
                Ok(ProxyFetchSummary {
                    mode: "weight".to_owned(),
                    dest_path: spec.dest_path.clone(),
                    sha256: root2.clone(),
                    bytes_written: params2.bytes,
                    chunks_verified: 2,
                    chunks_resumed: 0,
                    redirects_followed: 0,
                    final_origin: "https://hub.sharbh.dev".to_owned(),
                })
            })
            .is_err()
        );

        // Excessive --redirect-host entries fail closed.
        let too_many_redirects: Vec<String> = (0..=MAX_REDIRECT_HOSTS)
            .map(|i| format!("cdn{i}.sharbh.dev"))
            .collect();
        let excess_params = WebseedPullParams {
            redirect_hosts: &too_many_redirects,
            ..params2
        };
        assert!(
            run_hub_webseed_pull_with(&excess_params, |_| Err("must not fetch".to_owned()))
                .err()
                .is_some_and(|e| e.contains("too many --redirect-host"))
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn hub_webseed_pull_accepts_bep52_root_with_zero_subtree_piece_pad() {
        let hex32 = |d: &[u8; 32]| -> String { d.iter().map(|b| format!("{b:02x}")).collect() };
        let pair = |l: &[u8; 32], r: &[u8; 32]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(l);
            h.update(r);
            h.finalize().into()
        };
        let tmp = std::env::temp_dir().join(format!("srx-hub-webseed-pad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let dest = tmp.join("blob.bin");

        // 3 full 32 KiB pieces: BEP 52 pads the piece layer with H(Z, Z), not Z.
        let p0: [u8; 32] = Sha256::digest(b"piece-zero").into();
        let p1: [u8; 32] = Sha256::digest(b"piece-one").into();
        let p2: [u8; 32] = Sha256::digest(b"piece-two").into();
        let zero = [0u8; 32];
        let root = hex32(&pair(&pair(&p0, &p1), &pair(&p2, &pair(&zero, &zero))));
        let pieces = vec![hex32(&p0), hex32(&p1), hex32(&p2)];
        let params = WebseedPullParams {
            url: "https://hub.sharbh.dev/webseed/blob.bin",
            bytes: u64::from(BEP52_BLOCK_BYTES) * 6,
            piece_length: BEP52_BLOCK_BYTES * 2,
            piece_hashes: &pieces,
            merkle_root: &root,
            dest: &dest,
            egress_tier: "internet_relay",
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            redirect_hosts: &[],
            auth_bearer_env: None,
        };
        let summary = run_hub_webseed_pull_with(&params, |spec| {
            Ok(ProxyFetchSummary {
                mode: "webseed".to_owned(),
                dest_path: spec.dest_path.clone(),
                sha256: root.clone(),
                bytes_written: params.bytes,
                chunks_verified: 3,
                chunks_resumed: 0,
                redirects_followed: 0,
                final_origin: "https://hub.sharbh.dev".to_owned(),
            })
        })
        .unwrap_or_else(|e| panic!("webseed-pull 3 x 32 KiB failed: {e}"));
        assert_eq!(summary.merkle_root, root);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn hub_url_and_redirect_host_validation_rejects_malformed_inputs() {
        for ok_url in [
            "https://127.0.0.1:443/webseed/blob.bin",
            "https://[::1]:8443/a",
            "https://hub.sharbh.dev/webseed/blob.bin",
        ] {
            assert!(
                parse_https_allow_rule(ok_url).is_ok(),
                "expected valid URL: {ok_url}"
            );
        }
        for bad_url in [
            "https://hub.sharbh.dev:0/x",
            "https://hub.sharbh.dev:99999/x",
            "https://[::1]:0/x",
            "https://[::1]:abc/x",
            "https://[not-ipv6]/x",
            "https://bad..host/x",
            "https://hub.sharbh.dev/../secret",
            "https://hub.sharbh.dev/%2e%2e/secret",
            "https://hub.sharbh.dev/%2E./secret",
        ] {
            assert!(
                parse_https_allow_rule(bad_url).is_err(),
                "expected invalid URL to fail: {bad_url}"
            );
        }
        assert!(parse_redirect_host_rule("cdn.sharbh.dev").is_ok());
        for bad_host in ["*.cdn.example", "bad..cdn.example", "-bad.example", ""] {
            assert!(
                parse_redirect_host_rule(bad_host).is_err(),
                "expected invalid redirect host to fail: {bad_host}"
            );
        }
    }

    #[test]
    fn trinity_brand_presets_resolve_urls_taps_and_reject_conflicts() {
        assert_eq!(
            resolve_sync_url(None, Some("sharbh")),
            Ok("https://hub.sharbh.dev/snapshot.json".to_owned())
        );
        assert_eq!(
            resolve_sync_url(None, Some("Shulni")),
            Ok("https://hub.shulni.dev/snapshot.json".to_owned())
        );
        assert_eq!(
            resolve_sync_url(None, Some("prangri")),
            Ok("https://hub.prangri.dev/snapshot.json".to_owned())
        );
        assert_eq!(
            resolve_sync_url(Some("https://mirror.example/snapshot.json"), None),
            Ok("https://mirror.example/snapshot.json".to_owned())
        );
        assert!(
            resolve_sync_url(Some("https://hub.sharbh.dev/snapshot.json"), Some("sharbh")).is_err()
        );
        assert!(resolve_sync_url(None, None).is_err());
        assert!(resolve_sync_url(None, Some("unknown")).is_err());

        assert_eq!(
            resolve_search_tap(None, None),
            Ok(HUB_DEFAULT_TAP_ID.to_owned())
        );
        assert_eq!(
            resolve_search_tap(None, Some("sharbh")),
            Ok("hub".to_owned())
        );
        assert_eq!(
            resolve_search_tap(None, Some("Shulni")),
            Ok("shulni".to_owned())
        );
        assert_eq!(
            resolve_search_tap(None, Some("prangri")),
            Ok("prangri".to_owned())
        );
        assert_eq!(
            resolve_search_tap(Some("custom-tap"), None),
            Ok("custom-tap".to_owned())
        );
        assert!(resolve_search_tap(Some("hub"), Some("shulni")).is_err());
        assert!(resolve_search_tap(Some("../evil"), None).is_err());
        assert!(resolve_search_tap(None, Some("unknown")).is_err());
    }

    #[test]
    fn hub_diff_reports_added_removed_updated_revocations_and_blocks_rollback() {
        use ed25519_dalek::SigningKey;
        use srx_policy::hub::{
            HubSnapshotSigningKeys, HubSnapshotVersions, build_signed_hub_snapshot, mirror_locator,
            sha256_hex_lower,
        };
        use srx_proto::{
            HUB_SNAPSHOT_SCHEMA_VERSION, HubManifest, TufRevocationMetadata, TufRoleDelegation,
        };
        use std::collections::BTreeMap;

        let key_hex = |sk: &SigningKey| -> String {
            sk.verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let root_sk = SigningKey::from_bytes(&[0x41u8; 32]);
        let skill_sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert("r".to_owned(), key_hex(&root_sk));
        keys.insert("sk".to_owned(), key_hex(&skill_sk));
        let mut targets = BTreeMap::new();
        targets.insert(
            HubArtifactClass::Skill,
            TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["sk".to_owned()],
            },
        );
        let root = TufRootMetadata {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            version: 1,
            expires_utc_secs: 2_000_000_000,
            keys,
            root: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["r".to_owned()],
            },
            timestamp: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["r".to_owned()],
            },
            snapshot: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["r".to_owned()],
            },
            revocation: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["r".to_owned()],
            },
            targets,
        };
        let make_skill = |id: &str, version: &str, content: &[u8]| HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: id.to_owned(),
            class: HubArtifactClass::Skill,
            version: version.to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(content),
            byte_size: content.len() as u64,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![mirror_locator(
                &format!("https://hub.sharbh.dev/{id}.md"),
                None,
                "r2",
            )],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        };
        let m_keep_v1 = make_skill("skills/keep", "1.0.0", b"keep-v1");
        let m_keep_v2 = make_skill("skills/keep", "1.1.0", b"keep-v2");
        let m_removed = make_skill("skills/old", "0.1.0", b"old");
        let m_added = make_skill("skills/new", "0.2.0", b"new");
        let revoked_digest = m_removed.sha256.clone();

        let sign_snap = |ver: u64, manifests: &[HubManifest], rev: &TufRevocationMetadata| {
            let mut tvers = BTreeMap::new();
            tvers.insert(HubArtifactClass::Skill, ver);
            let mut tkeys = BTreeMap::new();
            tkeys.insert(HubArtifactClass::Skill, vec![("sk", &skill_sk)]);
            let snap = build_signed_hub_snapshot(
                &root,
                rev,
                manifests,
                &HubSnapshotVersions {
                    generated_utc_secs: 1_800_000_000,
                    expires_utc_secs: 2_000_000_000,
                    timestamp_version: ver,
                    snapshot_version: ver,
                    targets_versions: tvers,
                },
                &HubSnapshotSigningKeys {
                    root: vec![("r", &root_sk)],
                    timestamp: vec![("r", &root_sk)],
                    snapshot: vec![("r", &root_sk)],
                    revocation: vec![("r", &root_sk)],
                    targets: tkeys,
                },
            )
            .unwrap_or_else(|e| panic!("build snap v{ver}: {e}"));
            let bytes = serde_json::to_vec(&snap).unwrap_or_else(|e| panic!("encode: {e}"));
            verify_static_hub_snapshot(
                &bytes,
                &root,
                &TufClientState::default(),
                1_900_000_000,
                HubVerifyOptions::default(),
            )
            .unwrap_or_else(|e| panic!("verify snap v{ver}: {e}"))
        };

        let rev1 = TufRevocationMetadata {
            epoch: 1,
            expires_utc_secs: 2_000_000_000,
            revoked_key_ids: vec![],
            revoked_manifest_sha256s: vec![],
        };
        let rev2 = TufRevocationMetadata {
            epoch: 2,
            expires_utc_secs: 2_000_000_000,
            revoked_key_ids: vec!["compromised-1".to_owned()],
            revoked_manifest_sha256s: vec![revoked_digest.clone()],
        };
        let v1 = sign_snap(1, &[m_keep_v1, m_removed], &rev1);
        let v2 = sign_snap(2, &[m_keep_v2, m_added], &rev2);

        let diff = diff_verified_snapshots(&v1, &v2, false)
            .unwrap_or_else(|e| panic!("expected v1->v2 diff ok: {e}"));
        assert!(!diff.rollback_detected);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].id, "skills/new");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].id, "skills/old");
        assert_eq!(diff.updated.len(), 1);
        assert_eq!(diff.updated[0].id, "skills/keep");
        assert_eq!(diff.updated[0].old_version, "1.0.0");
        assert_eq!(diff.updated[0].new_version, "1.1.0");
        assert_eq!(diff.revoked_keys_added, vec!["compromised-1".to_owned()]);
        assert_eq!(diff.revoked_manifests_added, vec![revoked_digest]);

        // v2 -> v1 fails closed unless --allow-rollback is set.
        assert!(diff_verified_snapshots(&v2, &v1, false).is_err());
        let rb = diff_verified_snapshots(&v2, &v1, true)
            .unwrap_or_else(|e| panic!("expected forensic rollback diff ok: {e}"));
        assert!(rb.rollback_detected);
    }

    #[test]
    fn default_trinity_tuf_root_pins_live_ed25519_keys() {
        let root = default_trinity_tuf_root()
            .unwrap_or_else(|e| panic!("default Trinity root should parse: {e}"));
        assert_eq!(root.version, 1);
        assert_eq!(root.expires_utc_secs, 2_000_000_000);
        assert_eq!(
            root.keys.get("root-1").map(String::as_str),
            Some("55288825970f3d37bd5d0d2d52dc0509b6e2e86ff1260c2a34a5bfe965acce00")
        );
        for class_key in [
            HubArtifactClass::Skill,
            HubArtifactClass::CedarPolicyPack,
            HubArtifactClass::Theme,
            HubArtifactClass::EvalSmokeSuite,
        ] {
            assert!(
                root.targets.contains_key(&class_key),
                "missing target delegation for {class_key:?}"
            );
        }
        for key_id in ["root-1", "themes-1", "skills-1", "policies-1", "evals-1"] {
            assert!(root.keys.contains_key(key_id), "missing key {key_id}");
        }
    }

    #[test]
    fn resolve_sync_brands_handles_all_and_conflicts() {
        let all = resolve_sync_brands(None, Some("all"), None, None)
            .unwrap_or_else(|e| panic!("all: {e}"));
        assert_eq!(
            all,
            Some(vec![
                TrinityHubBrand::Sharbh,
                TrinityHubBrand::Shulni,
                TrinityHubBrand::Prangri,
            ])
        );
        let all_upper = resolve_sync_brands(None, Some(" ALL "), None, None)
            .unwrap_or_else(|e| panic!("ALL: {e}"));
        assert_eq!(all_upper.as_ref().map(Vec::len), Some(3));
        assert!(
            resolve_sync_brands(
                Some("https://hub.sharbh.dev/snapshot.json"),
                Some("all"),
                None,
                None
            )
            .is_err()
        );
        assert!(
            resolve_sync_brands(None, Some("all"), Some(Path::new("/tmp/snap.json")), None)
                .is_err()
        );
        assert!(
            resolve_sync_brands(None, Some("all"), None, Some(Path::new("/tmp/state.json")))
                .is_err()
        );
        assert_eq!(
            resolve_sync_brands(None, Some("sharbh"), None, None)
                .unwrap_or_else(|e| panic!("sharbh: {e}")),
            None
        );
        assert_eq!(
            resolve_sync_brands(None, None, None, None).unwrap_or_else(|e| panic!("none: {e}")),
            None
        );
    }

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"{}"), 2);
        assert_eq!(exact, b"{}");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"{\"ok\":true}"), 4);
        assert_eq!(capped, b"{\"ok");
        assert!(trunc_over);
    }

    #[test]
    fn proxy_hub_fetch_spec_omits_pqc_strict_tls_when_false_and_forwards_true() {
        let base_spec = ProxyHubFetchSpec {
            mode: "artifact",
            egress_tier: "internet_relay",
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            allowlist: Vec::new(),
            redirect_host_allowlist: Vec::new(),
            max_redirects: 0,
            auth_bearer_env: None,
            url: "https://hub.sharbh.dev/snapshots/latest.json".to_owned(),
            dest_path: "/tmp/snap.json".to_owned(),
            max_bytes: Some(1024),
            expected_sha256: None,
            expected_bytes: None,
            chunk_size: None,
            chunk_sha256s: Vec::new(),
            piece_length: None,
            piece_hashes: Vec::new(),
            expected_merkle_root: None,
        };
        let v_false =
            serde_json::to_value(&base_spec).unwrap_or_else(|e| panic!("encode false spec: {e}"));
        assert!(v_false.get("pqc_strict_tls").is_none());

        let pqc_spec = ProxyHubFetchSpec {
            pqc_strict_tls: true,
            ..base_spec
        };
        let v_true =
            serde_json::to_value(&pqc_spec).unwrap_or_else(|e| panic!("encode true spec: {e}"));
        assert_eq!(v_true.get("pqc_strict_tls"), Some(&serde_json::json!(true)));
    }

    #[test]
    fn hub_hardening_rejects_encoded_slashes_unicode_tags_and_symlink_ancestors() {
        for bad_url in [
            "https://hub.sharbh.dev/a%2fb",
            "https://hub.sharbh.dev/a%5cb",
            "https://hub.sharbh.dev/a%00b",
            "https://hub.sharbh.dev/%252e%252e/secret",
            "https://hub.sharbh.dev/snap\u{E0001}.json",
            "https://hub.sharbh.dev/snap\u{FE0F}.json",
        ] {
            assert!(
                parse_https_allow_rule(bad_url).is_err(),
                "expected hub URL refusal for {bad_url:?}"
            );
        }

        assert!(validate_hub_path(Path::new("snap\u{E0001}.json"), "test").is_err());
        assert!(validate_hub_path(Path::new("snap\u{FE0F}.json"), "test").is_err());

        #[cfg(unix)]
        {
            let tmp = std::env::temp_dir().join(format!(
                "srx-hub-ancestor-test-{}-{}",
                std::process::id(),
                uuid::Uuid::now_v7()
            ));
            let real_dir = tmp.join("real");
            let sym_dir = tmp.join("sym");
            assert!(std::fs::create_dir_all(&real_dir).is_ok());
            assert!(std::os::unix::fs::symlink(&real_dir, &sym_dir).is_ok());

            assert!(ensure_hub_cache_dir(&sym_dir, "hub").is_err());
            assert!(ensure_hub_cache_dir(&sym_dir.join("nested"), "hub").is_err());
            assert!(validate_output_target(&sym_dir.join("nested/state.json"), "test").is_err());

            let _ = std::fs::remove_dir_all(&tmp);
        }
    }
}
