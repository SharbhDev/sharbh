//! Pure-Rust CLI commands for the unified Sharbh plugin ecosystem (`ADR-0015`).

use clap::{Subcommand, ValueEnum};
use serde::Serialize;
use sha2::{Digest, Sha256};
use srx_kernel::plugin::{
    DEFAULT_AGE_GATE_SECS, ForeignImportReport, ForeignVendor, PluginLockfile, WitnessAgeGateInput,
    build_plugin_lock_entry, compute_bundle_merkle_blake3, evaluate_witness_age_gate,
    import_foreign_bundle, parse_plugin_toml, parse_plugins_lock, parse_repo_plugins_toml,
    serialize_plugins_lock, validate_plugin_id,
};
use srx_kit::{PluginApprovalBuckets, PluginApprovalPrompt, plan_plugin_approval_for_surface};
use srx_policy::{
    CedarPolicyEngine, PluginEntityAttrs, PolicyContext, PolicyRequest, PolicyVerdict,
};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, HUB_MAX_SNAPSHOT_BYTES, HubArtifactClass,
    PluginActionReq, PluginActionResp, PluginApproveReq, PluginCrlState, PluginExplainResp,
    PluginInstallReq, PluginLifecycleState, PluginListResp, PluginRevocationTargetKind,
    PluginRevokeReq, SandboxTier, SessionId, SocketPlane, SurfaceKind, TrustRank, rpc_kind,
};
use srx_store::{
    KernelStore, PluginInstalledRecord, PluginRepoApprovalRecord, PluginRevocationRecord,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const GIT_SHOW_TIMEOUT: Duration = Duration::from_secs(15);
const OCI_PULL_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_OCI_PULL_STDOUT_BYTES: usize = 1024 * 1024;
const MAX_SUBPROCESS_STDERR_BYTES: usize = 64 * 1024;
const WASM_VERIFY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_WASM_VERIFY_STDOUT_BYTES: usize = 256 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
}

fn drain_bounded_stream<R: std::io::Read>(reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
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

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<BoundedCommandOutput, String> {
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
    let stdout_handle = std::thread::spawn(move || drain_bounded_stream(stdout_pipe, max_stdout));
    let stderr_handle = std::thread::spawn(move || drain_bounded_stream(stderr_pipe, max_stderr));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(POLL_INTERVAL);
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
    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

static NEXT_PLUGIN_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_unsafe_plugin_path_char(c: char) -> bool {
    srx_proto::is_invisible_or_control(c) || matches!(c, '\u{FE00}'..='\u{FE0F}')
}

fn validate_plugin_parent_not_symlink(parent: &Path, label: &str) -> Result<(), String> {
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

fn ensure_plugin_dir_no_symlink(dir: &Path, label: &str) -> Result<(), String> {
    if dir.as_os_str().is_empty()
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || dir
            .to_string_lossy()
            .chars()
            .any(is_unsafe_plugin_path_char)
    {
        return Err(format!(
            "{label} path must be non-empty, safe, and must not contain '..'"
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!("{label} must be a non-symlink directory"));
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        validate_plugin_parent_not_symlink(parent, label)?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("create {label} failed: {e}"))?;
    let post = fs::symlink_metadata(dir).map_err(|e| format!("stat {label} failed: {e}"))?;
    if post.file_type().is_symlink() || !post.file_type().is_dir() {
        return Err(format!("{label} must be a non-symlink directory"));
    }
    Ok(())
}

fn write_plugin_file_atomic_nofollow(path: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path
            .to_string_lossy()
            .chars()
            .any(is_unsafe_plugin_path_char)
    {
        return Err(format!(
            "{label} path must be non-empty, safe, and must not contain '..'"
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    validate_plugin_parent_not_symlink(parent, label)?;
    fs::create_dir_all(parent).map_err(|e| format!("create {label} parent failed: {e}"))?;
    validate_plugin_parent_not_symlink(parent, label)?;
    let seq = NEXT_PLUGIN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".srx-plugin-tmp-{}-{}-{seq}",
        std::process::id(),
        now_unix_ns()
    ));
    let write_res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("create temp {label} failed: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp {label} failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("sync temp {label} failed: {e}"))?;
        drop(f);
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(format!("{label} target changed to non-regular file"));
        }
        fs::rename(&tmp_path, path).map_err(|e| format!("rename {label} failed: {e}"))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Scaffold template selector for `srx plugin init --template <template>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitTemplateArg {
    /// Write a minimal plugin.toml manifest only.
    Minimal,
    /// Write plugin.toml plus starter skill, rule, UI slot, and language query files.
    Starter,
}

/// Foreign vendor selector for `srx plugin import --from <vendor>`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum VendorArg {
    Claude,
    Cursor,
    Antigravity,
    Codex,
}

impl From<VendorArg> for ForeignVendor {
    fn from(v: VendorArg) -> Self {
        match v {
            VendorArg::Claude => Self::Claude,
            VendorArg::Cursor => Self::Cursor,
            VendorArg::Antigravity => Self::Antigravity,
            VendorArg::Codex => Self::Codex,
        }
    }
}

/// Surface selector for `srx plugin approve --surface`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SurfaceArg {
    Cli,
    Tui,
    Gui,
    Mobile,
}

impl From<SurfaceArg> for SurfaceKind {
    fn from(v: SurfaceArg) -> Self {
        match v {
            SurfaceArg::Cli => Self::Cli,
            SurfaceArg::Tui => Self::Tui,
            SurfaceArg::Gui => Self::DesktopGui,
            SurfaceArg::Mobile => Self::Mobile,
        }
    }
}

/// Target discriminator for `srx plugin revoke --kind`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum RevokeKindArg {
    PluginId,
    BundleDigest,
    SignerKeyPin,
}

impl From<RevokeKindArg> for PluginRevocationTargetKind {
    fn from(v: RevokeKindArg) -> Self {
        match v {
            RevokeKindArg::PluginId => Self::PluginId,
            RevokeKindArg::BundleDigest => Self::BundleDigest,
            RevokeKindArg::SignerKeyPin => Self::SignerKeyPin,
        }
    }
}

/// Subcommands under `srx plugin crl` (`FF-172`).
#[derive(Debug, Subcommand)]
pub enum CrlAction {
    /// Verify a signed Ed25519 plugin CRL gossip envelope offline.
    Verify {
        /// Path to the JSON CRL gossip envelope file.
        envelope: PathBuf,
        /// Trusted Ed25519 verifying key in 64-character hexadecimal format.
        #[arg(long)]
        pubkey_hex: String,
        /// Optional Unix epoch timestamp in nanoseconds for expiry checks.
        #[arg(long)]
        now_ns: Option<i64>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify and ingest a signed plugin CRL gossip envelope monotonically.
    Ingest {
        /// Path to the JSON CRL gossip envelope file.
        envelope: PathBuf,
        /// Trusted Ed25519 verifying key in 64-character hexadecimal format.
        #[arg(long)]
        pubkey_hex: String,
        /// Optional Unix epoch timestamp in nanoseconds for expiry checks.
        #[arg(long)]
        now_ns: Option<i64>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Route ingestion over live srxd Unix-socket IPC (`0x0F0C`).
        #[arg(long)]
        via_daemon: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx plugin tap` (`FF-170`).
#[derive(Debug, Subcommand)]
pub enum TapAction {
    /// Verify a signed static Sharbh Hub snapshot and persist monotonic tap state.
    Sync {
        #[arg(long)]
        tap_id: String,
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        now_utc: Option<i64>,
        #[arg(long)]
        allow_wasi_plugins: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List synced static Git taps and live CRL freshness.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx plugin`.
#[derive(Debug, Subcommand)]
pub enum PluginAction {
    /// Scaffold a local plugin bundle.
    Init {
        /// Plugin identifier in `<namespace>/<name>` format.
        plugin_id: String,
        /// Target directory (defaults to `./<name>`).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Scaffold template to generate.
        #[arg(long, value_enum, default_value_t = InitTemplateArg::Minimal)]
        template: InitTemplateArg,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Validate plugin.toml, SPDX license, and regular-file BLAKE3 Merkle root.
    Validate {
        /// Path to the plugin bundle directory.
        path: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Print five capability buckets, publisher metadata, and UiSlotTree summary.
    Preview {
        /// Path to the plugin bundle directory.
        path: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List installed plugins from the local kernel store.
    List {
        /// Optional daemon state directory override.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Route command over live srxd Unix-socket IPC (`0x0F01`).
        #[arg(long)]
        via_daemon: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Search installed customizations and catalog entries by keyword.
    Search {
        query: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify and record a local plugin bundle or signed Hub coordinate in srx-kernel.db.
    #[command(visible_alias = "add")]
    Install {
        /// Local plugin bundle directory or Hub coordinate (<tap>/<namespace>/<name>@<version>).
        path: PathBuf,
        /// Optional local signed snapshot.json path for offline/airgap Hub installs.
        #[arg(long)]
        snapshot: Option<PathBuf>,
        /// Optional TufRootMetadata JSON path (defaults to the compiled-in live Trinity TUF root).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Egress tier used when fetching a Hub snapshot or artifact via srx-proxy.
        #[arg(long, default_value = "airgap_local")]
        egress_tier: String,
        /// Mirror index inside the verified Hub manifest.
        #[arg(long, default_value_t = 0)]
        mirror_index: usize,
        /// Optional path to `srx-proxy` binary (defaults to sibling `srx-proxy` or PATH).
        #[arg(long)]
        proxy_bin: Option<PathBuf>,
        /// Require TLS 1.3 X25519MLKEM768 via srx-proxy (fails closed unless pqc-tls archive is linked).
        #[arg(long)]
        pqc_strict_tls: bool,
        /// Optional Unix epoch seconds override for deterministic Hub verification.
        #[arg(long)]
        now_utc: Option<i64>,
        /// Enable Phase 4 WASI 0.3 plugin manifests from Hub snapshots.
        #[arg(long)]
        allow_wasi_plugins: bool,
        /// Optional daemon state directory override.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional bound Tap identifier.
        #[arg(long)]
        tap_id: Option<String>,
        /// Official tap witness timestamp in Unix epoch seconds for 72 h age-gate.
        #[arg(long)]
        tap_first_seen_secs: Option<i64>,
        /// Optional offline Sigstore/Rekor bundle JSON path (`FF-172`).
        #[arg(long)]
        sigstore_bundle: Option<PathBuf>,
        /// Optional offline Sigstore/Rekor TrustedRoot JSON path (`FF-172`).
        #[arg(long)]
        sigstore_root: Option<PathBuf>,
        /// Bypass the 72 h witness age-gate with an audited reason.
        #[arg(long)]
        bypass_age_gate: bool,
        /// Audited reason recorded when --bypass-age-gate is set.
        #[arg(long)]
        reason: Option<String>,
        /// Activate immediately for UserGlobal installs.
        #[arg(long)]
        activate: bool,
        /// Route command over live srxd Unix-socket IPC (`0x0F02`).
        #[arg(long)]
        via_daemon: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Manage signed static Git Taps (Sharbh Hub and custom private taps).
    Tap {
        #[command(subcommand)]
        action: TapAction,
    },
    /// Validate repository .srx/plugins.toml pins against approvals and revocations.
    VerifyRepo {
        /// Path to the repository root containing .srx/plugins.toml.
        repo: PathBuf,
        /// Require a Git repository and read strictly from committed HEAD:.srx/plugins.toml.
        #[arg(long)]
        require_committed_head: bool,
        /// Demote mismatched or unapproved TrustedRepoHead plugins to Dormant.
        #[arg(long)]
        reconcile: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Enable an installed plugin.
    Enable {
        plugin_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Route command over live srxd Unix-socket IPC (`0x0F03`).
        #[arg(long)]
        via_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Disable an active plugin.
    Disable {
        plugin_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Route command over live srxd Unix-socket IPC (`0x0F04`).
        #[arg(long)]
        via_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove (uninstall and purge) an installed plugin.
    Remove {
        plugin_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Route command over live srxd Unix-socket IPC (`0x0F05`).
        #[arg(long)]
        via_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Clear quarantine for a plugin bundle and return it to Active.
    Unquarantine {
        plugin_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Route command over live srxd Unix-socket IPC (`0x0F03`).
        #[arg(long)]
        via_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Record an explicit human approval receipt for a repository plugin digest.
    Approve {
        plugin_id: String,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        repo: PathBuf,
        #[arg(long, value_enum, default_value_t = SurfaceArg::Cli)]
        surface: SurfaceArg,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Route command over live srxd Unix-socket IPC (`0x0F06`).
        #[arg(long)]
        via_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Record a monotonic emergency revocation tombstone.
    Revoke {
        #[arg(long, value_enum)]
        kind: RevokeKindArg,
        #[arg(long)]
        value: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        #[arg(long, default_value = "local")]
        tap_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Route command over live srxd Unix-socket IPC (`0x0F07`).
        #[arg(long)]
        via_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show TrustRank, Cedar policy decision, crlState, and quarantine reason.
    Explain {
        plugin_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Route command over live srxd Unix-socket IPC (`0x0F08`).
        #[arg(long)]
        via_daemon: bool,
        #[arg(long)]
        json: bool,
    },
    /// Display deterministic hook evaluation order.
    Hooks {
        #[arg(long)]
        list: bool,
        /// Optional workspace root to inspect `.agents/hooks.yaml` presence.
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Scan a foreign bundle offline with zero execution (v0.2.0).
    Import {
        #[arg(long, value_enum)]
        from: VendorArg,
        path: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Generate or update a canonical plugins.lock entry for a verified bundle (FF-167).
    Lock {
        /// Path to the plugin bundle directory.
        path: PathBuf,
        /// Optional plugins.lock output file path to create or update.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Resolve an upstream HTTPS URL through [plugins.mirrors] longest-prefix rules (FF-170).
    Mirror {
        /// Upstream HTTPS plugin or tap URL.
        url: String,
        /// Path to a TOML config file containing `[plugins.mirrors]`.
        #[arg(long)]
        config: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify a plugin bundle against its pinned plugins.lock entry (FF-167).
    VerifyLock {
        /// Path to the canonical plugins.lock file.
        lockfile: PathBuf,
        /// Path to the plugin bundle directory.
        bundle: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List active validated UiSlotTree slots from live srxd (`0x0F0B`, FF-169).
    Slots {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect and verify a local plugin bundle in DEV-UNSIGNED mode.
    Dev {
        /// Path to the plugin bundle directory.
        path: PathBuf,
        /// Poll the bundle directory and re-verify on BLAKE3 Merkle changes.
        #[arg(long)]
        watch: bool,
        /// Polling interval in milliseconds for --watch (clamped to 50..=60000).
        #[arg(long, default_value_t = 500)]
        poll_ms: u64,
        /// Stop after this many reload or error transitions in --watch mode.
        #[arg(long)]
        max_reloads: Option<u32>,
        /// Optional daemon state directory override when --via-daemon is set.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Stage each verified bundle into CAS and notify live srxd as Dormant (0x0F02).
        #[arg(long)]
        via_daemon: bool,
        /// Emit machine-readable JSON (NDJSON stream when --watch is set).
        #[arg(long)]
        json: bool,
    },
    /// Re-scan a foreign bundle offline and check or update plugins.lock transpiler drift.
    Reimport {
        #[arg(long, value_enum)]
        from: VendorArg,
        /// Path to the foreign bundle directory.
        path: PathBuf,
        /// Path to the canonical plugins.lock file.
        #[arg(long)]
        lockfile: PathBuf,
        /// Plugin identifier in `<namespace>/<name>` format inside plugins.lock.
        #[arg(long)]
        plugin_id: String,
        /// Rewrite transpiler_tuple in plugins.lock when drift is detected.
        #[arg(long)]
        write: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify or ingest signed plugin CRL gossip envelopes (`FF-172`).
    Crl {
        #[command(subcommand)]
        action: CrlAction,
    },
    /// Parse and validate a strict digest-pinned `oci://` plugin reference (`FF-172`).
    ParseOci {
        /// Digest-pinned `oci://<registry>/<repository>@sha256:<64hex>` URI.
        uri: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Validate a `WasiCapabilityProof` JSON file against `sharbh:core@2.0.0` (`FF-172`).
    VerifyWasi {
        /// Path to the `WasiCapabilityProof` JSON file.
        proof: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify a Hub `WasiPlugin` spec out-of-process via sibling `srx-wasm` (`FF-172`).
    VerifyHubWasi {
        /// Path to the Hub WASI plugin verification spec JSON file.
        spec: PathBuf,
        /// Optional directory containing the sibling `srx-wasm` binary.
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Require a verified offline Sigstore bundle and pinned TrustedRoot.
        #[arg(long)]
        require_sigstore: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Execute an exported function of a verified Hub `WasiPlugin` via sibling `srx-wasm` (`FF-172`).
    InvokeHubWasi {
        /// Path to the Hub WASI plugin verification spec JSON file.
        spec: PathBuf,
        /// Exported `i32` function name to invoke.
        #[arg(long)]
        export: String,
        /// JSON array of `i32` arguments passed to the export.
        #[arg(long, default_value = "[]")]
        args_json: String,
        /// Optional non-symlink directory for ephemeral `0600` `.cwasm` AOT cache entries.
        #[arg(long)]
        cwasm_cache_dir: Option<PathBuf>,
        /// Optional directory containing the sibling `srx-wasm` binary.
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Require a verified offline Sigstore bundle and pinned TrustedRoot.
        #[arg(long)]
        require_sigstore: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify an offline Sigstore/Rekor bundle against a pinned TrustedRoot (`FF-172`).
    VerifySigstore {
        /// Path to the OfflineSigstoreBundle JSON file.
        #[arg(long)]
        bundle: PathBuf,
        /// Path to the OfflineSigstoreTrustedRoot JSON file.
        #[arg(long)]
        trusted_root: PathBuf,
        /// Optional expected artifact SHA-256 hex digest (64 lowercase hex).
        #[arg(long)]
        artifact_sha256: Option<String>,
        /// Optional TufRevocationMetadata JSON file checked against digests and key IDs.
        #[arg(long)]
        revocation: Option<PathBuf>,
        /// Optional pinned UTC timestamp in seconds for CRL expiry and Rekor future checks.
        #[arg(long)]
        now_utc_secs: Option<i64>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Pull a digest-pinned OCI plugin artifact via srx-proxy (`--oci-pull-json`, `FF-172`).
    PullOci {
        /// Digest-pinned `oci://<registry>/<repository>@sha256:<64hex>` URI.
        uri: String,
        /// Destination file path for the verified blob.
        #[arg(long)]
        out: PathBuf,
        /// Egress tier (`airgap`, `lan`, or `internet`). Defaults to fail-closed `airgap`.
        #[arg(long, default_value = "airgap")]
        egress: String,
        /// Explicitly allowlisted OCI registry host (repeatable; must include URI registry).
        #[arg(long = "allow-registry")]
        allow_registries: Vec<String>,
        /// Explicitly allowlisted HTTPS CDN redirect host (repeatable).
        #[arg(long = "allow-redirect-host")]
        allow_redirect_hosts: Vec<String>,
        /// Maximum artifact size in bytes (1..=104857600).
        #[arg(long, default_value_t = srx_kernel::plugin::MAX_BUNDLE_TOTAL_BYTES)]
        max_bytes: u64,
        /// Maximum HTTPS CDN redirects (0..=5).
        #[arg(long, default_value_t = 5)]
        max_redirects: u8,
        /// Optional request timeout in seconds.
        #[arg(long)]
        timeout_secs: Option<u64>,
        /// Optional path to `srx-proxy` binary (defaults to sibling `srx-proxy` or PATH).
        #[arg(long)]
        proxy_bin: Option<PathBuf>,
        /// Require TLS 1.3 X25519MLKEM768 via srx-proxy (fails closed unless pqc-tls archive is linked).
        #[arg(long)]
        pqc_strict_tls: bool,
        /// Validate OCI ref, allowlist, and emit the srx-proxy spec JSON without spawning network I/O.
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Non-destructive plugin health summary attached to `srx doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorPluginSummary {
    pub safe_mode: bool,
    pub installed: usize,
    pub active: usize,
    pub quarantined: usize,
    pub revoked: usize,
    pub stale_crl: usize,
    pub cas_digests_valid: usize,
    pub cas_digests_invalid: usize,
    pub zone0_max_stubs: usize,
    pub zone0_max_tokens: usize,
    pub cedar_plugin_policy_ids: Vec<String>,
    pub legacy_plugin_json_warnings: Vec<String>,
}

fn ensure_sha256_prefixed(digest: &str) -> String {
    if digest.starts_with("sha256:") {
        digest.to_owned()
    } else {
        format!("sha256:{digest}")
    }
}

fn has_legacy_plugin_json_only(dir: &Path) -> bool {
    let has_toml = fs::symlink_metadata(dir.join("plugin.toml")).is_ok();
    let has_json = fs::symlink_metadata(dir.join("plugin.json"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());
    !has_toml && has_json
}

fn gc_unreferenced_plugin_cas(state_dir: &Path, store: &KernelStore) -> usize {
    let Ok(records) = store.list_plugins_installed() else {
        return 0;
    };
    let mut referenced_hex = BTreeSet::new();
    for rec in &records {
        if rec.state == PluginLifecycleState::Purged {
            continue;
        }
        if let Some(hex) = rec
            .bundle_cas_digest
            .strip_prefix("blake3:")
            .filter(|_| is_valid_blake3_prefixed_digest(&rec.bundle_cas_digest))
        {
            referenced_hex.insert(hex.to_owned());
        }
    }
    let cas_root = state_dir.join("plugins").join("cas");
    if !cas_root.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(&cas_root) else {
        return 0;
    };
    let mut reclaimed = 0usize;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name.len() != 64 || !name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        if !referenced_hex.contains(name) && fs::remove_dir_all(&path).is_ok() {
            reclaimed += 1;
        }
    }
    reclaimed
}

fn is_valid_blake3_prefixed_digest(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix("blake3:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_approve_digest(digest: &str) -> bool {
    let Some(hex) = digest
        .strip_prefix("blake3:")
        .or_else(|| digest.strip_prefix("sha256:"))
    else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Reads non-destructive plugin health counts from `srx-kernel.db` if present.
pub fn doctor_plugin_summary(state_dir: &Path, safe_mode: bool) -> DoctorPluginSummary {
    let empty = || DoctorPluginSummary {
        safe_mode,
        installed: 0,
        active: 0,
        quarantined: 0,
        revoked: 0,
        stale_crl: 0,
        cas_digests_valid: 0,
        cas_digests_invalid: 0,
        zone0_max_stubs: srx_kernel::plugin::MAX_ZONE0_SKILL_STUBS,
        zone0_max_tokens: srx_kernel::plugin::MAX_ZONE0_SKILL_TOKENS,
        cedar_plugin_policy_ids: Vec::new(),
        legacy_plugin_json_warnings: Vec::new(),
    };
    let db_path = state_dir.join("srx-kernel.db");
    if !db_path.is_file() {
        return empty();
    }
    let Ok(store) = KernelStore::open(&db_path) else {
        return empty();
    };
    let now_ns = now_unix_ns();
    let records = store.list_plugins_installed().unwrap_or_default();
    let engine = if records.is_empty() {
        None
    } else {
        CedarPolicyEngine::new([0u8; 32]).ok()
    };
    let mut active = 0usize;
    let mut quarantined = 0usize;
    let mut revoked = 0usize;
    let mut stale_crl = 0usize;
    let mut cas_digests_valid = 0usize;
    let mut cas_digests_invalid = 0usize;
    let mut policy_ids = BTreeSet::new();
    let mut legacy_plugin_json_warnings = Vec::new();
    let cas_root = state_dir.join("plugins").join("cas");
    for rec in &records {
        match rec.state {
            PluginLifecycleState::Active => active += 1,
            PluginLifecycleState::Quarantined => quarantined += 1,
            PluginLifecycleState::Revoked => revoked += 1,
            _ => {}
        }
        let mut cas_dir_opt = None;
        if let Some(hex) = rec
            .bundle_cas_digest
            .strip_prefix("blake3:")
            .filter(|_| is_valid_blake3_prefixed_digest(&rec.bundle_cas_digest))
        {
            let cas_dir = cas_root.join(hex);
            if fs::symlink_metadata(&cas_dir).is_ok() {
                let intact = fs::symlink_metadata(&cas_dir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                    && compute_bundle_merkle_blake3(&cas_dir).ok().as_deref()
                        == Some(rec.bundle_cas_digest.as_str());
                if intact {
                    cas_digests_valid += 1;
                } else {
                    cas_digests_invalid += 1;
                }
                cas_dir_opt = Some(cas_dir);
            } else {
                cas_digests_valid += 1;
            }
        } else {
            cas_digests_invalid += 1;
        }
        let legacy_in_cas = cas_dir_opt
            .as_deref()
            .is_some_and(has_legacy_plugin_json_only);
        let legacy_in_src = rec
            .source_uri
            .strip_prefix("file://")
            .is_some_and(|p| has_legacy_plugin_json_only(Path::new(p)));
        if legacy_in_cas || legacy_in_src {
            legacy_plugin_json_warnings.push(format!(
                "{}: legacy plugin.json is deprecated; migrate to plugin.toml (schema_version = 1)",
                rec.plugin_id
            ));
        }
        let crl_state = store
            .evaluate_plugin_crl_state(rec.tap_id.as_deref(), now_ns)
            .unwrap_or(PluginCrlState::UnboundLocal);
        if crl_state == PluginCrlState::Stale {
            stale_crl += 1;
        }
        if let Some(ref eng) = engine {
            let attrs = PluginEntityAttrs {
                plugin_id: rec.plugin_id.clone(),
                cas_digest: rec.bundle_cas_digest.clone(),
                signed: rec.tap_id.is_some(),
                revoked: rec.state == PluginLifecycleState::Revoked,
                quarantined: rec.state == PluginLifecycleState::Quarantined,
                trust_origin: rec.scope.clone(),
                repo_id: String::new(),
                granted_caps: BTreeSet::new(),
            };
            let req = PolicyRequest {
                principal_type: "Plugin".to_owned(),
                principal_id: rec.plugin_id.clone(),
                action: "MountPluginSlot".to_owned(),
                resource_type: "Plugin".to_owned(),
                resource_id: rec.plugin_id.clone(),
                context: PolicyContext {
                    session_id: SessionId([0u8; 16]),
                    autonomy_mode: AutonomyMode::PairXp,
                    sandbox_tier: SandboxTier::Tier2OsSandbox,
                    egress_tier: EgressTier::AirgapLocal,
                    agent_mode: AgentMode::Build,
                    tainted_by_untrusted_read: false,
                    action_consumes_tainted_input: false,
                    target_is_pinned_llm_provider: false,
                    source_trust_rank: rec.trust_rank,
                    action_risk: ActionRisk::ReadOnly,
                    human_approved: false,
                    hardware_biometric_verified: false,
                    voice_confirmed: false,
                    has_verified_tier3_override: false,
                    pinned_allowlist_match: false,
                    room_shared: false,
                    scrubbed_clean: true,
                    surface_kind: SurfaceKind::Cli,
                    peer_role: String::new(),
                    peer_verified: rec.tap_id.is_some(),
                    peer_revoked: false,
                    target_url_scheme: None,
                    target_url_host: None,
                    target_url_path: None,
                    expected_source_digest: None,
                    declassification: None,
                },
            };
            if let Ok(decision) =
                eng.evaluate_with_plugin_attrs(&req, Some(&attrs), crl_state, now_ns)
            {
                for id in decision.determining_policy_ids {
                    policy_ids.insert(id);
                }
            }
        }
    }
    DoctorPluginSummary {
        safe_mode,
        installed: records.len(),
        active,
        quarantined,
        revoked,
        stale_crl,
        cas_digests_valid,
        cas_digests_invalid,
        zone0_max_stubs: srx_kernel::plugin::MAX_ZONE0_SKILL_STUBS,
        zone0_max_tokens: srx_kernel::plugin::MAX_ZONE0_SKILL_TOKENS,
        cedar_plugin_policy_ids: policy_ids.into_iter().collect(),
        legacy_plugin_json_warnings,
    }
}

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn open_kernel_store(state_dir: Option<PathBuf>) -> Result<KernelStore, String> {
    let dir = state_dir.unwrap_or_else(crate::default_state_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("create state_dir failed: {e}"))?;
    KernelStore::open(&dir.join("srx-kernel.db")).map_err(|e| format!("open kernel db failed: {e}"))
}

fn build_dev_json_payload(
    parsed: &srx_kernel::plugin::ParsedPluginManifest,
    merkle: &str,
    event: Option<&str>,
    reload_count: Option<u32>,
    daemon_resp: Option<&PluginActionResp>,
) -> serde_json::Value {
    let m = &parsed.manifest;
    let mut obj = serde_json::json!({
        "mode": "DEV-UNSIGNED",
        "plugin_id": m.id,
        "version": m.version,
        "spdx_license": m.spdx_license,
        "spdx_allowlisted": parsed.spdx_allowlisted,
        "bundle_merkle_blake3": merkle,
        "manifest_jcs_sha256": parsed.manifest_jcs_sha256,
        "contributions": {
            "skills": m.skills.len(),
            "rules": m.rules.len(),
            "subagents": m.subagents.len(),
            "hooks": m.hooks.len(),
            "mcp_servers": m.mcp_servers.len(),
            "themes": m.themes.len(),
            "languages": m.languages.len(),
            "ui_slots": m.ui_slots.len(),
            "wasm_components": m.wasm_components.len(),
        },
        "warnings": parsed.upgrade_warnings,
    });
    if let Some(map) = obj.as_object_mut() {
        if let (Some(ev), Some(count)) = (event, reload_count) {
            map.insert("event".to_owned(), serde_json::json!(ev));
            map.insert("reload_count".to_owned(), serde_json::json!(count));
            map.insert("valid".to_owned(), serde_json::json!(true));
        }
        if let Some(resp) = daemon_resp {
            map.insert("daemon_staged".to_owned(), serde_json::json!(true));
            map.insert(
                "daemon_state".to_owned(),
                serde_json::json!(resp.state.as_str()),
            );
        }
    }
    obj
}

fn print_dev_summary(
    label: &str,
    parsed: &srx_kernel::plugin::ParsedPluginManifest,
    merkle: &str,
    daemon_resp: Option<&PluginActionResp>,
) {
    let m = &parsed.manifest;
    println!(
        "{label} {}@{} spdx={} allowlisted={} merkle={merkle}",
        m.id, m.version, m.spdx_license, parsed.spdx_allowlisted
    );
    println!("  manifest_jcs_sha256={}", parsed.manifest_jcs_sha256);
    if let Some(resp) = daemon_resp {
        println!("  daemon_staged=true state={}", resp.state.as_str());
    }
    for w in &parsed.upgrade_warnings {
        println!("  warning: {w}");
    }
}

fn stage_dev_bundle_via_daemon(
    state_dir: &Path,
    bundle_path: &Path,
    parsed: &srx_kernel::plugin::ParsedPluginManifest,
    merkle: &str,
) -> Result<PluginActionResp, String> {
    let _cas_dir = stage_and_commit_plugin_cas(state_dir, bundle_path, merkle)?;
    let req = PluginInstallReq {
        plugin_id: parsed.manifest.id.clone(),
        bundle_cas_digest: merkle.to_owned(),
        manifest_jcs_sha256: ensure_sha256_prefixed(&parsed.manifest_jcs_sha256),
        scope: "UserGlobal".to_owned(),
        trust_rank: TrustRank::UntrustedExternal,
        license_spdx: parsed.manifest.spdx_license.clone(),
        source_uri: format!("file://{}", bundle_path.display()),
        tap_id: None,
        activate: false,
        signer_key_pin: None,
    };
    crate::client::rpc_call(
        state_dir,
        SocketPlane::Client,
        rpc_kind::PLUGIN_INSTALL,
        &req,
    )
}

fn emit_dev_watch_ok(
    json: bool,
    event: &str,
    reload_count: u32,
    parsed: &srx_kernel::plugin::ParsedPluginManifest,
    merkle: &str,
    daemon_resp: Option<&PluginActionResp>,
) -> Result<(), String> {
    if json {
        let line = serde_json::to_string(&build_dev_json_payload(
            parsed,
            merkle,
            Some(event),
            Some(reload_count),
            daemon_resp,
        ))
        .map_err(|e| format!("serialize dev event failed: {e}"))?;
        println!("{line}");
    } else {
        print_dev_summary(
            &format!("DEV-UNSIGNED [{event} #{reload_count}]"),
            parsed,
            merkle,
            daemon_resp,
        );
    }
    std::io::stdout()
        .flush()
        .map_err(|e| format!("flush stdout failed: {e}"))
}

fn emit_dev_watch_err(json: bool, event: &str, reload_count: u32, err: &str) -> Result<(), String> {
    if json {
        let line = serde_json::to_string(&serde_json::json!({
            "mode": "DEV-UNSIGNED",
            "event": event,
            "reload_count": reload_count,
            "valid": false,
            "error": err,
        }))
        .map_err(|e| format!("serialize dev error failed: {e}"))?;
        println!("{line}");
    } else {
        println!("DEV-UNSIGNED [{event} #{reload_count}] ERROR: {err}");
    }
    std::io::stdout()
        .flush()
        .map_err(|e| format!("flush stdout failed: {e}"))
}

fn load_and_verify_bundle(
    path: &Path,
) -> Result<(srx_kernel::plugin::ParsedPluginManifest, String), String> {
    let toml_path = path.join("plugin.toml");
    let json_path = path.join("plugin.json");
    let known = BTreeSet::new();
    let parsed = if fs::symlink_metadata(&toml_path).is_ok() {
        let raw_bytes = crate::hub::read_regular_bounded(
            &toml_path,
            srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES,
            "plugin.toml",
        )?;
        let raw = String::from_utf8(raw_bytes)
            .map_err(|e| format!("plugin.toml is not valid UTF-8: {e}"))?;
        parse_plugin_toml(&raw, &known, false).map_err(|e| format!("invalid plugin.toml: {e}"))?
    } else if fs::symlink_metadata(&json_path).is_ok() {
        let raw_bytes = crate::hub::read_regular_bounded(
            &json_path,
            srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES,
            "plugin.json",
        )?;
        let legacy: srx_kernel::plugin::PluginBundleManifest =
            serde_json::from_slice(&raw_bytes)
                .map_err(|e| format!("invalid legacy plugin.json: {e}"))?;
        srx_kernel::plugin::from_legacy_plugin_json(&legacy, "legacy", "Apache-2.0", &known)
            .map_err(|e| format!("invalid legacy plugin.json: {e}"))?
    } else {
        let raw_bytes = crate::hub::read_regular_bounded(
            &toml_path,
            srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES,
            "plugin.toml",
        )?;
        let raw = String::from_utf8(raw_bytes)
            .map_err(|e| format!("plugin.toml is not valid UTF-8: {e}"))?;
        parse_plugin_toml(&raw, &known, false).map_err(|e| format!("invalid plugin.toml: {e}"))?
    };
    if !parsed.manifest.languages.is_empty() {
        srx_kernel::plugin::validate_language_plugin_bundle(path, &parsed)
            .map_err(|e| format!("{e}"))?;
    }
    if !parsed.manifest.themes.is_empty() {
        srx_kernel::plugin::validate_theme_plugin_bundle(path, &parsed)
            .map_err(|e| format!("{e}"))?;
    }
    if !parsed.manifest.wasm_components.is_empty() {
        srx_kernel::plugin::validate_wasm_components_bundle(path, &parsed)
            .map_err(|e| format!("{e}"))?;
    }
    srx_kernel::plugin::validate_declarative_plugin_assets_bundle(path, &parsed)
        .map_err(|e| format!("{e}"))?;
    let merkle =
        compute_bundle_merkle_blake3(path).map_err(|e| format!("merkle check failed: {e}"))?;
    Ok((parsed, merkle))
}

fn set_dir_mode_0700(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {} failed: {e}", path.display()))?;
    }
    let _ = path;
    Ok(())
}

fn set_file_mode_0400(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o400))
            .map_err(|e| format!("chmod 0400 {} failed: {e}", path.display()))?;
    }
    let _ = path;
    Ok(())
}

fn copy_bundle_dir_safe(
    src_dir: &Path,
    dst_dir: &Path,
    depth: usize,
    file_count: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    if depth > srx_kernel::plugin::MAX_BUNDLE_DEPTH {
        return Err(format!(
            "plugin bundle nesting exceeds max depth ({})",
            srx_kernel::plugin::MAX_BUNDLE_DEPTH
        ));
    }
    let entries = fs::read_dir(src_dir).map_err(|e| format!("read bundle dir failed: {e}"))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("read bundle entry failed: {e}"))?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("stat bundle entry {} failed: {e}", src_path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!(
                "plugin bundle contains forbidden symlink: {}",
                src_path.display()
            ));
        }
        if ft.is_dir() {
            fs::create_dir(&dst_path)
                .map_err(|e| format!("create CAS subdir {} failed: {e}", dst_path.display()))?;
            set_dir_mode_0700(&dst_path)?;
            copy_bundle_dir_safe(&src_path, &dst_path, depth + 1, file_count, total_bytes)?;
            continue;
        }
        if !ft.is_file() {
            return Err(format!(
                "plugin bundle contains non-regular file: {}",
                src_path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if meta.nlink() > 1 {
                return Err(format!(
                    "plugin bundle contains forbidden hardlink: {}",
                    src_path.display()
                ));
            }
        }
        *file_count += 1;
        if *file_count > srx_kernel::plugin::MAX_BUNDLE_FILES {
            return Err(format!(
                "plugin bundle exceeds max file count ({})",
                srx_kernel::plugin::MAX_BUNDLE_FILES
            ));
        }
        let remaining = srx_kernel::plugin::MAX_BUNDLE_TOTAL_BYTES.saturating_sub(*total_bytes);
        if meta.len() > remaining {
            return Err(format!(
                "plugin bundle exceeds max total size ({} bytes)",
                srx_kernel::plugin::MAX_BUNDLE_TOTAL_BYTES
            ));
        }
        let mut src_opts = OpenOptions::new();
        src_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            src_opts
                .custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
        }
        let src_file = src_opts
            .open(&src_path)
            .map_err(|e| format!("open bundle file {} failed: {e}", src_path.display()))?;
        let post_meta = src_file
            .metadata()
            .map_err(|e| format!("fstat bundle file {} failed: {e}", src_path.display()))?;
        if !post_meta.file_type().is_file() {
            return Err(format!(
                "plugin bundle contains non-regular file: {}",
                src_path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if (meta.dev(), meta.ino()) != (post_meta.dev(), post_meta.ino()) {
                return Err(format!(
                    "plugin bundle file changed during open: {}",
                    src_path.display()
                ));
            }
            if post_meta.nlink() > 1 {
                return Err(format!(
                    "plugin bundle contains forbidden hardlink: {}",
                    src_path.display()
                ));
            }
        }
        let mut bytes =
            Vec::with_capacity(usize::try_from(post_meta.len().min(remaining)).unwrap_or(0));
        src_file
            .take(remaining.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read bundle file {} failed: {e}", src_path.display()))?;
        if (bytes.len() as u64) > remaining {
            return Err(format!(
                "plugin bundle exceeds max total size ({} bytes)",
                srx_kernel::plugin::MAX_BUNDLE_TOTAL_BYTES
            ));
        }
        *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        let mut dst_opts = OpenOptions::new();
        dst_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            dst_opts.mode(0o600);
        }
        let mut dst_file = dst_opts
            .open(&dst_path)
            .map_err(|e| format!("create CAS file {} failed: {e}", dst_path.display()))?;
        dst_file
            .write_all(&bytes)
            .map_err(|e| format!("write CAS file {} failed: {e}", dst_path.display()))?;
        drop(dst_file);
        set_file_mode_0400(&dst_path)?;
    }
    Ok(())
}

fn stage_and_commit_plugin_cas(
    state_dir: &Path,
    source_dir: &Path,
    expected_merkle: &str,
) -> Result<PathBuf, String> {
    let hex = expected_merkle
        .strip_prefix("blake3:")
        .filter(|_| is_valid_blake3_prefixed_digest(expected_merkle))
        .ok_or_else(|| format!("invalid bundle_cas_digest: {expected_merkle}"))?;
    let plugins_root = state_dir.join("plugins");
    let cas_root = plugins_root.join("cas");
    let staging_root = plugins_root.join("staging");
    let target_cas = cas_root.join(hex);

    fs::create_dir_all(&cas_root).map_err(|e| format!("create CAS dir failed: {e}"))?;
    fs::create_dir_all(&staging_root).map_err(|e| format!("create staging dir failed: {e}"))?;
    set_dir_mode_0700(&plugins_root)?;
    set_dir_mode_0700(&cas_root)?;
    set_dir_mode_0700(&staging_root)?;

    if fs::symlink_metadata(&target_cas).is_ok() {
        let meta = fs::symlink_metadata(&target_cas)
            .map_err(|e| format!("stat existing CAS dir failed: {e}"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "existing CAS entry {} is not a regular directory",
                target_cas.display()
            ));
        }
        let actual = compute_bundle_merkle_blake3(&target_cas)
            .map_err(|e| format!("CAS integrity verification failed: {e}"))?;
        if actual != expected_merkle {
            return Err(format!(
                "CAS tamper detected at {}: expected {expected_merkle}, got {actual}",
                target_cas.display()
            ));
        }
        return Ok(target_cas);
    }

    let pid = std::process::id();
    let nanos = now_unix_ns();
    let mut stage_dir = None;
    for attempt in 0u32..16 {
        let candidate = staging_root.join(format!("tmp-{pid}-{nanos}-{attempt}"));
        match fs::create_dir(&candidate) {
            Ok(()) => {
                stage_dir = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create staging subdir failed: {e}")),
        }
    }
    let stage_dir = stage_dir.ok_or_else(|| "could not allocate unique staging dir".to_owned())?;
    set_dir_mode_0700(&stage_dir)?;

    let mut file_count = 0usize;
    let mut total_bytes = 0u64;
    if let Err(err) =
        copy_bundle_dir_safe(source_dir, &stage_dir, 0, &mut file_count, &mut total_bytes)
    {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    let staged_merkle = match compute_bundle_merkle_blake3(&stage_dir) {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(format!("staged CAS merkle verification failed: {e}"));
        }
    };
    if staged_merkle != expected_merkle {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(format!(
            "source bundle changed during staging (expected {expected_merkle}, got {staged_merkle})"
        ));
    }

    match fs::rename(&stage_dir, &target_cas) {
        Ok(()) => Ok(target_cas),
        Err(rename_err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            if fs::symlink_metadata(&target_cas).is_ok() {
                let actual = compute_bundle_merkle_blake3(&target_cas)
                    .map_err(|e| format!("concurrent CAS verification failed: {e}"))?;
                if actual == expected_merkle {
                    return Ok(target_cas);
                }
            }
            Err(format!("atomic CAS commit failed: {rename_err}"))
        }
    }
}

fn load_repo_plugins_toml_trusted(
    repo: &Path,
    require_committed_head: bool,
) -> Result<(String, &'static str), String> {
    let has_git = fs::symlink_metadata(repo.join(".git")).is_ok();
    if has_git {
        let repo_str = repo
            .to_str()
            .ok_or_else(|| "repo path must be valid UTF-8".to_owned())?;
        let mut cmd = Command::new("git");
        cmd.env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .args([
                "-C",
                repo_str,
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "show",
                "HEAD:.srx/plugins.toml",
            ]);
        let output = run_command_bounded(
            &mut cmd,
            GIT_SHOW_TIMEOUT,
            srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES,
            MAX_SUBPROCESS_STDERR_BYTES,
        )
        .map_err(|e| format!("failed to run git show HEAD:.srx/plugins.toml: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "failed to read committed HEAD:.srx/plugins.toml: {}",
                stderr.trim()
            ));
        }
        if output.stdout_truncated
            || output.stdout.len() > srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES
        {
            return Err(format!(
                "HEAD:.srx/plugins.toml exceeds {} bytes",
                srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES
            ));
        }
        let raw = String::from_utf8(output.stdout)
            .map_err(|e| format!("HEAD:.srx/plugins.toml is not valid UTF-8: {e}"))?;
        return Ok((raw, "committed_head"));
    }
    if require_committed_head {
        return Err(
            "PlainFolder repository rejected: --require-committed-head requires a Git repository with committed HEAD:.srx/plugins.toml"
                .to_owned(),
        );
    }
    let cfg_path = repo.join(".srx").join("plugins.toml");
    let raw_bytes = crate::hub::read_regular_bounded(
        &cfg_path,
        srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES,
        "plugins.toml",
    )?;
    let raw = String::from_utf8(raw_bytes)
        .map_err(|e| format!("plugins.toml is not valid UTF-8: {e}"))?;
    Ok((raw, "working_tree"))
}

fn emit_json<T: Serialize>(value: &T) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Dispatches `srx plugin <action>` respecting global `--safe-mode` / `--no-plugins`.
pub fn cmd_plugin(action: PluginAction, safe_mode: bool) -> ExitCode {
    match run_plugin(action, safe_mode) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_plugin(action: PluginAction, safe_mode: bool) -> Result<(), String> {
    match action {
        PluginAction::Init {
            plugin_id,
            dir,
            template,
            json,
        } => {
            validate_plugin_id(&plugin_id, false).map_err(|e| format!("{e}"))?;
            let short = plugin_id.split('/').nth(1).unwrap_or("plugin");
            let target = dir.unwrap_or_else(|| PathBuf::from(short));
            ensure_plugin_dir_no_symlink(&target, "plugin init dir")?;
            let manifest_path = target.join("plugin.toml");
            let (template_name, created_files) = match template {
                InitTemplateArg::Minimal => {
                    let toml_body = format!(
                        "schema_version = 1\nid = \"{plugin_id}\"\nname = \"{short}\"\nversion = \"0.1.0\"\nspdx_license = \"MIT\"\ndescription = \"Local Sharbh plugin\"\n"
                    );
                    write_plugin_file_atomic_nofollow(
                        &manifest_path,
                        toml_body.as_bytes(),
                        "plugin.toml",
                    )?;
                    ("minimal", vec!["plugin.toml"])
                }
                InitTemplateArg::Starter => {
                    for sub in ["rules", "ui", "queries"] {
                        ensure_plugin_dir_no_symlink(&target.join(sub), sub)?;
                    }
                    let toml_body = format!(
                        "schema_version = 1\nid = \"{plugin_id}\"\nname = \"{short}\"\nversion = \"0.1.0\"\nspdx_license = \"Apache-2.0\"\ndescription = \"Starter Sharbh plugin\"\nskills = [\"SKILL.md\"]\nrules = [\"rules/conventions.md\"]\nui_slots = [\"ui/status.json\"]\nlanguages = [\"queries/highlights.scm\"]\n"
                    );
                    let skill_body = format!(
                        "---\nname: {short}-helper\ndescription: Run manual starter workflow.\n---\n\n# {short} Helper\n\nRun this skill manually when the task matches this plugin.\n"
                    );
                    let rule_body =
                        "# Conventions\n\nKeep functions short and avoid unsafe code.\n";
                    let slot_body = format!(
                        "{{\"schema_version\":1,\"plugin_id\":\"{plugin_id}\",\"slot_id\":\"status\",\"title\":\"{short}\",\"nodes\":[{{\"Text\":\"Ready\"}}]}}\n"
                    );
                    let query_body = "(identifier) @variable\n";
                    write_plugin_file_atomic_nofollow(
                        &manifest_path,
                        toml_body.as_bytes(),
                        "plugin.toml",
                    )?;
                    write_plugin_file_atomic_nofollow(
                        &target.join("SKILL.md"),
                        skill_body.as_bytes(),
                        "SKILL.md",
                    )?;
                    write_plugin_file_atomic_nofollow(
                        &target.join("rules/conventions.md"),
                        rule_body.as_bytes(),
                        "rules/conventions.md",
                    )?;
                    write_plugin_file_atomic_nofollow(
                        &target.join("ui/status.json"),
                        slot_body.as_bytes(),
                        "ui/status.json",
                    )?;
                    write_plugin_file_atomic_nofollow(
                        &target.join("queries/highlights.scm"),
                        query_body.as_bytes(),
                        "queries/highlights.scm",
                    )?;
                    (
                        "starter",
                        vec![
                            "plugin.toml",
                            "SKILL.md",
                            "rules/conventions.md",
                            "ui/status.json",
                            "queries/highlights.scm",
                        ],
                    )
                }
            };
            if json {
                emit_json(&serde_json::json!({
                    "plugin_id": plugin_id,
                    "path": manifest_path.display().to_string(),
                    "schema_version": 1,
                    "template": template_name,
                    "files": created_files,
                }))?;
            } else {
                println!(
                    "Initialized {plugin_id} ({template_name}) at {}",
                    manifest_path.display()
                );
            }
            Ok(())
        }
        PluginAction::Validate { path, json } => {
            let (parsed, merkle) = load_and_verify_bundle(&path)?;
            if json {
                emit_json(&serde_json::json!({
                    "valid": true,
                    "plugin_id": parsed.manifest.id,
                    "version": parsed.manifest.version,
                    "license_spdx": parsed.manifest.spdx_license,
                    "bundle_cas_digest": merkle,
                    "manifest_jcs_sha256": parsed.manifest_jcs_sha256,
                    "deprecated_plugin_json": parsed.deprecated_plugin_json,
                    "warnings": parsed.upgrade_warnings,
                }))?;
            } else {
                println!("OK: {} ({merkle})", parsed.manifest.id);
                for w in &parsed.upgrade_warnings {
                    println!("WARN: {w}");
                }
            }
            Ok(())
        }
        PluginAction::Preview { path, json } => {
            let (parsed, merkle) = load_and_verify_bundle(&path)?;
            let prompt = PluginApprovalPrompt {
                plugin_id: parsed.manifest.id.clone(),
                bundle_cas_digest: merkle.clone(),
                license_spdx: parsed.manifest.spdx_license.clone(),
                trust_rank: TrustRank::VerifiedArtifact,
                crl_state: PluginCrlState::UnboundLocal,
                publisher_age_summary: "UserGlobalLocal (age-gate exempt)".to_owned(),
                buckets: PluginApprovalBuckets {
                    files: Vec::new(),
                    network_egress: Vec::new(),
                    commands_hooks: parsed.manifest.hooks.clone(),
                    tools_mcp: parsed.manifest.mcp_servers.clone(),
                    ui_surfaces: if parsed.manifest.ui_slots.is_empty() {
                        vec!["UiSlotTree".to_owned()]
                    } else {
                        parsed.manifest.ui_slots.clone()
                    },
                },
            };
            let plan = plan_plugin_approval_for_surface(&prompt, SurfaceKind::Cli, false);
            if json {
                emit_json(&serde_json::json!({
                    "prompt": prompt,
                    "surface_plan": plan,
                }))?;
            } else {
                println!("Preview for {} ({merkle})", parsed.manifest.id);
                println!("  Files:          {}", prompt.buckets.files.len());
                println!("  Network/Egress: {}", prompt.buckets.network_egress.len());
                println!("  Commands/Hooks: {}", prompt.buckets.commands_hooks.len());
                println!("  Tools/MCP:      {}", prompt.buckets.tools_mcp.len());
                println!(
                    "  UI Surfaces:    {}",
                    prompt.buckets.ui_surfaces.join(", ")
                );
                println!(
                    "  Publisher/Age:  {} ({})",
                    prompt.license_spdx, prompt.publisher_age_summary
                );
                println!("  Approve hint:   {}", plan.action_hint);
            }
            Ok(())
        }
        PluginAction::List {
            state_dir,
            via_daemon,
            json,
        } => {
            if via_daemon {
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: PluginListResp = crate::client::rpc_call_empty(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::PLUGIN_LIST,
                )?;
                if json {
                    emit_json(&resp)?;
                } else {
                    println!(
                        "Plugins (via_daemon=true, safe_mode={}, count={}):",
                        resp.safe_mode,
                        resp.plugins.len()
                    );
                    for p in &resp.plugins {
                        println!(
                            "  {} [{}] crl={} {}",
                            p.plugin_id,
                            p.state.as_str(),
                            p.crl_state.as_cedar_str(),
                            p.bundle_cas_digest
                        );
                    }
                }
                return Ok(());
            }
            let store = open_kernel_store(state_dir)?;
            let now_ns = now_unix_ns();
            let records = store.list_plugins_installed().map_err(|e| e.to_string())?;
            let rows: Vec<serde_json::Value> = records
                .into_iter()
                .map(|r| {
                    let crl = store
                        .evaluate_plugin_crl_state(r.tap_id.as_deref(), now_ns)
                        .unwrap_or(PluginCrlState::Stale);
                    serde_json::json!({
                        "plugin_id": r.plugin_id,
                        "bundle_cas_digest": r.bundle_cas_digest,
                        "scope": r.scope,
                        "state": r.state.as_str(),
                        "trust_rank": format!("{:?}", r.trust_rank),
                        "license_spdx": r.license_spdx,
                        "crl_state": crl.as_cedar_str(),
                    })
                })
                .collect();
            if json {
                emit_json(&serde_json::json!({
                    "safe_mode": safe_mode,
                    "plugins": rows,
                }))?;
            } else {
                println!("Plugins (safe_mode={safe_mode}, count={}):", rows.len());
                for row in rows {
                    println!(
                        "  {} [{}] crl={} {}",
                        row["plugin_id"].as_str().unwrap_or(""),
                        row["state"].as_str().unwrap_or(""),
                        row["crl_state"].as_str().unwrap_or(""),
                        row["bundle_cas_digest"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        PluginAction::Search {
            query,
            state_dir,
            json,
        } => crate::antigravity_cli::cmd_plugin(crate::antigravity_cli::PluginAction::Search {
            query,
            state_dir,
            json,
        }),
        PluginAction::Install {
            path,
            snapshot,
            root,
            egress_tier,
            mirror_index,
            proxy_bin,
            pqc_strict_tls,
            now_utc,
            allow_wasi_plugins,
            state_dir,
            tap_id,
            tap_first_seen_secs,
            sigstore_bundle,
            sigstore_root,
            bypass_age_gate,
            reason,
            activate,
            via_daemon,
            json,
        } => {
            if activate && safe_mode {
                return Err(
                    "cannot activate plugin while --safe-mode or --no-plugins is set".to_owned(),
                );
            }
            let target_state_dir = state_dir.unwrap_or_else(crate::default_state_dir);
            let raw_path = path.to_string_lossy();
            let staged_hub = if fs::symlink_metadata(&path).is_err() {
                match parse_hub_coordinate(&raw_path) {
                    Some(coord) => Some(stage_hub_coordinate_bundle(
                        &coord,
                        &target_state_dir,
                        &HubInstallOptions {
                            snapshot: snapshot.as_deref(),
                            root: root.as_deref(),
                            egress_tier: &egress_tier,
                            mirror_index,
                            proxy_bin: proxy_bin.as_deref(),
                            pqc_strict_tls,
                            now_utc,
                            allow_wasi_plugins,
                        },
                    )?),
                    None => None,
                }
            } else {
                None
            };
            let bundle_path = staged_hub
                .as_ref()
                .map(|s| s.bundle_dir.as_path())
                .unwrap_or(path.as_path());
            let effective_tap_id = tap_id.or_else(|| staged_hub.as_ref().map(|s| s.tap_id.clone()));
            let effective_source_uri = staged_hub
                .as_ref()
                .map(|s| s.source_uri.clone())
                .unwrap_or_else(|| format!("file://{}", path.display()));
            let effective_signer_pin = staged_hub.as_ref().map(|s| s.signer_key_pin.clone());
            let (parsed, merkle) = load_and_verify_bundle(bundle_path)?;
            if let Some(s) = now_utc
                && s <= 0
            {
                return Err("--now-utc must be positive".to_owned());
            }
            let now_ns = match now_utc {
                Some(s) => s
                    .checked_mul(1_000_000_000)
                    .ok_or_else(|| "--now-utc overflows i64 nanoseconds".to_owned())?,
                None => now_unix_ns(),
            };
            struct VerifiedInstallSigstore {
                verified: srx_policy::VerifiedSigstoreBundle,
                tlog_public_key_hex: String,
                signer_public_key_hex: String,
                signer_key_pin: String,
            }
            let verified_sigstore = match (sigstore_bundle.as_deref(), sigstore_root.as_deref()) {
                (Some(bundle_file), Some(root_path)) => {
                    let bundle_bytes = crate::hub::read_regular_bounded(
                        bundle_file,
                        srx_policy::MAX_SIGSTORE_BUNDLE_BYTES,
                        "sigstore-bundle.json",
                    )?;
                    let root_bytes = crate::hub::read_regular_bounded(
                        root_path,
                        srx_policy::MAX_SIGSTORE_BUNDLE_BYTES,
                        "sigstore-trusted-root.json",
                    )?;
                    let bundle: srx_policy::OfflineSigstoreBundle =
                        serde_json::from_slice(&bundle_bytes)
                            .map_err(|e| format!("invalid OfflineSigstoreBundle JSON: {e}"))?;
                    let root: srx_policy::OfflineSigstoreTrustedRoot =
                        serde_json::from_slice(&root_bytes)
                            .map_err(|e| format!("invalid OfflineSigstoreTrustedRoot JSON: {e}"))?;
                    let expected_jcs_hex = parsed
                        .manifest_jcs_sha256
                        .strip_prefix("sha256:")
                        .unwrap_or(&parsed.manifest_jcs_sha256);
                    let verified = srx_policy::verify_offline_sigstore_bundle(
                        &bundle,
                        &root,
                        Some(expected_jcs_hex),
                    )
                    .map_err(|e| format!("offline Sigstore verification failed: {e}"))?;
                    if verified.rekor_integrated_ns > now_ns {
                        return Err("Sigstore Rekor integrated time is in the future".to_owned());
                    }
                    let signer_public_key_hex = root
                        .signer_identities
                        .iter()
                        .find(|s| s.id == verified.signer_id)
                        .map(|s| s.public_key_hex.to_ascii_lowercase())
                        .unwrap_or_default();
                    let tlog_public_key_hex = root.tlog_public_key_hex.to_ascii_lowercase();
                    let signer_key_pin = format!("sigstore:{signer_public_key_hex}");
                    if let Some(ref hub) = staged_hub {
                        let crl = &hub.verified_snapshot.revocation;
                        if is_tuf_key_revoked(crl, &verified.signer_id)
                            || is_tuf_key_revoked(crl, &verified.tlog_id)
                            || is_tuf_key_revoked(crl, &tlog_public_key_hex)
                            || is_tuf_key_revoked(crl, &signer_public_key_hex)
                        {
                            return Err(format!(
                                "Sigstore key or transparency log is revoked by TUF CRL epoch {}",
                                crl.epoch
                            ));
                        }
                    }
                    Some(VerifiedInstallSigstore {
                        verified,
                        tlog_public_key_hex,
                        signer_public_key_hex,
                        signer_key_pin,
                    })
                }
                (None, None) => None,
                _ => {
                    return Err(
                        "both --sigstore-bundle and --sigstore-root are required together"
                            .to_owned(),
                    );
                }
            };
            let verified_rekor_ns = verified_sigstore
                .as_ref()
                .map(|v| v.verified.rekor_integrated_ns);
            let effective_signer_pin = effective_signer_pin
                .or_else(|| verified_sigstore.as_ref().map(|v| v.signer_key_pin.clone()));
            let check_age_gate = if staged_hub.is_some() {
                tap_first_seen_secs.is_some() || verified_rekor_ns.is_some()
            } else {
                effective_tap_id.is_some() || verified_rekor_ns.is_some()
            };
            if check_age_gate {
                let outcome = evaluate_witness_age_gate(&WitnessAgeGateInput {
                    is_direct_user_local: false,
                    now_ns,
                    min_age_secs: DEFAULT_AGE_GATE_SECS,
                    rekor_integrated_ns: verified_rekor_ns,
                    official_tap_first_seen_ns: tap_first_seen_secs
                        .map(|s| s.saturating_mul(1_000_000_000)),
                    local_first_seen_ns: None,
                    bypass_reason: if bypass_age_gate { reason } else { None },
                });
                if !outcome.allowed {
                    return Err(format!(
                        "witness age-gate blocked install: {}",
                        outcome.reason
                    ));
                }
            }
            let manifest_jcs_sha256 = ensure_sha256_prefixed(&parsed.manifest_jcs_sha256);
            if via_daemon {
                let _cas_dir =
                    stage_and_commit_plugin_cas(&target_state_dir, bundle_path, &merkle)?;
                let req = PluginInstallReq {
                    plugin_id: parsed.manifest.id.clone(),
                    bundle_cas_digest: merkle.clone(),
                    manifest_jcs_sha256,
                    scope: "UserGlobal".to_owned(),
                    trust_rank: TrustRank::VerifiedArtifact,
                    license_spdx: parsed.manifest.spdx_license.clone(),
                    source_uri: effective_source_uri,
                    tap_id: effective_tap_id,
                    activate,
                    signer_key_pin: effective_signer_pin,
                };
                let resp: PluginActionResp = crate::client::rpc_call(
                    &target_state_dir,
                    SocketPlane::Client,
                    rpc_kind::PLUGIN_INSTALL,
                    &req,
                )?;
                if json {
                    emit_json(&resp)?;
                } else {
                    println!(
                        "Installed {} as {} ({merkle})",
                        resp.plugin_id,
                        resp.state.as_str()
                    );
                    if parsed.deprecated_plugin_json {
                        for w in &parsed.upgrade_warnings {
                            println!("WARN: {w}");
                        }
                    }
                }
                return Ok(());
            }
            let store = open_kernel_store(Some(target_state_dir.clone()))?;
            if let Some(ref hub) = staged_hub {
                store
                    .sync_verified_hub_tap(
                        &hub.tap_id,
                        &hub.trust_root_sha256,
                        &hub.verified_snapshot.root,
                        &hub.verified_snapshot.timestamp,
                        &hub.verified_snapshot.snapshot,
                        &hub.verified_snapshot.revocation,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?;
            }
            if store
                .is_plugin_revoked(
                    &parsed.manifest.id,
                    &merkle,
                    effective_signer_pin.as_deref(),
                    now_ns,
                )
                .map_err(|e| e.to_string())?
            {
                return Err(format!(
                    "plugin `{}` or digest is revoked",
                    parsed.manifest.id
                ));
            }
            if let Some(ref sig) = verified_sigstore {
                for candidate in [
                    sig.signer_key_pin.as_str(),
                    sig.verified.signer_id.as_str(),
                    sig.verified.tlog_id.as_str(),
                    sig.tlog_public_key_hex.as_str(),
                    sig.signer_public_key_hex.as_str(),
                ] {
                    if !candidate.is_empty()
                        && store
                            .is_plugin_revoked(
                                &parsed.manifest.id,
                                &merkle,
                                Some(candidate),
                                now_ns,
                            )
                            .map_err(|e| e.to_string())?
                    {
                        return Err(format!(
                            "plugin `{}` Sigstore signer or transparency log is revoked",
                            parsed.manifest.id
                        ));
                    }
                }
            }
            let cas_dir = stage_and_commit_plugin_cas(&target_state_dir, bundle_path, &merkle)?;
            let state = if activate {
                PluginLifecycleState::Active
            } else {
                PluginLifecycleState::Dormant
            };
            store
                .upsert_plugin_installed(
                    &PluginInstalledRecord {
                        plugin_id: parsed.manifest.id.clone(),
                        bundle_cas_digest: merkle.clone(),
                        manifest_jcs_sha256,
                        scope: "UserGlobal".to_owned(),
                        state,
                        trust_rank: TrustRank::VerifiedArtifact,
                        license_spdx: parsed.manifest.spdx_license.clone(),
                        source_uri: effective_source_uri.clone(),
                        tap_id: effective_tap_id.clone(),
                        signer_key_pin: effective_signer_pin.clone(),
                        transpiler_meta_jcs: None,
                        installed_ns: now_ns,
                        updated_ns: now_ns,
                    },
                    "operator",
                    now_ns,
                )
                .map_err(|e| e.to_string())?;
            if json {
                let mut payload = serde_json::json!({
                    "plugin_id": parsed.manifest.id,
                    "bundle_cas_digest": merkle,
                    "state": state.as_str(),
                    "cas_dir": cas_dir.display().to_string(),
                    "deprecated_plugin_json": parsed.deprecated_plugin_json,
                    "warnings": parsed.upgrade_warnings,
                });
                if staged_hub.is_some()
                    && let Some(obj) = payload.as_object_mut()
                {
                    let crl_state = store
                        .evaluate_plugin_crl_state(effective_tap_id.as_deref(), now_ns)
                        .unwrap_or(PluginCrlState::UnboundLocal);
                    let crl_state_val = serde_json::to_value(crl_state)
                        .unwrap_or_else(|_| serde_json::Value::String("UnboundLocal".to_owned()));
                    obj.insert(
                        "source_uri".to_owned(),
                        serde_json::Value::String(effective_source_uri),
                    );
                    obj.insert("crl_state".to_owned(), crl_state_val);
                    if let Some(t) = effective_tap_id {
                        obj.insert("tap_id".to_owned(), serde_json::Value::String(t));
                    }
                }
                if let Some(ref sig) = verified_sigstore
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.insert(
                        "sigstore_verified".to_owned(),
                        serde_json::Value::Bool(true),
                    );
                    obj.insert(
                        "sigstore_signer_id".to_owned(),
                        serde_json::Value::String(sig.verified.signer_id.clone()),
                    );
                    obj.insert(
                        "sigstore_rekor_integrated_ns".to_owned(),
                        serde_json::json!(sig.verified.rekor_integrated_ns),
                    );
                    obj.insert(
                        "signer_key_pin".to_owned(),
                        serde_json::json!(effective_signer_pin),
                    );
                }
                emit_json(&payload)?;
            } else {
                println!(
                    "Installed {} as {} ({merkle})",
                    parsed.manifest.id,
                    state.as_str()
                );
                if parsed.deprecated_plugin_json {
                    for w in &parsed.upgrade_warnings {
                        println!("WARN: {w}");
                    }
                }
            }
            Ok(())
        }
        PluginAction::Tap { action } => match action {
            TapAction::Sync {
                tap_id,
                snapshot,
                root,
                now_utc,
                allow_wasi_plugins,
                state_dir,
                json,
            } => {
                let verified = crate::hub::verify_from_files_opt(
                    &snapshot,
                    root.as_deref(),
                    None,
                    now_utc,
                    allow_wasi_plugins,
                )?;
                let root_bytes = match root.as_deref() {
                    Some(root_path) => {
                        crate::hub::read_regular_bounded(root_path, 256 * 1024, "root")?
                    }
                    None => crate::hub::DEFAULT_TRINITY_TUF_ROOT_JSON
                        .as_bytes()
                        .to_vec(),
                };
                let trust_root_sha256 = format!("sha256:{}", sha256_hex(&root_bytes));
                let store = open_kernel_store(state_dir)?;
                let now_ns = now_utc
                    .map(|s| s.saturating_mul(1_000_000_000))
                    .unwrap_or_else(now_unix_ns);
                let report = store
                    .sync_verified_hub_tap(
                        &tap_id,
                        &trust_root_sha256,
                        &verified.root,
                        &verified.timestamp,
                        &verified.snapshot,
                        &verified.revocation,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?;
                if json {
                    emit_json(&serde_json::json!({
                        "tap_id": report.tap_id,
                        "root_version": report.root_version,
                        "snapshot_version": report.snapshot_version,
                        "timestamp_version": report.timestamp_version,
                        "crl_epoch": report.crl_epoch,
                        "revocations_applied": report.revocations_applied,
                        "plugins_revoked": report.plugins_revoked,
                    }))?;
                } else {
                    println!(
                        "Synced tap {} (epoch={}, revocations={}, plugins_revoked={})",
                        report.tap_id,
                        report.crl_epoch,
                        report.revocations_applied,
                        report.plugins_revoked
                    );
                }
                Ok(())
            }
            TapAction::List { state_dir, json } => {
                let store = open_kernel_store(state_dir)?;
                let now_ns = now_unix_ns();
                let taps = store.list_plugin_taps().map_err(|e| e.to_string())?;
                let rows: Vec<serde_json::Value> = taps
                    .into_iter()
                    .map(|t| {
                        let crl = if now_ns <= t.crl_expires_ns {
                            PluginCrlState::Fresh
                        } else {
                            PluginCrlState::Stale
                        };
                        serde_json::json!({
                            "tap_id": t.tap_id,
                            "root_version": t.root_version,
                            "snapshot_version": t.snapshot_version,
                            "timestamp_version": t.timestamp_version,
                            "crl_epoch": t.crl_epoch,
                            "crl_state": crl.as_cedar_str(),
                        })
                    })
                    .collect();
                if json {
                    emit_json(&serde_json::json!({ "taps": rows }))?;
                } else {
                    println!("Taps (count={}):", rows.len());
                    for row in rows {
                        println!(
                            "  {} epoch={} crl={}",
                            row["tap_id"].as_str().unwrap_or(""),
                            row["crl_epoch"].as_u64().unwrap_or(0),
                            row["crl_state"].as_str().unwrap_or("")
                        );
                    }
                }
                Ok(())
            }
        },
        PluginAction::VerifyRepo {
            repo,
            require_committed_head,
            reconcile,
            state_dir,
            json,
        } => {
            let (raw, source_kind) = load_repo_plugins_toml_trusted(&repo, require_committed_head)?;
            let cfg =
                parse_repo_plugins_toml(&raw).map_err(|e| format!("invalid plugins.toml: {e}"))?;
            let store = open_kernel_store(state_dir)?;
            let now_ns = now_unix_ns();
            let repo_hash = sha256_bytes(repo.to_string_lossy().as_bytes());
            let mut lock_digests = BTreeMap::new();
            let mut unapproved = Vec::new();
            let mut revoked = Vec::new();
            for pin in &cfg.plugins {
                lock_digests.insert(pin.id.clone(), pin.digest.clone());
                if store
                    .is_plugin_revoked(&pin.id, &pin.digest, None, now_ns)
                    .map_err(|e| e.to_string())?
                {
                    revoked.push(pin.id.clone());
                    continue;
                }
                let ok = store
                    .get_plugin_repo_approval(repo_hash, &pin.id)
                    .map_err(|e| e.to_string())?
                    .is_some_and(|a| a.bundle_cas_digest == pin.digest);
                if !ok {
                    unapproved.push(pin.id.clone());
                }
            }
            let reconcile_report = if reconcile {
                Some(
                    store
                        .reconcile_plugins_after_checkpoint_restore(
                            repo_hash,
                            &lock_digests,
                            now_ns,
                        )
                        .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            let ok = revoked.is_empty() && unapproved.is_empty();
            if json {
                emit_json(&serde_json::json!({
                    "ok": ok,
                    "source": source_kind,
                    "plugin_count": cfg.plugins.len(),
                    "unapproved": unapproved,
                    "revoked": revoked,
                    "reconciled": reconcile_report.as_ref().map(|r| serde_json::json!({
                        "revoked_count": r.revoked_count,
                        "demoted_dormant_count": r.demoted_dormant_count,
                    })),
                }))?;
            } else {
                println!(
                    "Repo plugins check: ok={ok} source={source_kind} count={} unapproved={} revoked={}",
                    cfg.plugins.len(),
                    unapproved.len(),
                    revoked.len()
                );
            }
            if !ok && !reconcile {
                return Err(format!(
                    "repo plugins check failed (unapproved={:?}, revoked={:?})",
                    unapproved, revoked
                ));
            }
            Ok(())
        }
        PluginAction::Enable {
            plugin_id,
            state_dir,
            via_daemon,
            json,
        } => {
            if safe_mode {
                return Err(
                    "cannot enable plugin while --safe-mode or --no-plugins is set".to_owned(),
                );
            }
            if via_daemon {
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: PluginActionResp = crate::client::rpc_call(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::PLUGIN_ENABLE,
                    &PluginActionReq { plugin_id },
                )?;
                if json {
                    emit_json(&resp)?;
                } else {
                    println!("Enabled {} ({})", resp.plugin_id, resp.state.as_str());
                }
                return Ok(());
            }
            let store = open_kernel_store(state_dir)?;
            let now_ns = now_unix_ns();
            let cur = store
                .get_plugin_installed(&plugin_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("plugin `{plugin_id}` not installed"))?;
            let updated = if cur.state == PluginLifecycleState::Dormant {
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::PendingApproval,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?;
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::Active,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?
            } else {
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::Active,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?
            };
            if json {
                emit_json(&serde_json::json!({
                    "plugin_id": updated.plugin_id,
                    "state": updated.state.as_str(),
                }))?;
            } else {
                println!("Enabled {} ({})", updated.plugin_id, updated.state.as_str());
            }
            Ok(())
        }
        PluginAction::Disable {
            plugin_id,
            state_dir,
            via_daemon,
            json,
        } => {
            if via_daemon {
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: PluginActionResp = crate::client::rpc_call(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::PLUGIN_DISABLE,
                    &PluginActionReq { plugin_id },
                )?;
                if json {
                    emit_json(&resp)?;
                } else {
                    println!("Disabled {} ({})", resp.plugin_id, resp.state.as_str());
                }
                return Ok(());
            }
            let store = open_kernel_store(state_dir)?;
            let now_ns = now_unix_ns();
            let cur = store
                .get_plugin_installed(&plugin_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("plugin `{plugin_id}` not installed"))?;
            let updated = if cur.state == PluginLifecycleState::Active {
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::Draining,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?;
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::Disabled,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?
            } else {
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::Disabled,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?
            };
            if json {
                emit_json(&serde_json::json!({
                    "plugin_id": updated.plugin_id,
                    "state": updated.state.as_str(),
                }))?;
            } else {
                println!(
                    "Disabled {} ({})",
                    updated.plugin_id,
                    updated.state.as_str()
                );
            }
            Ok(())
        }
        PluginAction::Remove {
            plugin_id,
            state_dir,
            via_daemon,
            json,
        } => {
            let target_state_dir = state_dir.unwrap_or_else(crate::default_state_dir);
            if via_daemon {
                let resp: PluginActionResp = crate::client::rpc_call(
                    &target_state_dir,
                    SocketPlane::Client,
                    rpc_kind::PLUGIN_REMOVE,
                    &PluginActionReq { plugin_id },
                )?;
                if target_state_dir.join("srx-kernel.db").is_file()
                    && let Ok(store) = KernelStore::open(&target_state_dir.join("srx-kernel.db"))
                {
                    let _ = gc_unreferenced_plugin_cas(&target_state_dir, &store);
                }
                if json {
                    emit_json(&resp)?;
                } else {
                    println!("Removed {} ({})", resp.plugin_id, resp.state.as_str());
                }
                return Ok(());
            }
            let store = open_kernel_store(Some(target_state_dir.clone()))?;
            let now_ns = now_unix_ns();
            let cur = store
                .get_plugin_installed(&plugin_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("plugin `{plugin_id}` not installed"))?;
            if cur.state == PluginLifecycleState::Active {
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::Draining,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?;
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::Disabled,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?;
            }
            if cur.state != PluginLifecycleState::Uninstalling
                && cur.state != PluginLifecycleState::Purged
            {
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::Uninstalling,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?;
            }
            let final_rec = if cur.state == PluginLifecycleState::Purged {
                cur
            } else {
                store
                    .transition_plugin_state(
                        &plugin_id,
                        PluginLifecycleState::Purged,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| e.to_string())?
            };
            let cas_reclaimed_dirs = gc_unreferenced_plugin_cas(&target_state_dir, &store);
            if json {
                emit_json(&serde_json::json!({
                    "plugin_id": final_rec.plugin_id,
                    "state": final_rec.state.as_str(),
                    "cas_reclaimed_dirs": cas_reclaimed_dirs,
                }))?;
            } else {
                println!(
                    "Removed {} ({}, cas_reclaimed={cas_reclaimed_dirs})",
                    final_rec.plugin_id,
                    final_rec.state.as_str()
                );
            }
            Ok(())
        }
        PluginAction::Unquarantine {
            plugin_id,
            state_dir,
            via_daemon,
            json,
        } => {
            if safe_mode {
                return Err(
                    "cannot unquarantine plugin while --safe-mode or --no-plugins is set"
                        .to_owned(),
                );
            }
            if via_daemon {
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: PluginActionResp = crate::client::rpc_call(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::PLUGIN_ENABLE,
                    &PluginActionReq { plugin_id },
                )?;
                if json {
                    emit_json(&resp)?;
                } else {
                    println!("Unquarantined {} ({})", resp.plugin_id, resp.state.as_str());
                }
                return Ok(());
            }
            let store = open_kernel_store(state_dir)?;
            let updated = store
                .clear_plugin_quarantine(&plugin_id, "operator", now_unix_ns())
                .map_err(|e| e.to_string())?;
            if json {
                emit_json(&serde_json::json!({
                    "plugin_id": updated.plugin_id,
                    "state": updated.state.as_str(),
                }))?;
            } else {
                println!(
                    "Unquarantined {} ({})",
                    updated.plugin_id,
                    updated.state.as_str()
                );
            }
            Ok(())
        }
        PluginAction::Approve {
            plugin_id,
            digest,
            repo,
            surface,
            state_dir,
            via_daemon,
            json,
        } => {
            validate_plugin_id(&plugin_id, false).map_err(|e| format!("{e}"))?;
            if !is_valid_approve_digest(&digest) {
                return Err(
                    "digest must be blake3:<64 lowercase hex> or sha256:<64 lowercase hex>"
                        .to_owned(),
                );
            }
            let repo_hash = sha256_bytes(repo.to_string_lossy().as_bytes());
            let cap_hash = format!("sha256:{}", sha256_hex(b""));
            let surface_kind: SurfaceKind = surface.into();
            if via_daemon {
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let repo_root_hash_hex: String =
                    repo_hash.iter().map(|b| format!("{b:02x}")).collect();
                let resp: PluginActionResp = crate::client::rpc_call(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::PLUGIN_APPROVE,
                    &PluginApproveReq {
                        repo_root_hash_hex,
                        plugin_id,
                        bundle_cas_digest: digest,
                        capability_set_sha256: cap_hash,
                        signer_key_pin: None,
                        approval_surface: surface_kind,
                        approved_by: "operator".to_owned(),
                        principal_kind: "User".to_owned(),
                    },
                )?;
                if json {
                    emit_json(&resp)?;
                } else {
                    println!("Approved {} ({})", resp.plugin_id, resp.state.as_str());
                }
                return Ok(());
            }
            let store = open_kernel_store(state_dir)?;
            let now_ns = now_unix_ns();
            store
                .upsert_plugin_repo_approval(
                    &PluginRepoApprovalRecord {
                        repo_root_hash: repo_hash,
                        plugin_id: plugin_id.clone(),
                        bundle_cas_digest: digest.clone(),
                        capability_set_sha256: cap_hash,
                        signer_key_pin: None,
                        approval_surface: format!("{surface_kind:?}"),
                        approved_by: "operator".to_owned(),
                        approved_ns: now_ns,
                    },
                    now_ns,
                )
                .map_err(|e| e.to_string())?;
            if json {
                emit_json(&serde_json::json!({
                    "approved": true,
                    "plugin_id": plugin_id,
                    "bundle_cas_digest": digest,
                    "surface": format!("{surface_kind:?}"),
                }))?;
            } else {
                println!("Approved {plugin_id} ({digest}) on {surface_kind:?}");
            }
            Ok(())
        }
        PluginAction::Revoke {
            kind,
            value,
            reason,
            epoch,
            tap_id,
            state_dir,
            via_daemon,
            json,
        } => {
            let target_kind: PluginRevocationTargetKind = kind.into();
            if via_daemon {
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: PluginActionResp = crate::client::rpc_call(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::PLUGIN_REVOKE,
                    &PluginRevokeReq {
                        target_kind,
                        target_value: value,
                        epoch,
                        reason,
                        tap_id,
                        expires_ns: None,
                    },
                )?;
                if json {
                    emit_json(&resp)?;
                } else {
                    println!(
                        "Revoked {} (epoch={epoch}, affected={})",
                        resp.plugin_id, resp.revoked_count
                    );
                }
                return Ok(());
            }
            let store = open_kernel_store(state_dir)?;
            let now_ns = now_unix_ns();
            let revoked_count = store
                .upsert_plugin_revocation(
                    &PluginRevocationRecord {
                        target_kind,
                        target_value: value.clone(),
                        epoch,
                        reason,
                        tap_id,
                        revoked_at_ns: now_ns,
                        expires_ns: None,
                    },
                    "operator",
                    now_ns,
                )
                .map_err(|e| e.to_string())?;
            if json {
                emit_json(&serde_json::json!({
                    "target_kind": target_kind.as_str(),
                    "target_value": value,
                    "epoch": epoch,
                    "revoked_count": revoked_count,
                }))?;
            } else {
                println!(
                    "Revoked {}={} (epoch={epoch}, affected={revoked_count})",
                    target_kind.as_str(),
                    value
                );
            }
            Ok(())
        }
        PluginAction::Explain {
            plugin_id,
            state_dir,
            via_daemon,
            json,
        } => {
            if via_daemon {
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: PluginExplainResp = crate::client::rpc_call(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::PLUGIN_EXPLAIN,
                    &PluginActionReq { plugin_id },
                )?;
                if json {
                    emit_json(&resp)?;
                } else {
                    println!(
                        "{} state={} trust_rank={:?} crl={} cedar={} policies={:?}",
                        resp.plugin.plugin_id,
                        resp.plugin.state.as_str(),
                        resp.plugin.trust_rank,
                        resp.plugin.crl_state.as_cedar_str(),
                        resp.cedar_decision,
                        resp.policy_ids
                    );
                }
                return Ok(());
            }
            let store = open_kernel_store(state_dir)?;
            let now_ns = now_unix_ns();
            let rec = store
                .get_plugin_installed(&plugin_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("plugin `{plugin_id}` not installed"))?;
            let crl = store
                .evaluate_plugin_crl_state(rec.tap_id.as_deref(), now_ns)
                .map_err(|e| e.to_string())?;
            let revoked = store
                .is_plugin_revoked(
                    &rec.plugin_id,
                    &rec.bundle_cas_digest,
                    rec.signer_key_pin.as_deref(),
                    now_ns,
                )
                .map_err(|e| e.to_string())?;
            let engine = CedarPolicyEngine::new([0u8; 32]).map_err(|e| e.to_string())?;
            let attrs = PluginEntityAttrs {
                plugin_id: rec.plugin_id.clone(),
                cas_digest: rec.bundle_cas_digest.clone(),
                signed: rec.signer_key_pin.is_some(),
                revoked,
                quarantined: rec.state == PluginLifecycleState::Quarantined,
                trust_origin: rec.scope.clone(),
                repo_id: String::new(),
                granted_caps: BTreeSet::new(),
            };
            let req = PolicyRequest {
                principal_type: "Plugin".to_owned(),
                principal_id: rec.plugin_id.clone(),
                action: "MountPluginSlot".to_owned(),
                resource_type: "Plugin".to_owned(),
                resource_id: rec.plugin_id.clone(),
                context: PolicyContext {
                    session_id: SessionId([0u8; 16]),
                    autonomy_mode: AutonomyMode::PairXp,
                    sandbox_tier: SandboxTier::Tier2OsSandbox,
                    egress_tier: EgressTier::AirgapLocal,
                    agent_mode: AgentMode::Build,
                    tainted_by_untrusted_read: false,
                    action_consumes_tainted_input: false,
                    target_is_pinned_llm_provider: false,
                    source_trust_rank: rec.trust_rank,
                    action_risk: ActionRisk::ReadOnly,
                    human_approved: false,
                    hardware_biometric_verified: false,
                    voice_confirmed: false,
                    has_verified_tier3_override: false,
                    pinned_allowlist_match: false,
                    room_shared: false,
                    scrubbed_clean: true,
                    surface_kind: SurfaceKind::Cli,
                    peer_role: String::new(),
                    peer_verified: rec.tap_id.is_some(),
                    peer_revoked: false,
                    target_url_scheme: None,
                    target_url_host: None,
                    target_url_path: None,
                    expected_source_digest: None,
                    declassification: None,
                },
            };
            let decision = engine
                .evaluate_with_plugin_attrs(&req, Some(&attrs), crl, now_ns)
                .map_err(|e| e.to_string())?;
            let verdict = match decision.verdict {
                PolicyVerdict::Permit => "Permit",
                PolicyVerdict::RequireApproval { .. } => "RequireApproval",
                PolicyVerdict::RequireDeclassification { .. } => "RequireDeclassification",
                PolicyVerdict::Forbid { .. } => "Forbid",
            };
            if json {
                emit_json(&serde_json::json!({
                    "plugin_id": rec.plugin_id,
                    "state": rec.state.as_str(),
                    "trust_rank": format!("{:?}", rec.trust_rank),
                    "crl_state": crl.as_cedar_str(),
                    "cedar_verdict": verdict,
                    "policy_ids": decision.determining_policy_ids,
                }))?;
            } else {
                println!(
                    "{} state={} trust_rank={:?} crl={} cedar={verdict} policies={:?}",
                    rec.plugin_id,
                    rec.state.as_str(),
                    rec.trust_rank,
                    crl.as_cedar_str(),
                    decision.determining_policy_ids
                );
            }
            Ok(())
        }
        PluginAction::Hooks {
            list: _,
            workspace,
            json,
        } => {
            let order = ["OrgMdm", "BuiltIn", "UserGlobal", "TrustedRepoHead"];
            let ws = workspace.unwrap_or_else(|| PathBuf::from("."));
            let hooks_path = ws.join(".agents").join("hooks.yaml");
            let (agents_hooks_present, agents_hooks_bytes) = match fs::symlink_metadata(&hooks_path)
            {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                    (true, Some(meta.len()))
                }
                _ => (false, None),
            };
            if json {
                emit_json(&serde_json::json!({
                    "hook_order": order,
                    "deny_wins": true,
                    "recursion_env": "SRX_HOOK_DEPTH=0",
                    "agents_hooks_file": ".agents/hooks.yaml",
                    "agents_hooks_present": agents_hooks_present,
                    "agents_hooks_bytes": agents_hooks_bytes,
                }))?;
            } else {
                println!("Hook order (deny-wins, SRX_HOOK_DEPTH=0):");
                for (i, layer) in order.iter().enumerate() {
                    println!("  {}. {layer}", i + 1);
                }
                println!(
                    "First-party runtime hooks: .agents/hooks.yaml (present={agents_hooks_present})"
                );
            }
            Ok(())
        }
        PluginAction::Import {
            from,
            path,
            dry_run,
            json,
        } => {
            let report: ForeignImportReport =
                import_foreign_bundle(from.into(), &path, dry_run).map_err(|e| format!("{e}"))?;
            if json {
                emit_json(&report)?;
            } else {
                println!(
                    "Foreign import report (vendor={}, dry_run={}, trust_rank={:?}):",
                    report.vendor.as_str(),
                    report.dry_run,
                    report.trust_rank
                );
                println!("  ImportedClean:        {}", report.imported_clean_count);
                println!("  NeedsSecretSlot:      {}", report.needs_secret_slot_count);
                println!(
                    "  QuarantinedShellHook: {}",
                    report.quarantined_shell_hook_count
                );
                println!("  Unsupported:          {}", report.unsupported_count);
            }
            Ok(())
        }
        PluginAction::Lock { path, out, json } => {
            let (parsed, merkle) = load_and_verify_bundle(&path)?;
            let entry = build_plugin_lock_entry(&parsed, &merkle).map_err(|e| format!("{e}"))?;
            let mut lock = if let Some(out_path) = out.as_deref() {
                match fs::symlink_metadata(out_path) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                            return Err(format!(
                                "plugins.lock target {} must be a regular non-symlink file",
                                out_path.display()
                            ));
                        }
                        let raw_bytes = crate::hub::read_regular_bounded(
                            out_path,
                            srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES,
                            "plugins.lock",
                        )?;
                        let raw = String::from_utf8(raw_bytes)
                            .map_err(|e| format!("plugins.lock is not valid UTF-8: {e}"))?;
                        parse_plugins_lock(&raw).map_err(|e| format!("{e}"))?
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => PluginLockfile {
                        schema_version: srx_kernel::plugin::PLUGIN_MANIFEST_SCHEMA_VERSION,
                        plugins: BTreeMap::new(),
                    },
                    Err(e) => return Err(format!("stat plugins.lock failed: {e}")),
                }
            } else {
                PluginLockfile {
                    schema_version: srx_kernel::plugin::PLUGIN_MANIFEST_SCHEMA_VERSION,
                    plugins: BTreeMap::new(),
                }
            };
            let plugin_id = entry.id.clone();
            lock.plugins.insert(plugin_id.clone(), entry.clone());
            let rendered = serialize_plugins_lock(&lock).map_err(|e| format!("{e}"))?;
            if let Some(out_path) = out.as_deref() {
                write_plugin_file_atomic_nofollow(out_path, rendered.as_bytes(), "plugins.lock")?;
            }
            if json {
                emit_json(&serde_json::json!({
                    "plugin_id": plugin_id,
                    "bundle_merkle_blake3": entry.bundle_merkle_blake3,
                    "manifest_jcs_sha256": entry.manifest_jcs_sha256,
                    "out": out.map(|p| p.display().to_string()),
                }))?;
            } else if out.is_some() {
                println!("Locked {plugin_id} ({})", entry.bundle_merkle_blake3);
            } else {
                print!("{rendered}");
            }
            Ok(())
        }
        PluginAction::Mirror { url, config, json } => {
            let raw_bytes = crate::hub::read_regular_bounded(
                &config,
                srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES,
                "mirrors.toml",
            )?;
            let raw = String::from_utf8(raw_bytes)
                .map_err(|e| format!("mirrors.toml is not valid UTF-8: {e}"))?;
            let val: toml::Value =
                toml::from_str(&raw).map_err(|e| format!("invalid mirrors.toml: {e}"))?;
            let mut mirrors = BTreeMap::new();
            if let Some(table) = val
                .get("plugins")
                .and_then(toml::Value::as_table)
                .and_then(|t| t.get("mirrors"))
                .and_then(toml::Value::as_table)
            {
                for (k, v) in table {
                    let Some(target) = v.as_str() else {
                        return Err(format!(
                            "mirror entry `{k}` in [plugins.mirrors] must be a string"
                        ));
                    };
                    mirrors.insert(k.clone(), target.to_owned());
                }
            } else {
                return Err("mirrors.toml must define a [plugins.mirrors] table".to_owned());
            }
            let resolved =
                srx_kernel::resolve_plugin_mirror_url(&url, &mirrors).map_err(|e| e.to_string())?;
            if json {
                emit_json(&serde_json::json!({
                    "original": url,
                    "resolved": resolved,
                }))?;
            } else {
                println!("{resolved}");
            }
            Ok(())
        }
        PluginAction::VerifyLock {
            lockfile,
            bundle,
            json,
        } => {
            let lock_bytes = crate::hub::read_regular_bounded(
                &lockfile,
                srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES,
                "plugins.lock",
            )?;
            let lock_raw = String::from_utf8(lock_bytes)
                .map_err(|e| format!("plugins.lock is not valid UTF-8: {e}"))?;
            let lock = parse_plugins_lock(&lock_raw).map_err(|e| format!("{e}"))?;
            let (parsed, merkle) = load_and_verify_bundle(&bundle)?;
            let Some(entry) = lock.plugins.get(&parsed.manifest.id) else {
                return Err(format!(
                    "plugins.lock does not contain an entry for `{}`",
                    parsed.manifest.id
                ));
            };
            if entry.bundle_merkle_blake3 != merkle {
                return Err(format!(
                    "bundle_merkle_blake3 mismatch for `{}`: lock={} actual={merkle}",
                    parsed.manifest.id, entry.bundle_merkle_blake3
                ));
            }
            if entry.manifest_jcs_sha256 != parsed.manifest_jcs_sha256 {
                return Err(format!(
                    "manifest_jcs_sha256 mismatch for `{}`: lock={} actual={}",
                    parsed.manifest.id, entry.manifest_jcs_sha256, parsed.manifest_jcs_sha256
                ));
            }
            if entry.version != parsed.manifest.version {
                return Err(format!(
                    "version mismatch for `{}`: lock={} actual={}",
                    parsed.manifest.id, entry.version, parsed.manifest.version
                ));
            }
            if entry.spdx_license != parsed.manifest.spdx_license {
                return Err(format!(
                    "spdx_license mismatch for `{}`: lock={} actual={}",
                    parsed.manifest.id, entry.spdx_license, parsed.manifest.spdx_license
                ));
            }
            if json {
                emit_json(&serde_json::json!({
                    "verified": true,
                    "plugin_id": parsed.manifest.id,
                    "bundle_merkle_blake3": merkle,
                    "manifest_jcs_sha256": parsed.manifest_jcs_sha256,
                }))?;
            } else {
                println!("OK: {} matches plugins.lock", parsed.manifest.id);
            }
            Ok(())
        }
        PluginAction::Slots { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(crate::default_state_dir);
            let resp: srx_proto::PluginUiSlotListResp = crate::client::rpc_call_empty(
                &dir,
                SocketPlane::Client,
                rpc_kind::PLUGIN_UI_SLOT_LIST,
            )?;
            if json {
                emit_json(&resp)?;
            } else {
                println!(
                    "Plugin slots (safe_mode={}, count={}):",
                    resp.safe_mode,
                    resp.slots.len()
                );
                for slot in &resp.slots {
                    if let Ok(lines) = srx_kit::render_ui_slot_tree_plain(slot) {
                        for line in lines {
                            println!("  {line}");
                        }
                    }
                }
            }
            Ok(())
        }
        PluginAction::Dev {
            path,
            watch,
            poll_ms,
            max_reloads,
            state_dir,
            via_daemon,
            json,
        } => {
            if path.as_os_str().is_empty()
                || path
                    .to_string_lossy()
                    .chars()
                    .any(is_unsafe_plugin_path_char)
            {
                return Err("plugin dev path is empty or contains unsafe characters".to_owned());
            }
            let root_meta =
                fs::symlink_metadata(&path).map_err(|e| format!("stat plugin dev dir: {e}"))?;
            if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
                return Err("plugin dev path must be a non-symlink directory".to_owned());
            }
            let target_state_dir =
                via_daemon.then(|| state_dir.unwrap_or_else(crate::default_state_dir));
            if !watch {
                let (parsed, merkle) = load_and_verify_bundle(&path)?;
                let daemon_resp = match target_state_dir.as_deref() {
                    Some(sd) => Some(stage_dev_bundle_via_daemon(sd, &path, &parsed, &merkle)?),
                    None => None,
                };
                if json {
                    emit_json(&build_dev_json_payload(
                        &parsed,
                        &merkle,
                        None,
                        None,
                        daemon_resp.as_ref(),
                    ))?;
                } else {
                    print_dev_summary("DEV-UNSIGNED", &parsed, &merkle, daemon_resp.as_ref());
                }
                return Ok(());
            }
            let interval = std::time::Duration::from_millis(poll_ms.clamp(50, 60_000));
            let mut last_merkle: Option<String> = None;
            let mut last_error: Option<String> = None;
            let mut reloads = 0u32;
            let initial = load_and_verify_bundle(&path).and_then(|(parsed, merkle)| {
                let daemon_resp = match target_state_dir.as_deref() {
                    Some(sd) => Some(stage_dev_bundle_via_daemon(sd, &path, &parsed, &merkle)?),
                    None => None,
                };
                Ok((parsed, merkle, daemon_resp))
            });
            match initial {
                Ok((parsed, merkle, daemon_resp)) => {
                    emit_dev_watch_ok(
                        json,
                        "initial",
                        reloads,
                        &parsed,
                        &merkle,
                        daemon_resp.as_ref(),
                    )?;
                    last_merkle = Some(merkle);
                }
                Err(err) => {
                    emit_dev_watch_err(json, "initial_error", reloads, &err)?;
                    last_error = Some(err);
                }
            }
            if max_reloads == Some(0) {
                return Ok(());
            }
            loop {
                std::thread::sleep(interval);
                match load_and_verify_bundle(&path) {
                    Ok((parsed, merkle)) => {
                        if last_merkle.as_deref() != Some(merkle.as_str()) || last_error.is_some() {
                            let daemon_result = match target_state_dir.as_deref() {
                                Some(sd) => {
                                    stage_dev_bundle_via_daemon(sd, &path, &parsed, &merkle)
                                        .map(Some)
                                }
                                None => Ok(None),
                            };
                            match daemon_result {
                                Ok(daemon_resp) => {
                                    reloads = reloads.saturating_add(1);
                                    emit_dev_watch_ok(
                                        json,
                                        "reload",
                                        reloads,
                                        &parsed,
                                        &merkle,
                                        daemon_resp.as_ref(),
                                    )?;
                                    last_merkle = Some(merkle);
                                    last_error = None;
                                }
                                Err(err) => {
                                    if last_error.as_deref() != Some(err.as_str()) {
                                        reloads = reloads.saturating_add(1);
                                        emit_dev_watch_err(json, "error", reloads, &err)?;
                                        last_error = Some(err);
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        if last_error.as_deref() != Some(err.as_str()) {
                            reloads = reloads.saturating_add(1);
                            emit_dev_watch_err(json, "error", reloads, &err)?;
                            last_error = Some(err);
                        }
                    }
                }
                if max_reloads.is_some_and(|limit| reloads >= limit) {
                    break;
                }
            }
            Ok(())
        }
        PluginAction::Reimport {
            from,
            path,
            lockfile,
            plugin_id,
            write,
            json,
        } => {
            validate_plugin_id(&plugin_id, false).map_err(|e| format!("{e}"))?;
            let report: ForeignImportReport =
                import_foreign_bundle(from.into(), &path, !write).map_err(|e| format!("{e}"))?;
            let lock_bytes = crate::hub::read_regular_bounded(
                &lockfile,
                srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES,
                "plugins.lock",
            )?;
            let lock_raw = String::from_utf8(lock_bytes)
                .map_err(|e| format!("plugins.lock is not valid UTF-8: {e}"))?;
            let mut lock = parse_plugins_lock(&lock_raw).map_err(|e| format!("{e}"))?;
            let Some(entry) = lock.plugins.get_mut(&plugin_id) else {
                return Err(format!(
                    "plugins.lock does not contain an entry for `{plugin_id}`"
                ));
            };
            let previous_tuple = entry.transpiler_tuple.clone();
            let drifted = previous_tuple.as_ref() != Some(&report.transpiler);
            let mut updated = false;
            if write && drifted {
                entry.transpiler_tuple = Some(report.transpiler.clone());
                let rendered = serialize_plugins_lock(&lock).map_err(|e| format!("{e}"))?;
                crate::diag::write_bundle_nofollow(&lockfile, rendered.as_bytes())?;
                updated = true;
            }
            if json {
                emit_json(&serde_json::json!({
                    "plugin_id": plugin_id,
                    "vendor": report.vendor.as_str(),
                    "drifted": drifted,
                    "updated": updated,
                    "previous_tuple": previous_tuple,
                    "current_tuple": report.transpiler,
                    "imported_clean_count": report.imported_clean_count,
                    "needs_secret_slot_count": report.needs_secret_slot_count,
                    "quarantined_shell_hook_count": report.quarantined_shell_hook_count,
                    "unsupported_count": report.unsupported_count,
                }))?;
            } else {
                println!(
                    "Reimport {} (vendor={}, drifted={}, updated={})",
                    plugin_id,
                    report.vendor.as_str(),
                    drifted,
                    updated
                );
                println!("  ImportedClean:        {}", report.imported_clean_count);
                println!("  NeedsSecretSlot:      {}", report.needs_secret_slot_count);
                println!(
                    "  QuarantinedShellHook: {}",
                    report.quarantined_shell_hook_count
                );
                println!("  Unsupported:          {}", report.unsupported_count);
            }
            Ok(())
        }
        PluginAction::Crl { action } => match action {
            CrlAction::Verify {
                envelope,
                pubkey_hex,
                now_ns,
                json,
            } => {
                let raw_bytes =
                    crate::hub::read_regular_bounded(&envelope, 256 * 1024, "crl-envelope.json")?;
                let env: srx_kernel::collab::PluginCrlGossipEnvelope =
                    serde_json::from_slice(&raw_bytes)
                        .map_err(|e| format!("invalid CRL gossip envelope JSON: {e}"))?;
                let pubkey = decode_hex_32(&pubkey_hex)?;
                if now_ns.is_some_and(|ts| ts <= 0) {
                    return Err("--now-ns must be positive".to_owned());
                }
                let ts = now_ns.unwrap_or_else(now_unix_ns);
                srx_kernel::collab::verify_plugin_crl_gossip(&env, &pubkey, ts)
                    .map_err(|e| format!("CRL gossip verification failed: {e}"))?;
                if json {
                    emit_json(&serde_json::json!({
                        "verified": true,
                        "tap_id": env.tap_id,
                        "epoch": env.epoch,
                        "revoked_plugin_ids": env.revoked_plugin_ids.len(),
                        "revoked_bundle_digests": env.revoked_bundle_digests.len(),
                        "revoked_signer_pins": env.revoked_signer_pins.len(),
                    }))?;
                } else {
                    println!(
                        "OK: CRL gossip tap={} epoch={} ids={} digests={} pins={}",
                        env.tap_id,
                        env.epoch,
                        env.revoked_plugin_ids.len(),
                        env.revoked_bundle_digests.len(),
                        env.revoked_signer_pins.len()
                    );
                }
                Ok(())
            }
            CrlAction::Ingest {
                envelope,
                pubkey_hex,
                now_ns,
                state_dir,
                via_daemon,
                json,
            } => {
                let raw_bytes =
                    crate::hub::read_regular_bounded(&envelope, 256 * 1024, "crl-envelope.json")?;
                let raw_str = String::from_utf8(raw_bytes)
                    .map_err(|e| format!("CRL gossip envelope is not valid UTF-8: {e}"))?;
                let env: srx_kernel::collab::PluginCrlGossipEnvelope =
                    serde_json::from_str(&raw_str)
                        .map_err(|e| format!("invalid CRL gossip envelope JSON: {e}"))?;
                let pubkey = decode_hex_32(&pubkey_hex)?;
                if now_ns.is_some_and(|ts| ts <= 0) {
                    return Err("--now-ns must be positive".to_owned());
                }
                let ts = now_ns.unwrap_or_else(now_unix_ns);
                srx_kernel::collab::verify_plugin_crl_gossip(&env, &pubkey, ts)
                    .map_err(|e| format!("CRL gossip verification failed: {e}"))?;
                if via_daemon {
                    let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                    let req = srx_proto::PluginCrlGossipIngestReq {
                        tap_id: env.tap_id.clone(),
                        trusted_pubkey_hex: pubkey_hex.to_ascii_lowercase(),
                        envelope_json: raw_str,
                        now_ns,
                    };
                    let resp: srx_proto::PluginCrlGossipIngestResp = crate::client::rpc_call(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::PLUGIN_CRL_GOSSIP_INGEST,
                        &req,
                    )?;
                    if json {
                        emit_json(&resp)?;
                    } else {
                        println!(
                            "Ingested CRL gossip via daemon: tap={} epoch={} recorded={} revoked={}",
                            resp.tap_id,
                            resp.epoch,
                            resp.revocations_recorded,
                            resp.plugins_revoked
                        );
                    }
                    return Ok(());
                }
                let store = open_kernel_store(state_dir)?;
                let existing = store
                    .get_plugin_tap(&env.tap_id)
                    .map_err(|e| e.to_string())?;
                let trust_root_sha256 = resolve_crl_tap_trust_root(
                    existing.as_ref().map(|t| t.trust_root_sha256.as_str()),
                    &pubkey_hex,
                )?;
                if let Some(ref tap) = existing
                    && env.epoch <= tap.crl_epoch
                {
                    return Err("crl gossip epoch rollback rejected".to_owned());
                }
                let (root_v, snap_v, ts_v) = match existing {
                    Some(t) => (t.root_version, t.snapshot_version, t.timestamp_version),
                    None => (1, 1, 1),
                };
                store
                    .upsert_plugin_tap(&srx_store::PluginTapRecord {
                        tap_id: env.tap_id.clone(),
                        root_version: root_v,
                        snapshot_version: snap_v,
                        timestamp_version: ts_v,
                        crl_epoch: env.epoch,
                        last_verified_ns: ts,
                        crl_expires_ns: env.expires_ns,
                        trust_root_sha256,
                    })
                    .map_err(|e| e.to_string())?;
                let mut revocations_recorded = 0u64;
                let mut plugins_revoked = 0u64;
                for (kind, list) in [
                    (
                        PluginRevocationTargetKind::PluginId,
                        &env.revoked_plugin_ids,
                    ),
                    (
                        PluginRevocationTargetKind::BundleDigest,
                        &env.revoked_bundle_digests,
                    ),
                    (
                        PluginRevocationTargetKind::SignerKeyPin,
                        &env.revoked_signer_pins,
                    ),
                ] {
                    for value in list {
                        let count = store
                            .upsert_plugin_revocation(
                                &PluginRevocationRecord {
                                    target_kind: kind,
                                    target_value: value.clone(),
                                    epoch: env.epoch,
                                    reason: "crl_gossip".to_owned(),
                                    tap_id: env.tap_id.clone(),
                                    revoked_at_ns: ts,
                                    expires_ns: None,
                                },
                                "crl_gossip",
                                ts,
                            )
                            .map_err(|e| e.to_string())?;
                        revocations_recorded = revocations_recorded.saturating_add(1);
                        plugins_revoked = plugins_revoked.saturating_add(count);
                    }
                }
                if json {
                    emit_json(&serde_json::json!({
                        "tap_id": env.tap_id,
                        "epoch": env.epoch,
                        "revocations_recorded": revocations_recorded,
                        "plugins_revoked": plugins_revoked,
                    }))?;
                } else {
                    println!(
                        "Ingested CRL gossip: tap={} epoch={} recorded={revocations_recorded} revoked={plugins_revoked}",
                        env.tap_id, env.epoch
                    );
                }
                Ok(())
            }
        },
        PluginAction::ParseOci { uri, json } => {
            let parsed =
                srx_kernel::plugin::parse_oci_plugin_ref(&uri).map_err(|e| format!("{e}"))?;
            if json {
                emit_json(&serde_json::json!({
                    "registry": parsed.registry,
                    "repository": parsed.repository,
                    "digest_sha256": parsed.digest_sha256,
                    "canonical_uri": parsed.canonical_uri(),
                }))?;
            } else {
                println!("{}", parsed.canonical_uri());
            }
            Ok(())
        }
        PluginAction::VerifyWasi { proof, json } => {
            let raw_bytes = crate::hub::read_regular_bounded(&proof, 64 * 1024, "wasi-proof.json")?;
            let parsed_proof: srx_proto::WasiCapabilityProof =
                serde_json::from_slice(&raw_bytes)
                    .map_err(|e| format!("invalid WasiCapabilityProof JSON: {e}"))?;
            let (world, caps_count) =
                srx_policy::validate_standalone_wasi_capability_proof(&parsed_proof)
                    .map_err(|e| format!("{e}"))?;
            if json {
                emit_json(&serde_json::json!({
                    "verified": true,
                    "wit_world": world,
                    "capabilities_count": caps_count,
                    "max_fuel_budget": parsed_proof.max_fuel_budget,
                    "max_linear_memory_bytes": parsed_proof.max_linear_memory_bytes,
                }))?;
            } else {
                println!(
                    "OK: WASI proof world={} caps={} fuel={} mem={}",
                    world,
                    caps_count,
                    parsed_proof.max_fuel_budget,
                    parsed_proof.max_linear_memory_bytes
                );
            }
            Ok(())
        }
        PluginAction::VerifyHubWasi {
            spec,
            bin_dir,
            require_sigstore,
            json,
        } => {
            let _ = crate::hub::read_regular_bounded(&spec, 1024 * 1024, "hub-verify-spec.json")?;
            let spec_str = spec
                .to_str()
                .ok_or_else(|| "hub-verify-spec path must be valid UTF-8".to_owned())?;
            if spec_str.starts_with('-') || spec_str.chars().any(is_unsafe_hub_wasi_char) {
                return Err("hub-verify-spec path contains forbidden characters".to_owned());
            }
            let wasm_bin = crate::drill::resolve_sibling_bin("srx-wasm", bin_dir.as_deref())?
                .ok_or_else(|| {
                    "missing sibling binary 'srx-wasm' (build with: cargo build -p srx-wasm --bin srx-wasm)"
                        .to_owned()
                })?;
            let mut cmd = Command::new(&wasm_bin);
            cmd.env_clear().args(["--verify-hub-plugin", spec_str]);
            if require_sigstore {
                cmd.arg("--require-sigstore");
            }
            cmd.arg("--json");
            let out = run_command_bounded(
                &mut cmd,
                WASM_VERIFY_TIMEOUT,
                MAX_WASM_VERIFY_STDOUT_BYTES,
                MAX_SUBPROCESS_STDERR_BYTES,
            )?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                return Err(format!("srx-wasm rejected Hub WASI plugin: {stderr}"));
            }
            if out.stdout_truncated {
                return Err("srx-wasm verification output exceeded 256 KiB cap".to_owned());
            }
            let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
                .map_err(|e| format!("invalid JSON from srx-wasm --verify-hub-plugin: {e}"))?;
            if parsed["verified"] != serde_json::Value::Bool(true) {
                return Err("srx-wasm did not confirm verified=true".to_owned());
            }
            if require_sigstore && parsed["sigstore_verified"] != serde_json::Value::Bool(true) {
                return Err("srx-wasm did not confirm sigstore_verified=true".to_owned());
            }
            if json {
                emit_json(&parsed)?;
            } else {
                println!(
                    "OK: verified Hub WASI plugin id={} world={} aot_enabled={} sigstore_verified={}",
                    sanitize_hub_wasi_display(parsed["plugin_id"].as_str().unwrap_or("")),
                    sanitize_hub_wasi_display(parsed["world"].as_str().unwrap_or("")),
                    parsed["aot_enabled"].as_bool().unwrap_or(false),
                    parsed["sigstore_verified"].as_bool().unwrap_or(false)
                );
            }
            Ok(())
        }
        PluginAction::InvokeHubWasi {
            spec,
            export,
            args_json,
            cwasm_cache_dir,
            bin_dir,
            require_sigstore,
            json,
        } => {
            let _ = crate::hub::read_regular_bounded(&spec, 1024 * 1024, "hub-verify-spec.json")?;
            let spec_str = spec
                .to_str()
                .ok_or_else(|| "hub-verify-spec path must be valid UTF-8".to_owned())?;
            if spec_str.starts_with('-') || spec_str.chars().any(is_unsafe_hub_wasi_char) {
                return Err("hub-verify-spec path contains forbidden characters".to_owned());
            }
            if export.is_empty()
                || export.len() > 128
                || export.trim() != export
                || export
                    .chars()
                    .any(|c| c.is_whitespace() || is_unsafe_hub_wasi_char(c))
            {
                return Err(
                    "export name must be 1..=128 trimmed non-whitespace non-control bytes"
                        .to_owned(),
                );
            }
            if args_json.len() > 4 * 1024 {
                return Err("args-json exceeds 4 KiB cap".to_owned());
            }
            let parsed_args: Vec<i32> = serde_json::from_str(&args_json)
                .map_err(|e| format!("invalid --args-json i32 array: {e}"))?;
            if parsed_args.len() > 64 {
                return Err("args-json exceeds 64 i32 arguments".to_owned());
            }
            let cache_str = match cwasm_cache_dir.as_deref() {
                Some(dir) => {
                    let s = validate_cwasm_cache_dir_arg(dir)?;
                    Some(s)
                }
                None => None,
            };
            let wasm_bin = crate::drill::resolve_sibling_bin("srx-wasm", bin_dir.as_deref())?
                .ok_or_else(|| {
                    "missing sibling binary 'srx-wasm' (build with: cargo build -p srx-wasm --bin srx-wasm)"
                        .to_owned()
                })?;
            let mut cmd = Command::new(&wasm_bin);
            cmd.env_clear().args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                &export,
                "--args-json",
                &args_json,
            ]);
            if let Some(dir) = cache_str {
                cmd.args(["--cwasm-cache-dir", dir]);
            }
            if require_sigstore {
                cmd.arg("--require-sigstore");
            }
            cmd.arg("--json");
            let out = run_command_bounded(
                &mut cmd,
                WASM_VERIFY_TIMEOUT,
                MAX_WASM_VERIFY_STDOUT_BYTES,
                MAX_SUBPROCESS_STDERR_BYTES,
            )?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                return Err(format!("srx-wasm rejected Hub WASI invoke: {stderr}"));
            }
            if out.stdout_truncated {
                return Err("srx-wasm invocation output exceeded 256 KiB cap".to_owned());
            }
            let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
                .map_err(|e| format!("invalid JSON from srx-wasm --invoke-hub-plugin: {e}"))?;
            if parsed["ok"] != serde_json::Value::Bool(true) {
                return Err("srx-wasm did not confirm ok=true".to_owned());
            }
            if require_sigstore && parsed["sigstore_verified"] != serde_json::Value::Bool(true) {
                return Err("srx-wasm did not confirm sigstore_verified=true".to_owned());
            }
            if json {
                emit_json(&parsed)?;
            } else {
                println!(
                    "OK: invoked Hub WASI plugin id={} export={} values={} fuel_used={} sigstore_verified={}",
                    sanitize_hub_wasi_display(parsed["plugin_id"].as_str().unwrap_or("")),
                    sanitize_hub_wasi_display(parsed["export"].as_str().unwrap_or("")),
                    parsed["values"],
                    parsed["fuel_used"],
                    parsed["sigstore_verified"].as_bool().unwrap_or(false)
                );
            }
            Ok(())
        }
        PluginAction::VerifySigstore {
            bundle,
            trusted_root,
            artifact_sha256,
            revocation,
            now_utc_secs,
            json,
        } => {
            if let Some(now) = now_utc_secs
                && now <= 0
            {
                return Err("--now-utc-secs must be positive".to_owned());
            }
            let bundle_bytes = crate::hub::read_regular_bounded(
                &bundle,
                srx_policy::MAX_SIGSTORE_BUNDLE_BYTES,
                "sigstore-bundle.json",
            )?;
            let root_bytes = crate::hub::read_regular_bounded(
                &trusted_root,
                srx_policy::MAX_SIGSTORE_BUNDLE_BYTES,
                "sigstore-trusted-root.json",
            )?;
            let parsed_bundle: srx_policy::OfflineSigstoreBundle =
                serde_json::from_slice(&bundle_bytes)
                    .map_err(|e| format!("invalid OfflineSigstoreBundle JSON: {e}"))?;
            let parsed_root: srx_policy::OfflineSigstoreTrustedRoot =
                serde_json::from_slice(&root_bytes)
                    .map_err(|e| format!("invalid OfflineSigstoreTrustedRoot JSON: {e}"))?;
            let verified = srx_policy::verify_offline_sigstore_bundle(
                &parsed_bundle,
                &parsed_root,
                artifact_sha256.as_deref(),
            )
            .map_err(|e| format!("offline Sigstore verification failed: {e}"))?;
            if let Some(now) = now_utc_secs
                && verified.rekor_integrated_ns / 1_000_000_000 > now
            {
                return Err(
                    "Sigstore Rekor integrated time is in the future relative to --now-utc-secs"
                        .to_owned(),
                );
            }
            if let Some(rev_path) = revocation {
                let rev_bytes = crate::hub::read_regular_bounded(
                    &rev_path,
                    1024 * 1024,
                    "tuf-revocation.json",
                )?;
                let crl: srx_proto::TufRevocationMetadata = serde_json::from_slice(&rev_bytes)
                    .map_err(|e| format!("invalid TufRevocationMetadata JSON: {e}"))?;
                if crl.expires_utc_secs <= 0 {
                    return Err("TUF CRL expires_utc_secs must be positive".to_owned());
                }
                if let Some(now) = now_utc_secs
                    && now >= crl.expires_utc_secs
                {
                    return Err(format!(
                        "TUF CRL epoch {} is expired at --now-utc-secs={now}",
                        crl.epoch
                    ));
                }
                let digest_revoked = crl
                    .revoked_manifest_sha256s
                    .iter()
                    .any(|rev| ct_eq_ascii_lower(rev.trim(), &verified.artifact_sha256_hex));
                if digest_revoked {
                    return Err(format!(
                        "artifact digest is revoked by TUF CRL epoch {}",
                        crl.epoch
                    ));
                }
                let matched_signer_pk = parsed_root
                    .signer_identities
                    .iter()
                    .find(|s| s.id == verified.signer_id)
                    .map(|s| s.public_key_hex.as_str())
                    .unwrap_or("");
                if is_tuf_key_revoked(&crl, &verified.signer_id)
                    || is_tuf_key_revoked(&crl, &verified.tlog_id)
                    || is_tuf_key_revoked(&crl, &parsed_root.tlog_public_key_hex)
                    || is_tuf_key_revoked(&crl, matched_signer_pk)
                {
                    return Err(format!(
                        "Sigstore key or transparency log is revoked by TUF CRL epoch {}",
                        crl.epoch
                    ));
                }
            }
            if json {
                emit_json(&verified)?;
            } else {
                println!(
                    "OK: Sigstore bundle verified signer={} tlog={} log_index={}/{} rekor_ns={}",
                    crate::audit::sanitize_terminal_text(&verified.signer_id),
                    crate::audit::sanitize_terminal_text(&verified.tlog_id),
                    verified.log_index,
                    verified.tree_size,
                    verified.rekor_integrated_ns
                );
            }
            Ok(())
        }
        PluginAction::PullOci {
            uri,
            out,
            egress,
            allow_registries,
            allow_redirect_hosts,
            max_bytes,
            max_redirects,
            timeout_secs,
            proxy_bin,
            pqc_strict_tls,
            dry_run,
            json,
        } => {
            let egress_tier = parse_oci_egress_tier(&egress)?;
            let parsed_ref = srx_kernel::plugin::parse_oci_plugin_ref(&uri)
                .map_err(|e| format!("invalid OCI plugin reference: {e}"))?;
            if max_bytes == 0 || max_bytes > srx_kernel::plugin::MAX_BUNDLE_TOTAL_BYTES {
                return Err(format!(
                    "--max-bytes must be within 1..={}",
                    srx_kernel::plugin::MAX_BUNDLE_TOTAL_BYTES
                ));
            }
            if max_redirects > 5 {
                return Err("--max-redirects must be within 0..=5".to_owned());
            }
            if timeout_secs.is_some_and(|t| t == 0 || t > 600) {
                return Err("--timeout-secs must be within 1..=600".to_owned());
            }
            for host in &allow_registries {
                validate_oci_host_entry(host, "--allow-registry")?;
            }
            for host in &allow_redirect_hosts {
                validate_oci_host_entry(host, "--allow-redirect-host")?;
            }
            if !allow_registries
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&parsed_ref.registry))
            {
                return Err(format!(
                    "registry '{}' is not allowlisted; pass --allow-registry {}",
                    parsed_ref.registry, parsed_ref.registry
                ));
            }
            let out_str = out
                .to_str()
                .ok_or_else(|| "--out must be valid UTF-8".to_owned())?;
            if out_str.is_empty()
                || has_bidi_or_control(out_str)
                || out.components().any(|c| matches!(c, Component::ParentDir))
            {
                return Err(
                    "--out contains empty, parent-traversal, or unsafe characters".to_owned(),
                );
            }
            if let Ok(meta) = fs::symlink_metadata(&out)
                && (meta.file_type().is_symlink() || !meta.file_type().is_file())
            {
                return Err("--out must not be a symlink or non-regular file".to_owned());
            }
            let parent = out
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| "--out must have a non-empty parent directory".to_owned())?;
            validate_plugin_parent_not_symlink(parent, "--out")?;
            let spec = OciPullSpecPayload {
                oci_ref: uri,
                dest_path: out_str.to_owned(),
                egress_tier,
                allow_lan_rfc1918: false,
                pqc_strict_tls,
                max_artifact_bytes: max_bytes,
                allowed_registries: allow_registries,
                allowed_redirect_hosts: allow_redirect_hosts,
                max_redirects: Some(max_redirects),
                timeout_secs,
            };
            if dry_run {
                if json {
                    emit_json(&serde_json::json!({
                        "dry_run": true,
                        "registry": parsed_ref.registry,
                        "repository": parsed_ref.repository,
                        "digest_sha256": parsed_ref.digest_sha256,
                        "spec": spec,
                    }))?;
                } else {
                    let pqc_suffix = if pqc_strict_tls {
                        " pqc_strict_tls=true"
                    } else {
                        ""
                    };
                    println!(
                        "DRY-RUN OCI pull registry={} repository={} digest=sha256:{} egress={:?}{pqc_suffix}",
                        parsed_ref.registry,
                        parsed_ref.repository,
                        parsed_ref.digest_sha256,
                        egress_tier
                    );
                }
                return Ok(());
            }
            if egress_tier == EgressTier::AirgapLocal {
                return Err(
                    "OCI pull denied in AirgapLocal mode; pass --egress internet with --allow-registry <host>"
                        .to_owned(),
                );
            }
            match fs::symlink_metadata(parent) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
                Ok(_) => {
                    return Err("--out parent must be a real non-symlink directory".to_owned());
                }
                Err(e) => {
                    return Err(format!("--out parent directory check failed: {e}"));
                }
            }
            let spec_json =
                serde_json::to_vec(&spec).map_err(|e| format!("encode OCI spec failed: {e}"))?;
            let spec_path = write_temp_oci_spec_0600(&spec_json)?;
            let proxy_path = resolve_proxy_bin(proxy_bin);
            let mut cmd = Command::new(&proxy_path);
            cmd.arg("--oci-pull-json").arg(&spec_path);
            let output_res = run_command_bounded(
                &mut cmd,
                OCI_PULL_TIMEOUT,
                MAX_OCI_PULL_STDOUT_BYTES,
                MAX_SUBPROCESS_STDERR_BYTES,
            );
            let _ = fs::remove_file(&spec_path);
            let output = output_res.map_err(|e| {
                format!(
                    "failed to run '{}' for --oci-pull-json: {e}",
                    proxy_path.display()
                )
            })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!(
                    "srx-proxy --oci-pull-json failed: {}",
                    stderr.trim()
                ));
            }
            if output.stdout_truncated {
                return Err(format!(
                    "srx-proxy --oci-pull-json output exceeded {MAX_OCI_PULL_STDOUT_BYTES} bytes"
                ));
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            if json {
                print!("{stdout}");
            } else {
                println!("{}", stdout.trim());
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct OciPullSpecPayload {
    oci_ref: String,
    dest_path: String,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pqc_strict_tls: bool,
    max_artifact_bytes: u64,
    allowed_registries: Vec<String>,
    allowed_redirect_hosts: Vec<String>,
    max_redirects: Option<u8>,
    timeout_secs: Option<u64>,
}

fn parse_oci_egress_tier(raw: &str) -> Result<EgressTier, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "airgap" | "airgap_local" | "airgap-local" => Ok(EgressTier::AirgapLocal),
        "lan" | "lan_vpn_mesh" | "lan-vpn-mesh" => Ok(EgressTier::LanVpnMesh),
        "internet" | "internet_relay" | "internet-relay" => Ok(EgressTier::InternetRelay),
        other => Err(format!(
            "invalid --egress '{other}'; expected airgap, lan, or internet"
        )),
    }
}

fn has_bidi_or_control(s: &str) -> bool {
    s.chars().any(is_unsafe_plugin_path_char)
}

fn validate_oci_host_entry(host: &str, flag: &str) -> Result<(), String> {
    if host.is_empty()
        || !host.is_ascii()
        || host.contains("://")
        || host.contains('/')
        || host.contains('\\')
        || host.contains('@')
        || host.contains('?')
        || host.contains('#')
        || host.contains('%')
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("{flag} value '{host}' must be a bare ASCII host"));
    }
    if let Some(after_open) = host.strip_prefix('[') {
        let Some((ip_str, rest)) = after_open.split_once(']') else {
            return Err(format!("{flag} value '{host}' has malformed IPv6 brackets"));
        };
        if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("{flag} value '{host}' has invalid IPv6 address"));
        }
        let port_ok = match rest {
            "" => true,
            _ => rest
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .is_some_and(|p| p > 0),
        };
        if !port_ok {
            return Err(format!("{flag} value '{host}' has invalid port"));
        }
        return Ok(());
    }
    let (hostname, port_opt) = match host.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host, None),
    };
    if let Some(port_str) = port_opt
        && (port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().ok().is_none_or(|p| p == 0))
    {
        return Err(format!("{flag} value '{host}' has invalid port"));
    }
    if hostname.is_empty()
        || hostname.starts_with('.')
        || hostname.ends_with('.')
        || hostname.starts_with('-')
        || hostname.ends_with('-')
        || hostname.contains("..")
        || !hostname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!("{flag} value '{host}' must be a bare ASCII host"));
    }
    Ok(())
}

fn write_temp_oci_spec_0600(bytes: &[u8]) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = now_unix_ns();
    for attempt in 0u32..16 {
        let candidate = dir.join(format!("srx-oci-pull-{pid}-{nanos}-{attempt}.json"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
            opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
        }
        match opts.open(&candidate) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(bytes) {
                    let _ = fs::remove_file(&candidate);
                    return Err(format!("write temporary OCI spec failed: {e}"));
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temporary OCI spec failed: {e}")),
        }
    }
    Err("could not allocate unique temporary OCI spec path".to_owned())
}

fn resolve_proxy_bin(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling_name = if cfg!(windows) {
            "srx-proxy.exe"
        } else {
            "srx-proxy"
        };
        let sibling = parent.join(sibling_name);
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("srx-proxy")
}

fn resolve_crl_tap_trust_root(
    existing_trust_root: Option<&str>,
    pubkey_hex: &str,
) -> Result<String, String> {
    let pk = pubkey_hex.to_ascii_lowercase();
    if let Some(existing) = existing_trust_root
        && !existing.is_empty()
    {
        if existing.starts_with("sha256:") {
            return Ok(existing.to_owned());
        }
        if !ct_eq_ascii_lower(existing, &pk) {
            return Err("crl gossip pubkey does not match pinned tap trust_root_sha256".to_owned());
        }
        return Ok(existing.to_owned());
    }
    Ok(pk)
}

fn decode_hex_32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("pubkey_hex must be 64 hexadecimal characters".to_owned());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte_str = &raw[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(byte_str, 16)
            .map_err(|_| "pubkey_hex contains invalid hex".to_owned())?;
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HubCoordinate {
    tap: String,
    id: String,
    version: String,
}

struct HubInstallOptions<'a> {
    snapshot: Option<&'a Path>,
    root: Option<&'a Path>,
    egress_tier: &'a str,
    mirror_index: usize,
    proxy_bin: Option<&'a Path>,
    pqc_strict_tls: bool,
    now_utc: Option<i64>,
    allow_wasi_plugins: bool,
}

struct StagedHubBundle {
    staging_root: PathBuf,
    bundle_dir: PathBuf,
    tap_id: String,
    source_uri: String,
    signer_key_pin: String,
    trust_root_sha256: String,
    verified_snapshot: srx_policy::hub::VerifiedHubSnapshot,
}

impl Drop for StagedHubBundle {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.staging_root);
    }
}

fn default_trinity_snapshot_url_for_tap(tap: &str) -> Option<&'static str> {
    match tap {
        "hub" | "sharbh" => Some("https://hub.sharbh.dev/snapshot.json"),
        "shulni" => Some("https://hub.shulni.dev/snapshot.json"),
        "prangri" => Some("https://hub.prangri.dev/snapshot.json"),
        _ => None,
    }
}

fn parse_hub_coordinate(raw: &str) -> Option<HubCoordinate> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('.') {
        return None;
    }
    let (left, version) = trimmed.split_once('@')?;
    if version.is_empty()
        || version.len() > 64
        || version.contains('@')
        || version.contains("..")
        || version.contains('/')
        || version.contains('\\')
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return None;
    }
    let (tap, id) = left.split_once('/')?;
    if !crate::hub::is_valid_tap_id(tap) || validate_plugin_id(id, false).is_err() {
        return None;
    }
    Some(HubCoordinate {
        tap: tap.to_owned(),
        id: id.to_owned(),
        version: version.to_owned(),
    })
}

fn hub_bundle_layout(class: &HubArtifactClass, short: &str) -> Result<(String, String), String> {
    match class {
        HubArtifactClass::Theme => {
            let rel = format!("themes/{short}.toml");
            Ok((rel.clone(), format!("themes = [\"{rel}\"]\n")))
        }
        HubArtifactClass::Skill => {
            let rel = format!("skills/{short}.md");
            Ok((rel.clone(), format!("skills = [\"{rel}\"]\n")))
        }
        HubArtifactClass::CedarPolicyPack => {
            let rel = format!("policies/{short}.cedar");
            Ok((
                rel.clone(),
                format!("[ext]\ncedar_policy_pack = \"{rel}\"\n"),
            ))
        }
        HubArtifactClass::EvalSmokeSuite => {
            let rel = format!("evals/{short}.json");
            Ok((
                rel.clone(),
                format!("[ext]\neval_smoke_suite = \"{rel}\"\n"),
            ))
        }
        HubArtifactClass::WasiPlugin => {
            let rel = format!("wasm/{short}.wasm");
            Ok((rel.clone(), format!("wasm_components = [\"{rel}\"]\n")))
        }
        HubArtifactClass::ModelWeight => Err(
            "model_weight manifests must be fetched with 'srx hub pull', not 'srx plugin add'"
                .to_owned(),
        ),
        other => Err(format!(
            "artifact class '{}' cannot be installed via 'srx plugin add'",
            other.as_str()
        )),
    }
}

fn stage_hub_coordinate_bundle(
    coord: &HubCoordinate,
    state_dir: &Path,
    opts: &HubInstallOptions<'_>,
) -> Result<StagedHubBundle, String> {
    let tier = crate::hub::parse_hub_egress_tier(opts.egress_tier, false).map_err(|err| {
        if opts.snapshot.is_none() {
            format!(
                "{err} (pass --egress-tier internet_relay or --snapshot <path> to install Hub coordinate '{}/{}@{}')",
                coord.tap, coord.id, coord.version
            )
        } else {
            err
        }
    })?;
    let staging_parent = state_dir.join("plugins").join("staging");
    fs::create_dir_all(&staging_parent)
        .map_err(|e| format!("create Hub staging parent failed: {e}"))?;
    set_dir_mode_0700(&state_dir.join("plugins"))?;
    set_dir_mode_0700(&staging_parent)?;
    let staging_root = staging_parent.join(format!(
        ".hub-coord-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let bundle_dir = staging_root.join("bundle");
    fs::create_dir_all(&bundle_dir).map_err(|e| format!("create Hub staging dir failed: {e}"))?;
    set_dir_mode_0700(&staging_root)?;
    set_dir_mode_0700(&bundle_dir)?;

    let cleanup = |err: String| -> Result<StagedHubBundle, String> {
        let _ = fs::remove_dir_all(&staging_root);
        Err(err)
    };

    let verified = match opts.snapshot {
        Some(snap_path) => match crate::hub::verify_from_files_opt(
            snap_path,
            opts.root,
            None,
            opts.now_utc,
            opts.allow_wasi_plugins,
        ) {
            Ok(v) => v,
            Err(e) => return cleanup(format!("hub snapshot rejected: {e}")),
        },
        None => {
            let Some(snap_url) = default_trinity_snapshot_url_for_tap(&coord.tap) else {
                return cleanup(format!(
                    "unknown Hub tap '{}' (pass --snapshot <path> for custom taps)",
                    coord.tap
                ));
            };
            let allow_rule = match crate::hub::parse_https_allow_rule(snap_url) {
                Ok(r) => r,
                Err(e) => return cleanup(e),
            };
            let snap_path = staging_root.join("snapshot.json");
            let spec = crate::hub::ProxyHubFetchSpec {
                mode: "artifact",
                egress_tier: tier,
                allow_lan_rfc1918: false,
                pqc_strict_tls: opts.pqc_strict_tls,
                allowlist: vec![allow_rule],
                redirect_host_allowlist: Vec::new(),
                max_redirects: 0,
                auth_bearer_env: None,
                url: snap_url.to_owned(),
                dest_path: snap_path.to_string_lossy().into_owned(),
                max_bytes: Some(HUB_MAX_SNAPSHOT_BYTES as u64),
                expected_sha256: None,
                expected_bytes: None,
                chunk_size: None,
                chunk_sha256s: Vec::new(),
                piece_length: None,
                piece_hashes: Vec::new(),
                expected_merkle_root: None,
            };
            if let Err(e) =
                crate::hub::invoke_srx_proxy_hub_fetch(opts.proxy_bin, &staging_root, &spec)
            {
                return cleanup(format!("fetch Hub snapshot failed: {e}"));
            }
            let verified = match crate::hub::verify_from_files_opt(
                &snap_path,
                opts.root,
                None,
                opts.now_utc,
                opts.allow_wasi_plugins,
            ) {
                Ok(v) => v,
                Err(e) => return cleanup(format!("hub snapshot rejected: {e}")),
            };
            let snap_bytes = match crate::hub::read_regular_bounded(
                &snap_path,
                HUB_MAX_SNAPSHOT_BYTES,
                "snapshot",
            ) {
                Ok(b) => b,
                Err(e) => return cleanup(format!("read verified Hub snapshot failed: {e}")),
            };
            if let Err(e) =
                crate::hub::persist_verified_hub_snapshot(state_dir, &coord.tap, &snap_bytes)
            {
                return cleanup(format!("cache verified Hub snapshot failed: {e}"));
            }
            verified
        }
    };

    let Some(entry) = verified.manifests.get(&coord.id) else {
        return cleanup(format!(
            "manifest '{}' not found in verified Hub snapshot",
            coord.id
        ));
    };
    let manifest = &entry.manifest;
    if manifest.version != coord.version {
        return cleanup(format!(
            "manifest '{}' version mismatch: requested '{}', snapshot has '{}'",
            coord.id, coord.version, manifest.version
        ));
    }
    if manifest.is_blind_holdout {
        return cleanup(format!(
            "manifest '{}' is a blind holdout and cannot be installed",
            coord.id
        ));
    }
    if verified
        .revocation
        .revoked_manifest_sha256s
        .iter()
        .any(|h| h == &manifest.sha256)
    {
        return cleanup(format!(
            "manifest '{}' (sha256:{}) is revoked by Hub CRL epoch {}",
            coord.id, manifest.sha256, verified.revocation.epoch
        ));
    }
    let Some(mirror) = manifest.mirrors.get(opts.mirror_index) else {
        return cleanup(format!(
            "mirror index {} out of range ({} mirrors)",
            opts.mirror_index,
            manifest.mirrors.len()
        ));
    };
    let short = coord.id.split('/').nth(1).unwrap_or("artifact");
    let (rel_path, extra_toml) = match hub_bundle_layout(&manifest.class, short) {
        Ok(layout) => layout,
        Err(e) => return cleanup(e),
    };
    let art_dest = bundle_dir.join(&rel_path);
    if let Some(parent) = art_dest.parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        return cleanup(format!("create bundle subdir failed: {e}"));
    }
    let mirror_allow = match crate::hub::parse_https_allow_rule(&mirror.url) {
        Ok(r) => r,
        Err(e) => return cleanup(e),
    };
    let art_spec = crate::hub::ProxyHubFetchSpec {
        mode: "artifact",
        egress_tier: tier,
        allow_lan_rfc1918: false,
        pqc_strict_tls: opts.pqc_strict_tls,
        allowlist: vec![mirror_allow],
        redirect_host_allowlist: Vec::new(),
        max_redirects: 0,
        auth_bearer_env: None,
        url: mirror.url.clone(),
        dest_path: art_dest.to_string_lossy().into_owned(),
        max_bytes: Some(manifest.byte_size.max(1)),
        expected_sha256: None,
        expected_bytes: None,
        chunk_size: None,
        chunk_sha256s: Vec::new(),
        piece_length: None,
        piece_hashes: Vec::new(),
        expected_merkle_root: None,
    };
    if let Err(e) = crate::hub::invoke_srx_proxy_hub_fetch(opts.proxy_bin, &staging_root, &art_spec)
    {
        return cleanup(format!("fetch Hub artifact '{}' failed: {e}", mirror.url));
    }
    let max_art_bytes = usize::try_from(manifest.byte_size)
        .unwrap_or(16 * 1024 * 1024)
        .max(srx_kernel::plugin::MAX_PLUGIN_MANIFEST_BYTES);
    let bytes = match crate::hub::read_regular_bounded(&art_dest, max_art_bytes, &rel_path) {
        Ok(b) => b,
        Err(e) => return cleanup(e),
    };
    if bytes.len() as u64 != manifest.byte_size || sha256_hex(&bytes) != manifest.sha256 {
        return cleanup(format!(
            "downloaded artifact '{}' failed local SHA-256 verification",
            coord.id
        ));
    }
    let desc_json = match serde_json::to_string(&format!(
        "Signed Trinity Hub artifact ({}/{}@{})",
        coord.tap, coord.id, coord.version
    )) {
        Ok(s) => s,
        Err(e) => return cleanup(format!("encode description: {e}")),
    };
    let spdx_json = match serde_json::to_string(&manifest.license_spdx) {
        Ok(s) => s,
        Err(e) => return cleanup(format!("encode license: {e}")),
    };
    let plugin_toml = format!(
        "schema_version = 1\nid = \"{}\"\nname = \"{short}\"\nversion = \"{}\"\nspdx_license = {spdx_json}\ndescription = {desc_json}\n{extra_toml}",
        coord.id, coord.version
    );
    if let Err(e) = fs::write(bundle_dir.join("plugin.toml"), plugin_toml.as_bytes()) {
        return cleanup(format!("write synthesized plugin.toml failed: {e}"));
    }

    let root_bytes = match opts.root {
        Some(root_path) => match crate::hub::read_regular_bounded(root_path, 256 * 1024, "root") {
            Ok(b) => b,
            Err(e) => return cleanup(e),
        },
        None => crate::hub::DEFAULT_TRINITY_TUF_ROOT_JSON
            .as_bytes()
            .to_vec(),
    };
    let trust_root_sha256 = format!("sha256:{}", sha256_hex(&root_bytes));

    Ok(StagedHubBundle {
        staging_root,
        bundle_dir,
        tap_id: coord.tap.clone(),
        source_uri: mirror.url.clone(),
        signer_key_pin: format!("tuf-root:v{}", verified.root.version),
        trust_root_sha256,
        verified_snapshot: verified,
    })
}

fn is_unsafe_hub_wasi_char(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
}

fn ct_eq_ascii_lower(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= core::hint::black_box(x.to_ascii_lowercase() ^ y.to_ascii_lowercase());
    }
    core::hint::black_box(diff) == 0
}

fn is_tuf_key_revoked(crl: &srx_proto::TufRevocationMetadata, candidate: &str) -> bool {
    let trimmed_candidate = candidate.trim();
    if trimmed_candidate.is_empty() {
        return false;
    }
    crl.revoked_key_ids.iter().any(|rev| {
        let trimmed_rev = rev.trim();
        !trimmed_rev.is_empty() && ct_eq_ascii_lower(trimmed_rev, trimmed_candidate)
    })
}

fn sanitize_hub_wasi_display(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !is_unsafe_hub_wasi_char(c))
        .collect()
}

fn validate_cwasm_cache_dir_arg(dir: &Path) -> Result<&str, String> {
    let s = dir
        .to_str()
        .ok_or_else(|| "cwasm-cache-dir must be valid UTF-8".to_owned())?;
    if s.is_empty()
        || s.trim() != s
        || s.starts_with('-')
        || s.chars().any(is_unsafe_hub_wasi_char)
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("--cwasm-cache-dir contains unsafe path components or characters".to_owned());
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot stat --cwasm-cache-dir '{}': {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("--cwasm-cache-dir must be a real non-symlink directory".to_owned());
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::{
        default_trinity_snapshot_url_for_tap, drain_bounded_stream, parse_hub_coordinate,
        resolve_crl_tap_trust_root,
    };

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"hello"), 5);
        assert_eq!(exact, b"hello");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"hello world"), 5);
        assert_eq!(capped, b"hello");
        assert!(trunc_over);
    }

    #[test]
    fn hub_coordinate_parser_accepts_trinity_and_rejects_invalid_inputs() {
        let c = parse_hub_coordinate("hub/themes/aranya@0.0.1")
            .unwrap_or_else(|| panic!("expected valid sharbh coord"));
        assert_eq!(c.tap, "hub");
        assert_eq!(c.id, "themes/aranya");
        assert_eq!(c.version, "0.0.1");

        let s = parse_hub_coordinate("shulni/skills/shulni-c11-audit@0.0.1")
            .unwrap_or_else(|| panic!("expected valid shulni coord"));
        assert_eq!(s.tap, "shulni");
        assert_eq!(s.id, "skills/shulni-c11-audit");

        assert_eq!(
            default_trinity_snapshot_url_for_tap("hub"),
            Some("https://hub.sharbh.dev/snapshot.json")
        );
        assert_eq!(
            default_trinity_snapshot_url_for_tap("shulni"),
            Some("https://hub.shulni.dev/snapshot.json")
        );
        assert_eq!(
            default_trinity_snapshot_url_for_tap("prangri"),
            Some("https://hub.prangri.dev/snapshot.json")
        );
        assert_eq!(default_trinity_snapshot_url_for_tap("custom-tap"), None);

        for bad in [
            "",
            "./local/dir",
            "/abs/path",
            "hub/themes/aranya",
            "hub/srx/builtin@0.0.1",
            "hub/themes/aranya@0.0.1@extra",
            "../themes/aranya@0.0.1",
            "hub/themes/aranya@../1.0",
            "hub/themes/aranya/extra@0.0.1",
        ] {
            assert_eq!(parse_hub_coordinate(bad), None, "should reject '{bad}'");
        }
    }

    #[test]
    fn crl_tap_trust_root_pin_enforces_tofu_and_preserves_tuf_digest() {
        let pk1 = "a".repeat(64);
        let pk2 = "b".repeat(64);
        let tuf_pin = format!("sha256:{}", "c".repeat(64));

        assert_eq!(resolve_crl_tap_trust_root(None, &pk1), Ok(pk1.clone()));
        assert_eq!(resolve_crl_tap_trust_root(Some(""), &pk1), Ok(pk1.clone()));
        assert_eq!(
            resolve_crl_tap_trust_root(Some(&pk1), &pk1.to_ascii_uppercase()),
            Ok(pk1.clone())
        );
        assert_eq!(
            resolve_crl_tap_trust_root(Some(&pk1.to_ascii_uppercase()), &pk1),
            Ok(pk1.to_ascii_uppercase())
        );
        assert_eq!(
            resolve_crl_tap_trust_root(Some(&tuf_pin), &pk1),
            Ok(tuf_pin)
        );
        assert!(resolve_crl_tap_trust_root(Some(&pk1), &pk2).is_err());
    }

    #[test]
    fn hub_wasi_cli_helpers_reject_unsafe_paths_and_sanitize_display() {
        use super::{sanitize_hub_wasi_display, validate_cwasm_cache_dir_arg};
        use std::path::Path;
        assert_eq!(
            sanitize_hub_wasi_display("plug\n\u{202E}\u{3164}id"),
            "plugid"
        );
        for bad in ["-flag", " /tmp", "/tmp/../x", "/tmp/a\u{202E}b"] {
            assert!(
                validate_cwasm_cache_dir_arg(Path::new(bad)).is_err(),
                "expected reject: {bad:?}"
            );
        }
    }

    #[test]
    fn adr0034_plugin_unicode_guards_reject_fillers_and_tag_chars() {
        use super::{has_bidi_or_control, is_unsafe_hub_wasi_char, is_unsafe_plugin_path_char};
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
                is_unsafe_plugin_path_char(ch),
                "path guard missed U+{:04X}",
                ch as u32
            );
            assert!(
                is_unsafe_hub_wasi_char(ch),
                "hub wasi guard missed U+{:04X}",
                ch as u32
            );
            assert!(
                has_bidi_or_control(&format!("ok{ch}id")),
                "string guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_unsafe_plugin_path_char('a'));
        assert!(!is_unsafe_hub_wasi_char('a'));
        assert!(!has_bidi_or_control("ok-plugin_1"));
    }

    #[test]
    fn oci_host_validation_and_approve_digest_reject_smuggling_and_malformed_inputs() {
        use super::{has_bidi_or_control, is_valid_approve_digest, validate_oci_host_entry};

        for ok_host in ["ghcr.io", "registry.example.com:5000", "[2001:db8::1]:443"] {
            assert!(
                validate_oci_host_entry(ok_host, "--allow-registry").is_ok(),
                "expected valid host: {ok_host}"
            );
        }
        for bad_host in [
            "",
            "evil.com@ghcr.io",
            "ghcr.io\\evil.com",
            "ghcr.io?x=1",
            "ghcr.io#frag",
            "ghcr.io%2fevil",
            ":443",
            "ghcr.io:0",
            "ghcr.io:abc",
            "a..b.io",
            "-bad.io",
            "[not-ipv6]:443",
        ] {
            assert!(
                validate_oci_host_entry(bad_host, "--allow-registry").is_err(),
                "expected host refusal for {bad_host:?}"
            );
        }

        assert!(has_bidi_or_control("out\u{E0001}.bin"));
        assert!(has_bidi_or_control("out\u{FE0F}.bin"));
        assert!(has_bidi_or_control("out\u{061C}.bin"));

        let hex64 = "a".repeat(64);
        assert!(is_valid_approve_digest(&format!("blake3:{hex64}")));
        assert!(is_valid_approve_digest(&format!("sha256:{hex64}")));
        for bad_digest in [
            "blake3:short",
            "sha256:",
            &format!("sha256:{}", "A".repeat(64)),
            &format!("sha256:{}g", "a".repeat(63)),
            &format!("md5:{hex64}"),
        ] {
            assert!(
                !is_valid_approve_digest(bad_digest),
                "expected digest refusal for {bad_digest:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn validate_plugin_parent_not_symlink_rejects_nested_symlink_ancestor() {
        use super::{now_unix_ns, validate_plugin_parent_not_symlink};
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "srx-plugin-ancestor-test-{}-{}",
            std::process::id(),
            now_unix_ns()
        ));
        let real_dir = root.join("real");
        let sym_dir = root.join("sym");
        assert!(fs::create_dir_all(&real_dir).is_ok());
        assert!(std::os::unix::fs::symlink(&real_dir, &sym_dir).is_ok());

        assert!(validate_plugin_parent_not_symlink(&sym_dir, "test").is_err());
        assert!(validate_plugin_parent_not_symlink(&sym_dir.join("nested/sub"), "test").is_err());
        assert!(validate_plugin_parent_not_symlink(&real_dir.join("nested/sub"), "test").is_ok());

        let _ = fs::remove_dir_all(&root);
    }
}
