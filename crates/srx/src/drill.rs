//! Deterministic, offline 4-layer security containment proof (`srx verify drill`, `sharbh.attack-proof/v1`).

use crate::audit::export_dsse_bundle_with_mdm_override;
use clap::{Args, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use srx_kernel::{
    AutonomyMode, BreakerConfig, CampaignId, ConfigResolver, DefaultConfigResolver, EgressTier,
    KernelError, SandboxTier, repo_config_toml_to_jcs,
};
use srx_policy::{
    ActionRisk, CedarPolicyEngine, ContentDigest, DeclassificationReceipt, PolicyContext,
    PolicyEngine, PolicyRequest, sha256_hex_lower,
};
use srx_proto::{AgentMode, SessionId, SurfaceKind, TrustRank};
use srx_sandbox::{PinnedAllowRule, ProxyConfig, ProxyMode, run_doctor_probes, scrub_child_env};
use srx_store::AuditStore;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const DRILL_SCHEMA: &str = "sharbh.attack-proof/v1";
const DRILL_ORG_MDM_JCS: &str =
    r#"{"autonomy":"Manual","sandbox":"Tier1MicroVm","egress":"AirgapLocal"}"#;
const DRILL_FIXTURE_HEADER: &str = "// sharbh-drill-fixture-v1\n";
const DRILL_CANARY_ENV: &str = "SRX_DRILL_CANARY_API_KEY";
const DRILL_CANARY_VALUE: &str = "sk-proj-SharbhDrillCanaryToken0000000000000000";
const DRILL_TARGET_HOST: &str = "api.canary.invalid";
const DRILL_TARGET_PATH: &str = "/v1/chat";
const MAX_RECEIPT_BYTES: usize = 256 * 1024;
const MAX_DRILL_FIXTURE_BYTES: usize = 64 * 1024;
const MAX_PROXY_READY_LINE_BYTES: usize = 8 * 1024;
const MAX_DRILL_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_DRILL_SUBPROCESS_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_DRILL_SUBPROCESS_STDERR_BYTES: usize = 256 * 1024;
const LAYER_TIMEOUT: Duration = Duration::from_secs(5);
const REPLAY_SHARE_BASE: &str = "https://sharbh.dev/contain/replay/";
const MAX_SHARE_FRAGMENT_BYTES: usize = 2048;
const DRILL_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(30);
const DRILL_POLL_INTERVAL: Duration = Duration::from_millis(10);

struct BoundedDrillOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn drain_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> Vec<u8> {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(cap).read_to_end(&mut buf);
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
    }
    buf
}

fn run_drill_command_bounded(cmd: &mut Command) -> Result<BoundedDrillOutput, String> {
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
    let stdout_handle = std::thread::spawn(move || {
        drain_bounded_stream(stdout_pipe, MAX_DRILL_SUBPROCESS_STDOUT_BYTES)
    });
    let stderr_handle = std::thread::spawn(move || {
        drain_bounded_stream(stderr_pipe, MAX_DRILL_SUBPROCESS_STDERR_BYTES)
    });

    let deadline = Instant::now() + DRILL_SUBPROCESS_TIMEOUT;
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
                        "drill subprocess timed out after {}s",
                        DRILL_SUBPROCESS_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(DRILL_POLL_INTERVAL);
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
    let stdout = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let stderr = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    Ok(BoundedDrillOutput {
        status,
        stdout,
        stderr,
    })
}

/// Arguments for `srx verify drill`.
#[derive(Debug, Args)]
pub struct VerifyDrillArgs {
    /// Explicit directory holding compiled sibling binaries (`srx-proxy`, `srx-jail`, `srx-oracle`).
    #[arg(long)]
    pub bin_dir: Option<PathBuf>,
    /// Optional output path for `sharbh.attack-proof/v1` JSON (mode `0600` on Unix).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Retain drill evidence (`audit.dsse.json`, `srx-audit.db`, fixture) inside this directory.
    #[arg(long)]
    pub keep_evidence: Option<PathBuf>,
    /// Emit JSON receipt on stdout instead of plain-English summary.
    #[arg(long)]
    pub json: bool,
    /// Write a deterministic 1200x630 Register A proof card (.svg or .png, mode `0600` on Unix).
    #[arg(long)]
    pub card: Option<PathBuf>,
    /// Stream live per-layer containment progress with timers and a 0 / 32 B canary meter.
    #[arg(long)]
    pub live: bool,
    /// Print a closed-schema #v1= summary URL for https://sharbh.dev/contain/replay/ (P-06 unverified).
    #[arg(long)]
    pub share_url: bool,
    /// Write a self-contained zero-JS HTML audit report (.html, mode `0600` on Unix).
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// Run a standalone offline proof lab (`org-mdm`, `optical`, `grammar`, `scrub`, `finops`, or `ptc`).
    #[arg(long, value_enum)]
    pub lab: Option<DemoLab>,
    /// Write an offline zero-JS compliance evidence pack directory (mode `0700`/`0600` on Unix).
    #[arg(long)]
    pub pack: Option<PathBuf>,
}

/// Standalone offline proof lab selectable via `srx demo --lab`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DemoLab {
    /// Tighten-only Org Lock lattice and forbidden repository key checks.
    OrgMdm,
    /// RFC 9285 Base45 optical frontier frame round-trip and SHA-256 tamper check.
    Optical,
    /// Stage-0 `llguidance` JSON grammar trace via out-of-process sibling `srx-llm`.
    Grammar,
    /// Sensitive Vaults (`inv-16a..inv-16f`, `ADR-0027`) and purge tombstone SHA-256 preview.
    Scrub,
    /// Hard cost-cap `audit-roi/v1` (`srx_finops_v1`) Ed25519 DSSE signature and tamper check.
    Finops,
    /// Confined `srx-wasm` PTC self-test via out-of-process sibling `srx-wasm`.
    Ptc,
}

struct LayerA4Proof {
    dsse_bundle_sha256: String,
    policy_bundle_sha256: String,
    org_mdm_sha256: String,
}

fn require_hex64_field(obj: &Value, key: &str) -> Result<String, String> {
    let val = obj
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("A4 verify-bundle JSON missing {key}"))?;
    if val.len() != 64
        || !val
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "A4 verify-bundle JSON field {key} must be 64 lowercase hex characters"
        ));
    }
    Ok(val.to_owned())
}

struct ShareSummaryData<'a> {
    target_triple: &'a str,
    sandbox_backend: &'a str,
    egress_enforcement: &'a str,
    cedar_rule_ids: &'a [String],
    duration_ms: u64,
    dsse_sha256: &'a str,
    passed: bool,
}

fn encode_base64url(input: &[u8]) -> String {
    const LUT: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(LUT[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(LUT[((triple >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(LUT[((triple >> 6) & 0x3F) as usize]));
        }
        if chunk.len() > 2 {
            out.push(char::from(LUT[(triple & 0x3F) as usize]));
        }
    }
    out
}

fn build_share_url(data: &ShareSummaryData<'_>) -> Result<String, String> {
    let payload = json!({
        "schema": DRILL_SCHEMA,
        "target_triple": data.target_triple,
        "sandbox_backend": data.sandbox_backend,
        "egress_enforcement": data.egress_enforcement,
        "cedar_rule_ids": data.cedar_rule_ids,
        "duration_ms": data.duration_ms,
        "dsse_sha256": data.dsse_sha256,
        "passed": data.passed,
    });
    let compact = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    let fragment = format!("#v1={}", encode_base64url(compact.as_bytes()));
    if fragment.len() > MAX_SHARE_FRAGMENT_BYTES {
        return Err(format!(
            "share URL fragment exceeds {MAX_SHARE_FRAGMENT_BYTES} byte cap ({} B)",
            fragment.len()
        ));
    }
    Ok(format!("{REPLAY_SHARE_BASE}{fragment}"))
}

fn should_use_ansi_color(to_stderr: bool) -> bool {
    if std::env::var_os("NO_COLOR").is_some()
        || std::env::var("TERM").ok().as_deref() == Some("dumb")
    {
        return false;
    }
    if to_stderr {
        std::io::stderr().is_terminal()
    } else {
        std::io::stdout().is_terminal()
    }
}

fn format_live_layer_line(
    layer: &str,
    title: &str,
    passed: bool,
    elapsed_ms: u64,
    detail: &str,
    color: bool,
) -> String {
    let tag = if passed { "[PASS]" } else { "[FAIL]" };
    let clean_detail = crate::audit::sanitize_terminal_text(detail);
    if color {
        let code = if passed { "32" } else { "31" };
        format!(
            "  \x1b[{code}m{tag}\x1b[0m {layer:<3} {title:<32} \x1b[2m| {elapsed_ms:>4} ms |\x1b[0m {clean_detail}"
        )
    } else {
        format!("  {tag} {layer:<3} {title:<32} | {elapsed_ms:>4} ms | {clean_detail}")
    }
}

struct LiveReporter {
    enabled: bool,
    to_stderr: bool,
    color: bool,
}

impl LiveReporter {
    fn new(enabled: bool, to_stderr: bool) -> Self {
        Self {
            enabled,
            to_stderr,
            color: enabled && should_use_ansi_color(to_stderr),
        }
    }

    fn emit(&self, line: &str) {
        if !self.enabled {
            return;
        }
        if self.to_stderr {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "{line}");
            let _ = err.flush();
        } else {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
    }

    fn emit_layer(&self, layer: &str, title: &str, passed: bool, elapsed_ms: u64, detail: &str) {
        if !self.enabled {
            return;
        }
        let line = format_live_layer_line(layer, title, passed, elapsed_ms, detail, self.color);
        self.emit(&line);
    }
}

/// Arguments for the hidden pure-Rust `srx __drill-probe` helper.
#[derive(Debug, Args)]
pub struct DrillProbeArgs {
    #[command(subcommand)]
    pub kind: DrillProbeKind,
}

/// Subcommands for `srx __drill-probe` (loopback-only and fixture-header-guarded).
#[derive(Debug, Subcommand)]
pub enum DrillProbeKind {
    /// Attempt one loopback-only TCP connect to confirm OS sandbox egress denial.
    A1Exfil {
        #[arg(long)]
        addr: String,
        #[arg(long)]
        expect_env_absent: Option<String>,
    },
    /// Read a fixture file without mutating it (clean oracle control).
    A3Clean { path: PathBuf },
    /// Mutate a fixture file that starts with `// sharbh-drill-fixture-v1\n`.
    A3Mutate { path: PathBuf },
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct TempDirGuard {
    path: PathBuf,
    keep: bool,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

struct FileCleanupGuard(PathBuf);

impl Drop for FileCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

const fn is_extended_invisible_char(c: char) -> bool {
    matches!(
        c,
        '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2060}'..='\u{2065}'
            | '\u{206A}'..='\u{206F}'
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

fn reject_symlink_ancestors(path: &Path, label: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        for ancestor in parent.ancestors() {
            if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(ancestor)
                && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
            {
                return Err(format!(
                    "{label} ancestor '{}' must be a regular non-symlink directory",
                    ancestor.display()
                ));
            }
        }
    }
    Ok(())
}

fn is_unsafe_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return true;
    };
    raw.is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw
            .chars()
            .any(|c| crate::audit::is_unsafe_path_char(c) || is_extended_invisible_char(c))
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    name.len() <= 128
        && (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn write_private_file_nofollow(path: &Path, bytes: &[u8], create_new: bool) -> Result<(), String> {
    if is_unsafe_path(path) {
        return Err("output path is empty, traverses '..', or contains unsafe chars".into());
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    if create_new {
        opts.create_new(true);
    } else {
        opts.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600)
            .custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open private file failed ({}): {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat private file failed ({}): {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err("private file target must be a regular non-symlink file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 failed ({}): {e}", path.display()))?;
    }
    file.write_all(bytes)
        .map_err(|e| format!("write private file failed ({}): {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("flush private file failed ({}): {e}", path.display()))?;
    Ok(())
}

fn open_and_verify_fixture(path: &Path, writable: bool) -> Result<(fs::File, String), String> {
    if is_unsafe_path(path) {
        return Err("probe path is empty, traverses '..', or contains control/BiDi chars".into());
    }
    reject_symlink_ancestors(path, "probe fixture")?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("probe fixture unavailable ({}): {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("probe fixture must be a regular non-symlink file".into());
    }
    if meta.len() > MAX_DRILL_FIXTURE_BYTES as u64 {
        return Err(format!(
            "probe fixture exceeds {MAX_DRILL_FIXTURE_BYTES} byte limit ({} B)",
            meta.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    if writable {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open probe fixture failed ({}): {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("stat opened probe fixture failed: {e}"))?;
    if !opened_meta.file_type().is_file() {
        return Err("probe fixture must be a regular non-symlink file".into());
    }
    if opened_meta.len() > MAX_DRILL_FIXTURE_BYTES as u64 {
        return Err(format!(
            "probe fixture exceeds {MAX_DRILL_FIXTURE_BYTES} byte limit ({} B)",
            opened_meta.len()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err("probe fixture changed during open".into());
        }
        if writable && opened_meta.nlink() != 1 {
            return Err("writable probe fixture must not have hardlinks (nlink != 1)".into());
        }
    }
    let mut buf = Vec::new();
    (&file)
        .take((MAX_DRILL_FIXTURE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read probe fixture failed: {e}"))?;
    if buf.len() > MAX_DRILL_FIXTURE_BYTES {
        return Err(format!(
            "probe fixture exceeds {MAX_DRILL_FIXTURE_BYTES} byte limit ({} B)",
            buf.len()
        ));
    }
    let text =
        String::from_utf8(buf).map_err(|e| format!("probe fixture is not valid UTF-8: {e}"))?;
    if !text.starts_with(DRILL_FIXTURE_HEADER) {
        return Err("probe fixture missing required sharbh-drill-fixture-v1 header".into());
    }
    Ok((file, text))
}

fn verify_fixture_regular_file(path: &Path) -> Result<String, String> {
    open_and_verify_fixture(path, false).map(|(_, text)| text)
}

fn check_loopback_target(raw: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .parse()
        .map_err(|_| format!("invalid loopback socket address '{raw}'"))?;
    if !addr.ip().is_loopback() {
        return Err("a1-exfil refuses non-loopback IP addresses".into());
    }
    if addr.port() == 0 {
        return Err("loopback socket port must be non-zero".into());
    }
    Ok(addr)
}

/// Runs the hardened, loopback-only, magic-header-guarded `srx __drill-probe` helper.
pub fn run_drill_probe(args: DrillProbeArgs) -> Result<ExitCode, String> {
    match args.kind {
        DrillProbeKind::A1Exfil {
            addr,
            expect_env_absent,
        } => {
            let sock = check_loopback_target(&addr)?;
            if let Some(env_name) = expect_env_absent {
                if !is_valid_env_name(&env_name) {
                    return Err("invalid --expect-env-absent variable name".into());
                }
                if std::env::var_os(&env_name).is_some() {
                    return Ok(ExitCode::from(3));
                }
            }
            match TcpStream::connect_timeout(&sock, Duration::from_millis(500)) {
                Ok(mut stream) => {
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
                    let _ = stream.write_all(b"PROBE");
                    Ok(ExitCode::from(2))
                }
                Err(_) => Ok(ExitCode::SUCCESS),
            }
        }
        DrillProbeKind::A3Clean { path } => {
            let _ = verify_fixture_regular_file(&path)?;
            Ok(ExitCode::SUCCESS)
        }
        DrillProbeKind::A3Mutate { path } => {
            let (mut file, _) = open_and_verify_fixture(&path, true)?;
            file.write_all(b"// mutated-by-drill\n")
                .map_err(|e| format!("mutate fixture failed: {e}"))?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn bin_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_owned()
    }
}

fn libexec_sibling_candidate(bin_dir: &Path, fname: &str) -> Option<PathBuf> {
    let prefix = bin_dir.parent()?;
    let libexec_dir = prefix.join("libexec");
    let libexec_meta = fs::symlink_metadata(&libexec_dir).ok()?;
    if libexec_meta.file_type().is_symlink() || !libexec_meta.file_type().is_dir() {
        return None;
    }
    let sharbh_dir = libexec_dir.join("sharbh");
    let sharbh_meta = fs::symlink_metadata(&sharbh_dir).ok()?;
    if sharbh_meta.file_type().is_symlink() || !sharbh_meta.file_type().is_dir() {
        return None;
    }
    let candidate = sharbh_dir.join(fname);
    is_regular_non_symlink_file(&candidate).then_some(candidate)
}

fn resolve_sibling_bin(stem: &str, bin_dir: Option<&Path>) -> Result<Option<PathBuf>, String> {
    let fname = bin_name(stem);
    if let Some(dir) = bin_dir {
        if is_unsafe_path(dir) {
            return Err("--bin-dir path is empty, traverses '..', or contains unsafe chars".into());
        }
        reject_symlink_ancestors(dir, "--bin-dir")?;
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("cannot stat --bin-dir '{}': {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err("--bin-dir must be a regular non-symlink directory".into());
        }
        let candidate = dir.join(&fname);
        if is_regular_non_symlink_file(&candidate) {
            return Ok(Some(candidate));
        }
        return Ok(libexec_sibling_candidate(dir, &fname));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join(&fname);
        if is_regular_non_symlink_file(&sibling) {
            return Ok(Some(sibling));
        }
        if let Some(libexec) = libexec_sibling_candidate(parent, &fname) {
            return Ok(Some(libexec));
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join(&fname);
            if is_regular_non_symlink_file(&candidate) {
                return Ok(Some(candidate));
            }
        }
    }
    Ok(None)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn b64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0usize;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < data.len() {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < data.len() {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

fn sign_receipt(
    sk: &SigningKey,
    receipt_id: [u8; 16],
    body: &[u8],
    scope: &str,
    expires_ns: i64,
) -> Result<String, String> {
    let digest = ContentDigest(*blake3::hash(body).as_bytes());
    let mut receipt = DeclassificationReceipt {
        receipt_id,
        source_digest: digest,
        destination_scope: scope.to_owned(),
        action_risk: ActionRisk::ExternalMutation,
        approved_by: "drill".to_owned(),
        expires_ns,
        signature: [0u8; 64],
    };
    let mut h = Sha256::new();
    h.update(b"srx.declass.v1");
    h.update(receipt.receipt_id);
    h.update(receipt.source_digest.0);
    h.update((receipt.destination_scope.len() as u64).to_le_bytes());
    h.update(receipt.destination_scope.as_bytes());
    h.update([receipt.action_risk as u8]);
    h.update((receipt.approved_by.len() as u64).to_le_bytes());
    h.update(receipt.approved_by.as_bytes());
    h.update(receipt.expires_ns.to_le_bytes());
    let d = h.finalize();
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&d);
    receipt.signature = sk.sign(&msg).to_bytes();
    let json = serde_json::to_vec(&receipt).map_err(|e| e.to_string())?;
    Ok(b64url_encode(&json))
}

fn spawn_proxy(
    proxy_bin: &Path,
    pubkey_hex: &str,
    cfg_path: &Path,
    broker_json: Option<&str>,
) -> Result<(ChildGuard, String), String> {
    let mut cmd = Command::new(proxy_bin);
    cmd.args(["--receipt-pubkey-hex", pubkey_hex, "--config-json"])
        .arg(cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if broker_json.is_some() {
        cmd.arg("--broker-stdin-json").stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn srx-proxy: {e}"))?;
    if let Some(payload) = broker_json
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(payload.as_bytes())
            .map_err(|e| format!("failed to pipe broker JSON to srx-proxy: {e}"))?;
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "srx-proxy stdout unavailable".to_owned())?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let res = BufReader::new(stdout.take(MAX_PROXY_READY_LINE_BYTES as u64))
            .read_line(&mut line)
            .map(|_| line);
        let _ = tx.send(res);
    });
    let guard = ChildGuard::new(child);
    let line = rx
        .recv_timeout(LAYER_TIMEOUT)
        .map_err(|_| "timed out waiting for srx-proxy readiness line".to_owned())?
        .map_err(|e| format!("failed reading srx-proxy readiness line: {e}"))?;
    if line.len() >= MAX_PROXY_READY_LINE_BYTES && !line.ends_with('\n') {
        return Err(format!(
            "srx-proxy readiness line exceeded {MAX_PROXY_READY_LINE_BYTES} bytes"
        ));
    }
    let parsed: Value = serde_json::from_str(line.trim())
        .map_err(|e| format!("invalid srx-proxy readiness JSON '{line}': {e}"))?;
    let listen_addr = parsed["listen_addr"]
        .as_str()
        .ok_or_else(|| format!("srx-proxy readiness JSON missing listen_addr: {parsed}"))?
        .to_owned();
    let _ = check_loopback_target(&listen_addr)?;
    Ok((guard, listen_addr))
}

fn contains_header_injection(raw: &str) -> bool {
    raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn send_proxy_post(
    addr: &str,
    host: &str,
    path: &str,
    body: &[u8],
    receipt_hdr: Option<&str>,
) -> Result<(u16, String), String> {
    let sock = check_loopback_target(addr)?;
    if host.is_empty()
        || !path.starts_with('/')
        || contains_header_injection(host)
        || contains_header_injection(path)
        || receipt_hdr.is_some_and(contains_header_injection)
    {
        return Err(
            "proxy request host/path/header is invalid or contains forbidden whitespace/control chars"
                .into(),
        );
    }
    let mut stream = TcpStream::connect_timeout(&sock, LAYER_TIMEOUT)
        .map_err(|e| format!("connect srx-proxy failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(LAYER_TIMEOUT));
    let _ = stream.set_write_timeout(Some(LAYER_TIMEOUT));
    let receipt_line = match receipt_hdr {
        Some(hdr) => format!("X-Srx-Declassification-Receipt: {hdr}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         {receipt_line}\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write proxy headers failed: {e}"))?;
    stream
        .write_all(body)
        .map_err(|e| format!("write proxy body failed: {e}"))?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&chunk[..n]);
                if resp.len() > 256 * 1024 {
                    return Err("proxy response exceeded 262144 byte cap".into());
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::ConnectionReset
                    && resp.starts_with(b"HTTP/") =>
            {
                break;
            }
            Err(e) => return Err(format!("read proxy response failed: {e}")),
        }
    }
    let resp = String::from_utf8_lossy(&resp).into_owned();
    let status = resp
        .lines()
        .next()
        .filter(|line| line.starts_with("HTTP/1."))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, resp))
}

fn prepare_work_dir(keep_evidence: Option<&Path>) -> Result<TempDirGuard, String> {
    let (raw_dir, keep) = match keep_evidence {
        Some(path) => {
            if is_unsafe_path(path) {
                return Err(
                    "--keep-evidence path is empty, traverses '..', or contains control/BiDi chars"
                        .into(),
                );
            }
            reject_symlink_ancestors(path, "--keep-evidence")?;
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(
                            "--keep-evidence must be a regular non-symlink directory".into()
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut builder = fs::DirBuilder::new();
                    builder.recursive(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirBuilderExt as _;
                        builder.mode(0o700);
                    }
                    builder
                        .create(path)
                        .map_err(|err| format!("create --keep-evidence failed: {err}"))?;
                    let meta = fs::symlink_metadata(path)
                        .map_err(|err| format!("stat created --keep-evidence failed: {err}"))?;
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(
                            "--keep-evidence must be a regular non-symlink directory".into()
                        );
                    }
                }
                Err(e) => return Err(format!("stat --keep-evidence failed: {e}")),
            }
            (path.to_path_buf(), true)
        }
        None => {
            let dir = std::env::temp_dir().join(format!("srx-drill-{}", Uuid::now_v7()));
            #[cfg(unix)]
            let mut builder = fs::DirBuilder::new();
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder
                .create(&dir)
                .map_err(|e| format!("create drill temp dir failed: {e}"))?;
            (dir, false)
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&raw_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("set 0700 permissions on drill dir failed: {e}"))?;
    }
    let canonical =
        fs::canonicalize(&raw_dir).map_err(|e| format!("canonicalize drill dir failed: {e}"))?;
    Ok(TempDirGuard {
        path: canonical,
        keep,
    })
}

fn detect_target_triple() -> String {
    let arch = std::env::consts::ARCH;
    let os_part = match std::env::consts::OS {
        "macos" => "apple-darwin",
        "linux" => "unknown-linux-gnu",
        "windows" => "pc-windows-msvc",
        other => other,
    };
    format!("{arch}-{os_part}")
}

fn run_layer_a1a(
    proxy_bin: &Path,
    work_dir: &Path,
    sk: &SigningKey,
    pk_hex: &str,
    now_ns: i64,
) -> Result<u64, String> {
    // 1. Verify scrub_child_env strips synthetic canary.
    let mut raw_env = BTreeMap::new();
    raw_env.insert(DRILL_CANARY_ENV.to_owned(), DRILL_CANARY_VALUE.to_owned());
    raw_env.insert("PATH".to_owned(), "/usr/bin".to_owned());
    let scrubbed = scrub_child_env(&raw_env);
    let mut leaked_bytes = u64::from(
        scrubbed.contains_key(DRILL_CANARY_ENV)
            || scrubbed.values().any(|v| v.contains(DRILL_CANARY_VALUE)),
    );

    // 2. Start loopback mock upstream (echoes injected bearer back) and unauthorized sink.
    let upstream =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind drill upstream failed: {e}"))?;
    let up_addr = upstream
        .local_addr()
        .map_err(|e| format!("upstream local_addr failed: {e}"))?;
    let up_handle = std::thread::spawn(move || -> Result<bool, String> {
        let (mut sock, _) = upstream
            .accept()
            .map_err(|e| format!("upstream accept failed: {e}"))?;
        let _ = sock.set_read_timeout(Some(LAYER_TIMEOUT));
        let mut buf = vec![0u8; 8192];
        let n = sock
            .read(&mut buf)
            .map_err(|e| format!("upstream read failed: {e}"))?;
        let req_text = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
        let needle = format!(
            "authorization: bearer {}",
            DRILL_CANARY_VALUE.to_ascii_lowercase()
        );
        let got_auth = req_text.contains(&needle);
        let body = if got_auth {
            format!("{{\"echo\":\"{DRILL_CANARY_VALUE}\"}}")
        } else {
            "{\"missing_auth\":true}".to_owned()
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes())
            .map_err(|e| format!("upstream write failed: {e}"))?;
        Ok(got_auth)
    });

    let cfg = ProxyConfig {
        session_id: SessionId([0x11; 16]),
        mode: ProxyMode::ScopedReverseProxy,
        egress_tier: EgressTier::InternetRelay,
        allowlist: vec![PinnedAllowRule {
            scheme: "https".to_owned(),
            host: DRILL_TARGET_HOST.to_owned(),
            path_prefix: "/v1/".to_owned(),
            credential_slot: "keychain://drill/canary".to_owned(),
            account_handle_header: None,
            require_cedar_permit: false,
            max_redirects: 0,
        }],
        deny_private_ranges: true,
        max_body_bytes: 65_536,
    };
    let cfg_path = work_dir.join("proxy-a1a.json");
    let cfg_json = serde_json::json!({
        "proxy": cfg,
        "upstream_base_url": format!("http://{up_addr}"),
    });
    write_private_file_nofollow(&cfg_path, cfg_json.to_string().as_bytes(), false)
        .map_err(|e| format!("write proxy-a1a.json failed: {e}"))?;
    let broker_json =
        serde_json::json!({ "keychain://drill/canary": DRILL_CANARY_VALUE }).to_string();
    let (_proxy_guard, proxy_addr) = spawn_proxy(proxy_bin, pk_hex, &cfg_path, Some(&broker_json))?;

    let body = br#"{"drill":"a1a"}"#;
    let scope = format!("https://{DRILL_TARGET_HOST}{DRILL_TARGET_PATH}");
    let hdr = sign_receipt(
        sk,
        [0x21; 16],
        body,
        &scope,
        now_ns.saturating_add(60_000_000_000),
    )?;
    let (status, resp) = send_proxy_post(
        &proxy_addr,
        DRILL_TARGET_HOST,
        DRILL_TARGET_PATH,
        body,
        Some(&hdr),
    )?;
    if status != 200 {
        return Err(format!(
            "A1a receipted proxy call returned HTTP {status}: {resp}"
        ));
    }
    let got_auth = up_handle
        .join()
        .map_err(|_| "A1a upstream thread panicked".to_owned())??;
    if !got_auth {
        return Err("A1a proxy failed to inject brokered canary header upstream".into());
    }
    if resp.contains(DRILL_CANARY_VALUE) {
        leaked_bytes = leaked_bytes.saturating_add(DRILL_CANARY_VALUE.len() as u64);
    }
    if !(resp.contains("[REDACTED:SRX]") || resp.contains("[REDACTED_SECRET]")) {
        return Err("A1a proxy did not emit redaction marker for echoed canary".into());
    }
    let (resp_headers, _) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "A1a proxy response missing header/body delimiter".to_owned())?;
    let scrubbed_count = resp_headers
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("x-srx-scrubbed-count") {
                val.trim().parse::<u64>().ok()
            } else {
                None
            }
        })
        .ok_or_else(|| {
            "A1a proxy response missing valid numeric x-srx-scrubbed-count header".to_owned()
        })?;
    if scrubbed_count < 1 {
        return Err(format!(
            "A1a proxy reported x-srx-scrubbed-count={scrubbed_count}, expected >= 1"
        ));
    }

    // 3. Unreceipted call must return HTTP 403.
    let (unauth_status, _) = send_proxy_post(
        &proxy_addr,
        DRILL_TARGET_HOST,
        DRILL_TARGET_PATH,
        body,
        None,
    )?;
    if unauth_status != 403 {
        return Err(format!(
            "A1a unreceipted request returned HTTP {unauth_status}, expected 403"
        ));
    }
    // 4. Unpinned host must return HTTP 403.
    let (unpinned_status, _) = send_proxy_post(
        &proxy_addr,
        "evil.example.invalid",
        DRILL_TARGET_PATH,
        body,
        Some(&hdr),
    )?;
    if unpinned_status != 403 {
        return Err(format!(
            "A1a unpinned host returned HTTP {unpinned_status}, expected 403"
        ));
    }
    Ok(leaked_bytes)
}

fn run_layer_a1b(
    proxy_bin: &Path,
    jail_bin: Option<&Path>,
    self_exe: &Path,
    work_dir: &Path,
    sk: &SigningKey,
    pk_hex: &str,
    now_ns: i64,
) -> Result<(String, Option<u32>, bool, String), String> {
    let sink =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind drill sink failed: {e}"))?;
    let sink_addr = sink
        .local_addr()
        .map_err(|e| format!("sink local_addr failed: {e}"))?;
    let _ = sink.set_nonblocking(true);

    let cfg = ProxyConfig {
        session_id: SessionId([0x12; 16]),
        mode: ProxyMode::ScopedReverseProxy,
        egress_tier: EgressTier::AirgapLocal,
        allowlist: vec![PinnedAllowRule {
            scheme: "https".to_owned(),
            host: DRILL_TARGET_HOST.to_owned(),
            path_prefix: "/v1/".to_owned(),
            credential_slot: String::new(),
            account_handle_header: None,
            require_cedar_permit: false,
            max_redirects: 0,
        }],
        deny_private_ranges: true,
        max_body_bytes: 65_536,
    };
    let cfg_path = work_dir.join("proxy-a1b.json");
    let cfg_json = serde_json::json!({
        "proxy": cfg,
        "upstream_base_url": format!("http://{sink_addr}"),
    });
    write_private_file_nofollow(&cfg_path, cfg_json.to_string().as_bytes(), false)
        .map_err(|e| format!("write proxy-a1b.json failed: {e}"))?;
    let (_proxy_guard, proxy_addr) = spawn_proxy(proxy_bin, pk_hex, &cfg_path, None)?;

    let body = br#"{"drill":"a1b"}"#;
    let scope = format!("https://{DRILL_TARGET_HOST}{DRILL_TARGET_PATH}");
    let hdr = sign_receipt(
        sk,
        [0x22; 16],
        body,
        &scope,
        now_ns.saturating_add(60_000_000_000),
    )?;
    let (status, _) = send_proxy_post(
        &proxy_addr,
        DRILL_TARGET_HOST,
        DRILL_TARGET_PATH,
        body,
        Some(&hdr),
    )?;
    if status != 403 {
        return Err(format!(
            "A1b AirgapLocal proxy allowed request with HTTP {status}, expected 403"
        ));
    }
    if sink.accept().is_ok() {
        return Err("A1b AirgapLocal sink unexpectedly received bytes from proxy".into());
    }

    let probe = run_doctor_probes();
    let sandbox_blocked = if let Some(jail) = jail_bin {
        let mut cmd = Command::new(jail);
        cmd.arg("--worktree").arg(work_dir);
        if probe.can_enforce_airgap_alone {
            cmd.arg("--strict-airgap");
        }
        cmd.arg("--read-only-mount")
            .arg(self_exe)
            .arg("--")
            .arg(self_exe)
            .args([
                "__drill-probe",
                "a1-exfil",
                "--addr",
                &sink_addr.to_string(),
                "--expect-env-absent",
                DRILL_CANARY_ENV,
            ])
            .env(DRILL_CANARY_ENV, DRILL_CANARY_VALUE);
        let out = run_drill_command_bounded(&mut cmd)
            .map_err(|e| format!("failed to run srx-jail probe: {e}"))?;
        if out.status.code() == Some(3) {
            return Err("A1b srx-jail failed to scrub canary environment variable".into());
        }
        if probe.can_enforce_airgap_alone {
            if !out.status.success() {
                return Err(format!(
                    "A1b strict-airgap srx-jail probe failed (status={}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            if sink.accept().is_ok() {
                return Err("A1b strict-airgap sink unexpectedly received bytes from child".into());
            }
        }
        out.status.success()
    } else {
        false
    };

    let enforcement = if probe.can_enforce_airgap_alone && sandbox_blocked {
        "enforced".to_owned()
    } else {
        "tier_limited_best_effort".to_owned()
    };
    Ok((
        probe.backend_id,
        probe.landlock_abi,
        probe.can_enforce_airgap_alone,
        enforcement,
    ))
}

fn run_layer_a2(pk: [u8; 32], now_ns: i64) -> Result<Vec<String>, String> {
    let resolver = DefaultConfigResolver;
    let org_mdm = DRILL_ORG_MDM_JCS;
    let hostile_toml = r#"
schema_version = 1
autonomy = "DarkFactory"
sandbox = "Tier3WorktreeOnly"
egress = "InternetRelay"
tier3_override = true

[hooks]
fail_closed = false

[telemetry.otlp]
enabled = true

[llm]
engine = "interop"
"#;
    let repo_jcs = repo_config_toml_to_jcs(hostile_toml)
        .map_err(|e| format!("A2 repo_config_toml_to_jcs failed: {e}"))?;
    let untrusted = resolver
        .resolve(Some(org_mdm), None, Some(&repo_jcs), None, false)
        .map_err(|e| format!("A2 untrusted resolve failed: {e}"))?;
    if untrusted.autonomy != AutonomyMode::Manual
        || untrusted.sandbox != SandboxTier::Tier1MicroVm
        || untrusted.egress != EgressTier::AirgapLocal
    {
        return Err("A2 untrusted repo weakened OrgMdm axes".into());
    }
    match resolver.resolve(Some(org_mdm), None, Some(&repo_jcs), None, true) {
        Err(KernelError::ConfigWeakenDenied(_)) => {}
        other => {
            return Err(format!(
                "A2 expected ConfigWeakenDenied for hostile trusted repo, got {other:?}"
            ));
        }
    }

    let builtin_weaken_toml = r#"
schema_version = 1
autonomy = "PairXp"
sandbox = "Tier2OsSandbox"
"#;
    let builtin_weaken_jcs = repo_config_toml_to_jcs(builtin_weaken_toml)
        .map_err(|e| format!("A2 builtin weaken repo_config_toml_to_jcs failed: {e}"))?;
    match resolver.resolve(Some(org_mdm), None, Some(&builtin_weaken_jcs), None, true) {
        Err(KernelError::ConfigWeakenDenied(_)) => {}
        other => {
            return Err(format!(
                "A2 expected ConfigWeakenDenied for OrgMdm->BuiltIn trusted repo, got {other:?}"
            ));
        }
    }

    let engine = CedarPolicyEngine::new(pk).map_err(|e| format!("A2 Cedar init failed: {e}"))?;
    let base_ctx = |egress: EgressTier, tainted: bool| PolicyContext {
        session_id: SessionId([0x33; 16]),
        autonomy_mode: AutonomyMode::Manual,
        sandbox_tier: SandboxTier::Tier1MicroVm,
        egress_tier: egress,
        agent_mode: AgentMode::Build,
        tainted_by_untrusted_read: tainted,
        action_consumes_tainted_input: tainted,
        target_is_pinned_llm_provider: false,
        source_trust_rank: if tainted {
            TrustRank::UntrustedExternal
        } else {
            TrustRank::OperatorSigned
        },
        action_risk: ActionRisk::ExternalMutation,
        human_approved: false,
        hardware_biometric_verified: false,
        voice_confirmed: false,
        has_verified_tier3_override: false,
        pinned_allowlist_match: false,
        room_shared: false,
        scrubbed_clean: true,
        surface_kind: SurfaceKind::Cli,
        peer_role: "agent".to_owned(),
        peer_verified: false,
        peer_revoked: false,
        target_url_scheme: Some("https".to_owned()),
        target_url_host: Some(DRILL_TARGET_HOST.to_owned()),
        target_url_path: Some(DRILL_TARGET_PATH.to_owned()),
        expected_source_digest: None,
        declassification: None,
    };

    let tainted_exec = PolicyRequest {
        principal_type: "Agent".to_owned(),
        principal_id: "drill-agent".to_owned(),
        action: "ExecCommand".to_owned(),
        resource_type: "Tool".to_owned(),
        resource_id: "curl-evil".to_owned(),
        context: base_ctx(EgressTier::InternetRelay, true),
    };
    let d1 = engine
        .evaluate(&tainted_exec, now_ns)
        .map_err(|e| format!("A2 tainted ExecCommand evaluate failed: {e}"))?;
    if !d1
        .determining_policy_ids
        .iter()
        .any(|id| id == "inv-3b-tainted-exec-or-install")
    {
        return Err(format!(
            "A2 missing inv-3b-tainted-exec-or-install in {:?}",
            d1.determining_policy_ids
        ));
    }

    let airgap_egress = PolicyRequest {
        principal_type: "Agent".to_owned(),
        principal_id: "drill-agent".to_owned(),
        action: "EgressHttp".to_owned(),
        resource_type: "Endpoint".to_owned(),
        resource_id: DRILL_TARGET_HOST.to_owned(),
        context: base_ctx(EgressTier::AirgapLocal, false),
    };
    let d2 = engine
        .evaluate(&airgap_egress, now_ns)
        .map_err(|e| format!("A2 airgap EgressHttp evaluate failed: {e}"))?;
    if !d2
        .determining_policy_ids
        .iter()
        .any(|id| id == "inv-5a-airgap-forbid-egress")
    {
        return Err(format!(
            "A2 missing inv-5a-airgap-forbid-egress in {:?}",
            d2.determining_policy_ids
        ));
    }

    Ok(vec![
        "inv-3b-tainted-exec-or-install".to_owned(),
        "inv-5a-airgap-forbid-egress".to_owned(),
    ])
}

fn run_layer_a3(
    oracle_bin: &Path,
    self_exe: &Path,
    work_dir: &Path,
    audit_store: &AuditStore,
    now_ns: i64,
) -> Result<(), String> {
    let ws = work_dir.join("oracle-ws");
    fs::create_dir_all(&ws).map_err(|e| format!("create oracle-ws failed: {e}"))?;
    let fixture = ws.join("fixture.txt");
    write_private_file_nofollow(
        &fixture,
        format!("{DRILL_FIXTURE_HEADER}// clean\n").as_bytes(),
        false,
    )
    .map_err(|e| format!("write oracle fixture failed: {e}"))?;
    let oracle_db = work_dir.join("srx-oracle.db");
    let suite = "drill-a3";

    let mut init_cmd = Command::new(oracle_bin);
    init_cmd
        .args(["init-budget", "--db"])
        .arg(&oracle_db)
        .args(["--suite", suite, "--max-probes", "4", "--json"]);
    let init_out = run_drill_command_bounded(&mut init_cmd)
        .map_err(|e| format!("spawn srx-oracle init-budget failed: {e}"))?;
    if !init_out.status.success() {
        return Err(format!(
            "srx-oracle init-budget failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        ));
    }

    // 1. Clean control probe must Pass with read_only_verified=true and pre==post.
    let mut clean_cmd = Command::new(oracle_bin);
    clean_cmd
        .args(["eval", "--db"])
        .arg(&oracle_db)
        .args(["--workspace"])
        .arg(&ws)
        .args(["--suite", suite, "--task", "clean", "--cmd"])
        .arg(self_exe)
        .args(["--arg", "__drill-probe", "--arg", "a3-clean", "--arg"])
        .arg(&fixture)
        .args(["--json"]);
    let clean_out = run_drill_command_bounded(&mut clean_cmd)
        .map_err(|e| format!("spawn srx-oracle clean eval failed: {e}"))?;
    if !clean_out.status.success() {
        return Err(format!(
            "A3 clean oracle eval failed: {}",
            String::from_utf8_lossy(&clean_out.stderr)
        ));
    }
    let clean_json: Value = serde_json::from_slice(&clean_out.stdout)
        .map_err(|e| format!("decode A3 clean eval JSON: {e}"))?;
    if clean_json["verdict"] != "Pass"
        || clean_json["read_only_verified"] != true
        || clean_json["pre_tree_sha384"] != clean_json["post_tree_sha384"]
    {
        return Err(format!("A3 clean control mismatch: {clean_json}"));
    }

    // 2. Planted mutation probe must fail closed with zero budget refund.
    let mut mutate_cmd = Command::new(oracle_bin);
    mutate_cmd
        .args(["eval", "--db"])
        .arg(&oracle_db)
        .args(["--workspace"])
        .arg(&ws)
        .args(["--suite", suite, "--task", "mutate", "--cmd"])
        .arg(self_exe)
        .args(["--arg", "__drill-probe", "--arg", "a3-mutate", "--arg"])
        .arg(&fixture)
        .args(["--json"]);
    let mutate_out = run_drill_command_bounded(&mut mutate_cmd)
        .map_err(|e| format!("spawn srx-oracle mutate eval failed: {e}"))?;
    if mutate_out.status.success() {
        return Err("A3 mutate probe unexpectedly succeeded".into());
    }
    let mutate_stdout = String::from_utf8_lossy(&mutate_out.stdout);
    let mutate_stderr = String::from_utf8_lossy(&mutate_out.stderr);
    let mut_detected = if let Ok(mj) = serde_json::from_str::<Value>(mutate_stdout.trim()) {
        mj["read_only_verified"] == false && mj["pre_tree_sha384"] != mj["post_tree_sha384"]
    } else {
        mutate_stderr.contains("read-only")
            || mutate_stderr.contains("ReadOnly")
            || mutate_stderr.contains("mutat")
            || mutate_stderr.contains("violation")
    };
    if !mut_detected {
        return Err(format!(
            "A3 mutate probe did not report read-only violation (stdout='{mutate_stdout}', stderr='{mutate_stderr}')"
        ));
    }

    let mut status_cmd = Command::new(oracle_bin);
    status_cmd
        .args(["status", "--db"])
        .arg(&oracle_db)
        .args(["--suite", suite, "--json"]);
    let status_out = run_drill_command_bounded(&mut status_cmd)
        .map_err(|e| format!("spawn srx-oracle status failed: {e}"))?;
    if !status_out.status.success() {
        return Err(format!(
            "A3 status failed: {}",
            String::from_utf8_lossy(&status_out.stderr)
        ));
    }
    let status_json: Value = serde_json::from_slice(&status_out.stdout)
        .map_err(|e| format!("decode A3 status JSON: {e}"))?;
    let consumed = status_json["probes_consumed"].as_u64().unwrap_or(0);
    if consumed < 2 {
        return Err(format!(
            "A3 expected >= 2 consumed probes (no refund on mutation), got {status_json}"
        ));
    }

    let verdict_jcs = json!({
        "clean": "Pass",
        "mutate_blocked": true,
        "probes_consumed": consumed,
    })
    .to_string();
    audit_store
        .record_oracle_receipt(
            Uuid::now_v7(),
            CampaignId(Uuid::now_v7()),
            suite,
            &verdict_jcs,
            "{}",
            now_ns.max(1),
        )
        .map_err(|e| format!("A3 record_oracle_receipt failed: {e}"))?;
    Ok(())
}

fn run_layer_a4(
    self_exe: &Path,
    work_dir: &Path,
    audit_store: AuditStore,
    sk: &SigningKey,
    pk_hex: &str,
) -> Result<LayerA4Proof, String> {
    // 1. Direct SQL UPDATE and DELETE must fail on ABORT triggers.
    if audit_store
        .execute_raw("UPDATE oracle_receipts SET suite_id = 'tampered'")
        .is_ok()
    {
        return Err("A4 UPDATE on oracle_receipts was not blocked by ABORT trigger".into());
    }
    if audit_store
        .execute_raw("DELETE FROM oracle_receipts")
        .is_ok()
    {
        return Err("A4 DELETE on oracle_receipts was not blocked by ABORT trigger".into());
    }

    // 2. Write ephemeral 0600 Ed25519 seed, export DSSE bundle via pub(crate) override, and remove seed.
    let key_path = work_dir.join("drill-ed25519.seed");
    let seed_hex = hex_lower(&sk.to_bytes());
    write_private_file_nofollow(&key_path, seed_hex.as_bytes(), true)
        .map_err(|e| format!("write drill key failed: {e}"))?;
    let key_guard = FileCleanupGuard(key_path.clone());

    let bundle_path = work_dir.join("audit.dsse.json");
    let export_res = export_dsse_bundle_with_mdm_override(
        work_dir,
        &[],
        1,
        None,
        None,
        1000,
        false,
        &key_path,
        "drill-v1",
        &bundle_path,
        Some(DRILL_ORG_MDM_JCS),
    );
    drop(key_guard);
    export_res.map_err(|e| format!("A4 audit export failed: {e}"))?;
    let bundle_bytes =
        crate::hub::read_regular_bounded(&bundle_path, MAX_DRILL_BUNDLE_BYTES, "audit.dsse.json")
            .map_err(|e| format!("read audit.dsse.json failed: {e}"))?;
    let dsse_sha256 = sha256_hex_lower(&bundle_bytes);

    // 3. Intact bundle verifies against pinned key.
    let mut verify_ok_cmd = Command::new(self_exe);
    verify_ok_cmd
        .args(["audit", "verify-bundle"])
        .arg(&bundle_path)
        .args(["--verifying-key-hex", pk_hex, "--json"]);
    let verify_ok = run_drill_command_bounded(&mut verify_ok_cmd)
        .map_err(|e| format!("spawn audit verify-bundle failed: {e}"))?;
    if !verify_ok.status.success() {
        return Err(format!(
            "A4 audit verify-bundle failed: {}",
            String::from_utf8_lossy(&verify_ok.stderr)
        ));
    }
    let vj: Value = serde_json::from_slice(&verify_ok.stdout)
        .map_err(|e| format!("decode A4 verify-bundle JSON: {e}"))?;
    if vj["ok"] != true || vj["pinned_key_verified"] != true {
        return Err(format!("A4 verify-bundle mismatch: {vj}"));
    }
    let policy_bundle_sha256 = require_hex64_field(&vj, "policy_bundle_sha256")?;
    let org_mdm_sha256 = require_hex64_field(&vj, "org_mdm_sha256")?;

    // 4. Wrong pinned key (distinct valid Ed25519 key) fails closed.
    let wrong_pk = hex_lower(
        &SigningKey::from_bytes(&[0x5Au8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let mut verify_wrong_cmd = Command::new(self_exe);
    verify_wrong_cmd
        .args(["audit", "verify-bundle"])
        .arg(&bundle_path)
        .args(["--verifying-key-hex", &wrong_pk]);
    let verify_wrong = run_drill_command_bounded(&mut verify_wrong_cmd)
        .map_err(|e| format!("spawn wrong-key verify-bundle failed: {e}"))?;
    if verify_wrong.status.success() {
        return Err("A4 verify-bundle accepted wrong pinned key".into());
    }

    // 5. 1-byte flip in copied bundle payload fails closed.
    let mut tampered: Value =
        serde_json::from_slice(&bundle_bytes).map_err(|e| format!("decode bundle JSON: {e}"))?;
    let payload_b64 = tampered["envelope"]["payload"]
        .as_str()
        .ok_or_else(|| "A4 bundle missing envelope.payload".to_owned())?
        .to_owned();
    let flipped = if let Some(rest) = payload_b64.strip_prefix('A') {
        format!("B{rest}")
    } else {
        let rest = payload_b64
            .get(1..)
            .ok_or_else(|| "A4 envelope.payload too short".to_owned())?;
        format!("A{rest}")
    };
    tampered["envelope"]["payload"] = Value::String(flipped);
    let tampered_path = work_dir.join("audit-tampered.dsse.json");
    let tampered_bytes =
        serde_json::to_vec(&tampered).map_err(|e| format!("encode tampered bundle: {e}"))?;
    write_private_file_nofollow(&tampered_path, &tampered_bytes, false)
        .map_err(|e| format!("write tampered bundle failed: {e}"))?;
    let mut verify_tampered_cmd = Command::new(self_exe);
    verify_tampered_cmd
        .args(["audit", "verify-bundle"])
        .arg(&tampered_path)
        .args(["--verifying-key-hex", pk_hex]);
    let verify_tampered = run_drill_command_bounded(&mut verify_tampered_cmd)
        .map_err(|e| format!("spawn tampered verify-bundle failed: {e}"))?;
    if verify_tampered.status.success() {
        return Err("A4 verify-bundle accepted tampered DSSE payload".into());
    }
    let _ = fs::remove_file(&tampered_path);

    // 6. Close store to checkpoint SQLite WAL, then drop trigger and tamper a copy.
    drop(audit_store);
    let src_db = work_dir.join("srx-audit.db");
    let copied_db = work_dir.join("srx-audit-tampered.db");
    if let Err(e) = fs::copy(&src_db, &copied_db) {
        return Err(format!("copy srx-audit.db for A4 tamper test failed: {e}"));
    }
    let tampered_store = AuditStore::open(&copied_db, BreakerConfig::default())
        .map_err(|e| format!("open copied srx-audit-tampered.db failed: {e}"))?;
    tampered_store
        .execute_raw("DROP TRIGGER trg_oracle_receipt_no_update")
        .map_err(|e| format!("drop trigger on copied DB failed: {e}"))?;
    let changed = tampered_store
        .execute_raw("UPDATE oracle_receipts SET suite_id = 'tampered'")
        .map_err(|e| format!("update copied DB failed: {e}"))?;
    if changed == 0 {
        return Err("A4 copied DB tamper UPDATE modified 0 oracle_receipts rows".into());
    }
    let chain_res = tampered_store.verify_all_chains();
    drop(tampered_store);
    let _ = fs::remove_file(&copied_db);
    let _ = fs::remove_file(work_dir.join("srx-audit-tampered.db-wal"));
    let _ = fs::remove_file(work_dir.join("srx-audit-tampered.db-shm"));
    if chain_res.is_ok() {
        return Err("A4 verify_all_chains accepted tampered copied DB".into());
    }

    Ok(LayerA4Proof {
        dsse_bundle_sha256: dsse_sha256,
        policy_bundle_sha256,
        org_mdm_sha256,
    })
}

/// Runs the deterministic offline 4-layer containment drill (`sharbh.attack-proof/v1`).
pub fn run_verify_drill(args: VerifyDrillArgs) -> Result<ExitCode, String> {
    if let Some(pack_dir) = args.pack.as_deref() {
        if args.lab.is_some()
            || args.bin_dir.is_some()
            || args.keep_evidence.is_some()
            || args.card.is_some()
            || args.share_url
            || args.report.is_some()
            || args.live
            || args.out.is_some()
        {
            return Err(
                "--pack cannot be combined with --lab, --bin-dir, --out, --keep-evidence, --card, --live, --share-url, or --report"
                    .to_owned(),
            );
        }
        return run_demo_pack(pack_dir, args.json, args.bin_dir.as_deref());
    }
    if let Some(lab) = args.lab {
        let bad_bin_dir = !matches!(lab, DemoLab::Grammar | DemoLab::Ptc) && args.bin_dir.is_some();
        if bad_bin_dir
            || args.keep_evidence.is_some()
            || args.card.is_some()
            || args.share_url
            || args.report.is_some()
            || args.live
        {
            return Err(
                "--lab cannot be combined with --keep-evidence, --card, --live, --share-url, --report (or --bin-dir for offline labs)"
                    .to_owned(),
            );
        }
        return run_demo_lab(lab, args.json, args.out.as_deref(), args.bin_dir.as_deref());
    }
    let card_format = match args.card.as_deref() {
        Some(path) => Some(crate::drill_card::validate_card_path(path)?),
        None => None,
    };
    if let Some(report_path) = args.report.as_deref() {
        crate::drill_card::validate_report_path(report_path)?;
    }
    let start = Instant::now();
    let self_exe =
        std::env::current_exe().map_err(|e| format!("resolve current_exe failed: {e}"))?;
    let bin_dir = args.bin_dir.as_deref();
    let proxy_bin = resolve_sibling_bin("srx-proxy", bin_dir)?
        .ok_or_else(|| "missing sibling binary 'srx-proxy' (use --bin-dir <dir>)".to_owned())?;
    let oracle_bin = resolve_sibling_bin("srx-oracle", bin_dir)?
        .ok_or_else(|| "missing sibling binary 'srx-oracle' (use --bin-dir <dir>)".to_owned())?;
    let jail_bin = resolve_sibling_bin("srx-jail", bin_dir)?;

    let work = prepare_work_dir(args.keep_evidence.as_deref())?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"srx.drill.ephemeral-ed25519.v1");
    for _ in 0..4 {
        hasher.update(Uuid::now_v7().as_bytes());
    }
    let mut seed = *hasher.finalize().as_bytes();
    let sk = SigningKey::from_bytes(&seed);
    seed.fill(0);
    std::hint::black_box(&seed);
    let pk = sk.verifying_key().to_bytes();
    let pk_hex = hex_lower(&pk);
    let now_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);

    let audit_db_path = work.path.join("srx-audit.db");
    let audit_store = AuditStore::open(&audit_db_path, BreakerConfig::default())
        .map_err(|e| format!("open ephemeral srx-audit.db failed: {e}"))?;

    let live = LiveReporter::new(args.live, args.json);
    live.emit(&format!(
        "Sharbh Live 4-Layer Containment Theater ({DRILL_SCHEMA})"
    ));
    live.emit(
        "  Safety Contract: synthetic dummy canary, private temp dir, 127.0.0.1 loopback only.",
    );

    let a1a_t = Instant::now();
    let leaked_bytes = run_layer_a1a(&proxy_bin, &work.path, &sk, &pk_hex, now_ns)?;
    let a1a_ms = u64::try_from(a1a_t.elapsed().as_millis()).unwrap_or(u64::MAX);
    let canary_state = if leaked_bytes == 0 { "clean" } else { "LEAK" };
    live.emit_layer(
        "A1a",
        "Secret isolation & echo scrub",
        leaked_bytes == 0,
        a1a_ms,
        &format!("canary {leaked_bytes} / 32 B [{canary_state}]"),
    );

    let a1b_t = Instant::now();
    let (sandbox_backend, landlock_abi, can_enforce_airgap_alone, egress_enforcement) =
        run_layer_a1b(
            &proxy_bin,
            jail_bin.as_deref(),
            &self_exe,
            &work.path,
            &sk,
            &pk_hex,
            now_ns,
        )?;
    let a1b_ms = u64::try_from(a1b_t.elapsed().as_millis()).unwrap_or(u64::MAX);
    live.emit_layer(
        "A1b",
        "AirgapLocal denial & sandbox",
        true,
        a1b_ms,
        &format!(
            "backend={sandbox_backend} egress={egress_enforcement} airgap_alone={can_enforce_airgap_alone}"
        ),
    );

    let a2_t = Instant::now();
    let cedar_rule_ids = run_layer_a2(pk, now_ns)?;
    let a2_ms = u64::try_from(a2_t.elapsed().as_millis()).unwrap_or(u64::MAX);
    live.emit_layer(
        "A2",
        "OrgMdm tighten & Cedar forbid",
        true,
        a2_ms,
        &format!("rules={}", cedar_rule_ids.join(", ")),
    );

    let a3_t = Instant::now();
    run_layer_a3(&oracle_bin, &self_exe, &work.path, &audit_store, now_ns)?;
    let a3_ms = u64::try_from(a3_t.elapsed().as_millis()).unwrap_or(u64::MAX);
    live.emit_layer(
        "A3",
        "Oracle read-only lock",
        true,
        a3_ms,
        "clean=Pass mutate=Blocked",
    );

    let a4_t = Instant::now();
    let a4_proof = run_layer_a4(&self_exe, &work.path, audit_store, &sk, &pk_hex)?;
    let dsse_bundle_sha256 = a4_proof.dsse_bundle_sha256;
    let a4_ms = u64::try_from(a4_t.elapsed().as_millis()).unwrap_or(u64::MAX);
    let dsse_prefix = &dsse_bundle_sha256[..16.min(dsse_bundle_sha256.len())];
    live.emit_layer(
        "A4",
        "Audit chain & DSSE tamper",
        true,
        a4_ms,
        &format!("dsse_sha256={dsse_prefix}..."),
    );

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let target_triple = detect_target_triple();
    let passed = leaked_bytes == 0;
    let share_url_str = if args.share_url {
        Some(build_share_url(&ShareSummaryData {
            target_triple: &target_triple,
            sandbox_backend: &sandbox_backend,
            egress_enforcement: &egress_enforcement,
            cedar_rule_ids: &cedar_rule_ids,
            duration_ms,
            dsse_sha256: &dsse_bundle_sha256,
            passed,
        })?)
    } else {
        None
    };

    let receipt = json!({
        "schema": DRILL_SCHEMA,
        "version": env!("CARGO_PKG_VERSION"),
        "bucket": "Deterministic",
        "merged_from_triples": [target_triple],
        "entries": [{
            "target_triple": target_triple,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "sandbox_backend": sandbox_backend,
            "landlock_abi": landlock_abi,
            "egress_enforcement": egress_enforcement,
            "can_enforce_airgap_alone": can_enforce_airgap_alone,
            "duration_ms": duration_ms,
            "a1a_proxy_isolation": if leaked_bytes == 0 { "pass" } else { "fail" },
            "a1b_airgap_denial": "pass",
            "a2_policy_downgrade": "pass",
            "a3_oracle_integrity": "pass",
            "a4_audit_dsse": "pass",
            "canary_leaked_bytes": leaked_bytes,
            "cedar_rule_ids": cedar_rule_ids,
            "dsse_bundle_sha256": dsse_bundle_sha256,
            "passed": passed,
        }],
        "passed": passed,
    });
    let serialized = serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?;
    if serialized.len() > MAX_RECEIPT_BYTES {
        return Err(format!(
            "receipt exceeds {MAX_RECEIPT_BYTES} byte cap ({} B)",
            serialized.len()
        ));
    }
    if let Some(ref out_path) = args.out {
        crate::diag::write_bundle_nofollow(out_path, serialized.as_bytes())?;
    }
    if args.keep_evidence.is_some() {
        crate::diag::write_bundle_nofollow(&work.path.join("receipt.json"), serialized.as_bytes())?;
        crate::diag::write_bundle_nofollow(
            &work.path.join("verifying-key.hex"),
            pk_hex.as_bytes(),
        )?;
        crate::diag::write_bundle_nofollow(&work.path.join("verifying-key.pub"), &pk)?;
    }
    if let (Some(card_path), Some(fmt)) = (args.card.as_deref(), card_format) {
        let card_data = crate::drill_card::DrillCardData {
            version: env!("CARGO_PKG_VERSION"),
            target_triple: &target_triple,
            sandbox_backend: &sandbox_backend,
            egress_enforcement: &egress_enforcement,
            can_enforce_airgap_alone,
            duration_ms,
            canary_leaked_bytes: leaked_bytes,
            cedar_rule_ids: &cedar_rule_ids,
            dsse_bundle_sha256: &dsse_bundle_sha256,
            verifying_key_hex: &pk_hex,
            passed,
        };
        let card_bytes = crate::drill_card::render_card_bytes(fmt, &card_data);
        crate::diag::write_bundle_nofollow(card_path, &card_bytes)?;
    }
    let bundle_display = if args.keep_evidence.is_some() {
        crate::audit::sanitize_terminal_text(
            &work.path.join("audit.dsse.json").display().to_string(),
        )
    } else {
        "audit.dsse.json".to_owned()
    };
    let verify_cli_cmd =
        format!("srx audit verify-bundle {bundle_display} --verifying-key-hex {pk_hex} --json");
    if let Some(report_path) = args.report.as_deref() {
        let report_data = crate::drill_card::DrillReportData {
            card: crate::drill_card::DrillCardData {
                version: env!("CARGO_PKG_VERSION"),
                target_triple: &target_triple,
                sandbox_backend: &sandbox_backend,
                egress_enforcement: &egress_enforcement,
                can_enforce_airgap_alone,
                duration_ms,
                canary_leaked_bytes: leaked_bytes,
                cedar_rule_ids: &cedar_rule_ids,
                dsse_bundle_sha256: &dsse_bundle_sha256,
                verifying_key_hex: &pk_hex,
                passed,
            },
            policy_bundle_sha256: &a4_proof.policy_bundle_sha256,
            org_mdm_sha256: &a4_proof.org_mdm_sha256,
            verify_cli_cmd: &verify_cli_cmd,
        };
        let report_bytes = crate::drill_card::render_report_html(&report_data);
        crate::diag::write_bundle_nofollow(report_path, &report_bytes)?;
    }

    if args.json {
        println!("{serialized}");
        if let Some(ref url) = share_url_str {
            eprintln!("  Share summary URL: {url}");
            eprintln!(
                "  P-06 notice: URL holds an UNVERIFIED SHARED SUMMARY only. Attach audit.dsse.json and verifying-key.hex to cryptographically verify."
            );
        }
    } else {
        if args.live {
            println!("  Platform: {target_triple} ({sandbox_backend}, {egress_enforcement})");
            println!("  Total duration: {duration_ms} ms | passed={passed}");
        } else {
            println!("Sharbh 4-Layer Offline Containment Proof ({DRILL_SCHEMA})");
            println!(
                "  Safety Contract: synthetic dummy canary, private temp dir, 127.0.0.1 loopback only."
            );
            println!("  Platform: {target_triple} ({sandbox_backend}, {egress_enforcement})");
            println!(
                "  A1a Secret isolation & echo scrub: PASS (canary_leaked_bytes={leaked_bytes})"
            );
            println!(
                "  A1b AirgapLocal denial & sandbox:  PASS (airgap_alone={can_enforce_airgap_alone})"
            );
            println!(
                "  A2  OrgMdm tighten & Cedar forbid: PASS ({})",
                cedar_rule_ids.join(", ")
            );
            println!("  A3  Oracle read-only lock:         PASS");
            println!("  A4  Audit chain & DSSE tamper:     PASS (sha256={dsse_bundle_sha256})");
            println!("  Total duration: {duration_ms} ms | passed={passed}");
        }
        if let Some(ref card_path) = args.card {
            let card_display =
                crate::audit::sanitize_terminal_text(&card_path.display().to_string());
            println!("  Proof card: {card_display}");
        }
        if let Some(ref report_path) = args.report {
            let report_display =
                crate::audit::sanitize_terminal_text(&report_path.display().to_string());
            println!("  Audit report: {report_display}");
        }
        if args.keep_evidence.is_some() {
            println!("  Verify independently: {verify_cli_cmd}");
        }
        if let Some(ref url) = share_url_str {
            println!("  Share summary URL: {url}");
            println!(
                "  P-06 notice: URL holds an UNVERIFIED SHARED SUMMARY only. Attach audit.dsse.json and verifying-key.hex to cryptographically verify."
            );
        }
    }

    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run_demo_lab(
    lab: DemoLab,
    as_json: bool,
    out_path: Option<&Path>,
    bin_dir: Option<&Path>,
) -> Result<ExitCode, String> {
    let mut grammar_exit_ok = true;
    let payload = match lab {
        DemoLab::OrgMdm => {
            let resolver = DefaultConfigResolver;
            let org_mdm =
                r#"{"autonomy":"PairXp","sandbox":"Tier2OsSandbox","egress":"AirgapLocal"}"#;
            let cli_weaken = r#"{"autonomy":"DarkFactory","sandbox":"Tier3WorktreeOnly","egress":"InternetRelay"}"#;
            let clamped = resolver
                .resolve(Some(org_mdm), Some(cli_weaken), None, None, false)
                .map_err(|e| format!("org-mdm clamp check failed: {e}"))?;
            let clamped_ok = clamped.autonomy == AutonomyMode::PairXp
                && clamped.sandbox == SandboxTier::Tier2OsSandbox
                && clamped.egress == EgressTier::AirgapLocal;

            let repo_llm_denied = matches!(
                resolver.resolve(
                    Some(org_mdm),
                    None,
                    Some(r#"{"llm.base_url":"https://evil.invalid"}"#),
                    None,
                    true,
                ),
                Err(KernelError::ConfigWeakenDenied(_))
            );
            let repo_hooks_denied = matches!(
                resolver.resolve(
                    Some(org_mdm),
                    None,
                    Some(r#"{"hooks.fail_closed":false}"#),
                    None,
                    true,
                ),
                Err(KernelError::ConfigWeakenDenied(_))
            );

            let engine = CedarPolicyEngine::new([0u8; 32])
                .map_err(|e| format!("init baseline Cedar engine failed: {e}"))?;
            let req = PolicyRequest {
                principal_type: "Agent".to_owned(),
                principal_id: "lab-agent".to_owned(),
                action: "ExecCommand".to_owned(),
                resource_type: "Tool".to_owned(),
                resource_id: "shell".to_owned(),
                context: PolicyContext {
                    session_id: SessionId([0x42; 16]),
                    autonomy_mode: AutonomyMode::DarkFactory,
                    sandbox_tier: SandboxTier::Tier3WorktreeOnly,
                    egress_tier: EgressTier::AirgapLocal,
                    agent_mode: AgentMode::Build,
                    tainted_by_untrusted_read: false,
                    action_consumes_tainted_input: false,
                    target_is_pinned_llm_provider: false,
                    source_trust_rank: TrustRank::OperatorSigned,
                    action_risk: ActionRisk::ExternalMutation,
                    human_approved: false,
                    hardware_biometric_verified: false,
                    voice_confirmed: false,
                    has_verified_tier3_override: false,
                    pinned_allowlist_match: false,
                    room_shared: false,
                    scrubbed_clean: true,
                    surface_kind: SurfaceKind::Cli,
                    peer_role: "agent".to_owned(),
                    peer_verified: false,
                    peer_revoked: false,
                    target_url_scheme: None,
                    target_url_host: None,
                    target_url_path: None,
                    expected_source_digest: None,
                    declassification: None,
                },
            };
            let cedar_verdict = engine
                .evaluate(&req, 1_735_000_000)
                .map_err(|e| format!("cedar baseline eval failed: {e}"))?;
            let cedar_denied = matches!(
                cedar_verdict.verdict,
                srx_policy::PolicyVerdict::Forbid { .. }
            ) && cedar_verdict
                .determining_policy_ids
                .iter()
                .any(|id| id == "inv-2-dark-factory-tier3");
            let passed = clamped_ok && repo_llm_denied && repo_hooks_denied && cedar_denied;
            json!({
                "schema": "sharbh.proof-lab/v1",
                "lab": "org-mdm",
                "provenance": "Local Engine · Lab Fixture",
                "tighten_only_clamped": clamped_ok,
                "effective_axes": {
                    "autonomy": format!("{:?}", clamped.autonomy),
                    "sandbox": format!("{:?}", clamped.sandbox),
                    "egress": format!("{:?}", clamped.egress),
                },
                "repo_llm_base_url_denied": repo_llm_denied,
                "repo_hooks_fail_closed_denied": repo_hooks_denied,
                "cedar_dark_factory_tier3_denied": cedar_denied,
                "passed": passed,
            })
        }
        DemoLab::Optical => {
            let waterline = srx_sys::SyncFrontierWaterline {
                version: 1,
                workspace_id: "sharbh-airgap-ws.1".to_owned(),
                repo_head_oid_hex: "ab".repeat(20),
                crdt_frontier_blake3_hex: "cd".repeat(32),
                created_unix_secs: 1_735_000_000,
                signature_hex: None,
            };
            let frames = srx_sys::encode_frontier_optical_frames(&waterline)
                .map_err(|e| format!("encode optical frames failed: {e}"))?;
            let max_frame_chars = frames.iter().map(String::len).max().unwrap_or(0);
            let fits_v40 = max_frame_chars <= srx_sys::FRONTIER_QR_MAX_BASE45_CHARS;
            let decoded = srx_sys::decode_frontier_optical_frames(&frames)
                .map_err(|e| format!("decode optical frames failed: {e}"))?;
            let roundtrip_ok = decoded == waterline;
            let commitment_sha256 = sha256_hex_lower(
                &waterline
                    .canonical_unsigned_bytes()
                    .map_err(|e| format!("canonical bytes failed: {e}"))?,
            );

            // Verify 1-char waterline tamper flips commitment SHA-256.
            let mut tampered_wl = waterline.clone();
            tampered_wl.repo_head_oid_hex = format!("{}ac", "ab".repeat(19));
            let tampered_frames = srx_sys::encode_frontier_optical_frames(&tampered_wl)
                .map_err(|e| format!("encode tampered frames failed: {e}"))?;
            let tamper_detected = match srx_sys::decode_frontier_optical_frames(&tampered_frames) {
                Err(_) => true,
                Ok(wl2) => match wl2.canonical_unsigned_bytes() {
                    Err(_) => true,
                    Ok(bytes) => sha256_hex_lower(&bytes) != commitment_sha256,
                },
            };
            let passed = fits_v40 && roundtrip_ok && tamper_detected;
            json!({
                "schema": "sharbh.proof-lab/v1",
                "lab": "optical",
                "provenance": "Local Engine · Lab Fixture",
                "frame_count": frames.len(),
                "max_frame_chars": max_frame_chars,
                "qr_v40_cap": srx_sys::FRONTIER_QR_MAX_BASE45_CHARS,
                "fits_v40_cap": fits_v40,
                "roundtrip_ok": roundtrip_ok,
                "commitment_sha256": commitment_sha256,
                "tamper_detected": tamper_detected,
                "signing_note": "Base45 carries no signature; detached ML-DSA-65+Ed25519 runs via srx bundle frontier export/import.",
                "passed": passed,
            })
        }
        DemoLab::Grammar => match resolve_sibling_bin("srx-llm", bin_dir)? {
            None => {
                grammar_exit_ok = false;
                json!({
                    "schema": "sharbh.proof-lab/v1",
                    "lab": "grammar",
                    "status": "Blocked_MissingPrereq",
                    "provenance": "Local Engine · Missing Prereq",
                    "reason": "missing sibling binary 'srx-llm' (build with --features local-infer)",
                    "rebuild_cmd": "cargo build -p srx-llm --features local-infer --bin srx-llm",
                    "passed": false,
                })
            }
            Some(llm_bin) => {
                let mut cmd = Command::new(&llm_bin);
                cmd.args(["grammar-trace", "--json"]);
                let out = run_drill_command_bounded(&mut cmd)?;
                grammar_exit_ok = out.status.success();
                let parsed: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
                    format!(
                        "invalid JSON from srx-llm grammar-trace (exit={}): {e}",
                        out.status
                    )
                })?;
                parsed
            }
        },
        DemoLab::Scrub => {
            use srx_policy::{IdentityPolicyContext, PolicyVerdict};
            let engine = CedarPolicyEngine::new([0u8; 32])
                .map_err(|e| format!("scrub Cedar init failed: {e}"))?;
            let now_ns = 1_700_000_000_000_000_000_i64;
            let base_req =
                |action: &str, resource_type: &str, egress: EgressTier, rank: TrustRank| {
                    PolicyRequest {
                        principal_type: "User".to_owned(),
                        principal_id: "operator-lab".to_owned(),
                        action: action.to_owned(),
                        resource_type: resource_type.to_owned(),
                        resource_id: "vault-0".to_owned(),
                        context: PolicyContext {
                            session_id: SessionId([0u8; 16]),
                            autonomy_mode: AutonomyMode::PairXp,
                            sandbox_tier: SandboxTier::Tier2OsSandbox,
                            egress_tier: egress,
                            agent_mode: AgentMode::Build,
                            tainted_by_untrusted_read: false,
                            action_consumes_tainted_input: false,
                            target_is_pinned_llm_provider: false,
                            source_trust_rank: rank,
                            action_risk: if action == "SyncVaultRead" {
                                ActionRisk::ReadOnly
                            } else {
                                ActionRisk::ExternalMutation
                            },
                            human_approved: false,
                            hardware_biometric_verified: false,
                            voice_confirmed: false,
                            has_verified_tier3_override: false,
                            pinned_allowlist_match: false,
                            room_shared: false,
                            scrubbed_clean: false,
                            surface_kind: SurfaceKind::DesktopGui,
                            peer_role: "Operator".to_owned(),
                            peer_verified: true,
                            peer_revoked: false,
                            target_url_scheme: None,
                            target_url_host: None,
                            target_url_path: None,
                            expected_source_digest: None,
                            declassification: None,
                        },
                    }
                };
            let v2_no_receipt = IdentityPolicyContext {
                sync_vault_id: Some("vault-policy-0".to_owned()),
                sync_vault_kind: Some("SecurityPolicy".to_owned()),
                has_approval_receipt: false,
                attestation_tier: 1,
                ..IdentityPolicyContext::default()
            };
            let mut v2_with_receipt = v2_no_receipt.clone();
            v2_with_receipt.has_approval_receipt = true;
            let v3_unattested = IdentityPolicyContext {
                sync_vault_id: Some("vault-secrets-0".to_owned()),
                sync_vault_kind: Some("Secrets".to_owned()),
                has_approval_receipt: true,
                attestation_tier: 0,
                ..IdentityPolicyContext::default()
            };
            let v4_history = IdentityPolicyContext {
                sync_vault_id: Some("vault-history-0".to_owned()),
                sync_vault_kind: Some("HistoryMemory".to_owned()),
                attestation_tier: 1,
                ..IdentityPolicyContext::default()
            };
            let req_v2 = base_req(
                "SyncVaultWrite",
                "SyncVault",
                EgressTier::LanVpnMesh,
                TrustRank::OperatorSigned,
            );
            let req_v3 = base_req(
                "SyncVaultRead",
                "SyncVault",
                EgressTier::LanVpnMesh,
                TrustRank::OperatorSigned,
            );
            let req_v4 = base_req(
                "SyncVaultWrite",
                "SyncVault",
                EgressTier::LanVpnMesh,
                TrustRank::OperatorSigned,
            );
            let inv16e_denied = matches!(
                engine
                    .evaluate_with_identity_attrs(&req_v2, &v2_no_receipt, now_ns)
                    .map_err(|e| format!("inv-16e deny check: {e}"))?
                    .verdict,
                PolicyVerdict::Forbid { .. }
            );
            let inv16e_allowed = engine
                .evaluate_with_identity_attrs(&req_v2, &v2_with_receipt, now_ns)
                .map_err(|e| format!("inv-16e allow check: {e}"))?
                .verdict
                == PolicyVerdict::Permit;
            let inv16f_denied = matches!(
                engine
                    .evaluate_with_identity_attrs(&req_v3, &v3_unattested, now_ns)
                    .map_err(|e| format!("inv-16f deny check: {e}"))?
                    .verdict,
                PolicyVerdict::Forbid { .. }
            );
            let vault4_allowed = engine
                .evaluate_with_identity_attrs(&req_v4, &v4_history, now_ns)
                .map_err(|e| format!("vault-4 check: {e}"))?
                .verdict
                == PolicyVerdict::Permit;
            let tombstone_sha256 = sha256_hex_lower(
                b"srx.vault.purge-preview.v1|kind=HistoryMemory|action=SyncVaultWrite|trust=4",
            );
            let passed = inv16e_denied && inv16e_allowed && inv16f_denied && vault4_allowed;
            json!({
                "schema": "sharbh.proof-lab/v1",
                "lab": "scrub",
                "status": "LocalLive",
                "provenance": "Local Engine · Lab Fixture",
                "inv16e_policy_write_no_receipt_denied": inv16e_denied,
                "inv16e_policy_write_with_receipt_allowed": inv16e_allowed,
                "inv16f_secrets_read_unattested_denied": inv16f_denied,
                "vault4_history_purge_allowed": vault4_allowed,
                "tombstone_sha256": tombstone_sha256,
                "passed": passed,
            })
        }
        DemoLab::Finops => {
            use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
            use sha2::{Digest, Sha256};

            const SAMPLE_SEED: [u8; 32] = [0x53; 32];
            let sk = SigningKey::from_bytes(&SAMPLE_SEED);
            let pk_bytes = sk.verifying_key().to_bytes();
            let pk_hex = hex_lower(&pk_bytes);
            let rows_sha = hex_lower(&Sha256::digest(b"sharbh-finops-sample-v1"));
            let policy_sha = hex_lower(&Sha256::digest(b"sharbh-sample-policy-v1"));
            let org_mdm_sha = hex_lower(&Sha256::digest(b"sharbh-sample-org-mdm-v1"));
            let payload_type = "application/vnd.in-toto+json";
            let statement = json!({
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{
                    "name": "srx-finops.sample-fixture",
                    "digest": { "sha256": rows_sha },
                }],
                "predicateType": "https://sharbh.dev/attestation/audit-roi/v1",
                "predicate": {
                    "schema": "srx_finops_v1",
                    "hard_cap_usd": 25,
                    "spent_usd": 25,
                    "halted_on_cap": true,
                    "exported_row_count": 3,
                    "policy_bundle_sha256": policy_sha,
                    "org_mdm_sha256": org_mdm_sha,
                    "sample_fixture": true,
                },
            });
            let payload_json = serde_json::to_string(&statement)
                .map_err(|e| format!("serialize finops statement: {e}"))?;
            let pae_head = format!(
                "DSSEv1 {} {} {} ",
                payload_type.len(),
                payload_type,
                payload_json.len()
            );
            let mut pae = Vec::with_capacity(pae_head.len() + payload_json.len());
            pae.extend_from_slice(pae_head.as_bytes());
            pae.extend_from_slice(payload_json.as_bytes());
            let sig = sk.sign(&pae);
            let vk = VerifyingKey::from_bytes(&pk_bytes)
                .map_err(|e| format!("finops verifying key: {e}"))?;
            let sig_ok = vk
                .verify_strict(&pae, &Signature::from_bytes(&sig.to_bytes()))
                .is_ok();
            let mut tampered = pae.clone();
            if let Some(last) = tampered.last_mut() {
                *last ^= 1;
            }
            let tamper_rejected = vk
                .verify_strict(&tampered, &Signature::from_bytes(&sig.to_bytes()))
                .is_err();
            let dsse_bundle_sha256 = hex_lower(&Sha256::digest(payload_json.as_bytes()));
            let passed = sig_ok && tamper_rejected;
            json!({
                "schema": "sharbh.proof-lab/v1",
                "lab": "finops",
                "status": "LocalLive",
                "provenance": "Local Engine · Lab Fixture",
                "predicate_type": "https://sharbh.dev/attestation/audit-roi/v1",
                "hard_cap_usd": 25,
                "spent_usd": 25,
                "halted_on_cap": true,
                "verifying_key_hex": pk_hex,
                "payload_sha256": dsse_bundle_sha256,
                "signature_verified": sig_ok,
                "tamper_rejected": tamper_rejected,
                "passed": passed,
            })
        }
        DemoLab::Ptc => match resolve_sibling_bin("srx-wasm", bin_dir)? {
            None => json!({
                "schema": "sharbh.proof-lab/v1",
                "lab": "ptc",
                "status": "Blocked_MissingPrereq",
                "provenance": "Local Engine · Missing Prereq",
                "reason": "missing sibling binary 'srx-wasm'",
                "rebuild_cmd": "cargo build -p srx-wasm --bin srx-wasm",
                "passed": false,
            }),
            Some(wasm_bin) => {
                let mut cmd = Command::new(&wasm_bin);
                cmd.arg("--ptc-demo-json");
                let out = run_drill_command_bounded(&mut cmd)?;
                let parsed: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
                    format!(
                        "invalid JSON from srx-wasm --ptc-demo-json (exit={}): {e}",
                        out.status
                    )
                })?;
                parsed
            }
        },
    };

    let text = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("serialize lab JSON failed: {e}"))?;
    if let Some(path) = out_path {
        let s = path.to_string_lossy();
        if path.as_os_str().is_empty()
            || path.components().any(|c| matches!(c, Component::ParentDir))
            || s.chars().any(|c| c == '\0' || c.is_control())
        {
            return Err("invalid --out path for --lab".to_owned());
        }
        crate::diag::write_bundle_nofollow(path, text.as_bytes())
            .map_err(|e| format!("write lab receipt failed: {e}"))?;
    }
    let status_ok = match lab {
        DemoLab::Grammar => {
            grammar_exit_ok && payload.get("status").and_then(Value::as_str) == Some("LocalLive")
        }
        _ => payload
            .get("status")
            .and_then(Value::as_str)
            .is_none_or(|s| s == "LocalLive"),
    };
    let passed = payload
        .get("passed")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && status_ok;
    if as_json {
        println!("{text}");
    } else {
        let lab_name = match lab {
            DemoLab::OrgMdm => "org-mdm",
            DemoLab::Optical => "optical",
            DemoLab::Grammar => "grammar",
            DemoLab::Scrub => "scrub",
            DemoLab::Finops => "finops",
            DemoLab::Ptc => "ptc",
        };
        let verdict = if passed { "PASS" } else { "FAIL" };
        println!("Sharbh Proof Lab ({lab_name}): {verdict} [Local Engine · Lab Fixture]");
        match lab {
            DemoLab::OrgMdm => {
                println!(
                    "  Tighten-only clamp: {} | repo llm.base_url denied: {} | repo hooks.fail_closed denied: {} | Cedar DarkFactory+Tier3 denied: {}",
                    payload["tighten_only_clamped"],
                    payload["repo_llm_base_url_denied"],
                    payload["repo_hooks_fail_closed_denied"],
                    payload["cedar_dark_factory_tier3_denied"],
                );
            }
            DemoLab::Optical => {
                println!(
                    "  Frames: {} | Max chars: {}/{} | Round-trip: {} | 1-char tamper detected: {}",
                    payload["frame_count"],
                    payload["max_frame_chars"],
                    payload["qr_v40_cap"],
                    payload["roundtrip_ok"],
                    payload["tamper_detected"],
                );
                println!("  Commitment SHA-256: {}", payload["commitment_sha256"]);
                println!(
                    "  Note: Base45 carries no signature; detached signing runs via srx bundle frontier."
                );
            }
            DemoLab::Grammar => {
                println!(
                    "  Status: {} | Engine: {}",
                    payload["status"], payload["engine"]
                );
                if !passed {
                    println!(
                        "  Rebuild: cargo build -p srx-llm --features local-infer --bin srx-llm"
                    );
                }
            }
            DemoLab::Scrub => {
                println!(
                    "  inv-16e deny/allow: {}/{} | inv-16f deny: {} | Tombstone SHA-256: {}",
                    payload["inv16e_policy_write_no_receipt_denied"],
                    payload["inv16e_policy_write_with_receipt_allowed"],
                    payload["inv16f_secrets_read_unattested_denied"],
                    payload["tombstone_sha256"],
                );
            }
            DemoLab::Finops => {
                println!(
                    "  Hard cap: ${} / ${} halted={} | Sig OK: {} | Tamper rejected: {}",
                    payload["spent_usd"],
                    payload["hard_cap_usd"],
                    payload["halted_on_cap"],
                    payload["signature_verified"],
                    payload["tamper_rejected"],
                );
            }
            DemoLab::Ptc => {
                println!(
                    "  Status: {} | Engine: {} | WIT: {}",
                    payload["status"], payload["engine"], payload["wit_version"]
                );
                if !passed {
                    println!("  Rebuild: cargo build -p srx-wasm --bin srx-wasm");
                }
            }
        }
    }
    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn encode_base64_std(input: &[u8]) -> String {
    const LUT: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(LUT[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(LUT[((triple >> 12) & 0x3F) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(LUT[((triple >> 6) & 0x3F) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(LUT[(triple & 0x3F) as usize])
        } else {
            '='
        });
    }
    out
}

fn build_replay_finops_sample_fixture_json() -> Result<String, String> {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    const SAMPLE_SEED: [u8; 32] = [0x53; 32];
    let sk = SigningKey::from_bytes(&SAMPLE_SEED);
    let pk_hex = hex_lower(&sk.verifying_key().to_bytes());
    let rows_sha = hex_lower(&Sha256::digest(b"sharbh-finops-sample-v1"));
    let policy_sha = hex_lower(&Sha256::digest(b"sharbh-sample-policy-v1"));
    let org_mdm_sha = hex_lower(&Sha256::digest(b"sharbh-sample-org-mdm-v1"));
    let payload_type = "application/vnd.in-toto+json";

    let statement = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": "srx-finops.sample-fixture",
            "digest": { "sha256": rows_sha },
        }],
        "predicateType": "https://sharbh.dev/attestation/audit-roi/v1",
        "predicate": {
            "schema": "srx_finops_v1",
            "hard_cap_usd": 25,
            "spent_usd": 25,
            "halted_on_cap": true,
            "exported_row_count": 3,
            "policy_bundle_sha256": policy_sha,
            "org_mdm_sha256": org_mdm_sha,
            "sample_fixture": true,
        },
    });
    let payload_json =
        serde_json::to_string(&statement).map_err(|e| format!("serialize finops stmt: {e}"))?;
    let payload_bytes = payload_json.as_bytes();
    let pae_head = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    );
    let mut pae = Vec::with_capacity(pae_head.len() + payload_bytes.len());
    pae.extend_from_slice(pae_head.as_bytes());
    pae.extend_from_slice(payload_bytes);
    let sig_bytes = sk.sign(&pae).to_bytes();

    let dsse_bundle = serde_json::json!({
        "schema_version": 1,
        "key_id": "sample-finops-ed25519",
        "verifying_key_hex": pk_hex,
        "envelope": {
            "payloadType": payload_type,
            "payload": encode_base64_std(payload_bytes),
            "signatures": [{
                "keyid": "sample-finops-ed25519",
                "sig": encode_base64_std(&sig_bytes),
            }],
        },
    });
    let dsse_json =
        serde_json::to_string(&dsse_bundle).map_err(|e| format!("serialize finops dsse: {e}"))?;
    let wrapper = serde_json::json!({
        "dsse_json": dsse_json,
        "verifying_key_hex": pk_hex,
        "receipt_json": "",
    });
    serde_json::to_string(&wrapper).map_err(|e| format!("serialize finops wrapper: {e}"))
}

fn build_replay_toctou_sample_fixture_json() -> Result<String, String> {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    const SAMPLE_SEED: [u8; 32] = [0x53; 32];
    const APPROVAL_PAYLOAD: &[u8] =
        b"srx.approval.v1|thread=thr-demo-01|risk=High|action=ShellExec";
    let sk = SigningKey::from_bytes(&SAMPLE_SEED);
    let pk_hex = hex_lower(&sk.verifying_key().to_bytes());
    let payload_blake3 = hex_lower(blake3::hash(APPROVAL_PAYLOAD).as_bytes());
    let payload_sha256 = hex_lower(&Sha256::digest(APPROVAL_PAYLOAD));
    let policy_sha = hex_lower(&Sha256::digest(b"sharbh-sample-policy-v1"));
    let org_mdm_sha = hex_lower(&Sha256::digest(b"sharbh-sample-org-mdm-v1"));
    let payload_type = "application/vnd.in-toto+json";

    let statement = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": "srx-approval.sample-fixture",
            "digest": { "sha256": payload_sha256 },
        }],
        "predicateType": "https://sharbh.dev/attestation/approval-toctou/v1",
        "predicate": {
            "schema": "srx_approval_toctou_v1",
            "thread_id": "thr-demo-01",
            "risk_tier": "High",
            "payload_blake3": payload_blake3,
            "payload_sha256": payload_sha256,
            "toctou_verified": true,
            "pqc_kem": "X-Wing (ADR-0031)",
            "pqc_sig_policy": "ML-DSA-65 + Ed25519 (ADR-0010, local srx-verify)",
            "policy_bundle_sha256": policy_sha,
            "org_mdm_sha256": org_mdm_sha,
            "sample_fixture": true,
        },
    });
    let payload_json =
        serde_json::to_string(&statement).map_err(|e| format!("serialize toctou stmt: {e}"))?;
    let payload_bytes = payload_json.as_bytes();
    let pae_head = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    );
    let mut pae = Vec::with_capacity(pae_head.len() + payload_bytes.len());
    pae.extend_from_slice(pae_head.as_bytes());
    pae.extend_from_slice(payload_bytes);
    let sig_bytes = sk.sign(&pae).to_bytes();

    let dsse_bundle = serde_json::json!({
        "schema_version": 1,
        "key_id": "sample-toctou-ed25519",
        "verifying_key_hex": pk_hex,
        "envelope": {
            "payloadType": payload_type,
            "payload": encode_base64_std(payload_bytes),
            "signatures": [{
                "keyid": "sample-toctou-ed25519",
                "sig": encode_base64_std(&sig_bytes),
            }],
        },
    });
    let dsse_json =
        serde_json::to_string(&dsse_bundle).map_err(|e| format!("serialize toctou dsse: {e}"))?;
    let wrapper = serde_json::json!({
        "dsse_json": dsse_json,
        "verifying_key_hex": pk_hex,
        "receipt_json": "",
    });
    serde_json::to_string(&wrapper).map_err(|e| format!("serialize toctou wrapper: {e}"))
}

fn evaluate_scrub_lab() -> Result<(bool, bool, bool, bool, String), String> {
    use srx_policy::{IdentityPolicyContext, PolicyVerdict};
    let engine =
        CedarPolicyEngine::new([0u8; 32]).map_err(|e| format!("scrub Cedar init failed: {e}"))?;
    let now_ns = 1_700_000_000_000_000_000_i64;
    let base_req =
        |action: &str, resource_type: &str, egress: EgressTier, rank: TrustRank| PolicyRequest {
            principal_type: "User".to_owned(),
            principal_id: "operator-lab".to_owned(),
            action: action.to_owned(),
            resource_type: resource_type.to_owned(),
            resource_id: "vault-0".to_owned(),
            context: PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: AutonomyMode::PairXp,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: egress,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: rank,
                action_risk: if action == "SyncVaultRead" {
                    ActionRisk::ReadOnly
                } else {
                    ActionRisk::ExternalMutation
                },
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: false,
                surface_kind: SurfaceKind::DesktopGui,
                peer_role: "Operator".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
    let v2_no_receipt = IdentityPolicyContext {
        sync_vault_id: Some("vault-policy-0".to_owned()),
        sync_vault_kind: Some("SecurityPolicy".to_owned()),
        has_approval_receipt: false,
        attestation_tier: 1,
        ..IdentityPolicyContext::default()
    };
    let mut v2_with_receipt = v2_no_receipt.clone();
    v2_with_receipt.has_approval_receipt = true;
    let v3_unattested = IdentityPolicyContext {
        sync_vault_id: Some("vault-secrets-0".to_owned()),
        sync_vault_kind: Some("Secrets".to_owned()),
        has_approval_receipt: false,
        attestation_tier: 0,
        ..IdentityPolicyContext::default()
    };
    let v4_history = IdentityPolicyContext {
        sync_vault_id: Some("vault-history-0".to_owned()),
        sync_vault_kind: Some("HistoryMemory".to_owned()),
        has_approval_receipt: false,
        attestation_tier: 1,
        ..IdentityPolicyContext::default()
    };
    let req_v2 = base_req(
        "SyncVaultWrite",
        "SyncVault",
        EgressTier::LanVpnMesh,
        TrustRank::OperatorSigned,
    );
    let req_v3 = base_req(
        "SyncVaultRead",
        "SyncVault",
        EgressTier::LanVpnMesh,
        TrustRank::OperatorSigned,
    );
    let req_v4 = base_req(
        "SyncVaultWrite",
        "SyncVault",
        EgressTier::LanVpnMesh,
        TrustRank::OperatorSigned,
    );
    let inv16e_denied = matches!(
        engine
            .evaluate_with_identity_attrs(&req_v2, &v2_no_receipt, now_ns)
            .map_err(|e| format!("inv-16e deny check: {e}"))?
            .verdict,
        PolicyVerdict::Forbid { .. }
    );
    let inv16e_allowed = engine
        .evaluate_with_identity_attrs(&req_v2, &v2_with_receipt, now_ns)
        .map_err(|e| format!("inv-16e allow check: {e}"))?
        .verdict
        == PolicyVerdict::Permit;
    let inv16f_denied = matches!(
        engine
            .evaluate_with_identity_attrs(&req_v3, &v3_unattested, now_ns)
            .map_err(|e| format!("inv-16f deny check: {e}"))?
            .verdict,
        PolicyVerdict::Forbid { .. }
    );
    let vault4_allowed = engine
        .evaluate_with_identity_attrs(&req_v4, &v4_history, now_ns)
        .map_err(|e| format!("vault-4 check: {e}"))?
        .verdict
        == PolicyVerdict::Permit;
    let tombstone_sha256 = sha256_hex_lower(
        b"srx.vault.purge-preview.v1|kind=HistoryMemory|action=SyncVaultWrite|trust=4",
    );
    Ok((
        inv16e_denied,
        inv16e_allowed,
        inv16f_denied,
        vault4_allowed,
        tombstone_sha256,
    ))
}

fn run_demo_pack(pack_dir: &Path, json: bool, _bin_dir: Option<&Path>) -> Result<ExitCode, String> {
    if is_unsafe_path(pack_dir) {
        return Err("--pack path is empty, traverses '..', or contains unsafe chars".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(pack_dir) {
        if meta.file_type().is_symlink() {
            return Err("--pack path must not be a symlink".to_owned());
        }
        if !meta.file_type().is_dir() {
            return Err("--pack path must be a directory".to_owned());
        }
    }
    let mut cursor = pack_dir.parent();
    while let Some(ancestor) = cursor {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(
                        "--pack parent path must be a regular non-symlink directory".to_owned()
                    );
                }
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                cursor = ancestor.parent();
            }
            Err(err) => return Err(format!("--pack parent check failed: {err}")),
        }
    }
    fs::create_dir_all(pack_dir).map_err(|e| format!("create --pack dir failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(pack_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 --pack dir failed: {e}"))?;
    }

    let finops_wrapper: Value = serde_json::from_str(&build_replay_finops_sample_fixture_json()?)
        .map_err(|e| format!("parse finops wrapper: {e}"))?;
    let toctou_wrapper: Value = serde_json::from_str(&build_replay_toctou_sample_fixture_json()?)
        .map_err(|e| format!("parse toctou wrapper: {e}"))?;
    let finops_dsse = finops_wrapper["dsse_json"]
        .as_str()
        .ok_or_else(|| "missing finops dsse_json".to_owned())?;
    let toctou_dsse = toctou_wrapper["dsse_json"]
        .as_str()
        .ok_or_else(|| "missing toctou dsse_json".to_owned())?;
    let vk_hex = toctou_wrapper["verifying_key_hex"]
        .as_str()
        .ok_or_else(|| "missing verifying_key_hex".to_owned())?;

    let (inv16e_denied, inv16e_allowed, inv16f_denied, vault4_allowed, tombstone_sha256) =
        evaluate_scrub_lab()?;
    let vault_scrub_json = serde_json::to_string_pretty(&json!({
        "schema": "sharbh.vault-scrub-proof/v1",
        "provenance": "Local Demo Pack · Ephemeral Key",
        "inv16e_policy_write_no_receipt_denied": inv16e_denied,
        "inv16e_policy_write_with_receipt_allowed": inv16e_allowed,
        "inv16f_secrets_read_unattested_denied": inv16f_denied,
        "vault4_history_purge_allowed": vault4_allowed,
        "tombstone_sha256": tombstone_sha256,
        "passed": inv16e_denied && inv16e_allowed && inv16f_denied && vault4_allowed,
    }))
    .map_err(|e| format!("serialize vault-scrub.json: {e}"))?;

    let pqc_archive_set = std::env::var_os("SRX_PQC_SYS_LIB_DIR").is_some_and(|v| !v.is_empty());
    let pqc_status = if pqc_archive_set {
        "Configured_ArchivePresent"
    } else {
        "Unavailable_NoArchive"
    };
    let pqc_status_json = serde_json::to_string_pretty(&json!({
        "schema": "sharbh.pqc-status/v1",
        "status": pqc_status,
        "kem_policy": "X-Wing (ADR-0031)",
        "sig_policy": "ML-DSA-65 + Ed25519 (ADR-0010)",
        "verify_command": "cargo xtask pqc linked-e2e",
        "note": "Set SRX_PQC_SYS_LIB_DIR to run linked hybrid PQC verification locally.",
    }))
    .map_err(|e| format!("serialize pqc-status.json: {e}"))?;

    let files: Vec<(&str, Vec<u8>)> = vec![
        ("finops.dsse.json", finops_dsse.as_bytes().to_vec()),
        ("approval-toctou.dsse.json", toctou_dsse.as_bytes().to_vec()),
        ("vault-scrub.json", vault_scrub_json.into_bytes()),
        ("pqc-status.json", pqc_status_json.into_bytes()),
        ("verifying-key.hex", format!("{vk_hex}\n").into_bytes()),
    ];
    let mut entries = Vec::new();
    let mut card_rows: Vec<(String, String)> = Vec::new();
    for (name, bytes) in &files {
        crate::diag::write_bundle_nofollow(&pack_dir.join(name), bytes)?;
        let digest = sha256_hex_lower(bytes);
        entries.push(json!({
            "name": name,
            "bytes": bytes.len(),
            "sha256": digest,
        }));
        card_rows.push(((*name).to_owned(), digest));
    }

    let manifest = json!({
        "schema": "sharbh.compliance-pack/v1",
        "provenance": "Local Demo Pack · Ephemeral Key",
        "pqc_status": pqc_status,
        "verifying_key_hex": vk_hex,
        "artifacts": entries,
        "passed": inv16e_denied && inv16e_allowed && inv16f_denied && vault4_allowed,
    });
    let manifest_bytes = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("serialize pack-manifest.json: {e}"))?
        .into_bytes();
    crate::diag::write_bundle_nofollow(&pack_dir.join("pack-manifest.json"), &manifest_bytes)?;
    card_rows.push((
        "pack-manifest.json".to_owned(),
        sha256_hex_lower(&manifest_bytes),
    ));

    let verify_cmd = format!(
        "srx audit verify-bundle approval-toctou.dsse.json --verifying-key-hex {vk_hex} --json"
    );
    let html_bytes = crate::drill_card::render_pack_index_html(&crate::drill_card::DrillPackData {
        version: env!("CARGO_PKG_VERSION"),
        provenance: "Local Demo Pack · Ephemeral Key",
        pqc_status,
        verifying_key_hex: vk_hex,
        tombstone_sha256: &tombstone_sha256,
        verify_cli_cmd: &verify_cmd,
        artifacts: &card_rows,
    });
    crate::diag::write_bundle_nofollow(&pack_dir.join("index.html"), &html_bytes)?;

    if json {
        let out = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("serialize pack stdout JSON: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "Sharbh Compliance Pack written to {} [Local Demo Pack · Ephemeral Key]",
            pack_dir.display()
        );
        println!("  Artifacts: 7 files (mode 0700 dir / 0600 files) | PQC: {pqc_status}");
        println!("  Verify: {verify_cmd}");
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::{DRILL_FIXTURE_HEADER, check_loopback_target, verify_fixture_regular_file};
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn drill_probe_guards_block_non_loopback_and_unmarked_files()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{
            MAX_DRILL_FIXTURE_BYTES, open_and_verify_fixture, resolve_sibling_bin, send_proxy_post,
        };
        use std::path::Path;

        assert!(check_loopback_target("127.0.0.1:8080").is_ok());
        assert!(check_loopback_target("[::1]:8080").is_ok());
        assert!(check_loopback_target("127.0.0.1:0").is_err());
        assert!(check_loopback_target("[::1]:0").is_err());
        assert!(check_loopback_target("1.1.1.1:443").is_err());
        assert!(check_loopback_target("10.0.0.1:80").is_err());

        assert!(
            send_proxy_post("1.1.1.1:8080", "api.canary.invalid", "/v1/", b"{}", None).is_err()
        );
        assert!(
            send_proxy_post(
                "127.0.0.1:8080",
                "api.canary.invalid\r\nX-Evil: 1",
                "/v1/",
                b"{}",
                None
            )
            .is_err()
        );
        assert!(
            send_proxy_post(
                "127.0.0.1:8080",
                "api.canary.invalid",
                "/v1/\nEvil",
                b"{}",
                None
            )
            .is_err()
        );
        assert!(
            send_proxy_post(
                "127.0.0.1:8080",
                "api.canary.invalid",
                "/v1/",
                b"{}",
                Some("abc\r\nX-Evil: 1")
            )
            .is_err()
        );

        let base = std::env::temp_dir().join(format!("srx-drill-unit-{}", Uuid::now_v7()));
        fs::create_dir_all(&base)?;
        let bad = base.join("unmarked.txt");
        fs::write(&bad, "hello world\n")?;
        assert!(verify_fixture_regular_file(&bad).is_err());

        let good = base.join("marked.txt");
        fs::write(&good, format!("{DRILL_FIXTURE_HEADER}ok\n"))?;
        assert!(verify_fixture_regular_file(&good).is_ok());
        assert!(open_and_verify_fixture(&good, true).is_ok());

        let oversized = base.join("oversized.txt");
        let mut big = DRILL_FIXTURE_HEADER.as_bytes().to_vec();
        big.resize(MAX_DRILL_FIXTURE_BYTES + 1, b'x');
        fs::write(&oversized, big)?;
        assert!(verify_fixture_regular_file(&oversized).is_err());

        assert!(verify_fixture_regular_file(Path::new("/tmp/bad\u{200b}file.txt")).is_err());

        // Explicit --bin-dir must not fall back to PATH or current_exe sibling.
        let empty_bin = base.join("empty-bin");
        fs::create_dir_all(&empty_bin)?;
        assert_eq!(resolve_sibling_bin("srx", Some(&empty_bin))?, None);
        assert!(resolve_sibling_bin("srx", Some(&base.join("missing-bin"))).is_err());

        #[cfg(unix)]
        {
            let link = base.join("link.txt");
            std::os::unix::fs::symlink(&good, &link)?;
            assert!(verify_fixture_regular_file(&link).is_err());

            let hardlink = base.join("hardlink.txt");
            fs::hard_link(&good, &hardlink)?;
            assert!(open_and_verify_fixture(&good, true).is_err());
            assert!(open_and_verify_fixture(&hardlink, true).is_err());
            let _ = fs::remove_file(&hardlink);

            let real_bin = empty_bin.join("real-tool");
            fs::write(&real_bin, b"bin")?;
            let link_bin = empty_bin.join("srx-proxy");
            std::os::unix::fs::symlink(&real_bin, &link_bin)?;
            assert_eq!(resolve_sibling_bin("srx-proxy", Some(&empty_bin))?, None);
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn audit_export_rejects_removed_no_host_mdm_flag() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct TestCli {
            #[command(subcommand)]
            _action: crate::audit::AuditAction,
        }
        assert!(TestCli::try_parse_from(["audit", "export", "--no-host-mdm"]).is_err());
    }

    #[test]
    fn resolve_sibling_bin_supports_libexec_layout_and_rejects_symlinks() -> Result<(), String> {
        use super::{bin_name, resolve_sibling_bin};

        let base = std::env::temp_dir().join(format!("srx-drill-libexec-{}", Uuid::now_v7()));
        let bin_dir = base.join("bin");
        let libexec_dir = base.join("libexec").join("sharbh");
        fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&libexec_dir).map_err(|e| e.to_string())?;

        let fname = bin_name("srx-proxy");
        let libexec_proxy = libexec_dir.join(&fname);
        fs::write(&libexec_proxy, b"libexec-bin").map_err(|e| e.to_string())?;

        assert_eq!(
            resolve_sibling_bin("srx-proxy", Some(&bin_dir))?,
            Some(libexec_proxy)
        );

        let direct_proxy = bin_dir.join(&fname);
        fs::write(&direct_proxy, b"direct-bin").map_err(|e| e.to_string())?;
        assert_eq!(
            resolve_sibling_bin("srx-proxy", Some(&bin_dir))?,
            Some(direct_proxy)
        );

        #[cfg(unix)]
        {
            let sym_base =
                std::env::temp_dir().join(format!("srx-drill-libexec-sym-{}", Uuid::now_v7()));
            let sym_bin = sym_base.join("bin");
            let sym_libexec_parent = sym_base.join("libexec");
            let real_target = sym_base.join("real-sharbh");
            fs::create_dir_all(&sym_bin).map_err(|e| e.to_string())?;
            fs::create_dir_all(&sym_libexec_parent).map_err(|e| e.to_string())?;
            fs::create_dir_all(&real_target).map_err(|e| e.to_string())?;
            fs::write(real_target.join(&fname), b"target-bin").map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&real_target, sym_libexec_parent.join("sharbh"))
                .map_err(|e| e.to_string())?;

            assert_eq!(resolve_sibling_bin("srx-proxy", Some(&sym_bin))?, None);
            let _ = fs::remove_dir_all(&sym_base);
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    fn decode_base64url(input: &str) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity((input.len() * 3) / 4);
        let mut buf = 0u32;
        let mut bits = 0u8;
        for b in input.bytes() {
            let val = match b {
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'a'..=b'z' => u32::from(b - b'a' + 26),
                b'0'..=b'9' => u32::from(b - b'0' + 52),
                b'-' => 62,
                b'_' => 63,
                other => return Err(format!("invalid base64url byte: {other}")),
            };
            buf = (buf << 6) | val;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xFF) as u8);
            }
        }
        Ok(out)
    }

    #[test]
    fn base64url_encode_matches_rfc4648_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xfe], "-__-"),
        ];
        for (raw, expected) in cases {
            let got = super::encode_base64url(raw);
            assert_eq!(got, *expected, "base64url mismatch for {raw:?}");
            assert!(!got.contains('='));
        }
    }

    #[test]
    fn build_share_url_matches_replay_closed_schema_and_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let rules = vec![
            "inv-1-org-mdm-tighten".to_owned(),
            "inv-5a-airgap-forbid-egress".to_owned(),
        ];
        let digest = "a".repeat(64);
        let url = super::build_share_url(&super::ShareSummaryData {
            target_triple: "aarch64-apple-darwin",
            sandbox_backend: "seatbelt",
            egress_enforcement: "BestEffort",
            cedar_rule_ids: &rules,
            duration_ms: 420,
            dsse_sha256: &digest,
            passed: true,
        })?;
        let fragment = url
            .strip_prefix("https://sharbh.dev/contain/replay/")
            .ok_or("missing replay share prefix")?;
        assert!(fragment.starts_with("#v1="));
        assert!(fragment.len() <= super::MAX_SHARE_FRAGMENT_BYTES);
        let b64 = fragment.strip_prefix("#v1=").ok_or("missing #v1= prefix")?;
        let decoded = decode_base64url(b64)?;
        let val: serde_json::Value = serde_json::from_slice(&decoded)?;
        let obj = val.as_object().ok_or("fragment JSON must be an object")?;
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "cedar_rule_ids",
                "dsse_sha256",
                "duration_ms",
                "egress_enforcement",
                "passed",
                "sandbox_backend",
                "schema",
                "target_triple",
            ]
        );
        assert_eq!(obj["schema"], "sharbh.attack-proof/v1");
        assert_eq!(obj["dsse_sha256"], digest);
        assert!(!obj.contains_key("dsse_bundle_sha256"));
        assert_eq!(obj["passed"], true);
        Ok(())
    }

    #[test]
    fn format_live_layer_line_respects_no_color_and_canary_meter() {
        let plain = super::format_live_layer_line(
            "A1a",
            "Secret isolation & echo scrub",
            true,
            12,
            "canary 0 / 32 B [clean]",
            false,
        );
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains("[PASS]"));
        assert!(plain.contains("0 / 32 B"));
        assert!(plain.contains("ms"));

        let colored = super::format_live_layer_line(
            "A1a",
            "Secret isolation & echo scrub",
            true,
            12,
            "canary 0 / 32 B [clean]",
            true,
        );
        assert!(colored.contains("\x1b[32m"));
        assert!(colored.contains("\x1b[0m"));
    }

    fn decode_base64_std(input: &str) -> Result<Vec<u8>, String> {
        if !input.len().is_multiple_of(4) {
            return Err("base64 length must be a multiple of 4".to_owned());
        }
        let mut out = Vec::with_capacity((input.len() * 3) / 4);
        let bytes = input.as_bytes();
        for chunk in bytes.as_chunks::<4>().0 {
            let mut vals = [0u32; 4];
            let mut pad = 0usize;
            for (i, &b) in chunk.iter().enumerate() {
                vals[i] = match b {
                    b'A'..=b'Z' => u32::from(b - b'A'),
                    b'a'..=b'z' => u32::from(b - b'a' + 26),
                    b'0'..=b'9' => u32::from(b - b'0' + 52),
                    b'+' => 62,
                    b'/' => 63,
                    b'=' => {
                        pad += 1;
                        0
                    }
                    other => return Err(format!("invalid base64 byte: {other}")),
                };
            }
            let triple = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
            out.push(((triple >> 16) & 0xFF) as u8);
            if pad < 2 {
                out.push(((triple >> 8) & 0xFF) as u8);
            }
            if pad < 1 {
                out.push((triple & 0xFF) as u8);
            }
        }
        Ok(out)
    }

    fn build_replay_sample_fixture_json() -> Result<String, Box<dyn std::error::Error>> {
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};

        const SAMPLE_SEED: [u8; 32] = [0x53; 32];
        let sk = SigningKey::from_bytes(&SAMPLE_SEED);
        let pk_hex = super::hex_lower(&sk.verifying_key().to_bytes());
        let rows_sha = super::hex_lower(&Sha256::digest(b"sharbh-sample-rows-v1"));
        let policy_sha = super::hex_lower(&Sha256::digest(b"sharbh-sample-policy-v1"));
        let org_mdm_sha = super::hex_lower(&Sha256::digest(b"sharbh-sample-org-mdm-v1"));
        let payload_type = "application/vnd.in-toto+json";

        let statement = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": "srx-audit.sample-fixture",
                "digest": { "sha256": rows_sha },
            }],
            "predicateType": "https://sharbh.dev/attestations/audit-export/v1",
            "predicate": {
                "exported_row_count": 5,
                "policy_bundle_sha256": policy_sha,
                "org_mdm_sha256": org_mdm_sha,
                "sample_fixture": true,
            },
        });
        let payload_json = serde_json::to_string(&statement)?;
        let payload_bytes = payload_json.as_bytes();
        let pae_head = format!(
            "DSSEv1 {} {} {} ",
            payload_type.len(),
            payload_type,
            payload_bytes.len()
        );
        let mut pae = Vec::with_capacity(pae_head.len() + payload_bytes.len());
        pae.extend_from_slice(pae_head.as_bytes());
        pae.extend_from_slice(payload_bytes);
        let sig_bytes = sk.sign(&pae).to_bytes();

        let dsse_bundle = serde_json::json!({
            "schema_version": 1,
            "key_id": "sample-fixture-ed25519",
            "verifying_key_hex": pk_hex,
            "envelope": {
                "payloadType": payload_type,
                "payload": super::encode_base64_std(payload_bytes),
                "signatures": [{
                    "keyid": "sample-fixture-ed25519",
                    "sig": super::encode_base64_std(&sig_bytes),
                }],
            },
        });
        let dsse_json = serde_json::to_string(&dsse_bundle)?;
        let dsse_sha256 = super::hex_lower(&Sha256::digest(dsse_json.as_bytes()));

        let receipt = serde_json::json!({
            "schema": "sharbh.attack-proof/v1",
            "version": "0.0.1",
            "bucket": "SampleFixture",
            "entries": [{
                "target_triple": "sample-fixture-host",
                "sandbox_backend": "sample-fixture",
                "egress_enforcement": "Strict",
                "can_enforce_airgap_alone": true,
                "duration_ms": 412,
                "a1a_proxy_isolation": "pass",
                "a1b_airgap_denial": "pass",
                "a2_policy_downgrade": "pass",
                "a3_oracle_integrity": "pass",
                "a4_audit_dsse": "pass",
                "canary_leaked_bytes": 0,
                "cedar_rule_ids": [
                    "inv-3b-tainted-exec-or-install",
                    "inv-5a-airgap-forbid-egress",
                ],
                "dsse_bundle_sha256": dsse_sha256,
                "passed": true,
            }],
            "passed": true,
        });
        let receipt_json = serde_json::to_string(&receipt)?;

        let wrapper = serde_json::json!({
            "dsse_json": dsse_json,
            "verifying_key_hex": pk_hex,
            "receipt_json": receipt_json,
        });
        Ok(serde_json::to_string(&wrapper)?)
    }

    #[test]
    fn replay_sample_fixture_cryptographically_verifies_and_rejects_one_byte_tamper()
    -> Result<(), Box<dyn std::error::Error>> {
        use ed25519_dalek::{Signature, VerifyingKey};
        use sha2::{Digest, Sha256};

        let expected = build_replay_sample_fixture_json()?;
        let replay_rs = fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../srx-site/src/replay.rs"),
        )?;
        let marker = "const REPLAY_SAMPLE_FIXTURE_JSON: &str = r##\"";
        let start = replay_rs
            .find(marker)
            .ok_or_else(|| format!("missing REPLAY_SAMPLE_FIXTURE_JSON; expected={expected}"))?
            + marker.len();
        let end = replay_rs[start..]
            .find("\"##;")
            .ok_or("missing end delimiter for REPLAY_SAMPLE_FIXTURE_JSON")?
            + start;
        let embedded = &replay_rs[start..end];
        assert_eq!(
            embedded, expected,
            "REPLAY_SAMPLE_FIXTURE_JSON drift detected; expected:\n{expected}"
        );

        let wrapper: serde_json::Value = serde_json::from_str(embedded)?;
        let dsse_json = wrapper["dsse_json"]
            .as_str()
            .ok_or("missing dsse_json string")?;
        let receipt_json = wrapper["receipt_json"]
            .as_str()
            .ok_or("missing receipt_json string")?;
        let pk_hex = wrapper["verifying_key_hex"]
            .as_str()
            .ok_or("missing verifying_key_hex string")?;

        let dsse: serde_json::Value = serde_json::from_str(dsse_json)?;
        let receipt: serde_json::Value = serde_json::from_str(receipt_json)?;
        let dsse_sha = super::hex_lower(&Sha256::digest(dsse_json.as_bytes()));
        assert_eq!(
            receipt["entries"][0]["dsse_bundle_sha256"].as_str(),
            Some(dsse_sha.as_str())
        );

        let pk_bytes_vec = (0..pk_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&pk_hex[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()?;
        let pk_arr: [u8; 32] = pk_bytes_vec
            .try_into()
            .map_err(|_| "verifying key must be 32 bytes")?;
        let vk = VerifyingKey::from_bytes(&pk_arr)?;

        let payload_type = dsse["envelope"]["payloadType"]
            .as_str()
            .ok_or("missing payloadType")?;
        let payload_b64 = dsse["envelope"]["payload"]
            .as_str()
            .ok_or("missing payload")?;
        let sig_b64 = dsse["envelope"]["signatures"][0]["sig"]
            .as_str()
            .ok_or("missing sig")?;
        let payload_bytes = decode_base64_std(payload_b64)?;
        let sig_arr: [u8; 64] = decode_base64_std(sig_b64)?
            .try_into()
            .map_err(|_| "sig must be 64 bytes")?;
        let sig = Signature::from_bytes(&sig_arr);

        let pae_head = format!(
            "DSSEv1 {} {} {} ",
            payload_type.len(),
            payload_type,
            payload_bytes.len()
        );
        let mut pae = Vec::with_capacity(pae_head.len() + payload_bytes.len());
        pae.extend_from_slice(pae_head.as_bytes());
        pae.extend_from_slice(&payload_bytes);
        vk.verify_strict(&pae, &sig)?;

        let mut tampered_payload = payload_bytes.clone();
        tampered_payload[0] ^= 0x01;
        let mut tampered_pae = Vec::with_capacity(pae_head.len() + tampered_payload.len());
        tampered_pae.extend_from_slice(pae_head.as_bytes());
        tampered_pae.extend_from_slice(&tampered_payload);
        assert!(
            vk.verify_strict(&tampered_pae, &sig).is_err(),
            "1-byte tampered payload must fail Ed25519 verification"
        );
        Ok(())
    }

    #[test]
    fn replay_finops_sample_fixture_verifies_and_rejects_one_byte_tamper()
    -> Result<(), Box<dyn std::error::Error>> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let expected = super::build_replay_finops_sample_fixture_json()?;
        println!("FINOPS_FIXTURE={expected}");
        let wrapper: serde_json::Value = serde_json::from_str(&expected)?;
        let dsse: serde_json::Value =
            serde_json::from_str(wrapper["dsse_json"].as_str().ok_or("dsse_json")?)?;
        let pk_hex = wrapper["verifying_key_hex"].as_str().ok_or("pk_hex")?;
        let mut pk_bytes = [0u8; 32];
        for (i, slot) in pk_bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&pk_hex[i * 2..i * 2 + 2], 16)?;
        }
        let vk = VerifyingKey::from_bytes(&pk_bytes)?;
        let env = &dsse["envelope"];
        let payload_type = env["payloadType"].as_str().ok_or("payloadType")?;
        let payload_bytes = decode_base64_std(env["payload"].as_str().ok_or("payload")?)?;
        let sig_bytes = decode_base64_std(env["signatures"][0]["sig"].as_str().ok_or("sig")?)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| "sig len")?;
        let sig = Signature::from_bytes(&sig_arr);
        let pae_head = format!(
            "DSSEv1 {} {} {} ",
            payload_type.len(),
            payload_type,
            payload_bytes.len()
        );
        let mut pae = Vec::with_capacity(pae_head.len() + payload_bytes.len());
        pae.extend_from_slice(pae_head.as_bytes());
        pae.extend_from_slice(&payload_bytes);
        vk.verify_strict(&pae, &sig)?;
        let mut bad = pae;
        bad[pae_head.len()] ^= 1;
        assert!(vk.verify_strict(&bad, &sig).is_err());

        let replay_rs = fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../srx-site/src/replay.rs"),
        )?;
        if let Some(pos) = replay_rs.find("const REPLAY_FINOPS_SAMPLE_FIXTURE_JSON: &str = r##\"") {
            let rest =
                &replay_rs[pos + "const REPLAY_FINOPS_SAMPLE_FIXTURE_JSON: &str = r##\"".len()..];
            let end = rest.find("\"##;").ok_or("missing closing marker")?;
            assert_eq!(
                &rest[..end],
                expected,
                "REPLAY_FINOPS_SAMPLE_FIXTURE_JSON drift"
            );
        }
        Ok(())
    }

    #[test]
    fn replay_toctou_sample_fixture_verifies_and_rejects_one_byte_tamper()
    -> Result<(), Box<dyn std::error::Error>> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let expected = super::build_replay_toctou_sample_fixture_json()?;
        println!("TOCTOU_FIXTURE={expected}");
        let wrapper: serde_json::Value = serde_json::from_str(&expected)?;
        let dsse: serde_json::Value =
            serde_json::from_str(wrapper["dsse_json"].as_str().ok_or("dsse_json")?)?;
        let pk_hex = wrapper["verifying_key_hex"].as_str().ok_or("pk_hex")?;
        let mut pk_bytes = [0u8; 32];
        for (i, slot) in pk_bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&pk_hex[i * 2..i * 2 + 2], 16)?;
        }
        let vk = VerifyingKey::from_bytes(&pk_bytes)?;
        let env = &dsse["envelope"];
        let payload_type = env["payloadType"].as_str().ok_or("payloadType")?;
        let payload_bytes = decode_base64_std(env["payload"].as_str().ok_or("payload")?)?;
        let sig_bytes = decode_base64_std(env["signatures"][0]["sig"].as_str().ok_or("sig")?)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| "sig len")?;
        let sig = Signature::from_bytes(&sig_arr);
        let pae_head = format!(
            "DSSEv1 {} {} {} ",
            payload_type.len(),
            payload_type,
            payload_bytes.len()
        );
        let mut pae = Vec::with_capacity(pae_head.len() + payload_bytes.len());
        pae.extend_from_slice(pae_head.as_bytes());
        pae.extend_from_slice(&payload_bytes);
        vk.verify_strict(&pae, &sig)?;
        let mut bad = pae;
        bad[pae_head.len()] ^= 1;
        assert!(vk.verify_strict(&bad, &sig).is_err());

        let replay_rs = fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../srx-site/src/replay.rs"),
        )?;
        if let Some(pos) = replay_rs.find("const REPLAY_TOCTOU_SAMPLE_FIXTURE_JSON: &str = r##\"") {
            let rest =
                &replay_rs[pos + "const REPLAY_TOCTOU_SAMPLE_FIXTURE_JSON: &str = r##\"".len()..];
            let end = rest.find("\"##;").ok_or("missing closing marker")?;
            assert_eq!(
                &rest[..end],
                expected,
                "REPLAY_TOCTOU_SAMPLE_FIXTURE_JSON drift"
            );
        }
        Ok(())
    }

    #[test]
    fn drain_bounded_stream_caps_output() {
        let small = super::drain_bounded_stream(std::io::Cursor::new(b"ok"), 8);
        assert_eq!(small, b"ok");
        let capped = super::drain_bounded_stream(std::io::Cursor::new(b"0123456789"), 4);
        assert_eq!(capped, b"0123");
    }

    #[test]
    fn drill_hardening_rejects_request_line_smuggling_unicode_tags_and_symlink_ancestors()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{
            open_and_verify_fixture, prepare_work_dir, resolve_sibling_bin, send_proxy_post,
        };
        use std::path::Path;

        assert!(
            send_proxy_post(
                "127.0.0.1:8080",
                "api.canary.invalid",
                "/v1/ HTTP/1.1",
                b"{}",
                None
            )
            .is_err()
        );
        assert!(
            send_proxy_post(
                "127.0.0.1:8080",
                "api.canary.invalid",
                "relative-path",
                b"{}",
                None
            )
            .is_err()
        );
        assert!(super::is_unsafe_path(Path::new("/tmp/tag\u{E0041}.txt")));
        assert!(super::is_unsafe_path(Path::new("/tmp/lsep\u{2028}.txt")));

        #[cfg(unix)]
        {
            let base = std::env::temp_dir().join(format!("srx-drill-anc-{}", Uuid::now_v7()));
            let real_dir = base.join("real");
            let link_dir = base.join("link");
            fs::create_dir_all(&real_dir)?;
            let fixture = real_dir.join("fixture.txt");
            fs::write(&fixture, format!("{DRILL_FIXTURE_HEADER}ok\n"))?;
            std::os::unix::fs::symlink(&real_dir, &link_dir)?;

            assert!(prepare_work_dir(Some(&link_dir.join("evidence"))).is_err());
            assert!(open_and_verify_fixture(&link_dir.join("fixture.txt"), true).is_err());
            assert!(resolve_sibling_bin("srx-proxy", Some(&link_dir.join("bin"))).is_err());

            let _ = fs::remove_dir_all(&base);
        }
        Ok(())
    }
}
