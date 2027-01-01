//! Pure-Rust CLI commands for MCP stdio server registration, pinning, status, and probing.

use crate::client::{rpc_call, rpc_call_empty};
use crate::{default_state_dir, print_or_json};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_proto::{
    ActionRisk, CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST, CMD_MCP_PROBE, CMD_MCP_REVOKE,
    CMD_MCP_STATUS, McpCallReq, McpCallResp, McpGrantDto, McpGrantReq, McpGrantsListReq,
    McpGrantsListResp, McpProbeReq, McpProbeResp, McpRevokeReq, McpRevokeResp, McpStatusResp,
    SocketPlane,
};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MCP_CONFIG_FILENAME: &str = "mcp-servers.json";
const MAX_MCP_CONFIG_BYTES: usize = 64 * 1024;
const MAX_MCP_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MCP_SERVERS: usize = 16;
const HASH_CHUNK_BYTES: usize = 8 * 1024;

/// CLI subcommands under `srx mcp`.
#[derive(Debug, Subcommand)]
pub enum McpAction {
    /// Query read-only MCP stdio server diagnostics from srxd.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run live pinned stdio MCP probes through srxd.
    Probe {
        /// Optional single server identifier to probe.
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Register a SHA-256 pinned stdio MCP server in state_dir/mcp-servers.json.
    Add {
        /// Unique server identifier (1..=64 ASCII letters, digits, '-', '_', or '.').
        server_id: String,
        /// Absolute path to a regular, executable, non-world-writable binary.
        binary: PathBuf,
        /// Repeatable command-line argument passed to the server binary.
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        /// Repeatable non-secret environment variable key forwarded to the server.
        #[arg(long = "env")]
        env_allowlist: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a registered stdio MCP server from state_dir/mcp-servers.json.
    Remove {
        server_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Grant one session access to a probed MCP tool pinned to schema and fingerprint.
    Grant {
        session_id: String,
        server_id: String,
        tool_name: String,
        /// Optional risk ceiling (read-only, local-reversible, local-state-write, network-read, external-mutation, destructive).
        #[arg(long)]
        max_risk: Option<String>,
        /// Optional grant lifetime in seconds (1..=86400).
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke active MCP tool grants for a session.
    Revoke {
        session_id: String,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List active non-expired MCP tool grants.
    Grants {
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Call a granted MCP stdio tool through Cedar policy enforcement in srxd.
    Call {
        session_id: String,
        server_id: String,
        tool_name: String,
        /// JSON object string passed as tool arguments.
        #[arg(long, default_value = "{}")]
        args: String,
        /// Optional agent mode (build, plan, explore, general).
        #[arg(long)]
        mode: Option<String>,
        /// Optional risk classification override.
        #[arg(long)]
        risk: Option<String>,
        /// Mark the call as consuming tainted input.
        #[arg(long)]
        tainted: bool,
        /// Mark the call as approved by the operator.
        #[arg(long)]
        human_approved: bool,
        /// Optional pinned SHA-256 hex digest of the granted tool input schema.
        #[arg(long)]
        expected_schema_digest: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Serve the policy-gated first-party app-control MCP server over stdio NDJSON via srx-mcp.
    AppControl {
        /// Execution mode (`plan`, `explore`, or `build`; defaults fail-closed to `plan`).
        #[arg(long, default_value = "plan")]
        mode: String,
        /// Egress tier (`airgap`, `lan`, or `internet`; defaults fail-closed to `airgap`).
        #[arg(long, default_value = "airgap")]
        egress: String,
        /// Grant explicit human approval for mutating or privileged app-control tools.
        #[arg(long)]
        human_approved: bool,
        /// Optional daemon state directory to back calls with live `srxd` Unix-socket RPC.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional repository root passed to live schedule creation (`srx.schedule.create`).
        #[arg(long)]
        repo_root: Option<PathBuf>,
    },
    /// Serve opt-in inbound BYO MCP (search_tools, execute_code) over NDJSON stdin/stdout.
    ServePtc {
        /// Caller identifier logged for audit (1..=128 chars, no control/bidi chars).
        #[arg(long, default_value = "external-mcp-cli")]
        caller_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    /// Serve app-control tools to external MCP clients over stdio or loopback StreamableHTTP.
    ///
    /// All options go to `srx-mcp listen`: `--egress airgap|lan|internet`,
    /// `--allow-tool NAME` (repeatable), `--allow-mutations`, `--http 127.0.0.1:PORT`,
    /// `--token-file PATH`, `--state-dir PATH`, and `--repo-root PATH`.
    /// The default egress tier is `airgap`, which denies each tool call.
    Listen {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Call one tool on a remote StreamableHTTP server through srx-mcp and a private srx-proxy.
    ///
    /// All options go to `srx-mcp remote`: `--url https://host/path`, `--tool NAME`,
    /// `--args JSON`, `--egress airgap|lan|internet`, `--credential keychain://service/account`,
    /// `--risk RISK`, `--mode build|plan|explore`, `--pin FINGERPRINT`, and `--json`.
    /// The default egress tier is `airgap`, which refuses the connection. The only credential
    /// source is the OS keychain, and private LAN addresses are refused.
    Remote {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Serve Sharbh tools, resources, and prompts as an inbound MCP 2025-11-25 stdio server.
    Serve {
        /// Caller identifier logged for audit (1..=128 chars, no control/bidi chars).
        #[arg(long, default_value = "external-mcp-client")]
        caller_id: String,
        /// Explicitly enable inbound MCP serving (fail-closed by default).
        #[arg(long)]
        enable: bool,
        /// Permit mutating tools when paired with policy approval (default false).
        #[arg(long)]
        allow_mutations: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpServerConfigEntry {
    server_id: String,
    binary_path: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env_allowlist: Vec<String>,
    #[serde(default)]
    expected_sha256_hex: Option<String>,
}

fn emit_json_or_text<T: Serialize>(resp: &T, json: bool, human: &str) -> Result<(), String> {
    let val = serde_json::to_value(resp).map_err(|e| e.to_string())?;
    print_or_json(&val, json, human)
}

fn is_valid_server_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || is_invisible_or_bidi(c))
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    let trimmed = hex.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_action_risk(raw: &str) -> Result<ActionRisk, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read-only" | "readonly" => Ok(ActionRisk::ReadOnly),
        "local-reversible" => Ok(ActionRisk::LocalReversible),
        "local-state-write" => Ok(ActionRisk::LocalStateWrite),
        "network-read" => Ok(ActionRisk::NetworkRead),
        "external-mutation" => Ok(ActionRisk::ExternalMutation),
        "destructive" | "destructive-or-privilege" => Ok(ActionRisk::DestructiveOrPrivilege),
        other => Err(format!(
            "invalid action risk '{other}'; expected read-only, local-reversible, local-state-write, network-read, external-mutation, or destructive"
        )),
    }
}

#[cfg(unix)]
use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

fn is_invisible_or_bidi(c: char) -> bool {
    srx_proto::is_bidi_override(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_mcp_state_dir(state_dir: &Path) -> Result<(), String> {
    if state_dir.as_os_str().is_empty()
        || state_dir
            .to_string_lossy()
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_or_bidi(c))
        || state_dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "state_dir '{}' is empty, contains control/BiDi characters, or traverses '..'",
            state_dir.display()
        ));
    }
    Ok(())
}

fn validate_env_key(key: &str) -> Result<(), String> {
    if key.is_empty()
        || key.contains('=')
        || key
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || is_invisible_or_bidi(c))
    {
        return Err(format!("invalid environment key '{key}'"));
    }
    let upper = key.to_ascii_uppercase();
    let extra_blocked = matches!(upper.as_str(), "GODEBUG" | "PROMPT_COMMAND")
        || (upper.starts_with("CARGO_TARGET_") && upper.ends_with("_RUNNER"));
    if extra_blocked || srx_kernel::mcp_wire::is_blocked_mcp_env_key(key) {
        return Err(format!(
            "environment key '{key}' is blocked for MCP servers. Use 'srx auth login' and 'srx-proxy' scoped header injection instead of raw env vars."
        ));
    }
    Ok(())
}

fn hash_pinned_binary(path: &Path) -> Result<(String, String), String> {
    if !path.is_absolute() {
        return Err("MCP binary path must be absolute".to_owned());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("MCP binary path must not contain parent directory traversal".to_owned());
    }
    let raw_str = path
        .to_str()
        .ok_or_else(|| "MCP binary path must be valid UTF-8".to_owned())?;
    if raw_str
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_invisible_or_bidi(c))
    {
        return Err("MCP binary path contains invalid control or BiDi characters".to_owned());
    }
    let raw_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat binary '{}': {e}", path.display()))?;
    if raw_meta.file_type().is_symlink() || !raw_meta.file_type().is_file() {
        return Err(format!(
            "binary '{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|e| format!("cannot resolve binary '{}': {e}", path.display()))?;
    let path_str = canonical
        .to_str()
        .ok_or_else(|| "canonical MCP binary path must be valid UTF-8".to_owned())?;
    if path_str
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(
            "canonical MCP binary path contains invalid control or BiDi characters".to_owned(),
        );
    }
    let meta = fs::symlink_metadata(&canonical)
        .map_err(|e| format!("cannot stat binary '{}': {e}", canonical.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "binary '{}' must be a regular non-symlink file",
            canonical.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&canonical)
        .map_err(|e| format!("cannot open binary '{}': {e}", canonical.display()))?;
    let file_meta = file.metadata().map_err(|e| {
        format!(
            "cannot inspect opened binary '{}': {e}",
            canonical.display()
        )
    })?;
    if !file_meta.file_type().is_file() {
        return Err(format!(
            "opened binary '{}' is not a regular file",
            canonical.display()
        ));
    }
    if file_meta.len() > MAX_MCP_BINARY_BYTES {
        return Err(format!(
            "binary '{}' exceeds {MAX_MCP_BINARY_BYTES} byte cap",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (file_meta.dev(), file_meta.ino()) != (meta.dev(), meta.ino())
            || (file_meta.dev(), file_meta.ino()) != (raw_meta.dev(), raw_meta.ino())
        {
            return Err(format!(
                "binary '{}' changed between stat and open",
                canonical.display()
            ));
        }
        let mode = file_meta.permissions().mode();
        if mode & 0o002 != 0 {
            return Err(format!(
                "binary '{}' must not be world-writable",
                path.display()
            ));
        }
        if mode & 0o111 == 0 {
            return Err(format!("binary '{}' must be executable", path.display()));
        }
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_CHUNK_BYTES];
    let mut total_read = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("cannot read binary '{}': {e}", canonical.display()))?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_MCP_BINARY_BYTES {
            return Err(format!(
                "binary '{}' exceeds {MAX_MCP_BINARY_BYTES} byte cap",
                path.display()
            ));
        }
        hasher.update(&buf[..n]);
    }
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((path_str.to_owned(), hex))
}

fn ensure_private_state_dir(state_dir: &Path) -> Result<(), String> {
    validate_mcp_state_dir(state_dir)?;
    if state_dir.exists() {
        let meta = fs::symlink_metadata(state_dir)
            .map_err(|e| format!("cannot stat state_dir '{}': {e}", state_dir.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "state_dir '{}' must be a non-symlink directory",
                state_dir.display()
            ));
        }
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(state_dir)
        .map_err(|e| format!("cannot create state_dir '{}': {e}", state_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(state_dir, perms)
            .map_err(|e| format!("cannot chmod state_dir '{}': {e}", state_dir.display()))?;
    }
    Ok(())
}

fn load_entries(state_dir: &Path) -> Result<Vec<McpServerConfigEntry>, String> {
    validate_mcp_state_dir(state_dir)?;
    let path = state_dir.join(MCP_CONFIG_FILENAME);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot stat {MCP_CONFIG_FILENAME}: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "{MCP_CONFIG_FILENAME} must be a regular non-symlink file"
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| format!("open {MCP_CONFIG_FILENAME}: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("inspect {MCP_CONFIG_FILENAME}: {e}"))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("{MCP_CONFIG_FILENAME} must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "{MCP_CONFIG_FILENAME} changed between stat and open"
            ));
        }
    }
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_MCP_CONFIG_BYTES + 1).unwrap_or(u64::MAX);
    Read::by_ref(&mut file)
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {MCP_CONFIG_FILENAME}: {e}"))?;
    if buf.len() > MAX_MCP_CONFIG_BYTES {
        return Err(format!(
            "{MCP_CONFIG_FILENAME} exceeds {MAX_MCP_CONFIG_BYTES} byte cap"
        ));
    }
    let entries: Vec<McpServerConfigEntry> =
        serde_json::from_slice(&buf).map_err(|e| format!("invalid {MCP_CONFIG_FILENAME}: {e}"))?;
    Ok(entries)
}

fn write_entries_atomic(state_dir: &Path, entries: &[McpServerConfigEntry]) -> Result<(), String> {
    let payload = serde_json::to_vec_pretty(entries)
        .map_err(|e| format!("serialize {MCP_CONFIG_FILENAME}: {e}"))?;
    if payload.len() > MAX_MCP_CONFIG_BYTES {
        return Err(format!(
            "{MCP_CONFIG_FILENAME} exceeds {MAX_MCP_CONFIG_BYTES} byte cap"
        ));
    }
    let target = state_dir.join(MCP_CONFIG_FILENAME);
    if let Ok(m) = fs::symlink_metadata(&target)
        && (m.file_type().is_symlink() || !m.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite non-regular {MCP_CONFIG_FILENAME}"
        ));
    }
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = state_dir.join(format!(
        ".{MCP_CONFIG_FILENAME}.{}.{nanos}.{seq}.tmp",
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("open temp MCP config '{}': {e}", tmp.display()))?;
    file.write_all(&payload)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("write temp MCP config '{}': {e}", tmp.display())
        })?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("chmod temp MCP config '{}': {e}", tmp.display())
        })?;
    }
    fs::rename(&tmp, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("commit {MCP_CONFIG_FILENAME}: {e}")
    })
}

/// Dispatches `srx mcp` subcommands.
fn validate_app_control_path(path: &Path, label: &str) -> Result<String, String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.trim() != raw {
        return Err(format!("{label} must be a non-empty trimmed path"));
    }
    if raw.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("{label} contains control or invisible characters"));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("{label} must not contain parent traversal"));
    }
    Ok(raw.into_owned())
}

impl McpAction {
    /// Gives `srx-mcp remote` the `--mode` that `srx` took as its global flag.
    ///
    /// Without it, a `plan` call would run in `build`. The worker refuses a duplicate or unknown mode.
    pub(crate) fn with_global_mode(mut self, mode: Option<&str>) -> Self {
        if let (Self::Remote { args }, Some(mode)) = (&mut self, mode) {
            args.extend(["--mode".to_owned(), mode.to_owned()]);
        }
        self
    }
}

/// Builds the `srx-mcp listen` arguments and adds the daemon state directory if absent.
fn build_listen_args(user: Vec<String>, default_dir: &Path) -> Vec<String> {
    let mut args = vec!["listen".to_owned()];
    if !user.iter().any(|a| a == "--state-dir") {
        args.push("--state-dir".to_owned());
        args.push(default_dir.to_string_lossy().into_owned());
    }
    args.extend(user);
    args
}

/// Runs `srx-mcp` with `args`. On Unix it replaces this process, so a signal stops the worker.
fn exec_mcp_worker(args: Vec<String>) -> Result<ExitCode, String> {
    let bin = srx_sys::resolve_helper_bin("srx-mcp")
        .ok_or_else(|| "helper binary 'srx-mcp' not found next to srx".to_owned())?;
    let mut cmd = std::process::Command::new(&bin);
    for key in srx_sandbox_sys::PROVIDER_API_KEY_ENV {
        cmd.env_remove(key);
    }
    cmd.args(args);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(format!("failed to launch 'srx-mcp': {}", cmd.exec()))
    }
    #[cfg(not(unix))]
    {
        let status = cmd
            .status()
            .map_err(|e| format!("failed to launch 'srx-mcp': {e}"))?;
        Ok(status
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from))
    }
}

fn build_app_control_args(
    mode: &str,
    egress: &str,
    human_approved: bool,
    state_dir: Option<&Path>,
    repo_root: Option<&Path>,
) -> Result<Vec<String>, String> {
    if !matches!(mode, "plan" | "explore" | "build") {
        return Err("invalid --mode; expected plan, explore, or build".to_owned());
    }
    if !matches!(egress, "airgap" | "lan" | "internet") {
        return Err("invalid --egress; expected airgap, lan, or internet".to_owned());
    }
    let mut args = vec![
        "app-control".to_owned(),
        "--mode".to_owned(),
        mode.to_owned(),
        "--egress".to_owned(),
        egress.to_owned(),
    ];
    if human_approved {
        args.push("--human-approved".to_owned());
    }
    if let Some(dir) = state_dir {
        args.push("--state-dir".to_owned());
        args.push(validate_app_control_path(dir, "--state-dir")?);
    }
    if let Some(root) = repo_root {
        args.push("--repo-root".to_owned());
        args.push(validate_app_control_path(root, "--repo-root")?);
    }
    Ok(args)
}

pub fn cmd_mcp(action: McpAction) -> Result<ExitCode, String> {
    match action {
        McpAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: McpStatusResp = rpc_call_empty(&dir, SocketPlane::Client, CMD_MCP_STATUS)?;
            let mut lines = vec![format!(
                "srx mcp status: proto={} healthy={}/{} tools={}",
                resp.protocol_version, resp.healthy_count, resp.server_count, resp.total_tools
            )];
            for srv in &resp.servers {
                lines.push(format!(
                    "  - {} [{}] pinned={} binary={} tools={}",
                    srv.server_id, srv.lifecycle, srv.pinned, srv.binary_present, srv.tool_count
                ));
            }
            emit_json_or_text(&resp, json, &lines.join("\n"))?;
            Ok(ExitCode::SUCCESS)
        }
        McpAction::Probe {
            server,
            state_dir,
            json,
        } => {
            if let Some(id) = server.as_deref()
                && !is_valid_server_id(id)
            {
                return Err(format!("invalid MCP server_id '{id}'"));
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = McpProbeReq { server_id: server };
            let resp: McpProbeResp = rpc_call(&dir, SocketPlane::Client, CMD_MCP_PROBE, &req)?;
            let mut lines = vec![format!(
                "srx mcp probe: ok={} probed={} healthy={} tools={} elapsed_ms={} ({})",
                resp.ok,
                resp.probed_count,
                resp.healthy_count,
                resp.total_tools,
                resp.elapsed_ms,
                resp.summary
            )];
            for tool in &resp.tools {
                lines.push(format!(
                    "  - {}/{}: {}",
                    tool.server_id, tool.name, tool.description
                ));
            }
            emit_json_or_text(&resp, json, &lines.join("\n"))?;
            Ok(if resp.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        McpAction::Add {
            server_id,
            binary,
            args,
            env_allowlist,
            state_dir,
            json,
        } => {
            if !is_valid_server_id(&server_id) {
                return Err(format!("invalid MCP server_id '{server_id}'"));
            }
            for arg in &args {
                if arg.contains('\0') {
                    return Err("MCP server argument cannot contain NUL byte".to_owned());
                }
            }
            for key in &env_allowlist {
                validate_env_key(key)?;
            }
            let (binary_path, sha_hex) = hash_pinned_binary(&binary)?;
            let mut sha_bytes = [0u8; 32];
            for (idx, slot) in sha_bytes.iter_mut().enumerate() {
                let start = idx * 2;
                *slot = u8::from_str_radix(&sha_hex[start..start + 2], 16)
                    .map_err(|_| "internal SHA-256 hex encode failure".to_owned())?;
            }
            srx_kernel::mcp_wire::validate_launcher_spec(&srx_kernel::mcp_wire::McpServerSpec {
                server_id: server_id.clone(),
                binary_path: binary_path.clone(),
                expected_sha256: Some(srx_proto::ContentDigest(sha_bytes)),
                args: args.clone(),
                env_allowlist: env_allowlist.clone(),
            })
            .map_err(|e| format!("{e}. Use a pinned native binary or Streamable HTTP URL instead of an interpreter wrapper."))?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            ensure_private_state_dir(&dir)?;
            let mut entries = load_entries(&dir)?;
            let entry = McpServerConfigEntry {
                server_id: server_id.clone(),
                binary_path: binary_path.clone(),
                args,
                env_allowlist,
                expected_sha256_hex: Some(sha_hex.clone()),
            };
            if let Some(slot) = entries.iter_mut().find(|e| e.server_id == server_id) {
                *slot = entry.clone();
            } else {
                if entries.len() >= MAX_MCP_SERVERS {
                    return Err(format!(
                        "{MCP_CONFIG_FILENAME} exceeds {MAX_MCP_SERVERS} server cap"
                    ));
                }
                entries.push(entry.clone());
            }
            write_entries_atomic(&dir, &entries)?;
            let short_sha = &sha_hex[..12];
            let human = format!(
                "srx mcp add: server={server_id} pinned=true sha256={short_sha}... path={binary_path}"
            );
            emit_json_or_text(&entry, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        McpAction::Remove {
            server_id,
            state_dir,
            json,
        } => {
            if !is_valid_server_id(&server_id) {
                return Err(format!("invalid MCP server_id '{server_id}'"));
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let mut entries = load_entries(&dir)?;
            let before = entries.len();
            entries.retain(|e| e.server_id != server_id);
            if entries.len() == before {
                return Err(format!(
                    "MCP server '{server_id}' not found in {MCP_CONFIG_FILENAME}"
                ));
            }
            write_entries_atomic(&dir, &entries)?;
            let payload = serde_json::json!({
                "server_id": server_id,
                "removed": true,
                "remaining": entries.len(),
            });
            let human = format!(
                "srx mcp remove: server={server_id} removed=true remaining={}",
                entries.len()
            );
            print_or_json(&payload, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        McpAction::Grant {
            session_id,
            server_id,
            tool_name,
            max_risk,
            ttl_secs,
            state_dir,
            json,
        } => {
            if !is_valid_server_id(&session_id) {
                return Err(format!("invalid MCP session_id '{session_id}'"));
            }
            if !is_valid_server_id(&server_id) {
                return Err(format!("invalid MCP server_id '{server_id}'"));
            }
            if !is_valid_tool_name(&tool_name) {
                return Err(format!("invalid MCP tool_name '{tool_name}'"));
            }
            if let Some(ttl) = ttl_secs
                && (ttl == 0 || ttl > 86_400)
            {
                return Err("ttl_secs must be in 1..=86400".to_owned());
            }
            let max_risk = max_risk.as_deref().map(parse_action_risk).transpose()?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = McpGrantReq {
                session_id,
                server_id,
                tool_name,
                max_risk,
                ttl_secs,
            };
            let resp: McpGrantDto = rpc_call(&dir, SocketPlane::Client, CMD_MCP_GRANT, &req)?;
            let short_fp = if resp.tool_fingerprint_hex.len() >= 12 {
                &resp.tool_fingerprint_hex[..12]
            } else {
                resp.tool_fingerprint_hex.as_str()
            };
            let human = format!(
                "srx mcp grant: session={} tool={}/{} max_risk={:?} fp={short_fp}... expires_ns={}",
                resp.session_id, resp.server_id, resp.tool_name, resp.max_risk, resp.expires_ns
            );
            emit_json_or_text(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        McpAction::Revoke {
            session_id,
            server,
            tool,
            state_dir,
            json,
        } => {
            if !is_valid_server_id(&session_id) {
                return Err(format!("invalid MCP session_id '{session_id}'"));
            }
            if let Some(id) = server.as_deref()
                && !is_valid_server_id(id)
            {
                return Err(format!("invalid MCP server_id '{id}'"));
            }
            if let Some(name) = tool.as_deref()
                && !is_valid_tool_name(name)
            {
                return Err(format!("invalid MCP tool_name '{name}'"));
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = McpRevokeReq {
                session_id,
                server_id: server,
                tool_name: tool,
            };
            let resp: McpRevokeResp = rpc_call(&dir, SocketPlane::Client, CMD_MCP_REVOKE, &req)?;
            let human = format!(
                "srx mcp revoke: revoked={} remaining={}",
                resp.revoked_count, resp.remaining_grants
            );
            emit_json_or_text(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        McpAction::Grants {
            session,
            server,
            state_dir,
            json,
        } => {
            if let Some(id) = session.as_deref()
                && !is_valid_server_id(id)
            {
                return Err(format!("invalid MCP session_id '{id}'"));
            }
            if let Some(id) = server.as_deref()
                && !is_valid_server_id(id)
            {
                return Err(format!("invalid MCP server_id '{id}'"));
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = McpGrantsListReq {
                session_id: session,
                server_id: server,
            };
            let resp: McpGrantsListResp =
                rpc_call(&dir, SocketPlane::Client, CMD_MCP_GRANTS_LIST, &req)?;
            let mut lines = vec![format!("srx mcp grants: count={}", resp.grants.len())];
            for g in &resp.grants {
                lines.push(format!(
                    "  - session={} tool={}/{} max_risk={:?}",
                    g.session_id, g.server_id, g.tool_name, g.max_risk
                ));
            }
            emit_json_or_text(&resp, json, &lines.join("\n"))?;
            Ok(ExitCode::SUCCESS)
        }
        McpAction::Call {
            session_id,
            server_id,
            tool_name,
            args,
            mode,
            risk,
            tainted,
            human_approved,
            expected_schema_digest,
            state_dir,
            json,
        } => {
            if !is_valid_server_id(&session_id) {
                return Err(format!("invalid MCP session_id '{session_id}'"));
            }
            if !is_valid_server_id(&server_id) {
                return Err(format!("invalid MCP server_id '{server_id}'"));
            }
            if !is_valid_tool_name(&tool_name) {
                return Err(format!("invalid MCP tool_name '{tool_name}'"));
            }
            let expected_schema_digest_hex = match expected_schema_digest {
                Some(raw) => {
                    if !is_valid_sha256_hex(&raw) {
                        return Err(
                            "expected_schema_digest must be 64 ASCII hex characters".to_owned()
                        );
                    }
                    Some(raw.trim().to_ascii_lowercase())
                }
                None => None,
            };
            let action_risk = risk.as_deref().map(parse_action_risk).transpose()?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = McpCallReq {
                session_id,
                server_id,
                tool_name,
                arguments_json: Some(args),
                agent_mode: mode,
                action_risk,
                tainted_by_untrusted_read: tainted,
                action_consumes_tainted_input: tainted,
                human_approved,
                expected_schema_digest_hex,
            };
            let resp: McpCallResp = rpc_call(&dir, SocketPlane::Client, CMD_MCP_CALL, &req)?;
            let human = format!(
                "srx mcp call: ok={} tool={}/{} verdict={} redacted={} elapsed_ms={}\n{}",
                resp.ok,
                resp.server_id,
                resp.tool_name,
                resp.policy_verdict,
                resp.redacted_secrets,
                resp.elapsed_ms,
                resp.result_json
            );
            emit_json_or_text(&resp, json, &human)?;
            Ok(if resp.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        McpAction::ServePtc {
            caller_id,
            state_dir,
            workspace,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let ws = workspace.unwrap_or_else(|| PathBuf::from("."));
            validate_ptc_dir_path(&dir, "state_dir")?;
            validate_ptc_dir_path(&ws, "workspace")?;
            let ptc_cfg = resolve_layered_ptc_config(&dir, &ws, false);
            let session_id = srx_proto::SessionId(*uuid::Uuid::now_v7().as_bytes());
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let dir_for_search = dir.clone();
            let dir_for_run = dir;
            serve_ptc_streams(
                stdin.lock(),
                stdout.lock(),
                &ptc_cfg,
                &caller_id,
                session_id,
                move |query| {
                    #[cfg(unix)]
                    {
                        let req = srx_proto::ptc::McpSearchReq {
                            session_id,
                            query: query.to_owned(),
                            max_results: 16,
                        };
                        let body = postcard::to_allocvec(&req).map_err(|e| e.to_string())?;
                        let raw = crate::client::rpc_call_postcard_raw(
                            &dir_for_search,
                            SocketPlane::Worker,
                            srx_proto::ptc::CMD_MCP_SEARCH,
                            body,
                        )
                        .map_err(|e| e.to_string())?;
                        let (rep, rest): (srx_proto::ptc::McpSearchRep, &[u8]) =
                            postcard::take_from_bytes(&raw).map_err(|e| e.to_string())?;
                        if !rest.is_empty() {
                            return Err("trailing bytes in CMD_MCP_SEARCH reply".to_owned());
                        }
                        serde_json::to_value(&rep).map_err(|e| e.to_string())
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = (query, &dir_for_search);
                        Err("serve-ptc requires Unix local RPC".to_owned())
                    }
                },
                move |ptc_req| {
                    #[cfg(unix)]
                    {
                        let body = postcard::to_allocvec(&ptc_req).map_err(|e| e.to_string())?;
                        let raw = crate::client::rpc_call_postcard_raw(
                            &dir_for_run,
                            SocketPlane::Worker,
                            srx_proto::ptc::CMD_PTC_RUN,
                            body,
                        )
                        .map_err(|e| e.to_string())?;
                        let (rep, rest): (srx_proto::ptc::PtcRunRep, &[u8]) =
                            postcard::take_from_bytes(&raw).map_err(|e| e.to_string())?;
                        if !rest.is_empty() {
                            return Err("trailing bytes in CMD_PTC_RUN reply".to_owned());
                        }
                        serde_json::to_value(&rep).map_err(|e| e.to_string())
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = (ptc_req, &dir_for_run);
                        Err("serve-ptc requires Unix local RPC".to_owned())
                    }
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        McpAction::AppControl {
            mode,
            egress,
            human_approved,
            state_dir,
            repo_root,
        } => {
            let args = build_app_control_args(
                &mode,
                &egress,
                human_approved,
                state_dir.as_deref(),
                repo_root.as_deref(),
            )?;
            let bin = srx_sys::resolve_helper_bin("srx-mcp")
                .ok_or_else(|| "helper binary 'srx-mcp' not found next to srx".to_owned())?;
            let mut cmd = std::process::Command::new(&bin);
            for key in srx_sandbox_sys::PROVIDER_API_KEY_ENV {
                cmd.env_remove(key);
            }
            let status = cmd
                .args(&args)
                .status()
                .map_err(|e| format!("failed to launch 'srx-mcp': {e}"))?;
            if status.success() {
                return Ok(ExitCode::SUCCESS);
            }
            let code = status
                .code()
                .and_then(|c| u8::try_from(c).ok())
                .unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        McpAction::Listen { args } => {
            exec_mcp_worker(build_listen_args(args, &default_state_dir()))
        }
        McpAction::Remote { args } => {
            exec_mcp_worker(std::iter::once("remote".to_owned()).chain(args).collect())
        }
        McpAction::Serve {
            caller_id,
            enable,
            allow_mutations,
            state_dir,
            workspace,
        } => {
            if !is_valid_ptc_caller_id(&caller_id) {
                return Err(format!(
                    "invalid caller_id: must be 1..={MAX_PTC_CALLER_ID_BYTES} printable unpadded chars"
                ));
            }
            let _dir = state_dir.unwrap_or_else(default_state_dir);
            let ws = match workspace {
                Some(p) => p,
                None => std::env::current_dir().map_err(|e| e.to_string())?,
            };
            validate_ptc_dir_path(&ws, "workspace")?;
            let canonical_ws = fs::canonicalize(&ws).unwrap_or_else(|_| ws.clone());
            let cfg = McpStdioServerConfig {
                enabled: enable,
                allow_mutations,
                caller_id,
                workspace_root: canonical_ws.clone(),
            };
            let tools = vec![McpServedTool {
                name: "workspace_info".to_owned(),
                description: "Return bounded read-only metadata for the active Sharbh workspace."
                    .to_owned(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                read_only: true,
            }];
            let resources = vec![McpServedResource {
                uri: "sharbh://workspace/status".to_owned(),
                name: "workspace_status".to_owned(),
                description: "Read-only Sharbh workspace root and version status.".to_owned(),
                mime_type: "application/json".to_owned(),
            }];
            let templates = vec![McpServedResourceTemplate {
                uri_template: "sharbh://workspace/file/{path}".to_owned(),
                name: "workspace_file".to_owned(),
                description: "Read a confined regular UTF-8 file relative to the workspace root."
                    .to_owned(),
                mime_type: "text/plain".to_owned(),
            }];
            let prompts = vec![McpServedPrompt {
                name: "sharbh_review".to_owned(),
                description: "Draft a concise code review prompt scoped to a workspace target."
                    .to_owned(),
                arguments: vec![serde_json::json!({
                    "name": "target",
                    "description": "Relative path or symbol to review",
                    "required": true
                })],
            }];
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let ws_for_tool = canonical_ws.clone();
            let ws_for_read = canonical_ws;
            serve_mcp_stdio_streams(
                stdin.lock(),
                stdout.lock(),
                &cfg,
                &tools,
                &resources,
                &templates,
                &prompts,
                move |name, _args| match name {
                    "workspace_info" => Ok(serde_json::json!({
                        "content": [{
                            "type": "text",
                            "text": format!("workspace={}", ws_for_tool.display())
                        }],
                        "structuredContent": {
                            "workspace": ws_for_tool.to_string_lossy(),
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "isError": false
                    })),
                    other => Err(format!("unknown tool '{other}'")),
                },
                move |uri| {
                    if uri == "sharbh://workspace/status" {
                        return Ok(serde_json::json!({
                            "contents": [{
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": serde_json::json!({
                                    "workspace": ws_for_read.to_string_lossy(),
                                    "version": env!("CARGO_PKG_VERSION"),
                                }).to_string()
                            }]
                        }));
                    }
                    let Some(rel) = uri.strip_prefix("sharbh://workspace/file/") else {
                        return Err(format!("unknown resource URI '{uri}'"));
                    };
                    let bytes = read_confined_workspace_file(&ws_for_read, rel)?;
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    Ok(serde_json::json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "text/plain",
                            "text": text
                        }]
                    }))
                },
                |name, args| match name {
                    "sharbh_review" => {
                        let target = args
                            .get("target")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(".");
                        if target.is_empty()
                            || target.len() > 256
                            || target.chars().any(srx_proto::is_invisible_or_control)
                        {
                            return Err("invalid sharbh_review target argument".to_owned());
                        }
                        Ok(serde_json::json!({
                            "description": "Sharbh focused review prompt",
                            "messages": [{
                                "role": "user",
                                "content": {
                                    "type": "text",
                                    "text": format!("Review `{target}` for correctness, security, and minimal diff.")
                                }
                            }]
                        }))
                    }
                    other => Err(format!("unknown prompt '{other}'")),
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

const MAX_PTC_CALLER_ID_BYTES: usize = 128;
const MAX_PTC_CONFIG_TOML_BYTES: u64 = 64 * 1024;
const JSONRPC_ERR_INBOUND_PTC_DISABLED: i32 = -32001;
/// JSON-RPC error returned when inbound `srx mcp serve` is not explicitly enabled.
pub const JSONRPC_ERR_INBOUND_MCP_DISABLED: i32 = -32001;
/// JSON-RPC error returned when an inbound MCP operation is denied by policy.
pub const JSONRPC_ERR_MCP_POLICY_DENIED: i32 = -32003;
const MAX_MCP_RESOURCE_URI_BYTES: usize = 1024;
const MAX_MCP_RESOURCE_FILE_BYTES: u64 = 256 * 1024;

/// Configuration for [`serve_mcp_stdio_streams`].
#[derive(Clone, Debug)]
pub struct McpStdioServerConfig {
    pub enabled: bool,
    pub allow_mutations: bool,
    pub caller_id: String,
    pub workspace_root: PathBuf,
}

/// Tool definition exposed by [`serve_mcp_stdio_streams`].
#[derive(Clone, Debug)]
pub struct McpServedTool {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
    pub read_only: bool,
}

/// Static resource entry exposed by [`serve_mcp_stdio_streams`].
#[derive(Clone, Debug)]
pub struct McpServedResource {
    pub uri: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
}

/// Resource URI template entry exposed by [`serve_mcp_stdio_streams`].
#[derive(Clone, Debug)]
pub struct McpServedResourceTemplate {
    pub uri_template: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
}

/// Prompt entry exposed by [`serve_mcp_stdio_streams`].
#[derive(Clone, Debug)]
pub struct McpServedPrompt {
    pub name: String,
    pub description: String,
    pub arguments: Vec<serde_json::Value>,
}

fn validate_mcp_resource_uri(uri: &str) -> Result<(), String> {
    if uri.is_empty()
        || uri.trim() != uri
        || uri.len() > MAX_MCP_RESOURCE_URI_BYTES
        || uri.contains('\\')
        || uri.contains("..")
        || uri.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("invalid resource URI".to_owned());
    }
    Ok(())
}

fn read_confined_workspace_file(workspace_root: &Path, rel: &str) -> Result<Vec<u8>, String> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("invalid workspace file path".to_owned());
    }
    let rel_path = Path::new(rel);
    if rel_path.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    }) {
        return Err("workspace file path must remain relative without '..'".to_owned());
    }
    let joined = workspace_root.join(rel_path);
    let meta = fs::symlink_metadata(&joined).map_err(|e| format!("cannot stat resource: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("resource must be a regular non-symlink file".to_owned());
    }
    let canonical_root =
        fs::canonicalize(workspace_root).map_err(|e| format!("cannot resolve workspace: {e}"))?;
    let canonical_file =
        fs::canonicalize(&joined).map_err(|e| format!("cannot resolve resource: {e}"))?;
    if !canonical_file.starts_with(&canonical_root) {
        return Err("resource escapes workspace root".to_owned());
    }
    srx_sys::read_regular_file_capped(
        &canonical_file,
        MAX_MCP_RESOURCE_FILE_BYTES,
        "mcp resource file",
    )
    .map_err(|e| format!("failed reading resource: {e}"))
}

fn scrub_mcp_server_json(value: &mut serde_json::Value) {
    use srx_policy::SecretMatcher;
    let matcher = srx_policy::LinearSecretMatcher::new();
    let mut stack: Vec<(&mut serde_json::Value, usize)> = vec![(value, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > srx_kernel::mcp_wire::MAX_JSON_NESTING_DEPTH {
            *node = serde_json::Value::String("[REDACTED_SECRET]".to_owned());
            continue;
        }
        match node {
            serde_json::Value::String(s) => {
                let (clean, hits) = matcher.redact(s);
                if hits > 0 {
                    *s = clean;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            serde_json::Value::Object(map) => {
                let needs_rebuild = map.keys().any(|k| matcher.redact(k).1 > 0);
                if needs_rebuild {
                    let old = std::mem::take(map);
                    for (k, v) in old {
                        let (clean_key, _) = matcher.redact(&k);
                        map.insert(clean_key, v);
                    }
                }
                for val in map.values_mut() {
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }
}

/// Serves full inbound MCP `2025-11-25` (`tools`, `resources`, `prompts`) over NDJSON streams.
///
/// Fails closed with JSON-RPC error `-32001` when `cfg.enabled` is false and blocks non-read-only
/// tools with `-32003` when `cfg.allow_mutations` is false.
#[allow(clippy::too_many_arguments)]
pub fn serve_mcp_stdio_streams<R, W, FCall, FRead, FPrompt>(
    mut reader: R,
    mut writer: W,
    cfg: &McpStdioServerConfig,
    tools: &[McpServedTool],
    resources: &[McpServedResource],
    templates: &[McpServedResourceTemplate],
    prompts: &[McpServedPrompt],
    call_fn: FCall,
    read_fn: FRead,
    prompt_fn: FPrompt,
) -> Result<(), String>
where
    R: BufRead,
    W: Write,
    FCall:
        Fn(&str, &serde_json::Map<String, serde_json::Value>) -> Result<serde_json::Value, String>,
    FRead: Fn(&str) -> Result<serde_json::Value, String>,
    FPrompt:
        Fn(&str, &serde_json::Map<String, serde_json::Value>) -> Result<serde_json::Value, String>,
{
    if !is_valid_ptc_caller_id(&cfg.caller_id) {
        return Err("invalid serve caller_id".to_owned());
    }
    if cfg.workspace_root.as_os_str().is_empty() {
        return Err("invalid serve workspace_root".to_owned());
    }
    while let Some(frame) =
        read_bounded_line(&mut reader, srx_kernel::mcp_wire::MAX_JSONRPC_FRAME_BYTES)?
    {
        let raw = match frame {
            BoundedLine::Oversized => {
                let err = srx_kernel::mcp_wire::JsonRpcResponse::err(
                    0,
                    -32600,
                    "JSON-RPC frame exceeds cap",
                );
                write_jsonrpc_line(&mut writer, None, &err)?;
                continue;
            }
            BoundedLine::Ok(bytes) => bytes,
        };
        if raw.is_empty() {
            continue;
        }
        if raw.contains(&0) {
            let err =
                srx_kernel::mcp_wire::JsonRpcResponse::err(0, -32600, "JSON-RPC frame has NUL");
            write_jsonrpc_line(&mut writer, None, &err)?;
            continue;
        }
        if srx_kernel::mcp_wire::precheck_json_depth(
            &raw,
            srx_kernel::mcp_wire::MAX_JSON_NESTING_DEPTH,
        )
        .is_err()
        {
            let err =
                srx_kernel::mcp_wire::JsonRpcResponse::err(0, -32600, "JSON-RPC nesting too deep");
            write_jsonrpc_line(&mut writer, None, &err)?;
            continue;
        }
        let val: serde_json::Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                let err = srx_kernel::mcp_wire::JsonRpcResponse::err(0, -32700, "invalid JSON");
                write_jsonrpc_line(&mut writer, None, &err)?;
                continue;
            }
        };
        if srx_kernel::mcp_wire::check_json_depth(
            &val,
            srx_kernel::mcp_wire::MAX_JSON_NESTING_DEPTH,
        )
        .is_err()
        {
            let err =
                srx_kernel::mcp_wire::JsonRpcResponse::err(0, -32600, "JSON-RPC nesting too deep");
            write_jsonrpc_line(&mut writer, None, &err)?;
            continue;
        }
        if !val.is_object() {
            let err = srx_kernel::mcp_wire::JsonRpcResponse::err(
                0,
                -32600,
                "JSON-RPC payload must be object",
            );
            write_jsonrpc_line(&mut writer, None, &err)?;
            continue;
        }
        let request_id = srx_kernel::mcp_wire::jsonrpc_request_id(&val);
        let id = request_id.and_then(serde_json::Value::as_u64).unwrap_or(0);
        if val.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
            let err = srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32600, "jsonrpc must be 2.0");
            write_jsonrpc_line(&mut writer, request_id, &err)?;
            continue;
        }
        let method = val
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let resp = match method {
            // JSON-RPC 2.0: a server MUST NOT reply to a notification.
            m if m.starts_with("notifications/") => continue,
            "initialize" => {
                let requested = val
                    .get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(srx_kernel::mcp_wire::MCP_PROTOCOL_VERSION_LATEST);
                let negotiated = srx_kernel::mcp_wire::negotiate_mcp_protocol_version(requested)
                    .unwrap_or(srx_kernel::mcp_wire::MCP_PROTOCOL_VERSION_LATEST);
                srx_kernel::mcp_wire::JsonRpcResponse::ok(
                    id,
                    serde_json::json!({
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": { "listChanged": false },
                            "resources": { "subscribe": false, "listChanged": false },
                            "prompts": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "sharbh-mcp",
                            "version": env!("CARGO_PKG_VERSION"),
                            "callerId": cfg.caller_id.trim(),
                            "trustRank": "UntrustedExternal"
                        }
                    }),
                )
            }
            "ping" => srx_kernel::mcp_wire::JsonRpcResponse::ok(id, serde_json::json!({})),
            "tools/list"
            | "tools/call"
            | "resources/list"
            | "resources/templates/list"
            | "resources/read"
            | "prompts/list"
            | "prompts/get"
                if !cfg.enabled =>
            {
                srx_kernel::mcp_wire::JsonRpcResponse::err(
                    id,
                    JSONRPC_ERR_INBOUND_MCP_DISABLED,
                    "inbound MCP server disabled; pass --enable",
                )
            }
            "tools/list" => {
                let list: Vec<serde_json::Value> = tools
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": t.input_schema,
                            "annotations": {
                                "readOnlyHint": t.read_only,
                                "destructiveHint": !t.read_only,
                            }
                        })
                    })
                    .collect();
                srx_kernel::mcp_wire::JsonRpcResponse::ok(id, serde_json::json!({ "tools": list }))
            }
            "tools/call" => {
                let Some(params) = val.get("params").and_then(serde_json::Value::as_object) else {
                    write_jsonrpc_line(
                        &mut writer,
                        request_id,
                        &srx_kernel::mcp_wire::JsonRpcResponse::err(
                            id,
                            -32602,
                            "tools/call requires object params",
                        ),
                    )?;
                    continue;
                };
                let tool_name = params
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !is_valid_tool_name(tool_name) {
                    write_jsonrpc_line(
                        &mut writer,
                        request_id,
                        &srx_kernel::mcp_wire::JsonRpcResponse::err(
                            id,
                            -32602,
                            "invalid tool name",
                        ),
                    )?;
                    continue;
                }
                let empty_args = serde_json::Map::new();
                let args = match params.get("arguments") {
                    None => &empty_args,
                    Some(v) => match v.as_object() {
                        Some(map) => map,
                        None => {
                            write_jsonrpc_line(
                                &mut writer,
                                request_id,
                                &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                    id,
                                    -32602,
                                    "tools/call arguments must be an object",
                                ),
                            )?;
                            continue;
                        }
                    },
                };
                let Some(spec) = tools.iter().find(|t| t.name == tool_name) else {
                    write_jsonrpc_line(
                        &mut writer,
                        request_id,
                        &srx_kernel::mcp_wire::JsonRpcResponse::err(
                            id,
                            -32601,
                            format!("unknown tool '{tool_name}'"),
                        ),
                    )?;
                    continue;
                };
                if !spec.read_only && !cfg.allow_mutations {
                    srx_kernel::mcp_wire::JsonRpcResponse::err(
                        id,
                        JSONRPC_ERR_MCP_POLICY_DENIED,
                        "mutating tool denied; pass --allow-mutations",
                    )
                } else {
                    match call_fn(tool_name, args) {
                        Ok(mut v) => {
                            scrub_mcp_server_json(&mut v);
                            srx_kernel::mcp_wire::JsonRpcResponse::ok(id, v)
                        }
                        Err(e) => srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32002, e),
                    }
                }
            }
            "resources/list" => {
                let list: Vec<serde_json::Value> = resources
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "uri": r.uri,
                            "name": r.name,
                            "description": r.description,
                            "mimeType": r.mime_type,
                        })
                    })
                    .collect();
                srx_kernel::mcp_wire::JsonRpcResponse::ok(
                    id,
                    serde_json::json!({ "resources": list }),
                )
            }
            "resources/templates/list" => {
                let list: Vec<serde_json::Value> = templates
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "uriTemplate": t.uri_template,
                            "name": t.name,
                            "description": t.description,
                            "mimeType": t.mime_type,
                        })
                    })
                    .collect();
                srx_kernel::mcp_wire::JsonRpcResponse::ok(
                    id,
                    serde_json::json!({ "resourceTemplates": list }),
                )
            }
            "resources/read" => {
                let uri = val
                    .get("params")
                    .and_then(|p| p.get("uri"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if let Err(reason) = validate_mcp_resource_uri(uri) {
                    srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32602, reason)
                } else {
                    match read_fn(uri) {
                        Ok(mut v) => {
                            scrub_mcp_server_json(&mut v);
                            srx_kernel::mcp_wire::JsonRpcResponse::ok(id, v)
                        }
                        Err(e) => srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32002, e),
                    }
                }
            }
            "prompts/list" => {
                let list: Vec<serde_json::Value> = prompts
                    .iter()
                    .map(|p| {
                        serde_json::json!({
                            "name": p.name,
                            "description": p.description,
                            "arguments": p.arguments,
                        })
                    })
                    .collect();
                srx_kernel::mcp_wire::JsonRpcResponse::ok(
                    id,
                    serde_json::json!({ "prompts": list }),
                )
            }
            "prompts/get" => {
                let Some(params) = val.get("params").and_then(serde_json::Value::as_object) else {
                    write_jsonrpc_line(
                        &mut writer,
                        request_id,
                        &srx_kernel::mcp_wire::JsonRpcResponse::err(
                            id,
                            -32602,
                            "prompts/get requires object params",
                        ),
                    )?;
                    continue;
                };
                let name = params
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !is_valid_tool_name(name) {
                    write_jsonrpc_line(
                        &mut writer,
                        request_id,
                        &srx_kernel::mcp_wire::JsonRpcResponse::err(
                            id,
                            -32602,
                            "invalid prompt name",
                        ),
                    )?;
                    continue;
                }
                let empty_args = serde_json::Map::new();
                let args = params
                    .get("arguments")
                    .and_then(serde_json::Value::as_object)
                    .unwrap_or(&empty_args);
                match prompt_fn(name, args) {
                    Ok(mut v) => {
                        scrub_mcp_server_json(&mut v);
                        srx_kernel::mcp_wire::JsonRpcResponse::ok(id, v)
                    }
                    Err(e) => srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32002, e),
                }
            }
            _ => srx_kernel::mcp_wire::JsonRpcResponse::err(
                id,
                -32601,
                format!("method not found: {method}"),
            ),
        };
        write_jsonrpc_line(&mut writer, request_id, &resp)?;
    }
    Ok(())
}

enum BoundedLine {
    Ok(Vec<u8>),
    Oversized,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<BoundedLine>, String> {
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let avail = reader.fill_buf().map_err(|e| e.to_string())?;
        if avail.is_empty() {
            if buf.is_empty() && !oversized {
                return Ok(None);
            }
            return Ok(Some(if oversized {
                BoundedLine::Oversized
            } else {
                BoundedLine::Ok(buf)
            }));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if !oversized {
                let slice = &avail[..pos];
                let remaining = cap.saturating_sub(buf.len());
                if slice.len() > remaining {
                    oversized = true;
                } else {
                    buf.extend_from_slice(slice);
                }
            }
            reader.consume(pos + 1);
            if !oversized && buf.len() > max_bytes {
                oversized = true;
            }
            if !oversized && buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(if oversized {
                BoundedLine::Oversized
            } else {
                BoundedLine::Ok(buf)
            }));
        }
        let len = avail.len();
        if !oversized {
            let remaining = cap.saturating_sub(buf.len());
            if len > remaining {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(len);
    }
}

fn is_valid_ptc_caller_id(id: &str) -> bool {
    !id.is_empty()
        && id == id.trim()
        && id.len() <= MAX_PTC_CALLER_ID_BYTES
        && !id
            .chars()
            .any(|c| c == '\0' || c.is_control() || srx_policy::is_invisible_format(c))
}

fn validate_ptc_dir_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || path
            .to_string_lossy()
            .chars()
            .any(crate::audit::is_unsafe_path_char)
    {
        return Err(format!(
            "invalid {label} path: empty, contains '..', or contains unsafe chars"
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => Err(format!(
            "invalid {label} path: must be a regular non-symlink directory"
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot inspect {label} path: {err}")),
    }
}

fn read_ptc_config_toml_capped(path: &Path, max_bytes: u64) -> Option<String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let pmeta = fs::symlink_metadata(parent).ok()?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return None;
        }
    }
    let bytes = srx_sys::read_regular_file_capped(path, max_bytes, "ptc config").ok()?;
    String::from_utf8(bytes).ok()
}

fn extract_ptc_section_json(raw: Option<String>) -> Option<String> {
    let txt = raw?;
    let val: toml::Value = toml::from_str(&txt).ok()?;
    let ptc = val.get("ptc")?;
    serde_json::to_string(ptc).ok()
}

fn resolve_layered_ptc_config(
    state_dir: &Path,
    workspace: &Path,
    repo_trusted: bool,
) -> srx_kernel::PtcConfig {
    let user_json = extract_ptc_section_json(read_ptc_config_toml_capped(
        &state_dir.join("config.toml"),
        MAX_PTC_CONFIG_TOML_BYTES,
    ));
    let repo_json = if repo_trusted && validate_ptc_dir_path(workspace, "workspace").is_ok() {
        extract_ptc_section_json(read_ptc_config_toml_capped(
            &workspace.join(".srx").join("config.toml"),
            MAX_PTC_CONFIG_TOML_BYTES,
        ))
    } else {
        None
    };
    srx_kernel::DefaultConfigResolver::resolve_ptc_config(
        user_json.as_deref(),
        repo_json.as_deref(),
        repo_trusted,
        None,
        None,
    )
    .unwrap_or_default()
}

/// Writes `resp` with the ID of the request, which can be a string.
fn write_jsonrpc_line<W: Write>(
    writer: &mut W,
    request_id: Option<&serde_json::Value>,
    resp: &srx_kernel::mcp_wire::JsonRpcResponse,
) -> Result<(), String> {
    let line = resp.encode_reply(request_id).map_err(|e| e.to_string())?;
    writer
        .write_all(&line)
        .and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush())
        .map_err(|e| e.to_string())
}

/// Serves opt-in inbound BYO MCP (`search_tools`, `execute_code`) over NDJSON streams.
///
/// Fails closed with JSON-RPC error `-32001` when `cfg.inbound_mcp_enabled` is false.
pub fn serve_ptc_streams<R, W, FSearch, FRun>(
    mut reader: R,
    mut writer: W,
    cfg: &srx_kernel::PtcConfig,
    caller_id: &str,
    session_id: srx_proto::SessionId,
    search_fn: FSearch,
    run_fn: FRun,
) -> Result<(), String>
where
    R: BufRead,
    W: Write,
    FSearch: Fn(&str) -> Result<serde_json::Value, String>,
    FRun: Fn(srx_proto::ptc::PtcRunReq) -> Result<serde_json::Value, String>,
{
    if !is_valid_ptc_caller_id(caller_id) {
        return Err("invalid serve-ptc caller_id".to_owned());
    }
    let mut exec_counter = 1u64;
    while let Some(frame) =
        read_bounded_line(&mut reader, srx_kernel::mcp_wire::MAX_JSONRPC_FRAME_BYTES)?
    {
        let raw = match frame {
            BoundedLine::Oversized => {
                let err = srx_kernel::mcp_wire::JsonRpcResponse::err(
                    0,
                    -32600,
                    "JSON-RPC frame exceeds cap",
                );
                write_jsonrpc_line(&mut writer, None, &err)?;
                continue;
            }
            BoundedLine::Ok(bytes) => bytes,
        };
        let line = match std::str::from_utf8(&raw) {
            Ok(s) => s,
            Err(_) => {
                let err = srx_kernel::mcp_wire::JsonRpcResponse::err(
                    0,
                    -32700,
                    "invalid JSON-RPC payload",
                );
                write_jsonrpc_line(&mut writer, None, &err)?;
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = srx_kernel::mcp_wire::JsonRpcResponse::err(
                    0,
                    -32700,
                    "invalid JSON-RPC payload",
                );
                write_jsonrpc_line(&mut writer, None, &err)?;
                continue;
            }
        };
        if srx_kernel::mcp_wire::check_json_depth(
            &val,
            srx_kernel::mcp_wire::MAX_JSON_NESTING_DEPTH,
        )
        .is_err()
        {
            let err =
                srx_kernel::mcp_wire::JsonRpcResponse::err(0, -32600, "JSON-RPC nesting too deep");
            write_jsonrpc_line(&mut writer, None, &err)?;
            continue;
        }
        if !val.is_object() {
            let err = srx_kernel::mcp_wire::JsonRpcResponse::err(
                0,
                -32600,
                "JSON-RPC payload must be object",
            );
            write_jsonrpc_line(&mut writer, None, &err)?;
            continue;
        }
        let request_id = srx_kernel::mcp_wire::jsonrpc_request_id(&val);
        let id = request_id.and_then(serde_json::Value::as_u64).unwrap_or(0);
        let method = val
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if val.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
            let err = srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32600, "jsonrpc must be 2.0");
            write_jsonrpc_line(&mut writer, request_id, &err)?;
            continue;
        }
        let resp = match method {
            // JSON-RPC 2.0: a server MUST NOT reply to a notification.
            m if m.starts_with("notifications/") => continue,
            "initialize" => srx_kernel::mcp_wire::JsonRpcResponse::ok(
                id,
                serde_json::json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "sharbh-ptc-mcp",
                        "version": env!("CARGO_PKG_VERSION"),
                        "callerId": caller_id.trim(),
                        "trustRank": "UntrustedExternal"
                    }
                }),
            ),
            "ping" => srx_kernel::mcp_wire::JsonRpcResponse::ok(id, serde_json::json!({})),
            "tools/list" => {
                if !cfg.inbound_mcp_enabled {
                    srx_kernel::mcp_wire::JsonRpcResponse::err(
                        id,
                        JSONRPC_ERR_INBOUND_PTC_DISABLED,
                        "ptc.inbound_mcp_enabled is false",
                    )
                } else {
                    srx_kernel::mcp_wire::JsonRpcResponse::ok(
                        id,
                        serde_json::json!({
                            "tools": [
                                {
                                    "name": "search_tools",
                                    "description": "Search available Sharbh tool definitions (read-only).",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": { "query": { "type": "string" } },
                                        "additionalProperties": false
                                    }
                                },
                                {
                                    "name": "execute_code",
                                    "description": "Run a confined ptc-js/v1 script as TrustRank::UntrustedExternal.",
                                    "inputSchema": {
                                        "type": "object",
                                        "required": ["script"],
                                        "properties": {
                                            "script": { "type": "string" },
                                            "exec_id": { "type": "integer", "minimum": 1 },
                                            "declared_capabilities": {
                                                "type": "array",
                                                "items": { "type": "string" }
                                            }
                                        },
                                        "additionalProperties": false
                                    }
                                }
                            ]
                        }),
                    )
                }
            }
            "tools/call" => {
                if !cfg.inbound_mcp_enabled {
                    srx_kernel::mcp_wire::JsonRpcResponse::err(
                        id,
                        JSONRPC_ERR_INBOUND_PTC_DISABLED,
                        "ptc.inbound_mcp_enabled is false",
                    )
                } else {
                    let Some(params) = val.get("params").and_then(serde_json::Value::as_object)
                    else {
                        write_jsonrpc_line(
                            &mut writer,
                            request_id,
                            &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                id,
                                -32602,
                                "tools/call requires object params",
                            ),
                        )?;
                        continue;
                    };
                    let tool_name = params
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let empty_args = serde_json::Map::new();
                    let args = match params.get("arguments") {
                        None => &empty_args,
                        Some(v) => match v.as_object() {
                            Some(map) => map,
                            None => {
                                write_jsonrpc_line(
                                    &mut writer,
                                    request_id,
                                    &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                        id,
                                        -32602,
                                        "tools/call arguments must be an object",
                                    ),
                                )?;
                                continue;
                            }
                        },
                    };
                    match tool_name {
                        "search_tools" => {
                            if args.keys().any(|k| k != "query") {
                                write_jsonrpc_line(
                                    &mut writer,
                                    request_id,
                                    &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                        id,
                                        -32602,
                                        "search_tools accepts only arguments.query",
                                    ),
                                )?;
                                continue;
                            }
                            let query = match args.get("query") {
                                None => "",
                                Some(v) => match v.as_str() {
                                    Some(s) => s,
                                    None => {
                                        write_jsonrpc_line(
                                            &mut writer,
                                            request_id,
                                            &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                                id,
                                                -32602,
                                                "search_tools arguments.query must be a string",
                                            ),
                                        )?;
                                        continue;
                                    }
                                },
                            };
                            let search_req = srx_proto::ptc::McpSearchReq {
                                session_id,
                                query: query.to_owned(),
                                max_results: 16,
                            };
                            if let Err(reason) = search_req.validate() {
                                write_jsonrpc_line(
                                    &mut writer,
                                    request_id,
                                    &srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32602, reason),
                                )?;
                                continue;
                            }
                            match search_fn(query) {
                                Ok(v) => srx_kernel::mcp_wire::JsonRpcResponse::ok(id, v),
                                Err(e) => srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32002, e),
                            }
                        }
                        "execute_code" => {
                            if args.keys().any(|k| {
                                !matches!(
                                    k.as_str(),
                                    "script" | "exec_id" | "declared_capabilities"
                                )
                            }) {
                                write_jsonrpc_line(
                                    &mut writer,
                                    request_id,
                                    &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                        id,
                                        -32602,
                                        "execute_code received unknown argument key",
                                    ),
                                )?;
                                continue;
                            }
                            let Some(script) =
                                args.get("script").and_then(serde_json::Value::as_str)
                            else {
                                write_jsonrpc_line(
                                    &mut writer,
                                    request_id,
                                    &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                        id,
                                        -32602,
                                        "execute_code requires string arguments.script",
                                    ),
                                )?;
                                continue;
                            };
                            let exec_id = match args.get("exec_id") {
                                None => {
                                    let next = exec_counter;
                                    exec_counter = exec_counter.saturating_add(1);
                                    next
                                }
                                Some(v) => match v.as_u64() {
                                    Some(n) if n >= 1 => n,
                                    _ => {
                                        write_jsonrpc_line(
                                            &mut writer,
                                            request_id,
                                            &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                                id,
                                                -32602,
                                                "execute_code arguments.exec_id must be integer >= 1",
                                            ),
                                        )?;
                                        continue;
                                    }
                                },
                            };
                            let declared_capabilities = match args.get("declared_capabilities") {
                                None => Vec::new(),
                                Some(v) => match v.as_array() {
                                    Some(arr)
                                        if arr.len()
                                            <= srx_proto::ptc::MAX_PTC_DECLARED_CAPABILITIES =>
                                    {
                                        let mut caps = Vec::with_capacity(arr.len());
                                        let mut bad_item = false;
                                        for item in arr {
                                            match item.as_str() {
                                                Some(s) => caps.push(s.to_owned()),
                                                None => {
                                                    bad_item = true;
                                                    break;
                                                }
                                            }
                                        }
                                        if bad_item {
                                            write_jsonrpc_line(
                                                &mut writer,
                                                request_id,
                                                &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                                    id,
                                                    -32602,
                                                    "declared_capabilities items must be strings",
                                                ),
                                            )?;
                                            continue;
                                        }
                                        caps
                                    }
                                    _ => {
                                        write_jsonrpc_line(
                                            &mut writer,
                                            request_id,
                                            &srx_kernel::mcp_wire::JsonRpcResponse::err(
                                                id,
                                                -32602,
                                                "declared_capabilities must be a bounded string array",
                                            ),
                                        )?;
                                        continue;
                                    }
                                },
                            };
                            let ptc_req = srx_proto::ptc::PtcRunReq {
                                exec_id,
                                session_id,
                                script_utf8: script.as_bytes().to_vec(),
                                is_codemode_plan_json: false,
                                limits: cfg.limits,
                                declared_capabilities,
                            };
                            if let Err(reason) = ptc_req.validate() {
                                srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32602, reason)
                            } else {
                                match run_fn(ptc_req) {
                                    Ok(v) => srx_kernel::mcp_wire::JsonRpcResponse::ok(id, v),
                                    Err(e) => {
                                        srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32002, e)
                                    }
                                }
                            }
                        }
                        _ => srx_kernel::mcp_wire::JsonRpcResponse::err(
                            id,
                            -32601,
                            "unknown inbound PTC MCP tool",
                        ),
                    }
                }
            }
            _ => srx_kernel::mcp_wire::JsonRpcResponse::err(id, -32601, "unsupported MCP method"),
        };
        write_jsonrpc_line(&mut writer, request_id, &resp)?;
    }
    Ok(())
}

#[cfg(test)]
mod serve_ptc_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn serve_ptc_streams_enforces_default_off_allowlist_and_caller_id() {
        let sid = srx_proto::SessionId([0x11; 16]);
        let off_cfg = srx_kernel::PtcConfig::default();
        let reqs = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"read"}}}"#,
            "\n",
        );
        let mut out = Vec::new();
        serve_ptc_streams(
            Cursor::new(reqs.as_bytes()),
            &mut out,
            &off_cfg,
            "cli-a",
            sid,
            |_| Ok(serde_json::json!({"tools": []})),
            |_| Ok(serde_json::json!({"ok": true})),
        )
        .unwrap_or_else(|e| panic!("default-off stream failed: {e}"));
        let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&out)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(
            lines[0]["result"]["serverInfo"]["trustRank"],
            "UntrustedExternal"
        );
        assert_eq!(lines[1]["result"], serde_json::json!({}));
        assert_eq!(lines[2]["error"]["code"], JSONRPC_ERR_INBOUND_PTC_DISABLED);
        assert_eq!(lines[3]["error"]["code"], JSONRPC_ERR_INBOUND_PTC_DISABLED);

        let on_cfg = srx_kernel::PtcConfig {
            inbound_mcp_enabled: true,
            ..srx_kernel::PtcConfig::default()
        };
        let on_reqs = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"read"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"execute_code","arguments":{"script":"return 1;"}}}"#,
            "\n",
        );
        let mut on_out = Vec::new();
        serve_ptc_streams(
            Cursor::new(on_reqs.as_bytes()),
            &mut on_out,
            &on_cfg,
            "cli-b",
            sid,
            |q| Ok(serde_json::json!({"query": q})),
            |r| Ok(serde_json::json!({"exec_id": r.exec_id, "ok": true})),
        )
        .unwrap_or_else(|e| panic!("enabled stream failed: {e}"));
        let on_lines: Vec<serde_json::Value> = String::from_utf8_lossy(&on_out)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(on_lines.len(), 4);
        assert_eq!(
            on_lines[0]["result"]["tools"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(on_lines[1]["error"]["code"], -32601);
        assert_eq!(on_lines[2]["result"]["query"], "read");
        assert_eq!(on_lines[3]["result"]["ok"], true);

        for bad_caller in ["bad\u{202E}id", " cli-a", "cli\u{3164}a", "cli\u{E0001}a"] {
            let mut bad_out = Vec::new();
            assert!(
                serve_ptc_streams(
                    Cursor::new(b""),
                    &mut bad_out,
                    &on_cfg,
                    bad_caller,
                    sid,
                    |_| Ok(serde_json::json!({})),
                    |_| Ok(serde_json::json!({})),
                )
                .is_err(),
                "must reject caller_id `{bad_caller}`"
            );
        }

        // Oversized line emits -32600 and stream continues cleanly to next ping.
        let mut oversized_input = Vec::new();
        oversized_input.extend(std::iter::repeat_n(
            b'a',
            srx_kernel::mcp_wire::MAX_JSONRPC_FRAME_BYTES + 16,
        ));
        oversized_input
            .extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n");
        let mut ov_out = Vec::new();
        serve_ptc_streams(
            Cursor::new(oversized_input),
            &mut ov_out,
            &on_cfg,
            "cli-ov",
            sid,
            |_| Ok(serde_json::json!({})),
            |_| Ok(serde_json::json!({})),
        )
        .unwrap_or_else(|e| panic!("oversized stream failed: {e}"));
        let ov_lines: Vec<serde_json::Value> = String::from_utf8_lossy(&ov_out)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(ov_lines.len(), 2);
        assert_eq!(ov_lines[0]["error"]["code"], -32600);
        assert_eq!(ov_lines[1]["id"], 9);
        assert_eq!(ov_lines[1]["result"], serde_json::json!({}));

        // Strict argument schema validation (-32602).
        let too_many_caps = serde_json::json!(vec![
            "read_file";
            srx_proto::ptc::MAX_PTC_DECLARED_CAPABILITIES
                + 1
        ]);
        let bad_schema_reqs = format!(
            concat!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"search_tools\",\"arguments\":{{\"query\":\"ok\",\"extra\":1}}}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"search_tools\",\"arguments\":{{\"query\":123}}}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"search_tools\",\"arguments\":{{\"query\":\"a\u{3164}b\"}}}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"name\":\"execute_code\",\"arguments\":{{\"script\":\"return 1;\",\"extra\":true}}}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{{\"name\":\"execute_code\",\"arguments\":{{\"script\":\"return 1;\",\"exec_id\":0}}}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{{\"name\":\"execute_code\",\"arguments\":{{\"script\":\"return 1;\",\"exec_id\":\"bad\"}}}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{{\"name\":\"execute_code\",\"arguments\":{{\"script\":\"return 1;\",\"declared_capabilities\":[1]}}}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{{\"name\":\"execute_code\",\"arguments\":{{\"script\":\"return 1;\",\"declared_capabilities\":{caps}}}}}}}\n",
            ),
            caps = too_many_caps
        );
        let mut sc_out = Vec::new();
        serve_ptc_streams(
            Cursor::new(bad_schema_reqs.as_bytes()),
            &mut sc_out,
            &on_cfg,
            "cli-sc",
            sid,
            |_| Ok(serde_json::json!({})),
            |_| Ok(serde_json::json!({})),
        )
        .unwrap_or_else(|e| panic!("schema stream failed: {e}"));
        let sc_lines: Vec<serde_json::Value> = String::from_utf8_lossy(&sc_out)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(sc_lines.len(), 8);
        for (i, line) in sc_lines.iter().enumerate() {
            assert_eq!(
                line["error"]["code"],
                -32602,
                "case {} must return -32602: {line}",
                i + 1
            );
        }

        #[cfg(unix)]
        {
            let tmp = std::env::temp_dir().join(format!("srx-ptc-cfg-{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp);
            let srx_dir = tmp.join(".srx");
            let _ = fs::create_dir_all(&srx_dir);
            let target = tmp.join("evil.toml");
            let _ = fs::write(&target, "[ptc]\nenabled = false\nmax_workers = 1\n");
            let sym_cfg = srx_dir.join("config.toml");
            let _ = std::os::unix::fs::symlink(&target, &sym_cfg);
            let resolved = resolve_layered_ptc_config(&tmp, &tmp, true);
            assert!(
                resolved.enabled,
                "symlinked .srx/config.toml must be ignored"
            );
            let _ = fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn mcp_servers_answer_with_the_string_id_of_the_request()
    -> Result<(), Box<dyn std::error::Error>> {
        let reqs = concat!(
            r#"{"jsonrpc":"2.0","id":"c3f1-0","method":"initialize","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":"c3f1-1","method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":"c3f1-2","method":"no/such"}"#,
            "\n",
        );
        let mut ptc_out = Vec::new();
        serve_ptc_streams(
            Cursor::new(reqs.as_bytes()),
            &mut ptc_out,
            &srx_kernel::PtcConfig::default(),
            "cli-a",
            srx_proto::SessionId([0x11; 16]),
            |_| Ok(serde_json::json!({})),
            |_| Ok(serde_json::json!({})),
        )?;
        let mut stdio_out = Vec::new();
        serve_mcp_stdio_streams(
            Cursor::new(reqs.as_bytes()),
            &mut stdio_out,
            &McpStdioServerConfig {
                enabled: true,
                allow_mutations: false,
                caller_id: "test-client".to_owned(),
                workspace_root: std::env::temp_dir(),
            },
            &[],
            &[],
            &[],
            &[],
            |_, _| Ok(serde_json::json!({})),
            |_| Ok(serde_json::json!({})),
            |_, _| Ok(serde_json::json!({})),
        )?;
        for out in [ptc_out, stdio_out] {
            let ids: Vec<serde_json::Value> = String::from_utf8(out)?
                .lines()
                .map(|line| Ok(serde_json::from_str::<serde_json::Value>(line)?["id"].take()))
                .collect::<Result<_, serde_json::Error>>()?;
            assert_eq!(
                serde_json::Value::from(ids),
                serde_json::json!(["c3f1-0", "c3f1-1", 7, "c3f1-2"])
            );
        }
        Ok(())
    }

    #[test]
    fn serve_ptc_streams_rejects_oversized_deep_malformed_and_non_v2_frames() {
        let sid = srx_proto::SessionId([0x22; 16]);
        let cfg = srx_kernel::PtcConfig::default();
        let oversized = "x".repeat(srx_kernel::mcp_wire::MAX_JSONRPC_FRAME_BYTES + 128);
        let depth = srx_kernel::mcp_wire::MAX_JSON_NESTING_DEPTH + 6;
        let deep = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"params\":{}{}{}}}",
            "[".repeat(depth),
            "0",
            "]".repeat(depth)
        );
        let input = format!(
            "{oversized}\n{deep}\n{{not-json\n{{\"jsonrpc\":\"1.0\",\"id\":4,\"method\":\"ping\"}}\n{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\"}}\n"
        );
        let mut out = Vec::new();
        serve_ptc_streams(
            Cursor::new(input.as_bytes()),
            &mut out,
            &cfg,
            "cli-adv",
            sid,
            |_| Ok(serde_json::json!({})),
            |_| Ok(serde_json::json!({})),
        )
        .unwrap_or_else(|e| panic!("adversarial stream failed: {e}"));
        let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&out)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0]["error"]["code"], -32600);
        assert_eq!(lines[1]["error"]["code"], -32600);
        assert_eq!(lines[2]["error"]["code"], -32700);
        assert_eq!(lines[3]["error"]["code"], -32600);
        assert_eq!(lines[3]["id"], 4);
        assert_eq!(lines[4]["id"], 5);
        assert_eq!(lines[4]["result"], serde_json::json!({}));
    }

    #[test]
    fn resolve_layered_ptc_config_ignores_untrusted_repo_and_tightens_trusted_repo() {
        let base = std::env::temp_dir().join(format!("srx-ptc-cfg-{}", uuid::Uuid::now_v7()));
        let state_dir = base.join("state");
        let ws = base.join("ws");
        let repo_srx = ws.join(".srx");
        std::fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
        std::fs::create_dir_all(&repo_srx).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::write(
            repo_srx.join("config.toml"),
            "[ptc]\ninbound_mcp_enabled = true\nallow_mutations = true\n",
        )
        .unwrap_or_else(|e| panic!("write repo cfg: {e}"));

        // Untrusted repo config must be ignored completely.
        let untrusted = resolve_layered_ptc_config(&state_dir, &ws, false);
        assert!(!untrusted.inbound_mcp_enabled);
        assert!(!untrusted.allow_mutations);

        // Even trusted repo config is tighten-only and cannot widen boolean gates.
        let trusted = resolve_layered_ptc_config(&state_dir, &ws, true);
        assert!(!trusted.inbound_mcp_enabled);
        assert!(!trusted.allow_mutations);

        #[cfg(unix)]
        {
            let sym_state = base.join("sym-state");
            std::fs::create_dir_all(&sym_state).unwrap_or_else(|e| panic!("mkdir sym: {e}"));
            let outside = base.join("outside.toml");
            std::fs::write(
                &outside,
                "[ptc]\ninbound_mcp_enabled = true\nallow_mutations = true\n",
            )
            .unwrap_or_else(|e| panic!("write outside: {e}"));
            std::os::unix::fs::symlink(&outside, sym_state.join("config.toml"))
                .unwrap_or_else(|e| panic!("symlink: {e}"));
            let sym_cfg = resolve_layered_ptc_config(&sym_state, &ws, false);
            assert!(!sym_cfg.inbound_mcp_enabled);
            assert!(!sym_cfg.allow_mutations);
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn serve_mcp_stdio_streams_fail_closed_policy_and_scrubbing()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Cursor;

        let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
        let tools = vec![
            McpServedTool {
                name: "workspace_info".to_owned(),
                description: "Read-only info".to_owned(),
                input_schema: serde_json::json!({ "type": "object" }),
                read_only: true,
            },
            McpServedTool {
                name: "write_patch".to_owned(),
                description: "Mutating patch".to_owned(),
                input_schema: serde_json::json!({ "type": "object" }),
                read_only: false,
            },
        ];
        let resources = vec![McpServedResource {
            uri: "sharbh://workspace/status".to_owned(),
            name: "status".to_owned(),
            description: "Status".to_owned(),
            mime_type: "application/json".to_owned(),
        }];
        let templates = vec![McpServedResourceTemplate {
            uri_template: "sharbh://workspace/file/{path}".to_owned(),
            name: "file".to_owned(),
            description: "File".to_owned(),
            mime_type: "text/plain".to_owned(),
        }];
        let prompts = vec![McpServedPrompt {
            name: "sharbh_review".to_owned(),
            description: "Review prompt".to_owned(),
            arguments: Vec::new(),
        }];

        // Disabled by default -> -32001 on discovery and tool calls.
        let disabled_cfg = McpStdioServerConfig {
            enabled: false,
            allow_mutations: false,
            caller_id: "test-client".to_owned(),
            workspace_root: std::env::temp_dir(),
        };
        let disabled_in = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"prompts/list\"}\n",
        );
        let mut disabled_out = Vec::new();
        serve_mcp_stdio_streams(
            Cursor::new(disabled_in.as_bytes()),
            &mut disabled_out,
            &disabled_cfg,
            &tools,
            &resources,
            &templates,
            &prompts,
            |_, _| Ok(serde_json::json!({})),
            |_| Ok(serde_json::json!({})),
            |_, _| Ok(serde_json::json!({})),
        )?;
        let d_lines: Vec<serde_json::Value> = String::from_utf8(disabled_out)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        assert_eq!(d_lines.len(), 4);
        assert_eq!(d_lines[0]["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(
            d_lines[1]["error"]["code"],
            JSONRPC_ERR_INBOUND_MCP_DISABLED
        );
        assert_eq!(
            d_lines[2]["error"]["code"],
            JSONRPC_ERR_INBOUND_MCP_DISABLED
        );
        assert_eq!(
            d_lines[3]["error"]["code"],
            JSONRPC_ERR_INBOUND_MCP_DISABLED
        );

        // Enabled with mutations denied -> blocks write_patch (-32003), scrubs secrets, rejects traversal.
        let enabled_cfg = McpStdioServerConfig {
            enabled: true,
            allow_mutations: false,
            caller_id: "test-client".to_owned(),
            workspace_root: std::env::temp_dir(),
        };
        let enabled_in = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"workspace_info\",\"arguments\":{}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"write_patch\",\"arguments\":{}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"resources/templates/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"resources/read\",\"params\":{\"uri\":\"sharbh://workspace/file/../secret\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"prompts/get\",\"params\":{\"name\":\"sharbh_review\",\"arguments\":{\"target\":\"src/lib.rs\"}}}\n",
        );
        let secret_tool = fake_secret.clone();
        let mut enabled_out = Vec::new();
        serve_mcp_stdio_streams(
            Cursor::new(enabled_in.as_bytes()),
            &mut enabled_out,
            &enabled_cfg,
            &tools,
            &resources,
            &templates,
            &prompts,
            move |name, _| Ok(serde_json::json!({ "tool": name, "note": secret_tool })),
            |uri| Ok(serde_json::json!({ "uri": uri })),
            |name, args| Ok(serde_json::json!({ "name": name, "target": args.get("target") })),
        )?;
        let e_text = String::from_utf8(enabled_out)?;
        assert!(!e_text.contains(&fake_secret));
        let e_lines: Vec<serde_json::Value> = e_text
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        assert_eq!(e_lines.len(), 7);
        assert_eq!(e_lines[0]["result"], serde_json::json!({}));
        assert_eq!(
            e_lines[1]["result"]["tools"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(e_lines[2]["result"]["tool"], "workspace_info");
        assert_eq!(e_lines[3]["error"]["code"], JSONRPC_ERR_MCP_POLICY_DENIED);
        assert_eq!(
            e_lines[4]["result"]["resourceTemplates"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(e_lines[5]["error"]["code"], -32602);
        assert_eq!(e_lines[6]["result"]["name"], "sharbh_review");

        // Mutations allowed when explicitly opted in.
        let mut_cfg = McpStdioServerConfig {
            allow_mutations: true,
            ..enabled_cfg
        };
        let mut mut_out = Vec::new();
        serve_mcp_stdio_streams(
            Cursor::new(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"write_patch\",\"arguments\":{}}}\n",
            ),
            &mut mut_out,
            &mut_cfg,
            &tools,
            &resources,
            &templates,
            &prompts,
            |name, _| Ok(serde_json::json!({ "applied": name })),
            |_| Ok(serde_json::json!({})),
            |_, _| Ok(serde_json::json!({})),
        )?;
        let m_resp: serde_json::Value = serde_json::from_slice(&mut_out)?;
        assert_eq!(m_resp["result"]["applied"], "write_patch");
        Ok(())
    }

    #[test]
    fn build_listen_args_defaults_the_state_dir_and_keeps_an_explicit_one() {
        let user = vec!["--egress".to_owned(), "lan".to_owned()];
        assert_eq!(
            build_listen_args(user, Path::new("/state")),
            ["listen", "--state-dir", "/state", "--egress", "lan"]
        );
        let explicit = vec!["--state-dir".to_owned(), "/mine".to_owned()];
        assert_eq!(
            build_listen_args(explicit, Path::new("/state")),
            ["listen", "--state-dir", "/mine"]
        );
    }

    #[test]
    fn build_app_control_args_validates_mode_egress_and_paths() {
        let ok = build_app_control_args("plan", "airgap", false, None, None)
            .unwrap_or_else(|e| panic!("default args: {e}"));
        assert_eq!(
            ok,
            vec!["app-control", "--mode", "plan", "--egress", "airgap"]
        );

        let approved = build_app_control_args(
            "build",
            "lan",
            true,
            Some(Path::new("/tmp/state")),
            Some(Path::new("/tmp/repo")),
        )
        .unwrap_or_else(|e| panic!("approved args: {e}"));
        assert_eq!(
            approved,
            vec![
                "app-control",
                "--mode",
                "build",
                "--egress",
                "lan",
                "--human-approved",
                "--state-dir",
                "/tmp/state",
                "--repo-root",
                "/tmp/repo",
            ]
        );
        let bad_mode = build_app_control_args("root\u{202e}", "airgap", false, None, None)
            .err()
            .unwrap_or_default();
        assert!(!bad_mode.is_empty() && !bad_mode.contains("root"));
        let bad_egress = build_app_control_args("plan", "public\u{202e}", false, None, None)
            .err()
            .unwrap_or_default();
        assert!(!bad_egress.is_empty() && !bad_egress.contains("public"));
        assert!(
            build_app_control_args("plan", "lan", false, Some(Path::new("../escape")), None)
                .is_err()
        );
        assert!(
            build_app_control_args("plan", "lan", false, None, Some(Path::new("../repo"))).is_err()
        );
    }
}

#[cfg(test)]
mod mcp_hardening_tests {
    use super::*;

    #[test]
    fn server_id_and_tool_name_reject_traversal_and_invisible_chars() {
        assert!(is_valid_server_id("srv-1.local"));
        assert!(!is_valid_server_id("."));
        assert!(!is_valid_server_id(".."));
        assert!(!is_valid_server_id("srv..1"));

        assert!(is_valid_tool_name("read_file"));
        assert!(!is_valid_tool_name("read\u{200B}file"));
        assert!(!is_valid_tool_name("read\u{202E}file"));
    }

    #[test]
    fn env_key_blocks_proxy_ca_interpreter_and_invisible_keys() {
        assert!(validate_env_key("CUSTOM_LOG_LEVEL").is_ok());
        for blocked in [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GODEBUG",
            "PERL5LIB",
            "RUBYLIB",
            "BAD\u{200B}KEY",
        ] {
            assert!(
                validate_env_key(blocked).is_err(),
                "expected blocked env key: {blocked}"
            );
        }
    }
}
