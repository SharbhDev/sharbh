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
use std::io::{Read, Write};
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

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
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

fn is_blocked_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("AWS_SECRET")
        || upper.starts_with("AWS_SESSION")
        || (upper.starts_with("CARGO_TARGET_") && upper.ends_with("_RUNNER"))
        || upper.ends_with("_API_KEY")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_PASSWORD")
        || upper.ends_with("_CREDENTIAL")
        || upper.ends_with("_PRIVATE_KEY")
        || upper.ends_with("_ACCESS_KEY")
        || matches!(
            upper.as_str(),
            "API_KEY"
                | "TOKEN"
                | "SECRET"
                | "PASSWORD"
                | "GH_TOKEN"
                | "GITHUB_TOKEN"
                | "BASH_ENV"
                | "ENV"
                | "PYTHONSTARTUP"
                | "PYTHONPATH"
                | "NODE_OPTIONS"
                | "NODE_EXTRA_CA_CERTS"
                | "RUBYOPT"
                | "RUBYLIB"
                | "PERL5OPT"
                | "PERL5LIB"
                | "GODEBUG"
                | "GIT_SSH_COMMAND"
                | "GIT_EXTERNAL_DIFF"
                | "GIT_EXEC_PATH"
                | "IFS"
                | "PROMPT_COMMAND"
                | "ZDOTDIR"
                | "RUSTC_WRAPPER"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "SSL_CERT_FILE"
                | "SSL_CERT_DIR"
                | "REQUESTS_CA_BUNDLE"
                | "CURL_CA_BUNDLE"
        )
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
    if is_blocked_env_key(key) {
        return Err(format!(
            "environment key '{key}' is blocked for MCP servers"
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
    let path_str = path
        .to_str()
        .ok_or_else(|| "MCP binary path must be valid UTF-8".to_owned())?;
    if path_str
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_invisible_or_bidi(c))
    {
        return Err("MCP binary path contains invalid control or BiDi characters".to_owned());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat binary '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "binary '{}' must be a regular non-symlink file",
            path.display()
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
        .open(path)
        .map_err(|e| format!("cannot open binary '{}': {e}", path.display()))?;
    let file_meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect opened binary '{}': {e}", path.display()))?;
    if !file_meta.file_type().is_file() {
        return Err(format!(
            "opened binary '{}' is not a regular file",
            path.display()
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
        if (file_meta.dev(), file_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "binary '{}' changed between stat and open",
                path.display()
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
            .map_err(|e| format!("cannot read binary '{}': {e}", path.display()))?;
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
