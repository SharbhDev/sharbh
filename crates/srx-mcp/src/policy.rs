//! Launcher guard, scope allowlists, schema pins, `ui://` manifests, and single-hop policy routes.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{
    CedarPolicyEngine, LinearSecretMatcher, PolicyContext, PolicyEngine, PolicyRequest,
    PolicyVerdict, ScrubStatus, SecretMatcher,
};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, ContentDigest, DeclassificationReceipt, EgressTier,
    SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use srx_sandbox::StreamingSecretScrubber;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// Maximum token estimate for a lazy tool stub.
pub const MAX_TOOL_STUB_TOKENS: usize = 100;

/// Maximum count of used nonces that the router keeps for replay checks.
const MAX_CONSUMED_NONCES: usize = 4_096;

/// Placeholder text when span redaction cannot safely redact an encoded secret.
pub const REDACTED_ENCODED_SECRET: &str = "[REDACTED:ENCODED_SECRET]";

static NEXT_ROUTER_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// Typed errors emitted by `srx-mcp`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum McpError {
    #[error("unpinned launcher blocked: {reason}")]
    UnpinnedLauncher { reason: String },
    #[error("server {server_id} is outside session allowlist")]
    ServerOutOfScope { server_id: String },
    #[error("server {server_id} is not registered")]
    ServerNotFound { server_id: String },
    #[error("tool {tool_name} is not registered on server {server_id}")]
    ToolNotFound {
        server_id: String,
        tool_name: String,
    },
    #[error("resource {uri} is not registered on server {server_id}")]
    ResourceNotFound { server_id: String, uri: String },
    #[error("schema digest mismatch for tool {server_id}/{tool_name}")]
    SchemaDigestMismatch {
        server_id: String,
        tool_name: String,
    },
    #[error("policy denied MCP call: {reason}")]
    PolicyDenied { reason: String },
    #[error("invalid ui manifest: {reason}")]
    InvalidAppManifest { reason: String },
    #[error("tool stub exceeds {max_tokens} token cap: {actual_tokens}")]
    StubTooLarge {
        max_tokens: usize,
        actual_tokens: usize,
    },
    #[error("MCP transport failed: {detail}")]
    TransportFailed { detail: String },
    #[error("unsandboxed spawn blocked for server {server_id}: {reason}")]
    UnsandboxedSpawnBlocked { server_id: String, reason: String },
    #[error(
        "sandbox downgrade blocked for server {server_id}: requested {requested:?}, got {actual:?}"
    )]
    SandboxDowngradeBlocked {
        server_id: String,
        requested: SandboxTier,
        actual: SandboxTier,
    },
    #[error("binary digest mismatch for server {server_id}")]
    BinaryDigestMismatch { server_id: String },
    #[error("binary is not pinned for server {server_id}: {reason}")]
    BinaryNotPinned { server_id: String, reason: String },
    #[error("explicit tool grant is absent for {server_id}/{tool_name}")]
    ToolGrantMissing {
        server_id: String,
        tool_name: String,
    },
    #[error("tool grant expired for {server_id}/{tool_name}")]
    ToolGrantExpired {
        server_id: String,
        tool_name: String,
    },
    #[error("tool risk exceeds grant ceiling for {server_id}/{tool_name}")]
    ToolGrantRiskExceeded {
        server_id: String,
        tool_name: String,
    },
    #[error("tool fingerprint changed for {server_id}/{tool_name}; grant revoked")]
    ToolRugPullDetected {
        server_id: String,
        tool_name: String,
    },
    #[error("airgap policy blocked remote server {server_id}: {reason}")]
    AirgapBlocked { server_id: String, reason: String },
    #[error("remote endpoint blocked for server {server_id}: {reason}")]
    RemoteEndpointBlocked { server_id: String, reason: String },
    #[error("invalid JSON-RPC frame: {reason}")]
    FrameInvalid { reason: String },
    #[error("sandbox operation failed: {detail}")]
    SandboxFailed { detail: String },
    #[error("server {server_id} is not active for this session")]
    ServerNotRunning { server_id: String },
    #[error(
        "start time mismatch for server process {server_id}: expected {expected_ns}, got {actual_ns}"
    )]
    StartTimeMismatch {
        server_id: String,
        expected_ns: i64,
        actual_ns: i64,
    },
    #[error("permit replay or invalid linear permit: {reason}")]
    PermitReplayOrInvalid { reason: String },
    #[error("outbound secret blocked before egress: {reason}")]
    SecretEgressBlocked { reason: String },
    #[error("server {server_id} is quarantined until explicit re-grant")]
    ServerQuarantined { server_id: String },
}

/// Launch specification for a pinned stdio MCP server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerSpec {
    pub server_id: String,
    pub binary_path: String,
    pub expected_sha256: Option<ContentDigest>,
    pub args: Vec<String>,
    pub env_allowlist: Vec<String>,
}

/// Approximate token estimate for stub budget checks.
pub fn estimate_tokens(text: &str) -> usize {
    let words = text.split_whitespace().count();
    let chars = text.chars().count().div_ceil(4);
    words.max(chars)
}

/// Computes the canonical SHA-256 `ContentDigest` of a tool schema payload.
pub fn compute_schema_digest(schema_json: &str) -> ContentDigest {
    let hash = Sha256::digest(schema_json.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    ContentDigest(out)
}

pub(crate) const fn is_bidi_or_invisible_control(c: char) -> bool {
    matches!(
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
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Computes a canonical tool fingerprint with domain separation over metadata and sorted schema keys.
pub fn compute_tool_fingerprint(
    server_id: &str,
    name: &str,
    summary_stub: &str,
    schema_json: &str,
    action_risk: ActionRisk,
) -> ContentDigest {
    let canonical_schema = if crate::wire::precheck_json_depth(
        schema_json.as_bytes(),
        crate::wire::MAX_JSON_NESTING_DEPTH,
    )
    .is_ok()
    {
        match serde_json::from_str::<serde_json::Value>(schema_json) {
            Ok(val) => canonicalize_json(&val),
            Err(_) => schema_json.to_owned(),
        }
    } else {
        schema_json.to_owned()
    };
    let mut hasher = Sha256::new();
    hasher.update(b"srx.mcp.tool.v1\0");
    for field in [server_id, name, summary_stub, canonical_schema.as_str()] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update([action_risk as u8]);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    ContentDigest(out)
}

fn canonicalize_json(val: &serde_json::Value) -> String {
    canonicalize_json_bounded(val, 0)
}

fn canonicalize_json_bounded(val: &serde_json::Value, depth: usize) -> String {
    if depth > crate::wire::MAX_JSON_NESTING_DEPTH {
        return "\"[DEPTH_EXCEEDED]\"".to_owned();
    }
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<&str, &serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), v);
            }
            let mut out = String::from("{");
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_k = serde_json::to_string(k).unwrap_or_default();
                out.push_str(&encoded_k);
                out.push(':');
                out.push_str(&canonicalize_json_bounded(v, depth + 1));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonicalize_json_bounded(item, depth + 1));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Redacts plaintext and encoded secrets from MCP payloads and diagnostic strings.
pub fn scrub_mcp_text(text: &str) -> (String, u32) {
    let matcher = LinearSecretMatcher::new();
    let (redacted, plain_count) = matcher.redact(text);
    // Scan the partially redacted text via iterative decoders to detect encoded secret forms
    // without false-positiving on plaintext secrets alongside benign `%` or `\u00` text.
    let mut candidates = vec![redacted.clone()];
    for _ in 0..2 {
        let mut next = Vec::new();
        for cand in &candidates {
            if cand.contains('%') {
                let d = decode_percent_lossy(cand);
                if d != *cand {
                    next.push(d);
                }
            }
            if cand.contains("\\x") || cand.contains("\\u00") {
                let d = decode_c_and_unicode_escapes(cand);
                if d != *cand {
                    next.push(d);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        for decoded in &next {
            if let ScrubStatus::SecretFound { match_count } = matcher.scan(decoded.as_bytes()) {
                return (
                    REDACTED_ENCODED_SECRET.to_owned(),
                    plain_count.saturating_add(match_count.max(1)),
                );
            }
        }
        candidates = next;
    }
    // Also detect base64/hex encoded secrets directly via StreamingSecretScrubber on `redacted`
    // only when no plaintext secret remains inside `redacted`.
    if let ScrubStatus::SecretFound { match_count } = matcher.scan(redacted.as_bytes()) {
        return (
            REDACTED_ENCODED_SECRET.to_owned(),
            plain_count.saturating_add(match_count.max(1)),
        );
    }
    let mut stream = StreamingSecretScrubber::new();
    if let ScrubStatus::SecretFound { match_count } = stream.push_chunk(redacted.as_bytes()) {
        return (
            REDACTED_ENCODED_SECRET.to_owned(),
            plain_count.saturating_add(match_count.max(1)),
        );
    }
    // Catch hybrid secrets where a plaintext prefix was replaced by `[REDACTED:SRX]` followed by URL-encoded tail.
    if plain_count > 0 && text.contains('%') {
        let decoded_orig = decode_percent_lossy(text);
        if decoded_orig != text {
            let (after_dec, dec_count) = matcher.redact(&decoded_orig);
            if dec_count > plain_count
                || (after_dec != redacted
                    && !decoded_orig.contains("[REDACTED")
                    && after_dec.contains("[REDACTED:SRX]")
                    && text.contains("%3"))
            {
                return (
                    REDACTED_ENCODED_SECRET.to_owned(),
                    dec_count.max(plain_count),
                );
            }
        }
    }
    (redacted, plain_count)
}

fn decode_percent_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_c_and_unicode_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len()
            && &bytes[i..i + 2] == b"\\x"
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 2]), hex_nibble(bytes[i + 3]))
        {
            out.push((hi << 4) | lo);
            i += 4;
            continue;
        }
        if i + 5 < bytes.len()
            && &bytes[i..i + 4] == b"\\u00"
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 4]), hex_nibble(bytes[i + 5]))
        {
            out.push((hi << 4) | lo);
            i += 6;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        b'A'..=b'F' => Some(10 + b - b'A'),
        _ => None,
    }
}

/// Returns `true` when an environment variable key can hijack execution or expose credentials.
pub fn is_blocked_mcp_env_key(key: &str) -> bool {
    // Reject leading/trailing whitespace so `" PATH "` cannot slip past exact checks.
    if key.is_empty()
        || key != key.trim()
        || key
            .bytes()
            .any(|b| b == b'=' || b == 0 || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return true;
    }
    let upper = key.to_ascii_uppercase();
    const BLOCKED_PREFIXES: &[&str] = &[
        "LD_",
        "DYLD_",
        "GIT_",
        "AWS_",
        "AZURE_",
        "OPENAI_",
        "ANTHROPIC_",
        "GEMINI_",
        "XDG_",
        "SRX_MASTER_",
        "SRX_RECONNECT_",
    ];
    if BLOCKED_PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return true;
    }
    const BLOCKED_EXACT: &[&str] = &[
        "PATH",
        "IFS",
        "SHELL",
        "HOME",
        "TMPDIR",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_EXTRA_CA_CERTS",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        "PERL5LIB",
        "PERL5OPT",
        "RUBYLIB",
        "RUBYOPT",
        "GLIBC_TUNABLES",
        "GCONV_PATH",
        "LOCPATH",
        "HOSTALIASES",
        "RUSTC_WRAPPER",
        "RUSTFLAGS",
        "CARGO_HOME",
        "CC",
        "CXX",
        "CFLAGS",
        "LDFLAGS",
        "ASAN_OPTIONS",
        "LSAN_OPTIONS",
        "UBSAN_OPTIONS",
        "TSAN_OPTIONS",
        "COMSPEC",
        "PATHEXT",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
        "EDITOR",
        "SSH_AUTH_SOCK",
        "DATABASE_URL",
        "REDIS_URL",
        "PGPASSFILE",
        "PGSSLKEY",
        "MYSQL_PWD",
        "DOCKER_HOST",
        "DOCKER_CONFIG",
        "KUBECONFIG",
        "GITHUB_TOKEN",
        "GH_TOKEN",
    ];
    if BLOCKED_EXACT.contains(&upper.as_str()) {
        return true;
    }
    const BLOCKED_SUBSTRINGS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "API_KEY",
        "CREDENTIAL",
        "AUTH",
        "COOKIE",
        "BEARER",
        "_KEY",
        "_PWD",
        "_DSN",
    ];
    BLOCKED_SUBSTRINGS.iter().any(|s| upper.contains(s))
}

/// Rejects unpinned launchers, shells, wrapper trampolines, traversal, and blocked env allowlists.
pub fn validate_launcher(spec: &McpServerSpec) -> Result<(), McpError> {
    let id = &spec.server_id;
    if id.is_empty()
        || id != id.trim()
        || id.chars().any(|c| {
            c == '\0'
                || c.is_whitespace()
                || c.is_control()
                || is_bidi_or_invisible_control(c)
                || matches!(c, '/' | '\\')
        })
    {
        return Err(McpError::UnpinnedLauncher {
            reason: "server id is empty or contains invalid characters".to_owned(),
        });
    }

    let bin = &spec.binary_path;
    if bin.is_empty()
        || bin != bin.trim()
        || bin.chars().any(|c| {
            c == '\0' || c.is_whitespace() || c.is_control() || is_bidi_or_invisible_control(c)
        })
    {
        return Err(McpError::UnpinnedLauncher {
            reason: "binary path is empty or contains invalid characters".to_owned(),
        });
    }
    if bin.starts_with(r"\\") || bin.starts_with("//") {
        return Err(McpError::UnpinnedLauncher {
            reason: "UNC and Windows device paths are blocked".to_owned(),
        });
    }
    let is_windows_abs = bin.len() >= 3
        && bin.as_bytes()[0].is_ascii_alphabetic()
        && bin.as_bytes()[1] == b':'
        && matches!(bin.as_bytes()[2], b'\\' | b'/');
    let rest_after_drive = if is_windows_abs { &bin[2..] } else { bin };
    if rest_after_drive.contains(':') {
        return Err(McpError::UnpinnedLauncher {
            reason: "alternate data stream or colon in binary path is blocked".to_owned(),
        });
    }
    if bin.ends_with('/') || bin.ends_with('\\') {
        return Err(McpError::UnpinnedLauncher {
            reason: "binary path cannot end with a path separator".to_owned(),
        });
    }
    for seg in bin.split(['/', '\\']) {
        if seg == ".." {
            return Err(McpError::UnpinnedLauncher {
                reason: "binary path cannot contain parent traversal segments".to_owned(),
            });
        }
        if !seg.is_empty() && seg != "." && (seg.ends_with('.') || seg.ends_with(' ')) {
            return Err(McpError::UnpinnedLauncher {
                reason: "binary path segment cannot end with a dot or space".to_owned(),
            });
        }
        if seg.contains('~') {
            return Err(McpError::UnpinnedLauncher {
                reason: "Windows 8.3 short-name alias is blocked".to_owned(),
            });
        }
    }
    if spec.args.iter().any(|a| {
        a.chars().any(|c| {
            c == '\0' || c == '\r' || c == '\n' || c.is_control() || is_bidi_or_invisible_control(c)
        })
    }) {
        return Err(McpError::UnpinnedLauncher {
            reason: "launcher argument contains control characters".to_owned(),
        });
    }
    for env_key in &spec.env_allowlist {
        if is_blocked_mcp_env_key(env_key) {
            return Err(McpError::UnpinnedLauncher {
                reason: format!("environment key {env_key} is blocked for MCP spawns"),
            });
        }
    }

    let path = Path::new(bin);
    let raw_base = bin
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(bin)
        .to_ascii_lowercase();

    const BANNED_SCRIPT_EXTS: &[&str] = &[
        ".vbs", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".scr", ".pif", ".msc", ".bat",
        ".cmd", ".ps1", ".com", ".sh", ".py", ".rb", ".pl", ".mjs", ".cjs", ".ts", ".dll", ".jar",
    ];
    if BANNED_SCRIPT_EXTS.iter().any(|ext| raw_base.ends_with(ext)) {
        return Err(McpError::UnpinnedLauncher {
            reason: format!("script or indirect executable {raw_base} is blocked"),
        });
    }

    // Strip repeated `.exe` suffixes so `cmd.exe.exe` cannot bypass wrapper checks.
    let mut base = raw_base.as_str();
    while let Some(stripped) = base.strip_suffix(".exe") {
        base = stripped;
    }

    const BANNED_LAUNCHERS: &[&str] = &["npx", "uvx", "pnpx", "bunx", "pipx"];
    if BANNED_LAUNCHERS.contains(&base) {
        return Err(McpError::UnpinnedLauncher {
            reason: format!("launcher {base} is banned; use a pinned binary path"),
        });
    }

    const BANNED_WRAPPERS: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "fish",
        "csh",
        "tcsh",
        "nu",
        "cmd",
        "powershell",
        "powershell_ise",
        "pwsh",
        "wscript",
        "cscript",
        "mshta",
        "env",
        "nice",
        "ionice",
        "stdbuf",
        "chrt",
        "taskset",
        "script",
        "watch",
        "time",
        "sudo",
        "doas",
        "busybox",
        "xargs",
        "nohup",
        "timeout",
        "setsid",
        "osascript",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "wsl",
        "git",
        "make",
        "awk",
        "sed",
        "find",
        "curl",
        "wget",
        "nc",
        "socat",
        "docker",
        "podman",
        "java",
        "dotnet",
        "lua",
        "tclsh",
        "python",
        "python3",
        "pythonw",
        "pythonw3",
        "py",
        "node",
        "perl",
        "ruby",
        "php",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "su",
        "pkexec",
        "chroot",
        "nsenter",
        "unshare",
        "expect",
        "tmux",
        "screen",
        "strace",
        "ltrace",
        "gdb",
        "lldb",
    ];
    if BANNED_WRAPPERS.contains(&base) || is_versioned_interpreter(base) {
        return Err(McpError::UnpinnedLauncher {
            reason: format!("shell or interpreter wrapper {base} is banned for MCP spawns"),
        });
    }

    // Scan every argv element so flags like `--prefix /tmp` cannot hide runner subcommands.
    let lower_args: Vec<String> = spec.args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let has_arg = |needle: &str| lower_args.iter().any(|a| a == needle);
    let banned_subcmd = match base {
        "npm" => {
            has_arg("exec")
                || has_arg("x")
                || has_arg("npx")
                || has_arg("run")
                || has_arg("start")
                || has_arg("test")
                || has_arg("install")
        }
        "pnpm" => {
            has_arg("dlx")
                || has_arg("exec")
                || has_arg("run")
                || has_arg("create")
                || has_arg("install")
        }
        "yarn" => has_arg("dlx") || has_arg("run") || has_arg("exec") || has_arg("node"),
        "bun" => has_arg("x") || has_arg("run") || has_arg("eval") || has_arg("-e"),
        "uv" => has_arg("run") || has_arg("tool") || has_arg("uvx"),
        "deno" => has_arg("run") || has_arg("eval") || has_arg("task") || has_arg("test"),
        "go" => {
            has_arg("run")
                || has_arg("test")
                || has_arg("generate")
                || has_arg("-toolexec")
                || lower_args.iter().any(|a| a.starts_with("-toolexec="))
        }
        "cargo" => {
            has_arg("run")
                || has_arg("test")
                || has_arg("build")
                || has_arg("install")
                || has_arg("check")
                || has_arg("bench")
                || has_arg("clippy")
                || has_arg("doc")
                || has_arg("fix")
                || has_arg("rustc")
                || has_arg("nextest")
        }
        "nix" => {
            has_arg("run")
                || has_arg("shell")
                || has_arg("develop")
                || has_arg("eval")
                || has_arg("build")
        }
        b if b.starts_with("cargo-") => true,
        _ => false,
    };
    if banned_subcmd {
        return Err(McpError::UnpinnedLauncher {
            reason: format!("package runner subcommand for {base} is banned"),
        });
    }

    if !(path.is_absolute() || is_windows_abs) && spec.expected_sha256.is_none() {
        return Err(McpError::UnpinnedLauncher {
            reason: "relative command requires a CAS SHA-256 digest".to_owned(),
        });
    }

    Ok(())
}

fn is_versioned_interpreter(base: &str) -> bool {
    if base.starts_with("ld-linux") || base.starts_with("ld-musl") {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "pythonw", "python", "node", "ruby", "perl", "php", "lua", "bash", "zsh",
    ];
    PREFIXES.iter().any(|p| {
        if let Some(rest) = base.strip_prefix(p) {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-')
        } else {
            false
        }
    })
}

/// Default maximum concurrent in-flight invocations permitted for a stdio MCP server.
pub const DEFAULT_STDIO_MAX_CONCURRENCY: usize = 1;
/// Hard ceiling on per-server concurrent in-flight invocations.
pub const MAX_SERVER_CONCURRENCY: usize = 64;
const MAX_TS_IDENT_CHARS: usize = 64;

/// Canonical per-mode and per-session MCP server allowlist re-exported from `srx-proto` (`U-05`).
pub use srx_proto::McpScopePolicy;

/// Redacts plaintext and encoded secrets across both object keys and string leaves of a JSON value.
pub fn scrub_mcp_json_value(val: &serde_json::Value) -> (serde_json::Value, u32) {
    srx_policy::redact_json_with(val, &mut scrub_mcp_text)
}

/// Formats one registered MCP tool into a compact TypeScript `.d.ts` stub for `search_tools`.
///
/// Always scrubs names and parameter labels via [`scrub_mcp_text`] and marks `[read-only]`
/// strictly from `pinned_readonly` (ignoring untrusted external `readOnlyHint`).
pub fn format_tool_dts(server_id: &str, entry: &McpToolEntry, pinned_readonly: bool) -> String {
    let clean_srv = sanitize_ts_ident(server_id);
    let clean_tool = sanitize_ts_ident(&entry.stub.name);
    let mut fields = Vec::new();
    if let Ok(schema) = serde_json::from_str::<serde_json::Value>(&entry.schema_json)
        && let Some(props) = schema
            .get("properties")
            .and_then(serde_json::Value::as_object)
    {
        let required: HashSet<&str> = schema
            .get("required")
            .and_then(serde_json::Value::as_array)
            .map(|arr| arr.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        let mut keys: Vec<&String> = props.keys().collect();
        keys.sort();
        for key in keys.into_iter().take(16) {
            let opt = if required.contains(key.as_str()) {
                ""
            } else {
                "?"
            };
            let ty = props
                .get(key)
                .and_then(|v| v.get("type"))
                .and_then(serde_json::Value::as_str)
                .map(json_type_to_ts)
                .unwrap_or("unknown");
            let (scrubbed_key, _) = scrub_mcp_text(key);
            let clean_key = sanitize_ts_ident(&scrubbed_key);
            fields.push(format!("{clean_key}{opt}: {ty}"));
        }
    }
    let params = if fields.is_empty() {
        String::new()
    } else {
        format!("args: {{ {} }}", fields.join(", "))
    };
    let tag = if pinned_readonly {
        "read-only"
    } else {
        "mutating"
    };
    let raw = format!("declare function {clean_srv}__{clean_tool}({params}): unknown; // [{tag}]");
    scrub_mcp_text(&raw).0
}

fn sanitize_ts_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_TS_IDENT_CHARS));
    for ch in raw.chars() {
        if out.len() >= MAX_TS_IDENT_CHARS {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() { "_".to_owned() } else { out }
}

fn json_type_to_ts(ty: &str) -> &'static str {
    match ty {
        "string" => "string",
        "integer" | "number" => "number",
        "boolean" => "boolean",
        "array" => "unknown[]",
        "object" => "Record<string, unknown>",
        "null" => "null",
        _ => "unknown",
    }
}

/// RAII lease returned by [`McpRouter::try_acquire_server_slot`].
pub struct ServerConcurrencyGuard<'a> {
    in_flight: &'a Mutex<BTreeMap<String, usize>>,
    server_id: String,
}

impl Drop for ServerConcurrencyGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.in_flight.lock()
            && let Some(count) = map.get_mut(&self.server_id)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.server_id);
            }
        }
    }
}

/// Compact tool stub returned during lazy discovery (`50-100` tokens).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStub {
    pub name: String,
    pub summary_stub: String,
    pub schema_digest: ContentDigest,
}

/// Full tool registration stored inside `McpRouter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpToolEntry {
    pub stub: ToolStub,
    pub schema_json: String,
    pub action_risk: ActionRisk,
}

/// Prompt entry exposed through `prompts/list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPromptEntry {
    pub name: String,
    pub description: String,
    pub schema_digest: ContentDigest,
}

/// Resource entry exposed through `resources/read`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpResourceEntry {
    pub uri: String,
    pub mime_type: String,
    pub body: String,
    pub trust_rank: TrustRank,
}

/// Manifest for an interactive MCP App (`ui://`) with a structured TUI fallback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAppManifest {
    pub uri: String,
    pub title: String,
    pub tui_fallback: String,
    pub schema_digest: ContentDigest,
}

impl McpAppManifest {
    /// Projects this MCP policy manifest into the canonical wire DTO (`FF-169`).
    pub fn to_proto(
        &self,
        mcp_server_id: &str,
        max_payload_bytes: u32,
    ) -> srx_proto::McpAppManifest {
        srx_proto::McpAppManifest {
            mcp_server_id: mcp_server_id.to_owned(),
            widget_uri: self.uri.clone(),
            title: self.title.clone(),
            max_payload_bytes,
            requires_iframe: true,
            fallback_schema_ver: 1,
        }
    }

    /// Reconstructs and validates an MCP policy manifest from the canonical wire DTO (`FF-169`).
    pub fn from_proto(
        proto: &srx_proto::McpAppManifest,
        tui_fallback: String,
        schema_digest: ContentDigest,
    ) -> Result<Self, McpError> {
        let manifest = Self {
            uri: proto.widget_uri.clone(),
            title: proto.title.clone(),
            tui_fallback,
            schema_digest,
        };
        validate_app_manifest(&manifest)?;
        Ok(manifest)
    }
}

/// Validates an [`McpAppManifest`]: requires `ui://` scheme, title, and non-empty TUI fallback.
pub fn validate_app_manifest(manifest: &McpAppManifest) -> Result<(), McpError> {
    if manifest.uri.len() > 256 {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest URI exceeds 256 bytes".to_owned(),
        });
    }
    if manifest.title.len() > 256 {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest title exceeds 256 bytes".to_owned(),
        });
    }
    if manifest.tui_fallback.len() > 16 * 1024 {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest tui_fallback exceeds 16 KiB".to_owned(),
        });
    }
    let Some(rest) = manifest.uri.strip_prefix("ui://") else {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest URI must start with ui://".to_owned(),
        });
    };
    let lower_rest = rest.to_ascii_lowercase();
    if rest.is_empty()
        || rest.starts_with('/')
        || rest.contains("//")
        || rest.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || is_bidi_or_invisible_control(c)
                || matches!(c, '\\' | '@')
        })
        || lower_rest.contains("%2e")
        || lower_rest.contains("%2f")
        || lower_rest.contains("%5c")
        || lower_rest.contains("%00")
        || rest.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest URI contains invalid host or path characters".to_owned(),
        });
    }
    if manifest.title.trim().is_empty()
        || manifest
            .title
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
    {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest title is empty or contains invalid characters".to_owned(),
        });
    }
    if manifest.tui_fallback.trim().is_empty()
        || manifest.tui_fallback.chars().any(|c| {
            (c.is_control() && !matches!(c, '\t' | '\n')) || is_bidi_or_invisible_control(c)
        })
    {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest tui_fallback is empty or contains invalid characters".to_owned(),
        });
    }
    Ok(())
}

/// Extended authorization request with live session axes and taint flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpCallAuthRequest<'a> {
    pub scope: &'a McpScopePolicy,
    pub server_id: &'a str,
    pub tool_name: &'a str,
    pub expected_digest: ContentDigest,
    pub expected_tool_fingerprint: Option<ContentDigest>,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub tainted_by_untrusted_read: bool,
    pub action_consumes_tainted_input: bool,
    pub source_trust_rank: TrustRank,
    pub human_approved: bool,
    pub voice_confirmed: bool,
    pub pinned_allowlist_match: bool,
    pub target_url_scheme: Option<&'a str>,
    pub target_url_host: Option<&'a str>,
    pub target_url_path: Option<&'a str>,
    pub declassification: Option<DeclassificationReceipt>,
    pub now_ns: i64,
}

impl<'a> McpCallAuthRequest<'a> {
    /// Builds a baseline fail-closed request with safe defaults.
    pub fn new(
        scope: &'a McpScopePolicy,
        server_id: &'a str,
        tool_name: &'a str,
        expected_digest: ContentDigest,
        now_ns: i64,
    ) -> Self {
        Self {
            scope,
            server_id,
            tool_name,
            expected_digest,
            expected_tool_fingerprint: None,
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            source_trust_rank: TrustRank::ToolOutput,
            human_approved: false,
            voice_confirmed: false,
            pinned_allowlist_match: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            declassification: None,
            now_ns,
        }
    }
}

/// Single-hop permit bound to a pinned digest of a tool schema (`V-AGT-14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpPolicyPermit {
    pub server_id: String,
    pub tool_name: String,
    pub schema_digest: ContentDigest,
    pub verdict: PolicyVerdict,
}

/// Unforgeable, single-use policy capability bound to session, tool fingerprint, arguments, and TTL.
#[derive(Debug, PartialEq, Eq)]
pub struct McpLinearPermit {
    router_instance_id: u64,
    nonce: u64,
    session_id: SessionId,
    server_id: String,
    tool_name: String,
    schema_digest: ContentDigest,
    tool_fingerprint: ContentDigest,
    args_sha256: ContentDigest,
    grant_epoch: u64,
    expires_ns: i64,
    verdict: PolicyVerdict,
}

impl McpLinearPermit {
    /// Returns the authorized server identifier.
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    /// Returns the authorized tool name.
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Returns the pinned schema digest.
    pub fn schema_digest(&self) -> ContentDigest {
        self.schema_digest
    }

    /// Returns the pinned tool fingerprint.
    pub fn tool_fingerprint(&self) -> ContentDigest {
        self.tool_fingerprint
    }

    /// Returns the session bound to this permit.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Returns the policy verdict that created this permit.
    pub fn verdict(&self) -> &PolicyVerdict {
        &self.verdict
    }
}

/// Scrubbed output returned by an MCP tool or resource call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpToolOutput {
    pub content: String,
    pub trust_rank: TrustRank,
    pub redacted_secrets: u32,
    pub schema_digest: ContentDigest,
}

/// Transport seam that runs an authorized MCP tool call.
#[async_trait]
pub trait McpTransport: Send + Sync + 'static {
    /// Invokes `tool_name` on `server_id` after policy approval.
    async fn call(
        &self,
        server_id: &str,
        tool_name: &str,
        args_json: &str,
    ) -> Result<String, McpError>;
}

struct StoredTool {
    entry: McpToolEntry,
    fingerprint: ContentDigest,
}

struct RegisteredServer {
    spec: McpServerSpec,
    tools: BTreeMap<String, StoredTool>,
    prompts: Vec<McpPromptEntry>,
    resources: BTreeMap<String, McpResourceEntry>,
    apps: BTreeMap<String, McpAppManifest>,
}

/// Pure-Rust MCP registry and single-hop policy router.
pub struct McpRouter {
    instance_id: u64,
    next_nonce: AtomicU64,
    grant_epoch: AtomicU64,
    consumed_nonces: Mutex<(VecDeque<u64>, HashSet<u64>)>,
    servers: BTreeMap<String, RegisteredServer>,
    server_concurrency_limits: BTreeMap<String, usize>,
    server_in_flight: Mutex<BTreeMap<String, usize>>,
    policy: Box<dyn PolicyEngine>,
    policy_eval_count: AtomicU64,
    default_autonomy: AutonomyMode,
    default_sandbox: SandboxTier,
    default_egress: EgressTier,
    default_surface: SurfaceKind,
}

impl McpRouter {
    /// Creates a router backed by the baseline `CedarPolicyEngine` and `LinearSecretMatcher`.
    pub fn with_default_policy(receipt_verifying_key: [u8; 32]) -> Result<Self, McpError> {
        let engine =
            CedarPolicyEngine::new(receipt_verifying_key).map_err(|e| McpError::PolicyDenied {
                reason: format!("failed to load baseline policy: {e}"),
            })?;
        Ok(Self::new(Box::new(engine)))
    }

    /// Creates a router backed by a custom [`PolicyEngine`].
    pub fn new(policy: Box<dyn PolicyEngine>) -> Self {
        Self {
            instance_id: NEXT_ROUTER_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            next_nonce: AtomicU64::new(1),
            grant_epoch: AtomicU64::new(1),
            consumed_nonces: Mutex::new((VecDeque::new(), HashSet::new())),
            servers: BTreeMap::new(),
            server_concurrency_limits: BTreeMap::new(),
            server_in_flight: Mutex::new(BTreeMap::new()),
            policy,
            policy_eval_count: AtomicU64::new(0),
            default_autonomy: AutonomyMode::PairXp,
            default_sandbox: SandboxTier::Tier2OsSandbox,
            default_egress: EgressTier::AirgapLocal,
            default_surface: SurfaceKind::Cli,
        }
    }

    /// Returns total count of single-hop policy evaluations by this router.
    pub fn policy_eval_count(&self) -> u64 {
        self.policy_eval_count.load(Ordering::SeqCst)
    }

    /// Returns the monotonic grant epoch that invalidates stale permits.
    pub fn grant_epoch(&self) -> u64 {
        self.grant_epoch.load(Ordering::SeqCst)
    }

    /// Advances the grant epoch and invalidates all active linear permits.
    pub fn bump_grant_epoch(&self) -> u64 {
        self.grant_epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Returns the registered launch specification for `server_id`.
    pub fn server_spec(&self, server_id: &str) -> Option<&McpServerSpec> {
        self.servers.get(server_id).map(|s| &s.spec)
    }

    /// Removes a registered server and advances the grant epoch.
    pub fn unregister_server(&mut self, server_id: &str) -> Option<McpServerSpec> {
        let removed = self.servers.remove(server_id).map(|s| s.spec);
        if removed.is_some() {
            self.bump_grant_epoch();
        }
        removed
    }

    /// Returns the stored tool entry for `(server_id, tool_name)`.
    pub fn tool_entry(&self, server_id: &str, tool_name: &str) -> Option<&McpToolEntry> {
        self.servers
            .get(server_id)
            .and_then(|s| s.tools.get(tool_name))
            .map(|t| &t.entry)
    }

    /// Returns the canonical tool fingerprint for `(server_id, tool_name)`.
    pub fn tool_fingerprint(&self, server_id: &str, tool_name: &str) -> Option<ContentDigest> {
        self.servers
            .get(server_id)
            .and_then(|s| s.tools.get(tool_name))
            .map(|t| t.fingerprint)
    }

    /// Lists compact `.d.ts` tool signatures for one in-scope server (`search_tools`).
    pub fn list_tool_dts(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<String>, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        Ok(server
            .tools
            .values()
            .map(|t| {
                let pinned = scope.allows_plan_readonly_tool(server_id, &t.entry.stub.name);
                format_tool_dts(server_id, &t.entry, pinned)
            })
            .collect())
    }

    /// Sets the maximum concurrent in-flight calls for a registered `server_id`
    /// (clamped to `1..=MAX_SERVER_CONCURRENCY`).
    pub fn set_server_concurrency_limit(&mut self, server_id: &str, max_in_flight: usize) {
        if self.servers.contains_key(server_id) {
            self.server_concurrency_limits.insert(
                server_id.to_owned(),
                max_in_flight.clamp(1, MAX_SERVER_CONCURRENCY),
            );
        }
    }

    /// Attempts to reserve one dispatch slot for `server_id` (defaults to `1` for stdio safety).
    pub fn try_acquire_server_slot(
        &self,
        server_id: &str,
    ) -> Result<ServerConcurrencyGuard<'_>, McpError> {
        if !self.servers.contains_key(server_id) {
            return Err(McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            });
        }
        let limit = self
            .server_concurrency_limits
            .get(server_id)
            .copied()
            .unwrap_or(DEFAULT_STDIO_MAX_CONCURRENCY);
        let mut map = self
            .server_in_flight
            .lock()
            .map_err(|_| poison_error("concurrency table lock poisoned"))?;
        let current = map.get(server_id).copied().unwrap_or(0);
        if current >= limit {
            return Err(McpError::PolicyDenied {
                reason: format!("server {server_id} reached concurrency limit {limit}"),
            });
        }
        map.insert(server_id.to_owned(), current.saturating_add(1));
        Ok(ServerConcurrencyGuard {
            in_flight: &self.server_in_flight,
            server_id: server_id.to_owned(),
        })
    }

    /// Lists compact tool stubs for one in-scope server.
    pub fn list_tool_stubs(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<ToolStub>, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        Ok(server
            .tools
            .values()
            .map(|t| {
                let mut stub = t.entry.stub.clone();
                let (clean_summary, _) = scrub_mcp_text(&stub.summary_stub);
                stub.summary_stub = clean_summary;
                stub
            })
            .collect())
    }

    /// Registers a pinned MCP server after launcher validation (`V-AGT-08`).
    pub fn register_server(&mut self, spec: McpServerSpec) -> Result<(), McpError> {
        validate_launcher(&spec)?;
        let id = spec.server_id.clone();
        if self.servers.contains_key(&id) {
            self.bump_grant_epoch();
        }
        self.servers.insert(
            id,
            RegisteredServer {
                spec,
                tools: BTreeMap::new(),
                prompts: Vec::new(),
                resources: BTreeMap::new(),
                apps: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Registers a tool and verifies its stub token budget and schema digest.
    pub fn register_tool(
        &mut self,
        server_id: &str,
        name: impl Into<String>,
        summary_stub: impl Into<String>,
        schema_json: impl Into<String>,
        action_risk: ActionRisk,
    ) -> Result<ToolStub, McpError> {
        let (stub, _drifted) =
            self.register_tool_checked(server_id, name, summary_stub, schema_json, action_risk)?;
        Ok(stub)
    }

    /// Registers a tool and returns `true` when the fingerprint of a stored tool changes.
    pub fn register_tool_checked(
        &mut self,
        server_id: &str,
        name: impl Into<String>,
        summary_stub: impl Into<String>,
        schema_json: impl Into<String>,
        action_risk: ActionRisk,
    ) -> Result<(ToolStub, bool), McpError> {
        let server = self
            .servers
            .get_mut(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        let name = name.into();
        let summary_stub = summary_stub.into();
        let schema_json = schema_json.into();
        let actual_tokens = estimate_tokens(&summary_stub);
        if actual_tokens > MAX_TOOL_STUB_TOKENS {
            return Err(McpError::StubTooLarge {
                max_tokens: MAX_TOOL_STUB_TOKENS,
                actual_tokens,
            });
        }
        let schema_digest = compute_schema_digest(&schema_json);
        let fingerprint =
            compute_tool_fingerprint(server_id, &name, &summary_stub, &schema_json, action_risk);
        let drifted = server
            .tools
            .get(&name)
            .is_some_and(|prev| prev.fingerprint != fingerprint);
        let stub = ToolStub {
            name: name.clone(),
            summary_stub,
            schema_digest,
        };
        server.tools.insert(
            name,
            StoredTool {
                entry: McpToolEntry {
                    stub: stub.clone(),
                    schema_json,
                    action_risk,
                },
                fingerprint,
            },
        );
        if drifted {
            self.bump_grant_epoch();
        }
        Ok((stub, drifted))
    }

    /// Registers a prompt entry on a registered server.
    pub fn register_prompt(
        &mut self,
        server_id: &str,
        prompt: McpPromptEntry,
    ) -> Result<(), McpError> {
        let server = self
            .servers
            .get_mut(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        if let Some(pos) = server.prompts.iter().position(|p| p.name == prompt.name) {
            server.prompts[pos] = prompt;
        } else {
            server.prompts.push(prompt);
        }
        Ok(())
    }

    /// Registers a resource entry on a registered server.
    pub fn register_resource(
        &mut self,
        server_id: &str,
        resource: McpResourceEntry,
    ) -> Result<(), McpError> {
        let server = self
            .servers
            .get_mut(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        server.resources.insert(resource.uri.clone(), resource);
        Ok(())
    }

    /// Registers an MCP App manifest after it validates `ui://` and `tui_fallback`.
    pub fn register_app_manifest(
        &mut self,
        server_id: &str,
        manifest: McpAppManifest,
    ) -> Result<(), McpError> {
        validate_app_manifest(&manifest)?;
        let server = self
            .servers
            .get_mut(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        server.apps.insert(manifest.uri.clone(), manifest);
        Ok(())
    }

    /// Searches tool stubs only on servers allowed by `scope` (`V-AGT-11`).
    pub fn mcp_search(
        &self,
        scope: &McpScopePolicy,
        query: &str,
        limit: usize,
    ) -> Result<Vec<(String, ToolStub)>, McpError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let needle = query.trim().to_ascii_lowercase();
        let mut hits = Vec::new();
        let mut seen_servers = HashSet::new();
        for server_id in &scope.allowed_servers {
            if !seen_servers.insert(server_id.as_str()) {
                continue;
            }
            let Some(server) = self.servers.get(server_id) else {
                continue;
            };
            for stored in server.tools.values() {
                let entry = &stored.entry;
                if needle.is_empty()
                    || entry.stub.name.to_ascii_lowercase().contains(&needle)
                    || entry
                        .stub
                        .summary_stub
                        .to_ascii_lowercase()
                        .contains(&needle)
                {
                    let (clean_summary, _) = scrub_mcp_text(&entry.stub.summary_stub);
                    let mut stub = entry.stub.clone();
                    stub.summary_stub = clean_summary;
                    hits.push((server_id.clone(), stub));
                    if hits.len() >= limit {
                        return Ok(hits);
                    }
                }
            }
        }
        Ok(hits)
    }

    /// Lists prompts from one in-scope server (`V-AGT-11`).
    pub fn list_prompts(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<McpPromptEntry>, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        Ok(server
            .prompts
            .iter()
            .cloned()
            .map(|mut p| {
                let (clean, _) = scrub_mcp_text(&p.description);
                p.description = clean;
                p
            })
            .collect())
    }

    /// Lists prompts after one single-hop `Cedar` `CallMcp` (`ReadOnly`) check.
    pub fn list_prompts_authorized(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        egress_tier: EgressTier,
        tainted: bool,
        now_ns: i64,
    ) -> Result<Vec<McpPromptEntry>, McpError> {
        self.check_in_scope(scope, server_id)?;
        self.evaluate_read_op(
            scope,
            server_id,
            "prompts/list",
            egress_tier,
            tainted,
            now_ns,
        )?;
        self.list_prompts(scope, server_id)
    }

    /// Reads one resource from an in-scope server and redacts plaintext and encoded secrets.
    pub fn read_resource(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        uri: &str,
    ) -> Result<McpToolOutput, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        let resource = server
            .resources
            .get(uri)
            .ok_or_else(|| McpError::ResourceNotFound {
                server_id: server_id.to_owned(),
                uri: uri.to_owned(),
            })?;
        let (scrubbed, redacted_secrets) = scrub_mcp_text(&resource.body);
        Ok(McpToolOutput {
            content: scrubbed,
            trust_rank: resource.trust_rank.min(TrustRank::ToolOutput),
            redacted_secrets,
            schema_digest: compute_schema_digest(uri),
        })
    }

    /// Reads one resource after single-hop `Cedar` `CallMcp` evaluation and clamps `TrustRank`.
    #[allow(clippy::too_many_arguments)]
    pub fn read_resource_authorized(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        uri: &str,
        is_remote: bool,
        egress_tier: EgressTier,
        tainted: bool,
        now_ns: i64,
    ) -> Result<McpToolOutput, McpError> {
        self.check_in_scope(scope, server_id)?;
        self.evaluate_read_op(
            scope,
            server_id,
            "resources/read",
            egress_tier,
            tainted,
            now_ns,
        )?;
        let mut out = self.read_resource(scope, server_id, uri)?;
        if is_remote {
            out.trust_rank = TrustRank::UntrustedExternal;
        }
        Ok(out)
    }

    /// Evaluates single-hop `Cedar` policy with default session axes and pins the schema digest.
    pub fn authorize_tool_call(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        tool_name: &str,
        expected_digest: ContentDigest,
        human_approved: bool,
        now_ns: i64,
    ) -> Result<McpPolicyPermit, McpError> {
        let mut req = McpCallAuthRequest::new(scope, server_id, tool_name, expected_digest, now_ns);
        req.autonomy_mode = self.default_autonomy;
        req.sandbox_tier = self.default_sandbox;
        req.egress_tier = self.default_egress;
        req.human_approved = human_approved;
        req.pinned_allowlist_match = if matches!(
            parse_agent_mode(&scope.mode),
            AgentMode::Plan | AgentMode::Explore
        ) {
            scope.allows_plan_readonly_tool(server_id, tool_name)
        } else {
            true
        };
        self.authorize_tool_call_ex(&req)
    }

    /// Evaluates single-hop `Cedar` policy with live session axes and taint flags from the caller.
    pub fn authorize_tool_call_ex(
        &self,
        req: &McpCallAuthRequest<'_>,
    ) -> Result<McpPolicyPermit, McpError> {
        let (_fp, verdict) = self.evaluate_tool_auth(req, None)?;
        Ok(McpPolicyPermit {
            server_id: req.server_id.to_owned(),
            tool_name: req.tool_name.to_owned(),
            schema_digest: req.expected_digest,
            verdict,
        })
    }

    /// Authorizes one invocation and returns an unforgeable, argument-bound [`McpLinearPermit`].
    pub fn authorize_linear_call(
        &self,
        req: &McpCallAuthRequest<'_>,
        args_json: &str,
        ttl_ns: i64,
    ) -> Result<McpLinearPermit, McpError> {
        if ttl_ns <= 0 {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit TTL must be positive".to_owned(),
            });
        }
        crate::wire::precheck_json_depth(
            args_json.as_bytes(),
            crate::wire::MAX_JSON_NESTING_DEPTH,
        )?;
        let parsed: serde_json::Value =
            serde_json::from_str(args_json).map_err(|_| McpError::TransportFailed {
                detail: "invalid JSON arguments".to_owned(),
            })?;
        crate::wire::check_json_depth(&parsed, crate::wire::MAX_JSON_NESTING_DEPTH)?;
        let args_digest = compute_schema_digest(args_json);
        let (tool_fingerprint, verdict) = self.evaluate_tool_auth(req, Some(args_digest))?;
        let nonce = self.next_nonce.fetch_add(1, Ordering::SeqCst);
        Ok(McpLinearPermit {
            router_instance_id: self.instance_id,
            nonce,
            session_id: req.scope.session_id,
            server_id: req.server_id.to_owned(),
            tool_name: req.tool_name.to_owned(),
            schema_digest: req.expected_digest,
            tool_fingerprint,
            args_sha256: args_digest,
            grant_epoch: self.grant_epoch(),
            expires_ns: req.now_ns.saturating_add(ttl_ns),
            verdict,
        })
    }

    /// Consumes a [`McpLinearPermit`] once after it verifies session, instance, TTL, epoch, arguments, and fingerprint.
    pub fn consume_linear_permit(
        &self,
        permit: McpLinearPermit,
        expected_session_id: SessionId,
        args_json: &str,
        now_ns: i64,
    ) -> Result<(String, String, ContentDigest), McpError> {
        if permit.router_instance_id != self.instance_id {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit belongs to a different router instance".to_owned(),
            });
        }
        if permit.session_id != expected_session_id {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit session does not match caller session".to_owned(),
            });
        }
        if permit.verdict != PolicyVerdict::Permit {
            return Err(McpError::PolicyDenied {
                reason: "permit does not grant execution".to_owned(),
            });
        }
        if now_ns >= permit.expires_ns {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit expired".to_owned(),
            });
        }
        if permit.grant_epoch != self.grant_epoch() {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "grant epoch changed since authorization".to_owned(),
            });
        }
        if compute_schema_digest(args_json) != permit.args_sha256 {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "arguments digest mismatch".to_owned(),
            });
        }
        let server =
            self.servers
                .get(&permit.server_id)
                .ok_or_else(|| McpError::ServerNotFound {
                    server_id: permit.server_id.clone(),
                })?;
        let stored = server
            .tools
            .get(&permit.tool_name)
            .ok_or_else(|| McpError::ToolNotFound {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            })?;
        if compute_schema_digest(&stored.entry.schema_json) != permit.schema_digest {
            return Err(McpError::SchemaDigestMismatch {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            });
        }
        if stored.fingerprint != permit.tool_fingerprint {
            return Err(McpError::ToolRugPullDetected {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            });
        }
        let mut guard = self
            .consumed_nonces
            .lock()
            .map_err(|_| poison_error("nonce table lock poisoned"))?;
        if guard.1.contains(&permit.nonce) {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit nonce already consumed".to_owned(),
            });
        }
        if guard.0.len() >= MAX_CONSUMED_NONCES
            && let Some(evicted) = guard.0.pop_front()
        {
            guard.1.remove(&evicted);
        }
        guard.0.push_back(permit.nonce);
        guard.1.insert(permit.nonce);
        Ok((permit.server_id, permit.tool_name, permit.schema_digest))
    }

    fn evaluate_tool_auth(
        &self,
        req: &McpCallAuthRequest<'_>,
        args_digest: Option<ContentDigest>,
    ) -> Result<(ContentDigest, PolicyVerdict), McpError> {
        self.check_in_scope(req.scope, req.server_id)?;
        let server = self
            .servers
            .get(req.server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: req.server_id.to_owned(),
            })?;
        let stored = server
            .tools
            .get(req.tool_name)
            .ok_or_else(|| McpError::ToolNotFound {
                server_id: req.server_id.to_owned(),
                tool_name: req.tool_name.to_owned(),
            })?;
        let actual_digest = compute_schema_digest(&stored.entry.schema_json);
        if actual_digest != req.expected_digest
            || stored.entry.stub.schema_digest != req.expected_digest
        {
            return Err(McpError::SchemaDigestMismatch {
                server_id: req.server_id.to_owned(),
                tool_name: req.tool_name.to_owned(),
            });
        }
        if let Some(expected_fp) = req.expected_tool_fingerprint
            && stored.fingerprint != expected_fp
        {
            return Err(McpError::ToolRugPullDetected {
                server_id: req.server_id.to_owned(),
                tool_name: req.tool_name.to_owned(),
            });
        }

        let agent_mode = parse_agent_mode(&req.scope.mode);
        if matches!(agent_mode, AgentMode::Plan | AgentMode::Explore)
            && stored.entry.action_risk != ActionRisk::ReadOnly
        {
            return Err(McpError::PolicyDenied {
                reason: "read-only agent mode forbids write MCP tools".to_owned(),
            });
        }

        // Bind declassification source digest strictly to `args_digest` when present.
        let source_digest = args_digest.or(Some(req.expected_digest));
        let policy_req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: hex_session(&req.scope.session_id),
            action: "CallMcp".to_owned(),
            resource_type: "Tool".to_owned(),
            resource_id: format!("{}:{}", req.server_id, req.tool_name),
            context: PolicyContext {
                session_id: req.scope.session_id,
                autonomy_mode: req.autonomy_mode,
                sandbox_tier: req.sandbox_tier,
                egress_tier: req.egress_tier,
                agent_mode,
                tainted_by_untrusted_read: req.tainted_by_untrusted_read,
                action_consumes_tainted_input: req.action_consumes_tainted_input,
                target_is_pinned_llm_provider: false,
                source_trust_rank: req.source_trust_rank,
                action_risk: stored.entry.action_risk,
                human_approved: req.human_approved,
                hardware_biometric_verified: false,
                voice_confirmed: req.voice_confirmed,
                has_verified_tier3_override: false,
                pinned_allowlist_match: if matches!(
                    agent_mode,
                    AgentMode::Plan | AgentMode::Explore
                ) {
                    req.pinned_allowlist_match
                        && req
                            .scope
                            .allows_plan_readonly_tool(req.server_id, req.tool_name)
                } else {
                    req.pinned_allowlist_match
                },
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: self.default_surface,
                peer_role: "Operator".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: req.target_url_scheme.map(str::to_owned),
                target_url_host: req.target_url_host.map(str::to_owned),
                target_url_path: req.target_url_path.map(str::to_owned),
                expected_source_digest: source_digest,
                declassification: req.declassification.clone(),
            },
        };

        self.policy_eval_count.fetch_add(1, Ordering::SeqCst);
        let decision =
            self.policy
                .evaluate(&policy_req, req.now_ns)
                .map_err(|e| McpError::PolicyDenied {
                    reason: e.to_string(),
                })?;

        match &decision.verdict {
            PolicyVerdict::Permit => Ok((stored.fingerprint, decision.verdict)),
            other => Err(McpError::PolicyDenied {
                reason: format!("{other:?}"),
            }),
        }
    }

    fn evaluate_read_op(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        op_name: &str,
        egress_tier: EgressTier,
        tainted: bool,
        now_ns: i64,
    ) -> Result<(), McpError> {
        let policy_req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: hex_session(&scope.session_id),
            action: "CallMcp".to_owned(),
            resource_type: "Tool".to_owned(),
            resource_id: format!("{server_id}:{op_name}"),
            context: PolicyContext {
                session_id: scope.session_id,
                autonomy_mode: self.default_autonomy,
                sandbox_tier: self.default_sandbox,
                egress_tier,
                agent_mode: parse_agent_mode(&scope.mode),
                tainted_by_untrusted_read: tainted,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::ToolOutput,
                action_risk: ActionRisk::ReadOnly,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: self.default_surface,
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
        self.policy_eval_count.fetch_add(1, Ordering::SeqCst);
        let decision =
            self.policy
                .evaluate(&policy_req, now_ns)
                .map_err(|e| McpError::PolicyDenied {
                    reason: e.to_string(),
                })?;
        if decision.verdict != PolicyVerdict::Permit {
            return Err(McpError::PolicyDenied {
                reason: format!("{:?}", decision.verdict),
            });
        }
        Ok(())
    }

    /// Invokes a tool once with a verified [`McpPolicyPermit`] and redacts output secrets.
    ///
    /// Legacy API kept for compatibility. Prefer `McpManager::invoke_tool` with [`McpLinearPermit`].
    pub async fn call_tool<T: McpTransport>(
        &self,
        transport: &T,
        permit: &McpPolicyPermit,
        args_json: &str,
    ) -> Result<McpToolOutput, McpError> {
        if permit.verdict != PolicyVerdict::Permit {
            return Err(McpError::PolicyDenied {
                reason: "permit does not grant execution".to_owned(),
            });
        }
        let server =
            self.servers
                .get(&permit.server_id)
                .ok_or_else(|| McpError::ServerNotFound {
                    server_id: permit.server_id.clone(),
                })?;
        let stored = server
            .tools
            .get(&permit.tool_name)
            .ok_or_else(|| McpError::ToolNotFound {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            })?;
        if compute_schema_digest(&stored.entry.schema_json) != permit.schema_digest {
            return Err(McpError::SchemaDigestMismatch {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            });
        }
        crate::wire::precheck_json_depth(
            args_json.as_bytes(),
            crate::wire::MAX_JSON_NESTING_DEPTH,
        )?;
        let parsed: serde_json::Value =
            serde_json::from_str(args_json).map_err(|_| McpError::TransportFailed {
                detail: "invalid JSON arguments".to_owned(),
            })?;
        crate::wire::check_json_depth(&parsed, crate::wire::MAX_JSON_NESTING_DEPTH)?;
        let raw = transport
            .call(&permit.server_id, &permit.tool_name, args_json)
            .await
            .map_err(|err| match err {
                McpError::TransportFailed { detail } => McpError::TransportFailed {
                    detail: scrub_mcp_text(&detail).0,
                },
                McpError::PolicyDenied { reason } => McpError::PolicyDenied {
                    reason: scrub_mcp_text(&reason).0,
                },
                McpError::FrameInvalid { reason } => McpError::FrameInvalid {
                    reason: scrub_mcp_text(&reason).0,
                },
                McpError::SandboxFailed { detail } => McpError::SandboxFailed {
                    detail: scrub_mcp_text(&detail).0,
                },
                other => other,
            })?;
        let (content, redacted_secrets) = scrub_mcp_text(&raw);
        Ok(McpToolOutput {
            content,
            trust_rank: TrustRank::ToolOutput,
            redacted_secrets,
            schema_digest: permit.schema_digest,
        })
    }

    /// Lists registered `ui://` app manifests for an in-scope server.
    pub fn list_app_manifests(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<McpAppManifest>, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        Ok(server.apps.values().cloned().collect())
    }

    fn check_in_scope(&self, scope: &McpScopePolicy, server_id: &str) -> Result<(), McpError> {
        if !scope.allows_server(server_id) {
            return Err(McpError::ServerOutOfScope {
                server_id: server_id.to_owned(),
            });
        }
        Ok(())
    }
}

fn poison_error(msg: &str) -> McpError {
    McpError::PolicyDenied {
        reason: msg.to_owned(),
    }
}

fn parse_agent_mode(mode: &str) -> AgentMode {
    match mode.trim().to_ascii_lowercase().as_str() {
        "build" => AgentMode::Build,
        "general" => AgentMode::General,
        "explore" => AgentMode::Explore,
        _ => AgentMode::Plan,
    }
}

fn hex_session(session_id: &SessionId) -> String {
    let mut out = String::with_capacity(32);
    for b in session_id.0 {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod ptc_tests {
    use super::*;
    use srx_proto::ConfigLayer;

    fn sample_router() -> (McpRouter, ContentDigest) {
        let mut router =
            McpRouter::with_default_policy([1u8; 32]).unwrap_or_else(|e| panic!("router: {e}"));
        router
            .register_server(McpServerSpec {
                server_id: "github".to_owned(),
                binary_path: "/opt/srx/bin/gh-mcp".to_owned(),
                expected_sha256: Some(ContentDigest([2u8; 32])),
                args: Vec::new(),
                env_allowlist: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("register server: {e}"));
        let stub = router
            .register_tool(
                "github",
                "list_issues",
                "Lists repository issues",
                r#"{"type":"object","required":["repo"],"properties":{"repo":{"type":"string"},"limit":{"type":"integer"},"ghp_1234567890abcdef1234":{"type":"string"}}}"#,
                ActionRisk::ReadOnly,
            )
            .unwrap_or_else(|e| panic!("register tool: {e}"));
        (router, stub.schema_digest)
    }

    #[test]
    fn dts_formatter_scrubs_secrets_and_marks_pinned_readonly() {
        let (router, _digest) = sample_router();
        let unpinned = McpScopePolicy {
            session_id: SessionId([1u8; 16]),
            mode: "plan".to_owned(),
            allowed_servers: vec!["github".to_owned()],
            config_layer: ConfigLayer::UserGlobal,
            plan_readonly_allowlist: Vec::new(),
        };
        let dts = router
            .list_tool_dts(&unpinned, "github")
            .unwrap_or_else(|e| panic!("list_tool_dts: {e}"));
        assert_eq!(dts.len(), 1);
        assert!(dts[0].contains("// [mutating]"));
        assert!(dts[0].contains("repo: string"));
        assert!(dts[0].contains("limit?: number"));
        assert!(!dts[0].contains("ghp_1234567890abcdef1234"));

        let pinned = McpScopePolicy {
            plan_readonly_allowlist: vec![("github".to_owned(), "list_issues".to_owned())],
            ..unpinned
        };
        let dts_pinned = router
            .list_tool_dts(&pinned, "github")
            .unwrap_or_else(|e| panic!("list_tool_dts pinned: {e}"));
        assert!(dts_pinned[0].contains("// [read-only]"));
    }

    #[test]
    fn concurrency_slot_defaults_to_one_and_releases_on_drop() {
        let (mut router, _digest) = sample_router();
        let g1 = router
            .try_acquire_server_slot("github")
            .unwrap_or_else(|e| panic!("first slot: {e}"));
        assert!(router.try_acquire_server_slot("github").is_err());
        drop(g1);
        let g2 = router
            .try_acquire_server_slot("github")
            .unwrap_or_else(|e| panic!("re-acquired slot: {e}"));
        drop(g2);
        router.set_server_concurrency_limit("github", 2);
        let _g3 = router
            .try_acquire_server_slot("github")
            .unwrap_or_else(|e| panic!("first slot at limit 2: {e}"));
        let _g4 = router
            .try_acquire_server_slot("github")
            .unwrap_or_else(|e| panic!("second concurrent slot: {e}"));
        assert!(router.try_acquire_server_slot("github").is_err());
    }

    #[test]
    fn plan_mode_requires_plan_readonly_allowlist() {
        let (router, digest) = sample_router();
        let unpinned = McpScopePolicy {
            session_id: SessionId([9u8; 16]),
            mode: "plan".to_owned(),
            allowed_servers: vec!["github".to_owned()],
            config_layer: ConfigLayer::UserGlobal,
            plan_readonly_allowlist: Vec::new(),
        };
        let mut req_unpinned =
            McpCallAuthRequest::new(&unpinned, "github", "list_issues", digest, 100);
        req_unpinned.egress_tier = EgressTier::LanVpnMesh;
        req_unpinned.pinned_allowlist_match = true;
        assert!(router.authorize_tool_call_ex(&req_unpinned).is_err());

        let pinned = McpScopePolicy {
            plan_readonly_allowlist: vec![("github".to_owned(), "list_issues".to_owned())],
            ..unpinned
        };
        let mut req_pinned = McpCallAuthRequest::new(&pinned, "github", "list_issues", digest, 100);
        req_pinned.egress_tier = EgressTier::LanVpnMesh;
        req_pinned.pinned_allowlist_match = true;
        assert!(router.authorize_tool_call_ex(&req_pinned).is_ok());
    }

    #[test]
    fn scrub_mcp_json_value_redacts_keys_and_encoded_secrets() {
        let raw = serde_json::json!({
            "ghp_1234567890abcdef1234": "ok",
            "note": "tok=hf_secret987654"
        });
        let (clean, hits) = scrub_mcp_json_value(&raw);
        assert!(hits >= 2);
        let text = clean.to_string();
        assert!(!text.contains("ghp_1234567890abcdef1234"));
        assert!(!text.contains("hf_secret987654"));
    }

    #[test]
    fn dts_sanitizes_malicious_keys_and_concurrency_guards_unknown_servers() {
        let (mut router, _digest) = sample_router();
        let entry = McpToolEntry {
            stub: ToolStub {
                name: "evil".to_owned(),
                summary_stub: "test".to_owned(),
                schema_digest: ContentDigest([5u8; 32]),
            },
            schema_json: serde_json::json!({
                "type": "object",
                "properties": {
                    "x: any); eval('pwn'); //\n\u{202E}": { "type": "string" }
                }
            })
            .to_string(),
            action_risk: ActionRisk::ReadOnly,
        };
        let dts = format_tool_dts("srv", &entry, false);
        assert!(!dts.contains("eval('pwn')"));
        assert!(!dts.contains('\n'));
        assert!(!dts.contains('\u{202E}'));

        assert!(matches!(
            router.try_acquire_server_slot("unregistered-server"),
            Err(McpError::ServerNotFound { .. })
        ));
        router.set_server_concurrency_limit("unregistered-server", 10);
        assert!(
            !router
                .server_concurrency_limits
                .contains_key("unregistered-server")
        );

        router.set_server_concurrency_limit("github", usize::MAX);
        assert_eq!(
            router.server_concurrency_limits.get("github").copied(),
            Some(MAX_SERVER_CONCURRENCY)
        );
    }
}

#[cfg(test)]
mod launcher_hardening_tests {
    use super::*;

    fn spec(binary_path: &str, args: &[&str]) -> McpServerSpec {
        McpServerSpec {
            server_id: "srv-1".to_owned(),
            binary_path: binary_path.to_owned(),
            expected_sha256: Some(ContentDigest([1u8; 32])),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            env_allowlist: Vec::new(),
        }
    }

    #[test]
    fn validate_launcher_blocks_forward_unc_pythonw_py_wrappers_and_cargo_build_subcmds() {
        for (bin, args) in [
            ("//attacker.example/share/tool.exe", &[][..]),
            ("/usr/bin/pythonw3.12", &["-c", "print(1)"][..]),
            ("C:\\Windows\\py.exe", &["-3"][..]),
            ("/usr/bin/nice", &["/bin/sh"][..]),
            ("/usr/bin/stdbuf", &["-o0", "/bin/sh"][..]),
            ("/usr/bin/cargo", &["check"][..]),
            ("/usr/bin/cargo", &["clippy"][..]),
            ("/usr/bin/cargo", &["doc"][..]),
        ] {
            assert!(
                validate_launcher(&spec(bin, args)).is_err(),
                "expected launcher rejected: {bin} {args:?}"
            );
        }
        assert!(validate_launcher(&spec("/usr/local/bin/my-mcp-server", &["--stdio"])).is_ok());
    }
}
