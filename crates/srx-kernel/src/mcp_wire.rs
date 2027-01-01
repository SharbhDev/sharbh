//! Pure `L0` MCP JSON-RPC 2.0 wire types, secret-scrubbing helpers, digest helpers,
//! and sibling `srx-mcp` worker RPC DTOs (`ADR-0034`).
//!
//! Keeps `srxd` (`L0`) and `srx` (`L1`) decoupled from `srx-mcp` (`L2`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{ActionRisk, ContentDigest, is_invisible_format};
use std::collections::{BTreeMap, HashSet};
use zeroize::Zeroizing;

/// Legacy MCP protocol version retained for fallback negotiation.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Latest MCP protocol revision offered during `initialize` handshakes.
pub const MCP_PROTOCOL_VERSION_LATEST: &str = srx_proto::MCP_PROTOCOL_VERSION_LATEST;

/// Validates and returns the canonical static MCP protocol version negotiated with a server.
pub fn negotiate_mcp_protocol_version(server_version: &str) -> Result<&'static str, String> {
    match server_version.trim() {
        "2025-11-25" => Ok("2025-11-25"),
        "2025-06-18" => Ok("2025-06-18"),
        "2025-03-26" => Ok("2025-03-26"),
        other => Err(format!("unsupported MCP protocolVersion '{other}'")),
    }
}

/// Maximum byte size of a JSON-RPC NDJSON frame (`4 MiB`).
pub const MAX_JSONRPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum depth of nested JSON values allowed inside MCP envelopes.
pub const MAX_JSON_NESTING_DEPTH: usize = 64;

/// Placeholder text when span redaction cannot safely redact an encoded secret.
pub const REDACTED_ENCODED_SECRET: &str = "[REDACTED:ENCODED_SECRET]";

const MAX_TS_IDENT_CHARS: usize = 64;

/// Method names supported for MCP JSON-RPC 2.0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum McpMethod {
    #[serde(rename = "tools/list")]
    ToolsList,
    #[serde(rename = "tools/call")]
    ToolsCall,
    #[serde(rename = "prompts/list")]
    PromptsList,
    #[serde(rename = "resources/read")]
    ResourcesRead,
    #[serde(rename = "ui/manifest")]
    UiManifest,
}

impl McpMethod {
    /// Returns the method name for the wire protocol.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolsList => "tools/list",
            Self::ToolsCall => "tools/call",
            Self::PromptsList => "prompts/list",
            Self::ResourcesRead => "resources/read",
            Self::UiManifest => "ui/manifest",
        }
    }
}

/// Additive MCP lifecycle and discovery method names kept separate from `McpMethod`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum McpControlMethod {
    #[serde(rename = "initialize")]
    Initialize,
    #[serde(rename = "notifications/initialized")]
    NotificationsInitialized,
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "resources/list")]
    ResourcesList,
    #[serde(rename = "resources/templates/list")]
    ResourcesTemplatesList,
    #[serde(rename = "roots/list")]
    RootsList,
    #[serde(rename = "prompts/get")]
    PromptsGet,
    #[serde(rename = "tools/search")]
    ToolsSearch,
    #[serde(rename = "skills/search")]
    SkillsSearch,
    #[serde(rename = "tasks/get")]
    TasksGet,
    #[serde(rename = "tasks/result")]
    TasksResult,
    #[serde(rename = "tasks/cancel")]
    TasksCancel,
    #[serde(rename = "resources/subscribe")]
    ResourcesSubscribe,
    #[serde(rename = "resources/unsubscribe")]
    ResourcesUnsubscribe,
    #[serde(rename = "elicitation/create")]
    ElicitationCreate,
    #[serde(rename = "sampling/createMessage")]
    SamplingCreateMessage,
}

impl McpControlMethod {
    /// Returns the control method name for the wire protocol.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::NotificationsInitialized => "notifications/initialized",
            Self::Ping => "ping",
            Self::ResourcesList => "resources/list",
            Self::ResourcesTemplatesList => "resources/templates/list",
            Self::RootsList => "roots/list",
            Self::PromptsGet => "prompts/get",
            Self::ToolsSearch => "tools/search",
            Self::SkillsSearch => "skills/search",
            Self::TasksGet => "tasks/get",
            Self::TasksResult => "tasks/result",
            Self::TasksCancel => "tasks/cancel",
            Self::ResourcesSubscribe => "resources/subscribe",
            Self::ResourcesUnsubscribe => "resources/unsubscribe",
            Self::ElicitationCreate => "elicitation/create",
            Self::SamplingCreateMessage => "sampling/createMessage",
        }
    }
}

/// JSON-RPC error code returned when a server-initiated MCP reverse-RPC is denied fail-closed.
pub const JSONRPC_ERR_REVERSE_RPC_DENIED: i32 = -32003;

/// Server-initiated MCP `2025-11-25` reverse-RPC methods subject to fail-closed policy gating.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum McpServerReverseMethod {
    ElicitationCreate,
    SamplingCreateMessage,
    RootsList,
}

impl McpServerReverseMethod {
    /// Classifies an incoming server-initiated JSON-RPC request method name.
    #[must_use]
    pub fn from_method_name(method: &str) -> Option<Self> {
        match method {
            "elicitation/create" => Some(Self::ElicitationCreate),
            "sampling/createMessage" => Some(Self::SamplingCreateMessage),
            "roots/list" => Some(Self::RootsList),
            _ => None,
        }
    }

    /// Returns the wire method name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElicitationCreate => "elicitation/create",
            Self::SamplingCreateMessage => "sampling/createMessage",
            Self::RootsList => "roots/list",
        }
    }
}

/// Fail-closed policy controlling MCP `2025-11-25` server-initiated reverse-RPCs and subscriptions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpReverseRpcPolicy {
    pub allow_roots_list: bool,
    pub allow_elicitation: bool,
    pub allow_sampling: bool,
    pub human_approved: bool,
    #[serde(default)]
    pub allow_resource_subscriptions: bool,
}

/// Evaluates whether `resources/subscribe` is permitted under `policy` (default fail-closed).
pub fn evaluate_resource_subscription(policy: McpReverseRpcPolicy) -> Result<(), &'static str> {
    if policy.allow_resource_subscriptions {
        Ok(())
    } else {
        Err("resources/subscribe denied by default fail-closed policy")
    }
}

/// Evaluates whether a server-initiated MCP reverse-RPC is permitted under `policy`.
pub fn evaluate_server_reverse_rpc(
    method: McpServerReverseMethod,
    policy: McpReverseRpcPolicy,
) -> Result<(), &'static str> {
    match method {
        McpServerReverseMethod::RootsList => {
            if policy.allow_roots_list {
                Ok(())
            } else {
                Err("roots/list denied by default fail-closed policy")
            }
        }
        McpServerReverseMethod::ElicitationCreate => {
            if policy.allow_elicitation && policy.human_approved {
                Ok(())
            } else {
                Err("elicitation/create denied: requires allow_elicitation and human_approved")
            }
        }
        McpServerReverseMethod::SamplingCreateMessage => {
            if policy.allow_sampling && policy.human_approved {
                Ok(())
            } else {
                Err("sampling/createMessage denied: requires allow_sampling and human_approved")
            }
        }
    }
}

/// Request envelope for JSON-RPC 2.0.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: u64,
    pub method: McpMethod,
    #[serde(default)]
    pub params: Value,
}

impl JsonRpcRequest {
    /// Builds a JSON-RPC 2.0 request for `method`.
    pub fn new(id: u64, method: McpMethod, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            method,
            params,
        }
    }

    /// Checks that the request envelope carries version `"2.0"`.
    pub fn validate(&self) -> bool {
        self.jsonrpc == "2.0"
    }
}

/// Error object for JSON-RPC 2.0.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Response envelope for JSON-RPC 2.0.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Builds a success JSON-RPC 2.0 response.
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Builds an error JSON-RPC 2.0 response.
    pub fn err(id: u64, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }

    /// Checks version `"2.0"` and the XOR rule between `result` and `error`.
    pub fn validate(&self) -> bool {
        self.jsonrpc == "2.0" && (self.result.is_some() ^ self.error.is_some())
    }

    /// Encodes the response with the ID of the request in place of `self.id`.
    ///
    /// JSON-RPC 2.0 permits a string ID, which `self.id` cannot hold. `request_id`
    /// is the value from [`jsonrpc_request_id`]. Without one, `self.id` stays.
    ///
    /// # Errors
    ///
    /// Returns an error if `serde_json` cannot encode the response.
    pub fn encode_reply(&self, request_id: Option<&Value>) -> serde_json::Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Reply<'a> {
            jsonrpc: &'a str,
            id: &'a Value,
            #[serde(skip_serializing_if = "Option::is_none")]
            result: Option<&'a Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<&'a JsonRpcError>,
        }
        match request_id {
            Some(id) => serde_json::to_vec(&Reply {
                jsonrpc: &self.jsonrpc,
                id,
                result: self.result.as_ref(),
                error: self.error.as_ref(),
            }),
            None => serde_json::to_vec(self),
        }
    }
}

/// Returns the ID of a JSON-RPC 2.0 request, if it is a string or a number.
#[must_use]
pub fn jsonrpc_request_id(request: &Value) -> Option<&Value> {
    request
        .get("id")
        .filter(|id| id.is_string() || id.is_number())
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

/// Request sent to sibling `srx-mcp probe` over stdin JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpWorkerProbeReq {
    pub spec: McpServerSpec,
    pub host_env: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub client_name: String,
    pub client_version: String,
}

/// Response returned by sibling `srx-mcp probe` over stdout JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct McpWorkerProbeResp {
    pub ok: bool,
    pub error: Option<String>,
    pub stderr_tail: String,
    pub list_tools: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_protocol_version: Option<String>,
}

/// Request sent to sibling `srx-mcp call` over stdin JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct McpWorkerCallReq {
    pub spec: McpServerSpec,
    pub host_env: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub client_name: String,
    pub client_version: String,
    pub tool_name: String,
    pub arguments: Value,
    pub expected_schema_digest: ContentDigest,
    pub expected_tool_fingerprint: ContentDigest,
    pub expected_action_risk: ActionRisk,
}

/// Response returned by sibling `srx-mcp call` over stdout JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct McpWorkerCallResp {
    pub ok: bool,
    pub rug_pull_blocked: bool,
    #[serde(default)]
    pub call_attempted: bool,
    pub error: Option<String>,
    pub stderr_tail: String,
    pub rpc_response: Option<JsonRpcResponse>,
}

/// Estimates token count conservatively as `max(words, ceil(chars / 4))`.
pub fn estimate_tokens(text: &str) -> usize {
    let words = text.split_whitespace().count();
    let chars = text.chars().count().div_ceil(4);
    words.max(chars)
}

/// Checks for Unicode BiDi override and invisible format characters used in MCP/plugin guards.
pub(crate) use srx_proto::is_invisible_format as is_bidi_or_invisible_control;

/// Returns `true` when an environment variable key can hijack execution or expose credentials.
pub fn is_blocked_mcp_env_key(key: &str) -> bool {
    // Reject leading/trailing whitespace so `" PATH "` cannot slip past exact checks.
    if key.is_empty()
        || key != key.trim()
        || key
            .bytes()
            .any(|b| b == b'=' || b == 0 || b.is_ascii_whitespace() || b.is_ascii_control())
        || key.chars().any(is_bidi_or_invisible_control)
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
pub fn validate_launcher_spec(spec: &McpServerSpec) -> Result<(), String> {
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
        return Err("server id is empty or contains invalid characters".to_owned());
    }

    let bin = &spec.binary_path;
    if bin.is_empty()
        || bin != bin.trim()
        || bin.chars().any(|c| {
            c == '\0' || c.is_whitespace() || c.is_control() || is_bidi_or_invisible_control(c)
        })
    {
        return Err("binary path is empty or contains invalid characters".to_owned());
    }
    if bin.starts_with(r"\\") || bin.starts_with("//") {
        return Err("UNC and Windows device paths are blocked".to_owned());
    }
    let is_windows_abs = bin.len() >= 3
        && bin.as_bytes()[0].is_ascii_alphabetic()
        && bin.as_bytes()[1] == b':'
        && matches!(bin.as_bytes()[2], b'\\' | b'/');
    let rest_after_drive = if is_windows_abs { &bin[2..] } else { bin };
    if rest_after_drive.contains(':') {
        return Err("alternate data stream or colon in binary path is blocked".to_owned());
    }
    if bin.ends_with('/') || bin.ends_with('\\') {
        return Err("binary path cannot end with a path separator".to_owned());
    }
    for seg in bin.split(['/', '\\']) {
        if seg == ".." {
            return Err("binary path cannot contain parent traversal segments".to_owned());
        }
        if !seg.is_empty() && seg != "." && (seg.ends_with('.') || seg.ends_with(' ')) {
            return Err("binary path segment cannot end with a dot or space".to_owned());
        }
        if seg.contains('~') {
            return Err("Windows 8.3 short-name alias is blocked".to_owned());
        }
    }
    if spec.args.iter().any(|a| {
        a.chars().any(|c| {
            c == '\0' || c == '\r' || c == '\n' || c.is_control() || is_bidi_or_invisible_control(c)
        })
    }) {
        return Err("launcher argument contains control characters".to_owned());
    }
    for env_key in &spec.env_allowlist {
        if is_blocked_mcp_env_key(env_key) {
            return Err(format!(
                "environment key {env_key} is blocked for MCP spawns"
            ));
        }
    }

    let path = std::path::Path::new(bin);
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
        return Err(format!(
            "script or indirect executable {raw_base} is blocked"
        ));
    }

    let mut base = raw_base.as_str();
    while let Some(stripped) = base.strip_suffix(".exe") {
        base = stripped;
    }

    const BANNED_LAUNCHERS: &[&str] = &["npx", "uvx", "pnpx", "bunx", "pipx"];
    if BANNED_LAUNCHERS.contains(&base) {
        return Err(format!(
            "launcher {base} is banned; use a pinned binary path"
        ));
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
        return Err(format!(
            "shell or interpreter wrapper {base} is banned for MCP spawns"
        ));
    }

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
        return Err(format!("package runner subcommand for {base} is banned"));
    }

    if !(path.is_absolute() || is_windows_abs) && spec.expected_sha256.is_none() {
        return Err("relative command requires a CAS SHA-256 digest".to_owned());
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

/// Checks raw bracket depth before `serde_json` parses untrusted bytes.
pub fn precheck_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), String> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for &b in bytes {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(format!("JSON depth exceeds {max_depth}"));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Checks that `value` does not exceed `max_depth` nested objects or arrays.
pub fn check_json_depth(value: &Value, max_depth: usize) -> Result<(), String> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(format!("JSON depth exceeds {max_depth}"));
        }
        match node {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for val in map.values() {
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Computes the canonical SHA-256 `ContentDigest` of a tool schema payload.
pub fn compute_schema_digest(schema_json: &str) -> ContentDigest {
    let hash = Sha256::digest(schema_json.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    ContentDigest(out)
}

/// Computes a canonical tool fingerprint with domain separation over metadata and sorted schema keys.
pub fn compute_tool_fingerprint(
    server_id: &str,
    name: &str,
    summary_stub: &str,
    schema_json: &str,
    action_risk: ActionRisk,
) -> ContentDigest {
    let canonical_schema =
        if precheck_json_depth(schema_json.as_bytes(), MAX_JSON_NESTING_DEPTH).is_ok() {
            match serde_json::from_str::<Value>(schema_json) {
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

fn canonicalize_json(val: &Value) -> String {
    canonicalize_json_bounded(val, 0)
}

fn canonicalize_json_bounded(val: &Value, depth: usize) -> String {
    if depth > MAX_JSON_NESTING_DEPTH {
        return "\"[DEPTH_EXCEEDED]\"".to_owned();
    }
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, &Value> = BTreeMap::new();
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
        Value::Array(items) => {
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
    if let ScrubStatus::SecretFound { match_count } = matcher.scan(redacted.as_bytes()) {
        return (
            REDACTED_ENCODED_SECRET.to_owned(),
            plain_count.saturating_add(match_count.max(1)),
        );
    }
    if let ScrubStatus::SecretFound { match_count } = scan_encoded_secrets(&matcher, &redacted) {
        return (
            REDACTED_ENCODED_SECRET.to_owned(),
            plain_count.saturating_add(match_count.max(1)),
        );
    }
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

/// Redacts plaintext and encoded secrets across both object keys and string leaves of a JSON value.
pub fn scrub_mcp_json_value(val: &Value) -> (Value, u32) {
    srx_policy::redact_json_with(val, &mut scrub_mcp_text)
}

/// Blocks outbound JSON payloads that carry secret tokens in keys or values.
pub fn check_outbound_json_secrets(value: &Value) -> Result<(), String> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err(format!("JSON depth exceeds {MAX_JSON_NESTING_DEPTH}"));
        }
        match node {
            Value::String(s) => {
                let (_, count) = scrub_mcp_text(s);
                if count > 0 {
                    return Err("outbound MCP payload contains secret material".to_owned());
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for (key, val) in map {
                    let (_, count) = scrub_mcp_text(key);
                    if count > 0 {
                        return Err("outbound MCP payload key contains secret material".to_owned());
                    }
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Formats one registered MCP tool into a compact TypeScript `.d.ts` stub for `search_tools`.
pub fn format_tool_dts(server_id: &str, entry: &McpToolEntry, pinned_readonly: bool) -> String {
    let clean_srv = sanitize_ts_ident(server_id);
    let clean_tool = sanitize_ts_ident(&entry.stub.name);
    let mut fields = Vec::new();
    if let Ok(schema) = serde_json::from_str::<Value>(&entry.schema_json)
        && let Some(props) = schema.get("properties").and_then(Value::as_object)
    {
        let required: HashSet<&str> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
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
                .and_then(Value::as_str)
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

fn scan_encoded_secrets(matcher: &LinearSecretMatcher, input: &str) -> ScrubStatus {
    let mut total_matches = 0u32;
    if let ScrubStatus::SecretFound { match_count } = matcher.scan(input.as_bytes()) {
        total_matches = total_matches.saturating_add(match_count);
    }
    for decoded in decode_encoded_variants(input) {
        if let ScrubStatus::SecretFound { match_count } = matcher.scan(decoded.as_bytes()) {
            total_matches = total_matches.saturating_add(match_count);
        }
    }
    if total_matches > 0 {
        ScrubStatus::SecretFound {
            match_count: total_matches,
        }
    } else {
        ScrubStatus::Clean
    }
}

fn decode_encoded_variants(input: &str) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    if input
        .chars()
        .any(|c| c == '\x1b' || c.is_control() || is_invisible_format(c))
    {
        out.push(strip_ansi_and_invisible(input));
    }
    if input.contains('%') {
        let first = Zeroizing::new(decode_percent_lossy(input));
        if first.contains('%') && first.as_str() != input {
            let second = Zeroizing::new(decode_percent_lossy(&first));
            out.push(second);
        }
        out.push(first);
    }
    if input.contains("\\u00") {
        out.push(Zeroizing::new(decode_c_and_unicode_escapes(input)));
    }
    if let Some(hex_decoded) = try_decode_hex_runs(input) {
        out.push(Zeroizing::new(hex_decoded));
    }
    for b64 in try_decode_base64_tokens(input) {
        out.push(Zeroizing::new(b64));
    }
    out
}

fn strip_ansi_and_invisible(input: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                _ => {}
            }
            continue;
        }
        if is_invisible_format(c) {
            continue;
        }
        out.push(c);
    }
    out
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

fn try_decode_hex_runs(input: &str) -> Option<String> {
    let mut found = false;
    let mut out = Vec::new();
    for token in input.split(|c: char| !c.is_ascii_hexdigit()) {
        if token.len() >= 16 && token.len() % 2 == 0 {
            let mut buf = Vec::with_capacity(token.len() / 2);
            let b = token.as_bytes();
            let mut i = 0;
            while i + 1 < b.len() {
                if let (Some(hi), Some(lo)) = (hex_nibble(b[i]), hex_nibble(b[i + 1])) {
                    buf.push((hi << 4) | lo);
                }
                i += 2;
            }
            if let Ok(s) = std::str::from_utf8(&buf) {
                found = true;
                out.push(s.to_owned());
            }
        }
    }
    if found { Some(out.join(" ")) } else { None }
}

fn try_decode_base64_tokens(input: &str) -> Vec<String> {
    let mut results = Vec::new();
    for token in input
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '=')))
    {
        if token.len() >= 16
            && let Some(decoded) = decode_base64(token)
            && let Ok(text) = String::from_utf8(decoded)
        {
            results.push(text);
        }
    }
    results
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let clean = input.trim_end_matches('=');
    if clean.len() % 4 == 1 {
        return None;
    }
    let mut buf = 0u32;
    let mut bits = 0u8;
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for byte in clean.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        b'A'..=b'F' => Some(10 + b - b'A'),
        _ => None,
    }
}

#[cfg(test)]
mod reverse_rpc_tests {
    use super::*;

    #[test]
    fn reverse_rpc_methods_and_fail_closed_policy() {
        assert_eq!(McpControlMethod::TasksGet.as_str(), "tasks/get");
        assert_eq!(McpControlMethod::TasksResult.as_str(), "tasks/result");
        assert_eq!(McpControlMethod::TasksCancel.as_str(), "tasks/cancel");
        assert_eq!(
            McpControlMethod::ResourcesSubscribe.as_str(),
            "resources/subscribe"
        );
        assert_eq!(
            McpControlMethod::ResourcesUnsubscribe.as_str(),
            "resources/unsubscribe"
        );
        assert_eq!(
            McpControlMethod::ElicitationCreate.as_str(),
            "elicitation/create"
        );
        assert_eq!(
            McpControlMethod::SamplingCreateMessage.as_str(),
            "sampling/createMessage"
        );

        let default_pol = McpReverseRpcPolicy::default();
        for raw in ["roots/list", "elicitation/create", "sampling/createMessage"] {
            let m = McpServerReverseMethod::from_method_name(raw);
            assert!(m.is_some());
            if let Some(method) = m {
                assert!(evaluate_server_reverse_rpc(method, default_pol).is_err());
            }
        }
        assert!(McpServerReverseMethod::from_method_name("unknown/method").is_none());

        let roots_ok = McpReverseRpcPolicy {
            allow_roots_list: true,
            ..default_pol
        };
        assert!(evaluate_server_reverse_rpc(McpServerReverseMethod::RootsList, roots_ok).is_ok());

        let sampling_no_human = McpReverseRpcPolicy {
            allow_sampling: true,
            human_approved: false,
            ..default_pol
        };
        assert!(
            evaluate_server_reverse_rpc(
                McpServerReverseMethod::SamplingCreateMessage,
                sampling_no_human
            )
            .is_err()
        );
        let sampling_ok = McpReverseRpcPolicy {
            allow_sampling: true,
            human_approved: true,
            ..default_pol
        };
        assert!(
            evaluate_server_reverse_rpc(McpServerReverseMethod::SamplingCreateMessage, sampling_ok)
                .is_ok()
        );
        let elicit_ok = McpReverseRpcPolicy {
            allow_elicitation: true,
            human_approved: true,
            ..default_pol
        };
        assert!(
            evaluate_server_reverse_rpc(McpServerReverseMethod::ElicitationCreate, elicit_ok)
                .is_ok()
        );
    }
}
