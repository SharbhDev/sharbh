//! Debug adapter allowlist, workspace sandbox confinement, and DAP eval policy gate (`V-DBG-06`, `V-AGT-19`).

use crate::types::DebugError;
use sha2::{Digest, Sha256};
use srx_policy::{PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict};
use srx_proto::{ActionRisk, EgressTier, SandboxTier};
use srx_sandbox::{JailPlan, scrub_child_env};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq;

/// Maximum permitted debug adapter binary size (`256 MiB`).
pub const MAX_ADAPTER_BINARY_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum byte length permitted for one DAP `evaluate` expression.
pub const MAX_DAP_EVAL_BYTES: usize = 4_096;
/// Maximum CLI arguments passed to a confined debug adapter process.
pub const MAX_ADAPTER_ARGS: usize = 128;

/// Default allowlisted debug adapter executable basenames.
pub const DEFAULT_ALLOWED_ADAPTER_NAMES: &[&str] = &[
    "lldb-dap",
    "codelldb",
    "gdb",
    "delve",
    "dlv",
    "debugpy",
    "js-debug",
    "netcoredbg",
];

/// Shell interpreters permanently rejected as debug adapters.
const FORBIDDEN_ADAPTER_NAMES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "csh",
    "tcsh",
    "ksh",
    "ash",
    "nu",
    "nushell",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "osascript",
    "sudo",
    "doas",
];

/// Allowlist governing which debug adapter binaries `srx-debug` may launch.
#[derive(Clone, Debug, Default)]
pub struct AdapterAllowlist {
    allowed_basenames: BTreeSet<String>,
    pinned_paths: BTreeMap<PathBuf, Option<[u8; 32]>>,
}

fn open_adapter_nofollow(adapter_path: &Path) -> Result<File, DebugError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(adapter_path)
            .map_err(|e| {
                DebugError::AdapterNotAllowlisted(format!(
                    "adapter binary unreadable or symlink {}: {e}",
                    adapter_path.display()
                ))
            })
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(adapter_path).map_err(|e| {
            DebugError::AdapterNotAllowlisted(format!(
                "adapter binary unreadable {}: {e}",
                adapter_path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(DebugError::AdapterNotAllowlisted(format!(
                "adapter path must be a regular non-symlink file: {}",
                adapter_path.display()
            )));
        }
        OpenOptions::new()
            .read(true)
            .open(adapter_path)
            .map_err(|e| {
                DebugError::AdapterNotAllowlisted(format!(
                    "adapter binary unreadable {}: {e}",
                    adapter_path.display()
                ))
            })
    }
}

fn verify_adapter_permissions(adapter_path: &Path, meta: &fs::Metadata) -> Result<(), DebugError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if (mode & 0o022) != 0 {
            return Err(DebugError::AdapterNotAllowlisted(format!(
                "adapter binary must not be group- or world-writable (mode {mode:#o}): {}",
                adapter_path.display()
            )));
        }
        if let Some(parent) = adapter_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
                DebugError::AdapterNotAllowlisted(format!(
                    "adapter parent directory unreadable {}: {e}",
                    parent.display()
                ))
            })?;
            if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
                return Err(DebugError::AdapterNotAllowlisted(format!(
                    "adapter parent directory must be a non-symlink directory: {}",
                    parent.display()
                )));
            }
            let pmode = parent_meta.permissions().mode();
            if (pmode & 0o002) != 0 && (pmode & 0o1000) == 0 {
                return Err(DebugError::AdapterNotAllowlisted(format!(
                    "adapter parent directory must not be world-writable without sticky bit (mode {pmode:#o}): {}",
                    parent.display()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (adapter_path, meta);
    }
    Ok(())
}

fn stream_sha256_bounded(file: &mut File, adapter_path: &Path) -> Result<[u8; 32], DebugError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            DebugError::AdapterNotAllowlisted(format!(
                "read pinned adapter {} failed: {e}",
                adapter_path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_ADAPTER_BINARY_BYTES {
            return Err(DebugError::AdapterNotAllowlisted(format!(
                "pinned adapter exceeds {MAX_ADAPTER_BINARY_BYTES} bytes: {}",
                adapter_path.display()
            )));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn normalize_eval_expr(expr: &str) -> String {
    let mut out = String::with_capacity(expr.len());
    let mut prev_ws = false;
    for ch in expr.trim().chars() {
        if crate::disasm::is_invisible_format(ch) {
            continue;
        }
        if ch.is_ascii_whitespace() || ch.is_control() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            if ch == '(' && out.ends_with(' ') {
                out.pop();
            }
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    out
}

impl AdapterAllowlist {
    /// Returns the fail-closed default allowlist containing known DAP adapters only.
    pub fn default_allowlist() -> Self {
        Self {
            allowed_basenames: DEFAULT_ALLOWED_ADAPTER_NAMES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            pinned_paths: BTreeMap::new(),
        }
    }

    /// Explicitly pins one regular non-symlink adapter binary with optional SHA-256 digest.
    pub fn with_pinned_executable(
        mut self,
        path: PathBuf,
        expected_sha256: Option<[u8; 32]>,
    ) -> Self {
        self.pinned_paths.insert(path, expected_sha256);
        self
    }

    /// Validates that `adapter_path` is a non-symlink regular file on the allowlist.
    pub fn validate(&self, adapter_path: &Path) -> Result<PathBuf, DebugError> {
        if adapter_path.as_os_str().is_empty() {
            return Err(DebugError::AdapterNotAllowlisted(
                "adapter path is empty".to_owned(),
            ));
        }
        if adapter_path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::disasm::is_invisible_format(c))
        {
            return Err(DebugError::AdapterNotAllowlisted(
                "adapter path contains control or BiDi characters".to_owned(),
            ));
        }
        if adapter_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(DebugError::AdapterNotAllowlisted(format!(
                "adapter path contains parent traversal: {}",
                adapter_path.display()
            )));
        }
        let Some(base_os) = adapter_path.file_name() else {
            return Err(DebugError::AdapterNotAllowlisted(format!(
                "adapter path missing file name: {}",
                adapter_path.display()
            )));
        };
        let base = base_os.to_string_lossy().to_ascii_lowercase();
        if base.ends_with(".bat")
            || base.ends_with(".cmd")
            || base.ends_with(".ps1")
            || base.ends_with(".vbs")
            || base.ends_with(".wsf")
        {
            return Err(DebugError::AdapterNotAllowlisted(format!(
                "script wrapper rejected as debug adapter: {base}"
            )));
        }
        let stripped = base
            .strip_suffix(".exe")
            .or_else(|| base.strip_suffix(".com"))
            .unwrap_or(&base);
        if FORBIDDEN_ADAPTER_NAMES.contains(&base.as_str())
            || FORBIDDEN_ADAPTER_NAMES.contains(&stripped)
        {
            return Err(DebugError::AdapterNotAllowlisted(format!(
                "shell interpreter rejected as debug adapter: {base}"
            )));
        }

        let mut file = open_adapter_nofollow(adapter_path)?;
        let meta = file.metadata().map_err(|e| {
            DebugError::AdapterNotAllowlisted(format!(
                "adapter metadata unreadable {}: {e}",
                adapter_path.display()
            ))
        })?;
        if !meta.file_type().is_file() {
            return Err(DebugError::AdapterNotAllowlisted(format!(
                "adapter path must be a regular non-symlink file: {}",
                adapter_path.display()
            )));
        }
        if meta.len() == 0 || meta.len() > MAX_ADAPTER_BINARY_BYTES {
            return Err(DebugError::AdapterNotAllowlisted(format!(
                "adapter binary size {} out of bounds (1..={MAX_ADAPTER_BINARY_BYTES}): {}",
                meta.len(),
                adapter_path.display()
            )));
        }
        verify_adapter_permissions(adapter_path, &meta)?;

        if let Some(expected_digest) = self.pinned_paths.get(adapter_path) {
            if let Some(expected) = expected_digest {
                if bool::from(expected.ct_eq(&[0u8; 32])) {
                    return Err(DebugError::AdapterNotAllowlisted(format!(
                        "pinned adapter SHA-256 must not be all-zero: {}",
                        adapter_path.display()
                    )));
                }
                let actual = stream_sha256_bounded(&mut file, adapter_path)?;
                if !bool::from(actual.ct_eq(expected)) {
                    return Err(DebugError::AdapterNotAllowlisted(format!(
                        "pinned adapter SHA-256 mismatch: {}",
                        adapter_path.display()
                    )));
                }
            }
            return Ok(adapter_path.to_path_buf());
        }

        if self.allowed_basenames.contains(&base) || self.allowed_basenames.contains(stripped) {
            return Ok(adapter_path.to_path_buf());
        }

        Err(DebugError::AdapterNotAllowlisted(
            adapter_path.display().to_string(),
        ))
    }
}

/// Workspace-confined launch plan for a sandboxed local DAP adapter process.
#[derive(Clone, Debug)]
pub struct ConfinedAdapterPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub jail_plan: JailPlan,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
}

/// Builds a workspace-confined [`JailPlan`] with scrubbed environment for a validated DAP adapter.
pub fn build_confined_adapter_plan(
    workspace_root: &Path,
    adapter_path: &Path,
    args: &[String],
    sandbox_tier: SandboxTier,
    egress_tier: EgressTier,
    allowlist: &AdapterAllowlist,
) -> Result<ConfinedAdapterPlan, DebugError> {
    if sandbox_tier == SandboxTier::Tier3WorktreeOnly {
        return Err(DebugError::PolicyDenied(
            "debug adapters cannot run in Tier3WorktreeOnly mode.".to_owned(),
        ));
    }
    if args.len() > MAX_ADAPTER_ARGS {
        return Err(DebugError::PolicyDenied(format!(
            "debug adapter arg count {} exceeds {MAX_ADAPTER_ARGS}.",
            args.len()
        )));
    }
    for arg in args {
        if arg
            .chars()
            .any(|c| c == '\0' || c.is_control() || crate::disasm::is_invisible_format(c))
        {
            return Err(DebugError::PolicyDenied(
                "debug adapter argument contains control or invisible characters.".to_owned(),
            ));
        }
    }
    if workspace_root.as_os_str().is_empty()
        || workspace_root
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || workspace_root
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::disasm::is_invisible_format(c))
    {
        return Err(DebugError::WorkspaceEscape(
            "workspace root contains parent traversal, control, or invisible characters".to_owned(),
        ));
    }
    let program = allowlist.validate(adapter_path)?;
    let ws_meta = fs::symlink_metadata(workspace_root).map_err(|e| {
        DebugError::WorkspaceEscape(format!(
            "workspace root unreadable {}: {e}",
            workspace_root.display()
        ))
    })?;
    if !ws_meta.file_type().is_dir() {
        return Err(DebugError::WorkspaceEscape(format!(
            "workspace root must be a directory: {}",
            workspace_root.display()
        )));
    }
    let canon_ws = fs::canonicalize(workspace_root).map_err(|e| {
        DebugError::WorkspaceEscape(format!(
            "canonicalize workspace root {} failed: {e}",
            workspace_root.display()
        ))
    })?;

    let mut command = Vec::with_capacity(args.len() + 1);
    command.push(program.to_string_lossy().into_owned());
    command.extend(args.iter().cloned());

    let mut explicit_env = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if matches!(k.as_str(), "PATH" | "LANG" | "LC_ALL" | "TMPDIR" | "TERM") {
            explicit_env.insert(k, v);
        }
    }
    let clean_env = scrub_child_env(&explicit_env);

    let jail_plan = JailPlan {
        worktree_root: canon_ws.to_string_lossy().into_owned(),
        read_only_mounts: Vec::new(),
        writable_dirs: Vec::new(),
        command,
        clean_env,
        deny_network: egress_tier == EgressTier::AirgapLocal,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: None,
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: true,
        stdio_piped: true,
        use_seatbelt_if_available: true,
        inherit_handles: Vec::new(),
    };

    Ok(ConfinedAdapterPlan {
        program,
        args: args.to_vec(),
        jail_plan,
        sandbox_tier,
        egress_tier,
    })
}

/// Returns `true` when a DAP eval expression attempts state mutation or file/process access.
pub fn is_mutating_or_sensitive_eval(expr: &str) -> bool {
    let lower = normalize_eval_expr(expr);
    const PATTERNS: &[&str] = &[
        "=",
        "++",
        "--",
        "set ",
        "call ",
        "delete ",
        "poke",
        "exec(",
        "eval(",
        "system(",
        "os.system",
        "runtime.exec",
        "subprocess",
        "shutil",
        "pathlib",
        "popen",
        "open(",
        "__import__",
        "getattr(",
        "setattr(",
        "delattr(",
        "globals(",
        "locals(",
        "builtins",
        "compile(",
        "child_process",
        "deno.",
        "bun.",
        "function(",
        "reflect.",
        "globalthis",
        "memory write",
        "register write",
        "process kill",
        "std::fs",
        "fs::",
        "command::new",
        "std::process",
        "std::env",
        "std::ptr",
        "libc::",
        "unsafe",
        "ptr::write",
        "transmute",
        "syscall",
        "dlopen",
        "dlsym",
        "chmod",
        "unlink",
        "require(",
        "import(",
        "fetch(",
        "curl",
        "wget",
        "bash",
        "powershell",
        "cmd.exe",
        "sh -c",
        "read_file",
        "write_file",
        "/etc/",
        ".ssh",
        ".aws",
        ".git",
        ".gnupg",
        ".netrc",
        ".npmrc",
        ".env",
        "id_rsa",
        "id_ed25519",
        "process.env",
        "env::var",
    ];
    for pat in PATTERNS {
        if *pat == "=" {
            // Permit pure equality comparisons (`==`, `!=`, `<=`, `>=`) while flagging assignment.
            let bytes = lower.as_bytes();
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'=' {
                    let prev = if i > 0 { bytes[i - 1] } else { 0 };
                    let prev2 = if i > 1 { bytes[i - 2] } else { 0 };
                    let next = bytes.get(i + 1).copied().unwrap_or(0);
                    let is_shift_assign =
                        (prev == b'<' && prev2 == b'<') || (prev == b'>' && prev2 == b'>');
                    let is_cmp = !is_shift_assign
                        && (matches!(prev, b'=' | b'!' | b'<' | b'>') || next == b'=');
                    if !is_cmp {
                        return true;
                    }
                }
            }
        } else if lower.contains(pat) {
            return true;
        }
    }
    false
}

/// Enforces `AgentPolicyGate` and approval rules for DAP `evaluate` expressions (`V-DBG-06`, `V-AGT-19`).
pub fn evaluate_dap_expression_policy(
    expr: &str,
    approval_granted: bool,
    policy: &dyn PolicyEngine,
    base_ctx: &PolicyContext,
    now_ns: i64,
) -> Result<(), DebugError> {
    if expr.trim().is_empty()
        || expr.len() > MAX_DAP_EVAL_BYTES
        || expr.chars().any(|c| {
            (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                || crate::disasm::is_invisible_format(c)
        })
    {
        return Err(DebugError::PolicyDenied(
            "dap evaluate expression empty, oversize, or contains control/invisible characters"
                .to_owned(),
        ));
    }
    let sensitive = is_mutating_or_sensitive_eval(expr);
    if sensitive && !approval_granted {
        return Err(DebugError::EvalMutationDenied(format!(
            "expression requires explicit approval: {expr}"
        )));
    }
    let mut ctx = base_ctx.clone();
    ctx.human_approved = approval_granted;
    ctx.action_risk = if sensitive {
        ActionRisk::DestructiveOrPrivilege
    } else {
        ActionRisk::ReadOnly
    };
    let req = PolicyRequest {
        principal_type: "Agent".to_owned(),
        principal_id: uuid::Uuid::from_bytes(ctx.session_id.0).to_string(),
        action: if sensitive {
            "ExecCommand".to_owned()
        } else {
            "InvokeTool".to_owned()
        },
        resource_type: "Tool".to_owned(),
        resource_id: "srx-debug-eval".to_owned(),
        context: ctx,
    };
    let decision = policy
        .evaluate(&req, now_ns)
        .map_err(|e| DebugError::PolicyDenied(format!("policy evaluation error: {e}")))?;
    match decision.verdict {
        PolicyVerdict::Permit => Ok(()),
        other => Err(DebugError::PolicyDenied(format!(
            "dap evaluate denied: {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn eval_blocks_bitshift_assignment_while_preserving_comparisons() {
        assert!(is_mutating_or_sensitive_eval("x <<= 1"));
        assert!(is_mutating_or_sensitive_eval("x >>= 2"));
        assert!(is_mutating_or_sensitive_eval("x += 1"));
        assert!(!is_mutating_or_sensitive_eval("x <= 1"));
        assert!(!is_mutating_or_sensitive_eval("x >= 2"));
        assert!(!is_mutating_or_sensitive_eval("x == 3"));
    }

    #[test]
    fn allowlist_rejects_empty_binary_zero_pin_and_script_wrappers() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-debug-sandbox-unit-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let empty = dir.join("lldb-dap");
        fs::write(&empty, b"").unwrap_or_else(|e| panic!("write empty: {e}"));
        let al = AdapterAllowlist::default_allowlist();
        assert!(al.validate(&empty).is_err());

        let bat = dir.join("lldb-dap.bat");
        fs::write(&bat, b"echo hi").unwrap_or_else(|e| panic!("write bat: {e}"));
        let al_bat =
            AdapterAllowlist::default_allowlist().with_pinned_executable(bat.clone(), None);
        assert!(al_bat.validate(&bat).is_err());

        let custom = dir.join("custom-dap");
        fs::write(&custom, b"bin").unwrap_or_else(|e| panic!("write custom: {e}"));
        let al_zero = AdapterAllowlist::default_allowlist()
            .with_pinned_executable(custom.clone(), Some([0u8; 32]));
        assert!(al_zero.validate(&custom).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
