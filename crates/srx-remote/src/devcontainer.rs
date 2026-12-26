//! Passive `devcontainer.json` JSONC parser and trust-gated session planner (`FF-162`, `FF-164`).

use crate::RemoteError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum byte size of a `devcontainer.json` manifest (`256 KiB`).
pub const MAX_DEVCONTAINER_BYTES: usize = 256 * 1024;
/// Maximum forwarded ports allowed inside one DevContainer spec.
pub const MAX_FORWARD_PORTS: usize = 64;
/// Maximum `runArgs` entries allowed inside one DevContainer spec.
pub const MAX_RUN_ARGS: usize = 128;
/// Maximum `mounts` entries allowed inside one DevContainer spec.
pub const MAX_MOUNTS: usize = 64;
/// Maximum argv entries allowed inside one DevContainer lifecycle hook.
pub const MAX_HOOK_ARGV: usize = 128;
/// Maximum byte length allowed for one DevContainer scalar string field or arg.
pub const MAX_FIELD_BYTES: usize = 4_096;
const MAX_JSON_DEPTH: usize = 32;

/// Parsed passive representation of `.devcontainer/devcontainer.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevContainerSpec {
    pub name: Option<String>,
    pub image: Option<String>,
    pub dockerfile: Option<String>,
    pub forward_ports: Vec<u16>,
    pub remote_user: Option<String>,
    pub workspace_folder: Option<String>,
    pub initialize_command: Vec<String>,
    pub post_create_command: Vec<String>,
    pub post_start_command: Vec<String>,
    pub run_args: Vec<String>,
    pub mounts: Vec<String>,
}

/// Explicit user trust grant required before running any DevContainer lifecycle hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevContainerTrustGrant {
    pub workspace_digest: String,
    pub approved_by: String,
    pub allow_lifecycle_hooks: bool,
}

/// Validated, shell-free session launch plan for a DevContainer workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevContainerSessionPlan {
    pub image: Option<String>,
    pub dockerfile: Option<String>,
    pub remote_user: Option<String>,
    pub workspace_folder: String,
    pub forward_ports: Vec<u16>,
    pub run_args: Vec<String>,
    pub mounts: Vec<String>,
    pub approved_hooks: Vec<Vec<String>>,
}

const fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn has_bad_text(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_invisible_format(c))
}

fn precheck_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), RemoteError> {
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for &b in bytes {
        if b == 0 {
            return Err(RemoteError::InvalidInput(
                "devcontainer.json contains embedded NUL byte".to_owned(),
            ));
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(RemoteError::InvalidInput(format!(
                        "devcontainer.json nesting depth exceeds {max_depth}"
                    )));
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

fn strip_jsonc(raw: &str) -> Result<String, RemoteError> {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    let mut in_str = false;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
        } else if c == '/' && chars.get(i + 1) == Some(&'/') {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < chars.len() {
                if chars[i] == '*' && chars[i + 1] == '/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(RemoteError::InvalidInput(
                    "unterminated block comment in devcontainer.json".to_owned(),
                ));
            }
            out.push(' ');
        } else {
            out.push(c);
            i += 1;
        }
    }
    Ok(out)
}

fn parse_argv_field(val: Option<&Value>, max_items: usize) -> Result<Vec<String>, RemoteError> {
    match val {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            if items.len() > max_items {
                return Err(RemoteError::InvalidInput(format!(
                    "devcontainer array field exceeds {max_items} items"
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    RemoteError::InvalidInput("hook argv must be strings".to_owned())
                })?;
                if s.is_empty() || s.len() > MAX_FIELD_BYTES || has_bad_text(s) {
                    return Err(RemoteError::InvalidInput(
                        "empty, oversized, control, or invisible character rejected in argv"
                            .to_owned(),
                    ));
                }
                out.push(s.to_owned());
            }
            Ok(out)
        }
        Some(Value::String(s)) => {
            if s.trim().is_empty() || s.len() > MAX_FIELD_BYTES || has_bad_text(s) {
                return Err(RemoteError::InvalidInput(
                    "empty, oversized, control, or invisible character rejected in hook command"
                        .to_owned(),
                ));
            }
            // Store as single literal token without invoking a shell.
            Ok(vec![s.clone()])
        }
        Some(_) => Err(RemoteError::InvalidInput(
            "devcontainer lifecycle command must be string or argv array".to_owned(),
        )),
    }
}

fn normalize_host_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    let is_abs = trimmed.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if is_abs {
        if parts.is_empty() {
            String::new()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

fn is_dangerous_mount(mount: &str) -> bool {
    if mount.trim().is_empty()
        || has_bad_text(mount)
        || mount.contains('\\')
        || mount.contains("..")
    {
        return true;
    }
    let lower = mount.to_ascii_lowercase();
    if lower.contains("docker.sock")
        || lower.contains("containerd.sock")
        || lower.contains("podman.sock")
        || lower.contains("crio.sock")
        || lower.contains("/.ssh")
    {
        return true;
    }

    let mut source_paths: Vec<String> = Vec::new();
    let first_colon = mount.split(':').next().unwrap_or("");
    if !first_colon.contains('=') && mount.contains(':') {
        source_paths.push(normalize_host_path(first_colon));
    } else {
        let mut src_count = 0usize;
        for part in mount.split(',') {
            if let Some((k, v)) = part.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                if key == "source" || key == "src" {
                    src_count = src_count.saturating_add(1);
                    if src_count > 1 {
                        return true;
                    }
                    source_paths.push(normalize_host_path(v));
                }
            }
        }
    }

    const FORBIDDEN_EXACT: &[&str] = &[
        "",
        "/etc",
        "/private/etc",
        "/proc",
        "/sys",
        "/dev",
        "/root",
        "/var/run",
        "/private/var/run",
        "/var/lib/docker",
        "/var/lib/containerd",
        "/var/lib/podman",
        "/run",
        "/boot",
        "/sbin",
        "/usr/sbin",
    ];
    const FORBIDDEN_PREFIX: &[&str] = &[
        "/proc/",
        "/sys/",
        "/dev/",
        "/var/run/",
        "/private/var/run/",
        "/var/lib/docker/",
        "/var/lib/containerd/",
        "/var/lib/podman/",
        "/run/",
        "/etc/",
        "/private/etc/",
        "/root/",
        "/boot/",
    ];
    for src in source_paths {
        let src_lower = src.to_ascii_lowercase();
        if src_lower.contains("/.ssh")
            || src_lower.ends_with("/.ssh")
            || FORBIDDEN_EXACT.contains(&src_lower.as_str())
            || FORBIDDEN_PREFIX.iter().any(|p| src_lower.starts_with(p))
        {
            return true;
        }
    }
    false
}

fn is_dangerous_cap(cap_raw: &str) -> bool {
    let lower = cap_raw.trim().to_ascii_lowercase();
    let cap = lower.strip_prefix("cap_").unwrap_or(lower.as_str());
    matches!(
        cap,
        "all"
            | "sys_admin"
            | "sys_ptrace"
            | "sys_module"
            | "sys_rawio"
            | "dac_override"
            | "dac_read_search"
            | "net_admin"
            | "net_raw"
            | "bpf"
            | "perfmon"
            | "sys_boot"
            | "mknod"
    )
}

fn is_dangerous_security_opt(opt_raw: &str) -> bool {
    let lower = opt_raw.trim().to_ascii_lowercase();
    lower.contains("unconfined")
        || lower.contains("label=disable")
        || lower.contains("label:disable")
        || lower.contains("no-new-privileges:false")
        || lower.contains("no-new-privileges=false")
}

fn is_root_user_arg(val: &str) -> bool {
    let first = val.trim().split(':').next().unwrap_or("");
    first == "0" || first.eq_ignore_ascii_case("root")
}

fn validate_run_args(run_args: &[String]) -> Result<(), RemoteError> {
    if run_args.len() > MAX_RUN_ARGS {
        return Err(RemoteError::InvalidInput(format!(
            "runArgs exceeds {MAX_RUN_ARGS} entries"
        )));
    }
    let mut i = 0usize;
    while i < run_args.len() {
        let arg = &run_args[i];
        if arg.is_empty() || arg.len() > MAX_FIELD_BYTES || has_bad_text(arg) {
            return Err(RemoteError::InvalidInput("invalid runArg entry".to_owned()));
        }
        let trimmed = arg.trim();
        let lower = trimmed.to_ascii_lowercase();

        if lower == "--privileged" {
            return Err(RemoteError::InvalidInput(
                "unsafe devcontainer runArg rejected: `--privileged`".to_owned(),
            ));
        }
        if let Some(val) = lower.strip_prefix("--privileged=")
            && val != "false"
            && val != "0"
        {
            return Err(RemoteError::InvalidInput(format!(
                "unsafe devcontainer runArg rejected: `{arg}`"
            )));
        }

        if lower == "--volumes-from"
            || lower.starts_with("--volumes-from=")
            || lower == "--entrypoint"
            || lower.starts_with("--entrypoint=")
            || lower == "--cgroup-parent"
            || lower.starts_with("--cgroup-parent=")
        {
            return Err(RemoteError::InvalidInput(format!(
                "unsafe devcontainer runArg rejected: `{arg}`"
            )));
        }

        if let Some(val) = lower
            .strip_prefix("--user=")
            .or_else(|| lower.strip_prefix("-u="))
        {
            if is_root_user_arg(val) {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe root user runArg rejected: `{arg}`"
                )));
            }
        } else if lower == "--user" || lower == "-u" {
            let Some(next) = run_args.get(i + 1) else {
                return Err(RemoteError::InvalidInput(format!(
                    "missing value for `{arg}`"
                )));
            };
            if is_root_user_arg(next) {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe root user runArg rejected: `{arg} {next}`"
                )));
            }
            i += 1;
            i += 1;
            continue;
        }

        const HOST_NS_FLAGS: &[&str] = &[
            "--pid",
            "--net",
            "--network",
            "--ipc",
            "--uts",
            "--userns",
            "--cgroupns",
        ];
        if let Some((flag, val)) = lower.split_once('=') {
            let v = val.trim();
            if HOST_NS_FLAGS.contains(&flag) && (v == "host" || v.starts_with("container:")) {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe devcontainer namespace runArg rejected: `{arg}`"
                )));
            }
        } else if HOST_NS_FLAGS.contains(&lower.as_str()) {
            let Some(next_raw) = run_args.get(i + 1) else {
                return Err(RemoteError::InvalidInput(format!(
                    "missing value for `{arg}`"
                )));
            };
            let next = next_raw.trim().to_ascii_lowercase();
            if next == "host" || next.starts_with("container:") {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe devcontainer namespace runArg rejected: `{arg} {next_raw}`"
                )));
            }
            i += 1;
        }

        if lower == "--device"
            || lower.starts_with("--device=")
            || lower == "--device-cgroup-rule"
            || lower.starts_with("--device-cgroup-rule=")
            || lower == "--gpus"
            || lower.starts_with("--gpus=")
        {
            return Err(RemoteError::InvalidInput(format!(
                "unsafe devcontainer device runArg rejected: `{arg}`"
            )));
        }

        if let Some(cap) = lower.strip_prefix("--cap-add=") {
            if is_dangerous_cap(cap) {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe devcontainer capability rejected: `{arg}`"
                )));
            }
        } else if lower == "--cap-add" {
            let Some(next) = run_args.get(i + 1) else {
                return Err(RemoteError::InvalidInput(
                    "missing value for --cap-add".to_owned(),
                ));
            };
            if is_dangerous_cap(next) {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe devcontainer capability rejected: `--cap-add {next}`"
                )));
            }
            i += 1;
        } else if let Some(opt) = lower.strip_prefix("--security-opt=") {
            if is_dangerous_security_opt(opt) {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe devcontainer security-opt rejected: `{arg}`"
                )));
            }
        } else if lower == "--security-opt" {
            let Some(next) = run_args.get(i + 1) else {
                return Err(RemoteError::InvalidInput(
                    "missing value for --security-opt".to_owned(),
                ));
            };
            if is_dangerous_security_opt(next) {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe devcontainer security-opt rejected: `--security-opt {next}`"
                )));
            }
            i += 1;
        } else if lower == "-v" || lower == "--volume" || lower == "--mount" {
            let Some(next) = run_args.get(i + 1) else {
                return Err(RemoteError::InvalidInput(format!(
                    "missing value for `{arg}`"
                )));
            };
            if is_dangerous_mount(next) {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe devcontainer mount rejected: `{next}`"
                )));
            }
            i += 1;
        } else if let Some(spec) = lower
            .strip_prefix("--volume=")
            .or_else(|| lower.strip_prefix("--mount="))
            .or_else(|| lower.strip_prefix("-v="))
        {
            if is_dangerous_mount(spec) {
                return Err(RemoteError::InvalidInput(format!(
                    "unsafe devcontainer mount rejected: `{arg}`"
                )));
            }
        } else if let Some(spec) = trimmed.strip_prefix("-v")
            && !spec.is_empty()
            && is_dangerous_mount(spec)
        {
            return Err(RemoteError::InvalidInput(format!(
                "unsafe devcontainer mount rejected: `{arg}`"
            )));
        }

        i += 1;
    }
    Ok(())
}

fn validate_devcontainer_spec(spec: &DevContainerSpec) -> Result<(), RemoteError> {
    if let Some(name) = spec.name.as_deref()
        && (name.len() > MAX_FIELD_BYTES || has_bad_text(name))
    {
        return Err(RemoteError::InvalidInput(
            "invalid devcontainer name".to_owned(),
        ));
    }
    if let Some(image) = spec.image.as_deref()
        && (image.trim().is_empty()
            || image.len() > MAX_FIELD_BYTES
            || image.starts_with('-')
            || image.chars().any(char::is_whitespace)
            || has_bad_text(image))
    {
        return Err(RemoteError::InvalidInput(
            "invalid devcontainer image".to_owned(),
        ));
    }
    if let Some(user) = spec.remote_user.as_deref()
        && (user.trim().is_empty()
            || user.len() > 256
            || user.starts_with('-')
            || user.chars().any(char::is_whitespace)
            || has_bad_text(user))
    {
        return Err(RemoteError::InvalidInput(
            "invalid devcontainer remoteUser".to_owned(),
        ));
    }
    if let Some(df) = spec.dockerfile.as_deref()
        && (df.trim().is_empty()
            || df.len() > MAX_FIELD_BYTES
            || df.starts_with('/')
            || df.starts_with('-')
            || df.contains('\\')
            || has_bad_text(df)
            || df
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == ".."))
    {
        return Err(RemoteError::InvalidInput(
            "invalid devcontainer build.dockerfile".to_owned(),
        ));
    }
    if let Some(wf) = spec.workspace_folder.as_deref()
        && (!wf.starts_with('/')
            || wf.len() > MAX_FIELD_BYTES
            || wf.contains('\\')
            || has_bad_text(wf)
            || wf.split('/').any(|seg| seg == ".."))
    {
        return Err(RemoteError::InvalidInput(
            "invalid devcontainer workspaceFolder".to_owned(),
        ));
    }
    if spec.forward_ports.len() > MAX_FORWARD_PORTS || spec.forward_ports.contains(&0) {
        return Err(RemoteError::InvalidInput(
            "invalid devcontainer forwardPorts".to_owned(),
        ));
    }
    validate_run_args(&spec.run_args)?;
    if spec.mounts.len() > MAX_MOUNTS {
        return Err(RemoteError::InvalidInput(format!(
            "mounts exceeds {MAX_MOUNTS} entries"
        )));
    }
    for mount in &spec.mounts {
        if mount.is_empty() || mount.len() > MAX_FIELD_BYTES || has_bad_text(mount) {
            return Err(RemoteError::InvalidInput(
                "invalid devcontainer mount entry".to_owned(),
            ));
        }
        if is_dangerous_mount(mount) {
            return Err(RemoteError::InvalidInput(format!(
                "unsafe devcontainer mount rejected: `{mount}`"
            )));
        }
    }
    for hook in [
        &spec.initialize_command,
        &spec.post_create_command,
        &spec.post_start_command,
    ] {
        if hook.len() > MAX_HOOK_ARGV {
            return Err(RemoteError::InvalidInput(format!(
                "devcontainer hook exceeds {MAX_HOOK_ARGV} entries"
            )));
        }
        for arg in hook {
            if arg.is_empty() || arg.len() > MAX_FIELD_BYTES || has_bad_text(arg) {
                return Err(RemoteError::InvalidInput(
                    "invalid devcontainer hook argument".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Parses `.devcontainer/devcontainer.json` strictly as passive data.
///
/// Rejects privileged `runArgs`, host namespace escapes, Docker socket mounts,
/// and control/BiDi characters.
pub fn parse_devcontainer_jsonc(raw: &str) -> Result<DevContainerSpec, RemoteError> {
    if raw.len() > MAX_DEVCONTAINER_BYTES {
        return Err(RemoteError::InvalidInput(format!(
            "devcontainer.json exceeds {MAX_DEVCONTAINER_BYTES} bytes"
        )));
    }
    let clean = strip_jsonc(raw)?;
    precheck_json_depth(clean.as_bytes(), MAX_JSON_DEPTH)?;
    let root: Value = serde_json::from_str(&clean)
        .map_err(|e| RemoteError::InvalidInput(format!("invalid devcontainer JSON: {e}")))?;
    let obj = root.as_object().ok_or_else(|| {
        RemoteError::InvalidInput("devcontainer.json root must be object".to_owned())
    })?;

    let opt_str = |key: &str| -> Result<Option<String>, RemoteError> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => {
                if has_bad_text(s) {
                    return Err(RemoteError::InvalidInput(format!(
                        "forbidden character in `{key}`"
                    )));
                }
                Ok(Some(s.clone()))
            }
            Some(_) => Err(RemoteError::InvalidInput(format!(
                "`{key}` must be a string"
            ))),
        }
    };

    let mut forward_ports = Vec::new();
    match obj.get("forwardPorts") {
        None | Some(Value::Null) => {}
        Some(Value::Array(ports)) => {
            if ports.len() > MAX_FORWARD_PORTS {
                return Err(RemoteError::InvalidInput(format!(
                    "forwardPorts exceeds {MAX_FORWARD_PORTS}"
                )));
            }
            for p in ports {
                let n = p.as_u64().ok_or_else(|| {
                    RemoteError::InvalidInput("forwardPorts entries must be u16".to_owned())
                })?;
                let port = u16::try_from(n)
                    .map_err(|_| RemoteError::InvalidInput("port out of u16 range".to_owned()))?;
                if port == 0 {
                    return Err(RemoteError::InvalidInput("port 0 rejected".to_owned()));
                }
                forward_ports.push(port);
            }
        }
        Some(_) => {
            return Err(RemoteError::InvalidInput(
                "forwardPorts must be an array".to_owned(),
            ));
        }
    }

    let run_args = parse_argv_field(obj.get("runArgs"), MAX_RUN_ARGS)?;
    let mounts = parse_argv_field(obj.get("mounts"), MAX_MOUNTS)?;

    let dockerfile = match obj.get("build") {
        None | Some(Value::Null) => None,
        Some(Value::Object(b)) => match b.get("dockerfile") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(RemoteError::InvalidInput(
                    "build.dockerfile must be a string".to_owned(),
                ));
            }
        },
        Some(_) => {
            return Err(RemoteError::InvalidInput(
                "build must be an object".to_owned(),
            ));
        }
    };

    let spec = DevContainerSpec {
        name: opt_str("name")?,
        image: opt_str("image")?,
        dockerfile,
        forward_ports,
        remote_user: opt_str("remoteUser")?,
        workspace_folder: opt_str("workspaceFolder")?,
        initialize_command: parse_argv_field(obj.get("initializeCommand"), MAX_HOOK_ARGV)?,
        post_create_command: parse_argv_field(obj.get("postCreateCommand"), MAX_HOOK_ARGV)?,
        post_start_command: parse_argv_field(obj.get("postStartCommand"), MAX_HOOK_ARGV)?,
        run_args,
        mounts,
    };
    validate_devcontainer_spec(&spec)?;
    Ok(spec)
}

/// Builds a trust-gated [`DevContainerSessionPlan`].
///
/// Refuses lifecycle hooks unless an explicit [`DevContainerTrustGrant`] with
/// `allow_lifecycle_hooks == true` is supplied.
pub fn plan_devcontainer_session(
    spec: &DevContainerSpec,
    grant: Option<&DevContainerTrustGrant>,
) -> Result<DevContainerSessionPlan, RemoteError> {
    validate_devcontainer_spec(spec)?;
    let hooks: Vec<Vec<String>> = [
        &spec.initialize_command,
        &spec.post_create_command,
        &spec.post_start_command,
    ]
    .into_iter()
    .filter(|h| !h.is_empty())
    .cloned()
    .collect();

    if !hooks.is_empty() {
        let allowed = grant.is_some_and(|g| {
            g.allow_lifecycle_hooks
                && !g.approved_by.trim().is_empty()
                && g.approved_by == g.approved_by.trim()
                && g.approved_by.len() <= 256
                && !has_bad_text(&g.approved_by)
                && !g.workspace_digest.trim().is_empty()
                && g.workspace_digest == g.workspace_digest.trim()
                && g.workspace_digest.len() <= 256
                && !has_bad_text(&g.workspace_digest)
        });
        if !allowed {
            return Err(RemoteError::ApprovalRequired(
                "DevContainer lifecycle hooks require explicit trust grant".to_owned(),
            ));
        }
    }

    Ok(DevContainerSessionPlan {
        image: spec.image.clone(),
        dockerfile: spec.dockerfile.clone(),
        remote_user: spec.remote_user.clone(),
        workspace_folder: spec
            .workspace_folder
            .clone()
            .unwrap_or_else(|| "/workspaces/project".to_owned()),
        forward_ports: spec.forward_ports.clone(),
        run_args: spec.run_args.clone(),
        mounts: spec.mounts.clone(),
        approved_hooks: hooks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dangerous_mount_blocks_dot_segments_duplicate_sources_and_quoted_paths() {
        for bad in [
            r#"{ "mounts": ["/./:/host-root"] }"#,
            r#"{ "mounts": ["/./etc:/host-etc"] }"#,
            r#"{ "mounts": ["/./var/run:/host-run"] }"#,
            r#"{ "mounts": ["type=bind,source=/./,target=/host-root"] }"#,
            r#"{ "mounts": ["type=bind,source=/./etc/shadow,target=/mnt"] }"#,
            r#"{ "mounts": ["type=bind,source=/safe/dir,src=/etc/shadow,target=/mnt"] }"#,
            r#"{ "mounts": ["type=bind,source=\"/etc/shadow\",target=/mnt"] }"#,
            r#"{ "runArgs": ["-v/./etc:/host-etc"] }"#,
            r#"{ "runArgs": [" -v/etc:/host-etc"] }"#,
        ] {
            assert!(
                parse_devcontainer_jsonc(bad).is_err(),
                "expected mount bypass rejected: {bad}"
            );
        }

        let ok = parse_devcontainer_jsonc(
            r#"{ "mounts": ["type=bind,source=/workspaces/project,target=/work"] }"#,
        );
        assert!(ok.is_ok(), "legitimate workspace mount should pass");
    }
}
