//! Tasks runner (`.srx/tasks.toml`, one-way `.vscode/tasks.json` import, problem matchers),
//! multi-root workspace manifests, profile templates, and Workspace Trust store
//! (`FF-150`, `FF-152`).
//!
//! Security posture:
//! - Untrusted or restricted workspaces never resolve runnable task plans.
//! - Imported VS Code `runOn: "folderOpen"` triggers are always neutralized (`auto_run_denied = true`).
//! - Task commands carry explicit `argv` without implicit `/bin/sh -c` wrapping.
//! - Forbidden environment injection keys and secret literals fail closed.

use crate::{is_bidi_override, is_invisible_format};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use thiserror::Error;

/// Maximum input bytes accepted for `.srx/tasks.toml` or `.vscode/tasks.json` (`1 MiB`).
pub const MAX_TASKS_MANIFEST_BYTES: usize = 1024 * 1024;
/// Maximum tasks declared in a single [`TasksManifest`].
pub const MAX_TASKS_PER_MANIFEST: usize = 256;
/// Maximum arguments per task command.
pub const MAX_TASK_ARGS: usize = 128;
/// Maximum environment overrides per task.
pub const MAX_TASK_ENV_ENTRIES: usize = 64;
/// Maximum dependency edges per task.
pub const MAX_TASK_DEPENDS: usize = 32;
/// Maximum roots inside a [`MultiRootWorkspaceManifest`].
pub const MAX_WORKSPACE_ROOTS: usize = 64;
/// Maximum profiles managed by [`ProfileRegistry`].
pub const MAX_PROFILES: usize = 64;
/// Maximum trust audit entries retained by [`WorkspaceTrustStore`].
pub const MAX_TRUST_AUDIT_ENTRIES: usize = 512;
/// Maximum workspace entries retained by [`WorkspaceTrustStore`].
pub const MAX_TRUST_WORKSPACES: usize = 1_024;
/// Maximum byte length allowed for one expanded `$ZED_*` task argument.
pub const MAX_EXPANDED_ARG_BYTES: usize = 8_192;
const MAX_TASKS_JSON_DEPTH: usize = 32;

/// Forbidden task environment keys that enable dynamic loader or shell injection.
pub const FORBIDDEN_TASK_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "PATH",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "NODE_OPTIONS",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "IFS",
    "SHELLOPTS",
    "BASHOPTS",
    "PROMPT_COMMAND",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONINSPECT",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JVM_OPTS",
    "DOTNET_STARTUP_HOOKS",
    "GCONV_PATH",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "SSLKEYLOGFILE",
    "ELECTRON_RUN_AS_NODE",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "CURL_HOME",
];

/// Errors emitted by tasks, multi-root workspace, profile, and trust helpers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TaskError {
    #[error("input exceeds {cap} byte cap: {actual}")]
    OversizedInput { actual: usize, cap: usize },
    #[error("parse error: {0}")]
    Parse(String),
    #[error("invalid field `{field}`: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("forbidden environment key `{0}`")]
    ForbiddenEnvKey(String),
    #[error("secret detected in `{0}`")]
    SecretDetected(&'static str),
    #[error("task `{0}` not found")]
    TaskNotFound(String),
    #[error("task dependency cycle involving `{0}`")]
    DependencyCycle(String),
    #[error("workspace trust required for `{workspace}` (state: {state:?})")]
    WorkspaceNotTrusted {
        workspace: String,
        state: WorkspaceTrustDecision,
    },
    #[error("explicit user confirmation required to trust workspace `{0}`")]
    TrustConfirmationRequired(String),
    #[error("cap exceeded for `{kind}`: {cap}")]
    CapExceeded { kind: &'static str, cap: usize },
    #[error("profile `{0}` not found")]
    ProfileNotFound(String),
    #[error("cannot delete built-in profile `{0}`")]
    BuiltinProfileProtected(String),
}

fn has_bad_text(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_control() || is_bidi_override(c) || is_invisible_format(c))
}

fn validate_label(field: &'static str, value: &str, max_len: usize) -> Result<(), TaskError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(TaskError::InvalidField {
            field,
            reason: format!("length must be in 1..={max_len}"),
        });
    }
    if has_bad_text(value) {
        return Err(TaskError::InvalidField {
            field,
            reason: "control or invisible/BiDi character rejected".to_owned(),
        });
    }
    Ok(())
}

fn validate_no_secret(field: &'static str, value: &str) -> Result<(), TaskError> {
    let matcher = LinearSecretMatcher::default();
    if matches!(
        matcher.scan(value.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(TaskError::SecretDetected(field));
    }
    Ok(())
}

fn precheck_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), TaskError> {
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for &b in bytes {
        if b == 0 {
            return Err(TaskError::Parse(
                "JSON payload contains embedded NUL byte".to_owned(),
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
                    return Err(TaskError::Parse(format!(
                        "JSON nesting depth exceeds {max_depth}"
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

fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    upper.starts_with("DYLD_")
        || upper.starts_with("LD_")
        || (upper.starts_with("CARGO_TARGET_") && upper.ends_with("_RUNNER"))
        || matches!(
            upper.as_str(),
            "RUSTFLAGS"
                | "CARGO_BUILD_RUSTFLAGS"
                | "CARGO_ENCODED_RUSTFLAGS"
                | "GIT_TEMPLATE_DIR"
                | "GIT_EXTERNAL_DIFF"
                | "GIT_CONFIG_GLOBAL"
                | "GIT_CONFIG_SYSTEM"
                | "PYTHONHOME"
                | "PYTHONUSERBASE"
                | "NODE_PATH"
                | "CDPATH"
                | "PS4"
        )
        || FORBIDDEN_TASK_ENV_KEYS
            .iter()
            .any(|banned| upper == *banned)
}

fn validate_relative_or_clean_path(field: &'static str, raw: &str) -> Result<(), TaskError> {
    if raw.trim().is_empty() || raw.len() > 1_024 {
        return Err(TaskError::InvalidField {
            field,
            reason: "path must be 1..=1024 bytes".to_owned(),
        });
    }
    if raw.contains('\\') || has_bad_text(raw) {
        return Err(TaskError::InvalidField {
            field,
            reason: "backslash or control/BiDi character rejected".to_owned(),
        });
    }
    for comp in Path::new(raw).components() {
        if matches!(comp, Component::ParentDir | Component::Prefix(_)) {
            return Err(TaskError::InvalidField {
                field,
                reason: "parent traversal or prefix rejected".to_owned(),
            });
        }
    }
    Ok(())
}

/// Logical category of a workspace task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskGroup {
    Build,
    Test,
    Clean,
    #[default]
    None,
}

/// Terminal presentation rules for a task run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskPresentation {
    #[serde(default = "default_true")]
    pub reveal: bool,
    #[serde(default)]
    pub focus: bool,
    #[serde(default)]
    pub clear_before_run: bool,
    #[serde(default)]
    pub silent: bool,
}

impl Default for TaskPresentation {
    fn default() -> Self {
        Self {
            reveal: true,
            focus: false,
            clear_before_run: false,
            silent: false,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Diagnostic severity extracted by a problem matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemSeverity {
    Error,
    Warning,
    Info,
}

/// Deterministic built-in problem matcher kinds (zero regex dependency).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemMatcherKind {
    Rustc,
    GccClang,
    TscEslint,
}

/// Single diagnostic parsed from task output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedProblem {
    pub matcher: ProblemMatcherKind,
    pub path: String,
    pub line: u32,
    pub column: u32,
    pub severity: ProblemSeverity,
    pub code: Option<String>,
    pub message: String,
}

fn parse_severity(word: &str) -> Option<ProblemSeverity> {
    let lower = word.trim().to_ascii_lowercase();
    if lower == "error" || lower == "fatal error" {
        Some(ProblemSeverity::Error)
    } else if lower == "warning" || lower == "warn" {
        Some(ProblemSeverity::Warning)
    } else if lower == "note" || lower == "info" || lower == "help" {
        Some(ProblemSeverity::Info)
    } else {
        None
    }
}

fn parse_path_line_col_colon(line: &str) -> Option<(String, u32, u32, ProblemSeverity, String)> {
    // Handles `src/main.rs:12:5: error: message` and `  --> src/main.rs:12:5` (caller supplies severity separately).
    let bytes = line.as_bytes();
    let mut colon_positions = Vec::new();
    for (idx, b) in bytes.iter().enumerate() {
        if *b == b':' {
            colon_positions.push(idx);
        }
    }
    if colon_positions.len() < 4 {
        return None;
    }
    let path = line.get(..colon_positions[0])?.trim();
    if path.is_empty() || has_bad_text(path) {
        return None;
    }
    let line_no = line
        .get(colon_positions[0] + 1..colon_positions[1])?
        .trim()
        .parse::<u32>()
        .ok()?;
    let col_no = line
        .get(colon_positions[1] + 1..colon_positions[2])?
        .trim()
        .parse::<u32>()
        .ok()?;
    let sev_raw = line.get(colon_positions[2] + 1..colon_positions[3])?.trim();
    let severity = parse_severity(sev_raw)?;
    let msg = line.get(colon_positions[3] + 1..)?.trim();
    if msg.is_empty() {
        return None;
    }
    Some((path.to_owned(), line_no, col_no, severity, msg.to_owned()))
}

fn parse_rustc_bracket_code(text: &str) -> (ProblemSeverity, Option<String>, Option<String>) {
    let trimmed = text.trim();
    for (prefix, sev) in [
        ("error[", ProblemSeverity::Error),
        ("warning[", ProblemSeverity::Warning),
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix)
            && let Some(end) = rest.find("]:")
        {
            let code = rest.get(..end).map(str::to_owned);
            let msg = rest.get(end + 2..).map(|s| s.trim().to_owned());
            return (sev, code, msg);
        }
    }
    (ProblemSeverity::Error, None, None)
}

/// Matches a single stdout/stderr line against a built-in [`ProblemMatcherKind`].
pub fn match_problem_line(kind: ProblemMatcherKind, line: &str) -> Option<MatchedProblem> {
    let clean = line.trim_end_matches(['\r', '\n']);
    if clean.is_empty() || clean.len() > 4_096 {
        return None;
    }
    match kind {
        ProblemMatcherKind::Rustc => {
            if let Some((path, ln, col, sev, msg)) = parse_path_line_col_colon(clean) {
                return Some(MatchedProblem {
                    matcher: kind,
                    path,
                    line: ln,
                    column: col,
                    severity: sev,
                    code: None,
                    message: msg,
                });
            }
            // Also support rustc `src/lib.rs:10:4: error[E0308]: mismatched types`
            let mut parts = clean.splitn(4, ':');
            let path = parts.next()?.trim();
            let ln = parts.next()?.trim().parse::<u32>().ok()?;
            let col = parts.next()?.trim().parse::<u32>().ok()?;
            let rest = parts.next()?.trim();
            if path.is_empty() || has_bad_text(path) {
                return None;
            }
            let (severity, code, maybe_msg) = parse_rustc_bracket_code(rest);
            let message = maybe_msg?;
            if message.is_empty() {
                return None;
            }
            Some(MatchedProblem {
                matcher: kind,
                path: path.to_owned(),
                line: ln,
                column: col,
                severity,
                code,
                message,
            })
        }
        ProblemMatcherKind::GccClang => {
            let (path, ln, col, severity, message) = parse_path_line_col_colon(clean)?;
            Some(MatchedProblem {
                matcher: kind,
                path,
                line: ln,
                column: col,
                severity,
                code: None,
                message,
            })
        }
        ProblemMatcherKind::TscEslint => {
            // `src/app.ts(14,7): error TS2322: Type 'number' is not assignable.`
            if let Some(open) = clean.find('(')
                && let Some(close_rel) = clean.get(open + 1..)?.find("):")
            {
                let close = open + 1 + close_rel;
                let path = clean.get(..open)?.trim();
                if path.is_empty() || has_bad_text(path) {
                    return None;
                }
                let coords = clean.get(open + 1..close)?;
                let (ln_s, col_s) = coords.split_once(',')?;
                let ln = ln_s.trim().parse::<u32>().ok()?;
                let col = col_s.trim().parse::<u32>().ok()?;
                let after = clean.get(close + 2..)?.trim();
                let (head, msg) = after.split_once(':')?;
                let mut tokens = head.split_whitespace();
                let sev = parse_severity(tokens.next()?)?;
                let code = tokens.next().map(str::to_owned);
                let message = msg.trim();
                if message.is_empty() {
                    return None;
                }
                return Some(MatchedProblem {
                    matcher: kind,
                    path: path.to_owned(),
                    line: ln,
                    column: col,
                    severity: sev,
                    code,
                    message: message.to_owned(),
                });
            }
            // Also accept eslint `src/app.ts:14:7: warning: Unexpected console`
            let (path, ln, col, severity, message) = parse_path_line_col_colon(clean)?;
            Some(MatchedProblem {
                matcher: kind,
                path,
                line: ln,
                column: col,
                severity,
                code: None,
                message,
            })
        }
    }
}

/// Declarative task entry stored in `.srx/tasks.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSpec {
    pub label: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub group: TaskGroup,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub problem_matchers: Vec<ProblemMatcherKind>,
    #[serde(default)]
    pub presentation: TaskPresentation,
    #[serde(default)]
    pub is_background: bool,
    /// Always `true` when imported from VS Code `runOn: "folderOpen"`.
    #[serde(default)]
    pub auto_run_denied: bool,
}

impl TaskSpec {
    /// Validates labels, bounds, paths, environment keys, and secret patterns.
    pub fn validate(&self) -> Result<(), TaskError> {
        validate_label("label", &self.label, 128)?;
        validate_label("command", &self.command, 512)?;
        if is_shell_wrapper_command(&self.command) {
            return Err(TaskError::InvalidField {
                field: "command",
                reason: format!("shell wrapper command `{}` rejected", self.command),
            });
        }
        validate_no_secret("command", &self.command)?;
        if self.args.len() > MAX_TASK_ARGS {
            return Err(TaskError::CapExceeded {
                kind: "task_args",
                cap: MAX_TASK_ARGS,
            });
        }
        for arg in &self.args {
            if arg.len() > 2_048 || has_bad_text(arg) {
                return Err(TaskError::InvalidField {
                    field: "args",
                    reason: "arg invalid or contains control/BiDi chars".to_owned(),
                });
            }
            validate_no_secret("args", arg)?;
        }
        if let Some(cwd) = &self.cwd {
            validate_relative_or_clean_path("cwd", cwd)?;
        }
        if self.env.len() > MAX_TASK_ENV_ENTRIES {
            return Err(TaskError::CapExceeded {
                kind: "task_env",
                cap: MAX_TASK_ENV_ENTRIES,
            });
        }
        for (k, v) in &self.env {
            validate_label("env_key", k, 128)?;
            if k.contains('=') || k.chars().any(char::is_whitespace) {
                return Err(TaskError::InvalidField {
                    field: "env_key",
                    reason: "env key must not contain '=' or whitespace".to_owned(),
                });
            }
            if is_forbidden_env_key(k) {
                return Err(TaskError::ForbiddenEnvKey(k.clone()));
            }
            if v.len() > 4_096 || has_bad_text(v) {
                return Err(TaskError::InvalidField {
                    field: "env_value",
                    reason: "value invalid or contains control/BiDi chars".to_owned(),
                });
            }
            validate_no_secret("env_value", v)?;
        }
        if self.depends_on.len() > MAX_TASK_DEPENDS {
            return Err(TaskError::CapExceeded {
                kind: "task_depends",
                cap: MAX_TASK_DEPENDS,
            });
        }
        for dep in &self.depends_on {
            validate_label("depends_on", dep, 128)?;
        }
        Ok(())
    }
}

/// Workspace tasks manifest stored at `.srx/tasks.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TasksManifest {
    #[serde(default = "default_schema_ver")]
    pub version: u32,
    #[serde(default)]
    pub tasks: Vec<TaskSpec>,
}

const fn default_schema_ver() -> u32 {
    1
}

impl Default for TasksManifest {
    fn default() -> Self {
        Self {
            version: 1,
            tasks: Vec::new(),
        }
    }
}

impl TasksManifest {
    /// Parses and validates a `.srx/tasks.toml` document.
    pub fn from_toml(raw: &str) -> Result<Self, TaskError> {
        if raw.len() > MAX_TASKS_MANIFEST_BYTES {
            return Err(TaskError::OversizedInput {
                actual: raw.len(),
                cap: MAX_TASKS_MANIFEST_BYTES,
            });
        }
        let manifest: Self = toml::from_str(raw).map_err(|e| TaskError::Parse(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates task count, uniqueness, and per-task invariants.
    pub fn validate(&self) -> Result<(), TaskError> {
        if self.tasks.len() > MAX_TASKS_PER_MANIFEST {
            return Err(TaskError::CapExceeded {
                kind: "tasks",
                cap: MAX_TASKS_PER_MANIFEST,
            });
        }
        let mut seen = BTreeSet::new();
        for task in &self.tasks {
            task.validate()?;
            if !seen.insert(task.label.as_str()) {
                return Err(TaskError::InvalidField {
                    field: "label",
                    reason: format!("duplicate task label `{}`", task.label),
                });
            }
        }
        Ok(())
    }

    /// Serializes this manifest to TOML text after validating invariants.
    pub fn to_toml(&self) -> Result<String, TaskError> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|e| TaskError::Parse(e.to_string()))
    }

    /// Looks up a task by exact label.
    pub fn get(&self, label: &str) -> Option<&TaskSpec> {
        self.tasks.iter().find(|t| t.label == label)
    }
}

/// Confined execution plan handed to `srx-sandbox` and `srx-pty` (never implicit `/bin/sh -c`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRunPlan {
    pub label: String,
    pub program: String,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub problem_matchers: Vec<ProblemMatcherKind>,
    pub is_background: bool,
    pub group: TaskGroup,
}

/// Resolves a task and its `depends_on` DAG into topological execution order.
///
/// Fails closed unless `trust` equals [`WorkspaceTrustDecision::Trusted`].
pub fn resolve_task_order(
    manifest: &TasksManifest,
    target_label: &str,
    workspace_id: &str,
    trust: WorkspaceTrustDecision,
) -> Result<Vec<TaskRunPlan>, TaskError> {
    if trust != WorkspaceTrustDecision::Trusted {
        return Err(TaskError::WorkspaceNotTrusted {
            workspace: workspace_id.to_owned(),
            state: trust,
        });
    }
    manifest.validate()?;
    let index: BTreeMap<&str, &TaskSpec> = manifest
        .tasks
        .iter()
        .map(|t| (t.label.as_str(), t))
        .collect();
    if !index.contains_key(target_label) {
        return Err(TaskError::TaskNotFound(target_label.to_owned()));
    }

    fn visit<'a>(
        label: &'a str,
        index: &BTreeMap<&'a str, &'a TaskSpec>,
        visiting: &mut BTreeSet<&'a str>,
        visited: &mut BTreeSet<&'a str>,
        out: &mut Vec<TaskRunPlan>,
    ) -> Result<(), TaskError> {
        if visited.contains(label) {
            return Ok(());
        }
        if !visiting.insert(label) {
            return Err(TaskError::DependencyCycle(label.to_owned()));
        }
        let spec = index
            .get(label)
            .copied()
            .ok_or_else(|| TaskError::TaskNotFound(label.to_owned()))?;
        for dep in &spec.depends_on {
            let dep_key = index
                .get_key_value(dep.as_str())
                .map(|(k, _)| *k)
                .ok_or_else(|| TaskError::TaskNotFound(dep.clone()))?;
            visit(dep_key, index, visiting, visited, out)?;
        }
        visiting.remove(label);
        visited.insert(label);
        out.push(TaskRunPlan {
            label: spec.label.clone(),
            program: spec.command.clone(),
            argv: spec.args.clone(),
            cwd: spec.cwd.clone(),
            env: spec.env.clone(),
            problem_matchers: spec.problem_matchers.clone(),
            is_background: spec.is_background,
            group: spec.group,
        });
        Ok(())
    }

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    let target_key = index
        .get_key_value(target_label)
        .map(|(k, _)| *k)
        .ok_or_else(|| TaskError::TaskNotFound(target_label.to_owned()))?;
    visit(target_key, &index, &mut visiting, &mut visited, &mut out)?;
    Ok(out)
}

/// Strips JSONC `//` line comments, `/* */` block comments, and trailing commas safely.
fn strip_jsonc(raw: &str) -> Result<String, TaskError> {
    let bytes = raw.as_bytes();
    let mut no_comments = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            let ch = raw[i..].chars().next().ok_or_else(|| {
                TaskError::Parse("invalid UTF-8 boundary in JSONC string".to_owned())
            })?;
            no_comments.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(TaskError::Parse("unterminated /* */ comment".to_owned()));
            }
            continue;
        }
        let ch = raw[i..]
            .chars()
            .next()
            .ok_or_else(|| TaskError::Parse("invalid UTF-8 boundary in JSONC".to_owned()))?;
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    // Strip trailing commas before `}` or `]`.
    let mut out = String::with_capacity(no_comments.len());
    let nb = no_comments.as_bytes();
    i = 0;
    in_str = false;
    escape = false;
    while i < nb.len() {
        let ch = no_comments[i..]
            .chars()
            .next()
            .ok_or_else(|| TaskError::Parse("invalid UTF-8 boundary".to_owned()))?;
        if in_str {
            out.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == ',' {
            let mut j = i + 1;
            while j < nb.len() && nb[j].is_ascii_whitespace() {
                j += 1;
            }
            if matches!(nb.get(j), Some(b'}' | b']')) {
                i += 1;
                continue;
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn map_vscode_group(value: Option<&Value>) -> TaskGroup {
    let raw = match value {
        Some(Value::String(s)) => s.as_str(),
        Some(Value::Object(obj)) => obj.get("kind").and_then(Value::as_str).unwrap_or(""),
        _ => "",
    };
    match raw.to_ascii_lowercase().as_str() {
        "build" => TaskGroup::Build,
        "test" => TaskGroup::Test,
        "clean" => TaskGroup::Clean,
        _ => TaskGroup::None,
    }
}

fn map_vscode_matcher(name: &str) -> Option<ProblemMatcherKind> {
    let lower = name.trim_start_matches('$').to_ascii_lowercase();
    if lower.contains("rustc") || lower.contains("cargo") {
        Some(ProblemMatcherKind::Rustc)
    } else if lower.contains("gcc") || lower.contains("clang") || lower.contains("cpp") {
        Some(ProblemMatcherKind::GccClang)
    } else if lower.contains("tsc") || lower.contains("eslint") || lower.contains("ts") {
        Some(ProblemMatcherKind::TscEslint)
    } else {
        None
    }
}

/// Passive one-way `.vscode/tasks.json` importer.
///
/// Always forces `auto_run_denied = true` so `runOn: "folderOpen"` never executes automatically.
pub fn import_vscode_tasks_jsonc(raw: &str) -> Result<TasksManifest, TaskError> {
    if raw.len() > MAX_TASKS_MANIFEST_BYTES {
        return Err(TaskError::OversizedInput {
            actual: raw.len(),
            cap: MAX_TASKS_MANIFEST_BYTES,
        });
    }
    let clean = strip_jsonc(raw)?;
    precheck_json_depth(clean.as_bytes(), MAX_TASKS_JSON_DEPTH)?;
    let root: Value = serde_json::from_str(&clean).map_err(|e| TaskError::Parse(e.to_string()))?;
    let arr = root
        .get("tasks")
        .and_then(Value::as_array)
        .ok_or_else(|| TaskError::Parse("missing `tasks` array".to_owned()))?;
    if arr.len() > MAX_TASKS_PER_MANIFEST {
        return Err(TaskError::CapExceeded {
            kind: "tasks",
            cap: MAX_TASKS_PER_MANIFEST,
        });
    }

    let mut tasks = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            return Err(TaskError::Parse("task entry must be an object".to_owned()));
        };
        let label = obj
            .get("label")
            .and_then(Value::as_str)
            .ok_or_else(|| TaskError::Parse("task missing `label`".to_owned()))?
            .to_owned();
        let command = obj
            .get("command")
            .and_then(Value::as_str)
            .ok_or_else(|| TaskError::Parse(format!("task `{label}` missing `command`")))?
            .to_owned();
        let args = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let cwd = obj
            .get("options")
            .and_then(Value::as_object)
            .and_then(|o| o.get("cwd"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut env = BTreeMap::new();
        if let Some(env_obj) = obj
            .get("options")
            .and_then(Value::as_object)
            .and_then(|o| o.get("env"))
            .and_then(Value::as_object)
        {
            for (k, v) in env_obj {
                if let Some(val) = v.as_str() {
                    env.insert(k.clone(), val.to_owned());
                }
            }
        }
        let depends_on = match obj.get("dependsOn") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        let problem_matchers = match obj.get("problemMatcher") {
            Some(Value::String(s)) => map_vscode_matcher(s).into_iter().collect(),
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .filter_map(map_vscode_matcher)
                .collect(),
            _ => Vec::new(),
        };
        let presentation = match obj.get("presentation").and_then(Value::as_object) {
            Some(p) => TaskPresentation {
                reveal: p
                    .get("reveal")
                    .and_then(Value::as_str)
                    .is_none_or(|r| !r.eq_ignore_ascii_case("never")),
                focus: p.get("focus").and_then(Value::as_bool).unwrap_or(false),
                clear_before_run: p.get("clear").and_then(Value::as_bool).unwrap_or(false),
                silent: p
                    .get("reveal")
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.eq_ignore_ascii_case("silent")),
            },
            None => TaskPresentation::default(),
        };
        let is_background = obj
            .get("isBackground")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let spec = TaskSpec {
            label,
            command,
            args,
            cwd,
            env,
            group: map_vscode_group(obj.get("group")),
            depends_on,
            problem_matchers,
            presentation,
            is_background,
            // Never permit imported `runOn: "folderOpen"` auto-execution.
            auto_run_denied: true,
        };
        spec.validate()?;
        tasks.push(spec);
    }

    let manifest = TasksManifest { version: 1, tasks };
    manifest.validate()?;
    Ok(manifest)
}

/// One root folder in a [`MultiRootWorkspaceManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRootEntry {
    pub name: String,
    pub path: String,
}

/// Multi-root workspace manifest stored at `.srx/workspace.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiRootWorkspaceManifest {
    #[serde(default = "default_schema_ver")]
    pub version: u32,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub roots: Vec<WorkspaceRootEntry>,
}

impl MultiRootWorkspaceManifest {
    /// Parses and validates a `.srx/workspace.toml` manifest.
    pub fn from_toml(raw: &str) -> Result<Self, TaskError> {
        if raw.len() > MAX_TASKS_MANIFEST_BYTES {
            return Err(TaskError::OversizedInput {
                actual: raw.len(),
                cap: MAX_TASKS_MANIFEST_BYTES,
            });
        }
        let manifest: Self = toml::from_str(raw).map_err(|e| TaskError::Parse(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates workspace root count, names, and path safety.
    pub fn validate(&self) -> Result<(), TaskError> {
        if let Some(name) = &self.name {
            validate_label("workspace_name", name, 128)?;
        }
        if self.roots.len() > MAX_WORKSPACE_ROOTS {
            return Err(TaskError::CapExceeded {
                kind: "workspace_roots",
                cap: MAX_WORKSPACE_ROOTS,
            });
        }
        let mut names = BTreeSet::new();
        for root in &self.roots {
            validate_label("root_name", &root.name, 128)?;
            validate_relative_or_clean_path("root_path", &root.path)?;
            if !names.insert(root.name.as_str()) {
                return Err(TaskError::InvalidField {
                    field: "root_name",
                    reason: format!("duplicate root name `{}`", root.name),
                });
            }
        }
        Ok(())
    }

    /// Serializes this manifest to TOML after validating invariants.
    pub fn to_toml(&self) -> Result<String, TaskError> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|e| TaskError::Parse(e.to_string()))
    }
}

/// Passive one-way VS Code `.code-workspace` JSONC importer.
pub fn import_vscode_workspace_jsonc(raw: &str) -> Result<MultiRootWorkspaceManifest, TaskError> {
    if raw.len() > MAX_TASKS_MANIFEST_BYTES {
        return Err(TaskError::OversizedInput {
            actual: raw.len(),
            cap: MAX_TASKS_MANIFEST_BYTES,
        });
    }
    let clean = strip_jsonc(raw)?;
    precheck_json_depth(clean.as_bytes(), MAX_TASKS_JSON_DEPTH)?;
    let root: Value = serde_json::from_str(&clean).map_err(|e| TaskError::Parse(e.to_string()))?;
    let folders = root
        .get("folders")
        .and_then(Value::as_array)
        .ok_or_else(|| TaskError::Parse("missing `folders` array".to_owned()))?;
    if folders.len() > MAX_WORKSPACE_ROOTS {
        return Err(TaskError::CapExceeded {
            kind: "workspace_roots",
            cap: MAX_WORKSPACE_ROOTS,
        });
    }
    let mut roots = Vec::with_capacity(folders.len());
    for (idx, item) in folders.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(TaskError::Parse(
                "folder entry must be an object".to_owned(),
            ));
        };
        let path = obj
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| TaskError::Parse("folder missing `path`".to_owned()))?
            .to_owned();
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                Path::new(&path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("root-{idx}"))
            });
        roots.push(WorkspaceRootEntry { name, path });
    }
    let manifest = MultiRootWorkspaceManifest {
        version: 1,
        name: None,
        roots,
    };
    manifest.validate()?;
    Ok(manifest)
}

/// Named editor/workbench profile template (`FF-150`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileTemplate {
    pub id: String,
    pub display_name: String,
    pub builtin: bool,
    pub layout_name: String,
    pub enabled_panels: Vec<String>,
    pub settings_overrides: BTreeMap<String, String>,
}

/// Registry of built-in and user-defined profile templates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRegistry {
    active_id: String,
    profiles: BTreeMap<String, ProfileTemplate>,
}

impl Default for ProfileRegistry {
    fn default() -> Self {
        let mut profiles = BTreeMap::new();
        for (id, display_name, layout_name, panels) in [
            (
                "default",
                "Default",
                "default",
                vec!["explorer", "search", "scm", "problems", "terminal"],
            ),
            ("minimal", "Minimal", "zen", vec!["terminal"]),
            (
                "review",
                "Review",
                "review",
                vec!["scm", "diff", "problems", "outline"],
            ),
            (
                "debug",
                "Debug",
                "debug",
                vec!["debug", "call_stack", "breakpoints", "console", "terminal"],
            ),
        ] {
            profiles.insert(
                id.to_owned(),
                ProfileTemplate {
                    id: id.to_owned(),
                    display_name: display_name.to_owned(),
                    builtin: true,
                    layout_name: layout_name.to_owned(),
                    enabled_panels: panels.into_iter().map(str::to_owned).collect(),
                    settings_overrides: BTreeMap::new(),
                },
            );
        }
        Self {
            active_id: "default".to_owned(),
            profiles,
        }
    }
}

impl ProfileRegistry {
    /// Returns the active profile ID.
    pub fn active_id(&self) -> &str {
        &self.active_id
    }

    /// Returns the active [`ProfileTemplate`].
    pub fn active(&self) -> Option<&ProfileTemplate> {
        self.profiles.get(&self.active_id)
    }

    /// Lists all profiles sorted by ID.
    pub fn list(&self) -> Vec<&ProfileTemplate> {
        self.profiles.values().collect()
    }

    /// Switches active profile to `id`.
    pub fn switch(&mut self, id: &str) -> Result<&ProfileTemplate, TaskError> {
        if !self.profiles.contains_key(id) {
            return Err(TaskError::ProfileNotFound(id.to_owned()));
        }
        self.active_id = id.to_owned();
        self.profiles
            .get(id)
            .ok_or_else(|| TaskError::ProfileNotFound(id.to_owned()))
    }

    /// Creates a new custom profile template.
    pub fn create(
        &mut self,
        id: impl Into<String>,
        display_name: impl Into<String>,
        layout_name: impl Into<String>,
        enabled_panels: Vec<String>,
    ) -> Result<(), TaskError> {
        if self.profiles.len() >= MAX_PROFILES {
            return Err(TaskError::CapExceeded {
                kind: "profiles",
                cap: MAX_PROFILES,
            });
        }
        let id = id.into();
        let display_name = display_name.into();
        let layout_name = layout_name.into();
        validate_label("profile_id", &id, 64)?;
        validate_label("display_name", &display_name, 128)?;
        validate_label("layout_name", &layout_name, 64)?;
        if self.profiles.contains_key(&id) {
            return Err(TaskError::InvalidField {
                field: "profile_id",
                reason: format!("profile `{id}` already exists"),
            });
        }
        self.profiles.insert(
            id.clone(),
            ProfileTemplate {
                id,
                display_name,
                builtin: false,
                layout_name,
                enabled_panels,
                settings_overrides: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Clones an existing profile under `new_id`.
    pub fn clone_profile(
        &mut self,
        source_id: &str,
        new_id: impl Into<String>,
        new_display_name: impl Into<String>,
    ) -> Result<(), TaskError> {
        let source = self
            .profiles
            .get(source_id)
            .cloned()
            .ok_or_else(|| TaskError::ProfileNotFound(source_id.to_owned()))?;
        self.create(
            new_id,
            new_display_name,
            source.layout_name,
            source.enabled_panels,
        )
    }

    /// Deletes a custom profile. Built-in profiles cannot be deleted.
    pub fn delete(&mut self, id: &str) -> Result<(), TaskError> {
        let Some(profile) = self.profiles.get(id) else {
            return Err(TaskError::ProfileNotFound(id.to_owned()));
        };
        if profile.builtin {
            return Err(TaskError::BuiltinProfileProtected(id.to_owned()));
        }
        self.profiles.remove(id);
        if self.active_id == id {
            self.active_id = "default".to_owned();
        }
        Ok(())
    }
}

/// Trust state for a workspace root (`FF-150`). Default is [`WorkspaceTrustDecision::Restricted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceTrustDecision {
    Trusted,
    #[default]
    Restricted,
    Untrusted,
}

impl WorkspaceTrustDecision {
    /// Returns the stricter of two trust states (parent inheritance may only restrict).
    pub const fn tighten(self, other: Self) -> Self {
        match (self, other) {
            (Self::Untrusted, _) | (_, Self::Untrusted) => Self::Untrusted,
            (Self::Restricted, _) | (_, Self::Restricted) => Self::Restricted,
            (Self::Trusted, Self::Trusted) => Self::Trusted,
        }
    }
}

/// Audit event recorded on every workspace trust transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAuditEvent {
    pub workspace: String,
    pub previous: WorkspaceTrustDecision,
    pub next: WorkspaceTrustDecision,
    pub reason: String,
    pub explicit_confirmation: bool,
}

/// Fail-closed Workspace Trust store (`FF-150`).
///
/// Defaults every unknown workspace to [`WorkspaceTrustDecision::Restricted`].
/// Parent inheritance can only tighten trust, never auto-promote a child folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceTrustStore {
    decisions: BTreeMap<String, WorkspaceTrustDecision>,
    audit_log: Vec<TrustAuditEvent>,
}

impl WorkspaceTrustStore {
    /// Creates an empty trust store defaulting all workspaces to `Restricted`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates effective trust for `workspace`, combining optional `parent` trust tighten-only.
    pub fn decision_for(&self, workspace: &str, parent: Option<&str>) -> WorkspaceTrustDecision {
        let own = self
            .decisions
            .get(workspace)
            .copied()
            .unwrap_or(WorkspaceTrustDecision::Restricted);
        match parent {
            Some(p) => {
                let parent_state = self
                    .decisions
                    .get(p)
                    .copied()
                    .unwrap_or(WorkspaceTrustDecision::Restricted);
                own.tighten(parent_state)
            }
            None => own,
        }
    }

    /// Updates trust for `workspace`. Promoting to `Trusted` requires `explicit_confirmation == true`.
    pub fn set_decision(
        &mut self,
        workspace: impl Into<String>,
        next: WorkspaceTrustDecision,
        explicit_confirmation: bool,
        reason: impl Into<String>,
    ) -> Result<(), TaskError> {
        let workspace = workspace.into();
        let reason = reason.into();
        validate_relative_or_clean_path("workspace", &workspace)?;
        if reason.len() > 512 || has_bad_text(&reason) {
            return Err(TaskError::InvalidField {
                field: "reason",
                reason: "trust reason must be <= 512 bytes without control/invisible chars"
                    .to_owned(),
            });
        }
        if !self.decisions.contains_key(&workspace) && self.decisions.len() >= MAX_TRUST_WORKSPACES
        {
            return Err(TaskError::CapExceeded {
                kind: "trust_workspaces",
                cap: MAX_TRUST_WORKSPACES,
            });
        }
        if next == WorkspaceTrustDecision::Trusted && !explicit_confirmation {
            return Err(TaskError::TrustConfirmationRequired(workspace));
        }
        let previous = self
            .decisions
            .insert(workspace.clone(), next)
            .unwrap_or(WorkspaceTrustDecision::Restricted);
        if self.audit_log.len() >= MAX_TRUST_AUDIT_ENTRIES {
            self.audit_log.remove(0);
        }
        self.audit_log.push(TrustAuditEvent {
            workspace,
            previous,
            next,
            reason,
            explicit_confirmation,
        });
        Ok(())
    }

    /// Returns recorded trust transition audit events.
    pub fn audit_log(&self) -> &[TrustAuditEvent] {
        &self.audit_log
    }
}

/// Maximum byte length for any single `$ZED_*` context variable.
pub const MAX_ZED_CONTEXT_VALUE_BYTES: usize = 4_096;

/// Typed editor context expanded into Zed task `argv` entries with zero shell interpolation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZedTaskContext {
    pub file: Option<String>,
    pub worktree_root: Option<String>,
    pub row: Option<usize>,
    pub column: Option<usize>,
    pub symbol: Option<String>,
    pub selected_text: Option<String>,
}

impl ZedTaskContext {
    /// Validates all fields against control/BiDi characters and byte caps.
    pub fn validate(&self) -> Result<(), TaskError> {
        for (field, val) in [
            ("zed_file", self.file.as_deref()),
            ("zed_worktree_root", self.worktree_root.as_deref()),
            ("zed_symbol", self.symbol.as_deref()),
        ] {
            if let Some(s) = val {
                if s.len() > MAX_ZED_CONTEXT_VALUE_BYTES {
                    return Err(TaskError::OversizedInput {
                        actual: s.len(),
                        cap: MAX_ZED_CONTEXT_VALUE_BYTES,
                    });
                }
                if has_bad_text(s) {
                    return Err(TaskError::InvalidField {
                        field,
                        reason: "control or invisible/BiDi character rejected".to_owned(),
                    });
                }
                if matches!(field, "zed_file" | "zed_worktree_root") {
                    validate_relative_or_clean_path(field, s)?;
                }
            }
        }
        if let Some(sel) = self.selected_text.as_deref() {
            if sel.len() > MAX_ZED_CONTEXT_VALUE_BYTES {
                return Err(TaskError::OversizedInput {
                    actual: sel.len(),
                    cap: MAX_ZED_CONTEXT_VALUE_BYTES,
                });
            }
            if sel.chars().any(|c| {
                (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                    || is_bidi_override(c)
                    || is_invisible_format(c)
            }) {
                return Err(TaskError::InvalidField {
                    field: "zed_selected_text",
                    reason: "control or invisible/BiDi character rejected".to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Parses and validates a `.srx/tasks.toml` manifest with zero shell evaluation.
pub fn parse_srx_tasks_toml(raw: &str) -> Result<TasksManifest, TaskError> {
    TasksManifest::from_toml(raw)
}

fn is_shell_wrapper_command(cmd: &str) -> bool {
    if cmd != cmd.trim() || cmd.starts_with("\\\\") || cmd.starts_with("//") {
        return true;
    }
    let after_drive =
        if cmd.len() >= 2 && cmd.as_bytes()[0].is_ascii_alphabetic() && cmd.as_bytes()[1] == b':' {
            &cmd[2..]
        } else {
            cmd
        };
    if after_drive.contains(':') {
        return true;
    }
    let base_raw = cmd
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(cmd)
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_ascii_lowercase();
    if [
        ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".com", ".js", ".jse", ".wsh", ".wsf", ".hta",
        ".pif", ".scr", ".msi", ".msc", ".cpl",
    ]
    .iter()
    .any(|ext| base_raw.ends_with(ext))
    {
        return true;
    }
    let mut stem = base_raw.as_str();
    while let Some(stripped) = stem.strip_suffix(".exe") {
        stem = stripped;
    }
    matches!(
        stem,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "dash"
            | "ash"
            | "csh"
            | "tcsh"
            | "ksh"
            | "mksh"
            | "nu"
            | "nushell"
            | "elvish"
            | "xonsh"
            | "busybox"
            | "env"
            | "sudo"
            | "doas"
            | "su"
            | "nice"
            | "ionice"
            | "stdbuf"
            | "chrt"
            | "taskset"
            | "script"
            | "watch"
            | "time"
            | "osascript"
            | "cmd"
            | "powershell"
            | "powershell_ise"
            | "pwsh"
            | "git-bash"
            | "wscript"
            | "cscript"
            | "mshta"
            | "wsl"
    )
}

/// Passive one-way Zed `tasks.json` JSONC importer (`FF-160`).
///
/// Rejects arbitrary shell wrapper commands (`sh`, `bash`, `cmd`, `powershell`),
/// forbidden environment variables, and always forces `auto_run_denied = true`.
pub fn import_zed_tasks_jsonc(raw: &str) -> Result<TasksManifest, TaskError> {
    if raw.len() > MAX_TASKS_MANIFEST_BYTES {
        return Err(TaskError::OversizedInput {
            actual: raw.len(),
            cap: MAX_TASKS_MANIFEST_BYTES,
        });
    }
    let clean = strip_jsonc(raw)?;
    precheck_json_depth(clean.as_bytes(), MAX_TASKS_JSON_DEPTH)?;
    let root: Value = serde_json::from_str(&clean).map_err(|e| TaskError::Parse(e.to_string()))?;
    let arr = root
        .as_array()
        .or_else(|| root.get("tasks").and_then(Value::as_array))
        .ok_or_else(|| TaskError::Parse("expected Zed tasks JSON array".to_owned()))?;
    if arr.len() > MAX_TASKS_PER_MANIFEST {
        return Err(TaskError::CapExceeded {
            kind: "tasks",
            cap: MAX_TASKS_PER_MANIFEST,
        });
    }

    let mut tasks = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            return Err(TaskError::Parse(
                "Zed task entry must be an object".to_owned(),
            ));
        };
        let label = obj
            .get("label")
            .and_then(Value::as_str)
            .ok_or_else(|| TaskError::Parse("Zed task missing `label`".to_owned()))?
            .to_owned();
        let command = obj
            .get("command")
            .and_then(Value::as_str)
            .ok_or_else(|| TaskError::Parse(format!("Zed task `{label}` missing `command`")))?
            .to_owned();
        if obj.get("shell").is_some_and(|v| !v.is_null()) || is_shell_wrapper_command(&command) {
            return Err(TaskError::InvalidField {
                field: "command",
                reason: format!(
                    "shell wrapper command `{command}` rejected for Zed task `{label}`"
                ),
            });
        }
        let args = match obj.get("args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => {
                if items.len() > MAX_TASK_ARGS {
                    return Err(TaskError::CapExceeded {
                        kind: "task_args",
                        cap: MAX_TASK_ARGS,
                    });
                }
                items
                    .iter()
                    .map(|item| {
                        item.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| TaskError::Parse("task arg must be string".to_owned()))
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
            Some(_) => {
                return Err(TaskError::Parse(
                    "Zed task `args` must be an array".to_owned(),
                ));
            }
        };
        let cwd = match obj.get("cwd") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(TaskError::Parse(
                    "Zed task `cwd` must be a string".to_owned(),
                ));
            }
        };
        let mut env = BTreeMap::new();
        match obj.get("env") {
            None | Some(Value::Null) => {}
            Some(Value::Object(env_obj)) => {
                if env_obj.len() > MAX_TASK_ENV_ENTRIES {
                    return Err(TaskError::CapExceeded {
                        kind: "task_env",
                        cap: MAX_TASK_ENV_ENTRIES,
                    });
                }
                for (k, v) in env_obj {
                    if is_forbidden_env_key(k) {
                        return Err(TaskError::ForbiddenEnvKey(k.clone()));
                    }
                    let val = v
                        .as_str()
                        .ok_or_else(|| TaskError::Parse("env value must be string".to_owned()))?;
                    env.insert(k.clone(), val.to_owned());
                }
            }
            Some(_) => {
                return Err(TaskError::Parse(
                    "Zed task `env` must be an object".to_owned(),
                ));
            }
        }
        let reveal_str = obj
            .get("reveal")
            .and_then(Value::as_str)
            .unwrap_or("always");
        let hide_str = obj.get("hide").and_then(Value::as_str).unwrap_or("never");
        let presentation = TaskPresentation {
            reveal: !reveal_str.eq_ignore_ascii_case("never"),
            focus: reveal_str.eq_ignore_ascii_case("always"),
            clear_before_run: false,
            silent: hide_str.eq_ignore_ascii_case("always")
                || reveal_str.eq_ignore_ascii_case("never"),
        };
        let group = obj
            .get("tags")
            .and_then(Value::as_array)
            .map(|tags| {
                if tags.iter().any(|t| t.as_str() == Some("test")) {
                    TaskGroup::Test
                } else if tags.iter().any(|t| t.as_str() == Some("build")) {
                    TaskGroup::Build
                } else {
                    TaskGroup::None
                }
            })
            .unwrap_or(TaskGroup::None);
        let spec = TaskSpec {
            label,
            command,
            args,
            cwd,
            env,
            group,
            depends_on: Vec::new(),
            problem_matchers: Vec::new(),
            presentation,
            is_background: obj
                .get("allow_concurrent_runs")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            auto_run_denied: true,
        };
        spec.validate()?;
        tasks.push(spec);
    }

    let manifest = TasksManifest { version: 1, tasks };
    manifest.validate()?;
    Ok(manifest)
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn substitute_zed_vars_bounded(
    template: &str,
    ctx: &ZedTaskContext,
    max_bytes: usize,
) -> Result<String, TaskError> {
    let row_s = ctx.row.map(|r| r.to_string()).unwrap_or_default();
    let col_s = ctx.column.map(|c| c.to_string()).unwrap_or_default();
    let vars: [(&str, &str); 6] = [
        (
            "$ZED_WORKTREE_ROOT",
            ctx.worktree_root.as_deref().unwrap_or(""),
        ),
        (
            "$ZED_SELECTED_TEXT",
            ctx.selected_text.as_deref().unwrap_or(""),
        ),
        ("$ZED_COLUMN", &col_s),
        ("$ZED_SYMBOL", ctx.symbol.as_deref().unwrap_or("")),
        ("$ZED_FILE", ctx.file.as_deref().unwrap_or("")),
        ("$ZED_ROW", &row_s),
    ];

    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &template[i..];
        if bytes[i] == b'$' {
            let mut matched = false;
            for (name, val) in vars {
                if let Some(after) = rest.strip_prefix(name)
                    && !after
                        .as_bytes()
                        .first()
                        .copied()
                        .is_some_and(is_ident_continue)
                {
                    let new_len = out.len().saturating_add(val.len());
                    if new_len > max_bytes {
                        return Err(TaskError::OversizedInput {
                            actual: new_len,
                            cap: max_bytes,
                        });
                    }
                    out.push_str(val);
                    i += name.len();
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        let new_len = out.len().saturating_add(ch.len_utf8());
        if new_len > max_bytes {
            return Err(TaskError::OversizedInput {
                actual: new_len,
                cap: max_bytes,
            });
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

/// Expands `$ZED_*` variables inside `spec.args` into typed `argv` entries with zero shell eval.
pub fn expand_zed_task_variables(
    spec: &TaskSpec,
    ctx: &ZedTaskContext,
) -> Result<Vec<String>, TaskError> {
    ctx.validate()?;
    spec.validate()?;
    let mut expanded = Vec::with_capacity(spec.args.len());
    for arg in &spec.args {
        let value = substitute_zed_vars_bounded(arg, ctx, MAX_EXPANDED_ARG_BYTES)?;
        if value.contains('\0') {
            return Err(TaskError::InvalidField {
                field: "args",
                reason: "NUL byte produced during variable expansion".to_owned(),
            });
        }
        validate_no_secret("args", &value)?;
        expanded.push(value);
    }
    Ok(expanded)
}

/// Builds a trust-gated [`TaskRunPlan`] for a Zed task with typed `argv` variable expansion.
pub fn plan_zed_task_execution(
    manifest: &TasksManifest,
    label: &str,
    ctx: &ZedTaskContext,
    trust: &WorkspaceTrustStore,
    workspace_root: &str,
) -> Result<TaskRunPlan, TaskError> {
    let decision = trust.decision_for(workspace_root, None);
    if decision != WorkspaceTrustDecision::Trusted {
        return Err(TaskError::WorkspaceNotTrusted {
            workspace: workspace_root.to_owned(),
            state: decision,
        });
    }
    manifest.validate()?;
    let spec = manifest
        .get(label)
        .ok_or_else(|| TaskError::TaskNotFound(label.to_owned()))?;
    let argv = expand_zed_task_variables(spec, ctx)?;
    let cwd = match spec.cwd.as_deref() {
        Some(raw) => Some(substitute_zed_vars_bounded(raw, ctx, 1_024)?),
        None => None,
    };
    if let Some(c) = cwd.as_deref() {
        validate_relative_or_clean_path("cwd", c)?;
    }
    Ok(TaskRunPlan {
        label: spec.label.clone(),
        program: spec.command.clone(),
        argv,
        cwd,
        env: spec.env.clone(),
        problem_matchers: spec.problem_matchers.clone(),
        is_background: spec.is_background,
        group: spec.group,
    })
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn task_spec_blocks_trailing_dot_space_unc_ads_double_exe_and_padded_env_keys() {
        for bad_cmd in [
            "bash ",
            "cmd.exe.",
            "cmd.exe.exe",
            "script.bat ",
            "script.hta",
            "\\\\evil\\share\\cargo.exe",
            "//evil/share/cargo",
            "cargo.exe:stream",
            "/usr/bin/nice",
        ] {
            let spec = TaskSpec {
                label: "t".to_owned(),
                command: bad_cmd.to_owned(),
                args: Vec::new(),
                cwd: None,
                env: BTreeMap::new(),
                group: TaskGroup::Build,
                depends_on: Vec::new(),
                problem_matchers: Vec::new(),
                presentation: TaskPresentation::default(),
                is_background: false,
                auto_run_denied: true,
            };
            assert!(
                spec.validate().is_err(),
                "expected rejection for command {bad_cmd:?}"
            );
        }

        for bad_env in [
            " LD_PRELOAD",
            "PATH ",
            "FOO=BAR",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "GIT_EXTERNAL_DIFF",
        ] {
            let spec = TaskSpec {
                label: "t".to_owned(),
                command: "cargo".to_owned(),
                args: vec!["test".to_owned()],
                cwd: None,
                env: BTreeMap::from([(bad_env.to_owned(), "x".to_owned())]),
                group: TaskGroup::Test,
                depends_on: Vec::new(),
                problem_matchers: Vec::new(),
                presentation: TaskPresentation::default(),
                is_background: false,
                auto_run_denied: true,
            };
            assert!(
                spec.validate().is_err(),
                "expected rejection for env key {bad_env:?}"
            );
        }
    }
}
