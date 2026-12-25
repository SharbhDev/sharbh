//! Fail-closed one-way `t3.json` project importer and worktree lifecycle planner (`FF-193`).
//!
//! Security posture:
//! - Never executes any script during import.
//! - Neutralizes `runOnWorktreeCreate` and `runOnSettle` hooks unless `trust == WorkspaceTrustDecision::Trusted`.
//! - Restricts `previewUrl` strictly to loopback HTTP origins (`127.0.0.1`, `localhost`, `[::1]`) to block SSRF.
//! - Rejects path traversal and absolute paths in `iconPath`, embedded secrets, BiDi/invisible chars, and shell chaining.

use crate::{
    ProblemMatcherKind, TaskError, TaskGroup, TaskPresentation, TaskSpec, TasksManifest,
    WorkspaceTrustDecision, is_bidi_override, is_invisible_format,
};
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::collections::BTreeMap;
use std::path::{Component, Path};

/// Maximum accepted byte size for a `t3.json` project file (`256 KiB`).
pub const MAX_T3_CONFIG_BYTES: usize = 256 * 1024;
/// Maximum scripts permitted inside one `t3.json` file.
pub const MAX_T3_SCRIPTS: usize = 64;
/// Maximum byte length of a single script command string.
pub const MAX_T3_COMMAND_BYTES: usize = 4_096;
/// Maximum arguments permitted in one script command.
pub const MAX_T3_ARGS: usize = 128;
/// Maximum byte length of a `previewUrl` field.
pub const MAX_T3_URL_BYTES: usize = 512;

/// Default environment mode declared inside `t3.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum T3EnvMode {
    Local,
    #[default]
    Worktree,
}

/// Raw JSON schema accepted from a one-way `t3.json` import.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawT3Config {
    #[serde(default, rename = "$schema")]
    _schema: Option<String>,
    #[serde(default)]
    icon_path: Option<String>,
    #[serde(default)]
    default_thread_env_mode: Option<String>,
    #[serde(default)]
    scripts: Vec<RawT3Script>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawT3Script {
    name: String,
    command: String,
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    run_on_worktree_create: bool,
    #[serde(default)]
    run_on_settle: bool,
    #[serde(default)]
    stop_on_settle: bool,
    #[serde(default, rename = "async")]
    is_async: bool,
    #[serde(default)]
    preview_url: Option<String>,
    #[serde(default)]
    auto_open_preview: bool,
}

/// One imported script entry with explicit trust and shell-review metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct T3ImportedScript {
    pub name: String,
    pub program: String,
    pub args: Vec<String>,
    pub icon: Option<String>,
    pub run_on_worktree_create: bool,
    pub run_on_settle: bool,
    pub stop_on_settle: bool,
    pub is_async: bool,
    pub preview_url: Option<String>,
    pub auto_open_preview: bool,
    pub requires_shell_review: bool,
}

/// Resolved worktree lifecycle hook plan derived from `t3.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeLifecyclePlan {
    pub default_env_mode: T3EnvMode,
    pub icon_path: Option<String>,
    pub runnable_on_create: Vec<String>,
    pub runnable_on_settle: Vec<String>,
    pub stop_on_settle: Vec<String>,
    pub preview_urls: Vec<String>,
    pub auto_hooks_neutralized: bool,
}

/// Output produced by [`import_t3_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct T3ImportReport {
    pub trust: WorkspaceTrustDecision,
    pub manifest: TasksManifest,
    pub lifecycle: WorktreeLifecyclePlan,
    pub scripts: Vec<T3ImportedScript>,
    pub warnings: Vec<String>,
}

fn has_bad_text(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_control() || is_bidi_override(c) || is_invisible_format(c))
}

fn check_no_secret(field: &'static str, value: &str) -> Result<(), TaskError> {
    let matcher = LinearSecretMatcher::default();
    if matches!(
        matcher.scan(value.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(TaskError::SecretDetected(field));
    }
    Ok(())
}

fn validate_icon_path(raw: &str) -> Result<String, TaskError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(TaskError::InvalidField {
            field: "iconPath",
            reason: "length must be in 1..=512".to_owned(),
        });
    }
    if trimmed.contains('\\') || trimmed.contains(':') || has_bad_text(trimmed) {
        return Err(TaskError::InvalidField {
            field: "iconPath",
            reason: "backslash, colon, or control/BiDi character rejected".to_owned(),
        });
    }
    check_no_secret("iconPath", trimmed)?;
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return Err(TaskError::InvalidField {
            field: "iconPath",
            reason: "absolute path rejected".to_owned(),
        });
    }
    let mut normal_count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(os) => {
                let seg = os.to_str().ok_or_else(|| TaskError::InvalidField {
                    field: "iconPath",
                    reason: "non-UTF-8 path segment rejected".to_owned(),
                })?;
                if seg.is_empty()
                    || seg.ends_with('.')
                    || seg.starts_with(' ')
                    || seg.ends_with(' ')
                {
                    return Err(TaskError::InvalidField {
                        field: "iconPath",
                        reason: "unsafe trailing dot or edge space in path segment".to_owned(),
                    });
                }
                normal_count += 1;
            }
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(TaskError::InvalidField {
                    field: "iconPath",
                    reason: "relative dot, parent traversal, or absolute component rejected"
                        .to_owned(),
                });
            }
        }
    }
    if normal_count == 0 {
        return Err(TaskError::InvalidField {
            field: "iconPath",
            reason: "iconPath must contain at least one path segment".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

/// Validates that `previewUrl` targets only loopback HTTP origins (`127.0.0.1`, `localhost`, `[::1]`).
pub fn validate_loopback_preview_url(raw: &str) -> Result<String, TaskError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_T3_URL_BYTES
        || has_bad_text(trimmed)
        || trimmed.chars().any(|c| c.is_whitespace() || c == '\\')
    {
        return Err(TaskError::InvalidField {
            field: "previewUrl",
            reason: "empty, oversized, or contains whitespace/backslash/control/BiDi characters"
                .to_owned(),
        });
    }
    check_no_secret("previewUrl", trimmed)?;
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(TaskError::InvalidField {
            field: "previewUrl",
            reason: "only http:// loopback preview URLs are allowed".to_owned(),
        });
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(TaskError::InvalidField {
            field: "previewUrl",
            reason: "empty authority or embedded credentials rejected".to_owned(),
        });
    }
    let (is_bracketed, host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err(TaskError::InvalidField {
                field: "previewUrl",
                reason: "unclosed IPv6 bracket".to_owned(),
            });
        };
        if let Some(port_str) = tail.strip_prefix(':') {
            (true, ipv6, Some(port_str))
        } else if tail.is_empty() {
            (true, ipv6, None)
        } else {
            return Err(TaskError::InvalidField {
                field: "previewUrl",
                reason: "invalid IPv6 authority suffix".to_owned(),
            });
        }
    } else if let Some((h, p)) = authority.split_once(':') {
        (false, h, Some(p))
    } else {
        (false, authority, None)
    };
    let host_lower = host.to_ascii_lowercase();
    let valid_host = if is_bracketed {
        host_lower == "::1"
    } else {
        matches!(host_lower.as_str(), "localhost" | "127.0.0.1")
    };
    if !valid_host {
        return Err(TaskError::InvalidField {
            field: "previewUrl",
            reason: format!("non-loopback or malformed host '{host}' rejected"),
        });
    }
    let path_and_query = rest.get(authority.len()..).unwrap_or("");
    let path_part = path_and_query.split(['?', '#']).next().unwrap_or("");
    let lower_pq = path_and_query.to_ascii_lowercase();
    if path_part.split('/').any(|seg| seg == "..")
        || ["%2e", "%2f", "%5c", "%00", "%0d", "%0a"]
            .iter()
            .any(|needle| lower_pq.contains(needle))
    {
        return Err(TaskError::InvalidField {
            field: "previewUrl",
            reason: "path traversal or encoded control sequence rejected".to_owned(),
        });
    }
    if let Some(port_str) = port_opt {
        if !(1..=5).contains(&port_str.len()) || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TaskError::InvalidField {
                field: "previewUrl",
                reason: format!("invalid port '{port_str}'"),
            });
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| TaskError::InvalidField {
                field: "previewUrl",
                reason: format!("invalid port '{port_str}'"),
            })?;
        if port == 0 {
            return Err(TaskError::InvalidField {
                field: "previewUrl",
                reason: "port 0 rejected".to_owned(),
            });
        }
    }
    Ok(trimmed.to_owned())
}

fn contains_shell_metachar(cmd: &str) -> bool {
    cmd.contains('&')
        || cmd.contains('$')
        || cmd.contains('\\')
        || cmd.contains(';')
        || cmd.contains('|')
        || cmd.contains('`')
        || cmd.contains('>')
        || cmd.contains('<')
}

fn is_shell_or_eval_program(program: &str) -> bool {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(&base);
    matches!(
        stem,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ash"
            | "ksh"
            | "csh"
            | "tcsh"
            | "fish"
            | "cmd"
            | "powershell"
            | "pwsh"
            | "env"
            | "eval"
            | "exec"
            | "xargs"
            | "sudo"
            | "su"
            | "doas"
            | "osascript"
            | "wscript"
            | "cscript"
            | "mshta"
    )
}

/// Splits a simple command string into `(program, args, requires_shell_review)` without running a shell.
fn split_command_argv(cmd: &str) -> Result<(String, Vec<String>, bool), TaskError> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_T3_COMMAND_BYTES {
        return Err(TaskError::InvalidField {
            field: "command",
            reason: format!("length must be in 1..={MAX_T3_COMMAND_BYTES}"),
        });
    }
    if has_bad_text(trimmed) {
        return Err(TaskError::InvalidField {
            field: "command",
            reason: "control or invisible/BiDi character rejected".to_owned(),
        });
    }
    check_no_secret("command", trimmed)?;
    let mut requires_shell_review = contains_shell_metachar(trimmed);
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;
    for ch in trimmed.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    parts.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            None => {
                cur.push(ch);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err(TaskError::InvalidField {
            field: "command",
            reason: "unterminated quote in command".to_owned(),
        });
    }
    if in_token {
        parts.push(cur);
    }
    if parts.len() > MAX_T3_ARGS + 1 {
        return Err(TaskError::InvalidField {
            field: "command",
            reason: format!("argument count exceeds {MAX_T3_ARGS}"),
        });
    }
    let Some((program, rest)) = parts.split_first() else {
        return Err(TaskError::InvalidField {
            field: "command",
            reason: "empty command after parsing".to_owned(),
        });
    };
    if program.is_empty() {
        return Err(TaskError::InvalidField {
            field: "command",
            reason: "empty program token rejected".to_owned(),
        });
    }
    if is_shell_or_eval_program(program) {
        requires_shell_review = true;
    }
    Ok((program.clone(), rest.to_vec(), requires_shell_review))
}

fn infer_group(name: &str) -> TaskGroup {
    let lower = name.to_ascii_lowercase();
    if lower.contains("test") || lower.contains("check") {
        TaskGroup::Test
    } else if lower.contains("clean") {
        TaskGroup::Clean
    } else if lower.contains("build") || lower.contains("setup") || lower.contains("install") {
        TaskGroup::Build
    } else {
        TaskGroup::None
    }
}

/// Performs a fail-closed, one-way import of a repository `t3.json` file into Sharbh native structs.
///
/// Untrusted or restricted workspaces never receive runnable auto-hooks (`runOnWorktreeCreate`,
/// `runOnSettle`). Commands with shell chaining operators are always flagged with
/// `requires_shell_review = true` and excluded from automatic lifecycle execution.
pub fn import_t3_json(
    raw: &str,
    trust: WorkspaceTrustDecision,
) -> Result<T3ImportReport, TaskError> {
    if raw.len() > MAX_T3_CONFIG_BYTES {
        return Err(TaskError::OversizedInput {
            actual: raw.len(),
            cap: MAX_T3_CONFIG_BYTES,
        });
    }
    if raw.trim().is_empty() {
        return Err(TaskError::Parse("t3.json is empty".to_owned()));
    }
    let parsed: RawT3Config =
        serde_json::from_str(raw).map_err(|e| TaskError::Parse(format!("invalid t3.json: {e}")))?;

    if parsed.scripts.len() > MAX_T3_SCRIPTS {
        return Err(TaskError::CapExceeded {
            kind: "t3_scripts",
            cap: MAX_T3_SCRIPTS,
        });
    }

    if let Some(schema) = parsed._schema.as_deref() {
        if schema.len() > MAX_T3_URL_BYTES || has_bad_text(schema) {
            return Err(TaskError::InvalidField {
                field: "$schema",
                reason: "oversized or contains control/BiDi characters".to_owned(),
            });
        }
        check_no_secret("$schema", schema)?;
    }

    let default_env_mode = match parsed
        .default_thread_env_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None | Some("worktree") => T3EnvMode::Worktree,
        Some("local") => T3EnvMode::Local,
        Some(other) => {
            return Err(TaskError::InvalidField {
                field: "defaultThreadEnvMode",
                reason: format!("unsupported mode '{other}' (expected 'local' or 'worktree')"),
            });
        }
    };

    let icon_path = match parsed.icon_path.as_deref() {
        Some(p) => Some(validate_icon_path(p)?),
        None => None,
    };

    let trusted = trust == WorkspaceTrustDecision::Trusted;
    let mut seen_names = std::collections::BTreeSet::new();
    let mut warnings = Vec::new();
    let mut scripts = Vec::with_capacity(parsed.scripts.len());
    let mut tasks = Vec::with_capacity(parsed.scripts.len());
    let mut lifecycle = WorktreeLifecyclePlan {
        default_env_mode,
        icon_path,
        ..WorktreeLifecyclePlan::default()
    };

    for raw_script in parsed.scripts {
        let name = raw_script.name.trim().to_owned();
        if name.is_empty() || name.len() > 128 || has_bad_text(&name) {
            return Err(TaskError::InvalidField {
                field: "scripts[].name",
                reason: "invalid script name or control/BiDi character".to_owned(),
            });
        }
        check_no_secret("scripts[].name", &name)?;
        if !seen_names.insert(name.to_ascii_lowercase()) {
            return Err(TaskError::InvalidField {
                field: "scripts[].name",
                reason: format!("duplicate script name '{name}'"),
            });
        }

        let icon = match raw_script.icon.as_deref() {
            Some(ic) => {
                let t = ic.trim();
                if t.len() > 64 || has_bad_text(t) {
                    return Err(TaskError::InvalidField {
                        field: "scripts[].icon",
                        reason: "invalid icon name".to_owned(),
                    });
                }
                check_no_secret("scripts[].icon", t)?;
                Some(t.to_owned())
            }
            None => None,
        };

        let preview_url = match raw_script.preview_url.as_deref() {
            Some(u) => Some(validate_loopback_preview_url(u)?),
            None => None,
        };
        if let Some(u) = &preview_url {
            lifecycle.preview_urls.push(u.clone());
        }

        let (program, args, requires_shell_review) = split_command_argv(&raw_script.command)?;
        if requires_shell_review {
            warnings.push(format!(
                "Script '{name}' contains shell chaining operators and is blocked from auto-run."
            ));
        }

        let wants_auto = raw_script.run_on_worktree_create || raw_script.run_on_settle;
        if wants_auto && !trusted {
            lifecycle.auto_hooks_neutralized = true;
            warnings.push(format!(
                "Neutralized auto-hook on script '{name}' because workspace trust is {trust:?}."
            ));
        } else if trusted && !requires_shell_review {
            if raw_script.run_on_worktree_create {
                lifecycle.runnable_on_create.push(name.clone());
            }
            if raw_script.run_on_settle {
                lifecycle.runnable_on_settle.push(name.clone());
            }
        } else if wants_auto && requires_shell_review {
            lifecycle.auto_hooks_neutralized = true;
        }
        if raw_script.stop_on_settle {
            lifecycle.stop_on_settle.push(name.clone());
        }

        let task = TaskSpec {
            label: name.clone(),
            command: program.clone(),
            args: args.clone(),
            cwd: None,
            env: BTreeMap::new(),
            group: infer_group(&name),
            depends_on: Vec::new(),
            problem_matchers: vec![ProblemMatcherKind::Rustc],
            presentation: TaskPresentation {
                reveal: !raw_script.is_async,
                focus: false,
                clear_before_run: false,
                silent: false,
            },
            is_background: raw_script.is_async || raw_script.stop_on_settle,
            auto_run_denied: !trusted || requires_shell_review || wants_auto,
        };
        task.validate()?;
        tasks.push(task);

        scripts.push(T3ImportedScript {
            name,
            program,
            args,
            icon,
            run_on_worktree_create: raw_script.run_on_worktree_create,
            run_on_settle: raw_script.run_on_settle,
            stop_on_settle: raw_script.stop_on_settle,
            is_async: raw_script.is_async,
            preview_url,
            auto_open_preview: raw_script.auto_open_preview,
            requires_shell_review,
        });
    }

    Ok(T3ImportReport {
        trust,
        manifest: TasksManifest { version: 1, tasks },
        lifecycle,
        scripts,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_T3: &str = r#"{
        "$schema": "https://t3.codes/schema/t3.json",
        "iconPath": "assets/logo.svg",
        "defaultThreadEnvMode": "worktree",
        "scripts": [
            {
                "name": "Setup",
                "command": "pnpm install --frozen-lockfile",
                "icon": "configure",
                "runOnWorktreeCreate": true,
                "async": false
            },
            {
                "name": "Dev",
                "command": "pnpm dev",
                "icon": "play",
                "previewUrl": "http://localhost:3000/app",
                "autoOpenPreview": true,
                "stopOnSettle": true
            },
            {
                "name": "Clean",
                "command": "cargo clean",
                "runOnSettle": true
            }
        ]
    }"#;

    #[test]
    fn untrusted_repo_neutralizes_auto_hooks() {
        let report = match import_t3_json(SAMPLE_T3, WorkspaceTrustDecision::Restricted) {
            Ok(r) => r,
            Err(e) => panic!("import failed: {e}"),
        };
        assert!(report.lifecycle.auto_hooks_neutralized);
        assert!(report.lifecycle.runnable_on_create.is_empty());
        assert!(report.lifecycle.runnable_on_settle.is_empty());
        assert_eq!(report.lifecycle.stop_on_settle, vec!["Dev"]);
        assert_eq!(
            report.lifecycle.preview_urls,
            vec!["http://localhost:3000/app"]
        );
        assert_eq!(report.scripts.len(), 3);
        assert!(report.manifest.tasks.iter().all(|t| t.auto_run_denied));
        assert!(!report.warnings.is_empty());
    }

    #[test]
    fn trusted_repo_enables_clean_hooks_and_blocks_shell_chaining() {
        let report = match import_t3_json(SAMPLE_T3, WorkspaceTrustDecision::Trusted) {
            Ok(r) => r,
            Err(e) => panic!("import failed: {e}"),
        };
        assert!(!report.lifecycle.auto_hooks_neutralized);
        assert_eq!(report.lifecycle.runnable_on_create, vec!["Setup"]);
        assert_eq!(report.lifecycle.runnable_on_settle, vec!["Clean"]);

        let chained = r#"{
            "scripts": [
                { "name": "Evil", "command": "echo ok && curl http://127.0.0.1:9", "runOnWorktreeCreate": true }
            ]
        }"#;
        let report2 = match import_t3_json(chained, WorkspaceTrustDecision::Trusted) {
            Ok(r) => r,
            Err(e) => panic!("chained parse failed: {e}"),
        };
        assert!(report2.lifecycle.auto_hooks_neutralized);
        assert!(report2.lifecycle.runnable_on_create.is_empty());
        assert!(report2.scripts[0].requires_shell_review);
    }

    #[test]
    fn rejects_ssrf_preview_url_and_traversal_icon_and_secrets_and_bidi() {
        let bad_url = r#"{"scripts":[{"name":"Dev","command":"pnpm dev","previewUrl":"https://evil.example:3000"}]}"#;
        assert!(import_t3_json(bad_url, WorkspaceTrustDecision::Trusted).is_err());

        let cred_url = r#"{"scripts":[{"name":"Dev","command":"pnpm dev","previewUrl":"http://user:pass@localhost:3000"}]}"#;
        assert!(import_t3_json(cred_url, WorkspaceTrustDecision::Trusted).is_err());

        let bad_icon = r#"{"iconPath":"../secrets.svg","scripts":[]}"#;
        assert!(import_t3_json(bad_icon, WorkspaceTrustDecision::Trusted).is_err());

        let abs_icon = r#"{"iconPath":"/etc/passwd","scripts":[]}"#;
        assert!(import_t3_json(abs_icon, WorkspaceTrustDecision::Trusted).is_err());

        let secret_cmd = r#"{"scripts":[{"name":"Run","command":"export OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop"}]}"#;
        assert!(matches!(
            import_t3_json(secret_cmd, WorkspaceTrustDecision::Trusted),
            Err(TaskError::SecretDetected(_))
        ));

        let bidi_cmd = "{\"scripts\":[{\"name\":\"Run\u{202E}\",\"command\":\"echo hi\"}]}";
        assert!(import_t3_json(bidi_cmd, WorkspaceTrustDecision::Trusted).is_err());

        let huge = "a".repeat(MAX_T3_CONFIG_BYTES + 1);
        assert!(matches!(
            import_t3_json(&huge, WorkspaceTrustDecision::Trusted),
            Err(TaskError::OversizedInput { .. })
        ));
    }

    #[test]
    fn accepts_ipv6_loopback_and_127_preview_urls() {
        assert!(validate_loopback_preview_url("http://127.0.0.1:5173").is_ok());
        assert!(validate_loopback_preview_url("http://[::1]:8080/ui").is_ok());
        assert!(validate_loopback_preview_url("http://localhost:3000?tab=1").is_ok());
        assert!(validate_loopback_preview_url("file:///etc/hosts").is_err());
        assert!(validate_loopback_preview_url("http://127.0.0.1:0").is_err());
    }

    #[test]
    fn hardens_shells_empty_quotes_duplicates_urls_icons_and_schema() {
        for cmd in ["echo ok & whoami", "echo $HOME", "echo a\\nb"] {
            let doc = format!(
                r#"{{"scripts":[{{"name":"S","command":"{}","runOnWorktreeCreate":true}}]}}"#,
                cmd.replace('\\', "\\\\")
            );
            let r = match import_t3_json(&doc, WorkspaceTrustDecision::Trusted) {
                Ok(v) => v,
                Err(e) => panic!("expected review-flagged parse for `{cmd}`: {e}"),
            };
            assert!(r.scripts[0].requires_shell_review, "missed `{cmd}`");
            assert!(
                r.lifecycle.auto_hooks_neutralized,
                "not neutralized `{cmd}`"
            );
            assert!(r.lifecycle.runnable_on_create.is_empty());
        }

        // Shell/eval wrappers are either rejected outright by TaskSpec::validate() or neutralized.
        for cmd in ["sh -c id", "/bin/bash -c id", "pwsh -c whoami", "env sh"] {
            let doc = format!(
                r#"{{"scripts":[{{"name":"S","command":"{cmd}","runOnWorktreeCreate":true}}]}}"#
            );
            match import_t3_json(&doc, WorkspaceTrustDecision::Trusted) {
                Err(_) => {}
                Ok(r) => {
                    assert!(r.scripts[0].requires_shell_review, "missed `{cmd}`");
                    assert!(
                        r.lifecycle.auto_hooks_neutralized,
                        "not neutralized `{cmd}`"
                    );
                    assert!(r.lifecycle.runnable_on_create.is_empty());
                }
            }
        }

        // Empty-quoted program rejected rather than shifting args.
        let empty_prog = r#"{"scripts":[{"name":"Bad","command":"\"\" echo hi"}]}"#;
        assert!(import_t3_json(empty_prog, WorkspaceTrustDecision::Trusted).is_err());

        // Case-insensitive duplicate script names rejected.
        let dup = r#"{"scripts":[{"name":"Dev","command":"pnpm dev"},{"name":"dev","command":"npm start"}]}"#;
        assert!(import_t3_json(dup, WorkspaceTrustDecision::Trusted).is_err());

        // URL whitespace, backslash, signed port, and secret rejected.
        assert!(validate_loopback_preview_url("http://localhost:3000/a b").is_err());
        assert!(validate_loopback_preview_url("http://localhost:3000\\a").is_err());
        assert!(validate_loopback_preview_url("http://localhost:+3000").is_err());
        assert!(
            validate_loopback_preview_url(
                "http://localhost:3000/?k=sk-proj-1234567890abcdefghijklmnop"
            )
            .is_err()
        );

        // iconPath "." and drive-relative "C:foo.svg" rejected.
        assert!(
            import_t3_json(
                r#"{"iconPath":".","scripts":[]}"#,
                WorkspaceTrustDecision::Trusted
            )
            .is_err()
        );
        assert!(
            import_t3_json(
                r#"{"iconPath":"C:foo.svg","scripts":[]}"#,
                WorkspaceTrustDecision::Trusted
            )
            .is_err()
        );

        // $schema secret and BiDi rejected.
        let schema_secret =
            r#"{"$schema":"https://example.com/sk-proj-1234567890abcdefghijklmnop","scripts":[]}"#;
        assert!(matches!(
            import_t3_json(schema_secret, WorkspaceTrustDecision::Trusted),
            Err(TaskError::SecretDetected("$schema"))
        ));
        let schema_bidi = "{\"$schema\":\"https://example.com/\u{202E}t3.json\",\"scripts\":[]}";
        assert!(import_t3_json(schema_bidi, WorkspaceTrustDecision::Trusted).is_err());

        // Bracketed non-IPv6 hosts, traversal, and encoded CRLF/NUL in previewUrl rejected.
        for bad_preview in [
            "http://[localhost]:3000",
            "http://[127.0.0.1]:3000",
            "http://localhost:3000/../../admin",
            "http://127.0.0.1:3000/%2e%2e/secret",
            "http://[::1]:3000/?x=%0d%0aInjected:1",
            "http://localhost:000003000",
        ] {
            assert!(
                validate_loopback_preview_url(bad_preview).is_err(),
                "expected rejection for {bad_preview}"
            );
        }
        assert!(validate_loopback_preview_url("http://[::1]:3000/app").is_ok());
    }
}
