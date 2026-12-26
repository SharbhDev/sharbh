//! Sandboxed auto-formatter presets (`26` presets, `FF-050`).
//!
//! Enforces `SandboxTier 2` (zero network, read-only repo, bounded stdin, and
//! timeout) and blocks untrusted repository-local JS plugins unless `TrustedRepoHead`.

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

/// Canonical count of built-in formatter presets (`FF-050`).
pub const FORMATTER_PRESET_COUNT: usize = 26;
/// Default sandbox timeout per formatter invocation in milliseconds.
pub const DEFAULT_FORMATTER_TIMEOUT_MS: u64 = 10_000;
/// Maximum accepted stdin byte length for formatter execution (`4 MiB`).
pub const MAX_FORMATTER_STDIN_BYTES: usize = 4 * 1024 * 1024;

/// Declarative stdin/stdout formatter preset metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatterPreset {
    pub id: &'static str,
    pub binary: &'static str,
    pub stdin_args: &'static [&'static str],
    pub extensions: &'static [&'static str],
    pub allows_repo_js_plugins: bool,
}

/// All `26` built-in formatter presets (`FF-050`).
pub const FORMATTER_PRESETS: [FormatterPreset; FORMATTER_PRESET_COUNT] = [
    FormatterPreset {
        id: "rustfmt",
        binary: "rustfmt",
        stdin_args: &["--edition", "2024"],
        extensions: &["rs"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "prettier",
        binary: "prettier",
        stdin_args: &["--stdin-filepath"],
        extensions: &["js", "jsx", "ts", "tsx", "css", "html", "json", "md"],
        allows_repo_js_plugins: true,
    },
    FormatterPreset {
        id: "biome",
        binary: "biome",
        stdin_args: &["format", "--stdin-file-path"],
        extensions: &["js", "jsx", "ts", "tsx", "json", "jsonc", "css"],
        allows_repo_js_plugins: true,
    },
    FormatterPreset {
        id: "ruff",
        binary: "ruff",
        stdin_args: &["format", "--stdin-filename"],
        extensions: &["py", "pyi"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "black",
        binary: "black",
        stdin_args: &["-"],
        extensions: &["py"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "gofmt",
        binary: "gofmt",
        stdin_args: &[],
        extensions: &["go"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "clang-format",
        binary: "clang-format",
        stdin_args: &["-assume-filename"],
        extensions: &["c", "h", "cc", "cpp", "hpp"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "shfmt",
        binary: "shfmt",
        stdin_args: &["-"],
        extensions: &["sh", "bash"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "taplo",
        binary: "taplo",
        stdin_args: &["fmt", "-"],
        extensions: &["toml"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "stylua",
        binary: "stylua",
        stdin_args: &["-"],
        extensions: &["lua"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "nixfmt",
        binary: "nixfmt",
        stdin_args: &[],
        extensions: &["nix"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "zig-fmt",
        binary: "zig",
        stdin_args: &["fmt", "--stdin"],
        extensions: &["zig"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "dart-format",
        binary: "dart",
        stdin_args: &["format"],
        extensions: &["dart"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "ktfmt",
        binary: "ktfmt",
        stdin_args: &["-"],
        extensions: &["kt", "kts"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "google-java-format",
        binary: "google-java-format",
        stdin_args: &["-"],
        extensions: &["java"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "rubocop",
        binary: "rubocop",
        stdin_args: &["--autocorrect", "--stdin"],
        extensions: &["rb"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "php-cs-fixer",
        binary: "php-cs-fixer",
        stdin_args: &["fix", "-"],
        extensions: &["php"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "mix-format",
        binary: "mix",
        stdin_args: &["format", "-"],
        extensions: &["ex", "exs"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "ormolu",
        binary: "ormolu",
        stdin_args: &[],
        extensions: &["hs"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "ocamlformat",
        binary: "ocamlformat",
        stdin_args: &["--name"],
        extensions: &["ml", "mli"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "scalafmt",
        binary: "scalafmt",
        stdin_args: &["--stdin"],
        extensions: &["scala", "sbt"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "swift-format",
        binary: "swift-format",
        stdin_args: &["format"],
        extensions: &["swift"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "sqlfluff",
        binary: "sqlfluff",
        stdin_args: &["format", "-"],
        extensions: &["sql"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "yamlfmt",
        binary: "yamlfmt",
        stdin_args: &["-in"],
        extensions: &["yaml", "yml"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "xmllint",
        binary: "xmllint",
        stdin_args: &["--format", "-"],
        extensions: &["xml", "svg"],
        allows_repo_js_plugins: false,
    },
    FormatterPreset {
        id: "dprint",
        binary: "dprint",
        stdin_args: &["fmt", "--stdin"],
        extensions: &["json", "md", "toml", "ts", "js"],
        allows_repo_js_plugins: true,
    },
];

/// Fail-closed `SandboxTier 2` policy attached to every formatter invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FormatterSandboxPolicy {
    pub sandbox_tier: u8,
    pub zero_network: bool,
    pub read_only_repo: bool,
    pub max_stdin_bytes: usize,
    pub timeout_ms: u64,
}

impl<'de> Deserialize<'de> for FormatterSandboxPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawFormatterSandboxPolicy {
            sandbox_tier: u8,
            zero_network: bool,
            read_only_repo: bool,
            max_stdin_bytes: usize,
            timeout_ms: u64,
        }
        let raw = RawFormatterSandboxPolicy::deserialize(deserializer)?;
        let policy = Self {
            sandbox_tier: raw.sandbox_tier,
            zero_network: raw.zero_network,
            read_only_repo: raw.read_only_repo,
            max_stdin_bytes: raw.max_stdin_bytes,
            timeout_ms: raw.timeout_ms,
        };
        policy.validate().map_err(serde::de::Error::custom)?;
        Ok(policy)
    }
}

impl Default for FormatterSandboxPolicy {
    fn default() -> Self {
        Self {
            sandbox_tier: 2,
            zero_network: true,
            read_only_repo: true,
            max_stdin_bytes: MAX_FORMATTER_STDIN_BYTES,
            timeout_ms: DEFAULT_FORMATTER_TIMEOUT_MS,
        }
    }
}

impl FormatterSandboxPolicy {
    /// Verifies that the sandbox policy remains fail-closed and bounded.
    pub fn validate(&self) -> Result<(), FormatterError> {
        if self.sandbox_tier < 2 {
            return Err(FormatterError::InvalidSandboxPolicy {
                reason: "sandbox_tier must be >= 2",
            });
        }
        if !self.zero_network {
            return Err(FormatterError::InvalidSandboxPolicy {
                reason: "zero_network must be true",
            });
        }
        if !self.read_only_repo {
            return Err(FormatterError::InvalidSandboxPolicy {
                reason: "read_only_repo must be true",
            });
        }
        if self.max_stdin_bytes == 0 || self.max_stdin_bytes > MAX_FORMATTER_STDIN_BYTES {
            return Err(FormatterError::InvalidSandboxPolicy {
                reason: "max_stdin_bytes out of bounds",
            });
        }
        if self.timeout_ms == 0 || self.timeout_ms > DEFAULT_FORMATTER_TIMEOUT_MS * 6 {
            return Err(FormatterError::InvalidSandboxPolicy {
                reason: "timeout_ms out of bounds",
            });
        }
        Ok(())
    }
}

/// Verified sandbox execution plan ready for dispatch by `srx-sandbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatterExecutionPlan {
    pub preset_id: &'static str,
    pub binary: &'static str,
    pub args: Vec<&'static str>,
    pub policy: FormatterSandboxPolicy,
    pub stdin_bytes_len: usize,
}

/// Errors returned while resolving or gating a formatter plan.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum FormatterError {
    #[error("unknown formatter preset: {preset_id}")]
    UnknownPreset { preset_id: String },
    #[error("formatter stdin size {actual} exceeds cap {max}")]
    StdinTooLarge { actual: usize, max: usize },
    #[error("repository-local JS plugins blocked for `{preset_id}` without TrustedRepoHead")]
    UntrustedRepoPluginsBlocked { preset_id: &'static str },
    #[error("formatter sandbox policy is not fail-closed: {reason}")]
    InvalidSandboxPolicy { reason: &'static str },
}

fn is_invisible_format(ch: char) -> bool {
    crate::markdown::is_unsafe_invisible_or_bidi(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{3164}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn strip_ansi_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.next() == Some(']');
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if (is_osc && c == '\x07') || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
        } else if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else if ch == '\u{009D}' {
            let mut prev_esc = false;
            for c in chars.by_ref() {
                if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                    break;
                }
                prev_esc = c == '\x1b';
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_preset_id(raw: &str) -> String {
    strip_ansi_sequences(raw)
        .chars()
        .filter(|&c| !c.is_control() && !is_invisible_format(c))
        .take(64)
        .collect()
}

/// Looks up a formatter preset by canonical ID.
pub fn lookup_formatter_preset(id: &str) -> Option<&'static FormatterPreset> {
    FORMATTER_PRESETS.iter().find(|p| p.id == id)
}

/// Returns the first formatter preset registered for a file extension (optional single leading dot).
pub fn formatter_for_extension(ext: &str) -> Option<&'static FormatterPreset> {
    if ext
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
    {
        return None;
    }
    let stripped = ext.strip_prefix('.').unwrap_or(ext);
    if stripped.is_empty() || !stripped.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let lower = stripped.to_ascii_lowercase();
    FORMATTER_PRESETS
        .iter()
        .find(|p| p.extensions.contains(&lower.as_str()))
}

/// Builds a fail-closed `SandboxTier 2` execution plan for one formatter invocation.
pub fn build_formatter_sandbox_plan(
    preset_id: &str,
    stdin_bytes_len: usize,
    repo_has_local_plugins: bool,
    trusted_repo_head: bool,
) -> Result<FormatterExecutionPlan, FormatterError> {
    let Some(preset) = lookup_formatter_preset(preset_id) else {
        return Err(FormatterError::UnknownPreset {
            preset_id: sanitize_preset_id(preset_id),
        });
    };
    let policy = FormatterSandboxPolicy::default();
    policy.validate()?;
    if stdin_bytes_len > policy.max_stdin_bytes {
        return Err(FormatterError::StdinTooLarge {
            actual: stdin_bytes_len,
            max: policy.max_stdin_bytes,
        });
    }
    if repo_has_local_plugins && preset.allows_repo_js_plugins && !trusted_repo_head {
        return Err(FormatterError::UntrustedRepoPluginsBlocked {
            preset_id: preset.id,
        });
    }
    Ok(FormatterExecutionPlan {
        preset_id: preset.id,
        binary: preset.binary,
        args: preset.stdin_args.to_vec(),
        policy,
        stdin_bytes_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatter_policy_serde_validates_invariants_and_denies_unknown_fields()
    -> Result<(), serde_json::Error> {
        let default_json = serde_json::to_string(&FormatterSandboxPolicy::default())?;
        let parsed: FormatterSandboxPolicy = serde_json::from_str(&default_json)?;
        assert_eq!(parsed, FormatterSandboxPolicy::default());

        for bad in [
            r#"{"sandbox_tier":1,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":1000}"#,
            r#"{"sandbox_tier":2,"zero_network":false,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":1000}"#,
            r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":false,"max_stdin_bytes":1024,"timeout_ms":1000}"#,
            r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":0,"timeout_ms":1000}"#,
            r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":0}"#,
            r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":1000,"extra":1}"#,
        ] {
            assert!(serde_json::from_str::<FormatterSandboxPolicy>(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn extension_lookup_and_unknown_preset_strip_ansi_and_reject_multi_dot() {
        assert_eq!(
            formatter_for_extension(".RS").map(|p| p.id),
            Some("rustfmt")
        );
        assert!(formatter_for_extension("..rs").is_none());
        assert!(formatter_for_extension("").is_none());
        assert!(formatter_for_extension("rs\u{E0041}").is_none());

        let err =
            build_formatter_sandbox_plan("bad\x1b[31m\x1b]0;evil\x07\u{E0041}id", 10, false, false);
        assert_eq!(
            err,
            Err(FormatterError::UnknownPreset {
                preset_id: "badid".to_owned()
            })
        );
    }
}
