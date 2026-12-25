#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust prose linter for ASD-STE100 Issue 9 (`srx-lint`).
//!
//! Ships zero copyrighted ASD dictionary files. Users supply optional runtime
//! dictionary paths only through `UserGlobalConfig` or `CliFlag`.

pub mod dict;
pub mod mask;
pub mod rules;
pub mod sarif;
pub mod selftest;

pub(crate) const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) const fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub use dict::{
    DictAuditCode, DictAuditEvent, DictPolicyResolution, ExternalDictCandidates,
    LoadedExternalDict, MAX_DOCUMENT_BYTES, MAX_EXTERNAL_DICT_BYTES, MAX_EXTERNAL_DICT_ENTRIES,
    MAX_GLOSSARY_BYTES, MAX_GLOSSARY_ENTRIES, MAX_LINT_DIR_DEPTH, MAX_LINT_DIR_ENTRIES,
    MAX_LINT_DIR_FILES, MAX_TERM_BYTES, decode_hex_32, discover_markdown_files, load_external_dict,
    load_glossary_file, parse_glossary_toml, parse_lint_dict_config_toml,
    read_bounded_regular_file, resolve_external_dict_policy, resolve_policy_with_repo_toml,
    validate_external_dict,
};
pub use mask::mask_markdown_document;
pub use rules::{STE_RULE_CATALOG, SteRuleSpec, lookup_rule_spec};
pub use sarif::{to_sarif_json, to_sarif_json_with_sources};
pub use selftest::{
    RuleSelfTestOutcome, STE_SELF_TEST_FIXTURES, SelfTestReport, SteSelfTestFixture,
    run_two_halves_self_test,
};

use serde::{Deserialize, Serialize};
use srx_proto::ByteOffset;
use std::collections::BTreeSet;
use std::path::PathBuf;
use thiserror::Error;

/// Diagnostic severity that `srx-lint` emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LintSeverity {
    Error,
    Warning,
    Note,
}

/// Parsed `.srx/ste-glossary.toml` project dictionary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteGlossary {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub technical_names: BTreeSet<String>,
    #[serde(default)]
    pub technical_verbs: BTreeSet<String>,
    #[serde(default)]
    pub banned_terms: BTreeSet<String>,
    #[serde(default)]
    pub preferred_replacements: Vec<TermReplacement>,
}

/// Entry that maps a forbidden term to a preferred term in `.srx/ste-glossary.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermReplacement {
    pub forbidden: String,
    pub replacement: String,
}

/// Origin of a runtime ASD dictionary path that the user supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DictSourceOrigin {
    None,
    UserGlobalConfig,
    CliFlag,
}

/// Policy for an external runtime ASD dictionary. Sharbh never bundles this dictionary in the repository or crates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalDictPolicy {
    pub dict_path: Option<PathBuf>,
    pub expected_sha256: Option<[u8; 32]>,
    pub source_origin: DictSourceOrigin,
}

impl Default for ExternalDictPolicy {
    fn default() -> Self {
        Self {
            dict_path: None,
            expected_sha256: None,
            source_origin: DictSourceOrigin::None,
        }
    }
}

/// Single ASD-STE100 diagnostic with exact UTF-8 byte offsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteDiagnostic {
    pub rule_id: String,
    pub severity: LintSeverity,
    pub rel_path: String,
    pub start: ByteOffset,
    pub end: ByteOffset,
    pub excerpt: String,
    pub message: String,
    pub suggestion: Option<String>,
}

/// Trait that wraps a prose-check backend behind `srx-lint`.
pub trait HarperBackend: Send + Sync {
    fn harper_version(&self) -> &str;
    fn check_prose(
        &self,
        rel_path: &str,
        prose: &str,
        glossary: &SteGlossary,
    ) -> Result<Vec<SteDiagnostic>, LintError>;

    /// Checks prose with an optional external dictionary that the caller loads first.
    fn check_prose_with_dict(
        &self,
        rel_path: &str,
        prose: &str,
        glossary: &SteGlossary,
        _ext_dict: Option<&LoadedExternalDict>,
    ) -> Result<Vec<SteDiagnostic>, LintError> {
        self.check_prose(rel_path, prose, glossary)
    }
}

/// Public `srx-lint` entry point that `srx-verify` and `srx-editor` share.
pub trait SteLinter: Send + Sync {
    fn lint_document(
        &self,
        rel_path: &str,
        content: &str,
        glossary: &SteGlossary,
        ext_dict: &ExternalDictPolicy,
    ) -> Result<Vec<SteDiagnostic>, LintError>;
}

/// Structured error that `srx-lint` returns.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LintError {
    #[error("rejected untrusted dictionary path: {0}")]
    UntrustedDictPath(String),
    #[error("SHA-256 digest mismatch for dictionary")]
    DictDigestMismatch,
    #[error("glossary parse failure: {0}")]
    GlossaryParseError(String),
    #[error("prose engine failure: {0}")]
    EngineFailure(String),
}

/// Built-in ASD-STE100 rule checker that needs no external dictionary.
#[derive(Debug, Default, Clone, Copy)]
pub struct BuiltInSteBackend;

impl HarperBackend for BuiltInSteBackend {
    fn harper_version(&self) -> &str {
        "builtin-ste100-0.2"
    }

    fn check_prose(
        &self,
        rel_path: &str,
        prose: &str,
        glossary: &SteGlossary,
    ) -> Result<Vec<SteDiagnostic>, LintError> {
        self.check_prose_with_dict(rel_path, prose, glossary, None)
    }

    fn check_prose_with_dict(
        &self,
        rel_path: &str,
        prose: &str,
        glossary: &SteGlossary,
        ext_dict: Option<&LoadedExternalDict>,
    ) -> Result<Vec<SteDiagnostic>, LintError> {
        Ok(rules::check_document_rules(
            rel_path, prose, glossary, ext_dict,
        ))
    }
}

/// Default linter that combines dictionary custody checks and a [`HarperBackend`].
pub struct DefaultSteLinter<B: HarperBackend = BuiltInSteBackend> {
    backend: B,
}

impl Default for DefaultSteLinter<BuiltInSteBackend> {
    fn default() -> Self {
        Self::new(BuiltInSteBackend)
    }
}

impl<B: HarperBackend> DefaultSteLinter<B> {
    /// Creates a linter with the supplied backend.
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    /// Lints one document with an already verified [`LoadedExternalDict`].
    pub fn lint_document_with_loaded_dict(
        &self,
        rel_path: &str,
        content: &str,
        glossary: &SteGlossary,
        loaded_dict: Option<&LoadedExternalDict>,
    ) -> Result<Vec<SteDiagnostic>, LintError> {
        self.backend
            .check_prose_with_dict(rel_path, content, glossary, loaded_dict)
    }
}

impl<B: HarperBackend> SteLinter for DefaultSteLinter<B> {
    fn lint_document(
        &self,
        rel_path: &str,
        content: &str,
        glossary: &SteGlossary,
        ext_dict: &ExternalDictPolicy,
    ) -> Result<Vec<SteDiagnostic>, LintError> {
        let loaded = load_external_dict(ext_dict)?;
        self.lint_document_with_loaded_dict(rel_path, content, glossary, loaded.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invisible_format_blocks_line_separators_and_hangul_filler() {
        for ch in ['\u{2028}', '\u{2029}', '\u{3164}', '\u{E0001}'] {
            assert!(
                is_invisible_format(ch),
                "expected blocked: U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_invisible_format('a'));
    }
}
