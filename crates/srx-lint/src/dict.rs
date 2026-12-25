//! Confined file reads, external dictionary checks, and repository policy rules.

use crate::{DictSourceOrigin, ExternalDictPolicy, LintError, SteGlossary, TermReplacement};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_sys::{ConfinedDir, NativeFs, OsFs};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// Maximum accepted byte size for a runtime external dictionary (`16 MiB`).
pub const MAX_EXTERNAL_DICT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum accepted byte size for a project `.srx/ste-glossary.toml` file (`4 MiB`).
pub const MAX_GLOSSARY_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum accepted byte size for one input document (`16 MiB`).
pub const MAX_DOCUMENT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum total entries for a runtime external dictionary.
pub const MAX_EXTERNAL_DICT_ENTRIES: usize = 200_000;
/// Maximum total entries for a project glossary.
pub const MAX_GLOSSARY_ENTRIES: usize = 16_384;
/// Maximum byte length for one glossary or dictionary term.
pub const MAX_TERM_BYTES: usize = 256;
/// Maximum token count for one multi-word phrase in a glossary or dictionary.
pub const MAX_PHRASE_TOKENS: usize = 8;
/// Maximum directory recursion depth permitted during markdown discovery.
pub const MAX_LINT_DIR_DEPTH: usize = 32;
/// Maximum number of markdown files permitted during a single directory lint run.
pub const MAX_LINT_DIR_FILES: usize = 4_096;
/// Maximum total directory entries visited during a single directory lint run.
pub const MAX_LINT_DIR_ENTRIES: usize = 65_536;
/// Maximum byte length for a configured dictionary path.
const MAX_DICT_PATH_BYTES: usize = 1_024;

/// Parsed runtime external dictionary after SHA-256 and custody checks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadedExternalDict {
    pub approved_terms: BTreeSet<String>,
    pub banned_terms: BTreeSet<String>,
    pub preferred_replacements: Vec<TermReplacement>,
    pub sha256: [u8; 32],
    pub byte_len: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlExternalDict {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    approved_terms: BTreeSet<String>,
    #[serde(default)]
    banned_terms: BTreeSet<String>,
    #[serde(default)]
    preferred_replacements: Vec<TermReplacement>,
}

/// Candidate sources for an external dictionary from the CLI, user configuration, and repository configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalDictCandidates {
    pub cli_path: Option<PathBuf>,
    pub cli_sha256: Option<[u8; 32]>,
    pub user_global_path: Option<PathBuf>,
    pub user_global_sha256: Option<[u8; 32]>,
    pub repo_config_path: Option<PathBuf>,
    pub repo_config_sha256: Option<[u8; 32]>,
}

/// Audit event code that policy emits when it rejects an untrusted dictionary path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DictAuditCode {
    UntrustedDictPath,
}

/// Structured audit event for policy decisions on an external dictionary (`V-TEST-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DictAuditEvent {
    pub code: DictAuditCode,
    pub source: String,
    pub rejected_path: Option<String>,
    pub reason: String,
}

/// Effective policy and audit trail that [`resolve_external_dict_policy`] returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DictPolicyResolution {
    pub policy: ExternalDictPolicy,
    pub audit_events: Vec<DictAuditEvent>,
}

fn is_forbidden_dict_char(c: char) -> bool {
    c.is_control() || crate::is_invisible_format(c) || matches!(c, '\u{2028}'..='\u{2029}')
}

fn has_forbidden_path_chars(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.contains('\0') || raw.chars().any(is_forbidden_dict_char)
}

fn sanitize_audit_path(path: &Path) -> String {
    const MAX_AUDIT_PATH_BYTES: usize = 256;
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len().min(MAX_AUDIT_PATH_BYTES));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if is_forbidden_dict_char(ch) {
            continue;
        }
        if out.len().saturating_add(ch.len_utf8()) > MAX_AUDIT_PATH_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

/// Reads a non-symlink regular file up to `max_bytes` through `srx-sys`.
pub fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, LintError> {
    if path.as_os_str().is_empty() {
        return Err(LintError::UntrustedDictPath(
            "file path must not be empty".to_owned(),
        ));
    }
    if has_forbidden_path_chars(path) {
        return Err(LintError::UntrustedDictPath(
            "file path contains a forbidden control or bidi character".to_owned(),
        ));
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(LintError::UntrustedDictPath(
            "file name must be valid UTF-8".to_owned(),
        ));
    };
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return Err(LintError::UntrustedDictPath(
            "file name must be a normal path segment".to_owned(),
        ));
    }
    let raw_parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let root = ConfinedDir::open(parent)
        .map_err(|e| LintError::UntrustedDictPath(format!("confined open failed: {e}")))?;
    let bytes = NativeFs
        .read_capped_under(&root, file_name, max_bytes.saturating_add(1))
        .map_err(|e| LintError::UntrustedDictPath(format!("rejected read: {e}")))?;
    if bytes.len() as u64 > max_bytes {
        return Err(LintError::UntrustedDictPath(format!(
            "file exceeds {max_bytes} byte limit"
        )));
    }
    Ok(bytes)
}

/// Discovers regular `.md`/`.markdown` files beneath a non-symlink directory root.
///
/// Skips symlinks and VCS/build/credential directories (`.git`, `target`, `node_modules`, `.srx`, `.ssh`, `.aws`, `.gnupg`).
pub fn discover_markdown_files(root: &Path) -> Result<Vec<PathBuf>, LintError> {
    if root.as_os_str().is_empty() {
        return Err(LintError::UntrustedDictPath(
            "directory path must not be empty".to_owned(),
        ));
    }
    if has_forbidden_path_chars(root) {
        return Err(LintError::UntrustedDictPath(
            "directory path contains a forbidden control or bidi character".to_owned(),
        ));
    }
    let confined = ConfinedDir::open(root)
        .map_err(|e| LintError::UntrustedDictPath(format!("confined dir open failed: {e}")))?;
    let mut out = Vec::new();
    let mut visited = 0usize;
    walk_markdown_dir(
        root,
        confined.as_path(),
        confined.as_path(),
        0,
        &mut visited,
        &mut out,
    )?;
    out.sort();
    Ok(out)
}

fn walk_markdown_dir(
    display_root: &Path,
    canon_root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), LintError> {
    if depth > MAX_LINT_DIR_DEPTH {
        return Err(LintError::UntrustedDictPath(format!(
            "directory depth exceeds {MAX_LINT_DIR_DEPTH}"
        )));
    }
    let rd = std::fs::read_dir(dir)
        .map_err(|e| LintError::UntrustedDictPath(format!("read_dir failed: {e}")))?;
    let mut children = Vec::new();
    for entry in rd {
        let entry =
            entry.map_err(|e| LintError::UntrustedDictPath(format!("dir entry failed: {e}")))?;
        if *visited >= MAX_LINT_DIR_ENTRIES {
            return Err(LintError::UntrustedDictPath(format!(
                "visited directory entry count exceeds {MAX_LINT_DIR_ENTRIES}"
            )));
        }
        *visited += 1;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| LintError::UntrustedDictPath(format!("stat failed: {e}")))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let normalized = name.trim().trim_end_matches('.').to_ascii_lowercase();
            if name.chars().any(is_forbidden_dict_char)
                || matches!(
                    normalized.as_str(),
                    ".git"
                        | "target"
                        | "node_modules"
                        | ".srx"
                        | ".ssh"
                        | ".aws"
                        | ".gnupg"
                        | ".kube"
                        | ".docker"
                )
            {
                continue;
            }
            walk_markdown_dir(display_root, canon_root, &path, depth + 1, visited, out)?;
        } else if meta.file_type().is_file() {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.chars().any(is_forbidden_dict_char) {
                continue;
            }
            let is_md = path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                e.eq_ignore_ascii_case("md") || e.eq_ignore_ascii_case("markdown")
            });
            if !is_md {
                continue;
            }
            if out.len() >= MAX_LINT_DIR_FILES {
                return Err(LintError::UntrustedDictPath(format!(
                    "discovered markdown file count exceeds {MAX_LINT_DIR_FILES}"
                )));
            }
            let rel = path.strip_prefix(canon_root).map_err(|_| {
                LintError::UntrustedDictPath("discovered path escaped root".to_owned())
            })?;
            out.push(display_root.join(rel));
        }
    }
    Ok(())
}

/// Parses a `.srx/ste-glossary.toml` string into a validated [`SteGlossary`].
pub fn parse_glossary_toml(raw: &str) -> Result<SteGlossary, LintError> {
    if raw.len() as u64 > MAX_GLOSSARY_BYTES {
        return Err(LintError::GlossaryParseError(format!(
            "glossary exceeds {MAX_GLOSSARY_BYTES} byte limit"
        )));
    }
    let glossary: SteGlossary =
        toml::from_str(raw).map_err(|e| LintError::GlossaryParseError(e.to_string()))?;
    if glossary.schema_version > 1 {
        return Err(LintError::GlossaryParseError(format!(
            "unsupported glossary schema_version {}",
            glossary.schema_version
        )));
    }
    let total_entries = glossary
        .technical_names
        .len()
        .saturating_add(glossary.technical_verbs.len())
        .saturating_add(glossary.banned_terms.len())
        .saturating_add(glossary.preferred_replacements.len());
    if total_entries > MAX_GLOSSARY_ENTRIES {
        return Err(LintError::GlossaryParseError(format!(
            "glossary exceeds {MAX_GLOSSARY_ENTRIES} entries"
        )));
    }
    for term in glossary
        .technical_names
        .iter()
        .chain(glossary.technical_verbs.iter())
    {
        validate_term_text(term, "glossary term")?;
    }
    for banned in &glossary.banned_terms {
        validate_term_text(banned, "banned term")?;
    }
    for repl in &glossary.preferred_replacements {
        validate_term_text(&repl.forbidden, "replacement forbidden term")?;
        validate_term_text(&repl.replacement, "replacement text")?;
    }
    Ok(glossary)
}

fn validate_term_text(term: &str, label: &str) -> Result<(), LintError> {
    if term.trim().is_empty() || term.len() > MAX_TERM_BYTES {
        return Err(LintError::GlossaryParseError(format!(
            "{label} must be non-empty and within byte limit"
        )));
    }
    if term.chars().any(is_forbidden_dict_char) {
        return Err(LintError::GlossaryParseError(format!(
            "{label} must not contain control or invisible format characters"
        )));
    }
    if term.split_whitespace().count() > MAX_PHRASE_TOKENS {
        return Err(LintError::GlossaryParseError(format!(
            "{label} exceeds {MAX_PHRASE_TOKENS} tokens"
        )));
    }
    Ok(())
}

/// Loads and validates `.srx/ste-glossary.toml` from a regular non-symlink file.
pub fn load_glossary_file(path: &Path) -> Result<SteGlossary, LintError> {
    let bytes = read_bounded_regular_file(path, MAX_GLOSSARY_BYTES)?;
    let raw = std::str::from_utf8(&bytes)
        .map_err(|_| LintError::GlossaryParseError("glossary must be valid UTF-8".to_owned()))?;
    parse_glossary_toml(raw)
}

/// Loads, checks, and parses a runtime ASD dictionary from the user once.
pub fn load_external_dict(
    policy: &ExternalDictPolicy,
) -> Result<Option<LoadedExternalDict>, LintError> {
    let Some(path) = &policy.dict_path else {
        if policy.expected_sha256.is_some() {
            return Err(LintError::UntrustedDictPath(
                "dictionary digest requires a dictionary path".to_owned(),
            ));
        }
        return Ok(None);
    };
    if policy.source_origin == DictSourceOrigin::None {
        return Err(LintError::UntrustedDictPath(
            "dictionary path requires UserGlobalConfig or CliFlag origin".to_owned(),
        ));
    }
    let raw_path = path.to_string_lossy();
    if raw_path.trim().is_empty()
        || raw_path.len() > MAX_DICT_PATH_BYTES
        || raw_path.trim() != raw_path
    {
        return Err(LintError::UntrustedDictPath(
            "dictionary path must be non-empty, unpadded, and within byte limit".to_owned(),
        ));
    }
    if has_forbidden_path_chars(path) {
        return Err(LintError::UntrustedDictPath(
            "dictionary path contains a forbidden control or bidi character".to_owned(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(LintError::UntrustedDictPath(
            "dictionary path must not contain parent traversal".to_owned(),
        ));
    }
    if policy.source_origin == DictSourceOrigin::UserGlobalConfig && !path.is_absolute() {
        return Err(LintError::UntrustedDictPath(
            "user-global dictionary path must be absolute".to_owned(),
        ));
    }

    let bytes = read_bounded_regular_file(path, MAX_EXTERNAL_DICT_BYTES)?;
    let byte_len = bytes.len() as u64;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(digest.as_slice());

    if let Some(expected) = policy.expected_sha256
        && (ct_eq_32(&expected, &[0u8; 32]) || !ct_eq_32(&sha256, &expected))
    {
        return Err(LintError::DictDigestMismatch);
    }

    if bytes.contains(&0) {
        return Err(LintError::GlossaryParseError(
            "external dictionary contains a null byte".to_owned(),
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        LintError::GlossaryParseError("external dictionary must be valid UTF-8".to_owned())
    })?;

    let is_toml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));

    let (approved_terms, banned_terms, preferred_replacements) = if is_toml {
        parse_external_dict_toml(text)?
    } else {
        parse_external_dict_lines(text)?
    };

    Ok(Some(LoadedExternalDict {
        approved_terms,
        banned_terms,
        preferred_replacements,
        sha256,
        byte_len,
    }))
}

/// Validates a runtime ASD dictionary policy from the user with confined reads and SHA-256.
pub fn validate_external_dict(policy: &ExternalDictPolicy) -> Result<(), LintError> {
    load_external_dict(policy).map(|_| ())
}

type ParsedExternalDict = (BTreeSet<String>, BTreeSet<String>, Vec<TermReplacement>);

fn parse_external_dict_toml(raw: &str) -> Result<ParsedExternalDict, LintError> {
    let parsed: TomlExternalDict =
        toml::from_str(raw).map_err(|e| LintError::GlossaryParseError(e.to_string()))?;
    if parsed.schema_version > 1 {
        return Err(LintError::GlossaryParseError(format!(
            "unsupported dictionary schema_version {}",
            parsed.schema_version
        )));
    }
    let total = parsed
        .approved_terms
        .len()
        .saturating_add(parsed.banned_terms.len())
        .saturating_add(parsed.preferred_replacements.len());
    if total > MAX_EXTERNAL_DICT_ENTRIES {
        return Err(LintError::GlossaryParseError(format!(
            "external dictionary exceeds {MAX_EXTERNAL_DICT_ENTRIES} entries"
        )));
    }
    for term in parsed
        .approved_terms
        .iter()
        .chain(parsed.banned_terms.iter())
    {
        validate_term_text(term, "external dictionary term")?;
    }
    for repl in &parsed.preferred_replacements {
        validate_term_text(&repl.forbidden, "external dictionary forbidden term")?;
        validate_term_text(&repl.replacement, "external dictionary replacement")?;
    }
    Ok((
        parsed.approved_terms,
        parsed.banned_terms,
        parsed.preferred_replacements,
    ))
}

fn parse_external_dict_lines(raw: &str) -> Result<ParsedExternalDict, LintError> {
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut approved = BTreeSet::new();
    let mut banned = BTreeSet::new();
    let mut replacements = Vec::new();
    let mut count = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        count = count.saturating_add(1);
        if count > MAX_EXTERNAL_DICT_ENTRIES {
            return Err(LintError::GlossaryParseError(format!(
                "external dictionary exceeds {MAX_EXTERNAL_DICT_ENTRIES} entries"
            )));
        }
        if let Some(rest) = trimmed.strip_prefix('!') {
            let (forb_raw, repl_opt) = if let Some((l, r)) = rest.split_once("=>") {
                (l.trim(), Some(r.trim()))
            } else if let Some((l, r)) = rest.split_once('\t') {
                (l.trim(), Some(r.trim()))
            } else {
                (rest.trim(), None)
            };
            validate_term_text(forb_raw, "banned term in external dictionary")?;
            banned.insert(forb_raw.to_owned());
            if let Some(repl) = repl_opt
                && !repl.is_empty()
            {
                validate_term_text(repl, "external dictionary replacement")?;
                replacements.push(TermReplacement {
                    forbidden: forb_raw.to_owned(),
                    replacement: repl.to_owned(),
                });
            }
        } else {
            validate_term_text(trimmed, "external dictionary term")?;
            approved.insert(trimmed.to_owned());
        }
    }

    Ok((approved, banned, replacements))
}

/// Resolves effective dictionary policy with precedence `CliFlag > UserGlobalConfig`.
///
/// Repository config candidates always fail closed and emit `UntrustedDictPath`.
pub fn resolve_external_dict_policy(candidates: &ExternalDictCandidates) -> DictPolicyResolution {
    let mut audit_events = Vec::new();
    if candidates.repo_config_path.is_some() || candidates.repo_config_sha256.is_some() {
        audit_events.push(DictAuditEvent {
            code: DictAuditCode::UntrustedDictPath,
            source: "repo_config".to_owned(),
            rejected_path: candidates
                .repo_config_path
                .as_deref()
                .map(sanitize_audit_path),
            reason: "repository config cannot set lint.asd_dict_path or lint.asd_dict_sha256"
                .to_owned(),
        });
    }

    let policy = if candidates.cli_path.is_some() || candidates.cli_sha256.is_some() {
        ExternalDictPolicy {
            dict_path: candidates.cli_path.clone(),
            expected_sha256: candidates.cli_sha256,
            source_origin: DictSourceOrigin::CliFlag,
        }
    } else if candidates.user_global_path.is_some() || candidates.user_global_sha256.is_some() {
        ExternalDictPolicy {
            dict_path: candidates.user_global_path.clone(),
            expected_sha256: candidates.user_global_sha256,
            source_origin: DictSourceOrigin::UserGlobalConfig,
        }
    } else {
        ExternalDictPolicy::default()
    };

    DictPolicyResolution {
        policy,
        audit_events,
    }
}

/// Extracts optional `[lint].asd_dict_path` and `[lint].asd_dict_sha256` from TOML configuration.
pub fn parse_lint_dict_config_toml(
    raw: &str,
) -> Result<(Option<PathBuf>, Option<[u8; 32]>), LintError> {
    if raw.len() as u64 > MAX_GLOSSARY_BYTES {
        return Err(LintError::GlossaryParseError(format!(
            "lint config exceeds {MAX_GLOSSARY_BYTES} byte limit"
        )));
    }
    let val: toml::Value =
        toml::from_str(raw).map_err(|e| LintError::GlossaryParseError(e.to_string()))?;
    let Some(lint_val) = val.get("lint") else {
        return Ok((None, None));
    };
    let Some(lint) = lint_val.as_table() else {
        return Err(LintError::GlossaryParseError(
            "lint configuration section must be a table".to_owned(),
        ));
    };
    let path = match lint.get("asd_dict_path") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                LintError::GlossaryParseError("lint.asd_dict_path must be a string".to_owned())
            })?;
            if s.trim().is_empty() || s.len() > MAX_DICT_PATH_BYTES || s.trim() != s {
                return Err(LintError::GlossaryParseError(
                    "lint.asd_dict_path must be non-empty, unpadded, and within byte limit"
                        .to_owned(),
                ));
            }
            let p = PathBuf::from(s);
            if has_forbidden_path_chars(&p) {
                return Err(LintError::GlossaryParseError(
                    "lint.asd_dict_path contains a forbidden control or bidi character".to_owned(),
                ));
            }
            if p.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(LintError::GlossaryParseError(
                    "lint.asd_dict_path must not contain parent traversal".to_owned(),
                ));
            }
            Some(p)
        }
    };
    let sha = match lint.get("asd_dict_sha256") {
        None => None,
        Some(v) => {
            let hex = v.as_str().ok_or_else(|| {
                LintError::GlossaryParseError("lint.asd_dict_sha256 must be a string".to_owned())
            })?;
            let decoded = decode_hex_32(hex).ok_or_else(|| {
                LintError::GlossaryParseError(
                    "lint.asd_dict_sha256 must be 64 hex characters".to_owned(),
                )
            })?;
            if ct_eq_32(&decoded, &[0u8; 32]) {
                return Err(LintError::GlossaryParseError(
                    "lint.asd_dict_sha256 must not be all-zero".to_owned(),
                ));
            }
            Some(decoded)
        }
    };
    Ok((path, sha))
}

/// Resolves policy against raw repository `.srx/config.toml` and ignores repository dictionary keys.
pub fn resolve_policy_with_repo_toml(
    cli_path: Option<PathBuf>,
    cli_sha256: Option<[u8; 32]>,
    user_global_path: Option<PathBuf>,
    user_global_sha256: Option<[u8; 32]>,
    repo_config_toml: &str,
) -> DictPolicyResolution {
    if repo_config_toml.len() as u64 > MAX_GLOSSARY_BYTES {
        let mut res = resolve_external_dict_policy(&ExternalDictCandidates {
            cli_path,
            cli_sha256,
            user_global_path,
            user_global_sha256,
            repo_config_path: None,
            repo_config_sha256: None,
        });
        res.audit_events.push(DictAuditEvent {
            code: DictAuditCode::UntrustedDictPath,
            source: "repo_config".to_owned(),
            rejected_path: None,
            reason: "repository configuration TOML exceeds size limit; ignored fail-closed"
                .to_owned(),
        });
        return res;
    }
    let (repo_path, repo_sha, extra_audit) = match toml::from_str::<toml::Value>(repo_config_toml) {
        Ok(val) => match val.get("lint") {
            None => (None, None, None),
            Some(lint_val) => match lint_val.as_table() {
                None => (
                    None,
                    None,
                    Some(DictAuditEvent {
                        code: DictAuditCode::UntrustedDictPath,
                        source: "repo_config".to_owned(),
                        rejected_path: None,
                        reason: "repository lint configuration is not a table; ignored fail-closed"
                            .to_owned(),
                    }),
                ),
                Some(lint) => {
                    let has_path = lint.contains_key("asd_dict_path");
                    let p = lint.get("asd_dict_path").map(|v| match v.as_str() {
                        Some(s) => PathBuf::from(s),
                        None => PathBuf::from("<non-string>"),
                    });
                    let has_sha = lint.contains_key("asd_dict_sha256");
                    let sha = lint
                        .get("asd_dict_sha256")
                        .and_then(toml::Value::as_str)
                        .and_then(decode_hex_32);
                    let dummy_sha = if has_sha && sha.is_none() {
                        Some([0u8; 32])
                    } else {
                        sha
                    };
                    let _ = has_path;
                    (p, dummy_sha, None)
                }
            },
        },
        Err(_) => (
            None,
            None,
            Some(DictAuditEvent {
                code: DictAuditCode::UntrustedDictPath,
                source: "repo_config".to_owned(),
                rejected_path: None,
                reason:
                    "repository configuration TOML failed to parse; srx-lint ignored it fail-closed"
                        .to_owned(),
            }),
        ),
    };

    let mut res = resolve_external_dict_policy(&ExternalDictCandidates {
        cli_path,
        cli_sha256,
        user_global_path,
        user_global_sha256,
        repo_config_path: repo_path,
        repo_config_sha256: repo_sha,
    });
    if let Some(ev) = extra_audit {
        res.audit_events.push(ev);
    }
    res
}

/// Decodes a hexadecimal ASCII digest of 64 characters into 32 bytes.
pub fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for (dst, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0.iter()) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(*x ^ *y);
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-lint-dict-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn discover_skips_uppercase_sensitive_dirs_and_audit_strips_ansi()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_dir("case-skip")?;
        std::fs::create_dir_all(root.join(".SSH"))?;
        std::fs::create_dir_all(root.join("TARGET"))?;
        std::fs::create_dir_all(root.join("docs"))?;
        std::fs::write(root.join(".SSH").join("secret.md"), "# secret\n")?;
        std::fs::write(root.join("TARGET").join("gen.md"), "# gen\n")?;
        std::fs::write(root.join("docs").join("guide.md"), "# guide\n")?;

        let files = discover_markdown_files(&root)?;
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("guide.md"));

        let cleaned = sanitize_audit_path(Path::new("/tmp/\x1b[31mevil\u{2028}dict.toml"));
        assert_eq!(cleaned, "/tmp/evildict.toml");

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn external_dict_and_config_reject_padded_and_line_sep_paths() {
        let padded_cfg = "[lint]\nasd_dict_path = \" /tmp/dict.toml \"\n";
        assert!(parse_lint_dict_config_toml(padded_cfg).is_err());

        let policy = ExternalDictPolicy {
            dict_path: Some(PathBuf::from(" /tmp/dict.toml ")),
            expected_sha256: None,
            source_origin: DictSourceOrigin::CliFlag,
        };
        assert!(load_external_dict(&policy).is_err());

        let sep_policy = ExternalDictPolicy {
            dict_path: Some(PathBuf::from("/tmp/\u{2028}dict.toml")),
            expected_sha256: None,
            source_origin: DictSourceOrigin::CliFlag,
        };
        assert!(load_external_dict(&sep_policy).is_err());
    }
}
