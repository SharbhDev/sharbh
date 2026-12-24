//! Transactional `SKILL.md` installer, verifier, and stub registry for Zone 0 (`FF-036`, `V-AGT-26`, `V-INV-14`).

use crate::policy::{McpScopePolicy, estimate_tokens, scrub_mcp_text};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict, is_protected_path};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, ContentDigest, DeclassificationReceipt, EgressTier,
    SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use srx_sys::{AdvisoryFileLock, ConfinedDir, FileLock, NativeFs, OsClock, OsFs};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// Maximum inline `SKILL.md` stubs permitted in Zone 0 (`V-AGT-26`).
pub const MAX_ZONE0_SKILL_STUBS: usize = 8;

/// Maximum count of inline tokens allowed for `SKILL.md` stubs in Zone 0.
pub const MAX_ZONE0_SKILL_TOKENS: usize = 600;

/// Maximum token budget for one `SKILL.md` stub.
pub const MAX_SINGLE_SKILL_STUB_TOKENS: usize = crate::MAX_TOOL_STUB_TOKENS;

/// Maximum frontmatter block size (`8 KiB`).
pub const MAX_SKILL_FRONTMATTER_BYTES: usize = 8 * 1024;

/// Maximum `SKILL.md` body size (`256 KiB`).
pub const MAX_SKILL_DOC_BYTES: usize = 256 * 1024;

/// Maximum number of files permitted in one skill bundle.
pub const MAX_SKILL_BUNDLE_FILES: usize = 64;

/// Maximum aggregate payload size permitted in one skill bundle (`4 MiB`).
pub const MAX_SKILL_BUNDLE_TOTAL_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum byte length of a skill identifier in ASCII.
pub const MAX_SKILL_NAME_LEN: usize = 64;

/// Maximum byte length of a relative path inside a skill bundle.
const MAX_BUNDLE_REL_PATH_LEN: usize = 256;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const FORBIDDEN_FRONTMATTER_KEYS: &[&str] = &[
    "install",
    "pre_install",
    "post_install",
    "install_script",
    "setup_script",
    "hook",
    "hooks",
    "exec",
    "command",
    "shell",
    "trust_rank",
    "sandbox_tier",
    "egress_tier",
    "autonomy_mode",
    "auto_approve",
    "bypass_policy",
];

static NEXT_TXN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Errors emitted by transactional `SKILL.md` installation and verification.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SkillError {
    #[error("invalid skill id: {0}")]
    InvalidSkillId(String),
    #[error("invalid SKILL.md frontmatter: {0}")]
    InvalidFrontmatter(String),
    #[error("forbidden frontmatter key rejected: {key}")]
    ForbiddenFrontmatterKey { key: String },
    #[error("invalid bundle manifest: {0}")]
    InvalidManifest(String),
    #[error("skill stub exceeds {max_tokens} token cap: {actual_tokens}")]
    StubTooLarge {
        max_tokens: usize,
        actual_tokens: usize,
    },
    #[error("skill bundle exceeds {max_bytes} byte cap: {actual_bytes}")]
    BundleTooLarge { max_bytes: u64, actual_bytes: u64 },
    #[error("skill bundle exceeds {max_files} file cap: {actual_files}")]
    TooManyFiles {
        max_files: usize,
        actual_files: usize,
    },
    #[error("path rejected inside skill bundle: {path}")]
    PathRejected { path: String },
    #[error("undeclared file found in stage directory: {path}")]
    UndeclaredFile { path: String },
    #[error("digest mismatch for file: {path}")]
    DigestMismatch { path: String },
    #[error("skill install lock is held by another transaction")]
    InstallLockBusy,
    #[error("policy denied skill operation: {reason}")]
    PolicyDenied { reason: String },
    #[error("skill not found: {skill_id}")]
    SkillNotFound { skill_id: String },
    #[error("no rollback target exists for skill: {skill_id}")]
    NoRollbackTarget { skill_id: String },
    #[error("injected fault triggered rollback at stage: {stage}")]
    InjectedFault { stage: String },
    #[error("skill filesystem error: {detail}")]
    Io { detail: String },
}

/// Phase reached in the state machine for transactional installs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstallAuditPhase {
    AcquiringLock,
    Staging,
    Verifying,
    PublishingCas,
    Swapping,
    Committed,
    RolledBack,
}

/// Deterministic points for fault injection in crash-atomicity tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallFaultPoint {
    DuringVerify,
    DuringCasPublish,
    DuringPointerSwap,
}

/// Provenance class that clamps the `TrustRank` of an installed skill.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkillSourceTrust {
    OperatorVerified,
    RepoHead,
    External,
}

impl SkillSourceTrust {
    /// Returns the maximum `TrustRank` allowed for this provenance source.
    pub fn clamped_trust_rank(self) -> TrustRank {
        match self {
            Self::OperatorVerified => TrustRank::VerifiedArtifact,
            Self::RepoHead => TrustRank::RepoUnverified,
            Self::External => TrustRank::UntrustedExternal,
        }
    }
}

/// Actor that starts a skill installation (`Cedar` Invariant 5a).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkillInstallActor {
    User,
    Agent,
}

impl SkillInstallActor {
    fn principal_type(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::Agent => "Agent",
        }
    }
}

/// Parsed passive metadata from `SKILL.md` frontmatter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFrontmatter {
    pub name: String,
    pub description: String,
    pub summary: Option<String>,
    pub version: String,
    pub triggers: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub cas_scripts: Vec<String>,
    #[serde(default)]
    pub manual_only: bool,
}

impl SkillFrontmatter {
    /// Returns the compact summary string used for Zone 0 stubs.
    pub fn effective_summary(&self) -> &str {
        self.summary.as_deref().unwrap_or(&self.description)
    }
}

/// Declared payload entry inside `manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillBundleFileEntry {
    pub rel_path: String,
    pub sha256_hex: String,
    pub byte_len: u64,
    #[serde(default)]
    pub executable_script: bool,
}

/// Canonical bundle manifest (`manifest.json`) pinned to SHA-256 digests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillBundleManifest {
    pub schema_version: u32,
    pub skill_id: String,
    pub version: String,
    pub entrypoint: String,
    pub files: Vec<SkillBundleFileEntry>,
    pub bundle_sha256_hex: String,
}

/// Active pointer file written atomically under `installed/<skill_id>.active.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillActivePointer {
    pub schema_version: u32,
    pub skill_id: String,
    pub version: String,
    pub bundle_digest_hex: String,
    pub previous_bundle_digest_hex: Option<String>,
    #[serde(default)]
    pub previous_trust_rank: Option<TrustRank>,
    pub trust_rank: TrustRank,
    pub installed_ns: i64,
    pub summary_stub: String,
    pub triggers: Vec<String>,
    pub stub_tokens: usize,
}

/// Summary returned after a committed install or rollback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSkillRecord {
    pub skill_id: String,
    pub version: String,
    pub bundle_digest: ContentDigest,
    pub previous_bundle_digest: Option<ContentDigest>,
    pub trust_rank: TrustRank,
    pub installed_ns: i64,
    pub summary_stub: String,
    pub triggers: Vec<String>,
    pub stub_tokens: usize,
}

/// Caller request to install one staged `SKILL.md` bundle.
pub struct SkillInstallRequest<'a> {
    pub manifest: &'a SkillBundleManifest,
    pub files: &'a BTreeMap<String, Vec<u8>>,
    pub expected_bundle_digest: Option<ContentDigest>,
    pub source_trust: SkillSourceTrust,
    pub actor: SkillInstallActor,
    pub session_id: SessionId,
    pub egress_tier: EgressTier,
    pub tainted_input: bool,
    pub declassification: Option<DeclassificationReceipt>,
}

/// Verified `SKILL.md` body loaded from immutable CAS storage (`V-INV-14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSkillBody {
    pub skill_id: String,
    pub version: String,
    pub bundle_digest: ContentDigest,
    pub content: String,
    pub trust_rank: TrustRank,
    pub redacted_secrets: u32,
}

/// Verified companion file or script loaded from immutable CAS storage (`V-INV-14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCasFile {
    pub skill_id: String,
    pub rel_path: String,
    pub file_digest: ContentDigest,
    pub bytes: Vec<u8>,
    pub executable_script: bool,
    pub trust_rank: TrustRank,
}

/// Compact stub indexed inside [`SkillRegistry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillStubEntry {
    pub skill_id: String,
    pub version: String,
    pub summary_stub: String,
    pub triggers: Vec<String>,
    pub bundle_digest: ContentDigest,
    pub trust_rank: TrustRank,
    pub token_estimate: usize,
}

/// Deterministic slice of inline stubs for Zone 0, bounded by count and token caps (`V-AGT-26`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone0SkillSlice {
    pub inline_stubs: Vec<SkillStubEntry>,
    pub overflow_count: usize,
    pub total_inline_tokens: usize,
}

/// Validates a lowercase ASCII identifier for a skill.
pub fn validate_skill_id(id: &str) -> Result<(), SkillError> {
    if id.is_empty() || id.len() > MAX_SKILL_NAME_LEN {
        return Err(SkillError::InvalidSkillId(id.to_owned()));
    }
    let bytes = id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(SkillError::InvalidSkillId(id.to_owned()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
    {
        return Err(SkillError::InvalidSkillId(id.to_owned()));
    }
    if WINDOWS_RESERVED_NAMES.contains(&id) {
        return Err(SkillError::InvalidSkillId(format!(
            "reserved device name: {id}"
        )));
    }
    Ok(())
}

/// Computes the canonical SHA-256 digest of a skill bundle manifest.
pub fn compute_bundle_manifest_digest(
    skill_id: &str,
    version: &str,
    files: &[SkillBundleFileEntry],
) -> ContentDigest {
    let mut sorted: Vec<&SkillBundleFileEntry> = files.iter().collect();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut hasher = Sha256::new();
    hasher.update(b"srx.skill.bundle.v1\0");
    hasher.update((skill_id.len() as u32).to_be_bytes());
    hasher.update(skill_id.as_bytes());
    hasher.update((version.len() as u32).to_be_bytes());
    hasher.update(version.as_bytes());
    for f in sorted {
        hasher.update((f.rel_path.len() as u32).to_be_bytes());
        hasher.update(f.rel_path.as_bytes());
        if let Some(raw) = decode_hex_32(&f.sha256_hex) {
            hasher.update(raw);
        } else {
            hasher.update(f.sha256_hex.as_bytes());
        }
        hasher.update(f.byte_len.to_be_bytes());
        hasher.update([u8::from(f.executable_script)]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    ContentDigest(out)
}

/// Rejects Unicode Bidi Trojan-Source, zero-width, C1, tag-smuggling, and ANSI control characters.
fn contains_dangerous_control(text: &str) -> bool {
    text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            || matches!(
                c,
                '\u{0080}'..='\u{009F}'
                    | '\u{00AD}'
                    | '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    })
}

/// Parses passive `SKILL.md` frontmatter (`---` YAML subset or `+++` flat format) with zero YAML crates.
pub fn parse_skill_frontmatter(raw: &str) -> Result<SkillFrontmatter, SkillError> {
    parse_skill_frontmatter_with_default(raw, false)
}

/// Parses a plugin-bundled `SKILL.md` frontmatter defaulting `manual_only` to `true` (`ADR-0015`).
pub fn parse_plugin_skill_frontmatter(raw: &str) -> Result<SkillFrontmatter, SkillError> {
    parse_skill_frontmatter_with_default(raw, true)
}

fn parse_skill_frontmatter_with_default(
    raw: &str,
    default_manual_only: bool,
) -> Result<SkillFrontmatter, SkillError> {
    if raw.len() > MAX_SKILL_DOC_BYTES {
        return Err(SkillError::BundleTooLarge {
            max_bytes: MAX_SKILL_DOC_BYTES as u64,
            actual_bytes: raw.len() as u64,
        });
    }
    if contains_dangerous_control(raw) {
        return Err(SkillError::InvalidFrontmatter(
            "control or bidirectional characters are blocked".to_owned(),
        ));
    }
    let text = raw.replace("\r\n", "\n");
    if text.contains('\r') {
        return Err(SkillError::InvalidFrontmatter(
            "bare carriage return is blocked".to_owned(),
        ));
    }
    let (delim, after_open) = if let Some(rest) = text.strip_prefix("---\n") {
        ("---", rest)
    } else if let Some(rest) = text.strip_prefix("+++\n") {
        ("+++", rest)
    } else {
        return Err(SkillError::InvalidFrontmatter(
            "frontmatter lacks start delimiter --- or +++".to_owned(),
        ));
    };
    let mut fm_lines = Vec::new();
    let mut found_close = false;
    for line in after_open.lines() {
        if line == delim {
            found_close = true;
            break;
        }
        fm_lines.push(line);
    }
    if !found_close {
        return Err(SkillError::InvalidFrontmatter(
            "frontmatter lacks end delimiter".to_owned(),
        ));
    }
    let fm_block = fm_lines.join("\n");
    if fm_block.len() > MAX_SKILL_FRONTMATTER_BYTES {
        return Err(SkillError::InvalidFrontmatter(
            "frontmatter exceeds 8 KiB cap".to_owned(),
        ));
    }

    let mut scalars: BTreeMap<String, String> = BTreeMap::new();
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();

    if delim == "---" {
        parse_yaml_subset(&fm_block, &mut seen_keys, &mut scalars, &mut lists)?;
    } else {
        parse_toml_subset(&fm_block, &mut seen_keys, &mut scalars, &mut lists)?;
    }

    for k in &seen_keys {
        if FORBIDDEN_FRONTMATTER_KEYS.contains(&k.as_str()) {
            return Err(SkillError::ForbiddenFrontmatterKey { key: k.clone() });
        }
        if !matches!(
            k.as_str(),
            "name"
                | "description"
                | "summary"
                | "version"
                | "triggers"
                | "allowed_tools"
                | "cas_scripts"
                | "manual_only"
        ) {
            return Err(SkillError::InvalidFrontmatter(format!(
                "unknown frontmatter key: {k}"
            )));
        }
    }

    let name = scalars
        .remove("name")
        .ok_or_else(|| SkillError::InvalidFrontmatter("required key absent: name".to_owned()))?;
    validate_skill_id(&name)?;

    let description = scalars.remove("description").ok_or_else(|| {
        SkillError::InvalidFrontmatter("required key absent: description".to_owned())
    })?;
    if description.trim().is_empty() || description.len() > 2048 {
        return Err(SkillError::InvalidFrontmatter(
            "description must be non-empty and at most 2048 bytes".to_owned(),
        ));
    }
    let summary = scalars.remove("summary").filter(|s| !s.trim().is_empty());
    let version = scalars
        .remove("version")
        .unwrap_or_else(|| "0.1.0".to_owned());
    if !is_valid_version(&version) {
        return Err(SkillError::InvalidFrontmatter(format!(
            "invalid version string: {version}"
        )));
    }
    let triggers = lists.remove("triggers").unwrap_or_default();
    if triggers.len() > 16 || triggers.iter().any(|t| t.trim().is_empty() || t.len() > 48) {
        return Err(SkillError::InvalidFrontmatter(
            "triggers list exceeds count or length limit".to_owned(),
        ));
    }
    let allowed_tools = lists.remove("allowed_tools").unwrap_or_default();
    if allowed_tools.len() > 32
        || allowed_tools
            .iter()
            .any(|t| t.trim().is_empty() || t.len() > 128)
    {
        return Err(SkillError::InvalidFrontmatter(
            "allowed_tools list exceeds count or length limit".to_owned(),
        ));
    }
    let cas_scripts = lists.remove("cas_scripts").unwrap_or_default();
    if cas_scripts.len() > 16 {
        return Err(SkillError::InvalidFrontmatter(
            "cas_scripts list exceeds 16 entries".to_owned(),
        ));
    }

    let manual_only = match scalars.remove("manual_only") {
        None => default_manual_only,
        Some(raw_val) => match raw_val.trim() {
            "true" => true,
            "false" => false,
            other => {
                return Err(SkillError::InvalidFrontmatter(format!(
                    "manual_only must be true or false, got: {other}"
                )));
            }
        },
    };

    let fm = SkillFrontmatter {
        name,
        description,
        summary,
        version,
        triggers,
        allowed_tools,
        cas_scripts,
        manual_only,
    };
    let actual_tokens = compute_stub_tokens(&fm.name, fm.effective_summary(), &fm.triggers);
    if actual_tokens > MAX_SINGLE_SKILL_STUB_TOKENS {
        return Err(SkillError::StubTooLarge {
            max_tokens: MAX_SINGLE_SKILL_STUB_TOKENS,
            actual_tokens,
        });
    }
    Ok(fm)
}

fn compute_stub_tokens(skill_id: &str, summary: &str, triggers: &[String]) -> usize {
    let trig_tokens: usize = triggers.iter().map(|t| estimate_tokens(t)).sum();
    estimate_tokens(skill_id)
        .saturating_add(estimate_tokens(summary))
        .saturating_add(trig_tokens)
}

fn parse_yaml_subset(
    block: &str,
    seen_keys: &mut BTreeSet<String>,
    scalars: &mut BTreeMap<String, String>,
    lists: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), SkillError> {
    let lines: Vec<&str> = block.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if line.contains('\t') {
            return Err(SkillError::InvalidFrontmatter(
                "tab indentation is rejected".to_owned(),
            ));
        }
        if line.starts_with(' ') {
            return Err(SkillError::InvalidFrontmatter(
                "unexpected indented key-value line".to_owned(),
            ));
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            return Err(SkillError::InvalidFrontmatter(format!(
                "expected key: value on line {}",
                i + 1
            )));
        };
        let key = raw_key.trim().to_ascii_lowercase();
        if key.is_empty() || !seen_keys.insert(key.clone()) {
            return Err(SkillError::InvalidFrontmatter(format!(
                "empty or duplicate key: {key}"
            )));
        }
        let val = raw_val.trim();
        if val.starts_with('&') || val.starts_with('*') || val.starts_with("!!") {
            return Err(SkillError::InvalidFrontmatter(
                "YAML anchors, aliases, and tags are blocked".to_owned(),
            ));
        }
        if val == ">" || val == ">-" || val == "|" || val == "|-" {
            let fold = val.starts_with('>');
            let mut parts = Vec::new();
            i += 1;
            while i < lines.len() {
                let cont = lines[i];
                if cont.contains('\t') {
                    return Err(SkillError::InvalidFrontmatter(
                        "tab indentation is rejected".to_owned(),
                    ));
                }
                if cont.starts_with("  ") {
                    parts.push(cont.trim());
                    i += 1;
                } else if cont.trim().is_empty() {
                    parts.push("");
                    i += 1;
                } else {
                    break;
                }
            }
            while parts.last() == Some(&"") {
                parts.pop();
            }
            let joined = if fold {
                parts.join(" ")
            } else {
                parts.join("\n")
            };
            scalars.insert(key, joined);
            continue;
        }
        if val.is_empty() {
            let mut items = Vec::new();
            i += 1;
            while i < lines.len() {
                let cont = lines[i];
                if cont.contains('\t') {
                    return Err(SkillError::InvalidFrontmatter(
                        "tab indentation is rejected".to_owned(),
                    ));
                }
                let ct = cont.trim();
                if cont.starts_with(' ') && ct.starts_with("- ") {
                    items.push(unquote_scalar(ct[2..].trim())?);
                    i += 1;
                } else if ct.is_empty() {
                    i += 1;
                } else {
                    break;
                }
            }
            lists.insert(key, items);
            continue;
        }
        if val.starts_with('[') && val.ends_with(']') {
            lists.insert(key, split_inline_list(&val[1..val.len() - 1])?);
        } else {
            scalars.insert(key, unquote_scalar(val)?);
        }
        i += 1;
    }
    Ok(())
}

fn parse_toml_subset(
    block: &str,
    seen_keys: &mut BTreeSet<String>,
    scalars: &mut BTreeMap<String, String>,
    lists: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), SkillError> {
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(SkillError::InvalidFrontmatter(
                "expected key = value line".to_owned(),
            ));
        };
        let key = raw_key.trim().to_ascii_lowercase();
        if key.is_empty() || !seen_keys.insert(key.clone()) {
            return Err(SkillError::InvalidFrontmatter(format!(
                "empty or duplicate key: {key}"
            )));
        }
        let val = raw_val.trim();
        if val.starts_with('[') && val.ends_with(']') {
            lists.insert(key, split_inline_list(&val[1..val.len() - 1])?);
        } else {
            scalars.insert(key, unquote_scalar(val)?);
        }
    }
    Ok(())
}

fn split_inline_list(inner: &str) -> Result<Vec<String>, SkillError> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in inner.chars() {
        match quote {
            Some(q) => {
                cur.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                cur.push(ch);
            }
            None if ch == ',' => {
                let piece = cur.trim();
                if !piece.is_empty() {
                    items.push(unquote_scalar(piece)?);
                }
                cur.clear();
            }
            None => cur.push(ch),
        }
    }
    if quote.is_some() {
        return Err(SkillError::InvalidFrontmatter(
            "unclosed quote inside inline list".to_owned(),
        ));
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        items.push(unquote_scalar(tail)?);
    }
    Ok(items)
}

fn unquote_scalar(s: &str) -> Result<String, SkillError> {
    if s.starts_with('&') || s.starts_with('*') || s.starts_with("!!") {
        return Err(SkillError::InvalidFrontmatter(
            "YAML anchors, aliases, and tags are blocked".to_owned(),
        ));
    }
    if s.starts_with('"') {
        if !s.ends_with('"') || s.len() < 2 {
            return Err(SkillError::InvalidFrontmatter(
                "unclosed double quote".to_owned(),
            ));
        }
        return Ok(s[1..s.len() - 1].to_owned());
    }
    if s.starts_with('\'') {
        if !s.ends_with('\'') || s.len() < 2 {
            return Err(SkillError::InvalidFrontmatter(
                "unclosed single quote".to_owned(),
            ));
        }
        return Ok(s[1..s.len() - 1].to_owned());
    }
    Ok(s.to_owned())
}

fn is_valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 32
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}

fn validate_bundle_rel_path(rel: &str) -> Result<(), SkillError> {
    if rel.is_empty()
        || rel.len() > MAX_BUNDLE_REL_PATH_LEN
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\\')
        || rel.contains(':')
        || contains_dangerous_control(rel)
        || rel.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(SkillError::PathRejected {
            path: rel.to_owned(),
        });
    }
    for seg in rel.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with(' ')
            || seg.ends_with('.')
            || seg.starts_with(' ')
        {
            return Err(SkillError::PathRejected {
                path: rel.to_owned(),
            });
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_lowercase();
        if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
            return Err(SkillError::PathRejected {
                path: rel.to_owned(),
            });
        }
    }
    if rel != "SKILL.md" && is_protected_path(rel) {
        return Err(SkillError::PathRejected {
            path: rel.to_owned(),
        });
    }
    Ok(())
}

/// Transactional local installer for `SKILL.md` bundles and anti-TOCTOU CAS verifier (`FF-036`, `V-INV-14`).
pub struct SkillInstaller {
    root: ConfinedDir,
    lock: AdvisoryFileLock,
    clock: Box<dyn OsClock>,
    policy: Option<Box<dyn PolicyEngine>>,
}

impl SkillInstaller {
    /// Opens or initializes a confined skill store rooted at `root`.
    pub fn open(
        root: &Path,
        clock: Box<dyn OsClock>,
        policy: Option<Box<dyn PolicyEngine>>,
    ) -> Result<Self, SkillError> {
        if let Ok(meta) = fs::symlink_metadata(root) {
            if meta.file_type().is_symlink() {
                return Err(SkillError::PathRejected {
                    path: root.display().to_string(),
                });
            }
        } else {
            fs::create_dir_all(root).map_err(|e| SkillError::Io {
                detail: format!("create skills root failed: {e}"),
            })?;
        }
        let confined = ConfinedDir::open(root).map_err(|e| SkillError::PathRejected {
            path: e.to_string(),
        })?;
        for sub in [".staging", "cas", "installed"] {
            let sub_path = confined.as_path().join(sub);
            if let Ok(meta) = fs::symlink_metadata(&sub_path)
                && meta.file_type().is_symlink()
            {
                return Err(SkillError::PathRejected {
                    path: sub.to_owned(),
                });
            }
            fs::create_dir_all(&sub_path).map_err(|e| SkillError::Io {
                detail: format!("create skills dir {sub} failed: {e}"),
            })?;
            set_private_dir_mode(&sub_path);
        }
        Ok(Self {
            root: confined,
            lock: AdvisoryFileLock::new(),
            clock,
            policy,
        })
    }

    /// Returns the canonical root path of the skill store.
    pub fn root_path(&self) -> &Path {
        self.root.as_path()
    }

    /// Installs or upgrades one skill bundle atomically with zero script execution.
    pub fn install_bundle(
        &self,
        req: &SkillInstallRequest<'_>,
    ) -> Result<InstalledSkillRecord, SkillError> {
        self.install_bundle_with_fault(req, None)
    }

    /// Installs or upgrades one skill bundle with an optional fault point for rollback tests.
    pub fn install_bundle_with_fault(
        &self,
        req: &SkillInstallRequest<'_>,
        fault: Option<InstallFaultPoint>,
    ) -> Result<InstalledSkillRecord, SkillError> {
        // Validate skill_id before building any path under `.staging/` so `..` cannot escape.
        validate_skill_id(&req.manifest.skill_id)?;

        let lock_path = self.root.as_path().join(".install.lock");
        let lock_str = lock_path.to_string_lossy().into_owned();
        let acquired = self
            .lock
            .try_lock_exclusive(&lock_str)
            .map_err(|e| SkillError::Io {
                detail: e.to_string(),
            })?;
        if !acquired {
            return Err(SkillError::InstallLockBusy);
        }

        let seq = NEXT_TXN_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = self.clock.now_ns().unsigned_abs();
        let stage_rel = format!(".staging/{}-{nonce}-{seq}", req.manifest.skill_id);
        let stage_abs = self.root.as_path().join(&stage_rel);
        let result = self.run_install_tx(req, &stage_rel, &stage_abs, fault);
        if stage_abs.exists() {
            let _ = fs::remove_dir_all(&stage_abs);
        }
        let _ = self.lock.unlock(&lock_str);
        result
    }

    fn run_install_tx(
        &self,
        req: &SkillInstallRequest<'_>,
        stage_rel: &str,
        stage_abs: &Path,
        fault: Option<InstallFaultPoint>,
    ) -> Result<InstalledSkillRecord, SkillError> {
        let manifest = req.manifest;
        if manifest.schema_version != 1 {
            return Err(SkillError::InvalidManifest(
                "schema_version must equal 1".to_owned(),
            ));
        }
        validate_skill_id(&manifest.skill_id)?;
        if !is_valid_version(&manifest.version) {
            return Err(SkillError::InvalidManifest(format!(
                "invalid version: {}",
                manifest.version
            )));
        }
        if manifest.entrypoint != "SKILL.md" {
            return Err(SkillError::InvalidManifest(
                "entrypoint must be SKILL.md".to_owned(),
            ));
        }
        if manifest.files.is_empty() {
            return Err(SkillError::InvalidManifest(
                "manifest must declare at least SKILL.md".to_owned(),
            ));
        }
        if manifest.files.len() > MAX_SKILL_BUNDLE_FILES {
            return Err(SkillError::TooManyFiles {
                max_files: MAX_SKILL_BUNDLE_FILES,
                actual_files: manifest.files.len(),
            });
        }
        if req.files.len() > MAX_SKILL_BUNDLE_FILES {
            return Err(SkillError::TooManyFiles {
                max_files: MAX_SKILL_BUNDLE_FILES,
                actual_files: req.files.len(),
            });
        }

        let mut declared: BTreeMap<&str, &SkillBundleFileEntry> = BTreeMap::new();
        let mut folded_seen: BTreeSet<String> = BTreeSet::new();
        let mut dir_prefixes: BTreeSet<String> = BTreeSet::new();
        let mut total_bytes = 0u64;
        for entry in &manifest.files {
            validate_bundle_rel_path(&entry.rel_path)?;
            let folded = entry.rel_path.to_ascii_lowercase();
            if !folded_seen.insert(folded.clone()) {
                return Err(SkillError::InvalidManifest(format!(
                    "duplicate or case-conflict file path: {}",
                    entry.rel_path
                )));
            }
            // Reject file-vs-directory prefix collisions (`foo` vs `foo/bar`).
            let parts: Vec<&str> = folded.split('/').collect();
            for depth in 1..parts.len() {
                dir_prefixes.insert(parts[..depth].join("/"));
            }
            if decode_hex_32(&entry.sha256_hex).is_none() {
                return Err(SkillError::InvalidManifest(format!(
                    "invalid sha256_hex for {}",
                    entry.rel_path
                )));
            }
            total_bytes = total_bytes.saturating_add(entry.byte_len);
            if total_bytes > MAX_SKILL_BUNDLE_TOTAL_BYTES {
                return Err(SkillError::BundleTooLarge {
                    max_bytes: MAX_SKILL_BUNDLE_TOTAL_BYTES,
                    actual_bytes: total_bytes,
                });
            }
            declared.insert(entry.rel_path.as_str(), entry);
        }
        for path_folded in &folded_seen {
            if dir_prefixes.contains(path_folded) {
                return Err(SkillError::InvalidManifest(format!(
                    "file collides with directory prefix: {path_folded}"
                )));
            }
        }
        if !declared.contains_key("SKILL.md") {
            return Err(SkillError::InvalidManifest(
                "manifest must include SKILL.md".to_owned(),
            ));
        }
        for rel in req.files.keys() {
            validate_bundle_rel_path(rel)?;
            if !declared.contains_key(rel.as_str()) {
                return Err(SkillError::UndeclaredFile { path: rel.clone() });
            }
        }
        let mut actual_total_bytes = 0u64;
        for entry in &manifest.files {
            let Some(payload) = req.files.get(&entry.rel_path) else {
                return Err(SkillError::DigestMismatch {
                    path: entry.rel_path.clone(),
                });
            };
            if payload.len() as u64 != entry.byte_len {
                return Err(SkillError::DigestMismatch {
                    path: entry.rel_path.clone(),
                });
            }
            actual_total_bytes = actual_total_bytes.saturating_add(payload.len() as u64);
            if actual_total_bytes > MAX_SKILL_BUNDLE_TOTAL_BYTES {
                return Err(SkillError::BundleTooLarge {
                    max_bytes: MAX_SKILL_BUNDLE_TOTAL_BYTES,
                    actual_bytes: actual_total_bytes,
                });
            }
        }

        // Phase: Staging (non-executable writes inside a fresh exclusive stage directory).
        fs::create_dir(stage_abs).map_err(|e| SkillError::Io {
            detail: format!("create staging dir failed: {e}"),
        })?;
        set_private_dir_mode(stage_abs);
        let manifest_bytes = serde_json::to_vec_pretty(manifest)
            .map_err(|e| SkillError::InvalidManifest(e.to_string()))?;
        NativeFs
            .write_atomic_under(
                &self.root,
                &format!("{stage_rel}/manifest.json"),
                &manifest_bytes,
            )
            .map_err(|e| SkillError::Io {
                detail: e.to_string(),
            })?;
        for (rel, bytes) in req.files {
            if bytes.len() as u64 > MAX_SKILL_BUNDLE_TOTAL_BYTES {
                return Err(SkillError::BundleTooLarge {
                    max_bytes: MAX_SKILL_BUNDLE_TOTAL_BYTES,
                    actual_bytes: bytes.len() as u64,
                });
            }
            let target = format!("{stage_rel}/{rel}");
            NativeFs
                .write_atomic_under(&self.root, &target, bytes)
                .map_err(|e| SkillError::Io {
                    detail: e.to_string(),
                })?;
        }

        // Phase: Verifying (re-read staged bytes with O_NOFOLLOW + no silent truncation).
        if fault == Some(InstallFaultPoint::DuringVerify) {
            return Err(SkillError::InjectedFault {
                stage: "verify".to_owned(),
            });
        }
        let stage_dir = ConfinedDir::open(stage_abs).map_err(|e| SkillError::PathRejected {
            path: e.to_string(),
        })?;
        let mut actual_files = BTreeSet::new();
        let mut visited_entries = 0usize;
        collect_regular_files(
            stage_abs,
            stage_abs,
            0,
            &mut visited_entries,
            &mut actual_files,
        )?;
        for found in &actual_files {
            if found != "manifest.json" && !declared.contains_key(found.as_str()) {
                return Err(SkillError::UndeclaredFile {
                    path: found.clone(),
                });
            }
        }

        let mut verified_payloads: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for entry in &manifest.files {
            let cap = entry.byte_len.saturating_add(1);
            check_single_link_regular(&stage_abs.join(&entry.rel_path), &entry.rel_path)?;
            let bytes = NativeFs
                .read_capped_under(&stage_dir, &entry.rel_path, cap)
                .map_err(|e| SkillError::PathRejected {
                    path: format!("{}: {e}", entry.rel_path),
                })?;
            if bytes.len() as u64 != entry.byte_len {
                return Err(SkillError::DigestMismatch {
                    path: entry.rel_path.clone(),
                });
            }
            if sha256_hex(&bytes) != entry.sha256_hex {
                return Err(SkillError::DigestMismatch {
                    path: entry.rel_path.clone(),
                });
            }
            // Scan every UTF-8 file in the bundle for embedded secrets regardless of extension case.
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let (_, found_secrets) = scrub_mcp_text(text);
                if found_secrets > 0 {
                    return Err(SkillError::InvalidManifest(format!(
                        "secret material detected in {}",
                        entry.rel_path
                    )));
                }
            }
            verified_payloads.insert(entry.rel_path.clone(), bytes);
        }

        let computed_bundle =
            compute_bundle_manifest_digest(&manifest.skill_id, &manifest.version, &manifest.files);
        let computed_hex = bytes_to_hex(&computed_bundle.0);
        if computed_hex != manifest.bundle_sha256_hex {
            return Err(SkillError::DigestMismatch {
                path: "manifest.json".to_owned(),
            });
        }
        if let Some(expected) = req.expected_bundle_digest
            && expected != computed_bundle
        {
            return Err(SkillError::DigestMismatch {
                path: "manifest.json".to_owned(),
            });
        }

        let skill_bytes = verified_payloads
            .get("SKILL.md")
            .ok_or_else(|| SkillError::InvalidManifest("SKILL.md bytes absent".to_owned()))?;
        let skill_text = std::str::from_utf8(skill_bytes)
            .map_err(|_| SkillError::InvalidFrontmatter("SKILL.md is not UTF-8".to_owned()))?;
        let fm = parse_skill_frontmatter(skill_text)?;
        if fm.name != manifest.skill_id {
            return Err(SkillError::InvalidFrontmatter(
                "SKILL.md name does not match manifest skill_id".to_owned(),
            ));
        }
        if fm.version != manifest.version {
            return Err(SkillError::InvalidFrontmatter(
                "SKILL.md version does not match manifest version".to_owned(),
            ));
        }
        for script_rel in &fm.cas_scripts {
            let Some(entry) = declared.get(script_rel.as_str()) else {
                return Err(SkillError::InvalidFrontmatter(format!(
                    "undeclared cas_script: {script_rel}"
                )));
            };
            if !entry.executable_script {
                return Err(SkillError::InvalidFrontmatter(format!(
                    "cas_script {script_rel} must set executable_script = true"
                )));
            }
        }

        let trust_rank = req.source_trust.clamped_trust_rank();
        // Fail closed when no PolicyEngine is attached.
        let Some(engine) = &self.policy else {
            return Err(SkillError::PolicyDenied {
                reason: "policy engine is required for skill install".to_owned(),
            });
        };
        let policy_req = PolicyRequest {
            principal_type: req.actor.principal_type().to_owned(),
            principal_id: req.actor.principal_type().to_ascii_lowercase(),
            action: "InstallPlugin".to_owned(),
            resource_type: "Plugin".to_owned(),
            resource_id: computed_hex.clone(),
            context: PolicyContext {
                session_id: req.session_id,
                autonomy_mode: AutonomyMode::PairXp,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: req.egress_tier,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: req.tainted_input,
                action_consumes_tainted_input: req.tainted_input,
                target_is_pinned_llm_provider: false,
                source_trust_rank: trust_rank,
                action_risk: ActionRisk::LocalStateWrite,
                human_approved: matches!(req.actor, SkillInstallActor::User),
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::Cli,
                peer_role: "Operator".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: Some(computed_bundle),
                declassification: req.declassification.clone(),
            },
        };
        let decision = engine
            .evaluate(&policy_req, self.clock.now_ns())
            .map_err(|e| SkillError::PolicyDenied {
                reason: e.to_string(),
            })?;
        if decision.verdict != PolicyVerdict::Permit {
            return Err(SkillError::PolicyDenied {
                reason: format!("{:?}", decision.verdict),
            });
        }

        // Phase: PublishingCas (stage complete immutable dir, then rename atomically into cas/<hex>/).
        if fault == Some(InstallFaultPoint::DuringCasPublish) {
            return Err(SkillError::InjectedFault {
                stage: "cas_publish".to_owned(),
            });
        }
        let cas_abs = self.root.as_path().join("cas").join(&computed_hex);
        if !cas_abs.exists() {
            for rel in verified_payloads.keys() {
                set_non_executable_readonly(&stage_abs.join(rel))?;
            }
            set_non_executable_readonly(&stage_abs.join("manifest.json"))?;
            fs::rename(stage_abs, &cas_abs).map_err(|e| SkillError::Io {
                detail: format!("atomic CAS publish rename failed: {e}"),
            })?;
        } else {
            // Re-verify existing CAS directory and all companion files so idempotent re-installs fail closed on tamper.
            let (existing_manifest, _existing_skill) =
                self.load_and_verify_cas_entry(&manifest.skill_id, &computed_hex)?;
            let cas_dir = ConfinedDir::open(&cas_abs).map_err(|e| SkillError::PathRejected {
                path: e.to_string(),
            })?;
            for entry in &existing_manifest.files {
                let bytes =
                    read_verified_regular(&cas_abs, &cas_dir, &entry.rel_path, entry.byte_len)?;
                if bytes.len() as u64 != entry.byte_len || sha256_hex(&bytes) != entry.sha256_hex {
                    return Err(SkillError::DigestMismatch {
                        path: entry.rel_path.clone(),
                    });
                }
            }
        }

        // Phase: Swapping (atomic active pointer file, never symlinks).
        if fault == Some(InstallFaultPoint::DuringPointerSwap) {
            return Err(SkillError::InjectedFault {
                stage: "pointer_swap".to_owned(),
            });
        }
        let pointer_rel = format!("installed/{}.active.json", manifest.skill_id);
        let prev_ptr = self.read_active_pointer(&manifest.skill_id).ok();
        let prev_digest_hex = prev_ptr.as_ref().map(|p| p.bundle_digest_hex.clone());
        let previous_trust_rank = prev_ptr.as_ref().map(|p| p.trust_rank);
        let previous_bundle_digest = prev_digest_hex
            .as_deref()
            .and_then(decode_hex_32)
            .map(ContentDigest);
        let summary_stub = fm.effective_summary().to_owned();
        let stub_tokens = compute_stub_tokens(&fm.name, &summary_stub, &fm.triggers);
        let now_ns = self.clock.now_ns();
        let pointer = SkillActivePointer {
            schema_version: 1,
            skill_id: manifest.skill_id.clone(),
            version: manifest.version.clone(),
            bundle_digest_hex: computed_hex,
            previous_bundle_digest_hex: prev_digest_hex,
            previous_trust_rank,
            trust_rank,
            installed_ns: now_ns,
            summary_stub: summary_stub.clone(),
            triggers: fm.triggers.clone(),
            stub_tokens,
        };
        let ptr_bytes = serde_json::to_vec_pretty(&pointer).map_err(|e| SkillError::Io {
            detail: e.to_string(),
        })?;
        NativeFs
            .write_atomic_under(&self.root, &pointer_rel, &ptr_bytes)
            .map_err(|e| SkillError::Io {
                detail: e.to_string(),
            })?;

        Ok(InstalledSkillRecord {
            skill_id: manifest.skill_id.clone(),
            version: manifest.version.clone(),
            bundle_digest: computed_bundle,
            previous_bundle_digest,
            trust_rank,
            installed_ns: now_ns,
            summary_stub,
            triggers: fm.triggers,
            stub_tokens,
        })
    }

    /// Rolls an installed skill back to its previous verified version in immutable CAS.
    pub fn rollback_skill(&self, skill_id: &str) -> Result<InstalledSkillRecord, SkillError> {
        validate_skill_id(skill_id)?;
        let lock_path = self.root.as_path().join(".install.lock");
        let lock_str = lock_path.to_string_lossy().into_owned();
        let acquired = self
            .lock
            .try_lock_exclusive(&lock_str)
            .map_err(|e| SkillError::Io {
                detail: e.to_string(),
            })?;
        if !acquired {
            return Err(SkillError::InstallLockBusy);
        }
        let res = (|| {
            let current = self.read_active_pointer(skill_id)?;
            let Some(prev_hex) = current.previous_bundle_digest_hex else {
                return Err(SkillError::NoRollbackTarget {
                    skill_id: skill_id.to_owned(),
                });
            };
            let prev_digest = decode_hex_32(&prev_hex).map(ContentDigest).ok_or_else(|| {
                SkillError::DigestMismatch {
                    path: format!("cas/{prev_hex}/manifest.json"),
                }
            })?;
            let (manifest, skill_body) = self.load_and_verify_cas_entry(skill_id, &prev_hex)?;
            let fm = parse_skill_frontmatter(&skill_body)?;
            // Preserve the rolled-back bundle's original TrustRank; clamp fail-closed if absent.
            let target_trust_rank = current
                .previous_trust_rank
                .unwrap_or(TrustRank::UntrustedExternal)
                .min(TrustRank::VerifiedArtifact);
            let summary_stub = fm.effective_summary().to_owned();
            let stub_tokens = compute_stub_tokens(&fm.name, &summary_stub, &fm.triggers);
            let now_ns = self.clock.now_ns();
            let new_ptr = SkillActivePointer {
                schema_version: 1,
                skill_id: skill_id.to_owned(),
                version: manifest.version.clone(),
                bundle_digest_hex: prev_hex,
                previous_bundle_digest_hex: Some(current.bundle_digest_hex.clone()),
                previous_trust_rank: Some(current.trust_rank),
                trust_rank: target_trust_rank,
                installed_ns: now_ns,
                summary_stub: summary_stub.clone(),
                triggers: fm.triggers.clone(),
                stub_tokens,
            };
            let bytes = serde_json::to_vec_pretty(&new_ptr).map_err(|e| SkillError::Io {
                detail: e.to_string(),
            })?;
            NativeFs
                .write_atomic_under(
                    &self.root,
                    &format!("installed/{skill_id}.active.json"),
                    &bytes,
                )
                .map_err(|e| SkillError::Io {
                    detail: e.to_string(),
                })?;
            Ok(InstalledSkillRecord {
                skill_id: skill_id.to_owned(),
                version: manifest.version,
                bundle_digest: prev_digest,
                previous_bundle_digest: decode_hex_32(&current.bundle_digest_hex)
                    .map(ContentDigest),
                trust_rank: target_trust_rank,
                installed_ns: now_ns,
                summary_stub,
                triggers: fm.triggers,
                stub_tokens,
            })
        })();
        let _ = self.lock.unlock(&lock_str);
        res
    }

    /// Removes orphaned `.staging/*` directories after a crash and keeps `installed/` and `cas/` unchanged.
    pub fn recover_orphaned_staging(&self) -> Result<usize, SkillError> {
        let lock_path = self.root.as_path().join(".install.lock");
        let lock_str = lock_path.to_string_lossy().into_owned();
        let acquired = self
            .lock
            .try_lock_exclusive(&lock_str)
            .map_err(|e| SkillError::Io {
                detail: e.to_string(),
            })?;
        if !acquired {
            return Err(SkillError::InstallLockBusy);
        }
        let res = (|| -> Result<usize, SkillError> {
            let staging_dir = self.root.as_path().join(".staging");
            let staging_meta = fs::symlink_metadata(&staging_dir).map_err(|e| SkillError::Io {
                detail: e.to_string(),
            })?;
            if staging_meta.file_type().is_symlink() || !staging_meta.file_type().is_dir() {
                return Err(SkillError::PathRejected {
                    path: ".staging".to_owned(),
                });
            }
            let mut removed = 0usize;
            let entries = fs::read_dir(&staging_dir).map_err(|e| SkillError::Io {
                detail: e.to_string(),
            })?;
            for entry in entries.take(MAX_SKILL_DIR_ENTRIES) {
                let entry = entry.map_err(|e| SkillError::Io {
                    detail: e.to_string(),
                })?;
                let p = entry.path();
                let meta = fs::symlink_metadata(&p).map_err(|e| SkillError::Io {
                    detail: e.to_string(),
                })?;
                let deleted = if meta.file_type().is_dir() {
                    fs::remove_dir_all(&p).is_ok()
                } else {
                    fs::remove_file(&p).is_ok()
                };
                if deleted {
                    removed = removed.saturating_add(1);
                }
            }
            Ok(removed)
        })();
        let _ = self.lock.unlock(&lock_str);
        res
    }

    /// Loads `SKILL.md` only from immutable CAS storage and verifies SHA-256 again (`V-INV-14`).
    pub fn open_verified_skill_body(
        &self,
        skill_id: &str,
    ) -> Result<VerifiedSkillBody, SkillError> {
        let ptr = self.read_active_pointer(skill_id)?;
        let digest = decode_hex_32(&ptr.bundle_digest_hex)
            .map(ContentDigest)
            .ok_or_else(|| SkillError::DigestMismatch {
                path: "SKILL.md".to_owned(),
            })?;
        let (manifest, raw) = self.load_and_verify_cas_entry(skill_id, &ptr.bundle_digest_hex)?;
        let (content, redacted_secrets) = scrub_mcp_text(&raw);
        Ok(VerifiedSkillBody {
            skill_id: manifest.skill_id,
            version: manifest.version,
            bundle_digest: digest,
            content,
            trust_rank: ptr.trust_rank,
            redacted_secrets,
        })
    }

    /// Loads one declared companion file or script from immutable CAS storage and verifies SHA-256.
    pub fn open_verified_cas_file(
        &self,
        skill_id: &str,
        rel_path: &str,
    ) -> Result<VerifiedCasFile, SkillError> {
        validate_bundle_rel_path(rel_path)?;
        let ptr = self.read_active_pointer(skill_id)?;
        // Validate hex digest and full CAS manifest before reading any companion file.
        let (manifest, _skill_body) =
            self.load_and_verify_cas_entry(skill_id, &ptr.bundle_digest_hex)?;
        let entry = manifest
            .files
            .iter()
            .find(|f| f.rel_path == rel_path)
            .ok_or_else(|| SkillError::PathRejected {
                path: rel_path.to_owned(),
            })?;
        let cas_abs = self.root.as_path().join("cas").join(&ptr.bundle_digest_hex);
        let cas_dir = ConfinedDir::open(&cas_abs).map_err(|e| SkillError::PathRejected {
            path: e.to_string(),
        })?;
        let bytes = read_verified_regular(&cas_abs, &cas_dir, rel_path, entry.byte_len)?;
        if bytes.len() as u64 != entry.byte_len || sha256_hex(&bytes) != entry.sha256_hex {
            return Err(SkillError::DigestMismatch {
                path: rel_path.to_owned(),
            });
        }
        let raw_digest =
            decode_hex_32(&entry.sha256_hex).ok_or_else(|| SkillError::DigestMismatch {
                path: rel_path.to_owned(),
            })?;
        Ok(VerifiedCasFile {
            skill_id: skill_id.to_owned(),
            rel_path: rel_path.to_owned(),
            file_digest: ContentDigest(raw_digest),
            bytes,
            executable_script: entry.executable_script,
            trust_rank: ptr.trust_rank,
        })
    }

    /// Authorizes execution of a CAS-verified skill script through `Cedar` `ExecCommand`.
    pub fn authorize_skill_script(
        &self,
        skill_id: &str,
        rel_path: &str,
        scope: &McpScopePolicy,
        tainted_input: bool,
        human_approved: bool,
        now_ns: i64,
    ) -> Result<VerifiedCasFile, SkillError> {
        let ptr = self.read_active_pointer(skill_id)?;
        let (_manifest, skill_body) =
            self.load_and_verify_cas_entry(skill_id, &ptr.bundle_digest_hex)?;
        let fm = parse_skill_frontmatter(&skill_body)?;
        if !fm.cas_scripts.iter().any(|s| s == rel_path) {
            return Err(SkillError::PolicyDenied {
                reason: "file is not listed in SKILL.md cas_scripts".to_owned(),
            });
        }
        let file = self.open_verified_cas_file(skill_id, rel_path)?;
        if !file.executable_script {
            return Err(SkillError::PolicyDenied {
                reason: "file is not declared executable_script".to_owned(),
            });
        }
        let Some(engine) = &self.policy else {
            return Err(SkillError::PolicyDenied {
                reason: "policy engine is required to authorize scripts".to_owned(),
            });
        };
        let agent_mode = match scope.mode.trim().to_ascii_lowercase().as_str() {
            "build" => AgentMode::Build,
            "general" => AgentMode::General,
            "explore" => AgentMode::Explore,
            _ => AgentMode::Plan,
        };
        if matches!(agent_mode, AgentMode::Plan | AgentMode::Explore) {
            return Err(SkillError::PolicyDenied {
                reason: "read-only agent mode forbids skill script execution".to_owned(),
            });
        }
        let req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: skill_id.to_owned(),
            action: "ExecCommand".to_owned(),
            resource_type: "Tool".to_owned(),
            resource_id: format!("skill:{skill_id}:{rel_path}"),
            context: PolicyContext {
                session_id: scope.session_id,
                autonomy_mode: AutonomyMode::PairXp,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: EgressTier::AirgapLocal,
                agent_mode,
                tainted_by_untrusted_read: tainted_input,
                action_consumes_tainted_input: tainted_input,
                target_is_pinned_llm_provider: false,
                source_trust_rank: file.trust_rank,
                action_risk: ActionRisk::LocalStateWrite,
                human_approved,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::Cli,
                peer_role: "Operator".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: Some(file.file_digest),
                declassification: None,
            },
        };
        let decision = engine
            .evaluate(&req, now_ns)
            .map_err(|e| SkillError::PolicyDenied {
                reason: e.to_string(),
            })?;
        if decision.verdict != PolicyVerdict::Permit {
            return Err(SkillError::PolicyDenied {
                reason: format!("{:?}", decision.verdict),
            });
        }
        Ok(file)
    }

    /// Lists all active installed skills sorted by `skill_id`.
    pub fn list_installed(&self) -> Result<Vec<InstalledSkillRecord>, SkillError> {
        let dir = self.root.as_path().join("installed");
        let dir_meta = fs::symlink_metadata(&dir).map_err(|e| SkillError::Io {
            detail: e.to_string(),
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(SkillError::PathRejected {
                path: "installed".to_owned(),
            });
        }
        let mut out = Vec::new();
        let entries = fs::read_dir(&dir).map_err(|e| SkillError::Io {
            detail: e.to_string(),
        })?;
        for entry in entries.take(MAX_SKILL_DIR_ENTRIES) {
            let entry = entry.map_err(|e| SkillError::Io {
                detail: e.to_string(),
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(".active.json")
                && validate_skill_id(id).is_ok()
                && let Ok(ptr) = self.read_active_pointer(id)
                && ptr.skill_id == id
                && let Some(digest) = decode_hex_32(&ptr.bundle_digest_hex).map(ContentDigest)
            {
                let prev = ptr
                    .previous_bundle_digest_hex
                    .as_deref()
                    .and_then(decode_hex_32)
                    .map(ContentDigest);
                out.push(InstalledSkillRecord {
                    skill_id: ptr.skill_id,
                    version: ptr.version,
                    bundle_digest: digest,
                    previous_bundle_digest: prev,
                    trust_rank: ptr.trust_rank,
                    installed_ns: ptr.installed_ns,
                    summary_stub: ptr.summary_stub,
                    triggers: ptr.triggers,
                    stub_tokens: ptr.stub_tokens,
                });
            }
        }
        out.sort_by(|a, b| a.skill_id.cmp(&b.skill_id));
        Ok(out)
    }

    fn read_active_pointer(&self, skill_id: &str) -> Result<SkillActivePointer, SkillError> {
        validate_skill_id(skill_id)?;
        let rel = format!("installed/{skill_id}.active.json");
        let abs = self.root.as_path().join(&rel);
        if !abs.exists() {
            return Err(SkillError::SkillNotFound {
                skill_id: skill_id.to_owned(),
            });
        }
        let bytes = read_verified_regular(self.root.as_path(), &self.root, &rel, 64 * 1024)?;
        let ptr: SkillActivePointer = serde_json::from_slice(&bytes).map_err(|e| {
            SkillError::InvalidManifest(format!("corrupt active pointer for {skill_id}: {e}"))
        })?;
        if ptr.schema_version != 1 || ptr.skill_id != skill_id || !is_valid_version(&ptr.version) {
            return Err(SkillError::InvalidManifest(format!(
                "invalid active pointer metadata for {skill_id}"
            )));
        }
        if decode_hex_32(&ptr.bundle_digest_hex).is_none() {
            return Err(SkillError::DigestMismatch { path: rel });
        }
        if ptr.trust_rank > TrustRank::VerifiedArtifact {
            return Err(SkillError::InvalidManifest(
                "active pointer cannot assert OperatorSigned trust rank".to_owned(),
            ));
        }
        if contains_dangerous_control(&ptr.summary_stub)
            || ptr.triggers.iter().any(|t| contains_dangerous_control(t))
        {
            return Err(SkillError::InvalidFrontmatter(
                "control or bidirectional characters are blocked".to_owned(),
            ));
        }
        let actual_tokens = compute_stub_tokens(&ptr.skill_id, &ptr.summary_stub, &ptr.triggers);
        if actual_tokens > MAX_SINGLE_SKILL_STUB_TOKENS {
            return Err(SkillError::StubTooLarge {
                max_tokens: MAX_SINGLE_SKILL_STUB_TOKENS,
                actual_tokens,
            });
        }
        Ok(ptr)
    }

    fn load_and_verify_cas_entry(
        &self,
        expected_skill_id: &str,
        bundle_hex: &str,
    ) -> Result<(SkillBundleManifest, String), SkillError> {
        if decode_hex_32(bundle_hex).is_none() {
            return Err(SkillError::DigestMismatch {
                path: format!("cas/{bundle_hex}/manifest.json"),
            });
        }
        let cas_abs = self.root.as_path().join("cas").join(bundle_hex);
        let cas_dir = ConfinedDir::open(&cas_abs).map_err(|e| SkillError::PathRejected {
            path: e.to_string(),
        })?;
        let manifest_bytes =
            read_verified_regular(&cas_abs, &cas_dir, "manifest.json", 256 * 1024)?;
        let manifest: SkillBundleManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| SkillError::InvalidManifest(e.to_string()))?;
        if manifest.schema_version != 1
            || manifest.skill_id != expected_skill_id
            || manifest.entrypoint != "SKILL.md"
            || !is_valid_version(&manifest.version)
        {
            return Err(SkillError::InvalidManifest(format!(
                "manifest metadata mismatch for {expected_skill_id}"
            )));
        }
        for entry in &manifest.files {
            validate_bundle_rel_path(&entry.rel_path)?;
        }
        let recomputed =
            compute_bundle_manifest_digest(&manifest.skill_id, &manifest.version, &manifest.files);
        if bytes_to_hex(&recomputed.0) != bundle_hex || manifest.bundle_sha256_hex != bundle_hex {
            return Err(SkillError::DigestMismatch {
                path: format!("cas/{bundle_hex}/manifest.json"),
            });
        }
        let skill_entry = manifest
            .files
            .iter()
            .find(|f| f.rel_path == "SKILL.md")
            .ok_or_else(|| SkillError::InvalidManifest("manifest lacks SKILL.md".to_owned()))?;
        let skill_bytes =
            read_verified_regular(&cas_abs, &cas_dir, "SKILL.md", skill_entry.byte_len)?;
        if skill_bytes.len() as u64 != skill_entry.byte_len
            || sha256_hex(&skill_bytes) != skill_entry.sha256_hex
        {
            return Err(SkillError::DigestMismatch {
                path: "SKILL.md".to_owned(),
            });
        }
        let skill_text = String::from_utf8(skill_bytes)
            .map_err(|_| SkillError::InvalidFrontmatter("SKILL.md is not UTF-8".to_owned()))?;
        Ok((manifest, skill_text))
    }
}

/// Compact deterministic registry that enforces stub caps in Zone 0 and lazy `skill_search` (`V-AGT-26`).
#[derive(Clone, Debug, Default)]
pub struct SkillRegistry {
    skills: BTreeMap<String, SkillStubEntry>,
}

impl SkillRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Populates a registry from active records inside `installer`.
    pub fn from_installer(installer: &SkillInstaller) -> Result<Self, SkillError> {
        let mut reg = Self::new();
        for rec in installer.list_installed()? {
            reg.insert(SkillStubEntry {
                skill_id: rec.skill_id,
                version: rec.version,
                summary_stub: rec.summary_stub,
                triggers: rec.triggers,
                bundle_digest: rec.bundle_digest,
                trust_rank: rec.trust_rank,
                token_estimate: rec.stub_tokens,
            })?;
        }
        Ok(reg)
    }

    /// Inserts one stub entry after it checks the recomputed single-stub token cap.
    pub fn insert(&mut self, mut stub: SkillStubEntry) -> Result<(), SkillError> {
        validate_skill_id(&stub.skill_id)?;
        if contains_dangerous_control(&stub.summary_stub)
            || stub.triggers.iter().any(|t| contains_dangerous_control(t))
        {
            return Err(SkillError::InvalidFrontmatter(
                "control or bidirectional characters are blocked".to_owned(),
            ));
        }
        let (clean_summary, _) = scrub_mcp_text(&stub.summary_stub);
        stub.summary_stub = clean_summary;
        let actual_tokens = compute_stub_tokens(&stub.skill_id, &stub.summary_stub, &stub.triggers);
        if actual_tokens > MAX_SINGLE_SKILL_STUB_TOKENS {
            return Err(SkillError::StubTooLarge {
                max_tokens: MAX_SINGLE_SKILL_STUB_TOKENS,
                actual_tokens,
            });
        }
        stub.token_estimate = actual_tokens;
        self.skills.insert(stub.skill_id.clone(), stub);
        Ok(())
    }

    /// Returns the count of registered skills.
    pub fn len(&self) -> usize {
        self.skills.len()
    }

    /// Returns `true` when zero skills are registered.
    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }

    /// Computes the capped inline slice for Zone 0 (`<= 8` stubs, `<= 600` total tokens).
    pub fn zone0_stubs(&self) -> Zone0SkillSlice {
        let mut inline_stubs = Vec::new();
        let mut total_inline_tokens = 0usize;
        for stub in self.skills.values() {
            if inline_stubs.len() >= MAX_ZONE0_SKILL_STUBS {
                break;
            }
            if total_inline_tokens.saturating_add(stub.token_estimate) > MAX_ZONE0_SKILL_TOKENS {
                break;
            }
            total_inline_tokens = total_inline_tokens.saturating_add(stub.token_estimate);
            inline_stubs.push(stub.clone());
        }
        let overflow_count = self.skills.len().saturating_sub(inline_stubs.len());
        Zone0SkillSlice {
            inline_stubs,
            overflow_count,
            total_inline_tokens,
        }
    }

    /// Searches all registered skills lazily and returns ranked compact stubs only.
    pub fn skill_search(&self, query: &str, limit: usize) -> Vec<SkillStubEntry> {
        if limit == 0 {
            return Vec::new();
        }
        let needle = query.trim().to_ascii_lowercase();
        let mut hits: Vec<(u8, &SkillStubEntry)> = Vec::new();
        for stub in self.skills.values() {
            let id_lower = stub.skill_id.to_ascii_lowercase();
            let sum_lower = stub.summary_stub.to_ascii_lowercase();
            let rank = if needle.is_empty() {
                3
            } else if id_lower == needle {
                0
            } else if stub
                .triggers
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&needle))
            {
                1
            } else if id_lower.contains(&needle) || sum_lower.contains(&needle) {
                2
            } else {
                continue;
            };
            hits.push((rank, stub));
        }
        hits.sort_by(|(ra, a), (rb, b)| ra.cmp(rb).then_with(|| a.skill_id.cmp(&b.skill_id)));
        hits.into_iter()
            .take(limit)
            .map(|(_, s)| s.clone())
            .collect()
    }
}

fn read_verified_regular(
    root_abs: &Path,
    confined: &ConfinedDir,
    rel: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, SkillError> {
    check_single_link_regular(&root_abs.join(rel), rel)?;
    let bytes = NativeFs
        .read_capped_under(confined, rel, max_bytes.saturating_add(1))
        .map_err(|e| SkillError::PathRejected {
            path: format!("{rel}: {e}"),
        })?;
    if bytes.len() as u64 > max_bytes {
        return Err(SkillError::BundleTooLarge {
            max_bytes,
            actual_bytes: bytes.len() as u64,
        });
    }
    Ok(bytes)
}

fn check_single_link_regular(path: &Path, rel: &str) -> Result<(), SkillError> {
    let meta = fs::symlink_metadata(path).map_err(|e| SkillError::PathRejected {
        path: format!("{rel}: {e}"),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SkillError::PathRejected {
            path: rel.to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(SkillError::PathRejected {
                path: format!("{rel} has hardlink count {}", meta.nlink()),
            });
        }
    }
    Ok(())
}

fn set_private_dir_mode(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    let _ = path;
}

fn set_non_executable_readonly(path: &Path) -> Result<(), SkillError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o400);
        fs::set_permissions(path, perms).map_err(|e| SkillError::Io {
            detail: format!("chmod 0400 {} failed: {e}", path.display()),
        })?;
    }
    #[cfg(not(unix))]
    {
        let meta = fs::metadata(path).map_err(|e| SkillError::Io {
            detail: format!("stat {} failed: {e}", path.display()),
        })?;
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).map_err(|e| SkillError::Io {
            detail: format!("set_readonly {} failed: {e}", path.display()),
        })?;
    }
    Ok(())
}

const MAX_SKILL_DIR_DEPTH: usize = 16;
const MAX_SKILL_DIR_ENTRIES: usize = MAX_SKILL_BUNDLE_FILES * 8;

fn collect_regular_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited_entries: &mut usize,
    out: &mut BTreeSet<String>,
) -> Result<(), SkillError> {
    if depth > MAX_SKILL_DIR_DEPTH {
        return Err(SkillError::PathRejected {
            path: dir.display().to_string(),
        });
    }
    let entries = fs::read_dir(dir).map_err(|e| SkillError::Io {
        detail: e.to_string(),
    })?;
    for entry in entries {
        if *visited_entries >= MAX_SKILL_DIR_ENTRIES {
            return Err(SkillError::TooManyFiles {
                max_files: MAX_SKILL_DIR_ENTRIES,
                actual_files: visited_entries.saturating_add(1),
            });
        }
        *visited_entries = visited_entries.saturating_add(1);
        let entry = entry.map_err(|e| SkillError::Io {
            detail: e.to_string(),
        })?;
        let p: PathBuf = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| SkillError::Io {
            detail: e.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            return Err(SkillError::PathRejected {
                path: p.display().to_string(),
            });
        }
        if meta.is_dir() {
            collect_regular_files(root, &p, depth.saturating_add(1), visited_entries, out)?;
        } else if meta.is_file() {
            if out.len() >= MAX_SKILL_BUNDLE_FILES * 4 {
                return Err(SkillError::TooManyFiles {
                    max_files: MAX_SKILL_BUNDLE_FILES,
                    actual_files: out.len().saturating_add(1),
                });
            }
            let rel = p
                .strip_prefix(root)
                .map_err(|e| SkillError::PathRejected {
                    path: e.to_string(),
                })?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        } else {
            return Err(SkillError::PathRejected {
                path: p.display().to_string(),
            });
        }
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    bytes_to_hex(&digest)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &hex[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod manual_only_tests {
    use super::*;

    #[test]
    fn plugin_skills_default_manual_only_true_and_validate_bool() {
        let omitted = "---\nname: demo-skill\ndescription: Clean helper\n---\nBody\n";
        assert_eq!(
            parse_skill_frontmatter(omitted).map(|f| f.manual_only).ok(),
            Some(false)
        );
        assert_eq!(
            parse_plugin_skill_frontmatter(omitted)
                .map(|f| f.manual_only)
                .ok(),
            Some(true)
        );

        let explicit_false =
            "---\nname: demo-skill\ndescription: Clean helper\nmanual_only: false\n---\nBody\n";
        assert_eq!(
            parse_plugin_skill_frontmatter(explicit_false)
                .map(|f| f.manual_only)
                .ok(),
            Some(false)
        );

        let explicit_true =
            "---\nname: demo-skill\ndescription: Clean helper\nmanual_only: true\n---\nBody\n";
        assert_eq!(
            parse_skill_frontmatter(explicit_true)
                .map(|f| f.manual_only)
                .ok(),
            Some(true)
        );

        let invalid =
            "---\nname: demo-skill\ndescription: Clean helper\nmanual_only: maybe\n---\nBody\n";
        assert!(parse_plugin_skill_frontmatter(invalid).is_err());
    }

    #[test]
    fn collect_regular_files_enforces_visited_entry_cap() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-mcp-skill-cap-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("empty-subdir")).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let mut visited = MAX_SKILL_DIR_ENTRIES;
        let mut out = BTreeSet::new();
        let res = collect_regular_files(&dir, &dir, 0, &mut visited, &mut out);
        assert!(matches!(res, Err(SkillError::TooManyFiles { .. })));

        let _ = fs::remove_dir_all(&dir);
    }
}
