//! `SOUL.md` and `MEMORY.md` trust ranks, read-only `Look Around`, and zero-tool `Memory Upkeep` (`FF-100`).

use crate::importer::scrub_bot_secrets;
use crate::{BotError, is_invisible_format, read_regular_file_bounded, validate_ident};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{
    CedarPolicyEngine, LinearSecretMatcher, PolicyContext, PolicyEngine, PolicyRequest,
    PolicyVerdict,
};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use srx_store::{BotMemoryIndexRecord, KernelStore};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Maximum `SOUL.md` file size (`64 KiB`).
pub const MAX_SOUL_BYTES: usize = 64 * 1024;
/// Maximum `MEMORY.md` file size (`256 KiB`).
pub const MAX_MEMORY_BYTES: usize = 256 * 1024;
/// Maximum files indexed in one read-only `Look Around` request.
pub const MAX_LOOK_AROUND_FILES: usize = 64;
/// Maximum requested tool names accepted in one `Look Around` request.
pub const MAX_LOOK_AROUND_TOOLS: usize = 32;
/// Maximum input entries accepted by one zero-tool `Memory Upkeep` run.
pub const MAX_UPKEEP_INPUT_ENTRIES: usize = 2_048;
/// Maximum byte length allowed for one `Memory Upkeep` entry (`16 KiB`).
pub const MAX_UPKEEP_ENTRY_BYTES: usize = 16 * 1024;
/// Default token ceiling for nightly zero-tool `Memory Upkeep`.
pub const DEFAULT_UPKEEP_MAX_TOKENS: usize = 2048;
/// Hard token ceiling for zero-tool `Memory Upkeep`.
pub const HARD_UPKEEP_MAX_TOKENS: usize = 4096;
/// Explicit allowlist of read-only tools permitted during `Look Around`.
const READ_ONLY_LOOK_AROUND_TOOLS: &[&str] = &["read_file", "list_dir", "grep", "stat"];

/// Origin classification governing the trust rank of bot markdown files (`specs/sandbox.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotFileOrigin {
    /// `~/.config/srx/bots/<id>/SOUL.md`
    UserGlobalSoul,
    /// `.srx/bots/<id>/*` tracked at `HEAD`
    RepoHeadBot,
    /// Bot-written `MEMORY.md` from local tool outputs
    BotMemory,
    /// Bot-written `MEMORY.md` derived from external webhooks or chat bridges
    WebhookMemory,
}

/// Maps a [`BotFileOrigin`] to its canonical `TrustRank`.
pub const fn trust_rank_for_origin(origin: BotFileOrigin) -> TrustRank {
    match origin {
        BotFileOrigin::UserGlobalSoul => TrustRank::OperatorSigned,
        BotFileOrigin::RepoHeadBot => TrustRank::RepoUnverified,
        BotFileOrigin::BotMemory => TrustRank::ToolOutput,
        BotFileOrigin::WebhookMemory => TrustRank::UntrustedExternal,
    }
}

/// Loaded bot markdown document paired with its SHA-256 digest and trust rank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedBotDoc {
    pub path: PathBuf,
    pub origin: BotFileOrigin,
    pub trust_rank: TrustRank,
    pub content: String,
    pub sha256: [u8; 32],
}

/// Reads a non-symlink `SOUL.md` or `MEMORY.md` file within strict byte bounds.
pub fn load_bot_markdown(path: &Path, origin: BotFileOrigin) -> Result<LoadedBotDoc, BotError> {
    let max_bytes = match origin {
        BotFileOrigin::UserGlobalSoul | BotFileOrigin::RepoHeadBot => MAX_SOUL_BYTES,
        BotFileOrigin::BotMemory | BotFileOrigin::WebhookMemory => MAX_MEMORY_BYTES,
    };
    let bytes = read_regular_file_bounded(path, max_bytes)?;
    let content = String::from_utf8(bytes)
        .map_err(|_| BotError::InvalidInput("bot markdown file must be valid UTF-8".to_owned()))?;
    if content.contains('\0') {
        return Err(BotError::InvalidInput(
            "bot markdown file must not contain NUL bytes".to_owned(),
        ));
    }
    let digest: [u8; 32] = Sha256::digest(content.as_bytes()).into();
    Ok(LoadedBotDoc {
        path: path.to_path_buf(),
        origin,
        trust_rank: trust_rank_for_origin(origin),
        content,
        sha256: digest,
    })
}

/// Request executed during read-only `Look Around` inspection (`FF-100`).
#[derive(Debug, Clone)]
pub struct LookAroundRequest {
    pub bot_id: String,
    pub requested_tools: Vec<String>,
    pub files: Vec<(PathBuf, String, BotFileOrigin)>,
}

/// Summary produced after read-only `Look Around` indexing into `bot_memory_index`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookAroundReport {
    pub bot_id: String,
    pub indexed_count: usize,
    pub min_trust_rank: TrustRank,
}

fn is_windows_reserved_stem(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_rel_path(rel_path: &str) -> Result<(), BotError> {
    if rel_path.is_empty()
        || rel_path.trim() != rel_path
        || rel_path.len() > 512
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || rel_path
            .chars()
            .any(|c| char::is_control(c) || is_invisible_format(c))
        || rel_path.split('/').any(|seg| {
            let lower = seg.to_ascii_lowercase();
            seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.ends_with('.')
                || seg.ends_with(' ')
                || is_windows_reserved_stem(seg)
                || matches!(
                    lower.as_str(),
                    ".git"
                        | ".gitmodules"
                        | ".srx"
                        | ".env"
                        | ".ssh"
                        | ".aws"
                        | ".gnupg"
                        | ".gemini"
                        | ".kube"
                        | ".docker"
                        | ".azure"
                        | ".netrc"
                        | ".npmrc"
                        | ".pypirc"
                )
                || lower.starts_with(".env.")
        })
    {
        return Err(BotError::InvalidInput(format!(
            "unsafe bot relative path '{rel_path}'"
        )));
    }
    Ok(())
}

fn sanitize_memory_line(raw: &str) -> String {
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
                    continue;
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek().copied() == Some('\\') {
                            chars.next();
                            break;
                        }
                    }
                    continue;
                }
                _ => continue,
            }
        }
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() || is_invisible_format(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Executes read-only `Look Around`, enforcing Cedar `Plan` posture and indexing digests.
pub fn run_look_around(
    req: &LookAroundRequest,
    store: &KernelStore,
    now_ns: i64,
) -> Result<LookAroundReport, BotError> {
    validate_ident("bot_id", &req.bot_id, 128)?;
    if req.files.len() > MAX_LOOK_AROUND_FILES {
        return Err(BotError::InvalidInput(format!(
            "Look Around file count {} exceeds {MAX_LOOK_AROUND_FILES}",
            req.files.len()
        )));
    }
    if req.requested_tools.len() > MAX_LOOK_AROUND_TOOLS {
        return Err(BotError::InvalidInput(format!(
            "Look Around tool count {} exceeds {MAX_LOOK_AROUND_TOOLS}",
            req.requested_tools.len()
        )));
    }
    for tool in &req.requested_tools {
        if tool
            .chars()
            .any(|c| char::is_control(c) || is_invisible_format(c))
        {
            return Err(BotError::ReadOnlyViolation(tool.clone()));
        }
        let lower = tool.trim().to_ascii_lowercase();
        if !READ_ONLY_LOOK_AROUND_TOOLS.contains(&lower.as_str()) {
            return Err(BotError::ReadOnlyViolation(tool.clone()));
        }
    }

    let policy =
        CedarPolicyEngine::new([0u8; 32]).map_err(|e| BotError::PolicyDenied(e.to_string()))?;
    let mut min_rank = TrustRank::OperatorSigned;
    let mut indexed = 0usize;

    for (abs_path, rel_path, origin) in &req.files {
        validate_rel_path(rel_path)?;
        let doc = load_bot_markdown(abs_path, *origin)?;
        let policy_req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: req.bot_id.clone(),
            action: "ReadFile".to_owned(),
            resource_type: "File".to_owned(),
            resource_id: rel_path.clone(),
            context: PolicyContext {
                session_id: SessionId([0x01; 16]),
                autonomy_mode: AutonomyMode::Manual,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: EgressTier::AirgapLocal,
                agent_mode: AgentMode::Plan,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: doc.trust_rank,
                action_risk: ActionRisk::ReadOnly,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::Cli,
                peer_role: "local".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let decision = policy
            .evaluate(&policy_req, now_ns)
            .map_err(|e| BotError::PolicyDenied(e.to_string()))?;
        if !matches!(decision.verdict, PolicyVerdict::Permit) {
            return Err(BotError::PolicyDenied(decision.deny_reason.unwrap_or_else(
                || {
                    format!(
                        "Cedar verdict {:?} denied Look Around read",
                        decision.verdict
                    )
                },
            )));
        }

        store
            .upsert_bot_memory_index(&BotMemoryIndexRecord {
                entry_id: Uuid::now_v7(),
                bot_id: req.bot_id.clone(),
                file_path: rel_path.clone(),
                trust_rank: doc.trust_rank as u8,
                content_sha256: doc.sha256,
                updated_ns: now_ns,
            })
            .map_err(|e| BotError::Storage(e.to_string()))?;
        min_rank = min_rank.min(doc.trust_rank);
        indexed += 1;
    }

    Ok(LookAroundReport {
        bot_id: req.bot_id.clone(),
        indexed_count: indexed,
        min_trust_rank: min_rank,
    })
}

/// One candidate memory line considered during zero-tool `Memory Upkeep`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryEntry {
    pub text: String,
    pub trust_rank: TrustRank,
    pub updated_ns: i64,
}

/// Configuration for nightly zero-tool `Memory Upkeep` (`FF-100`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryUpkeepConfig {
    pub max_tokens: usize,
    pub max_entries: usize,
    pub tools_enabled: bool,
    pub requested_tools: Vec<String>,
}

impl Default for MemoryUpkeepConfig {
    fn default() -> Self {
        Self {
            max_tokens: DEFAULT_UPKEEP_MAX_TOKENS,
            max_entries: 128,
            tools_enabled: false,
            requested_tools: Vec::new(),
        }
    }
}

/// Deterministic output produced by [`run_memory_upkeep`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryUpkeepResult {
    pub kept_entries: Vec<MemoryEntry>,
    pub dropped_entries: usize,
    pub estimated_tokens: usize,
    pub secrets_scrubbed: u32,
    pub rendered_markdown: String,
}

/// Compacts memory entries strictly with zero tools enabled, scrubbing secrets and
/// retaining the minimum `TrustRank` on duplicates inside a hard token cap.
pub fn run_memory_upkeep(
    entries: &[MemoryEntry],
    cfg: &MemoryUpkeepConfig,
    matcher: &LinearSecretMatcher,
) -> Result<MemoryUpkeepResult, BotError> {
    if cfg.tools_enabled || !cfg.requested_tools.is_empty() {
        return Err(BotError::ZeroToolUpkeepRequired(
            "tools_enabled and requested_tools must be empty".to_owned(),
        ));
    }
    if cfg.max_tokens == 0 || cfg.max_tokens > HARD_UPKEEP_MAX_TOKENS {
        return Err(BotError::InvalidInput(format!(
            "max_tokens must be within 1..={HARD_UPKEEP_MAX_TOKENS}"
        )));
    }
    if cfg.max_entries == 0 || cfg.max_entries > MAX_UPKEEP_INPUT_ENTRIES {
        return Err(BotError::InvalidInput(format!(
            "max_entries must be within 1..={MAX_UPKEEP_INPUT_ENTRIES}"
        )));
    }
    if entries.len() > MAX_UPKEEP_INPUT_ENTRIES {
        return Err(BotError::InvalidInput(format!(
            "input entry count {} exceeds {MAX_UPKEEP_INPUT_ENTRIES}",
            entries.len()
        )));
    }

    let mut dedup: BTreeMap<String, MemoryEntry> = BTreeMap::new();
    let mut secrets_scrubbed = 0u32;

    for raw in entries {
        if raw.text.len() > MAX_UPKEEP_ENTRY_BYTES {
            return Err(BotError::PayloadTooLarge {
                actual_bytes: raw.text.len(),
                max_bytes: MAX_UPKEEP_ENTRY_BYTES,
            });
        }
        let flattened = sanitize_memory_line(raw.text.trim());
        let (clean, scrubbed) = scrub_bot_secrets(flattened.trim(), matcher);
        secrets_scrubbed = secrets_scrubbed.saturating_add(scrubbed);
        if clean.is_empty() {
            continue;
        }
        let norm_key = clean.to_ascii_lowercase();
        let entry = MemoryEntry {
            text: clean,
            trust_rank: raw.trust_rank,
            updated_ns: raw.updated_ns,
        };
        dedup
            .entry(norm_key)
            .and_modify(|existing| {
                existing.trust_rank = existing.trust_rank.min(entry.trust_rank);
                existing.updated_ns = existing.updated_ns.max(entry.updated_ns);
            })
            .or_insert(entry);
    }

    let total_unique = dedup.len();
    let mut ordered: Vec<MemoryEntry> = dedup.into_values().collect();
    ordered.sort_by(|a, b| {
        b.updated_ns
            .cmp(&a.updated_ns)
            .then_with(|| a.text.cmp(&b.text))
    });

    let mut kept = Vec::new();
    let mut rendered = String::new();
    for item in ordered.into_iter().take(cfg.max_entries) {
        let line = format!("- [rank:{}] {}\n", item.trust_rank as u8, item.text);
        let next_bytes = rendered.len().saturating_add(line.len());
        let next_tokens = next_bytes.div_ceil(4);
        if next_tokens > cfg.max_tokens {
            break;
        }
        rendered.push_str(&line);
        kept.push(item);
    }

    let estimated_tokens = rendered.len().div_ceil(4);
    let dropped_entries = total_unique.saturating_sub(kept.len());

    Ok(MemoryUpkeepResult {
        kept_entries: kept,
        dropped_entries,
        estimated_tokens,
        secrets_scrubbed,
        rendered_markdown: rendered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_rejects_reserved_and_gitmodules_paths_and_scrubs_ansi_split_secrets()
    -> Result<(), BotError> {
        for bad in ["CON.md", "docs/nul.md", ".gitmodules", " MEMORY.md"] {
            assert!(
                validate_rel_path(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        let matcher = LinearSecretMatcher::new();
        let entry = MemoryEntry {
            text: "token=ghp_123456\x1b[31m7890abcdefghijklmnop".to_owned(),
            trust_rank: TrustRank::ToolOutput,
            updated_ns: 100,
        };
        let res = run_memory_upkeep(&[entry], &MemoryUpkeepConfig::default(), &matcher)?;
        assert!(res.secrets_scrubbed >= 1);
        assert!(!res.rendered_markdown.contains("ghp_"));
        assert!(res.rendered_markdown.contains("[REDACTED:SRX]"));
        Ok(())
    }
}
