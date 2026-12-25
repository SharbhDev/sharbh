//! Minimal prompt assembly, Zone 0 freeze, instruction deduplication, taint lanes, and rules.

use crate::{AgentError, BlobDigest, CacheRetention, PromptBudget, RuleApplyMode, sha256_blob};
use serde::{Deserialize, Serialize};
use srx_kernel::ConfigLayer;
use srx_policy::LinearSecretMatcher;
use srx_proto::{ActionRisk, TrustRank};
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Returns a process-wide cached [`LinearSecretMatcher`] for `K-INV-12` secret redaction.
pub fn cached_secret_matcher() -> &'static LinearSecretMatcher {
    static MATCHER: OnceLock<LinearSecretMatcher> = OnceLock::new();
    MATCHER.get_or_init(LinearSecretMatcher::new)
}

/// Maximum hello-tax token budget in [`PromptBudget::Minimal`] (`V-AGT-01`).
pub const MINIMAL_HELLO_TAX_TOKENS: u32 = 1_000;
/// Maximum inline Zone 0 `SKILL.md` stubs.
pub const MAX_INLINE_SKILL_STUBS: usize = 8;
/// Maximum combined token budget for inline Zone 0 `SKILL.md` stubs.
pub const MAX_INLINE_SKILL_TOKENS: u32 = 600;
/// Maximum byte length for a discovered cross-agent profile name.
const MAX_PROFILE_NAME_BYTES: usize = 128;
/// Maximum byte length for a discovered cross-agent profile source directory.
const MAX_DISCOVERY_SOURCE_DIR_BYTES: usize = 1_024;

const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Instruction document payload sent either in full or as a digest reference (`V-AGT-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstructionPayload {
    Full { digest: BlobDigest, body: String },
    DigestRef { digest: BlobDigest },
}

/// Compact inline `SKILL.md` stub entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillStub {
    pub name: String,
    pub summary: String,
    /// Manual-only door/skill stubs consume zero Zone 0 tokens and zero overflow slots.
    pub manual_only: bool,
}

impl SkillStub {
    /// Creates an auto-discoverable inline skill stub.
    pub fn new(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            summary: summary.into(),
            manual_only: false,
        }
    }

    /// Creates a manual-invocation-only skill stub excluded from Zone 0 assembly.
    pub fn manual(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            summary: summary.into(),
            manual_only: true,
        }
    }
}

/// Assembled Zone 0 prompt snapshot that verifies hello-tax and prefix freeze (`V-AGT-01, 06, 14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembledPrompt {
    pub system_prompt: String,
    pub inline_skills: Vec<SkillStub>,
    pub overflow_skill_count: usize,
    pub frozen_tools: Vec<String>,
    pub instruction: InstructionPayload,
    pub estimated_tokens: u32,
}

/// Tracks SHA-256 instruction blobs and frozen Zone 0 `tools[]`.
#[derive(Debug, Default)]
pub struct PromptAssembler {
    seen_instruction_digests: BTreeSet<BlobDigest>,
    frozen_tools: Vec<String>,
}

impl PromptAssembler {
    /// Creates an assembler with canonical lazy Zone 0 tools (`mcp_search`, `mcp_invoke`, `skill_search`, `read_cas_span`).
    pub fn new() -> Self {
        Self {
            seen_instruction_digests: BTreeSet::new(),
            frozen_tools: vec![
                "mcp_search".to_owned(),
                "mcp_invoke".to_owned(),
                "skill_search".to_owned(),
                "read_cas_span".to_owned(),
            ],
        }
    }

    /// Returns the immutable Zone 0 tool list (`V-AGT-14`).
    pub fn frozen_tools(&self) -> &[String] {
        &self.frozen_tools
    }

    /// Assembles one prompt and enforces hello-tax caps and SHA-256 instruction deduplication.
    pub fn assemble(
        &mut self,
        budget: PromptBudget,
        system_prompt: &str,
        skills: &[SkillStub],
        instruction_body: &str,
    ) -> Result<AssembledPrompt, AgentError> {
        let auto_skills: Vec<&SkillStub> = skills.iter().filter(|s| !s.manual_only).collect();
        let mut inline_skills = Vec::new();
        let mut skill_tokens: u32 = 0;
        for skill in &auto_skills {
            let cost = approx_tokens(&skill.name) + approx_tokens(&skill.summary);
            if inline_skills.len() >= MAX_INLINE_SKILL_STUBS
                || skill_tokens.saturating_add(cost) > MAX_INLINE_SKILL_TOKENS
            {
                break;
            }
            skill_tokens = skill_tokens.saturating_add(cost);
            inline_skills.push((*skill).clone());
        }
        let overflow_skill_count = auto_skills.len().saturating_sub(inline_skills.len());

        let digest = sha256_blob(instruction_body.as_bytes());
        let already_seen = self.seen_instruction_digests.contains(&digest);
        let instruction = if already_seen {
            InstructionPayload::DigestRef { digest }
        } else {
            InstructionPayload::Full {
                digest,
                body: instruction_body.to_owned(),
            }
        };

        let instr_tokens = match &instruction {
            InstructionPayload::Full { body, .. } => approx_tokens(body),
            InstructionPayload::DigestRef { .. } => 8,
        };
        let total = approx_tokens(system_prompt)
            .saturating_add(skill_tokens)
            .saturating_add(approx_tokens(
                "mcp_search mcp_invoke skill_search read_cas_span",
            ))
            .saturating_add(instr_tokens);

        if budget == PromptBudget::Minimal && total >= MINIMAL_HELLO_TAX_TOKENS {
            return Err(AgentError::PromptBudgetExceeded { tokens: total });
        }
        if !already_seen {
            self.seen_instruction_digests.insert(digest);
        }

        Ok(AssembledPrompt {
            system_prompt: system_prompt.to_owned(),
            inline_skills,
            overflow_skill_count,
            frozen_tools: self.frozen_tools.clone(),
            instruction,
            estimated_tokens: total,
        })
    }
}

/// Ephemeral `/btw` side query output (`V-AGT-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtwResponse {
    pub cache_retention: CacheRetention,
    pub answer: String,
    pub mutated_transcript: bool,
}

/// Runs ephemeral `/btw` queries and does not mutate the main session transcript.
#[derive(Clone, Copy, Debug, Default)]
pub struct BtwRunner;

impl BtwRunner {
    /// Returns a side-query response pinned to [`CacheRetention::None`].
    pub fn run(question: &str, transcript_len_before: usize) -> (BtwResponse, usize) {
        let resp = BtwResponse {
            cache_retention: CacheRetention::None,
            answer: format!("side-query: {}", question.trim()),
            mutated_transcript: false,
        };
        (resp, transcript_len_before)
    }
}

/// Three separate `TrustRank` lanes (`V-AGT-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TaintLane {
    /// Trusted operator and verified artifacts.
    LaneA,
    /// Repository and tool outputs.
    LaneB,
    /// Untrusted external inputs (CAS stub only).
    LaneC,
}

/// Monotonic taint latch carried across compaction, `/fork`, and `/btw` (`V-AGT-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaintTracker {
    lane: TaintLane,
    min_rank: TrustRank,
}

impl Default for TaintTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TaintTracker {
    /// Creates an untainted tracker that starts in `LaneA`.
    pub fn new() -> Self {
        Self {
            lane: TaintLane::LaneA,
            min_rank: TrustRank::OperatorSigned,
        }
    }

    /// Latches taint monotonically from `rank`.
    pub fn observe(&mut self, rank: TrustRank) {
        let incoming = match rank {
            TrustRank::UntrustedExternal => TaintLane::LaneC,
            TrustRank::RepoUnverified | TrustRank::ToolOutput => TaintLane::LaneB,
            TrustRank::VerifiedArtifact | TrustRank::OperatorSigned => TaintLane::LaneA,
        };
        if incoming > self.lane {
            self.lane = incoming;
        }
        if rank < self.min_rank {
            self.min_rank = rank;
        }
    }

    /// Returns the latched lane.
    pub fn lane(&self) -> TaintLane {
        self.lane
    }

    /// Returns the least-trusted [`TrustRank`] observed so far.
    pub fn min_rank(&self) -> TrustRank {
        self.min_rank
    }

    /// Returns `true` when untrusted external input latches `LaneC`.
    pub fn is_untrusted(&self) -> bool {
        self.lane == TaintLane::LaneC
    }

    /// Restores a tracker monotonically and prevents taint downgrade on deserialization.
    pub fn from_parts(lane: TaintLane, min_rank: TrustRank) -> Self {
        let implied_lane = match min_rank {
            TrustRank::UntrustedExternal => TaintLane::LaneC,
            TrustRank::RepoUnverified | TrustRank::ToolOutput => TaintLane::LaneB,
            TrustRank::VerifiedArtifact | TrustRank::OperatorSigned => TaintLane::LaneA,
        };
        let effective_lane = lane.max(implied_lane);
        let lane_floor_rank = match effective_lane {
            TaintLane::LaneC => TrustRank::UntrustedExternal,
            TaintLane::LaneB => TrustRank::RepoUnverified,
            TaintLane::LaneA => TrustRank::OperatorSigned,
        };
        Self {
            lane: effective_lane,
            min_rank: min_rank.min(lane_floor_rank),
        }
    }

    /// Returns `true` when `LaneC` requires CAS-stub-only isolation.
    pub fn lane_c_stub_only(&self) -> bool {
        self.lane == TaintLane::LaneC
    }

    /// Forks the taint latch and keeps taint.
    pub fn fork(&self) -> Self {
        *self
    }

    /// Checks whether an external profile may execute `requested_risk`.
    pub fn allow_escalation(&self, requested_risk: ActionRisk) -> Result<(), AgentError> {
        if self.min_rank == TrustRank::UntrustedExternal
            && matches!(
                requested_risk,
                ActionRisk::ExternalMutation | ActionRisk::DestructiveOrPrivilege
            )
        {
            return Err(AgentError::PolicyDenied {
                reason: "untrusted profile cannot escalate privileges".to_owned(),
            });
        }
        Ok(())
    }
}

/// Cross-agent profile discovery policy (defaults to disabled, `V-AGT-05, 19`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredProfile {
    pub source_dir: String,
    pub name: String,
    pub requested_sandbox_tier: u8,
    pub trust_rank: TrustRank,
}

/// Opt-in discovery guard for `.claude/agents`, `.codex/agents`, and `.cursor/agents`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CrossAgentDiscovery {
    pub enabled: bool,
}

impl CrossAgentDiscovery {
    /// Loads a discovered profile tagged strictly as `UntrustedExternal`.
    pub fn load_profile(
        &self,
        source_dir: &str,
        name: &str,
        requested_sandbox_tier: u8,
    ) -> Result<DiscoveredProfile, AgentError> {
        if !self.enabled {
            return Err(AgentError::PolicyDenied {
                reason: "cross_agent_discovery defaults to false".to_owned(),
            });
        }
        if requested_sandbox_tier == 0 || requested_sandbox_tier > 2 {
            return Err(AgentError::PolicyDenied {
                reason: format!(
                    "untrusted profile {name} cannot request sandbox tier {requested_sandbox_tier}"
                ),
            });
        }
        if name.is_empty()
            || name.trim() != name
            || name.len() > MAX_PROFILE_NAME_BYTES
            || name == "."
            || name.starts_with('-')
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || name
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(AgentError::PolicyDenied {
                reason: "invalid profile name".to_owned(),
            });
        }
        if source_dir.is_empty()
            || source_dir.trim() != source_dir
            || source_dir.len() > MAX_DISCOVERY_SOURCE_DIR_BYTES
            || source_dir
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(AgentError::PolicyDenied {
                reason: "unsupported discovery directory".to_owned(),
            });
        }
        let normalized_dir = source_dir.replace('\\', "/");
        let trimmed_dir = normalized_dir.trim_end_matches('/');
        let rel_dir = trimmed_dir.strip_prefix("./").unwrap_or(trimmed_dir);
        let valid_dir = !trimmed_dir.is_empty()
            && !trimmed_dir.split('/').any(|seg| seg == "..")
            && (matches!(
                rel_dir,
                ".srx/agents" | ".claude/agents" | ".codex/agents" | ".cursor/agents"
            ) || trimmed_dir.ends_with("/.srx/agents")
                || trimmed_dir.ends_with("/.claude/agents")
                || trimmed_dir.ends_with("/.codex/agents")
                || trimmed_dir.ends_with("/.cursor/agents"));
        if !valid_dir {
            return Err(AgentError::PolicyDenied {
                reason: format!("unsupported discovery directory: {source_dir}"),
            });
        }
        Ok(DiscoveredProfile {
            source_dir: source_dir.to_owned(),
            name: name.to_owned(),
            requested_sandbox_tier,
            trust_rank: TrustRank::UntrustedExternal,
        })
    }

    /// Loads a discovered profile and rejects any tier above the session ceiling.
    pub fn load_profile_within_ceiling(
        &self,
        source_dir: &str,
        name: &str,
        requested_sandbox_tier: u8,
        session_max_tier: u8,
    ) -> Result<DiscoveredProfile, AgentError> {
        let ceiling = session_max_tier.min(2);
        if requested_sandbox_tier > ceiling {
            return Err(AgentError::PolicyDenied {
                reason: format!(
                    "untrusted profile {name} exceeds session sandbox ceiling {ceiling}"
                ),
            });
        }
        self.load_profile(source_dir, name, requested_sandbox_tier)
    }
}

/// One scoped repository rule loaded strictly from committed `HEAD` (`U-02`, `V-AGT-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedRule {
    pub path: String,
    pub mode: RuleApplyMode,
    pub layer: ConfigLayer,
    pub trust_rank: TrustRank,
    pub body: String,
}

/// Filters rules loaded from `TrustedRepoHead` and ignores dirty worktree files.
#[derive(Clone, Copy, Debug, Default)]
pub struct RuleLoader;

impl RuleLoader {
    /// Wraps committed `HEAD` rule bytes with `TrustedRepoHead` and `RepoUnverified`.
    pub fn from_committed_head(path: &str, mode: RuleApplyMode, body: &str) -> ScopedRule {
        ScopedRule {
            path: path.to_owned(),
            mode,
            layer: ConfigLayer::TrustedRepoHead,
            trust_rank: TrustRank::RepoUnverified,
            body: body.to_owned(),
        }
    }

    /// Returns `true` when `rule` applies to `target_path`.
    pub fn matches_path(rule: &ScopedRule, target_path: &str) -> bool {
        if target_path.is_empty()
            || target_path
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return false;
        }
        let normalized_path = target_path.replace('\\', "/");
        if normalized_path.split('/').any(|seg| seg == "..") {
            return false;
        }
        match &rule.mode {
            RuleApplyMode::AlwaysApply => true,
            RuleApplyMode::GlobMatch { globs } => globs.iter().any(|g| {
                let norm_glob = g.replace('\\', "/");
                simple_glob_match(&norm_glob, &normalized_path)
            }),
            RuleApplyMode::Relevance | RuleApplyMode::Manual => false,
        }
    }
}

fn has_extension_with_stem(path: &str, ext: &str) -> bool {
    if ext.is_empty() {
        return false;
    }
    let file_name = path.rsplit('/').next().unwrap_or(path);
    file_name
        .strip_suffix(&format!(".{ext}"))
        .is_some_and(|stem| !stem.is_empty())
}

fn simple_glob_match(pattern: &str, path: &str) -> bool {
    let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
    let path = path.strip_prefix("./").unwrap_or(path);
    if let Some((prefix, suffix)) = pattern.split_once("/**/") {
        let prefix = prefix.trim_end_matches('/');
        if !prefix.is_empty() && !path.starts_with(&format!("{prefix}/")) {
            return false;
        }
        let rest = if prefix.is_empty() {
            path
        } else {
            &path[prefix.len() + 1..]
        };
        if let Some((mid, end_pat)) = suffix.split_once('/') {
            return rest.split('/').enumerate().any(|(i, seg)| {
                if seg == mid {
                    let tail = rest.split('/').skip(i + 1).collect::<Vec<_>>().join("/");
                    return simple_glob_match(end_pat, &tail);
                }
                false
            });
        }
        if let Some(ext) = suffix.strip_prefix("*.") {
            return has_extension_with_stem(rest, ext);
        }
        return rest.ends_with(&format!("/{suffix}")) || rest == suffix;
    }
    if let Some(suffix) = pattern.strip_prefix("**/*") {
        if let Some(ext) = suffix.strip_prefix('.') {
            return has_extension_with_stem(path, ext);
        }
        return path.ends_with(suffix);
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        let prefix = prefix.trim_end_matches('/');
        if prefix.is_empty() {
            return true;
        }
        return path == prefix || path.starts_with(&format!("{prefix}/"));
    }
    if let Some(ext) = pattern.strip_prefix("*.") {
        return has_extension_with_stem(path, ext);
    }
    path == pattern
}

/// Approximate token estimator shared by `srx-agent`.
pub fn approx_tokens(text: &str) -> u32 {
    let words = text.split_whitespace().count();
    let chars = text.chars().count().div_ceil(4);
    words.max(chars).min(u32::MAX as usize) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_agent_discovery_rejects_controls_bidi_leading_dash_and_untrimmed_inputs() {
        let disc = CrossAgentDiscovery { enabled: true };
        for (dir, name) in [
            (".claude/agents", "bad\nname"),
            (".claude/agents", "bad\u{202E}name"),
            (".claude/agents", "-evil"),
            (".claude/agents", "."),
            (".claude/agents", " padded "),
            (" .claude/agents", "ok"),
            (".claude/agents\u{200B}", "ok"),
        ] {
            assert!(
                disc.load_profile(dir, name, 1).is_err(),
                "expected rejection for ({dir:?}, {name:?})"
            );
        }
        assert!(disc.load_profile(".claude/agents", "reviewer", 1).is_ok());
    }

    #[test]
    fn rule_loader_normalizes_backslashes_and_rejects_traversal_controls_and_bare_ext() {
        let rule = RuleLoader::from_committed_head(
            ".srx/rules/rust.md",
            RuleApplyMode::GlobMatch {
                globs: vec!["crates/**/*.rs".to_owned()],
            },
            "keep safe",
        );
        assert!(RuleLoader::matches_path(
            &rule,
            r"crates\srx-agent\src\lib.rs"
        ));
        assert!(!RuleLoader::matches_path(&rule, "crates/../etc/foo.rs"));
        assert!(!RuleLoader::matches_path(&rule, "crates/srx-agent/src/.rs"));
        assert!(!RuleLoader::matches_path(
            &rule,
            "crates/srx-agent/foo\n.rs"
        ));
        assert!(!RuleLoader::matches_path(
            &rule,
            "crates/srx-agent/foo\u{202E}.rs"
        ));
    }
}
