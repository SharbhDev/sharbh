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
/// Maximum token budget for the fixed `9`-tool `Zone 0` tool-schema block (`design/ptc.md` §6).
pub const MAX_ZONE0_TOOLS_TOKENS: u32 = 1_400;
/// Canonical fixed `9`-tool `Zone 0` prefix order (`design/ptc.md` §6).
pub const ZONE0_FROZEN_TOOLS: &[&str] = &[
    "search_tools",
    "execute_code",
    "read_cas_span",
    "mcp_invoke",
    "read_file",
    "glob_files",
    "grep_search",
    "write_file",
    "edit_file",
];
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
    /// Creates an assembler with the fixed `9`-tool `Zone 0` hybrid discovery prefix (`design/ptc.md` §6).
    pub fn new() -> Self {
        Self {
            seen_instruction_digests: BTreeSet::new(),
            frozen_tools: ZONE0_FROZEN_TOOLS.iter().map(|s| (*s).to_owned()).collect(),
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
            .saturating_add(approx_tokens(&self.frozen_tools.join(" ")))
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

/// Returns `true` when `pattern` matches `path` under the rule-scope glob grammar.
///
/// The matcher removes one leading `./` from each input and splits both on `/`. It drops
/// empty segments from `//` or a trailing `/`. A segment that is exactly `**` matches zero
/// or more whole segments. Inside one segment, `*` matches any run of characters except
/// `/`, `?` matches one character except `/`, and every other character matches itself.
/// The grammar has no character classes and no escapes. A pattern without `/` matches the
/// final path segment at any depth, like a `.gitignore` entry. A pattern with a leading `/`
/// is anchored: it matches from the first path segment only, and the any-depth rule does
/// not apply. An absolute path never matches, because rule paths are repository-relative.
/// Both levels use an iterative two-pointer scan, so the match runs in `O(n * m)` time with
/// no recursion.
fn simple_glob_match(pattern: &str, path: &str) -> bool {
    let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
    let path = path.strip_prefix("./").unwrap_or(path);
    if path.starts_with('/') {
        return false;
    }
    let anchored = pattern.starts_with('/');
    let pattern_segments: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let path_segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if !anchored
        && let [single] = pattern_segments.as_slice()
        && *single != "**"
    {
        return path_segments
            .last()
            .is_some_and(|name| segment_matches(single, name));
    }
    let mut pi = 0;
    let mut si = 0;
    let mut star: Option<(usize, usize)> = None;
    while si < path_segments.len() {
        match pattern_segments.get(pi) {
            Some(&"**") => {
                star = Some((pi, si));
                pi += 1;
            }
            Some(seg) if segment_matches(seg, path_segments[si]) => {
                pi += 1;
                si += 1;
            }
            _ => match star {
                Some((star_pi, star_si)) => {
                    pi = star_pi + 1;
                    si = star_si + 1;
                    star = Some((star_pi, star_si + 1));
                }
                None => return false,
            },
        }
    }
    pattern_segments.iter().skip(pi).all(|seg| *seg == "**")
}

/// Matches one path segment against one pattern segment with `*` and `?` wildcards.
fn segment_matches(pattern: &str, text: &str) -> bool {
    if let Some(ext) = pattern.strip_prefix("*.")
        && !ext.is_empty()
        && !ext.contains(['*', '?'])
        && text
            .strip_suffix(&format!(".{ext}"))
            .is_some_and(str::is_empty)
    {
        return false;
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let mut pi = 0;
    let mut ti = 0;
    let mut star: Option<(usize, usize)> = None;
    while ti < text.len() {
        match pattern.get(pi) {
            Some('*') => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some(&c) if c == '?' || c == text[ti] => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((star_pi, star_ti)) => {
                    pi = star_pi + 1;
                    ti = star_ti + 1;
                    star = Some((star_pi, star_ti + 1));
                }
                None => return false,
            },
        }
    }
    pattern.iter().skip(pi).all(|c| *c == '*')
}

/// Returns compact OpenAI-compatible JSON schemas for all `9` frozen `Zone 0` tools.
pub fn zone0_tools_json() -> String {
    serde_json::json!([
        {
            "type": "function",
            "function": {
                "name": "search_tools",
                "description": "Find built-in, MCP, and skill tools as .d.ts stubs.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "limit": { "type": "integer" }
                    },
                    "required": ["query"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "execute_code",
                "description": "Run one read-only ptc-js/v1 script inside sandboxed srx-wasm.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "source": { "type": "string" },
                        "source_format": { "type": "string", "enum": ["ptc-js/v1", "codemode-plan/v1"] }
                    },
                    "required": ["source"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "read_cas_span",
                "description": "Read a byte span from a spilled CAS output or trace. Pass the 64-digit 'digest_hex' from a 'cas=' note. A call returns one page; when more remains, call again with the 'offset' the header gives.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "digest_hex": { "type": "string" },
                        "offset": { "type": "integer" },
                        "len": { "type": "integer" }
                    },
                    "required": ["digest_hex"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "mcp_invoke",
                "description": "Call one explicitly granted MCP tool directly.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "server_id": { "type": "string" },
                        "tool_name": { "type": "string" },
                        "arguments": { "type": "object" }
                    },
                    "required": ["server_id", "tool_name", "arguments"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read bounded lines from a workspace file.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "start_line": { "type": "integer" },
                        "end_line": { "type": "integer" }
                    },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "glob_files",
                "description": "List workspace files matching a glob pattern.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string" },
                        "limit": { "type": "integer" }
                    },
                    "required": ["pattern"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "grep_search",
                "description": "Search case-sensitive literal text (no regex) across workspace files.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string" },
                        "path": { "type": "string" },
                        "limit": { "type": "integer" }
                    },
                    "required": ["pattern"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "write_file",
                "description": "Write a workspace file in Build mode.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "content": { "type": "string" }
                    },
                    "required": ["path", "content"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "edit_file",
                "description": "Apply a hash-anchored line edit in Build mode. Call read_file first to get each line's 3-char anchor.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "line": { "type": "integer" },
                        "anchor": { "type": "string", "description": "3-char line tag from read_file." },
                        "replacement": { "type": "string" }
                    },
                    "required": ["path", "line", "anchor", "replacement"]
                }
            }
        }
    ])
    .to_string()
}

/// Approximate token estimator shared by `srx-agent`.
pub fn approx_tokens(text: &str) -> u32 {
    let words = text.split_whitespace().count();
    let chars = text.chars().count().div_ceil(4);
    words.max(chars).min(u32::MAX as usize) as u32
}

#[cfg(test)]
mod zone0_tests {
    use super::*;

    #[test]
    fn zone0_tools_prefix_is_fixed_nine_tools_under_budget() {
        let assembler = PromptAssembler::new();
        assert_eq!(assembler.frozen_tools().len(), 9);
        let raw = zone0_tools_json();
        let tokens = approx_tokens(&raw);
        assert!(
            tokens <= MAX_ZONE0_TOOLS_TOKENS,
            "zone0_tools_json exceeded {MAX_ZONE0_TOOLS_TOKENS} tokens: {tokens}"
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("zone0 json: {e}"));
        let items = parsed
            .as_array()
            .unwrap_or_else(|| panic!("expected array"));
        assert_eq!(items.len(), 9);
        let names: Vec<&str> = items
            .iter()
            .filter_map(|v| v.pointer("/function/name").and_then(|n| n.as_str()))
            .collect();
        assert_eq!(names, ZONE0_FROZEN_TOOLS);
    }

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
