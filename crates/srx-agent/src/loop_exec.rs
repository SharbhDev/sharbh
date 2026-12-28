//! Live multi-turn agent loop with root-confined workspace tools and Cedar policy gates.

use crate::{
    AccountHandle, AgentCodemodeClient, AgentError, AgentSessionSnapshot, BlobDigest, BtwOutcome,
    CacheRetention, CheckpointLedger, CommandRunner, CompactionGuard, CompactionReport,
    DecisionContext, DecisionModel, DecisionReceipt, DefaultPreCompressHook,
    DeterministicDecisionModel, EditFallbackMode, GoalHaltReason, GoalLoopGuard, GoalRunOutcome,
    GoalStartRequest, HardAbortController, HashAnchoredEdit, InboxMode, LoopThrashGuard,
    MAX_ACTIVE_SUBAGENTS, MAX_FILE_HISTORY_DIGESTS, MAX_SNAPSHOT_FILE_BYTES,
    MAX_TOOL_CALLS_PER_TURN, McpBridge, McpScopePolicy, MemoryCasStore, ModeTransitionAuthority,
    ModeTransitionRecord, OVERFLOW_RETRY_FACTORS, PreCompressHook, PromptAssembler, PromptBudget,
    PtcDispatcher, READ_ONLY_TOOLS, RedactedSessionId, SESSION_SNAPSHOT_SCHEMA_VERSION,
    SessionInbox, SteerHandle, TaintLane, TaintTracker, ToolExecJournal, TranscriptEntry,
    apply_hash_anchored_edit, approx_tokens, build_ptc_output_envelope, compute_line_anchor,
    goal::{
        MAX_BTW_CONTEXT_BYTES, MAX_TRACKED_HISTORY_FILES, atomic_write_file,
        build_audit_outbox_entry, compute_snapshot_digest, current_unix_ns, decode_hex, digest_hex,
        generate_session_id, is_context_overflow_error, redact_json_value,
    },
    prompt::{cached_secret_matcher, zone0_tools_json},
    sha256_blob,
};
use crate::{CancelToken, GrammarConstraint, LlmRequest, LlmTransport, ModelIntent};
use serde::{Deserialize, Serialize};
use srx_kernel::{
    AuditCategory, AuditLedger, BreakerConfig, BreakerLedger, BreakerStatus, CampaignId,
    Generation, MicroUsd, PtcConfig, TaskId, to_jcs,
};
use srx_policy::{
    AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, PolicyContext, PolicyEngine,
    PolicyRequest, PolicyVerdict, SandboxTier, SecretMatcher, SurfaceKind, TrustRank,
    classify_agent_tool, is_protected_path,
};
use srx_proto::ptc::{PtcRunReq, PtcScriptLimits, PtcScriptOutcome};
use srx_proto::{ContentDigest, IdempotencyKey, SessionId};
use srx_sys::ConfinedDir;
use srx_sys::workspace_ro::{glob_files_ro, grep_search_ro, list_dir_ro, read_file_ro};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use subtle::ConstantTimeEq;

const MAX_READ_BYTES: usize = 256 * 1024;
const MAX_WRITE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LIST_ENTRIES: usize = 500;
const MAX_GREP_MATCHES: usize = 200;
const MAX_CMD_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_CMD_ARGS: usize = 128;
const MAX_CMD_ARG_BYTES: usize = 16 * 1024;
const TOOL_OUTPUT_CAS_SPILL_BYTES: usize = 4 * 1024;
const MAX_COMPACTION_SUMMARY_INPUT_CHARS: usize = 4 * 1024;
const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const LANE_C_STUB_PREFIX: &str = "[taint=LaneC ";
const MAX_WEBFETCH_URL_BYTES: usize = 2_048;
const MAX_TODO_JSON_BYTES: usize = 256 * 1024;
static EPHEMERAL_KEY_SEQ: AtomicU64 = AtomicU64::new(1);

fn derive_ephemeral_verifying_key() -> [u8; 32] {
    let mut seed = [0u8; 28];
    let pid = std::process::id();
    let seq = EPHEMERAL_KEY_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    seed[0..4].copy_from_slice(&pid.to_le_bytes());
    seed[4..12].copy_from_slice(&seq.to_le_bytes());
    seed[12..28].copy_from_slice(&nanos.to_le_bytes());
    let key = sha256_blob(&seed).0.0;
    if key == [0u8; 32] {
        let mut fallback = [0u8; 32];
        fallback[0] = 1;
        fallback
    } else {
        key
    }
}

/// Recorded subagent delegation tracked by [`BuiltinWorkspaceTools`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubagentDelegation {
    pub id: String,
    pub tool: String,
    pub target: String,
    pub status: &'static str,
}

use srx_proto::is_invisible_format as is_webfetch_invisible_char;

fn is_non_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
}

fn is_non_public_ipv6(ip: std::net::Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || (seg0 & 0xffc0) == 0xfec0
}

fn validate_webfetch_port(port_str: &str) -> Result<(), &'static str> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("webfetch URL has invalid port");
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "webfetch URL has invalid port")?;
    if port == 0 {
        return Err("webfetch URL port must be non-zero");
    }
    Ok(())
}

fn validate_webfetch_url(url: &str) -> Result<(), &'static str> {
    if url.is_empty()
        || url.len() > MAX_WEBFETCH_URL_BYTES
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_webfetch_invisible_char(c))
        || url.contains('\\')
    {
        return Err("webfetch URL is empty, oversized, or contains unsafe characters");
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err("webfetch allows http/https URLs only");
    };
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err("webfetch allows http/https URLs only");
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("webfetch URL authority must be non-empty without userinfo");
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_raw, port_tail)) = after_open.split_once(']') else {
            return Err("webfetch URL has unterminated IPv6 literal");
        };
        if ipv6_raw.is_empty() || ipv6_raw.contains('%') {
            return Err("webfetch SSRF guard blocked local/private host");
        }
        if !port_tail.is_empty() {
            let port_str = port_tail
                .strip_prefix(':')
                .ok_or("webfetch URL has invalid IPv6 port")?;
            validate_webfetch_port(port_str)?;
        }
        let ip = ipv6_raw
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "webfetch URL has invalid IPv6 literal")?;
        if is_non_public_ipv6(ip) {
            return Err("webfetch SSRF guard blocked local/private host");
        }
        return Ok(());
    }
    let host = if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.contains(':') || h.is_empty() {
            return Err("webfetch URL has invalid host or port");
        }
        validate_webfetch_port(port_str)?;
        h.to_ascii_lowercase()
    } else {
        authority.to_ascii_lowercase()
    };
    let trimmed = host.strip_suffix('.').unwrap_or(&host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("webfetch SSRF guard blocked local/private host");
    }
    if let Ok(ip) = trimmed.parse::<std::net::Ipv4Addr>() {
        if trimmed != ip.to_string() || is_non_public_ipv4(ip) {
            return Err("webfetch SSRF guard blocked local/private host");
        }
        return Ok(());
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.iter().any(|l| {
        l.is_empty()
            || l.len() > 63
            || l.starts_with('-')
            || l.ends_with('-')
            || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err("webfetch SSRF guard blocked local/private host");
    }
    if labels.iter().all(|l| {
        l.bytes().all(|b| b.is_ascii_digit())
            || l.strip_prefix("0x")
                .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return Err("webfetch SSRF guard blocked local/private host");
    }
    if trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".home.arpa")
        || trimmed.ends_with(".lan")
        || trimmed.ends_with(".localdomain")
        || trimmed == "metadata"
        || trimmed == "metadata.google.internal"
        || trimmed == "instance-data"
    {
        return Err("webfetch SSRF guard blocked local/private host");
    }
    Ok(())
}

/// Runtime configuration for [`AgentLoopRunner`].
#[derive(Clone)]
pub struct AgentLoopConfig {
    pub workspace_root: PathBuf,
    pub model_id: String,
    pub max_turns: u32,
    pub max_output_tokens: u32,
    pub autonomy: AutonomyMode,
    pub sandbox: SandboxTier,
    pub egress: EgressTier,
    pub agent_mode: AgentMode,
    pub session_id: SessionId,
    pub account: AccountHandle,
    pub system_prompt: String,
}

impl fmt::Debug for AgentLoopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentLoopConfig")
            .field("workspace_root", &self.workspace_root)
            .field("model_id", &self.model_id)
            .field("max_turns", &self.max_turns)
            .field("max_output_tokens", &self.max_output_tokens)
            .field("autonomy", &self.autonomy)
            .field("sandbox", &self.sandbox)
            .field("egress", &self.egress)
            .field("agent_mode", &self.agent_mode)
            .field("session_id", &RedactedSessionId(self.session_id))
            .field("account", &self.account)
            .finish()
    }
}

impl AgentLoopConfig {
    /// Returns safe defaults bound to `workspace_root` and `model_id` with a unique `SessionId`.
    pub fn for_workspace(workspace_root: PathBuf, model_id: impl Into<String>) -> Self {
        Self {
            workspace_root,
            model_id: model_id.into(),
            max_turns: 8,
            max_output_tokens: 1024,
            autonomy: AutonomyMode::PairXp,
            sandbox: SandboxTier::Tier2OsSandbox,
            egress: EgressTier::AirgapLocal,
            agent_mode: AgentMode::Build,
            session_id: generate_session_id(),
            account: AccountHandle("local-agent".to_owned()),
            system_prompt: "You are Sharbh. Use concise tools and respond in plain English."
                .to_owned(),
        }
    }
}

/// One structured tool call parsed from an assistant turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentToolCall {
    pub id: String,
    pub name: String,
    pub arguments: serde_json::Value,
}

/// Incremental lifecycle event emitted by [`AgentLoopRunner::run_prompt`] and [`AgentLoopRunner::run_goal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentTurnEvent {
    TurnStarted {
        turn: u32,
    },
    AssistantDelta {
        turn: u32,
        text: String,
    },
    ToolRequested {
        turn: u32,
        call: AgentToolCall,
    },
    ToolCompleted {
        turn: u32,
        id: String,
        name: String,
        ok: bool,
        summary: String,
    },
    ToolDenied {
        turn: u32,
        id: String,
        name: String,
        reason: String,
    },
    TurnFinished {
        turn: u32,
        final_text: String,
    },
    Halted {
        turn: u32,
        reason: String,
    },
    ModeChanged {
        from: AgentMode,
        to: AgentMode,
        actor: String,
        reason: String,
    },
    SteerIngested {
        turn: u32,
        text: String,
    },
    CompactionTriggered {
        turn: u32,
        tokens_before: u32,
        tokens_after: u32,
        overflow_attempt: Option<u8>,
        snapshot_digest: ContentDigest,
    },
    GoalRoundCompleted {
        round: u32,
        made_progress: bool,
        consecutive_stalls: u32,
    },
    BtwCompleted {
        cache_retention: CacheRetention,
        transcript_len: usize,
    },
}

/// Final outcome returned when the agent loop completes or halts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRunOutcome {
    pub final_text: String,
    pub turns: u32,
    pub tool_calls_executed: u32,
    pub checkpoint_count: usize,
    pub halted: bool,
    pub events: Vec<AgentTurnEvent>,
}

/// Root-confined workspace tool executor with CAS pre-image checkpoints.
pub struct BuiltinWorkspaceTools {
    root: PathBuf,
    pub cas: MemoryCasStore,
    pub checkpoints: CheckpointLedger,
    checkpoint_count: usize,
    stale_retries_by_file: BTreeMap<String, u8>,
    last_mutation_digests: Option<(String, BlobDigest, BlobDigest)>,
    command_runner: Option<Arc<dyn CommandRunner>>,
    sandbox_tier: SandboxTier,
    egress_tier: EgressTier,
    todo_items_json: String,
    todo_cas_digest: Option<BlobDigest>,
    subagent_delegations: Vec<SubagentDelegation>,
    next_subagent_seq: u64,
}

impl BuiltinWorkspaceTools {
    /// Creates workspace tools confined under canonicalized non-symlink `workspace_root`.
    pub fn new(workspace_root: &Path) -> Result<Self, AgentError> {
        let meta =
            std::fs::symlink_metadata(workspace_root).map_err(|e| AgentError::PolicyDenied {
                reason: format!("invalid workspace root: {e}"),
            })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(AgentError::PolicyDenied {
                reason: "workspace root must be a non-symlink directory".to_owned(),
            });
        }
        let root = std::fs::canonicalize(workspace_root).map_err(|e| AgentError::PolicyDenied {
            reason: format!("invalid workspace root: {e}"),
        })?;
        Ok(Self {
            root,
            cas: MemoryCasStore::new(),
            checkpoints: CheckpointLedger::new(),
            checkpoint_count: 0,
            stale_retries_by_file: BTreeMap::new(),
            last_mutation_digests: None,
            command_runner: None,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            todo_items_json: "[]".to_owned(),
            todo_cas_digest: None,
            subagent_delegations: Vec::new(),
            next_subagent_seq: 1,
        })
    }

    /// Attaches a sandboxed [`CommandRunner`]. Without one, `run_command` fails closed.
    pub fn with_command_runner(mut self, runner: Arc<dyn CommandRunner>) -> Self {
        self.command_runner = Some(runner);
        self
    }

    /// Sets the sandbox and egress tiers passed to the attached [`CommandRunner`].
    pub fn with_tiers(mut self, sandbox: SandboxTier, egress: EgressTier) -> Self {
        self.sandbox_tier = sandbox;
        self.egress_tier = egress;
        self
    }

    /// Returns the number of CAS pre-image checkpoints captured.
    pub fn checkpoint_count(&self) -> usize {
        self.checkpoint_count
    }

    /// Returns the CAS digest of the most recent persisted todo list, if any.
    pub fn todo_cas_digest(&self) -> Option<BlobDigest> {
        self.todo_cas_digest
    }

    /// Returns the number of recorded subagent delegations in this workspace session.
    pub fn active_subagent_count(&self) -> usize {
        self.subagent_delegations.len()
    }

    /// Returns the canonical workspace root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the active edit fallback mode for `rel` (`V-AGT-17`).
    pub fn edit_fallback_mode(&self, rel: &str) -> EditFallbackMode {
        let norm = normalize_rel_label(rel);
        if self.stale_retries_by_file.get(&norm).copied().unwrap_or(0) >= 2 {
            EditFallbackMode::ApplyPatch
        } else {
            EditFallbackMode::HashAnchored
        }
    }

    /// Returns a snapshot of stale anchor retry counts for each file.
    pub fn stale_retries_snapshot(&self) -> BTreeMap<String, u8> {
        self.stale_retries_by_file.clone()
    }

    /// Restores stale anchor retry counts for each file from a snapshot.
    pub fn restore_stale_retries(&mut self, map: BTreeMap<String, u8>) {
        self.stale_retries_by_file = map;
    }

    /// Takes the `(path, pre_digest, post_digest)` tuple from the last mutation.
    pub fn take_last_mutation_digests(&mut self) -> Option<(String, BlobDigest, BlobDigest)> {
        self.last_mutation_digests.take()
    }

    /// Resolves a relative path strictly inside `self.root`. Rejects escapes and outward symlinks.
    pub fn confine_path(&self, rel: &str, must_exist: bool) -> Result<PathBuf, String> {
        self.confine_path_with_rel(rel, false, must_exist)
            .map(|(path, _)| path)
    }

    /// Resolves `rel` and returns `(resolved_path, canonical_rel_posix)`.
    ///
    /// When `for_write` is `true`, denies every symlink component, even broken symlinks.
    pub(crate) fn confine_path_with_rel(
        &self,
        rel: &str,
        for_write: bool,
        must_exist: bool,
    ) -> Result<(PathBuf, String), String> {
        if rel.is_empty() {
            return Err("path cannot be empty".to_owned());
        }
        if rel.contains('\0') {
            return Err("path contains null byte".to_owned());
        }
        if rel.contains('\\') {
            return Err(format!("backslash path separator rejected: {rel}"));
        }
        let candidate = Path::new(rel);
        if candidate.is_absolute() {
            return Err(format!("absolute path rejected: {rel}"));
        }
        let mut normals: Vec<&std::ffi::OsStr> = Vec::new();
        for comp in candidate.components() {
            match comp {
                Component::ParentDir | Component::Prefix(_) | Component::RootDir => {
                    return Err(format!("path escapes workspace root: {rel}"));
                }
                Component::CurDir => {}
                Component::Normal(seg) => normals.push(seg),
            }
        }
        if normals.is_empty() {
            return Ok((self.root.clone(), ".".to_owned()));
        }

        let mut cur = self.root.clone();
        let mut saw_missing = false;
        let mut resolved_rel_parts: Vec<String> = Vec::with_capacity(normals.len());

        for seg in &normals {
            cur.push(seg);
            if saw_missing {
                resolved_rel_parts.push(seg.to_string_lossy().into_owned());
                continue;
            }
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        if for_write {
                            return Err(format!(
                                "symlink write denied: path escapes workspace root or protected boundary: {rel}"
                            ));
                        }
                        let canon = std::fs::canonicalize(&cur)
                            .map_err(|_| format!("path escapes workspace root: {rel}"))?;
                        if !canon.starts_with(&self.root) {
                            return Err(format!("symlink escapes workspace root: {rel}"));
                        }
                        cur = canon;
                        let rel_canon = cur
                            .strip_prefix(&self.root)
                            .map_err(|_| format!("symlink escapes workspace root: {rel}"))?;
                        resolved_rel_parts = rel_to_posix_parts(rel_canon);
                    } else {
                        resolved_rel_parts.push(seg.to_string_lossy().into_owned());
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    if must_exist {
                        return Err(format!("cannot access {rel}: {e}"));
                    }
                    saw_missing = true;
                    resolved_rel_parts.push(seg.to_string_lossy().into_owned());
                }
                Err(e) => {
                    return Err(format!("cannot inspect {rel}: {e}"));
                }
            }
        }

        if !saw_missing && !for_write {
            let canon =
                std::fs::canonicalize(&cur).map_err(|e| format!("cannot access {rel}: {e}"))?;
            if !canon.starts_with(&self.root) {
                return Err(format!("symlink escapes workspace root: {rel}"));
            }
            let rel_canon = canon
                .strip_prefix(&self.root)
                .map_err(|_| format!("symlink escapes workspace root: {rel}"))?;
            let rel_str = rel_to_posix_string(rel_canon);
            return Ok((canon, rel_str));
        }

        let rel_str = if resolved_rel_parts.is_empty() {
            ".".to_owned()
        } else {
            resolved_rel_parts.join("/")
        };
        Ok((cur, rel_str))
    }

    /// Executes one named built-in tool and returns `(ok, output_text)`.
    pub fn execute(&mut self, turn: u64, name: &str, args: &serde_json::Value) -> (bool, String) {
        match name {
            "read_file" => self.tool_read_file(args),
            "list_dir" => self.tool_list_dir(args),
            "glob_files" => self.tool_glob_files(args),
            "grep_files" | "grep_search" => self.tool_grep_files(args),
            "edit_file" => self.tool_edit_file(turn, args),
            "write_file" => self.tool_write_file(turn, args),
            "apply_patch" => self.tool_apply_patch(turn, args),
            "read_cas_span" => self.tool_read_cas_span(args),
            "run_command" => self.tool_run_command(args),
            "todo_write" => self.tool_todo_write(args),
            "todo_read" => self.tool_todo_read(),
            "ask_question" => self.tool_ask_question(args),
            "skill_search" => self.tool_skill_search(args),
            "search_tools" => self.tool_search_tools(args, AgentMode::Build),
            "execute_code" => (
                false,
                "execute_code unavailable: no srxd PTC dispatcher attached".to_owned(),
            ),
            "mcp_search" => (
                false,
                "mcp_search requires an attached srx-mcp session grant".to_owned(),
            ),
            "mcp_invoke" => (
                false,
                "mcp_invoke denied: no explicit per-tool grant attached".to_owned(),
            ),
            "webfetch" => self.tool_webfetch(args),
            "websearch" => self.tool_websearch(args),
            "subagent_spawn" | "subagent_wait" | "subagent_cancel" | "subagent_list"
            | "list_subagents" => self.tool_subagent(name, args),
            other => (false, format!("unknown tool: {other}")),
        }
    }

    fn tool_search_tools(&self, args: &serde_json::Value, mode: AgentMode) -> (bool, String) {
        let query = args
            .get("query")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let limit = args
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .map(|n| (n as usize).clamp(1, 32))
            .unwrap_or(16);
        let mut lines = builtin_dts_stubs(mode, self.egress_tier, &query);
        let (skills_ok, skills_text) = self.tool_skill_search(args);
        if skills_ok && !skills_text.is_empty() && skills_text != "[]" {
            lines.push(format!("// skills:\n{skills_text}"));
        }
        lines.truncate(limit);
        let (redacted, _) = cached_secret_matcher().redact(&lines.join("\n"));
        (true, redacted)
    }

    fn confined_root(&self) -> Result<ConfinedDir, String> {
        ConfinedDir::open(&self.root).map_err(|e| format!("invalid workspace root: {e}"))
    }

    fn format_ro_err(err: srx_sys::SysError) -> String {
        match err {
            srx_sys::SysError::PathTraversal(detail) => {
                format!("path escapes workspace root: {detail}")
            }
            other => other.to_string(),
        }
    }

    fn tool_glob_files(&self, args: &serde_json::Value) -> (bool, String) {
        let Some(pattern) = args.get("pattern").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'pattern'".to_owned(),
            );
        };
        let limit = args
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(MAX_LIST_ENTRIES);
        let root = match self.confined_root() {
            Ok(r) => r,
            Err(e) => return (false, e),
        };
        let results = match glob_files_ro(&root, pattern, limit) {
            Ok(r) => r,
            Err(e) => return (false, Self::format_ro_err(e)),
        };
        let (redacted, _) = cached_secret_matcher().redact(&results.join("\n"));
        (true, redacted)
    }

    fn tool_todo_write(&mut self, args: &serde_json::Value) -> (bool, String) {
        let Some(items) = args.get("items").and_then(serde_json::Value::as_array) else {
            return (false, "missing required array argument 'items'".to_owned());
        };
        if items.len() > 200 {
            return (false, "todo list capped at 200 items".to_owned());
        }
        let json = match serde_json::to_string(items) {
            Ok(s) => s,
            Err(e) => return (false, format!("serialize todos: {e}")),
        };
        if json.len() > MAX_TODO_JSON_BYTES {
            return (
                false,
                format!("todo list exceeds {MAX_TODO_JSON_BYTES} byte cap"),
            );
        }
        let digest = match self.cas.put_sync(json.as_bytes()) {
            Ok(d) => d,
            Err(e) => return (false, format!("persist todos to CAS: {e}")),
        };
        self.todo_items_json = json;
        self.todo_cas_digest = Some(digest);
        (
            true,
            format!(
                "saved {} todo item(s) (cas={:02x}{:02x}{:02x}{:02x})",
                items.len(),
                digest.0.0[0],
                digest.0.0[1],
                digest.0.0[2],
                digest.0.0[3]
            ),
        )
    }

    fn tool_todo_read(&self) -> (bool, String) {
        let raw = if let Some(digest) = self.todo_cas_digest {
            match self
                .cas
                .read_span_sync(digest, 0, MAX_TODO_JSON_BYTES as u32)
            {
                Ok(bytes) => {
                    String::from_utf8(bytes).unwrap_or_else(|_| self.todo_items_json.clone())
                }
                Err(_) => self.todo_items_json.clone(),
            }
        } else {
            self.todo_items_json.clone()
        };
        let (redacted, _) = cached_secret_matcher().redact(&raw);
        (true, redacted)
    }

    fn tool_ask_question(&self, args: &serde_json::Value) -> (bool, String) {
        let Some(prompt) = args.get("question").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'question'".to_owned(),
            );
        };
        let options = args
            .get("options")
            .map(redact_json_value)
            .unwrap_or_else(|| serde_json::json!([]));
        let (safe_q, _) = cached_secret_matcher().redact(prompt);
        let payload = serde_json::json!({
            "kind": "elicitation_required",
            "question": safe_q,
            "options": options,
        });
        (true, payload.to_string())
    }

    fn tool_skill_search(&self, args: &serde_json::Value) -> (bool, String) {
        let query = args
            .get("query")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut hits = Vec::new();
        for (parent_seg, child_seg) in [(".agents", "skills"), (".srx", "skills")] {
            let parent_dir = self.root.join(parent_seg);
            let Ok(parent_meta) = std::fs::symlink_metadata(&parent_dir) else {
                continue;
            };
            if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
                continue;
            }
            let dir = parent_dir.join(child_seg);
            let Ok(dir_meta) = std::fs::symlink_metadata(&dir) else {
                continue;
            };
            if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                if hits.len() >= 16 {
                    break;
                }
                let entry_path = entry.path();
                let Ok(entry_meta) = std::fs::symlink_metadata(&entry_path) else {
                    continue;
                };
                if entry_meta.file_type().is_symlink() || !entry_meta.file_type().is_dir() {
                    continue;
                }
                let skill_md = entry_path.join("SKILL.md");
                if let Ok(meta) = std::fs::symlink_metadata(&skill_md)
                    && !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                    && let Ok(bytes) = read_regular_file_bounded(&skill_md, 16 * 1024, "SKILL.md")
                {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let body = String::from_utf8_lossy(&bytes);
                    if query.is_empty()
                        || name.to_ascii_lowercase().contains(&query)
                        || body.to_ascii_lowercase().contains(&query)
                    {
                        let preview: String = body.chars().take(240).collect();
                        let (safe, _) = cached_secret_matcher().redact(&preview);
                        hits.push(format!("{parent_seg}/{child_seg}/{name}/SKILL.md: {safe}"));
                    }
                }
            }
        }
        (true, hits.join("\n"))
    }

    fn tool_webfetch(&self, args: &serde_json::Value) -> (bool, String) {
        if self.egress_tier == EgressTier::AirgapLocal {
            return (
                false,
                "webfetch denied in AirgapLocal egress tier".to_owned(),
            );
        }
        let Some(url) = args.get("url").and_then(serde_json::Value::as_str) else {
            return (false, "missing required string argument 'url'".to_owned());
        };
        if let Err(msg) = validate_webfetch_url(url) {
            return (false, msg.to_owned());
        }
        (
            false,
            "webfetch requires an active srx-proxy egress listener".to_owned(),
        )
    }

    fn tool_websearch(&self, args: &serde_json::Value) -> (bool, String) {
        if self.egress_tier == EgressTier::AirgapLocal {
            return (
                false,
                "websearch denied in AirgapLocal egress tier".to_owned(),
            );
        }
        if args
            .get("query")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|q| q.trim().is_empty())
        {
            return (false, "missing required string argument 'query'".to_owned());
        }
        (
            false,
            "websearch requires an active srx-proxy egress listener".to_owned(),
        )
    }

    fn tool_subagent(&mut self, name: &str, args: &serde_json::Value) -> (bool, String) {
        if matches!(name, "subagent_list" | "list_subagents") {
            let payload = serde_json::json!({
                "delegations": self.subagent_delegations,
                "active_subagents": self.subagent_delegations.len(),
                "max_active_subagents": MAX_ACTIVE_SUBAGENTS,
            });
            return (true, payload.to_string());
        }
        let Some(task) = args
            .get("prompt")
            .or_else(|| args.get("id"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return (
                false,
                "missing required string argument 'prompt' or 'id'".to_owned(),
            );
        };
        if self.subagent_delegations.len() >= MAX_ACTIVE_SUBAGENTS {
            return (
                false,
                format!("max_active_subagents limit ({MAX_ACTIVE_SUBAGENTS}) reached"),
            );
        }
        let (safe, _) = cached_secret_matcher().redact(task);
        let delegation_id = format!("sub-{}", self.next_subagent_seq);
        self.next_subagent_seq = self.next_subagent_seq.saturating_add(1);
        self.subagent_delegations.push(SubagentDelegation {
            id: delegation_id.clone(),
            tool: name.to_owned(),
            target: safe.clone(),
            status: "delegated_to_orchestrator",
        });
        let payload = serde_json::json!({
            "tool": name,
            "delegation_id": delegation_id,
            "target": safe,
            "status": "delegated_to_orchestrator",
            "active_subagents": self.subagent_delegations.len(),
            "max_active_subagents": MAX_ACTIVE_SUBAGENTS,
        });
        (true, payload.to_string())
    }

    fn tool_read_file(&self, args: &serde_json::Value) -> (bool, String) {
        let Some(rel) = args.get("path").and_then(serde_json::Value::as_str) else {
            return (false, "missing required string argument 'path'".to_owned());
        };
        let start = args
            .get("start_line")
            .and_then(serde_json::Value::as_u64)
            .map(|n| n.max(1) as usize);
        let end = args
            .get("end_line")
            .and_then(serde_json::Value::as_u64)
            .map(|n| n as usize);
        let root = match self.confined_root() {
            Ok(r) => r,
            Err(e) => return (false, e),
        };
        let ro = match read_file_ro(&root, rel, start, end, MAX_READ_BYTES as u64) {
            Ok(out) => out,
            Err(e) => return (false, Self::format_ro_err(e)),
        };
        let mut out = String::new();
        for (idx, line) in ro.content.lines().enumerate() {
            let line_no = ro.start_line.saturating_add(idx);
            let (_hash, tag) = compute_line_anchor(line);
            let tag_str = std::str::from_utf8(&tag).unwrap_or("000");
            out.push_str(&format!("{line_no}:{tag_str}| {line}\n"));
        }
        let (redacted, _) = cached_secret_matcher().redact(&out);
        (true, redacted)
    }

    fn tool_list_dir(&self, args: &serde_json::Value) -> (bool, String) {
        let rel = args.get("path").and_then(serde_json::Value::as_str);
        let root = match self.confined_root() {
            Ok(r) => r,
            Err(e) => return (false, e),
        };
        let names = match list_dir_ro(&root, rel, MAX_LIST_ENTRIES) {
            Ok(n) => n,
            Err(e) => return (false, Self::format_ro_err(e)),
        };
        let (redacted, _) = cached_secret_matcher().redact(&names.join("\n"));
        (true, redacted)
    }

    fn tool_grep_files(&self, args: &serde_json::Value) -> (bool, String) {
        let Some(pattern) = args.get("pattern").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'pattern'".to_owned(),
            );
        };
        let rel = args.get("path").and_then(serde_json::Value::as_str);
        let limit = args
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(MAX_GREP_MATCHES);
        let root = match self.confined_root() {
            Ok(r) => r,
            Err(e) => return (false, e),
        };
        let matches = match grep_search_ro(&root, pattern, rel, limit, MAX_READ_BYTES as u64) {
            Ok(m) => m,
            Err(e) => return (false, Self::format_ro_err(e)),
        };
        let formatted: Vec<String> = matches
            .into_iter()
            .map(|m| format!("{}:{}: {}", m.rel_path, m.line_no, m.line))
            .collect();
        let (redacted, _) = cached_secret_matcher().redact(&formatted.join("\n"));
        (true, redacted)
    }

    fn tool_edit_file(&mut self, turn: u64, args: &serde_json::Value) -> (bool, String) {
        let Some(rel) = args.get("path").and_then(serde_json::Value::as_str) else {
            return (false, "missing required string argument 'path'".to_owned());
        };
        let Some(line) = args
            .get("line")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
        else {
            return (false, "missing required integer argument 'line'".to_owned());
        };
        let Some(anchor_str) = args.get("anchor").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'anchor'".to_owned(),
            );
        };
        let Some(replacement) = args.get("replacement").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'replacement'".to_owned(),
            );
        };
        if anchor_str.len() != 3 || !anchor_str.is_ascii() {
            return (
                false,
                "anchor must be exactly 3 ASCII characters".to_owned(),
            );
        }
        let (path, rel_norm) = match self.confine_path_with_rel(rel, true, true) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if is_protected_path(&rel_norm) {
            return (false, format!("protected path write denied: {rel_norm}"));
        }
        let bytes = match read_regular_file_bounded(&path, MAX_READ_BYTES, rel) {
            Ok(b) => b,
            Err(e) => return (false, e),
        };
        let raw = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return (false, format!("file is not valid UTF-8: {rel}")),
        };
        let prior = self
            .stale_retries_by_file
            .get(&rel_norm)
            .copied()
            .unwrap_or(0);
        let lines: Vec<&str> = raw.lines().collect();
        let Some(target_line) = line.checked_sub(1).and_then(|i| lines.get(i as usize)) else {
            let next_retries = prior.saturating_add(1);
            self.stale_retries_by_file.insert(rel_norm, next_retries);
            if next_retries >= 2 {
                return (
                    false,
                    format!("line {line} out of range in {rel}; fallback=apply_patch"),
                );
            }
            return (false, format!("line {line} out of range in {rel}"));
        };
        let (actual_hash, actual_tag) = compute_line_anchor(target_line);
        let expected_hash =
            if let Some(hash_hex) = args.get("hash_hex").and_then(serde_json::Value::as_str) {
                match decode_hex(hash_hex, 8) {
                    Some(raw_h) => {
                        let mut h = [0u8; 8];
                        h.copy_from_slice(&raw_h);
                        h
                    }
                    None => {
                        return (
                            false,
                            "hash_hex must be 16 hexadecimal characters".to_owned(),
                        );
                    }
                }
            } else {
                actual_hash
            };
        let mut supplied_tag = [0u8; 3];
        supplied_tag.copy_from_slice(anchor_str.as_bytes());
        let edit = HashAnchoredEdit {
            file_id: rel_norm.clone(),
            start_line: line,
            end_line: line,
            expected_line_hash: expected_hash,
            expected_tag: supplied_tag,
            replacement: replacement.to_owned(),
        };
        let outcome = match apply_hash_anchored_edit(&raw, &edit, prior) {
            Ok(o) => o,
            Err((err, mode, anchors)) => {
                self.stale_retries_by_file
                    .insert(rel_norm, prior.saturating_add(1));
                let tag_s = std::str::from_utf8(&actual_tag).unwrap_or("000");
                if mode == EditFallbackMode::ApplyPatch {
                    return (
                        false,
                        format!(
                            "{err}; expected anchor {tag_s}; fallback=apply_patch (fresh_anchors={})",
                            anchors.len()
                        ),
                    );
                }
                return (false, format!("{err}; expected anchor {tag_s}"));
            }
        };
        if outcome.updated_content.len() > MAX_WRITE_BYTES {
            return (
                false,
                format!("updated file exceeds {MAX_WRITE_BYTES} byte limit: {rel}"),
            );
        }
        if let Err(e) = self
            .checkpoints
            .record(&self.cas, turn, &rel_norm, raw.as_bytes())
        {
            return (false, format!("checkpoint failed for {rel}: {e}"));
        }
        let (recheck_path, _) = match self.confine_path_with_rel(rel, true, true) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if recheck_path != path {
            return (false, format!("path changed during edit: {rel}"));
        }
        if let Err(e) = atomic_write_file(&path, outcome.updated_content.as_bytes(), false) {
            return (false, format!("write failed for {rel}: {e}"));
        }
        self.checkpoint_count = self.checkpoint_count.saturating_add(1);
        self.stale_retries_by_file.remove(&rel_norm);
        self.last_mutation_digests = Some((
            rel_norm,
            sha256_blob(raw.as_bytes()),
            sha256_blob(outcome.updated_content.as_bytes()),
        ));
        (true, format!("edited {rel} line {line}"))
    }

    fn tool_write_file(&mut self, turn: u64, args: &serde_json::Value) -> (bool, String) {
        let Some(rel) = args.get("path").and_then(serde_json::Value::as_str) else {
            return (false, "missing required string argument 'path'".to_owned());
        };
        let Some(content) = args.get("content").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'content'".to_owned(),
            );
        };
        if content.len() > MAX_WRITE_BYTES {
            return (
                false,
                format!("content exceeds {MAX_WRITE_BYTES} byte limit: {rel}"),
            );
        }
        let (path, rel_norm) = match self.confine_path_with_rel(rel, true, false) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if is_protected_path(&rel_norm) {
            return (false, format!("protected path write denied: {rel_norm}"));
        }
        let mut had_pre_image = false;
        let pre_bytes = match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return (false, format!("write target is not a regular file: {rel}"));
                }
                let prev = match read_regular_file_bounded(&path, MAX_WRITE_BYTES, rel) {
                    Ok(b) => b,
                    Err(e) => return (false, e),
                };
                if let Err(e) = self.checkpoints.record(&self.cas, turn, &rel_norm, &prev) {
                    return (false, format!("checkpoint failed for {rel}: {e}"));
                }
                had_pre_image = true;
                prev
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(e) => return (false, format!("cannot inspect {rel}: {e}")),
        };
        if let Some(parent) = path.parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            return (false, format!("mkdir failed for {rel}: {e}"));
        }
        let (recheck_path, _) = match self.confine_path_with_rel(rel, true, false) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if recheck_path != path {
            return (false, format!("path changed during write: {rel}"));
        }
        if let Err(e) = atomic_write_file(&path, content.as_bytes(), false) {
            return (false, format!("write failed for {rel}: {e}"));
        }
        if had_pre_image {
            self.checkpoint_count = self.checkpoint_count.saturating_add(1);
        }
        self.stale_retries_by_file.remove(&rel_norm);
        self.last_mutation_digests = Some((
            rel_norm,
            sha256_blob(&pre_bytes),
            sha256_blob(content.as_bytes()),
        ));
        (true, format!("wrote {} bytes to {rel}", content.len()))
    }

    fn tool_apply_patch(&mut self, turn: u64, args: &serde_json::Value) -> (bool, String) {
        // Support multi-file / multi-hunk patches via `hunks: [{path, old_text, new_text}, ...]`.
        if let Some(hunks) = args.get("hunks").and_then(serde_json::Value::as_array) {
            if hunks.is_empty() || hunks.len() > 64 {
                return (false, "hunks must contain 1..=64 entries".to_owned());
            }
            let mut applied = 0usize;
            for hunk in hunks {
                let (ok, msg) = self.apply_single_patch_hunk(turn, hunk);
                if !ok {
                    return (
                        false,
                        format!("multi-hunk patch halted after {applied}: {msg}"),
                    );
                }
                applied += 1;
            }
            return (true, format!("applied {applied} patch hunk(s)"));
        }
        self.apply_single_patch_hunk(turn, args)
    }

    fn apply_single_patch_hunk(&mut self, turn: u64, args: &serde_json::Value) -> (bool, String) {
        let Some(rel) = args.get("path").and_then(serde_json::Value::as_str) else {
            return (false, "missing required string argument 'path'".to_owned());
        };
        let Some(old_text) = args.get("old_text").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'old_text'".to_owned(),
            );
        };
        let Some(new_text) = args.get("new_text").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'new_text'".to_owned(),
            );
        };
        if old_text.is_empty() {
            return (false, "old_text cannot be empty".to_owned());
        }
        let (path, rel_norm) = match self.confine_path_with_rel(rel, true, true) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if is_protected_path(&rel_norm) {
            return (false, format!("protected path write denied: {rel_norm}"));
        }
        let bytes = match read_regular_file_bounded(&path, MAX_READ_BYTES, rel) {
            Ok(b) => b,
            Err(e) => return (false, e),
        };
        let raw = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return (false, format!("file is not valid UTF-8: {rel}")),
        };
        let matches = count_overlapping_matches(&raw, old_text);
        if matches == 0 {
            return (false, format!("patch target not found in {rel}"));
        }
        if matches > 1 {
            return (
                false,
                format!("patch target matched {matches} times in {rel}"),
            );
        }
        let updated = raw.replacen(old_text, new_text, 1);
        if updated.len() > MAX_WRITE_BYTES {
            return (
                false,
                format!("patched file exceeds {MAX_WRITE_BYTES} byte limit: {rel}"),
            );
        }
        if let Err(e) = self
            .checkpoints
            .record(&self.cas, turn, &rel_norm, raw.as_bytes())
        {
            return (false, format!("checkpoint failed for {rel}: {e}"));
        }
        let (recheck_path, _) = match self.confine_path_with_rel(rel, true, true) {
            Ok(p) => p,
            Err(e) => return (false, e),
        };
        if recheck_path != path {
            return (false, format!("path changed during patch: {rel}"));
        }
        if let Err(e) = atomic_write_file(&path, updated.as_bytes(), false) {
            return (false, format!("write failed for {rel}: {e}"));
        }
        self.checkpoint_count = self.checkpoint_count.saturating_add(1);
        self.stale_retries_by_file.remove(&rel_norm);
        self.last_mutation_digests = Some((
            rel_norm,
            sha256_blob(raw.as_bytes()),
            sha256_blob(updated.as_bytes()),
        ));
        (true, format!("patched {rel}"))
    }

    fn tool_read_cas_span(&self, args: &serde_json::Value) -> (bool, String) {
        let Some(hex) = args.get("digest_hex").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'digest_hex'".to_owned(),
            );
        };
        let Some(raw) = decode_hex(hex, 32) else {
            return (
                false,
                "digest_hex must be 64 hexadecimal characters".to_owned(),
            );
        };
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw);
        let offset = args
            .get("offset")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let len = args
            .get("len")
            .and_then(serde_json::Value::as_u64)
            .map(|n| n.min(MAX_READ_BYTES as u64) as u32)
            .unwrap_or(MAX_READ_BYTES as u32);
        match self
            .cas
            .read_span_sync(BlobDigest(ContentDigest(digest)), offset, len)
        {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let (redacted, _) = cached_secret_matcher().redact(&text);
                (true, redacted)
            }
            Err(e) => (false, e.to_string()),
        }
    }

    fn tool_run_command(&self, args: &serde_json::Value) -> (bool, String) {
        let Some(program) = args.get("program").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'program'".to_owned(),
            );
        };
        if program.trim().is_empty()
            || program.contains('\0')
            || program.contains('\r')
            || program.contains('\n')
        {
            return (false, "invalid command program".to_owned());
        }
        let lower_prog = program.to_ascii_lowercase();
        if [".bat", ".cmd", ".ps1", ".vbs", ".com"]
            .iter()
            .any(|ext| lower_prog.ends_with(ext))
        {
            return (false, "script interpreter execution denied".to_owned());
        }
        let cmd_args: Vec<String> = match args.get("args") {
            None => Vec::new(),
            Some(serde_json::Value::Array(arr)) => {
                if arr.len() > MAX_CMD_ARGS {
                    return (
                        false,
                        format!("command argument count exceeds {MAX_CMD_ARGS}"),
                    );
                }
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return (false, "command arguments must be strings".to_owned());
                    };
                    if s.len() > MAX_CMD_ARG_BYTES {
                        return (
                            false,
                            format!("command argument exceeds {MAX_CMD_ARG_BYTES} bytes"),
                        );
                    }
                    if s.contains('\0') || s.contains('\r') || s.contains('\n') {
                        return (
                            false,
                            "command argument contains control character".to_owned(),
                        );
                    }
                    out.push(s.to_owned());
                }
                out
            }
            Some(_) => {
                return (
                    false,
                    "command 'args' must be an array of strings".to_owned(),
                );
            }
        };
        let Some(runner) = &self.command_runner else {
            return (
                false,
                "command execution denied: no sandboxed command runner attached".to_owned(),
            );
        };
        match runner.run(
            program,
            &cmd_args,
            &self.root,
            self.sandbox_tier,
            self.egress_tier,
            MAX_CMD_OUTPUT_BYTES,
            DEFAULT_CMD_TIMEOUT,
        ) {
            Ok(mut text) => {
                if text.len() > MAX_CMD_OUTPUT_BYTES {
                    let mut end = MAX_CMD_OUTPUT_BYTES;
                    while !text.is_char_boundary(end) {
                        end = end.saturating_sub(1);
                    }
                    text.truncate(end);
                }
                let (redacted, _) = cached_secret_matcher().redact(&text);
                (true, redacted)
            }
            Err(err) => {
                let (redacted, _) = cached_secret_matcher().redact(&err);
                (false, redacted)
            }
        }
    }
}

fn builtin_dts_stubs(mode: AgentMode, egress: EgressTier, query_lower: &str) -> Vec<String> {
    let readonly_mode = matches!(mode, AgentMode::Plan | AgentMode::Explore);
    let catalog: &[(&str, &str, bool, bool)] = &[
        (
            "read_file",
            "declare function read_file(args: { path: string; start_line?: number; end_line?: number }): string; // [read-only]",
            true,
            false,
        ),
        (
            "list_dir",
            "declare function list_dir(args: { path?: string }): string; // [read-only]",
            true,
            false,
        ),
        (
            "glob_files",
            "declare function glob_files(args: { pattern: string; limit?: number }): string; // [read-only]",
            true,
            false,
        ),
        (
            "grep_search",
            "declare function grep_search(args: { pattern: string; path?: string; limit?: number }): string; // [read-only]",
            true,
            false,
        ),
        (
            "read_cas_span",
            "declare function read_cas_span(args: { digest_hex?: string; slot_id?: number; offset?: number; len?: number }): string; // [read-only]",
            true,
            false,
        ),
        (
            "todo_read",
            "declare function todo_read(args: {}): string; // [read-only]",
            true,
            false,
        ),
        (
            "skill_search",
            "declare function skill_search(args: { query?: string }): string; // [read-only]",
            true,
            false,
        ),
        (
            "execute_code",
            "declare function execute_code(args: { source: string; source_format?: \"ptc-js/v1\" | \"codemode-plan/v1\" }): ToolOutputEnvelope; // [read-only]",
            true,
            false,
        ),
        (
            "write_file",
            "declare function write_file(args: { path: string; content: string }): string; // [mutating]",
            false,
            false,
        ),
        (
            "edit_file",
            "declare function edit_file(args: { path: string; line: number; anchor: string; replacement: string }): string; // [mutating]",
            false,
            false,
        ),
        (
            "webfetch",
            "declare function webfetch(args: { url: string }): string; // [mutating]",
            false,
            true,
        ),
        (
            "websearch",
            "declare function websearch(args: { query: string }): string; // [mutating]",
            false,
            true,
        ),
    ];
    catalog
        .iter()
        .filter(|(name, sig, is_ro, needs_egress)| {
            if readonly_mode && !*is_ro {
                return false;
            }
            if *needs_egress && egress == EgressTier::AirgapLocal {
                return false;
            }
            query_lower.is_empty()
                || name.contains(query_lower)
                || sig.to_ascii_lowercase().contains(query_lower)
        })
        .map(|(_, sig, _, _)| (*sig).to_owned())
        .collect()
}

use srx_proto::is_invisible_or_control as is_unsafe_exec_char;

fn drain_pipe_capped<R: std::io::Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

/// Direct-exec sandboxed [`CommandRunner`] (zero `sh -c` / `cmd.exe /c`, rejects `.bat`/`.cmd`/`.ps1`).
pub struct OsCommandRunner;

impl CommandRunner for OsCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        cwd: &Path,
        _sandbox_tier: SandboxTier,
        _egress_tier: EgressTier,
        max_output_bytes: usize,
        timeout: std::time::Duration,
    ) -> Result<String, String> {
        if program.trim().is_empty() || program.chars().any(is_unsafe_exec_char) {
            return Err("invalid command program (empty, control, NUL, or BiDi char)".to_owned());
        }
        if args.iter().any(|a| a.contains('\0')) {
            return Err("command argument contains NUL byte".to_owned());
        }
        if timeout.is_zero() {
            return Err("command timeout must be non-zero".to_owned());
        }
        let lower = program.to_ascii_lowercase();
        if [".bat", ".cmd", ".ps1", ".vbs", ".com"]
            .iter()
            .any(|ext| lower.ends_with(ext))
        {
            return Err("script wrapper execution blocked (CVE-2024-24576)".to_owned());
        }
        let mut child = std::process::Command::new(program)
            .args(args)
            .current_dir(cwd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn '{program}' failed: {e}"))?;
        let cap = max_output_bytes.saturating_add(1);
        let stdout_handle = child
            .stdout
            .take()
            .map(|out| std::thread::spawn(move || drain_pipe_capped(out, cap)));
        let stderr_handle = child
            .stderr
            .take()
            .map(|err| std::thread::spawn(move || drain_pipe_capped(err, cap)));
        let start = std::time::Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(h) = stdout_handle {
                            let _ = h.join();
                        }
                        if let Some(h) = stderr_handle {
                            let _ = h.join();
                        }
                        return Err(format!(
                            "command '{program}' timed out after {} ms",
                            timeout.as_millis()
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(format!("wait '{program}' failed: {e}"));
                }
            }
        };
        let stdout_bytes = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let mut combined = String::new();
        combined.push_str(&String::from_utf8_lossy(&stdout_bytes));
        if !stderr_bytes.is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&String::from_utf8_lossy(&stderr_bytes));
        }
        if combined.len() > max_output_bytes {
            let mut end = max_output_bytes;
            while !combined.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            combined.truncate(end);
        }
        if !status.success() {
            return Err(format!("exit {status}: {combined}"));
        }
        Ok(combined)
    }
}

fn count_overlapping_matches(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        count = count.saturating_add(1);
        let abs = start + pos;
        let next_step = haystack[abs..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        start = abs + next_step;
        if count > 1 {
            return count;
        }
    }
    count
}

fn open_nofollow_regular(path: &Path, limit: u64, label: &str) -> Result<std::fs::File, String> {
    let pre_meta =
        std::fs::symlink_metadata(path).map_err(|e| format!("cannot inspect {label}: {e}"))?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(format!(
            "target must be a regular non-symlink file: {label}"
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("read failed for {label}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect {label}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("target is not a regular file: {label}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(format!("target changed between stat and open: {label}"));
        }
    }
    if meta.len() > limit {
        return Err(format!("file exceeds {limit} byte limit: {label}"));
    }
    Ok(file)
}

fn read_regular_file_bounded(path: &Path, limit: usize, rel: &str) -> Result<Vec<u8>, String> {
    let file = open_nofollow_regular(path, limit as u64, rel)?;
    let mut buf = Vec::new();
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed for {rel}: {e}"))?;
    if buf.len() > limit {
        return Err(format!("file exceeds {limit} byte limit: {rel}"));
    }
    Ok(buf)
}

fn rel_to_posix_parts(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

fn rel_to_posix_string(path: &Path) -> String {
    let parts = rel_to_posix_parts(path);
    if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

fn normalize_rel_label(rel: &str) -> String {
    let slash = rel.replace('\\', "/");
    slash.strip_prefix("./").unwrap_or(&slash).to_owned()
}

/// Extracts tool calls from either a JSON `{"tool_calls":[...]}` envelope or ```` ```srx-tool ```` blocks.
///
/// Enforces [`MAX_TOOL_CALLS_PER_TURN`] and rejects malformed string arguments.
pub fn extract_tool_calls(assistant_text: &str) -> Vec<AgentToolCall> {
    let trimmed = assistant_text.trim();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(mut calls) = parse_tool_call_value(&val)
    {
        calls.truncate(MAX_TOOL_CALLS_PER_TURN);
        return calls;
    }
    let mut out = Vec::new();
    let mut rest = assistant_text;
    let fence = "```srx-tool";
    while out.len() < MAX_TOOL_CALLS_PER_TURN {
        let Some(start) = rest.find(fence) else {
            break;
        };
        let after = &rest[start + fence.len()..];
        // Require whitespace immediately after the fence tag so `srx-tool-example` is ignored.
        let Some(first_byte) = after.as_bytes().first() else {
            break;
        };
        if !matches!(first_byte, b'\n' | b'\r' | b' ' | b'\t') {
            rest = after;
            continue;
        }
        let Some(end) = after.find("```") else {
            break;
        };
        let block = after[..end].trim();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(block)
            && let Some(mut parsed) = parse_tool_call_value(&val)
        {
            out.append(&mut parsed);
        }
        rest = &after[end + 3..];
    }
    out.truncate(MAX_TOOL_CALLS_PER_TURN);
    out
}

fn parse_tool_call_value(val: &serde_json::Value) -> Option<Vec<AgentToolCall>> {
    if let Some(arr) = val.get("tool_calls").and_then(serde_json::Value::as_array) {
        let mut calls = Vec::new();
        for (idx, item) in arr.iter().take(MAX_TOOL_CALLS_PER_TURN).enumerate() {
            if let Some(call) = parse_one_call(item, idx) {
                calls.push(call);
            }
        }
        if !calls.is_empty() {
            return Some(calls);
        }
    }
    if let Some(arr) = val.as_array() {
        let mut calls = Vec::new();
        for (idx, item) in arr.iter().take(MAX_TOOL_CALLS_PER_TURN).enumerate() {
            if let Some(call) = parse_one_call(item, idx) {
                calls.push(call);
            }
        }
        if !calls.is_empty() {
            return Some(calls);
        }
    }
    parse_one_call(val, 0).map(|c| vec![c])
}

fn parse_one_call(item: &serde_json::Value, idx: usize) -> Option<AgentToolCall> {
    if let Some(func) = item.get("function") {
        let name = func.get("name").and_then(serde_json::Value::as_str)?;
        let id = item
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("call-{idx}"));
        let arguments = match func.get("arguments") {
            Some(serde_json::Value::String(s)) => serde_json::from_str(s).ok()?,
            Some(v) => v.clone(),
            None => serde_json::json!({}),
        };
        return Some(AgentToolCall {
            id,
            name: name.to_owned(),
            arguments,
        });
    }
    let name = item.get("name").and_then(serde_json::Value::as_str)?;
    let id = item
        .get("id")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("call-{idx}"));
    let arguments = match item.get("arguments") {
        Some(serde_json::Value::String(s)) => serde_json::from_str(s).ok()?,
        Some(v) => v.clone(),
        None => serde_json::json!({}),
    };
    Some(AgentToolCall {
        id,
        name: name.to_owned(),
        arguments,
    })
}

fn redact_tool_call(call: &AgentToolCall) -> AgentToolCall {
    let matcher = cached_secret_matcher();
    AgentToolCall {
        id: matcher.redact(&call.id).0,
        name: matcher.redact(&call.name).0,
        arguments: redact_json_value(&call.arguments),
    }
}

enum TurnExecution {
    Finished {
        text: String,
        tool_calls_executed: u32,
        spent_usd_micros: u64,
    },
    Continue {
        tool_calls_executed: u32,
        made_progress: bool,
        denied: Option<(String, String)>,
        spent_usd_micros: u64,
    },
    Halted {
        reason: GoalHaltReason,
        tool_calls_executed: u32,
        spent_usd_micros: u64,
    },
}

/// Multi-turn agent runner that streams responses and uses Cedar policy, CAS undo, and runtime guards.
pub struct AgentLoopRunner<T: LlmTransport> {
    transport: T,
    config: AgentLoopConfig,
    policy: CedarPolicyEngine,
    tools: BuiltinWorkspaceTools,
    journal: ToolExecJournal,
    thrash: LoopThrashGuard,
    inbox: SessionInbox,
    steer_handle: SteerHandle,
    assembler: PromptAssembler,
    transcript: Vec<TranscriptEntry>,
    pinned_invariants: Vec<String>,
    open_task_ids: Vec<String>,
    taint: TaintTracker,
    lane_c_digests: BTreeSet<BlobDigest>,
    goal_guard: GoalLoopGuard,
    goal_resumed_from_snapshot: bool,
    goal_seen_outputs: BTreeSet<BlobDigest>,
    compaction: CompactionGuard,
    pre_compress_hook: Arc<dyn PreCompressHook>,
    compaction_llm_summary: bool,
    file_content_history: BTreeMap<String, Vec<BlobDigest>>,
    mode_audit_log: Vec<ModeTransitionRecord>,
    audit_ledger: Option<Arc<dyn AuditLedger>>,
    breaker: Option<(Arc<dyn BreakerLedger>, CampaignId, TaskId)>,
    mcp_bridge: Option<Arc<dyn McpBridge>>,
    mcp_scope: McpScopePolicy,
    ptc_dispatcher: Option<Arc<dyn PtcDispatcher>>,
    ptc_config: PtcConfig,
    ptc_local_grammar: Option<String>,
    next_ptc_exec_id: AtomicU64,
    spent_usd_micros: u64,
    run_counter: u64,
    goal_round: u32,
    next_audit_seq: u64,
    btw_seq: AtomicU64,
    explicit_verifying_key: bool,
    hard_abort: HardAbortController,
}

impl<T: LlmTransport> AgentLoopRunner<T> {
    /// Creates a new runner for `config.workspace_root` with an ephemeral non-static receipt key.
    ///
    /// Callers that verify signed receipts must call [`Self::with_verifying_key`].
    pub fn new(transport: T, config: AgentLoopConfig) -> Result<Self, AgentError> {
        let tools = BuiltinWorkspaceTools::new(&config.workspace_root)?
            .with_tiers(config.sandbox, config.egress);
        let ephemeral_key = derive_ephemeral_verifying_key();
        let policy =
            CedarPolicyEngine::new(ephemeral_key).map_err(|e| AgentError::PolicyDenied {
                reason: e.to_string(),
            })?;
        let session_id = config.session_id;
        let agent_mode_str = format!("{:?}", config.agent_mode).to_ascii_lowercase();
        Ok(Self {
            transport,
            config,
            policy,
            tools,
            journal: ToolExecJournal::new(),
            thrash: LoopThrashGuard::new(),
            inbox: SessionInbox::new(),
            steer_handle: SteerHandle::default(),
            assembler: PromptAssembler::new(),
            transcript: Vec::new(),
            pinned_invariants: Vec::new(),
            open_task_ids: Vec::new(),
            taint: TaintTracker::new(),
            lane_c_digests: BTreeSet::new(),
            goal_guard: GoalLoopGuard::default(),
            goal_resumed_from_snapshot: false,
            goal_seen_outputs: BTreeSet::new(),
            compaction: CompactionGuard::for_window(200_000, 10_000),
            pre_compress_hook: Arc::new(DefaultPreCompressHook),
            compaction_llm_summary: false,
            file_content_history: BTreeMap::new(),
            mode_audit_log: Vec::new(),
            audit_ledger: None,
            breaker: None,
            mcp_bridge: None,
            mcp_scope: McpScopePolicy {
                session_id,
                mode: agent_mode_str,
                allowed_servers: Vec::new(),
                config_layer: srx_proto::ConfigLayer::BuiltIn,
                plan_readonly_allowlist: Vec::new(),
            },
            ptc_dispatcher: None,
            ptc_config: PtcConfig::default(),
            ptc_local_grammar: None,
            next_ptc_exec_id: AtomicU64::new(1),
            spent_usd_micros: 0,
            run_counter: 0,
            goal_round: 0,
            next_audit_seq: 1,
            btw_seq: AtomicU64::new(0),
            explicit_verifying_key: false,
            hard_abort: HardAbortController::new(),
        })
    }

    /// Replaces the Cedar receipt key and rejects an all-zero key.
    pub fn with_verifying_key(mut self, key: [u8; 32]) -> Result<Self, AgentError> {
        if key == [0u8; 32] {
            return Err(AgentError::PolicyDenied {
                reason: "verification key must not be all zeros".to_owned(),
            });
        }
        self.policy = CedarPolicyEngine::new(key).map_err(|e| AgentError::PolicyDenied {
            reason: e.to_string(),
        })?;
        self.explicit_verifying_key = true;
        Ok(self)
    }

    /// Returns `true` when the caller supplied an explicit receipt verifying key.
    pub fn has_explicit_verifying_key(&self) -> bool {
        self.explicit_verifying_key
    }

    /// Returns mutable access to the runner's [`HardAbortController`].
    pub fn hard_abort_controller(&mut self) -> &mut HardAbortController {
        &mut self.hard_abort
    }

    /// Evaluates a loop step using the zero-network [`DeterministicDecisionModel`].
    pub fn evaluate_decision(&self, ctx: &DecisionContext) -> DecisionReceipt {
        DeterministicDecisionModel.decide(ctx)
    }

    /// Configures the compaction window and safety margin (`V-AGT-15`).
    pub fn with_compaction_window(
        mut self,
        provider_context_limit: u32,
        safety_margin_tokens: u32,
    ) -> Self {
        self.compaction = CompactionGuard::for_window(provider_context_limit, safety_margin_tokens);
        self
    }

    /// Configures the deterministic pre-compaction lifecycle hook (`U-06`).
    pub fn with_pre_compress_hook(mut self, hook: Arc<dyn PreCompressHook>) -> Self {
        self.pre_compress_hook = hook;
        self
    }

    /// Enables transient LLM summarization during compaction with `CacheRetention::None`.
    pub fn with_compaction_llm_summary(mut self, enabled: bool) -> Self {
        self.compaction_llm_summary = enabled;
        self
    }

    /// Sets pinned Zone 1 invariants recorded by `PreCompressHook`.
    pub fn with_pinned_invariants(mut self, invariants: Vec<String>) -> Self {
        self.pinned_invariants = invariants;
        self
    }

    /// Sets open task IDs recorded by `PreCompressHook`.
    pub fn with_open_task_ids(mut self, task_ids: Vec<String>) -> Self {
        self.open_task_ids = task_ids;
        self
    }

    /// Attaches an audit ledger for mode transitions and `/goal` halt records.
    pub fn with_audit_ledger(mut self, ledger: Arc<dyn AuditLedger>) -> Self {
        self.audit_ledger = Some(ledger);
        self
    }

    /// Attaches an [`McpBridge`] and session [`McpScopePolicy`] for `search_tools` discovery.
    pub fn with_mcp_bridge(mut self, bridge: Arc<dyn McpBridge>, scope: McpScopePolicy) -> Self {
        self.mcp_bridge = Some(bridge);
        self.mcp_scope = scope;
        self
    }

    /// Attaches a [`PtcDispatcher`] for `execute_code` runs routed through `srxd`.
    pub fn with_ptc_dispatcher(mut self, dispatcher: Arc<dyn PtcDispatcher>) -> Self {
        self.ptc_dispatcher = Some(dispatcher);
        self
    }

    /// Configures the tighten-only [`PtcConfig`] kill-switch and clamped script limits.
    pub fn with_ptc_config(mut self, cfg: PtcConfig) -> Self {
        self.ptc_config = cfg;
        self
    }

    /// Attaches an optional syntax-only `ptc-js/v1` Lark grammar for local `srx-llm` decoding.
    pub fn with_ptc_local_grammar(mut self, grammar_lark: Option<String>) -> Self {
        self.ptc_local_grammar = grammar_lark;
        self
    }

    /// Returns the local `ptc-js/v1` grammar constraint only when PTC is enabled and active.
    #[must_use]
    pub fn ptc_grammar_for_local_llm(&self) -> GrammarConstraint {
        if !self.ptc_config.enabled || self.thrash.ptc_fallback_active() {
            return GrammarConstraint::None;
        }
        crate::codemode::ptc_local_grammar_constraint(self.ptc_local_grammar.as_deref())
    }

    /// Resumes a suspended `v0.2.0` PTC checkpoint via `CMD_PTC_RESUME` (`0x0331`).
    pub async fn resume_ptc_checkpoint(
        &mut self,
        req: srx_proto::ptc::PtcResumeReq,
    ) -> Result<crate::codemode::ToolOutputEnvelope, AgentError> {
        if !self.ptc_config.enabled {
            return Err(AgentError::PolicyDenied {
                reason: "CMD_PTC_RESUME disabled by ptc.enabled=false".to_owned(),
            });
        }
        let dispatcher =
            self.ptc_dispatcher
                .clone()
                .ok_or_else(|| AgentError::TransportFailed {
                    detail: "CMD_PTC_RESUME unavailable: no srxd PTC dispatcher attached"
                        .to_owned(),
                })?;
        let _ = AgentCodemodeClient::new().encode_resume_req(&req)?;
        let rep = dispatcher.resume_ptc(req).await?;
        let fallback_direct_tools = match &rep.outcome {
            PtcScriptOutcome::Completed { .. } => {
                self.thrash.reset_ptc_syntax_streak();
                false
            }
            PtcScriptOutcome::Failed { diagnostic }
            | PtcScriptOutcome::PolicyBlocked { diagnostic } => {
                self.thrash.record_ptc_syntax_error(diagnostic.code)
            }
            PtcScriptOutcome::BudgetExceeded { .. }
            | PtcScriptOutcome::Cancelled { .. }
            | PtcScriptOutcome::Suspended { .. } => false,
        };
        self.taint.observe(rep.trace.taint_rank_out);
        let max_out = self.ptc_config.limits.max_output_bytes as usize;
        build_ptc_output_envelope(&rep, max_out, &self.tools.cas, fallback_direct_tools)
    }

    /// Attaches a circuit breaker ledger for `/goal` spend and dispatch checks.
    pub fn with_breaker_ledger(
        mut self,
        ledger: Arc<dyn BreakerLedger>,
        campaign_id: CampaignId,
        task_id: TaskId,
    ) -> Self {
        self.breaker = Some((ledger, campaign_id, task_id));
        self
    }

    /// Attaches a sandboxed [`CommandRunner`] to the workspace tools.
    pub fn with_command_runner(mut self, runner: Arc<dyn CommandRunner>) -> Self {
        self.tools = self.tools.with_command_runner(runner);
        self
    }

    /// Returns a read-only view of runner configuration.
    pub fn config(&self) -> &AgentLoopConfig {
        &self.config
    }

    /// Returns a read-only view of workspace tools.
    pub fn tools(&self) -> &BuiltinWorkspaceTools {
        &self.tools
    }

    /// Returns a read-only view of the tool execution journal.
    pub fn journal(&self) -> &ToolExecJournal {
        &self.journal
    }

    /// Returns the active [`AgentMode`].
    pub fn agent_mode(&self) -> AgentMode {
        self.config.agent_mode
    }

    /// Returns `true` unless `mode` is `Build` or `General` (fail-closed default).
    pub fn is_read_only_mode(mode: AgentMode) -> bool {
        !matches!(mode, AgentMode::Build | AgentMode::General)
    }

    /// Returns a thread-safe handle for live `Steer` and `Queue` injection (`V-AGT-07`).
    pub fn steer_handle(&self) -> SteerHandle {
        self.steer_handle.clone()
    }

    /// Pushes a high-priority `Steer` message into the session inbox.
    pub fn push_steer(&mut self, text: impl Into<String>) {
        self.inbox.push(InboxMode::Steer, text);
    }

    /// Pushes a normal-priority `Queue` message into the session inbox.
    pub fn push_queue(&mut self, text: impl Into<String>) {
        self.inbox.push(InboxMode::Queue, text);
    }

    /// Returns the session transcript entries.
    pub fn transcript(&self) -> &[TranscriptEntry] {
        &self.transcript
    }

    /// Returns the current monotonic taint tracker.
    pub fn taint(&self) -> TaintTracker {
        self.taint
    }

    /// Returns the current compaction guard state.
    pub fn compaction_guard(&self) -> CompactionGuard {
        self.compaction
    }

    /// Returns a read-only reference to the `/goal` loop guard.
    pub fn goal_guard(&self) -> &GoalLoopGuard {
        &self.goal_guard
    }

    /// Returns the recorded audit entries for mode transitions.
    pub fn mode_audit_log(&self) -> &[ModeTransitionRecord] {
        &self.mode_audit_log
    }

    /// Latches taint monotonically from `rank`.
    pub fn observe_taint(&mut self, rank: TrustRank) {
        self.taint.observe(rank);
    }

    /// Stores untrusted external bytes in CAS and appends a `LaneC` CAS-stub-only entry (`V-AGT-13`).
    pub fn ingest_untrusted_external(
        &mut self,
        source_label: &str,
        raw_bytes: &[u8],
    ) -> Result<BlobDigest, AgentError> {
        let digest = self.tools.cas.put_sync(raw_bytes)?;
        self.lane_c_digests.insert(digest);
        self.taint.observe(TrustRank::UntrustedExternal);
        let (safe_label, _) = cached_secret_matcher().redact(source_label);
        let short_hex = &digest_hex(&digest.0.0)[..16];
        self.transcript.push(TranscriptEntry {
            role: "user".to_owned(),
            content: format!(
                "{LANE_C_STUB_PREFIX}source={safe_label} cas={short_hex} bytes={}]",
                raw_bytes.len()
            ),
            pinned_zone0: false,
            taint_lane: TaintLane::LaneC,
            trust_rank: TrustRank::UntrustedExternal,
            cas_digest: Some(digest),
        });
        Ok(digest)
    }

    fn make_lane_c_stub_entry(
        &mut self,
        role: &str,
        raw_content: &str,
    ) -> Result<TranscriptEntry, AgentError> {
        let digest = self.tools.cas.put_sync(raw_content.as_bytes())?;
        self.lane_c_digests.insert(digest);
        let short_hex = &digest_hex(&digest.0.0)[..16];
        Ok(TranscriptEntry {
            role: role.to_owned(),
            content: format!(
                "{LANE_C_STUB_PREFIX}cas={short_hex} bytes={}]",
                raw_content.len()
            ),
            pinned_zone0: false,
            taint_lane: TaintLane::LaneC,
            trust_rank: TrustRank::UntrustedExternal,
            cas_digest: Some(digest),
        })
    }

    fn alloc_audit_seq(&mut self) -> u64 {
        let seq = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        seq
    }

    /// Changes [`AgentMode`] with authority checks, secret redaction, and an audit record (`FF-019`).
    pub fn set_agent_mode(
        &mut self,
        to_mode: AgentMode,
        authority: ModeTransitionAuthority,
        actor: impl Into<String>,
        reason: impl Into<String>,
        now_ns: i64,
    ) -> Result<ModeTransitionRecord, AgentError> {
        let actor_raw = actor.into();
        if actor_raw.trim().is_empty() {
            return Err(AgentError::PolicyDenied {
                reason: "mode transition requires non-empty actor".to_owned(),
            });
        }
        let from_mode = self.config.agent_mode;
        let widening = Self::is_read_only_mode(from_mode) && !Self::is_read_only_mode(to_mode);
        let switching_write_mode = !Self::is_read_only_mode(from_mode)
            && !Self::is_read_only_mode(to_mode)
            && from_mode != to_mode;
        if authority == ModeTransitionAuthority::Agent && (widening || switching_write_mode) {
            return Err(AgentError::PolicyDenied {
                reason: "agent cannot widen or switch write mode".to_owned(),
            });
        }
        let (actor_clean, _) = cached_secret_matcher().redact(actor_raw.trim());
        let (reason_clean, _) = cached_secret_matcher().redact(reason.into().trim());
        let seq = self.alloc_audit_seq();
        let payload_jcs = to_jcs(&serde_json::json!({
            "seq": seq,
            "session_id": self.config.session_id,
            "from_mode": from_mode,
            "to_mode": to_mode,
            "authority": authority,
            "actor": actor_clean,
            "reason": reason_clean,
            "timestamp_ns": now_ns,
        }))
        .map_err(|e| AgentError::PolicyDenied {
            reason: format!("mode audit jcs failed: {e}"),
        })?;
        let record = ModeTransitionRecord {
            seq,
            session_id: self.config.session_id,
            from_mode,
            to_mode,
            authority,
            actor: actor_clean.clone(),
            reason: reason_clean.clone(),
            timestamp_ns: now_ns,
            payload_jcs: payload_jcs.clone(),
        };
        if let Some(ledger) = &self.audit_ledger {
            let category = if widening {
                AuditCategory::OperatorOverride
            } else {
                AuditCategory::PolicyDecision
            };
            let seed = sha256_blob(payload_jcs.as_bytes()).0.0;
            let entry =
                build_audit_outbox_entry(seq, &seed, category, &actor_clean, &payload_jcs, now_ns)?;
            ledger
                .append_idempotent(&entry)
                .map_err(|e| AgentError::PolicyDenied {
                    reason: format!("audit ledger append failed: {e}"),
                })?;
        }
        self.config.agent_mode = to_mode;
        self.mode_audit_log.push(record.clone());
        Ok(record)
    }

    /// Captures a secret-scrubbed, integrity-checked durable snapshot of this runner.
    pub fn snapshot(&self) -> Result<AgentSessionSnapshot, AgentError> {
        let matcher = cached_secret_matcher();
        let transcript = self
            .transcript
            .iter()
            .map(|e| {
                let (content, _) = matcher.redact(&e.content);
                TranscriptEntry {
                    role: matcher.redact(&e.role).0,
                    content,
                    ..e.clone()
                }
            })
            .collect();
        let mode_audit_log = self
            .mode_audit_log
            .iter()
            .map(|r| {
                let (actor, _) = matcher.redact(&r.actor);
                let (reason, _) = matcher.redact(&r.reason);
                let (payload_jcs, _) = matcher.redact(&r.payload_jcs);
                ModeTransitionRecord {
                    actor,
                    reason,
                    payload_jcs,
                    ..r.clone()
                }
            })
            .collect();
        let tool_journal = self
            .journal
            .records()
            .into_iter()
            .map(|mut rec| {
                rec.tool_name = matcher.redact(&rec.tool_name).0;
                rec
            })
            .collect();
        let checkpoints = self
            .tools
            .checkpoints
            .all_checkpoints()
            .into_iter()
            .map(|mut cp| {
                cp.path = matcher.redact(&cp.path).0;
                cp
            })
            .collect();
        let file_content_history = self
            .file_content_history
            .iter()
            .map(|(k, v)| (matcher.redact(k).0, v.clone()))
            .collect();
        let stale_retries_by_file = self
            .tools
            .stale_retries_snapshot()
            .into_iter()
            .map(|(k, v)| (matcher.redact(&k).0, v))
            .collect();
        let mut snap = AgentSessionSnapshot {
            schema_version: SESSION_SNAPSHOT_SCHEMA_VERSION,
            session_id: self.config.session_id,
            agent_mode: self.config.agent_mode,
            transcript,
            taint_lane: self.taint.lane(),
            taint_min_rank: self.taint.min_rank(),
            goal_guard: self.goal_guard.snapshot(),
            thrash_guard: self.thrash.snapshot(),
            compaction_guard: self.compaction,
            file_content_history,
            stale_retries_by_file,
            tool_journal,
            checkpoints,
            mode_audit_log,
            spent_usd_micros: self.spent_usd_micros,
            run_counter: self.run_counter,
            goal_round: self.goal_round,
            next_audit_seq: self.next_audit_seq,
            lane_c_digests: self.lane_c_digests.iter().copied().collect(),
            paused_on_restore: true,
            snapshot_sha256: ContentDigest([0u8; 32]),
        };
        snap.snapshot_sha256 = compute_snapshot_digest(&snap)?;
        Ok(snap)
    }

    /// Returns a forked snapshot for `new_session_id` and keeps taint monotonic (`V-AGT-13`).
    pub fn fork_snapshot(
        &self,
        new_session_id: SessionId,
    ) -> Result<AgentSessionSnapshot, AgentError> {
        let mut snap = self.snapshot()?;
        snap.session_id = new_session_id;
        snap.snapshot_sha256 = compute_snapshot_digest(&snap)?;
        Ok(snap)
    }

    /// Verifies schema, integrity digest, and monotonic taint, then restores runner state.
    ///
    /// Reconciles open `Dispatched` rows in the tool journal and returns the count (`V-AGT-20`).
    pub fn restore_snapshot(&mut self, snap: AgentSessionSnapshot) -> Result<usize, AgentError> {
        if snap.schema_version != SESSION_SNAPSHOT_SCHEMA_VERSION {
            return Err(AgentError::PolicyDenied {
                reason: format!(
                    "unsupported schema version {} for snapshot",
                    snap.schema_version
                ),
            });
        }
        let expected = compute_snapshot_digest(&snap)?;
        if !bool::from(expected.0.ct_eq(&snap.snapshot_sha256.0)) {
            return Err(AgentError::DigestMismatch);
        }
        if Self::is_read_only_mode(self.config.agent_mode)
            && !Self::is_read_only_mode(snap.agent_mode)
        {
            return Err(AgentError::PolicyDenied {
                reason: "snapshot cannot widen read-only mode".to_owned(),
            });
        }
        self.config.session_id = snap.session_id;
        self.config.agent_mode = snap.agent_mode;
        self.transcript = snap.transcript;
        self.taint = TaintTracker::from_parts(
            self.taint.lane().max(snap.taint_lane),
            self.taint.min_rank().min(snap.taint_min_rank),
        );
        self.lane_c_digests.extend(snap.lane_c_digests);
        self.goal_guard = GoalLoopGuard::from_snapshot(snap.goal_guard);
        self.goal_resumed_from_snapshot = true;
        self.thrash = LoopThrashGuard::from_snapshot(snap.thrash_guard);
        self.compaction = snap.compaction_guard;
        self.file_content_history = snap.file_content_history;
        self.tools.restore_stale_retries(snap.stale_retries_by_file);
        self.journal = ToolExecJournal::from_records(snap.tool_journal);
        let reconciled = self.journal.reconcile_open();
        self.tools.checkpoints.restore_checkpoints(snap.checkpoints);
        // Count after restore: the ledger drops unsafe paths and caps entries.
        self.tools.checkpoint_count = self.tools.checkpoints.all_checkpoints().len();
        self.mode_audit_log = snap.mode_audit_log;
        self.spent_usd_micros = snap.spent_usd_micros;
        self.run_counter = self.run_counter.max(snap.run_counter);
        self.goal_round = snap.goal_round;
        self.next_audit_seq = self.next_audit_seq.max(snap.next_audit_seq);
        Ok(reconciled)
    }

    /// Atomically persists an integrity-checked, secret-scrubbed snapshot to `path` with mode `0600`.
    pub fn save_snapshot_to_file(&self, path: &Path) -> Result<ContentDigest, AgentError> {
        let snap = self.snapshot()?;
        let json = serde_json::to_vec_pretty(&snap).map_err(|e| AgentError::PolicyDenied {
            reason: format!("snapshot serialization failed: {e}"),
        })?;
        atomic_write_file(path, &json, true).map_err(|e| AgentError::PolicyDenied {
            reason: format!("snapshot save failed: {e}"),
        })?;
        Ok(snap.snapshot_sha256)
    }

    /// Loads and verifies a persisted snapshot file bounded by [`MAX_SNAPSHOT_FILE_BYTES`].
    pub fn load_snapshot_from_file(path: &Path) -> Result<AgentSessionSnapshot, AgentError> {
        let file = open_nofollow_regular(path, MAX_SNAPSHOT_FILE_BYTES, "snapshot")
            .map_err(|reason| AgentError::PolicyDenied { reason })?;
        let mut buf = Vec::new();
        file.take(MAX_SNAPSHOT_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| AgentError::PolicyDenied {
                reason: format!("snapshot read failed: {e}"),
            })?;
        if buf.len() as u64 > MAX_SNAPSHOT_FILE_BYTES {
            return Err(AgentError::PolicyDenied {
                reason: "snapshot file exceeds byte limit".to_owned(),
            });
        }
        let snap: AgentSessionSnapshot =
            serde_json::from_slice(&buf).map_err(|e| AgentError::PolicyDenied {
                reason: format!("snapshot decode failed: {e}"),
            })?;
        if snap.schema_version != SESSION_SNAPSHOT_SCHEMA_VERSION {
            return Err(AgentError::PolicyDenied {
                reason: format!(
                    "unsupported schema version {} for snapshot",
                    snap.schema_version
                ),
            });
        }
        let expected = compute_snapshot_digest(&snap)?;
        if !bool::from(expected.0.ct_eq(&snap.snapshot_sha256.0)) {
            return Err(AgentError::DigestMismatch);
        }
        Ok(snap)
    }

    /// Runs one ephemeral `/btw` side query over an immutable snapshot (`FF-024`, `V-AGT-04`).
    pub async fn run_btw(
        &self,
        question: &str,
        cancel: CancelToken,
    ) -> Result<BtwOutcome, AgentError> {
        if cancel.is_cancelled() {
            return Err(AgentError::GoalHalted {
                reason: "cancelled".to_owned(),
            });
        }
        let len_before = self.transcript.len();
        let matcher = cached_secret_matcher();
        let (safe_q, _) = matcher.redact(question.trim());
        let mut messages: Vec<serde_json::Value> = self
            .transcript
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "role": matcher.redact(&entry.role).0,
                    "content": matcher.redact(&entry.content).0,
                })
            })
            .collect();
        messages.push(serde_json::json!({
            "role": "user",
            "content": format!("[btw read-only side query; do not invoke tools]\n{safe_q}"),
        }));
        let messages_json =
            serde_json::to_string(&messages).map_err(|e| AgentError::GoalHalted {
                reason: format!("btw serialization failed: {e}"),
            })?;
        if messages_json.len() > MAX_BTW_CONTEXT_BYTES {
            return Err(AgentError::PromptBudgetExceeded {
                tokens: approx_tokens(&messages_json),
            });
        }
        let seq = self.btw_seq.fetch_add(1, Ordering::Relaxed);
        let msg_hash = sha256_blob(messages_json.as_bytes());
        let key_seed = format!(
            "srx-btw-v2:{}:{}:{len_before}:{seq}:{}",
            digest_hex(&self.config.session_id.0),
            self.run_counter,
            digest_hex(&msg_hash.0.0),
        );
        let key_digest = sha256_blob(key_seed.as_bytes());
        let mut key_bytes = [0u8; 16];
        key_bytes.copy_from_slice(&key_digest.0.0[..16]);
        let req = LlmRequest {
            session: self.config.session_id,
            idempotency_key: IdempotencyKey(key_bytes),
            prefix_hash: self.zone0_prefix_hash(),
            model_id: self.config.model_id.clone(),
            intent: ModelIntent::Quick,
            cache_retention: CacheRetention::None,
            grammar: GrammarConstraint::None,
            max_output_tokens: self.config.max_output_tokens,
            messages_json,
            tools_json: None,
            trace_ctx: None,
        };
        let (chunks, _usage) = self
            .transport
            .stream(&self.config.account, req, cancel)
            .await
            .map_err(|e| AgentError::GoalHalted {
                reason: e.to_string(),
            })?;
        let mut raw_answer = String::new();
        for chunk in chunks {
            raw_answer.push_str(&chunk.text_delta);
        }
        let (answer, _) = matcher.redact(&raw_answer);
        Ok(BtwOutcome {
            answer,
            cache_retention: CacheRetention::None,
            mutated_transcript: false,
            tool_calls_executed: 0,
            transcript_len_before: len_before,
            transcript_len_after: self.transcript.len(),
            taint_lane: self.taint.lane(),
        })
    }

    /// Compacts evictable transcript entries and keeps Zone 0 and three-lane taint isolation (`FF-026`).
    ///
    /// On error the transcript is unchanged.
    pub async fn compact_context(
        &mut self,
        target_tokens: Option<u32>,
        overflow_attempt: Option<u8>,
        cancel: CancelToken,
    ) -> Result<Option<CompactionReport>, AgentError> {
        if let Some(attempt) = overflow_attempt
            && usize::from(attempt) >= OVERFLOW_RETRY_FACTORS.len()
        {
            return Err(AgentError::CompactionSpiral { count: attempt });
        }
        let tokens_before = transcript_tokens(&self.transcript);
        let pre_compress_snapshot = if overflow_attempt.is_some() {
            self.pre_compress_hook
                .snapshot_before_compress(
                    self.config.session_id,
                    self.pinned_invariants.clone(),
                    self.open_task_ids.clone(),
                )
                .await?
        } else {
            match self
                .compaction
                .try_compact_at_saturation(
                    &self.pre_compress_hook,
                    self.config.session_id,
                    tokens_before,
                    self.pinned_invariants.clone(),
                    self.open_task_ids.clone(),
                )
                .await?
            {
                Some(snap) => snap,
                None => return Ok(None),
            }
        };

        // Work on a copy. The live transcript changes only after all fallible steps succeed,
        // so a CAS or summary failure does not drop the session history.
        let mut pinned: Vec<TranscriptEntry> = Vec::new();
        let mut evictable: Vec<TranscriptEntry> = Vec::new();
        for entry in self.transcript.iter().cloned() {
            if entry.pinned_zone0 {
                pinned.push(entry);
            } else {
                evictable.push(entry);
            }
        }
        let preserved_zone0_entries = pinned.len();

        let effective_target = target_tokens
            .unwrap_or_else(|| self.compaction.saturation_threshold_tokens())
            .max(1);

        let mut lane_a_dropped: Vec<String> = Vec::new();
        let mut lane_b_dropped: Vec<String> = Vec::new();
        let mut lane_c_stubs: Vec<TranscriptEntry> = Vec::new();
        let mut seen_lane_c: BTreeSet<BlobDigest> = BTreeSet::new();
        let mut dropped_entries = 0usize;

        let mut kept: Vec<TranscriptEntry> = evictable;
        // Keep at least the newest unpinned entry unless the transcript still overflows.
        while kept.len() > 1 {
            let current =
                entries_tokens(&pinned) + entries_tokens(&kept) + entries_tokens(&lane_c_stubs);
            if current <= effective_target {
                break;
            }
            let oldest = kept.remove(0);
            if oldest.content.starts_with("[pre-compress digest=") {
                continue;
            }
            match oldest.taint_lane {
                TaintLane::LaneA => {
                    dropped_entries = dropped_entries.saturating_add(1);
                    lane_a_dropped.push(oldest.content);
                }
                TaintLane::LaneB => {
                    dropped_entries = dropped_entries.saturating_add(1);
                    lane_b_dropped.push(oldest.content);
                }
                TaintLane::LaneC => {
                    let already_stub = oldest.content.starts_with(LANE_C_STUB_PREFIX);
                    let digest = match oldest.cas_digest {
                        Some(d) => d,
                        None => self.tools.cas.put_sync(oldest.content.as_bytes())?,
                    };
                    self.lane_c_digests.insert(digest);
                    if !already_stub {
                        dropped_entries = dropped_entries.saturating_add(1);
                    }
                    if seen_lane_c.insert(digest) {
                        let short = &digest_hex(&digest.0.0)[..16];
                        lane_c_stubs.push(TranscriptEntry {
                            role: "user".to_owned(),
                            content: format!("{LANE_C_STUB_PREFIX}cas={short} compact_stub]"),
                            pinned_zone0: false,
                            taint_lane: TaintLane::LaneC,
                            trust_rank: TrustRank::UntrustedExternal,
                            cas_digest: Some(digest),
                        });
                    }
                }
            }
        }
        // Make sure kept Lane C entries stay CAS-stub-only (`V-AGT-13`).
        for entry in &mut kept {
            if entry.taint_lane == TaintLane::LaneC
                && (!entry.content.starts_with(LANE_C_STUB_PREFIX) || entry.cas_digest.is_none())
            {
                let digest = match entry.cas_digest {
                    Some(d) => d,
                    None => self.tools.cas.put_sync(entry.content.as_bytes())?,
                };
                self.lane_c_digests.insert(digest);
                let short = &digest_hex(&digest.0.0)[..16];
                entry.cas_digest = Some(digest);
                entry.content = format!("{LANE_C_STUB_PREFIX}cas={short} compact_stub]");
            }
        }

        let mut summary_entries: Vec<TranscriptEntry> = Vec::new();
        if !lane_a_dropped.is_empty() {
            let (summary, cost) = self
                .summarize_lane(
                    TaintLane::LaneA,
                    &lane_a_dropped,
                    overflow_attempt,
                    cancel.clone(),
                )
                .await?;
            self.spent_usd_micros = self.spent_usd_micros.saturating_add(cost);
            summary_entries.push(TranscriptEntry {
                role: "user".to_owned(),
                content: summary,
                pinned_zone0: false,
                taint_lane: TaintLane::LaneA,
                trust_rank: TrustRank::OperatorSigned,
                cas_digest: None,
            });
        }
        if !lane_b_dropped.is_empty() {
            let (summary, cost) = self
                .summarize_lane(TaintLane::LaneB, &lane_b_dropped, overflow_attempt, cancel)
                .await?;
            self.spent_usd_micros = self.spent_usd_micros.saturating_add(cost);
            summary_entries.push(TranscriptEntry {
                role: "user".to_owned(),
                content: summary,
                pinned_zone0: false,
                taint_lane: TaintLane::LaneB,
                trust_rank: TrustRank::ToolOutput,
                cas_digest: None,
            });
        }

        let snap_short = &digest_hex(&pre_compress_snapshot.snapshot_digest.0)[..16];
        let mut anchor_parts = vec![format!("[pre-compress digest={snap_short}")];
        if !pre_compress_snapshot.invariants.is_empty() {
            anchor_parts.push(format!(
                "invariants={}",
                pre_compress_snapshot.invariants.join(",")
            ));
        }
        if !pre_compress_snapshot.open_task_ids.is_empty() {
            anchor_parts.push(format!(
                "tasks={}",
                pre_compress_snapshot.open_task_ids.join(",")
            ));
        }
        let anchor_entry = TranscriptEntry {
            role: "system".to_owned(),
            content: format!("{}]", anchor_parts.join(" ")),
            pinned_zone0: false,
            taint_lane: TaintLane::LaneA,
            trust_rank: TrustRank::OperatorSigned,
            cas_digest: None,
        };

        // If the newest tail entry still exceeds the target, spill it to CAS.
        if let Some(tail) = kept.last_mut() {
            let est = entries_tokens(&pinned)
                + approx_tokens(&anchor_entry.content)
                + entries_tokens(&summary_entries)
                + entries_tokens(&lane_c_stubs)
                + approx_tokens(&tail.content);
            if est > effective_target && tail.content.len() > 256 {
                let digest = self.tools.cas.put_sync(tail.content.as_bytes())?;
                if tail.taint_lane == TaintLane::LaneC {
                    self.lane_c_digests.insert(digest);
                }
                let short = &digest_hex(&digest.0.0)[..16];
                tail.cas_digest = Some(digest);
                tail.content = if tail.taint_lane == TaintLane::LaneC {
                    format!(
                        "{LANE_C_STUB_PREFIX}cas={short} bytes={}]",
                        tail.content.len()
                    )
                } else {
                    format!(
                        "[compacted-tail lane={:?} cas={short} bytes={}]",
                        tail.taint_lane,
                        tail.content.len()
                    )
                };
            }
        }

        let mut next = pinned;
        next.push(anchor_entry);
        next.extend(summary_entries);
        next.extend(lane_c_stubs);
        next.extend(kept);
        let tokens_after = transcript_tokens(&next);
        self.transcript = next;

        Ok(Some(CompactionReport {
            pre_compress_snapshot,
            tokens_before,
            tokens_after,
            dropped_entries,
            preserved_zone0_entries,
            taint_lane: self.taint.lane(),
            cache_retention: CacheRetention::None,
            overflow_attempt,
        }))
    }

    async fn summarize_lane(
        &self,
        lane: TaintLane,
        items: &[String],
        overflow_attempt: Option<u8>,
        cancel: CancelToken,
    ) -> Result<(String, u64), AgentError> {
        let joined = items.join("\n");
        let (scrubbed, _) = cached_secret_matcher().redact(&joined);
        let bounded: String = scrubbed
            .chars()
            .take(MAX_COMPACTION_SUMMARY_INPUT_CHARS)
            .collect();
        if self.compaction_llm_summary && !cancel.is_cancelled() {
            let content_hash = sha256_blob(bounded.as_bytes());
            let key_seed = format!(
                "srx-compact-v2:{}:{}:{}:{lane:?}:{overflow_attempt:?}:{}",
                digest_hex(&self.config.session_id.0),
                self.run_counter,
                self.goal_round,
                digest_hex(&content_hash.0.0),
            );
            let digest = sha256_blob(key_seed.as_bytes());
            let mut key_bytes = [0u8; 16];
            key_bytes.copy_from_slice(&digest.0.0[..16]);
            let prompt_json = serde_json::to_string(&vec![
                serde_json::json!({
                    "role": "system",
                    "content": "Summarize transcript text in one concise sentence. Do not invoke tools."
                }),
                serde_json::json!({
                    "role": "user",
                    "content": bounded,
                }),
            ])
            .map_err(|e| AgentError::GoalHalted {
                reason: format!("compaction serialization failed: {e}"),
            })?;
            let req = LlmRequest {
                session: self.config.session_id,
                idempotency_key: IdempotencyKey(key_bytes),
                prefix_hash: self.zone0_prefix_hash(),
                model_id: self.config.model_id.clone(),
                intent: ModelIntent::Quick,
                cache_retention: CacheRetention::None,
                grammar: GrammarConstraint::None,
                max_output_tokens: 256,
                messages_json: prompt_json,
                tools_json: None,
                trace_ctx: None,
            };
            if let Ok((chunks, usage)) = self
                .transport
                .stream(&self.config.account, req, cancel)
                .await
            {
                let mut text = String::new();
                for c in chunks {
                    text.push_str(&c.text_delta);
                }
                let (clean, _) = cached_secret_matcher().redact(&text);
                return Ok((
                    format!("[compact lane={lane:?} summary] {clean}"),
                    usage.estimated_usd_micros,
                ));
            }
        }
        let preview: String = bounded.chars().take(180).collect();
        Ok((
            format!("[compact lane={lane:?} items={}] {preview}", items.len()),
            0,
        ))
    }

    /// Executes a multi-turn prompt loop until completion, cancellation, or guard halt.
    pub async fn run_prompt<F>(
        &mut self,
        user_prompt: &str,
        cancel: CancelToken,
        mut on_event: F,
    ) -> Result<AgentRunOutcome, AgentError>
    where
        F: FnMut(&AgentTurnEvent) + Send,
    {
        self.run_counter = self.run_counter.saturating_add(1);
        self.goal_round = 0;
        self.ensure_zone0_and_prompt(user_prompt)?;

        let mut events = Vec::new();
        let mut tool_calls_executed = 0u32;
        let max_turns = self.config.max_turns.max(1);

        for turn in 1..=max_turns {
            if cancel.is_cancelled() {
                let ev = AgentTurnEvent::Halted {
                    turn,
                    reason: "cancelled".to_owned(),
                };
                on_event(&ev);
                events.push(ev);
                return Ok(AgentRunOutcome {
                    final_text: String::new(),
                    turns: turn,
                    tool_calls_executed,
                    checkpoint_count: self.tools.checkpoint_count(),
                    halted: true,
                    events,
                });
            }

            match self
                .execute_one_turn(turn, false, cancel.clone(), &mut events, &mut on_event)
                .await?
            {
                TurnExecution::Finished {
                    text,
                    tool_calls_executed: used,
                    spent_usd_micros: _,
                } => {
                    tool_calls_executed = tool_calls_executed.saturating_add(used);
                    return Ok(AgentRunOutcome {
                        final_text: text,
                        turns: turn,
                        tool_calls_executed,
                        checkpoint_count: self.tools.checkpoint_count(),
                        halted: false,
                        events,
                    });
                }
                TurnExecution::Continue {
                    tool_calls_executed: used,
                    ..
                } => {
                    tool_calls_executed = tool_calls_executed.saturating_add(used);
                }
                TurnExecution::Halted {
                    reason,
                    tool_calls_executed: used,
                    ..
                } => {
                    tool_calls_executed = tool_calls_executed.saturating_add(used);
                    let (safe_reason, _) = cached_secret_matcher().redact(&format!("{reason:?}"));
                    let ev = AgentTurnEvent::Halted {
                        turn,
                        reason: safe_reason,
                    };
                    on_event(&ev);
                    events.push(ev);
                    return Ok(AgentRunOutcome {
                        final_text: String::new(),
                        turns: turn,
                        tool_calls_executed,
                        checkpoint_count: self.tools.checkpoint_count(),
                        halted: true,
                        events,
                    });
                }
            }
        }

        let ev = AgentTurnEvent::Halted {
            turn: max_turns,
            reason: format!("reached max_turns ({max_turns})"),
        };
        on_event(&ev);
        events.push(ev);
        Ok(AgentRunOutcome {
            final_text: String::new(),
            turns: max_turns,
            tool_calls_executed,
            checkpoint_count: self.tools.checkpoint_count(),
            halted: true,
            events,
        })
    }

    /// Runs a bounded `/goal` autonomous loop that requires explicit operator opt-in (`FF-023`, `V-AGT-22`).
    pub async fn run_goal<F>(
        &mut self,
        req: GoalStartRequest,
        cancel: CancelToken,
        mut on_event: F,
    ) -> Result<GoalRunOutcome, AgentError>
    where
        F: FnMut(&AgentTurnEvent) + Send,
    {
        if !req.explicit_user_opt_in || req.initiated_by.trim().is_empty() {
            return Err(AgentError::PolicyDenied {
                reason: "goal loop requires explicit user opt-in".to_owned(),
            });
        }
        let marker = match req.completion_marker.as_deref() {
            None => "GOAL_COMPLETE",
            Some(m) => {
                let trimmed = m.trim();
                if trimmed.is_empty() {
                    return Err(AgentError::PolicyDenied {
                        reason: "completion marker must not be empty".to_owned(),
                    });
                }
                trimmed
            }
        };

        if !self.goal_resumed_from_snapshot {
            self.goal_guard.rounds = 0;
            self.goal_guard.consecutive_stalls = 0;
            self.goal_seen_outputs.clear();
        }
        self.goal_resumed_from_snapshot = false;

        self.goal_guard.max_rounds = req
            .max_rounds
            .unwrap_or(crate::V01_GOAL_MAX_ROUNDS)
            .clamp(1, crate::V01_GOAL_MAX_ROUNDS);
        self.goal_guard.max_stalls = req
            .max_stalls
            .unwrap_or(crate::V01_GOAL_MAX_STALLS)
            .clamp(1, crate::V01_GOAL_MAX_STALLS);
        let default_cap = BreakerConfig::default().task_usd_cap.0;
        let spend_cap = req
            .spend_cap_micros
            .unwrap_or(default_cap)
            .clamp(1, default_cap);

        self.run_counter = self.run_counter.saturating_add(1);
        self.ensure_zone0_and_prompt(&req.goal_prompt)?;

        let mut events = Vec::new();
        let mut total_tool_calls = 0u32;

        loop {
            if cancel.is_cancelled() {
                let reason = GoalHaltReason::Cancelled;
                return Ok(self.finish_goal_halt(
                    &req.initiated_by,
                    reason,
                    total_tool_calls,
                    String::new(),
                    events,
                    &mut on_event,
                ));
            }

            if self.goal_guard.rounds >= self.goal_guard.max_rounds {
                let max_rounds = self.goal_guard.max_rounds;
                let reason = GoalHaltReason::RoundCapExceeded { max_rounds };
                return Ok(self.finish_goal_halt(
                    &req.initiated_by,
                    reason,
                    total_tool_calls,
                    String::new(),
                    events,
                    &mut on_event,
                ));
            }

            if let Some((ledger, campaign_id, task_id)) = &self.breaker
                && let Err(e) = ledger.check_dispatch_allowed(*campaign_id, *task_id)
            {
                let reason = GoalHaltReason::BreakerTripped {
                    reason: e.to_string(),
                };
                return Ok(self.finish_goal_halt(
                    &req.initiated_by,
                    reason,
                    total_tool_calls,
                    String::new(),
                    events,
                    &mut on_event,
                ));
            }

            if self.spent_usd_micros >= spend_cap {
                let reason = GoalHaltReason::SpendCapExceeded {
                    spent_micros: self.spent_usd_micros,
                    cap_micros: spend_cap,
                };
                return Ok(self.finish_goal_halt(
                    &req.initiated_by,
                    reason,
                    total_tool_calls,
                    String::new(),
                    events,
                    &mut on_event,
                ));
            }

            let next_round = self.goal_guard.rounds.saturating_add(1);
            self.goal_round = next_round;
            if let Some((ledger, _campaign_id, task_id)) = &self.breaker {
                let _ = ledger.record_attempt(*task_id, Generation(next_round), current_unix_ns());
            }

            match self
                .execute_one_turn(next_round, true, cancel.clone(), &mut events, &mut on_event)
                .await?
            {
                TurnExecution::Finished {
                    text,
                    tool_calls_executed,
                    spent_usd_micros,
                } => {
                    total_tool_calls = total_tool_calls.saturating_add(tool_calls_executed);
                    if let Some(reason) = self.record_goal_spend(spent_usd_micros, spend_cap) {
                        self.goal_guard.rounds = next_round;
                        return Ok(self.finish_goal_halt(
                            &req.initiated_by,
                            reason,
                            total_tool_calls,
                            text,
                            events,
                            &mut on_event,
                        ));
                    }
                    if is_exact_completion_marker(&text, marker) {
                        let _ = self.goal_guard.record_round(true);
                        let ev = AgentTurnEvent::GoalRoundCompleted {
                            round: self.goal_guard.rounds,
                            made_progress: true,
                            consecutive_stalls: 0,
                        };
                        on_event(&ev);
                        events.push(ev);
                        if let Some((ledger, campaign_id, _task_id)) = &self.breaker {
                            let _ =
                                ledger.record_task_outcome(*campaign_id, true, current_unix_ns());
                        }
                        return Ok(GoalRunOutcome {
                            completed: true,
                            rounds_executed: self.goal_guard.rounds,
                            consecutive_stalls: 0,
                            total_tool_calls,
                            spent_usd_micros: self.spent_usd_micros,
                            final_text: text,
                            halt_reason: None,
                            events,
                        });
                    }
                    if self.goal_guard.record_round(false).is_err() {
                        let reason = GoalHaltReason::StallCapExceeded {
                            consecutive_stalls: self.goal_guard.consecutive_stalls,
                        };
                        return Ok(self.finish_goal_halt(
                            &req.initiated_by,
                            reason,
                            total_tool_calls,
                            text,
                            events,
                            &mut on_event,
                        ));
                    }
                    let ev = AgentTurnEvent::GoalRoundCompleted {
                        round: self.goal_guard.rounds,
                        made_progress: false,
                        consecutive_stalls: self.goal_guard.consecutive_stalls,
                    };
                    on_event(&ev);
                    events.push(ev);
                }
                TurnExecution::Continue {
                    tool_calls_executed,
                    made_progress,
                    denied,
                    spent_usd_micros,
                } => {
                    total_tool_calls = total_tool_calls.saturating_add(tool_calls_executed);
                    if let Some(reason) = self.record_goal_spend(spent_usd_micros, spend_cap) {
                        self.goal_guard.rounds = next_round;
                        return Ok(self.finish_goal_halt(
                            &req.initiated_by,
                            reason,
                            total_tool_calls,
                            String::new(),
                            events,
                            &mut on_event,
                        ));
                    }
                    if let Some((tool, reason_str)) = denied {
                        self.goal_guard.rounds = next_round;
                        let reason = GoalHaltReason::PolicyDenied {
                            tool,
                            reason: reason_str,
                        };
                        return Ok(self.finish_goal_halt(
                            &req.initiated_by,
                            reason,
                            total_tool_calls,
                            String::new(),
                            events,
                            &mut on_event,
                        ));
                    }
                    if self.goal_guard.record_round(made_progress).is_err() {
                        let reason = if self.goal_guard.rounds > self.goal_guard.max_rounds {
                            GoalHaltReason::RoundCapExceeded {
                                max_rounds: self.goal_guard.max_rounds,
                            }
                        } else {
                            GoalHaltReason::StallCapExceeded {
                                consecutive_stalls: self.goal_guard.consecutive_stalls,
                            }
                        };
                        return Ok(self.finish_goal_halt(
                            &req.initiated_by,
                            reason,
                            total_tool_calls,
                            String::new(),
                            events,
                            &mut on_event,
                        ));
                    }
                    let ev = AgentTurnEvent::GoalRoundCompleted {
                        round: self.goal_guard.rounds,
                        made_progress,
                        consecutive_stalls: self.goal_guard.consecutive_stalls,
                    };
                    on_event(&ev);
                    events.push(ev);
                }
                TurnExecution::Halted {
                    reason,
                    tool_calls_executed,
                    spent_usd_micros,
                } => {
                    total_tool_calls = total_tool_calls.saturating_add(tool_calls_executed);
                    self.goal_guard.rounds = next_round;
                    let spend_halt = self.record_goal_spend(spent_usd_micros, spend_cap);
                    let final_reason = spend_halt.unwrap_or(reason);
                    return Ok(self.finish_goal_halt(
                        &req.initiated_by,
                        final_reason,
                        total_tool_calls,
                        String::new(),
                        events,
                        &mut on_event,
                    ));
                }
            }
        }
    }

    fn finish_goal_halt<F>(
        &mut self,
        actor: &str,
        reason: GoalHaltReason,
        total_tool_calls: u32,
        final_text: String,
        mut events: Vec<AgentTurnEvent>,
        on_event: &mut F,
    ) -> GoalRunOutcome
    where
        F: FnMut(&AgentTurnEvent) + Send,
    {
        if let Some((ledger, campaign_id, _task_id)) = &self.breaker {
            if let GoalHaltReason::TransportError { ref detail } = reason {
                let (safe_detail, _) = cached_secret_matcher().redact(detail);
                let _ = ledger.record_fault(*campaign_id, false, &safe_detail, current_unix_ns());
            }
            let _ = ledger.record_task_outcome(*campaign_id, false, current_unix_ns());
        }
        let (safe_reason, _) = cached_secret_matcher().redact(&format!("{reason:?}"));
        let ev = AgentTurnEvent::Halted {
            turn: self.goal_guard.rounds,
            reason: safe_reason,
        };
        on_event(&ev);
        events.push(ev);
        self.audit_goal_halt(actor, &reason);
        GoalRunOutcome {
            completed: false,
            rounds_executed: self.goal_guard.rounds,
            consecutive_stalls: self.goal_guard.consecutive_stalls,
            total_tool_calls,
            spent_usd_micros: self.spent_usd_micros,
            final_text,
            halt_reason: Some(reason),
            events,
        }
    }

    fn record_goal_spend(&mut self, delta_micros: u64, cap_micros: u64) -> Option<GoalHaltReason> {
        self.spent_usd_micros = self.spent_usd_micros.saturating_add(delta_micros);
        if let Some((ledger, campaign_id, task_id)) = &self.breaker
            && delta_micros > 0
        {
            match ledger.record_spend(
                *campaign_id,
                *task_id,
                MicroUsd(delta_micros),
                current_unix_ns(),
            ) {
                Ok(states) => {
                    if let Some(open) = states.iter().find(|s| s.status == BreakerStatus::Open) {
                        return Some(GoalHaltReason::BreakerTripped {
                            reason: open
                                .trip_reason
                                .clone()
                                .unwrap_or_else(|| format!("{:?} open", open.kind)),
                        });
                    }
                }
                Err(e) => {
                    return Some(GoalHaltReason::BreakerTripped {
                        reason: e.to_string(),
                    });
                }
            }
        }
        if self.spent_usd_micros >= cap_micros {
            return Some(GoalHaltReason::SpendCapExceeded {
                spent_micros: self.spent_usd_micros,
                cap_micros,
            });
        }
        None
    }

    fn audit_goal_halt(&mut self, actor: &str, reason: &GoalHaltReason) {
        if self.audit_ledger.is_none() {
            return;
        }
        let seq = self.alloc_audit_seq();
        let Some(ledger) = &self.audit_ledger else {
            return;
        };
        let (safe_actor, _) = cached_secret_matcher().redact(actor);
        let Ok(raw_reason_val) = serde_json::to_value(reason) else {
            return;
        };
        let safe_reason_val = redact_json_value(&raw_reason_val);
        let Ok(payload_jcs) = to_jcs(&serde_json::json!({
            "seq": seq,
            "kind": "goal_halt",
            "session_id": self.config.session_id,
            "rounds": self.goal_guard.rounds,
            "reason": safe_reason_val,
        })) else {
            return;
        };
        let seed = sha256_blob(payload_jcs.as_bytes()).0.0;
        if let Ok(entry) = build_audit_outbox_entry(
            seq,
            &seed,
            AuditCategory::BreakerEvent,
            &safe_actor,
            &payload_jcs,
            current_unix_ns(),
        ) {
            let _ = ledger.append_idempotent(&entry);
        }
    }

    fn ensure_zone0_and_prompt(&mut self, user_prompt: &str) -> Result<(), AgentError> {
        if self.transcript.is_empty() {
            let assembled = self.assembler.assemble(
                PromptBudget::Minimal,
                &self.config.system_prompt,
                &[],
                "Follow ASD-STE100 and stay inside the workspace root.",
            )?;
            self.transcript.push(TranscriptEntry {
                role: "system".to_owned(),
                content: assembled.system_prompt,
                pinned_zone0: true,
                taint_lane: TaintLane::LaneA,
                trust_rank: TrustRank::OperatorSigned,
                cas_digest: None,
            });
        }
        let (safe_prompt, _) = cached_secret_matcher().redact(user_prompt);
        self.transcript.push(TranscriptEntry {
            role: "user".to_owned(),
            content: safe_prompt,
            pinned_zone0: false,
            taint_lane: TaintLane::LaneA,
            trust_rank: TrustRank::OperatorSigned,
            cas_digest: None,
        });
        Ok(())
    }

    async fn execute_one_turn<F>(
        &mut self,
        turn: u32,
        halt_on_policy_deny: bool,
        cancel: CancelToken,
        events: &mut Vec<AgentTurnEvent>,
        on_event: &mut F,
    ) -> Result<TurnExecution, AgentError>
    where
        F: FnMut(&AgentTurnEvent) + Send,
    {
        self.compaction.reset_turn();
        let start_ev = AgentTurnEvent::TurnStarted { turn };
        on_event(&start_ev);
        events.push(start_ev);

        match self.compact_context(None, None, cancel.clone()).await {
            Ok(Some(report)) => {
                let ev = AgentTurnEvent::CompactionTriggered {
                    turn,
                    tokens_before: report.tokens_before,
                    tokens_after: report.tokens_after,
                    overflow_attempt: None,
                    snapshot_digest: report.pre_compress_snapshot.snapshot_digest,
                };
                on_event(&ev);
                events.push(ev);
            }
            Ok(None) => {}
            Err(AgentError::CompactionSpiral { count }) => {
                return Ok(TurnExecution::Halted {
                    reason: GoalHaltReason::CompactionSpiral { count },
                    tool_calls_executed: 0,
                    spent_usd_micros: 0,
                });
            }
            Err(e) => return Err(e),
        }

        let (chunks, usage) = match self
            .stream_with_overflow_retries(turn, cancel.clone(), events, on_event)
            .await
        {
            Ok(res) => res,
            Err(reason) => {
                return Ok(TurnExecution::Halted {
                    reason,
                    tool_calls_executed: 0,
                    spent_usd_micros: 0,
                });
            }
        };

        // Concatenate all stream deltas first so cross-chunk secrets cannot escape redaction (`K-INV-12`).
        let mut raw_assistant = String::new();
        for chunk in chunks {
            raw_assistant.push_str(&chunk.text_delta);
        }
        let (assistant_text, _) = cached_secret_matcher().redact(&raw_assistant);
        if !assistant_text.is_empty() {
            let delta_ev = AgentTurnEvent::AssistantDelta {
                turn,
                text: assistant_text.clone(),
            };
            on_event(&delta_ev);
            events.push(delta_ev);
        }

        let calls = extract_tool_calls(&assistant_text);
        let assistant_lane = TaintLane::LaneB.max(self.taint.lane());
        let assistant_rank = TrustRank::ToolOutput.min(self.taint.min_rank());
        let assistant_entry = if assistant_lane == TaintLane::LaneC {
            self.make_lane_c_stub_entry("assistant", &assistant_text)?
        } else {
            TranscriptEntry {
                role: "assistant".to_owned(),
                content: assistant_text.clone(),
                pinned_zone0: false,
                taint_lane: assistant_lane,
                trust_rank: assistant_rank,
                cas_digest: None,
            }
        };

        if calls.is_empty() {
            self.transcript.push(assistant_entry);
            let done_ev = AgentTurnEvent::TurnFinished {
                turn,
                final_text: assistant_text.clone(),
            };
            on_event(&done_ev);
            events.push(done_ev);
            return Ok(TurnExecution::Finished {
                text: assistant_text,
                tool_calls_executed: 0,
                spent_usd_micros: usage.estimated_usd_micros,
            });
        }

        self.transcript.push(assistant_entry);

        let mut tool_calls_executed = 0u32;
        let mut made_progress = false;
        let mut first_denied: Option<(String, String)> = None;

        for (idx, call) in calls.into_iter().enumerate() {
            if cancel.is_cancelled() {
                return Ok(TurnExecution::Halted {
                    reason: GoalHaltReason::Cancelled,
                    tool_calls_executed,
                    spent_usd_micros: usage.estimated_usd_micros,
                });
            }

            let safe_call = redact_tool_call(&call);
            let req_ev = AgentTurnEvent::ToolRequested {
                turn,
                call: safe_call.clone(),
            };
            on_event(&req_ev);
            events.push(req_ev);

            if let Err(reason) = self.evaluate_tool_policy(&call) {
                let (safe_reason, _) = cached_secret_matcher().redact(&reason);
                let deny_ev = AgentTurnEvent::ToolDenied {
                    turn,
                    id: safe_call.id.clone(),
                    name: safe_call.name.clone(),
                    reason: safe_reason.clone(),
                };
                on_event(&deny_ev);
                events.push(deny_ev);
                let deny_content = format!("tool_denied {}: {safe_reason}", safe_call.name);
                let deny_lane = TaintLane::LaneB.max(self.taint.lane());
                let deny_entry = if deny_lane == TaintLane::LaneC {
                    self.make_lane_c_stub_entry("user", &deny_content)?
                } else {
                    TranscriptEntry {
                        role: "user".to_owned(),
                        content: deny_content,
                        pinned_zone0: false,
                        taint_lane: deny_lane,
                        trust_rank: TrustRank::ToolOutput.min(self.taint.min_rank()),
                        cas_digest: None,
                    }
                };
                self.transcript.push(deny_entry);
                if first_denied.is_none() {
                    first_denied = Some((safe_call.name, safe_reason));
                }
                if halt_on_policy_deny {
                    break;
                }
                continue;
            }

            let exec_key = self.derive_tool_exec_key(turn, idx as u32, &call)?;
            if self.journal.has_record(&exec_key) {
                let reason = "refused duplicate execution key for tool".to_owned();
                let deny_ev = AgentTurnEvent::ToolDenied {
                    turn,
                    id: safe_call.id.clone(),
                    name: safe_call.name.clone(),
                    reason: reason.clone(),
                };
                on_event(&deny_ev);
                events.push(deny_ev);
                if first_denied.is_none() {
                    first_denied = Some((safe_call.name, reason));
                }
                if halt_on_policy_deny {
                    break;
                }
                continue;
            }

            self.journal.mark_dispatched(exec_key, &safe_call.name);
            let (ok, raw_output, ptc_taint_out) = match call.name.as_str() {
                "search_tools" | "mcp_search" => {
                    let (ok, text) = self
                        .execute_search_tools(u64::from(turn), &call.arguments)
                        .await;
                    (ok, text, None)
                }
                "execute_code" => self.execute_ptc_tool(&call.arguments).await,
                _ => {
                    let (ok, text) =
                        self.tools
                            .execute(u64::from(turn), &call.name, &call.arguments);
                    (ok, text, None)
                }
            };
            let (output, _) = cached_secret_matcher().redact(&raw_output);
            self.journal
                .mark_completed(exec_key, sha256_blob(output.as_bytes()).0);
            tool_calls_executed = tool_calls_executed.saturating_add(1);

            if let Some(rank) = ptc_taint_out {
                self.taint.observe(rank);
            } else if ok {
                self.latch_tool_taint(&call);
            }

            let summary: String = output.chars().take(160).collect();
            let done_ev = AgentTurnEvent::ToolCompleted {
                turn,
                id: safe_call.id.clone(),
                name: safe_call.name.clone(),
                ok,
                summary,
            };
            on_event(&done_ev);
            events.push(done_ev);

            let result_lane = TaintLane::LaneB.max(self.taint.lane());
            let result_rank = TrustRank::ToolOutput.min(self.taint.min_rank());
            let entry_content = format!(
                "[tool-result name={} lane={result_lane:?} trust={result_rank:?} ok={ok}]\n{output}",
                safe_call.name
            );
            let result_entry = if result_lane == TaintLane::LaneC {
                self.make_lane_c_stub_entry("user", &entry_content)?
            } else if output.len() > TOOL_OUTPUT_CAS_SPILL_BYTES {
                let digest = self.tools.cas.put_sync(output.as_bytes())?;
                let short = &digest_hex(&digest.0.0)[..16];
                let preview: String = output.chars().take(512).collect();
                TranscriptEntry {
                    role: "user".to_owned(),
                    content: format!(
                        "[tool-result name={} lane={result_lane:?} trust={result_rank:?} ok={ok}]\n{preview}\n[truncated; full output in cas={short} bytes={}]",
                        safe_call.name,
                        output.len()
                    ),
                    pinned_zone0: false,
                    taint_lane: result_lane,
                    trust_rank: result_rank,
                    cas_digest: Some(digest),
                }
            } else {
                TranscriptEntry {
                    role: "user".to_owned(),
                    content: entry_content,
                    pinned_zone0: false,
                    taint_lane: result_lane,
                    trust_rank: result_rank,
                    cas_digest: None,
                }
            };
            self.transcript.push(result_entry);

            if ok {
                if let Some((rel, pre_digest, post_digest)) =
                    self.tools.take_last_mutation_digests()
                {
                    if post_digest != pre_digest {
                        if !self.file_content_history.contains_key(&rel)
                            && self.file_content_history.len() >= MAX_TRACKED_HISTORY_FILES
                            && let Some(oldest_key) =
                                self.file_content_history.keys().next().cloned()
                        {
                            self.file_content_history.remove(&oldest_key);
                        }
                        let history = self.file_content_history.entry(rel).or_default();
                        if history.is_empty() {
                            history.push(pre_digest);
                        }
                        if history.contains(&post_digest) {
                            if let Err(halt_err) = self.thrash.record_edit_revert() {
                                return Ok(TurnExecution::Halted {
                                    reason: GoalHaltReason::LoopThrash {
                                        reason: halt_err.to_string(),
                                    },
                                    tool_calls_executed,
                                    spent_usd_micros: usage.estimated_usd_micros,
                                });
                            }
                        } else {
                            made_progress = true;
                        }
                        history.push(post_digest);
                        if history.len() > MAX_FILE_HISTORY_DIGESTS {
                            let excess = history.len() - MAX_FILE_HISTORY_DIGESTS;
                            history.drain(0..excess);
                        }
                    }
                } else {
                    let out_digest = sha256_blob(output.as_bytes());
                    if self.goal_seen_outputs.insert(out_digest) {
                        made_progress = true;
                    }
                }
            } else {
                let err_digest = sha256_blob(output.as_bytes()).0.0;
                if let Err(halt_err) = self.thrash.record_error(err_digest) {
                    return Ok(TurnExecution::Halted {
                        reason: GoalHaltReason::LoopThrash {
                            reason: halt_err.to_string(),
                        },
                        tool_calls_executed,
                        spent_usd_micros: usage.estimated_usd_micros,
                    });
                }
            }

            // V-AGT-07: Stop later tool calls at the safe boundary when steer waits.
            if self.drain_steer_into_transcript(turn, events, on_event) {
                break;
            }
        }

        Ok(TurnExecution::Continue {
            tool_calls_executed,
            made_progress,
            denied: first_denied,
            spent_usd_micros: usage.estimated_usd_micros,
        })
    }

    async fn execute_search_tools(&self, _turn: u64, args: &serde_json::Value) -> (bool, String) {
        let query = args
            .get("query")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let query_lower = query.to_ascii_lowercase();
        let limit = args
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .map(|n| (n as usize).clamp(1, 32))
            .unwrap_or(16);

        let mut lines = builtin_dts_stubs(self.config.agent_mode, self.config.egress, &query_lower);
        if let Some(bridge) = &self.mcp_bridge
            && let Ok(stubs) = bridge.mcp_search(&self.mcp_scope, query, limit, true).await
        {
            for stub in stubs {
                let is_ro = stub.summary_stub.contains("[read-only]");
                if Self::is_read_only_mode(self.config.agent_mode) && !is_ro {
                    continue;
                }
                lines.push(stub.summary_stub);
            }
        }
        let (skills_ok, skills_text) = self.tools.tool_skill_search(args);
        if skills_ok && !skills_text.is_empty() && skills_text != "[]" {
            lines.push(format!("// skills:\n{skills_text}"));
        }
        lines.truncate(limit);
        let (redacted, _) = cached_secret_matcher().redact(&lines.join("\n"));
        (true, redacted)
    }

    async fn execute_ptc_tool(
        &mut self,
        args: &serde_json::Value,
    ) -> (bool, String, Option<TrustRank>) {
        if !self.ptc_config.enabled {
            return (
                false,
                "execute_code disabled by ptc.enabled=false; use direct core tools instead"
                    .to_owned(),
                None,
            );
        }
        if self.thrash.ptc_fallback_active() {
            return (
                false,
                "execute_code paused after 2 consecutive syntax/static errors; call direct core tools (read_file, glob_files, grep_search) directly"
                    .to_owned(),
                None,
            );
        }
        let Some(dispatcher) = self.ptc_dispatcher.clone() else {
            return (
                false,
                "execute_code unavailable: no srxd PTC dispatcher attached".to_owned(),
                None,
            );
        };
        let Some(source) = args.get("source").and_then(serde_json::Value::as_str) else {
            return (
                false,
                "missing required string argument 'source'".to_owned(),
                None,
            );
        };
        let is_codemode_plan_json = args
            .get("source_format")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|fmt| fmt == "codemode-plan/v1");
        let requested_limits = args
            .get("limits")
            .and_then(|v| serde_json::from_value::<PtcScriptLimits>(v.clone()).ok())
            .unwrap_or_default();
        let limits = self.ptc_config.limits.clamp(&requested_limits);
        let declared_capabilities: Vec<String> = args
            .get("declared_capabilities")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let req = PtcRunReq {
            exec_id: self.next_ptc_exec_id.fetch_add(1, Ordering::Relaxed),
            session_id: self.config.session_id,
            script_utf8: source.as_bytes().to_vec(),
            is_codemode_plan_json,
            limits,
            declared_capabilities,
        };
        if let Err(err) = AgentCodemodeClient::new().encode_run_req(&req) {
            return (false, err.to_string(), None);
        }
        let rep = match dispatcher.run_ptc(req).await {
            Ok(rep) => rep,
            Err(err) => return (false, err.to_string(), None),
        };
        let fallback_direct_tools = match &rep.outcome {
            PtcScriptOutcome::Completed { .. } => {
                self.thrash.reset_ptc_syntax_streak();
                false
            }
            PtcScriptOutcome::Failed { diagnostic }
            | PtcScriptOutcome::PolicyBlocked { diagnostic } => {
                self.thrash.record_ptc_syntax_error(diagnostic.code)
            }
            PtcScriptOutcome::BudgetExceeded { .. }
            | PtcScriptOutcome::Cancelled { .. }
            | PtcScriptOutcome::Suspended { .. } => false,
        };
        let taint_out = Some(rep.trace.taint_rank_out);
        let max_out = limits.max_output_bytes as usize;
        match build_ptc_output_envelope(&rep, max_out, &self.tools.cas, fallback_direct_tools) {
            Ok(env) => {
                let ok = env.ok;
                let text = serde_json::to_string(&env)
                    .unwrap_or_else(|e| format!("serialize ToolOutputEnvelope failed: {e}"));
                (ok, text, taint_out)
            }
            Err(err) => (false, err.to_string(), taint_out),
        }
    }

    fn latch_tool_taint(&mut self, call: &AgentToolCall) {
        match call.name.as_str() {
            "read_file" | "list_dir" | "glob_files" | "grep_files" | "grep_search" => {
                self.taint.observe(TrustRank::RepoUnverified);
            }
            "run_command" | "search_tools" | "mcp_search" => {
                self.taint.observe(TrustRank::ToolOutput);
            }
            "read_cas_span" => {
                let is_lane_c = call
                    .arguments
                    .get("digest_hex")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|hex| decode_hex(hex, 32))
                    .map(|raw| {
                        let mut d = [0u8; 32];
                        d.copy_from_slice(&raw);
                        self.lane_c_digests.contains(&BlobDigest(ContentDigest(d)))
                    })
                    .unwrap_or(false);
                if is_lane_c {
                    self.taint.observe(TrustRank::UntrustedExternal);
                } else {
                    self.taint.observe(TrustRank::ToolOutput);
                }
            }
            _ => {}
        }
    }

    async fn stream_with_overflow_retries<F>(
        &mut self,
        turn: u32,
        cancel: CancelToken,
        events: &mut Vec<AgentTurnEvent>,
        on_event: &mut F,
    ) -> Result<(Vec<crate::StreamChunk>, crate::LlmUsage), GoalHaltReason>
    where
        F: FnMut(&AgentTurnEvent) + Send,
    {
        let mut attempt = 0usize;
        loop {
            if cancel.is_cancelled() {
                return Err(GoalHaltReason::Cancelled);
            }
            let req = self.build_llm_request(turn, attempt as u8).map_err(|e| {
                GoalHaltReason::TransportError {
                    detail: e.to_string(),
                }
            })?;
            match self
                .transport
                .stream(&self.config.account, req, cancel.clone())
                .await
            {
                Ok(res) => return Ok(res),
                Err(err) if is_context_overflow_error(&err) => {
                    if cancel.is_cancelled() {
                        return Err(GoalHaltReason::Cancelled);
                    }
                    let current = transcript_tokens(&self.transcript);
                    let Some(target) = self.compaction.overflow_target_tokens(current, attempt)
                    else {
                        return Err(GoalHaltReason::TransportError {
                            detail: format!("overflow retries exhausted: {err}"),
                        });
                    };
                    let report = self
                        .compact_context(Some(target), Some(attempt as u8), cancel.clone())
                        .await
                        .map_err(|e| match e {
                            AgentError::CompactionSpiral { count } => {
                                GoalHaltReason::CompactionSpiral { count }
                            }
                            other => GoalHaltReason::TransportError {
                                detail: other.to_string(),
                            },
                        })?;
                    if let Some(rep) = report {
                        let ev = AgentTurnEvent::CompactionTriggered {
                            turn,
                            tokens_before: rep.tokens_before,
                            tokens_after: rep.tokens_after,
                            overflow_attempt: Some(attempt as u8),
                            snapshot_digest: rep.pre_compress_snapshot.snapshot_digest,
                        };
                        on_event(&ev);
                        events.push(ev);
                        if rep.tokens_after >= rep.tokens_before {
                            return Err(GoalHaltReason::CompactionSpiral {
                                count: attempt.saturating_add(1) as u8,
                            });
                        }
                    }
                    attempt = attempt.saturating_add(1);
                }
                Err(err) => {
                    return Err(GoalHaltReason::TransportError {
                        detail: err.to_string(),
                    });
                }
            }
        }
    }

    fn build_llm_request(&self, turn: u32, overflow_attempt: u8) -> Result<LlmRequest, AgentError> {
        let matcher = cached_secret_matcher();
        let messages: Vec<serde_json::Value> = self
            .transcript
            .iter()
            .map(|e| {
                serde_json::json!({
                    "role": matcher.redact(&e.role).0,
                    "content": matcher.redact(&e.content).0,
                })
            })
            .collect();
        let messages_json =
            serde_json::to_string(&messages).map_err(|e| AgentError::GoalHalted {
                reason: format!("messages serialization failed: {e}"),
            })?;
        let key_seed = format!(
            "srx-llm-req-v2:{}:{}:{}:{turn}:{overflow_attempt}",
            digest_hex(&self.config.session_id.0),
            self.run_counter,
            self.goal_round,
        );
        let digest = sha256_blob(key_seed.as_bytes());
        let mut key_bytes = [0u8; 16];
        key_bytes.copy_from_slice(&digest.0.0[..16]);
        Ok(LlmRequest {
            session: self.config.session_id,
            idempotency_key: IdempotencyKey(key_bytes),
            prefix_hash: self.zone0_prefix_hash(),
            model_id: self.config.model_id.clone(),
            intent: ModelIntent::Standard,
            cache_retention: CacheRetention::Default,
            grammar: GrammarConstraint::None,
            max_output_tokens: self.config.max_output_tokens,
            messages_json,
            tools_json: Some(zone0_tools_json()),
            trace_ctx: None,
        })
    }

    fn derive_tool_exec_key(
        &self,
        turn: u32,
        call_idx: u32,
        call: &AgentToolCall,
    ) -> Result<IdempotencyKey, AgentError> {
        let seed_jcs = to_jcs(&serde_json::json!([
            "srx-tool-exec-v2",
            digest_hex(&self.config.session_id.0),
            self.run_counter,
            self.goal_round,
            turn,
            call_idx,
            call.name,
            call.arguments,
        ]))
        .map_err(|e| AgentError::PolicyDenied {
            reason: format!("tool key jcs failed: {e}"),
        })?;
        let digest = sha256_blob(seed_jcs.as_bytes());
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest.0.0[..16]);
        Ok(IdempotencyKey(key))
    }

    fn zone0_prefix_hash(&self) -> BlobDigest {
        let mut buf = String::new();
        for entry in &self.transcript {
            if entry.pinned_zone0 {
                buf.push_str(&entry.role);
                buf.push(':');
                buf.push_str(&entry.content);
                buf.push('\n');
            }
        }
        sha256_blob(buf.as_bytes())
    }

    fn drain_steer_into_transcript<F>(
        &mut self,
        turn: u32,
        events: &mut Vec<AgentTurnEvent>,
        on_event: &mut F,
    ) -> bool
    where
        F: FnMut(&AgentTurnEvent) + Send,
    {
        let mut ingested = false;
        while self.inbox.has_pending_steer() {
            if let Some(msg) = self.inbox.pop_next()
                && msg.mode == InboxMode::Steer
            {
                let (safe, _) = cached_secret_matcher().redact(&msg.text);
                self.transcript.push(TranscriptEntry {
                    role: "user".to_owned(),
                    content: format!("[steer] {safe}"),
                    pinned_zone0: false,
                    taint_lane: TaintLane::LaneA,
                    trust_rank: TrustRank::OperatorSigned,
                    cas_digest: None,
                });
                let ev = AgentTurnEvent::SteerIngested { turn, text: safe };
                on_event(&ev);
                events.push(ev);
                ingested = true;
            }
        }
        for text in self.steer_handle.drain_steer() {
            let (safe, _) = cached_secret_matcher().redact(&text);
            self.transcript.push(TranscriptEntry {
                role: "user".to_owned(),
                content: format!("[steer] {safe}"),
                pinned_zone0: false,
                taint_lane: TaintLane::LaneA,
                trust_rank: TrustRank::OperatorSigned,
                cas_digest: None,
            });
            let ev = AgentTurnEvent::SteerIngested { turn, text: safe };
            on_event(&ev);
            events.push(ev);
            ingested = true;
        }
        ingested
    }

    fn evaluate_tool_policy(&self, call: &AgentToolCall) -> Result<(), String> {
        let (action, resource_type, action_risk) = classify_agent_tool(&call.name, None, false);
        let resource_id = match call.name.as_str() {
            "read_file" | "list_dir" | "glob_files" | "grep_files" | "grep_search" => {
                let raw_path = call
                    .arguments
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(".");
                if raw_path == "." {
                    ".".to_owned()
                } else {
                    match self.tools.confine_path_with_rel(raw_path, false, true) {
                        Ok((_, rel)) => rel,
                        Err(err) if err.starts_with("cannot access ") => {
                            // Allow missing-file errors to reach tool execution for LoopThrashGuard.
                            self.tools
                                .confine_path_with_rel(raw_path, false, false)
                                .map(|(_, rel)| rel)?
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            "read_cas_span" => call
                .arguments
                .get("digest_hex")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("cas")
                .to_owned(),
            "execute_code" => "execute_code".to_owned(),
            "edit_file" | "write_file" | "apply_patch" => {
                let raw_path = call
                    .arguments
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(".");
                let (_, rel_canon) = self.tools.confine_path_with_rel(raw_path, true, false)?;
                rel_canon
            }
            "run_command" => call
                .arguments
                .get("program")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("cmd")
                .to_owned(),
            other => other.to_owned(),
        };
        let action_risk = if call.name == "execute_code" {
            srx_policy::ActionRisk::ReadOnly
        } else {
            action_risk
        };
        let action = if call.name == "execute_code" {
            "ReadFile"
        } else {
            action
        };

        let untrusted = self.taint.is_untrusted();
        let req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: "srx-agent".to_owned(),
            action: action.to_owned(),
            resource_type: resource_type.to_owned(),
            resource_id,
            context: PolicyContext {
                session_id: self.config.session_id,
                autonomy_mode: self.config.autonomy,
                sandbox_tier: self.config.sandbox,
                egress_tier: self.config.egress,
                agent_mode: self.config.agent_mode,
                tainted_by_untrusted_read: untrusted,
                action_consumes_tainted_input: untrusted,
                target_is_pinned_llm_provider: false,
                source_trust_rank: self.taint.min_rank(),
                action_risk,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::Cli,
                peer_role: "owner".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let decision = self
            .policy
            .evaluate(&req, current_unix_ns())
            .map_err(|e| format!("policy evaluation failed: {e}"))?;
        match decision.verdict {
            PolicyVerdict::Permit => {
                if Self::is_read_only_mode(self.config.agent_mode)
                    && !READ_ONLY_TOOLS.contains(&call.name.as_str())
                {
                    return Err("inv-9-plan-explore-readonly".to_owned());
                }
                Ok(())
            }
            PolicyVerdict::Forbid { rule_id } => Err(rule_id),
            PolicyVerdict::RequireApproval { advice_reason } => Err(advice_reason),
            PolicyVerdict::RequireDeclassification { rule_id, .. } => Err(rule_id),
        }
    }
}

fn is_exact_completion_marker(text: &str, marker: &str) -> bool {
    text.lines().any(|line| line.trim() == marker)
}

fn transcript_tokens(entries: &[TranscriptEntry]) -> u32 {
    entries_tokens(entries)
}

fn entries_tokens(entries: &[TranscriptEntry]) -> u32 {
    entries
        .iter()
        .map(|e| approx_tokens(&e.role).saturating_add(approx_tokens(&e.content)))
        .fold(0u32, u32::saturating_add)
}

#[cfg(test)]
mod batch_ag_tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-agent-loop-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        dir
    }

    #[test]
    fn os_command_runner_guards_program_output_cap_and_timeout() {
        let dir = temp_dir("runner");
        let runner = OsCommandRunner;
        assert!(
            runner
                .run(
                    "bad.bat",
                    &[],
                    &dir,
                    SandboxTier::Tier2OsSandbox,
                    EgressTier::AirgapLocal,
                    1024,
                    Duration::from_secs(1),
                )
                .is_err()
        );
        assert!(
            runner
                .run(
                    "",
                    &[],
                    &dir,
                    SandboxTier::Tier2OsSandbox,
                    EgressTier::AirgapLocal,
                    1024,
                    Duration::from_secs(1),
                )
                .is_err()
        );
        assert!(
            runner
                .run(
                    "echo\x07",
                    &[],
                    &dir,
                    SandboxTier::Tier2OsSandbox,
                    EgressTier::AirgapLocal,
                    1024,
                    Duration::from_secs(1),
                )
                .is_err()
        );
        assert!(
            runner
                .run(
                    "echo",
                    &["ok".to_owned()],
                    &dir,
                    SandboxTier::Tier2OsSandbox,
                    EgressTier::AirgapLocal,
                    1024,
                    Duration::ZERO,
                )
                .is_err()
        );

        #[cfg(unix)]
        {
            let truncated = runner
                .run(
                    "/bin/echo",
                    &["0123456789abcdef".to_owned()],
                    &dir,
                    SandboxTier::Tier2OsSandbox,
                    EgressTier::AirgapLocal,
                    8,
                    Duration::from_secs(2),
                )
                .unwrap_or_else(|e| panic!("echo failed: {e}"));
            assert!(truncated.len() <= 8);

            let timed_out = runner.run(
                "/bin/sleep",
                &["5".to_owned()],
                &dir,
                SandboxTier::Tier2OsSandbox,
                EgressTier::AirgapLocal,
                1024,
                Duration::from_millis(80),
            );
            assert!(timed_out.is_err());
            assert!(timed_out.err().unwrap_or_default().contains("timed out"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_nofollow_regular_rejects_oversize_and_symlinks() {
        let dir = temp_dir("open");
        let ok_file = dir.join("ok.txt");
        std::fs::write(&ok_file, b"hello").unwrap_or_else(|e| panic!("write ok: {e}"));
        assert!(open_nofollow_regular(&ok_file, 16, "ok").is_ok());
        assert!(open_nofollow_regular(&ok_file, 4, "ok").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.join("link.txt");
            symlink(&ok_file, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(open_nofollow_regular(&link, 16, "link").is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skill_search_skips_symlinked_skill_directories() {
        let root = temp_dir("skill-search");
        let outside = temp_dir("skill-outside");
        let safe_skill = root.join(".agents/skills/safe");
        let _ = std::fs::create_dir_all(&safe_skill);
        let _ = std::fs::write(safe_skill.join("SKILL.md"), "safe workspace skill");
        let _ = std::fs::write(outside.join("SKILL.md"), "leaked outside secret skill");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let _ = symlink(&outside, root.join(".agents/skills/escape"));
        }

        let tools = BuiltinWorkspaceTools::new(&root)
            .unwrap_or_else(|e| panic!("workspace tools init failed: {e}"));
        let (ok, out) = tools.tool_skill_search(&serde_json::json!({ "query": "skill" }));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);

        assert!(ok, "skill_search should succeed");
        assert!(out.contains("safe workspace skill"));
        assert!(!out.contains("leaked outside secret skill"));
    }

    #[tokio::test]
    async fn ptc_resume_checkpoint_and_local_grammar_hook_work_end_to_end() {
        struct MockResumeDispatcher {
            rep: srx_proto::ptc::PtcRunRep,
        }
        #[async_trait::async_trait]
        impl PtcDispatcher for MockResumeDispatcher {
            async fn run_ptc(
                &self,
                _req: srx_proto::ptc::PtcRunReq,
            ) -> Result<srx_proto::ptc::PtcRunRep, AgentError> {
                Ok(self.rep.clone())
            }
            async fn cancel_ptc(
                &self,
                _req: srx_proto::ptc::PtcCancelReq,
            ) -> Result<bool, AgentError> {
                Ok(false)
            }
            async fn status_ptc(
                &self,
                _req: srx_proto::ptc::PtcStatusReq,
            ) -> Result<srx_proto::ptc::PtcStatusRep, AgentError> {
                Ok(srx_proto::ptc::PtcStatusRep {
                    active_workers: 0,
                    max_workers: 1,
                    vm_ops_used: 0,
                    host_calls_used: 0,
                    peak_heap_bytes: 0,
                })
            }
            async fn resume_ptc(
                &self,
                _req: srx_proto::ptc::PtcResumeReq,
            ) -> Result<srx_proto::ptc::PtcRunRep, AgentError> {
                Ok(self.rep.clone())
            }
        }
        struct DummyTransport;
        #[async_trait::async_trait]
        impl LlmTransport for DummyTransport {
            async fn complete(
                &self,
                _account: &AccountHandle,
                _req: LlmRequest,
            ) -> Result<(String, crate::LlmUsage), crate::LlmError> {
                Err(crate::LlmError::TransportFailed {
                    detail: "unused".to_owned(),
                })
            }
            async fn stream(
                &self,
                _account: &AccountHandle,
                _req: LlmRequest,
                _cancel: CancelToken,
            ) -> Result<(Vec<crate::StreamChunk>, crate::LlmUsage), crate::LlmError> {
                Err(crate::LlmError::TransportFailed {
                    detail: "unused".to_owned(),
                })
            }
            async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), crate::LlmError> {
                Ok(())
            }
        }

        let root = temp_dir("ptc-resume");
        let _ = std::fs::create_dir_all(&root);
        let rollback = srx_proto::ptc::TurnRollbackHandle {
            exec_id: 77,
            session_id: SessionId([0x42; 16]),
            entries: vec![srx_proto::ptc::PtcPreimageEntry {
                rel_path: "src/lib.rs".to_owned(),
                pre_digest: Some(srx_proto::ContentDigest([0x01; 32])),
                post_digest: Some(srx_proto::ContentDigest([0x02; 32])),
            }],
        };
        let rep = srx_proto::ptc::PtcRunRep {
            outcome: PtcScriptOutcome::Completed {
                output_json: br#"{"done":true}"#.to_vec(),
            },
            log_utf8: Vec::new(),
            trace: srx_proto::ptc::PtcExecutionTrace {
                exec_id: 77,
                script_sha256: srx_proto::ContentDigest([0x09; 32]),
                vm_ops_used: 12,
                host_calls_used: 1,
                peak_heap_bytes: 1024,
                wall_ms: 3,
                taint_rank_in: TrustRank::VerifiedArtifact,
                taint_rank_out: TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: Vec::new(),
                rolled_back_paths: vec!["src/tmp.rs".to_owned()],
                rollback_handle: Some(rollback.clone()),
            },
        };
        let mut cfg = AgentLoopConfig::for_workspace(root.clone(), "test-model");
        cfg.session_id = SessionId([0x42; 16]);
        let mut runner = AgentLoopRunner::new(DummyTransport, cfg)
            .unwrap_or_else(|e| panic!("runner init: {e}"))
            .with_ptc_dispatcher(Arc::new(MockResumeDispatcher { rep }))
            .with_ptc_local_grammar(Some("start: \"ok\"".to_owned()));

        assert_eq!(
            runner.ptc_grammar_for_local_llm(),
            GrammarConstraint::Ebnf("start: \"ok\"".to_owned())
        );

        let env = runner
            .resume_ptc_checkpoint(srx_proto::ptc::PtcResumeReq {
                checkpoint_id: [0x11; 16],
                session_id: SessionId([0x42; 16]),
                approval_nonce: [0x22; 32],
                approved: true,
                approval_receipt: None,
                declassification: None,
            })
            .await
            .unwrap_or_else(|e| panic!("resume failed: {e}"));
        assert!(env.ok);
        assert_eq!(env.rollback_handle, Some(rollback));
        assert_eq!(env.rolled_back_paths, vec!["src/tmp.rs".to_owned()]);
        assert_eq!(env.taint_rank, TrustRank::UntrustedExternal);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn webfetch_url_rejects_all_canonical_invisible_format_scalars() {
        for ch in [
            '\u{034F}',
            '\u{180E}',
            '\u{2060}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            let url = format!("https://example.com/{ch}path");
            assert!(
                validate_webfetch_url(&url).is_err(),
                "expected webfetch URL rejection for U+{:04X}",
                ch as u32
            );
        }
    }
}
