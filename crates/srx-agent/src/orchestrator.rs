//! Two-model plan-and-execute orchestrator, dynamic subagents, interactive questions,
//! conversation forking, and `/learn` rule/skill distiller for Antigravity ADE parity.

use crate::goal::{
    AgentSessionSnapshot, READ_ONLY_TOOLS, compute_snapshot_digest, digest_hex, generate_session_id,
};
use crate::prompt::cached_secret_matcher;
use crate::{AgentError, ModelIntent, sha256_blob};
use serde::{Deserialize, Serialize};
use srx_policy::SecretMatcher;
use srx_proto::SessionId;
use std::collections::{BTreeMap, VecDeque};

/// Hard ceiling on active concurrent subagents per [`SubagentManager`].
pub const MAX_ACTIVE_SUBAGENTS: usize = 16;
/// Hard ceiling on buffered inter-agent messages per subagent inbox.
pub const MAX_SUBAGENT_INBOX_MESSAGES: usize = 64;
/// Minimum options permitted on one [`AskQuestionItem`].
pub const MIN_ASK_OPTIONS: usize = 2;
/// Maximum options permitted on one [`AskQuestionItem`].
pub const MAX_ASK_OPTIONS: usize = 8;

/// Current phase of a two-model [`PlanExecuteSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlanPhase {
    Planning,
    AwaitingApproval,
    Executing,
    Reviewing,
    Completed,
}

/// Content-pinned handoff artifact emitted when leaving `Planning` mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanHandoffArtifact {
    pub plan_markdown: String,
    pub ordered_steps: Vec<String>,
    pub verification_commands: Vec<String>,
    pub replan_triggers: Vec<String>,
    /// Hex-encoded SHA-256 digest pinning plan contents before execution.
    pub content_digest_hex: String,
}

const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn compute_plan_digest_hex(
    plan_markdown: &str,
    ordered_steps: &[String],
    verification_commands: &[String],
) -> String {
    let mut canonical = plan_markdown.to_owned();
    for s in ordered_steps {
        canonical.push('\n');
        canonical.push_str(s);
    }
    for v in verification_commands {
        canonical.push('\n');
        canonical.push_str(v);
    }
    let digest = sha256_blob(canonical.as_bytes()).0.0;
    digest_hex(&digest)
}

impl PlanHandoffArtifact {
    /// Builds and content-pins a [`PlanHandoffArtifact`].
    pub fn build(
        plan_markdown: impl Into<String>,
        ordered_steps: Vec<String>,
        verification_commands: Vec<String>,
        replan_triggers: Vec<String>,
    ) -> Result<Self, AgentError> {
        let md = plan_markdown.into();
        if md.trim().is_empty() {
            return Err(AgentError::PolicyDenied {
                reason: "plan handoff markdown must be non-empty".to_owned(),
            });
        }
        if ordered_steps.is_empty() || ordered_steps.iter().any(|s| s.trim().is_empty()) {
            return Err(AgentError::PolicyDenied {
                reason: "plan handoff requires non-empty ordered_steps".to_owned(),
            });
        }
        if verification_commands.is_empty()
            || verification_commands.iter().any(|s| s.trim().is_empty())
        {
            return Err(AgentError::PolicyDenied {
                reason: "plan handoff requires at least one verification command".to_owned(),
            });
        }
        let content_digest_hex =
            compute_plan_digest_hex(&md, &ordered_steps, &verification_commands);
        Ok(Self {
            plan_markdown: md,
            ordered_steps,
            verification_commands,
            replan_triggers,
            content_digest_hex,
        })
    }

    /// Recomputes and verifies the SHA-256 content pin and required fields.
    pub fn verify_integrity(&self) -> Result<(), AgentError> {
        if self.plan_markdown.trim().is_empty()
            || self.ordered_steps.is_empty()
            || self.ordered_steps.iter().any(|s| s.trim().is_empty())
            || self.verification_commands.is_empty()
            || self
                .verification_commands
                .iter()
                .any(|s| s.trim().is_empty())
            || self.content_digest_hex.len() != 64
        {
            return Err(AgentError::PolicyDenied {
                reason:
                    "invalid PlanHandoffArtifact: missing markdown, steps, verification, or digest"
                        .to_owned(),
            });
        }
        let expected = compute_plan_digest_hex(
            &self.plan_markdown,
            &self.ordered_steps,
            &self.verification_commands,
        );
        if !ct_eq_hex(&self.content_digest_hex, &expected) {
            return Err(AgentError::PolicyDenied {
                reason: "PlanHandoffArtifact content_digest_hex mismatch".to_owned(),
            });
        }
        Ok(())
    }
}

/// Two-model plan-and-execute session pairing a reasoning planner with a fast executor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanExecuteSession {
    pub session_id: SessionId,
    pub planner_intent: ModelIntent,
    pub executor_intent: ModelIntent,
    pub phase: PlanPhase,
    pub require_approval: bool,
    pub plan: Option<PlanHandoffArtifact>,
    pub completed_steps: usize,
}

impl PlanExecuteSession {
    /// Creates a new session in [`PlanPhase::Planning`].
    pub fn new(
        planner_intent: ModelIntent,
        executor_intent: ModelIntent,
        require_approval: bool,
    ) -> Self {
        Self {
            session_id: generate_session_id(),
            planner_intent,
            executor_intent,
            phase: PlanPhase::Planning,
            require_approval,
            plan: None,
            completed_steps: 0,
        }
    }

    /// Returns the active [`ModelIntent`] for the current phase.
    pub fn active_intent(&self) -> ModelIntent {
        match self.phase {
            PlanPhase::Planning | PlanPhase::AwaitingApproval | PlanPhase::Reviewing => {
                self.planner_intent
            }
            PlanPhase::Executing | PlanPhase::Completed => self.executor_intent,
        }
    }

    /// Validates and pins `plan`, leaving [`PlanPhase::Planning`].
    pub fn exit_plan_mode(&mut self, plan: PlanHandoffArtifact) -> Result<PlanPhase, AgentError> {
        if self.phase != PlanPhase::Planning {
            return Err(AgentError::PolicyDenied {
                reason: format!(
                    "exit_plan_mode requires Planning phase, got {:?}",
                    self.phase
                ),
            });
        }
        plan.verify_integrity()?;
        self.plan = Some(plan);
        self.completed_steps = 0;
        self.phase = if self.require_approval {
            PlanPhase::AwaitingApproval
        } else {
            PlanPhase::Executing
        };
        Ok(self.phase)
    }

    /// Approves a pending plan and transitions to [`PlanPhase::Executing`].
    pub fn approve_plan(&mut self) -> Result<(), AgentError> {
        if self.phase != PlanPhase::AwaitingApproval {
            return Err(AgentError::PolicyDenied {
                reason: "approve_plan requires AwaitingApproval phase".to_owned(),
            });
        }
        self.phase = PlanPhase::Executing;
        Ok(())
    }

    /// Hands control back to the planner for re-planning.
    pub fn enter_plan_mode(&mut self, _reason: &str) {
        self.phase = PlanPhase::Planning;
    }

    /// Marks the next step complete and transitions to [`PlanPhase::Reviewing`] at the end.
    pub fn mark_step_done(&mut self) -> Result<PlanPhase, AgentError> {
        if self.phase != PlanPhase::Executing {
            return Err(AgentError::PolicyDenied {
                reason: "mark_step_done requires Executing phase".to_owned(),
            });
        }
        let total = self.plan.as_ref().map_or(0, |p| p.ordered_steps.len());
        if self.completed_steps < total {
            self.completed_steps += 1;
        }
        if self.completed_steps >= total {
            self.phase = PlanPhase::Reviewing;
        }
        Ok(self.phase)
    }
}

/// Enforces read-only tool allowlists during `Planning`, `AwaitingApproval`, and `Reviewing`.
pub fn is_tool_allowed_in_phase(phase: PlanPhase, tool_name: &str) -> bool {
    match phase {
        PlanPhase::Planning | PlanPhase::AwaitingApproval | PlanPhase::Reviewing => {
            READ_ONLY_TOOLS.contains(&tool_name)
        }
        PlanPhase::Executing => true,
        PlanPhase::Completed => false,
    }
}

/// Workspace isolation mode for a dynamic subagent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubagentWorkspaceMode {
    Inherit,
    Share,
    Branch,
}

/// Lifecycle state of one dynamic subagent instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubagentState {
    Running,
    Waiting,
    Completed,
    Blocked,
    Killed,
}

/// Reusable subagent type definition registered via `define_subagent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentTypeDef {
    pub name: String,
    pub description: String,
    pub system_prompt: String,
    pub enable_write_tools: bool,
    pub enable_mcp_tools: bool,
    pub enable_subagent_tools: bool,
}

/// Live subagent instance tracked by [`SubagentManager`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentInstance {
    pub conversation_id: String,
    pub type_name: String,
    pub role: String,
    pub workspace_mode: SubagentWorkspaceMode,
    pub state: SubagentState,
    pub inbox: VecDeque<String>,
}

/// Bounded in-memory dynamic subagent coordinator.
#[derive(Clone, Debug, Default)]
pub struct SubagentManager {
    types: BTreeMap<String, SubagentTypeDef>,
    instances: BTreeMap<String, SubagentInstance>,
    next_id: u64,
}

impl SubagentManager {
    /// Creates an empty [`SubagentManager`] pre-seeded with `research` and `self`.
    pub fn with_defaults() -> Self {
        let mut mgr = Self::default();
        let _ = mgr.define_subagent(SubagentTypeDef {
            name: "research".to_owned(),
            description: "Read-only codebase researcher.".to_owned(),
            system_prompt: "Research and report findings concisely.".to_owned(),
            enable_write_tools: false,
            enable_mcp_tools: false,
            enable_subagent_tools: false,
        });
        let _ = mgr.define_subagent(SubagentTypeDef {
            name: "self".to_owned(),
            description: "Full-capability sibling agent.".to_owned(),
            system_prompt: "Execute the assigned task and report verification results.".to_owned(),
            enable_write_tools: true,
            enable_mcp_tools: true,
            enable_subagent_tools: false,
        });
        mgr
    }

    /// Registers or replaces a reusable subagent type definition.
    pub fn define_subagent(&mut self, def: SubagentTypeDef) -> Result<(), AgentError> {
        if def.name.trim().is_empty() || def.system_prompt.trim().is_empty() {
            return Err(AgentError::PolicyDenied {
                reason: "subagent type name and system_prompt must be non-empty".to_owned(),
            });
        }
        self.types.insert(def.name.clone(), def);
        Ok(())
    }

    /// Launches a new subagent instance subject to [`MAX_ACTIVE_SUBAGENTS`].
    pub fn invoke_subagent(
        &mut self,
        type_name: &str,
        role: impl Into<String>,
        workspace_mode: SubagentWorkspaceMode,
        initial_prompt: &str,
    ) -> Result<String, AgentError> {
        if !self.types.contains_key(type_name) {
            return Err(AgentError::PolicyDenied {
                reason: format!("unknown subagent type '{type_name}'"),
            });
        }
        let active = self
            .instances
            .values()
            .filter(|i| matches!(i.state, SubagentState::Running | SubagentState::Waiting))
            .count();
        if active >= MAX_ACTIVE_SUBAGENTS {
            return Err(AgentError::PolicyDenied {
                reason: format!("active subagent limit reached ({MAX_ACTIVE_SUBAGENTS})"),
            });
        }
        self.next_id = self.next_id.saturating_add(1);
        let cid = format!("subagent-{}", self.next_id);
        let mut inbox = VecDeque::new();
        let (clean, _) = cached_secret_matcher().redact(initial_prompt);
        inbox.push_back(clean);
        self.instances.insert(
            cid.clone(),
            SubagentInstance {
                conversation_id: cid.clone(),
                type_name: type_name.to_owned(),
                role: role.into(),
                workspace_mode,
                state: SubagentState::Running,
                inbox,
            },
        );
        Ok(cid)
    }

    /// Sends a secret-scrubbed message to an active subagent inbox.
    pub fn send_message(&mut self, recipient: &str, message: &str) -> Result<(), AgentError> {
        let inst = self
            .instances
            .get_mut(recipient)
            .ok_or_else(|| AgentError::PolicyDenied {
                reason: format!("subagent '{recipient}' not found"),
            })?;
        if inst.state == SubagentState::Killed {
            return Err(AgentError::PolicyDenied {
                reason: format!("subagent '{recipient}' is killed"),
            });
        }
        if inst.inbox.len() >= MAX_SUBAGENT_INBOX_MESSAGES {
            inst.inbox.pop_front();
        }
        let (clean, _) = cached_secret_matcher().redact(message);
        inst.inbox.push_back(clean);
        if inst.state == SubagentState::Waiting {
            inst.state = SubagentState::Running;
        }
        Ok(())
    }

    /// Lists all tracked subagents in deterministic ID order.
    pub fn list_subagents(&self) -> Vec<&SubagentInstance> {
        self.instances.values().collect()
    }

    /// Kills specific subagents by conversation ID.
    pub fn kill_subagents(&mut self, ids: &[String]) -> usize {
        let mut killed = 0;
        for id in ids {
            if let Some(inst) = self.instances.get_mut(id)
                && inst.state != SubagentState::Killed
            {
                inst.state = SubagentState::Killed;
                killed += 1;
            }
        }
        killed
    }

    /// Kills all non-killed subagents.
    pub fn kill_all(&mut self) -> usize {
        let mut killed = 0;
        for inst in self.instances.values_mut() {
            if inst.state != SubagentState::Killed {
                inst.state = SubagentState::Killed;
                killed += 1;
            }
        }
        killed
    }
}

/// One multiple-choice prompt inside an [`AskQuestionBatch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskQuestionItem {
    pub question: String,
    pub options: Vec<String>,
    pub is_multi_select: bool,
}

impl AskQuestionItem {
    /// Validates option count (`2..=8`) and non-empty labels.
    pub fn validate(&self) -> Result<(), AgentError> {
        if self.question.trim().is_empty() {
            return Err(AgentError::PolicyDenied {
                reason: "question text must be non-empty".to_owned(),
            });
        }
        if !(MIN_ASK_OPTIONS..=MAX_ASK_OPTIONS).contains(&self.options.len()) {
            return Err(AgentError::PolicyDenied {
                reason: format!("options count must be {MIN_ASK_OPTIONS}..={MAX_ASK_OPTIONS}"),
            });
        }
        if self.options.iter().any(|o| o.trim().is_empty()) {
            return Err(AgentError::PolicyDenied {
                reason: "all question options must be non-empty".to_owned(),
            });
        }
        Ok(())
    }
}

/// Validated batch of interactive alignment questions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskQuestionBatch {
    pub questions: Vec<AskQuestionItem>,
}

impl AskQuestionBatch {
    /// Validates every item in the batch.
    pub fn validate(&self) -> Result<(), AgentError> {
        if self.questions.is_empty() {
            return Err(AgentError::PolicyDenied {
                reason: "AskQuestionBatch requires at least one question".to_owned(),
            });
        }
        for q in &self.questions {
            q.validate()?;
        }
        Ok(())
    }
}

/// User selection answer for one [`AskQuestionItem`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskQuestionAnswer {
    pub question_index: usize,
    pub selected_indices: Vec<usize>,
    pub free_text: Option<String>,
}

/// Target location when forking an active or completed conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForkTarget {
    SameDirectory,
    IsolatedWorktree { slug: String },
}

/// Metadata linking a forked snapshot back to its parent thread.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkLineage {
    pub parent_session_id: SessionId,
    pub fork_turn_index: Option<usize>,
    pub target: ForkTarget,
    pub snapshot: AgentSessionSnapshot,
}

/// Forks `snapshot` at `turn_index`, redacting secrets and preserving Zone 0 entries.
pub fn fork_session_snapshot(
    snapshot: &AgentSessionSnapshot,
    turn_index: Option<usize>,
    target: ForkTarget,
) -> Result<ForkLineage, AgentError> {
    if let ForkTarget::IsolatedWorktree { ref slug } = target {
        let valid_slug = !slug.is_empty()
            && slug == slug.trim()
            && slug.len() <= 64
            && !slug.starts_with('-')
            && !slug.ends_with('-')
            && !slug.contains("..")
            && !slug.contains('/')
            && !slug.contains('\\')
            && slug
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if !valid_slug || slug == "." {
            return Err(AgentError::PolicyDenied {
                reason: format!("invalid fork worktree slug '{slug}'"),
            });
        }
    }
    let matcher = cached_secret_matcher();
    let mut forked = snapshot.clone();
    forked.session_id = generate_session_id();
    let limit = turn_index.map_or(forked.transcript.len(), |n| n.min(forked.transcript.len()));
    forked.transcript.truncate(limit);
    for entry in &mut forked.transcript {
        let (clean, _) = matcher.redact(&entry.content);
        entry.content = clean;
    }
    forked.paused_on_restore = false;
    forked.snapshot_sha256 = compute_snapshot_digest(&forked)?;
    Ok(ForkLineage {
        parent_session_id: snapshot.session_id,
        fork_turn_index: turn_index,
        target,
        snapshot: forked,
    })
}

/// Target customization artifact type emitted by `/learn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LearnArtifactKind {
    Rule,
    Skill,
}

/// User-reviewable `/learn` proposal drafted from session corrections (never auto-written).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnProposal {
    pub kind: LearnArtifactKind,
    pub slug: String,
    pub target_rel_path: String,
    pub markdown_content: String,
    pub requires_user_approval: bool,
}

/// Distills session corrections and verified steps into a secret-scrubbed `/learn` draft.
pub fn distill_learn_proposal(
    kind: LearnArtifactKind,
    slug: &str,
    title: &str,
    corrections: &[String],
    verified_steps: &[String],
) -> Result<LearnProposal, AgentError> {
    let clean_slug = slug.trim().to_ascii_lowercase();
    if clean_slug.is_empty()
        || clean_slug.len() > 64
        || clean_slug.starts_with('-')
        || clean_slug.ends_with('-')
        || !clean_slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(AgentError::PolicyDenied {
            reason: format!("invalid /learn slug '{slug}'"),
        });
    }
    let matcher = cached_secret_matcher();
    let (redacted_title, _) = matcher.redact(title.trim());
    let safe_title: String = redacted_title
        .chars()
        .filter_map(|c| {
            if is_bidi_or_invisible(c) {
                None
            } else if c.is_control() {
                Some(' ')
            } else {
                Some(c)
            }
        })
        .collect::<String>()
        .trim()
        .to_owned();
    let mut md = match kind {
        LearnArtifactKind::Rule => format!(
            "---\ntrigger: model_decision\ndescription: {safe_title}\n---\n\n# {safe_title}\n\n"
        ),
        LearnArtifactKind::Skill => {
            format!("---\nname: {clean_slug}\ndescription: {safe_title}\n---\n\n# {safe_title}\n\n")
        }
    };
    if !corrections.is_empty() {
        md.push_str("## Rules\n\n");
        for item in corrections {
            let (clean, _) = matcher.redact(item.trim());
            if !clean.is_empty() {
                md.push_str("- ");
                md.push_str(&clean);
                md.push('\n');
            }
        }
        md.push('\n');
    }
    if !verified_steps.is_empty() {
        md.push_str("## Verified Procedure\n\n");
        for (idx, step) in verified_steps.iter().enumerate() {
            let (clean, _) = matcher.redact(step.trim());
            if !clean.is_empty() {
                md.push_str(&format!("{}. {clean}\n", idx + 1));
            }
        }
    }
    let target_rel_path = match kind {
        LearnArtifactKind::Rule => format!(".agents/rules/{clean_slug}.md"),
        LearnArtifactKind::Skill => format!(".agents/skills/{clean_slug}/SKILL.md"),
    };
    Ok(LearnProposal {
        kind,
        slug: clean_slug,
        target_rel_path,
        markdown_content: md,
        requires_user_approval: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::goal::TranscriptEntry;
    use crate::{CompactionGuard, GoalLoopGuard, LoopThrashGuard, TaintLane};
    use srx_policy::AgentMode;
    use srx_proto::{ContentDigest, TrustRank};

    #[test]
    fn plan_execute_enforces_read_only_and_transitions() -> Result<(), AgentError> {
        let mut session = PlanExecuteSession::new(ModelIntent::Deep, ModelIntent::Quick, true);
        assert_eq!(session.phase, PlanPhase::Planning);
        assert_eq!(session.active_intent(), ModelIntent::Deep);
        assert!(is_tool_allowed_in_phase(session.phase, "read_file"));
        assert!(!is_tool_allowed_in_phase(session.phase, "write_file"));

        let artifact = PlanHandoffArtifact::build(
            "Implement feature X",
            vec!["Step A".to_owned(), "Step B".to_owned()],
            vec!["cargo test".to_owned()],
            vec!["Missing API".to_owned()],
        )?;
        assert_eq!(
            session.exit_plan_mode(artifact)?,
            PlanPhase::AwaitingApproval
        );
        assert!(!is_tool_allowed_in_phase(session.phase, "write_file"));

        session.approve_plan()?;
        assert_eq!(session.active_intent(), ModelIntent::Quick);
        assert!(is_tool_allowed_in_phase(session.phase, "write_file"));
        assert_eq!(session.mark_step_done()?, PlanPhase::Executing);
        assert_eq!(session.mark_step_done()?, PlanPhase::Reviewing);
        Ok(())
    }

    #[test]
    fn subagent_lifecycle_enforces_cap_and_scrubs_messages() -> Result<(), AgentError> {
        let mut mgr = SubagentManager::with_defaults();
        let mut ids = Vec::new();
        for i in 0..MAX_ACTIVE_SUBAGENTS {
            ids.push(mgr.invoke_subagent(
                "research",
                format!("Worker {i}"),
                SubagentWorkspaceMode::Inherit,
                "Check module",
            )?);
        }
        assert!(
            mgr.invoke_subagent(
                "research",
                "Overflow",
                SubagentWorkspaceMode::Inherit,
                "Too many"
            )
            .is_err()
        );
        mgr.send_message(&ids[0], "Use token sk-1234567890abcdefghijklmnop")?;
        let first = mgr
            .list_subagents()
            .into_iter()
            .find(|s| s.conversation_id == ids[0]);
        assert!(first.is_some_and(|s| {
            s.inbox
                .iter()
                .all(|m| !m.contains("sk-1234567890abcdefghijklmnop"))
        }));
        assert_eq!(mgr.kill_subagents(&ids[..2]), 2);
        assert_eq!(mgr.kill_all(), MAX_ACTIVE_SUBAGENTS - 2);
        Ok(())
    }

    #[test]
    fn ask_question_validation_and_learn_distiller() -> Result<(), AgentError> {
        let batch = AskQuestionBatch {
            questions: vec![AskQuestionItem {
                question: "Pick target".to_owned(),
                options: vec!["(Recommended) Option A".to_owned(), "Option B".to_owned()],
                is_multi_select: false,
            }],
        };
        batch.validate()?;
        let bad = AskQuestionItem {
            question: "Too few".to_owned(),
            options: vec!["Only one".to_owned()],
            is_multi_select: false,
        };
        assert!(bad.validate().is_err());

        let prop = distill_learn_proposal(
            LearnArtifactKind::Skill,
            "deploy-check",
            "Verify deployment",
            &["Never embed sk-1234567890abcdefghijklmnop".to_owned()],
            &["Run cargo test".to_owned()],
        )?;
        assert!(prop.requires_user_approval);
        assert_eq!(prop.target_rel_path, ".agents/skills/deploy-check/SKILL.md");
        assert!(
            !prop
                .markdown_content
                .contains("sk-1234567890abcdefghijklmnop")
        );
        Ok(())
    }

    #[test]
    fn fork_snapshot_truncates_and_scrubs_secrets() -> Result<(), AgentError> {
        let snap = AgentSessionSnapshot {
            schema_version: 1,
            session_id: SessionId([1u8; 16]),
            agent_mode: AgentMode::Build,
            transcript: vec![
                TranscriptEntry {
                    role: "user".to_owned(),
                    content: "Turn 0 sk-1234567890abcdefghijklmnop".to_owned(),
                    pinned_zone0: false,
                    taint_lane: TaintLane::LaneA,
                    trust_rank: TrustRank::OperatorSigned,
                    cas_digest: None,
                },
                TranscriptEntry {
                    role: "assistant".to_owned(),
                    content: "Turn 1".to_owned(),
                    pinned_zone0: false,
                    taint_lane: TaintLane::LaneA,
                    trust_rank: TrustRank::OperatorSigned,
                    cas_digest: None,
                },
            ],
            taint_lane: TaintLane::LaneA,
            taint_min_rank: TrustRank::OperatorSigned,
            goal_guard: GoalLoopGuard::default(),
            thrash_guard: LoopThrashGuard::new().snapshot(),
            compaction_guard: CompactionGuard::for_window(100_000, 10_000),
            file_content_history: BTreeMap::new(),
            stale_retries_by_file: BTreeMap::new(),
            tool_journal: Vec::new(),
            checkpoints: Vec::new(),
            mode_audit_log: Vec::new(),
            spent_usd_micros: 0,
            run_counter: 1,
            goal_round: 0,
            next_audit_seq: 1,
            lane_c_digests: Vec::new(),
            paused_on_restore: true,
            snapshot_sha256: ContentDigest([0u8; 32]),
        };
        let forked = fork_session_snapshot(
            &snap,
            Some(1),
            ForkTarget::IsolatedWorktree {
                slug: "exp-branch".to_owned(),
            },
        )?;
        assert_ne!(forked.snapshot.session_id, snap.session_id);
        assert_eq!(forked.snapshot.transcript.len(), 1);
        assert!(
            !forked.snapshot.transcript[0]
                .content
                .contains("sk-1234567890abcdefghijklmnop")
        );
        assert!(!forked.snapshot.paused_on_restore);

        for bad_slug in ["--orphan", r"a\b", "foo\nbar", "a\u{202E}b", "."] {
            assert!(
                fork_session_snapshot(
                    &snap,
                    Some(1),
                    ForkTarget::IsolatedWorktree {
                        slug: bad_slug.to_owned(),
                    },
                )
                .is_err(),
                "expected bad fork slug rejected: {bad_slug:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn exit_plan_mode_verifies_digest_and_resets_steps_on_replan() -> Result<(), AgentError> {
        let mut session = PlanExecuteSession::new(ModelIntent::Deep, ModelIntent::Quick, false);
        let mut forged = PlanHandoffArtifact::build(
            "Legit plan",
            vec!["Step 1".to_owned()],
            vec!["cargo test".to_owned()],
            Vec::new(),
        )?;
        forged.ordered_steps.push("Injected step".to_owned());
        assert!(session.exit_plan_mode(forged).is_err());

        let valid = PlanHandoffArtifact::build(
            "Plan v1",
            vec!["Step 1".to_owned()],
            vec!["cargo test".to_owned()],
            Vec::new(),
        )?;
        assert_eq!(session.exit_plan_mode(valid)?, PlanPhase::Executing);
        assert_eq!(session.mark_step_done()?, PlanPhase::Reviewing);

        session.enter_plan_mode("replan");
        let v2 = PlanHandoffArtifact::build(
            "Plan v2",
            vec!["Step A".to_owned(), "Step B".to_owned()],
            vec!["cargo test".to_owned()],
            Vec::new(),
        )?;
        assert_eq!(session.exit_plan_mode(v2)?, PlanPhase::Executing);
        assert_eq!(session.completed_steps, 0);
        assert_eq!(session.mark_step_done()?, PlanPhase::Executing);
        assert_eq!(session.mark_step_done()?, PlanPhase::Reviewing);
        Ok(())
    }

    #[test]
    fn distill_learn_proposal_blocks_frontmatter_injection_and_flag_slugs() -> Result<(), AgentError>
    {
        assert!(
            distill_learn_proposal(LearnArtifactKind::Rule, "-bad-slug", "Title", &[], &[],)
                .is_err()
        );
        let prop = distill_learn_proposal(
            LearnArtifactKind::Rule,
            "safe-rule",
            "Good\ntrigger: always_on\n---\u{202E}",
            &[],
            &[],
        )?;
        assert!(
            !prop.markdown_content.contains("\ntrigger: always_on\n"),
            "frontmatter injection must be flattened: {}",
            prop.markdown_content
        );
        assert!(!prop.markdown_content.contains('\u{202E}'));
        Ok(())
    }
}
