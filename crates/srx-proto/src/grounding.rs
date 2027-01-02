//! `#![no_std]` + `alloc` wire contracts for reply grounding, typed presentations,
//! condition/restart turn recovery, memoized PTC replay, and mandatory `ToolWhy`
//! (`design/grounding.md`, `0x0384..=0x0389`, negotiated via [`crate::EXT_CAP_GROUNDING_V1`]).

use crate::ids::{ContentDigest, SessionId};
use crate::policy::{ActionRisk, TrustRank};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use thiserror::Error;

/// Verify candidate citations in a sealed assistant Markdown block (`0x0384`).
pub const CMD_REPLY_GROUND_CHECK: u16 = 0x0384;
/// Return a read-only whole-agent inspector snapshot (`0x0385`).
pub const CMD_AGENT_INSPECT: u16 = 0x0385;
/// List active and recent `TurnCondition` rows for a session or workspace (`0x0386`).
pub const CMD_TURN_CONDITION_LIST: u16 = 0x0386;
/// Invoke one operator-selected `RestartOption` for a waiting `TurnCondition` (`0x0387`).
pub const CMD_TURN_RESTART_INVOKE: u16 = 0x0387;
/// Start or resume a pure read-only PTC script in `MemoizedReplay` mode (`0x0388`).
pub const CMD_PTC_REPLAY_RUN: u16 = 0x0388;
/// Return the secret-scrubbed next-turn wire request payload (`0x0389`).
pub const CMD_SESSION_SHOW_REQUEST: u16 = 0x0389;

/// Canonical `ext_jcs` namespace recorded in frozen `srx-audit.db` (`user_version = 1`).
pub const GROUNDING_AUDIT_EXT_NAMESPACE: &str = "srx_grounding_v1";
/// Maximum serialized byte size for one `"srx_grounding_v1"` `ext_jcs` audit entry.
pub const MAX_GROUNDING_AUDIT_EXT_BYTES: usize = 2_048;
/// Maximum candidate citations extracted per sealed Markdown block.
pub const MAX_GROUNDING_CANDIDATES: usize = 128;
/// Maximum UTF-8 byte length for one sanitized `GroundingFinding::detail`.
pub const MAX_GROUNDING_DETAIL_BYTES: usize = 256;
/// Soft verification budget in milliseconds per sealed Markdown block.
pub const DEFAULT_GROUNDING_BUDGET_MS: u16 = 25;
/// Maximum serialized byte length for one data-only `PresentationSpan` (`INV-SURF-02`).
pub const MAX_PRESENTATION_SPAN_BYTES: usize = 1_024;
/// Maximum UTF-8 byte length for one required `ToolWhy` justification string.
pub const MAX_TOOL_WHY_BYTES: usize = 240;
/// Maximum memoized read-only tool calls stored for one pure PTC replay run (`OQ-GRD-2`).
pub const MAX_PTC_MEMO_CALLS: u32 = 64;
/// Maximum total cached output bytes across one pure PTC replay run (`4 MiB`, `OQ-GRD-2`).
pub const MAX_PTC_MEMO_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum wait-graph edges returned in one `AgentInspectorSnapshot`.
pub const MAX_INSPECTOR_EDGES: usize = 64;
/// Maximum touched file entries returned in one `AgentInspectorSnapshot`.
pub const MAX_INSPECTOR_FILES: usize = 128;
/// Inline payload ceiling for `CMD_SESSION_SHOW_REQUEST` before spilling to `CAS` (`48 KiB`).
pub const MAX_SHOW_REQUEST_INLINE_BYTES: usize = 48 * 1024;

/// Kind of candidate reference extracted from a sealed assistant Markdown block.
#[repr(u8)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize_repr, Deserialize_repr,
)]
pub enum GroundingCandidateKind {
    FilePath = 0,
    FileLine = 1,
    SymbolRef = 2,
    CliFlag = 3,
}

/// Bounded candidate citation submitted to `CMD_REPLY_GROUND_CHECK` (`0x0384`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroundingCandidate {
    pub kind: GroundingCandidateKind,
    pub token: String,
    pub byte_start: u32,
    pub byte_end: u32,
}

/// Read-only verification outcome for one candidate reference (`P-04`).
#[repr(u8)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize_repr, Deserialize_repr,
)]
pub enum GroundingFindingKind {
    MissingPath = 0,
    UndefinedSymbol = 1,
    SignatureMismatch = 2,
    UnknownFlag = 3,
    Unverified = 4,
}

/// Structured diagnostic returned by `CMD_REPLY_GROUND_CHECK` (`0x0384`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroundingFinding {
    pub kind: GroundingFindingKind,
    pub token: String,
    pub byte_start: u32,
    pub byte_end: u32,
    pub detail: String,
}

/// Request payload for `CMD_REPLY_GROUND_CHECK` (`0x0384`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyGroundCheckReq {
    pub session_id: SessionId,
    pub workspace_head_oid: [u8; 32],
    pub budget_ms: u16,
    pub candidates: Vec<GroundingCandidate>,
}

/// Response payload for `CMD_REPLY_GROUND_CHECK` (`0x0384`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyGroundCheckResp {
    pub findings: Vec<GroundingFinding>,
    pub elapsed_ms: u16,
    pub timed_out: bool,
}

/// Closed, data-only typed presentation tag (`INV-SURF-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PresentationSpan {
    FileSpan {
        worktree_id: String,
        rel_path: String,
        line: Option<u32>,
        col: Option<u32>,
    },
    SymbolRef {
        lang: String,
        qualified_name: String,
    },
    CasDigest {
        digest: ContentDigest,
    },
    AgentId {
        session_id: SessionId,
    },
    ToolCallId {
        session_id: SessionId,
        call_id: String,
    },
    PolicyReceipt {
        receipt_id: [u8; 16],
    },
}

/// Causal wait-graph edge reported inside `AgentInspectorSnapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWaitEdge {
    pub from_session: SessionId,
    pub to_session: SessionId,
    pub relation: String,
}

/// Read-only whole-agent snapshot returned by `CMD_AGENT_INSPECT` (`0x0385`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInspectorSnapshot {
    pub session_id: SessionId,
    pub role: String,
    pub policy_ceiling: String,
    pub trust_rank: TrustRank,
    pub active_leases: Vec<String>,
    pub pending_approvals: u32,
    pub wait_edges: Vec<AgentWaitEdge>,
    pub touched_files: Vec<(String, ContentDigest)>,
    pub pinned_tools_digest: ContentDigest,
}

/// Request payload for `CMD_AGENT_INSPECT` (`0x0385`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInspectReq {
    pub target_session: SessionId,
}

/// Response payload for `CMD_AGENT_INSPECT` (`0x0385`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInspectResp {
    pub snapshot: AgentInspectorSnapshot,
}

/// Structured non-approval pause reason persisted in `turn_conditions`.
#[repr(u8)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize_repr, Deserialize_repr,
)]
pub enum TurnConditionKind {
    WorktreeDrift = 0,
    RateLimited = 1,
    VerificationFailed = 2,
    MergeConflict = 3,
    PolicyBlocked = 4,
    BudgetThreshold = 5,
}

/// Closed set of safe operator-selectable recovery actions for a `TurnCondition`.
#[repr(u8)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize_repr, Deserialize_repr,
)]
pub enum RestartOption {
    RetryWithBackoff = 0,
    SubstituteValue = 1,
    CompactAndRetry = 2,
    SkipToolCall = 3,
    SwitchModel = 4,
    AbortTurn = 5,
}

impl RestartOption {
    /// Returns the bit flag for this restart option in `allowed_restarts_mask`.
    #[must_use]
    pub const fn bit_mask(self) -> u32 {
        1u32 << (self as u32)
    }

    /// All closed `RestartOption` variants in canonical bit order.
    pub const ALL: [Self; 6] = [
        Self::RetryWithBackoff,
        Self::SubstituteValue,
        Self::CompactAndRetry,
        Self::SkipToolCall,
        Self::SwitchModel,
        Self::AbortTurn,
    ];
}

impl TurnConditionKind {
    /// Returns the canonical bitmask of allowed safe restarts.
    ///
    /// `PolicyBlocked` strictly excludes retry, substitute, and skip options so no restart
    /// choice can bypass `Cedar` policy (`P-02`).
    #[must_use]
    pub const fn allowed_restarts_mask(self) -> u32 {
        match self {
            Self::WorktreeDrift => {
                RestartOption::RetryWithBackoff.bit_mask()
                    | RestartOption::CompactAndRetry.bit_mask()
                    | RestartOption::AbortTurn.bit_mask()
            }
            Self::RateLimited => {
                RestartOption::RetryWithBackoff.bit_mask()
                    | RestartOption::SwitchModel.bit_mask()
                    | RestartOption::AbortTurn.bit_mask()
            }
            Self::VerificationFailed => {
                RestartOption::RetryWithBackoff.bit_mask()
                    | RestartOption::SubstituteValue.bit_mask()
                    | RestartOption::CompactAndRetry.bit_mask()
                    | RestartOption::SwitchModel.bit_mask()
                    | RestartOption::AbortTurn.bit_mask()
            }
            Self::MergeConflict => {
                RestartOption::CompactAndRetry.bit_mask() | RestartOption::AbortTurn.bit_mask()
            }
            Self::PolicyBlocked => {
                RestartOption::CompactAndRetry.bit_mask()
                    | RestartOption::SwitchModel.bit_mask()
                    | RestartOption::AbortTurn.bit_mask()
            }
            Self::BudgetThreshold => {
                RestartOption::CompactAndRetry.bit_mask()
                    | RestartOption::SwitchModel.bit_mask()
                    | RestartOption::AbortTurn.bit_mask()
            }
        }
    }
}

/// Lifecycle state of one persisted `turn_conditions` row.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize_repr, Deserialize_repr)]
pub enum TurnConditionState {
    Waiting = 0,
    Resolved = 1,
    Aborted = 2,
}

/// Wire DTO for one `turn_conditions` row (`KERNEL_V28_DDL`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnConditionDto {
    pub condition_id: [u8; 16],
    pub session_id: SessionId,
    pub turn_seq: u64,
    pub kind: TurnConditionKind,
    pub detail_redacted: String,
    pub allowed_restarts_mask: u32,
    pub state: TurnConditionState,
    pub chosen_restart: Option<RestartOption>,
    pub created_ns: i64,
    pub resolved_ns: Option<i64>,
}

/// Request payload for `CMD_TURN_CONDITION_LIST` (`0x0386`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnConditionListReq {
    pub session_id: SessionId,
    pub include_resolved: bool,
}

/// Response payload for `CMD_TURN_CONDITION_LIST` (`0x0386`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnConditionListResp {
    pub conditions: Vec<TurnConditionDto>,
}

/// Request payload for `CMD_TURN_RESTART_INVOKE` (`0x0387`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnRestartInvokeReq {
    pub condition_id: [u8; 16],
    pub option: RestartOption,
    pub substitute_digest: Option<ContentDigest>,
    pub approval_receipt_id: Option<[u8; 16]>,
}

/// Response payload for `CMD_TURN_RESTART_INVOKE` (`0x0387`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnRestartInvokeResp {
    pub condition_id: [u8; 16],
    pub state: TurnConditionState,
    pub applied_option: RestartOption,
}

/// Suspend/resume strategy for PTC `Code Mode` scripts.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize_repr, Deserialize_repr)]
pub enum PtcReplayMode {
    HeapCheckpoint = 0,
    MemoizedReplay = 1,
}

/// Wire DTO for one `ptc_memo_log` row (`KERNEL_V28_DDL`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcMemoEntryDto {
    pub exec_id: u64,
    pub call_seq: u32,
    pub tool_name: String,
    pub args_blake3: [u8; 32],
    pub workspace_head_oid: [u8; 32],
    pub output_cas_digest: ContentDigest,
    pub output_byte_len: u64,
    pub ok: bool,
}

/// Request payload for `CMD_PTC_REPLAY_RUN` (`0x0388`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcReplayRunReq {
    pub session_id: SessionId,
    pub exec_id: u64,
    pub workspace_head_oid: [u8; 32],
    pub mode: PtcReplayMode,
}

/// Response payload for `CMD_PTC_REPLAY_RUN` (`0x0388`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcReplayRunResp {
    pub exec_id: u64,
    pub replayed_calls: u32,
    pub drifted: bool,
    pub condition_id: Option<[u8; 16]>,
}

/// Request payload for `CMD_SESSION_SHOW_REQUEST` (`0x0389`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionShowRequestReq {
    pub session_id: SessionId,
}

/// Response payload for `CMD_SESSION_SHOW_REQUEST` (`0x0389`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionShowRequestResp {
    pub session_id: SessionId,
    pub inline_payload: Option<String>,
    pub cas_digest: Option<ContentDigest>,
    pub total_bytes: u64,
    pub redacted_count: u32,
}

/// Validation errors for mandatory `ToolWhy` justifications.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ToolWhyError {
    #[error("tool `why` justification must not be empty")]
    Empty,
    #[error("tool `why` justification exceeds {limit} bytes")]
    TooLong { limit: usize },
    #[error("tool `why` justification must be a single line")]
    Multiline,
    #[error("tool `why` justification contains a forbidden control or invisible character")]
    ForbiddenCharacter,
}

/// Returns `true` when `risk` requires a top-level `why` justification field.
#[must_use]
pub const fn action_risk_requires_why(risk: ActionRisk) -> bool {
    matches!(
        risk,
        ActionRisk::LocalReversible
            | ActionRisk::LocalStateWrite
            | ActionRisk::ExternalMutation
            | ActionRisk::DestructiveOrPrivilege
    )
}

/// Validates syntactic bounds on a `ToolWhy` string (`1..=240` bytes, single line, no control/BiDi).
///
/// Callers with access to `LinearSecretMatcher` MUST also scrub the returned string (`K-INV-12`).
pub fn validate_tool_why_syntax(raw: &str) -> Result<String, ToolWhyError> {
    if raw.contains('\n') || raw.contains('\r') {
        return Err(ToolWhyError::Multiline);
    }
    if raw
        .chars()
        .any(|ch| ch.is_control() || crate::is_invisible_or_control(ch))
    {
        return Err(ToolWhyError::ForbiddenCharacter);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ToolWhyError::Empty);
    }
    if trimmed.len() > MAX_TOOL_WHY_BYTES {
        return Err(ToolWhyError::TooLong {
            limit: MAX_TOOL_WHY_BYTES,
        });
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_blocked_never_allows_bypass_restarts() {
        let mask = TurnConditionKind::PolicyBlocked.allowed_restarts_mask();
        assert_eq!(mask & RestartOption::RetryWithBackoff.bit_mask(), 0);
        assert_eq!(mask & RestartOption::SubstituteValue.bit_mask(), 0);
        assert_eq!(mask & RestartOption::SkipToolCall.bit_mask(), 0);
        assert_ne!(mask & RestartOption::CompactAndRetry.bit_mask(), 0);
        assert_ne!(mask & RestartOption::SwitchModel.bit_mask(), 0);
        assert_ne!(mask & RestartOption::AbortTurn.bit_mask(), 0);
    }

    #[test]
    fn action_risk_requires_why_matches_mutating_and_exec_variants() {
        assert!(!action_risk_requires_why(ActionRisk::ReadOnly));
        assert!(!action_risk_requires_why(ActionRisk::NetworkRead));
        assert!(action_risk_requires_why(ActionRisk::LocalReversible));
        assert!(action_risk_requires_why(ActionRisk::LocalStateWrite));
        assert!(action_risk_requires_why(ActionRisk::ExternalMutation));
        assert!(action_risk_requires_why(ActionRisk::DestructiveOrPrivilege));
    }

    #[test]
    fn tool_why_syntax_enforces_bounds_and_hygiene() {
        assert_eq!(validate_tool_why_syntax(""), Err(ToolWhyError::Empty));
        assert_eq!(validate_tool_why_syntax("   "), Err(ToolWhyError::Empty));
        assert_eq!(
            validate_tool_why_syntax("line one\nline two"),
            Err(ToolWhyError::Multiline)
        );
        assert_eq!(
            validate_tool_why_syntax("line one\rline two"),
            Err(ToolWhyError::Multiline)
        );
        assert_eq!(
            validate_tool_why_syntax("bad\u{202E}bidi"),
            Err(ToolWhyError::ForbiddenCharacter)
        );
        assert_eq!(
            validate_tool_why_syntax("bad\x1b[31mansi"),
            Err(ToolWhyError::ForbiddenCharacter)
        );
        let exact = "a".repeat(MAX_TOOL_WHY_BYTES);
        assert_eq!(validate_tool_why_syntax(&exact), Ok(exact));
        let over = "a".repeat(MAX_TOOL_WHY_BYTES + 1);
        assert_eq!(
            validate_tool_why_syntax(&over),
            Err(ToolWhyError::TooLong {
                limit: MAX_TOOL_WHY_BYTES
            })
        );
    }

    #[test]
    fn grounding_dtos_round_trip_postcard() -> Result<(), postcard::Error> {
        let req = ReplyGroundCheckReq {
            session_id: SessionId([1u8; 16]),
            workspace_head_oid: [2u8; 32],
            budget_ms: DEFAULT_GROUNDING_BUDGET_MS,
            candidates: alloc::vec![GroundingCandidate {
                kind: GroundingCandidateKind::FileLine,
                token: "crates/srx-kit/src/ref_uri.rs:42".to_string(),
                byte_start: 10,
                byte_end: 43,
            }],
        };
        let bytes = postcard::to_allocvec(&req)?;
        let decoded: ReplyGroundCheckReq = postcard::from_bytes(&bytes)?;
        assert_eq!(decoded, req);

        let cond = TurnConditionDto {
            condition_id: [3u8; 16],
            session_id: SessionId([1u8; 16]),
            turn_seq: 7,
            kind: TurnConditionKind::PolicyBlocked,
            detail_redacted: "denied by Cedar".to_string(),
            allowed_restarts_mask: TurnConditionKind::PolicyBlocked.allowed_restarts_mask(),
            state: TurnConditionState::Waiting,
            chosen_restart: None,
            created_ns: 42,
            resolved_ns: None,
        };
        let cbytes = postcard::to_allocvec(&cond)?;
        let cdecoded: TurnConditionDto = postcard::from_bytes(&cbytes)?;
        assert_eq!(cdecoded, cond);

        let span = PresentationSpan::FileSpan {
            worktree_id: "wt-main".to_string(),
            rel_path: "src/lib.rs".to_string(),
            line: Some(12),
            col: Some(4),
        };
        let sbytes = postcard::to_allocvec(&span)?;
        let sdecoded: PresentationSpan = postcard::from_bytes(&sbytes)?;
        assert_eq!(sdecoded, span);
        Ok(())
    }
}
