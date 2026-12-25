//! Canonical live control-plane RPC commands and payloads for `srxd`, `srx`, `srx-tui`, and UIs.

use crate::{ActionRisk, AutonomyMode, EgressTier, SandboxTier, TrustRank, WaitHandleId};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

// Core daemon RPC opcodes (0x0010..=0x001F).
pub const CMD_PING: u16 = 0x0010;
pub const CMD_DOCTOR: u16 = 0x0011;
pub const CMD_CONFIG_SHOW: u16 = 0x0012;
pub const CMD_POLICY_EVAL: u16 = 0x0013;
pub const CMD_PLAN_GRAPH: u16 = 0x0014;
pub const CMD_HOOK_STATUS: u16 = 0x0015;
pub const CMD_SHUTDOWN: u16 = 0x0016;

// Worktree RPC opcodes (0x0020..=0x002F).
pub const CMD_WORKTREE_CREATE: u16 = 0x0020;
pub const CMD_WORKTREE_LIST: u16 = 0x0021;
pub const CMD_WORKTREE_STATUS: u16 = 0x0022;
pub const CMD_WORKTREE_UPDATE_CARD: u16 = 0x0023;
pub const CMD_WORKTREE_REMOVE: u16 = 0x0024;
pub const CMD_WORKTREE_DIFF: u16 = 0x0025;
pub const CMD_WORKTREE_APPLY_PATCH: u16 = 0x0026;
pub const CMD_WORKTREE_COMMIT: u16 = 0x0027;
pub const CMD_WORKTREE_PUSH: u16 = 0x0028;
pub const CMD_WORKTREE_PR_DRAFT: u16 = 0x0029;

// Orchestration RPC opcodes (0x0030..=0x003F).
pub const CMD_RUN_CREATE: u16 = 0x0030;
pub const CMD_RUN_LIST: u16 = 0x0031;
pub const CMD_TASK_CREATE: u16 = 0x0032;
pub const CMD_TASK_UPDATE: u16 = 0x0033;
pub const CMD_TASK_LIST: u16 = 0x0034;
pub const CMD_WORKER_START: u16 = 0x0035;
pub const CMD_WORKER_DONE: u16 = 0x0036;
pub const CMD_MAILBOX_SEND: u16 = 0x0037;
pub const CMD_MAILBOX_CHECK: u16 = 0x0038;
pub const CMD_GATE_CREATE: u16 = 0x0039;
pub const CMD_GATE_RESOLVE: u16 = 0x003A;
pub const CMD_GATE_LIST: u16 = 0x003B;
pub const CMD_RUN_UPDATE: u16 = 0x003C;

// Live PTY session RPC opcodes (0x0040..=0x004F).
pub const CMD_SESSION_SPAWN: u16 = 0x0040;
pub const CMD_SESSION_LIST: u16 = 0x0041;
pub const CMD_SESSION_WRITE: u16 = 0x0042;
pub const CMD_SESSION_READ: u16 = 0x0043;
pub const CMD_SESSION_RESIZE: u16 = 0x0044;
pub const CMD_SESSION_KILL: u16 = 0x0045;

// Approval and pairing RPC opcodes (0x0050..=0x005F).
pub const CMD_APPROVAL_LIST: u16 = 0x0050;
pub const CMD_APPROVAL_DECIDE: u16 = 0x0051;
pub const CMD_PAIR_CREATE: u16 = 0x0052;
pub const CMD_PAIR_LIST: u16 = 0x0053;
pub const CMD_PAIR_REVOKE: u16 = 0x0054;
pub const CMD_PAIR_APPROVE: u16 = 0x0055;

// Schedule, browser, usage, customization, and fork RPC opcodes (0x0060..=0x006F).
pub const CMD_SCHEDULE_CREATE: u16 = 0x0060;
pub const CMD_SCHEDULE_LIST: u16 = 0x0061;
pub const CMD_SCHEDULE_DELETE: u16 = 0x0062;
pub const CMD_SCHEDULE_TOGGLE: u16 = 0x0063;
pub const CMD_SCHEDULE_RUN_NOW: u16 = 0x0064;
pub const CMD_BROWSER_LOGS: u16 = 0x0067;
pub const CMD_BROWSER_OPEN: u16 = 0x0068;
pub const CMD_BROWSER_NAVIGATE: u16 = 0x0069;
pub const CMD_BROWSER_SNAPSHOT: u16 = 0x006A;
pub const CMD_BROWSER_ACT: u16 = 0x006B;
pub const CMD_BROWSER_ADD_TO_CHAT: u16 = 0x006C;
pub const CMD_USAGE_SUMMARY: u16 = 0x006D;
pub const CMD_CUSTOMIZATION_LIST: u16 = 0x006E;
pub const CMD_SESSION_FORK: u16 = 0x006F;

// Subagent, `/learn` distiller, audit export, diag bundle, and settings RPC opcodes (0x0070..=0x007F).
pub const CMD_SUBAGENT_LIST: u16 = 0x0070;
pub const CMD_SUBAGENT_SPAWN: u16 = 0x0071;
pub const CMD_SUBAGENT_MESSAGE: u16 = 0x0072;
pub const CMD_SUBAGENT_KILL: u16 = 0x0073;
pub const CMD_LEARN_DRAFT: u16 = 0x0074;
pub const CMD_LEARN_APPLY: u16 = 0x0075;
pub const CMD_AUDIT_EXPORT: u16 = 0x0076;
pub const CMD_DIAG_BUNDLE: u16 = 0x0077;
pub const CMD_SETTINGS_GET: u16 = 0x0078;
pub const CMD_SETTINGS_UPDATE: u16 = 0x0079;

// T3-parity Multi-Agent Thread Hub, prompt queue, handoff, and turn checkpoint opcodes (0x00A0..=0x00AF).
pub const CMD_THREAD_CREATE: u16 = 0x00A0;
pub const CMD_THREAD_LIST: u16 = 0x00A1;
pub const CMD_THREAD_SWITCH_MODEL: u16 = 0x00A2;
pub const CMD_THREAD_QUEUE_PUSH: u16 = 0x00A3;
pub const CMD_THREAD_QUEUE_LIST: u16 = 0x00A4;
pub const CMD_THREAD_HANDOFF: u16 = 0x00A5;
pub const CMD_THREAD_CHECKPOINT_CREATE: u16 = 0x00A6;
pub const CMD_THREAD_CHECKPOINT_LIST: u16 = 0x00A7;
pub const CMD_THREAD_CHECKPOINT_REVERT: u16 = 0x00A8;
pub const CMD_THREAD_ARCHIVE: u16 = 0x00A9;

// Stateless editor open broker and protected-save audit opcodes (0x00B0..=0x00B2).
pub const CMD_EDITOR_OPEN: u16 = 0x00B0;
pub const CMD_EDITOR_WAIT_EVENT: u16 = 0x00B1;
pub const CMD_EDITOR_AUDIT_SAVE: u16 = 0x00B2;

// Enterprise OrgMdm quorum overlay, freeze, and rotation opcodes (0x00B3..=0x00B6; 0x00B7 and 0x00C0..=0x00CF free).
pub const CMD_ORG_MDM_RELOAD: u16 = 0x00B3;
pub const CMD_ORG_FREEZE: u16 = 0x00B4;
pub const CMD_ORG_FREEZE_CLEAR: u16 = 0x00B5;
pub const CMD_ORG_QUORUM_ROTATE: u16 = 0x00B6;

// Clean-room Zed Delta provenance, virtual worktrees, Agent Blame, comments, and sharing (0x00B8..=0x00BF).
pub const CMD_DELTA_SNAPSHOT: u16 = 0x00B8;
pub const CMD_DELTA_RECORD_OP: u16 = 0x00B9;
pub const CMD_DELTA_WORKTREE_FORK: u16 = 0x00BA;
pub const CMD_DELTA_WORKTREE_SWITCH: u16 = 0x00BB;
pub const CMD_DELTA_REWIND: u16 = 0x00BC;
pub const CMD_DELTA_BLAME: u16 = 0x00BD;
pub const CMD_DELTA_COMMENT: u16 = 0x00BE;
pub const CMD_DELTA_SHARE: u16 = 0x00BF;

/// Maximum concurrent active wait handles brokered by `srxd` (disjoint from `MAX_CONCURRENT_CONNS`).
pub const MAX_ACTIVE_WAIT_FDS: usize = 64;
/// Milliseconds before an unattached wait handle expires in `srxd`.
pub const WAIT_ATTACH_TIMEOUT_MS: u64 = 5_000;
/// Maximum paths accepted in one `EditorOpenRequest`.
pub const MAX_EDITOR_OPEN_PATHS: usize = 64;
/// Maximum byte length of a single path in `EditorOpenRequest`.
pub const MAX_EDITOR_OPEN_PATH_BYTES: usize = 4_096;

/// Wire actor principal tags for editor open and protected-save RPCs.
pub const EDITOR_ACTOR_HUMAN_EXPLICIT_CLI: u8 = 0;
pub const EDITOR_ACTOR_AGENT_OR_SCAN: u8 = 1;
pub const EDITOR_ACTOR_HUMAN_INTERACTIVE_UI: u8 = 2;

/// Distinct CLI exit codes for `srx --wait` outcomes.
pub const EDITOR_EXIT_CLEAN_CLOSE: i32 = 0;
pub const EDITOR_EXIT_INVALID_TARGET: i32 = 2;
pub const EDITOR_EXIT_DISCARDED: i32 = 3;
pub const EDITOR_EXIT_CRASHED: i32 = 70;
pub const EDITOR_EXIT_SIGNALED: i32 = 130;

// Out-of-process worker RPC opcodes (scoped in reserved `rpc_kind` ranges).
pub const CMD_MCP_STATUS: u16 = 0x0340;
pub const CMD_MCP_PROBE: u16 = 0x0341;
pub const CMD_MCP_GRANT: u16 = 0x0342;
pub const CMD_MCP_REVOKE: u16 = 0x0343;
pub const CMD_MCP_GRANTS_LIST: u16 = 0x0344;
pub const CMD_MCP_CALL: u16 = 0x0345;
pub const CMD_INDEX_STATUS: u16 = 0x0801;
pub const CMD_VERIFY_SELF_TEST: u16 = 0x0900;
pub const CMD_VERIFY_STATUS: u16 = 0x0901;
pub const CMD_RELAY_STATUS: u16 = 0x0D60;
pub const CMD_RELAY_PROBE: u16 = 0x0D61;

// Sharbh Identity core and two-vault sync opcodes (`0x0D79..=0x0D8F` reserved).
pub const CMD_ID_INIT: u16 = 0x0D70;
pub const CMD_ID_STATUS: u16 = 0x0D71;
pub const CMD_ID_UNLINK: u16 = 0x0D72;
pub const CMD_ID_DEVICE_LIST: u16 = 0x0D73;
pub const CMD_ID_DEVICE_ADD: u16 = 0x0D74;
pub const CMD_ID_DEVICE_REVOKE: u16 = 0x0D75;
pub const CMD_ID_LINK_TV: u16 = 0x0D76;
pub const CMD_ID_RECOVERY_EXPORT: u16 = 0x0D77;
pub const CMD_ID_VAULT_SYNC: u16 = 0x0D78;

/// Structured error body returned on `FrameFlags::ERROR` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcErrorPayload {
    pub code: String,
    pub message: String,
}

/// ORCA-parity worktree board status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorktreeCardState {
    Todo,
    InProgress,
    InReview,
    Completed,
}

impl WorktreeCardState {
    /// Returns the kebab-case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Todo => "todo",
            Self::InProgress => "in-progress",
            Self::InReview => "in-review",
            Self::Completed => "completed",
        }
    }
}

/// Request to create an isolated Git worktree card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeCreateReq {
    pub slug: String,
    pub branch: Option<String>,
    pub base_ref: Option<String>,
    pub cow_seed: bool,
}

/// Persisted worktree metadata record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeRecord {
    pub id: String,
    pub slug: String,
    pub branch: String,
    pub path: String,
    pub base_ref: String,
    pub card_state: WorktreeCardState,
    pub created_ns: i64,
    pub updated_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeStatusReq {
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeStatusResp {
    pub record: WorktreeRecord,
    pub exists: bool,
    pub dirty_files: u32,
    pub head_oid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeCardUpdateReq {
    pub id: String,
    pub card_state: WorktreeCardState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeRemoveReq {
    pub id: String,
    pub force: bool,
}

/// Request to read a bounded unified Git diff for one worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDiffReq {
    pub id: String,
    #[serde(default)]
    pub cached: bool,
}

/// Bounded unified Git diff payload returned for one worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDiffResp {
    pub worktree_id: String,
    pub diff_utf8: String,
    pub truncated: bool,
}

/// Request to stage or reverse-apply a bounded unified patch in one worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeApplyPatchReq {
    pub id: String,
    pub patch_utf8: String,
    #[serde(default)]
    pub cached: bool,
    #[serde(default)]
    pub reverse: bool,
}

/// Response confirming a unified patch was applied inside a worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeApplyPatchResp {
    pub worktree_id: String,
    pub applied: bool,
}

/// Orchestration task lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrchTaskStatus {
    Pending,
    Ready,
    Dispatched,
    Completed,
    Failed,
    Blocked,
}

impl OrchTaskStatus {
    /// Returns the kebab-case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Dispatched => "dispatched",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCreateReq {
    pub name: String,
    pub worktree_id: Option<String>,
    pub max_depth: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    pub id: String,
    pub name: String,
    pub worktree_id: Option<String>,
    pub max_depth: u32,
    pub status: String,
    pub created_ns: i64,
}

/// Request to update a run lifecycle status (`active`, `stopped`, or `completed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunUpdateReq {
    pub run_id: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCreateReq {
    pub run_id: String,
    pub title: String,
    pub spec: String,
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskUpdateReq {
    pub task_id: String,
    pub status: OrchTaskStatus,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskListReq {
    pub run_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRecord {
    pub id: String,
    pub run_id: String,
    pub title: String,
    pub spec: String,
    pub depends_on: Vec<String>,
    pub status: OrchTaskStatus,
    pub note: Option<String>,
    pub created_ns: i64,
    pub updated_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerStartReq {
    pub run_id: String,
    pub task_id: String,
    pub worktree_id: Option<String>,
    pub agent: String,
    pub command: Vec<String>,
    pub parent_depth: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchRecord {
    pub dispatch_id: String,
    pub run_id: String,
    pub task_id: String,
    pub worktree_id: Option<String>,
    pub session_id: Option<String>,
    pub agent: String,
    pub depth: u32,
    pub status: String,
    pub summary: Option<String>,
    pub created_ns: i64,
    pub settled_ns: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerDoneReq {
    pub task_id: String,
    pub dispatch_id: String,
    pub outcome: OrchTaskStatus,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxSendReq {
    pub run_id: String,
    pub sender: String,
    pub recipient: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxCheckReq {
    pub run_id: String,
    pub recipient: String,
    pub mark_read: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxMessage {
    pub id: String,
    pub run_id: String,
    pub sender: String,
    pub recipient: String,
    pub body: String,
    pub read: bool,
    pub created_ns: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateStatus {
    Open,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateCreateReq {
    pub run_id: String,
    pub task_id: Option<String>,
    pub question: String,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateResolveReq {
    pub gate_id: String,
    pub actor: String,
    pub decision: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateResolveResp {
    pub gate: GateRecord,
    pub conflict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateListReq {
    pub run_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateRecord {
    pub id: String,
    pub run_id: String,
    pub task_id: Option<String>,
    pub question: String,
    pub options: Vec<String>,
    pub status: GateStatus,
    pub decision: Option<String>,
    pub resolved_by: Option<String>,
    pub note: Option<String>,
    pub created_ns: i64,
    pub resolved_ns: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSpawnReq {
    pub worktree_id: Option<String>,
    pub cwd: Option<String>,
    pub program: Option<String>,
    pub args: Vec<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveSessionInfo {
    pub session_id: String,
    pub worktree_id: Option<String>,
    pub cwd: String,
    pub program: String,
    pub pid: u32,
    pub cols: u16,
    pub rows: u16,
    pub last_seq: u64,
    pub alive: bool,
    pub exit_code: Option<i32>,
    pub created_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionWriteReq {
    pub session_id: String,
    pub data_utf8: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadReq {
    pub session_id: String,
    pub after_seq: u64,
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadResp {
    pub session_id: String,
    pub next_seq: u64,
    pub data_utf8: String,
    pub alive: bool,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionResizeReq {
    pub session_id: String,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionKillReq {
    pub session_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingApprovalRecord {
    pub id: String,
    pub session_id: Option<String>,
    pub title: String,
    pub scope: String,
    pub status: String,
    pub created_ns: i64,
    pub decided_ns: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecideReq {
    pub approval_id: String,
    pub allow: bool,
    pub actor: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairCreateReq {
    pub surface: String,
    pub ttl_secs: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedDeviceRecord {
    pub id: String,
    pub surface: String,
    pub ticket_code: String,
    pub revoked: bool,
    #[serde(default)]
    pub approved: bool,
    pub created_ns: i64,
    pub expires_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairApproveReq {
    pub device_id: String,
    pub approve: bool,
    pub actor: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRevokeReq {
    pub device_id: String,
}

/// Response returned by `CMD_INDEX_STATUS` (`0x0801`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexStatusResp {
    pub worker_found: bool,
    pub db_present: bool,
    pub chunks: u64,
    pub vecs: u64,
    pub status_line: String,
}

/// Response returned by `CMD_VERIFY_SELF_TEST` (`0x0900`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifySelfTestResp {
    pub ok: bool,
    pub worker_found: bool,
    pub summary: String,
    pub elapsed_ms: u64,
}

/// Response returned by `CMD_VERIFY_STATUS` (`0x0901`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyStatusResp {
    pub worker_found: bool,
    pub worker_version: Option<String>,
    pub cache_db_present: bool,
    pub advisory_db_present: bool,
}

/// Response returned by `CMD_RELAY_STATUS` (`0x0D60`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayStatusResp {
    pub worker_found: bool,
    pub worker_version: Option<String>,
    pub egress_tier: EgressTier,
    pub relay_allowed: bool,
    pub paired_devices: u32,
}

/// Response returned by `CMD_RELAY_PROBE` (`0x0D61`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayProbeResp {
    pub ok: bool,
    pub worker_found: bool,
    pub egress_tier: EgressTier,
    pub summary: String,
}

/// Optional filter request for `CMD_MCP_PROBE` (`0x0341`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpProbeReq {
    #[serde(default)]
    pub server_id: Option<String>,
}

/// Per-server MCP stdio diagnostic snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerStatusDto {
    pub server_id: String,
    pub pinned: bool,
    pub binary_present: bool,
    pub lifecycle: String,
    pub tool_count: u32,
    pub last_probe_ok: Option<bool>,
    pub last_elapsed_ms: Option<u64>,
    pub last_error: Option<String>,
    pub stderr_tail: Option<String>,
}

/// Scrubbed MCP tool metadata summary returned by `CMD_MCP_STATUS` and `CMD_MCP_PROBE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolStubDto {
    pub server_id: String,
    pub name: String,
    pub description: String,
}

/// Response returned by `CMD_MCP_STATUS` (`0x0340`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpStatusResp {
    pub protocol_version: String,
    pub server_count: u32,
    pub healthy_count: u32,
    pub total_tools: u32,
    pub servers: Vec<McpServerStatusDto>,
    pub tools: Vec<McpToolStubDto>,
    pub last_diagnostic: Option<String>,
}

/// Response returned by `CMD_MCP_PROBE` (`0x0341`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpProbeResp {
    pub ok: bool,
    pub protocol_version: String,
    pub probed_count: u32,
    pub healthy_count: u32,
    pub total_tools: u32,
    pub elapsed_ms: u64,
    pub summary: String,
    pub servers: Vec<McpServerStatusDto>,
    pub tools: Vec<McpToolStubDto>,
}

/// Request payload for `CMD_MCP_GRANT` (`0x0342`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGrantReq {
    pub session_id: String,
    pub server_id: String,
    pub tool_name: String,
    #[serde(default)]
    pub max_risk: Option<ActionRisk>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Active per-session MCP tool grant summary returned by `CMD_MCP_GRANT` and `CMD_MCP_GRANTS_LIST`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGrantDto {
    pub session_id: String,
    pub server_id: String,
    pub tool_name: String,
    pub schema_digest_hex: String,
    pub tool_fingerprint_hex: String,
    pub max_risk: ActionRisk,
    pub granted_ns: i64,
    pub expires_ns: i64,
}

/// Request payload for `CMD_MCP_REVOKE` (`0x0343`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpRevokeReq {
    pub session_id: String,
    #[serde(default)]
    pub server_id: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
}

/// Response returned by `CMD_MCP_REVOKE` (`0x0343`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpRevokeResp {
    pub revoked_count: u32,
    pub remaining_grants: u32,
}

/// Optional filter request for `CMD_MCP_GRANTS_LIST` (`0x0344`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGrantsListReq {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub server_id: Option<String>,
}

/// Response returned by `CMD_MCP_GRANTS_LIST` (`0x0344`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGrantsListResp {
    pub grants: Vec<McpGrantDto>,
}

/// Request payload for `CMD_MCP_CALL` (`0x0345`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCallReq {
    pub session_id: String,
    pub server_id: String,
    pub tool_name: String,
    #[serde(default)]
    pub arguments_json: Option<String>,
    #[serde(default)]
    pub agent_mode: Option<String>,
    #[serde(default)]
    pub action_risk: Option<ActionRisk>,
    #[serde(default)]
    pub tainted_by_untrusted_read: bool,
    #[serde(default)]
    pub action_consumes_tainted_input: bool,
    #[serde(default)]
    pub human_approved: bool,
    #[serde(default)]
    pub expected_schema_digest_hex: Option<String>,
}

/// Response returned by `CMD_MCP_CALL` (`0x0345`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCallResp {
    pub ok: bool,
    pub server_id: String,
    pub tool_name: String,
    pub session_id: String,
    pub schema_digest_hex: String,
    pub tool_fingerprint_hex: String,
    pub trust_rank: TrustRank,
    pub policy_verdict: String,
    pub result_json: String,
    pub truncated: bool,
    pub redacted_secrets: u32,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    pub stderr_tail: Option<String>,
}

/// Request payload for `CMD_SCHEDULE_CREATE` (`0x0060`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleCreateReq {
    pub repo_root: String,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub one_shot_delay_secs: Option<u64>,
    pub prompt_text: String,
    #[serde(default)]
    pub autonomy_mode: Option<u8>,
    #[serde(default)]
    pub egress_tier: Option<u8>,
    #[serde(default = "default_schedule_enabled")]
    pub enabled: bool,
}

const fn default_schedule_enabled() -> bool {
    true
}

/// Persisted scheduled automation summary returned by `CMD_SCHEDULE_*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleRecord {
    pub automation_id: String,
    pub repo_root: String,
    pub cron_expr: String,
    pub prompt_text: String,
    pub autonomy_mode: u8,
    pub egress_tier: u8,
    pub enabled: bool,
    pub last_run_ns: Option<i64>,
    pub created_ns: i64,
}

/// Request payload for `CMD_SCHEDULE_TOGGLE` (`0x0063`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleToggleReq {
    pub automation_id: String,
    pub enabled: bool,
}

/// Request payload identifying one schedule (`CMD_SCHEDULE_DELETE`, `CMD_SCHEDULE_RUN_NOW`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleIdReq {
    pub automation_id: String,
}

/// Request payload for `CMD_BROWSER_OPEN` (`0x0068`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserOpenReq {
    pub profile: String,
    #[serde(default)]
    pub user_agent_override: Option<String>,
    #[serde(default)]
    pub preview_proxy_only: bool,
    #[serde(default)]
    pub allow_downloads: bool,
}

/// Request payload for `CMD_BROWSER_NAVIGATE` (`0x0069`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserNavigateReq {
    pub profile: String,
    pub url: String,
    #[serde(default)]
    pub elements: Vec<BrowserElementSeedDto>,
}

/// Optional seeded accessibility element for headless browser navigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserElementSeedDto {
    pub role: String,
    pub accessible_name: String,
}

/// Accessibility element reference snapshot item (`@eN`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserElementRefDto {
    pub handle: String,
    pub frame_epoch: u64,
    pub role: String,
    pub accessible_name: String,
}

/// Snapshot request for `CMD_BROWSER_SNAPSHOT` (`0x006A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSnapshotReq {
    pub profile: String,
    #[serde(default = "default_snapshot_max_tokens")]
    pub max_tokens: u32,
}

const fn default_snapshot_max_tokens() -> u32 {
    1500
}

/// Snapshot response returned by `CMD_BROWSER_SNAPSHOT` (`0x006A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSnapshotPayload {
    pub profile: String,
    pub frame_epoch: u64,
    pub trust_rank: TrustRank,
    pub elements: Vec<BrowserElementRefDto>,
}

/// Request payload for `CMD_BROWSER_ACT` (`0x006B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserActReq {
    pub profile: String,
    pub target: BrowserElementRefDto,
    pub action_json: String,
}

/// Request payload for `CMD_BROWSER_ADD_TO_CHAT` (`0x006C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserAddToChatReq {
    pub profile: String,
    pub handle: String,
    pub frame_epoch: u64,
}

/// Secret-scrubbed browser element context attached to chat (`CMD_BROWSER_ADD_TO_CHAT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSelectionPayload {
    pub profile: String,
    pub origin: String,
    pub frame_epoch: u64,
    pub element_handle: String,
    pub role: String,
    pub text_snippet: String,
    #[serde(default)]
    pub screenshot_digest_hex: Option<String>,
    pub trust_rank: TrustRank,
}

/// Response returned by `CMD_USAGE_SUMMARY` (`0x006D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageSummaryResp {
    pub active_model: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_usd_micros: u64,
    pub task_usd_cap_micros: u64,
    pub campaign_usd_cap_micros: u64,
    pub active_sessions: u32,
    pub active_schedules: u32,
    pub circuit_breaker_state: String,
}

/// One discovered customization entry returned by `CMD_CUSTOMIZATION_LIST` (`0x006E`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomizationEntryDto {
    pub name: String,
    pub path: String,
    pub scope: String,
    #[serde(default)]
    pub trigger: Option<String>,
    pub enabled: bool,
}

/// Response returned by `CMD_CUSTOMIZATION_LIST` (`0x006E`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomizationListResp {
    pub rules: Vec<CustomizationEntryDto>,
    pub skills: Vec<CustomizationEntryDto>,
    pub plugins: Vec<CustomizationEntryDto>,
    pub mcp_servers: Vec<CustomizationEntryDto>,
    pub hooks: Vec<CustomizationEntryDto>,
    pub sidecars: Vec<CustomizationEntryDto>,
}

/// Request payload for `CMD_SESSION_FORK` (`0x006F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionForkReq {
    pub session_id: String,
    #[serde(default)]
    pub turn_index: Option<u32>,
    #[serde(default)]
    pub isolated_worktree: bool,
    #[serde(default)]
    pub worktree_slug: Option<String>,
}

/// Response returned by `CMD_SESSION_FORK` (`0x006F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionForkResp {
    pub new_session_id: String,
    pub parent_session_id: String,
    pub turn_index: Option<u32>,
    pub workspace_path: String,
    pub worktree_slug: Option<String>,
}

/// Request payload for `CMD_BROWSER_LOGS` (`0x0067`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserLogsReq {
    pub profile: String,
}

/// Sanitized console log entry returned by `CMD_BROWSER_LOGS` (`0x0067`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserConsoleLogDto {
    pub level: String,
    pub message: String,
    pub timestamp_ns: i64,
}

/// Sanitized network event summary returned by `CMD_BROWSER_LOGS` (`0x0067`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserNetworkEventDto {
    pub method: String,
    pub url_origin: String,
    pub status: u16,
    pub timestamp_ns: i64,
}

/// Console and network log snapshot returned by `CMD_BROWSER_LOGS` (`0x0067`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserLogsPayload {
    pub profile: String,
    pub trust_rank: TrustRank,
    pub console: Vec<BrowserConsoleLogDto>,
    pub network: Vec<BrowserNetworkEventDto>,
}

/// Active subagent descriptor returned by `CMD_SUBAGENT_LIST` / `CMD_SUBAGENT_SPAWN`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentDto {
    pub conversation_id: String,
    pub type_name: String,
    pub role: String,
    pub state: String,
    pub workspace_mode: String,
    pub inbox_len: u32,
    pub created_ns: i64,
}

/// Request payload for `CMD_SUBAGENT_SPAWN` (`0x0071`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentSpawnReq {
    pub type_name: String,
    pub role: String,
    pub prompt: String,
    #[serde(default)]
    pub workspace_mode: Option<String>,
}

/// Request payload for `CMD_SUBAGENT_MESSAGE` (`0x0072`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentMessageReq {
    pub conversation_id: String,
    pub message: String,
}

/// Response returned by `CMD_SUBAGENT_MESSAGE` (`0x0072`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentMessageResp {
    pub conversation_id: String,
    pub inbox_len: u32,
}

/// Request payload for `CMD_SUBAGENT_KILL` (`0x0073`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentKillReq {
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub kill_all: bool,
}

/// Response returned by `CMD_SUBAGENT_KILL` (`0x0073`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentKillResp {
    pub killed_count: u32,
}

/// Request payload for `CMD_LEARN_DRAFT` (`0x0074`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearnDraftReq {
    pub kind: String,
    pub slug: String,
    pub title: String,
    pub body: String,
}

/// Draft proposal returned by `CMD_LEARN_DRAFT` (`0x0074`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearnDraftResp {
    pub kind: String,
    pub slug: String,
    pub target_rel_path: String,
    pub markdown: String,
    pub content_sha256_hex: String,
    pub redaction_count: u32,
}

/// Request payload for `CMD_LEARN_APPLY` (`0x0075`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearnApplyReq {
    pub kind: String,
    pub slug: String,
    pub markdown: String,
    pub confirmed_sha256_hex: String,
}

/// Response returned by `CMD_LEARN_APPLY` (`0x0075`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearnApplyResp {
    pub target_rel_path: String,
    pub bytes_written: u64,
    pub content_sha256_hex: String,
}

fn default_audit_since_seq() -> u64 {
    1
}

fn default_audit_max_rows() -> u32 {
    1000
}

/// Request payload for `CMD_AUDIT_EXPORT` (`0x0076`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditExportReq {
    #[serde(default)]
    pub tables: Vec<String>,
    #[serde(default = "default_audit_since_seq")]
    pub since_seq: u64,
    #[serde(default)]
    pub until_seq: Option<u64>,
    #[serde(default)]
    pub change_id_hex: Option<String>,
    #[serde(default = "default_audit_max_rows")]
    pub max_rows: u32,
}

/// Verified chain summary for one `srx-audit.db` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditTableSummaryDto {
    pub table: String,
    pub row_count: u64,
    pub head_seq: u64,
    pub head_hash_hex: String,
}

/// One secret-scrubbed verified audit row returned by `CMD_AUDIT_EXPORT` (`0x0076`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditExportRowDto {
    pub table: String,
    pub seq: u64,
    pub created_ns: i64,
    pub prev_row_hash_hex: String,
    pub row_hash_hex: String,
    pub record_json: String,
}

/// Response returned by `CMD_AUDIT_EXPORT` (`0x0076`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditExportResp {
    pub schema_version: u32,
    pub tables: Vec<AuditTableSummaryDto>,
    pub rows: Vec<AuditExportRowDto>,
    pub truncated: bool,
}

/// Strict-allowlist diagnostic bundle returned by `CMD_DIAG_BUNDLE` (`0x0077`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagBundleDto {
    pub schema_version: u32,
    pub srx_version: String,
    pub os: String,
    pub arch: String,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub org_mdm_active: bool,
    pub org_mdm_sha256: Option<String>,
    pub policy_bundle_sha256: String,
    pub advisory_db_sha256: Option<String>,
    pub audit_db_present: bool,
    pub audit_chain_ok: bool,
    pub audit_table_counts: BTreeMap<String, u64>,
    pub audit_head_hashes: BTreeMap<String, String>,
    pub sandbox_backend: String,
    pub recommended_tier: SandboxTier,
    pub egress_enforcement: String,
    pub can_enforce_airgap_alone: bool,
    pub same_uid_ptrace_isolated: bool,
    pub has_kvm: bool,
    pub landlock_abi: Option<u32>,
    pub has_bwrap: bool,
    pub has_seatbelt: bool,
    pub has_apple_container: bool,
    pub windows_job_objects: bool,
    pub cedar_schema_valid: bool,
    pub kdf_min_memory_kib: u32,
}

// ============================================================================
// OpenCode parity RPCs (`0x0080..=0x0098`)
// ============================================================================

/// Creates a durable chat session (`CMD_CHAT_SESSION_CREATE`).
pub const CMD_CHAT_SESSION_CREATE: u16 = 0x0080;
/// Lists durable chat sessions (`CMD_CHAT_SESSION_LIST`).
pub const CMD_CHAT_SESSION_LIST: u16 = 0x0081;
/// Loads one chat session with nodes and inbox (`CMD_CHAT_SESSION_GET`).
pub const CMD_CHAT_SESSION_GET: u16 = 0x0082;
/// Deletes or archives one chat session (`CMD_CHAT_SESSION_DELETE`).
pub const CMD_CHAT_SESSION_DELETE: u16 = 0x0083;
/// Moves a chat session to another workspace directory (`CMD_CHAT_SESSION_MOVE`).
pub const CMD_CHAT_SESSION_MOVE: u16 = 0x0084;
/// Exports a secret-sanitized chat session JSON snapshot (`CMD_CHAT_SESSION_EXPORT`).
pub const CMD_CHAT_SESSION_EXPORT: u16 = 0x0085;
/// Imports a secret-sanitized chat session JSON snapshot (`CMD_CHAT_SESSION_IMPORT`).
pub const CMD_CHAT_SESSION_IMPORT: u16 = 0x0086;
/// Submits a user prompt (`steer`, `queue`, or read-only `btw`) (`CMD_CHAT_PROMPT`).
pub const CMD_CHAT_PROMPT: u16 = 0x0087;
/// Cancels a queued or steering `session_inbox` entry (`CMD_CHAT_INBOX_CANCEL`).
pub const CMD_CHAT_INBOX_CANCEL: u16 = 0x0088;
/// Interrupts the active turn on a chat session (`CMD_CHAT_INTERRUPT`).
pub const CMD_CHAT_INTERRUPT: u16 = 0x0089;
/// Executes two-phase revert (`stage`, `clear`, `commit`, `undo`, `redo`) (`CMD_CHAT_REVERT`).
pub const CMD_CHAT_REVERT: u16 = 0x008A;
/// Compacts older turns in a chat session (`CMD_CHAT_COMPACT`).
pub const CMD_CHAT_COMPACT: u16 = 0x008B;
/// Synchronizes pinned session order across desktop and mobile (`CMD_PIN_SYNC`).
pub const CMD_PIN_SYNC: u16 = 0x008C;
/// Adds one hash-anchored diff review comment (`CMD_DIFF_COMMENT_ADD`).
pub const CMD_DIFF_COMMENT_ADD: u16 = 0x008D;
/// Lists hash-anchored diff review comments (`CMD_DIFF_COMMENT_LIST`).
pub const CMD_DIFF_COMMENT_LIST: u16 = 0x008E;
/// Exchanges a single-use pairing ticket for a revocable device session token (`CMD_PAIR_EXCHANGE`).
pub const CMD_PAIR_EXCHANGE: u16 = 0x008F;
/// Decides a pending approval using a verified hardware or Ed25519 signature (`CMD_APPROVAL_DECIDE_SIGNED`).
pub const CMD_APPROVAL_DECIDE_SIGNED: u16 = 0x0090;
/// Registers a device push endpoint and X25519 public key (`CMD_PUSH_REGISTER`).
pub const CMD_PUSH_REGISTER: u16 = 0x0091;
/// Broadcasts a signed notification clear across paired devices (`CMD_PUSH_CLEAR`).
pub const CMD_PUSH_CLEAR: u16 = 0x0092;
/// Processes mobile or desktop voice-log / dictation actions (`CMD_VOICE_SESSION`).
pub const CMD_VOICE_SESSION: u16 = 0x0093;
/// Manages OS-keychain provider account references (never raw secrets) (`CMD_AUTH_PROVIDER`).
pub const CMD_AUTH_PROVIDER: u16 = 0x0094;
/// Lists configured remote SSH/WSL machines (`CMD_MACHINE_LIST`).
pub const CMD_MACHINE_LIST: u16 = 0x0095;
/// Adds, updates, or removes a remote SSH/WSL machine (`CMD_MACHINE_MANAGE`).
pub const CMD_MACHINE_MANAGE: u16 = 0x0096;
/// Marks a hash-anchored diff review comment resolved or reopened (`CMD_DIFF_COMMENT_RESOLVE`).
pub const CMD_DIFF_COMMENT_RESOLVE: u16 = 0x0097;
/// Updates chat session metadata (`title`, `archived`, and/or `agent_mode`) (`CMD_CHAT_SESSION_UPDATE`).
pub const CMD_CHAT_SESSION_UPDATE: u16 = 0x0098;

/// Delivery mode for `session_inbox` prompt admission (`FF-022`).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum InboxDeliveryMode {
    #[default]
    Steer = 0,
    Queue = 1,
}

impl InboxDeliveryMode {
    /// Returns the SQLite `CHECK`-compatible mode string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Steer => "steer",
            Self::Queue => "queue",
        }
    }
}

/// Phase selector for `CMD_CHAT_REVERT` (`FF-004`).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum RevertPhaseDto {
    #[default]
    Stage = 0,
    Clear = 1,
    Commit = 2,
    Undo = 3,
    Redo = 4,
}

impl RevertPhaseDto {
    /// Returns the canonical phase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stage => "stage",
            Self::Clear => "clear",
            Self::Commit => "commit",
            Self::Undo => "undo",
            Self::Redo => "redo",
        }
    }
}

/// Action selector for `CMD_PIN_SYNC`.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum PinSyncAction {
    #[default]
    Get = 0,
    Replace = 1,
    Toggle = 2,
}

/// Inline attachment metadata passed with a chat prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatAttachmentDto {
    pub name: String,
    pub media_type: String,
    #[serde(default)]
    pub digest_hex: Option<String>,
    #[serde(default)]
    pub size_bytes: u64,
}

/// One persisted chat session summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionRecord {
    pub session_id: String,
    #[serde(default)]
    pub parent_session_id: Option<String>,
    pub repo_id: String,
    #[serde(default)]
    pub title: String,
    pub agent_mode: String,
    pub autonomy_mode: String,
    pub sandbox_tier: String,
    pub egress_tier: String,
    pub tainted: bool,
    pub archived: bool,
    pub created_ns: i64,
    pub updated_ns: i64,
}

/// One chat turn node inside a session transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatNodeRecord {
    pub node_id: String,
    pub session_id: String,
    pub turn_index: u32,
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub reasoning: Option<String>,
    pub trust_rank: u8,
    pub tainted: bool,
    pub payload_cas_hex: String,
    pub created_ns: i64,
}

/// One `session_inbox` entry (`steer` or `queue`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatInboxItemDto {
    pub inbox_id: i64,
    pub session_id: String,
    pub mode: String,
    pub payload_json: String,
    pub trust_rank: u8,
    pub enqueued_ns: i64,
    pub consumed: bool,
}

/// Request payload for `CMD_CHAT_SESSION_CREATE` (`0x0080`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionCreateReq {
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub agent_mode: Option<String>,
    #[serde(default)]
    pub parent_session_id: Option<String>,
}

/// Request payload for `CMD_CHAT_SESSION_LIST` (`0x0081`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionListReq {
    #[serde(default)]
    pub include_archived: bool,
}

/// Request payload for `CMD_CHAT_SESSION_UPDATE` (`0x0098`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionUpdateReq {
    pub session_id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub archived: Option<bool>,
    #[serde(default)]
    pub agent_mode: Option<String>,
}

/// Request payload identifying one chat session (`GET`, `DELETE`, `INTERRUPT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionIdReq {
    pub session_id: String,
}

/// Detailed session response returned by `CMD_CHAT_SESSION_GET` (`0x0082`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionDetailResp {
    pub session: ChatSessionRecord,
    pub nodes: Vec<ChatNodeRecord>,
    pub inbox: Vec<ChatInboxItemDto>,
}

/// Request payload for `CMD_CHAT_SESSION_MOVE` (`0x0084`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionMoveReq {
    pub session_id: String,
    pub target_repo_id: String,
}

/// Sanitized session export payload (`CMD_CHAT_SESSION_EXPORT` / `IMPORT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionExportResp {
    pub schema_version: u32,
    pub sanitized: bool,
    pub session: ChatSessionRecord,
    pub nodes: Vec<ChatNodeRecord>,
    pub sha256_hex: String,
}

/// Request payload for `CMD_CHAT_PROMPT` (`0x0087`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatPromptReq {
    pub session_id: String,
    pub prompt: String,
    #[serde(default)]
    pub delivery: InboxDeliveryMode,
    #[serde(default = "default_agent_mode_build")]
    pub agent_mode: String,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub attachments: Vec<ChatAttachmentDto>,
    #[serde(default)]
    pub btw: bool,
}

fn default_agent_mode_build() -> String {
    alloc::string::ToString::to_string("Build")
}

/// Response returned by `CMD_CHAT_PROMPT` (`0x0087`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatPromptResp {
    pub session_id: String,
    #[serde(default)]
    pub inbox_id: Option<i64>,
    pub delivery: String,
    pub btw: bool,
    pub assistant_text: String,
    #[serde(default)]
    pub turn_index: Option<u32>,
    pub model_id: String,
    pub tainted: bool,
}

/// Request payload for `CMD_CHAT_INBOX_CANCEL` (`0x0088`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatInboxCancelReq {
    pub session_id: String,
    pub inbox_id: i64,
}

/// Request payload for `CMD_CHAT_REVERT` (`0x008A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatRevertReq {
    pub session_id: String,
    #[serde(default)]
    pub phase: RevertPhaseDto,
    #[serde(default)]
    pub target_node_id: Option<String>,
}

/// Response returned by `CMD_CHAT_REVERT` (`0x008A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatRevertResp {
    pub session_id: String,
    pub phase: String,
    pub status: String,
    pub affected_turns: u32,
}

/// Request payload for `CMD_CHAT_COMPACT` (`0x008B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatCompactReq {
    pub session_id: String,
    #[serde(default)]
    pub target_ratio_pct: Option<u8>,
}

/// Response returned by `CMD_CHAT_COMPACT` (`0x008B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatCompactResp {
    pub session_id: String,
    pub compacted_nodes: u32,
    pub summary: String,
    pub saved_tokens: u64,
}

/// Request payload for `CMD_PIN_SYNC` (`0x008C`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinSyncReq {
    #[serde(default)]
    pub action: PinSyncAction,
    #[serde(default)]
    pub session_ids: Vec<String>,
}

/// Response returned by `CMD_PIN_SYNC` (`0x008C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinSyncResp {
    pub pinned_ids: Vec<String>,
    pub revision: u64,
}

/// Request payload for `CMD_DIFF_COMMENT_ADD` (`0x008D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCommentAddReq {
    #[serde(default)]
    pub worktree_id: Option<String>,
    pub file_path: String,
    pub content_hash: String,
    pub line_start: u32,
    pub line_end: u32,
    pub author: String,
    pub body: String,
}

/// Request payload for `CMD_DIFF_COMMENT_LIST` (`0x008E`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCommentListReq {
    #[serde(default)]
    pub file_path: Option<String>,
}

/// One persisted hash-anchored diff comment (`diff_annotations`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCommentRecord {
    pub annotation_id: String,
    pub file_path: String,
    pub base_oid_hex: String,
    pub line_start: u32,
    pub line_end: u32,
    pub line_blake3_prefix_hex: String,
    pub trust_rank: u8,
    pub author: String,
    pub body: String,
    pub created_ns: i64,
    #[serde(default)]
    pub resolved: bool,
}

/// Request payload for `CMD_DIFF_COMMENT_RESOLVE` (`0x0097`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCommentResolveReq {
    pub annotation_id: String,
    pub resolved: bool,
}

/// Response payload for `CMD_DIFF_COMMENT_RESOLVE` (`0x0097`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCommentResolveResp {
    pub annotation_id: String,
    pub resolved: bool,
    pub updated: bool,
}

/// Request payload for `CMD_PAIR_EXCHANGE` (`0x008F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairExchangeReq {
    pub ticket_code: String,
    pub device_name: String,
    pub device_pubkey_hex: String,
    #[serde(default)]
    pub push_token: Option<String>,
    pub platform: String,
}

/// Response returned by `CMD_PAIR_EXCHANGE` (`0x008F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairExchangeResp {
    pub device_id: String,
    pub session_token: String,
    pub expires_at_unix: i64,
    pub qr_uri: String,
}

/// Request payload for `CMD_APPROVAL_DECIDE_SIGNED` (`0x0090`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecideSignedReq {
    pub approval_id: String,
    pub allow: bool,
    pub actor: String,
    pub device_id: String,
    pub nonce: String,
    pub key_alg: String,
    pub pubkey_hex: String,
    pub signature_hex: String,
    pub biometric_verified: bool,
}

/// Response returned by `CMD_APPROVAL_DECIDE_SIGNED` (`0x0090`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecideResp {
    pub approval: PendingApprovalRecord,
    pub verified_signature: bool,
    pub key_alg: String,
    pub biometric_verified: bool,
}

/// Request payload for `CMD_PUSH_REGISTER` (`0x0091`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRegisterReq {
    pub device_id: String,
    pub platform: String,
    pub push_token: String,
    pub x25519_pubkey_hex: String,
    #[serde(default)]
    pub muted: bool,
}

/// Request payload for `CMD_PUSH_CLEAR` (`0x0092`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushClearReq {
    pub event_ids: Vec<String>,
    pub actor_device_id: String,
}

/// Request payload for `CMD_VOICE_SESSION` (`0x0093`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceSessionReq {
    #[serde(default)]
    pub session_id: Option<String>,
    pub action: String,
    #[serde(default)]
    pub transcript_utf8: Option<String>,
    #[serde(default)]
    pub audio_digest_hex: Option<String>,
    #[serde(default)]
    pub confidence_bps: u16,
}

/// Response returned by `CMD_VOICE_SESSION` (`0x0093`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceSessionResp {
    pub status: String,
    pub requires_confirmation: bool,
    pub sanitized_transcript: String,
    pub blocked_reason: Option<String>,
}

/// Request payload for `CMD_AUTH_PROVIDER` (`0x0094`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthProviderReq {
    pub action: String,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub account_label: Option<String>,
    #[serde(default)]
    pub keyring_ref: Option<String>,
}

/// One OS-keychain-backed provider account summary (zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthAccountSummaryDto {
    pub account_id: String,
    pub provider: String,
    pub handle_label: String,
    pub auth_kind: String,
    pub status: String,
    pub updated_ns: i64,
}

/// Response returned by `CMD_AUTH_PROVIDER` (`0x0094`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthProviderResp {
    pub status: String,
    pub accounts: Vec<AuthAccountSummaryDto>,
}

/// One configured remote machine record (`CMD_MACHINE_LIST` / `CMD_MACHINE_MANAGE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineRecord {
    pub machine_id: String,
    pub label: String,
    pub transport: String,
    pub host: String,
    #[serde(default)]
    pub user: Option<String>,
    pub verified: bool,
}

/// Request payload for `CMD_MACHINE_MANAGE` (`0x0096`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineManageReq {
    pub action: String,
    #[serde(default)]
    pub machine_id: Option<String>,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub user: Option<String>,
}

// ============================================================================
// T3 Code parity Thread Hub & worktree RPC DTOs (`0x0027..=0x0029`, `0x00A0..=0x00A9`)
// ============================================================================

/// Default workspace environment mode for a Thread Hub thread (`FF-189`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThreadEnvMode {
    Local,
    #[default]
    Worktree,
}

impl ThreadEnvMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Worktree => "worktree",
        }
    }

    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Some(Self::Local),
            "worktree" | "wt" => Some(Self::Worktree),
            _ => None,
        }
    }
}

/// Delivery mode for a prompt sent to an active thread (`FF-190`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThreadQueueMode {
    Steer,
    #[default]
    Queue,
}

impl ThreadQueueMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Steer => "steer",
            Self::Queue => "queue",
        }
    }

    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "steer" => Some(Self::Steer),
            "queue" => Some(Self::Queue),
            _ => None,
        }
    }
}

/// Lifecycle state of a Thread Hub thread (`FF-189`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThreadStatus {
    #[default]
    Active,
    Idle,
    Settled,
    Archived,
}

impl ThreadStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Idle => "idle",
            Self::Settled => "settled",
            Self::Archived => "archived",
        }
    }

    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "idle" => Some(Self::Idle),
            "settled" => Some(Self::Settled),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }
}

/// Request payload for `CMD_THREAD_CREATE` (`0x00A0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadCreateReq {
    pub title: String,
    pub provider: String,
    pub model: String,
    #[serde(default)]
    pub env_mode: ThreadEnvMode,
    #[serde(default)]
    pub worktree_id: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
}

/// Persisted Thread Hub record (`FF-189`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadRecord {
    pub id: String,
    pub title: String,
    pub provider: String,
    pub model: String,
    pub env_mode: ThreadEnvMode,
    pub worktree_id: Option<String>,
    pub session_id: Option<String>,
    pub status: ThreadStatus,
    pub turn_count: u32,
    pub queued_count: u32,
    pub created_ns: i64,
    pub updated_ns: i64,
}

/// Request payload for `CMD_THREAD_SWITCH_MODEL` (`0x00A2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadSwitchModelReq {
    pub thread_id: String,
    pub provider: String,
    pub model: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request payload for `CMD_THREAD_QUEUE_PUSH` (`0x00A3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadQueuePushReq {
    pub thread_id: String,
    #[serde(default)]
    pub mode: ThreadQueueMode,
    pub prompt: String,
}

/// One queued or steering prompt bound to a thread (`FF-190`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadQueueItem {
    pub id: String,
    pub thread_id: String,
    pub mode: ThreadQueueMode,
    pub prompt: String,
    pub delivered: bool,
    pub created_ns: i64,
}

/// Request payload for `CMD_THREAD_QUEUE_LIST` (`0x00A4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadQueueListReq {
    pub thread_id: String,
}

/// Request payload for `CMD_THREAD_HANDOFF` (`0x00A5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadHandoffReq {
    pub source_thread_id: String,
    pub target_provider: String,
    pub target_model: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub create_worktree: bool,
}

/// Response returned by `CMD_THREAD_HANDOFF` (`0x00A5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadHandoffResp {
    pub source_thread_id: String,
    pub target_thread: ThreadRecord,
    pub scrubbed_summary: String,
}

/// Request payload for `CMD_THREAD_CHECKPOINT_CREATE` (`0x00A6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadCheckpointCreateReq {
    pub thread_id: String,
    pub turn_index: u32,
    #[serde(default)]
    pub label: Option<String>,
}

/// Persisted turn-by-turn Git checkpoint (`FF-191`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadCheckpointRecord {
    pub id: String,
    pub thread_id: String,
    pub turn_index: u32,
    pub label: String,
    pub tree_oid: String,
    pub diff_summary: String,
    pub created_ns: i64,
    pub reverted: bool,
}

/// Request payload for `CMD_THREAD_CHECKPOINT_LIST` (`0x00A7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadCheckpointListReq {
    pub thread_id: String,
}

/// Request payload for `CMD_THREAD_CHECKPOINT_REVERT` (`0x00A8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadCheckpointRevertReq {
    pub thread_id: String,
    pub checkpoint_id: String,
    #[serde(default)]
    pub revert_files: bool,
    #[serde(default)]
    pub expected_tree_oid: Option<String>,
}

/// Response returned by `CMD_THREAD_CHECKPOINT_REVERT` (`0x00A8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadCheckpointRevertResp {
    pub checkpoint_id: String,
    pub thread_id: String,
    pub reverted_files: bool,
    pub restored_tree_oid: String,
}

/// Request payload for `CMD_THREAD_ARCHIVE` (`0x00A9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadArchiveReq {
    pub thread_id: String,
}

/// Request payload for `CMD_WORKTREE_COMMIT` (`0x0027`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeCommitReq {
    pub worktree_id: String,
    pub message: String,
    #[serde(default)]
    pub stage_all: bool,
}

/// Response returned by `CMD_WORKTREE_COMMIT` (`0x0027`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeCommitResp {
    pub worktree_id: String,
    pub commit_oid: String,
    pub branch: String,
    pub summary: String,
}

/// Request payload for `CMD_WORKTREE_PUSH` (`0x0028`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreePushReq {
    pub worktree_id: String,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub set_upstream: bool,
    #[serde(default)]
    pub approval_actor: Option<String>,
}

/// Response returned by `CMD_WORKTREE_PUSH` (`0x0028`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreePushResp {
    pub worktree_id: String,
    pub remote: String,
    pub branch: String,
    pub pushed: bool,
    pub message: String,
}

/// Request payload for `CMD_WORKTREE_PR_DRAFT` (`0x0029`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreePrDraftReq {
    pub worktree_id: String,
    #[serde(default)]
    pub base_branch: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
}

/// Offline structured Pull Request draft returned by `CMD_WORKTREE_PR_DRAFT` (`0x0029`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreePrDraftResp {
    pub worktree_id: String,
    pub head_branch: String,
    pub base_branch: String,
    pub title: String,
    pub body_markdown: String,
    pub files_changed: u32,
    pub insertions: u32,
    pub deletions: u32,
}

/// Request payload for `rpc_kind::MARKET_SEARCH` (`0x0F81`, `FF-173`/`FF-174`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketSearchReq {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub class: Option<String>,
    #[serde(default)]
    pub facet: Option<String>,
    #[serde(default)]
    pub tap: Option<String>,
    #[serde(default)]
    pub shard_id: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub include_tombstone: bool,
}

/// Sanitized catalog listing row returned by `MARKET_SEARCH` (`0x0F81`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketCatalogRowDto {
    pub coordinate: String,
    pub id: String,
    pub class: String,
    pub version: String,
    pub summary: String,
    pub license_spdx: String,
    pub trust_tier: String,
    pub status: String,
    pub byte_size: u64,
    pub sha256: String,
    pub install_command: Option<String>,
}

/// Committed display shard digest summary returned by `MARKET_SEARCH` and `MARKET_SHARD_LIST`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketShardInfoDto {
    pub shard_id: String,
    pub facet: String,
    pub page: u32,
    pub row_count: u16,
    pub gzip_bytes: u32,
    pub sha256: String,
}

/// Response payload for `rpc_kind::MARKET_SEARCH` (`0x0F81`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketSearchResp {
    pub tap: String,
    pub snapshot_version: u64,
    pub revocation_epoch: u64,
    pub total_matched: u32,
    pub rows: Vec<MarketCatalogRowDto>,
    pub shards: Vec<MarketShardInfoDto>,
    pub source: String,
}

/// Response payload for `rpc_kind::MARKET_SHARD_LIST` (`0x0F82`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketShardListResp {
    pub snapshot_version: u64,
    pub revocation_epoch: u64,
    pub shards: Vec<MarketShardInfoDto>,
}

fn default_true() -> bool {
    true
}

fn default_thread_provider() -> String {
    String::from("claude")
}

fn default_thread_env_mode() -> String {
    String::from("worktree")
}

fn default_prompt_delivery() -> String {
    String::from("steer")
}

fn default_pr_base_branch() -> String {
    String::from("main")
}

fn default_control_plane_port() -> u16 {
    3773
}

/// Persisted Antigravity ADE settings returned by `CMD_SETTINGS_GET` (`0x0078`) / `CMD_SETTINGS_UPDATE` (`0x0079`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntigravitySettingsDto {
    pub active_model: String,
    pub thinking_level: String,
    pub preset: String,
    pub sandbox_enabled: bool,
    pub non_workspace_file_access: String,
    pub internet_access: String,
    pub notifications_enabled: bool,
    pub keep_awake: bool,
    pub command_allowlist: Vec<String>,
    pub command_denylist: Vec<String>,
    pub browser_allowlist: Vec<String>,
    #[serde(default = "default_thread_provider")]
    pub default_thread_provider: String,
    #[serde(default = "default_thread_env_mode")]
    pub default_thread_env_mode: String,
    #[serde(default = "default_prompt_delivery")]
    pub default_prompt_delivery: String,
    #[serde(default = "default_true")]
    pub auto_checkpoint_per_turn: bool,
    #[serde(default = "default_pr_base_branch")]
    pub default_pr_base_branch: String,
    #[serde(default = "default_control_plane_port")]
    pub control_plane_port: u16,
    #[serde(default)]
    pub control_plane_port_offset: u16,
    #[serde(default = "default_true")]
    pub t3_untrusted_hooks_blocked: bool,
    #[serde(default = "default_true")]
    pub require_approval_for_new_devices: bool,
    #[serde(default = "default_true")]
    pub show_byo_quota_telemetry: bool,
}

impl Default for AntigravitySettingsDto {
    fn default() -> Self {
        Self {
            active_model: String::from("local-default"),
            thinking_level: String::from("high"),
            preset: String::from("request_review"),
            sandbox_enabled: true,
            non_workspace_file_access: String::from("ask"),
            internet_access: String::from("ask"),
            notifications_enabled: true,
            keep_awake: false,
            command_allowlist: Vec::new(),
            command_denylist: Vec::new(),
            browser_allowlist: Vec::new(),
            default_thread_provider: default_thread_provider(),
            default_thread_env_mode: default_thread_env_mode(),
            default_prompt_delivery: default_prompt_delivery(),
            auto_checkpoint_per_turn: true,
            default_pr_base_branch: default_pr_base_branch(),
            control_plane_port: default_control_plane_port(),
            control_plane_port_offset: 0,
            t3_untrusted_hooks_blocked: true,
            require_approval_for_new_devices: true,
            show_byo_quota_telemetry: true,
        }
    }
}

/// Partial update request for `CMD_SETTINGS_UPDATE` (`0x0079`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntigravitySettingsUpdateReq {
    #[serde(default)]
    pub active_model: Option<String>,
    #[serde(default)]
    pub thinking_level: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub sandbox_enabled: Option<bool>,
    #[serde(default)]
    pub non_workspace_file_access: Option<String>,
    #[serde(default)]
    pub internet_access: Option<String>,
    #[serde(default)]
    pub notifications_enabled: Option<bool>,
    #[serde(default)]
    pub keep_awake: Option<bool>,
    #[serde(default)]
    pub command_allowlist: Option<Vec<String>>,
    #[serde(default)]
    pub command_denylist: Option<Vec<String>>,
    #[serde(default)]
    pub browser_allowlist: Option<Vec<String>>,
    #[serde(default)]
    pub default_thread_provider: Option<String>,
    #[serde(default)]
    pub default_thread_env_mode: Option<String>,
    #[serde(default)]
    pub default_prompt_delivery: Option<String>,
    #[serde(default)]
    pub auto_checkpoint_per_turn: Option<bool>,
    #[serde(default)]
    pub default_pr_base_branch: Option<String>,
    #[serde(default)]
    pub control_plane_port: Option<u16>,
    #[serde(default)]
    pub control_plane_port_offset: Option<u16>,
    #[serde(default)]
    pub t3_untrusted_hooks_blocked: Option<bool>,
    #[serde(default)]
    pub require_approval_for_new_devices: Option<bool>,
    #[serde(default)]
    pub show_byo_quota_telemetry: Option<bool>,
    #[serde(default)]
    pub project_scoped: bool,
    #[serde(default)]
    pub trusted_workspace: bool,
}

/// Request payload for `CMD_EDITOR_OPEN` (`0x00B0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorOpenRequest {
    pub paths: Vec<String>,
    pub line: Option<u32>,
    pub col: Option<u32>,
    pub diff: bool,
    pub add_folder: bool,
    pub new_window: bool,
    pub wait: bool,
    pub actor_principal: u8,
}

/// Response payload for `CMD_EDITOR_OPEN` (`0x00B0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorOpenResponse {
    pub wait_handle_id: Option<WaitHandleId>,
    pub error_code: u32,
}

/// Request payload for `CMD_EDITOR_WAIT_EVENT` (`0x00B1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorWaitEventRequest {
    pub wait_handle_id: WaitHandleId,
    pub state: String,
    pub exit_code: Option<i32>,
}

/// Response payload for `CMD_EDITOR_WAIT_EVENT` (`0x00B1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorWaitEventResponse {
    pub wait_handle_id: WaitHandleId,
    pub active: bool,
    pub exit_code: Option<i32>,
}

/// Request payload for `CMD_EDITOR_AUDIT_SAVE` (`0x00B2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedSaveAuditRequest {
    pub path: String,
    pub blake3_hex: String,
    pub actor_principal: u8,
    pub saved_unix_ms: u64,
}

/// Response payload for `CMD_EDITOR_AUDIT_SAVE` (`0x00B2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedSaveAuditResponse {
    pub recorded: bool,
    pub event_id: String,
}

/// Pinned signer key identifier and lowercase Ed25519 signature hex (`SEAM-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgKeySig {
    pub key_id: String,
    pub signature_hex: String,
}

/// Signed multi-key `OrgMdm` v2 overlay envelope (`CMD_ORG_MDM_RELOAD`, `0x00B3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgMdmEnvelopeV2 {
    pub schema_ver: u32,
    pub org_scope: String,
    pub signer_set_epoch: u64,
    pub policy_epoch: u64,
    pub not_after_ns: i64,
    pub max_wall_ns: u64,
    pub cedar_payload: String,
    pub signatures: Vec<OrgKeySig>,
}

/// Signed `1-of-3` emergency freeze frame (`CMD_ORG_FREEZE`, `0x00B4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyFreezeFrameV1 {
    pub schema_ver: u32,
    pub org_scope: String,
    pub signer_set_epoch: u64,
    pub policy_epoch: u64,
    pub selector_scope: String,
    pub selector_value: String,
    pub reason_code: u16,
    pub issued_ns: i64,
    pub expires_ns: i64,
    pub signature: OrgKeySig,
}

/// Signed `2-of-3` request to clear a sticky emergency freeze (`CMD_ORG_FREEZE_CLEAR`, `0x00B5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgFreezeClearReq {
    pub schema_ver: u32,
    pub org_scope: String,
    pub signer_set_epoch: u64,
    pub clear_epoch: u64,
    pub issued_ns: i64,
    pub signatures: Vec<OrgKeySig>,
}

/// Signed quorum rotation request (`CMD_ORG_QUORUM_ROTATE`, `0x00B6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgQuorumRotateReq {
    pub schema_ver: u32,
    pub org_scope: String,
    pub signer_set_epoch: u64,
    pub remove_key_id: String,
    pub add_key_id: String,
    pub add_verifying_key_hex: String,
    pub effective_after_ns: i64,
    pub signatures: Vec<OrgKeySig>,
}

/// Schema version for [`SpendLeaseV1`].
pub const SPEND_LEASE_V1_SCHEMA_VER: u32 = 1;

/// Signed per-agent spend lease DTO (`CUJ 2`, links to `FinOpsExtV1.spend_lease_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendLeaseV1 {
    pub schema_ver: u32,
    pub lease_id: String,
    pub org_scope: String,
    pub signer_set_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_center: Option<String>,
    pub principal_scope: String,
    pub budget_micro_usd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_micro_usd: Option<u64>,
    pub issued_ns: i64,
    pub expires_ns: i64,
    #[serde(default)]
    pub allow_local_fallback: bool,
    pub signature: OrgKeySig,
}

/// Current sticky freeze and dual-anchor lease status response (`SEAM-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgFreezeStatusResp {
    pub frozen: bool,
    pub active_policy_epoch: u64,
    pub signer_set_epoch: u64,
    pub not_after_ns: Option<i64>,
    pub remaining_wall_ns: Option<u64>,
    pub grace_mode: String,
}

// ---------------------------------------------------------------------------
// Clean-room Zed Delta provenance & collaboration RPC DTOs (0x00B8..=0x00BF)
// ---------------------------------------------------------------------------

/// Serialized immutable causal provenance operation returned by `CMD_DELTA_SNAPSHOT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaOpDto {
    pub op_id: u64,
    pub parent_op_ids: Vec<u64>,
    pub thread_id: String,
    pub turn_id: u64,
    pub worktree_id: String,
    pub author_kind: String,
    pub author_label: String,
    pub acp_source: Option<String>,
    pub change_id_hex: String,
    pub patch_hash_hex: String,
    pub prompt_digest_hex: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub line_delta: isize,
    pub summary: String,
    pub timestamp_ns: u64,
}

/// Lightweight virtual worktree snapshot returned by `CMD_DELTA_SNAPSHOT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaWorktreeDto {
    pub id: String,
    pub name: String,
    pub base_op_id: u64,
    pub head_op_id: u64,
    pub parent_worktree_id: Option<String>,
    pub thread_id: String,
    pub active_files: Vec<String>,
    pub materialized_git_branch: Option<String>,
}

/// Line-anchored review comment returned by `CMD_DELTA_SNAPSHOT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaCommentDto {
    pub id: u64,
    pub thread_id: String,
    pub file_path: String,
    pub line_1based: usize,
    pub op_id: u64,
    pub author: String,
    pub body: String,
    pub resolved: bool,
}

/// Response payload for `CMD_DELTA_SNAPSHOT` (`0x00B8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaSnapshotResp {
    pub active_worktree_id: String,
    pub ops: Vec<DeltaOpDto>,
    pub worktrees: Vec<DeltaWorktreeDto>,
    pub comments: Vec<DeltaCommentDto>,
}

/// Request payload for `CMD_DELTA_RECORD_OP` (`0x00B9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaRecordOpReq {
    #[serde(default)]
    pub parent_op_ids: Vec<u64>,
    pub thread_id: String,
    pub turn_id: u64,
    pub worktree_id: String,
    pub author_kind: String,
    pub author_label: String,
    #[serde(default)]
    pub acp_source: Option<String>,
    pub change_id_hex: String,
    #[serde(default)]
    pub diff_bytes_b64: String,
    #[serde(default)]
    pub prompt_text: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub line_delta: isize,
    pub summary: String,
    pub timestamp_ns: u64,
}

/// Response payload for `CMD_DELTA_RECORD_OP` (`0x00B9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaRecordOpResp {
    pub op_id: u64,
    pub patch_hash_hex: String,
    pub prompt_digest_hex: String,
    pub summary: String,
}

/// Request payload for `CMD_DELTA_WORKTREE_FORK` (`0x00BA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaForkReq {
    pub name: String,
    pub from_op_id: u64,
    pub thread_id: String,
}

/// Request payload for `CMD_DELTA_WORKTREE_SWITCH` (`0x00BB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaSwitchReq {
    pub worktree_id: String,
}

/// Request payload for `CMD_DELTA_REWIND` (`0x00BC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaRewindReq {
    pub worktree_id: String,
    pub target_op_id: u64,
}

/// Request payload for `CMD_DELTA_BLAME` (`0x00BD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaBlameReq {
    pub file_path: String,
    pub line_1based: usize,
}

/// Response payload for `CMD_DELTA_BLAME` (`0x00BD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaBlameResp {
    pub op: Option<DeltaOpDto>,
}

/// Request payload for `CMD_DELTA_COMMENT` (`0x00BE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaCommentReq {
    pub action: String,
    #[serde(default)]
    pub comment_id: Option<u64>,
    #[serde(default)]
    pub thread_id: String,
    #[serde(default)]
    pub file_path: String,
    #[serde(default)]
    pub line_1based: usize,
    #[serde(default)]
    pub op_id: u64,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub resolved: bool,
}

/// Request payload for `CMD_DELTA_SHARE` (`0x00BF`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaShareReq {
    pub thread_id: String,
    pub relay_url: String,
}

/// Response payload for `CMD_DELTA_SHARE` (`0x00BF`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaShareResp {
    pub link: String,
}

#[cfg(test)]
mod editor_tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn editor_opcodes_stay_in_reserved_partition() {
        assert_eq!(CMD_EDITOR_OPEN, 0x00B0);
        assert_eq!(CMD_EDITOR_WAIT_EVENT, 0x00B1);
        assert_eq!(CMD_EDITOR_AUDIT_SAVE, 0x00B2);
        assert_eq!(MAX_ACTIVE_WAIT_FDS, 64);
        assert_eq!(WAIT_ATTACH_TIMEOUT_MS, 5_000);
        assert_eq!(EDITOR_ACTOR_HUMAN_EXPLICIT_CLI, 0);
        assert_eq!(EDITOR_ACTOR_AGENT_OR_SCAN, 1);
        assert_eq!(EDITOR_ACTOR_HUMAN_INTERACTIVE_UI, 2);
    }

    #[test]
    fn editor_dtos_round_trip_postcard_and_deny_unknown_fields() {
        let open_req = EditorOpenRequest {
            paths: vec!["src/lib.rs".to_string()],
            line: Some(12),
            col: Some(4),
            diff: false,
            add_folder: false,
            new_window: true,
            wait: true,
            actor_principal: EDITOR_ACTOR_HUMAN_EXPLICIT_CLI,
        };
        let encoded = match postcard::to_allocvec(&open_req) {
            Ok(bytes) => bytes,
            Err(err) => panic!("encode EditorOpenRequest: {err}"),
        };
        let decoded: EditorOpenRequest = match postcard::from_bytes(&encoded) {
            Ok(val) => val,
            Err(err) => panic!("decode EditorOpenRequest: {err}"),
        };
        assert_eq!(decoded, open_req);

        let wait_id = WaitHandleId([7u8; 16]);
        let open_resp = EditorOpenResponse {
            wait_handle_id: Some(wait_id),
            error_code: 0,
        };
        let resp_bytes = match postcard::to_allocvec(&open_resp) {
            Ok(bytes) => bytes,
            Err(err) => panic!("encode EditorOpenResponse: {err}"),
        };
        let resp_dec: EditorOpenResponse = match postcard::from_bytes(&resp_bytes) {
            Ok(val) => val,
            Err(err) => panic!("decode EditorOpenResponse: {err}"),
        };
        assert_eq!(resp_dec, open_resp);

        let wait_req = EditorWaitEventRequest {
            wait_handle_id: wait_id,
            state: "attached".to_string(),
            exit_code: None,
        };
        let wait_bytes = match postcard::to_allocvec(&wait_req) {
            Ok(bytes) => bytes,
            Err(err) => panic!("encode EditorWaitEventRequest: {err}"),
        };
        let wait_dec: EditorWaitEventRequest = match postcard::from_bytes(&wait_bytes) {
            Ok(val) => val,
            Err(err) => panic!("decode EditorWaitEventRequest: {err}"),
        };
        assert_eq!(wait_dec, wait_req);

        let audit_req = ProtectedSaveAuditRequest {
            path: ".git/COMMIT_EDITMSG".to_string(),
            blake3_hex: "0".repeat(64),
            actor_principal: EDITOR_ACTOR_HUMAN_INTERACTIVE_UI,
            saved_unix_ms: 1_700_000_000_000,
        };
        let audit_bytes = match postcard::to_allocvec(&audit_req) {
            Ok(bytes) => bytes,
            Err(err) => panic!("encode ProtectedSaveAuditRequest: {err}"),
        };
        let audit_dec: ProtectedSaveAuditRequest = match postcard::from_bytes(&audit_bytes) {
            Ok(val) => val,
            Err(err) => panic!("decode ProtectedSaveAuditRequest: {err}"),
        };
        assert_eq!(audit_dec, audit_req);

        #[cfg(feature = "std")]
        {
            let bad = r#"{"paths":["a"],"line":null,"col":null,"diff":false,"add_folder":false,"new_window":false,"wait":false,"actor_principal":0,"extra":1}"#;
            assert!(serde_json::from_str::<EditorOpenRequest>(bad).is_err());

            let bad_audit = r#"{"path":"a","blake3_hex":"00","actor_principal":2,"saved_unix_ms":1,"extra":true}"#;
            assert!(serde_json::from_str::<ProtectedSaveAuditRequest>(bad_audit).is_err());

            let bad_wait = r#"{"wait_handle_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"state":"closed","exit_code":0,"extra":true}"#;
            assert!(serde_json::from_str::<EditorWaitEventRequest>(bad_wait).is_err());

            let ok_json = match serde_json::to_string(&open_resp) {
                Ok(s) => s,
                Err(err) => panic!("json encode EditorOpenResponse: {err}"),
            };
            let ok_dec: EditorOpenResponse = match serde_json::from_str(&ok_json) {
                Ok(v) => v,
                Err(err) => panic!("json decode EditorOpenResponse: {err}"),
            };
            assert_eq!(ok_dec, open_resp);
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn legacy_settings_dto_defaults_t3code_fields_fail_closed() {
        let legacy = r#"{
            "active_model": "local-default",
            "thinking_level": "high",
            "preset": "request_review",
            "sandbox_enabled": true,
            "non_workspace_file_access": "ask",
            "internet_access": "ask",
            "notifications_enabled": true,
            "keep_awake": false,
            "command_allowlist": [],
            "command_denylist": [],
            "browser_allowlist": []
        }"#;
        let dto: AntigravitySettingsDto = match serde_json::from_str(legacy) {
            Ok(v) => v,
            Err(err) => panic!("decode legacy AntigravitySettingsDto: {err}"),
        };
        assert_eq!(dto.default_thread_provider, "claude");
        assert_eq!(dto.default_thread_env_mode, "worktree");
        assert_eq!(dto.default_prompt_delivery, "steer");
        assert!(dto.auto_checkpoint_per_turn);
        assert_eq!(dto.default_pr_base_branch, "main");
        assert_eq!(dto.control_plane_port, 3773);
        assert_eq!(dto.control_plane_port_offset, 0);
        assert!(dto.t3_untrusted_hooks_blocked);
        assert!(dto.require_approval_for_new_devices);
        assert!(dto.show_byo_quota_telemetry);
    }

    #[cfg(feature = "std")]
    #[test]
    fn org_quorum_opcodes_and_dtos_round_trip_and_deny_unknown_fields()
    -> Result<(), serde_json::Error> {
        assert_eq!(CMD_ORG_MDM_RELOAD, 0x00B3);
        assert_eq!(CMD_ORG_FREEZE, 0x00B4);
        assert_eq!(CMD_ORG_FREEZE_CLEAR, 0x00B5);
        assert_eq!(CMD_ORG_QUORUM_ROTATE, 0x00B6);

        let sig = OrgKeySig {
            key_id: "k1".into(),
            signature_hex: "aa".repeat(64),
        };
        let env = OrgMdmEnvelopeV2 {
            schema_ver: 2,
            org_scope: "acme".into(),
            signer_set_epoch: 1,
            policy_epoch: 5,
            not_after_ns: 9_000,
            max_wall_ns: 3_600,
            cedar_payload: "forbid(principal, action, resource);".into(),
            signatures: alloc::vec![sig.clone()],
        };
        let enc = serde_json::to_string(&env)?;
        let dec: OrgMdmEnvelopeV2 = serde_json::from_str(&enc)?;
        assert_eq!(dec, env);

        let freeze = EmergencyFreezeFrameV1 {
            schema_ver: 1,
            org_scope: "acme".into(),
            signer_set_epoch: 1,
            policy_epoch: 6,
            selector_scope: "global".into(),
            selector_value: String::new(),
            reason_code: 42,
            issued_ns: 100,
            expires_ns: 200,
            signature: sig.clone(),
        };
        let freeze_dec: EmergencyFreezeFrameV1 =
            serde_json::from_str(&serde_json::to_string(&freeze)?)?;
        assert_eq!(freeze_dec, freeze);

        let clear = OrgFreezeClearReq {
            schema_ver: 1,
            org_scope: "acme".into(),
            signer_set_epoch: 1,
            clear_epoch: 6,
            issued_ns: 250,
            signatures: alloc::vec![sig.clone()],
        };
        let clear_dec: OrgFreezeClearReq = serde_json::from_str(&serde_json::to_string(&clear)?)?;
        assert_eq!(clear_dec, clear);

        let rotate = OrgQuorumRotateReq {
            schema_ver: 1,
            org_scope: "acme".into(),
            signer_set_epoch: 2,
            remove_key_id: "k1".into(),
            add_key_id: "k4".into(),
            add_verifying_key_hex: "bb".repeat(32),
            effective_after_ns: 500,
            signatures: alloc::vec![sig],
        };
        let rotate_dec: OrgQuorumRotateReq =
            serde_json::from_str(&serde_json::to_string(&rotate)?)?;
        assert_eq!(rotate_dec, rotate);

        let status = OrgFreezeStatusResp {
            frozen: true,
            active_policy_epoch: 6,
            signer_set_epoch: 1,
            not_after_ns: Some(9_000),
            remaining_wall_ns: Some(1_000),
            grace_mode: "frozen".into(),
        };
        let status_dec: OrgFreezeStatusResp =
            serde_json::from_str(&serde_json::to_string(&status)?)?;
        assert_eq!(status_dec, status);

        assert!(
            serde_json::from_str::<OrgKeySig>(r#"{"key_id":"k1","signature_hex":"aa","extra":1}"#)
                .is_err()
        );
        Ok(())
    }
}

#[cfg(test)]
mod delta_rpc_tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn delta_rpc_dtos_roundtrip_and_reject_unknown_fields() {
        let req = DeltaRecordOpReq {
            parent_op_ids: vec![1],
            thread_id: "thread-main".to_string(),
            turn_id: 2,
            worktree_id: "vwt-main".to_string(),
            author_kind: "agent".to_string(),
            author_label: "local-default".to_string(),
            acp_source: Some("srx".to_string()),
            change_id_hex: "0".repeat(32),
            diff_bytes_b64: String::new(),
            prompt_text: "refactor parser".to_string(),
            file_path: "src/main.rs".to_string(),
            line_start: 1,
            line_end: 5,
            line_delta: 2,
            summary: "Refactor parser".to_string(),
            timestamp_ns: 42,
        };
        #[cfg(feature = "std")]
        {
            let json = match serde_json::to_string(&req) {
                Ok(s) => s,
                Err(err) => panic!("encode DeltaRecordOpReq: {err}"),
            };
            let dec: DeltaRecordOpReq = match serde_json::from_str(&json) {
                Ok(v) => v,
                Err(err) => panic!("decode DeltaRecordOpReq: {err}"),
            };
            assert_eq!(dec, req);
            let bad = r#"{"thread_id":"t","relay_url":"https://relay.example.org","extra":1}"#;
            assert!(serde_json::from_str::<DeltaShareReq>(bad).is_err());
        }
        let snap = DeltaSnapshotResp {
            active_worktree_id: "vwt-main".to_string(),
            ops: vec![DeltaOpDto {
                op_id: 1,
                parent_op_ids: Vec::new(),
                thread_id: "thread-main".to_string(),
                turn_id: 1,
                worktree_id: "vwt-main".to_string(),
                author_kind: "agent".to_string(),
                author_label: "local-default".to_string(),
                acp_source: None,
                change_id_hex: "0".repeat(32),
                patch_hash_hex: "a".repeat(64),
                prompt_digest_hex: "b".repeat(64),
                file_path: "src/lib.rs".to_string(),
                line_start: 1,
                line_end: 3,
                line_delta: 1,
                summary: "Initial op".to_string(),
                timestamp_ns: 1,
            }],
            worktrees: vec![DeltaWorktreeDto {
                id: "vwt-main".to_string(),
                name: "main".to_string(),
                base_op_id: 0,
                head_op_id: 1,
                parent_worktree_id: None,
                thread_id: "thread-main".to_string(),
                active_files: vec!["src/lib.rs".to_string()],
                materialized_git_branch: None,
            }],
            comments: vec![DeltaCommentDto {
                id: 1,
                thread_id: "thread-main".to_string(),
                file_path: "src/lib.rs".to_string(),
                line_1based: 2,
                op_id: 1,
                author: "reviewer".to_string(),
                body: "Check bounds".to_string(),
                resolved: false,
            }],
        };
        let bytes = match postcard::to_allocvec(&snap) {
            Ok(b) => b,
            Err(err) => panic!("postcard encode DeltaSnapshotResp: {err}"),
        };
        let back: DeltaSnapshotResp = match postcard::from_bytes(&bytes) {
            Ok(v) => v,
            Err(err) => panic!("postcard decode DeltaSnapshotResp: {err}"),
        };
        assert_eq!(back, snap);
    }
}

#[cfg(test)]
mod opencode_session_update_tests {
    use super::*;

    #[test]
    fn chat_session_list_update_and_legacy_title_default_roundtrip() {
        let list_req = ChatSessionListReq {
            include_archived: true,
        };
        let list_json = serde_json::to_string(&list_req).unwrap_or_default();
        let list_dec: ChatSessionListReq = serde_json::from_str(&list_json).unwrap_or_default();
        assert_eq!(list_dec, list_req);

        let upd_req = ChatSessionUpdateReq {
            session_id: String::from("01950000-0000-7000-8000-000000000001"),
            title: Some(String::from("Fix auth redirect")),
            archived: Some(false),
            agent_mode: Some(String::from("Plan")),
        };
        let upd_json = serde_json::to_string(&upd_req).unwrap_or_default();
        let upd_dec: ChatSessionUpdateReq = serde_json::from_str(&upd_json).unwrap_or_default();
        assert_eq!(upd_dec, upd_req);

        // Legacy ChatSessionRecord without `title` decodes with empty title.
        let legacy = r#"{
            "session_id": "01950000-0000-7000-8000-000000000001",
            "repo_id": "sharbh",
            "agent_mode": "Build",
            "autonomy_mode": "PairXp",
            "sandbox_tier": "Tier2OsSandbox",
            "egress_tier": "AirgapLocal",
            "tainted": false,
            "archived": false,
            "created_ns": 1,
            "updated_ns": 2
        }"#;
        let parsed: Result<ChatSessionRecord, _> = serde_json::from_str(legacy);
        assert!(parsed.is_ok());
        if let Ok(rec) = parsed {
            assert_eq!(rec.title, "");
        }
    }
}
