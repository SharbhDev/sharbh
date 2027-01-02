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
pub const CMD_WORKER_LIST: u16 = 0x003D;

// Live PTY session RPC opcodes (0x0040..=0x004F).
pub const CMD_SESSION_SPAWN: u16 = 0x0040;
pub const CMD_SESSION_LIST: u16 = 0x0041;
pub const CMD_SESSION_WRITE: u16 = 0x0042;
pub const CMD_SESSION_READ: u16 = 0x0043;
pub const CMD_SESSION_RESIZE: u16 = 0x0044;
pub const CMD_SESSION_KILL: u16 = 0x0045;
pub const CMD_SESSION_READ_V2: u16 = 0x0046;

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
pub const CMD_THREAD_SETTLE: u16 = 0x00AA;
pub const CMD_THREAD_UNSETTLE: u16 = 0x00AB;

// Stateless editor open broker and protected-save audit opcodes (0x00B0..=0x00B2).
pub const CMD_EDITOR_OPEN: u16 = 0x00B0;
pub const CMD_EDITOR_WAIT_EVENT: u16 = 0x00B1;
pub const CMD_EDITOR_AUDIT_SAVE: u16 = 0x00B2;

// Enterprise OrgMdm quorum overlay, freeze, and rotation opcodes (0x00B3..=0x00B6).
pub const CMD_ORG_MDM_RELOAD: u16 = 0x00B3;
pub const CMD_ORG_FREEZE: u16 = 0x00B4;
pub const CMD_ORG_FREEZE_CLEAR: u16 = 0x00B5;
pub const CMD_ORG_QUORUM_ROTATE: u16 = 0x00B6;

/// Admin-plane tighten-only policy bundle reload (`0x00B7`).
pub const CMD_POLICY_BUNDLE_RELOAD: u16 = 0x00B7;

// Clean-room Zed Delta provenance, virtual worktrees, Agent Blame, comments, and sharing (0x00B8..=0x00BF).
pub const CMD_DELTA_SNAPSHOT: u16 = 0x00B8;
pub const CMD_DELTA_RECORD_OP: u16 = 0x00B9;
pub const CMD_DELTA_WORKTREE_FORK: u16 = 0x00BA;
pub const CMD_DELTA_WORKTREE_SWITCH: u16 = 0x00BB;
pub const CMD_DELTA_REWIND: u16 = 0x00BC;
pub const CMD_DELTA_BLAME: u16 = 0x00BD;
pub const CMD_DELTA_COMMENT: u16 = 0x00BE;
pub const CMD_DELTA_SHARE: u16 = 0x00BF;

// Native IDE workbench state and passive VS Code JSONC import preview opcodes (0x00C0..=0x00C1).
pub const CMD_IDE_STATE: u16 = 0x00C0;
pub const CMD_IDE_IMPORT_VSCODE: u16 = 0x00C1;

// Wave 3 default shell drawer, confined file, diff, media, task, and webview opcodes (0x00C2..=0x00CD).
pub const CMD_WORKSPACE_FILE_LIST: u16 = 0x00C2;
pub const CMD_WORKSPACE_FILE_READ: u16 = 0x00C3;
pub const CMD_WORKTREE_DIFF_SUMMARY: u16 = 0x00C4;
pub const CMD_WORKTREE_DIFF_FILE: u16 = 0x00C5;
pub const CMD_BROWSER_RESIZE: u16 = 0x00C6;
pub const CMD_BROWSER_INPUT: u16 = 0x00C7;
pub const CMD_BROWSER_HISTORY: u16 = 0x00C8;
pub const CMD_BROWSER_CLOSE: u16 = 0x00C9;
pub const CMD_MEDIA_STAT_RANGE: u16 = 0x00CA;
pub const CMD_BG_TASKS_SUMMARY: u16 = 0x00CB;
pub const CMD_WEBVIEW_HEALTH: u16 = 0x00CC;
pub const CMD_WEBVIEW_RESTART: u16 = 0x00CD;

// OpenCode push subscription and P-256 device-approval check opcodes (`0x00CE..=0x00CF`, gated by `CapFlags::OPENCODE_SYNC_V1`).
pub const CMD_EVENTS_SUBSCRIBE: u16 = 0x00CE;
pub const CMD_DEVICE_APPROVAL_CHECK: u16 = 0x00CF;

// Live collaboration worker opcodes (`0x00D0..=0x00D4`, gated by `CapFlags::COLLAB_LIVE_V1`).
pub const CMD_COLLAB_JOIN: u16 = 0x00D0;
pub const CMD_COLLAB_LEAVE: u16 = 0x00D1;
pub const CMD_COLLAB_FOLLOW: u16 = 0x00D2;
pub const CMD_COLLAB_VOICE_STATE: u16 = 0x00D3;
pub const CMD_COLLAB_PEER_CURSORS: u16 = 0x00D4;

// Cedar-gated inline edit (`Cmd+I` / `/edit`) RPC opcodes (`0x00D5..=0x00D7`, gated by `CapFlags::INLINE_EDIT_V1`).
pub const CMD_INLINE_EDIT_START: u16 = 0x00D5;
pub const CMD_INLINE_EDIT_CHUNK: u16 = 0x00D6;
pub const CMD_INLINE_EDIT_CANCEL: u16 = 0x00D7;

/// Out-of-process media preview rasterization RPC (`0x00D8`, routed via `srx-webview --mode media`).
pub const CMD_MEDIA_RENDER_PREVIEW: u16 = 0x00D8;

/// Design Mode overlay (`A`/`G`/`D`) toggle and state RPC (`0x00EF`).
pub const CMD_DESIGN_OVERLAY_STATE: u16 = 0x00EF;
/// Design Mode VLQ Source Map v3 confined lookup RPC (`0x00F0`).
pub const CMD_DESIGN_SOURCEMAP_RESOLVE: u16 = 0x00F0;

/// Live collaboration `iroh` P2P endpoint info RPC (`0x00F1`, client plane).
pub const CMD_COLLAB_P2P_INFO: u16 = 0x00F1;
/// Live collaboration `iroh` P2P add-peer RPC (`0x00F2`, client plane).
pub const CMD_COLLAB_ADD_PEER: u16 = 0x00F2;

/// Host editor apply RPC (`0x00F7`).
pub const CMD_EDITOR_APPLY: u16 = 0x00F7;
/// Host editor save RPC (`0x00F8`).
pub const CMD_EDITOR_SAVE: u16 = 0x00F8;
/// Host editor undo RPC (`0x00F9`).
pub const CMD_EDITOR_UNDO: u16 = 0x00F9;
/// Host editor review RPC (`0x00FA`).
pub const CMD_EDITOR_REVIEW: u16 = 0x00FA;
/// Host editor commit RPC (`0x00FB`).
pub const CMD_EDITOR_COMMIT: u16 = 0x00FB;
/// Host editor chunk RPC (`0x00FC`).
pub const CMD_EDITOR_CHUNK: u16 = 0x00FC;

/// Fail-closed sentence for a host revision mismatch.
pub const HOST_REVISION_MISMATCH: &str = "Host revision mismatch. Reload the file, then retry.";

/// Live DAP debug worker RPCs (`0x0370..=0x037F`, `Lane::Debug`, `ADR-0035` Wave 2A).
pub const CMD_DAP_START: u16 = 0x0370;
pub const CMD_DAP_SET_BREAKPOINTS: u16 = 0x0371;
pub const CMD_DAP_STEP: u16 = 0x0372;
pub const CMD_DAP_STACK_TRACE: u16 = 0x0373;
pub const CMD_DAP_VARIABLES: u16 = 0x0374;
pub const CMD_DAP_EVALUATE: u16 = 0x0375;
pub const CMD_DAP_STOP: u16 = 0x0376;
pub const CMD_DAP_WORKER_ERROR: u16 = 0x037F;

/// Live async LSP `3.18`/`3.17` RPCs (`0x0830..=0x083E`, `Lane::Lsp`, `ADR-0035`).
pub const CMD_LSP_START: u16 = 0x0830;
pub const CMD_LSP_DID_OPEN: u16 = 0x0831;
pub const CMD_LSP_DID_CHANGE: u16 = 0x0832;
pub const CMD_LSP_HOVER: u16 = 0x0833;
pub const CMD_LSP_DEFINITION: u16 = 0x0834;
pub const CMD_LSP_COMPLETION: u16 = 0x0835;
pub const CMD_LSP_DIAGNOSTICS: u16 = 0x0836;
pub const CMD_LSP_CODE_ACTIONS: u16 = 0x0837;
pub const CMD_LSP_DOC_SYMBOLS: u16 = 0x0838;
pub const CMD_LSP_FORMAT: u16 = 0x0839;
pub const CMD_LSP_STOP: u16 = 0x083A;
pub const CMD_LSP_REFERENCES: u16 = 0x083B;
pub const CMD_LSP_RENAME: u16 = 0x083C;
pub const CMD_LSP_SIGNATURE_HELP: u16 = 0x083D;
pub const CMD_LSP_INLAY_HINTS: u16 = 0x083E;
pub const CMD_LSP_WORKSPACE_SYMBOLS: u16 = 0x083F;

/// Client-plane backend discovery RPC (`0x00F3`, gated by `CapFlags::CHAT_STREAM_V1`).
pub const CMD_CHAT_BACKEND_LIST: u16 = 0x00F3;

/// Deterministic supervisor worker ID for lazy `srx-agent` chat workers (`...0009`).
pub const WORKER_ID_CHAT_AGENT_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0009u128.to_be_bytes();

/// Worker-plane opcodes (`SocketPlane::Worker`, `WORKER_ID_CHAT_AGENT_BYTES`).
pub const CMD_CHAT_WORKER_REGISTER: u16 = 0x0350;
pub const CMD_CHAT_WORKER_TURN_START: u16 = 0x0351;
pub const CMD_CHAT_WORKER_CANCEL: u16 = 0x0352;
pub const CMD_CHAT_WORKER_EVENT: u16 = 0x0353;

/// Reserved `ChatPromptReq::attachments` entry name carrying an oversized prompt CAS digest.
pub const CHAT_PROMPT_CAS_ATTACHMENT_NAME: &str = "__srx_prompt_cas__";
/// Tool output threshold above which payloads spill to local CAS (`4 KiB`).
pub const TOOL_OUTPUT_CAS_SPILL_BYTES: usize = 4_096;
/// Bounded per-session push-event replay ring capacity before emitting `SnapshotReset`.
pub const CHAT_EVENT_REPLAY_RING_CAP: usize = 256;
/// Inline prompt ceiling keeping `CMD_CHAT_PROMPT` under `SocketPlane::Client`'s `64 KiB` cap.
pub const CHAT_INLINE_PROMPT_MAX_BYTES: usize = 48 * 1024;

/// Maximum inline edit context window size sent in `InlineEditStartReq` (`64 KiB`).
pub const MAX_INLINE_EDIT_CONTEXT_BYTES: usize = 64 * 1024;
/// Maximum inline edit prompt size sent in `InlineEditStartReq` (`4 KiB`).
pub const MAX_INLINE_EDIT_PROMPT_BYTES: usize = 4 * 1024;
/// Maximum inline edit streamed chunk size sent in `InlineEditChunkReq` (`16 KiB`).
pub const MAX_INLINE_EDIT_CHUNK_BYTES: usize = 16 * 1024;
/// Maximum active inline edit sessions tracked concurrently by `srxd`.
pub const MAX_INLINE_EDIT_SESSIONS: usize = 64;

/// Maximum inline byte budget for Wave 3 shell drawer RPC payloads (`64 KiB`).
pub const MAX_SHELL_RPC_INLINE_BYTES: usize = 64 * 1024;
/// Inline payload page ceiling (`48 KiB`) keeping replies under `SocketPlane::Client`'s `64 KiB` cap.
pub const MAX_CLIENT_INLINE_PAGE_BYTES: usize = 48 * 1024;
/// Maximum entries returned in one `BgTasksSummaryResp` rollup.
pub const MAX_BG_TASK_ROLLUP_ENTRIES: usize = 256;
/// Maximum input byte size for inline decoded raster media previews (`10 MiB`).
pub const MAX_INLINE_MEDIA_BYTES: u64 = 10 * 1024 * 1024;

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
/// Deterministic supervisor worker ID for lazy persistent `srx-index serve` (`...0008`).
pub const WORKER_ID_INDEX_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0008u128.to_be_bytes();
// Outliner Core and lazy `srx-index serve` graph RPC opcodes (`0x0810..=0x0817`; `v0.4.0` `0x0818..=0x081F`; `0x0820..=0x082F` reserved).
pub const CMD_GRAPH_STATUS: u16 = 0x0810;
pub const CMD_GRAPH_REINDEX_PATH: u16 = 0x0811;
pub const CMD_GRAPH_PAGE_LIST: u16 = 0x0812;
pub const CMD_GRAPH_BACKLINKS: u16 = 0x0813;
pub const CMD_GRAPH_RESOLVE_REF: u16 = 0x0814;
pub const CMD_GRAPH_QUERY: u16 = 0x0815;
pub const CMD_GRAPH_NEIGHBORS: u16 = 0x0816;
pub const CMD_OUTLINER_PATCH_FILE: u16 = 0x0817;
// Logseq v0.4.0 Advanced Parity opcodes (`CapFlags::OUTLINER_V4_EXT = 1 << 36`).
pub const CMD_GRAPH_DATALOG_QUERY: u16 = 0x0818;
pub const CMD_SRS_DUE_LIST: u16 = 0x0819;
pub const CMD_SRS_RECORD_REVIEW: u16 = 0x081A;
pub const CMD_GRAPH_FORCE_LAYOUT: u16 = 0x081B;
pub const CMD_WHITEBOARD_LOAD: u16 = 0x081C;
pub const CMD_WHITEBOARD_PATCH: u16 = 0x081D;
pub const CMD_PDF_ANNOTATION_LIST: u16 = 0x081E;
pub const CMD_PDF_ANNOTATION_UPSERT: u16 = 0x081F;
pub const CMD_OUTLINER_RENAME_PAGE: u16 = 0x0820;
pub const CMD_OUTLINER_DELETE_PAGE: u16 = 0x0821;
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
// Sensitive Vaults (`ADR-0027`, `v0.3.0`) opcodes.
pub const CMD_ID_RECOVERY_ROTATE: u16 = 0x0D79;
pub const CMD_ID_VAULT_PURGE_CHUNK: u16 = 0x0D7A;
pub const CMD_ID_POLICY_APPLY: u16 = 0x0D7B;
// X-Wing, Stateless Federation, and Multi-Profile (`ADR-0031`, `v0.4.0`) opcodes (`0x0D80..=0x0D8F` reserved).
pub const CMD_ID_FEDERATION_BIND: u16 = 0x0D7C;
pub const CMD_ID_FEDERATION_LIST: u16 = 0x0D7D;
pub const CMD_ID_FEDERATION_REVOKE: u16 = 0x0D7E;
pub const CMD_ID_PROFILE_LIST: u16 = 0x0D7F;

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
    /// Optional caller session. Owned worktrees refuse a mismatched session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_step_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_state_blake3: Option<String>,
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
    #[serde(default)]
    pub target_server: Option<String>,
    #[serde(default)]
    pub inject_prompt: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_step_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_state_blake3: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerListReq {
    pub run_id: String,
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

/// Cursor- and generation-aware PTY read request (`CMD_SESSION_READ_V2`, `CapFlags::PTY_CURSOR_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadV2Req {
    pub session_id: String,
    pub after_seq: u64,
    pub expected_generation: Option<u64>,
    pub max_bytes: Option<u32>,
}

/// Cursor- and generation-aware PTY read response (`CMD_SESSION_READ_V2`, `CapFlags::PTY_CURSOR_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadV2Resp {
    pub session_id: String,
    pub generation: u64,
    pub next_seq: u64,
    pub oldest_available_seq: u64,
    pub truncated: bool,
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

/// Domain-separated `blake3` digest binding an approval request to its immutable payload.
#[must_use]
pub fn compute_approval_payload_blake3(
    session_id: Option<&str>,
    thread_id: Option<&str>,
    scope: &str,
    title: &str,
    action_digest: Option<&str>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"srx.approval.payload.v1\0");
    for field in [
        session_id.unwrap_or(""),
        thread_id.unwrap_or(""),
        scope,
        title,
        action_digest.unwrap_or(""),
    ] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Maximum inline UTF-8 pill summary size before CAS handle truncation (`2 KiB`, Wave 3).
pub const MAX_INLINE_PILL_SUMMARY_BYTES: usize = 2_048;

/// Bounded inline pill summary paired with its full content-addressed `blake3` handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlinePillSummary {
    pub cas_blake3_hex: String,
    pub summary_utf8: String,
    pub total_bytes: u64,
    pub truncated: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_risk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_blake3: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_ext: Option<crate::AssuranceCardExtV1>,
}

impl PendingApprovalRecord {
    /// Returns the stored or canonically derived `blake3` payload fingerprint.
    #[must_use]
    pub fn canonical_payload_blake3(&self) -> [u8; 32] {
        self.payload_blake3.unwrap_or_else(|| {
            compute_approval_payload_blake3(
                self.session_id.as_deref(),
                self.thread_id.as_deref(),
                &self.scope,
                &self.title,
                self.action_digest.as_deref(),
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecideReq {
    pub approval_id: String,
    pub allow: bool,
    pub actor: String,
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_blake3: Option<[u8; 32]>,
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

/// Default page size for paginated `CMD_PAIR_LIST` requests.
pub const DEFAULT_PAIR_LIST_PAGE_LIMIT: u32 = 128;
/// Hard upper bound for a single `CMD_PAIR_LIST` page request.
pub const MAX_PAIR_LIST_PAGE_LIMIT: u32 = 128;
/// Serialized JSON byte ceiling for `CMD_PAIR_LIST` replies, leaving headroom below `INLINE_PAYLOAD_CAP` (64 KiB).
pub const MAX_PAIR_LIST_INLINE_BYTES: usize = 56 * 1024;

/// Optional paginated request payload for `CMD_PAIR_LIST` (`0x0053`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairListPageReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_created_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Paginated response payload for `CMD_PAIR_LIST` (`0x0053`) when queried with [`PairListPageReq`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairListPageResp {
    pub items: Vec<PairedDeviceRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_created_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_id: Option<String>,
    pub has_more: bool,
    pub total_count: u64,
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

/// Request sent to `CMD_GRAPH_STATUS` (`0x0810`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphStatusReq {
    pub vault_root: String,
}

/// Response returned by `CMD_GRAPH_STATUS` (`0x0810`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphStatusResp {
    pub vault_id: [u8; 32],
    pub graph_rev: u64,
    pub page_count: u64,
    pub block_count: u64,
    pub bullet_page_count: u64,
    pub prose_page_count: u64,
    pub worker_active: bool,
    pub fresh: bool,
}

/// Request sent to `CMD_GRAPH_REINDEX_PATH` (`0x0811`) after a vault save.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphReindexPathReq {
    pub vault_root: String,
    pub rel_path: String,
    pub expected_blake3: [u8; 32],
}

/// Response returned by `CMD_GRAPH_REINDEX_PATH` (`0x0811`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphReindexPathResp {
    pub vault_id: [u8; 32],
    pub graph_rev: u64,
    pub blocks_indexed: u32,
    pub links_indexed: u32,
    pub props_indexed: u32,
    pub removed: bool,
}

/// Compact summary row for one indexed page or journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphPageSummary {
    pub slug: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// `0` = `BulletOutliner`, `1` = `ProseSections`.
    pub grammar: u8,
    pub rel_path: String,
    pub trust_rank: TrustRank,
    pub blake3: [u8; 32],
}

/// Request sent to `CMD_GRAPH_PAGE_LIST` (`0x0812`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphPageListReq {
    pub vault_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub limit: u32,
}

/// Paginated response returned by `CMD_GRAPH_PAGE_LIST` (`0x0812`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphPageListResp {
    pub graph_rev: u64,
    pub pages: Vec<GraphPageSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_overflow_digest: Option<[u8; 32]>,
}

/// One linked or unlinked backlink mention hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphBacklinkHit {
    pub src_slug: String,
    pub src_rel_path: String,
    pub ord: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_uuid: Option<String>,
    pub snippet_redacted: String,
    pub linked: bool,
    pub trust_rank: TrustRank,
}

/// Request sent to `CMD_GRAPH_BACKLINKS` (`0x0813`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphBacklinksReq {
    pub vault_root: String,
    pub target_slug: String,
    pub include_unlinked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub limit: u32,
}

/// Paginated response returned by `CMD_GRAPH_BACKLINKS` (`0x0813`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphBacklinksResp {
    pub graph_rev: u64,
    pub hits: Vec<GraphBacklinkHit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_overflow_digest: Option<[u8; 32]>,
}

/// Resolved target returned by `CMD_GRAPH_RESOLVE_REF` (`0x0814`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphRefTarget {
    pub kind: String,
    pub slug: String,
    pub rel_path: String,
    pub ord: u32,
    pub read_only: bool,
    pub trust_rank: TrustRank,
    pub body_redacted: String,
}

/// Request sent to `CMD_GRAPH_RESOLVE_REF` (`0x0814`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphResolveRefReq {
    pub vault_root: String,
    pub ref_expr: String,
    pub max_depth: u8,
}

/// Response returned by `CMD_GRAPH_RESOLVE_REF` (`0x0814`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphResolveRefResp {
    pub graph_rev: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<GraphRefTarget>,
    pub effective_trust_rank: TrustRank,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// One row emitted by a flat `{{query ...}}` execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphQueryRow {
    pub slug: String,
    pub rel_path: String,
    pub ord: u32,
    pub body_redacted: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_ns: Option<i64>,
    pub trust_rank: TrustRank,
}

/// Structured diagnostic returned when a query is rejected or truncated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphQueryDiagnostic {
    pub code: String,
    pub message: String,
}

/// Request sent to `CMD_GRAPH_QUERY` (`0x0815`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphQueryReq {
    pub vault_root: String,
    pub query_expr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub limit: u32,
}

/// Paginated response returned by `CMD_GRAPH_QUERY` (`0x0815`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphQueryResp {
    pub graph_rev: u64,
    pub rows: Vec<GraphQueryRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_overflow_digest: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<GraphQueryDiagnostic>,
}

/// Closed declarative result rendering preset replacing executable Clojure `:view` lambdas (`FF-233`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatalogResultPreset {
    #[default]
    Table,
    List,
    Compact,
    Count,
}

/// Request sent to `CMD_GRAPH_DATALOG_QUERY` (`0x0818`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphDatalogQueryReq {
    pub vault_root: String,
    pub query_expr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<DatalogResultPreset>,
    pub limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// Paginated response returned by `CMD_GRAPH_DATALOG_QUERY` (`0x0818`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphDatalogQueryResp {
    pub graph_rev: u64,
    pub preset: DatalogResultPreset,
    pub strata_used: u8,
    pub joins_used: u8,
    pub recursive_depth: u8,
    pub rows: Vec<GraphQueryRow>,
    pub total_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_overflow_digest: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<GraphQueryDiagnostic>,
}

/// Spaced-repetition review rating (`SM-2`, `FF-234`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SrsRating {
    Again,
    Hard,
    Good,
    Easy,
}

/// Single due or reviewed `#card` record stored in `graph_srs_cards` (`0x0819..=0x081A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrsCardEntry {
    pub block_id: i64,
    pub slug: String,
    pub rel_path: String,
    pub ord: u32,
    pub prompt_redacted: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub answer_redacted: String,
    pub ease_bp: u16,
    pub interval_days: u32,
    pub repetitions: u32,
    pub lapses: u32,
    pub due_epoch_s: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rating: Option<SrsRating>,
}

/// Request sent to `CMD_SRS_DUE_LIST` (`0x0819`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrsDueListReq {
    pub vault_root: String,
    pub now_epoch_s: i64,
    pub limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// Paginated response returned by `CMD_SRS_DUE_LIST` (`0x0819`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrsDueListResp {
    pub graph_rev: u64,
    pub due_total: u64,
    pub cards: Vec<SrsCardEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_overflow_digest: Option<[u8; 32]>,
}

/// Request sent to `CMD_SRS_RECORD_REVIEW` (`0x081A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrsRecordReviewReq {
    pub vault_root: String,
    pub block_id: i64,
    pub rating: SrsRating,
    pub now_epoch_s: i64,
}

/// Response returned by `CMD_SRS_RECORD_REVIEW` (`0x081A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrsRecordReviewResp {
    pub graph_rev: u64,
    pub card: SrsCardEntry,
}

/// Request sent to `CMD_GRAPH_FORCE_LAYOUT` (`0x081B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphForceLayoutReq {
    pub vault_root: String,
    pub max_nodes: u32,
    pub max_edges: u32,
    pub iterations: u16,
}

/// One node positioned in normalized integer basis points (`0..=10_000`, `0x081B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphLayoutNode {
    pub slug: String,
    pub title: String,
    pub grammar: u8,
    pub degree: u32,
    pub x_bp: u16,
    pub y_bp: u16,
}

/// One directed edge indexing `GraphForceLayoutResp::nodes` (`0x081B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphLayoutEdge {
    pub src_idx: u16,
    pub dst_idx: u16,
    pub kind: String,
}

/// Response returned by `CMD_GRAPH_FORCE_LAYOUT` (`0x081B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphForceLayoutResp {
    pub graph_rev: u64,
    pub iterations_run: u16,
    pub truncated: bool,
    pub nodes: Vec<GraphLayoutNode>,
    pub edges: Vec<GraphLayoutEdge>,
}

/// Request sent to `CMD_WHITEBOARD_LOAD` (`0x081C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhiteboardLoadReq {
    pub vault_root: String,
    pub slug: String,
}

/// Response returned by `CMD_WHITEBOARD_LOAD` (`0x081C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhiteboardLoadResp {
    pub rel_path: String,
    pub blake3: [u8; 32],
    pub yaml_body: String,
    pub exists: bool,
}

/// Request sent to `CMD_WHITEBOARD_PATCH` (`0x081D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhiteboardPatchReq {
    pub vault_root: String,
    pub slug: String,
    pub expected_blake3: [u8; 32],
    pub yaml_body: String,
}

/// Response returned by `CMD_WHITEBOARD_PATCH` (`0x081D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhiteboardPatchResp {
    pub rel_path: String,
    pub new_blake3: [u8; 32],
    pub conflict: bool,
    pub secret_blocked: bool,
    pub shape_count: u32,
}

/// Request sent to `CMD_PDF_ANNOTATION_LIST` (`0x081E`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfAnnotationListReq {
    pub vault_root: String,
    pub pdf_stem: String,
}

/// Response returned by `CMD_PDF_ANNOTATION_LIST` (`0x081E`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfAnnotationListResp {
    pub rel_path: String,
    pub blake3: [u8; 32],
    pub yaml_body: String,
    pub exists: bool,
}

/// Request sent to `CMD_PDF_ANNOTATION_UPSERT` (`0x081F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfAnnotationUpsertReq {
    pub vault_root: String,
    pub pdf_stem: String,
    pub expected_blake3: [u8; 32],
    pub yaml_body: String,
}

/// Response returned by `CMD_PDF_ANNOTATION_UPSERT` (`0x081F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfAnnotationUpsertResp {
    pub rel_path: String,
    pub new_blake3: [u8; 32],
    pub conflict: bool,
    pub secret_blocked: bool,
    pub annotation_count: u32,
}

/// One node in a 1–2 hop neighbor explorer tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphNeighborNode {
    pub slug: String,
    pub title: String,
    pub hop: u8,
    pub grammar: u8,
    pub trust_rank: TrustRank,
}

/// One directed edge in a 1–2 hop neighbor explorer tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphNeighborEdge {
    pub src_slug: String,
    pub dst_slug: String,
    pub kind: String,
}

/// Request sent to `CMD_GRAPH_NEIGHBORS` (`0x0816`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphNeighborsReq {
    pub vault_root: String,
    pub center_slug: String,
    pub depth: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub limit: u32,
}

/// Paginated response returned by `CMD_GRAPH_NEIGHBORS` (`0x0816`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphNeighborsResp {
    pub graph_rev: u64,
    pub nodes: Vec<GraphNeighborNode>,
    pub edges: Vec<GraphNeighborEdge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_overflow_digest: Option<[u8; 32]>,
}

/// Byte-exact UTF-8 edit sent inside `CMD_OUTLINER_PATCH_FILE` (`0x0817`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerPatchOp {
    pub start_byte: u64,
    pub end_byte: u64,
    pub replacement: String,
}

/// Hash-guarded patch write request sent to `CMD_OUTLINER_PATCH_FILE` (`0x0817`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerPatchFileReq {
    pub vault_root: String,
    pub rel_path: String,
    pub expected_blake3: [u8; 32],
    pub edits: Vec<OutlinerPatchOp>,
}

/// Response returned by `CMD_OUTLINER_PATCH_FILE` (`0x0817`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerPatchFileResp {
    pub new_blake3: [u8; 32],
    pub bytes_written: u64,
    pub conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Hash-guarded page rename and vault-wide wikilink refactor request (`0x0820`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerRenamePageReq {
    pub vault_root: String,
    pub old_rel_path: String,
    pub new_rel_path: String,
    pub old_title: String,
    pub new_title: String,
    pub expected_blake3: [u8; 32],
}

/// Response returned by `CMD_OUTLINER_RENAME_PAGE` (`0x0820`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerRenamePageResp {
    pub new_rel_path: String,
    pub new_blake3: [u8; 32],
    pub updated_files: u32,
    pub conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Hash-guarded atomic page delete request (`0x0821`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerDeletePageReq {
    pub vault_root: String,
    pub rel_path: String,
    pub expected_blake3: [u8; 32],
    pub confirm_title: String,
}

/// Response returned by `CMD_OUTLINER_DELETE_PAGE` (`0x0821`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerDeletePageResp {
    pub rel_path: String,
    pub deleted: bool,
    pub broken_backlink_count: u32,
    pub conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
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

/// Request payload for `CMD_BROWSER_RESIZE` (`0x00C6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserResizeReq {
    pub profile: String,
    pub width: u32,
    pub height: u32,
}

/// Response payload for `CMD_BROWSER_RESIZE` (`0x00C6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserViewportResp {
    pub profile: String,
    pub width: u32,
    pub height: u32,
    pub frame_epoch: u64,
}

/// Request payload for `CMD_BROWSER_INPUT` (`0x00C7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserInputReq {
    pub profile: String,
    pub frame_epoch: u64,
    pub kind: String,
    pub payload_json: String,
}

/// Response payload for `CMD_BROWSER_INPUT` (`0x00C7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserInputResp {
    pub profile: String,
    pub frame_epoch: u64,
    pub accepted: bool,
    pub detail: String,
}

/// Request payload for `CMD_BROWSER_HISTORY` (`0x00C8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserHistoryReq {
    pub profile: String,
    pub action: String,
}

/// Response payload for `CMD_BROWSER_HISTORY` (`0x00C8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserHistoryResp {
    pub profile: String,
    pub index: usize,
    pub entries: Vec<String>,
    pub frame_epoch: u64,
}

/// Request payload for `CMD_BROWSER_CLOSE` (`0x00C9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserCloseReq {
    pub profile: String,
}

/// Response payload for `CMD_BROWSER_CLOSE` (`0x00C9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserCloseResp {
    pub profile: String,
    pub closed: bool,
}

/// Request payload for `CMD_DESIGN_OVERLAY_STATE` (`0x00EF`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesignOverlayToggleReq {
    #[serde(default)]
    pub toggle_modes: Vec<String>,
    #[serde(default)]
    pub reset: bool,
    #[serde(default)]
    pub grid_columns: Option<u16>,
    #[serde(default)]
    pub grid_gutter_px: Option<u16>,
    #[serde(default)]
    pub grid_margin_px: Option<u16>,
    #[serde(default)]
    pub grid_baseline_px: Option<u16>,
}

/// Response payload for `CMD_DESIGN_OVERLAY_STATE` (`0x00EF`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesignOverlayStateResp {
    pub alignment: bool,
    pub grid: bool,
    pub dimensions: bool,
    pub grid_columns: u16,
    pub grid_gutter_px: u16,
    pub grid_margin_px: u16,
    pub grid_baseline_px: u16,
    pub active_shortcuts: Vec<String>,
}

/// Request payload for `CMD_DESIGN_SOURCEMAP_RESOLVE` (`0x00F0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesignSourcemapResolveReq {
    #[serde(default)]
    pub worktree_id: String,
    pub map_rel_path: String,
    pub generated_line: u32,
    pub generated_column: u32,
}

/// Response payload for `CMD_DESIGN_SOURCEMAP_RESOLVE` (`0x00F0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesignSourcemapResolveResp {
    pub found: bool,
    #[serde(default)]
    pub relative_path: Option<String>,
    #[serde(default)]
    pub line: Option<u32>,
    #[serde(default)]
    pub column: Option<u32>,
    #[serde(default)]
    pub symbol: Option<String>,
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

impl BrowserSelectionPayload {
    /// Returns the text to put in a chat message for this selection.
    ///
    /// Web content is always framed as untrusted, whatever `trust_rank` claims.
    pub fn chat_context(&self) -> String {
        crate::untrusted::frame_untrusted_web(
            &self.origin,
            &self.element_handle,
            &self.role,
            &self.text_snippet,
        )
    }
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

/// Per-protocol connection, queue-depth, and drop counters inside [`DiagBundleDto`] (`ADR-0035`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolLaneCountersDto {
    pub connections_total: u64,
    pub queue_depth: u64,
    pub dropped_total: u64,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_connects_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_pressure_dropped_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_db_lock_wait_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webview_worker_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_counters: Option<BTreeMap<String, ProtocolLaneCountersDto>>,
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
/// Re-anchors a diff review comment and delivers it to an agent's `session_inbox` (`CMD_DIFF_COMMENT_SEND`).
pub const CMD_DIFF_COMMENT_SEND: u16 = 0x0147;
/// Transitions a chat session between Chat-UI and interactive `srx-pty --resume` (`CMD_SESSION_PIVOT`).
pub const CMD_SESSION_PIVOT: u16 = 0x0152;
/// Returns the fencing token and dual-channel idle status for a session (`CMD_SESSION_PIVOT_STATUS`).
pub const CMD_SESSION_PIVOT_STATUS: u16 = 0x0153;
/// Records a cookie-verified `OSC 7501` status update for dual-channel pivot gating (`CMD_SESSION_OSC7501`).
pub const CMD_SESSION_OSC7501: u16 = 0x0154;
/// Records a one-time `UserGlobal` acknowledgment for `BestEffort` OS confinement (`CMD_CONFINEMENT_ACK_RECORD`).
pub const CMD_CONFINEMENT_ACK_RECORD: u16 = 0x0155;
/// Hook silence window (`120 s`) before `OSC 7501` fallback may authorize a session pivot.
pub const PIVOT_OSC7501_FALLBACK_NS: i64 = 120 * 1_000_000_000;
/// Maximum persisted transcript bytes carried back when returning from `srx-pty --resume`.
pub const MAX_PIVOT_TRANSCRIPT_BYTES: usize = 32 * 1024;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_profile_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_id: Option<String>,
}

/// Request payload for `CMD_CHAT_SESSION_LIST` (`0x0081`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionListReq {
    #[serde(default)]
    pub include_archived: bool,
}

/// Maximum chat sessions one `CMD_CHAT_SESSION_LIST` reply returns, newest first.
///
/// The daemon reads at most this many rows, ordered by `updated_ns` descending.
pub const CHAT_SESSION_LIST_CAP: usize = 200;

/// Serialized JSON byte ceiling for `CMD_CHAT_SESSION_LIST` replies, below `INLINE_PAYLOAD_CAP` (64 KiB).
///
/// The daemon drops the oldest rows until the reply fits, so the inline reply
/// never exceeds the client cap. This value leaves headroom for frame overhead.
pub const CHAT_SESSION_LIST_INLINE_BYTES: usize = 56 * 1024;

/// Default session ceiling for one `ChatSessionListPageReq` page.
pub const DEFAULT_CHAT_SESSION_LIST_PAGE_LIMIT: u32 = 128;
/// Hard upper bound for a single `ChatSessionListPageReq` page request.
pub const MAX_CHAT_SESSION_LIST_PAGE_LIMIT: u32 = 256;
/// Serialized JSON ceiling for one session-list page, with headroom below `INLINE_PAYLOAD_CAP`.
pub const MAX_CHAT_SESSION_LIST_PAGE_BYTES: usize = 48 * 1024;

/// Paged request for `CMD_CHAT_SESSION_LIST` (`0x0081`).
///
/// A client sends this to read every chat session in order, newest first, across
/// several pages. The mandatory `limit` field marks the body as a paged request,
/// so an old client and an old daemon still interoperate with the legacy
/// [`ChatSessionListReq`] shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionListPageReq {
    #[serde(default)]
    pub include_archived: bool,
    /// Mandatory session ceiling per page. Its presence marks this as a paged request.
    pub limit: u32,
    /// Keyset cursor: resume after this `updated_ns`. Set together with `after_session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_updated_ns: Option<i64>,
    /// Keyset cursor: resume after this session id. Set together with `after_updated_ns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_session_id: Option<String>,
}

/// Paged response for `CMD_CHAT_SESSION_LIST` (`0x0081`).
///
/// `sessions` holds one page, ordered newest first. When `has_more` is true, the
/// client resumes with `next_updated_ns` and `next_session_id` as the cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatSessionListPageResp {
    pub sessions: Vec<ChatSessionRecord>,
    pub has_more: bool,
    pub total_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_updated_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_session_id: Option<String>,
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

impl ChatPromptReq {
    /// Returns the local CAS digest when an oversized prompt is passed via attachment handle.
    pub fn cas_prompt_digest(&self) -> Option<&str> {
        self.attachments
            .iter()
            .find(|a| a.name == CHAT_PROMPT_CAS_ATTACHMENT_NAME)
            .and_then(|a| a.digest_hex.as_deref())
            .filter(|d| !d.is_empty())
    }

    /// Builds the reserved attachment carrying an oversized prompt's CAS digest.
    pub fn prompt_cas_attachment(digest_hex: String, size_bytes: u64) -> ChatAttachmentDto {
        ChatAttachmentDto {
            name: alloc::string::ToString::to_string(CHAT_PROMPT_CAS_ATTACHMENT_NAME),
            media_type: alloc::string::ToString::to_string("text/plain; charset=utf-8"),
            digest_hex: Some(digest_hex),
            size_bytes,
        }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_worktree_digest: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// Request payload for `CMD_DIFF_COMMENT_LIST` (`0x008E`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCommentListReq {
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchored_line_start: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchored_line_end: Option<u32>,
}

/// Request payload for `CMD_DIFF_COMMENT_SEND` (`0x0147`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCommentSendReq {
    pub annotation_id: String,
    pub session_id: String,
    #[serde(default)]
    pub delivery_mode: InboxDeliveryMode,
}

/// Response payload for `CMD_DIFF_COMMENT_SEND` (`0x0147`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCommentSendResp {
    pub annotation_id: String,
    pub session_id: String,
    pub inbox_id: i64,
    pub anchor_status: String,
    pub line_start: u32,
    pub line_end: u32,
    pub original_line_start: u32,
    pub original_line_end: u32,
    pub line_blake3_prefix_hex: String,
    pub delivered_payload: String,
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

/// Request payload for `CMD_THREAD_SETTLE` (`0x00AA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadSettleReq {
    pub thread_id: String,
}

/// Request payload for `CMD_THREAD_UNSETTLE` (`0x00AB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadUnsettleReq {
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

fn default_agent_mode() -> String {
    String::from("Build")
}

fn default_compaction_buffer_pct() -> u8 {
    20
}

fn default_theme_slug() -> String {
    String::from("sharbh-dark")
}

fn default_diff_mode() -> String {
    String::from("unified")
}

fn default_keymap_mode() -> String {
    String::from("cua")
}

fn default_work_mode() -> String {
    String::from("software_engineering")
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
    #[serde(default = "default_agent_mode")]
    pub default_agent_mode: String,
    #[serde(default = "default_compaction_buffer_pct")]
    pub compaction_buffer_pct: u8,
    #[serde(default = "default_theme_slug")]
    pub theme_slug: String,
    #[serde(default = "default_diff_mode")]
    pub diff_mode: String,
    #[serde(default)]
    pub show_thinking: bool,
    #[serde(default = "default_keymap_mode")]
    pub keymap_mode: String,
    #[serde(default = "default_true")]
    pub two_phase_revert: bool,
    #[serde(default = "default_true")]
    pub voice_safety_gate: bool,
    #[serde(default = "default_roam_start_app")]
    pub roam_start_app: String,
    #[serde(default = "default_roam_chat_mode")]
    pub roam_chat_mode_default: String,
    #[serde(default = "default_roam_detail_level")]
    pub roam_transcript_detail_level: u8,
    #[serde(default = "default_roam_text_zoom")]
    pub roam_text_zoom_pct: u16,
    #[serde(default)]
    pub roam_show_all_things: bool,
    #[serde(default = "default_true")]
    pub roam_place_inherit_default: bool,
    #[serde(default)]
    pub roam_public_hosts: Vec<String>,
    #[serde(default)]
    pub roam_a2a_enabled: bool,
    #[serde(default = "default_true")]
    pub roam_canvas_follow_enabled: bool,
    #[serde(default = "default_true")]
    pub roam_widgets_sandbox_only: bool,
    #[serde(default = "default_roam_backup_target")]
    pub roam_backup_target: String,
    #[serde(default)]
    pub roam_onboarding_completed: bool,
    #[serde(default = "default_work_mode")]
    pub work_mode: String,
    #[serde(default)]
    pub browser_tab_muted: bool,
}

fn default_roam_start_app() -> String {
    String::from("home")
}

fn default_roam_chat_mode() -> String {
    String::from("auto")
}

fn default_roam_detail_level() -> u8 {
    2
}

fn default_roam_text_zoom() -> u16 {
    100
}

fn default_roam_backup_target() -> String {
    String::from("disabled")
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
            default_agent_mode: default_agent_mode(),
            compaction_buffer_pct: default_compaction_buffer_pct(),
            theme_slug: default_theme_slug(),
            diff_mode: default_diff_mode(),
            show_thinking: false,
            keymap_mode: default_keymap_mode(),
            two_phase_revert: true,
            voice_safety_gate: true,
            roam_start_app: default_roam_start_app(),
            roam_chat_mode_default: default_roam_chat_mode(),
            roam_transcript_detail_level: default_roam_detail_level(),
            roam_text_zoom_pct: default_roam_text_zoom(),
            roam_show_all_things: false,
            roam_place_inherit_default: true,
            roam_public_hosts: Vec::new(),
            roam_a2a_enabled: false,
            roam_canvas_follow_enabled: true,
            roam_widgets_sandbox_only: true,
            roam_backup_target: default_roam_backup_target(),
            roam_onboarding_completed: false,
            work_mode: default_work_mode(),
            browser_tab_muted: false,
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
    pub default_agent_mode: Option<String>,
    #[serde(default)]
    pub compaction_buffer_pct: Option<u8>,
    #[serde(default)]
    pub theme_slug: Option<String>,
    #[serde(default)]
    pub diff_mode: Option<String>,
    #[serde(default)]
    pub show_thinking: Option<bool>,
    #[serde(default)]
    pub keymap_mode: Option<String>,
    #[serde(default)]
    pub two_phase_revert: Option<bool>,
    #[serde(default)]
    pub voice_safety_gate: Option<bool>,
    #[serde(default)]
    pub roam_start_app: Option<String>,
    #[serde(default)]
    pub roam_chat_mode_default: Option<String>,
    #[serde(default)]
    pub roam_transcript_detail_level: Option<u8>,
    #[serde(default)]
    pub roam_text_zoom_pct: Option<u16>,
    #[serde(default)]
    pub roam_show_all_things: Option<bool>,
    #[serde(default)]
    pub roam_place_inherit_default: Option<bool>,
    #[serde(default)]
    pub roam_public_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub roam_a2a_enabled: Option<bool>,
    #[serde(default)]
    pub roam_canvas_follow_enabled: Option<bool>,
    #[serde(default)]
    pub roam_widgets_sandbox_only: Option<bool>,
    #[serde(default)]
    pub roam_backup_target: Option<String>,
    #[serde(default)]
    pub roam_onboarding_completed: Option<bool>,
    #[serde(default)]
    pub work_mode: Option<String>,
    #[serde(default)]
    pub browser_tab_muted: Option<bool>,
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
    /// Host editor revision after `CMD_EDITOR_OPEN`. Defaults to `0` for older daemons.
    #[serde(default)]
    pub host_rev: u64,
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

/// Request payload for host editor apply, save, undo, and review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorHostOpReq {
    pub session_id: String,
    pub doc_id: String,
    pub host_rev: u64,
    pub op_bytes: Vec<u8>,
}

/// Request payload for `CMD_EDITOR_COMMIT` (`0x00FB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorHostCommitReq {
    pub session_id: String,
    pub doc_id: String,
    pub host_rev: u64,
    pub message: String,
}

/// Request payload for `CMD_EDITOR_CHUNK` (`0x00FC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorHostChunkReq {
    pub session_id: String,
    pub doc_id: String,
    pub host_rev: u64,
    pub chunk_index: u32,
    pub chunk_count: u32,
    pub op_bytes: Vec<u8>,
}

/// Response payload for host editor durable opcodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorHostOpResp {
    pub doc_id: String,
    pub host_rev: u64,
    pub result: String,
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
        assert_eq!(CMD_EDITOR_APPLY, 0x00F7);
        assert_eq!(CMD_EDITOR_SAVE, 0x00F8);
        assert_eq!(CMD_EDITOR_UNDO, 0x00F9);
        assert_eq!(CMD_EDITOR_REVIEW, 0x00FA);
        assert_eq!(CMD_EDITOR_COMMIT, 0x00FB);
        assert_eq!(CMD_EDITOR_CHUNK, 0x00FC);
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
            host_rev: 0,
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
        assert_eq!(dto.default_agent_mode, "Build");
        assert_eq!(dto.compaction_buffer_pct, 20);
        assert_eq!(dto.theme_slug, "sharbh-dark");
        assert_eq!(dto.diff_mode, "unified");
        assert!(!dto.show_thinking);
        assert_eq!(dto.keymap_mode, "cua");
        assert!(dto.two_phase_revert);
        assert!(dto.voice_safety_gate);
        assert_eq!(dto.work_mode, "software_engineering");
        assert!(!dto.browser_tab_muted);
        assert!(dto.require_approval_for_new_devices);
        assert!(dto.show_byo_quota_telemetry);
    }

    #[cfg(feature = "std")]
    #[test]
    fn browser_viewport_dtos_roundtrip_and_deny_unknown_fields() -> Result<(), serde_json::Error> {
        let resize = BrowserResizeReq {
            profile: "main".into(),
            width: 1440,
            height: 900,
        };
        let encoded = serde_json::to_string(&resize)?;
        let decoded: BrowserResizeReq = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, resize);
        assert!(
            serde_json::from_str::<BrowserResizeReq>(
                r#"{"profile":"main","width":1,"height":1,"extra":true}"#
            )
            .is_err()
        );

        let vp = BrowserViewportResp {
            profile: "main".into(),
            width: 1440,
            height: 900,
            frame_epoch: 3,
        };
        assert_eq!(
            serde_json::from_str::<BrowserViewportResp>(&serde_json::to_string(&vp)?)?,
            vp
        );
        assert!(
            serde_json::from_str::<BrowserViewportResp>(
                r#"{"profile":"main","width":1,"height":1,"frame_epoch":1,"extra":1}"#
            )
            .is_err()
        );

        let input = BrowserInputReq {
            profile: "main".into(),
            frame_epoch: 3,
            kind: "click".into(),
            payload_json: r#"{"x":10,"y":20}"#.into(),
        };
        assert_eq!(
            serde_json::from_str::<BrowserInputReq>(&serde_json::to_string(&input)?)?,
            input
        );
        assert!(
            serde_json::from_str::<BrowserInputReq>(
                r#"{"profile":"main","frame_epoch":3,"kind":"click","payload_json":"{}","x":1}"#
            )
            .is_err()
        );

        let input_resp = BrowserInputResp {
            profile: "main".into(),
            frame_epoch: 3,
            accepted: true,
            detail: "dispatched click".into(),
        };
        assert_eq!(
            serde_json::from_str::<BrowserInputResp>(&serde_json::to_string(&input_resp)?)?,
            input_resp
        );
        assert!(
            serde_json::from_str::<BrowserInputResp>(
                r#"{"profile":"main","frame_epoch":3,"accepted":true,"detail":"ok","extra":1}"#
            )
            .is_err()
        );

        let hist = BrowserHistoryReq {
            profile: "main".into(),
            action: "back".into(),
        };
        assert_eq!(
            serde_json::from_str::<BrowserHistoryReq>(&serde_json::to_string(&hist)?)?,
            hist
        );
        assert!(
            serde_json::from_str::<BrowserHistoryReq>(
                r#"{"profile":"main","action":"back","extra":1}"#
            )
            .is_err()
        );

        let hist_resp = BrowserHistoryResp {
            profile: "main".into(),
            index: 0,
            entries: vec!["https://example.org".into()],
            frame_epoch: 4,
        };
        assert_eq!(
            serde_json::from_str::<BrowserHistoryResp>(&serde_json::to_string(&hist_resp)?)?,
            hist_resp
        );
        assert!(
            serde_json::from_str::<BrowserHistoryResp>(
                r#"{"profile":"main","index":0,"entries":[],"frame_epoch":1,"extra":1}"#
            )
            .is_err()
        );

        let close = BrowserCloseReq {
            profile: "main".into(),
        };
        assert_eq!(
            serde_json::from_str::<BrowserCloseReq>(&serde_json::to_string(&close)?)?,
            close
        );
        assert!(
            serde_json::from_str::<BrowserCloseReq>(r#"{"profile":"main","extra":1}"#).is_err()
        );

        let close_resp = BrowserCloseResp {
            profile: "main".into(),
            closed: true,
        };
        assert_eq!(
            serde_json::from_str::<BrowserCloseResp>(&serde_json::to_string(&close_resp)?)?,
            close_resp
        );
        assert!(
            serde_json::from_str::<BrowserCloseResp>(
                r#"{"profile":"main","closed":true,"extra":1}"#
            )
            .is_err()
        );

        let mut settings = AntigravitySettingsDto::default();
        assert_eq!(settings.work_mode, "software_engineering");
        assert!(!settings.browser_tab_muted);
        settings.work_mode = "knowledge_work".into();
        settings.browser_tab_muted = true;
        assert_eq!(
            serde_json::from_str::<AntigravitySettingsDto>(&serde_json::to_string(&settings)?)?,
            settings
        );
        Ok(())
    }

    #[cfg(feature = "std")]
    #[test]
    fn design_mode_dtos_roundtrip_and_deny_unknown_fields() -> Result<(), serde_json::Error> {
        assert_eq!(CMD_DESIGN_OVERLAY_STATE, 0x00EF);
        assert_eq!(CMD_DESIGN_SOURCEMAP_RESOLVE, 0x00F0);

        let toggle = DesignOverlayToggleReq {
            toggle_modes: vec!["A".into(), "grid".into()],
            reset: false,
            grid_columns: Some(12),
            grid_gutter_px: Some(16),
            grid_margin_px: Some(24),
            grid_baseline_px: Some(8),
        };
        assert_eq!(
            serde_json::from_str::<DesignOverlayToggleReq>(&serde_json::to_string(&toggle)?)?,
            toggle
        );
        assert!(
            serde_json::from_str::<DesignOverlayToggleReq>(
                r#"{"toggle_modes":["A"],"extra":true}"#
            )
            .is_err()
        );

        let state = DesignOverlayStateResp {
            alignment: true,
            grid: true,
            dimensions: false,
            grid_columns: 12,
            grid_gutter_px: 16,
            grid_margin_px: 24,
            grid_baseline_px: 8,
            active_shortcuts: vec!["A".into(), "G".into()],
        };
        assert_eq!(
            serde_json::from_str::<DesignOverlayStateResp>(&serde_json::to_string(&state)?)?,
            state
        );
        assert!(
            serde_json::from_str::<DesignOverlayStateResp>(
                r#"{"alignment":true,"grid":false,"dimensions":false,"grid_columns":12,"grid_gutter_px":16,"grid_margin_px":24,"grid_baseline_px":8,"active_shortcuts":[],"extra":1}"#
            )
            .is_err()
        );

        let sm_req = DesignSourcemapResolveReq {
            worktree_id: String::new(),
            map_rel_path: "dist/app.js.map".into(),
            generated_line: 0,
            generated_column: 4,
        };
        assert_eq!(
            serde_json::from_str::<DesignSourcemapResolveReq>(&serde_json::to_string(&sm_req)?)?,
            sm_req
        );
        assert!(
            serde_json::from_str::<DesignSourcemapResolveReq>(
                r#"{"map_rel_path":"a.map","generated_line":0,"generated_column":0,"extra":1}"#
            )
            .is_err()
        );

        let sm_resp = DesignSourcemapResolveResp {
            found: true,
            relative_path: Some("src/app.ts".into()),
            line: Some(12),
            column: Some(3),
            symbol: Some("render".into()),
        };
        assert_eq!(
            serde_json::from_str::<DesignSourcemapResolveResp>(&serde_json::to_string(&sm_resp)?)?,
            sm_resp
        );
        assert!(
            serde_json::from_str::<DesignSourcemapResolveResp>(r#"{"found":false,"extra":1}"#)
                .is_err()
        );
        Ok(())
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

/// Admin-only request to apply one tighten-only policy bundle (`CMD_POLICY_BUNDLE_RELOAD`, `0x00B7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleReloadReq {
    /// `Cedar` policy text that holds `forbid` statements only.
    pub bundle: String,
    /// SHA-256 digest of `bundle` as 64 hexadecimal characters.
    pub bundle_sha256: String,
}

/// Result of an accepted [`PolicyBundleReloadReq`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleReloadResp {
    /// SHA-256 digest of the accepted bundle as lowercase hexadecimal.
    pub bundle_sha256: String,
    /// `applied` or `already_loaded`.
    pub outcome: String,
    /// Count of `forbid` statements added by this request.
    pub forbid_statements: u32,
    /// Combined byte size of all active overlays.
    pub combined_overlay_bytes: u64,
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

/// Schema version for [`PricingRateCardV1`].
pub const PRICING_RATE_CARD_V1_SCHEMA_VER: u32 = 1;

/// Per-model negotiated token price override in micro-USD per million tokens (`CUJ 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPriceOverride {
    pub input_micro_usd_per_mtok: u64,
    pub output_micro_usd_per_mtok: u64,
}

/// Signed customer override rate card over `srx-pricing.yaml` (`0%` `BYOK` markup).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricingRateCardV1 {
    pub schema_ver: u32,
    pub org_scope: String,
    pub signer_set_epoch: u64,
    pub revision_epoch: u64,
    pub issued_ns: i64,
    pub expires_ns: i64,
    pub zero_byok_markup: bool,
    pub overrides: BTreeMap<String, ModelPriceOverride>,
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
        assert_eq!(req.turn_id, 2);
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

/// Response returned by `CMD_IDE_STATE` (`0x00C0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeStateResp {
    pub trust_default: String,
    pub settings_schema_count: u32,
    pub keybinding_count: u32,
    pub keybinding_conflict_count: u32,
    pub active_locale: String,
    pub locales: Vec<String>,
    pub srx_tasks_toml: bool,
    pub vscode_settings: bool,
    pub vscode_keybindings: bool,
    pub vscode_tasks: bool,
}

/// Dry-run response returned by `CMD_IDE_IMPORT_VSCODE` (`0x00C1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeImportVsCodeResp {
    pub applied: bool,
    pub auto_run_denied: bool,
    pub settings_imported: Vec<String>,
    pub settings_skipped: Vec<String>,
    pub blocked_security_keys: Vec<String>,
    pub keybindings_imported: u32,
}

/// Request payload for `CMD_WORKSPACE_FILE_LIST` (`0x00C2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceFileListReq {
    pub worktree_id: String,
    pub rel_dir: String,
    pub limit: u16,
    pub cursor: Option<String>,
}

/// Single entry inside [`WorkspaceFileListResp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceFileEntry {
    pub rel_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

/// Response payload for `CMD_WORKSPACE_FILE_LIST` (`0x00C2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceFileListResp {
    pub entries: Vec<WorkspaceFileEntry>,
    pub next_cursor: Option<String>,
    pub truncated: bool,
}

/// Request payload for `CMD_WORKSPACE_FILE_READ` (`0x00C3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceFileReadReq {
    pub worktree_id: String,
    pub rel_path: String,
    pub offset: u64,
    pub max_bytes: u32,
}

/// Response payload for `CMD_WORKSPACE_FILE_READ` (`0x00C3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceFileReadResp {
    pub rel_path: String,
    pub offset: u64,
    pub total_bytes: u64,
    pub eof: bool,
    pub content_utf8: String,
}

/// Request payload for `CMD_WORKTREE_DIFF_SUMMARY` (`0x00C4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDiffSummaryReq {
    pub worktree_id: String,
    pub base_ref: Option<String>,
}

/// Per-file summary row inside [`WorktreeDiffSummaryResp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDiffFileSummary {
    pub rel_path: String,
    pub added_lines: u32,
    pub removed_lines: u32,
    pub hunk_count: u16,
    pub binary: bool,
}

/// Response payload for `CMD_WORKTREE_DIFF_SUMMARY` (`0x00C4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDiffSummaryResp {
    pub worktree_id: String,
    pub files: Vec<WorktreeDiffFileSummary>,
    pub truncated: bool,
}

/// Request payload for `CMD_WORKTREE_DIFF_FILE` (`0x00C5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDiffFileReq {
    pub worktree_id: String,
    pub rel_path: String,
    pub base_ref: Option<String>,
}

/// Canonical diff hunk with `srxd`-computed hash inside [`WorktreeDiffFileResp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDiffHunk {
    pub hunk_hash: String,
    pub old_start: u32,
    pub old_lines: u32,
    pub new_start: u32,
    pub new_lines: u32,
    pub unified_patch: String,
}

/// Response payload for `CMD_WORKTREE_DIFF_FILE` (`0x00C5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDiffFileResp {
    pub worktree_id: String,
    pub rel_path: String,
    pub hunks: Vec<WorktreeDiffHunk>,
    pub truncated: bool,
}

/// Request payload for `CMD_MEDIA_STAT_RANGE` (`0x00CA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaStatRangeReq {
    pub worktree_id: String,
    pub rel_path: String,
}

/// Response payload for `CMD_MEDIA_STAT_RANGE` (`0x00CA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaStatRangeResp {
    pub rel_path: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub inline_preview_allowed: bool,
    pub os_handoff_required: bool,
    pub token_id: Option<String>,
}

/// Request payload for `CMD_BG_TASKS_SUMMARY` (`0x00CB`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgTasksSummaryReq {
    pub include_completed: bool,
    pub limit: u16,
}

/// Canonical background-task constituent categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BgTaskRollupKind {
    Run,
    Task,
    Schedule,
    Subagent,
    Process,
}

/// Single summary row inside [`BgTasksSummaryResp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgTaskRollupEntry {
    pub id: String,
    pub kind: BgTaskRollupKind,
    pub label: String,
    pub state: String,
    pub failed: bool,
}

/// Response payload for `CMD_BG_TASKS_SUMMARY` (`0x00CB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgTasksSummaryResp {
    pub active_count: u16,
    pub failed_count: u16,
    pub entries: Vec<BgTaskRollupEntry>,
    pub truncated: bool,
}

/// Lifecycle state for the lazy `srx-webview` worker (`ADR-0001` `v0.2.0` live backend).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WebviewHealthState {
    Dormant,
    Spawning,
    Ready,
    Stalled,
    Reaping,
    Failed,
}

/// Response payload for `CMD_WEBVIEW_HEALTH` (`0x00CC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebviewHealthResp {
    pub state: WebviewHealthState,
    pub pid: Option<u32>,
    pub last_heartbeat_ms: u64,
    pub crash_trips: u8,
    pub pss_kib: u64,
    pub available_in_build: bool,
}

/// Request payload for `CMD_WEBVIEW_RESTART` (`0x00CD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebviewRestartReq {
    pub reset_circuit_breaker: bool,
}

/// Response payload for `CMD_WEBVIEW_RESTART` (`0x00CD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebviewRestartResp {
    pub accepted: bool,
    pub state: WebviewHealthState,
}

#[cfg(test)]
mod shell_drawer_v1_tests {
    use super::*;
    use crate::version::{CapFlags, rpc_kind};

    #[test]
    fn shell_drawer_v1_cap_and_disjoint_opcodes() {
        assert_eq!(CapFlags::SHELL_DRAWER_V1.bits(), 1u64 << 29);
        assert_ne!(
            CapFlags::SHELL_DRAWER_V1.bits(),
            CapFlags::QUOTA_POOL_V1.bits()
        );
        let opcodes = [
            rpc_kind::CMD_WORKSPACE_FILE_LIST,
            rpc_kind::CMD_WORKSPACE_FILE_READ,
            rpc_kind::CMD_WORKTREE_DIFF_SUMMARY,
            rpc_kind::CMD_WORKTREE_DIFF_FILE,
            rpc_kind::CMD_BROWSER_RESIZE,
            rpc_kind::CMD_BROWSER_INPUT,
            rpc_kind::CMD_BROWSER_HISTORY,
            rpc_kind::CMD_BROWSER_CLOSE,
            rpc_kind::CMD_MEDIA_STAT_RANGE,
            rpc_kind::CMD_BG_TASKS_SUMMARY,
            rpc_kind::CMD_WEBVIEW_HEALTH,
            rpc_kind::CMD_WEBVIEW_RESTART,
        ];
        for (idx, op) in opcodes.iter().enumerate() {
            assert_eq!(*op, 0x00C2 + idx as u16);
        }
        assert_eq!(MAX_SHELL_RPC_INLINE_BYTES, 64 * 1024);
        assert_eq!(MAX_INLINE_MEDIA_BYTES, 10 * 1024 * 1024);
    }

    #[test]
    fn shell_drawer_v1_dtos_roundtrip_and_deny_unknown_fields() {
        let tasks = BgTasksSummaryResp {
            active_count: 1,
            failed_count: 0,
            entries: alloc::vec![BgTaskRollupEntry {
                id: String::from("run-1"),
                kind: BgTaskRollupKind::Run,
                label: String::from("build"),
                state: String::from("running"),
                failed: false,
            }],
            truncated: false,
        };
        let encoded = serde_json::to_string(&tasks).unwrap_or_default();
        let decoded: BgTasksSummaryResp = serde_json::from_str(&encoded).unwrap_or_else(|e| {
            panic!("roundtrip decode failed: {e}");
        });
        assert_eq!(decoded, tasks);

        let health = WebviewHealthResp {
            state: WebviewHealthState::Dormant,
            pid: None,
            last_heartbeat_ms: 0,
            crash_trips: 0,
            pss_kib: 0,
            available_in_build: false,
        };
        let h_json = serde_json::to_string(&health).unwrap_or_default();
        let h_dec: WebviewHealthResp = serde_json::from_str(&h_json).unwrap_or_else(|e| {
            panic!("health decode failed: {e}");
        });
        assert_eq!(h_dec, health);

        let extra = r#"{"reset_circuit_breaker":true,"unexpected":1}"#;
        assert!(serde_json::from_str::<WebviewRestartReq>(extra).is_err());

        let media_extra = r#"{"worktree_id":"w1","rel_path":"a.png","extra":true}"#;
        assert!(serde_json::from_str::<MediaStatRangeReq>(media_extra).is_err());
    }
}

// ============================================================================
// OpenCode sync RPCs (`0x00CE..=0x00CF`, gated by `CapFlags::OPENCODE_SYNC_V1`)
// ============================================================================

/// Request payload for `CMD_EVENTS_SUBSCRIBE` (`0x00CE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsSubscribeReq {
    pub last_seq: u64,
    #[serde(default)]
    pub topics: Vec<String>,
}

/// One event frame streamed from `srxd` to `srx-relay` (`0x00CE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonEventFrame {
    pub seq: u64,
    pub topic: String,
    pub payload_json: String,
}

/// Request payload for `CMD_DEVICE_APPROVAL_CHECK` (`0x00CF`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceApprovalCheckReq {
    pub device_id: [u8; 16],
    pub request_id: [u8; 16],
    pub nonce: [u8; 32],
    pub sig_der: Vec<u8>,
}

/// Response payload for `CMD_DEVICE_APPROVAL_CHECK` (`0x00CF`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceApprovalCheckResp {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Provenance classification for a Cedar-gated inline edit request (`0x00D5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InlineEditProvenanceKind {
    HumanApproved,
    DeterministicLsp,
    AgentProposed,
}

impl InlineEditProvenanceKind {
    /// Returns the canonical snake-case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HumanApproved => "human_approved",
            Self::DeterministicLsp => "deterministic_lsp",
            Self::AgentProposed => "agent_proposed",
        }
    }
}

/// Request payload for `CMD_INLINE_EDIT_START` (`0x00D5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineEditStartReq {
    pub file_path: String,
    pub base_rev: u64,
    pub line_start: u32,
    pub line_end: u32,
    pub context_window: String,
    pub context_blake3_hex: String,
    pub prompt: String,
    pub provenance: InlineEditProvenanceKind,
}

/// Response payload for `CMD_INLINE_EDIT_START` (`0x00D5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineEditStartResp {
    pub change_id: String,
    pub accepted: bool,
    pub audit_event_id: String,
    pub redacted_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<String>,
}

/// Request payload for `CMD_INLINE_EDIT_CHUNK` (`0x00D6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineEditChunkReq {
    pub change_id: String,
    pub seq: u32,
    pub chunk: String,
    pub is_final: bool,
}

/// Response payload for `CMD_INLINE_EDIT_CHUNK` (`0x00D6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineEditChunkResp {
    pub change_id: String,
    pub seq: u32,
    pub accepted: bool,
    pub total_bytes: u64,
    pub is_final: bool,
}

/// Request payload for `CMD_INLINE_EDIT_CANCEL` (`0x00D7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineEditCancelReq {
    pub change_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response payload for `CMD_INLINE_EDIT_CANCEL` (`0x00D7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineEditCancelResp {
    pub change_id: String,
    pub canceled: bool,
}

fn default_media_preview_dim() -> u32 {
    512
}

/// Request payload for `CMD_MEDIA_RENDER_PREVIEW` (`0x00D8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaRenderPreviewReq {
    #[serde(default)]
    pub worktree_id: String,
    pub rel_path: String,
    #[serde(default = "default_media_preview_dim")]
    pub max_width: u32,
    #[serde(default = "default_media_preview_dim")]
    pub max_height: u32,
    #[serde(default)]
    pub page_index: usize,
}

/// Response payload for `CMD_MEDIA_RENDER_PREVIEW` (`0x00D8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaRenderPreviewResp {
    pub rel_path: String,
    pub format: String,
    pub width: u32,
    pub height: u32,
    pub png_bytes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub png_base64: Option<String>,
    pub blake3_hex: String,
    pub os_handoff_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_count: Option<u32>,
}

#[cfg(test)]
mod opencode_phase1_tests {
    use super::*;
    use crate::CapFlags;

    #[test]
    fn cap_flags_bits_28_29_30_are_distinct() {
        assert_eq!(CapFlags::QUOTA_POOL_V1.bits(), 1 << 28);
        assert_eq!(CapFlags::SHELL_DRAWER_V1.bits(), 1 << 29);
        assert_eq!(CapFlags::OPENCODE_SYNC_V1.bits(), 1 << 30);
        assert!(!CapFlags::SHELL_DRAWER_V1.intersects(CapFlags::OPENCODE_SYNC_V1));
        assert!(!CapFlags::QUOTA_POOL_V1.intersects(CapFlags::SHELL_DRAWER_V1));
        assert!(!CapFlags::QUOTA_POOL_V1.intersects(CapFlags::OPENCODE_SYNC_V1));
    }

    #[test]
    fn rollback_safe_dtos_omit_none_fields() {
        let sess = ChatSessionRecord {
            session_id: String::from("s1"),
            parent_session_id: None,
            repo_id: String::from("r1"),
            title: String::from("t"),
            agent_mode: String::from("Build"),
            autonomy_mode: String::from("PairXp"),
            sandbox_tier: String::from("Tier2OsSandbox"),
            egress_tier: String::from("AirgapLocal"),
            tainted: false,
            archived: false,
            created_ns: 1,
            updated_ns: 2,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        };
        let sess_json = serde_json::to_string(&sess).unwrap_or_default();
        assert!(!sess_json.contains("worktree_id"));
        assert!(!sess_json.contains("terminal_session_id"));
        assert!(!sess_json.contains("browser_profile_id"));

        let legacy_create =
            r#"{"repo_id":null,"title":"t","agent_mode":"Build","parent_session_id":null}"#;
        let dec_create: ChatSessionCreateReq =
            serde_json::from_str(legacy_create).unwrap_or_default();
        assert_eq!(dec_create.worktree_id, None);
        assert!(
            !serde_json::to_string(&dec_create)
                .unwrap_or_default()
                .contains("worktree_id")
        );
        let bound_create = ChatSessionCreateReq {
            worktree_id: Some(String::from("wt-1")),
            ..dec_create
        };
        let bound_json = serde_json::to_string(&bound_create).unwrap_or_default();
        let bound_back: ChatSessionCreateReq =
            serde_json::from_str(&bound_json).unwrap_or_default();
        assert_eq!(bound_back.worktree_id.as_deref(), Some("wt-1"));

        let rev = ChatRevertReq {
            session_id: String::from("s1"),
            phase: RevertPhaseDto::Stage,
            target_node_id: None,
            expected_worktree_digest: None,
        };
        assert!(
            !serde_json::to_string(&rev)
                .unwrap_or_default()
                .contains("expected_worktree_digest")
        );

        let list = DiffCommentListReq {
            file_path: Some(String::from("src/lib.rs")),
            session_id: None,
            worktree_id: None,
        };
        let list_json = serde_json::to_string(&list).unwrap_or_default();
        assert!(!list_json.contains("session_id"));
        assert!(!list_json.contains("worktree_id"));

        let add = DiffCommentAddReq {
            worktree_id: None,
            file_path: String::from("src/lib.rs"),
            content_hash: String::from("abc"),
            line_start: 1,
            line_end: 2,
            author: String::from("dev"),
            body: String::from("note"),
            session_id: None,
        };
        assert!(
            !serde_json::to_string(&add)
                .unwrap_or_default()
                .contains("session_id")
        );

        let send_req = DiffCommentSendReq {
            annotation_id: String::from("01900000-0000-7000-8000-000000000001"),
            session_id: String::from("01900000-0000-7000-8000-000000000002"),
            delivery_mode: InboxDeliveryMode::Steer,
        };
        let send_json = serde_json::to_string(&send_req).unwrap_or_default();
        let send_back: DiffCommentSendReq =
            serde_json::from_str(&send_json).unwrap_or_else(|e| panic!("send req decode: {e}"));
        assert_eq!(send_back, send_req);

        let send_resp = DiffCommentSendResp {
            annotation_id: send_req.annotation_id.clone(),
            session_id: send_req.session_id.clone(),
            inbox_id: 7,
            anchor_status: String::from("relocated"),
            line_start: 9,
            line_end: 10,
            original_line_start: 4,
            original_line_end: 5,
            line_blake3_prefix_hex: String::from("0123456789abcdef"),
            delivered_payload: String::from("[Diff Review Annotation]"),
        };
        let resp_json = serde_json::to_string(&send_resp).unwrap_or_default();
        let resp_back: DiffCommentSendResp =
            serde_json::from_str(&resp_json).unwrap_or_else(|e| panic!("send resp decode: {e}"));
        assert_eq!(resp_back, send_resp);
    }

    #[test]
    fn phase1_opcodes_and_dtos_roundtrip() {
        assert_eq!(CMD_EVENTS_SUBSCRIBE, 0x00CE);
        assert_eq!(CMD_DEVICE_APPROVAL_CHECK, 0x00CF);
        assert_eq!(MAX_CLIENT_INLINE_PAGE_BYTES, 48 * 1024);

        let sub = EventsSubscribeReq {
            last_seq: 10,
            topics: alloc::vec![String::from("approval"), String::from("chat.node")],
        };
        let sub_json = serde_json::to_string(&sub).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<EventsSubscribeReq>(&sub_json).ok(),
            Some(sub)
        );

        let ev = DaemonEventFrame {
            seq: 42,
            topic: String::from("approval"),
            payload_json: String::from("{}"),
        };
        let ev_json = serde_json::to_string(&ev).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<DaemonEventFrame>(&ev_json).ok(),
            Some(ev)
        );

        let chk = DeviceApprovalCheckReq {
            device_id: [1u8; 16],
            request_id: [2u8; 16],
            nonce: [3u8; 32],
            sig_der: alloc::vec![0x30, 0x06],
        };
        let chk_json = serde_json::to_string(&chk).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<DeviceApprovalCheckReq>(&chk_json).ok(),
            Some(chk)
        );

        let resp = DeviceApprovalCheckResp {
            accepted: true,
            reason: None,
        };
        let resp_json = serde_json::to_string(&resp).unwrap_or_default();
        assert!(!resp_json.contains("reason"));
        assert_eq!(
            serde_json::from_str::<DeviceApprovalCheckResp>(&resp_json).ok(),
            Some(resp)
        );
    }

    #[test]
    fn pending_approval_record_binding_fields_round_trip_and_stay_backcompat() {
        let legacy_json = r#"{"id":"ap-1","session_id":"s-1","title":"Test","scope":"exec","status":"pending","created_ns":1,"decided_ns":null}"#;
        let legacy: PendingApprovalRecord = serde_json::from_str(legacy_json)
            .unwrap_or_else(|e| panic!("legacy deserialize failed: {e}"));
        assert_eq!(legacy.thread_id, None);
        assert_eq!(legacy.action_digest, None);
        assert_eq!(legacy.action_risk, None);
        let re_legacy = serde_json::to_string(&legacy).unwrap_or_default();
        assert!(!re_legacy.contains("thread_id"));
        assert!(!re_legacy.contains("action_digest"));
        assert!(!re_legacy.contains("action_risk"));

        let bound = PendingApprovalRecord {
            id: "ap-2".into(),
            session_id: Some("s-2".into()),
            title: "Force push".into(),
            scope: "git:force_push".into(),
            status: "pending".into(),
            created_ns: 10,
            decided_ns: None,
            thread_id: Some("thr-9".into()),
            action_digest: Some("0123456789abcdef".into()),
            action_risk: Some("Non-Reversible".into()),
            payload_blake3: None,
            assurance_ext: None,
        };
        let bound_json = serde_json::to_string(&bound).unwrap_or_default();
        assert!(bound_json.contains("thread_id"));
        assert!(bound_json.contains("action_digest"));
        assert!(bound_json.contains("action_risk"));
        assert_eq!(
            serde_json::from_str::<PendingApprovalRecord>(&bound_json).ok(),
            Some(bound)
        );
    }

    #[test]
    fn approval_payload_blake3_and_inline_pill_summary_roundtrip() {
        let d1 = compute_approval_payload_blake3(
            Some("s-1"),
            Some("t-1"),
            "git:force_push",
            "Force push main",
            Some("abcd"),
        );
        let d2 = compute_approval_payload_blake3(
            Some("s-1"),
            Some("t-1"),
            "git:force_push",
            "Force push main",
            Some("abcd"),
        );
        let d3 = compute_approval_payload_blake3(
            Some("s-1"),
            Some("t-1"),
            "git:status",
            "Force push main",
            Some("abcd"),
        );
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);

        let legacy_req = r#"{"approval_id":"ap-1","allow":true,"actor":"op","note":null}"#;
        let parsed_legacy: ApprovalDecideReq =
            serde_json::from_str(legacy_req).unwrap_or_else(|e| panic!("legacy req failed: {e}"));
        assert_eq!(parsed_legacy.payload_blake3, None);

        let bound_req = ApprovalDecideReq {
            approval_id: "ap-1".into(),
            allow: true,
            actor: "op".into(),
            note: Some("ok".into()),
            payload_blake3: Some(d1),
        };
        let json = serde_json::to_string(&bound_req).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<ApprovalDecideReq>(&json).ok(),
            Some(bound_req)
        );
        assert!(
            serde_json::from_str::<ApprovalDecideReq>(
                r#"{"approval_id":"ap-1","allow":true,"actor":"op","note":null,"extra":1}"#
            )
            .is_err()
        );

        let pill = InlinePillSummary {
            cas_blake3_hex: "00".repeat(32),
            summary_utf8: "hello".into(),
            total_bytes: 5,
            truncated: false,
        };
        let pill_json = serde_json::to_string(&pill).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<InlinePillSummary>(&pill_json).ok(),
            Some(pill)
        );
    }

    #[test]
    fn inline_edit_opcodes_caps_and_dtos_round_trip() {
        assert_eq!(CMD_INLINE_EDIT_START, 0x00D5);
        assert_eq!(CMD_INLINE_EDIT_CHUNK, 0x00D6);
        assert_eq!(CMD_INLINE_EDIT_CANCEL, 0x00D7);
        assert_eq!(crate::CapFlags::INLINE_EDIT_V1.bits(), 1 << 34);
        assert_eq!(MAX_INLINE_EDIT_CONTEXT_BYTES, 64 * 1024);
        assert_eq!(MAX_INLINE_EDIT_PROMPT_BYTES, 4 * 1024);
        assert_eq!(MAX_INLINE_EDIT_CHUNK_BYTES, 16 * 1024);

        let start_req = InlineEditStartReq {
            file_path: String::from("src/lib.rs"),
            base_rev: 7,
            line_start: 10,
            line_end: 18,
            context_window: String::from("pub fn demo() {}\n"),
            context_blake3_hex: "0".repeat(64),
            prompt: String::from("add docstring"),
            provenance: InlineEditProvenanceKind::HumanApproved,
        };
        let start_json = serde_json::to_string(&start_req).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<InlineEditStartReq>(&start_json).ok(),
            Some(start_req)
        );
        assert!(serde_json::from_str::<InlineEditStartReq>(r#"{"unknown":1}"#).is_err());

        let start_resp = InlineEditStartResp {
            change_id: String::from("0190-test"),
            accepted: true,
            audit_event_id: String::from("0190-audit"),
            redacted_count: 1,
            deny_reason: None,
        };
        let resp_json = serde_json::to_string(&start_resp).unwrap_or_default();
        assert!(!resp_json.contains("deny_reason"));
        assert_eq!(
            serde_json::from_str::<InlineEditStartResp>(&resp_json).ok(),
            Some(start_resp)
        );

        let chunk_req = InlineEditChunkReq {
            change_id: String::from("0190-test"),
            seq: 1,
            chunk: String::from("/// Demo.\n"),
            is_final: true,
        };
        let chunk_json = serde_json::to_string(&chunk_req).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<InlineEditChunkReq>(&chunk_json).ok(),
            Some(chunk_req)
        );

        let chunk_resp = InlineEditChunkResp {
            change_id: String::from("0190-test"),
            seq: 1,
            accepted: true,
            total_bytes: 10,
            is_final: true,
        };
        let chunk_resp_json = serde_json::to_string(&chunk_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<InlineEditChunkResp>(&chunk_resp_json).ok(),
            Some(chunk_resp)
        );

        let cancel_req = InlineEditCancelReq {
            change_id: String::from("0190-test"),
            reason: None,
        };
        let cancel_json = serde_json::to_string(&cancel_req).unwrap_or_default();
        assert!(!cancel_json.contains("reason"));
        assert_eq!(
            serde_json::from_str::<InlineEditCancelReq>(&cancel_json).ok(),
            Some(cancel_req)
        );

        let cancel_resp = InlineEditCancelResp {
            change_id: String::from("0190-test"),
            canceled: true,
        };
        let cancel_resp_json = serde_json::to_string(&cancel_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<InlineEditCancelResp>(&cancel_resp_json).ok(),
            Some(cancel_resp)
        );
    }
}

// ============================================================================
// Live collaboration worker RPCs (`0x00D0..=0x00D4`, gated by `CapFlags::COLLAB_LIVE_V1`)
// ============================================================================

/// Request payload for `CMD_COLLAB_JOIN` (`0x00D0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabJoinReq {
    pub thread_id: String,
    pub relay_url: Option<String>,
    pub egress: crate::EgressTier,
    pub plane: crate::SocketPlane,
    pub proto_version: crate::ProtoVersion,
}

/// Response payload for `CMD_COLLAB_JOIN` (`0x00D0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabJoinResp {
    pub joined: bool,
    pub room_id: String,
    pub peer_count: u32,
}

/// Request payload for `CMD_COLLAB_LEAVE` (`0x00D1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabLeaveReq {
    pub room_id: String,
}

/// Response payload for `CMD_COLLAB_LEAVE` (`0x00D1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabLeaveResp {
    pub left: bool,
    pub idle_reap_started: bool,
}

/// Request payload for `CMD_COLLAB_FOLLOW` (`0x00D2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabFollowReq {
    pub target_node_id: Option<[u8; 32]>,
}

/// Response payload for `CMD_COLLAB_FOLLOW` (`0x00D2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabFollowResp {
    pub following_node_id: Option<[u8; 32]>,
}

/// Request payload for `CMD_COLLAB_VOICE_STATE` (`0x00D3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabVoiceStateReq {
    pub room_id: String,
    pub muted: bool,
    pub deafened: bool,
}

/// Response payload for `CMD_COLLAB_VOICE_STATE` (`0x00D3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabVoiceStateResp {
    pub muted: bool,
    pub deafened: bool,
}

/// One bounded remote peer cursor entry carried by `CMD_COLLAB_PEER_CURSORS` (`0x00D4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabPeerCursorDto {
    pub node_id: [u8; 32],
    pub device_label: String,
    pub doc_id: String,
    pub line: u32,
    pub col: u32,
    pub updated_lamport: u64,
}

/// Request payload for `CMD_COLLAB_PEER_CURSORS` (`0x00D4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabPeerCursorsReq {
    pub room_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_id: Option<String>,
}

/// Response payload for `CMD_COLLAB_PEER_CURSORS` (`0x00D4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabPeerCursorsResp {
    pub cursors: Vec<CollabPeerCursorDto>,
}

/// Worker-plane request payload for `CMD_COLLAB_WORKER_PEER_FOLLOW` (`0x0A1C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabWorkerPeerFollowReq {
    pub follower_node_id: [u8; 32],
    pub target_node_id: Option<[u8; 32]>,
}

/// Worker-plane acknowledgement returned by `srx-collab-worker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabWorkerAck {
    pub ok: bool,
}

/// Worker-plane error payload for `CMD_COLLAB_WORKER_ERROR` (`0x0A1D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabWorkerError {
    pub message: String,
}

/// Worker-plane response for `CMD_COLLAB_WORKER_P2P_INFO` (`0x0A1E`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabWorkerP2pInfoResp {
    pub p2p_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_addr_json: Option<String>,
    pub connected_peers: u32,
}

/// Worker-plane request for `CMD_COLLAB_WORKER_ADD_PEER` (`0x0A1F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabWorkerAddPeerReq {
    pub endpoint_addr_json: String,
    pub device_label: String,
}

/// Client-plane request for `CMD_COLLAB_P2P_INFO` (`0x00F1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabP2pInfoReq {
    pub room_id: String,
}

/// Client-plane response for `CMD_COLLAB_P2P_INFO` (`0x00F1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabP2pInfoResp {
    pub active: bool,
    pub node_id_hex: String,
    pub endpoint_addr_json: String,
    pub connected_peers: u32,
}

/// Client-plane request for `CMD_COLLAB_ADD_PEER` (`0x00F2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabAddPeerReq {
    pub room_id: String,
    pub peer_addr_json: String,
}

/// Client-plane response for `CMD_COLLAB_ADD_PEER` (`0x00F2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollabAddPeerResp {
    pub accepted: bool,
    pub connected_peers: u32,
}

#[cfg(test)]
mod collab_live_v1_tests {
    use super::*;
    use crate::version::{CapFlags, rpc_kind};

    #[test]
    fn collab_live_v1_cap_and_disjoint_opcodes() {
        assert_eq!(CapFlags::COLLAB_LIVE_V1.bits(), 1u64 << 31);
        assert!(!CapFlags::COLLAB_LIVE_V1.intersects(CapFlags::OPENCODE_SYNC_V1));
        assert!(!CapFlags::COLLAB_LIVE_V1.intersects(CapFlags::SHELL_DRAWER_V1));
        let opcodes = [
            rpc_kind::CMD_COLLAB_JOIN,
            rpc_kind::CMD_COLLAB_LEAVE,
            rpc_kind::CMD_COLLAB_FOLLOW,
            rpc_kind::CMD_COLLAB_VOICE_STATE,
            rpc_kind::CMD_COLLAB_PEER_CURSORS,
        ];
        for (idx, op) in opcodes.iter().enumerate() {
            assert_eq!(*op, 0x00D0 + idx as u16);
        }
        let worker_opcodes = [
            rpc_kind::CMD_COLLAB_WORKER_CURSOR_UPSERT,
            rpc_kind::CMD_COLLAB_WORKER_PEER_FOLLOW,
            rpc_kind::CMD_COLLAB_WORKER_ERROR,
            rpc_kind::CMD_COLLAB_WORKER_P2P_INFO,
            rpc_kind::CMD_COLLAB_WORKER_ADD_PEER,
        ];
        for (idx, op) in worker_opcodes.iter().enumerate() {
            assert_eq!(*op, 0x0A1B + idx as u16);
        }
        assert_eq!(rpc_kind::CMD_COLLAB_P2P_INFO, 0x00F1);
        assert_eq!(rpc_kind::CMD_COLLAB_ADD_PEER, 0x00F2);

        let info_req = CollabP2pInfoReq {
            room_id: String::from("room-1"),
        };
        let encoded = serde_json::to_string(&info_req).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabP2pInfoReq>(&encoded).ok(),
            Some(info_req)
        );
        assert!(
            serde_json::from_str::<CollabP2pInfoReq>(r#"{"room_id":"room-1","extra":1}"#).is_err()
        );
        let info_resp = CollabP2pInfoResp {
            active: true,
            node_id_hex: String::from("abcd"),
            endpoint_addr_json: String::from(r#"{"id":"abcd"}"#),
            connected_peers: 2,
        };
        let encoded = serde_json::to_string(&info_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabP2pInfoResp>(&encoded).ok(),
            Some(info_resp)
        );
        let add_req = CollabAddPeerReq {
            room_id: String::from("room-1"),
            peer_addr_json: String::from(r#"{"id":"ef01"}"#),
        };
        let encoded = serde_json::to_string(&add_req).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabAddPeerReq>(&encoded).ok(),
            Some(add_req)
        );
        assert!(
            serde_json::from_str::<CollabAddPeerReq>(
                r#"{"room_id":"r","peer_addr_json":"{}","extra":1}"#
            )
            .is_err()
        );
        let add_resp = CollabAddPeerResp {
            accepted: true,
            connected_peers: 1,
        };
        let encoded = serde_json::to_string(&add_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabAddPeerResp>(&encoded).ok(),
            Some(add_resp)
        );
    }

    #[test]
    fn collab_live_v1_dtos_roundtrip_and_deny_unknown_fields() {
        let join = CollabJoinReq {
            thread_id: String::from("thread-42"),
            relay_url: Some(String::from("https://relay.example.org/p2p")),
            egress: crate::EgressTier::InternetRelay,
            plane: crate::SocketPlane::Client,
            proto_version: crate::ProtoVersion::CURRENT,
        };
        let encoded = serde_json::to_string(&join).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabJoinReq>(&encoded).ok(),
            Some(join)
        );
        let bad = r#"{"thread_id":"t","relay_url":null,"egress":0,"plane":1,"proto_version":{"major":1,"minor":0},"extra":true}"#;
        assert!(serde_json::from_str::<CollabJoinReq>(bad).is_err());

        let leave = CollabLeaveResp {
            left: true,
            idle_reap_started: true,
        };
        let encoded = serde_json::to_string(&leave).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabLeaveResp>(&encoded).ok(),
            Some(leave)
        );

        let follow = CollabFollowReq {
            target_node_id: Some([7u8; 32]),
        };
        let encoded = serde_json::to_string(&follow).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabFollowReq>(&encoded).ok(),
            Some(follow)
        );

        let voice = CollabVoiceStateResp {
            muted: true,
            deafened: false,
        };
        let encoded = serde_json::to_string(&voice).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabVoiceStateResp>(&encoded).ok(),
            Some(voice)
        );

        let req = CollabPeerCursorsReq {
            room_id: String::from("room-1"),
            doc_id: None,
        };
        let encoded = serde_json::to_string(&req).unwrap_or_default();
        assert!(!encoded.contains("doc_id"));
        assert_eq!(
            serde_json::from_str::<CollabPeerCursorsReq>(&encoded).ok(),
            Some(req)
        );

        let resp = CollabPeerCursorsResp {
            cursors: alloc::vec![CollabPeerCursorDto {
                node_id: [3u8; 32],
                device_label: String::from("alice"),
                doc_id: String::from("src/lib.rs"),
                line: 12,
                col: 4,
                updated_lamport: 99,
            }],
        };
        let encoded = serde_json::to_string(&resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabPeerCursorsResp>(&encoded).ok(),
            Some(resp)
        );

        let pf = CollabWorkerPeerFollowReq {
            follower_node_id: [4u8; 32],
            target_node_id: Some([5u8; 32]),
        };
        let encoded = serde_json::to_string(&pf).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabWorkerPeerFollowReq>(&encoded).ok(),
            Some(pf)
        );
        let bad_pf = r#"{"follower_node_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"target_node_id":null,"extra":1}"#;
        assert!(serde_json::from_str::<CollabWorkerPeerFollowReq>(bad_pf).is_err());

        let ack = CollabWorkerAck { ok: true };
        let encoded = serde_json::to_string(&ack).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabWorkerAck>(&encoded).ok(),
            Some(ack)
        );
        assert!(serde_json::from_str::<CollabWorkerAck>(r#"{"ok":true,"extra":1}"#).is_err());

        let werr = CollabWorkerError {
            message: String::from("cycle detected"),
        };
        let encoded = serde_json::to_string(&werr).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabWorkerError>(&encoded).ok(),
            Some(werr)
        );
        assert!(serde_json::from_str::<CollabWorkerError>(r#"{"message":"x","extra":1}"#).is_err());

        let p2p_info = CollabWorkerP2pInfoResp {
            p2p_active: true,
            endpoint_addr_json: Some(String::from("{}")),
            connected_peers: 2,
        };
        let encoded = serde_json::to_string(&p2p_info).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabWorkerP2pInfoResp>(&encoded).ok(),
            Some(p2p_info)
        );
        assert!(
            serde_json::from_str::<CollabWorkerP2pInfoResp>(
                r#"{"p2p_active":false,"connected_peers":0,"extra":1}"#
            )
            .is_err()
        );

        let add_peer = CollabWorkerAddPeerReq {
            endpoint_addr_json: String::from("{}"),
            device_label: String::from("bob"),
        };
        let encoded = serde_json::to_string(&add_peer).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<CollabWorkerAddPeerReq>(&encoded).ok(),
            Some(add_peer)
        );
        assert!(
            serde_json::from_str::<CollabWorkerAddPeerReq>(
                r#"{"endpoint_addr_json":"{}","device_label":"bob","extra":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn outliner_graph_opcodes_and_dtos_round_trip_and_deny_unknown_fields() {
        assert_eq!(
            crate::version::CapFlags::OUTLINER_GRAPH_V1.bits(),
            1u64 << 32
        );
        assert_eq!(WORKER_ID_INDEX_BYTES[15], 0x08);
        assert_eq!(crate::rpc_kind::CMD_GRAPH_STATUS, CMD_GRAPH_STATUS);
        assert_eq!(
            crate::rpc_kind::CMD_GRAPH_REINDEX_PATH,
            CMD_GRAPH_REINDEX_PATH
        );
        assert_eq!(crate::rpc_kind::CMD_GRAPH_PAGE_LIST, CMD_GRAPH_PAGE_LIST);
        assert_eq!(crate::rpc_kind::CMD_GRAPH_BACKLINKS, CMD_GRAPH_BACKLINKS);
        assert_eq!(
            crate::rpc_kind::CMD_GRAPH_RESOLVE_REF,
            CMD_GRAPH_RESOLVE_REF
        );
        assert_eq!(crate::rpc_kind::CMD_GRAPH_QUERY, CMD_GRAPH_QUERY);
        assert_eq!(crate::rpc_kind::CMD_GRAPH_NEIGHBORS, CMD_GRAPH_NEIGHBORS);
        assert_eq!(
            crate::rpc_kind::CMD_OUTLINER_PATCH_FILE,
            CMD_OUTLINER_PATCH_FILE
        );

        let status = GraphStatusResp {
            vault_id: [1u8; 32],
            graph_rev: 7,
            page_count: 12,
            block_count: 84,
            bullet_page_count: 10,
            prose_page_count: 2,
            worker_active: true,
            fresh: true,
        };
        let status_json = serde_json::to_string(&status).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<GraphStatusResp>(&status_json).ok(),
            Some(status)
        );
        assert!(
            serde_json::from_str::<GraphStatusReq>(r#"{"vault_root":"/v","extra":1}"#).is_err()
        );

        let query = GraphQueryResp {
            graph_rev: 7,
            rows: alloc::vec![GraphQueryRow {
                slug: String::from("daily"),
                rel_path: String::from("journals/2026_12_26.md"),
                ord: 0,
                body_redacted: String::from("TODO ship outliner"),
                task_state: Some(String::from("TODO")),
                priority: Some(1),
                due_ns: None,
                trust_rank: TrustRank::OperatorSigned,
            }],
            next_cursor: None,
            has_more: false,
            cas_overflow_digest: None,
            diagnostic: None,
        };
        let query_json = serde_json::to_string(&query).unwrap_or_default();
        assert!(!query_json.contains("cas_overflow_digest"));
        assert_eq!(
            serde_json::from_str::<GraphQueryResp>(&query_json).ok(),
            Some(query)
        );

        let patch = OutlinerPatchFileReq {
            vault_root: String::from("/vault"),
            rel_path: String::from("journals/2026_12_26.md"),
            expected_blake3: [9u8; 32],
            edits: alloc::vec![OutlinerPatchOp {
                start_byte: 0,
                end_byte: 4,
                replacement: String::from("DONE"),
            }],
        };
        let patch_json = serde_json::to_string(&patch).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<OutlinerPatchFileReq>(&patch_json).ok(),
            Some(patch)
        );

        assert_eq!(
            crate::rpc_kind::CMD_OUTLINER_RENAME_PAGE,
            CMD_OUTLINER_RENAME_PAGE
        );
        let rename = OutlinerRenamePageReq {
            vault_root: String::from("/vault"),
            old_rel_path: String::from("pages/old.md"),
            new_rel_path: String::from("pages/new.md"),
            old_title: String::from("Old"),
            new_title: String::from("New"),
            expected_blake3: [7u8; 32],
        };
        let rename_json = serde_json::to_string(&rename).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<OutlinerRenamePageReq>(&rename_json).ok(),
            Some(rename)
        );
        let rename_resp = OutlinerRenamePageResp {
            new_rel_path: String::from("pages/new.md"),
            new_blake3: [8u8; 32],
            updated_files: 2,
            conflict: false,
            diagnostic: None,
        };
        let rename_resp_json = serde_json::to_string(&rename_resp).unwrap_or_default();
        assert!(!rename_resp_json.contains("diagnostic"));
        assert_eq!(
            serde_json::from_str::<OutlinerRenamePageResp>(&rename_resp_json).ok(),
            Some(rename_resp)
        );

        assert_eq!(
            crate::rpc_kind::CMD_OUTLINER_DELETE_PAGE,
            CMD_OUTLINER_DELETE_PAGE
        );
        let delete = OutlinerDeletePageReq {
            vault_root: String::from("/vault"),
            rel_path: String::from("pages/old.md"),
            expected_blake3: [9u8; 32],
            confirm_title: String::from("Old"),
        };
        let delete_json = serde_json::to_string(&delete).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<OutlinerDeletePageReq>(&delete_json).ok(),
            Some(delete)
        );
        let delete_resp = OutlinerDeletePageResp {
            rel_path: String::from("pages/old.md"),
            deleted: true,
            broken_backlink_count: 1,
            conflict: false,
            diagnostic: None,
        };
        let delete_resp_json = serde_json::to_string(&delete_resp).unwrap_or_default();
        assert!(!delete_resp_json.contains("diagnostic"));
        assert_eq!(
            serde_json::from_str::<OutlinerDeletePageResp>(&delete_resp_json).ok(),
            Some(delete_resp)
        );
    }

    #[test]
    fn worker_start_req_orca_fields_are_backward_compatible_and_strict() {
        let legacy = r#"{"run_id":"r1","task_id":"t1","worktree_id":null,"agent":"claude","command":[],"parent_depth":0}"#;
        let parsed: WorkerStartReq =
            serde_json::from_str(legacy).unwrap_or_else(|e| panic!("legacy WorkerStartReq: {e}"));
        assert_eq!(parsed.target_server, None);
        assert_eq!(parsed.inject_prompt, None);

        let full = WorkerStartReq {
            run_id: String::from("r1"),
            task_id: String::from("t1"),
            worktree_id: Some(String::from("wt1")),
            agent: String::from("codex"),
            command: alloc::vec![],
            parent_depth: 1,
            target_server: Some(String::from("local")),
            inject_prompt: Some(String::from("run tests")),
        };
        let encoded = serde_json::to_string(&full).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<WorkerStartReq>(&encoded).ok(),
            Some(full)
        );
        assert!(
            serde_json::from_str::<WorkerStartReq>(
                r#"{"run_id":"r1","task_id":"t1","worktree_id":null,"agent":"claude","command":[],"parent_depth":0,"extra":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn outliner_v4_ext_cap_opcodes_and_datalog_dto_roundtrip() {
        assert_eq!(crate::version::CapFlags::OUTLINER_V4_EXT.bits(), 1u64 << 36);
        assert_eq!(
            crate::rpc_kind::CMD_GRAPH_DATALOG_QUERY,
            CMD_GRAPH_DATALOG_QUERY
        );
        assert_eq!(crate::rpc_kind::CMD_SRS_DUE_LIST, CMD_SRS_DUE_LIST);
        assert_eq!(
            crate::rpc_kind::CMD_SRS_RECORD_REVIEW,
            CMD_SRS_RECORD_REVIEW
        );
        assert_eq!(
            crate::rpc_kind::CMD_GRAPH_FORCE_LAYOUT,
            CMD_GRAPH_FORCE_LAYOUT
        );
        assert_eq!(crate::rpc_kind::CMD_WHITEBOARD_LOAD, CMD_WHITEBOARD_LOAD);
        assert_eq!(crate::rpc_kind::CMD_WHITEBOARD_PATCH, CMD_WHITEBOARD_PATCH);
        assert_eq!(
            crate::rpc_kind::CMD_PDF_ANNOTATION_LIST,
            CMD_PDF_ANNOTATION_LIST
        );
        assert_eq!(
            crate::rpc_kind::CMD_PDF_ANNOTATION_UPSERT,
            CMD_PDF_ANNOTATION_UPSERT
        );

        let req = GraphDatalogQueryReq {
            vault_root: String::from("/vault"),
            query_expr: String::from(
                "#+BEGIN_QUERY {:query [:find ?b :where [?b :block/marker \"TODO\"]]} #+END_QUERY",
            ),
            preset: Some(DatalogResultPreset::Compact),
            limit: 50,
            cursor: None,
        };
        let req_json = serde_json::to_string(&req).unwrap_or_default();
        assert!(!req_json.contains("cursor"));
        assert_eq!(
            serde_json::from_str::<GraphDatalogQueryReq>(&req_json).ok(),
            Some(req)
        );
        assert!(
            serde_json::from_str::<GraphDatalogQueryReq>(
                r#"{"vault_root":"/v","query_expr":"q","limit":10,"extra":true}"#
            )
            .is_err()
        );

        let resp = GraphDatalogQueryResp {
            graph_rev: 9,
            preset: DatalogResultPreset::Count,
            strata_used: 2,
            joins_used: 3,
            recursive_depth: 4,
            rows: alloc::vec::Vec::new(),
            total_count: 12,
            next_cursor: None,
            has_more: false,
            cas_overflow_digest: None,
            diagnostic: None,
        };
        let resp_json = serde_json::to_string(&resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<GraphDatalogQueryResp>(&resp_json).ok(),
            Some(resp)
        );
    }

    #[test]
    fn srs_and_force_layout_dtos_roundtrip_and_deny_unknown_fields() {
        let card = SrsCardEntry {
            block_id: 42,
            slug: String::from("rust"),
            rel_path: String::from("pages/rust.md"),
            ord: 1,
            prompt_redacted: String::from("What is ownership? #card"),
            answer_redacted: String::new(),
            ease_bp: 2500,
            interval_days: 1,
            repetitions: 1,
            lapses: 0,
            due_epoch_s: 1_700_000_000,
            last_rating: Some(SrsRating::Good),
        };
        let due_resp = SrsDueListResp {
            graph_rev: 5,
            due_total: 1,
            cards: alloc::vec![card.clone()],
            next_cursor: None,
            has_more: false,
            cas_overflow_digest: None,
        };
        let due_json = serde_json::to_string(&due_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<SrsDueListResp>(&due_json).ok(),
            Some(due_resp)
        );
        assert!(
            serde_json::from_str::<SrsRecordReviewReq>(
                r#"{"vault_root":"/v","block_id":1,"rating":"good","now_epoch_s":1,"extra":true}"#
            )
            .is_err()
        );

        let rev_resp = SrsRecordReviewResp { graph_rev: 6, card };
        let rev_json = serde_json::to_string(&rev_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<SrsRecordReviewResp>(&rev_json).ok(),
            Some(rev_resp)
        );

        let layout = GraphForceLayoutResp {
            graph_rev: 7,
            iterations_run: 40,
            truncated: false,
            nodes: alloc::vec![GraphLayoutNode {
                slug: String::from("alpha"),
                title: String::from("Alpha"),
                grammar: 0,
                degree: 1,
                x_bp: 2500,
                y_bp: 7500,
            }],
            edges: alloc::vec::Vec::new(),
        };
        let layout_json = serde_json::to_string(&layout).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<GraphForceLayoutResp>(&layout_json).ok(),
            Some(layout)
        );
        assert!(
            serde_json::from_str::<GraphForceLayoutReq>(
                r#"{"vault_root":"/v","max_nodes":10,"max_edges":20,"iterations":5,"extra":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn whiteboard_and_pdf_annotation_dtos_roundtrip_and_deny_unknown_fields() {
        let wb_req = WhiteboardLoadReq {
            vault_root: String::from("/vault"),
            slug: String::from("arch"),
        };
        let wb_json = serde_json::to_string(&wb_req).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<WhiteboardLoadReq>(&wb_json).ok(),
            Some(wb_req)
        );
        assert!(
            serde_json::from_str::<WhiteboardPatchReq>(
                r#"{"vault_root":"/v","slug":"a","expected_blake3":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"yaml_body":"version: 1\n","extra":1}"#
            )
            .is_err()
        );
        let wb_resp = WhiteboardPatchResp {
            rel_path: String::from("whiteboards/arch.srx-board.yaml"),
            new_blake3: [7u8; 32],
            conflict: false,
            secret_blocked: false,
            shape_count: 3,
        };
        let wb_resp_json = serde_json::to_string(&wb_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<WhiteboardPatchResp>(&wb_resp_json).ok(),
            Some(wb_resp)
        );

        let pdf_req = PdfAnnotationListReq {
            vault_root: String::from("/vault"),
            pdf_stem: String::from("paper-2026"),
        };
        let pdf_json = serde_json::to_string(&pdf_req).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<PdfAnnotationListReq>(&pdf_json).ok(),
            Some(pdf_req)
        );
        assert!(
            serde_json::from_str::<PdfAnnotationUpsertReq>(
                r#"{"vault_root":"/v","pdf_stem":"p","expected_blake3":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"yaml_body":"version: 1\n","extra":true}"#
            )
            .is_err()
        );
        let pdf_resp = PdfAnnotationUpsertResp {
            rel_path: String::from("assets/paper-2026.pdf.annot.yaml"),
            new_blake3: [9u8; 32],
            conflict: false,
            secret_blocked: false,
            annotation_count: 2,
        };
        let pdf_resp_json = serde_json::to_string(&pdf_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<PdfAnnotationUpsertResp>(&pdf_resp_json).ok(),
            Some(pdf_resp)
        );
    }

    #[test]
    fn media_render_preview_opcode_and_serde_roundtrip() {
        assert_eq!(CMD_MEDIA_RENDER_PREVIEW, 0x00D8);
        let req: MediaRenderPreviewReq = serde_json::from_str(r#"{"rel_path":"assets/logo.svg"}"#)
            .unwrap_or_else(|e| panic!("deserialize req: {e}"));
        assert_eq!(req.max_width, 512);
        assert_eq!(req.max_height, 512);
        assert_eq!(req.page_index, 0);
        assert!(req.worktree_id.is_empty());
        assert!(
            serde_json::from_str::<MediaRenderPreviewReq>(r#"{"rel_path":"a.svg","unknown":1}"#)
                .is_err()
        );

        let resp = MediaRenderPreviewResp {
            rel_path: alloc::string::String::from("assets/logo.svg"),
            format: alloc::string::String::from("svg"),
            width: 32,
            height: 32,
            png_bytes: 128,
            png_base64: Some(alloc::string::String::from("iVBORw0KGgo=")),
            blake3_hex: "00".repeat(32),
            os_handoff_required: false,
            page_count: None,
        };
        let encoded = serde_json::to_string(&resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<MediaRenderPreviewResp>(&encoded).ok(),
            Some(resp)
        );

        let pdf_resp = MediaRenderPreviewResp {
            rel_path: alloc::string::String::from("docs/spec.pdf"),
            format: alloc::string::String::from("pdf"),
            width: 128,
            height: 128,
            png_bytes: 256,
            png_base64: Some(alloc::string::String::from("iVBORw0KGgo=")),
            blake3_hex: "11".repeat(32),
            os_handoff_required: false,
            page_count: Some(2),
        };
        let pdf_encoded = serde_json::to_string(&pdf_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<MediaRenderPreviewResp>(&pdf_encoded).ok(),
            Some(pdf_resp)
        );
    }
}

/// Stepping action carried by `CMD_DAP_STEP` (`0x0372`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DapStepKind {
    Continue,
    Pause,
    StepOver,
    StepInto,
    StepOut,
    Restart,
    Stop,
}

/// One breakpoint input passed in `DapSetBreakpointsReq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapBreakpointInputDto {
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_message: Option<String>,
}

/// One adapter-acknowledged breakpoint entry returned in `DapSetBreakpointsResp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapBreakpointResultDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub line: u32,
    pub verified: bool,
}

/// One stack frame entry returned in `DapStackTraceResp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapStackFrameDto {
    pub id: u64,
    pub name: String,
    pub source_path: String,
    pub line: u32,
}

/// One variable entry returned in `DapVariablesResp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapVariableDto {
    pub name: String,
    pub value: String,
    pub ty: String,
    pub variables_reference: u64,
}

/// Request payload for `CMD_DAP_START` (`0x0370`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapStartReq {
    pub adapter: String,
    #[serde(default)]
    pub adapter_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default)]
    pub program_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub stop_on_entry: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attach_pid: Option<u32>,
}

/// Response payload for `CMD_DAP_START` (`0x0370`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapStartResp {
    pub session_id: String,
    pub adapter: String,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_thread_id: Option<u32>,
    #[serde(default)]
    pub console_lines: Vec<String>,
}

/// Request payload for `CMD_DAP_SET_BREAKPOINTS` (`0x0371`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapSetBreakpointsReq {
    pub session_id: String,
    pub file_path: String,
    #[serde(default)]
    pub breakpoints: Vec<DapBreakpointInputDto>,
}

/// Response payload for `CMD_DAP_SET_BREAKPOINTS` (`0x0371`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapSetBreakpointsResp {
    pub session_id: String,
    pub file_path: String,
    #[serde(default)]
    pub breakpoints: Vec<DapBreakpointResultDto>,
}

/// Request payload for `CMD_DAP_STEP` (`0x0372`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapStepReq {
    pub session_id: String,
    pub action: DapStepKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u32>,
}

/// Response payload for `CMD_DAP_STEP` (`0x0372`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapStepResp {
    pub session_id: String,
    pub paused: bool,
    pub terminated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_thread_id: Option<u32>,
    #[serde(default)]
    pub console_lines: Vec<String>,
}

/// Request payload for `CMD_DAP_STACK_TRACE` (`0x0373`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapStackTraceReq {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_frame: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub levels: Option<u32>,
}

/// Response payload for `CMD_DAP_STACK_TRACE` (`0x0373`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapStackTraceResp {
    pub session_id: String,
    #[serde(default)]
    pub frames: Vec<DapStackFrameDto>,
}

/// Request payload for `CMD_DAP_VARIABLES` (`0x0374`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapVariablesReq {
    pub session_id: String,
    pub frame_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variables_reference: Option<u64>,
}

/// Response payload for `CMD_DAP_VARIABLES` (`0x0374`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapVariablesResp {
    pub session_id: String,
    #[serde(default)]
    pub variables: Vec<DapVariableDto>,
}

/// Request payload for `CMD_DAP_EVALUATE` (`0x0375`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapEvaluateReq {
    pub session_id: String,
    pub expression: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default)]
    pub approval_granted: bool,
}

/// Response payload for `CMD_DAP_EVALUATE` (`0x0375`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapEvaluateResp {
    pub session_id: String,
    pub result: String,
    pub ty: String,
    pub variables_reference: u64,
}

/// Request payload for `CMD_DAP_STOP` (`0x0376`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapStopReq {
    pub session_id: String,
}

/// Response payload for `CMD_DAP_STOP` (`0x0376`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapStopResp {
    pub session_id: String,
    pub stopped: bool,
}

/// Worker-plane error payload for `CMD_DAP_WORKER_ERROR` (`0x037F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DapWorkerError {
    pub code: String,
    pub message: String,
}

/// UTF-16 position DTO for `CMD_LSP_*` RPCs (`0x0830..=0x083A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspPosDto {
    pub line: u32,
    pub character: u32,
}

/// Half-open UTF-16 range DTO for `CMD_LSP_*` RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspRangeDto {
    pub start: LspPosDto,
    pub end: LspPosDto,
}

/// Target location DTO returned by `CMD_LSP_DEFINITION` (`0x0834`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspLocationDto {
    pub uri: String,
    pub range: LspRangeDto,
}

/// Secret-scrubbed diagnostic DTO returned by `CMD_LSP_DIAGNOSTICS` (`0x0836`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspDiagnosticDto {
    pub range: LspRangeDto,
    pub severity: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub message: String,
}

/// Completion item DTO returned by `CMD_LSP_COMPLETION` (`0x0835`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspCompletionDto {
    pub label: String,
    pub insert_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Code action DTO returned by `CMD_LSP_CODE_ACTIONS` (`0x0837`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspCodeActionDto {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub is_preferred: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edits: Vec<LspFileEditsDto>,
}

/// Document symbol DTO returned by `CMD_LSP_DOC_SYMBOLS` (`0x0838`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspSymbolDto {
    pub name: String,
    pub kind: String,
    pub line: u32,
}

/// Single document replacement edit returned by `CMD_LSP_FORMAT` (`0x0839`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspTextEditDto {
    pub range: LspRangeDto,
    pub new_text: String,
}

/// Request payload for `CMD_LSP_START` (`0x0830`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspStartReq {
    pub language_id: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub workspace_root: String,
}

/// Response payload for `CMD_LSP_START` (`0x0830`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspStartResp {
    pub language_id: String,
    pub hover: bool,
    pub definition: bool,
    pub completion: bool,
    pub formatting: bool,
    pub pull_diagnostics: bool,
}

/// Request payload for `CMD_LSP_DID_OPEN` (`0x0831`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspDidOpenReq {
    pub language_id: String,
    pub uri: String,
    pub version: i32,
    pub text: String,
}

/// Request payload for `CMD_LSP_DID_CHANGE` (`0x0832`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspDidChangeReq {
    pub language_id: String,
    pub uri: String,
    pub version: i32,
    pub text: String,
}

/// Acknowledgement payload returned by `CMD_LSP_DID_OPEN`, `CMD_LSP_DID_CHANGE`, and `CMD_LSP_STOP`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspAckResp {
    pub ok: bool,
}

/// Request payload for `CMD_LSP_HOVER` (`0x0833`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspHoverReq {
    pub language_id: String,
    pub uri: String,
    pub pos: LspPosDto,
}

/// Response payload for `CMD_LSP_HOVER` (`0x0833`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspHoverResp {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contents_markdown: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<LspRangeDto>,
}

/// Request payload for `CMD_LSP_DEFINITION` (`0x0834`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspDefinitionReq {
    pub language_id: String,
    pub uri: String,
    pub pos: LspPosDto,
}

/// Response payload for `CMD_LSP_DEFINITION` (`0x0834`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspDefinitionResp {
    #[serde(default)]
    pub locations: Vec<LspLocationDto>,
}

/// Request payload for `CMD_LSP_COMPLETION` (`0x0835`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspCompletionReq {
    pub language_id: String,
    pub uri: String,
    pub pos: LspPosDto,
}

/// Response payload for `CMD_LSP_COMPLETION` (`0x0835`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspCompletionResp {
    #[serde(default)]
    pub items: Vec<LspCompletionDto>,
}

/// Request payload for `CMD_LSP_DIAGNOSTICS` (`0x0836`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspDiagnosticsReq {
    pub language_id: String,
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_result_id: Option<String>,
}

/// Response payload for `CMD_LSP_DIAGNOSTICS` (`0x0836`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspDiagnosticsResp {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_id: Option<String>,
    #[serde(default)]
    pub diagnostics: Vec<LspDiagnosticDto>,
}

/// Request payload for `CMD_LSP_CODE_ACTIONS` (`0x0837`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspCodeActionsReq {
    pub language_id: String,
    pub uri: String,
    pub range: LspRangeDto,
}

/// Response payload for `CMD_LSP_CODE_ACTIONS` (`0x0837`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspCodeActionsResp {
    #[serde(default)]
    pub actions: Vec<LspCodeActionDto>,
}

/// Request payload for `CMD_LSP_DOC_SYMBOLS` (`0x0838`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspDocSymbolsReq {
    pub language_id: String,
    pub uri: String,
}

/// Response payload for `CMD_LSP_DOC_SYMBOLS` (`0x0838`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspDocSymbolsResp {
    #[serde(default)]
    pub symbols: Vec<LspSymbolDto>,
}

/// Request payload for `CMD_LSP_FORMAT` (`0x0839`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspFormatReq {
    pub language_id: String,
    pub uri: String,
    pub tab_size: u32,
    pub insert_spaces: bool,
}

/// Response payload for `CMD_LSP_FORMAT` (`0x0839`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspFormatResp {
    #[serde(default)]
    pub edits: Vec<LspTextEditDto>,
}

/// Request payload for `CMD_LSP_STOP` (`0x083A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspStopReq {
    pub language_id: String,
}

/// Request payload for `CMD_LSP_REFERENCES` (`0x083B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspReferencesReq {
    pub language_id: String,
    pub uri: String,
    pub pos: LspPosDto,
    pub include_declaration: bool,
}

/// Response payload for `CMD_LSP_REFERENCES` (`0x083B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspReferencesResp {
    #[serde(default)]
    pub locations: Vec<LspLocationDto>,
}

/// Request payload for `CMD_LSP_RENAME` (`0x083C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspRenameReq {
    pub language_id: String,
    pub uri: String,
    pub pos: LspPosDto,
    pub new_name: String,
}

/// Per-file text edits returned by `CMD_LSP_RENAME`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspFileEditsDto {
    pub uri: String,
    #[serde(default)]
    pub edits: Vec<LspTextEditDto>,
}

/// Response payload for `CMD_LSP_RENAME` (`0x083C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspRenameResp {
    #[serde(default)]
    pub files: Vec<LspFileEditsDto>,
}

/// Request payload for `CMD_LSP_SIGNATURE_HELP` (`0x083D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspSignatureHelpReq {
    pub language_id: String,
    pub uri: String,
    pub pos: LspPosDto,
}

/// Single signature item returned by `CMD_LSP_SIGNATURE_HELP`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspSignatureInfoDto {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    #[serde(default)]
    pub parameters: Vec<String>,
}

/// Response payload for `CMD_LSP_SIGNATURE_HELP` (`0x083D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspSignatureHelpResp {
    #[serde(default)]
    pub signatures: Vec<LspSignatureInfoDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_signature: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_parameter: Option<u32>,
}

/// Request payload for `CMD_LSP_INLAY_HINTS` (`0x083E`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspInlayHintsReq {
    pub language_id: String,
    pub uri: String,
    pub range: LspRangeDto,
}

/// Single inlay hint item returned by `CMD_LSP_INLAY_HINTS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspInlayHintDto {
    pub position: LspPosDto,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<u32>,
}

/// Response payload for `CMD_LSP_INLAY_HINTS` (`0x083E`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspInlayHintsResp {
    #[serde(default)]
    pub hints: Vec<LspInlayHintDto>,
}

/// Request payload for `CMD_LSP_WORKSPACE_SYMBOLS` (`0x083F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspWorkspaceSymbolsReq {
    pub language_id: String,
    pub query: String,
}

/// Single workspace symbol entry returned by `CMD_LSP_WORKSPACE_SYMBOLS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspWorkspaceSymbolDto {
    pub name: String,
    pub kind: String,
    pub uri: String,
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
}

/// Response payload for `CMD_LSP_WORKSPACE_SYMBOLS` (`0x083F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspWorkspaceSymbolsResp {
    #[serde(default)]
    pub symbols: Vec<LspWorkspaceSymbolDto>,
}

#[cfg(test)]
mod dap_rpc_tests {
    use super::*;
    use crate::version::rpc_kind;

    #[test]
    fn dap_opcodes_within_reserved_range_and_dtos_roundtrip() {
        let ops = [
            rpc_kind::CMD_DAP_START,
            rpc_kind::CMD_DAP_SET_BREAKPOINTS,
            rpc_kind::CMD_DAP_STEP,
            rpc_kind::CMD_DAP_STACK_TRACE,
            rpc_kind::CMD_DAP_VARIABLES,
            rpc_kind::CMD_DAP_EVALUATE,
            rpc_kind::CMD_DAP_STOP,
            rpc_kind::CMD_DAP_WORKER_ERROR,
        ];
        for op in ops {
            assert!(
                (rpc_kind::DAP_RANGE_START..=rpc_kind::DAP_RANGE_END).contains(&op),
                "opcode {op:#x} outside DAP_RANGE"
            );
        }

        let start = DapStartReq {
            adapter: String::from("lldb-dap"),
            adapter_args: alloc::vec![],
            program: Some(String::from("target/debug/app")),
            program_args: alloc::vec![String::from("--flag")],
            cwd: Some(String::from(".")),
            stop_on_entry: true,
            attach_pid: None,
        };
        let encoded = serde_json::to_string(&start).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<DapStartReq>(&encoded).ok(),
            Some(start)
        );
        assert!(
            serde_json::from_str::<DapStartReq>(r#"{"adapter":"lldb-dap","unknown":1}"#).is_err()
        );

        let step = DapStepReq {
            session_id: String::from("dap-1"),
            action: DapStepKind::StepOver,
            thread_id: Some(1),
        };
        let encoded = serde_json::to_string(&step).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<DapStepReq>(&encoded).ok(),
            Some(step)
        );

        let eval = DapEvaluateReq {
            session_id: String::from("dap-1"),
            expression: String::from("count + 1"),
            frame_id: Some(1),
            context: Some(String::from("watch")),
            approval_granted: false,
        };
        let encoded = serde_json::to_string(&eval).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<DapEvaluateReq>(&encoded).ok(),
            Some(eval)
        );

        let werr = DapWorkerError {
            code: String::from("policy_denied"),
            message: String::from("blocked"),
        };
        let encoded = serde_json::to_string(&werr).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<DapWorkerError>(&encoded).ok(),
            Some(werr)
        );
    }

    #[test]
    fn lsp_opcodes_within_reserved_range_and_dtos_roundtrip() {
        let ops = [
            rpc_kind::CMD_LSP_START,
            rpc_kind::CMD_LSP_DID_OPEN,
            rpc_kind::CMD_LSP_DID_CHANGE,
            rpc_kind::CMD_LSP_HOVER,
            rpc_kind::CMD_LSP_DEFINITION,
            rpc_kind::CMD_LSP_COMPLETION,
            rpc_kind::CMD_LSP_DIAGNOSTICS,
            rpc_kind::CMD_LSP_CODE_ACTIONS,
            rpc_kind::CMD_LSP_DOC_SYMBOLS,
            rpc_kind::CMD_LSP_FORMAT,
            rpc_kind::CMD_LSP_STOP,
            rpc_kind::CMD_LSP_REFERENCES,
            rpc_kind::CMD_LSP_RENAME,
            rpc_kind::CMD_LSP_SIGNATURE_HELP,
            rpc_kind::CMD_LSP_INLAY_HINTS,
            rpc_kind::CMD_LSP_WORKSPACE_SYMBOLS,
        ];
        for (idx, op) in ops.iter().enumerate() {
            assert_eq!(*op, rpc_kind::LSP_RANGE_START + idx as u16);
            assert!((rpc_kind::LSP_RANGE_START..=rpc_kind::LSP_RANGE_END).contains(op));
        }
        let start = LspStartReq {
            language_id: String::from("rust"),
            command: String::from("rust-analyzer"),
            args: alloc::vec![],
            workspace_root: String::from("/repo"),
        };
        let encoded = serde_json::to_string(&start).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspStartReq>(&encoded).ok(),
            Some(start)
        );
        assert!(
            serde_json::from_str::<LspStartReq>(
                r#"{"language_id":"rust","command":"ra","workspace_root":"/r","extra":1}"#
            )
            .is_err()
        );
        let fmt = LspFormatReq {
            language_id: String::from("rust"),
            uri: String::from("file:///repo/src/lib.rs"),
            tab_size: 4,
            insert_spaces: true,
        };
        let encoded = serde_json::to_string(&fmt).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspFormatReq>(&encoded).ok(),
            Some(fmt)
        );
        let diags = LspDiagnosticsResp {
            result_id: Some(String::from("r1")),
            diagnostics: alloc::vec![LspDiagnosticDto {
                range: LspRangeDto::default(),
                severity: 1,
                code: Some(String::from("E0001")),
                message: String::from("err"),
            }],
        };
        let encoded = serde_json::to_string(&diags).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspDiagnosticsResp>(&encoded).ok(),
            Some(diags)
        );
        let refs = LspReferencesReq {
            language_id: String::from("rust"),
            uri: String::from("file:///repo/src/lib.rs"),
            pos: LspPosDto {
                line: 2,
                character: 4,
            },
            include_declaration: true,
        };
        let encoded = serde_json::to_string(&refs).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspReferencesReq>(&encoded).ok(),
            Some(refs)
        );
        assert!(
            serde_json::from_str::<LspReferencesReq>(
                r#"{"language_id":"rust","uri":"u","pos":{"line":0,"character":0},"include_declaration":true,"extra":1}"#
            )
            .is_err()
        );
        let rename = LspRenameResp {
            files: alloc::vec![LspFileEditsDto {
                uri: String::from("file:///repo/src/lib.rs"),
                edits: alloc::vec![LspTextEditDto {
                    range: LspRangeDto::default(),
                    new_text: String::from("renamed"),
                }],
            }],
        };
        let encoded = serde_json::to_string(&rename).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspRenameResp>(&encoded).ok(),
            Some(rename)
        );
        let sig = LspSignatureHelpResp {
            signatures: alloc::vec![LspSignatureInfoDto {
                label: String::from("fn foo(x: u64)"),
                documentation: Some(String::from("doc")),
                parameters: alloc::vec![String::from("x: u64")],
            }],
            active_signature: Some(0),
            active_parameter: Some(0),
        };
        let encoded = serde_json::to_string(&sig).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspSignatureHelpResp>(&encoded).ok(),
            Some(sig)
        );
        let hints = LspInlayHintsResp {
            hints: alloc::vec![LspInlayHintDto {
                position: LspPosDto {
                    line: 0,
                    character: 10,
                },
                label: String::from(": u64"),
                kind: Some(1),
            }],
        };
        let encoded = serde_json::to_string(&hints).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspInlayHintsResp>(&encoded).ok(),
            Some(hints)
        );
        let action_with_edits = LspCodeActionDto {
            title: String::from("Add import"),
            kind: Some(String::from("quickfix")),
            is_preferred: true,
            edits: alloc::vec![LspFileEditsDto {
                uri: String::from("file:///repo/src/lib.rs"),
                edits: alloc::vec![LspTextEditDto {
                    range: LspRangeDto::default(),
                    new_text: String::from("use crate::foo;\n"),
                }],
            }],
        };
        let encoded = serde_json::to_string(&action_with_edits).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspCodeActionDto>(&encoded).ok(),
            Some(action_with_edits)
        );
        let legacy =
            serde_json::from_str::<LspCodeActionDto>(r#"{"title":"Legacy","is_preferred":false}"#);
        assert!(legacy.is_ok_and(|a| a.edits.is_empty()));
        let ws_req = LspWorkspaceSymbolsReq {
            language_id: String::from("rust"),
            query: String::from("compute"),
        };
        let encoded = serde_json::to_string(&ws_req).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspWorkspaceSymbolsReq>(&encoded).ok(),
            Some(ws_req)
        );
        assert!(
            serde_json::from_str::<LspWorkspaceSymbolsReq>(
                r#"{"language_id":"rust","query":"c","extra":1}"#
            )
            .is_err()
        );
        let ws_resp = LspWorkspaceSymbolsResp {
            symbols: alloc::vec![LspWorkspaceSymbolDto {
                name: String::from("compute_delta_hash"),
                kind: String::from("function"),
                uri: String::from("file:///src/lib.rs"),
                line: 0,
                container_name: Some(String::from("delta")),
            }],
        };
        let encoded = serde_json::to_string(&ws_resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<LspWorkspaceSymbolsResp>(&encoded).ok(),
            Some(ws_resp)
        );
    }
}

// ============================================================================
// Single-Authority Desktop Workbench Chat Stream (`0x00F3`, `0x0350..=0x0353`)
// ============================================================================

/// Execution and egress trust tier reported for each configured chat backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendTrustTier {
    NativeLocal,
    NativeCloudProxy,
    InteropByoAcp,
}

/// One discovered backend profile returned by `CMD_CHAT_BACKEND_LIST` (`0x00F3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatBackendEntry {
    pub profile_id: String,
    pub label: String,
    pub provider_id: String,
    pub trust_tier: BackendTrustTier,
    pub available: bool,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Response payload for `CMD_CHAT_BACKEND_LIST` (`0x00F3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatBackendListResp {
    pub egress_tier: EgressTier,
    #[serde(default)]
    pub backends: Vec<ChatBackendEntry>,
}

/// Closed chat-turn error taxonomy mapped 1:1 to single-action recovery buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatErrorCode {
    AirgapDenied,
    KeychainLocked,
    KeyMissing,
    AuthRejected,
    RateLimited,
    LocalOffline,
    LocalOom,
    AcpMissing,
    AcpAuthRequired,
    AcpCrashed,
    SseIdleTimeout,
    SseMaxDuration,
    StreamReset,
    PolicyBlocked,
    CapabilityMissing,
}

impl ChatErrorCode {
    /// Returns the UI button label for recovering from this error.
    pub const fn recovery_label(self) -> &'static str {
        match self {
            Self::AirgapDenied => "Allow Cloud Egress",
            Self::KeychainLocked => "Unlock Keychain",
            Self::KeyMissing => "Add Cloud API Key",
            Self::AuthRejected => "Update API Key",
            Self::RateLimited => "Retry",
            Self::LocalOffline => "Check Local Server",
            Self::LocalOom => "Switch Model",
            Self::AcpMissing => "Install or Switch",
            Self::AcpAuthRequired => "Re-authenticate CLI",
            Self::AcpCrashed => "Retry",
            Self::SseIdleTimeout => "Retry",
            Self::SseMaxDuration => "Retry",
            Self::StreamReset => "Reload Session",
            Self::PolicyBlocked => "Switch Model",
            Self::CapabilityMissing => "Upgrade Daemon",
        }
    }
}

/// Streaming event payload variants emitted over `"chat"` push topics and `0x0353`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatStreamEventKind {
    TextDelta {
        text: String,
    },
    ReasoningDelta {
        text: String,
    },
    ToolCallStart {
        call_id: String,
        name: String,
        args_preview: String,
    },
    ToolCallOutput {
        call_id: String,
        #[serde(default)]
        inline_output: Option<String>,
        #[serde(default)]
        cas_digest: Option<String>,
        total_bytes: u64,
    },
    ToolCallDone {
        call_id: String,
        ok: bool,
    },
    ApprovalRequired {
        approval_id: String,
        summary: String,
    },
    TurnCompleted {
        tokens_in: u64,
        tokens_out: u64,
        ttft_ms: u64,
    },
    TurnFailed {
        code: ChatErrorCode,
        message: String,
    },
    TurnCancelled,
    SnapshotReset {
        latest_seq: u64,
    },
}

/// Canonical chat stream event envelope (`EXT_TAG_TRACE_CTX` stays in `RpcEnvelope::ext_bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatStreamEvent {
    pub seq: u64,
    pub session_id: String,
    pub turn_id: String,
    pub trust_tier: BackendTrustTier,
    pub kind: ChatStreamEventKind,
}

/// Worker registration payload (`CMD_CHAT_WORKER_REGISTER`, `0x0350`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatWorkerRegisterReq {
    pub worker_id: [u8; 16],
    pub supported_tiers: Vec<BackendTrustTier>,
}

/// Worker turn dispatch payload (`CMD_CHAT_WORKER_TURN_START`, `0x0351`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatWorkerTurnStartReq {
    pub session_id: String,
    pub turn_id: String,
    #[serde(default)]
    pub prompt_inline: Option<String>,
    #[serde(default)]
    pub prompt_cas_digest: Option<String>,
    pub backend_profile_id: String,
    #[serde(default)]
    pub model_id: Option<String>,
    pub mode: String,
    pub egress_tier: EgressTier,
}

/// Worker turn cancellation payload (`CMD_CHAT_WORKER_CANCEL`, `0x0352`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatWorkerCancelReq {
    pub session_id: String,
    pub turn_id: String,
}

/// Worker stream event payload (`CMD_CHAT_WORKER_EVENT`, `0x0353`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatWorkerEventReq {
    pub event: ChatStreamEvent,
}

#[cfg(test)]
mod workbench_chat_stream_tests {
    use super::*;
    use crate::CapFlags;
    use alloc::borrow::ToOwned;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn chat_stream_cap_flag_worker_id_and_opcodes_are_distinct() {
        assert_eq!(CapFlags::CHAT_STREAM_V1.bits(), 1 << 48);
        assert!(!CapFlags::CHAT_STREAM_V1.intersects(CapFlags::BROWSER_VIEWPORT_V1));
        assert_eq!(CMD_CHAT_BACKEND_LIST, 0x00F3);
        assert_eq!(CMD_CHAT_WORKER_REGISTER, 0x0350);
        assert_eq!(CMD_CHAT_WORKER_TURN_START, 0x0351);
        assert_eq!(CMD_CHAT_WORKER_CANCEL, 0x0352);
        assert_eq!(CMD_CHAT_WORKER_EVENT, 0x0353);
        assert_eq!(WORKER_ID_CHAT_AGENT_BYTES[15], 0x09);
        assert_ne!(WORKER_ID_CHAT_AGENT_BYTES, WORKER_ID_INDEX_BYTES);
        assert_eq!(crate::rpc_kind::CMD_CHAT_BACKEND_LIST, 0x00F3);
        assert_eq!(crate::rpc_kind::CMD_CHAT_WORKER_EVENT, 0x0353);
        assert_eq!(TOOL_OUTPUT_CAS_SPILL_BYTES, 4_096);
        assert_eq!(CHAT_EVENT_REPLAY_RING_CAP, 256);
        assert_eq!(CHAT_INLINE_PROMPT_MAX_BYTES, 48 * 1024);
    }

    #[test]
    fn chat_error_codes_roundtrip_and_map_recovery_labels() {
        let codes = [
            ChatErrorCode::AirgapDenied,
            ChatErrorCode::KeychainLocked,
            ChatErrorCode::KeyMissing,
            ChatErrorCode::AuthRejected,
            ChatErrorCode::RateLimited,
            ChatErrorCode::LocalOffline,
            ChatErrorCode::LocalOom,
            ChatErrorCode::AcpMissing,
            ChatErrorCode::AcpAuthRequired,
            ChatErrorCode::AcpCrashed,
            ChatErrorCode::SseIdleTimeout,
            ChatErrorCode::SseMaxDuration,
            ChatErrorCode::StreamReset,
            ChatErrorCode::PolicyBlocked,
            ChatErrorCode::CapabilityMissing,
        ];
        for code in codes {
            assert!(!code.recovery_label().is_empty());
            let json = serde_json::to_string(&code).unwrap_or_default();
            assert_eq!(
                serde_json::from_str::<ChatErrorCode>(&json).ok(),
                Some(code)
            );
        }
    }

    #[test]
    fn chat_stream_event_roundtrips_json_and_postcard() {
        let ev = ChatStreamEvent {
            seq: 42,
            session_id: "sess-1".to_string(),
            turn_id: "turn-7".to_string(),
            trust_tier: BackendTrustTier::NativeCloudProxy,
            kind: ChatStreamEventKind::ToolCallOutput {
                call_id: "c1".to_string(),
                inline_output: None,
                cas_digest: Some("ab".repeat(32)),
                total_bytes: 9_000,
            },
        };
        let json = serde_json::to_string(&ev).unwrap_or_else(|e| panic!("json encode: {e}"));
        assert_eq!(
            serde_json::from_str::<ChatStreamEvent>(&json).ok(),
            Some(ev.clone())
        );
        let bytes = postcard::to_allocvec(&ev).unwrap_or_else(|e| panic!("postcard encode: {e}"));
        assert_eq!(
            postcard::from_bytes::<ChatStreamEvent>(&bytes).ok(),
            Some(ev)
        );
    }

    #[test]
    fn chat_prompt_req_cas_attachment_helper() {
        let mut req = ChatPromptReq {
            session_id: "s1".to_string(),
            prompt: String::new(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "Agent".to_string(),
            model_id: None,
            attachments: vec![],
            btw: false,
        };
        assert_eq!(req.cas_prompt_digest(), None);
        let digest = "cd".repeat(32);
        req.attachments
            .push(ChatPromptReq::prompt_cas_attachment(digest.clone(), 60_000));
        assert_eq!(req.cas_prompt_digest(), Some(digest.as_str()));
    }

    #[test]
    fn chat_session_list_page_req_is_distinct_from_the_legacy_body() {
        // A new client sends a page body with a mandatory `limit`.
        let page_body = br#"{"include_archived":false,"limit":128}"#;
        let page: ChatSessionListPageReq =
            serde_json::from_slice(page_body).unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(page.limit, 128);
        assert!(page.after_updated_ns.is_none());
        assert!(page.after_session_id.is_none());

        // An old daemon decodes the body as the legacy request, which denies the
        // extra `limit` field. That rejection is what the new client falls back on.
        let as_legacy = serde_json::from_slice::<ChatSessionListReq>(page_body);
        let Err(err) = as_legacy else {
            panic!("the legacy request must reject the page body");
        };
        assert!(
            err.to_string().contains("limit"),
            "legacy decode error must name the unknown field: {err}"
        );

        // A legacy body has no `limit`, so a new daemon cannot read it as a page
        // and falls through to the legacy path.
        let legacy_body = br#"{"include_archived":true}"#;
        assert!(serde_json::from_slice::<ChatSessionListPageReq>(legacy_body).is_err());
        assert!(serde_json::from_slice::<ChatSessionListPageReq>(b"").is_err());
        let legacy: ChatSessionListReq =
            serde_json::from_slice(legacy_body).unwrap_or_else(|e| panic!("json: {e}"));
        assert!(legacy.include_archived);
    }

    #[test]
    fn chat_session_list_page_req_and_resp_roundtrip_json() {
        let req = ChatSessionListPageReq {
            include_archived: true,
            limit: MAX_CHAT_SESSION_LIST_PAGE_LIMIT,
            after_updated_ns: Some(42),
            after_session_id: Some("s-42".to_owned()),
        };
        let back: ChatSessionListPageReq = serde_json::from_slice(
            &serde_json::to_vec(&req).unwrap_or_else(|e| panic!("json: {e}")),
        )
        .unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(req, back);

        let resp = ChatSessionListPageResp {
            sessions: Vec::new(),
            has_more: true,
            total_count: 211,
            next_updated_ns: Some(7),
            next_session_id: Some("s-7".to_owned()),
        };
        let back: ChatSessionListPageResp = serde_json::from_slice(
            &serde_json::to_vec(&resp).unwrap_or_else(|e| panic!("json: {e}")),
        )
        .unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(resp, back);
    }
}

// ============================================================================
// Deep-Link Ingress and Fast Palette Summon (`0x00F4..=0x00F6`)
// ============================================================================

/// Client-plane palette summon RPC (`0x00F4`, gated by `CapFlags::SUMMON_DISPATCH_V1`).
pub const CMD_PALETTE_SUMMON: u16 = 0x00F4;
/// Client-plane daemon-verified deep-link dispatch RPC (`0x00F5`, gated by `CapFlags::SUMMON_DISPATCH_V1`).
pub const CMD_DEEP_LINK_DISPATCH: u16 = 0x00F5;
/// Client-plane paginated palette query RPC (`0x00F6`, gated by `CapFlags::SUMMON_DISPATCH_V1`).
pub const CMD_PALETTE_QUERY: u16 = 0x00F6;

/// Maximum UTF-8 byte length for `PaletteSummonReq::query` (`1024` bytes).
pub const MAX_PALETTE_SUMMON_QUERY_BYTES: usize = 1024;
/// Maximum UTF-8 byte length for `DeepLinkDispatchReq::raw_uri` (`2048` bytes).
pub const MAX_DEEP_LINK_RAW_URI_BYTES: usize = 2048;
/// Maximum entries returned per `CMD_PALETTE_QUERY` page.
pub const MAX_PALETTE_QUERY_LIMIT: u16 = 64;

/// Daemon-assigned policy class for every external deep link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinkActionMode {
    Open,
    Stage,
    Confirm,
    Deny,
}

impl LinkActionMode {
    /// Returns the canonical Cedar string value for `Srx::DeepLink.mode`.
    pub const fn as_cedar_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Stage => "stage",
            Self::Confirm => "confirm",
            Self::Deny => "deny",
        }
    }
}

/// Origin surface reported for a deep-link dispatch request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeepLinkSource {
    OsHandler,
    DesktopUi,
    TerminalOsc8,
}

impl DeepLinkSource {
    /// Returns the canonical Cedar string value for `Srx::DeepLink.source`.
    pub const fn as_cedar_str(self) -> &'static str {
        match self {
            Self::OsHandler => "OsHandler",
            Self::DesktopUi => "DesktopUi",
            Self::TerminalOsc8 => "TerminalOsc8",
        }
    }
}

/// Server-parsed target action returned by `CMD_DEEP_LINK_DISPATCH` (`0x00F5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum DeepLinkTarget {
    OpenWorkspace {
        path: String,
    },
    OpenSession {
        id: String,
    },
    ReviewDiff {
        id: String,
    },
    ShowPlan {
        id: String,
    },
    StagePalette {
        query: String,
    },
    StagePrompt {
        query: String,
    },
    JoinThread {
        thread_id: String,
        relay_url: String,
    },
}

/// One paginated Command Palette search result (`CMD_PALETTE_QUERY`, `0x00F6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaletteEntry {
    pub id: String,
    pub title: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
}

/// Request payload for `CMD_PALETTE_SUMMON` (`0x00F4`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaletteSummonReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

/// Response payload for `CMD_PALETTE_SUMMON` (`0x00F4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaletteSummonResp {
    pub delivered: bool,
}

/// Request payload for `CMD_DEEP_LINK_DISPATCH` (`0x00F5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeepLinkDispatchReq {
    pub raw_uri: String,
    pub source: DeepLinkSource,
}

/// Response payload for `CMD_DEEP_LINK_DISPATCH` (`0x00F5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeepLinkDispatchResp {
    pub mode: LinkActionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<DeepLinkTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_blake3: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<String>,
}

/// Request payload for `CMD_PALETTE_QUERY` (`0x00F6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaletteQueryReq {
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub limit: u16,
}

/// Response payload for `CMD_PALETTE_QUERY` (`0x00F6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaletteQueryResp {
    pub items: Vec<PaletteEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[cfg(test)]
mod summon_dispatch_tests {
    use super::*;
    use crate::CapFlags;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn summon_dispatch_cap_and_opcodes_are_distinct() {
        assert_eq!(CapFlags::SUMMON_DISPATCH_V1.bits(), 1 << 50);
        assert!(!CapFlags::SUMMON_DISPATCH_V1.intersects(CapFlags::ASSURANCE_V1));
        assert_eq!(CMD_PALETTE_SUMMON, 0x00F4);
        assert_eq!(CMD_DEEP_LINK_DISPATCH, 0x00F5);
        assert_eq!(CMD_PALETTE_QUERY, 0x00F6);
        assert_eq!(crate::rpc_kind::CMD_PALETTE_SUMMON, 0x00F4);
        assert_eq!(crate::rpc_kind::CMD_DEEP_LINK_DISPATCH, 0x00F5);
        assert_eq!(crate::rpc_kind::CMD_PALETTE_QUERY, 0x00F6);
        assert_eq!(MAX_PALETTE_SUMMON_QUERY_BYTES, 1024);
        assert_eq!(MAX_DEEP_LINK_RAW_URI_BYTES, 2048);
        assert_eq!(MAX_PALETTE_QUERY_LIMIT, 64);
    }

    #[test]
    fn deep_link_enums_use_kebab_case_and_deny_unknown_fields() {
        let mode_json = serde_json::to_string(&LinkActionMode::Confirm).unwrap_or_default();
        assert_eq!(mode_json, "\"confirm\"");
        let src_json = serde_json::to_string(&DeepLinkSource::TerminalOsc8).unwrap_or_default();
        assert_eq!(src_json, "\"terminal-osc8\"");
        let target = DeepLinkTarget::StagePalette {
            query: "diff".to_string(),
        };
        let target_json = serde_json::to_string(&target).unwrap_or_default();
        assert!(target_json.contains("stage-palette"), "{target_json}");
        assert_eq!(
            serde_json::from_str::<DeepLinkTarget>(&target_json).ok(),
            Some(target)
        );
        assert!(
            serde_json::from_str::<DeepLinkDispatchReq>(
                r#"{"raw_uri":"sharbh://v1/show-plan","source":"os-handler","extra":true}"#
            )
            .is_err()
        );
        let resp = PaletteQueryResp {
            items: vec![PaletteEntry {
                id: "cmd:plan".to_string(),
                title: "Show Plan".to_string(),
                kind: "command".to_string(),
                workspace: None,
            }],
            next_cursor: Some("1".to_string()),
        };
        let rjson = serde_json::to_string(&resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<PaletteQueryResp>(&rjson).ok(),
            Some(resp)
        );
    }

    #[test]
    fn workflow_parity_cap_and_opcodes_are_distinct() {
        assert_eq!(CapFlags::WORKFLOW_PARITY_V1.bits(), 1 << 51);
        assert!(!CapFlags::WORKFLOW_PARITY_V1.intersects(CapFlags::SUMMON_DISPATCH_V1));
        assert_eq!(CMD_DAEMON_DRAIN_RELOAD, 0x0140);
        assert_eq!(CMD_WAKEUP_UPSERT, 0x0141);
        assert_eq!(CMD_WAKEUP_LIST, 0x0142);
        assert_eq!(CMD_WAKEUP_DELETE, 0x0143);
        assert_eq!(CMD_WAKEUP_EXPLAIN, 0x0144);
        assert_eq!(CMD_AUTOPILOT_EXPLAIN, 0x0145);
        assert_eq!(CMD_ENV_CONTROL, 0x0146);
        assert_eq!(
            crate::codec::SWARM_TRACE_KNOWN_TAGS.first().copied(),
            Some(crate::version::EXT_TAG_TRACE_CTX)
        );
    }
}

// --- Multica v0.19.0 solo workflow parity RPCs (`ADR-0044`, `CapFlags::WORKFLOW_PARITY_V1`) ---

pub const CMD_DAEMON_DRAIN_RELOAD: u16 = 0x0140;
pub const CMD_WAKEUP_UPSERT: u16 = 0x0141;
pub const CMD_WAKEUP_LIST: u16 = 0x0142;
pub const CMD_WAKEUP_DELETE: u16 = 0x0143;
pub const CMD_WAKEUP_EXPLAIN: u16 = 0x0144;
pub const CMD_AUTOPILOT_EXPLAIN: u16 = 0x0145;
pub const CMD_ENV_CONTROL: u16 = 0x0146;

/// Bounds for `DrainReloadReq::deadline_ms` (`ADR-0044`).
pub const MIN_RELOAD_DEADLINE_MS: u32 = 50;
pub const DEFAULT_RELOAD_DEADLINE_MS: u32 = 150;
pub const MAX_RELOAD_DEADLINE_MS: u32 = 5_000;

/// Request payload for `CMD_DAEMON_DRAIN_RELOAD` (`0x0140`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainReloadReq {
    pub dry_run: bool,
    pub deadline_ms: u32,
    #[serde(default)]
    pub force: bool,
}

/// Response payload for `CMD_DAEMON_DRAIN_RELOAD` (`0x0140`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainReloadResp {
    pub instance_id: String,
    pub reload_gen: u64,
    pub active_ptys: u32,
    pub resumable_leases: u32,
    pub force_required: bool,
}

/// Request payload for `CMD_WAKEUP_UPSERT` (`0x0141`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeupUpsertReq {
    #[serde(default)]
    pub wakeup_id: Option<String>,
    pub workspace_id: String,
    pub task_id: String,
    pub trigger_kind: String,
    pub predicate_jcs: String,
    pub max_fires: u32,
    pub cooldown_secs: u32,
    #[serde(default)]
    pub deadline_ns: Option<i64>,
    pub enabled: bool,
    #[serde(default)]
    pub human_confirmed_reset: bool,
}

/// Wire representation of one `wakeup_rules` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeupRuleDto {
    pub wakeup_id: String,
    pub workspace_id: String,
    pub task_id: String,
    pub trigger_kind: String,
    pub predicate_jcs: String,
    pub max_fires: u32,
    pub cooldown_secs: u32,
    pub deadline_ns: Option<i64>,
    pub enabled: bool,
    pub breaker_paused: bool,
    pub last_eval_ns: i64,
    pub last_decision_code: String,
    pub consecutive_skips: u32,
    pub pass_count: u32,
    pub next_fire_ns: Option<i64>,
    pub created_ns: i64,
}

/// Request payload for `CMD_WAKEUP_LIST` (`0x0142`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeupListReq {
    pub workspace_id: String,
}

/// Request payload for `CMD_WAKEUP_DELETE` (`0x0143`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeupDeleteReq {
    pub wakeup_id: String,
}

/// Empty acknowledgment response DTO (`CMD_WAKEUP_DELETE`, `0x0143`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyOk {}

/// Request payload for `CMD_WAKEUP_EXPLAIN` (`0x0144`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeupExplainReq {
    pub wakeup_id: String,
}

/// Response payload for `CMD_WAKEUP_EXPLAIN` (`0x0144`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeupExplainDto {
    pub wakeup_id: String,
    pub last_decision_code: String,
    pub pass_count: u32,
    pub workspace_hour_fires: u32,
    pub breaker_paused: bool,
}

/// Request payload for `CMD_AUTOPILOT_EXPLAIN` (`0x0145`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutopilotExplainReq {
    pub automation_id: String,
}

/// Response payload for `CMD_AUTOPILOT_EXPLAIN` (`0x0145`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutopilotExplainDto {
    pub automation_id: String,
    pub timezone: Option<String>,
    pub last_scheduled_utc_ns: Option<i64>,
    pub max_usd_per_day_micro_usd: Option<u64>,
    pub draft_only: bool,
    pub paused_reason: Option<String>,
}

/// Action kind for `CMD_ENV_CONTROL` (`0x0146`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvAction {
    Approve,
    Start,
    Stop,
    List,
}

/// Request payload for `CMD_ENV_CONTROL` (`0x0146`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvControlReq {
    pub action: EnvAction,
    pub workspace_id: String,
    #[serde(default)]
    pub env_name: Option<String>,
    #[serde(default)]
    pub manifest_blake3_hex: Option<String>,
}

/// One running or registered task environment summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvInstanceDto {
    pub env_name: String,
    pub approved: bool,
    pub running: bool,
    pub ports: Vec<u16>,
    pub env_vars: Vec<String>,
    pub owner_pid: Option<u32>,
}

/// Response payload for `CMD_ENV_CONTROL` (`0x0146`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvControlResp {
    pub workspace_id: String,
    pub envs: Vec<EnvInstanceDto>,
}

/// Structured error payload returned when a Step Fence rejects a stale update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepFenceMovedDto {
    pub code: String,
    pub task_id: String,
    pub current_step_seq: u64,
    pub current_step: Option<String>,
    pub current_state_blake3_hex: Option<String>,
}

/// Status snapshot returned by `srx dag fence-status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepFenceStatusDto {
    pub task_id: String,
    pub step_seq: u64,
    pub expected_step: Option<String>,
    pub state_blake3_hex: Option<String>,
}

/// Active execution plane for a fenced session pivot (`#1488`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionPivotMode {
    #[default]
    ChatUi,
    PtyResume,
}

/// Dual-channel status source authorizing a session pivot (`hooks > OSC 7501` after `120 s`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionPivotSignal {
    Hook,
    Osc7501Fallback,
}

/// Request payload for `CMD_CONFINEMENT_ACK_RECORD` (`0x0155`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfinementAckRecordReq {
    pub host_id: String,
    pub os: String,
    pub backend_id: String,
}

/// Response payload for `CMD_CONFINEMENT_ACK_RECORD` (`0x0155`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfinementAckRecordResp {
    pub host_id: String,
    pub os: String,
    pub backend_id: String,
    pub acknowledged_ns: i64,
    pub layer: String,
}

/// Request payload for `CMD_SESSION_OSC7501` (`0x0154`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionOsc7501UpdateReq {
    pub session_id: String,
    pub state: String,
    #[serde(default)]
    pub recorded_ns: Option<i64>,
}

/// Response payload for `CMD_SESSION_OSC7501` (`0x0154`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionOsc7501UpdateResp {
    pub session_id: String,
    pub state: String,
    pub recorded_ns: i64,
}

/// Request payload for `CMD_SESSION_PIVOT` (`0x0152`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPivotReq {
    pub session_id: String,
    pub target_mode: SessionPivotMode,
    pub provider_session_id: String,
    #[serde(default)]
    pub expected_fence_token: u64,
    #[serde(default)]
    pub pty_program: Option<String>,
    #[serde(default)]
    pub pty_args: Vec<String>,
    #[serde(default)]
    pub pty_transcript: Option<String>,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
}

/// Response payload for `CMD_SESSION_PIVOT` (`0x0152`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPivotResp {
    pub session_id: String,
    pub mode: SessionPivotMode,
    pub provider_session_id: String,
    pub fence_token: u64,
    pub authorized_by: SessionPivotSignal,
    pub pty_session_id: Option<String>,
    pub persisted_turn_count: usize,
    pub pivot_node_turn_index: i64,
}

/// Response payload for `CMD_SESSION_PIVOT_STATUS` (`0x0153`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPivotStatusResp {
    pub session_id: String,
    pub mode: SessionPivotMode,
    pub provider_session_id: Option<String>,
    pub fence_token: u64,
    pub pty_session_id: Option<String>,
    pub hook_state: Option<String>,
    pub hook_recorded_ns: Option<i64>,
    pub osc7501_state: Option<String>,
    pub osc7501_recorded_ns: Option<i64>,
    pub effective_state: String,
    pub effective_source: SessionPivotSignal,
    pub persisted_turn_count: usize,
}

#[cfg(test)]
mod session_pivot_tests {
    use super::*;

    #[test]
    fn session_pivot_opcodes_and_json_roundtrip() {
        assert_eq!(CMD_SESSION_PIVOT, 0x0152);
        assert_eq!(CMD_SESSION_PIVOT_STATUS, 0x0153);
        assert_eq!(CMD_SESSION_OSC7501, 0x0154);
        assert_eq!(CMD_CONFINEMENT_ACK_RECORD, 0x0155);
        assert_eq!(PIVOT_OSC7501_FALLBACK_NS, 120 * 1_000_000_000);
        assert_eq!(MAX_PIVOT_TRANSCRIPT_BYTES, 32 * 1024);

        let req = SessionPivotReq {
            session_id: "01950000-0000-7000-8000-000000000001".to_owned(),
            target_mode: SessionPivotMode::PtyResume,
            provider_session_id: "prov-sess-42".to_owned(),
            expected_fence_token: 0,
            pty_program: None,
            pty_args: Vec::new(),
            pty_transcript: None,
            cols: Some(100),
            rows: Some(30),
        };
        let encoded = serde_json::to_vec(&req).unwrap_or_else(|e| panic!("encode req: {e}"));
        let decoded: SessionPivotReq =
            serde_json::from_slice(&encoded).unwrap_or_else(|e| panic!("decode req: {e}"));
        assert_eq!(decoded, req);

        let resp = SessionPivotResp {
            session_id: req.session_id.clone(),
            mode: SessionPivotMode::PtyResume,
            provider_session_id: req.provider_session_id.clone(),
            fence_token: 1,
            authorized_by: SessionPivotSignal::Osc7501Fallback,
            pty_session_id: Some("pty-1".to_owned()),
            persisted_turn_count: 3,
            pivot_node_turn_index: 2,
        };
        let resp_bytes = serde_json::to_vec(&resp).unwrap_or_else(|e| panic!("encode resp: {e}"));
        let resp_dec: SessionPivotResp =
            serde_json::from_slice(&resp_bytes).unwrap_or_else(|e| panic!("decode resp: {e}"));
        assert_eq!(resp_dec, resp);
    }
}
