//! Zero-dependency synchronous `srxd` local Unix IPC bridge for `srx-web`.
//!
//! Avoids `tokio`, `srxd`, and `rusqlite` dependencies so `srx-web` remains `wasm32`-clean.

use crate::error::WebError;
use serde::Serialize;
use srx_kit::{
    AirgapSurfaceView, IdentityDetailView, IdentityStatusView, MeshBannerState, MeshPeerBadge,
    MeshUiIntent, ProximitySurfaceView,
};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    AntigravitySettingsDto, AntigravitySettingsUpdateReq, ApprovalDecideReq, AuthAccountSummaryDto,
    AuthProviderReq, AuthProviderResp, BgTasksSummaryReq, BgTasksSummaryResp, BrowserActReq,
    BrowserAddToChatReq, BrowserCloseReq, BrowserCloseResp, BrowserHistoryReq, BrowserHistoryResp,
    BrowserInputReq, BrowserInputResp, BrowserLogsPayload, BrowserLogsReq, BrowserNavigateReq,
    BrowserOpenReq, BrowserResizeReq, BrowserSelectionPayload, BrowserSnapshotPayload,
    BrowserSnapshotReq, BrowserViewportResp, ChatCompactReq, ChatCompactResp, ChatInboxCancelReq,
    ChatPromptReq, ChatPromptResp, ChatRevertReq, ChatRevertResp, ChatSessionCreateReq,
    ChatSessionDetailResp, ChatSessionExportResp, ChatSessionIdReq, ChatSessionMoveReq,
    ChatSessionRecord, ChatSessionUpdateReq, CustomizationEntryDto, CustomizationListResp,
    DesignOverlayStateResp, DesignOverlayToggleReq, DesignSourcemapResolveReq,
    DesignSourcemapResolveResp, DiffCommentAddReq, DiffCommentListReq, DiffCommentRecord,
    DiffCommentResolveReq, DiffCommentResolveResp, DispatchRecord, EgressTier, GateCreateReq,
    GateRecord, GateResolveReq, GateResolveResp, HoldReason, IdDeviceAddReq, IdDeviceAddResp,
    IdDeviceListResp, IdDeviceRevokeReq, IdDeviceRevokeResp, IdFederationBindReq,
    IdFederationBindResp, IdFederationListResp, IdFederationRevokeReq, IdFederationRevokeResp,
    IdLinkTvReq, IdLinkTvResp, IdProfileListResp, IdStatusResp, IndexStatusResp, LearnApplyReq,
    LearnApplyResp, LearnDraftReq, LearnDraftResp, LiveSessionInfo, LoopStartRequest,
    LoopStartResponse, MachineManageReq, MachineRecord, MailboxCheckReq, MailboxMessage,
    MailboxSendReq, McpCallReq, McpCallResp, McpGrantDto, McpGrantReq, McpGrantsListReq,
    McpGrantsListResp, McpProbeReq, McpProbeResp, McpRevokeReq, McpRevokeResp, McpStatusResp,
    MediaRenderPreviewReq, MediaRenderPreviewResp, MediaStatRangeReq, MediaStatRangeResp,
    MeshTrustTier, PairApproveReq, PairCreateReq, PairRevokeReq, PairedDeviceRecord,
    PendingApprovalRecord, PinSyncReq, PinSyncResp, PlanGetResponse, PlanListResponse,
    PlanMutationOp, PlanMutationResponse, PluginUiSlotActionReq, PluginUiSlotActionResp,
    RelayProbeResp, RelayStatusResp, RunCreateReq, RunRecord, RunUpdateReq, ScheduleCreateReq,
    ScheduleIdReq, ScheduleRecord, ScheduleToggleReq, SessionForkReq, SessionForkResp,
    SessionKillReq, SessionReadReq, SessionReadResp, SessionSpawnReq, SessionWriteReq,
    SpaceApprovalEditConfirmReq, SpaceApprovalEditConfirmResp, SpaceCreateReq, SpaceDagAppendReq,
    SpaceDagAppendResp, SpaceDagSyncReq, SpaceDagSyncResp, SpaceListReq, SpaceListResp,
    SpaceMemberRemoveReq, SpaceRoleGrantReq, SpaceRotateEpochReq, SpaceSummaryDto, SubagentDto,
    SubagentKillReq, SubagentKillResp, SubagentMessageReq, SubagentMessageResp, SubagentSpawnReq,
    SwarmEventSubscribeRequest, SwarmPushEvent, TaskCreateReq, TaskRecord, TaskUpdateReq,
    ThreadArchiveReq, ThreadCheckpointCreateReq, ThreadCheckpointListReq, ThreadCheckpointRecord,
    ThreadCheckpointRevertReq, ThreadCheckpointRevertResp, ThreadCreateReq, ThreadHandoffReq,
    ThreadHandoffResp, ThreadQueueItem, ThreadQueueListReq, ThreadQueuePushReq, ThreadRecord,
    ThreadSettleReq, ThreadSwitchModelReq, ThreadUnsettleReq, UsageSummaryResp, VerifySelfTestResp,
    VerifyStatusResp, ViewportFramePullReq, ViewportFramePullResp, ViewportInputSendReq,
    ViewportInputSendResp, ViewportSessionCloseReq, ViewportSessionCloseResp, ViewportSessionDto,
    ViewportSessionOpenReq, ViewportTakeoverReq, ViewportTakeoverResumeReq, VoiceSessionReq,
    VoiceSessionResp, WebviewHealthResp, WebviewRestartReq, WebviewRestartResp,
    WorkDispatchRequest, WorkDispatchResponse, WorkerDoneReq, WorkerStartReq,
    WorktreeCardUpdateReq, WorktreeCommitReq, WorktreeCommitResp, WorktreeCreateReq,
    WorktreeDiffReq, WorktreeDiffResp, WorktreePrDraftReq, WorktreePrDraftResp, WorktreePushReq,
    WorktreePushResp, WorktreeRecord, WorktreeRemoveReq,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

/// Maximum records returned per daemon snapshot list (`worktrees`, `runs`, `approvals`, `sessions`).
pub const MAX_DAEMON_ITEMS: usize = 128;
/// Maximum swarm push events returned per subscribe drain (`0x013A`/`0x013B`).
pub const MAX_SWARM_EVENTS: usize = 64;
/// Maximum tasks accepted in one web `/work` dispatch manifest.
pub const MAX_SWARM_TASKS: usize = 64;
/// Maximum UTF-8 length of a web `/work` or `/loop` `verify_cmd`.
pub const MAX_SWARM_VERIFY_CMD_BYTES: usize = 1_024;
const MAX_SWARM_GLOB_BYTES: usize = 256;
/// Maximum UTF-8 payload accepted by a single PTY write RPC (`4096` bytes).
pub const MAX_PTY_WRITE_BYTES: usize = 4096;
/// Maximum UTF-8 payload requested or returned by a single PTY read RPC (`64 KiB`).
pub const MAX_PTY_READ_BYTES: usize = 65_536;
/// Maximum UTF-8 payload returned by a worktree diff RPC (`128 KiB`).
pub const MAX_WORKTREE_DIFF_BYTES: usize = 131_072;
/// Maximum `plan/` items or diagnostics surfaced per list/mutate RPC (`512`).
pub const MAX_PLAN_LIST_ITEMS: usize = 512;
const MAX_ID_BYTES: usize = 128;
const MAX_NOTE_BYTES: usize = 512;
const MAX_PROGRAM_BYTES: usize = 256;
const MAX_CWD_BYTES: usize = 1_024;
const MAX_PTY_ARGS: usize = 32;
const MAX_PTY_ARG_BYTES: usize = 512;
const MAX_PTY_DIM: u16 = 512;
const MAX_PLAN_DEPENDS_ON: usize = 64;
const MAX_PLAN_LABELS: usize = 16;
const MAX_PLAN_LABEL_BYTES: usize = 64;
#[cfg(unix)]
const MAX_WORKER_SUMMARY_BYTES: usize = 1_024;
#[cfg(unix)]
const MAX_MCP_SERVERS: usize = 16;
#[cfg(unix)]
const MAX_MCP_TOOLS: usize = 128;
#[cfg(unix)]
const MAX_MCP_STDERR_BYTES: usize = 512;
#[cfg(unix)]
const MAX_MCP_GRANTS: usize = 64;
#[cfg(unix)]
const MAX_MCP_RESULT_BYTES: usize = 8 * 1024;
#[cfg(unix)]
const MAX_PLAN_BODY_BYTES: usize = 32 * 1024;

#[cfg(unix)]
fn sanitize_mcp_grant(grant: &mut McpGrantDto) {
    grant.session_id = sanitize_inline_label(&grant.session_id, MAX_ID_BYTES);
    grant.server_id = sanitize_inline_label(&grant.server_id, MAX_ID_BYTES);
    grant.tool_name = sanitize_inline_label(&grant.tool_name, MAX_ID_BYTES);
    grant.schema_digest_hex = sanitize_inline_label(&grant.schema_digest_hex, 64);
    grant.tool_fingerprint_hex = sanitize_inline_label(&grant.tool_fingerprint_hex, 64);
}

#[cfg(unix)]
fn sanitize_mcp_grants_list(resp: &mut McpGrantsListResp) {
    resp.grants.truncate(MAX_MCP_GRANTS);
    for g in &mut resp.grants {
        sanitize_mcp_grant(g);
    }
}

#[cfg(unix)]
fn sanitize_mcp_call(resp: &mut McpCallResp) {
    resp.server_id = sanitize_inline_label(&resp.server_id, MAX_ID_BYTES);
    resp.tool_name = sanitize_inline_label(&resp.tool_name, MAX_ID_BYTES);
    resp.session_id = sanitize_inline_label(&resp.session_id, MAX_ID_BYTES);
    resp.schema_digest_hex = sanitize_inline_label(&resp.schema_digest_hex, 64);
    resp.tool_fingerprint_hex = sanitize_inline_label(&resp.tool_fingerprint_hex, 64);
    resp.policy_verdict = sanitize_inline_label(&resp.policy_verdict, 64);
    let clean_result = sanitize_terminal_output(&resp.result_json);
    let (bounded, was_truncated) = truncate_utf8_bytes(&clean_result, MAX_MCP_RESULT_BYTES);
    resp.result_json = bounded.to_owned();
    resp.truncated |= was_truncated;
    resp.error = resp
        .error
        .take()
        .map(|e| sanitize_inline_label(&e, MAX_WORKER_SUMMARY_BYTES));
    resp.stderr_tail = resp
        .stderr_tail
        .take()
        .map(|s| sanitize_inline_label(&s, MAX_MCP_STDERR_BYTES));
}

#[cfg(unix)]
fn sanitize_mcp_status(resp: &mut McpStatusResp) {
    resp.protocol_version = sanitize_inline_label(&resp.protocol_version, 32);
    resp.last_diagnostic = resp
        .last_diagnostic
        .take()
        .map(|d| sanitize_inline_label(&d, MAX_WORKER_SUMMARY_BYTES));
    resp.servers.truncate(MAX_MCP_SERVERS);
    for srv in &mut resp.servers {
        srv.server_id = sanitize_inline_label(&srv.server_id, MAX_ID_BYTES);
        srv.lifecycle = sanitize_inline_label(&srv.lifecycle, 32);
        srv.last_error = srv
            .last_error
            .take()
            .map(|e| sanitize_inline_label(&e, MAX_WORKER_SUMMARY_BYTES));
        srv.stderr_tail = srv
            .stderr_tail
            .take()
            .map(|s| sanitize_inline_label(&s, MAX_MCP_STDERR_BYTES));
    }
    resp.tools.truncate(MAX_MCP_TOOLS);
    for tool in &mut resp.tools {
        tool.server_id = sanitize_inline_label(&tool.server_id, MAX_ID_BYTES);
        tool.name = sanitize_inline_label(&tool.name, MAX_ID_BYTES);
        tool.description = sanitize_inline_label(&tool.description, MAX_WORKER_SUMMARY_BYTES);
    }
}

#[cfg(unix)]
fn sanitize_mcp_probe(resp: &mut McpProbeResp) {
    resp.protocol_version = sanitize_inline_label(&resp.protocol_version, 32);
    resp.summary = sanitize_inline_label(&resp.summary, MAX_WORKER_SUMMARY_BYTES);
    resp.servers.truncate(MAX_MCP_SERVERS);
    for srv in &mut resp.servers {
        srv.server_id = sanitize_inline_label(&srv.server_id, MAX_ID_BYTES);
        srv.lifecycle = sanitize_inline_label(&srv.lifecycle, 32);
        srv.last_error = srv
            .last_error
            .take()
            .map(|e| sanitize_inline_label(&e, MAX_WORKER_SUMMARY_BYTES));
        srv.stderr_tail = srv
            .stderr_tail
            .take()
            .map(|s| sanitize_inline_label(&s, MAX_MCP_STDERR_BYTES));
    }
    resp.tools.truncate(MAX_MCP_TOOLS);
    for tool in &mut resp.tools {
        tool.server_id = sanitize_inline_label(&tool.server_id, MAX_ID_BYTES);
        tool.name = sanitize_inline_label(&tool.name, MAX_ID_BYTES);
        tool.description = sanitize_inline_label(&tool.description, MAX_WORKER_SUMMARY_BYTES);
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

fn sanitize_inline_label(raw: &str, max_bytes: usize) -> String {
    let stripped: String = raw
        .chars()
        .filter(|c| !c.is_control() && !srx_policy::is_invisible_format(*c))
        .collect();
    let (redacted, _) = LinearSecretMatcher::new().redact(&stripped);
    truncate_utf8_bytes(&redacted, max_bytes).0.to_owned()
}

fn validate_identifier(val: &str, label: &str) -> Result<(), WebError> {
    if val.trim().is_empty()
        || val.len() > MAX_ID_BYTES
        || val
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return Err(WebError::BadRequest(format!(
            "Invalid {label}: must be 1..={MAX_ID_BYTES} bytes with no control or invisible characters."
        )));
    }
    Ok(())
}

pub(crate) fn validate_worktree_identifier(val: &str, label: &str) -> Result<(), WebError> {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ID_BYTES
        || trimmed.contains("..")
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || srx_policy::is_invisible_format(c)
                || matches!(c, '/' | '\\')
        })
    {
        return Err(WebError::BadRequest(format!(
            "Invalid {label}: must be 1..={MAX_ID_BYTES} bytes with no whitespace, path separators, traversal, or control characters."
        )));
    }
    Ok(())
}

fn validate_text_payload(
    val: &str,
    label: &str,
    max_bytes: usize,
    require_nonempty: bool,
) -> Result<(), WebError> {
    if (require_nonempty && val.trim().is_empty())
        || val.len() > max_bytes
        || val.chars().any(|c| {
            srx_policy::is_invisible_format(c)
                || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        })
    {
        return Err(WebError::BadRequest(format!(
            "Invalid {label}: exceeds {max_bytes} bytes or contains forbidden characters."
        )));
    }
    Ok(())
}

const MAX_GATE_OPTIONS: usize = 8;
const MAX_REF_BYTES: usize = 256;
const MAX_TASK_SPEC_BYTES: usize = 16_384;
const MAX_WORKER_CMD_ARGS: usize = 64;
const MAX_WORKER_CMD_ARG_BYTES: usize = 4_096;
const MAX_INJECT_PROMPT_BYTES: usize = 16_384;
const MAX_MAILBOX_BODY_BYTES: usize = 256 * 1024;

#[cfg(unix)]
fn sanitize_gate_record(gate: &mut GateRecord) {
    gate.id = sanitize_inline_label(&gate.id, MAX_ID_BYTES);
    gate.run_id = sanitize_inline_label(&gate.run_id, MAX_ID_BYTES);
    gate.task_id = gate
        .task_id
        .take()
        .map(|t| sanitize_inline_label(&t, MAX_ID_BYTES));
    gate.question = sanitize_inline_label(&gate.question, MAX_WORKER_SUMMARY_BYTES);
    gate.options.truncate(MAX_GATE_OPTIONS);
    gate.options = gate
        .options
        .iter()
        .map(|o| sanitize_inline_label(o, MAX_ID_BYTES))
        .collect();
    gate.decision = gate
        .decision
        .take()
        .map(|d| sanitize_inline_label(&d, MAX_ID_BYTES));
    gate.resolved_by = gate
        .resolved_by
        .take()
        .map(|a| sanitize_inline_label(&a, MAX_ID_BYTES));
    gate.note = gate
        .note
        .take()
        .map(|n| sanitize_inline_label(&n, MAX_NOTE_BYTES));
}

#[cfg(unix)]
fn sanitize_task_record(task: &mut TaskRecord) {
    task.id = sanitize_inline_label(&task.id, MAX_ID_BYTES);
    task.run_id = sanitize_inline_label(&task.run_id, MAX_ID_BYTES);
    task.title = sanitize_inline_label(&task.title, MAX_ID_BYTES);
    task.spec = sanitize_inline_label(&task.spec, MAX_WORKER_SUMMARY_BYTES);
    task.depends_on.truncate(MAX_DAEMON_ITEMS);
    task.depends_on = task
        .depends_on
        .iter()
        .map(|d| sanitize_inline_label(d, MAX_ID_BYTES))
        .collect();
    task.note = task
        .note
        .take()
        .map(|n| sanitize_inline_label(&n, MAX_NOTE_BYTES));
}

#[cfg(unix)]
fn sanitize_dispatch_record(disp: &mut DispatchRecord) {
    disp.dispatch_id = sanitize_inline_label(&disp.dispatch_id, MAX_ID_BYTES);
    disp.run_id = sanitize_inline_label(&disp.run_id, MAX_ID_BYTES);
    disp.task_id = sanitize_inline_label(&disp.task_id, MAX_ID_BYTES);
    disp.worktree_id = disp
        .worktree_id
        .take()
        .map(|w| sanitize_inline_label(&w, MAX_ID_BYTES));
    disp.session_id = disp
        .session_id
        .take()
        .map(|s| sanitize_inline_label(&s, MAX_ID_BYTES));
    disp.agent = sanitize_inline_label(&disp.agent, MAX_ID_BYTES);
    disp.status = sanitize_inline_label(&disp.status, 32);
    disp.summary = disp
        .summary
        .take()
        .map(|s| sanitize_inline_label(&s, MAX_WORKER_SUMMARY_BYTES));
}

#[cfg(unix)]
fn sanitize_mailbox_message(msg: &mut MailboxMessage) {
    msg.id = sanitize_inline_label(&msg.id, MAX_ID_BYTES);
    msg.run_id = sanitize_inline_label(&msg.run_id, MAX_ID_BYTES);
    msg.sender = sanitize_inline_label(&msg.sender, MAX_ID_BYTES);
    msg.recipient = sanitize_inline_label(&msg.recipient, MAX_ID_BYTES);
    msg.body = sanitize_inline_label(&msg.body, MAX_WORKER_SUMMARY_BYTES);
}

#[cfg(unix)]
fn sanitize_pair_record(pair: &mut PairedDeviceRecord, redact_ticket: bool) {
    pair.id = sanitize_inline_label(&pair.id, MAX_ID_BYTES);
    pair.surface = sanitize_inline_label(&pair.surface, 32);
    if redact_ticket {
        pair.ticket_code = String::new();
    } else {
        pair.ticket_code = sanitize_inline_label(&pair.ticket_code, MAX_ID_BYTES);
    }
}

fn validate_optional_ref(val: Option<&str>, label: &str) -> Result<(), WebError> {
    if let Some(raw) = val
        && (raw.trim().is_empty() || raw.len() > MAX_REF_BYTES || raw.chars().any(char::is_control))
    {
        return Err(WebError::BadRequest(format!(
            "Invalid {label}: must be 1..={MAX_REF_BYTES} bytes with no control characters."
        )));
    }
    Ok(())
}

fn validate_pair_surface(surface: &str) -> Result<(), WebError> {
    if !matches!(surface, "mobile" | "tablet" | "tv" | "web" | "desktop") {
        return Err(WebError::BadRequest(format!(
            "Invalid pair surface '{surface}'. Expected mobile, tablet, tv, web, or desktop."
        )));
    }
    Ok(())
}

fn validate_approval_req(req: &ApprovalDecideReq) -> Result<(), WebError> {
    validate_identifier(&req.approval_id, "approval_id")?;
    validate_identifier(&req.actor, "actor")?;
    if let Some(note) = req.note.as_deref()
        && (note.len() > MAX_NOTE_BYTES || note.chars().any(char::is_control))
    {
        return Err(WebError::BadRequest(format!(
            "Invalid note: must be <= {MAX_NOTE_BYTES} bytes with no control characters."
        )));
    }
    Ok(())
}

fn validate_run_req(req: &RunUpdateReq) -> Result<(), WebError> {
    validate_identifier(&req.run_id, "run_id")?;
    if !matches!(req.status.as_str(), "active" | "stopped" | "completed") {
        return Err(WebError::BadRequest(format!(
            "Invalid run status '{}'. Expected active, stopped, or completed.",
            req.status
        )));
    }
    Ok(())
}

fn validate_spawn_req(req: &SessionSpawnReq) -> Result<(), WebError> {
    if let Some(wt) = req.worktree_id.as_deref() {
        validate_identifier(wt, "worktree_id")?;
    }
    if let Some(prog) = req.program.as_deref()
        && (prog.trim().is_empty()
            || prog.len() > MAX_PROGRAM_BYTES
            || prog.chars().any(char::is_control))
    {
        return Err(WebError::BadRequest(format!(
            "Invalid program: must be 1..={MAX_PROGRAM_BYTES} bytes with no control characters."
        )));
    }
    if let Some(cwd) = req.cwd.as_deref()
        && (cwd.trim().is_empty()
            || cwd.len() > MAX_CWD_BYTES
            || cwd.chars().any(char::is_control)
            || Path::new(cwd)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)))
    {
        return Err(WebError::BadRequest(format!(
            "Invalid cwd: must be 1..={MAX_CWD_BYTES} bytes with no control characters or parent traversal."
        )));
    }
    if req.args.len() > MAX_PTY_ARGS {
        return Err(WebError::BadRequest(format!(
            "Invalid args: at most {MAX_PTY_ARGS} arguments allowed."
        )));
    }
    for arg in &req.args {
        if arg.len() > MAX_PTY_ARG_BYTES || arg.chars().any(char::is_control) {
            return Err(WebError::BadRequest(format!(
                "Invalid arg: each argument must be <= {MAX_PTY_ARG_BYTES} bytes with no control characters."
            )));
        }
    }
    if let Some(cols) = req.cols
        && (cols == 0 || cols > MAX_PTY_DIM)
    {
        return Err(WebError::BadRequest(format!(
            "Invalid cols: must be 1..={MAX_PTY_DIM}."
        )));
    }
    if let Some(rows) = req.rows
        && (rows == 0 || rows > MAX_PTY_DIM)
    {
        return Err(WebError::BadRequest(format!(
            "Invalid rows: must be 1..={MAX_PTY_DIM}."
        )));
    }
    Ok(())
}

fn validate_read_req(req: &SessionReadReq) -> Result<(), WebError> {
    validate_identifier(&req.session_id, "session_id")?;
    if let Some(max_bytes) = req.max_bytes
        && (max_bytes == 0 || max_bytes > MAX_PTY_READ_BYTES)
    {
        return Err(WebError::BadRequest(format!(
            "Invalid max_bytes: must be 1..={MAX_PTY_READ_BYTES}."
        )));
    }
    Ok(())
}

fn validate_write_req(req: &SessionWriteReq) -> Result<(), WebError> {
    validate_identifier(&req.session_id, "session_id")?;
    if req.data_utf8.is_empty()
        || req.data_utf8.len() > MAX_PTY_WRITE_BYTES
        || req.data_utf8.contains('\0')
    {
        return Err(WebError::BadRequest(format!(
            "Invalid PTY write payload: must be 1..={MAX_PTY_WRITE_BYTES} bytes with no NUL bytes."
        )));
    }
    Ok(())
}

/// Maximum donor pause duration accepted by mesh intent RPCs (`24 h`).
pub const MAX_MESH_PAUSE_SECS: u64 = 86_400;

/// Live control-plane snapshot fetched from `srxd` over `client.sock`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DaemonSnapshot {
    pub connected: bool,
    pub status_message: String,
    pub worktrees: Vec<WorktreeRecord>,
    pub runs: Vec<RunRecord>,
    pub approvals: Vec<PendingApprovalRecord>,
    pub sessions: Vec<LiveSessionInfo>,
    pub index_status: Option<IndexStatusResp>,
    pub verify_status: Option<VerifyStatusResp>,
    pub relay_status: Option<RelayStatusResp>,
    pub mcp_status: Option<McpStatusResp>,
    pub mcp_grants: Vec<McpGrantDto>,
    pub protocol_surface: srx_proto::ProtocolSurfaceState,
    pub gates: Vec<GateRecord>,
    pub tasks: Vec<TaskRecord>,
    pub dispatches: Vec<DispatchRecord>,
    pub paired_devices: Vec<PairedDeviceRecord>,
    pub swarm_events: Vec<SwarmPushEvent>,
    pub usage_model: String,
    pub circuit_breaker_state: String,
    pub usage_summary: Option<UsageSummaryResp>,
    pub quota_summary: Option<srx_proto::QuotaSummaryResp>,
    pub pool_status: Option<srx_proto::PoolStatusResp>,
    pub host_discovery: Option<srx_proto::HostDiscoveryStatusResp>,
    pub host_usage_rollup: Option<srx_proto::HostUsageRollupResp>,
    pub schedule_count: usize,
    pub subagent_count: usize,
    pub customization_count: usize,
    pub schedules: Vec<ScheduleRecord>,
    pub subagents: Vec<SubagentDto>,
    pub customizations: CustomizationListResp,
    pub antigravity_settings: Option<AntigravitySettingsDto>,
    pub plugins_safe_mode: bool,
    pub plugins: Vec<srx_proto::PluginSummaryDto>,
    pub plugin_slots: Vec<srx_proto::UiSlotTree>,
    pub threads: Vec<ThreadRecord>,
    pub thread_checkpoints: Vec<ThreadCheckpointRecord>,
    pub thread_queue: Vec<ThreadQueueItem>,
    pub pending_device_approvals: usize,
    pub settings_preset: String,
    pub sandbox_enabled: bool,
    pub chat_sessions: Vec<ChatSessionRecord>,
    pub pinned_ids: Vec<String>,
    pub diff_comments: Vec<DiffCommentRecord>,
    pub machines: Vec<MachineRecord>,
    pub auth_accounts: Vec<AuthAccountSummaryDto>,
    pub airgap_view: AirgapSurfaceView,
    pub proximity_view: ProximitySurfaceView,
    pub mesh_banner: MeshBannerState,
    pub identity_view: IdentityStatusView,
    pub identity_detail: IdentityDetailView,
}

impl DaemonSnapshot {
    /// Filters sensitive Sharbh Identity fields for read-only `TV/Kiosk` sessions.
    #[must_use]
    pub fn for_kiosk(&self) -> Self {
        Self {
            identity_view: self.identity_view.for_kiosk(),
            identity_detail: self.identity_detail.for_kiosk(),
            host_discovery: None,
            host_usage_rollup: None,
            ..self.clone()
        }
    }
}

fn is_forbidden_web_glob(glob: &str) -> bool {
    let trimmed = glob.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SWARM_GLOB_BYTES
        || trimmed.chars().any(char::is_control)
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
    {
        return true;
    }
    let norm = trimmed.replace('\\', "/");
    let mut first_seg: Option<String> = None;
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return true;
        }
        if first_seg.is_none() {
            first_seg = Some(seg.to_ascii_lowercase());
        }
    }
    matches!(first_seg.as_deref(), None | Some("plan" | "**"))
}

fn validate_verify_cmd(cmd: &str) -> Result<(), WebError> {
    let trimmed = cmd.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SWARM_VERIFY_CMD_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(WebError::BadRequest(format!(
            "Invalid verify_cmd: must be 1..={MAX_SWARM_VERIFY_CMD_BYTES} bytes with no control characters."
        )));
    }
    Ok(())
}

fn validate_work_dispatch_req(req: &WorkDispatchRequest) -> Result<(), WebError> {
    validate_identifier(&req.manifest.epic_key, "epic_key")?;
    if req.manifest.tasks.is_empty() || req.manifest.tasks.len() > MAX_SWARM_TASKS {
        return Err(WebError::BadRequest(format!(
            "Invalid tasks: must contain 1..={MAX_SWARM_TASKS} tasks."
        )));
    }
    if req.manifest.max_concurrency == 0 {
        return Err(WebError::BadRequest(
            "Invalid max_concurrency: must be at least 1.".to_owned(),
        ));
    }
    if let Some(preset) = req.preset.as_deref() {
        validate_identifier(preset, "preset")?;
    }
    let mut seen_keys = BTreeSet::new();
    for task in &req.manifest.tasks {
        validate_identifier(&task.key, "task.key")?;
        if !seen_keys.insert(task.key.as_str()) {
            return Err(WebError::BadRequest(format!(
                "Duplicate task key '{}'.",
                task.key
            )));
        }
        validate_verify_cmd(&task.verify_cmd)?;
        for dep in &task.depends_on {
            validate_identifier(dep, "depends_on")?;
        }
        for glob in &task.owned_globs {
            if is_forbidden_web_glob(glob) {
                return Err(WebError::BadRequest(format!(
                    "Forbidden owned_glob '{glob}': cannot escape workspace or target plan/**."
                )));
            }
        }
    }
    Ok(())
}

fn validate_loop_start_req(req: &LoopStartRequest) -> Result<(), WebError> {
    validate_identifier(&req.task_key, "task_key")?;
    validate_verify_cmd(&req.config.verify_cmd)?;
    if let Some(preset) = req.preset.as_deref() {
        validate_identifier(preset, "preset")?;
    }
    Ok(())
}

#[cfg(unix)]
fn sanitize_swarm_event(ev: &mut SwarmPushEvent) {
    ev.kind = sanitize_inline_label(&ev.kind, MAX_ID_BYTES);
    ev.task_key = sanitize_inline_label(&ev.task_key, MAX_ID_BYTES);
    ev.status = sanitize_inline_label(&ev.status, MAX_ID_BYTES);
    ev.summary = sanitize_inline_label(&ev.summary, MAX_NOTE_BYTES);
}

#[cfg(unix)]
fn sanitize_work_dispatch_resp(resp: &mut WorkDispatchResponse) {
    if let Some(err) = resp.error.take() {
        resp.error = Some(sanitize_inline_label(&err, MAX_NOTE_BYTES));
    }
    for task in &mut resp.task_results {
        task.task_key = sanitize_inline_label(&task.task_key, MAX_ID_BYTES);
        task.summary = sanitize_inline_label(&task.summary, MAX_NOTE_BYTES);
    }
}

#[cfg(unix)]
fn sanitize_loop_start_resp(resp: &mut LoopStartResponse) {
    resp.task_key = sanitize_inline_label(&resp.task_key, MAX_ID_BYTES);
    resp.status = sanitize_inline_label(&resp.status, MAX_ID_BYTES);
    if let Some(err) = resp.error.take() {
        resp.error = Some(sanitize_inline_label(&err, MAX_NOTE_BYTES));
    }
}

/// Strips ANSI CSI/OSC/DCS/SOS/PM/APC escape sequences, C1 controls, BiDi overrides, and unsafe controls, then redacts secrets.
pub fn sanitize_terminal_output(raw: &str) -> String {
    fn skip_string_seq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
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

    fn skip_csi_seq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
        for next in chars.by_ref() {
            if ('@'..='~').contains(&next) {
                break;
            }
        }
    }

    let mut cleaned = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    skip_csi_seq(&mut chars);
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    skip_string_seq(&mut chars);
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        match ch {
            '\u{009B}' => {
                skip_csi_seq(&mut chars);
                continue;
            }
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                skip_string_seq(&mut chars);
                continue;
            }
            c if srx_icons::is_bidi_control(c) => continue,
            '\n' | '\t' => cleaned.push(ch),
            c if !c.is_control() => cleaned.push(c),
            _ => {}
        }
    }
    let matcher = LinearSecretMatcher::new();
    let (redacted, _) = matcher.redact(&cleaned);
    redacted
}

fn is_valid_plan_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn validate_blake3_hex(hex: &str) -> Result<(), WebError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WebError::BadRequest(
            "Invalid expected_blake3_hex: must be 64 hex characters.".to_owned(),
        ));
    }
    Ok(())
}

fn validate_plan_mutation_op(op: &PlanMutationOp) -> Result<(), WebError> {
    let matcher = LinearSecretMatcher::new();
    let check_status = |st: &str| {
        if matches!(
            st,
            "backlog" | "todo" | "in_progress" | "in_review" | "blocked" | "done" | "cancelled"
        ) {
            Ok(())
        } else {
            Err(WebError::BadRequest(format!(
                "Invalid plan status '{st}'. Expected backlog, todo, in_progress, in_review, blocked, done, or cancelled."
            )))
        }
    };
    match op {
        PlanMutationOp::CreateTask {
            key,
            title,
            kind,
            status,
            priority,
            epic,
            depends_on,
            labels,
        } => {
            if !is_valid_plan_key(key) {
                return Err(WebError::BadRequest(format!("Invalid plan key '{key}'.")));
            }
            if title.trim().is_empty() || title.len() > 256 || title.chars().any(char::is_control) {
                return Err(WebError::BadRequest(
                    "Invalid plan title: must be 1..=256 bytes with no control characters."
                        .to_owned(),
                ));
            }
            if matcher.scan(title.as_bytes()) != srx_policy::ScrubStatus::Clean {
                return Err(WebError::BadRequest(
                    "Secret detected in plan title; mutation refused.".to_owned(),
                ));
            }
            if let Some(k) = kind.as_deref()
                && !matches!(k, "epic" | "task" | "bug" | "chore")
            {
                return Err(WebError::BadRequest(format!(
                    "Invalid plan kind '{k}'. Expected epic, task, bug, or chore."
                )));
            }
            if let Some(st) = status.as_deref() {
                check_status(st)?;
            }
            if let Some(p) = priority.as_deref()
                && !matches!(p, "p0" | "p1" | "p2" | "p3")
            {
                return Err(WebError::BadRequest(format!(
                    "Invalid plan priority '{p}'. Expected p0, p1, p2, or p3."
                )));
            }
            if let Some(ep) = epic.as_deref()
                && !is_valid_plan_key(ep)
            {
                return Err(WebError::BadRequest(format!("Invalid epic key '{ep}'.")));
            }
            if depends_on.len() > MAX_PLAN_DEPENDS_ON {
                return Err(WebError::BadRequest(format!(
                    "Invalid depends_on: at most {MAX_PLAN_DEPENDS_ON} dependencies allowed."
                )));
            }
            let mut seen_deps = std::collections::BTreeSet::new();
            for dep in depends_on {
                if !is_valid_plan_key(dep) {
                    return Err(WebError::BadRequest(format!(
                        "Invalid dependency key '{dep}'."
                    )));
                }
                if dep == key {
                    return Err(WebError::BadRequest(
                        "Task cannot depend on itself.".to_owned(),
                    ));
                }
                if !seen_deps.insert(dep.as_str()) {
                    return Err(WebError::BadRequest(format!(
                        "Duplicate dependency key '{dep}'."
                    )));
                }
            }
            if labels.len() > MAX_PLAN_LABELS {
                return Err(WebError::BadRequest(format!(
                    "Invalid labels: at most {MAX_PLAN_LABELS} labels allowed."
                )));
            }
            for label in labels {
                if label.trim().is_empty()
                    || label.len() > MAX_PLAN_LABEL_BYTES
                    || label.chars().any(char::is_control)
                {
                    return Err(WebError::BadRequest(format!(
                        "Invalid label: must be 1..={MAX_PLAN_LABEL_BYTES} bytes with no control characters."
                    )));
                }
                if matcher.scan(label.as_bytes()) != srx_policy::ScrubStatus::Clean {
                    return Err(WebError::BadRequest(
                        "Secret detected in plan label; mutation refused.".to_owned(),
                    ));
                }
            }
            Ok(())
        }
        PlanMutationOp::SetStatus {
            key,
            status,
            expected_blake3_hex,
        } => {
            if !is_valid_plan_key(key) {
                return Err(WebError::BadRequest(format!("Invalid plan key '{key}'.")));
            }
            if let Some(hex) = expected_blake3_hex.as_deref() {
                validate_blake3_hex(hex)?;
            }
            check_status(status)
        }
        PlanMutationOp::AddDep {
            key,
            blocker_key,
            expected_blake3_hex,
        } => {
            if !is_valid_plan_key(key) || !is_valid_plan_key(blocker_key) {
                return Err(WebError::BadRequest("Invalid plan key.".to_owned()));
            }
            if key == blocker_key {
                return Err(WebError::BadRequest(
                    "Task cannot depend on itself.".to_owned(),
                ));
            }
            if let Some(hex) = expected_blake3_hex.as_deref() {
                validate_blake3_hex(hex)?;
            }
            Ok(())
        }
        PlanMutationOp::RemoveDep {
            key,
            blocker_key,
            expected_blake3_hex,
        } => {
            if !is_valid_plan_key(key) || !is_valid_plan_key(blocker_key) {
                return Err(WebError::BadRequest("Invalid plan key.".to_owned()));
            }
            if let Some(hex) = expected_blake3_hex.as_deref() {
                validate_blake3_hex(hex)?;
            }
            Ok(())
        }
        PlanMutationOp::UpdateTask {
            key,
            title,
            priority,
            body_markdown,
            expected_blake3_hex,
        } => {
            if !is_valid_plan_key(key) {
                return Err(WebError::BadRequest(format!("Invalid plan key '{key}'.")));
            }
            if title.is_none() && priority.is_none() && body_markdown.is_none() {
                return Err(WebError::BadRequest(
                    "UpdateTask requires title, priority, or body_markdown.".to_owned(),
                ));
            }
            if let Some(t) = title.as_deref() {
                if t.trim().is_empty() || t.len() > 256 || t.chars().any(char::is_control) {
                    return Err(WebError::BadRequest(
                        "Invalid plan title: must be 1..=256 bytes with no control characters."
                            .to_owned(),
                    ));
                }
                if matcher.scan(t.as_bytes()) != srx_policy::ScrubStatus::Clean {
                    return Err(WebError::BadRequest(
                        "Secret detected in plan title; mutation refused.".to_owned(),
                    ));
                }
            }
            if let Some(p) = priority.as_deref()
                && !matches!(p, "p0" | "p1" | "p2" | "p3")
            {
                return Err(WebError::BadRequest(format!(
                    "Invalid plan priority '{p}'. Expected p0, p1, p2, or p3."
                )));
            }
            if let Some(body) = body_markdown.as_deref() {
                const MAX_PLAN_BODY_BYTES: usize = 32 * 1024;
                if body.len() > MAX_PLAN_BODY_BYTES
                    || body
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                {
                    return Err(WebError::BadRequest(
                        "Invalid body_markdown: max 32 KiB with no unsafe control chars."
                            .to_owned(),
                    ));
                }
                if matcher.scan(body.as_bytes()) != srx_policy::ScrubStatus::Clean {
                    return Err(WebError::BadRequest(
                        "Secret detected in body_markdown; mutation refused.".to_owned(),
                    ));
                }
            }
            if let Some(hex) = expected_blake3_hex.as_deref() {
                validate_blake3_hex(hex)?;
            }
            Ok(())
        }
        PlanMutationOp::DeleteTask {
            key,
            expected_blake3_hex,
        } => {
            if !is_valid_plan_key(key) {
                return Err(WebError::BadRequest(format!("Invalid plan key '{key}'.")));
            }
            if let Some(hex) = expected_blake3_hex.as_deref() {
                validate_blake3_hex(hex)?;
            }
            Ok(())
        }
    }
}

#[cfg(unix)]
fn sanitize_schedule_record(rec: &mut ScheduleRecord) {
    rec.automation_id = sanitize_inline_label(&rec.automation_id, MAX_ID_BYTES);
    rec.repo_root = sanitize_inline_label(&rec.repo_root, MAX_CWD_BYTES);
    rec.cron_expr = sanitize_inline_label(&rec.cron_expr, MAX_ID_BYTES);
    rec.prompt_text = sanitize_inline_label(&rec.prompt_text, MAX_WORKER_SUMMARY_BYTES);
}

#[cfg(unix)]
fn sanitize_usage_summary(usage: &mut UsageSummaryResp) {
    usage.active_model = sanitize_inline_label(&usage.active_model, MAX_ID_BYTES);
    usage.circuit_breaker_state = sanitize_inline_label(&usage.circuit_breaker_state, 64);
}

#[cfg(unix)]
fn sanitize_quota_summary(q: &mut srx_proto::QuotaSummaryResp) {
    q.active_provider = q
        .active_provider
        .take()
        .map(|s| sanitize_inline_label(&s, 64));
    q.active_account_fp = q
        .active_account_fp
        .take()
        .map(|s| sanitize_inline_label(&s, 32));
    q.windows.truncate(MAX_DAEMON_ITEMS);
    for w in &mut q.windows {
        w.account_fp = sanitize_inline_label(&w.account_fp, 32);
        w.provider = sanitize_inline_label(&w.provider, 64);
        w.handle_label = sanitize_inline_label(&w.handle_label, 64);
        w.window_kind = sanitize_inline_label(&w.window_kind, 32);
        w.billing_class = sanitize_inline_label(&w.billing_class, 32);
        w.trust_ring = sanitize_inline_label(&w.trust_ring, 32);
        w.source = sanitize_inline_label(&w.source, 32);
    }
}

#[cfg(unix)]
fn sanitize_pool_status(p: &mut srx_proto::PoolStatusResp) {
    p.accounts.truncate(MAX_DAEMON_ITEMS);
    for a in &mut p.accounts {
        a.account_fp = sanitize_inline_label(&a.account_fp, 32);
        a.provider = sanitize_inline_label(&a.provider, 64);
        a.handle_label = sanitize_inline_label(&a.handle_label, 64);
        a.auth_kind = sanitize_inline_label(&a.auth_kind, 32);
        a.trust_ring = sanitize_inline_label(&a.trust_ring, 32);
        a.status = sanitize_inline_label(&a.status, 32);
        a.reason_code = a.reason_code.take().map(|s| sanitize_inline_label(&s, 64));
    }
}

#[cfg(unix)]
fn sanitize_customization_entries(entries: &mut Vec<CustomizationEntryDto>) {
    entries.truncate(MAX_DAEMON_ITEMS);
    for entry in entries {
        entry.name = sanitize_inline_label(&entry.name, MAX_ID_BYTES);
        entry.path = sanitize_inline_label(&entry.path, MAX_CWD_BYTES);
        entry.scope = sanitize_inline_label(&entry.scope, 32);
        entry.trigger = entry
            .trigger
            .take()
            .map(|t| sanitize_inline_label(&t, MAX_ID_BYTES));
    }
}

#[cfg(unix)]
fn sanitize_customization_list(resp: &mut CustomizationListResp) {
    sanitize_customization_entries(&mut resp.rules);
    sanitize_customization_entries(&mut resp.skills);
    sanitize_customization_entries(&mut resp.plugins);
    sanitize_customization_entries(&mut resp.mcp_servers);
    sanitize_customization_entries(&mut resp.hooks);
    sanitize_customization_entries(&mut resp.sidecars);
}

#[cfg(unix)]
fn sanitize_browser_snapshot(snap: &mut BrowserSnapshotPayload) {
    snap.profile = sanitize_inline_label(&snap.profile, MAX_ID_BYTES);
    snap.elements.truncate(MAX_DAEMON_ITEMS);
    for el in &mut snap.elements {
        el.handle = sanitize_inline_label(&el.handle, 64);
        el.role = sanitize_inline_label(&el.role, 64);
        el.accessible_name = sanitize_inline_label(&el.accessible_name, MAX_NOTE_BYTES);
    }
}

#[cfg(unix)]
fn sanitize_browser_selection(sel: &mut BrowserSelectionPayload) {
    sel.profile = sanitize_inline_label(&sel.profile, MAX_ID_BYTES);
    sel.origin = sanitize_inline_label(&sel.origin, MAX_REF_BYTES);
    sel.element_handle = sanitize_inline_label(&sel.element_handle, 64);
    sel.role = sanitize_inline_label(&sel.role, 64);
    sel.text_snippet = sanitize_inline_label(&sel.text_snippet, MAX_WORKER_SUMMARY_BYTES);
    sel.screenshot_digest_hex = sel
        .screenshot_digest_hex
        .take()
        .map(|d| sanitize_inline_label(&d, 64));
}

#[cfg(unix)]
fn sanitize_browser_logs(logs: &mut BrowserLogsPayload) {
    logs.profile = sanitize_inline_label(&logs.profile, MAX_ID_BYTES);
    logs.console.truncate(MAX_DAEMON_ITEMS);
    for c in &mut logs.console {
        c.level = sanitize_inline_label(&c.level, 32);
        c.message = sanitize_inline_label(&c.message, MAX_WORKER_SUMMARY_BYTES);
    }
    logs.network.truncate(MAX_DAEMON_ITEMS);
    for n in &mut logs.network {
        n.method = sanitize_inline_label(&n.method, 16);
        n.url_origin = sanitize_inline_label(&n.url_origin, MAX_REF_BYTES);
    }
}

#[cfg(unix)]
fn sanitize_subagent_dto(sa: &mut SubagentDto) {
    sa.conversation_id = sanitize_inline_label(&sa.conversation_id, MAX_ID_BYTES);
    sa.type_name = sanitize_inline_label(&sa.type_name, 64);
    sa.role = sanitize_inline_label(&sa.role, 96);
    sa.state = sanitize_inline_label(&sa.state, 32);
    sa.workspace_mode = sanitize_inline_label(&sa.workspace_mode, 32);
}

#[cfg(unix)]
fn sanitize_learn_draft(d: &mut LearnDraftResp) {
    d.kind = sanitize_inline_label(&d.kind, 16);
    d.slug = sanitize_inline_label(&d.slug, 64);
    d.target_rel_path = sanitize_inline_label(&d.target_rel_path, MAX_REF_BYTES);
    d.content_sha256_hex = sanitize_inline_label(&d.content_sha256_hex, 64);
    d.markdown = sanitize_terminal_output(&d.markdown);
}

#[cfg(unix)]
fn sanitize_learn_apply(a: &mut LearnApplyResp) {
    a.target_rel_path = sanitize_inline_label(&a.target_rel_path, MAX_REF_BYTES);
    a.content_sha256_hex = sanitize_inline_label(&a.content_sha256_hex, 64);
}

#[cfg(unix)]
fn sanitize_antigravity_settings(s: &mut AntigravitySettingsDto) {
    s.active_model = sanitize_inline_label(&s.active_model, 96);
    s.thinking_level = sanitize_inline_label(&s.thinking_level, 16);
    s.preset = sanitize_inline_label(&s.preset, 32);
    s.non_workspace_file_access = sanitize_inline_label(&s.non_workspace_file_access, 16);
    s.internet_access = sanitize_inline_label(&s.internet_access, 16);
    s.default_thread_provider = sanitize_inline_label(&s.default_thread_provider, 64);
    s.default_thread_env_mode = sanitize_inline_label(&s.default_thread_env_mode, 16);
    s.default_prompt_delivery = sanitize_inline_label(&s.default_prompt_delivery, 16);
    s.default_pr_base_branch = sanitize_inline_label(&s.default_pr_base_branch, 96);
    s.default_agent_mode = sanitize_inline_label(&s.default_agent_mode, 16);
    s.theme_slug = sanitize_inline_label(&s.theme_slug, 64);
    s.diff_mode = sanitize_inline_label(&s.diff_mode, 16);
    s.keymap_mode = sanitize_inline_label(&s.keymap_mode, 16);
    s.command_allowlist.truncate(64);
    for item in &mut s.command_allowlist {
        *item = sanitize_inline_label(item, 128);
    }
    s.command_denylist.truncate(64);
    for item in &mut s.command_denylist {
        *item = sanitize_inline_label(item, 128);
    }
    s.browser_allowlist.truncate(64);
    for item in &mut s.browser_allowlist {
        *item = sanitize_inline_label(item, 128);
    }
}

#[cfg(unix)]
fn sanitize_session_fork(resp: &mut SessionForkResp) {
    resp.new_session_id = sanitize_inline_label(&resp.new_session_id, MAX_ID_BYTES);
    resp.parent_session_id = sanitize_inline_label(&resp.parent_session_id, MAX_ID_BYTES);
    resp.workspace_path = sanitize_inline_label(&resp.workspace_path, MAX_CWD_BYTES);
    resp.worktree_slug = resp
        .worktree_slug
        .take()
        .map(|s| sanitize_inline_label(&s, MAX_ID_BYTES));
}

#[cfg(unix)]
mod unix {
    use super::{
        DaemonSnapshot, MAX_DAEMON_ITEMS, MAX_ID_BYTES, MAX_PLAN_BODY_BYTES, MAX_PLAN_LABEL_BYTES,
        MAX_PLAN_LIST_ITEMS, MAX_PTY_READ_BYTES, MAX_PTY_WRITE_BYTES, MAX_WORKER_SUMMARY_BYTES,
        MAX_WORKTREE_DIFF_BYTES, sanitize_antigravity_settings, sanitize_browser_logs,
        sanitize_browser_selection, sanitize_browser_snapshot, sanitize_customization_list,
        sanitize_dispatch_record, sanitize_gate_record, sanitize_inline_label,
        sanitize_learn_apply, sanitize_learn_draft, sanitize_mailbox_message, sanitize_mcp_call,
        sanitize_mcp_grant, sanitize_mcp_grants_list, sanitize_mcp_probe, sanitize_mcp_status,
        sanitize_pair_record, sanitize_pool_status, sanitize_quota_summary,
        sanitize_schedule_record, sanitize_session_fork, sanitize_subagent_dto,
        sanitize_task_record, sanitize_terminal_output, sanitize_usage_summary,
        truncate_utf8_bytes, validate_identifier,
    };
    use crate::error::WebError;
    use serde::de::DeserializeOwned;
    use srx_policy::{LinearSecretMatcher, SecretMatcher};
    use srx_proto::{
        AntigravitySettingsDto, AntigravitySettingsUpdateReq, ApprovalDecideReq, AuthProviderReq,
        AuthProviderResp, BgTasksSummaryReq, BgTasksSummaryResp, BrowserActReq,
        BrowserAddToChatReq, BrowserCloseReq, BrowserCloseResp, BrowserHistoryReq,
        BrowserHistoryResp, BrowserInputReq, BrowserInputResp, BrowserLogsPayload, BrowserLogsReq,
        BrowserNavigateReq, BrowserOpenReq, BrowserResizeReq, BrowserSelectionPayload,
        BrowserSnapshotPayload, BrowserSnapshotReq, BrowserViewportResp, CMD_APPROVAL_DECIDE,
        CMD_APPROVAL_LIST, CMD_BG_TASKS_SUMMARY, CMD_BROWSER_ACT, CMD_BROWSER_ADD_TO_CHAT,
        CMD_BROWSER_CLOSE, CMD_BROWSER_HISTORY, CMD_BROWSER_INPUT, CMD_BROWSER_LOGS,
        CMD_BROWSER_NAVIGATE, CMD_BROWSER_OPEN, CMD_BROWSER_RESIZE, CMD_BROWSER_SNAPSHOT,
        CMD_CUSTOMIZATION_LIST, CMD_DESIGN_OVERLAY_STATE, CMD_DESIGN_SOURCEMAP_RESOLVE,
        CMD_GATE_CREATE, CMD_GATE_LIST, CMD_GATE_RESOLVE, CMD_ID_DEVICE_ADD, CMD_ID_DEVICE_LIST,
        CMD_ID_DEVICE_REVOKE, CMD_ID_FEDERATION_BIND, CMD_ID_FEDERATION_LIST,
        CMD_ID_FEDERATION_REVOKE, CMD_ID_LINK_TV, CMD_ID_PROFILE_LIST, CMD_ID_STATUS,
        CMD_INDEX_STATUS, CMD_LEARN_APPLY, CMD_LEARN_DRAFT, CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND,
        CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST, CMD_MCP_PROBE, CMD_MCP_REVOKE,
        CMD_MCP_STATUS, CMD_MEDIA_RENDER_PREVIEW, CMD_MEDIA_STAT_RANGE, CMD_PAIR_APPROVE,
        CMD_PAIR_CREATE, CMD_PAIR_LIST, CMD_PAIR_REVOKE, CMD_PING, CMD_PROTOCOL_SURFACE_GET,
        CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE,
        CMD_SCHEDULE_CREATE, CMD_SCHEDULE_DELETE, CMD_SCHEDULE_LIST, CMD_SCHEDULE_RUN_NOW,
        CMD_SCHEDULE_TOGGLE, CMD_SESSION_FORK, CMD_SESSION_KILL, CMD_SESSION_LIST,
        CMD_SESSION_READ, CMD_SESSION_SPAWN, CMD_SESSION_WRITE, CMD_SETTINGS_GET,
        CMD_SETTINGS_UPDATE, CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST, CMD_SUBAGENT_MESSAGE,
        CMD_SUBAGENT_SPAWN, CMD_TASK_CREATE, CMD_TASK_LIST, CMD_TASK_UPDATE, CMD_THREAD_ARCHIVE,
        CMD_THREAD_CHECKPOINT_CREATE, CMD_THREAD_CHECKPOINT_LIST, CMD_THREAD_CHECKPOINT_REVERT,
        CMD_THREAD_CREATE, CMD_THREAD_HANDOFF, CMD_THREAD_LIST, CMD_THREAD_QUEUE_LIST,
        CMD_THREAD_QUEUE_PUSH, CMD_THREAD_SETTLE, CMD_THREAD_SWITCH_MODEL, CMD_THREAD_UNSETTLE,
        CMD_USAGE_SUMMARY, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS, CMD_WEBVIEW_HEALTH,
        CMD_WEBVIEW_RESTART, CMD_WORKER_DONE, CMD_WORKER_LIST, CMD_WORKER_START,
        CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST,
        CMD_WORKTREE_PR_DRAFT, CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE, CMD_WORKTREE_UPDATE_CARD,
        ChatCompactReq, ChatCompactResp, ChatInboxCancelReq, ChatPromptReq, ChatPromptResp,
        ChatRevertReq, ChatRevertResp, ChatSessionCreateReq, ChatSessionDetailResp,
        ChatSessionExportResp, ChatSessionIdReq, ChatSessionListReq, ChatSessionMoveReq,
        ChatSessionRecord, ChatSessionUpdateReq, CustomizationListResp, DesignOverlayStateResp,
        DesignOverlayToggleReq, DesignSourcemapResolveReq, DesignSourcemapResolveResp,
        DiffCommentAddReq, DiffCommentListReq, DiffCommentRecord, DiffCommentResolveReq,
        DiffCommentResolveResp, DispatchRecord, GateCreateReq, GateListReq, GateRecord,
        GateResolveReq, GateResolveResp, IndexStatusResp, LearnApplyReq, LearnApplyResp,
        LearnDraftReq, LearnDraftResp, LiveSessionInfo, LocalRpcClient, MachineManageReq,
        MachineRecord, MailboxCheckReq, MailboxMessage, MailboxSendReq, McpCallReq, McpCallResp,
        McpGrantDto, McpGrantReq, McpGrantsListReq, McpGrantsListResp, McpProbeReq, McpProbeResp,
        McpRevokeReq, McpRevokeResp, McpStatusResp, MediaRenderPreviewReq, MediaRenderPreviewResp,
        MediaStatRangeReq, MediaStatRangeResp, PairApproveReq, PairCreateReq, PairRevokeReq,
        PairedDeviceRecord, PendingApprovalRecord, PinSyncReq, PinSyncResp, PlanGetRequest,
        PlanGetResponse, PlanListResponse, PlanMutationOp, PlanMutationResponse,
        PluginUiSlotActionReq, PluginUiSlotActionResp, RelayProbeResp, RelayStatusResp,
        RunCreateReq, RunRecord, RunUpdateReq, ScheduleCreateReq, ScheduleIdReq, ScheduleRecord,
        ScheduleToggleReq, SessionForkReq, SessionForkResp, SessionKillReq, SessionReadReq,
        SessionReadResp, SessionSpawnReq, SessionWriteReq, SocketPlane, SubagentDto,
        SubagentKillReq, SubagentKillResp, SubagentMessageReq, SubagentMessageResp,
        SubagentSpawnReq, TaskCreateReq, TaskListReq, TaskRecord, TaskUpdateReq, ThreadArchiveReq,
        ThreadCheckpointCreateReq, ThreadCheckpointListReq, ThreadCheckpointRecord,
        ThreadCheckpointRevertReq, ThreadCheckpointRevertResp, ThreadCreateReq, ThreadHandoffReq,
        ThreadHandoffResp, ThreadQueueItem, ThreadQueueListReq, ThreadQueuePushReq, ThreadRecord,
        ThreadSettleReq, ThreadSwitchModelReq, ThreadUnsettleReq, UsageSummaryResp,
        VerifySelfTestResp, VerifyStatusResp, VoiceSessionReq, VoiceSessionResp, WebviewHealthResp,
        WebviewRestartReq, WebviewRestartResp, WorkerDoneReq, WorkerListReq, WorkerStartReq,
        WorktreeCardUpdateReq, WorktreeCommitReq, WorktreeCommitResp, WorktreeCreateReq,
        WorktreeDiffReq, WorktreeDiffResp, WorktreePrDraftReq, WorktreePrDraftResp,
        WorktreePushReq, WorktreePushResp, WorktreeRecord, WorktreeRemoveReq, rpc_kind,
    };
    use std::os::unix::fs::FileTypeExt;
    use std::path::{Component, Path};

    pub(super) fn connect(state_dir: &Path) -> Result<LocalRpcClient, WebError> {
        connect_with_ext_caps(state_dir, &[])
    }

    pub(super) fn connect_with_ext_caps(
        state_dir: &Path,
        ext_caps: &[&str],
    ) -> Result<LocalRpcClient, WebError> {
        if state_dir.to_string_lossy().chars().any(char::is_control)
            || state_dir
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(WebError::Forbidden(
                "Daemon state directory path is invalid.".to_owned(),
            ));
        }
        let dir_meta = std::fs::symlink_metadata(state_dir).map_err(|_| {
            WebError::Forbidden("Daemon state directory is unavailable.".to_owned())
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(WebError::Forbidden(
                "Daemon state directory must be a non-symlink directory.".to_owned(),
            ));
        }
        let sock = state_dir.join("client.sock");
        if let Ok(sock_meta) = std::fs::symlink_metadata(&sock)
            && (sock_meta.file_type().is_symlink() || !sock_meta.file_type().is_socket())
        {
            return Err(WebError::Forbidden(
                "Daemon client.sock must be a real Unix socket.".to_owned(),
            ));
        }
        LocalRpcClient::connect_with_ext_caps(
            &sock,
            SocketPlane::Client,
            srx_proto::CapFlags::PTY_CURSOR_V1.bits()
                | srx_proto::CapFlags::BROWSER_VIEWPORT_V1.bits()
                | srx_proto::CapFlags::TEAM_SPACES_V1.bits(),
            ext_caps,
        )
        .map_err(|e| {
            // Keep the socket path and the system error in the server log, not in the page.
            eprintln!("srx-web: srxd is not available at {}: {e}", sock.display());
            WebError::ServiceUnavailable(
                "srxd is not available. If it does not run, start it on this machine with: srx daemon start".to_owned(),
            )
        })
    }

    pub(super) fn call_json<T: DeserializeOwned>(
        client: &mut LocalRpcClient,
        cmd: u16,
        body: &[u8],
    ) -> Result<T, WebError> {
        let raw = client.call_raw(cmd, body.to_vec()).map_err(|e| {
            let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
            WebError::BadRequest(format!("srxd RPC error ({cmd:#06x}): {msg}"))
        })?;
        serde_json::from_slice(&raw)
            .map_err(|e| WebError::BadRequest(format!("srxd JSON decode error ({cmd:#06x}): {e}")))
    }

    fn call_postcard<Req, Resp>(
        client: &mut LocalRpcClient,
        cmd: u16,
        req: &Req,
    ) -> Result<Resp, WebError>
    where
        Req: serde::Serialize,
        Resp: DeserializeOwned,
    {
        let body = postcard::to_allocvec(req)
            .map_err(|e| WebError::BadRequest(format!("srxd postcard encode ({cmd:#06x}): {e}")))?;
        let raw = client.call_raw(cmd, body).map_err(|e| {
            let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
            WebError::BadRequest(format!("srxd RPC error ({cmd:#06x}): {msg}"))
        })?;
        let (rep, rest): (Resp, &[u8]) = postcard::take_from_bytes(&raw)
            .map_err(|e| WebError::BadRequest(format!("srxd postcard decode ({cmd:#06x}): {e}")))?;
        if !rest.is_empty() {
            return Err(WebError::BadRequest(format!(
                "srxd postcard trailing bytes ({cmd:#06x})"
            )));
        }
        Ok(rep)
    }

    pub fn ptc_status(
        state_dir: &Path,
        req: &srx_proto::PtcStatusReq,
    ) -> Result<srx_proto::PtcStatusRep, WebError> {
        let mut client = connect(state_dir)?;
        call_postcard(&mut client, srx_proto::CMD_PTC_STATUS, req)
    }

    pub fn ptc_resume(
        state_dir: &Path,
        req: &srx_proto::PtcResumeReq,
    ) -> Result<srx_proto::PtcRunRep, WebError> {
        req.validate().map_err(WebError::BadRequest)?;
        let mut client = connect(state_dir)?;
        call_postcard(&mut client, srx_proto::CMD_PTC_RESUME, req)
    }

    pub fn ptc_rollback(
        state_dir: &Path,
        req: &srx_proto::PtcRollbackReq,
    ) -> Result<srx_proto::PtcRollbackRep, WebError> {
        req.validate().map_err(WebError::BadRequest)?;
        let mut client = connect(state_dir)?;
        call_postcard(&mut client, srx_proto::CMD_PTC_ROLLBACK, req)
    }

    pub fn ptc_read_span(
        state_dir: &Path,
        req: &srx_proto::PtcReadSpanReq,
    ) -> Result<srx_proto::PtcReadSpanRep, WebError> {
        req.validate().map_err(WebError::BadRequest)?;
        let mut client = connect(state_dir)?;
        call_postcard(&mut client, srx_proto::CMD_PTC_READ_SPAN, req)
    }

    pub fn query_snapshot(state_dir: Option<&Path>) -> DaemonSnapshot {
        let Some(dir) = state_dir else {
            return DaemonSnapshot {
                connected: false,
                status_message: "Standalone mode (pass --state-dir to bridge live srxd)".to_owned(),
                ..DaemonSnapshot::default()
            };
        };
        let mut client = match connect_with_ext_caps(
            dir,
            &[
                srx_proto::EXT_CAP_HOST_DISCOVERY_V1,
                srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1,
            ],
        ) {
            Ok(c) => c,
            Err(e) => {
                return DaemonSnapshot {
                    connected: false,
                    status_message: e.to_string(),
                    ..DaemonSnapshot::default()
                };
            }
        };
        let ping_bytes = match client.call_raw(CMD_PING, Vec::new()) {
            Ok(bytes) => bytes,
            Err(e) => {
                return DaemonSnapshot {
                    connected: false,
                    status_message: format!("srxd ping failed: {e}"),
                    ..DaemonSnapshot::default()
                };
            }
        };
        #[derive(serde::Deserialize)]
        struct PingEgressWire {
            #[serde(default)]
            egress_tier: Option<srx_proto::EgressTier>,
        }
        #[derive(serde::Deserialize)]
        struct ProximityStatusWire {
            #[serde(default)]
            active: bool,
            #[serde(default)]
            remaining_ttl_secs: u64,
            #[serde(default)]
            transport_mode: Option<String>,
            #[serde(default)]
            spool_queued: u32,
            #[serde(default)]
            spool_control: u32,
            #[serde(default)]
            spool_bulk: u32,
            #[serde(default)]
            spool_tombstones: u32,
        }
        let polled_egress = serde_json::from_slice::<PingEgressWire>(&ping_bytes)
            .ok()
            .and_then(|p| p.egress_tier);
        let matcher = LinearSecretMatcher::new();
        let mut worktrees: Vec<WorktreeRecord> =
            call_json(&mut client, CMD_WORKTREE_LIST, b"{}").unwrap_or_default();
        worktrees.truncate(MAX_DAEMON_ITEMS);
        for wt in &mut worktrees {
            wt.slug = matcher.redact(&wt.slug).0;
            wt.branch = matcher.redact(&wt.branch).0;
        }
        let mut runs: Vec<RunRecord> =
            call_json(&mut client, CMD_RUN_LIST, b"{}").unwrap_or_default();
        runs.truncate(MAX_DAEMON_ITEMS);
        for run in &mut runs {
            run.name = matcher.redact(&run.name).0;
        }
        let mut approvals: Vec<PendingApprovalRecord> =
            call_json(&mut client, CMD_APPROVAL_LIST, b"{}").unwrap_or_default();
        approvals.truncate(MAX_DAEMON_ITEMS);
        for ap in &mut approvals {
            ap.title = matcher.redact(&ap.title).0;
            ap.scope = matcher.redact(&ap.scope).0;
        }
        let mut sessions: Vec<LiveSessionInfo> =
            call_json(&mut client, CMD_SESSION_LIST, b"{}").unwrap_or_default();
        sessions.truncate(MAX_DAEMON_ITEMS);
        for sess in &mut sessions {
            sess.program = matcher.redact(&sess.program).0;
            sess.cwd = matcher.redact(&sess.cwd).0;
        }
        let mut index_status: Option<IndexStatusResp> =
            call_json(&mut client, CMD_INDEX_STATUS, &[]).ok();
        if let Some(ref mut idx) = index_status {
            idx.status_line = sanitize_inline_label(&idx.status_line, MAX_WORKER_SUMMARY_BYTES);
        }
        let mut verify_status: Option<VerifyStatusResp> =
            call_json(&mut client, CMD_VERIFY_STATUS, &[]).ok();
        if let Some(ref mut vst) = verify_status
            && let Some(ref ver) = vst.worker_version
        {
            vst.worker_version = Some(sanitize_inline_label(ver, MAX_WORKER_SUMMARY_BYTES));
        }
        let mut relay_status: Option<RelayStatusResp> =
            call_json(&mut client, CMD_RELAY_STATUS, &[]).ok();
        if let Some(ref mut rst) = relay_status
            && let Some(ref ver) = rst.worker_version
        {
            rst.worker_version = Some(sanitize_inline_label(ver, MAX_WORKER_SUMMARY_BYTES));
        }
        let mut mcp_status: Option<McpStatusResp> =
            call_json(&mut client, CMD_MCP_STATUS, &[]).ok();
        if let Some(ref mut mcp) = mcp_status {
            sanitize_mcp_status(mcp);
        }
        let mcp_grants = serde_json::to_vec(&McpGrantsListReq::default())
            .ok()
            .and_then(|body| {
                call_json::<McpGrantsListResp>(&mut client, CMD_MCP_GRANTS_LIST, &body).ok()
            })
            .map(|mut resp| {
                sanitize_mcp_grants_list(&mut resp);
                resp.grants
            })
            .unwrap_or_default();
        let protocol_surface = call_json::<srx_proto::ProtocolSurfaceSnapshotResp>(
            &mut client,
            CMD_PROTOCOL_SURFACE_GET,
            &[],
        )
        .map(|resp| srx_proto::ProtocolSurfaceState::sanitized_from(resp.state))
        .unwrap_or_default();
        let mut gates = Vec::new();
        for run in &runs {
            if gates.len() >= MAX_DAEMON_ITEMS {
                break;
            }
            if let Ok(body) = serde_json::to_vec(&GateListReq {
                run_id: run.id.clone(),
            }) && let Ok(mut run_gates) =
                call_json::<Vec<GateRecord>>(&mut client, CMD_GATE_LIST, &body)
            {
                for g in &mut run_gates {
                    sanitize_gate_record(g);
                }
                gates.extend(run_gates);
            }
        }
        gates.truncate(MAX_DAEMON_ITEMS);
        let mut tasks = Vec::new();
        for run in &runs {
            if tasks.len() >= MAX_DAEMON_ITEMS {
                break;
            }
            if let Ok(body) = serde_json::to_vec(&TaskListReq {
                run_id: run.id.clone(),
            }) && let Ok(mut run_tasks) =
                call_json::<Vec<TaskRecord>>(&mut client, CMD_TASK_LIST, &body)
            {
                for t in &mut run_tasks {
                    sanitize_task_record(t);
                }
                tasks.extend(run_tasks);
            }
        }
        tasks.truncate(MAX_DAEMON_ITEMS);
        let mut dispatches = Vec::new();
        for run in &runs {
            if dispatches.len() >= MAX_DAEMON_ITEMS {
                break;
            }
            if let Ok(body) = serde_json::to_vec(&WorkerListReq {
                run_id: run.id.clone(),
            }) && let Ok(mut run_dispatches) =
                call_json::<Vec<DispatchRecord>>(&mut client, CMD_WORKER_LIST, &body)
            {
                for disp in &mut run_dispatches {
                    sanitize_dispatch_record(disp);
                }
                dispatches.extend(run_dispatches);
            }
        }
        dispatches.truncate(MAX_DAEMON_ITEMS);
        let mut paired_devices: Vec<PairedDeviceRecord> =
            call_json(&mut client, CMD_PAIR_LIST, &[]).unwrap_or_default();
        paired_devices.truncate(MAX_DAEMON_ITEMS);
        for pair in &mut paired_devices {
            sanitize_pair_record(pair, true);
        }
        let mut usage_model = String::new();
        let mut circuit_breaker_state = String::new();
        let mut usage_summary = None;
        if let Ok(mut usage) = call_json::<UsageSummaryResp>(&mut client, CMD_USAGE_SUMMARY, &[]) {
            sanitize_usage_summary(&mut usage);
            usage_model = usage.active_model.clone();
            circuit_breaker_state = usage.circuit_breaker_state.clone();
            usage_summary = Some(usage);
        }
        let quota_summary =
            call_json::<srx_proto::QuotaSummaryResp>(&mut client, rpc_kind::CMD_QUOTA_SUMMARY, &[])
                .ok()
                .map(|mut q| {
                    sanitize_quota_summary(&mut q);
                    q
                });
        let pool_status =
            call_json::<srx_proto::PoolStatusResp>(&mut client, rpc_kind::CMD_POOL_STATUS, &[])
                .ok()
                .map(|mut p| {
                    sanitize_pool_status(&mut p);
                    p
                });
        // Reuse the snapshot connection: a second connection can block a serial peer.
        let host_discovery = host_discovery_on(&mut client, false).ok().flatten();
        let host_usage_rollup = host_usage_rollup_on(&mut client, false).ok().flatten();
        let schedules = call_json::<Vec<ScheduleRecord>>(&mut client, CMD_SCHEDULE_LIST, &[])
            .unwrap_or_default();
        let schedule_count = schedules.len();
        let subagents =
            call_json::<Vec<SubagentDto>>(&mut client, CMD_SUBAGENT_LIST, &[]).unwrap_or_default();
        let subagent_count = subagents.len();
        let customizations =
            call_json::<CustomizationListResp>(&mut client, CMD_CUSTOMIZATION_LIST, &[])
                .unwrap_or_default();
        let customization_count = customizations.rules.len()
            + customizations.skills.len()
            + customizations.plugins.len()
            + customizations.mcp_servers.len()
            + customizations.hooks.len()
            + customizations.sidecars.len();
        let antigravity_settings =
            call_json::<AntigravitySettingsDto>(&mut client, CMD_SETTINGS_GET, &[]).ok();
        let (plugins_safe_mode, plugins) =
            match call_json::<srx_proto::PluginListResp>(&mut client, rpc_kind::PLUGIN_LIST, &[]) {
                Ok(mut resp) => {
                    for p in &mut resp.plugins {
                        p.plugin_id = sanitize_terminal_output(&p.plugin_id);
                        p.scope = sanitize_terminal_output(&p.scope);
                        p.license_spdx = sanitize_terminal_output(&p.license_spdx);
                        p.source_uri = sanitize_terminal_output(&p.source_uri);
                    }
                    (resp.safe_mode, resp.plugins)
                }
                Err(_) => (false, Vec::new()),
            };
        let plugin_slots = call_json::<srx_proto::PluginUiSlotListResp>(
            &mut client,
            rpc_kind::PLUGIN_UI_SLOT_LIST,
            &[],
        )
        .map(|r| r.slots)
        .unwrap_or_default();
        let mut threads: Vec<ThreadRecord> =
            call_json(&mut client, CMD_THREAD_LIST, &[]).unwrap_or_default();
        threads.truncate(MAX_DAEMON_ITEMS);
        for t in &mut threads {
            t.title = sanitize_inline_label(&t.title, MAX_WORKER_SUMMARY_BYTES);
            t.provider = sanitize_inline_label(&t.provider, 64);
            t.model = sanitize_inline_label(&t.model, MAX_ID_BYTES);
        }
        let mut thread_checkpoints: Vec<ThreadCheckpointRecord> = Vec::new();
        let mut thread_queue: Vec<ThreadQueueItem> = Vec::new();
        for t in threads.iter().take(4) {
            if thread_checkpoints.len() < 16
                && let Ok(body) = serde_json::to_vec(&ThreadCheckpointListReq {
                    thread_id: t.id.clone(),
                })
                && let Ok(mut cps) = call_json::<Vec<ThreadCheckpointRecord>>(
                    &mut client,
                    CMD_THREAD_CHECKPOINT_LIST,
                    &body,
                )
            {
                for cp in &mut cps {
                    cp.label = sanitize_inline_label(&cp.label, MAX_WORKER_SUMMARY_BYTES);
                    cp.diff_summary =
                        sanitize_inline_label(&cp.diff_summary, MAX_WORKER_SUMMARY_BYTES);
                }
                thread_checkpoints.extend(cps);
            }
            if thread_queue.len() < 16
                && let Ok(body) = serde_json::to_vec(&ThreadQueueListReq {
                    thread_id: t.id.clone(),
                })
                && let Ok(mut items) =
                    call_json::<Vec<ThreadQueueItem>>(&mut client, CMD_THREAD_QUEUE_LIST, &body)
            {
                for item in &mut items {
                    item.prompt = sanitize_inline_label(&item.prompt, MAX_WORKER_SUMMARY_BYTES);
                }
                thread_queue.extend(items);
            }
        }
        thread_checkpoints.truncate(16);
        thread_queue.truncate(16);
        let pending_device_approvals = paired_devices
            .iter()
            .filter(|p| !p.revoked && !p.approved)
            .count();
        let mut settings_preset = String::new();
        let mut sandbox_enabled = true;
        if let Ok(mut s) = call_json::<AntigravitySettingsDto>(&mut client, CMD_SETTINGS_GET, &[]) {
            sanitize_antigravity_settings(&mut s);
            settings_preset = s.preset;
            sandbox_enabled = s.sandbox_enabled;
        }
        let mut chat_sessions: Vec<ChatSessionRecord> =
            call_json(&mut client, srx_proto::CMD_CHAT_SESSION_LIST, &[]).unwrap_or_default();
        chat_sessions.truncate(MAX_DAEMON_ITEMS);
        let pinned_ids = serde_json::to_vec(&PinSyncReq::default())
            .ok()
            .and_then(|body| {
                call_json::<PinSyncResp>(&mut client, srx_proto::CMD_PIN_SYNC, &body).ok()
            })
            .map(|r| r.pinned_ids)
            .unwrap_or_default();
        let mut diff_comments = serde_json::to_vec(&DiffCommentListReq::default())
            .ok()
            .and_then(|body| {
                call_json::<Vec<DiffCommentRecord>>(
                    &mut client,
                    srx_proto::CMD_DIFF_COMMENT_LIST,
                    &body,
                )
                .ok()
            })
            .unwrap_or_default();
        diff_comments.truncate(MAX_DAEMON_ITEMS);
        let mut machines: Vec<MachineRecord> =
            call_json(&mut client, srx_proto::CMD_MACHINE_LIST, &[]).unwrap_or_default();
        machines.truncate(MAX_DAEMON_ITEMS);
        let mut auth_accounts = serde_json::to_vec(&AuthProviderReq {
            action: "list".to_owned(),
            provider_id: None,
            account_label: None,
            keyring_ref: None,
        })
        .ok()
        .and_then(|body| {
            call_json::<AuthProviderResp>(&mut client, srx_proto::CMD_AUTH_PROVIDER, &body).ok()
        })
        .map(|r| r.accounts)
        .unwrap_or_default();
        auth_accounts.truncate(MAX_DAEMON_ITEMS);
        let effective_egress = polled_egress
            .or_else(|| relay_status.as_ref().map(|r| r.egress_tier))
            .unwrap_or(srx_proto::EgressTier::AirgapLocal);
        let airgap_view = srx_kit::AirgapSurfaceView::from_posture(
            effective_egress,
            srx_proto::HostRadioAdvisory::Partial,
        );
        let proximity_view = if effective_egress == srx_proto::EgressTier::AirgapLocal {
            srx_kit::ProximitySurfaceView::for_airgap_override()
        } else {
            match client.call_raw(rpc_kind::CMD_PROXIMITY_STATUS, Vec::new()) {
                Ok(bytes) => serde_json::from_slice::<ProximityStatusWire>(&bytes)
                    .map(|wire| {
                        if wire.active {
                            srx_kit::ProximitySurfaceView::active(wire.remaining_ttl_secs, None)
                                .with_dtn_telemetry(
                                    wire.transport_mode,
                                    wire.spool_queued,
                                    wire.spool_control,
                                    wire.spool_bulk,
                                    wire.spool_tombstones,
                                )
                        } else {
                            srx_kit::ProximitySurfaceView::disabled()
                        }
                    })
                    .unwrap_or_else(|_| srx_kit::ProximitySurfaceView::disabled()),
                Err(_) => srx_kit::ProximitySurfaceView::disabled(),
            }
        };
        let mesh_banner = if effective_egress == srx_proto::EgressTier::AirgapLocal {
            super::MeshBannerState::for_airgap_override()
        } else {
            match (
                call_json::<serde_json::Value>(&mut client, rpc_kind::CMD_MESH_STATUS, &[]),
                call_json::<serde_json::Value>(&mut client, rpc_kind::CMD_MESH_LIST_PEERS, &[]),
            ) {
                (Ok(status), Ok(peers_val)) => parse_mesh_banner_from_json(&status, &peers_val),
                _ => super::MeshBannerState::disabled(),
            }
        };
        let identity_detail = call_json::<super::IdStatusResp>(&mut client, CMD_ID_STATUS, &[])
            .map(|status| {
                if !status.active {
                    return super::IdentityDetailView::from_responses(
                        &status,
                        Some(effective_egress),
                        None,
                        None,
                        None,
                    );
                }
                let devices =
                    call_json::<super::IdDeviceListResp>(&mut client, CMD_ID_DEVICE_LIST, &[]).ok();
                let fed = call_json::<super::IdFederationListResp>(
                    &mut client,
                    CMD_ID_FEDERATION_LIST,
                    &[],
                )
                .ok();
                let prof =
                    call_json::<super::IdProfileListResp>(&mut client, CMD_ID_PROFILE_LIST, &[])
                        .ok();
                super::IdentityDetailView::from_responses(
                    &status,
                    Some(effective_egress),
                    devices.as_ref(),
                    fed.as_ref(),
                    prof.as_ref(),
                )
            })
            .unwrap_or_else(|_| super::IdentityDetailView::inactive());
        let identity_view = identity_detail.status.clone();
        drop(client);
        // The subscription shortens the read deadline and can push frames after the drain ends,
        // so it runs on its own connection after the snapshot connection closes (no concurrent peer stall).
        let swarm_events = subscribe_swarm_events(
            dir,
            &srx_proto::SwarmEventSubscribeRequest {
                run_id: None,
                max_events: 16,
            },
            std::time::Duration::from_millis(80),
        )
        .unwrap_or_default();
        DaemonSnapshot {
            connected: true,
            status_message: "Connected to srxd (client.sock)".to_owned(),
            worktrees,
            runs,
            approvals,
            sessions,
            index_status,
            verify_status,
            relay_status,
            mcp_status,
            mcp_grants,
            protocol_surface,
            gates,
            tasks,
            dispatches,
            paired_devices,
            swarm_events,
            usage_model,
            circuit_breaker_state,
            usage_summary,
            quota_summary,
            pool_status,
            host_discovery,
            host_usage_rollup,
            schedule_count,
            subagent_count,
            customization_count,
            schedules,
            subagents,
            customizations,
            antigravity_settings,
            plugins_safe_mode,
            plugins,
            plugin_slots,
            threads,
            thread_checkpoints,
            thread_queue,
            pending_device_approvals,
            settings_preset,
            sandbox_enabled,
            chat_sessions,
            pinned_ids,
            diff_comments,
            machines,
            auth_accounts,
            airgap_view,
            proximity_view,
            mesh_banner,
            identity_view,
            identity_detail,
        }
    }

    pub fn list_plugins(state_dir: &Path) -> Result<srx_proto::PluginListResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: srx_proto::PluginListResp =
            call_json(&mut client, rpc_kind::PLUGIN_LIST, &[])?;
        for p in &mut resp.plugins {
            p.plugin_id = sanitize_terminal_output(&p.plugin_id);
            p.scope = sanitize_terminal_output(&p.scope);
            p.license_spdx = sanitize_terminal_output(&p.license_spdx);
            p.source_uri = sanitize_terminal_output(&p.source_uri);
        }
        Ok(resp)
    }

    pub fn explain_plugin(
        state_dir: &Path,
        plugin_id: &str,
    ) -> Result<srx_proto::PluginExplainResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid plugin explain payload: {e}")))?;
        let mut resp: srx_proto::PluginExplainResp =
            call_json(&mut client, rpc_kind::PLUGIN_EXPLAIN, &body)?;
        resp.plugin.plugin_id = sanitize_terminal_output(&resp.plugin.plugin_id);
        resp.plugin.scope = sanitize_terminal_output(&resp.plugin.scope);
        resp.plugin.license_spdx = sanitize_terminal_output(&resp.plugin.license_spdx);
        resp.plugin.source_uri = sanitize_terminal_output(&resp.plugin.source_uri);
        resp.cedar_decision = sanitize_terminal_output(&resp.cedar_decision);
        Ok(resp)
    }

    pub fn list_plugin_slots(
        state_dir: &Path,
    ) -> Result<srx_proto::PluginUiSlotListResp, WebError> {
        let mut client = connect(state_dir)?;
        call_json(&mut client, rpc_kind::PLUGIN_UI_SLOT_LIST, &[])
    }

    pub fn enable_plugin(
        state_dir: &Path,
        plugin_id: &str,
    ) -> Result<srx_proto::PluginActionResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid plugin enable payload: {e}")))?;
        let mut resp: srx_proto::PluginActionResp =
            call_json(&mut client, rpc_kind::PLUGIN_ENABLE, &body)?;
        resp.plugin_id = sanitize_terminal_output(&resp.plugin_id);
        Ok(resp)
    }

    pub fn disable_plugin(
        state_dir: &Path,
        plugin_id: &str,
    ) -> Result<srx_proto::PluginActionResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid plugin disable payload: {e}")))?;
        let mut resp: srx_proto::PluginActionResp =
            call_json(&mut client, rpc_kind::PLUGIN_DISABLE, &body)?;
        resp.plugin_id = sanitize_terminal_output(&resp.plugin_id);
        Ok(resp)
    }

    pub fn revoke_plugin(
        state_dir: &Path,
        plugin_id: &str,
        reason: &str,
        epoch: u64,
    ) -> Result<srx_proto::PluginActionResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&srx_proto::PluginRevokeReq {
            target_kind: srx_proto::PluginRevocationTargetKind::PluginId,
            target_value: plugin_id.to_owned(),
            epoch,
            reason: reason.to_owned(),
            tap_id: "web-operator".to_owned(),
            expires_ns: None,
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid plugin revoke payload: {e}")))?;
        let mut resp: srx_proto::PluginActionResp =
            call_json(&mut client, rpc_kind::PLUGIN_REVOKE, &body)?;
        resp.plugin_id = sanitize_terminal_output(&resp.plugin_id);
        Ok(resp)
    }

    pub fn remove_plugin(
        state_dir: &Path,
        plugin_id: &str,
    ) -> Result<srx_proto::PluginActionResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid plugin remove payload: {e}")))?;
        let mut resp: srx_proto::PluginActionResp =
            call_json(&mut client, rpc_kind::PLUGIN_REMOVE, &body)?;
        resp.plugin_id = sanitize_terminal_output(&resp.plugin_id);
        Ok(resp)
    }

    pub fn approve_plugin(
        state_dir: &Path,
        req: &srx_proto::PluginApproveReq,
    ) -> Result<srx_proto::PluginActionResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid plugin approve payload: {e}")))?;
        let mut resp: srx_proto::PluginActionResp =
            call_json(&mut client, rpc_kind::PLUGIN_APPROVE, &body)?;
        resp.plugin_id = sanitize_terminal_output(&resp.plugin_id);
        Ok(resp)
    }

    pub fn bg_tasks_summary(
        state_dir: &Path,
        req: &BgTasksSummaryReq,
    ) -> Result<BgTasksSummaryResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid tasks summary payload: {e}")))?;
        let mut resp: BgTasksSummaryResp = call_json(&mut client, CMD_BG_TASKS_SUMMARY, &body)?;
        resp.entries.truncate(super::MAX_DAEMON_ITEMS);
        for entry in &mut resp.entries {
            entry.id = sanitize_inline_label(&entry.id, super::MAX_ID_BYTES);
            entry.label = sanitize_inline_label(&entry.label, super::MAX_NOTE_BYTES);
            entry.state = sanitize_inline_label(&entry.state, 64);
        }
        Ok(resp)
    }

    pub fn webview_health(state_dir: &Path) -> Result<WebviewHealthResp, WebError> {
        let mut client = connect(state_dir)?;
        call_json(&mut client, CMD_WEBVIEW_HEALTH, &[])
    }

    pub fn webview_restart(
        state_dir: &Path,
        req: &WebviewRestartReq,
    ) -> Result<WebviewRestartResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid webview restart payload: {e}")))?;
        call_json(&mut client, CMD_WEBVIEW_RESTART, &body)
    }

    pub fn media_stat_range(
        state_dir: &Path,
        req: &MediaStatRangeReq,
    ) -> Result<MediaStatRangeResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid media stat payload: {e}")))?;
        let mut resp: MediaStatRangeResp = call_json(&mut client, CMD_MEDIA_STAT_RANGE, &body)?;
        resp.rel_path = sanitize_inline_label(&resp.rel_path, super::MAX_CWD_BYTES);
        resp.mime_type = sanitize_inline_label(&resp.mime_type, 128);
        resp.token_id = resp
            .token_id
            .take()
            .map(|t| sanitize_inline_label(&t, super::MAX_ID_BYTES));
        Ok(resp)
    }

    pub fn plugin_ui_slot_action(
        state_dir: &Path,
        req: &PluginUiSlotActionReq,
    ) -> Result<PluginUiSlotActionResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req).map_err(|e| {
            WebError::BadRequest(format!("Invalid plugin slot action payload: {e}"))
        })?;
        let mut resp: PluginUiSlotActionResp =
            call_json(&mut client, rpc_kind::PLUGIN_UI_SLOT_ACTION, &body)?;
        resp.plugin_id = sanitize_inline_label(&resp.plugin_id, super::MAX_ID_BYTES);
        resp.slot_id = sanitize_inline_label(&resp.slot_id, super::MAX_ID_BYTES);
        resp.action_id = sanitize_inline_label(&resp.action_id, super::MAX_ID_BYTES);
        resp.message = sanitize_inline_label(&resp.message, super::MAX_NOTE_BYTES);
        Ok(resp)
    }

    fn map_market_rpc_err(err: WebError) -> WebError {
        match err {
            WebError::BadRequest(msg) => {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("policy error")
                    || lower.contains("verification failed")
                    || lower.contains("not committed")
                    || lower.contains("non-symlink")
                    || lower.contains("unauthorized plane")
                {
                    WebError::Forbidden(msg)
                } else {
                    WebError::BadRequest(msg)
                }
            }
            other => other,
        }
    }

    pub fn search_marketplace(
        state_dir: &Path,
        req: &srx_proto::MarketSearchReq,
    ) -> Result<srx_proto::MarketSearchResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req).map_err(|e| {
            WebError::BadRequest(format!("Invalid marketplace search payload: {e}"))
        })?;
        let mut resp: srx_proto::MarketSearchResp =
            call_json(&mut client, rpc_kind::MARKET_SEARCH, &body).map_err(map_market_rpc_err)?;
        resp.tap = crate::market::sanitize_catalog_text(&resp.tap);
        resp.source = crate::market::sanitize_catalog_text(&resp.source);
        for row in &mut resp.rows {
            row.coordinate = crate::market::sanitize_catalog_text(&row.coordinate);
            row.id = crate::market::sanitize_catalog_text(&row.id);
            row.class = crate::market::sanitize_catalog_text(&row.class);
            row.version = crate::market::sanitize_catalog_text(&row.version);
            row.summary = crate::market::sanitize_catalog_text(&row.summary);
            row.license_spdx = crate::market::sanitize_catalog_text(&row.license_spdx);
            row.trust_tier = crate::market::sanitize_catalog_text(&row.trust_tier);
            row.status = crate::market::sanitize_catalog_text(&row.status);
            row.sha256 = crate::market::sanitize_catalog_text(&row.sha256);
            row.install_command = row
                .install_command
                .take()
                .map(|c| crate::market::sanitize_catalog_text(&c));
        }
        for shard in &mut resp.shards {
            shard.shard_id = crate::market::sanitize_catalog_text(&shard.shard_id);
            shard.facet = crate::market::sanitize_catalog_text(&shard.facet);
            shard.sha256 = crate::market::sanitize_catalog_text(&shard.sha256);
        }
        Ok(resp)
    }

    pub fn list_marketplace_shards(
        state_dir: &Path,
    ) -> Result<srx_proto::MarketShardListResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: srx_proto::MarketShardListResp =
            call_json(&mut client, rpc_kind::MARKET_SHARD_LIST, &[]).map_err(map_market_rpc_err)?;
        for shard in &mut resp.shards {
            shard.shard_id = crate::market::sanitize_catalog_text(&shard.shard_id);
            shard.facet = crate::market::sanitize_catalog_text(&shard.facet);
            shard.sha256 = crate::market::sanitize_catalog_text(&shard.sha256);
        }
        Ok(resp)
    }

    pub fn decide_approval(
        state_dir: &Path,
        req: &ApprovalDecideReq,
    ) -> Result<PendingApprovalRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid approval payload: {e}")))?;
        call_json(&mut client, CMD_APPROVAL_DECIDE, &body)
    }

    fn parse_mesh_banner_from_json(
        status: &serde_json::Value,
        peers_val: &serde_json::Value,
    ) -> super::MeshBannerState {
        let enabled = status
            .get("enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let paused_until_ns = status
            .get("paused_until_ns")
            .and_then(serde_json::Value::as_i64);
        let hold_reason = status
            .get("hold_reason")
            .and_then(|v| serde_json::from_value::<super::HoldReason>(v.clone()).ok());

        let mut peers = Vec::new();
        if let Some(arr) = peers_val.get("peers").and_then(serde_json::Value::as_array) {
            for p in arr.iter().take(MAX_DAEMON_ITEMS) {
                let raw_short = p
                    .get("peer_short_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let tier = match p.get("trust_tier").and_then(serde_json::Value::as_u64) {
                    Some(2) => super::MeshTrustTier::TeamPeer,
                    _ => super::MeshTrustTier::PersonalFleet,
                };
                let online = p
                    .get("online")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let active_device = p
                    .get("active_device")
                    .and_then(serde_json::Value::as_str)
                    .map(|d| sanitize_inline_label(d, 64));
                peers.push(super::MeshPeerBadge {
                    peer_short_id: sanitize_inline_label(raw_short, 64),
                    trust_tier: tier,
                    online,
                    active_device,
                });
            }
        }
        super::MeshBannerState {
            enabled,
            paused_until_ns,
            hold_reason,
            peers,
        }
    }

    pub fn query_mesh_banner(state_dir: &Path) -> Result<super::MeshBannerState, WebError> {
        let mut client = connect(state_dir)?;
        let status: serde_json::Value = call_json(&mut client, rpc_kind::CMD_MESH_STATUS, &[])?;
        let mut peers_client = connect(state_dir)?;
        let peers_val: serde_json::Value =
            call_json(&mut peers_client, rpc_kind::CMD_MESH_LIST_PEERS, &[])?;
        Ok(parse_mesh_banner_from_json(&status, &peers_val))
    }

    pub fn query_blob_surface(
        state_dir: &Path,
        egress: super::EgressTier,
        name: Option<String>,
    ) -> Result<srx_kit::BlobSurfaceView, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&srx_proto::BlobStatusRequest { name })
            .map_err(|e| WebError::BadRequest(format!("Invalid blob status payload: {e}")))?;
        let resp: srx_proto::BlobStatusResponse =
            call_json(&mut client, rpc_kind::CMD_BLOB_STATUS, &body)?;
        Ok(srx_kit::BlobSurfaceView::from_status(egress, &resp))
    }

    pub fn stop_blob_transfer(state_dir: &Path, id: String) -> Result<serde_json::Value, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&srx_proto::BlobStopRequest { id })
            .map_err(|e| WebError::BadRequest(format!("Invalid blob stop payload: {e}")))?;
        call_json(&mut client, rpc_kind::CMD_BLOB_STOP, &body)
    }

    pub fn explain_blob_target(
        state_dir: &Path,
        target: String,
    ) -> Result<srx_kit::BlobExplainView, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&srx_proto::BlobExplainRequest { target })
            .map_err(|e| WebError::BadRequest(format!("Invalid blob explain payload: {e}")))?;
        let resp: srx_proto::BlobExplainResponse =
            call_json(&mut client, rpc_kind::CMD_BLOB_EXPLAIN, &body)?;
        Ok(srx_kit::BlobExplainView::from_response(&resp))
    }

    pub fn query_proximity_view(state_dir: &Path) -> Result<super::ProximitySurfaceView, WebError> {
        let mut client = connect(state_dir)?;
        let bytes = client
            .call_raw(rpc_kind::CMD_PROXIMITY_STATUS, Vec::new())
            .map_err(|e| {
                let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                WebError::BadRequest(format!(
                    "srxd RPC error ({:#06x}): {msg}",
                    rpc_kind::CMD_PROXIMITY_STATUS
                ))
            })?;
        Ok(super::decode_proximity_status_bytes(&bytes))
    }

    pub fn enable_proximity(
        state_dir: &Path,
        ttl_secs: Option<u64>,
    ) -> Result<super::ProximitySurfaceView, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&serde_json::json!({ "ttl_secs": ttl_secs }))
            .map_err(|e| WebError::BadRequest(format!("Invalid proximity enable payload: {e}")))?;
        let _ = client
            .call_raw(rpc_kind::CMD_PROXIMITY_ENABLE, body)
            .map_err(|e| {
                let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                WebError::BadRequest(format!(
                    "srxd RPC error ({:#06x}): {msg}",
                    rpc_kind::CMD_PROXIMITY_ENABLE
                ))
            })?;
        query_proximity_view(state_dir)
    }

    pub fn disable_proximity(
        state_dir: &Path,
        reason: Option<&str>,
    ) -> Result<super::ProximitySurfaceView, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&serde_json::json!({ "reason": reason }))
            .map_err(|e| WebError::BadRequest(format!("Invalid proximity disable payload: {e}")))?;
        let _ = client
            .call_raw(rpc_kind::CMD_PROXIMITY_DISABLE, body)
            .map_err(|e| {
                let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                WebError::BadRequest(format!(
                    "srxd RPC error ({:#06x}): {msg}",
                    rpc_kind::CMD_PROXIMITY_DISABLE
                ))
            })?;
        Ok(super::ProximitySurfaceView::disabled())
    }

    pub fn pair_proximity(
        state_dir: &Path,
        peer_short_fingerprint: &str,
        foreground_manual: bool,
    ) -> Result<serde_json::Value, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "peer_short_fingerprint": peer_short_fingerprint,
            "foreground_manual": foreground_manual,
        }))
        .map_err(|e| WebError::BadRequest(format!("Invalid proximity pair payload: {e}")))?;
        let raw = client
            .call_raw(rpc_kind::CMD_PROXIMITY_PAIR, body)
            .map_err(|e| {
                let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                WebError::BadRequest(format!(
                    "srxd RPC error ({:#06x}): {msg}",
                    rpc_kind::CMD_PROXIMITY_PAIR
                ))
            })?;
        serde_json::from_slice(&raw)
            .map_err(|e| WebError::BadRequest(format!("Invalid proximity pair response: {e}")))
    }

    pub fn enqueue_proximity(
        state_dir: &Path,
        byte_len: u64,
        confirm_large: bool,
        change_id: Option<&str>,
    ) -> Result<super::ProximitySurfaceView, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "byte_len": byte_len,
            "confirm_large": confirm_large,
            "change_id": change_id,
        }))
        .map_err(|e| WebError::BadRequest(format!("Invalid proximity enqueue payload: {e}")))?;
        let bytes = client
            .call_raw(rpc_kind::CMD_PROXIMITY_ENQUEUE, body)
            .map_err(|e| {
                let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                WebError::BadRequest(format!(
                    "srxd RPC error ({:#06x}): {msg}",
                    rpc_kind::CMD_PROXIMITY_ENQUEUE
                ))
            })?;
        Ok(super::decode_proximity_status_bytes(&bytes))
    }

    pub fn query_identity_status(
        state_dir: &Path,
        egress: super::EgressTier,
    ) -> Result<super::IdentityStatusView, WebError> {
        let mut client = connect(state_dir)?;
        let status: super::IdStatusResp = call_json(&mut client, CMD_ID_STATUS, &[])?;
        let base = super::IdentityStatusView::from_status_resp(&status, Some(egress));
        if !status.active {
            return Ok(base);
        }
        let fed =
            call_json::<super::IdFederationListResp>(&mut client, CMD_ID_FEDERATION_LIST, &[]).ok();
        let prof =
            call_json::<super::IdProfileListResp>(&mut client, CMD_ID_PROFILE_LIST, &[]).ok();
        Ok(base.with_v040_details(fed.as_ref(), prof.as_ref()))
    }

    pub fn list_identity_devices(state_dir: &Path) -> Result<super::IdDeviceListResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: super::IdDeviceListResp = call_json(&mut client, CMD_ID_DEVICE_LIST, &[])?;
        if let Some(ref mut id) = resp.srx_id {
            *id = super::scrub_identity_field(id, MAX_ID_BYTES);
        }
        resp.devices.truncate(MAX_DAEMON_ITEMS);
        for dev in &mut resp.devices {
            dev.device_label = super::scrub_identity_field(&dev.device_label, MAX_ID_BYTES);
        }
        Ok(resp)
    }

    pub fn list_identity_federation(
        state_dir: &Path,
    ) -> Result<super::IdFederationListResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: super::IdFederationListResp =
            call_json(&mut client, CMD_ID_FEDERATION_LIST, &[])?;
        resp.bindings.truncate(MAX_DAEMON_ITEMS);
        for binding in &mut resp.bindings {
            binding.issuer = super::scrub_identity_field(&binding.issuer, MAX_ID_BYTES);
            binding.subject = super::scrub_identity_field(&binding.subject, MAX_ID_BYTES);
            binding.audience = super::scrub_identity_field(&binding.audience, MAX_ID_BYTES);
            binding.jwks_kid = super::scrub_identity_field(&binding.jwks_kid, MAX_ID_BYTES);
            if let Some(ref mut did) = binding.did_web {
                *did = super::scrub_identity_field(did, MAX_ID_BYTES);
            }
        }
        Ok(resp)
    }

    pub fn list_identity_profiles(state_dir: &Path) -> Result<super::IdProfileListResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: super::IdProfileListResp = call_json(&mut client, CMD_ID_PROFILE_LIST, &[])?;
        resp.profiles.truncate(MAX_DAEMON_ITEMS);
        for profile in &mut resp.profiles {
            profile.slug = super::scrub_identity_field(&profile.slug, MAX_ID_BYTES);
        }
        Ok(resp)
    }

    pub fn add_identity_device(
        state_dir: &Path,
        req: &super::IdDeviceAddReq,
    ) -> Result<super::IdDeviceAddResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid device add payload: {e}")))?;
        let mut resp: super::IdDeviceAddResp = call_json(&mut client, CMD_ID_DEVICE_ADD, &body)?;
        resp.device.device_label =
            super::scrub_identity_field(&resp.device.device_label, MAX_ID_BYTES);
        Ok(resp)
    }

    pub fn revoke_identity_device(
        state_dir: &Path,
        req: &super::IdDeviceRevokeReq,
    ) -> Result<super::IdDeviceRevokeResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid device revoke payload: {e}")))?;
        call_json(&mut client, CMD_ID_DEVICE_REVOKE, &body)
    }

    pub fn link_identity_tv(
        state_dir: &Path,
        req: &super::IdLinkTvReq,
    ) -> Result<super::IdLinkTvResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid TV link payload: {e}")))?;
        call_json(&mut client, CMD_ID_LINK_TV, &body)
    }

    pub fn bind_identity_federation(
        state_dir: &Path,
        req: &super::IdFederationBindReq,
    ) -> Result<super::IdFederationBindResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid federation bind payload: {e}")))?;
        let mut resp: super::IdFederationBindResp =
            call_json(&mut client, CMD_ID_FEDERATION_BIND, &body)?;
        if let Some(ref mut rec) = resp.record {
            rec.issuer = super::scrub_identity_field(&rec.issuer, MAX_ID_BYTES);
            rec.subject = super::scrub_identity_field(&rec.subject, MAX_ID_BYTES);
            rec.audience = super::scrub_identity_field(&rec.audience, MAX_ID_BYTES);
            rec.jwks_kid = super::scrub_identity_field(&rec.jwks_kid, MAX_ID_BYTES);
            if let Some(ref mut did) = rec.did_web {
                *did = super::scrub_identity_field(did, MAX_ID_BYTES);
            }
        }
        Ok(resp)
    }

    pub fn revoke_identity_federation(
        state_dir: &Path,
        req: &super::IdFederationRevokeReq,
    ) -> Result<super::IdFederationRevokeResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid federation revoke payload: {e}")))?;
        call_json(&mut client, CMD_ID_FEDERATION_REVOKE, &body)
    }

    pub fn dispatch_mesh_intent(
        state_dir: &Path,
        intent: &super::MeshUiIntent,
    ) -> Result<serde_json::Value, WebError> {
        let mut client = connect(state_dir)?;
        match *intent {
            super::MeshUiIntent::EnableMesh => {
                call_json(&mut client, rpc_kind::CMD_MESH_ENABLE, &[])
            }
            super::MeshUiIntent::PauseDonor { duration_secs } => {
                let body = serde_json::to_vec(&serde_json::json!({
                    "duration_secs": duration_secs,
                }))
                .map_err(|e| WebError::BadRequest(format!("Invalid mesh pause payload: {e}")))?;
                call_json(&mut client, rpc_kind::CMD_MESH_PAUSE, &body)
            }
            super::MeshUiIntent::CancelHold => {
                call_json(&mut client, rpc_kind::CMD_MESH_EVICT, &[])
            }
            super::MeshUiIntent::RetryOnMesh | super::MeshUiIntent::RunLocalFallback => {
                call_json(&mut client, rpc_kind::CMD_MESH_STATUS, &[])
            }
        }
    }

    pub fn update_run(state_dir: &Path, req: &RunUpdateReq) -> Result<RunRecord, WebError> {
        if !matches!(req.status.as_str(), "active" | "stopped" | "completed") {
            return Err(WebError::BadRequest(format!(
                "Invalid run status '{}'. Expected active, stopped, or completed.",
                req.status
            )));
        }
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid run update payload: {e}")))?;
        call_json(&mut client, CMD_RUN_UPDATE, &body)
    }

    pub fn create_worktree(
        state_dir: &Path,
        req: &WorktreeCreateReq,
    ) -> Result<WorktreeRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid worktree create payload: {e}")))?;
        let mut rec: WorktreeRecord = call_json(&mut client, CMD_WORKTREE_CREATE, &body)?;
        rec.slug = sanitize_inline_label(&rec.slug, MAX_ID_BYTES);
        rec.branch = sanitize_inline_label(&rec.branch, 256);
        Ok(rec)
    }

    pub fn update_worktree_card(
        state_dir: &Path,
        req: &WorktreeCardUpdateReq,
    ) -> Result<WorktreeRecord, WebError> {
        super::validate_worktree_identifier(&req.id, "worktree_id")?;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid worktree card payload: {e}")))?;
        let mut rec: WorktreeRecord = call_json(&mut client, CMD_WORKTREE_UPDATE_CARD, &body)?;
        rec.slug = sanitize_inline_label(&rec.slug, MAX_ID_BYTES);
        rec.branch = sanitize_inline_label(&rec.branch, 256);
        Ok(rec)
    }

    pub fn remove_worktree(state_dir: &Path, req: &WorktreeRemoveReq) -> Result<(), WebError> {
        super::validate_worktree_identifier(&req.id, "worktree_id")?;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid worktree remove payload: {e}")))?;
        client.call_raw(CMD_WORKTREE_REMOVE, body).map_err(|e| {
            let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
            WebError::BadRequest(format!("srxd worktree remove error: {msg}"))
        })?;
        Ok(())
    }

    pub fn create_run(state_dir: &Path, req: &RunCreateReq) -> Result<RunRecord, WebError> {
        if let Some(wt_id) = req.worktree_id.as_deref().filter(|s| !s.trim().is_empty()) {
            super::validate_worktree_identifier(wt_id, "worktree_id")?;
        }
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid run create payload: {e}")))?;
        let mut rec: RunRecord = call_json(&mut client, CMD_RUN_CREATE, &body)?;
        rec.name = sanitize_inline_label(&rec.name, MAX_ID_BYTES);
        Ok(rec)
    }

    pub fn list_gates(state_dir: &Path, run_id: &str) -> Result<Vec<GateRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&GateListReq {
            run_id: run_id.to_owned(),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid gate list payload: {e}")))?;
        let mut gates: Vec<GateRecord> = call_json(&mut client, CMD_GATE_LIST, &body)?;
        gates.truncate(MAX_DAEMON_ITEMS);
        for g in &mut gates {
            sanitize_gate_record(g);
        }
        Ok(gates)
    }

    pub fn resolve_gate(
        state_dir: &Path,
        req: &GateResolveReq,
    ) -> Result<GateResolveResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid gate resolve payload: {e}")))?;
        let mut resp: GateResolveResp = call_json(&mut client, CMD_GATE_RESOLVE, &body)?;
        sanitize_gate_record(&mut resp.gate);
        Ok(resp)
    }

    pub fn create_gate(state_dir: &Path, req: &GateCreateReq) -> Result<GateRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid gate create payload: {e}")))?;
        let mut gate: GateRecord = call_json(&mut client, CMD_GATE_CREATE, &body)?;
        sanitize_gate_record(&mut gate);
        Ok(gate)
    }

    pub fn list_tasks(state_dir: &Path, run_id: &str) -> Result<Vec<TaskRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&TaskListReq {
            run_id: run_id.to_owned(),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid task list payload: {e}")))?;
        let mut tasks: Vec<TaskRecord> = call_json(&mut client, CMD_TASK_LIST, &body)?;
        tasks.truncate(MAX_DAEMON_ITEMS);
        for task in &mut tasks {
            sanitize_task_record(task);
        }
        Ok(tasks)
    }

    pub fn list_workers(state_dir: &Path, run_id: &str) -> Result<Vec<DispatchRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&WorkerListReq {
            run_id: run_id.to_owned(),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid worker list payload: {e}")))?;
        let mut dispatches: Vec<DispatchRecord> = call_json(&mut client, CMD_WORKER_LIST, &body)?;
        dispatches.truncate(MAX_DAEMON_ITEMS);
        for disp in &mut dispatches {
            sanitize_dispatch_record(disp);
        }
        Ok(dispatches)
    }

    pub fn create_task(state_dir: &Path, req: &TaskCreateReq) -> Result<TaskRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid task create payload: {e}")))?;
        let mut task: TaskRecord = call_json(&mut client, CMD_TASK_CREATE, &body)?;
        sanitize_task_record(&mut task);
        Ok(task)
    }

    pub fn update_task(state_dir: &Path, req: &TaskUpdateReq) -> Result<TaskRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid task update payload: {e}")))?;
        let mut task: TaskRecord = call_json(&mut client, CMD_TASK_UPDATE, &body)?;
        sanitize_task_record(&mut task);
        Ok(task)
    }

    pub fn start_worker(
        state_dir: &Path,
        req: &WorkerStartReq,
    ) -> Result<DispatchRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid worker start payload: {e}")))?;
        let mut disp: DispatchRecord = call_json(&mut client, CMD_WORKER_START, &body)?;
        sanitize_dispatch_record(&mut disp);
        Ok(disp)
    }

    pub fn finish_worker(
        state_dir: &Path,
        req: &WorkerDoneReq,
    ) -> Result<DispatchRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid worker done payload: {e}")))?;
        let mut disp: DispatchRecord = call_json(&mut client, CMD_WORKER_DONE, &body)?;
        sanitize_dispatch_record(&mut disp);
        Ok(disp)
    }

    pub fn send_mailbox(
        state_dir: &Path,
        req: &MailboxSendReq,
    ) -> Result<MailboxMessage, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid mailbox send payload: {e}")))?;
        let mut msg: MailboxMessage = call_json(&mut client, CMD_MAILBOX_SEND, &body)?;
        sanitize_mailbox_message(&mut msg);
        Ok(msg)
    }

    pub fn check_mailbox(
        state_dir: &Path,
        req: &MailboxCheckReq,
    ) -> Result<Vec<MailboxMessage>, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid mailbox check payload: {e}")))?;
        let mut msgs: Vec<MailboxMessage> = call_json(&mut client, CMD_MAILBOX_CHECK, &body)?;
        msgs.truncate(MAX_DAEMON_ITEMS);
        for msg in &mut msgs {
            sanitize_mailbox_message(msg);
        }
        Ok(msgs)
    }

    pub fn list_pairs(state_dir: &Path) -> Result<Vec<PairedDeviceRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let mut pairs: Vec<PairedDeviceRecord> = call_json(&mut client, CMD_PAIR_LIST, &[])?;
        pairs.truncate(MAX_DAEMON_ITEMS);
        for pair in &mut pairs {
            sanitize_pair_record(pair, true);
        }
        Ok(pairs)
    }

    pub fn create_pair(
        state_dir: &Path,
        req: &PairCreateReq,
    ) -> Result<PairedDeviceRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid pair create payload: {e}")))?;
        let mut pair: PairedDeviceRecord = call_json(&mut client, CMD_PAIR_CREATE, &body)?;
        sanitize_pair_record(&mut pair, false);
        Ok(pair)
    }

    pub fn revoke_pair(state_dir: &Path, req: &PairRevokeReq) -> Result<(), WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid pair revoke payload: {e}")))?;
        client.call_raw(CMD_PAIR_REVOKE, body).map_err(|e| {
            let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
            WebError::BadRequest(format!("srxd pair revoke error: {msg}"))
        })?;
        Ok(())
    }

    pub fn list_plan_items(state_dir: &Path) -> Result<PlanListResponse, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: PlanListResponse = call_json(&mut client, rpc_kind::PLAN_LIST, &[])?;
        resp.items.truncate(MAX_PLAN_LIST_ITEMS);
        for item in &mut resp.items {
            item.title = sanitize_inline_label(&item.title, 256);
            item.labels = item
                .labels
                .iter()
                .map(|l| sanitize_inline_label(l, MAX_PLAN_LABEL_BYTES))
                .collect();
        }
        resp.diagnostics.truncate(MAX_PLAN_LIST_ITEMS);
        for diag in &mut resp.diagnostics {
            diag.message = sanitize_inline_label(&diag.message, MAX_WORKER_SUMMARY_BYTES);
        }
        Ok(resp)
    }

    pub fn mutate_plan(
        state_dir: &Path,
        op: &PlanMutationOp,
    ) -> Result<PlanMutationResponse, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(op)
            .map_err(|e| WebError::BadRequest(format!("Invalid plan mutation payload: {e}")))?;
        let mut resp: PlanMutationResponse = call_json(&mut client, rpc_kind::PLAN_MUTATE, &body)?;
        resp.item.title = sanitize_inline_label(&resp.item.title, 256);
        resp.item.labels = resp
            .item
            .labels
            .iter()
            .map(|l| sanitize_inline_label(l, MAX_PLAN_LABEL_BYTES))
            .collect();
        resp.diagnostics.truncate(MAX_PLAN_LIST_ITEMS);
        for diag in &mut resp.diagnostics {
            diag.message = sanitize_inline_label(&diag.message, MAX_WORKER_SUMMARY_BYTES);
        }
        Ok(resp)
    }

    pub fn spawn_session(
        state_dir: &Path,
        req: &SessionSpawnReq,
    ) -> Result<LiveSessionInfo, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid session spawn payload: {e}")))?;
        let mut info: LiveSessionInfo = call_json(&mut client, CMD_SESSION_SPAWN, &body)?;
        let matcher = LinearSecretMatcher::new();
        info.program = matcher.redact(&info.program).0;
        info.cwd = matcher.redact(&info.cwd).0;
        Ok(info)
    }

    pub fn read_session(
        state_dir: &Path,
        req: &SessionReadReq,
    ) -> Result<SessionReadResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid session read payload: {e}")))?;
        let mut resp: SessionReadResp = call_json(&mut client, CMD_SESSION_READ, &body)?;
        let cleaned = sanitize_terminal_output(&resp.data_utf8);
        resp.data_utf8 = truncate_utf8_bytes(&cleaned, MAX_PTY_READ_BYTES)
            .0
            .to_owned();
        Ok(resp)
    }

    pub fn read_session_v2(
        state_dir: &Path,
        req: &srx_proto::SessionReadV2Req,
    ) -> Result<srx_proto::SessionReadV2Resp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: srx_proto::SessionReadV2Resp =
            if client.negotiated_caps() & srx_proto::CapFlags::PTY_CURSOR_V1.bits() != 0 {
                let body = serde_json::to_vec(req).map_err(|e| {
                    WebError::BadRequest(format!("Invalid session read v2 payload: {e}"))
                })?;
                call_json(&mut client, srx_proto::CMD_SESSION_READ_V2, &body)?
            } else {
                let v1_req = SessionReadReq {
                    session_id: req.session_id.clone(),
                    after_seq: req.after_seq,
                    max_bytes: req.max_bytes.map(|n| n as usize),
                };
                let body = serde_json::to_vec(&v1_req).map_err(|e| {
                    WebError::BadRequest(format!("Invalid session read payload: {e}"))
                })?;
                let v1: SessionReadResp = call_json(&mut client, CMD_SESSION_READ, &body)?;
                srx_proto::SessionReadV2Resp {
                    session_id: v1.session_id,
                    generation: 0,
                    next_seq: v1.next_seq,
                    oldest_available_seq: 0,
                    truncated: false,
                    data_utf8: v1.data_utf8,
                    alive: v1.alive,
                    exit_code: v1.exit_code,
                }
            };
        let cleaned = sanitize_terminal_output(&resp.data_utf8);
        resp.data_utf8 = truncate_utf8_bytes(&cleaned, MAX_PTY_READ_BYTES)
            .0
            .to_owned();
        Ok(resp)
    }

    pub fn write_session(state_dir: &Path, req: &SessionWriteReq) -> Result<(), WebError> {
        if req.data_utf8.len() > MAX_PTY_WRITE_BYTES {
            return Err(WebError::BadRequest(format!(
                "PTY write payload exceeds {MAX_PTY_WRITE_BYTES} bytes."
            )));
        }
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid session write payload: {e}")))?;
        client.call_raw(CMD_SESSION_WRITE, body).map_err(|e| {
            let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
            WebError::BadRequest(format!("srxd RPC error (0x0042): {msg}"))
        })?;
        Ok(())
    }

    pub fn kill_session(state_dir: &Path, req: &SessionKillReq) -> Result<(), WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid session kill payload: {e}")))?;
        client.call_raw(CMD_SESSION_KILL, body).map_err(|e| {
            let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
            WebError::BadRequest(format!("srxd RPC error (0x0045): {msg}"))
        })?;
        Ok(())
    }

    pub fn fetch_worktree_diff(
        state_dir: &Path,
        req: &WorktreeDiffReq,
    ) -> Result<WorktreeDiffResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid worktree diff payload: {e}")))?;
        let mut resp: WorktreeDiffResp = call_json(&mut client, CMD_WORKTREE_DIFF, &body)?;
        resp.worktree_id = sanitize_inline_label(&resp.worktree_id, MAX_ID_BYTES);
        let cleaned = sanitize_terminal_output(&resp.diff_utf8);
        let (capped, was_truncated) = truncate_utf8_bytes(&cleaned, MAX_WORKTREE_DIFF_BYTES);
        resp.diff_utf8 = capped.to_owned();
        if was_truncated {
            resp.truncated = true;
        }
        Ok(resp)
    }

    pub fn run_verify_self_test(state_dir: &Path) -> Result<VerifySelfTestResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: VerifySelfTestResp = call_json(&mut client, CMD_VERIFY_SELF_TEST, &[])?;
        resp.summary = sanitize_inline_label(&resp.summary, MAX_WORKER_SUMMARY_BYTES);
        Ok(resp)
    }

    pub fn graph_call<Req: serde::Serialize, Resp: DeserializeOwned>(
        state_dir: &Path,
        cmd: u16,
        req: &Req,
    ) -> Result<Resp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("JSON encode error: {e}")))?;
        call_json(&mut client, cmd, &body)
    }

    pub fn run_relay_probe(state_dir: &Path) -> Result<RelayProbeResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: RelayProbeResp = call_json(&mut client, CMD_RELAY_PROBE, &[])?;
        resp.summary = sanitize_inline_label(&resp.summary, MAX_WORKER_SUMMARY_BYTES);
        Ok(resp)
    }

    pub fn query_mcp_status(state_dir: &Path) -> Result<McpStatusResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: McpStatusResp = call_json(&mut client, CMD_MCP_STATUS, &[])?;
        sanitize_mcp_status(&mut resp);
        Ok(resp)
    }

    pub fn query_protocol_surface(
        state_dir: &Path,
    ) -> Result<srx_proto::ProtocolSurfaceSnapshotResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: srx_proto::ProtocolSurfaceSnapshotResp =
            call_json(&mut client, CMD_PROTOCOL_SURFACE_GET, &[])?;
        resp.state = srx_proto::ProtocolSurfaceState::sanitized_from(resp.state);
        Ok(resp)
    }

    pub fn run_mcp_probe(state_dir: &Path, req: &McpProbeReq) -> Result<McpProbeResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid MCP probe payload: {e}")))?;
        let mut resp: McpProbeResp = call_json(&mut client, CMD_MCP_PROBE, &body)?;
        sanitize_mcp_probe(&mut resp);
        Ok(resp)
    }

    pub fn query_mcp_grants(
        state_dir: &Path,
        req: &McpGrantsListReq,
    ) -> Result<McpGrantsListResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid MCP grants payload: {e}")))?;
        let mut resp: McpGrantsListResp = call_json(&mut client, CMD_MCP_GRANTS_LIST, &body)?;
        sanitize_mcp_grants_list(&mut resp);
        Ok(resp)
    }

    pub fn grant_mcp_tool(state_dir: &Path, req: &McpGrantReq) -> Result<McpGrantDto, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid MCP grant payload: {e}")))?;
        let mut resp: McpGrantDto = call_json(&mut client, CMD_MCP_GRANT, &body)?;
        sanitize_mcp_grant(&mut resp);
        Ok(resp)
    }

    pub fn revoke_mcp_tool(
        state_dir: &Path,
        req: &McpRevokeReq,
    ) -> Result<McpRevokeResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid MCP revoke payload: {e}")))?;
        call_json(&mut client, CMD_MCP_REVOKE, &body)
    }

    pub fn call_mcp_tool(state_dir: &Path, req: &McpCallReq) -> Result<McpCallResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid MCP call payload: {e}")))?;
        let mut resp: McpCallResp = call_json(&mut client, CMD_MCP_CALL, &body)?;
        sanitize_mcp_call(&mut resp);
        Ok(resp)
    }

    pub fn get_plan_item(state_dir: &Path, key: &str) -> Result<PlanGetResponse, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&PlanGetRequest {
            key: key.to_owned(),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid plan item payload: {e}")))?;
        let mut resp: PlanGetResponse = call_json(&mut client, rpc_kind::PLAN_GET, &body)?;
        resp.item.title = sanitize_inline_label(&resp.item.title, MAX_WORKER_SUMMARY_BYTES);
        let scrubbed = LinearSecretMatcher::new().redact(&resp.body_markdown).0;
        let (capped, was_truncated) = truncate_utf8_bytes(&scrubbed, MAX_PLAN_BODY_BYTES);
        resp.body_markdown = capped.to_owned();
        if was_truncated {
            resp.truncated = true;
        }
        Ok(resp)
    }

    fn drain_swarm_events_on_client(
        client: &mut LocalRpcClient,
        req: &srx_proto::SwarmEventSubscribeRequest,
        timeout: std::time::Duration,
    ) -> Result<Vec<srx_proto::SwarmPushEvent>, WebError> {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid swarm subscribe payload: {e}")))?;
        let ack = client
            .call_raw(rpc_kind::SWARM_EVENT_SUBSCRIBE, body)
            .map_err(|e| {
                let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                WebError::BadRequest(format!("srxd RPC error (0x013a): {msg}"))
            })?;
        let subscribed = serde_json::from_slice::<serde_json::Value>(&ack)
            .ok()
            .and_then(|v| v.get("subscribed").and_then(serde_json::Value::as_bool))
            .unwrap_or(false);
        if !subscribed {
            return Ok(Vec::new());
        }
        client
            .set_read_timeout(Some(timeout))
            .map_err(|e| WebError::BadRequest(format!("Failed to set read timeout: {e}")))?;
        let limit = if req.max_events == 0 {
            super::MAX_SWARM_EVENTS
        } else {
            (req.max_events as usize).min(super::MAX_SWARM_EVENTS)
        };
        let mut events = Vec::new();
        while events.len() < limit {
            match client.try_recv_push() {
                Ok(Some((_hdr, env))) if env.kind == rpc_kind::SWARM_EVENT_PUSH => {
                    let mut ev: srx_proto::SwarmPushEvent = serde_json::from_slice(&env.body_bytes)
                        .map_err(|e| {
                            WebError::BadRequest(format!("Invalid swarm push JSON: {e}"))
                        })?;
                    super::sanitize_swarm_event(&mut ev);
                    events.push(ev);
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(e) if e.to_string().contains("unexpected eof") => break,
                Err(_) if !events.is_empty() => break,
                Err(e) => {
                    let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                    return Err(WebError::BadRequest(format!(
                        "srxd push stream error (0x013b): {msg}"
                    )));
                }
            }
        }
        Ok(events)
    }

    pub fn subscribe_swarm_events(
        state_dir: &Path,
        req: &srx_proto::SwarmEventSubscribeRequest,
        timeout: std::time::Duration,
    ) -> Result<Vec<srx_proto::SwarmPushEvent>, WebError> {
        let mut client = connect(state_dir)?;
        drain_swarm_events_on_client(&mut client, req, timeout)
    }

    pub fn stream_swarm_events<F>(
        state_dir: &Path,
        req: &srx_proto::SwarmEventSubscribeRequest,
        poll_timeout: std::time::Duration,
        mut on_event: F,
    ) -> Result<(), WebError>
    where
        F: FnMut(Option<srx_proto::SwarmPushEvent>) -> bool,
    {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid swarm subscribe payload: {e}")))?;
        let ack = client
            .call_raw(rpc_kind::SWARM_EVENT_SUBSCRIBE, body)
            .map_err(|e| {
                let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                WebError::BadRequest(format!("srxd RPC error (0x013a): {msg}"))
            })?;
        let subscribed = serde_json::from_slice::<serde_json::Value>(&ack)
            .ok()
            .and_then(|v| v.get("subscribed").and_then(serde_json::Value::as_bool))
            .unwrap_or(false);
        if !subscribed {
            return Ok(());
        }
        client
            .set_read_timeout(Some(poll_timeout))
            .map_err(|e| WebError::BadRequest(format!("Failed to set read timeout: {e}")))?;
        let limit = if req.max_events == 0 {
            0usize
        } else {
            (req.max_events as usize).min(super::MAX_SWARM_EVENTS)
        };
        const MAX_UNEXPECTED_PUSH_FRAMES: usize = 64;
        let mut delivered = 0usize;
        let mut unexpected_frames = 0usize;
        loop {
            match client.try_recv_push() {
                Ok(Some((_hdr, env))) if env.kind == rpc_kind::SWARM_EVENT_PUSH => {
                    unexpected_frames = 0;
                    let mut ev: srx_proto::SwarmPushEvent = serde_json::from_slice(&env.body_bytes)
                        .map_err(|e| {
                            WebError::BadRequest(format!("Invalid swarm push JSON: {e}"))
                        })?;
                    super::sanitize_swarm_event(&mut ev);
                    delivered = delivered.saturating_add(1);
                    if !on_event(Some(ev)) {
                        break;
                    }
                    if limit > 0 && delivered >= limit {
                        break;
                    }
                }
                Ok(Some(_)) => {
                    unexpected_frames = unexpected_frames.saturating_add(1);
                    if unexpected_frames >= MAX_UNEXPECTED_PUSH_FRAMES {
                        return Err(WebError::BadRequest(
                            "srxd push stream exceeded unexpected frame cap".to_owned(),
                        ));
                    }
                }
                Ok(None) => {
                    if !on_event(None) {
                        break;
                    }
                }
                Err(e) if e.to_string().contains("unexpected eof") => break,
                Err(e) => {
                    let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                    return Err(WebError::BadRequest(format!(
                        "srxd push stream error (0x013b): {msg}"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn dispatch_work(
        state_dir: &Path,
        req: &srx_proto::WorkDispatchRequest,
    ) -> Result<srx_proto::WorkDispatchResponse, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid work dispatch payload: {e}")))?;
        let mut resp: srx_proto::WorkDispatchResponse =
            call_json(&mut client, rpc_kind::SWARM_WORK_DISPATCH, &body)?;
        super::sanitize_work_dispatch_resp(&mut resp);
        Ok(resp)
    }

    pub fn start_loop(
        state_dir: &Path,
        req: &srx_proto::LoopStartRequest,
    ) -> Result<srx_proto::LoopStartResponse, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid loop start payload: {e}")))?;
        let mut resp: srx_proto::LoopStartResponse =
            call_json(&mut client, rpc_kind::SWARM_LOOP_START, &body)?;
        super::sanitize_loop_start_resp(&mut resp);
        Ok(resp)
    }

    pub fn fetch_usage(state_dir: &Path) -> Result<UsageSummaryResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: UsageSummaryResp = call_json(&mut client, CMD_USAGE_SUMMARY, &[])?;
        sanitize_usage_summary(&mut resp);
        Ok(resp)
    }

    pub fn fetch_quota_summary(state_dir: &Path) -> Result<srx_proto::QuotaSummaryResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: srx_proto::QuotaSummaryResp =
            call_json(&mut client, rpc_kind::CMD_QUOTA_SUMMARY, &[])?;
        sanitize_quota_summary(&mut resp);
        Ok(resp)
    }

    pub fn fetch_pool_status(state_dir: &Path) -> Result<srx_proto::PoolStatusResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: srx_proto::PoolStatusResp =
            call_json(&mut client, rpc_kind::CMD_POOL_STATUS, &[])?;
        sanitize_pool_status(&mut resp);
        Ok(resp)
    }

    fn sanitize_host_discovery(resp: &mut srx_proto::HostDiscoveryStatusResp) {
        let max_b = srx_proto::MAX_DISCOVERY_TEXT_BYTES;
        resp.defaults.path_entries = resp
            .defaults
            .path_entries
            .iter()
            .take(srx_proto::MAX_DISCOVERY_PATH_ENTRIES)
            .map(|s| srx_proto::sanitize_discovery_text(s, max_b))
            .collect();
        resp.defaults.git_user_name = resp
            .defaults
            .git_user_name
            .as_deref()
            .map(|s| srx_proto::sanitize_discovery_text(s, max_b));
        resp.defaults.git_user_email = resp
            .defaults
            .git_user_email
            .as_deref()
            .map(|s| srx_proto::sanitize_discovery_text(s, max_b));
        resp.defaults.git_signing_key = resp
            .defaults
            .git_signing_key
            .as_deref()
            .map(|s| srx_proto::sanitize_discovery_text(s, max_b));
        resp.defaults.gpg_format = resp
            .defaults
            .gpg_format
            .as_deref()
            .map(|s| srx_proto::sanitize_discovery_text(s, 64));
        resp.defaults.ssh_pub_keys = resp
            .defaults
            .ssh_pub_keys
            .iter()
            .take(64)
            .map(|s| srx_proto::sanitize_discovery_text(s, max_b))
            .collect();
        resp.defaults
            .proxy_hints
            .truncate(srx_proto::MAX_DISCOVERY_PROXY_HINTS);
        for hint in &mut resp.defaults.proxy_hints {
            hint.env_key = srx_proto::sanitize_discovery_text(&hint.env_key, 64);
            hint.redacted_url = srx_proto::sanitize_discovery_text(&hint.redacted_url, max_b);
        }
        resp.accounts.truncate(srx_proto::MAX_DISCOVERY_ACCOUNTS);
        for acct in &mut resp.accounts {
            acct.account_fp = srx_proto::sanitize_discovery_text(&acct.account_fp, 128);
            acct.provider = srx_proto::sanitize_discovery_text(&acct.provider, 64);
            acct.handle_label = srx_proto::sanitize_discovery_text(&acct.handle_label, 128);
            acct.default_billing_class =
                srx_proto::sanitize_discovery_text(&acct.default_billing_class, 64);
            acct.trust_ring_hint = srx_proto::sanitize_discovery_text(&acct.trust_ring_hint, 64);
            acct.source_kind = srx_proto::sanitize_discovery_text(&acct.source_kind, 64);
            acct.usage_source = srx_proto::sanitize_discovery_text(&acct.usage_source, 64);
        }
    }

    fn sanitize_host_usage_rollup(resp: &mut srx_proto::HostUsageRollupResp) {
        let max_b = srx_proto::MAX_USAGE_MODEL_NAME_BYTES;
        resp.providers
            .truncate(srx_proto::MAX_USAGE_ROLLUP_PROVIDERS);
        for p in &mut resp.providers {
            p.provider = srx_proto::sanitize_discovery_text(&p.provider, max_b);
            p.source_kind = srx_proto::sanitize_discovery_text(&p.source_kind, max_b);
        }
        resp.models.truncate(srx_proto::MAX_USAGE_ROLLUP_MODELS);
        for m in &mut resp.models {
            m.provider = srx_proto::sanitize_discovery_text(&m.provider, max_b);
            m.model = srx_proto::sanitize_discovery_text(&m.model, max_b);
        }
    }

    pub fn fetch_host_usage_rollup(
        state_dir: &Path,
        force_rescan: bool,
    ) -> Result<Option<srx_proto::HostUsageRollupResp>, WebError> {
        let mut client = connect_with_ext_caps(
            state_dir,
            &[
                srx_proto::EXT_CAP_HOST_DISCOVERY_V1,
                srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1,
            ],
        )?;
        host_usage_rollup_on(&mut client, force_rescan)
    }

    /// Reads opt-in offline usage rollups on an open client; returns `Ok(None)` without the cap.
    fn host_usage_rollup_on(
        client: &mut LocalRpcClient,
        force_rescan: bool,
    ) -> Result<Option<srx_proto::HostUsageRollupResp>, WebError> {
        if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1) {
            return Ok(None);
        }
        let body = serde_json::to_vec(&srx_proto::HostUsageRollupReq {
            force_rescan,
            surface_kind: Some("web".to_owned()),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid host usage rollup payload: {e}")))?;
        let mut resp: srx_proto::HostUsageRollupResp =
            call_json(client, srx_proto::CMD_HOST_USAGE_ROLLUP, &body)?;
        sanitize_host_usage_rollup(&mut resp);
        Ok(Some(resp))
    }

    pub fn fetch_host_discovery(
        state_dir: &Path,
        force_refresh: bool,
    ) -> Result<Option<srx_proto::HostDiscoveryStatusResp>, WebError> {
        let mut client = connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_HOST_DISCOVERY_V1])?;
        host_discovery_on(&mut client, force_refresh)
    }

    /// Reads host discovery on an open client; returns `Ok(None)` without the cap.
    fn host_discovery_on(
        client: &mut LocalRpcClient,
        force_refresh: bool,
    ) -> Result<Option<srx_proto::HostDiscoveryStatusResp>, WebError> {
        if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
            return Ok(None);
        }
        let body = serde_json::to_vec(&srx_proto::HostDiscoveryStatusReq {
            force_refresh,
            wait_budget_ms: None,
            surface_kind: Some("web".to_owned()),
        })
        .map_err(|e| WebError::BadRequest(format!("Invalid host discovery payload: {e}")))?;
        let mut resp: srx_proto::HostDiscoveryStatusResp =
            call_json(client, srx_proto::CMD_HOST_DISCOVERY_STATUS, &body)?;
        sanitize_host_discovery(&mut resp);
        Ok(Some(resp))
    }

    pub fn fetch_config_explain(
        state_dir: &Path,
        req: &srx_proto::ConfigExplainReq,
    ) -> Result<Option<srx_proto::ConfigExplainResp>, WebError> {
        req.validate_bounds()
            .map_err(|e| WebError::BadRequest(e.to_owned()))?;
        let mut client = connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_HOST_DISCOVERY_V1])?;
        if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
            return Ok(None);
        }
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid config explain payload: {e}")))?;
        let mut resp: srx_proto::ConfigExplainResp =
            call_json(&mut client, srx_proto::CMD_CONFIG_EXPLAIN, &body)?;
        for entry in &mut resp.entries {
            entry.key =
                srx_proto::sanitize_discovery_text(&entry.key, srx_proto::MAX_DISCOVERY_TEXT_BYTES);
            entry.value_redacted = srx_proto::sanitize_discovery_text(
                &entry.value_redacted,
                srx_proto::MAX_DISCOVERY_TEXT_BYTES,
            );
        }
        Ok(Some(resp))
    }

    pub fn run_pool_action(
        state_dir: &Path,
        req: &srx_proto::PoolActionReq,
    ) -> Result<srx_proto::PoolActionResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid pool action payload: {e}")))?;
        call_json(&mut client, rpc_kind::CMD_POOL_ACTION, &body)
    }

    pub fn list_schedules(state_dir: &Path) -> Result<Vec<ScheduleRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let mut rows: Vec<ScheduleRecord> = call_json(&mut client, CMD_SCHEDULE_LIST, &[])?;
        rows.truncate(MAX_DAEMON_ITEMS);
        for rec in &mut rows {
            sanitize_schedule_record(rec);
        }
        Ok(rows)
    }

    pub fn create_schedule(
        state_dir: &Path,
        req: &ScheduleCreateReq,
    ) -> Result<ScheduleRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid schedule create payload: {e}")))?;
        let mut rec: ScheduleRecord = call_json(&mut client, CMD_SCHEDULE_CREATE, &body)?;
        sanitize_schedule_record(&mut rec);
        Ok(rec)
    }

    pub fn delete_schedule(state_dir: &Path, req: &ScheduleIdReq) -> Result<bool, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid schedule delete payload: {e}")))?;
        let val: serde_json::Value = call_json(&mut client, CMD_SCHEDULE_DELETE, &body)?;
        Ok(val
            .get("deleted")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false))
    }

    pub fn toggle_schedule(
        state_dir: &Path,
        req: &ScheduleToggleReq,
    ) -> Result<ScheduleRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid schedule toggle payload: {e}")))?;
        let mut rec: ScheduleRecord = call_json(&mut client, CMD_SCHEDULE_TOGGLE, &body)?;
        sanitize_schedule_record(&mut rec);
        Ok(rec)
    }

    pub fn run_schedule_now(
        state_dir: &Path,
        req: &ScheduleIdReq,
    ) -> Result<ScheduleRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid schedule run payload: {e}")))?;
        let mut rec: ScheduleRecord = call_json(&mut client, CMD_SCHEDULE_RUN_NOW, &body)?;
        sanitize_schedule_record(&mut rec);
        Ok(rec)
    }

    pub fn list_customizations(state_dir: &Path) -> Result<CustomizationListResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: CustomizationListResp = call_json(&mut client, CMD_CUSTOMIZATION_LIST, &[])?;
        sanitize_customization_list(&mut resp);
        Ok(resp)
    }

    pub fn fork_session(
        state_dir: &Path,
        req: &SessionForkReq,
    ) -> Result<SessionForkResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid session fork payload: {e}")))?;
        let mut resp: SessionForkResp = call_json(&mut client, CMD_SESSION_FORK, &body)?;
        sanitize_session_fork(&mut resp);
        Ok(resp)
    }

    pub fn browser_open(
        state_dir: &Path,
        req: &BrowserOpenReq,
    ) -> Result<serde_json::Value, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid browser open payload: {e}")))?;
        call_json(&mut client, CMD_BROWSER_OPEN, &body)
    }

    pub fn browser_navigate(
        state_dir: &Path,
        req: &BrowserNavigateReq,
    ) -> Result<serde_json::Value, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid browser navigate payload: {e}")))?;
        call_json(&mut client, CMD_BROWSER_NAVIGATE, &body)
    }

    pub fn browser_snapshot(
        state_dir: &Path,
        req: &BrowserSnapshotReq,
    ) -> Result<BrowserSnapshotPayload, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid browser snapshot payload: {e}")))?;
        let mut snap: BrowserSnapshotPayload = call_json(&mut client, CMD_BROWSER_SNAPSHOT, &body)?;
        sanitize_browser_snapshot(&mut snap);
        Ok(snap)
    }

    pub fn browser_act(
        state_dir: &Path,
        req: &BrowserActReq,
    ) -> Result<serde_json::Value, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid browser act payload: {e}")))?;
        call_json(&mut client, CMD_BROWSER_ACT, &body)
    }

    pub fn browser_add_to_chat(
        state_dir: &Path,
        req: &BrowserAddToChatReq,
    ) -> Result<BrowserSelectionPayload, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req).map_err(|e| {
            WebError::BadRequest(format!("Invalid browser add-to-chat payload: {e}"))
        })?;
        let mut sel: BrowserSelectionPayload =
            call_json(&mut client, CMD_BROWSER_ADD_TO_CHAT, &body)?;
        sanitize_browser_selection(&mut sel);
        Ok(sel)
    }

    pub fn browser_logs(
        state_dir: &Path,
        req: &BrowserLogsReq,
    ) -> Result<BrowserLogsPayload, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid browser logs payload: {e}")))?;
        let mut logs: BrowserLogsPayload = call_json(&mut client, CMD_BROWSER_LOGS, &body)?;
        sanitize_browser_logs(&mut logs);
        Ok(logs)
    }

    pub fn browser_resize(
        state_dir: &Path,
        req: &BrowserResizeReq,
    ) -> Result<BrowserViewportResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid browser resize payload: {e}")))?;
        let mut resp: BrowserViewportResp = call_json(&mut client, CMD_BROWSER_RESIZE, &body)?;
        resp.profile = sanitize_inline_label(&resp.profile, MAX_ID_BYTES);
        Ok(resp)
    }

    pub fn browser_input(
        state_dir: &Path,
        req: &BrowserInputReq,
    ) -> Result<BrowserInputResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid browser input payload: {e}")))?;
        let mut resp: BrowserInputResp = call_json(&mut client, CMD_BROWSER_INPUT, &body)?;
        resp.profile = sanitize_inline_label(&resp.profile, MAX_ID_BYTES);
        resp.detail = sanitize_inline_label(&resp.detail, MAX_WORKER_SUMMARY_BYTES);
        Ok(resp)
    }

    pub fn browser_history(
        state_dir: &Path,
        req: &BrowserHistoryReq,
    ) -> Result<BrowserHistoryResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid browser history payload: {e}")))?;
        let mut resp: BrowserHistoryResp = call_json(&mut client, CMD_BROWSER_HISTORY, &body)?;
        resp.profile = sanitize_inline_label(&resp.profile, MAX_ID_BYTES);
        resp.entries.truncate(MAX_DAEMON_ITEMS);
        for entry in &mut resp.entries {
            *entry = sanitize_inline_label(entry, super::MAX_REF_BYTES);
        }
        Ok(resp)
    }

    pub fn browser_close(
        state_dir: &Path,
        req: &BrowserCloseReq,
    ) -> Result<BrowserCloseResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid browser close payload: {e}")))?;
        let mut resp: BrowserCloseResp = call_json(&mut client, CMD_BROWSER_CLOSE, &body)?;
        resp.profile = sanitize_inline_label(&resp.profile, MAX_ID_BYTES);
        Ok(resp)
    }

    pub fn media_render_preview(
        state_dir: &Path,
        req: &MediaRenderPreviewReq,
    ) -> Result<MediaRenderPreviewResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid media preview payload: {e}")))?;
        let mut resp: MediaRenderPreviewResp =
            call_json(&mut client, CMD_MEDIA_RENDER_PREVIEW, &body)?;
        resp.rel_path = sanitize_inline_label(&resp.rel_path, super::MAX_CWD_BYTES);
        resp.format = sanitize_inline_label(&resp.format, 32);
        resp.blake3_hex = sanitize_inline_label(&resp.blake3_hex, 128);
        Ok(resp)
    }

    pub fn design_overlay_state(
        state_dir: &Path,
        req: &DesignOverlayToggleReq,
    ) -> Result<DesignOverlayStateResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid design overlay payload: {e}")))?;
        let mut resp: DesignOverlayStateResp =
            call_json(&mut client, CMD_DESIGN_OVERLAY_STATE, &body)?;
        resp.active_shortcuts.truncate(16);
        for s in &mut resp.active_shortcuts {
            *s = sanitize_inline_label(s, 16);
        }
        Ok(resp)
    }

    pub fn design_sourcemap_resolve(
        state_dir: &Path,
        req: &DesignSourcemapResolveReq,
    ) -> Result<DesignSourcemapResolveResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid design sourcemap payload: {e}")))?;
        let mut resp: DesignSourcemapResolveResp =
            call_json(&mut client, CMD_DESIGN_SOURCEMAP_RESOLVE, &body)?;
        resp.relative_path = resp
            .relative_path
            .take()
            .map(|p| sanitize_inline_label(&p, super::MAX_CWD_BYTES));
        resp.symbol = resp
            .symbol
            .take()
            .map(|s| sanitize_inline_label(&s, MAX_ID_BYTES));
        Ok(resp)
    }

    pub fn list_subagents(state_dir: &Path) -> Result<Vec<SubagentDto>, WebError> {
        let mut client = connect(state_dir)?;
        let mut rows: Vec<SubagentDto> = call_json(&mut client, CMD_SUBAGENT_LIST, &[])?;
        rows.truncate(MAX_DAEMON_ITEMS);
        for sa in &mut rows {
            sanitize_subagent_dto(sa);
        }
        Ok(rows)
    }

    pub fn spawn_subagent(
        state_dir: &Path,
        req: &SubagentSpawnReq,
    ) -> Result<SubagentDto, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid subagent spawn payload: {e}")))?;
        let mut sa: SubagentDto = call_json(&mut client, CMD_SUBAGENT_SPAWN, &body)?;
        sanitize_subagent_dto(&mut sa);
        Ok(sa)
    }

    pub fn message_subagent(
        state_dir: &Path,
        req: &SubagentMessageReq,
    ) -> Result<SubagentMessageResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid subagent message payload: {e}")))?;
        call_json(&mut client, CMD_SUBAGENT_MESSAGE, &body)
    }

    pub fn kill_subagent(
        state_dir: &Path,
        req: &SubagentKillReq,
    ) -> Result<SubagentKillResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid subagent kill payload: {e}")))?;
        call_json(&mut client, CMD_SUBAGENT_KILL, &body)
    }

    pub fn draft_learn(state_dir: &Path, req: &LearnDraftReq) -> Result<LearnDraftResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid learn draft payload: {e}")))?;
        let mut resp: LearnDraftResp = call_json(&mut client, CMD_LEARN_DRAFT, &body)?;
        sanitize_learn_draft(&mut resp);
        Ok(resp)
    }

    pub fn apply_learn(state_dir: &Path, req: &LearnApplyReq) -> Result<LearnApplyResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid learn apply payload: {e}")))?;
        let mut resp: LearnApplyResp = call_json(&mut client, CMD_LEARN_APPLY, &body)?;
        sanitize_learn_apply(&mut resp);
        Ok(resp)
    }

    pub fn get_settings(state_dir: &Path) -> Result<AntigravitySettingsDto, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: AntigravitySettingsDto = call_json(&mut client, CMD_SETTINGS_GET, &[])?;
        sanitize_antigravity_settings(&mut resp);
        Ok(resp)
    }

    pub fn update_settings(
        state_dir: &Path,
        req: &AntigravitySettingsUpdateReq,
    ) -> Result<AntigravitySettingsDto, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid settings payload: {e}")))?;
        let mut resp: AntigravitySettingsDto = call_json(&mut client, CMD_SETTINGS_UPDATE, &body)?;
        sanitize_antigravity_settings(&mut resp);
        Ok(resp)
    }

    pub fn list_threads(state_dir: &Path) -> Result<Vec<ThreadRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let mut items: Vec<ThreadRecord> = call_json(&mut client, CMD_THREAD_LIST, &[])?;
        items.truncate(MAX_DAEMON_ITEMS);
        for t in &mut items {
            t.title = sanitize_inline_label(&t.title, MAX_WORKER_SUMMARY_BYTES);
            t.provider = sanitize_inline_label(&t.provider, 64);
            t.model = sanitize_inline_label(&t.model, MAX_ID_BYTES);
        }
        Ok(items)
    }

    pub fn create_thread(
        state_dir: &Path,
        req: &ThreadCreateReq,
    ) -> Result<ThreadRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid thread payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_CREATE, &body)
    }

    pub fn delta_snapshot(state_dir: &Path) -> Result<srx_proto::DeltaSnapshotResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut snap: srx_proto::DeltaSnapshotResp =
            call_json(&mut client, srx_proto::CMD_DELTA_SNAPSHOT, &[])?;
        snap.active_worktree_id = sanitize_inline_label(&snap.active_worktree_id, MAX_ID_BYTES);
        for op in &mut snap.ops {
            op.summary = sanitize_inline_label(&op.summary, super::MAX_NOTE_BYTES);
            op.author_label = sanitize_inline_label(&op.author_label, 64);
            op.file_path = sanitize_inline_label(&op.file_path, super::MAX_CWD_BYTES);
        }
        for c in &mut snap.comments {
            c.body = sanitize_inline_label(&c.body, super::MAX_NOTE_BYTES);
            c.author = sanitize_inline_label(&c.author, 64);
            c.file_path = sanitize_inline_label(&c.file_path, super::MAX_CWD_BYTES);
        }
        Ok(snap)
    }

    pub fn delta_record_op(
        state_dir: &Path,
        req: &srx_proto::DeltaRecordOpReq,
    ) -> Result<srx_proto::DeltaRecordOpResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid delta record JSON: {e}")))?;
        call_json(&mut client, srx_proto::CMD_DELTA_RECORD_OP, &body)
    }

    pub fn delta_fork(
        state_dir: &Path,
        req: &srx_proto::DeltaForkReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid delta fork payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_DELTA_WORKTREE_FORK, &body)
    }

    pub fn delta_switch(
        state_dir: &Path,
        req: &srx_proto::DeltaSwitchReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid delta switch payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_DELTA_WORKTREE_SWITCH, &body)
    }

    pub fn delta_blame(
        state_dir: &Path,
        req: &srx_proto::DeltaBlameReq,
    ) -> Result<srx_proto::DeltaBlameResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid delta blame payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_DELTA_BLAME, &body)
    }

    pub fn delta_comment(
        state_dir: &Path,
        req: &srx_proto::DeltaCommentReq,
    ) -> Result<srx_proto::DeltaCommentDto, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid delta comment payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_DELTA_COMMENT, &body)
    }

    pub fn delta_rewind(
        state_dir: &Path,
        req: &srx_proto::DeltaRewindReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid delta rewind payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_DELTA_REWIND, &body)
    }

    pub fn delta_share(
        state_dir: &Path,
        req: &srx_proto::DeltaShareReq,
    ) -> Result<srx_proto::DeltaShareResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid delta share payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_DELTA_SHARE, &body)
    }

    pub fn collab_peer_cursors(
        state_dir: &Path,
        req: &srx_proto::CollabPeerCursorsReq,
    ) -> Result<srx_proto::CollabPeerCursorsResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid collab cursors payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_COLLAB_PEER_CURSORS, &body)
    }

    pub fn switch_thread_model(
        state_dir: &Path,
        req: &ThreadSwitchModelReq,
    ) -> Result<ThreadRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid switch-model payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_SWITCH_MODEL, &body)
    }

    pub fn push_thread_queue(
        state_dir: &Path,
        req: &ThreadQueuePushReq,
    ) -> Result<ThreadQueueItem, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid thread queue payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_QUEUE_PUSH, &body)
    }

    pub fn list_thread_queue(
        state_dir: &Path,
        req: &ThreadQueueListReq,
    ) -> Result<Vec<ThreadQueueItem>, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid queue list payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_QUEUE_LIST, &body)
    }

    pub fn handoff_thread(
        state_dir: &Path,
        req: &ThreadHandoffReq,
    ) -> Result<ThreadHandoffResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid handoff payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_HANDOFF, &body)
    }

    pub fn create_thread_checkpoint(
        state_dir: &Path,
        req: &ThreadCheckpointCreateReq,
    ) -> Result<ThreadCheckpointRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid checkpoint payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_CHECKPOINT_CREATE, &body)
    }

    pub fn list_thread_checkpoints(
        state_dir: &Path,
        req: &ThreadCheckpointListReq,
    ) -> Result<Vec<ThreadCheckpointRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid checkpoint list payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_CHECKPOINT_LIST, &body)
    }

    pub fn revert_thread_checkpoint(
        state_dir: &Path,
        req: &ThreadCheckpointRevertReq,
    ) -> Result<ThreadCheckpointRevertResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid revert payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_CHECKPOINT_REVERT, &body)
    }

    pub fn archive_thread(
        state_dir: &Path,
        req: &ThreadArchiveReq,
    ) -> Result<ThreadRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid archive payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_ARCHIVE, &body)
    }

    pub fn settle_thread(
        state_dir: &Path,
        req: &ThreadSettleReq,
    ) -> Result<ThreadRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid settle payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_SETTLE, &body)
    }

    pub fn unsettle_thread(
        state_dir: &Path,
        req: &ThreadUnsettleReq,
    ) -> Result<ThreadRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid unsettle payload: {e}")))?;
        call_json(&mut client, CMD_THREAD_UNSETTLE, &body)
    }

    pub fn commit_worktree(
        state_dir: &Path,
        req: &WorktreeCommitReq,
    ) -> Result<WorktreeCommitResp, WebError> {
        super::validate_worktree_identifier(&req.worktree_id, "worktree_id")?;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid commit payload: {e}")))?;
        call_json(&mut client, CMD_WORKTREE_COMMIT, &body)
    }

    pub fn push_worktree(
        state_dir: &Path,
        req: &WorktreePushReq,
    ) -> Result<WorktreePushResp, WebError> {
        super::validate_worktree_identifier(&req.worktree_id, "worktree_id")?;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid push payload: {e}")))?;
        call_json(&mut client, CMD_WORKTREE_PUSH, &body)
    }

    pub fn draft_worktree_pr(
        state_dir: &Path,
        req: &WorktreePrDraftReq,
    ) -> Result<WorktreePrDraftResp, WebError> {
        super::validate_worktree_identifier(&req.worktree_id, "worktree_id")?;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid PR draft payload: {e}")))?;
        call_json(&mut client, CMD_WORKTREE_PR_DRAFT, &body)
    }

    pub fn approve_pair(
        state_dir: &Path,
        req: &PairApproveReq,
    ) -> Result<PairedDeviceRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid pair approve payload: {e}")))?;
        let mut rec: PairedDeviceRecord = call_json(&mut client, CMD_PAIR_APPROVE, &body)?;
        sanitize_pair_record(&mut rec, true);
        Ok(rec)
    }

    pub fn list_chat_sessions_with_archived(
        state_dir: &Path,
        include_archived: bool,
    ) -> Result<Vec<ChatSessionRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let body = if include_archived {
            serde_json::to_vec(&ChatSessionListReq {
                include_archived: true,
            })
            .map_err(|e| WebError::BadRequest(format!("Invalid chat list payload: {e}")))?
        } else {
            Vec::new()
        };
        let mut rows: Vec<ChatSessionRecord> =
            call_json(&mut client, srx_proto::CMD_CHAT_SESSION_LIST, &body)?;
        rows.truncate(MAX_DAEMON_ITEMS);
        Ok(rows)
    }

    pub fn update_chat_session(
        state_dir: &Path,
        req: &ChatSessionUpdateReq,
    ) -> Result<ChatSessionRecord, WebError> {
        validate_identifier(&req.session_id, "session_id")?;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid chat update payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_CHAT_SESSION_UPDATE, &body)
    }

    pub fn create_chat_session(
        state_dir: &Path,
        req: &ChatSessionCreateReq,
    ) -> Result<ChatSessionRecord, WebError> {
        if let Some(wt_id) = req.worktree_id.as_deref().filter(|s| !s.trim().is_empty()) {
            super::validate_worktree_identifier(wt_id, "worktree_id")?;
        }
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid chat session payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_CHAT_SESSION_CREATE, &body)
    }

    pub fn get_chat_session(
        state_dir: &Path,
        req: &ChatSessionIdReq,
    ) -> Result<ChatSessionDetailResp, WebError> {
        validate_identifier(&req.session_id, "session_id")?;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid chat session id payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_CHAT_SESSION_GET, &body)
    }

    pub fn chat_prompt(state_dir: &Path, req: &ChatPromptReq) -> Result<ChatPromptResp, WebError> {
        validate_identifier(&req.session_id, "session_id")?;
        let matcher = LinearSecretMatcher::new();
        let mut clean = req.clone();
        clean.prompt = matcher.redact(&req.prompt).0;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&clean)
            .map_err(|e| WebError::BadRequest(format!("Invalid chat prompt payload: {e}")))?;
        let mut resp: ChatPromptResp = call_json(&mut client, srx_proto::CMD_CHAT_PROMPT, &body)?;
        resp.assistant_text = matcher.redact(&resp.assistant_text).0;
        Ok(resp)
    }

    pub fn chat_revert(state_dir: &Path, req: &ChatRevertReq) -> Result<ChatRevertResp, WebError> {
        validate_identifier(&req.session_id, "session_id")?;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid chat revert payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_CHAT_REVERT, &body)
    }

    pub fn chat_compact(
        state_dir: &Path,
        req: &ChatCompactReq,
    ) -> Result<ChatCompactResp, WebError> {
        validate_identifier(&req.session_id, "session_id")?;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid chat compact payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_CHAT_COMPACT, &body)
    }

    pub fn sync_pins(state_dir: &Path, req: &PinSyncReq) -> Result<PinSyncResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid pin sync payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_PIN_SYNC, &body)
    }

    pub fn list_diff_comments(
        state_dir: &Path,
        req: &DiffCommentListReq,
    ) -> Result<Vec<DiffCommentRecord>, WebError> {
        if let Some(wt_id) = req.worktree_id.as_deref().filter(|s| !s.trim().is_empty()) {
            super::validate_worktree_identifier(wt_id, "worktree_id")?;
        }
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid diff comment list payload: {e}")))?;
        let mut rows: Vec<DiffCommentRecord> =
            call_json(&mut client, srx_proto::CMD_DIFF_COMMENT_LIST, &body)?;
        rows.truncate(MAX_DAEMON_ITEMS);
        Ok(rows)
    }

    pub fn add_diff_comment(
        state_dir: &Path,
        req: &DiffCommentAddReq,
    ) -> Result<DiffCommentRecord, WebError> {
        if let Some(wt_id) = req.worktree_id.as_deref().filter(|s| !s.trim().is_empty()) {
            super::validate_worktree_identifier(wt_id, "worktree_id")?;
        }
        let matcher = LinearSecretMatcher::new();
        let mut clean = req.clone();
        clean.body = matcher.redact(&req.body).0;
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(&clean)
            .map_err(|e| WebError::BadRequest(format!("Invalid diff comment payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_DIFF_COMMENT_ADD, &body)
    }

    pub fn resolve_diff_comment(
        state_dir: &Path,
        req: &DiffCommentResolveReq,
    ) -> Result<DiffCommentResolveResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req).map_err(|e| {
            WebError::BadRequest(format!("Invalid diff comment resolve payload: {e}"))
        })?;
        call_json(&mut client, srx_proto::CMD_DIFF_COMMENT_RESOLVE, &body)
    }

    pub fn list_machines(state_dir: &Path) -> Result<Vec<MachineRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let mut rows: Vec<MachineRecord> =
            call_json(&mut client, srx_proto::CMD_MACHINE_LIST, &[])?;
        rows.truncate(MAX_DAEMON_ITEMS);
        Ok(rows)
    }

    pub fn manage_machine(
        state_dir: &Path,
        req: &MachineManageReq,
    ) -> Result<Vec<MachineRecord>, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid machine manage payload: {e}")))?;
        let mut rows: Vec<MachineRecord> =
            call_json(&mut client, srx_proto::CMD_MACHINE_MANAGE, &body)?;
        rows.truncate(MAX_DAEMON_ITEMS);
        Ok(rows)
    }

    pub fn interrupt_chat(state_dir: &Path, req: &ChatSessionIdReq) -> Result<(), WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid interrupt payload: {e}")))?;
        let _: serde_json::Value = call_json(&mut client, srx_proto::CMD_CHAT_INTERRUPT, &body)?;
        Ok(())
    }

    pub fn delete_chat(state_dir: &Path, req: &ChatSessionIdReq) -> Result<(), WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid delete payload: {e}")))?;
        let _: serde_json::Value =
            call_json(&mut client, srx_proto::CMD_CHAT_SESSION_DELETE, &body)?;
        Ok(())
    }

    pub fn export_chat(
        state_dir: &Path,
        req: &ChatSessionIdReq,
    ) -> Result<ChatSessionExportResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid export payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_CHAT_SESSION_EXPORT, &body)
    }

    pub fn move_chat(state_dir: &Path, req: &ChatSessionMoveReq) -> Result<bool, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid move payload: {e}")))?;
        let val: serde_json::Value =
            call_json(&mut client, srx_proto::CMD_CHAT_SESSION_MOVE, &body)?;
        Ok(val.get("moved").and_then(|v| v.as_bool()).unwrap_or(false))
    }

    pub fn import_chat(
        state_dir: &Path,
        req: &ChatSessionExportResp,
    ) -> Result<ChatSessionRecord, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid import payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_CHAT_SESSION_IMPORT, &body)
    }

    pub fn cancel_chat_inbox(state_dir: &Path, req: &ChatInboxCancelReq) -> Result<bool, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid cancel-inbox payload: {e}")))?;
        let val: serde_json::Value =
            call_json(&mut client, srx_proto::CMD_CHAT_INBOX_CANCEL, &body)?;
        Ok(val
            .get("cancelled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    pub fn voice_session(
        state_dir: &Path,
        req: &VoiceSessionReq,
    ) -> Result<VoiceSessionResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid voice payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_VOICE_SESSION, &body)
    }

    pub fn auth_provider(
        state_dir: &Path,
        req: &AuthProviderReq,
    ) -> Result<AuthProviderResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid auth payload: {e}")))?;
        call_json(&mut client, srx_proto::CMD_AUTH_PROVIDER, &body)
    }
}

pub fn list_daemon_threads(state_dir: &Path) -> Result<Vec<ThreadRecord>, WebError> {
    #[cfg(unix)]
    {
        unix::list_threads(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn fetch_daemon_delta_snapshot(
    state_dir: &Path,
) -> Result<srx_proto::DeltaSnapshotResp, WebError> {
    #[cfg(unix)]
    {
        unix::delta_snapshot(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn record_daemon_delta_op(
    state_dir: &Path,
    req: &srx_proto::DeltaRecordOpReq,
) -> Result<srx_proto::DeltaRecordOpResp, WebError> {
    #[cfg(unix)]
    {
        unix::delta_record_op(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn fork_daemon_delta_worktree(
    state_dir: &Path,
    req: &srx_proto::DeltaForkReq,
) -> Result<srx_proto::DeltaWorktreeDto, WebError> {
    #[cfg(unix)]
    {
        unix::delta_fork(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn switch_daemon_delta_worktree(
    state_dir: &Path,
    req: &srx_proto::DeltaSwitchReq,
) -> Result<srx_proto::DeltaWorktreeDto, WebError> {
    #[cfg(unix)]
    {
        unix::delta_switch(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn blame_daemon_delta(
    state_dir: &Path,
    req: &srx_proto::DeltaBlameReq,
) -> Result<srx_proto::DeltaBlameResp, WebError> {
    #[cfg(unix)]
    {
        unix::delta_blame(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn comment_daemon_delta(
    state_dir: &Path,
    req: &srx_proto::DeltaCommentReq,
) -> Result<srx_proto::DeltaCommentDto, WebError> {
    #[cfg(unix)]
    {
        unix::delta_comment(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn rewind_daemon_delta(
    state_dir: &Path,
    req: &srx_proto::DeltaRewindReq,
) -> Result<srx_proto::DeltaWorktreeDto, WebError> {
    #[cfg(unix)]
    {
        unix::delta_rewind(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn share_daemon_delta(
    state_dir: &Path,
    req: &srx_proto::DeltaShareReq,
) -> Result<srx_proto::DeltaShareResp, WebError> {
    #[cfg(unix)]
    {
        unix::delta_share(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn fetch_daemon_collab_cursors(
    state_dir: &Path,
    req: &srx_proto::CollabPeerCursorsReq,
) -> Result<srx_proto::CollabPeerCursorsResp, WebError> {
    #[cfg(unix)]
    {
        unix::collab_peer_cursors(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn create_daemon_thread(
    state_dir: &Path,
    req: &ThreadCreateReq,
) -> Result<ThreadRecord, WebError> {
    #[cfg(unix)]
    {
        unix::create_thread(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn switch_daemon_thread_model(
    state_dir: &Path,
    req: &ThreadSwitchModelReq,
) -> Result<ThreadRecord, WebError> {
    #[cfg(unix)]
    {
        unix::switch_thread_model(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn push_daemon_thread_queue(
    state_dir: &Path,
    req: &ThreadQueuePushReq,
) -> Result<ThreadQueueItem, WebError> {
    #[cfg(unix)]
    {
        unix::push_thread_queue(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn list_daemon_thread_queue(
    state_dir: &Path,
    req: &ThreadQueueListReq,
) -> Result<Vec<ThreadQueueItem>, WebError> {
    #[cfg(unix)]
    {
        unix::list_thread_queue(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn handoff_daemon_thread(
    state_dir: &Path,
    req: &ThreadHandoffReq,
) -> Result<ThreadHandoffResp, WebError> {
    #[cfg(unix)]
    {
        unix::handoff_thread(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn create_daemon_thread_checkpoint(
    state_dir: &Path,
    req: &ThreadCheckpointCreateReq,
) -> Result<ThreadCheckpointRecord, WebError> {
    #[cfg(unix)]
    {
        unix::create_thread_checkpoint(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn list_daemon_thread_checkpoints(
    state_dir: &Path,
    req: &ThreadCheckpointListReq,
) -> Result<Vec<ThreadCheckpointRecord>, WebError> {
    #[cfg(unix)]
    {
        unix::list_thread_checkpoints(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn revert_daemon_thread_checkpoint(
    state_dir: &Path,
    req: &ThreadCheckpointRevertReq,
) -> Result<ThreadCheckpointRevertResp, WebError> {
    #[cfg(unix)]
    {
        unix::revert_thread_checkpoint(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn archive_daemon_thread(
    state_dir: &Path,
    req: &ThreadArchiveReq,
) -> Result<ThreadRecord, WebError> {
    #[cfg(unix)]
    {
        unix::archive_thread(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn settle_daemon_thread(
    state_dir: &Path,
    req: &ThreadSettleReq,
) -> Result<ThreadRecord, WebError> {
    #[cfg(unix)]
    {
        unix::settle_thread(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn unsettle_daemon_thread(
    state_dir: &Path,
    req: &ThreadUnsettleReq,
) -> Result<ThreadRecord, WebError> {
    #[cfg(unix)]
    {
        unix::unsettle_thread(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn commit_daemon_worktree(
    state_dir: &Path,
    req: &WorktreeCommitReq,
) -> Result<WorktreeCommitResp, WebError> {
    #[cfg(unix)]
    {
        unix::commit_worktree(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn push_daemon_worktree(
    state_dir: &Path,
    req: &WorktreePushReq,
) -> Result<WorktreePushResp, WebError> {
    #[cfg(unix)]
    {
        unix::push_worktree(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn draft_daemon_worktree_pr(
    state_dir: &Path,
    req: &WorktreePrDraftReq,
) -> Result<WorktreePrDraftResp, WebError> {
    #[cfg(unix)]
    {
        unix::draft_worktree_pr(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

pub fn approve_daemon_pair(
    state_dir: &Path,
    req: &PairApproveReq,
) -> Result<PairedDeviceRecord, WebError> {
    validate_identifier(&req.device_id, "device_id")?;
    validate_identifier(&req.actor, "actor")?;
    #[cfg(unix)]
    {
        unix::approve_pair(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches a live control-plane snapshot from `srxd`, degrading gracefully when standalone/offline.
pub fn query_daemon_snapshot(state_dir: Option<&Path>) -> DaemonSnapshot {
    #[cfg(unix)]
    {
        unix::query_snapshot(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        DaemonSnapshot {
            connected: false,
            status_message: "Local Unix IPC unavailable on this target.".to_owned(),
            ..DaemonSnapshot::default()
        }
    }
}

/// Validates bounds on a [`MeshUiIntent`] before forwarding to `srxd`.
pub fn validate_mesh_intent(intent: &MeshUiIntent) -> Result<(), WebError> {
    if let MeshUiIntent::PauseDonor { duration_secs } = *intent
        && (duration_secs == 0 || duration_secs > MAX_MESH_PAUSE_SECS)
    {
        return Err(WebError::BadRequest(format!(
            "Pause duration must be 1..={MAX_MESH_PAUSE_SECS} seconds."
        )));
    }
    Ok(())
}

/// Validates a blob status filter name (`1..=128` bytes, no controls, slashes, or `..`).
pub fn validate_blob_filter_name(name: &str) -> Result<String, WebError> {
    let clean = name.trim();
    if clean.is_empty()
        || clean.len() > srx_kit::MAX_BLOB_LABEL_BYTES
        || clean
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
    {
        return Err(WebError::BadRequest(
            "Blob filter name must be 1..=128 safe bytes without path separators.".to_owned(),
        ));
    }
    Ok(clean.to_owned())
}

/// Validates a blob stop identifier (`1..=128` bytes, no controls, invisible chars, whitespace, or path traversal).
pub fn validate_blob_stop_id(id: &str) -> Result<String, WebError> {
    let clean = id.trim();
    if clean.is_empty()
        || clean.len() > srx_kit::MAX_BLOB_LABEL_BYTES
        || clean
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || srx_policy::is_invisible_format(c))
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
    {
        return Err(WebError::BadRequest(
            "Blob stop id must be 1..=128 non-whitespace printable bytes.".to_owned(),
        ));
    }
    Ok(clean.to_owned())
}

/// Validates a blob explain target (`1..=2048` bytes, no control or invisible format characters).
pub fn validate_blob_explain_target(target: &str) -> Result<String, WebError> {
    let clean = target.trim();
    if clean.is_empty()
        || clean.len() > 2048
        || clean
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return Err(WebError::BadRequest(
            "Blob explain target must be 1..=2048 bytes without control characters.".to_owned(),
        ));
    }
    Ok(clean.to_owned())
}

/// Queries live Shared Artifacts (`BlobSwarm`) status from `srxd`.
pub fn query_daemon_blob_surface(
    state_dir: &Path,
    egress: EgressTier,
    name: Option<&str>,
) -> Result<srx_kit::BlobSurfaceView, WebError> {
    let filter = match name {
        Some(raw) => Some(validate_blob_filter_name(raw)?),
        None => None,
    };
    if egress == EgressTier::AirgapLocal {
        return Ok(srx_kit::BlobSurfaceView::for_airgap_override());
    }
    #[cfg(unix)]
    {
        unix::query_blob_surface(state_dir, egress, filter)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, filter);
        Ok(srx_kit::BlobSurfaceView::empty(egress))
    }
}

/// Stops an active or seeding blob transfer via `srxd` (`CMD_BLOB_STOP`).
pub fn stop_daemon_blob_transfer(
    state_dir: &Path,
    id: &str,
) -> Result<serde_json::Value, WebError> {
    let clean_id = validate_blob_stop_id(id)?;
    #[cfg(unix)]
    {
        unix::stop_blob_transfer(state_dir, clean_id)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, clean_id);
        Err(WebError::BadRequest(
            "Blob stop IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Explains egress policy and hint stripping for a blob target via `srxd` (`CMD_BLOB_EXPLAIN`).
pub fn explain_daemon_blob_target(
    state_dir: &Path,
    target: &str,
) -> Result<srx_kit::BlobExplainView, WebError> {
    let clean_target = validate_blob_explain_target(target)?;
    #[cfg(unix)]
    {
        unix::explain_blob_target(state_dir, clean_target)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, clean_target);
        Err(WebError::BadRequest(
            "Blob explain IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Queries live compute-mesh status and peer badges from `srxd`, failing closed under `AirgapLocal`.
pub fn query_daemon_mesh_banner(
    state_dir: &Path,
    egress: EgressTier,
) -> Result<MeshBannerState, WebError> {
    if egress == EgressTier::AirgapLocal {
        return Ok(MeshBannerState::for_airgap_override());
    }
    #[cfg(unix)]
    {
        unix::query_mesh_banner(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Ok(MeshBannerState::disabled())
    }
}

/// Queries live BLE 5 proximity posture and DTN spool telemetry from `srxd`, failing closed under `AirgapLocal`.
pub fn query_daemon_proximity_view(
    state_dir: &Path,
    egress: EgressTier,
) -> Result<ProximitySurfaceView, WebError> {
    if egress == EgressTier::AirgapLocal {
        return Ok(ProximitySurfaceView::for_airgap_override());
    }
    #[cfg(unix)]
    {
        unix::query_proximity_view(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Ok(ProximitySurfaceView::disabled())
    }
}

/// Enables a foreground BLE 5 proximity session on `srxd`, rejecting `AirgapLocal` and invalid TTLs.
pub fn enable_daemon_proximity(
    state_dir: &Path,
    egress: EgressTier,
    ttl_secs: Option<u64>,
) -> Result<ProximitySurfaceView, WebError> {
    if egress == EgressTier::AirgapLocal {
        return Err(WebError::Forbidden(
            "BLE proximity is blocked under AirgapLocal.".to_owned(),
        ));
    }
    if matches!(ttl_secs, Some(0) | Some(86_401..)) {
        return Err(WebError::BadRequest(
            "Proximity TTL must be within 1..=86400 seconds.".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        unix::enable_proximity(state_dir, ttl_secs)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, ttl_secs);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

const MAX_PROXIMITY_DISABLE_REASON_BYTES: usize = 256;
const MAX_PROXIMITY_TRANSPORT_MODE_BYTES: usize = 64;
const MAX_PROXIMITY_CHANGE_ID_BYTES: usize = 64;

fn is_unsafe_proximity_char(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
}

fn is_windows_reserved_stem(id: &str) -> bool {
    let stem = id
        .split('.')
        .next()
        .unwrap_or(id)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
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

fn validate_proximity_change_id(change_id: Option<&str>) -> Result<Option<&str>, WebError> {
    let Some(raw) = change_id else {
        return Ok(None);
    };
    if raw.is_empty()
        || raw.len() > MAX_PROXIMITY_CHANGE_ID_BYTES
        || raw.starts_with('-')
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.contains("..")
        || is_windows_reserved_stem(raw)
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WebError::BadRequest(
            "Proximity change_id must be 1..=64 safe ASCII identifier bytes.".to_owned(),
        ));
    }
    Ok(Some(raw))
}

fn validate_proximity_disable_reason(reason: Option<&str>) -> Result<Option<&str>, WebError> {
    let Some(raw) = reason else {
        return Ok(None);
    };
    if raw.len() > MAX_PROXIMITY_DISABLE_REASON_BYTES
        || raw.trim().is_empty()
        || raw.chars().any(is_unsafe_proximity_char)
    {
        return Err(WebError::BadRequest(
            "Proximity disable reason must be 1..=256 safe non-blank bytes.".to_owned(),
        ));
    }
    Ok(Some(raw))
}

fn decode_proximity_status_bytes(bytes: &[u8]) -> ProximitySurfaceView {
    #[derive(serde::Deserialize)]
    struct ProximityStatusWire {
        #[serde(default)]
        active: bool,
        #[serde(default)]
        remaining_ttl_secs: u64,
        #[serde(default)]
        transport_mode: Option<String>,
        #[serde(default)]
        spool_queued: u32,
        #[serde(default)]
        spool_control: u32,
        #[serde(default)]
        spool_bulk: u32,
        #[serde(default)]
        spool_tombstones: u32,
    }
    serde_json::from_slice::<ProximityStatusWire>(bytes)
        .map(|wire| {
            if wire.active {
                let clamped_ttl = wire.remaining_ttl_secs.min(86_400);
                let safe_mode = wire.transport_mode.filter(|m| {
                    !m.is_empty()
                        && m.len() <= MAX_PROXIMITY_TRANSPORT_MODE_BYTES
                        && m.bytes().all(|b| (b' '..=b'~').contains(&b))
                        && !m.chars().any(is_unsafe_proximity_char)
                });
                ProximitySurfaceView::active(clamped_ttl, None).with_dtn_telemetry(
                    safe_mode,
                    wire.spool_queued,
                    wire.spool_control,
                    wire.spool_bulk,
                    wire.spool_tombstones,
                )
            } else {
                ProximitySurfaceView::disabled()
            }
        })
        .unwrap_or_else(|_| ProximitySurfaceView::disabled())
}

/// Disables the active foreground BLE 5 proximity session on `srxd`.
pub fn disable_daemon_proximity(
    state_dir: &Path,
    reason: Option<&str>,
) -> Result<ProximitySurfaceView, WebError> {
    let valid_reason = validate_proximity_disable_reason(reason)?;
    #[cfg(unix)]
    {
        unix::disable_proximity(state_dir, valid_reason)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, valid_reason);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Pairs one foreground manual BLE 5 proximity peer on `srxd`, failing closed under `AirgapLocal`.
pub fn pair_daemon_proximity(
    state_dir: &Path,
    egress: EgressTier,
    peer_short_fingerprint: &str,
    foreground_manual: bool,
) -> Result<serde_json::Value, WebError> {
    if egress == EgressTier::AirgapLocal {
        return Err(WebError::Forbidden(
            "BLE proximity pairing is blocked under AirgapLocal.".to_owned(),
        ));
    }
    if !foreground_manual {
        return Err(WebError::BadRequest(
            "Proximity pairing requires foreground_manual=true.".to_owned(),
        ));
    }
    if !(4..=64).contains(&peer_short_fingerprint.len())
        || !peer_short_fingerprint.as_bytes()[0].is_ascii_alphanumeric()
        || !peer_short_fingerprint
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(WebError::BadRequest(
            "peer_short_fingerprint must be 4..=64 ASCII alphanumeric or '-' chars starting with alphanumeric.".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        unix::pair_proximity(state_dir, peer_short_fingerprint, foreground_manual)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, peer_short_fingerprint, foreground_manual);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Enqueues a bounded proximity payload on `srxd`, failing closed under `AirgapLocal`.
pub fn enqueue_daemon_proximity(
    state_dir: &Path,
    egress: EgressTier,
    byte_len: u64,
    confirm_large: bool,
    change_id: Option<&str>,
) -> Result<ProximitySurfaceView, WebError> {
    if egress == EgressTier::AirgapLocal {
        return Err(WebError::Forbidden(
            "BLE proximity enqueue is blocked under AirgapLocal.".to_owned(),
        ));
    }
    if byte_len == 0 {
        return Err(WebError::BadRequest(
            "Proximity payload byte_len must be > 0.".to_owned(),
        ));
    }
    let valid_change_id = validate_proximity_change_id(change_id)?;
    #[cfg(unix)]
    {
        unix::enqueue_proximity(state_dir, byte_len, confirm_large, valid_change_id)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, byte_len, confirm_large, valid_change_id);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Queries live Sharbh Identity status from `srxd`, applying `AirgapLocal` override.
pub fn query_daemon_identity_status(
    state_dir: &Path,
    egress: EgressTier,
) -> Result<IdentityStatusView, WebError> {
    #[cfg(unix)]
    {
        unix::query_identity_status(state_dir, egress)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, egress);
        Ok(IdentityStatusView::inactive())
    }
}

/// Lists sanitized paired/revoked devices for an Operator or Observer session.
pub fn list_daemon_identity_devices(state_dir: &Path) -> Result<IdDeviceListResp, WebError> {
    #[cfg(unix)]
    {
        unix::list_identity_devices(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Ok(IdDeviceListResp {
            srx_id: None,
            devices: Vec::new(),
        })
    }
}

/// Lists sanitized `v0.4.0` federated attestation bindings for an Operator or Observer session.
pub fn list_daemon_identity_federation(state_dir: &Path) -> Result<IdFederationListResp, WebError> {
    #[cfg(unix)]
    {
        unix::list_identity_federation(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Ok(IdFederationListResp {
            bindings: Vec::new(),
        })
    }
}

/// Lists sanitized isolated `v0.4.0` local `SrxId` profiles for an Operator or Observer session.
pub fn list_daemon_identity_profiles(state_dir: &Path) -> Result<IdProfileListResp, WebError> {
    #[cfg(unix)]
    {
        unix::list_identity_profiles(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Ok(IdProfileListResp {
            profiles: Vec::new(),
        })
    }
}

fn contains_recovery_kit_marker(raw: &str) -> bool {
    let check = |text: &str| {
        let lower = text.to_ascii_lowercase();
        lower.contains("srx-rk1-")
            || lower.contains("srx-pqc-sk1:")
            || lower.contains("srx-pqc-wrap1:")
    };
    if check(raw) {
        return true;
    }
    let stripped: String = raw
        .chars()
        .filter(|c| !srx_proto::is_invisible_or_control(*c))
        .collect();
    check(&stripped)
}

fn scrub_identity_field(raw: &str, max_bytes: usize) -> String {
    if contains_recovery_kit_marker(raw) {
        return "[REDACTED]".to_owned();
    }
    let matcher = LinearSecretMatcher::new();
    let (scrubbed, _) = matcher.redact(raw);
    if contains_recovery_kit_marker(&scrubbed) {
        "[REDACTED]".to_owned()
    } else {
        sanitize_inline_label(&scrubbed, max_bytes)
    }
}

/// Validates a strict 64-character ASCII hex identity identifier and rejects recovery-kit text.
pub fn validate_identity_hex_64(raw: &str, field: &str) -> Result<String, WebError> {
    let trimmed = raw.trim();
    if contains_recovery_kit_marker(trimmed) {
        return Err(WebError::BadRequest(format!(
            "Refusing recovery-kit text in {field}."
        )));
    }
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WebError::BadRequest(format!(
            "{field} must be 64 ASCII hex characters."
        )));
    }
    if trimmed.bytes().all(|b| b == b'0') {
        return Err(WebError::BadRequest(format!(
            "{field} must not be all-zero."
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates a bounded identity label, rejecting control/bidi chars and recovery-kit text.
pub fn validate_identity_label(raw: &str, field: &str, max_len: usize) -> Result<String, WebError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(WebError::BadRequest(format!(
            "{field} must be 1..={max_len} bytes."
        )));
    }
    if contains_recovery_kit_marker(trimmed) {
        return Err(WebError::BadRequest(format!(
            "Refusing recovery-kit text in {field}."
        )));
    }
    if trimmed.chars().any(srx_proto::is_invisible_or_control) {
        return Err(WebError::BadRequest(format!(
            "{field} contains disallowed control or bidi characters."
        )));
    }
    Ok(trimmed.to_owned())
}

/// Parses a surface kind string for identity device enrollment forms.
pub fn parse_identity_surface_kind(raw: &str) -> Result<srx_proto::SurfaceKind, WebError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cli" => Ok(srx_proto::SurfaceKind::Cli),
        "tui" => Ok(srx_proto::SurfaceKind::Tui),
        "desktop" | "desktop-gui" => Ok(srx_proto::SurfaceKind::DesktopGui),
        "web" => Ok(srx_proto::SurfaceKind::Web),
        "mobile" => Ok(srx_proto::SurfaceKind::Mobile),
        "tablet" => Ok(srx_proto::SurfaceKind::Tablet),
        "tv" | "tv-kiosk" => Ok(srx_proto::SurfaceKind::TvKiosk),
        _ => Err(WebError::BadRequest(
            "surface_kind must be cli|tui|desktop|web|mobile|tablet|tv.".to_owned(),
        )),
    }
}

/// Enrolls one device against the live `srxd` identity store (Operator-only).
pub fn add_daemon_identity_device(
    state_dir: &Path,
    req: &IdDeviceAddReq,
) -> Result<IdDeviceAddResp, WebError> {
    #[cfg(unix)]
    {
        unix::add_identity_device(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Identity RPC bridge requires Unix.".to_owned(),
        ))
    }
}

/// Revokes one device against the live `srxd` identity store (Operator-only).
pub fn revoke_daemon_identity_device(
    state_dir: &Path,
    req: &IdDeviceRevokeReq,
) -> Result<IdDeviceRevokeResp, WebError> {
    #[cfg(unix)]
    {
        unix::revoke_identity_device(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Identity RPC bridge requires Unix.".to_owned(),
        ))
    }
}

/// Links one read-only TV device against the live `srxd` identity store (Operator-only).
pub fn link_daemon_identity_tv(
    state_dir: &Path,
    req: &IdLinkTvReq,
) -> Result<IdLinkTvResp, WebError> {
    #[cfg(unix)]
    {
        unix::link_identity_tv(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Identity RPC bridge requires Unix.".to_owned(),
        ))
    }
}

/// Binds one federated attestation against `srxd`, failing closed under `AirgapLocal`.
pub fn bind_daemon_identity_federation(
    state_dir: &Path,
    egress: EgressTier,
    req: &IdFederationBindReq,
) -> Result<IdFederationBindResp, WebError> {
    if egress == EgressTier::AirgapLocal {
        return Err(WebError::Forbidden(
            "Federation bind is blocked under AirgapLocal.".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        unix::bind_identity_federation(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Identity RPC bridge requires Unix.".to_owned(),
        ))
    }
}

/// Revokes one federated attestation against `srxd` (Operator-only).
pub fn revoke_daemon_identity_federation(
    state_dir: &Path,
    req: &IdFederationRevokeReq,
) -> Result<IdFederationRevokeResp, WebError> {
    #[cfg(unix)]
    {
        unix::revoke_identity_federation(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Identity RPC bridge requires Unix.".to_owned(),
        ))
    }
}

/// Dispatches an Operator [`MeshUiIntent`] to `srxd`, failing closed under `AirgapLocal`.
pub fn dispatch_daemon_mesh_intent(
    state_dir: &Path,
    egress: EgressTier,
    intent: &MeshUiIntent,
) -> Result<serde_json::Value, WebError> {
    if egress == EgressTier::AirgapLocal {
        return Err(WebError::Forbidden(
            "Compute mesh is blocked under AirgapLocal.".to_owned(),
        ));
    }
    validate_mesh_intent(intent)?;
    #[cfg(unix)]
    {
        unix::dispatch_mesh_intent(state_dir, intent)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, intent);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Submits an Operator approval decision (`CMD_APPROVAL_DECIDE`) to `srxd`.
pub fn decide_daemon_approval(
    state_dir: &Path,
    req: &ApprovalDecideReq,
) -> Result<PendingApprovalRecord, WebError> {
    validate_approval_req(req)?;
    #[cfg(unix)]
    {
        unix::decide_approval(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Updates an orchestration run lifecycle status (`CMD_RUN_UPDATE`) on `srxd`.
pub fn update_daemon_run(state_dir: &Path, req: &RunUpdateReq) -> Result<RunRecord, WebError> {
    validate_run_req(req)?;
    #[cfg(unix)]
    {
        unix::update_run(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Spawns a live PTY session (`CMD_SESSION_SPAWN`) on `srxd`.
pub fn spawn_daemon_session(
    state_dir: &Path,
    req: &SessionSpawnReq,
) -> Result<LiveSessionInfo, WebError> {
    validate_spawn_req(req)?;
    #[cfg(unix)]
    {
        unix::spawn_session(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

fn validate_read_v2_req(req: &srx_proto::SessionReadV2Req) -> Result<(), WebError> {
    validate_identifier(&req.session_id, "session_id")?;
    if let Some(max_bytes) = req.max_bytes
        && (max_bytes == 0 || (max_bytes as usize) > MAX_PTY_READ_BYTES)
    {
        return Err(WebError::BadRequest(format!(
            "Invalid max_bytes: must be 1..={MAX_PTY_READ_BYTES}."
        )));
    }
    Ok(())
}

/// Reads bounded cursor- and generation-aware PTY output (`CMD_SESSION_READ_V2`) on `srxd`.
pub fn read_daemon_session_v2(
    state_dir: &Path,
    req: &srx_proto::SessionReadV2Req,
) -> Result<srx_proto::SessionReadV2Resp, WebError> {
    validate_read_v2_req(req)?;
    #[cfg(unix)]
    {
        unix::read_session_v2(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Reads bounded output from a live PTY session (`CMD_SESSION_READ`) on `srxd`.
pub fn read_daemon_session(
    state_dir: &Path,
    req: &SessionReadReq,
) -> Result<SessionReadResp, WebError> {
    validate_read_req(req)?;
    #[cfg(unix)]
    {
        unix::read_session(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Writes bounded UTF-8 input (`<= MAX_PTY_WRITE_BYTES`) to a live PTY session (`CMD_SESSION_WRITE`).
pub fn write_daemon_session(state_dir: &Path, req: &SessionWriteReq) -> Result<(), WebError> {
    validate_write_req(req)?;
    #[cfg(unix)]
    {
        unix::write_session(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Terminates a live PTY session (`CMD_SESSION_KILL`) on `srxd`.
pub fn kill_daemon_session(state_dir: &Path, req: &SessionKillReq) -> Result<(), WebError> {
    validate_identifier(&req.session_id, "session_id")?;
    #[cfg(unix)]
    {
        unix::kill_session(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches a bounded unified Git diff (`CMD_WORKTREE_DIFF`) for a worktree from `srxd`.
pub fn fetch_daemon_worktree_diff(
    state_dir: &Path,
    req: &WorktreeDiffReq,
) -> Result<WorktreeDiffResp, WebError> {
    validate_identifier(&req.id, "worktree_id")?;
    #[cfg(unix)]
    {
        unix::fetch_worktree_diff(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists durable `plan/tasks/*.md` items from `srxd` (`rpc_kind::PLAN_LIST`).
pub fn list_daemon_plan_items(state_dir: &Path) -> Result<PlanListResponse, WebError> {
    #[cfg(unix)]
    {
        unix::list_plan_items(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Applies one validated key-based `plan/` mutation via `srxd` (`rpc_kind::PLAN_MUTATE`).
pub fn mutate_daemon_plan(
    state_dir: &Path,
    op: &PlanMutationOp,
) -> Result<PlanMutationResponse, WebError> {
    validate_plan_mutation_op(op)?;
    #[cfg(unix)]
    {
        unix::mutate_plan(state_dir, op)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, op);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Runs the out-of-process `srx-verify` self-test (`CMD_VERIFY_SELF_TEST`) on `srxd`.
pub fn run_daemon_verify_self_test(state_dir: &Path) -> Result<VerifySelfTestResp, WebError> {
    #[cfg(unix)]
    {
        unix::run_verify_self_test(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Runs the out-of-process `srx-relay` probe (`CMD_RELAY_PROBE`) on `srxd`.
pub fn run_daemon_relay_probe(state_dir: &Path) -> Result<RelayProbeResp, WebError> {
    #[cfg(unix)]
    {
        unix::run_relay_probe(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Queries live MCP stdio server diagnostics (`CMD_MCP_STATUS`) from `srxd`.
pub fn query_daemon_mcp_status(state_dir: &Path) -> Result<McpStatusResp, WebError> {
    #[cfg(unix)]
    {
        unix::query_mcp_status(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Queries live sanitized protocol surface state (`CMD_PROTOCOL_SURFACE_GET`) from `srxd`.
pub fn query_daemon_protocol_surface(
    state_dir: &Path,
) -> Result<srx_proto::ProtocolSurfaceSnapshotResp, WebError> {
    #[cfg(unix)]
    {
        unix::query_protocol_surface(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Runs live pinned stdio MCP probes (`CMD_MCP_PROBE`) on `srxd`.
pub fn run_daemon_mcp_probe(state_dir: &Path, req: &McpProbeReq) -> Result<McpProbeResp, WebError> {
    if let Some(id) = req.server_id.as_deref() {
        validate_identifier(id, "server_id")?;
    }
    #[cfg(unix)]
    {
        unix::run_mcp_probe(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Queries active per-session MCP tool grants (`CMD_MCP_GRANTS_LIST`) from `srxd`.
pub fn query_daemon_mcp_grants(
    state_dir: &Path,
    req: &McpGrantsListReq,
) -> Result<McpGrantsListResp, WebError> {
    if let Some(id) = req.session_id.as_deref() {
        validate_identifier(id, "session_id")?;
    }
    if let Some(id) = req.server_id.as_deref() {
        validate_identifier(id, "server_id")?;
    }
    #[cfg(unix)]
    {
        unix::query_mcp_grants(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Creates or refreshes an explicit per-session MCP tool grant (`CMD_MCP_GRANT`) on `srxd`.
pub fn grant_daemon_mcp_tool(state_dir: &Path, req: &McpGrantReq) -> Result<McpGrantDto, WebError> {
    validate_identifier(&req.session_id, "session_id")?;
    validate_identifier(&req.server_id, "server_id")?;
    if req.tool_name.trim().is_empty()
        || req.tool_name.len() > MAX_ID_BYTES
        || req
            .tool_name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(WebError::BadRequest("Invalid MCP tool_name.".to_owned()));
    }
    #[cfg(unix)]
    {
        unix::grant_mcp_tool(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Queries `CMD_GRAPH_STATUS` (`0x0810`) on `srxd`.
pub fn query_daemon_graph_status(
    state_dir: &Path,
    req: &srx_proto::GraphStatusReq,
) -> Result<srx_proto::GraphStatusResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_GRAPH_STATUS, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Sends `CMD_GRAPH_REINDEX_PATH` (`0x0811`) on `srxd`.
pub fn reindex_daemon_graph_path(
    state_dir: &Path,
    req: &srx_proto::GraphReindexPathReq,
) -> Result<srx_proto::GraphReindexPathResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_GRAPH_REINDEX_PATH, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists pages via `CMD_GRAPH_PAGE_LIST` (`0x0812`) on `srxd`.
pub fn list_daemon_graph_pages(
    state_dir: &Path,
    req: &srx_proto::GraphPageListReq,
) -> Result<srx_proto::GraphPageListResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_GRAPH_PAGE_LIST, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Queries backlinks via `CMD_GRAPH_BACKLINKS` (`0x0813`) on `srxd`.
pub fn query_daemon_graph_backlinks(
    state_dir: &Path,
    req: &srx_proto::GraphBacklinksReq,
) -> Result<srx_proto::GraphBacklinksResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_GRAPH_BACKLINKS, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Resolves a reference via `CMD_GRAPH_RESOLVE_REF` (`0x0814`) on `srxd`.
pub fn resolve_daemon_graph_ref(
    state_dir: &Path,
    req: &srx_proto::GraphResolveRefReq,
) -> Result<srx_proto::GraphResolveRefResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_GRAPH_RESOLVE_REF, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Runs a bounded flat query via `CMD_GRAPH_QUERY` (`0x0815`) on `srxd`.
pub fn run_daemon_graph_query(
    state_dir: &Path,
    req: &srx_proto::GraphQueryReq,
) -> Result<srx_proto::GraphQueryResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_GRAPH_QUERY, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches 1–2 hop neighbors via `CMD_GRAPH_NEIGHBORS` (`0x0816`) on `srxd`.
pub fn query_daemon_graph_neighbors(
    state_dir: &Path,
    req: &srx_proto::GraphNeighborsReq,
) -> Result<srx_proto::GraphNeighborsResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_GRAPH_NEIGHBORS, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Applies a hash-guarded patch via `CMD_OUTLINER_PATCH_FILE` (`0x0817`) on `srxd`.
pub fn patch_daemon_outliner_file(
    state_dir: &Path,
    req: &srx_proto::OutlinerPatchFileReq,
) -> Result<srx_proto::OutlinerPatchFileResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_OUTLINER_PATCH_FILE, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Atomically renames a vault page and rewrites backlinks via `CMD_OUTLINER_RENAME_PAGE` (`0x0820`).
pub fn rename_daemon_outliner_page(
    state_dir: &Path,
    req: &srx_proto::OutlinerRenamePageReq,
) -> Result<srx_proto::OutlinerRenamePageResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_OUTLINER_RENAME_PAGE, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Safely deletes a vault page with CAS check and backlink count via `CMD_OUTLINER_DELETE_PAGE` (`0x0821`).
pub fn delete_daemon_outliner_page(
    state_dir: &Path,
    req: &srx_proto::OutlinerDeletePageReq,
) -> Result<srx_proto::OutlinerDeletePageResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_OUTLINER_DELETE_PAGE, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Runs stratified Datalog `CMD_GRAPH_DATALOG_QUERY` (`0x0818`) on `srxd`.
pub fn run_daemon_datalog_query(
    state_dir: &Path,
    req: &srx_proto::GraphDatalogQueryReq,
) -> Result<srx_proto::GraphDatalogQueryResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_GRAPH_DATALOG_QUERY, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists due `#card` entries via `CMD_SRS_DUE_LIST` (`0x0819`) on `srxd`.
pub fn list_daemon_srs_due(
    state_dir: &Path,
    req: &srx_proto::SrsDueListReq,
) -> Result<srx_proto::SrsDueListResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_SRS_DUE_LIST, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Records an `SM-2` review via `CMD_SRS_RECORD_REVIEW` (`0x081A`) on `srxd`.
pub fn record_daemon_srs_review(
    state_dir: &Path,
    req: &srx_proto::SrsRecordReviewReq,
) -> Result<srx_proto::SrsRecordReviewResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_SRS_RECORD_REVIEW, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Computes deterministic graph layout via `CMD_GRAPH_FORCE_LAYOUT` (`0x081B`) on `srxd`.
pub fn compute_daemon_graph_layout(
    state_dir: &Path,
    req: &srx_proto::GraphForceLayoutReq,
) -> Result<srx_proto::GraphForceLayoutResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_GRAPH_FORCE_LAYOUT, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Loads a YAML whiteboard via `CMD_WHITEBOARD_LOAD` (`0x081C`) on `srxd`.
pub fn load_daemon_whiteboard(
    state_dir: &Path,
    req: &srx_proto::WhiteboardLoadReq,
) -> Result<srx_proto::WhiteboardLoadResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_WHITEBOARD_LOAD, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Patches a YAML whiteboard via `CMD_WHITEBOARD_PATCH` (`0x081D`) on `srxd`.
pub fn patch_daemon_whiteboard(
    state_dir: &Path,
    req: &srx_proto::WhiteboardPatchReq,
) -> Result<srx_proto::WhiteboardPatchResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_WHITEBOARD_PATCH, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists immutable-PDF sidecar annotations via `CMD_PDF_ANNOTATION_LIST` (`0x081E`) on `srxd`.
pub fn list_daemon_pdf_annotations(
    state_dir: &Path,
    req: &srx_proto::PdfAnnotationListReq,
) -> Result<srx_proto::PdfAnnotationListResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_PDF_ANNOTATION_LIST, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Upserts immutable-PDF sidecar annotations via `CMD_PDF_ANNOTATION_UPSERT` (`0x081F`) on `srxd`.
pub fn upsert_daemon_pdf_annotations(
    state_dir: &Path,
    req: &srx_proto::PdfAnnotationUpsertReq,
) -> Result<srx_proto::PdfAnnotationUpsertResp, WebError> {
    #[cfg(unix)]
    {
        unix::graph_call(state_dir, srx_proto::CMD_PDF_ANNOTATION_UPSERT, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Revokes matching per-session MCP tool grants (`CMD_MCP_REVOKE`) on `srxd`.
pub fn revoke_daemon_mcp_tool(
    state_dir: &Path,
    req: &McpRevokeReq,
) -> Result<McpRevokeResp, WebError> {
    validate_identifier(&req.session_id, "session_id")?;
    if let Some(id) = req.server_id.as_deref() {
        validate_identifier(id, "server_id")?;
    }
    if let Some(name) = req.tool_name.as_deref()
        && (name.trim().is_empty()
            || name.len() > MAX_ID_BYTES
            || name.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
        return Err(WebError::BadRequest("Invalid MCP tool_name.".to_owned()));
    }
    #[cfg(unix)]
    {
        unix::revoke_mcp_tool(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Calls a granted MCP tool through Cedar policy enforcement (`CMD_MCP_CALL`) on `srxd`.
pub fn call_daemon_mcp_tool(state_dir: &Path, req: &McpCallReq) -> Result<McpCallResp, WebError> {
    validate_identifier(&req.session_id, "session_id")?;
    validate_identifier(&req.server_id, "server_id")?;
    if req.tool_name.trim().is_empty()
        || req.tool_name.len() > MAX_ID_BYTES
        || req
            .tool_name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(WebError::BadRequest("Invalid MCP tool_name.".to_owned()));
    }
    #[cfg(unix)]
    {
        unix::call_mcp_tool(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Creates an isolated Git worktree card (`CMD_WORKTREE_CREATE`) on `srxd`.
pub fn create_daemon_worktree(
    state_dir: &Path,
    req: &WorktreeCreateReq,
) -> Result<WorktreeRecord, WebError> {
    validate_identifier(&req.slug, "slug")?;
    validate_optional_ref(req.branch.as_deref(), "branch")?;
    validate_optional_ref(req.base_ref.as_deref(), "base_ref")?;
    #[cfg(unix)]
    {
        unix::create_worktree(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Updates the Kanban card state of one worktree (`CMD_WORKTREE_UPDATE_CARD`) on `srxd`.
pub fn update_daemon_worktree_card(
    state_dir: &Path,
    req: &WorktreeCardUpdateReq,
) -> Result<WorktreeRecord, WebError> {
    validate_identifier(&req.id, "id")?;
    #[cfg(unix)]
    {
        unix::update_worktree_card(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Removes an isolated Git worktree (`CMD_WORKTREE_REMOVE`) on `srxd`.
pub fn remove_daemon_worktree(state_dir: &Path, req: &WorktreeRemoveReq) -> Result<(), WebError> {
    validate_identifier(&req.id, "id")?;
    #[cfg(unix)]
    {
        unix::remove_worktree(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Creates a new orchestration run (`CMD_RUN_CREATE`) on `srxd`.
pub fn create_daemon_run(state_dir: &Path, req: &RunCreateReq) -> Result<RunRecord, WebError> {
    validate_identifier(&req.name, "name")?;
    if let Some(wt) = req.worktree_id.as_deref() {
        validate_identifier(wt, "worktree_id")?;
    }
    #[cfg(unix)]
    {
        unix::create_run(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists decision gates for one orchestration run (`CMD_GATE_LIST`) from `srxd`.
pub fn list_daemon_gates(state_dir: &Path, run_id: &str) -> Result<Vec<GateRecord>, WebError> {
    validate_identifier(run_id, "run_id")?;
    #[cfg(unix)]
    {
        unix::list_gates(state_dir, run_id)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, run_id);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Resolves an open decision gate (`CMD_GATE_RESOLVE`) on `srxd`.
pub fn resolve_daemon_gate(
    state_dir: &Path,
    req: &GateResolveReq,
) -> Result<GateResolveResp, WebError> {
    validate_identifier(&req.gate_id, "gate_id")?;
    validate_identifier(&req.actor, "actor")?;
    validate_identifier(&req.decision, "decision")?;
    if let Some(note) = req.note.as_deref()
        && (note.len() > MAX_NOTE_BYTES || note.chars().any(char::is_control))
    {
        return Err(WebError::BadRequest(format!(
            "Invalid note: must be <= {MAX_NOTE_BYTES} bytes with no control characters."
        )));
    }
    #[cfg(unix)]
    {
        unix::resolve_gate(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Creates a new decision gate (`CMD_GATE_CREATE`) on `srxd`.
pub fn create_daemon_gate(state_dir: &Path, req: &GateCreateReq) -> Result<GateRecord, WebError> {
    validate_identifier(&req.run_id, "run_id")?;
    if let Some(task_id) = req.task_id.as_deref() {
        validate_identifier(task_id, "task_id")?;
    }
    if req.question.trim().is_empty()
        || req.question.len() > MAX_NOTE_BYTES
        || req
            .question
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return Err(WebError::BadRequest(format!(
            "Invalid question: must be 1..={MAX_NOTE_BYTES} bytes with no control or invisible characters."
        )));
    }
    if req.options.len() > MAX_GATE_OPTIONS {
        return Err(WebError::BadRequest(format!(
            "Invalid options: at most {MAX_GATE_OPTIONS} options permitted."
        )));
    }
    for opt in &req.options {
        validate_identifier(opt, "gate option")?;
    }
    #[cfg(unix)]
    {
        unix::create_gate(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists orchestration tasks for one run (`CMD_TASK_LIST`) from `srxd`.
pub fn list_daemon_tasks(state_dir: &Path, run_id: &str) -> Result<Vec<TaskRecord>, WebError> {
    validate_identifier(run_id, "run_id")?;
    #[cfg(unix)]
    {
        unix::list_tasks(state_dir, run_id)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, run_id);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists orchestration worker dispatches for one run (`CMD_WORKER_LIST`) from `srxd`.
pub fn list_daemon_workers(
    state_dir: &Path,
    run_id: &str,
) -> Result<Vec<DispatchRecord>, WebError> {
    validate_identifier(run_id, "run_id")?;
    #[cfg(unix)]
    {
        unix::list_workers(state_dir, run_id)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, run_id);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Creates a new orchestration task (`CMD_TASK_CREATE`) on `srxd`.
pub fn create_daemon_task(state_dir: &Path, req: &TaskCreateReq) -> Result<TaskRecord, WebError> {
    validate_identifier(&req.run_id, "run_id")?;
    validate_identifier(&req.title, "title")?;
    validate_text_payload(&req.spec, "spec", MAX_TASK_SPEC_BYTES, false)?;
    if req.depends_on.len() > MAX_DAEMON_ITEMS {
        return Err(WebError::BadRequest(format!(
            "Invalid depends_on: at most {MAX_DAEMON_ITEMS} entries permitted."
        )));
    }
    for dep in &req.depends_on {
        validate_identifier(dep, "depends_on")?;
    }
    #[cfg(unix)]
    {
        unix::create_task(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Updates an orchestration task status (`CMD_TASK_UPDATE`) on `srxd`.
pub fn update_daemon_task(state_dir: &Path, req: &TaskUpdateReq) -> Result<TaskRecord, WebError> {
    validate_identifier(&req.task_id, "task_id")?;
    if let Some(note) = req.note.as_deref()
        && (note.len() > MAX_NOTE_BYTES
            || note
                .chars()
                .any(|c| c.is_control() || srx_policy::is_invisible_format(c)))
    {
        return Err(WebError::BadRequest(format!(
            "Invalid note: must be <= {MAX_NOTE_BYTES} bytes with no control or invisible characters."
        )));
    }
    #[cfg(unix)]
    {
        unix::update_task(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Starts a worker dispatch (`CMD_WORKER_START`) on `srxd`.
pub fn start_daemon_worker(
    state_dir: &Path,
    req: &WorkerStartReq,
) -> Result<DispatchRecord, WebError> {
    validate_identifier(&req.run_id, "run_id")?;
    validate_identifier(&req.task_id, "task_id")?;
    validate_identifier(&req.agent, "agent")?;
    if let Some(wt) = req.worktree_id.as_deref() {
        validate_identifier(wt, "worktree_id")?;
    }
    if let Some(srv) = req.target_server.as_deref() {
        validate_identifier(srv, "target_server")?;
        if srv.chars().any(char::is_whitespace) {
            return Err(WebError::BadRequest(
                "Invalid target_server: whitespace is not permitted.".to_owned(),
            ));
        }
    }
    if req.command.len() > MAX_WORKER_CMD_ARGS {
        return Err(WebError::BadRequest(format!(
            "Invalid command: at most {MAX_WORKER_CMD_ARGS} arguments permitted."
        )));
    }
    if let Some(first) = req.command.first()
        && first.trim().is_empty()
    {
        return Err(WebError::BadRequest(
            "Invalid command: executable name must be non-empty.".to_owned(),
        ));
    }
    for arg in &req.command {
        if arg.len() > MAX_WORKER_CMD_ARG_BYTES
            || arg
                .chars()
                .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return Err(WebError::BadRequest(format!(
                "Invalid command argument: exceeds {MAX_WORKER_CMD_ARG_BYTES} bytes or contains forbidden characters."
            )));
        }
    }
    if let Some(raw) = req.inject_prompt.as_deref() {
        validate_text_payload(raw, "inject_prompt", MAX_INJECT_PROMPT_BYTES, true)?;
    }
    #[cfg(unix)]
    {
        unix::start_worker(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Completes a worker dispatch (`CMD_WORKER_DONE`) on `srxd`.
pub fn finish_daemon_worker(
    state_dir: &Path,
    req: &WorkerDoneReq,
) -> Result<DispatchRecord, WebError> {
    validate_identifier(&req.task_id, "task_id")?;
    validate_identifier(&req.dispatch_id, "dispatch_id")?;
    validate_text_payload(&req.summary, "summary", MAX_INJECT_PROMPT_BYTES, false)?;
    #[cfg(unix)]
    {
        unix::finish_worker(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Sends an orchestration mailbox message (`CMD_MAILBOX_SEND`) on `srxd`.
pub fn send_daemon_mailbox(
    state_dir: &Path,
    req: &MailboxSendReq,
) -> Result<MailboxMessage, WebError> {
    validate_identifier(&req.run_id, "run_id")?;
    validate_identifier(&req.sender, "sender")?;
    validate_identifier(&req.recipient, "recipient")?;
    validate_text_payload(&req.body, "body", MAX_MAILBOX_BODY_BYTES, true)?;
    #[cfg(unix)]
    {
        unix::send_mailbox(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Checks mailbox messages (`CMD_MAILBOX_CHECK`) on `srxd`.
pub fn check_daemon_mailbox(
    state_dir: &Path,
    req: &MailboxCheckReq,
) -> Result<Vec<MailboxMessage>, WebError> {
    validate_identifier(&req.run_id, "run_id")?;
    validate_identifier(&req.recipient, "recipient")?;
    #[cfg(unix)]
    {
        unix::check_mailbox(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists paired devices with `ticket_code` redacted (`CMD_PAIR_LIST`) from `srxd`.
pub fn list_daemon_pairs(state_dir: &Path) -> Result<Vec<PairedDeviceRecord>, WebError> {
    #[cfg(unix)]
    {
        unix::list_pairs(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Creates a short-lived device pairing record (`CMD_PAIR_CREATE`) on `srxd`.
pub fn create_daemon_pair(
    state_dir: &Path,
    req: &PairCreateReq,
) -> Result<PairedDeviceRecord, WebError> {
    validate_pair_surface(&req.surface)?;
    #[cfg(unix)]
    {
        unix::create_pair(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Revokes a paired device (`CMD_PAIR_REVOKE`) on `srxd`.
pub fn revoke_daemon_pair(state_dir: &Path, req: &PairRevokeReq) -> Result<(), WebError> {
    validate_identifier(&req.device_id, "device_id")?;
    #[cfg(unix)]
    {
        unix::revoke_pair(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Reads one durable `plan/tasks/*.md` item and bounded Markdown body from `srxd` (`PLAN_GET`).
pub fn get_daemon_plan_item(state_dir: &Path, key: &str) -> Result<PlanGetResponse, WebError> {
    if !is_valid_plan_key(key) {
        return Err(WebError::BadRequest(format!("Invalid plan key '{key}'.")));
    }
    #[cfg(unix)]
    {
        unix::get_plan_item(state_dir, key)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, key);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Drains bounded sanitized swarm push events (`0x013A`/`0x013B`) from `srxd`.
pub fn query_daemon_swarm_events(
    state_dir: &Path,
    req: &SwarmEventSubscribeRequest,
    timeout: Duration,
) -> Result<Vec<SwarmPushEvent>, WebError> {
    #[cfg(unix)]
    {
        unix::subscribe_swarm_events(state_dir, req, timeout)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req, timeout);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Streams sanitized live swarm and `plan/` push events (`0x013A`/`0x013B`) from `srxd`.
pub fn stream_daemon_swarm_events<F>(
    state_dir: &Path,
    req: &SwarmEventSubscribeRequest,
    poll_timeout: Duration,
    on_event: F,
) -> Result<(), WebError>
where
    F: FnMut(Option<SwarmPushEvent>) -> bool,
{
    #[cfg(unix)]
    {
        unix::stream_swarm_events(state_dir, req, poll_timeout, on_event)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req, poll_timeout, on_event);
        Err(WebError::BadRequest(
            "Live srxd IPC requires Unix.".to_owned(),
        ))
    }
}

/// Dispatches an Operator-gated `/work` DAG manifest (`0x0138`) to `srxd`.
pub fn dispatch_daemon_work(
    state_dir: &Path,
    req: &WorkDispatchRequest,
) -> Result<WorkDispatchResponse, WebError> {
    validate_work_dispatch_req(req)?;
    #[cfg(unix)]
    {
        unix::dispatch_work(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Starts an Operator-gated unified `/loop` (`0x0139`) on `srxd`.
pub fn start_daemon_loop(
    state_dir: &Path,
    req: &LoopStartRequest,
) -> Result<LoopStartResponse, WebError> {
    validate_loop_start_req(req)?;
    #[cfg(unix)]
    {
        unix::start_loop(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches usage, quota, and circuit-breaker summary from `srxd` (`0x006D`).
pub fn fetch_daemon_usage(state_dir: &Path) -> Result<UsageSummaryResp, WebError> {
    #[cfg(unix)]
    {
        unix::fetch_usage(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches rolling-window subscription quota summary from `srxd` (`0x032C`).
pub fn fetch_daemon_quota_summary(
    state_dir: &Path,
) -> Result<srx_proto::QuotaSummaryResp, WebError> {
    #[cfg(unix)]
    {
        unix::fetch_quota_summary(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches non-PII credential pool status from `srxd` (`0x032D`).
pub fn fetch_daemon_pool_status(state_dir: &Path) -> Result<srx_proto::PoolStatusResp, WebError> {
    #[cfg(unix)]
    {
        unix::fetch_pool_status(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches or refreshes opt-in offline session usage rollups from `srxd` (`0x0383`).
/// Returns `Ok(None)` when the daemon does not advertise `EXT_CAP_HOST_USAGE_ROLLUP_V1`.
pub fn fetch_daemon_host_usage_rollup(
    state_dir: &Path,
    force_rescan: bool,
) -> Result<Option<srx_proto::HostUsageRollupResp>, WebError> {
    #[cfg(unix)]
    {
        unix::fetch_host_usage_rollup(state_dir, force_rescan)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, force_rescan);
        Ok(None)
    }
}

/// Fetches or refreshes offline host discovery state from `srxd` (`0x0381`).
/// Returns `Ok(None)` when the daemon does not advertise `EXT_CAP_HOST_DISCOVERY_V1`.
pub fn fetch_daemon_host_discovery(
    state_dir: &Path,
    force_refresh: bool,
) -> Result<Option<srx_proto::HostDiscoveryStatusResp>, WebError> {
    #[cfg(unix)]
    {
        unix::fetch_host_discovery(state_dir, force_refresh)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, force_refresh);
        Ok(None)
    }
}

/// Fetches redacted configuration provenance from `srxd` (`0x0382`).
/// Returns `Ok(None)` when the daemon does not advertise `EXT_CAP_HOST_DISCOVERY_V1`.
pub fn fetch_daemon_config_explain(
    state_dir: &Path,
    req: &srx_proto::ConfigExplainReq,
) -> Result<Option<srx_proto::ConfigExplainResp>, WebError> {
    req.validate_bounds()
        .map_err(|e| WebError::BadRequest(e.to_owned()))?;
    #[cfg(unix)]
    {
        unix::fetch_config_explain(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Ok(None)
    }
}

/// Dispatches an Operator-gated credential pool action to `srxd` (`0x032E`).
pub fn run_daemon_pool_action(
    state_dir: &Path,
    req: &srx_proto::PoolActionReq,
) -> Result<srx_proto::PoolActionResp, WebError> {
    #[cfg(unix)]
    {
        unix::run_pool_action(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists persisted `/schedule` local automations from `srxd` (`0x0061`).
pub fn list_daemon_schedules(state_dir: &Path) -> Result<Vec<ScheduleRecord>, WebError> {
    #[cfg(unix)]
    {
        unix::list_schedules(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Creates a persisted `/schedule` local automation (`0x0060`).
pub fn create_daemon_schedule(
    state_dir: &Path,
    req: &ScheduleCreateReq,
) -> Result<ScheduleRecord, WebError> {
    #[cfg(unix)]
    {
        unix::create_schedule(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Deletes a persisted `/schedule` local automation (`0x0062`).
pub fn delete_daemon_schedule(state_dir: &Path, req: &ScheduleIdReq) -> Result<bool, WebError> {
    #[cfg(unix)]
    {
        unix::delete_schedule(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Enables or disables a `/schedule` local automation (`0x0063`).
pub fn toggle_daemon_schedule(
    state_dir: &Path,
    req: &ScheduleToggleReq,
) -> Result<ScheduleRecord, WebError> {
    #[cfg(unix)]
    {
        unix::toggle_schedule(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Triggers a `/schedule` local automation immediately (`0x0064`).
pub fn run_daemon_schedule_now(
    state_dir: &Path,
    req: &ScheduleIdReq,
) -> Result<ScheduleRecord, WebError> {
    #[cfg(unix)]
    {
        unix::run_schedule_now(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists installed plugins read-only over `srxd` IPC (`0x0F01`, `FF-174`).
pub fn list_daemon_plugins(state_dir: &Path) -> Result<srx_proto::PluginListResp, WebError> {
    #[cfg(unix)]
    {
        unix::list_plugins(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists active validated plugin `UiSlotTree` entries read-only over `srxd` IPC (`0x0F0B`, `FF-174`).
pub fn list_daemon_plugin_slots(
    state_dir: &Path,
) -> Result<srx_proto::PluginUiSlotListResp, WebError> {
    #[cfg(unix)]
    {
        unix::list_plugin_slots(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches read-only Cedar policy explanation for one plugin over `srxd` IPC (`0x0F08`, `FF-174`).
pub fn explain_daemon_plugin(
    state_dir: &Path,
    plugin_id: &str,
) -> Result<srx_proto::PluginExplainResp, WebError> {
    #[cfg(unix)]
    {
        unix::explain_plugin(state_dir, plugin_id)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, plugin_id);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Enables an installed plugin over `srxd` IPC (`0x0F03`, `FF-169`).
pub fn enable_daemon_plugin(
    state_dir: &Path,
    plugin_id: &str,
) -> Result<srx_proto::PluginActionResp, WebError> {
    #[cfg(unix)]
    {
        unix::enable_plugin(state_dir, plugin_id)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, plugin_id);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Disables an active plugin over `srxd` IPC (`0x0F04`, `FF-169`).
pub fn disable_daemon_plugin(
    state_dir: &Path,
    plugin_id: &str,
) -> Result<srx_proto::PluginActionResp, WebError> {
    #[cfg(unix)]
    {
        unix::disable_plugin(state_dir, plugin_id)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, plugin_id);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Revokes a plugin monotonically over `srxd` IPC (`0x0F07`, `FF-169`).
pub fn revoke_daemon_plugin(
    state_dir: &Path,
    plugin_id: &str,
    reason: &str,
    epoch: u64,
) -> Result<srx_proto::PluginActionResp, WebError> {
    #[cfg(unix)]
    {
        unix::revoke_plugin(state_dir, plugin_id, reason, epoch)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, plugin_id, reason, epoch);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Removes (uninstalls and purges) an installed plugin over `srxd` IPC (`0x0F05`, `FF-169`).
pub fn remove_daemon_plugin(
    state_dir: &Path,
    plugin_id: &str,
) -> Result<srx_proto::PluginActionResp, WebError> {
    #[cfg(unix)]
    {
        unix::remove_plugin(state_dir, plugin_id)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, plugin_id);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Records a human repository plugin approval over `srxd` IPC (`0x0F06`, `FF-169`).
pub fn approve_daemon_plugin(
    state_dir: &Path,
    req: &srx_proto::PluginApproveReq,
) -> Result<srx_proto::PluginActionResp, WebError> {
    #[cfg(unix)]
    {
        unix::approve_plugin(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Searches verified marketplace snapshots or display shards over `srxd` IPC (`0x0F81`).
pub fn search_daemon_marketplace(
    state_dir: &Path,
    req: &srx_proto::MarketSearchReq,
) -> Result<srx_proto::MarketSearchResp, WebError> {
    #[cfg(unix)]
    {
        unix::search_marketplace(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists committed marketplace display shards over `srxd` IPC (`0x0F82`).
pub fn list_daemon_marketplace_shards(
    state_dir: &Path,
) -> Result<srx_proto::MarketShardListResp, WebError> {
    #[cfg(unix)]
    {
        unix::list_marketplace_shards(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists installed rules, skills, plugins, hooks, and MCP configs (`0x006E`).
pub fn list_daemon_customizations(state_dir: &Path) -> Result<CustomizationListResp, WebError> {
    #[cfg(unix)]
    {
        unix::list_customizations(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Forks an active session (`0x006F`).
pub fn fork_daemon_session(
    state_dir: &Path,
    req: &SessionForkReq,
) -> Result<SessionForkResp, WebError> {
    #[cfg(unix)]
    {
        unix::fork_session(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Opens an isolated browser profile via `srxd` (`0x0068`).
pub fn browser_daemon_open(
    state_dir: &Path,
    req: &BrowserOpenReq,
) -> Result<serde_json::Value, WebError> {
    #[cfg(unix)]
    {
        unix::browser_open(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Navigates an isolated browser profile via `srxd` (`0x0069`).
pub fn browser_daemon_navigate(
    state_dir: &Path,
    req: &BrowserNavigateReq,
) -> Result<serde_json::Value, WebError> {
    #[cfg(unix)]
    {
        unix::browser_navigate(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Snapshots `@eN` accessibility refs via `srxd` (`0x006A`).
pub fn browser_daemon_snapshot(
    state_dir: &Path,
    req: &BrowserSnapshotReq,
) -> Result<BrowserSnapshotPayload, WebError> {
    #[cfg(unix)]
    {
        unix::browser_snapshot(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Invokes a browser action on an `@eN` element via `srxd` (`0x006B`).
pub fn browser_daemon_act(
    state_dir: &Path,
    req: &BrowserActReq,
) -> Result<serde_json::Value, WebError> {
    #[cfg(unix)]
    {
        unix::browser_act(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Selects a secret-scrubbed `@eN` element for chat context via `srxd` (`0x006C`).
pub fn browser_daemon_add_to_chat(
    state_dir: &Path,
    req: &BrowserAddToChatReq,
) -> Result<BrowserSelectionPayload, WebError> {
    #[cfg(unix)]
    {
        unix::browser_add_to_chat(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches sanitized browser console and network logs via `srxd` (`0x0067`).
pub fn browser_daemon_logs(
    state_dir: &Path,
    req: &BrowserLogsReq,
) -> Result<BrowserLogsPayload, WebError> {
    #[cfg(unix)]
    {
        unix::browser_logs(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Resizes an isolated browser viewport via `srxd` (`0x00C6`).
pub fn browser_daemon_resize(
    state_dir: &Path,
    req: &BrowserResizeReq,
) -> Result<BrowserViewportResp, WebError> {
    if !(1..=4096).contains(&req.width) || !(1..=4096).contains(&req.height) {
        return Err(WebError::BadRequest(format!(
            "Browser viewport {}x{} outside 1..=4096.",
            req.width, req.height
        )));
    }
    #[cfg(unix)]
    {
        unix::browser_resize(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Dispatches a validated browser input event via `srxd` (`0x00C7`).
pub fn browser_daemon_input(
    state_dir: &Path,
    req: &BrowserInputReq,
) -> Result<BrowserInputResp, WebError> {
    let kind = req.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "click" | "type" | "key" | "scroll" | "pinch") {
        return Err(WebError::BadRequest(format!(
            "Unsupported browser input kind '{kind}'; expected click, type, key, scroll, or pinch."
        )));
    }
    if req.payload_json.len() > 4096
        || req
            .payload_json
            .chars()
            .any(srx_proto::is_invisible_or_control)
    {
        return Err(WebError::BadRequest(
            "Browser input payload exceeds 4096 bytes or contains control/invisible characters."
                .to_owned(),
        ));
    }
    let normalized = BrowserInputReq {
        profile: req.profile.clone(),
        frame_epoch: req.frame_epoch,
        kind,
        payload_json: req.payload_json.clone(),
    };
    #[cfg(unix)]
    {
        unix::browser_input(state_dir, &normalized)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, normalized);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Steps isolated browser session history via `srxd` (`0x00C8`).
pub fn browser_daemon_history(
    state_dir: &Path,
    req: &BrowserHistoryReq,
) -> Result<BrowserHistoryResp, WebError> {
    let action = req.action.trim().to_ascii_lowercase();
    if !matches!(action.as_str(), "list" | "back" | "forward" | "reload") {
        return Err(WebError::BadRequest(format!(
            "Unsupported browser history action '{action}'; expected list, back, forward, or reload."
        )));
    }
    let normalized = BrowserHistoryReq {
        profile: req.profile.clone(),
        action,
    };
    #[cfg(unix)]
    {
        unix::browser_history(state_dir, &normalized)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, normalized);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Closes an isolated browser profile via `srxd` (`0x00C9`).
pub fn browser_daemon_close(
    state_dir: &Path,
    req: &BrowserCloseReq,
) -> Result<BrowserCloseResp, WebError> {
    #[cfg(unix)]
    {
        unix::browser_close(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Rasterizes a confined workspace media preview via `srxd` (`CMD_MEDIA_RENDER_PREVIEW`, `0x00D8`).
pub fn render_daemon_media_preview(
    state_dir: &Path,
    req: &MediaRenderPreviewReq,
) -> Result<MediaRenderPreviewResp, WebError> {
    #[cfg(unix)]
    {
        unix::media_render_preview(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Toggles or queries Design Mode overlays via `srxd` (`CMD_DESIGN_OVERLAY_STATE`, `0x00EF`).
pub fn design_daemon_overlay_state(
    state_dir: &Path,
    req: &DesignOverlayToggleReq,
) -> Result<DesignOverlayStateResp, WebError> {
    #[cfg(unix)]
    {
        unix::design_overlay_state(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Resolves a workspace-confined Source Map v3 location via `srxd` (`CMD_DESIGN_SOURCEMAP_RESOLVE`, `0x00F0`).
pub fn design_daemon_sourcemap_resolve(
    state_dir: &Path,
    req: &DesignSourcemapResolveReq,
) -> Result<DesignSourcemapResolveResp, WebError> {
    #[cfg(unix)]
    {
        unix::design_sourcemap_resolve(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Lists active bounded subagents via `srxd` (`0x0070`).
pub fn list_daemon_subagents(state_dir: &Path) -> Result<Vec<SubagentDto>, WebError> {
    #[cfg(unix)]
    {
        unix::list_subagents(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Spawns a bounded subagent via `srxd` (`0x0071`).
pub fn spawn_daemon_subagent(
    state_dir: &Path,
    req: &SubagentSpawnReq,
) -> Result<SubagentDto, WebError> {
    #[cfg(unix)]
    {
        unix::spawn_subagent(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Sends a message to an active subagent inbox via `srxd` (`0x0072`).
pub fn message_daemon_subagent(
    state_dir: &Path,
    req: &SubagentMessageReq,
) -> Result<SubagentMessageResp, WebError> {
    #[cfg(unix)]
    {
        unix::message_subagent(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Kills one or all subagents via `srxd` (`0x0073`).
pub fn kill_daemon_subagent(
    state_dir: &Path,
    req: &SubagentKillReq,
) -> Result<SubagentKillResp, WebError> {
    #[cfg(unix)]
    {
        unix::kill_subagent(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Drafts a secret-scrubbed `/learn` rule or skill via `srxd` (`0x0074`).
pub fn draft_daemon_learn(
    state_dir: &Path,
    req: &LearnDraftReq,
) -> Result<LearnDraftResp, WebError> {
    #[cfg(unix)]
    {
        unix::draft_learn(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Applies a digest-confirmed `/learn` rule or skill via `srxd` (`0x0075`).
pub fn apply_daemon_learn(
    state_dir: &Path,
    req: &LearnApplyReq,
) -> Result<LearnApplyResp, WebError> {
    #[cfg(unix)]
    {
        unix::apply_learn(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists durable OpenCode chat sessions (`0x0081`).
pub fn list_daemon_chat_sessions(state_dir: &Path) -> Result<Vec<ChatSessionRecord>, WebError> {
    list_daemon_chat_sessions_with_archived(state_dir, false)
}

/// Lists durable OpenCode chat sessions, optionally including archived rows (`0x0081`).
pub fn list_daemon_chat_sessions_with_archived(
    state_dir: &Path,
    include_archived: bool,
) -> Result<Vec<ChatSessionRecord>, WebError> {
    #[cfg(unix)]
    {
        unix::list_chat_sessions_with_archived(state_dir, include_archived)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, include_archived);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Updates chat session metadata (`title`, `archived`, `agent_mode`) (`0x0098`).
pub fn update_daemon_chat_session(
    state_dir: &Path,
    req: &ChatSessionUpdateReq,
) -> Result<ChatSessionRecord, WebError> {
    #[cfg(unix)]
    {
        unix::update_chat_session(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Fetches persisted Antigravity ADE settings via `srxd` (`0x0078`).
pub fn get_daemon_settings(state_dir: &Path) -> Result<AntigravitySettingsDto, WebError> {
    #[cfg(unix)]
    {
        unix::get_settings(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Creates a durable OpenCode chat session (`0x0080`).
pub fn create_daemon_chat_session(
    state_dir: &Path,
    req: &ChatSessionCreateReq,
) -> Result<ChatSessionRecord, WebError> {
    #[cfg(unix)]
    {
        unix::create_chat_session(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Reads one durable OpenCode chat session with nodes and inbox (`0x0082`).
pub fn get_daemon_chat_session(
    state_dir: &Path,
    req: &ChatSessionIdReq,
) -> Result<ChatSessionDetailResp, WebError> {
    #[cfg(unix)]
    {
        unix::get_chat_session(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Sends a secret-redacted OpenCode prompt or read-only `/btw` query (`0x0087`).
pub fn send_daemon_chat_prompt(
    state_dir: &Path,
    req: &ChatPromptReq,
) -> Result<ChatPromptResp, WebError> {
    #[cfg(unix)]
    {
        unix::chat_prompt(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Executes two-phase OpenCode chat revert (`0x008A`).
pub fn revert_daemon_chat(
    state_dir: &Path,
    req: &ChatRevertReq,
) -> Result<ChatRevertResp, WebError> {
    #[cfg(unix)]
    {
        unix::chat_revert(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Compacts older OpenCode chat turns (`0x008B`).
pub fn compact_daemon_chat(
    state_dir: &Path,
    req: &ChatCompactReq,
) -> Result<ChatCompactResp, WebError> {
    #[cfg(unix)]
    {
        unix::chat_compact(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Synchronizes pinned session order across desktop, web, and mobile (`0x008C`).
pub fn sync_daemon_pins(state_dir: &Path, req: &PinSyncReq) -> Result<PinSyncResp, WebError> {
    #[cfg(unix)]
    {
        unix::sync_pins(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists hash-anchored diff comments (`0x008E`).
pub fn list_daemon_diff_comments(
    state_dir: &Path,
    req: &DiffCommentListReq,
) -> Result<Vec<DiffCommentRecord>, WebError> {
    #[cfg(unix)]
    {
        unix::list_diff_comments(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Adds one secret-redacted hash-anchored diff comment (`0x008D`).
pub fn add_daemon_diff_comment(
    state_dir: &Path,
    req: &DiffCommentAddReq,
) -> Result<DiffCommentRecord, WebError> {
    #[cfg(unix)]
    {
        unix::add_diff_comment(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Marks one hash-anchored diff comment resolved or reopened (`0x0097`).
pub fn resolve_daemon_diff_comment(
    state_dir: &Path,
    req: &DiffCommentResolveReq,
) -> Result<DiffCommentResolveResp, WebError> {
    #[cfg(unix)]
    {
        unix::resolve_diff_comment(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists configured remote SSH/WSL/relay machines (`0x0095`).
pub fn list_daemon_machines(state_dir: &Path) -> Result<Vec<MachineRecord>, WebError> {
    #[cfg(unix)]
    {
        unix::list_machines(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Adds, updates, or removes a remote SSH/WSL/relay machine (`0x0096`).
pub fn manage_daemon_machine(
    state_dir: &Path,
    req: &MachineManageReq,
) -> Result<Vec<MachineRecord>, WebError> {
    #[cfg(unix)]
    {
        unix::manage_machine(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Interrupts a running durable chat turn (`0x0089`).
pub fn interrupt_daemon_chat(state_dir: &Path, req: &ChatSessionIdReq) -> Result<(), WebError> {
    #[cfg(unix)]
    {
        unix::interrupt_chat(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Archives/deletes a durable chat session (`0x0083`).
pub fn delete_daemon_chat(state_dir: &Path, req: &ChatSessionIdReq) -> Result<(), WebError> {
    #[cfg(unix)]
    {
        unix::delete_chat(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Exports a secret-sanitized chat session JSON snapshot (`0x0085`).
pub fn export_daemon_chat(
    state_dir: &Path,
    req: &ChatSessionIdReq,
) -> Result<ChatSessionExportResp, WebError> {
    #[cfg(unix)]
    {
        unix::export_chat(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Moves a durable chat session to another repo (`0x0084`).
pub fn move_daemon_chat(state_dir: &Path, req: &ChatSessionMoveReq) -> Result<bool, WebError> {
    #[cfg(unix)]
    {
        unix::move_chat(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Imports a secret-sanitized chat session JSON snapshot (`0x0086`).
pub fn import_daemon_chat(
    state_dir: &Path,
    req: &ChatSessionExportResp,
) -> Result<ChatSessionRecord, WebError> {
    #[cfg(unix)]
    {
        unix::import_chat(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Cancels a pending `session_inbox` entry (`0x0088`).
pub fn cancel_daemon_chat_inbox(
    state_dir: &Path,
    req: &ChatInboxCancelReq,
) -> Result<bool, WebError> {
    #[cfg(unix)]
    {
        unix::cancel_chat_inbox(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Evaluates a voice dictation transcript via `srxd`'s safety gate (`0x0093`).
pub fn voice_daemon_session(
    state_dir: &Path,
    req: &VoiceSessionReq,
) -> Result<VoiceSessionResp, WebError> {
    #[cfg(unix)]
    {
        unix::voice_session(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Manages OS-keychain provider account references (`0x0094`).
pub fn auth_daemon_provider(
    state_dir: &Path,
    req: &AuthProviderReq,
) -> Result<AuthProviderResp, WebError> {
    #[cfg(unix)]
    {
        unix::auth_provider(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Updates persisted Antigravity ADE settings via `srxd` (`0x0079`).
pub fn update_daemon_settings(
    state_dir: &Path,
    req: &AntigravitySettingsUpdateReq,
) -> Result<AntigravitySettingsDto, WebError> {
    #[cfg(unix)]
    {
        unix::update_settings(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::Forbidden(
            "Local Unix IPC unavailable on this target.".to_owned(),
        ))
    }
}

/// Lists background task rollups over `srxd` IPC (`CMD_BG_TASKS_SUMMARY`, `0x00CB`).
pub fn get_daemon_tasks_summary(
    state_dir: &Path,
    req: &BgTasksSummaryReq,
) -> Result<BgTasksSummaryResp, WebError> {
    #[cfg(unix)]
    {
        unix::bg_tasks_summary(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Reads lazy `srx-webview` worker health over `srxd` IPC (`CMD_WEBVIEW_HEALTH`, `0x00CC`).
pub fn get_daemon_webview_health(state_dir: &Path) -> Result<WebviewHealthResp, WebError> {
    #[cfg(unix)]
    {
        unix::webview_health(state_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Requests a `srx-webview` worker restart over `srxd` IPC (`CMD_WEBVIEW_RESTART`, `0x00CD`).
pub fn restart_daemon_webview(
    state_dir: &Path,
    req: &WebviewRestartReq,
) -> Result<WebviewRestartResp, WebError> {
    #[cfg(unix)]
    {
        unix::webview_restart(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Stats a workspace media item over `srxd` IPC (`CMD_MEDIA_STAT_RANGE`, `0x00CA`).
pub fn stat_daemon_media_range(
    state_dir: &Path,
    req: &MediaStatRangeReq,
) -> Result<MediaStatRangeResp, WebError> {
    #[cfg(unix)]
    {
        unix::media_stat_range(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Dispatches an active plugin UI slot action over `srxd` IPC (`PLUGIN_UI_SLOT_ACTION`, `0x0F0D`).
pub fn invoke_daemon_plugin_slot_action(
    state_dir: &Path,
    req: &PluginUiSlotActionReq,
) -> Result<PluginUiSlotActionResp, WebError> {
    #[cfg(unix)]
    {
        unix::plugin_ui_slot_action(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Queries live PTC worker status over `srxd` Client-plane IPC (`CMD_PTC_STATUS`, `0x0333`).
pub fn invoke_daemon_ptc_status(
    state_dir: &Path,
    req: &srx_proto::PtcStatusReq,
) -> Result<srx_proto::PtcStatusRep, WebError> {
    #[cfg(unix)]
    {
        unix::ptc_status(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Resumes a suspended `v0.2.0` PTC checkpoint over `srxd` Client-plane IPC (`CMD_PTC_RESUME`, `0x0331`).
pub fn invoke_daemon_ptc_resume(
    state_dir: &Path,
    req: &srx_proto::PtcResumeReq,
) -> Result<srx_proto::PtcRunRep, WebError> {
    #[cfg(unix)]
    {
        unix::ptc_resume(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Applies an explicit LIFO PTC rollback over `srxd` Client-plane IPC (`CMD_PTC_ROLLBACK`, `0x033D`).
pub fn invoke_daemon_ptc_rollback(
    state_dir: &Path,
    req: &srx_proto::PtcRollbackReq,
) -> Result<srx_proto::PtcRollbackRep, WebError> {
    #[cfg(unix)]
    {
        unix::ptc_rollback(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Reads a bounded scrubbed slice of a spilled PTC `CAS` slot (`CMD_PTC_READ_SPAN`, `0x033E`).
pub fn invoke_daemon_ptc_read_span(
    state_dir: &Path,
    req: &srx_proto::PtcReadSpanReq,
) -> Result<srx_proto::PtcReadSpanRep, WebError> {
    #[cfg(unix)]
    {
        unix::ptc_read_span(state_dir, req)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls a Roam JSON RPC on `srxd` Client plane (`0x00D9..=0x00EE`).
pub fn call_daemon_roam_json<Req, Resp>(
    state_dir: &Path,
    cmd: u16,
    req: Option<&Req>,
) -> Result<Resp, WebError>
where
    Req: serde::Serialize,
    Resp: serde::de::DeserializeOwned,
{
    #[cfg(unix)]
    {
        let body = match req {
            Some(v) => serde_json::to_vec(v)
                .map_err(|e| WebError::BadRequest(format!("roam JSON encode error: {e}")))?,
            None => Vec::new(),
        };
        let mut client = unix::connect(state_dir)?;
        unix::call_json(&mut client, cmd, &body)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, cmd, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Opens a split-tier interactive browser viewport session via `srxd` (`0x0DA0`, `ADR-0037`).
pub fn viewport_daemon_open(
    state_dir: &Path,
    req: &ViewportSessionOpenReq,
) -> Result<ViewportSessionDto, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_VIEWPORT_SESSION_OPEN, Some(req))
}

/// Pulls the latest viewport frame metadata from `srxd` (`0x0DA1`, `ADR-0037`).
pub fn viewport_daemon_frame_pull(
    state_dir: &Path,
    req: &ViewportFramePullReq,
) -> Result<ViewportFramePullResp, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_VIEWPORT_FRAME_PULL, Some(req))
}

/// Sends a validated viewport input event via `srxd` (`0x0DA2`, `ADR-0037`).
pub fn viewport_daemon_input_send(
    state_dir: &Path,
    req: &ViewportInputSendReq,
) -> Result<ViewportInputSendResp, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_VIEWPORT_INPUT_SEND, Some(req))
}

/// Requests or accepts human takeover on an interactive viewport session (`0x0DA3`, `ADR-0037`).
pub fn viewport_daemon_takeover(
    state_dir: &Path,
    req: &ViewportTakeoverReq,
) -> Result<ViewportSessionDto, WebError> {
    call_daemon_roam_json(
        state_dir,
        srx_proto::CMD_VIEWPORT_TAKEOVER_REQUEST,
        Some(req),
    )
}

/// Resumes agent control from an active or pending takeover session (`0x0DA4`, `ADR-0037`).
pub fn viewport_daemon_resume(
    state_dir: &Path,
    req: &ViewportTakeoverResumeReq,
) -> Result<ViewportSessionDto, WebError> {
    call_daemon_roam_json(
        state_dir,
        srx_proto::CMD_VIEWPORT_TAKEOVER_RESUME,
        Some(req),
    )
}

/// Closes an interactive viewport session and reaps its resources (`0x0DA5`, `ADR-0037`).
pub fn viewport_daemon_close(
    state_dir: &Path,
    req: &ViewportSessionCloseReq,
) -> Result<ViewportSessionCloseResp, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_VIEWPORT_SESSION_CLOSE, Some(req))
}

/// Calls an `ADR-0038` `FRONTIER_RANGE` (`0x0DB0..=0x0DBB`) daemon RPC with JSON payloads.
pub fn frontier_daemon_call_json(
    state_dir: &Path,
    opcode: u16,
    req: &serde_json::Value,
) -> Result<serde_json::Value, WebError> {
    call_daemon_roam_json(state_dir, opcode, Some(req))
}

/// Parses a strict 32-character ASCII hexadecimal identifier into `[u8; 16]`.
pub fn parse_frontier_hex_16(raw: &str) -> Result<[u8; 16], WebError> {
    let trimmed = raw.trim();
    if trimmed.len() != 32
        || trimmed
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        return Err(WebError::BadRequest(
            "expected exactly 32 hexadecimal characters for 16-byte identifier".to_owned(),
        ));
    }
    let mut out = [0u8; 16];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| WebError::BadRequest("identifier must be valid ASCII hex".to_owned()))?;
        out[i] = u8::from_str_radix(pair, 16)
            .map_err(|_| WebError::BadRequest(format!("invalid hex byte '{pair}'")))?;
    }
    Ok(out)
}

/// Parses a strict 64-character ASCII hexadecimal digest into `[u8; 32]`.
pub fn parse_frontier_hex_32(raw: &str) -> Result<[u8; 32], WebError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64
        || trimmed
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        return Err(WebError::BadRequest(
            "expected exactly 64 hexadecimal characters for 32-byte digest".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| WebError::BadRequest("digest must be valid ASCII hex".to_owned()))?;
        out[i] = u8::from_str_radix(pair, 16)
            .map_err(|_| WebError::BadRequest(format!("invalid hex byte '{pair}'")))?;
    }
    Ok(out)
}

/// Creates a multi-principal Team Space via `srxd` (`0x0DC0`, `ADR-0036`).
pub fn space_daemon_create(
    state_dir: &Path,
    req: &SpaceCreateReq,
) -> Result<SpaceSummaryDto, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_SPACE_CREATE, Some(req))
}

/// Lists active Team Spaces managed by `srxd` (`0x0DC1`, `ADR-0036`).
pub fn space_daemon_list(state_dir: &Path, req: &SpaceListReq) -> Result<SpaceListResp, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_SPACE_LIST, Some(req))
}

/// Appends a signed DAG node to a Team Space via `srxd` (`0x0DC2`, `ADR-0036`).
pub fn space_daemon_dag_append(
    state_dir: &Path,
    req: &SpaceDagAppendReq,
) -> Result<SpaceDagAppendResp, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_SPACE_DAG_APPEND, Some(req))
}

/// Syncs missing Team Space DAG nodes and epoch header from `srxd` (`0x0DC3`, `ADR-0036`).
pub fn space_daemon_dag_sync(
    state_dir: &Path,
    req: &SpaceDagSyncReq,
) -> Result<SpaceDagSyncResp, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_SPACE_DAG_SYNC, Some(req))
}

/// Rotates a Team Space encryption epoch via `srxd` (`0x0DC4`, `ADR-0036`).
pub fn space_daemon_rotate_epoch(
    state_dir: &Path,
    req: &SpaceRotateEpochReq,
) -> Result<SpaceDagAppendResp, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_SPACE_ROTATE_EPOCH, Some(req))
}

/// Grants a role inside a Team Space via `srxd` (`0x0DC5`, `ADR-0036`).
pub fn space_daemon_role_grant(
    state_dir: &Path,
    req: &SpaceRoleGrantReq,
) -> Result<SpaceDagAppendResp, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_SPACE_ROLE_GRANT, Some(req))
}

/// Removes a member and rotates a Team Space epoch via `srxd` (`0x0DC6`, `ADR-0036`).
pub fn space_daemon_member_remove(
    state_dir: &Path,
    req: &SpaceMemberRemoveReq,
) -> Result<SpaceDagAppendResp, WebError> {
    call_daemon_roam_json(state_dir, srx_proto::CMD_SPACE_MEMBER_REMOVE, Some(req))
}

/// Calls `CMD_MN_TWIN_TEARDOWN` (`0x0D9C`) on `srxd` after negotiating `EXT_CAP_TWIN_V1`.
pub fn twin_teardown(
    state_dir: &Path,
    req: &srx_proto::TwinTeardownReq,
) -> Result<srx_proto::TwinTeardownResp, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("twin teardown encode error: {e}")))?;
        let mut client = unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_TWIN_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_MN_TWIN_TEARDOWN,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_SPECULATE_DRAFT_LIST` (`0x0BE0`) on `srxd` after negotiating `EXT_CAP_SPECULATE_V1`.
pub fn speculate_draft_list(
    state_dir: &Path,
    req: &srx_proto::SpeculateDraftListReqV1,
) -> Result<srx_proto::SpeculateDraftListRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("speculate list encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_SPECULATE_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_SPECULATE_DRAFT_LIST,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_SPECULATE_DRAFT_OPEN` (`0x0BE1`) on `srxd` after negotiating `EXT_CAP_SPECULATE_V1`.
pub fn speculate_draft_open(
    state_dir: &Path,
    req: &srx_proto::SpeculateDraftOpenReqV1,
) -> Result<srx_proto::SpeculateDraftOpenRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("speculate open encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_SPECULATE_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_SPECULATE_DRAFT_OPEN,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_SPECULATE_DRAFT_DISCARD` (`0x0BE2`) on `srxd` after negotiating `EXT_CAP_SPECULATE_V1`.
pub fn speculate_draft_discard(
    state_dir: &Path,
    req: &srx_proto::SpeculateDraftDiscardReqV1,
) -> Result<srx_proto::SpeculateDraftDiscardRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("speculate discard encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_SPECULATE_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_SPECULATE_DRAFT_DISCARD,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_SPECULATE_FREEZE` (`0x0BE3`) on `srxd` after negotiating `EXT_CAP_SPECULATE_V1`.
pub fn speculate_freeze(
    state_dir: &Path,
    req: &srx_proto::SpeculateFreezeReqV1,
) -> Result<srx_proto::SpeculateFreezeRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("speculate freeze encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_SPECULATE_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_SPECULATE_FREEZE,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_CHECKER_LIB_LIST` (`0x0DF6`) on `srxd` after negotiating `EXT_CAP_CHECKER_LIB_V1`.
pub fn checker_lib_list(
    state_dir: &Path,
    req: &srx_proto::CheckerLibListReqV1,
) -> Result<srx_proto::CheckerLibListRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("checker list encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_CHECKER_LIB_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_CHECKER_LIB_LIST,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_CHECKER_LIB_MUTATE` (`0x0DF7`) on `srxd` after negotiating `EXT_CAP_CHECKER_LIB_V1`.
pub fn checker_lib_mutate(
    state_dir: &Path,
    req: &srx_proto::CheckerMutateReqV1,
) -> Result<srx_proto::CheckerMutateRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("checker mutate encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_CHECKER_LIB_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_CHECKER_LIB_MUTATE,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_SYMBOL_LEASE_STATUS` (`0x0DF8`) on `srxd` after negotiating `EXT_CAP_CHECKER_LIB_V1`.
pub fn symbol_lease_status(
    state_dir: &Path,
    req: &srx_proto::SymbolLeaseStatusReqV1,
) -> Result<srx_proto::SymbolLeaseStatusRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("symbol lease encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_CHECKER_LIB_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_SYMBOL_LEASE_STATUS,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_DELEGATED_ENVELOPE_LIST` (`0x0DFA`) after negotiating `EXT_CAP_DELEGATED_POLICY_V1`.
pub fn delegated_envelope_list(
    state_dir: &Path,
    req: &srx_proto::EnvelopeListReqV1,
) -> Result<srx_proto::EnvelopeListRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("envelope list encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_DELEGATED_POLICY_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_DELEGATED_ENVELOPE_LIST,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_DELEGATED_ENVELOPE_REVOKE` (`0x0DFC`) after negotiating `EXT_CAP_DELEGATED_POLICY_V1`.
pub fn delegated_envelope_revoke(
    state_dir: &Path,
    req: &srx_proto::EnvelopeRevokeReqV1,
) -> Result<srx_proto::EnvelopeRevokeRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("envelope revoke encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_DELEGATED_POLICY_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_DELEGATED_ENVELOPE_REVOKE,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_RATIFY_PROPOSAL_LIST` (`0x0DFD`) after negotiating `EXT_CAP_DELEGATED_POLICY_V1`.
pub fn ratify_proposal_list(
    state_dir: &Path,
    req: &srx_proto::RatifyProposalListReqV1,
) -> Result<srx_proto::RatifyProposalListRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("ratify list encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_DELEGATED_POLICY_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_RATIFY_PROPOSAL_LIST,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_RATIFY_PROPOSAL_DECIDE` (`0x0DFE`) after negotiating `EXT_CAP_DELEGATED_POLICY_V1`.
pub fn ratify_proposal_decide(
    state_dir: &Path,
    req: &srx_proto::RatifyProposalDecideReqV1,
) -> Result<srx_proto::RatifyProposalDecideRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("ratify decide encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_DELEGATED_POLICY_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_RATIFY_PROPOSAL_DECIDE,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_LORA_ADAPTER_LIST` (`0x0BE5`) after negotiating `EXT_CAP_EVOLUTION_V1`.
pub fn lora_adapter_list(
    state_dir: &Path,
    req: &srx_proto::LoraAdapterListReqV1,
) -> Result<srx_proto::LoraAdapterListRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("lora list encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_EVOLUTION_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_LORA_ADAPTER_LIST,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_EVOLUTION_CANDIDATE_LIST` (`0x0BE7`) after negotiating `EXT_CAP_EVOLUTION_V1`.
pub fn evolution_candidate_list(
    state_dir: &Path,
    req: &srx_proto::EvolutionCandidateListReqV1,
) -> Result<srx_proto::EvolutionCandidateListRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("evolution list encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_EVOLUTION_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_EVOLUTION_CANDIDATE_LIST,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls `CMD_EVOLUTION_FREEZE` (`0x0BE9`) after negotiating `EXT_CAP_EVOLUTION_V1`.
pub fn evolution_freeze(
    state_dir: &Path,
    req: &srx_proto::EvolutionFreezeReqV1,
) -> Result<srx_proto::EvolutionFreezeRespV1, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("evolution freeze encode error: {e}")))?;
        let mut client =
            unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_EVOLUTION_V1])?;
        unix::call_json(
            &mut client,
            srx_proto::rpc_kind::CMD_EVOLUTION_FREEZE,
            &body,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Calls a HAVO JSON RPC on `srxd` Client plane after negotiating `EXT_CAP_HAVO_V1`.
fn call_daemon_havo_json<Req, Resp>(state_dir: &Path, cmd: u16, req: &Req) -> Result<Resp, WebError>
where
    Req: serde::Serialize,
    Resp: serde::de::DeserializeOwned,
{
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("HAVO JSON encode error: {e}")))?;
        let mut client = unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_HAVO_V1])?;
        unix::call_json(&mut client, cmd, &body)
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, cmd, req);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Fetches a proof-carrying review item negotiating `EXT_CAP_HAVO_V1` with V1 fallback (`0x0DD9`).
pub fn review_proof_get_v2(
    state_dir: &Path,
    review_id: [u8; 16],
) -> Result<srx_proto::ReviewProofGetV2Resp, WebError> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(&serde_json::json!({ "review_id": review_id }))
            .map_err(|e| WebError::BadRequest(format!("proof request encode error: {e}")))?;
        let mut client = unix::connect_with_ext_caps(state_dir, &[srx_proto::EXT_CAP_HAVO_V1])?;
        let raw = client
            .call_raw(srx_proto::rpc_kind::CMD_REVIEW_PROOF_GET, body)
            .map_err(|e| {
                let msg = LinearSecretMatcher::new().redact(&e.to_string()).0;
                WebError::BadRequest(format!("srxd RPC error (0x0dd9): {msg}"))
            })?;
        if client.has_ext_cap(srx_proto::EXT_CAP_HAVO_V1) {
            serde_json::from_slice(&raw)
                .map_err(|e| WebError::BadRequest(format!("Invalid V2 proof response: {e}")))
        } else {
            let v1: srx_proto::ReviewProofGetResp = serde_json::from_slice(&raw)
                .map_err(|e| WebError::BadRequest(format!("Invalid proof response: {e}")))?;
            Ok(srx_proto::ReviewProofGetV2Resp {
                v1,
                future_cost: None,
            })
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, review_id);
        Err(WebError::BadRequest(
            "Daemon IPC is unavailable on this platform.".to_owned(),
        ))
    }
}

/// Lists repository taste priors and reset epoch via `srxd` (`0x0DF2`, `RFC-H1`).
pub fn taste_prior_list(
    state_dir: &Path,
    req: &srx_proto::TastePriorListReq,
) -> Result<srx_proto::TastePriorListResp, WebError> {
    call_daemon_havo_json(state_dir, srx_proto::rpc_kind::CMD_TASTE_PRIOR_LIST, req)
}

/// Mutates a repository taste prior (`PinRule`, `Forget`, `ResetAll`) via `srxd` (`0x0DF4`, `RFC-H1`).
pub fn taste_prior_mutate(
    state_dir: &Path,
    req: &srx_proto::TastePriorMutateReq,
) -> Result<srx_proto::TastePriorMutateResp, WebError> {
    call_daemon_havo_json(state_dir, srx_proto::rpc_kind::CMD_TASTE_PRIOR_MUTATE, req)
}

/// Fetches a lexicographic `HAVO` summary via `srxd` (`0x0DF0`, `RFC-H1`).
pub fn havo_summary_get(
    state_dir: &Path,
    req: &srx_proto::HavoSummaryReq,
) -> Result<srx_proto::HavoSummaryResp, WebError> {
    call_daemon_havo_json(state_dir, srx_proto::rpc_kind::CMD_HAVO_SUMMARY_GET, req)
}

/// Confirms an edited approval request via atomic single-use CAS in `srxd` (`0x0DC7`, `ADR-0036`).
pub fn space_daemon_approval_edit_confirm(
    state_dir: &Path,
    req: &SpaceApprovalEditConfirmReq,
) -> Result<SpaceApprovalEditConfirmResp, WebError> {
    call_daemon_roam_json(
        state_dir,
        srx_proto::CMD_SPACE_APPROVAL_EDIT_CONFIRM,
        Some(req),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_PTY_ARGS, MAX_PTY_READ_BYTES, MAX_PTY_WRITE_BYTES, sanitize_terminal_output,
        validate_loop_start_req, validate_read_req, validate_spawn_req, validate_work_dispatch_req,
        validate_write_req,
    };
    use srx_proto::{
        LoopConfigDto, LoopStartRequest, SessionReadReq, SessionSpawnReq, SessionWriteReq,
        WorkDispatchManifest, WorkDispatchRequest, WorkTaskSpec,
    };

    #[test]
    fn browser_daemon_helpers_reject_invalid_resize_input_and_history_before_ipc() {
        let missing = std::path::Path::new("/nonexistent-srx-web-browser-test");
        for (w, h) in [(0, 720), (4097, 720), (1280, 0), (1280, 4097)] {
            assert!(matches!(
                super::browser_daemon_resize(
                    missing,
                    &srx_proto::BrowserResizeReq {
                        profile: "default".to_owned(),
                        width: w,
                        height: h,
                    }
                ),
                Err(crate::WebError::BadRequest(_))
            ));
        }
        assert!(matches!(
            super::browser_daemon_input(
                missing,
                &srx_proto::BrowserInputReq {
                    profile: "default".to_owned(),
                    frame_epoch: 1,
                    kind: "teleport".to_owned(),
                    payload_json: "{}".to_owned(),
                }
            ),
            Err(crate::WebError::BadRequest(_))
        ));
        assert!(matches!(
            super::browser_daemon_input(
                missing,
                &srx_proto::BrowserInputReq {
                    profile: "default".to_owned(),
                    frame_epoch: 1,
                    kind: "key".to_owned(),
                    payload_json: "a\nb".to_owned(),
                }
            ),
            Err(crate::WebError::BadRequest(_))
        ));
        assert!(matches!(
            super::browser_daemon_input(
                missing,
                &srx_proto::BrowserInputReq {
                    profile: "default".to_owned(),
                    frame_epoch: 1,
                    kind: "type".to_owned(),
                    payload_json: "x".repeat(4097),
                }
            ),
            Err(crate::WebError::BadRequest(_))
        ));
        assert!(matches!(
            super::browser_daemon_history(
                missing,
                &srx_proto::BrowserHistoryReq {
                    profile: "default".to_owned(),
                    action: "clear_all".to_owned(),
                }
            ),
            Err(crate::WebError::BadRequest(_))
        ));
    }

    #[test]
    fn sanitize_strips_ansi_and_redacts_secrets() {
        let raw = "\x1b[32mOK\x1b[0m\t\x1b]0;title\x07\x1b[2Jtoken=sk-1234567890abcdefghijklmnop\x08\r\nnext";
        let out = sanitize_terminal_output(raw);
        assert!(out.contains("OK\t"), "unexpected output: {out:?}");
        assert!(out.contains("\nnext"), "unexpected output: {out:?}");
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x07'));
        assert!(!out.contains('\x08'));
        assert!(!out.contains("title"));
        assert!(!out.contains("sk-1234567890abcdefghijklmnop"));
    }

    #[test]
    fn sanitize_strips_dcs_apc_c1_and_bidi_controls() {
        let raw = "A\x1bP1$rhidden-dcs\x1b\\B\x1b_hidden-apc\x1b\\C\u{009B}31mD\u{009D}0;t\u{009C}E\u{202E}F\u{2066}G\u{200F}H";
        let out = sanitize_terminal_output(raw);
        assert_eq!(out, "ABCDEFGH");
    }

    #[test]
    fn validate_pty_requests_enforce_bounds_and_reject_traversal() {
        let base_spawn = SessionSpawnReq {
            worktree_id: None,
            cwd: None,
            program: Some("/bin/sh".to_owned()),
            args: Vec::new(),
            cols: Some(80),
            rows: Some(24),
        };
        assert!(validate_spawn_req(&base_spawn).is_ok());

        let mut bad_cwd = base_spawn.clone();
        bad_cwd.cwd = Some("/tmp/../etc".to_owned());
        assert!(validate_spawn_req(&bad_cwd).is_err());

        let mut bad_args = base_spawn.clone();
        bad_args.args = vec!["a".to_owned(); MAX_PTY_ARGS + 1];
        assert!(validate_spawn_req(&bad_args).is_err());

        let mut zero_cols = base_spawn.clone();
        zero_cols.cols = Some(0);
        assert!(validate_spawn_req(&zero_cols).is_err());

        let mut huge_rows = base_spawn;
        huge_rows.rows = Some(1000);
        assert!(validate_spawn_req(&huge_rows).is_err());

        assert!(
            validate_read_req(&SessionReadReq {
                session_id: "sess-1".to_owned(),
                after_seq: 0,
                max_bytes: Some(0),
            })
            .is_err()
        );
        assert!(
            validate_read_req(&SessionReadReq {
                session_id: "sess-1".to_owned(),
                after_seq: 0,
                max_bytes: Some(MAX_PTY_READ_BYTES + 1),
            })
            .is_err()
        );

        assert!(
            validate_write_req(&SessionWriteReq {
                session_id: "sess-1".to_owned(),
                data_utf8: String::new(),
            })
            .is_err()
        );
        assert!(
            validate_write_req(&SessionWriteReq {
                session_id: "sess-1".to_owned(),
                data_utf8: "hi\0there".to_owned(),
            })
            .is_err()
        );
        assert!(
            validate_write_req(&SessionWriteReq {
                session_id: "sess-1".to_owned(),
                data_utf8: "x".repeat(MAX_PTY_WRITE_BYTES + 1),
            })
            .is_err()
        );
    }

    #[test]
    fn validate_plan_mutation_rejects_bad_fields_dups_self_dep_and_secrets() {
        use super::validate_plan_mutation_op;
        use srx_proto::PlanMutationOp;

        let ok_create = PlanMutationOp::CreateTask {
            key: "t-valid".to_owned(),
            title: "Valid task".to_owned(),
            kind: Some("task".to_owned()),
            status: Some("todo".to_owned()),
            priority: Some("p1".to_owned()),
            epic: Some("e-root".to_owned()),
            depends_on: vec!["t-base".to_owned()],
            labels: vec!["core".to_owned()],
        };
        assert!(validate_plan_mutation_op(&ok_create).is_ok());

        let mut bad_kind = ok_create.clone();
        if let PlanMutationOp::CreateTask { kind, .. } = &mut bad_kind {
            *kind = Some("invalid".to_owned());
        }
        assert!(validate_plan_mutation_op(&bad_kind).is_err());

        let mut bad_prio = ok_create.clone();
        if let PlanMutationOp::CreateTask { priority, .. } = &mut bad_prio {
            *priority = Some("p9".to_owned());
        }
        assert!(validate_plan_mutation_op(&bad_prio).is_err());

        let mut dup_dep = ok_create.clone();
        if let PlanMutationOp::CreateTask { depends_on, .. } = &mut dup_dep {
            *depends_on = vec!["t-base".to_owned(), "t-base".to_owned()];
        }
        assert!(validate_plan_mutation_op(&dup_dep).is_err());

        let mut self_dep = ok_create.clone();
        if let PlanMutationOp::CreateTask { depends_on, .. } = &mut self_dep {
            *depends_on = vec!["t-valid".to_owned()];
        }
        assert!(validate_plan_mutation_op(&self_dep).is_err());

        let mut secret_title = ok_create.clone();
        if let PlanMutationOp::CreateTask { title, .. } = &mut secret_title {
            *title = "Use ghp_SecretTokenValue1234567890".to_owned();
        }
        assert!(validate_plan_mutation_op(&secret_title).is_err());

        let mut secret_label = ok_create;
        if let PlanMutationOp::CreateTask { labels, .. } = &mut secret_label {
            *labels = vec!["sk-1234567890abcdefghijklmnop".to_owned()];
        }
        assert!(validate_plan_mutation_op(&secret_label).is_err());

        assert!(
            validate_plan_mutation_op(&PlanMutationOp::AddDep {
                key: "t-a".to_owned(),
                blocker_key: "t-a".to_owned(),
                expected_blake3_hex: None,
            })
            .is_err()
        );
        assert!(
            validate_plan_mutation_op(&PlanMutationOp::SetStatus {
                key: "t-a".to_owned(),
                status: "done".to_owned(),
                expected_blake3_hex: Some("not-hex".to_owned()),
            })
            .is_err()
        );
        assert!(
            validate_plan_mutation_op(&PlanMutationOp::UpdateTask {
                key: "t-a".to_owned(),
                title: None,
                priority: None,
                body_markdown: None,
                expected_blake3_hex: None,
            })
            .is_err()
        );
        assert!(
            validate_plan_mutation_op(&PlanMutationOp::UpdateTask {
                key: "t-a".to_owned(),
                title: Some("Updated".to_owned()),
                priority: Some("p1".to_owned()),
                body_markdown: Some("# Body\nClean text.".to_owned()),
                expected_blake3_hex: None,
            })
            .is_ok()
        );
        assert!(
            validate_plan_mutation_op(&PlanMutationOp::UpdateTask {
                key: "t-a".to_owned(),
                title: None,
                priority: None,
                body_markdown: Some("leak=sk-1234567890abcdefghijklmnop".to_owned()),
                expected_blake3_hex: None,
            })
            .is_err()
        );
        assert!(
            validate_plan_mutation_op(&PlanMutationOp::DeleteTask {
                key: "t-a".to_owned(),
                expected_blake3_hex: None,
            })
            .is_ok()
        );
    }

    #[test]
    fn validate_swarm_requests_reject_plan_globs_empty_verify_and_controls() {
        let valid_work = WorkDispatchRequest {
            manifest: WorkDispatchManifest {
                epic_key: "e-web".to_owned(),
                tasks: vec![WorkTaskSpec {
                    key: "t-web".to_owned(),
                    depends_on: Vec::new(),
                    owned_globs: vec!["crates/srx-web/**".to_owned()],
                    verify_cmd: "true".to_owned(),
                }],
                max_concurrency: 1,
                budget_micro_usd: 500_000,
            },
            dry_run: true,
            preset: Some("balanced".to_owned()),
        };
        assert!(validate_work_dispatch_req(&valid_work).is_ok());

        let mut empty_tasks = valid_work.clone();
        empty_tasks.manifest.tasks.clear();
        assert!(validate_work_dispatch_req(&empty_tasks).is_err());

        let mut plan_glob = valid_work.clone();
        plan_glob.manifest.tasks[0].owned_globs = vec!["plan/tasks/t-1.md".to_owned()];
        assert!(validate_work_dispatch_req(&plan_glob).is_err());

        let mut ctrl_cmd = valid_work;
        ctrl_cmd.manifest.tasks[0].verify_cmd = "true\nfalse".to_owned();
        assert!(validate_work_dispatch_req(&ctrl_cmd).is_err());

        let valid_loop = LoopStartRequest {
            task_key: "t-loop".to_owned(),
            config: LoopConfigDto {
                verify_cmd: "true".to_owned(),
                max_generations: 5,
                max_attempts_per_generation: 3,
                max_stalls: 3,
                task_usd_cap_micros: 500_000,
            },
            dry_run: true,
            preset: None,
        };
        assert!(validate_loop_start_req(&valid_loop).is_ok());

        let mut empty_verify = valid_loop.clone();
        empty_verify.config.verify_cmd = "   ".to_owned();
        assert!(validate_loop_start_req(&empty_verify).is_err());

        let mut bad_ctrl = valid_loop;
        bad_ctrl.config.verify_cmd = "true\0".to_owned();
        assert!(validate_loop_start_req(&bad_ctrl).is_err());
    }

    #[test]
    fn proximity_validation_and_status_sanitization() {
        use super::{
            EgressTier, MAX_PROXIMITY_DISABLE_REASON_BYTES, Path, WebError,
            decode_proximity_status_bytes, disable_daemon_proximity, enable_daemon_proximity,
        };
        let missing = Path::new("/nonexistent-srx-proximity-test-dir");
        assert!(enable_daemon_proximity(missing, EgressTier::AirgapLocal, Some(60)).is_err());
        assert!(enable_daemon_proximity(missing, EgressTier::LanVpnMesh, Some(0)).is_err());
        assert!(enable_daemon_proximity(missing, EgressTier::LanVpnMesh, Some(86_401)).is_err());

        let long_reason = "r".repeat(MAX_PROXIMITY_DISABLE_REASON_BYTES + 1);
        for bad_reason in [
            "",
            "   ",
            "bad\nreason",
            "bad\u{202e}bidi",
            long_reason.as_str(),
        ] {
            let err = disable_daemon_proximity(missing, Some(bad_reason));
            assert!(
                matches!(err, Err(WebError::BadRequest(_))),
                "expected BadRequest for reason {bad_reason:?}, got {err:?}"
            );
        }

        let clamped = decode_proximity_status_bytes(
            br#"{"active":true,"remaining_ttl_secs":999999,"transport_mode":"gatt\u001b[31m"}"#,
        );
        assert!(clamped.radio_active);
        assert_eq!(clamped.ttl_remaining_secs, 86_400);
        // Unsafe transport_mode is dropped to None and normalized safely to "gatt" by srx_kit.
        assert_eq!(clamped.transport_mode.as_deref(), Some("gatt"));

        let clean = decode_proximity_status_bytes(
            br#"{"active":true,"remaining_ttl_secs":120,"transport_mode":"gatt"}"#,
        );
        assert_eq!(clean.ttl_remaining_secs, 120);
        assert_eq!(clean.transport_mode.as_deref(), Some("gatt"));
    }

    #[test]
    fn enqueue_daemon_proximity_rejects_unsafe_change_ids() {
        use super::{EgressTier, Path, WebError, enqueue_daemon_proximity};
        let missing = Path::new("/nonexistent-srx-proximity-test-dir");
        assert!(matches!(
            enqueue_daemon_proximity(missing, EgressTier::AirgapLocal, 128, false, Some("chg-1")),
            Err(WebError::Forbidden(_))
        ));
        assert!(matches!(
            enqueue_daemon_proximity(missing, EgressTier::LanVpnMesh, 0, false, Some("chg-1")),
            Err(WebError::BadRequest(_))
        ));
        let too_long = "a".repeat(65);
        for bad in [
            "",
            "-rf",
            ".dot",
            "chg.",
            "a..b",
            "CON",
            "NUL.txt",
            "a/b",
            "chg\u{202E}1",
            too_long.as_str(),
        ] {
            assert!(
                matches!(
                    enqueue_daemon_proximity(
                        missing,
                        EgressTier::LanVpnMesh,
                        128,
                        false,
                        Some(bad)
                    ),
                    Err(WebError::BadRequest(_))
                ),
                "expected BadRequest for change_id={bad:?}"
            );
        }
    }

    #[test]
    fn batch_ax_orca_ipc_validation_and_invisible_sanitization() {
        use super::{
            GateCreateReq, MAX_DAEMON_ITEMS, MAX_GATE_OPTIONS, MailboxSendReq, Path, TaskCreateReq,
            WebError, WorkerDoneReq, WorkerStartReq, create_daemon_gate, create_daemon_task,
            finish_daemon_worker, send_daemon_mailbox, start_daemon_worker,
        };
        use srx_proto::OrchTaskStatus;

        #[cfg(unix)]
        {
            let scrubbed = super::sanitize_inline_label(
                "ok\u{202E} ghp\u{200B}_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
                128,
            );
            assert!(!scrubbed.contains('\u{202E}'));
            assert!(!scrubbed.contains('\u{200B}'));
            assert!(!scrubbed.contains("ghp_a1b2"));
        }

        let missing = Path::new("/nonexistent-srx-orca-test-dir");
        let too_many_opts = vec!["opt".to_owned(); MAX_GATE_OPTIONS + 1];
        assert!(matches!(
            create_daemon_gate(
                missing,
                &GateCreateReq {
                    run_id: "r1".to_owned(),
                    task_id: None,
                    question: "ok?".to_owned(),
                    options: too_many_opts,
                },
            ),
            Err(WebError::BadRequest(_))
        ));
        assert!(matches!(
            create_daemon_gate(
                missing,
                &GateCreateReq {
                    run_id: "r1".to_owned(),
                    task_id: None,
                    question: "ok?".to_owned(),
                    options: vec!["bad\u{202E}".to_owned()],
                },
            ),
            Err(WebError::BadRequest(_))
        ));
        assert!(matches!(
            create_daemon_task(
                missing,
                &TaskCreateReq {
                    run_id: "r1".to_owned(),
                    title: "t1".to_owned(),
                    spec: "ok\u{E0041}".to_owned(),
                    depends_on: Vec::new(),
                },
            ),
            Err(WebError::BadRequest(_))
        ));
        assert!(matches!(
            create_daemon_task(
                missing,
                &TaskCreateReq {
                    run_id: "r1".to_owned(),
                    title: "t1".to_owned(),
                    spec: "ok".to_owned(),
                    depends_on: vec!["d".to_owned(); MAX_DAEMON_ITEMS + 1],
                },
            ),
            Err(WebError::BadRequest(_))
        ));
        assert!(matches!(
            start_daemon_worker(
                missing,
                &WorkerStartReq {
                    run_id: "r1".to_owned(),
                    task_id: "t1".to_owned(),
                    worktree_id: None,
                    agent: "a1".to_owned(),
                    command: vec!["echo".to_owned()],
                    parent_depth: 0,
                    target_server: Some("srv 1".to_owned()),
                    inject_prompt: None,
                },
            ),
            Err(WebError::BadRequest(_))
        ));
        assert!(matches!(
            start_daemon_worker(
                missing,
                &WorkerStartReq {
                    run_id: "r1".to_owned(),
                    task_id: "t1".to_owned(),
                    worktree_id: None,
                    agent: "a1".to_owned(),
                    command: vec!["   ".to_owned()],
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
            ),
            Err(WebError::BadRequest(_))
        ));
        assert!(matches!(
            start_daemon_worker(
                missing,
                &WorkerStartReq {
                    run_id: "r1".to_owned(),
                    task_id: "t1".to_owned(),
                    worktree_id: None,
                    agent: "a1".to_owned(),
                    command: vec!["echo".to_owned()],
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: Some("bad\x1b[31m".to_owned()),
                },
            ),
            Err(WebError::BadRequest(_))
        ));
        assert!(matches!(
            finish_daemon_worker(
                missing,
                &WorkerDoneReq {
                    task_id: "t1".to_owned(),
                    dispatch_id: "d1".to_owned(),
                    outcome: OrchTaskStatus::Completed,
                    summary: "bad\u{202E}".to_owned(),
                    expected_step_seq: None,
                    expected_step: None,
                    expected_state_blake3: None,
                },
            ),
            Err(WebError::BadRequest(_))
        ));
        assert!(matches!(
            send_daemon_mailbox(
                missing,
                &MailboxSendReq {
                    run_id: "r1".to_owned(),
                    sender: "s1".to_owned(),
                    recipient: "s2".to_owned(),
                    body: "   ".to_owned(),
                },
            ),
            Err(WebError::BadRequest(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn read_daemon_session_v2_validates_sanitizes_and_falls_back_to_v1() {
        use super::{WebError, read_daemon_session_v2};
        use srx_proto::{
            CapFlags, ClientHello, FrameFlags, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
            ServerHello, SessionReadResp, SocketPlane, StreamSeqTracker, read_wire_frame,
            write_wire_frame,
        };
        use std::os::unix::net::UnixListener;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let missing = Path::new("/nonexistent/srx-web-v2-dir");
        assert!(matches!(
            read_daemon_session_v2(
                missing,
                &srx_proto::SessionReadV2Req {
                    session_id: "s1".to_owned(),
                    after_seq: 0,
                    expected_generation: None,
                    max_bytes: Some(0),
                },
            ),
            Err(WebError::BadRequest(_))
        ));
        assert!(matches!(
            read_daemon_session_v2(
                missing,
                &srx_proto::SessionReadV2Req {
                    session_id: "bad\nid".to_owned(),
                    after_seq: 0,
                    expected_generation: None,
                    max_bytes: Some(128),
                },
            ),
            Err(WebError::BadRequest(_))
        ));

        fn spawn_mock(
            tag: &str,
            caps: u64,
        ) -> (PathBuf, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("srx-web-{tag}-{nanos}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
            let sock = dir.join("client.sock");
            let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));
            let _ = listener.set_nonblocking(true);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                while !stop_c.load(Ordering::Acquire) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut rx = StreamSeqTracker::new();
                    let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut rx) else {
                        continue;
                    };
                    let offered = postcard::from_bytes::<ClientHello>(&hello_env.body_bytes)
                        .map(|h| h.client_caps)
                        .unwrap_or(0);
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [6u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: offered & caps,
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: postcard::to_allocvec(&sh).unwrap_or_default(),
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        continue;
                    }
                    if read_wire_frame(&mut stream, true, &mut rx).is_err() {
                        continue;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut rx) {
                        let body = match env.kind {
                            srx_proto::CMD_SESSION_READ_V2 => {
                                serde_json::to_vec(&srx_proto::SessionReadV2Resp {
                                    session_id: "s1".into(),
                                    generation: 11,
                                    next_seq: 8,
                                    oldest_available_seq: 1,
                                    truncated: false,
                                    data_utf8: "hi\x1b[31m\u{202E}ok".into(),
                                    alive: true,
                                    exit_code: None,
                                })
                                .unwrap_or_default()
                            }
                            srx_proto::CMD_SESSION_READ => serde_json::to_vec(&SessionReadResp {
                                session_id: "s1".into(),
                                next_seq: 3,
                                data_utf8: "legacy\x1b[32m".into(),
                                alive: true,
                                exit_code: None,
                            })
                            .unwrap_or_default(),
                            _ => b"{}".to_vec(),
                        };
                        let resp = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::empty(),
                            send_seq,
                            &resp,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq += 1;
                    }
                }
            });
            (dir, stop, handle)
        }

        let (dir_v2, stop_v2, h_v2) = spawn_mock("v2", CapFlags::PTY_CURSOR_V1.bits());
        let r2 = read_daemon_session_v2(
            &dir_v2,
            &srx_proto::SessionReadV2Req {
                session_id: "s1".to_owned(),
                after_seq: 0,
                expected_generation: Some(11),
                max_bytes: Some(256),
            },
        )
        .unwrap_or_else(|e| panic!("web v2: {e}"));
        assert_eq!(r2.generation, 11);
        assert_eq!(r2.next_seq, 8);
        assert!(!r2.data_utf8.contains('\x1b'));
        assert!(!r2.data_utf8.contains('\u{202E}'));
        assert!(r2.data_utf8.contains("hi") && r2.data_utf8.contains("ok"));
        stop_v2.store(true, Ordering::Release);
        let _ = h_v2.join();
        let _ = std::fs::remove_dir_all(&dir_v2);

        let (dir_v1, stop_v1, h_v1) = spawn_mock("v1", 0);
        let r1 = read_daemon_session_v2(
            &dir_v1,
            &srx_proto::SessionReadV2Req {
                session_id: "s1".to_owned(),
                after_seq: 0,
                expected_generation: None,
                max_bytes: Some(256),
            },
        )
        .unwrap_or_else(|e| panic!("web v1: {e}"));
        assert_eq!(r1.generation, 0);
        assert!(!r1.data_utf8.contains('\x1b'));
        assert!(r1.data_utf8.contains("legacy"));
        stop_v1.store(true, Ordering::Release);
        let _ = h_v1.join();
        let _ = std::fs::remove_dir_all(&dir_v1);
    }

    #[test]
    fn adr0034_web_daemon_proximity_guard_rejects_fillers_and_tag_chars() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{180E}',
            '\u{2028}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            assert!(
                super::is_unsafe_proximity_char(ch),
                "web daemon guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!super::is_unsafe_proximity_char('a'));
    }

    #[test]
    fn pair_daemon_proximity_rejects_leading_dash_and_malformed_fingerprint() {
        use super::{EgressTier, Path, WebError, pair_daemon_proximity};
        let unused_dir = Path::new("/nonexistent-sharbh-wave38-pair-test");
        assert!(matches!(
            pair_daemon_proximity(unused_dir, EgressTier::AirgapLocal, "abcd1234", true),
            Err(WebError::Forbidden(_))
        ));
        assert!(matches!(
            pair_daemon_proximity(unused_dir, EgressTier::LanVpnMesh, "abcd1234", false),
            Err(WebError::BadRequest(_))
        ));
        let too_long = "a".repeat(65);
        for bad_fp in ["-abcd", "---1", "abc", "ab!cd", too_long.as_str()] {
            assert!(
                matches!(
                    pair_daemon_proximity(unused_dir, EgressTier::LanVpnMesh, bad_fp, true),
                    Err(WebError::BadRequest(_))
                ),
                "expected BadRequest for peer_short_fingerprint {bad_fp:?}"
            );
        }
    }

    #[test]
    fn proximity_change_id_rejects_extended_windows_reserved_stems() {
        use super::{WebError, validate_proximity_change_id};
        for bad in [
            "CONIN$", "CONOUT$", "COM0", "LPT0", "com0.chg", "lpt0.chg", "con .chg",
        ] {
            assert!(
                matches!(
                    validate_proximity_change_id(Some(bad)),
                    Err(WebError::BadRequest(_))
                ),
                "expected BadRequest for change_id {bad:?}"
            );
        }
        assert!(matches!(
            validate_proximity_change_id(Some("console-01")),
            Ok(Some("console-01"))
        ));
    }

    #[test]
    fn worktree_id_validation_rejects_traversal_and_accepts_valid_ids() {
        for bad in [
            "",
            "   ",
            "../escape",
            "a/b",
            "a\\b",
            "wt space",
            "wt\u{202E}bidi",
            "wt\0nul",
        ] {
            assert!(
                crate::daemon::validate_worktree_identifier(bad, "worktree_id").is_err(),
                "expected Err for {bad:?}"
            );
        }
        for good in ["wt-alpha", "wt_123", "01950f40-1234-7000-8000-000000000001"] {
            assert!(
                crate::daemon::validate_worktree_identifier(good, "worktree_id").is_ok(),
                "expected Ok for {good:?}"
            );
        }
    }
}
