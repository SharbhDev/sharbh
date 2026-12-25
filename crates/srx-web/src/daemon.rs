//! Zero-dependency synchronous `srxd` local Unix IPC bridge for `srx-web`.
//!
//! Avoids `tokio`, `srxd`, and `rusqlite` dependencies so `srx-web` remains `wasm32`-clean.

use crate::error::WebError;
use serde::Serialize;
#[cfg(unix)]
use srx_kit::MeshPeerBadge;
use srx_kit::{
    AirgapSurfaceView, IdentityStatusView, MeshBannerState, MeshUiIntent, ProximitySurfaceView,
};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    AntigravitySettingsDto, AntigravitySettingsUpdateReq, ApprovalDecideReq, AuthAccountSummaryDto,
    AuthProviderReq, AuthProviderResp, BrowserActReq, BrowserAddToChatReq, BrowserLogsPayload,
    BrowserLogsReq, BrowserNavigateReq, BrowserOpenReq, BrowserSelectionPayload,
    BrowserSnapshotPayload, BrowserSnapshotReq, ChatCompactReq, ChatCompactResp,
    ChatInboxCancelReq, ChatPromptReq, ChatPromptResp, ChatRevertReq, ChatRevertResp,
    ChatSessionCreateReq, ChatSessionDetailResp, ChatSessionExportResp, ChatSessionIdReq,
    ChatSessionMoveReq, ChatSessionRecord, ChatSessionUpdateReq, CustomizationListResp,
    DiffCommentAddReq, DiffCommentListReq, DiffCommentRecord, DiffCommentResolveReq,
    DiffCommentResolveResp, EgressTier, GateRecord, GateResolveReq, GateResolveResp,
    IdDeviceListResp, IndexStatusResp, LearnApplyReq, LearnApplyResp, LearnDraftReq,
    LearnDraftResp, LiveSessionInfo, LoopStartRequest, LoopStartResponse, MachineManageReq,
    MachineRecord, McpCallReq, McpCallResp, McpGrantDto, McpGrantReq, McpGrantsListReq,
    McpGrantsListResp, McpProbeReq, McpProbeResp, McpRevokeReq, McpRevokeResp, McpStatusResp,
    PairApproveReq, PairCreateReq, PairRevokeReq, PairedDeviceRecord, PendingApprovalRecord,
    PinSyncReq, PinSyncResp, PlanGetResponse, PlanListResponse, PlanMutationOp,
    PlanMutationResponse, RelayProbeResp, RelayStatusResp, RunCreateReq, RunRecord, RunUpdateReq,
    ScheduleCreateReq, ScheduleIdReq, ScheduleRecord, ScheduleToggleReq, SessionForkReq,
    SessionForkResp, SessionKillReq, SessionReadReq, SessionReadResp, SessionSpawnReq,
    SessionWriteReq, SubagentDto, SubagentKillReq, SubagentKillResp, SubagentMessageReq,
    SubagentMessageResp, SubagentSpawnReq, SwarmEventSubscribeRequest, SwarmPushEvent,
    ThreadArchiveReq, ThreadCheckpointCreateReq, ThreadCheckpointListReq, ThreadCheckpointRecord,
    ThreadCheckpointRevertReq, ThreadCheckpointRevertResp, ThreadCreateReq, ThreadHandoffReq,
    ThreadHandoffResp, ThreadQueueItem, ThreadQueueListReq, ThreadQueuePushReq, ThreadRecord,
    ThreadSwitchModelReq, UsageSummaryResp, VerifySelfTestResp, VerifyStatusResp, VoiceSessionReq,
    VoiceSessionResp, WorkDispatchRequest, WorkDispatchResponse, WorktreeCardUpdateReq,
    WorktreeCommitReq, WorktreeCommitResp, WorktreeCreateReq, WorktreeDiffReq, WorktreeDiffResp,
    WorktreePrDraftReq, WorktreePrDraftResp, WorktreePushReq, WorktreePushResp, WorktreeRecord,
    WorktreeRemoveReq,
};
#[cfg(unix)]
use srx_proto::{CustomizationEntryDto, HoldReason, IdStatusResp, MeshTrustTier};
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

#[cfg(unix)]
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

#[cfg(unix)]
fn sanitize_inline_label(raw: &str, max_bytes: usize) -> String {
    let stripped: String = raw.chars().filter(|c| !c.is_control()).collect();
    let (redacted, _) = LinearSecretMatcher::new().redact(&stripped);
    truncate_utf8_bytes(&redacted, max_bytes).0.to_owned()
}

fn validate_identifier(val: &str, label: &str) -> Result<(), WebError> {
    if val.trim().is_empty() || val.len() > MAX_ID_BYTES || val.chars().any(char::is_control) {
        return Err(WebError::BadRequest(format!(
            "Invalid {label}: must be 1..={MAX_ID_BYTES} bytes with no control characters."
        )));
    }
    Ok(())
}

#[cfg(unix)]
const MAX_GATE_OPTIONS: usize = 8;
const MAX_REF_BYTES: usize = 256;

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
    pub gates: Vec<GateRecord>,
    pub paired_devices: Vec<PairedDeviceRecord>,
    pub swarm_events: Vec<SwarmPushEvent>,
    pub usage_model: String,
    pub circuit_breaker_state: String,
    pub usage_summary: Option<UsageSummaryResp>,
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
        sanitize_gate_record, sanitize_inline_label, sanitize_learn_apply, sanitize_learn_draft,
        sanitize_mcp_call, sanitize_mcp_grant, sanitize_mcp_grants_list, sanitize_mcp_probe,
        sanitize_mcp_status, sanitize_pair_record, sanitize_schedule_record, sanitize_session_fork,
        sanitize_subagent_dto, sanitize_terminal_output, sanitize_usage_summary,
        truncate_utf8_bytes, validate_identifier,
    };
    use crate::error::WebError;
    use serde::de::DeserializeOwned;
    use srx_policy::{LinearSecretMatcher, SecretMatcher};
    use srx_proto::{
        AntigravitySettingsDto, AntigravitySettingsUpdateReq, ApprovalDecideReq, AuthProviderReq,
        AuthProviderResp, BrowserActReq, BrowserAddToChatReq, BrowserLogsPayload, BrowserLogsReq,
        BrowserNavigateReq, BrowserOpenReq, BrowserSelectionPayload, BrowserSnapshotPayload,
        BrowserSnapshotReq, CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_BROWSER_ACT,
        CMD_BROWSER_ADD_TO_CHAT, CMD_BROWSER_LOGS, CMD_BROWSER_NAVIGATE, CMD_BROWSER_OPEN,
        CMD_BROWSER_SNAPSHOT, CMD_CUSTOMIZATION_LIST, CMD_GATE_LIST, CMD_GATE_RESOLVE,
        CMD_ID_DEVICE_LIST, CMD_ID_STATUS, CMD_INDEX_STATUS, CMD_LEARN_APPLY, CMD_LEARN_DRAFT,
        CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST, CMD_MCP_PROBE, CMD_MCP_REVOKE,
        CMD_MCP_STATUS, CMD_PAIR_APPROVE, CMD_PAIR_CREATE, CMD_PAIR_LIST, CMD_PAIR_REVOKE,
        CMD_PING, CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE,
        CMD_SCHEDULE_CREATE, CMD_SCHEDULE_DELETE, CMD_SCHEDULE_LIST, CMD_SCHEDULE_RUN_NOW,
        CMD_SCHEDULE_TOGGLE, CMD_SESSION_FORK, CMD_SESSION_KILL, CMD_SESSION_LIST,
        CMD_SESSION_READ, CMD_SESSION_SPAWN, CMD_SESSION_WRITE, CMD_SETTINGS_GET,
        CMD_SETTINGS_UPDATE, CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST, CMD_SUBAGENT_MESSAGE,
        CMD_SUBAGENT_SPAWN, CMD_THREAD_ARCHIVE, CMD_THREAD_CHECKPOINT_CREATE,
        CMD_THREAD_CHECKPOINT_LIST, CMD_THREAD_CHECKPOINT_REVERT, CMD_THREAD_CREATE,
        CMD_THREAD_HANDOFF, CMD_THREAD_LIST, CMD_THREAD_QUEUE_LIST, CMD_THREAD_QUEUE_PUSH,
        CMD_THREAD_SWITCH_MODEL, CMD_USAGE_SUMMARY, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS,
        CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST,
        CMD_WORKTREE_PR_DRAFT, CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE, CMD_WORKTREE_UPDATE_CARD,
        ChatCompactReq, ChatCompactResp, ChatInboxCancelReq, ChatPromptReq, ChatPromptResp,
        ChatRevertReq, ChatRevertResp, ChatSessionCreateReq, ChatSessionDetailResp,
        ChatSessionExportResp, ChatSessionIdReq, ChatSessionListReq, ChatSessionMoveReq,
        ChatSessionRecord, ChatSessionUpdateReq, CustomizationListResp, DiffCommentAddReq,
        DiffCommentListReq, DiffCommentRecord, DiffCommentResolveReq, DiffCommentResolveResp,
        GateListReq, GateRecord, GateResolveReq, GateResolveResp, IndexStatusResp, LearnApplyReq,
        LearnApplyResp, LearnDraftReq, LearnDraftResp, LiveSessionInfo, LocalRpcClient,
        MachineManageReq, MachineRecord, McpCallReq, McpCallResp, McpGrantDto, McpGrantReq,
        McpGrantsListReq, McpGrantsListResp, McpProbeReq, McpProbeResp, McpRevokeReq,
        McpRevokeResp, McpStatusResp, PairApproveReq, PairCreateReq, PairRevokeReq,
        PairedDeviceRecord, PendingApprovalRecord, PinSyncReq, PinSyncResp, PlanGetRequest,
        PlanGetResponse, PlanListResponse, PlanMutationOp, PlanMutationResponse, RelayProbeResp,
        RelayStatusResp, RunCreateReq, RunRecord, RunUpdateReq, ScheduleCreateReq, ScheduleIdReq,
        ScheduleRecord, ScheduleToggleReq, SessionForkReq, SessionForkResp, SessionKillReq,
        SessionReadReq, SessionReadResp, SessionSpawnReq, SessionWriteReq, SocketPlane,
        SubagentDto, SubagentKillReq, SubagentKillResp, SubagentMessageReq, SubagentMessageResp,
        SubagentSpawnReq, ThreadArchiveReq, ThreadCheckpointCreateReq, ThreadCheckpointListReq,
        ThreadCheckpointRecord, ThreadCheckpointRevertReq, ThreadCheckpointRevertResp,
        ThreadCreateReq, ThreadHandoffReq, ThreadHandoffResp, ThreadQueueItem, ThreadQueueListReq,
        ThreadQueuePushReq, ThreadRecord, ThreadSwitchModelReq, UsageSummaryResp,
        VerifySelfTestResp, VerifyStatusResp, VoiceSessionReq, VoiceSessionResp,
        WorktreeCardUpdateReq, WorktreeCommitReq, WorktreeCommitResp, WorktreeCreateReq,
        WorktreeDiffReq, WorktreeDiffResp, WorktreePrDraftReq, WorktreePrDraftResp,
        WorktreePushReq, WorktreePushResp, WorktreeRecord, WorktreeRemoveReq, rpc_kind,
    };
    use std::os::unix::fs::FileTypeExt;
    use std::path::{Component, Path};

    fn connect(state_dir: &Path) -> Result<LocalRpcClient, WebError> {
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
        LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| WebError::BadRequest(format!("srxd unavailable: {e}")))
    }

    fn call_json<T: DeserializeOwned>(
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

    pub fn query_snapshot(state_dir: Option<&Path>) -> DaemonSnapshot {
        let Some(dir) = state_dir else {
            return DaemonSnapshot {
                connected: false,
                status_message: "Standalone mode (pass --state-dir to bridge live srxd)".to_owned(),
                ..DaemonSnapshot::default()
            };
        };
        let mut client = match connect(dir) {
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
        let mut paired_devices: Vec<PairedDeviceRecord> =
            call_json(&mut client, CMD_PAIR_LIST, &[]).unwrap_or_default();
        paired_devices.truncate(MAX_DAEMON_ITEMS);
        for pair in &mut paired_devices {
            sanitize_pair_record(pair, true);
        }
        let swarm_events = drain_swarm_events_on_client(
            &mut client,
            &srx_proto::SwarmEventSubscribeRequest {
                run_id: None,
                max_events: 16,
            },
            std::time::Duration::from_millis(80),
        )
        .unwrap_or_default();
        let mut usage_model = String::new();
        let mut circuit_breaker_state = String::new();
        let mut usage_summary = None;
        if let Ok(mut usage) = call_json::<UsageSummaryResp>(&mut client, CMD_USAGE_SUMMARY, &[]) {
            sanitize_usage_summary(&mut usage);
            usage_model = usage.active_model.clone();
            circuit_breaker_state = usage.circuit_breaker_state.clone();
            usage_summary = Some(usage);
        }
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
        let identity_view = call_json::<super::IdStatusResp>(&mut client, CMD_ID_STATUS, &[])
            .map(|status| {
                super::IdentityStatusView::from_status_resp(&status, Some(effective_egress))
            })
            .unwrap_or_else(|_| super::IdentityStatusView::inactive());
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
            gates,
            paired_devices,
            swarm_events,
            usage_model,
            circuit_breaker_state,
            usage_summary,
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

    pub fn query_identity_status(
        state_dir: &Path,
        egress: super::EgressTier,
    ) -> Result<super::IdentityStatusView, WebError> {
        let mut client = connect(state_dir)?;
        let status: super::IdStatusResp = call_json(&mut client, CMD_ID_STATUS, &[])?;
        Ok(super::IdentityStatusView::from_status_resp(
            &status,
            Some(egress),
        ))
    }

    pub fn list_identity_devices(state_dir: &Path) -> Result<super::IdDeviceListResp, WebError> {
        let mut client = connect(state_dir)?;
        let mut resp: super::IdDeviceListResp = call_json(&mut client, CMD_ID_DEVICE_LIST, &[])?;
        let matcher = LinearSecretMatcher::new();
        resp.devices.truncate(MAX_DAEMON_ITEMS);
        for dev in &mut resp.devices {
            let (scrubbed, _) = matcher.redact(&dev.device_label);
            dev.device_label = sanitize_inline_label(&scrubbed, MAX_ID_BYTES);
        }
        Ok(resp)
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
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid worktree card payload: {e}")))?;
        let mut rec: WorktreeRecord = call_json(&mut client, CMD_WORKTREE_UPDATE_CARD, &body)?;
        rec.slug = sanitize_inline_label(&rec.slug, MAX_ID_BYTES);
        rec.branch = sanitize_inline_label(&rec.branch, 256);
        Ok(rec)
    }

    pub fn remove_worktree(state_dir: &Path, req: &WorktreeRemoveReq) -> Result<(), WebError> {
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

    pub fn commit_worktree(
        state_dir: &Path,
        req: &WorktreeCommitReq,
    ) -> Result<WorktreeCommitResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid commit payload: {e}")))?;
        call_json(&mut client, CMD_WORKTREE_COMMIT, &body)
    }

    pub fn push_worktree(
        state_dir: &Path,
        req: &WorktreePushReq,
    ) -> Result<WorktreePushResp, WebError> {
        let mut client = connect(state_dir)?;
        let body = serde_json::to_vec(req)
            .map_err(|e| WebError::BadRequest(format!("Invalid push payload: {e}")))?;
        call_json(&mut client, CMD_WORKTREE_PUSH, &body)
    }

    pub fn draft_worktree_pr(
        state_dir: &Path,
        req: &WorktreePrDraftReq,
    ) -> Result<WorktreePrDraftResp, WebError> {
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
}
