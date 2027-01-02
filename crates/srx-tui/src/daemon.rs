//! Optional non-blocking `srxd` live-state sync bridge for `srx-tui`.

use crate::app::TuiApp;
use srx_kit::{SlashDispatchEnvelope, SwarmSlashCommand};
use srx_proto::{
    ActionRisk, ApprovalDecideReq, DispatchRecord, GateCreateReq, GateRecord, GateResolveReq,
    GateResolveResp, GateStatus, GraphBacklinksReq, GraphBacklinksResp, GraphDatalogQueryReq,
    GraphDatalogQueryResp, GraphForceLayoutReq, GraphForceLayoutResp, GraphNeighborsReq,
    GraphNeighborsResp, GraphPageListReq, GraphPageListResp, GraphQueryReq, GraphQueryResp,
    GraphReindexPathReq, GraphReindexPathResp, GraphResolveRefReq, GraphResolveRefResp,
    GraphStatusReq, GraphStatusResp, IndexStatusResp, LiveSessionInfo, LoopConfigDto,
    LoopStartRequest, LoopStartResponse, MailboxCheckReq, MailboxMessage, MailboxSendReq,
    MapRpcRequest, MapRpcResponse, McpCallReq, McpCallResp, McpGrantDto, McpGrantReq,
    McpGrantsListReq, McpGrantsListResp, McpProbeResp, McpRevokeReq, McpRevokeResp, McpStatusResp,
    OrchTaskStatus, OutlinerDeletePageReq, OutlinerDeletePageResp, OutlinerPatchFileReq,
    OutlinerPatchFileResp, OutlinerRenamePageReq, OutlinerRenamePageResp, PdfAnnotationListReq,
    PdfAnnotationListResp, PdfAnnotationUpsertReq, PdfAnnotationUpsertResp, PendingApprovalRecord,
    PlanListResponse, PlanMutationOp, PlanMutationResponse, PlanProposalApplyRequest,
    PlanProposalApplyResponse, PlanProposalBatch, PlanProposeRequest, PlanProposeResponse,
    ProtocolSurfaceSnapshotResp, ProtocolSurfaceState, RelayProbeResp, RelayStatusResp,
    RunCreateReq, RunRecord, RunUpdateReq, SessionKillReq, SessionReadReq, SessionReadResp,
    SessionSpawnReq, SessionWriteReq, SrsDueListReq, SrsDueListResp, SrsRecordReviewReq,
    SrsRecordReviewResp, SwarmEventSubscribeRequest, SwarmPushEvent, TaskCreateReq, TaskListReq,
    TaskRecord, TaskUpdateReq, VerifySelfTestResp, VerifyStatusResp, WhiteboardLoadReq,
    WhiteboardLoadResp, WhiteboardPatchReq, WhiteboardPatchResp, WorkDispatchRequest,
    WorkDispatchResponse, WorkerDoneReq, WorkerListReq, WorkerStartReq, WorktreeCardState,
    WorktreeCardUpdateReq, WorktreeCreateReq, WorktreeDiffReq, WorktreeDiffResp, WorktreeRecord,
    WorktreeRemoveReq,
};
#[cfg(unix)]
use srx_proto::{
    CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_GATE_CREATE, CMD_GATE_LIST, CMD_GATE_RESOLVE,
    CMD_GRAPH_BACKLINKS, CMD_GRAPH_DATALOG_QUERY, CMD_GRAPH_FORCE_LAYOUT, CMD_GRAPH_NEIGHBORS,
    CMD_GRAPH_PAGE_LIST, CMD_GRAPH_QUERY, CMD_GRAPH_REINDEX_PATH, CMD_GRAPH_RESOLVE_REF,
    CMD_GRAPH_STATUS, CMD_ID_DEVICE_ADD, CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE,
    CMD_ID_FEDERATION_BIND, CMD_ID_FEDERATION_LIST, CMD_ID_FEDERATION_REVOKE, CMD_ID_LINK_TV,
    CMD_ID_PROFILE_LIST, CMD_ID_STATUS, CMD_INDEX_STATUS, CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND,
    CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST, CMD_MCP_PROBE, CMD_MCP_REVOKE,
    CMD_MCP_STATUS, CMD_OUTLINER_DELETE_PAGE, CMD_OUTLINER_PATCH_FILE, CMD_OUTLINER_RENAME_PAGE,
    CMD_PDF_ANNOTATION_LIST, CMD_PDF_ANNOTATION_UPSERT, CMD_PING, CMD_PLAN_GRAPH,
    CMD_PROTOCOL_SURFACE_GET, CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_RUN_CREATE, CMD_RUN_LIST,
    CMD_RUN_UPDATE, CMD_SESSION_KILL, CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_SPAWN,
    CMD_SESSION_WRITE, CMD_SRS_DUE_LIST, CMD_SRS_RECORD_REVIEW, CMD_TASK_CREATE, CMD_TASK_LIST,
    CMD_TASK_UPDATE, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS, CMD_WHITEBOARD_LOAD,
    CMD_WHITEBOARD_PATCH, CMD_WORKER_DONE, CMD_WORKER_LIST, CMD_WORKER_START, CMD_WORKTREE_CREATE,
    CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST, CMD_WORKTREE_REMOVE, CMD_WORKTREE_UPDATE_CARD,
    GateListReq, LocalRpcClient, McpProbeReq, SocketPlane, rpc_kind,
};
use std::path::{Path, PathBuf};

#[cfg(unix)]
const MAX_TUI_SESSIONS: usize = 128;
const MAX_TUI_DAG_LINES: usize = 64;
const MAX_TUI_MCP_GRANTS: usize = 256;
#[cfg(unix)]
const MAX_SWARM_DRAIN_EVENTS: usize = 256;
const MAX_DIFF_HUNKS: usize = 512;
const MAX_HUNK_LINES: usize = 512;
const MAX_DIFF_BYTES: usize = 2 * 1024 * 1024;
const MAX_DIFF_REVIEW_LINES: usize = 2_000;

/// Loads raw unified diff text into `app.diff_review.hunks`, preserving file headers
/// so [`crate::app::TuiDiffReview::prioritized_sections`] groups and sorts files by risk.
///
/// Redacts secrets and terminal escapes via [`TuiApp::scrub_text`], enforces
/// `MAX_DIFF_BYTES` and `MAX_DIFF_REVIEW_LINES`, updates `app.diff_truncated`, and
/// returns the count of risk-grouped file sections.
pub fn load_unified_diff_into_review(app: &mut TuiApp, raw_diff: &str, truncated: bool) -> usize {
    if raw_diff.trim().is_empty() {
        app.diff_review.hunks.clear();
        app.diff_truncated = false;
        return 0;
    }
    let bounded = utf8_prefix(raw_diff, MAX_DIFF_BYTES);
    let mut is_truncated = truncated || bounded.len() < raw_diff.len();
    let mut lines: Vec<String> = Vec::new();
    for line in bounded.lines() {
        let keep = line.starts_with("diff --git ")
            || line.starts_with("--- ")
            || line.starts_with("+++ ")
            || line.starts_with("@@ ")
            || line.starts_with('+')
            || line.starts_with('-')
            || line.starts_with(' ')
            || line.starts_with('\\');
        if !keep {
            continue;
        }
        if lines.len() >= MAX_DIFF_REVIEW_LINES {
            is_truncated = true;
            break;
        }
        lines.push(app.scrub_text(line));
    }
    app.diff_review.hunks = lines;
    app.diff_truncated = is_truncated;
    if app.diff_review.hunks.is_empty() {
        0
    } else {
        app.diff_review.prioritized_sections().len()
    }
}

fn is_safe_diff_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= 128
        && session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Reads and formats the persistent session task checklist (`cuj1/<session_id>/todos.json`).
///
/// Refuses unsafe session IDs, symlinks, and files exceeding `256 KiB`.
pub fn read_cuj1_session_todos(state_dir: &Path, session_id: &str) -> Option<Vec<String>> {
    const MAX_TODOS_BYTES: u64 = 256 * 1024;
    if !is_safe_diff_session_id(session_id) {
        return None;
    }
    let path = state_dir.join("cuj1").join(session_id).join("todos.json");
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let bytes = srx_sys::read_regular_file_capped(&path, MAX_TODOS_BYTES, "cuj1-todos").ok()?;
    let items: Vec<serde_json::Value> = serde_json::from_slice(&bytes).ok()?;
    let mut lines = Vec::new();
    for item in items.into_iter().take(200) {
        if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                lines.push(format!("[ ] {trimmed}"));
            }
            continue;
        }
        let Some(obj) = item.as_object() else {
            continue;
        };
        let text = ["content", "title", "task", "text"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(serde_json::Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(text) = text else {
            continue;
        };
        let status = obj
            .get("status")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase());
        let mark = match status.as_deref() {
            Some("completed" | "done") => "[x]",
            Some("in_progress" | "active") => "[~]",
            Some("cancelled" | "canceled") => "[-]",
            _ => "[ ]",
        };
        let prio = obj
            .get("priority")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        lines.push(format!("{mark} {text}{prio}"));
    }
    Some(lines)
}

fn read_regular_diff_capped(path: &Path, cap: usize, label: &str) -> Option<(Vec<u8>, bool)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let limit = u64::try_from(cap.saturating_add(1)).ok()?;
    let bytes = srx_sys::read_regular_file_capped(path, limit, label).ok()?;
    let truncated = bytes.len() > cap;
    let slice = if truncated { &bytes[..cap] } else { &bytes };
    Some((slice.to_vec(), truncated))
}

fn list_restore_point_diffs(state_dir: &Path, session_id: &str) -> Vec<PathBuf> {
    let dir = state_dir.join("restore-points");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let prefix = format!("{session_id}-");
    let mut rows: Vec<(std::time::SystemTime, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) || !name.ends_with(".diff") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        rows.push((mtime, name, path));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    rows.into_iter().map(|(_, _, path)| path).collect()
}

fn read_cuj1_patch_diff(state_dir: &Path, session_id: &str) -> Option<(String, bool)> {
    let path = state_dir.join("cuj1").join(session_id).join("patch.diff");
    let (bytes, truncated) = read_regular_diff_capped(&path, MAX_DIFF_BYTES, "cuj1-patch-diff")?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if text.trim().is_empty() {
        return None;
    }
    Some((text, truncated))
}

fn read_restore_point_diffs(
    state_dir: &Path,
    session_id: &str,
    newest_only: bool,
) -> Option<(String, bool)> {
    let paths = list_restore_point_diffs(state_dir, session_id);
    if paths.is_empty() {
        return None;
    }
    if newest_only {
        let latest = paths.last()?;
        let (bytes, truncated) =
            read_regular_diff_capped(latest, MAX_DIFF_BYTES, "restore-point-diff")?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        return (!text.trim().is_empty()).then_some((text, truncated));
    }
    let mut combined = String::new();
    let mut truncated = false;
    for path in paths {
        let remaining = MAX_DIFF_BYTES.saturating_sub(combined.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        let Some((bytes, file_trunc)) =
            read_regular_diff_capped(&path, remaining, "restore-point-diff")
        else {
            continue;
        };
        let piece = String::from_utf8_lossy(&bytes);
        if piece.trim().is_empty() {
            continue;
        }
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&piece);
        if file_trunc {
            truncated = true;
            break;
        }
    }
    (!combined.trim().is_empty()).then_some((combined, truncated))
}

fn read_cuj1_session_diff_bytes(
    state_dir: &Path,
    session_id: &str,
    scope: crate::app::DiffScopeMode,
) -> Option<(String, bool)> {
    if !is_safe_diff_session_id(session_id) {
        return None;
    }
    match scope {
        crate::app::DiffScopeMode::LastTurnOnly => read_cuj1_patch_diff(state_dir, session_id)
            .or_else(|| read_restore_point_diffs(state_dir, session_id, true)),
        crate::app::DiffScopeMode::CumulativeUnreviewed => {
            read_restore_point_diffs(state_dir, session_id, false)
                .or_else(|| read_cuj1_patch_diff(state_dir, session_id))
        }
    }
}

/// Validated response returned by `CMD_PROXIMITY_PAIR` (`0x0A0D`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub struct ProximityPairView {
    pub paired: bool,
    pub session_id: String,
    pub peer_short_fingerprint: String,
    pub remaining_ttl_secs: u64,
    pub foreground_manual_only: bool,
    pub disclosure: String,
}

fn validate_proximity_fingerprint(fp: &str) -> Result<(), String> {
    if !(4..=64).contains(&fp.len()) || !fp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(
            "peer_short_fingerprint must be 4..=64 ASCII alphanumeric or '-' chars".to_owned(),
        );
    }
    Ok(())
}

fn validate_proximity_change_id(change_id: &str) -> Result<(), String> {
    if change_id.is_empty() || change_id.len() > 64 {
        return Err("change_id length must be within 1..=64".to_owned());
    }
    if change_id.starts_with('-') || change_id.contains("..") {
        return Err("change_id must not start with '-' or contain '..'".to_owned());
    }
    if !change_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("change_id contains invalid ASCII characters".to_owned());
    }
    Ok(())
}

#[cfg(unix)]
#[derive(serde::Deserialize)]
struct PingEgressWire {
    #[serde(default)]
    egress_tier: Option<srx_proto::EgressTier>,
}

#[cfg(unix)]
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

#[cfg(unix)]
fn proximity_wire_to_view(wire: &ProximityStatusWire) -> srx_kit::ProximitySurfaceView {
    if wire.active {
        srx_kit::ProximitySurfaceView::active(wire.remaining_ttl_secs, None).with_dtn_telemetry(
            wire.transport_mode.clone(),
            wire.spool_queued,
            wire.spool_control,
            wire.spool_bulk,
            wire.spool_tombstones,
        )
    } else {
        srx_kit::ProximitySurfaceView::disabled()
    }
}

#[cfg(unix)]
#[derive(serde::Deserialize, Default)]
struct MeshStatusWire {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    paused_until_ns: Option<i64>,
}

#[cfg(unix)]
#[derive(serde::Deserialize, Default)]
struct MeshPeerWire {
    #[serde(default)]
    peer_short_id: String,
    #[serde(default)]
    trust_tier: Option<srx_proto::MeshTrustTier>,
    #[serde(default)]
    online: bool,
    #[serde(default)]
    active_device: Option<String>,
}

#[cfg(unix)]
#[derive(serde::Deserialize, Default)]
struct MeshPeersWire {
    #[serde(default)]
    peers: Vec<MeshPeerWire>,
}

const MAX_TUI_SYNCED_THREADS: usize = 256;
#[cfg(unix)]
const MAX_TUI_MESH_PEERS: usize = 64;
const MAX_TUI_ROAM_PUBLIC_HOSTS: usize = 32;

fn scrub_daemon_meta(raw: &str, max_bytes: usize) -> String {
    let clean = crate::app::sanitize_terminal_text(raw).replace(['\n', '\t'], " ");
    utf8_prefix(&clean, max_bytes).to_owned()
}

fn apply_synced_threads(app: &mut TuiApp, mut threads: Vec<srx_proto::ThreadRecord>) {
    threads.truncate(MAX_TUI_SYNCED_THREADS);
    for t in &mut threads {
        t.id = scrub_daemon_meta(&app.scrub_text(&t.id), 128);
        t.title = scrub_daemon_meta(&app.scrub_text(&t.title), 256);
        t.provider = scrub_daemon_meta(&app.scrub_text(&t.provider), 64);
        t.model = scrub_daemon_meta(&app.scrub_text(&t.model), 128);
        t.worktree_id = t
            .worktree_id
            .take()
            .map(|v| scrub_daemon_meta(&app.scrub_text(&v), 128));
        t.session_id = t
            .session_id
            .take()
            .map(|v| scrub_daemon_meta(&app.scrub_text(&v), 128));
    }
    app.threads = threads;
    if let Some(id) = &app.active_thread_id
        && !app.threads.iter().any(|t| &t.id == id)
    {
        app.active_thread_id = None;
    }
    if app.active_thread_id.is_none() {
        app.active_thread_id = app.threads.first().map(|t| t.id.clone());
    }
}

fn apply_synced_settings(app: &mut TuiApp, s: srx_proto::AntigravitySettingsDto) {
    app.settings_model.default_thread_provider =
        scrub_daemon_meta(&app.scrub_text(&s.default_thread_provider), 128);
    app.settings_model.default_thread_env_mode =
        scrub_daemon_meta(&app.scrub_text(&s.default_thread_env_mode), 128);
    app.settings_model.default_prompt_delivery =
        scrub_daemon_meta(&app.scrub_text(&s.default_prompt_delivery), 128);
    app.settings_model.auto_checkpoint_per_turn = s.auto_checkpoint_per_turn;
    app.settings_model.default_pr_base_branch =
        scrub_daemon_meta(&app.scrub_text(&s.default_pr_base_branch), 128);
    app.settings_model.control_plane_port = s.control_plane_port;
    app.settings_model.control_plane_port_offset = s.control_plane_port_offset;
    app.settings_model.t3_untrusted_hooks_blocked = s.t3_untrusted_hooks_blocked;
    app.settings_model.require_approval_for_new_devices = s.require_approval_for_new_devices;
    app.settings_model.show_byo_quota_telemetry = s.show_byo_quota_telemetry;
    app.settings_model.roam_start_app = scrub_daemon_meta(&app.scrub_text(&s.roam_start_app), 128);
    app.settings_model.roam_chat_mode_default =
        scrub_daemon_meta(&app.scrub_text(&s.roam_chat_mode_default), 128);
    app.settings_model.roam_transcript_detail_level = s.roam_transcript_detail_level;
    app.settings_model.roam_text_zoom_pct = s.roam_text_zoom_pct;
    app.settings_model.roam_show_all_things = s.roam_show_all_things;
    app.settings_model.roam_place_inherit_default = s.roam_place_inherit_default;
    app.settings_model.roam_public_hosts = s
        .roam_public_hosts
        .into_iter()
        .take(MAX_TUI_ROAM_PUBLIC_HOSTS)
        .map(|h| scrub_daemon_meta(&app.scrub_text(&h), 128))
        .collect();
    app.settings_model.roam_a2a_enabled = s.roam_a2a_enabled;
    app.settings_model.roam_canvas_follow_enabled = s.roam_canvas_follow_enabled;
    app.settings_model.roam_widgets_sandbox_only = s.roam_widgets_sandbox_only;
    app.settings_model.roam_backup_target =
        scrub_daemon_meta(&app.scrub_text(&s.roam_backup_target), 128);
    app.settings_model.roam_onboarding_completed = s.roam_onboarding_completed;
    app.settings_model.work_mode = scrub_daemon_meta(&app.scrub_text(&s.work_mode), 128);
    app.settings_model.browser_tab_muted = s.browser_tab_muted;
}

#[cfg(unix)]
fn mesh_wire_to_banner(
    status: &MeshStatusWire,
    peers: &[MeshPeerWire],
    egress_tier: Option<srx_proto::EgressTier>,
) -> srx_kit::MeshBannerState {
    if egress_tier == Some(srx_proto::EgressTier::AirgapLocal) {
        return srx_kit::MeshBannerState::for_airgap_override();
    }
    srx_kit::MeshBannerState {
        enabled: status.enabled,
        paused_until_ns: status.paused_until_ns,
        hold_reason: None,
        peers: peers
            .iter()
            .take(MAX_TUI_MESH_PEERS)
            .map(|p| srx_kit::MeshPeerBadge {
                peer_short_id: scrub_daemon_meta(&p.peer_short_id, 64),
                trust_tier: p
                    .trust_tier
                    .unwrap_or(srx_proto::MeshTrustTier::PersonalFleet),
                online: p.online,
                active_device: p.active_device.as_deref().map(|d| scrub_daemon_meta(d, 64)),
            })
            .collect(),
    }
}

fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Polls a live `srxd` daemon's `client.sock` and projects worktrees, sessions, and approvals.
///
/// Reuses one persistent Unix domain socket per bridge instance (with single
/// reconnect retry on transport disconnect) for request/response RPCs. Push
/// subscriptions (`subscribe_swarm_events`) stay on a dedicated socket.
#[derive(Clone)]
pub struct DaemonBridge {
    state_dir: PathBuf,
    #[cfg(unix)]
    last_pending_approvals: Option<usize>,
    #[cfg(unix)]
    conn: std::sync::Arc<std::sync::Mutex<Option<LocalRpcClient>>>,
    /// Last known daemon reachability, so a lost or restored connection shows one notice.
    #[cfg(unix)]
    last_reachable: Option<bool>,
    #[cfg(unix)]
    quota_pool_cache: std::sync::Arc<std::sync::Mutex<Option<(u64, srx_proto::PoolStatusResp)>>>,
    pty_cursors: std::sync::Arc<
        std::sync::Mutex<std::collections::BTreeMap<String, srx_kit::TerminalCursorTracker>>,
    >,
}

impl std::fmt::Debug for DaemonBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonBridge")
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

impl DaemonBridge {
    /// Creates a bridge bound to `state_dir`.
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            #[cfg(unix)]
            last_pending_approvals: None,
            #[cfg(unix)]
            conn: std::sync::Arc::new(std::sync::Mutex::new(None)),
            #[cfg(unix)]
            last_reachable: None,
            #[cfg(unix)]
            quota_pool_cache: std::sync::Arc::new(std::sync::Mutex::new(None)),
            pty_cursors: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::BTreeMap::new(),
            )),
        }
    }

    #[cfg(unix)]
    fn is_disconnect_msg(msg: &str) -> bool {
        let lower = msg.to_ascii_lowercase();
        lower.contains("broken pipe")
            || lower.contains("unexpected end of file")
            || lower.contains("connection reset")
            || lower.contains("not connected")
            || lower.contains("response kind mismatch")
            || lower.contains("response plane mismatch")
            || lower.contains("sequence")
            || lower.contains("eof")
    }

    #[cfg(unix)]
    fn connect_fresh(&self) -> Result<LocalRpcClient, String> {
        let sock = self.state_dir.join("client.sock");
        LocalRpcClient::connect_with_ext_caps(
            &sock,
            SocketPlane::Client,
            srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
            &[
                srx_proto::EXT_CAP_HOST_DISCOVERY_V1,
                srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1,
            ],
        )
        .map_err(|e| format!("cannot connect to srxd at {}: {e}", sock.display()))
    }

    #[cfg(unix)]
    fn with_client<T, F>(&self, mut op: F) -> Result<T, String>
    where
        F: FnMut(&mut LocalRpcClient) -> Result<T, String>,
    {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let had_cached = guard.is_some();
        let mut client = match guard.take() {
            Some(c) => c,
            None => self.connect_fresh()?,
        };
        match op(&mut client) {
            Ok(val) => {
                *guard = Some(client);
                Ok(val)
            }
            Err(err) if Self::is_disconnect_msg(&err) => {
                drop(client);
                if had_cached {
                    let mut fresh = self.connect_fresh()?;
                    match op(&mut fresh) {
                        Ok(val) => {
                            *guard = Some(fresh);
                            Ok(val)
                        }
                        Err(retry_err) => {
                            if !Self::is_disconnect_msg(&retry_err) {
                                *guard = Some(fresh);
                            }
                            Err(retry_err)
                        }
                    }
                } else {
                    Err(err)
                }
            }
            Err(err) => {
                *guard = Some(client);
                Err(err)
            }
        }
    }

    #[cfg(unix)]
    fn take_or_connect(&self) -> Option<LocalRpcClient> {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        guard.take().or_else(|| self.connect_fresh().ok())
    }

    #[cfg(unix)]
    fn restore_client(&self, client: LocalRpcClient) {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(client);
        }
    }

    /// Returns the daemon state directory path.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Normalizes a TUI mode label to a canonical daemon `agent_mode`.
    pub(crate) fn normalize_tui_agent_mode(raw: &str) -> &'static str {
        match raw.trim().to_ascii_lowercase().as_str() {
            "plan" => "Plan",
            "explore" => "Explore",
            "general" | "fast" => "General",
            "orchestrator" | "orch" => "Orchestrator",
            _ => "Build",
        }
    }

    /// Normalizes a TUI model label, returning `None` for empty or placeholder defaults.
    pub(crate) fn normalize_tui_model_id(raw: Option<&str>) -> Option<String> {
        raw.map(str::trim)
            .filter(|s| !s.is_empty() && *s != "local-default" && *s != "local")
            .map(ToOwned::to_owned)
    }

    /// Sends a live chat prompt (or read-only `/btw` side question) to `srxd` (`CMD_CHAT_PROMPT`).
    ///
    /// Targets `session_id` when given. Otherwise targets the first durable session, or creates one.
    #[cfg(unix)]
    pub fn send_chat_prompt(
        &self,
        session_id: Option<&str>,
        prompt: &str,
        delivery: srx_proto::InboxDeliveryMode,
        btw: bool,
    ) -> Result<srx_proto::ChatPromptResp, String> {
        self.send_chat_prompt_with_options(session_id, prompt, delivery, btw, "Build", None, None)
    }

    /// Sends a live chat prompt with explicit `agent_mode`, optional `model_id`, and `repo_id`.
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub fn send_chat_prompt_with_options(
        &self,
        session_id: Option<&str>,
        prompt: &str,
        delivery: srx_proto::InboxDeliveryMode,
        btw: bool,
        agent_mode: &str,
        model_id: Option<&str>,
        repo_id: Option<&str>,
    ) -> Result<srx_proto::ChatPromptResp, String> {
        let daemon_mode = Self::normalize_tui_agent_mode(agent_mode);
        let resolved_model = Self::normalize_tui_model_id(model_id);
        let repo_opt = repo_id.map(str::trim).filter(|s| !s.is_empty());
        self.with_client(|client| {
            let session_id = match session_id {
                Some(selected) => selected.to_owned(),
                None => {
                    let sessions_raw = client
                        .call_raw(srx_proto::CMD_CHAT_SESSION_LIST, Vec::new())
                        .map_err(|e| e.to_string())?;
                    let sessions: Vec<srx_proto::ChatSessionRecord> =
                        serde_json::from_slice(&sessions_raw).map_err(|e| e.to_string())?;
                    let matched = match repo_opt {
                        Some(repo) => sessions.iter().find(|s| s.repo_id == repo),
                        None => sessions.first(),
                    };
                    if let Some(existing) = matched {
                        existing.session_id.clone()
                    } else {
                        let create_req = srx_proto::ChatSessionCreateReq {
                            repo_id: repo_opt.map(ToOwned::to_owned),
                            agent_mode: Some(daemon_mode.to_owned()),
                            ..Default::default()
                        };
                        let create_raw = client
                            .call_raw(
                                srx_proto::CMD_CHAT_SESSION_CREATE,
                                serde_json::to_vec(&create_req).map_err(|e| e.to_string())?,
                            )
                            .map_err(|e| e.to_string())?;
                        let created: srx_proto::ChatSessionRecord =
                            serde_json::from_slice(&create_raw).map_err(|e| e.to_string())?;
                        created.session_id
                    }
                }
            };
            let req = srx_proto::ChatPromptReq {
                session_id,
                prompt: prompt.to_owned(),
                delivery,
                agent_mode: daemon_mode.to_owned(),
                model_id: resolved_model.clone(),
                attachments: Vec::new(),
                btw,
            };
            let raw = client
                .call_raw(
                    srx_proto::CMD_CHAT_PROMPT,
                    serde_json::to_vec(&req).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
            serde_json::from_slice(&raw).map_err(|e| e.to_string())
        })
    }

    #[cfg(not(unix))]
    pub fn send_chat_prompt(
        &self,
        _session_id: Option<&str>,
        _prompt: &str,
        _delivery: srx_proto::InboxDeliveryMode,
        _btw: bool,
    ) -> Result<srx_proto::ChatPromptResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    #[cfg(not(unix))]
    #[allow(clippy::too_many_arguments)]
    pub fn send_chat_prompt_with_options(
        &self,
        _session_id: Option<&str>,
        _prompt: &str,
        _delivery: srx_proto::InboxDeliveryMode,
        _btw: bool,
        _agent_mode: &str,
        _model_id: Option<&str>,
        _repo_id: Option<&str>,
    ) -> Result<srx_proto::ChatPromptResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Lists durable OpenCode chat sessions (`CMD_CHAT_SESSION_LIST`).
    #[cfg(unix)]
    pub fn list_chat_sessions(&self) -> Result<Vec<srx_proto::ChatSessionRecord>, String> {
        self.list_chat_sessions_with_archived(false)
    }

    /// Lists durable OpenCode chat sessions, optionally including archived rows (`CMD_CHAT_SESSION_LIST`).
    #[cfg(unix)]
    pub fn list_chat_sessions_with_archived(
        &self,
        include_archived: bool,
    ) -> Result<Vec<srx_proto::ChatSessionRecord>, String> {
        let payload = if include_archived {
            serde_json::to_vec(&srx_proto::ChatSessionListReq {
                include_archived: true,
            })
            .map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };
        self.with_client(|client| {
            let raw = client
                .call_raw(srx_proto::CMD_CHAT_SESSION_LIST, payload.clone())
                .map_err(|e| e.to_string())?;
            serde_json::from_slice(&raw).map_err(|e| e.to_string())
        })
    }

    /// Fetches a Zed Delta provenance snapshot from `srxd` (`CMD_DELTA_SNAPSHOT`).
    #[cfg(unix)]
    pub fn fetch_delta_snapshot(&self) -> Result<srx_proto::DeltaSnapshotResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DELTA_SNAPSHOT, Vec::new())
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    /// Starts a Cedar-gated inline edit session (`CMD_INLINE_EDIT_START`, `0x00D5`).
    #[cfg(unix)]
    pub fn start_inline_edit(
        &self,
        req: &srx_proto::InlineEditStartReq,
    ) -> Result<srx_proto::InlineEditStartResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_INLINE_EDIT_START, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn start_inline_edit(
        &self,
        _req: &srx_proto::InlineEditStartReq,
    ) -> Result<srx_proto::InlineEditStartResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Cancels an active inline edit session (`CMD_INLINE_EDIT_CANCEL`, `0x00D7`).
    #[cfg(unix)]
    pub fn cancel_inline_edit(
        &self,
        req: &srx_proto::InlineEditCancelReq,
    ) -> Result<srx_proto::InlineEditCancelResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_INLINE_EDIT_CANCEL, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn cancel_inline_edit(
        &self,
        _req: &srx_proto::InlineEditCancelReq,
    ) -> Result<srx_proto::InlineEditCancelResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    #[cfg(not(unix))]
    pub fn fetch_delta_snapshot(&self) -> Result<srx_proto::DeltaSnapshotResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Forks a virtual worktree inside `srxd` (`CMD_DELTA_WORKTREE_FORK`).
    #[cfg(unix)]
    pub fn fork_delta_worktree(
        &self,
        req: &srx_proto::DeltaForkReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DELTA_WORKTREE_FORK, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn fork_delta_worktree(
        &self,
        _req: &srx_proto::DeltaForkReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Switches the active virtual worktree inside `srxd` (`CMD_DELTA_WORKTREE_SWITCH`).
    #[cfg(unix)]
    pub fn switch_delta_worktree(
        &self,
        req: &srx_proto::DeltaSwitchReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DELTA_WORKTREE_SWITCH, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn switch_delta_worktree(
        &self,
        _req: &srx_proto::DeltaSwitchReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Rewinds a virtual worktree head pointer immutably inside `srxd` (`CMD_DELTA_REWIND`).
    #[cfg(unix)]
    pub fn rewind_delta(
        &self,
        req: &srx_proto::DeltaRewindReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DELTA_REWIND, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn rewind_delta(
        &self,
        _req: &srx_proto::DeltaRewindReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Queries line-level Agent Blame inside `srxd` (`CMD_DELTA_BLAME`).
    #[cfg(unix)]
    pub fn blame_delta(
        &self,
        req: &srx_proto::DeltaBlameReq,
    ) -> Result<srx_proto::DeltaBlameResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DELTA_BLAME, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn blame_delta(
        &self,
        _req: &srx_proto::DeltaBlameReq,
    ) -> Result<srx_proto::DeltaBlameResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Adds or resolves an anchored review comment inside `srxd` (`CMD_DELTA_COMMENT`).
    #[cfg(unix)]
    pub fn comment_delta(
        &self,
        req: &srx_proto::DeltaCommentReq,
    ) -> Result<srx_proto::DeltaCommentDto, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DELTA_COMMENT, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn comment_delta(
        &self,
        _req: &srx_proto::DeltaCommentReq,
    ) -> Result<srx_proto::DeltaCommentDto, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Validates and generates a self-hosted thread link inside `srxd` (`CMD_DELTA_SHARE`).
    #[cfg(unix)]
    pub fn share_delta(
        &self,
        req: &srx_proto::DeltaShareReq,
    ) -> Result<srx_proto::DeltaShareResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DELTA_SHARE, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn share_delta(
        &self,
        _req: &srx_proto::DeltaShareReq,
    ) -> Result<srx_proto::DeltaShareResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Joins a live Multiplayer Thread room inside `srxd` (`CMD_COLLAB_JOIN`).
    #[cfg(unix)]
    pub fn collab_join(
        &self,
        req: &srx_proto::CollabJoinReq,
    ) -> Result<srx_proto::CollabJoinResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_COLLAB_JOIN, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn collab_join(
        &self,
        _req: &srx_proto::CollabJoinReq,
    ) -> Result<srx_proto::CollabJoinResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Leaves a live Multiplayer Thread room inside `srxd` (`CMD_COLLAB_LEAVE`).
    #[cfg(unix)]
    pub fn collab_leave(
        &self,
        req: &srx_proto::CollabLeaveReq,
    ) -> Result<srx_proto::CollabLeaveResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_COLLAB_LEAVE, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn collab_leave(
        &self,
        _req: &srx_proto::CollabLeaveReq,
    ) -> Result<srx_proto::CollabLeaveResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Updates follow mode in a live Multiplayer Thread room inside `srxd` (`CMD_COLLAB_FOLLOW`).
    #[cfg(unix)]
    pub fn collab_follow(
        &self,
        req: &srx_proto::CollabFollowReq,
    ) -> Result<srx_proto::CollabFollowResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_COLLAB_FOLLOW, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn collab_follow(
        &self,
        _req: &srx_proto::CollabFollowReq,
    ) -> Result<srx_proto::CollabFollowResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Updates local mute/deafen voice state inside `srxd` (`CMD_COLLAB_VOICE_STATE`).
    #[cfg(unix)]
    pub fn collab_voice_state(
        &self,
        req: &srx_proto::CollabVoiceStateReq,
    ) -> Result<srx_proto::CollabVoiceStateResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_COLLAB_VOICE_STATE, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn collab_voice_state(
        &self,
        _req: &srx_proto::CollabVoiceStateReq,
    ) -> Result<srx_proto::CollabVoiceStateResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Fetches bounded remote peer cursors from `srxd` (`CMD_COLLAB_PEER_CURSORS`).
    #[cfg(unix)]
    pub fn collab_peer_cursors(
        &self,
        req: &srx_proto::CollabPeerCursorsReq,
    ) -> Result<srx_proto::CollabPeerCursorsResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_COLLAB_PEER_CURSORS, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn collab_peer_cursors(
        &self,
        _req: &srx_proto::CollabPeerCursorsReq,
    ) -> Result<srx_proto::CollabPeerCursorsResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    #[cfg(not(unix))]
    pub fn list_chat_sessions(&self) -> Result<Vec<srx_proto::ChatSessionRecord>, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    #[cfg(not(unix))]
    pub fn list_chat_sessions_with_archived(
        &self,
        _include_archived: bool,
    ) -> Result<Vec<srx_proto::ChatSessionRecord>, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Updates chat session metadata (`title`, `archived`, `agent_mode`) (`CMD_CHAT_SESSION_UPDATE`).
    #[cfg(unix)]
    pub fn update_chat_session(
        &self,
        req: &srx_proto::ChatSessionUpdateReq,
    ) -> Result<srx_proto::ChatSessionRecord, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_CHAT_SESSION_UPDATE, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn update_chat_session(
        &self,
        _req: &srx_proto::ChatSessionUpdateReq,
    ) -> Result<srx_proto::ChatSessionRecord, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Loads one durable OpenCode chat session detail (`CMD_CHAT_SESSION_GET`).
    #[cfg(unix)]
    pub fn get_chat_session(
        &self,
        session_id: &str,
    ) -> Result<srx_proto::ChatSessionDetailResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let body = serde_json::to_vec(&srx_proto::ChatSessionIdReq {
            session_id: session_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_CHAT_SESSION_GET, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn get_chat_session(
        &self,
        _session_id: &str,
    ) -> Result<srx_proto::ChatSessionDetailResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Creates a durable OpenCode chat session (`CMD_CHAT_SESSION_CREATE`).
    #[cfg(unix)]
    pub fn create_chat_session(
        &self,
        req: &srx_proto::ChatSessionCreateReq,
    ) -> Result<srx_proto::ChatSessionRecord, String> {
        self.call_json(srx_proto::CMD_CHAT_SESSION_CREATE, req)
    }

    #[cfg(not(unix))]
    pub fn create_chat_session(
        &self,
        _req: &srx_proto::ChatSessionCreateReq,
    ) -> Result<srx_proto::ChatSessionRecord, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Archives a durable OpenCode chat session (`CMD_CHAT_SESSION_DELETE`).
    #[cfg(unix)]
    pub fn delete_chat_session(&self, session_id: &str) -> Result<(), String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(&srx_proto::ChatSessionIdReq {
            session_id: session_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        let _ = client
            .call_raw(srx_proto::CMD_CHAT_SESSION_DELETE, payload)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn delete_chat_session(&self, _session_id: &str) -> Result<(), String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Moves a durable OpenCode chat session to another repo (`CMD_CHAT_SESSION_MOVE`).
    #[cfg(unix)]
    pub fn move_chat_session(&self, req: &srx_proto::ChatSessionMoveReq) -> Result<bool, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_CHAT_SESSION_MOVE, payload)
            .map_err(|e| e.to_string())?;
        let val: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        Ok(val.get("moved").and_then(|v| v.as_bool()).unwrap_or(false))
    }

    #[cfg(not(unix))]
    pub fn move_chat_session(&self, _req: &srx_proto::ChatSessionMoveReq) -> Result<bool, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Imports a secret-sanitized chat session snapshot (`CMD_CHAT_SESSION_IMPORT`).
    #[cfg(unix)]
    pub fn import_chat_session(
        &self,
        snapshot: &srx_proto::ChatSessionExportResp,
    ) -> Result<srx_proto::ChatSessionRecord, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(snapshot).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_CHAT_SESSION_IMPORT, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn import_chat_session(
        &self,
        _snapshot: &srx_proto::ChatSessionExportResp,
    ) -> Result<srx_proto::ChatSessionRecord, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Cancels a pending `session_inbox` entry (`CMD_CHAT_INBOX_CANCEL`).
    #[cfg(unix)]
    pub fn cancel_chat_inbox(&self, req: &srx_proto::ChatInboxCancelReq) -> Result<bool, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_CHAT_INBOX_CANCEL, payload)
            .map_err(|e| e.to_string())?;
        let val: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        Ok(val
            .get("cancelled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    #[cfg(not(unix))]
    pub fn cancel_chat_inbox(&self, _req: &srx_proto::ChatInboxCancelReq) -> Result<bool, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Executes two-phase chat revert (`CMD_CHAT_REVERT`).
    #[cfg(unix)]
    pub fn revert_chat(
        &self,
        session_id: &str,
        phase: srx_proto::RevertPhaseDto,
    ) -> Result<srx_proto::ChatRevertResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let req = srx_proto::ChatRevertReq {
            session_id: session_id.to_owned(),
            phase,
            target_node_id: None,
            expected_worktree_digest: None,
        };
        let raw = client
            .call_raw(
                srx_proto::CMD_CHAT_REVERT,
                serde_json::to_vec(&req).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn revert_chat(
        &self,
        _session_id: &str,
        _phase: srx_proto::RevertPhaseDto,
    ) -> Result<srx_proto::ChatRevertResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Compacts older turns in a durable chat session (`CMD_CHAT_COMPACT`).
    #[cfg(unix)]
    pub fn compact_chat(&self, session_id: &str) -> Result<srx_proto::ChatCompactResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let req = srx_proto::ChatCompactReq {
            session_id: session_id.to_owned(),
            target_ratio_pct: None,
        };
        let raw = client
            .call_raw(
                srx_proto::CMD_CHAT_COMPACT,
                serde_json::to_vec(&req).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn compact_chat(&self, _session_id: &str) -> Result<srx_proto::ChatCompactResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Synchronizes pinned session order across desktop and mobile (`CMD_PIN_SYNC`).
    #[cfg(unix)]
    pub fn sync_pins(&self, req: &srx_proto::PinSyncReq) -> Result<srx_proto::PinSyncResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(
                srx_proto::CMD_PIN_SYNC,
                serde_json::to_vec(req).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn sync_pins(
        &self,
        _req: &srx_proto::PinSyncReq,
    ) -> Result<srx_proto::PinSyncResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Lists configured remote SSH/WSL/relay machines (`CMD_MACHINE_LIST`).
    #[cfg(unix)]
    pub fn list_machines(&self) -> Result<Vec<srx_proto::MachineRecord>, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_MACHINE_LIST, Vec::new())
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn list_machines(&self) -> Result<Vec<srx_proto::MachineRecord>, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Adds or removes a remote SSH/WSL/relay machine (`CMD_MACHINE_MANAGE`).
    #[cfg(unix)]
    pub fn manage_machine(
        &self,
        req: &srx_proto::MachineManageReq,
    ) -> Result<Vec<srx_proto::MachineRecord>, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(
                srx_proto::CMD_MACHINE_MANAGE,
                serde_json::to_vec(req).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn manage_machine(
        &self,
        _req: &srx_proto::MachineManageReq,
    ) -> Result<Vec<srx_proto::MachineRecord>, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Lists hash-anchored inline diff comments (`CMD_DIFF_COMMENT_LIST`).
    #[cfg(unix)]
    pub fn list_diff_comments(
        &self,
        file_path: Option<String>,
    ) -> Result<Vec<srx_proto::DiffCommentRecord>, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(&srx_proto::DiffCommentListReq {
            file_path,
            session_id: None,
            worktree_id: None,
        })
        .map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DIFF_COMMENT_LIST, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn list_diff_comments(
        &self,
        _file_path: Option<String>,
    ) -> Result<Vec<srx_proto::DiffCommentRecord>, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Adds a hash-anchored inline diff comment (`CMD_DIFF_COMMENT_ADD`).
    #[cfg(unix)]
    pub fn add_diff_comment(
        &self,
        req: &srx_proto::DiffCommentAddReq,
    ) -> Result<srx_proto::DiffCommentRecord, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DIFF_COMMENT_ADD, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn add_diff_comment(
        &self,
        _req: &srx_proto::DiffCommentAddReq,
    ) -> Result<srx_proto::DiffCommentRecord, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Marks a hash-anchored inline diff comment resolved or reopened (`CMD_DIFF_COMMENT_RESOLVE`).
    #[cfg(unix)]
    pub fn resolve_diff_comment(
        &self,
        annotation_id: &str,
        resolved: bool,
    ) -> Result<srx_proto::DiffCommentResolveResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(&srx_proto::DiffCommentResolveReq {
            annotation_id: annotation_id.to_owned(),
            resolved,
        })
        .map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DIFF_COMMENT_RESOLVE, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn resolve_diff_comment(
        &self,
        _annotation_id: &str,
        _resolved: bool,
    ) -> Result<srx_proto::DiffCommentResolveResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Re-anchors a hash-anchored diff comment and delivers it to an agent's `session_inbox` (`CMD_DIFF_COMMENT_SEND`).
    #[cfg(unix)]
    pub fn send_diff_comment(
        &self,
        req: &srx_proto::DiffCommentSendReq,
    ) -> Result<srx_proto::DiffCommentSendResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_DIFF_COMMENT_SEND, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn send_diff_comment(
        &self,
        _req: &srx_proto::DiffCommentSendReq,
    ) -> Result<srx_proto::DiffCommentSendResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Evaluates a voice dictation transcript via `srxd`'s safety gate (`CMD_VOICE_SESSION`).
    #[cfg(unix)]
    pub fn voice_session(
        &self,
        req: &srx_proto::VoiceSessionReq,
    ) -> Result<srx_proto::VoiceSessionResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_VOICE_SESSION, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn voice_session(
        &self,
        _req: &srx_proto::VoiceSessionReq,
    ) -> Result<srx_proto::VoiceSessionResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Exports a secret-sanitized chat session snapshot (`CMD_CHAT_SESSION_EXPORT`).
    #[cfg(unix)]
    pub fn export_chat(
        &self,
        session_id: &str,
    ) -> Result<srx_proto::ChatSessionExportResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(&srx_proto::ChatSessionIdReq {
            session_id: session_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_CHAT_SESSION_EXPORT, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn export_chat(
        &self,
        _session_id: &str,
    ) -> Result<srx_proto::ChatSessionExportResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Interrupts a running durable chat turn (`CMD_CHAT_INTERRUPT`).
    #[cfg(unix)]
    pub fn interrupt_chat(&self, session_id: &str) -> Result<(), String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(&srx_proto::ChatSessionIdReq {
            session_id: session_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        let _ = client
            .call_raw(srx_proto::CMD_CHAT_INTERRUPT, payload)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn interrupt_chat(&self, _session_id: &str) -> Result<(), String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Fetches or refreshes the ephemeral host discovery snapshot (`CMD_HOST_DISCOVERY_STATUS`, `0x0381`).
    /// Returns `Ok(None)` when connected to an older daemon that lacks `EXT_CAP_HOST_DISCOVERY_V1`.
    #[cfg(unix)]
    pub fn host_discovery_status(
        &self,
        force_refresh: bool,
    ) -> Result<Option<srx_proto::HostDiscoveryStatusResp>, String> {
        self.with_client(|client| {
            if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
                return Ok(None);
            }
            let payload = serde_json::to_vec(&srx_proto::HostDiscoveryStatusReq {
                force_refresh,
                wait_budget_ms: None,
                surface_kind: Some("tui".to_owned()),
            })
            .map_err(|e| e.to_string())?;
            let raw = client
                .call_raw(srx_proto::CMD_HOST_DISCOVERY_STATUS, payload)
                .map_err(|e| e.to_string())?;
            let resp: srx_proto::HostDiscoveryStatusResp =
                serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            Ok(Some(resp))
        })
    }

    #[cfg(not(unix))]
    pub fn host_discovery_status(
        &self,
        _force_refresh: bool,
    ) -> Result<Option<srx_proto::HostDiscoveryStatusResp>, String> {
        Ok(None)
    }

    /// Explains resolved configuration keys with `EffectiveConfigSource` (`CMD_CONFIG_EXPLAIN`, `0x0382`).
    /// Returns `Ok(None)` when connected to an older daemon that lacks `EXT_CAP_HOST_DISCOVERY_V1`.
    #[cfg(unix)]
    pub fn config_explain(
        &self,
        keys: Vec<String>,
    ) -> Result<Option<srx_proto::ConfigExplainResp>, String> {
        self.with_client(|client| {
            if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
                return Ok(None);
            }
            let payload = serde_json::to_vec(&srx_proto::ConfigExplainReq { keys: keys.clone() })
                .map_err(|e| e.to_string())?;
            let raw = client
                .call_raw(srx_proto::CMD_CONFIG_EXPLAIN, payload)
                .map_err(|e| e.to_string())?;
            let resp: srx_proto::ConfigExplainResp =
                serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            Ok(Some(resp))
        })
    }

    #[cfg(not(unix))]
    pub fn config_explain(
        &self,
        _keys: Vec<String>,
    ) -> Result<Option<srx_proto::ConfigExplainResp>, String> {
        Ok(None)
    }

    /// Fetches or refreshes opt-in offline session usage rollups (`CMD_HOST_USAGE_ROLLUP`, `0x0383`).
    /// Returns `Ok(None)` when connected to an older daemon that lacks `EXT_CAP_HOST_USAGE_ROLLUP_V1`.
    #[cfg(unix)]
    pub fn host_usage_rollup(
        &self,
        force_rescan: bool,
    ) -> Result<Option<srx_proto::HostUsageRollupResp>, String> {
        self.with_client(|client| {
            if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1) {
                return Ok(None);
            }
            let payload = serde_json::to_vec(&srx_proto::HostUsageRollupReq {
                force_rescan,
                surface_kind: Some("tui".to_owned()),
            })
            .map_err(|e| e.to_string())?;
            let raw = client
                .call_raw(srx_proto::CMD_HOST_USAGE_ROLLUP, payload)
                .map_err(|e| e.to_string())?;
            let resp: srx_proto::HostUsageRollupResp =
                serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            Ok(Some(resp))
        })
    }

    #[cfg(not(unix))]
    pub fn host_usage_rollup(
        &self,
        _force_rescan: bool,
    ) -> Result<Option<srx_proto::HostUsageRollupResp>, String> {
        Ok(None)
    }

    /// Manages OS-keychain provider account references (`CMD_AUTH_PROVIDER`).
    #[cfg(unix)]
    pub fn auth_provider(
        &self,
        req: &srx_proto::AuthProviderReq,
    ) -> Result<srx_proto::AuthProviderResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_AUTH_PROVIDER, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn auth_provider(
        &self,
        _req: &srx_proto::AuthProviderReq,
    ) -> Result<srx_proto::AuthProviderResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Creates an expiring mobile pairing ticket (`CMD_PAIR_CREATE`).
    #[cfg(unix)]
    pub fn create_pair_ticket(
        &self,
        surface: &str,
        ttl_secs: u32,
    ) -> Result<srx_proto::PairedDeviceRecord, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client =
            LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| e.to_string())?;
        let payload = serde_json::to_vec(&srx_proto::PairCreateReq {
            surface: surface.to_owned(),
            ttl_secs: Some(ttl_secs.clamp(30, 120)),
        })
        .map_err(|e| e.to_string())?;
        let raw = client
            .call_raw(srx_proto::CMD_PAIR_CREATE, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    pub fn create_pair_ticket(
        &self,
        _surface: &str,
        _ttl_secs: u32,
    ) -> Result<srx_proto::PairedDeviceRecord, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    /// Shows one notice when the daemon connection drops or comes back, and records
    /// the new state. It stays silent while the state does not change, so a steady
    /// connection and a steady outage both add no lines. It returns `true` when it
    /// added a notice, so the caller can redraw the screen at once.
    #[cfg(unix)]
    fn note_daemon_health(&mut self, app: &mut TuiApp, reachable: bool) -> bool {
        let noted = match (self.last_reachable, reachable) {
            (Some(true), false) => {
                app.push_chat_line(
                    "[srxd] daemon connection lost. It reconnects when srxd runs again.",
                );
                true
            }
            (Some(false), true) => {
                app.push_chat_line("[srxd] daemon connection restored.");
                true
            }
            _ => false,
        };
        self.last_reachable = Some(reachable);
        noted
    }

    /// Pulls live worktree, session, and approval state into `app` if `srxd` is reachable.
    #[cfg(unix)]
    pub fn sync_into(&mut self, app: &mut TuiApp) -> bool {
        let Some(mut client) = self.take_or_connect() else {
            return self.note_daemon_health(app, false);
        };
        if client.call_raw(srx_proto::CMD_PING, Vec::new()).is_err() {
            drop(client);
            let Ok(mut fresh) = self.connect_fresh() else {
                return self.note_daemon_health(app, false);
            };
            if fresh.call_raw(srx_proto::CMD_PING, Vec::new()).is_err() {
                return self.note_daemon_health(app, false);
            }
            client = fresh;
        }
        self.note_daemon_health(app, true);

        let mut lines = Vec::new();
        if let Ok(bytes) = client.call_raw(CMD_WORKTREE_LIST, Vec::new())
            && let Ok(worktrees) = serde_json::from_slice::<Vec<WorktreeRecord>>(&bytes)
        {
            for wt in worktrees {
                if lines.len() >= MAX_TUI_SESSIONS {
                    break;
                }
                lines.push(app.scrub_text(&format!("wt:{} [{}]", wt.slug, wt.card_state.as_str())));
            }
        }
        if let Ok(bytes) = client.call_raw(CMD_SESSION_LIST, Vec::new())
            && let Ok(sessions) = serde_json::from_slice::<Vec<LiveSessionInfo>>(&bytes)
        {
            for s in sessions {
                if lines.len() >= MAX_TUI_SESSIONS {
                    break;
                }
                let state = if s.alive { "alive" } else { "exited" };
                lines.push(app.scrub_text(&format!("pty:{} ({state})", s.program)));
            }
        }
        if let Ok(bytes) = client.call_raw(srx_proto::CMD_CHAT_SESSION_LIST, Vec::new())
            && let Ok(sessions) =
                serde_json::from_slice::<Vec<srx_proto::ChatSessionRecord>>(&bytes)
        {
            for bucket in ["blocked", "ready", "active", "failed"] {
                for row in &sessions {
                    if lines.len() >= MAX_TUI_SESSIONS {
                        break;
                    }
                    let bucket_now = if row.tainted {
                        "blocked"
                    } else {
                        match srx_sys::read_regular_file_capped(
                            &self
                                .state_dir
                                .join("cuj1")
                                .join(&row.session_id)
                                .join("bucket"),
                            4096,
                            "cuj1-bucket",
                        )
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .as_deref()
                        .map(str::trim)
                        {
                            Some("active") => "active",
                            Some("failed") => "failed",
                            Some("blocked") => "blocked",
                            _ => "ready",
                        }
                    };
                    if bucket_now != bucket {
                        continue;
                    }
                    lines.push(
                        app.scrub_text(&format!(
                            "{bucket}:{} [{}]",
                            row.session_id, row.agent_mode
                        )),
                    );
                }
            }
        }
        if !lines.is_empty() {
            app.sessions = lines;
        }
        if let Ok(bytes) = client.call_raw(CMD_RUN_LIST, Vec::new())
            && let Ok(runs) = serde_json::from_slice::<Vec<RunRecord>>(&bytes)
            && !runs.is_empty()
        {
            app.dag_lines = runs
                .into_iter()
                .take(MAX_TUI_DAG_LINES)
                .map(|r| app.scrub_text(&format!("[{}] {} ({})", r.status, r.name, r.id)))
                .collect();
        }
        if let Ok(bytes) = client.call_raw(CMD_APPROVAL_LIST, Vec::new())
            && let Ok(approvals) = serde_json::from_slice::<Vec<PendingApprovalRecord>>(&bytes)
        {
            let _ = sync_pending_approval_modal(app, &approvals);
            let pending = approvals.iter().filter(|a| a.status == "pending").count();
            if self.last_pending_approvals != Some(pending) {
                self.last_pending_approvals = Some(pending);
                if pending > 0 {
                    let top_pending = approvals.iter().find(|a| a.status == "pending");
                    let msg =
                        app.scrub_text(&format_pending_approval_summary(pending, top_pending));
                    app.push_chat_line(&msg);
                }
            }
        }
        if let Ok(bytes) = client.call_raw(CMD_INDEX_STATUS, Vec::new())
            && let Ok(mut idx) = serde_json::from_slice::<IndexStatusResp>(&bytes)
        {
            idx.status_line = app.scrub_text(&idx.status_line);
            app.worker_diag.index_status = Some(idx);
        }
        if let Ok(bytes) = client.call_raw(CMD_VERIFY_STATUS, Vec::new())
            && let Ok(mut vst) = serde_json::from_slice::<VerifyStatusResp>(&bytes)
        {
            vst.worker_version = vst.worker_version.map(|v| app.scrub_text(&v));
            app.worker_diag.verify_status = Some(vst);
        }
        let mut polled_egress: Option<srx_proto::EgressTier> = None;
        if let Ok(bytes) = client.call_raw(CMD_PING, Vec::new())
            && let Ok(ping) = serde_json::from_slice::<PingEgressWire>(&bytes)
        {
            polled_egress = ping.egress_tier;
        }
        if let Ok(bytes) = client.call_raw(CMD_RELAY_STATUS, Vec::new())
            && let Ok(mut rst) = serde_json::from_slice::<RelayStatusResp>(&bytes)
        {
            if polled_egress.is_none() {
                polled_egress = Some(rst.egress_tier);
            }
            rst.worker_version = rst.worker_version.map(|v| app.scrub_text(&v));
            app.worker_diag.relay_status = Some(rst);
        }
        if let Some(tier) = polled_egress {
            app.set_airgap_posture(tier, srx_proto::HostRadioAdvisory::Partial);
        }
        if let Ok(bytes) = client.call_raw(rpc_kind::CMD_PROXIMITY_STATUS, Vec::new())
            && let Ok(wire) = serde_json::from_slice::<ProximityStatusWire>(&bytes)
        {
            app.set_proximity_view(proximity_wire_to_view(&wire));
        }
        if let Ok(bytes) = client.call_raw(rpc_kind::CMD_MESH_STATUS, Vec::new())
            && let Ok(status) = serde_json::from_slice::<MeshStatusWire>(&bytes)
        {
            let peers = client
                .call_raw(rpc_kind::CMD_MESH_LIST_PEERS, Vec::new())
                .ok()
                .and_then(|b| serde_json::from_slice::<MeshPeersWire>(&b).ok())
                .map_or_else(Vec::new, |p| p.peers);
            app.set_mesh_banner(mesh_wire_to_banner(&status, &peers, polled_egress));
        } else if polled_egress == Some(srx_proto::EgressTier::AirgapLocal) {
            app.set_mesh_banner(srx_kit::MeshBannerState::for_airgap_override());
        }
        if let Ok(bytes) = client.call_raw(CMD_ID_STATUS, Vec::new())
            && let Ok(status) = serde_json::from_slice::<srx_proto::IdStatusResp>(&bytes)
        {
            let detail = if status.active {
                let devices = client
                    .call_raw(CMD_ID_DEVICE_LIST, Vec::new())
                    .ok()
                    .and_then(|b| serde_json::from_slice::<srx_proto::IdDeviceListResp>(&b).ok());
                let fed = client
                    .call_raw(CMD_ID_FEDERATION_LIST, Vec::new())
                    .ok()
                    .and_then(|b| {
                        serde_json::from_slice::<srx_proto::IdFederationListResp>(&b).ok()
                    });
                let prof = client
                    .call_raw(CMD_ID_PROFILE_LIST, Vec::new())
                    .ok()
                    .and_then(|b| serde_json::from_slice::<srx_proto::IdProfileListResp>(&b).ok());
                srx_kit::IdentityDetailView::from_responses(
                    &status,
                    polled_egress,
                    devices.as_ref(),
                    fed.as_ref(),
                    prof.as_ref(),
                )
            } else {
                srx_kit::IdentityDetailView::from_responses(
                    &status,
                    polled_egress,
                    None,
                    None,
                    None,
                )
            };
            app.set_identity_detail(detail);
        }
        if let Ok(bytes) = client.call_raw(CMD_MCP_STATUS, Vec::new())
            && let Ok(mut mcp) = serde_json::from_slice::<McpStatusResp>(&bytes)
        {
            scrub_mcp_status(&mut mcp, app);
            app.worker_diag.mcp_status = Some(mcp);
        }
        if let Ok(bytes) = client.call_raw(CMD_PROTOCOL_SURFACE_GET, Vec::new())
            && let Ok(snap) = serde_json::from_slice::<ProtocolSurfaceSnapshotResp>(&bytes)
        {
            app.apply_protocol_surface_snapshot(snap.state);
        }
        if let Ok(body) = serde_json::to_vec(&McpGrantsListReq::default())
            && let Ok(bytes) = client.call_raw(CMD_MCP_GRANTS_LIST, body)
            && let Ok(mut list) = serde_json::from_slice::<McpGrantsListResp>(&bytes)
        {
            for g in &mut list.grants {
                scrub_mcp_grant(g, app);
            }
            list.grants.truncate(MAX_TUI_MCP_GRANTS);
            app.worker_diag.mcp_grants = list.grants;
        }
        if let Ok(bytes) = client.call_raw(srx_proto::CMD_THREAD_LIST, Vec::new())
            && let Ok(threads) = serde_json::from_slice::<Vec<srx_proto::ThreadRecord>>(&bytes)
        {
            apply_synced_threads(app, threads);
        }
        if let Ok(bytes) = client.call_raw(srx_proto::CMD_PAIR_LIST, Vec::new())
            && let Ok(devices) =
                serde_json::from_slice::<Vec<srx_proto::PairedDeviceRecord>>(&bytes)
        {
            app.pending_device_approvals =
                devices.iter().filter(|d| !d.revoked && !d.approved).count();
        }
        if let Ok(bytes) = client.call_raw(srx_proto::CMD_SETTINGS_GET, Vec::new())
            && let Ok(s) = serde_json::from_slice::<srx_proto::AntigravitySettingsDto>(&bytes)
        {
            apply_synced_settings(app, s);
        }
        if let Ok(bytes) = client.call_raw(srx_proto::rpc_kind::CMD_QUOTA_SUMMARY, Vec::new())
            && let Ok(q) = serde_json::from_slice::<srx_proto::QuotaSummaryResp>(&bytes)
        {
            let cached_pool = self.quota_pool_cache.lock().ok().and_then(|g| {
                g.as_ref()
                    .filter(|(rev, _)| *rev == q.quota_revision)
                    .map(|(_, p)| p.clone())
            });
            let pool = if cached_pool.is_some() {
                cached_pool
            } else if let Ok(pbytes) =
                client.call_raw(srx_proto::rpc_kind::CMD_POOL_STATUS, Vec::new())
                && let Ok(p) = serde_json::from_slice::<srx_proto::PoolStatusResp>(&pbytes)
            {
                if let Ok(mut g) = self.quota_pool_cache.lock() {
                    *g = Some((q.quota_revision, p.clone()));
                }
                Some(p)
            } else {
                None
            };
            app.observe_quota_pool(q, pool);
        }
        self.restore_client(client);
        true
    }

    #[cfg(not(unix))]
    pub fn sync_into(&mut self, _app: &mut TuiApp) -> bool {
        false
    }

    /// Sends `rpc_kind::PLAN_PROPOSE` (`0x0133`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn propose_plan(&self, req: &PlanProposeRequest) -> Result<PlanProposeResponse, String> {
        self.call_json(rpc_kind::PLAN_PROPOSE, req)
    }

    #[cfg(not(unix))]
    pub fn propose_plan(&self, _req: &PlanProposeRequest) -> Result<PlanProposeResponse, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `rpc_kind::PLAN_PROPOSE_APPLY` (`0x0137`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn apply_plan_proposal(
        &self,
        req: &PlanProposalApplyRequest,
    ) -> Result<PlanProposalApplyResponse, String> {
        self.call_json(rpc_kind::PLAN_PROPOSE_APPLY, req)
    }

    #[cfg(not(unix))]
    pub fn apply_plan_proposal(
        &self,
        _req: &PlanProposalApplyRequest,
    ) -> Result<PlanProposalApplyResponse, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends offline `/map` query (`rpc_kind::INDEX_RANGE_START`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn query_map(&self, req: &MapRpcRequest) -> Result<MapRpcResponse, String> {
        self.call_json(rpc_kind::INDEX_RANGE_START, req)
    }

    #[cfg(not(unix))]
    pub fn query_map(&self, _req: &MapRpcRequest) -> Result<MapRpcResponse, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `rpc_kind::SWARM_WORK_DISPATCH` (`0x0138`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn dispatch_work(&self, req: &WorkDispatchRequest) -> Result<WorkDispatchResponse, String> {
        self.call_json(rpc_kind::SWARM_WORK_DISPATCH, req)
    }

    #[cfg(not(unix))]
    pub fn dispatch_work(
        &self,
        _req: &WorkDispatchRequest,
    ) -> Result<WorkDispatchResponse, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `rpc_kind::SWARM_LOOP_START` (`0x0139`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn start_loop(&self, req: &LoopStartRequest) -> Result<LoopStartResponse, String> {
        self.call_json(rpc_kind::SWARM_LOOP_START, req)
    }

    #[cfg(not(unix))]
    pub fn start_loop(&self, _req: &LoopStartRequest) -> Result<LoopStartResponse, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_RUN_CREATE` (`0x0030`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn create_run(&self, req: &RunCreateReq) -> Result<RunRecord, String> {
        self.call_json(CMD_RUN_CREATE, req)
    }

    #[cfg(not(unix))]
    pub fn create_run(&self, _req: &RunCreateReq) -> Result<RunRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_RUN_UPDATE` (`0x003C`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn update_run(&self, req: &RunUpdateReq) -> Result<RunRecord, String> {
        self.call_json(CMD_RUN_UPDATE, req)
    }

    #[cfg(not(unix))]
    pub fn update_run(&self, _req: &RunUpdateReq) -> Result<RunRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_WORKTREE_UPDATE_CARD` (`0x0023`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn update_worktree_card(
        &self,
        req: &WorktreeCardUpdateReq,
    ) -> Result<WorktreeRecord, String> {
        self.call_json(CMD_WORKTREE_UPDATE_CARD, req)
    }

    #[cfg(not(unix))]
    pub fn update_worktree_card(
        &self,
        _req: &WorktreeCardUpdateReq,
    ) -> Result<WorktreeRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_WORKTREE_CREATE` (`0x0020`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn create_worktree(&self, req: &WorktreeCreateReq) -> Result<WorktreeRecord, String> {
        self.call_json(CMD_WORKTREE_CREATE, req)
    }

    #[cfg(not(unix))]
    pub fn create_worktree(&self, _req: &WorktreeCreateReq) -> Result<WorktreeRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_WORKTREE_REMOVE` (`0x0024`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn remove_worktree(&self, req: &WorktreeRemoveReq) -> Result<(), String> {
        self.call_raw_ack(CMD_WORKTREE_REMOVE, req)
    }

    #[cfg(not(unix))]
    pub fn remove_worktree(&self, _req: &WorktreeRemoveReq) -> Result<(), String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_SESSION_SPAWN` (`0x0040`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn spawn_session(&self, req: &SessionSpawnReq) -> Result<LiveSessionInfo, String> {
        self.call_json(CMD_SESSION_SPAWN, req)
    }

    #[cfg(not(unix))]
    pub fn spawn_session(&self, _req: &SessionSpawnReq) -> Result<LiveSessionInfo, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_SESSION_READ` (`0x0043`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn read_session(&self, req: &SessionReadReq) -> Result<SessionReadResp, String> {
        self.call_json(CMD_SESSION_READ, req)
    }

    #[cfg(not(unix))]
    pub fn read_session(&self, _req: &SessionReadReq) -> Result<SessionReadResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Reads PTY output via `CMD_SESSION_READ_V2` (`0x0046`) when `PTY_CURSOR_V1` is negotiated,
    /// falling back to projected `CMD_SESSION_READ` (`0x0043`) for legacy daemons.
    #[cfg(unix)]
    pub fn read_session_v2(
        &self,
        session_id: &str,
        tracker: &mut srx_kit::TerminalCursorTracker,
        max_bytes: Option<u32>,
    ) -> Result<(srx_proto::SessionReadV2Resp, srx_kit::CursorUpdate), String> {
        let after_seq = tracker.after_seq();
        let expected_generation = tracker.expected_generation();
        let resp: srx_proto::SessionReadV2Resp = self.with_client(|client| {
            let negotiated =
                client.negotiated_caps() & srx_proto::CapFlags::PTY_CURSOR_V1.bits() != 0;
            if negotiated {
                let req = srx_proto::SessionReadV2Req {
                    session_id: session_id.to_owned(),
                    after_seq,
                    expected_generation,
                    max_bytes,
                };
                let body = serde_json::to_vec(&req)
                    .map_err(|e| format!("encode SessionReadV2Req: {e}"))?;
                let raw = client
                    .call_raw(srx_proto::CMD_SESSION_READ_V2, body)
                    .map_err(|e| format!("CMD_SESSION_READ_V2 failed: {e}"))?;
                serde_json::from_slice(&raw).map_err(|e| format!("decode SessionReadV2Resp: {e}"))
            } else {
                let req = SessionReadReq {
                    session_id: session_id.to_owned(),
                    after_seq,
                    max_bytes: max_bytes.map(|n| n as usize),
                };
                let body =
                    serde_json::to_vec(&req).map_err(|e| format!("encode SessionReadReq: {e}"))?;
                let raw = client
                    .call_raw(CMD_SESSION_READ, body)
                    .map_err(|e| format!("CMD_SESSION_READ failed: {e}"))?;
                let v1: SessionReadResp = serde_json::from_slice(&raw)
                    .map_err(|e| format!("decode SessionReadResp: {e}"))?;
                Ok(srx_proto::SessionReadV2Resp {
                    session_id: v1.session_id,
                    generation: 0,
                    next_seq: v1.next_seq,
                    oldest_available_seq: 0,
                    truncated: false,
                    data_utf8: v1.data_utf8,
                    alive: v1.alive,
                    exit_code: v1.exit_code,
                })
            }
        })?;
        let update = tracker.apply(&resp);
        Ok((resp, update))
    }

    #[cfg(not(unix))]
    pub fn read_session_v2(
        &self,
        _session_id: &str,
        _tracker: &mut srx_kit::TerminalCursorTracker,
        _max_bytes: Option<u32>,
    ) -> Result<(srx_proto::SessionReadV2Resp, srx_kit::CursorUpdate), String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_SESSION_WRITE` (`0x0042`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn write_session(&self, req: &SessionWriteReq) -> Result<(), String> {
        self.call_raw_ack(CMD_SESSION_WRITE, req)
    }

    #[cfg(not(unix))]
    pub fn write_session(&self, _req: &SessionWriteReq) -> Result<(), String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_SESSION_KILL` (`0x0045`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn kill_session(&self, req: &SessionKillReq) -> Result<(), String> {
        self.call_raw_ack(CMD_SESSION_KILL, req)
    }

    #[cfg(not(unix))]
    pub fn kill_session(&self, _req: &SessionKillReq) -> Result<(), String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_APPROVAL_LIST` (`0x0050`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_approvals(&self) -> Result<Vec<PendingApprovalRecord>, String> {
        self.with_client(|client| {
            let raw = client
                .call_raw(CMD_APPROVAL_LIST, Vec::new())
                .map_err(|e| format!("approval list failed: {e}"))?;
            serde_json::from_slice(&raw).map_err(|e| format!("decode approval list: {e}"))
        })
    }

    #[cfg(not(unix))]
    pub fn list_approvals(&self) -> Result<Vec<PendingApprovalRecord>, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_APPROVAL_DECIDE` (`0x0051`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn decide_approval(
        &self,
        req: &ApprovalDecideReq,
    ) -> Result<PendingApprovalRecord, String> {
        self.call_json(CMD_APPROVAL_DECIDE, req)
    }

    #[cfg(not(unix))]
    pub fn decide_approval(
        &self,
        _req: &ApprovalDecideReq,
    ) -> Result<PendingApprovalRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_GATE_LIST` (`0x003B`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_gates(&self, run_id: &str) -> Result<Vec<GateRecord>, String> {
        self.call_json(
            CMD_GATE_LIST,
            &GateListReq {
                run_id: run_id.to_owned(),
            },
        )
    }

    #[cfg(not(unix))]
    pub fn list_gates(&self, _run_id: &str) -> Result<Vec<GateRecord>, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_GATE_RESOLVE` (`0x003A`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn resolve_gate(&self, req: &GateResolveReq) -> Result<GateResolveResp, String> {
        self.call_json(CMD_GATE_RESOLVE, req)
    }

    #[cfg(not(unix))]
    pub fn resolve_gate(&self, _req: &GateResolveReq) -> Result<GateResolveResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_RUN_LIST` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_runs(&self) -> Result<Vec<RunRecord>, String> {
        self.call_json_empty(CMD_RUN_LIST)
    }

    #[cfg(not(unix))]
    pub fn list_runs(&self) -> Result<Vec<RunRecord>, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_WORKTREE_LIST` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_worktrees(&self) -> Result<Vec<WorktreeRecord>, String> {
        self.call_json_empty(CMD_WORKTREE_LIST)
    }

    #[cfg(not(unix))]
    pub fn list_worktrees(&self) -> Result<Vec<WorktreeRecord>, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_TASK_LIST` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_tasks(&self, run_id: &str) -> Result<Vec<TaskRecord>, String> {
        self.call_json(
            CMD_TASK_LIST,
            &TaskListReq {
                run_id: run_id.to_owned(),
            },
        )
    }

    #[cfg(not(unix))]
    pub fn list_tasks(&self, _run_id: &str) -> Result<Vec<TaskRecord>, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_TASK_CREATE` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn create_task(&self, req: &TaskCreateReq) -> Result<TaskRecord, String> {
        self.call_json(CMD_TASK_CREATE, req)
    }

    #[cfg(not(unix))]
    pub fn create_task(&self, _req: &TaskCreateReq) -> Result<TaskRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_TASK_UPDATE` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn update_task(&self, req: &TaskUpdateReq) -> Result<TaskRecord, String> {
        self.call_json(CMD_TASK_UPDATE, req)
    }

    #[cfg(not(unix))]
    pub fn update_task(&self, _req: &TaskUpdateReq) -> Result<TaskRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_GATE_CREATE` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn create_gate(&self, req: &GateCreateReq) -> Result<GateRecord, String> {
        self.call_json(CMD_GATE_CREATE, req)
    }

    #[cfg(not(unix))]
    pub fn create_gate(&self, _req: &GateCreateReq) -> Result<GateRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_WORKER_START` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn start_worker(&self, req: &WorkerStartReq) -> Result<DispatchRecord, String> {
        self.call_json(CMD_WORKER_START, req)
    }

    #[cfg(not(unix))]
    pub fn start_worker(&self, _req: &WorkerStartReq) -> Result<DispatchRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_WORKER_DONE` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn finish_worker(&self, req: &WorkerDoneReq) -> Result<DispatchRecord, String> {
        self.call_json(CMD_WORKER_DONE, req)
    }

    #[cfg(not(unix))]
    pub fn finish_worker(&self, _req: &WorkerDoneReq) -> Result<DispatchRecord, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_WORKER_LIST` (`0x003D`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_workers(&self, run_id: &str) -> Result<Vec<DispatchRecord>, String> {
        self.call_json(
            CMD_WORKER_LIST,
            &WorkerListReq {
                run_id: run_id.to_owned(),
            },
        )
    }

    #[cfg(not(unix))]
    pub fn list_workers(&self, _run_id: &str) -> Result<Vec<DispatchRecord>, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_MAILBOX_SEND` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn send_mailbox(&self, req: &MailboxSendReq) -> Result<MailboxMessage, String> {
        self.call_json(CMD_MAILBOX_SEND, req)
    }

    #[cfg(not(unix))]
    pub fn send_mailbox(&self, _req: &MailboxSendReq) -> Result<MailboxMessage, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_MAILBOX_CHECK` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn check_mailbox(&self, req: &MailboxCheckReq) -> Result<Vec<MailboxMessage>, String> {
        self.call_json(CMD_MAILBOX_CHECK, req)
    }

    #[cfg(not(unix))]
    pub fn check_mailbox(&self, _req: &MailboxCheckReq) -> Result<Vec<MailboxMessage>, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `rpc_kind::PLAN_LIST` (`0x0130`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_plan_items(&self) -> Result<PlanListResponse, String> {
        self.call_json_empty(rpc_kind::PLAN_LIST)
    }

    #[cfg(not(unix))]
    pub fn list_plan_items(&self) -> Result<PlanListResponse, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `rpc_kind::PLAN_MUTATE` (`0x0132`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn mutate_plan(&self, op: &PlanMutationOp) -> Result<PlanMutationResponse, String> {
        self.call_json(rpc_kind::PLAN_MUTATE, op)
    }

    #[cfg(not(unix))]
    pub fn mutate_plan(&self, _op: &PlanMutationOp) -> Result<PlanMutationResponse, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Fetches the live Mermaid `plan/` graph via `CMD_PLAN_GRAPH` (`0x0014`).
    #[cfg(unix)]
    pub fn plan_graph(&self) -> Result<String, String> {
        self.with_client(|client| {
            let raw = client
                .call_raw(CMD_PLAN_GRAPH, Vec::new())
                .map_err(|e| e.to_string())?;
            String::from_utf8(raw).map_err(|e| format!("invalid plan graph UTF-8: {e}"))
        })
    }

    #[cfg(unix)]
    fn call_json_empty<Resp: serde::de::DeserializeOwned>(
        &self,
        kind: u16,
    ) -> Result<Resp, String> {
        self.with_client(|client| {
            let raw = client
                .call_raw(kind, Vec::new())
                .map_err(|e| e.to_string())?;
            serde_json::from_slice(&raw).map_err(|e| format!("invalid srxd response JSON: {e}"))
        })
    }

    #[cfg(unix)]
    pub fn usage_summary(&self) -> Result<srx_proto::UsageSummaryResp, String> {
        self.call_json_empty(srx_proto::CMD_USAGE_SUMMARY)
    }

    #[cfg(not(unix))]
    pub fn usage_summary(&self) -> Result<srx_proto::UsageSummaryResp, String> {
        Err("UDS daemon bridge is only available on Unix".to_owned())
    }

    #[cfg(unix)]
    pub fn quota_summary(&self) -> Result<srx_proto::QuotaSummaryResp, String> {
        self.call_json_empty(srx_proto::rpc_kind::CMD_QUOTA_SUMMARY)
    }

    #[cfg(unix)]
    pub fn pool_status(&self) -> Result<srx_proto::PoolStatusResp, String> {
        self.call_json_empty(srx_proto::rpc_kind::CMD_POOL_STATUS)
    }

    #[cfg(unix)]
    pub fn quota_and_pool(
        &self,
    ) -> Result<(srx_proto::QuotaSummaryResp, srx_proto::PoolStatusResp), String> {
        let quota = self.quota_summary()?;
        if let Ok(guard) = self.quota_pool_cache.lock()
            && let Some((rev, ref cached)) = *guard
            && rev == quota.quota_revision
        {
            return Ok((quota, cached.clone()));
        }
        let pool = self.pool_status()?;
        if let Ok(mut guard) = self.quota_pool_cache.lock() {
            *guard = Some((quota.quota_revision, pool.clone()));
        }
        Ok((quota, pool))
    }

    #[cfg(unix)]
    pub fn pool_action(
        &self,
        req: &srx_proto::PoolActionReq,
    ) -> Result<srx_proto::PoolActionResp, String> {
        let res = self.call_json(srx_proto::rpc_kind::CMD_POOL_ACTION, req);
        if let Ok(mut guard) = self.quota_pool_cache.lock() {
            *guard = None;
        }
        res
    }

    /// Subscribes to `CMD_EVENTS_SUBSCRIBE` (`0x00CE`, topic `quota.updated`) and drains push frames.
    #[cfg(unix)]
    pub fn subscribe_quota_events(
        &self,
        last_seq: u64,
        timeout: std::time::Duration,
    ) -> Result<Vec<srx_proto::DaemonEventFrame>, String> {
        const MAX_QUOTA_EVENT_DRAIN: usize = 16;
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd at {}: {e}", sock.display()))?;
        let body = serde_json::to_vec(&srx_proto::EventsSubscribeReq {
            last_seq,
            topics: vec![
                "quota.updated".to_owned(),
                srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
            ],
        })
        .map_err(|e| e.to_string())?;
        let _ack = client
            .call_raw(srx_proto::CMD_EVENTS_SUBSCRIBE, body)
            .map_err(|e| e.to_string())?;
        client
            .set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        let mut events = Vec::new();
        while events.len() < MAX_QUOTA_EVENT_DRAIN {
            match client.try_recv_push() {
                Ok(Some((_hdr, env))) if env.kind == srx_proto::CMD_EVENTS_SUBSCRIBE => {
                    let ev: srx_proto::DaemonEventFrame =
                        serde_json::from_slice(&env.body_bytes)
                            .map_err(|e| format!("invalid quota event JSON: {e}"))?;
                    events.push(ev);
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) if !events.is_empty() => break,
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(events)
    }

    #[cfg(unix)]
    pub fn blob_status(
        &self,
        name: Option<String>,
        egress: srx_proto::EgressTier,
    ) -> Result<srx_kit::BlobSurfaceView, String> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Ok(srx_kit::BlobSurfaceView::for_airgap_override());
        }
        let resp: srx_proto::BlobStatusResponse = self.call_json(
            srx_proto::rpc_kind::CMD_BLOB_STATUS,
            &srx_proto::BlobStatusRequest { name },
        )?;
        Ok(srx_kit::BlobSurfaceView::from_status(egress, &resp))
    }

    #[cfg(unix)]
    pub fn blob_stop(&self, id: String) -> Result<serde_json::Value, String> {
        self.call_json(
            srx_proto::rpc_kind::CMD_BLOB_STOP,
            &srx_proto::BlobStopRequest { id },
        )
    }

    #[cfg(unix)]
    pub fn blob_explain(&self, target: String) -> Result<srx_kit::BlobExplainView, String> {
        let resp: srx_proto::BlobExplainResponse = self.call_json(
            srx_proto::rpc_kind::CMD_BLOB_EXPLAIN,
            &srx_proto::BlobExplainRequest { target },
        )?;
        Ok(srx_kit::BlobExplainView::from_response(&resp))
    }

    #[cfg(unix)]
    pub fn schedule_list(&self) -> Result<Vec<srx_proto::ScheduleRecord>, String> {
        self.call_json_empty(srx_proto::CMD_SCHEDULE_LIST)
    }

    #[cfg(unix)]
    pub fn schedule_create(
        &self,
        req: &srx_proto::ScheduleCreateReq,
    ) -> Result<srx_proto::ScheduleRecord, String> {
        self.call_json(srx_proto::CMD_SCHEDULE_CREATE, req)
    }

    #[cfg(unix)]
    pub fn schedule_toggle(
        &self,
        req: &srx_proto::ScheduleToggleReq,
    ) -> Result<srx_proto::ScheduleRecord, String> {
        self.call_json(srx_proto::CMD_SCHEDULE_TOGGLE, req)
    }

    #[cfg(unix)]
    pub fn schedule_run_now(
        &self,
        req: &srx_proto::ScheduleIdReq,
    ) -> Result<srx_proto::ScheduleRecord, String> {
        self.call_json(srx_proto::CMD_SCHEDULE_RUN_NOW, req)
    }

    #[cfg(unix)]
    pub fn schedule_delete(
        &self,
        req: &srx_proto::ScheduleIdReq,
    ) -> Result<serde_json::Value, String> {
        self.call_json(srx_proto::CMD_SCHEDULE_DELETE, req)
    }

    #[cfg(unix)]
    pub fn customization_list(&self) -> Result<srx_proto::CustomizationListResp, String> {
        self.call_json_empty(srx_proto::CMD_CUSTOMIZATION_LIST)
    }

    #[cfg(unix)]
    pub fn session_fork(
        &self,
        req: &srx_proto::SessionForkReq,
    ) -> Result<srx_proto::SessionForkResp, String> {
        self.call_json(srx_proto::CMD_SESSION_FORK, req)
    }

    #[cfg(unix)]
    pub fn browser_open(
        &self,
        req: &srx_proto::BrowserOpenReq,
    ) -> Result<serde_json::Value, String> {
        self.call_json(srx_proto::CMD_BROWSER_OPEN, req)
    }

    #[cfg(unix)]
    pub fn browser_navigate(
        &self,
        req: &srx_proto::BrowserNavigateReq,
    ) -> Result<serde_json::Value, String> {
        self.call_json(srx_proto::CMD_BROWSER_NAVIGATE, req)
    }

    #[cfg(unix)]
    pub fn browser_act(&self, req: &srx_proto::BrowserActReq) -> Result<serde_json::Value, String> {
        self.call_json(srx_proto::CMD_BROWSER_ACT, req)
    }

    #[cfg(unix)]
    pub fn browser_logs(
        &self,
        req: &srx_proto::BrowserLogsReq,
    ) -> Result<srx_proto::BrowserLogsPayload, String> {
        self.call_json(srx_proto::CMD_BROWSER_LOGS, req)
    }

    #[cfg(unix)]
    pub fn browser_snapshot(
        &self,
        req: &srx_proto::BrowserSnapshotReq,
    ) -> Result<srx_proto::BrowserSnapshotPayload, String> {
        self.call_json(srx_proto::CMD_BROWSER_SNAPSHOT, req)
    }

    #[cfg(unix)]
    pub fn browser_add_to_chat(
        &self,
        req: &srx_proto::BrowserAddToChatReq,
    ) -> Result<srx_proto::BrowserSelectionPayload, String> {
        self.call_json(srx_proto::CMD_BROWSER_ADD_TO_CHAT, req)
    }

    // -----------------------------------------------------------------------
    // Multi-principal Team Spaces RPCs (ADR-0036, 0x0DC0..=0x0DC7)
    // -----------------------------------------------------------------------

    #[cfg(unix)]
    pub fn space_create(
        &self,
        req: &srx_proto::SpaceCreateReq,
    ) -> Result<srx_proto::SpaceSummaryDto, String> {
        self.call_json(srx_proto::CMD_SPACE_CREATE, req)
    }

    #[cfg(unix)]
    pub fn space_list(
        &self,
        req: &srx_proto::SpaceListReq,
    ) -> Result<srx_proto::SpaceListResp, String> {
        self.call_json(srx_proto::CMD_SPACE_LIST, req)
    }

    #[cfg(unix)]
    pub fn space_dag_append(
        &self,
        req: &srx_proto::SpaceDagAppendReq,
    ) -> Result<srx_proto::SpaceDagAppendResp, String> {
        self.call_json(srx_proto::CMD_SPACE_DAG_APPEND, req)
    }

    #[cfg(unix)]
    pub fn space_dag_sync(
        &self,
        req: &srx_proto::SpaceDagSyncReq,
    ) -> Result<srx_proto::SpaceDagSyncResp, String> {
        self.call_json(srx_proto::CMD_SPACE_DAG_SYNC, req)
    }

    #[cfg(unix)]
    pub fn space_rotate_epoch(
        &self,
        req: &srx_proto::SpaceRotateEpochReq,
    ) -> Result<srx_proto::SpaceDagAppendResp, String> {
        self.call_json(srx_proto::CMD_SPACE_ROTATE_EPOCH, req)
    }

    #[cfg(unix)]
    pub fn space_role_grant(
        &self,
        req: &srx_proto::SpaceRoleGrantReq,
    ) -> Result<srx_proto::SpaceDagAppendResp, String> {
        self.call_json(srx_proto::CMD_SPACE_ROLE_GRANT, req)
    }

    #[cfg(unix)]
    pub fn space_member_remove(
        &self,
        req: &srx_proto::SpaceMemberRemoveReq,
    ) -> Result<srx_proto::SpaceDagAppendResp, String> {
        self.call_json(srx_proto::CMD_SPACE_MEMBER_REMOVE, req)
    }

    #[cfg(unix)]
    pub fn space_approval_edit_confirm(
        &self,
        req: &srx_proto::SpaceApprovalEditConfirmReq,
    ) -> Result<srx_proto::SpaceApprovalEditConfirmResp, String> {
        self.call_json(srx_proto::CMD_SPACE_APPROVAL_EDIT_CONFIRM, req)
    }

    // -----------------------------------------------------------------------
    // Split-tier Browser Takeover Viewport RPCs (ADR-0037, 0x0DA0..=0x0DA5)
    // -----------------------------------------------------------------------

    #[cfg(unix)]
    pub fn viewport_open(
        &self,
        req: &srx_proto::ViewportSessionOpenReq,
    ) -> Result<srx_proto::ViewportSessionDto, String> {
        self.call_json(srx_proto::CMD_VIEWPORT_SESSION_OPEN, req)
    }

    #[cfg(unix)]
    pub fn viewport_frame_pull(
        &self,
        req: &srx_proto::ViewportFramePullReq,
    ) -> Result<srx_proto::ViewportFramePullResp, String> {
        self.call_json(srx_proto::CMD_VIEWPORT_FRAME_PULL, req)
    }

    #[cfg(unix)]
    pub fn viewport_input_send(
        &self,
        req: &srx_proto::ViewportInputSendReq,
    ) -> Result<srx_proto::ViewportInputSendResp, String> {
        self.call_json(srx_proto::CMD_VIEWPORT_INPUT_SEND, req)
    }

    #[cfg(unix)]
    pub fn viewport_takeover_request(
        &self,
        req: &srx_proto::ViewportTakeoverReq,
    ) -> Result<srx_proto::ViewportSessionDto, String> {
        self.call_json(srx_proto::CMD_VIEWPORT_TAKEOVER_REQUEST, req)
    }

    #[cfg(unix)]
    pub fn viewport_takeover_resume(
        &self,
        req: &srx_proto::ViewportTakeoverResumeReq,
    ) -> Result<srx_proto::ViewportSessionDto, String> {
        self.call_json(srx_proto::CMD_VIEWPORT_TAKEOVER_RESUME, req)
    }

    #[cfg(unix)]
    pub fn viewport_close(
        &self,
        req: &srx_proto::ViewportSessionCloseReq,
    ) -> Result<srx_proto::ViewportSessionCloseResp, String> {
        self.call_json(srx_proto::CMD_VIEWPORT_SESSION_CLOSE, req)
    }

    #[cfg(unix)]
    pub fn subagent_list(&self) -> Result<Vec<srx_proto::SubagentDto>, String> {
        self.call_json_empty(srx_proto::CMD_SUBAGENT_LIST)
    }

    #[cfg(unix)]
    pub fn subagent_spawn(
        &self,
        req: &srx_proto::SubagentSpawnReq,
    ) -> Result<srx_proto::SubagentDto, String> {
        self.call_json(srx_proto::CMD_SUBAGENT_SPAWN, req)
    }

    #[cfg(unix)]
    pub fn subagent_message(
        &self,
        req: &srx_proto::SubagentMessageReq,
    ) -> Result<srx_proto::SubagentMessageResp, String> {
        self.call_json(srx_proto::CMD_SUBAGENT_MESSAGE, req)
    }

    #[cfg(unix)]
    pub fn subagent_kill(
        &self,
        req: &srx_proto::SubagentKillReq,
    ) -> Result<srx_proto::SubagentKillResp, String> {
        self.call_json(srx_proto::CMD_SUBAGENT_KILL, req)
    }

    #[cfg(unix)]
    pub fn learn_draft(
        &self,
        req: &srx_proto::LearnDraftReq,
    ) -> Result<srx_proto::LearnDraftResp, String> {
        self.call_json(srx_proto::CMD_LEARN_DRAFT, req)
    }

    #[cfg(unix)]
    pub fn learn_apply(
        &self,
        req: &srx_proto::LearnApplyReq,
    ) -> Result<srx_proto::LearnApplyResp, String> {
        self.call_json(srx_proto::CMD_LEARN_APPLY, req)
    }

    #[cfg(unix)]
    pub fn thread_list(&self) -> Result<Vec<srx_proto::ThreadRecord>, String> {
        self.call_json_empty(srx_proto::CMD_THREAD_LIST)
    }

    #[cfg(unix)]
    pub fn thread_create(
        &self,
        req: &srx_proto::ThreadCreateReq,
    ) -> Result<srx_proto::ThreadRecord, String> {
        self.call_json(srx_proto::CMD_THREAD_CREATE, req)
    }

    #[cfg(unix)]
    pub fn thread_switch_model(
        &self,
        req: &srx_proto::ThreadSwitchModelReq,
    ) -> Result<srx_proto::ThreadRecord, String> {
        self.call_json(srx_proto::CMD_THREAD_SWITCH_MODEL, req)
    }

    #[cfg(unix)]
    pub fn thread_queue_push(
        &self,
        req: &srx_proto::ThreadQueuePushReq,
    ) -> Result<srx_proto::ThreadQueueItem, String> {
        self.call_json(srx_proto::CMD_THREAD_QUEUE_PUSH, req)
    }

    #[cfg(unix)]
    pub fn thread_handoff(
        &self,
        req: &srx_proto::ThreadHandoffReq,
    ) -> Result<srx_proto::ThreadHandoffResp, String> {
        self.call_json(srx_proto::CMD_THREAD_HANDOFF, req)
    }

    #[cfg(unix)]
    pub fn roam_plugin_list(&self) -> Result<srx_proto::RoamPluginListResp, String> {
        self.call_json(srx_proto::CMD_ROAM_PLUGIN_LIST, &serde_json::json!({}))
    }

    #[cfg(unix)]
    pub fn roam_plugin_toggle(
        &self,
        req: &srx_proto::RoamPluginToggleReq,
    ) -> Result<srx_proto::RoamPluginToggleResp, String> {
        self.call_json(srx_proto::CMD_ROAM_PLUGIN_TOGGLE, req)
    }

    #[cfg(unix)]
    pub fn roam_plugin_apply(&self) -> Result<srx_proto::RoamPluginApplyResp, String> {
        self.call_json(srx_proto::CMD_ROAM_PLUGIN_APPLY, &serde_json::json!({}))
    }

    #[cfg(unix)]
    pub fn frontier_call_json(
        &self,
        kind: u16,
        req: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call_json(kind, req)
    }

    #[cfg(unix)]
    pub fn roam_place_list(
        &self,
        req: &srx_proto::RoamPlaceListReq,
    ) -> Result<srx_proto::RoamPlaceListResp, String> {
        self.call_json(srx_proto::CMD_ROAM_PLACE_LIST, req)
    }

    #[cfg(unix)]
    pub fn roam_inbox_list(&self) -> Result<Vec<srx_proto::RoamInboxItemDto>, String> {
        self.call_json(srx_proto::CMD_ROAM_INBOX_LIST, &serde_json::json!({}))
    }

    #[cfg(unix)]
    pub fn roam_invite_list(&self) -> Result<srx_proto::RoamInviteListResp, String> {
        self.call_json(srx_proto::CMD_ROAM_INVITE_LIST, &serde_json::json!({}))
    }

    #[cfg(unix)]
    pub fn roam_search_messages(
        &self,
        req: &srx_proto::RoamSearchMessagesReq,
    ) -> Result<srx_proto::RoamSearchMessagesResp, String> {
        self.call_json(srx_proto::CMD_ROAM_SEARCH_MESSAGES, req)
    }

    #[cfg(unix)]
    pub fn roam_docs_read(
        &self,
        req: &srx_proto::RoamDocsReq,
    ) -> Result<srx_proto::RoamDocsResp, String> {
        self.call_json(srx_proto::CMD_ROAM_DOCS_READ, req)
    }

    #[cfg(unix)]
    pub fn roam_place_move(
        &self,
        req: &srx_proto::RoamPlaceMoveReq,
    ) -> Result<srx_proto::RoamPlaceMoveResp, String> {
        self.call_json(srx_proto::CMD_ROAM_PLACE_MOVE, req)
    }

    #[cfg(unix)]
    pub fn roam_place_archive(
        &self,
        req: &srx_proto::RoamPlaceArchiveReq,
    ) -> Result<srx_proto::RoamPlaceArchiveResp, String> {
        self.call_json(srx_proto::CMD_ROAM_PLACE_ARCHIVE, req)
    }

    #[cfg(unix)]
    pub fn roam_inbox_respond(
        &self,
        req: &srx_proto::RoamInboxRespondReq,
    ) -> Result<srx_proto::RoamInboxItemDto, String> {
        self.call_json(srx_proto::CMD_ROAM_INBOX_RESPOND, req)
    }

    #[cfg(unix)]
    pub fn roam_steps_info(
        &self,
        req: &srx_proto::RoamStepsInfoReq,
    ) -> Result<srx_proto::RoamStepsInfoResp, String> {
        self.call_json(srx_proto::CMD_ROAM_STEPS_INFO, req)
    }

    #[cfg(unix)]
    pub fn roam_onboarding_sync(
        &self,
        req: &srx_proto::RoamOnboardingDto,
    ) -> Result<srx_proto::RoamOnboardingDto, String> {
        self.call_json(srx_proto::CMD_ROAM_ONBOARDING_SYNC, req)
    }

    #[cfg(unix)]
    pub fn roam_place_upsert(
        &self,
        req: &srx_proto::RoamPlaceDto,
    ) -> Result<srx_proto::RoamPlaceDto, String> {
        self.call_json(srx_proto::CMD_ROAM_PLACE_UPSERT, req)
    }

    #[cfg(unix)]
    pub fn roam_thing_upsert(
        &self,
        req: &srx_proto::RoamThingDto,
    ) -> Result<srx_proto::RoamThingDto, String> {
        self.call_json(srx_proto::CMD_ROAM_THING_UPSERT, req)
    }

    #[cfg(unix)]
    pub fn roam_role_set(
        &self,
        req: &srx_proto::RoamRoleSetReq,
    ) -> Result<srx_proto::RoamRoleSetResp, String> {
        self.call_json(srx_proto::CMD_ROAM_ROLE_SET, req)
    }

    #[cfg(unix)]
    pub fn roam_invite_create(
        &self,
        req: &srx_proto::RoamInviteCreateReq,
    ) -> Result<srx_proto::RoamInviteDto, String> {
        self.call_json(srx_proto::CMD_ROAM_INVITE_CREATE, req)
    }

    #[cfg(unix)]
    pub fn roam_invite_revoke(
        &self,
        req: &srx_proto::RoamInviteRevokeReq,
    ) -> Result<serde_json::Value, String> {
        self.call_json(srx_proto::CMD_ROAM_INVITE_REVOKE, req)
    }

    #[cfg(unix)]
    pub fn roam_canvas_op(
        &self,
        req: &srx_proto::RoamCanvasOpReq,
    ) -> Result<Vec<srx_proto::RoamCanvasOpDto>, String> {
        self.call_json(srx_proto::CMD_ROAM_CANVAS_OP, req)
    }

    #[cfg(unix)]
    pub fn roam_handoff_reset(
        &self,
        req: &srx_proto::RoamHandoffResetReq,
    ) -> Result<srx_proto::RoamHandoffResetResp, String> {
        self.call_json(srx_proto::CMD_ROAM_HANDOFF_RESET, req)
    }

    #[cfg(unix)]
    pub fn roam_presence_sync(
        &self,
        req: &srx_proto::RoamPresenceSyncReq,
    ) -> Result<srx_proto::RoamPresenceSyncResp, String> {
        self.call_json(srx_proto::CMD_ROAM_PRESENCE_SYNC, req)
    }

    #[cfg(unix)]
    pub fn roam_read_mark(&self, req: &srx_proto::RoamReadMarkReq) -> Result<(), String> {
        self.call_json::<_, serde_json::Value>(srx_proto::CMD_ROAM_READ_MARK, req)
            .map(|_| ())
    }

    #[cfg(unix)]
    pub fn thread_archive(
        &self,
        req: &srx_proto::ThreadArchiveReq,
    ) -> Result<srx_proto::ThreadRecord, String> {
        self.call_json(srx_proto::CMD_THREAD_ARCHIVE, req)
    }

    #[cfg(unix)]
    pub fn thread_settle(
        &self,
        req: &srx_proto::ThreadSettleReq,
    ) -> Result<srx_proto::ThreadRecord, String> {
        self.call_json(srx_proto::CMD_THREAD_SETTLE, req)
    }

    #[cfg(unix)]
    pub fn thread_unsettle(
        &self,
        req: &srx_proto::ThreadUnsettleReq,
    ) -> Result<srx_proto::ThreadRecord, String> {
        self.call_json(srx_proto::CMD_THREAD_UNSETTLE, req)
    }

    #[cfg(unix)]
    pub fn thread_checkpoint_create(
        &self,
        req: &srx_proto::ThreadCheckpointCreateReq,
    ) -> Result<srx_proto::ThreadCheckpointRecord, String> {
        self.call_json(srx_proto::CMD_THREAD_CHECKPOINT_CREATE, req)
    }

    #[cfg(unix)]
    pub fn thread_checkpoint_revert(
        &self,
        req: &srx_proto::ThreadCheckpointRevertReq,
    ) -> Result<srx_proto::ThreadCheckpointRevertResp, String> {
        self.call_json(srx_proto::CMD_THREAD_CHECKPOINT_REVERT, req)
    }

    #[cfg(unix)]
    pub fn thread_checkpoint_list(
        &self,
        req: &srx_proto::ThreadCheckpointListReq,
    ) -> Result<Vec<srx_proto::ThreadCheckpointRecord>, String> {
        self.call_json(srx_proto::CMD_THREAD_CHECKPOINT_LIST, req)
    }

    #[cfg(unix)]
    pub fn thread_queue_list(
        &self,
        req: &srx_proto::ThreadQueueListReq,
    ) -> Result<Vec<srx_proto::ThreadQueueItem>, String> {
        self.call_json(srx_proto::CMD_THREAD_QUEUE_LIST, req)
    }

    #[cfg(unix)]
    pub fn worktree_commit(
        &self,
        req: &srx_proto::WorktreeCommitReq,
    ) -> Result<srx_proto::WorktreeCommitResp, String> {
        self.call_json(srx_proto::CMD_WORKTREE_COMMIT, req)
    }

    #[cfg(unix)]
    pub fn worktree_push(
        &self,
        req: &srx_proto::WorktreePushReq,
    ) -> Result<srx_proto::WorktreePushResp, String> {
        self.call_json(srx_proto::CMD_WORKTREE_PUSH, req)
    }

    #[cfg(unix)]
    pub fn worktree_pr_draft(
        &self,
        req: &srx_proto::WorktreePrDraftReq,
    ) -> Result<srx_proto::WorktreePrDraftResp, String> {
        self.call_json(srx_proto::CMD_WORKTREE_PR_DRAFT, req)
    }

    #[cfg(unix)]
    pub fn pair_approve(
        &self,
        req: &srx_proto::PairApproveReq,
    ) -> Result<srx_proto::PairedDeviceRecord, String> {
        self.call_json(srx_proto::CMD_PAIR_APPROVE, req)
    }

    #[cfg(unix)]
    pub fn settings_get(&self) -> Result<srx_proto::AntigravitySettingsDto, String> {
        self.call_json_empty(srx_proto::CMD_SETTINGS_GET)
    }

    #[cfg(unix)]
    pub fn settings_update(
        &self,
        req: &srx_proto::AntigravitySettingsUpdateReq,
    ) -> Result<srx_proto::AntigravitySettingsDto, String> {
        self.call_json(srx_proto::CMD_SETTINGS_UPDATE, req)
    }

    #[cfg(not(unix))]
    pub fn plan_graph(&self) -> Result<String, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Syncs bounded `plan/` task items and dependency edges into `app.dag_lines`.
    pub fn sync_plan_roadmap(&self, app: &mut TuiApp) -> Result<usize, String> {
        let resp = self.list_plan_items()?;
        let count = resp.items.len();
        let mut lines = Vec::new();
        for item in resp.items.iter().take(MAX_TUI_DAG_LINES) {
            let deps = if item.depends_on.is_empty() {
                String::new()
            } else {
                format!(" <- {}", item.depends_on.join(","))
            };
            lines.push(app.scrub_text(&format!(
                "[{}] {} {}{deps}",
                item.status, item.key, item.title
            )));
        }
        if !lines.is_empty() {
            app.dag_lines = lines;
        }
        Ok(count)
    }

    /// Fetches one plan task metadata and redacted Markdown body (`rpc_kind::PLAN_GET`).
    #[cfg(unix)]
    pub fn get_plan_item(&self, key: &str) -> Result<srx_proto::PlanGetResponse, String> {
        self.call_json(
            rpc_kind::PLAN_GET,
            &srx_proto::PlanGetRequest {
                key: key.to_owned(),
            },
        )
    }

    #[cfg(not(unix))]
    pub fn get_plan_item(&self, _key: &str) -> Result<srx_proto::PlanGetResponse, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Dispatches `/plan-create`, `/plan-status`, `/plan-dep`, `/plan-show`, `/plan-edit`, or `/plan-delete`.
    pub fn dispatch_plan_slash(&self, app: &mut TuiApp, line: &str) -> Result<String, String> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let ["/plan-show", key] = parts.as_slice() {
            let detail = self.get_plan_item(key)?;
            let header = app.scrub_text(&format!(
                "[srxd] plan {} [{}] ({}) {}",
                detail.item.key, detail.item.status, detail.item.priority, detail.item.title
            ));
            app.push_chat_line(&header);
            for body_line in detail.body_markdown.lines().take(24) {
                app.push_chat_line(&format!("  {body_line}"));
            }
            if detail.truncated {
                app.push_chat_line("  ... [truncated]");
            }
            return Ok(header);
        }
        let op = match parts.as_slice() {
            ["/plan-create", key, rest @ ..] if !rest.is_empty() => PlanMutationOp::CreateTask {
                key: (*key).to_owned(),
                title: rest.join(" "),
                kind: None,
                status: None,
                priority: None,
                epic: None,
                depends_on: Vec::new(),
                labels: Vec::new(),
            },
            ["/plan-status", key, status] => PlanMutationOp::SetStatus {
                key: (*key).to_owned(),
                status: (*status).to_owned(),
                expected_blake3_hex: None,
            },
            ["/plan-dep", "add", key, blocker] => PlanMutationOp::AddDep {
                key: (*key).to_owned(),
                blocker_key: (*blocker).to_owned(),
                expected_blake3_hex: None,
            },
            ["/plan-dep", "remove", key, blocker] => PlanMutationOp::RemoveDep {
                key: (*key).to_owned(),
                blocker_key: (*blocker).to_owned(),
                expected_blake3_hex: None,
            },
            ["/plan-edit", key, rest @ ..] if !rest.is_empty() => PlanMutationOp::UpdateTask {
                key: (*key).to_owned(),
                title: Some(rest.join(" ")),
                priority: None,
                body_markdown: None,
                expected_blake3_hex: None,
            },
            ["/plan-delete", key] => PlanMutationOp::DeleteTask {
                key: (*key).to_owned(),
                expected_blake3_hex: None,
            },
            _ => {
                return Err(
                    "usage: /plan-create <key> <title>, /plan-status <key> <status>, /plan-dep add|remove <key> <blocker>, /plan-show <key>, /plan-edit <key> <title>, or /plan-delete <key>".to_owned(),
                );
            }
        };
        let resp = self.mutate_plan(&op)?;
        let summary = if resp.deleted {
            format!("[srxd] plan deleted {}", resp.item.key)
        } else {
            format!(
                "[srxd] plan {} [{}] deps={}",
                resp.item.key,
                resp.item.status,
                resp.item.depends_on.join(",")
            )
        };
        let summary = app.scrub_text(&summary);
        app.push_chat_line(&summary);
        let _ = self.sync_plan_roadmap(app);
        Ok(summary)
    }

    /// Sends `CMD_WORKTREE_DIFF` (`0x0025`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn worktree_diff(&self, req: &WorktreeDiffReq) -> Result<WorktreeDiffResp, String> {
        self.call_json(CMD_WORKTREE_DIFF, req)
    }

    #[cfg(not(unix))]
    pub fn worktree_diff(&self, _req: &WorktreeDiffReq) -> Result<WorktreeDiffResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Loads bounded unified diff hunks for `worktree_id` into `app.diff_review.hunks`.
    pub fn sync_worktree_diff(
        &self,
        app: &mut TuiApp,
        worktree_id: &str,
        cached: bool,
    ) -> Result<usize, String> {
        let resp = self.worktree_diff(&WorktreeDiffReq {
            id: worktree_id.to_owned(),
            cached,
        })?;
        let mut hunks = Vec::new();
        let mut current: Vec<String> = Vec::new();
        let bounded = utf8_prefix(&resp.diff_utf8, MAX_DIFF_BYTES);
        for line in bounded.lines() {
            if line.starts_with("@@ ") {
                if !current.is_empty() && hunks.len() < MAX_DIFF_HUNKS {
                    hunks.push(current.join("\n"));
                }
                current.clear();
                current.push(app.scrub_text(line));
            } else if !current.is_empty()
                && (line.starts_with('+')
                    || line.starts_with('-')
                    || line.starts_with(' ')
                    || line.starts_with('\\'))
            {
                if current.len() < MAX_HUNK_LINES {
                    current.push(app.scrub_text(line));
                }
            } else if line.starts_with("diff --git ") {
                if !current.is_empty() && hunks.len() < MAX_DIFF_HUNKS {
                    hunks.push(current.join("\n"));
                }
                current.clear();
            }
        }
        if !current.is_empty() && hunks.len() < MAX_DIFF_HUNKS {
            hunks.push(current.join("\n"));
        }
        let count = hunks.len();
        app.diff_review.hunks = hunks;
        Ok(count)
    }

    /// Loads live diff lines for `session_id` (falling back to the first worktree diff)
    /// into `app.diff_review.hunks` with file headers preserved for risk-grouped rendering.
    pub fn sync_session_diff(
        &self,
        app: &mut TuiApp,
        session_id: Option<&str>,
    ) -> Result<usize, String> {
        let candidate = session_id
            .filter(|s| !s.is_empty())
            .or(app.active_chat_session_id.as_deref());
        if let Some(sid) = candidate
            && let Some((raw, truncated)) =
                read_cuj1_session_diff_bytes(self.state_dir(), sid, app.diff_review.scope)
        {
            return Ok(load_unified_diff_into_review(app, &raw, truncated));
        }

        let worktrees = self.list_worktrees()?;
        if let Some(wt) = worktrees.first() {
            let resp = self.worktree_diff(&WorktreeDiffReq {
                id: wt.id.clone(),
                cached: false,
            })?;
            if !resp.diff_utf8.trim().is_empty() {
                return Ok(load_unified_diff_into_review(
                    app,
                    &resp.diff_utf8,
                    resp.truncated,
                ));
            }
        }

        app.diff_review.hunks.clear();
        app.diff_truncated = false;
        Ok(0)
    }

    /// Executes a parsed swarm slash envelope against `srxd` and updates `app`.
    pub fn dispatch_swarm_into(
        &self,
        app: &mut TuiApp,
        env: &SlashDispatchEnvelope,
    ) -> Result<String, String> {
        match env.command {
            SwarmSlashCommand::Map | SwarmSlashCommand::Scout => {
                let map_depth: u8 = 4;
                let resp = self.query_map(&MapRpcRequest {
                    query: env.args.topic.clone(),
                    max_depth: map_depth,
                })?;
                let summary = format!(
                    "[srxd] map completeness={} offline={} scanned={} nodes={}",
                    resp.completeness,
                    resp.offline_capable,
                    resp.total_scanned,
                    resp.nodes.len()
                );
                app.push_chat_line(&summary);
                for node in &resp.nodes {
                    if app.dag_lines.len() >= MAX_TUI_DAG_LINES {
                        break;
                    }
                    app.dag_lines.push(app.scrub_text(&node.file_path));
                }
                if let Some(notice) =
                    srx_proto::map_partial_notice(resp.total_scanned, resp.nodes.len(), map_depth)
                {
                    app.push_chat_line(&notice);
                }
                Ok(summary)
            }
            SwarmSlashCommand::Hyperplan | SwarmSlashCommand::Brainstorm => {
                let resp = self.propose_plan(&PlanProposeRequest {
                    topic: env.args.topic.clone(),
                    epic: env.args.epic.clone(),
                    budget_micro_usd: env.args.budget_micro_usd,
                    max_rounds: env.args.max_rounds,
                    dry_run: env.args.dry_run,
                    council: env.args.council,
                    batch: None,
                })?;
                app.open_proposal_review(resp.batch.clone(), env.expanded_from_alias.clone());
                let summary = format!(
                    "[srxd] proposal valid={} availability_hold={} entries={}",
                    resp.valid,
                    resp.availability_hold,
                    resp.batch.entries.len()
                );
                app.push_chat_line(&summary);
                Ok(summary)
            }
            SwarmSlashCommand::PlanReview => {
                let Some(review) = &app.proposal_review else {
                    return Err("no active proposal review".to_owned());
                };
                Ok(review.render_diff_summary())
            }
            SwarmSlashCommand::Work => {
                let epic = env
                    .args
                    .epic
                    .clone()
                    .unwrap_or_else(|| "e-default".to_owned());
                let resp = self.dispatch_work(&WorkDispatchRequest {
                    manifest: srx_proto::WorkDispatchManifest {
                        epic_key: epic.clone(),
                        tasks: vec![srx_proto::WorkTaskSpec {
                            key: "t-work".to_owned(),
                            depends_on: Vec::new(),
                            owned_globs: Vec::new(),
                            verify_cmd: env
                                .args
                                .verify_cmd
                                .clone()
                                .unwrap_or_else(|| "cargo test".to_owned()),
                        }],
                        max_concurrency: 1,
                        budget_micro_usd: env.args.budget_micro_usd.unwrap_or(500_000),
                    },
                    dry_run: env.args.dry_run,
                    preset: env.args.preset.clone(),
                })?;
                let passed = resp.task_results.iter().filter(|r| r.passed).count();
                let summary = format!(
                    "[srxd] work valid={} epic={} waves={} cap={} tasks={}/{}",
                    resp.valid,
                    epic,
                    resp.waves.len(),
                    resp.concurrency_cap,
                    passed,
                    resp.task_results.len()
                );
                app.push_chat_line(&summary);
                Ok(summary)
            }
            SwarmSlashCommand::Loop => {
                let resp = self.start_loop(&LoopStartRequest {
                    task_key: "t-loop".to_owned(),
                    config: LoopConfigDto {
                        verify_cmd: env.args.verify_cmd.clone().unwrap_or_default(),
                        max_generations: env.args.max_rounds.unwrap_or(10),
                        max_attempts_per_generation: 3,
                        max_stalls: 3,
                        task_usd_cap_micros: env.args.budget_micro_usd.unwrap_or(500_000),
                    },
                    dry_run: env.args.dry_run,
                    preset: env.args.preset.clone(),
                })?;
                let summary = format!(
                    "[srxd] loop accepted={} status={} converged={} ticks={} gen={} max_gen={} attempts={}",
                    resp.accepted,
                    resp.status,
                    resp.converged,
                    resp.ticks_executed,
                    resp.generation,
                    resp.max_generations,
                    resp.max_attempts_per_generation
                );
                app.push_chat_line(&summary);
                Ok(summary)
            }
        }
    }

    /// Subscribes to `SWARM_EVENT_SUBSCRIBE` (`0x013A`) and drains live push frames.
    #[cfg(unix)]
    pub fn subscribe_swarm_events(
        &self,
        req: &SwarmEventSubscribeRequest,
        timeout: std::time::Duration,
    ) -> Result<Vec<SwarmPushEvent>, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd at {}: {e}", sock.display()))?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let _ack = client
            .call_raw(rpc_kind::SWARM_EVENT_SUBSCRIBE, body)
            .map_err(|e| e.to_string())?;
        client
            .set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        let limit = if req.max_events == 0 {
            64usize
        } else {
            (req.max_events as usize).min(MAX_SWARM_DRAIN_EVENTS)
        };
        let mut events = Vec::new();
        while events.len() < limit {
            match client.try_recv_push() {
                Ok(Some((_hdr, env))) if env.kind == rpc_kind::SWARM_EVENT_PUSH => {
                    let ev: SwarmPushEvent = serde_json::from_slice(&env.body_bytes)
                        .map_err(|e| format!("invalid swarm push JSON: {e}"))?;
                    events.push(ev);
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) if !events.is_empty() => break,
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(events)
    }

    #[cfg(not(unix))]
    pub fn subscribe_swarm_events(
        &self,
        _req: &SwarmEventSubscribeRequest,
        _timeout: std::time::Duration,
    ) -> Result<Vec<SwarmPushEvent>, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Drains live swarm push events into `app.swarm_events`, deduplicating and refreshing `plan/`.
    pub fn drain_swarm_events_into(
        &self,
        app: &mut TuiApp,
        req: &SwarmEventSubscribeRequest,
        timeout: std::time::Duration,
    ) -> Result<usize, String> {
        let events = self.subscribe_swarm_events(req, timeout)?;
        let mut new_count = 0usize;
        let mut saw_plan_event = false;
        for ev in events {
            let is_plan = ev.kind.starts_with("plan_");
            if app.apply_swarm_push(ev) {
                new_count = new_count.saturating_add(1);
                if is_plan {
                    saw_plan_event = true;
                }
            }
        }
        if saw_plan_event {
            let _ = self.sync_plan_roadmap(app);
        }
        Ok(new_count)
    }

    /// Validates and applies the active `PlanProposalReviewModel` against `srxd`.
    pub fn apply_active_proposal(
        &self,
        app: &mut TuiApp,
        refreshed_batch: Option<PlanProposalBatch>,
    ) -> Result<PlanProposalApplyResponse, String> {
        let apply_req = {
            let Some(review) = app.proposal_review.as_ref() else {
                return Err("no active proposal review".to_owned());
            };
            review
                .build_apply_request(refreshed_batch)
                .map_err(|e| e.to_string())?
        };
        let resp = self.apply_plan_proposal(&apply_req)?;
        if let PlanProposalApplyResponse::Applied { applied_count, .. } = &resp {
            app.discard_proposal_review();
            app.push_chat_line(&format!("[srxd] applied {applied_count} plan item(s)"));
        }
        Ok(resp)
    }

    /// Queries `CMD_INDEX_STATUS` (`0x0801`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn index_status(&self) -> Result<IndexStatusResp, String> {
        self.call_empty_json(CMD_INDEX_STATUS)
    }

    #[cfg(not(unix))]
    pub fn index_status(&self) -> Result<IndexStatusResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_GRAPH_STATUS` (`0x0810`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn graph_status(&self, req: &GraphStatusReq) -> Result<GraphStatusResp, String> {
        self.call_json(CMD_GRAPH_STATUS, req)
    }

    #[cfg(not(unix))]
    pub fn graph_status(&self, _req: &GraphStatusReq) -> Result<GraphStatusResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_GRAPH_REINDEX_PATH` (`0x0811`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn graph_reindex_path(
        &self,
        req: &GraphReindexPathReq,
    ) -> Result<GraphReindexPathResp, String> {
        self.call_json(CMD_GRAPH_REINDEX_PATH, req)
    }

    #[cfg(not(unix))]
    pub fn graph_reindex_path(
        &self,
        _req: &GraphReindexPathReq,
    ) -> Result<GraphReindexPathResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_GRAPH_PAGE_LIST` (`0x0812`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn graph_page_list(&self, req: &GraphPageListReq) -> Result<GraphPageListResp, String> {
        self.call_json(CMD_GRAPH_PAGE_LIST, req)
    }

    #[cfg(not(unix))]
    pub fn graph_page_list(&self, _req: &GraphPageListReq) -> Result<GraphPageListResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_GRAPH_BACKLINKS` (`0x0813`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn graph_backlinks(&self, req: &GraphBacklinksReq) -> Result<GraphBacklinksResp, String> {
        self.call_json(CMD_GRAPH_BACKLINKS, req)
    }

    #[cfg(not(unix))]
    pub fn graph_backlinks(&self, _req: &GraphBacklinksReq) -> Result<GraphBacklinksResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_GRAPH_RESOLVE_REF` (`0x0814`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn graph_resolve_ref(
        &self,
        req: &GraphResolveRefReq,
    ) -> Result<GraphResolveRefResp, String> {
        self.call_json(CMD_GRAPH_RESOLVE_REF, req)
    }

    #[cfg(not(unix))]
    pub fn graph_resolve_ref(
        &self,
        _req: &GraphResolveRefReq,
    ) -> Result<GraphResolveRefResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_GRAPH_QUERY` (`0x0815`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn graph_query(&self, req: &GraphQueryReq) -> Result<GraphQueryResp, String> {
        self.call_json(CMD_GRAPH_QUERY, req)
    }

    #[cfg(not(unix))]
    pub fn graph_query(&self, _req: &GraphQueryReq) -> Result<GraphQueryResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_GRAPH_NEIGHBORS` (`0x0816`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn graph_neighbors(&self, req: &GraphNeighborsReq) -> Result<GraphNeighborsResp, String> {
        self.call_json(CMD_GRAPH_NEIGHBORS, req)
    }

    #[cfg(not(unix))]
    pub fn graph_neighbors(&self, _req: &GraphNeighborsReq) -> Result<GraphNeighborsResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_OUTLINER_PATCH_FILE` (`0x0817`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn outliner_patch_file(
        &self,
        req: &OutlinerPatchFileReq,
    ) -> Result<OutlinerPatchFileResp, String> {
        self.call_json(CMD_OUTLINER_PATCH_FILE, req)
    }

    /// Sends `CMD_OUTLINER_RENAME_PAGE` (`0x0820`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn outliner_rename_page(
        &self,
        req: &OutlinerRenamePageReq,
    ) -> Result<OutlinerRenamePageResp, String> {
        self.call_json(CMD_OUTLINER_RENAME_PAGE, req)
    }

    #[cfg(not(unix))]
    pub fn outliner_rename_page(
        &self,
        _req: &OutlinerRenamePageReq,
    ) -> Result<OutlinerRenamePageResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_OUTLINER_DELETE_PAGE` (`0x0821`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn outliner_delete_page(
        &self,
        req: &OutlinerDeletePageReq,
    ) -> Result<OutlinerDeletePageResp, String> {
        self.call_json(CMD_OUTLINER_DELETE_PAGE, req)
    }

    #[cfg(not(unix))]
    pub fn outliner_delete_page(
        &self,
        _req: &OutlinerDeletePageReq,
    ) -> Result<OutlinerDeletePageResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    #[cfg(not(unix))]
    pub fn outliner_patch_file(
        &self,
        _req: &OutlinerPatchFileReq,
    ) -> Result<OutlinerPatchFileResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_GRAPH_DATALOG_QUERY` (`0x0818`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn graph_datalog_query(
        &self,
        req: &GraphDatalogQueryReq,
    ) -> Result<GraphDatalogQueryResp, String> {
        self.call_json(CMD_GRAPH_DATALOG_QUERY, req)
    }

    #[cfg(not(unix))]
    pub fn graph_datalog_query(
        &self,
        _req: &GraphDatalogQueryReq,
    ) -> Result<GraphDatalogQueryResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_SRS_DUE_LIST` (`0x0819`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn srs_due_list(&self, req: &SrsDueListReq) -> Result<SrsDueListResp, String> {
        self.call_json(CMD_SRS_DUE_LIST, req)
    }

    #[cfg(not(unix))]
    pub fn srs_due_list(&self, _req: &SrsDueListReq) -> Result<SrsDueListResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_SRS_RECORD_REVIEW` (`0x081A`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn srs_record_review(
        &self,
        req: &SrsRecordReviewReq,
    ) -> Result<SrsRecordReviewResp, String> {
        self.call_json(CMD_SRS_RECORD_REVIEW, req)
    }

    #[cfg(not(unix))]
    pub fn srs_record_review(
        &self,
        _req: &SrsRecordReviewReq,
    ) -> Result<SrsRecordReviewResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_GRAPH_FORCE_LAYOUT` (`0x081B`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn graph_force_layout(
        &self,
        req: &GraphForceLayoutReq,
    ) -> Result<GraphForceLayoutResp, String> {
        self.call_json(CMD_GRAPH_FORCE_LAYOUT, req)
    }

    #[cfg(not(unix))]
    pub fn graph_force_layout(
        &self,
        _req: &GraphForceLayoutReq,
    ) -> Result<GraphForceLayoutResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_WHITEBOARD_LOAD` (`0x081C`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn whiteboard_load(&self, req: &WhiteboardLoadReq) -> Result<WhiteboardLoadResp, String> {
        self.call_json(CMD_WHITEBOARD_LOAD, req)
    }

    #[cfg(not(unix))]
    pub fn whiteboard_load(&self, _req: &WhiteboardLoadReq) -> Result<WhiteboardLoadResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_WHITEBOARD_PATCH` (`0x081D`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn whiteboard_patch(
        &self,
        req: &WhiteboardPatchReq,
    ) -> Result<WhiteboardPatchResp, String> {
        self.call_json(CMD_WHITEBOARD_PATCH, req)
    }

    #[cfg(not(unix))]
    pub fn whiteboard_patch(
        &self,
        _req: &WhiteboardPatchReq,
    ) -> Result<WhiteboardPatchResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_PDF_ANNOTATION_LIST` (`0x081E`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn pdf_annotation_list(
        &self,
        req: &PdfAnnotationListReq,
    ) -> Result<PdfAnnotationListResp, String> {
        self.call_json(CMD_PDF_ANNOTATION_LIST, req)
    }

    #[cfg(not(unix))]
    pub fn pdf_annotation_list(
        &self,
        _req: &PdfAnnotationListReq,
    ) -> Result<PdfAnnotationListResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_PDF_ANNOTATION_UPSERT` (`0x081F`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn pdf_annotation_upsert(
        &self,
        req: &PdfAnnotationUpsertReq,
    ) -> Result<PdfAnnotationUpsertResp, String> {
        self.call_json(CMD_PDF_ANNOTATION_UPSERT, req)
    }

    #[cfg(not(unix))]
    pub fn pdf_annotation_upsert(
        &self,
        _req: &PdfAnnotationUpsertReq,
    ) -> Result<PdfAnnotationUpsertResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_VERIFY_STATUS` (`0x0901`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn verify_status(&self) -> Result<VerifyStatusResp, String> {
        self.call_empty_json(CMD_VERIFY_STATUS)
    }

    #[cfg(not(unix))]
    pub fn verify_status(&self) -> Result<VerifyStatusResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Runs `CMD_VERIFY_SELF_TEST` (`0x0900`) on `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn verify_self_test(&self) -> Result<VerifySelfTestResp, String> {
        self.call_empty_json(CMD_VERIFY_SELF_TEST)
    }

    #[cfg(not(unix))]
    pub fn verify_self_test(&self) -> Result<VerifySelfTestResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_PROXIMITY_STATUS` (`0x0A0B`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn query_proximity_status(&self) -> Result<srx_kit::ProximitySurfaceView, String> {
        let wire: ProximityStatusWire = self.call_empty_json(rpc_kind::CMD_PROXIMITY_STATUS)?;
        Ok(proximity_wire_to_view(&wire))
    }

    #[cfg(not(unix))]
    pub fn query_proximity_status(&self) -> Result<srx_kit::ProximitySurfaceView, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Enables a foreground BLE 5 proximity session (`CMD_PROXIMITY_ENABLE`), failing closed under `AirgapLocal`.
    #[cfg(unix)]
    pub fn enable_proximity(
        &self,
        egress: srx_proto::EgressTier,
        ttl_secs: Option<u64>,
    ) -> Result<srx_kit::ProximitySurfaceView, String> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err("BLE proximity is blocked under AirgapLocal".to_owned());
        }
        if matches!(ttl_secs, Some(0) | Some(86_401..)) {
            return Err("Proximity TTL must be within 1..=86400 seconds".to_owned());
        }
        #[derive(serde::Serialize)]
        struct EnableBody {
            ttl_secs: Option<u64>,
        }
        let wire: ProximityStatusWire =
            self.call_json(rpc_kind::CMD_PROXIMITY_ENABLE, &EnableBody { ttl_secs })?;
        Ok(proximity_wire_to_view(&wire))
    }

    #[cfg(not(unix))]
    pub fn enable_proximity(
        &self,
        egress: srx_proto::EgressTier,
        ttl_secs: Option<u64>,
    ) -> Result<srx_kit::ProximitySurfaceView, String> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err("BLE proximity is blocked under AirgapLocal".to_owned());
        }
        if matches!(ttl_secs, Some(0) | Some(86_401..)) {
            return Err("Proximity TTL must be within 1..=86400 seconds".to_owned());
        }
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Disables the active foreground BLE 5 proximity session (`CMD_PROXIMITY_DISABLE`).
    #[cfg(unix)]
    pub fn disable_proximity(
        &self,
        reason: Option<&str>,
    ) -> Result<srx_kit::ProximitySurfaceView, String> {
        #[derive(serde::Serialize)]
        struct DisableBody<'a> {
            reason: Option<&'a str>,
        }
        self.call_raw_ack(rpc_kind::CMD_PROXIMITY_DISABLE, &DisableBody { reason })?;
        Ok(srx_kit::ProximitySurfaceView::disabled())
    }

    #[cfg(not(unix))]
    pub fn disable_proximity(
        &self,
        _reason: Option<&str>,
    ) -> Result<srx_kit::ProximitySurfaceView, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Pairs one foreground manual BLE 5 proximity peer (`CMD_PROXIMITY_PAIR`), failing closed under `AirgapLocal`.
    #[cfg(unix)]
    pub fn pair_proximity(
        &self,
        egress: srx_proto::EgressTier,
        peer_short_fingerprint: &str,
        foreground_manual: bool,
    ) -> Result<ProximityPairView, String> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err("BLE proximity pairing is blocked under AirgapLocal".to_owned());
        }
        if !foreground_manual {
            return Err("Proximity pairing requires foreground_manual=true".to_owned());
        }
        validate_proximity_fingerprint(peer_short_fingerprint)?;
        #[derive(serde::Serialize)]
        struct PairBody<'a> {
            peer_short_fingerprint: &'a str,
            foreground_manual: bool,
        }
        self.call_json(
            rpc_kind::CMD_PROXIMITY_PAIR,
            &PairBody {
                peer_short_fingerprint,
                foreground_manual,
            },
        )
    }

    #[cfg(not(unix))]
    pub fn pair_proximity(
        &self,
        egress: srx_proto::EgressTier,
        peer_short_fingerprint: &str,
        foreground_manual: bool,
    ) -> Result<ProximityPairView, String> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err("BLE proximity pairing is blocked under AirgapLocal".to_owned());
        }
        if !foreground_manual {
            return Err("Proximity pairing requires foreground_manual=true".to_owned());
        }
        validate_proximity_fingerprint(peer_short_fingerprint)?;
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Enqueues a bounded proximity payload (`CMD_PROXIMITY_ENQUEUE`), failing closed under `AirgapLocal`.
    #[cfg(unix)]
    pub fn enqueue_proximity(
        &self,
        egress: srx_proto::EgressTier,
        byte_len: u64,
        confirm_large: bool,
        change_id: Option<&str>,
    ) -> Result<srx_kit::ProximitySurfaceView, String> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err("BLE proximity enqueue is blocked under AirgapLocal".to_owned());
        }
        if byte_len == 0 {
            return Err("Proximity payload byte_len must be > 0".to_owned());
        }
        if let Some(id) = change_id {
            validate_proximity_change_id(id)?;
        }
        #[derive(serde::Serialize)]
        struct EnqueueBody<'a> {
            byte_len: u64,
            confirm_large: bool,
            change_id: Option<&'a str>,
        }
        let wire: ProximityStatusWire = self.call_json(
            rpc_kind::CMD_PROXIMITY_ENQUEUE,
            &EnqueueBody {
                byte_len,
                confirm_large,
                change_id,
            },
        )?;
        Ok(proximity_wire_to_view(&wire))
    }

    #[cfg(not(unix))]
    pub fn enqueue_proximity(
        &self,
        egress: srx_proto::EgressTier,
        byte_len: u64,
        _confirm_large: bool,
        change_id: Option<&str>,
    ) -> Result<srx_kit::ProximitySurfaceView, String> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err("BLE proximity enqueue is blocked under AirgapLocal".to_owned());
        }
        if byte_len == 0 {
            return Err("Proximity payload byte_len must be > 0".to_owned());
        }
        if let Some(id) = change_id {
            validate_proximity_change_id(id)?;
        }
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_MESH_STATUS` (`0x0B02`) and `CMD_MESH_LIST_PEERS` (`0x0B0D`) from `srxd`.
    #[cfg(unix)]
    pub fn query_mesh_status(&self) -> Result<srx_kit::MeshBannerState, String> {
        let status: MeshStatusWire = self.call_empty_json(rpc_kind::CMD_MESH_STATUS)?;
        let peers = self
            .call_empty_json::<MeshPeersWire>(rpc_kind::CMD_MESH_LIST_PEERS)
            .map(|w| w.peers)
            .unwrap_or_default();
        Ok(mesh_wire_to_banner(&status, &peers, None))
    }

    #[cfg(not(unix))]
    pub fn query_mesh_status(&self) -> Result<srx_kit::MeshBannerState, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_ID_STATUS` (`0x0D71`) plus optional `v0.4.0` federation and profile summaries.
    #[cfg(unix)]
    pub fn query_identity_status(&self) -> Result<srx_kit::IdentityStatusView, String> {
        let status: srx_proto::IdStatusResp = self.call_empty_json(CMD_ID_STATUS)?;
        let base = srx_kit::IdentityStatusView::from_status_resp(&status, Some(status.egress_tier));
        if !status.active {
            return Ok(base);
        }
        let fed: Option<srx_proto::IdFederationListResp> =
            self.call_empty_json(CMD_ID_FEDERATION_LIST).ok();
        let prof: Option<srx_proto::IdProfileListResp> =
            self.call_empty_json(CMD_ID_PROFILE_LIST).ok();
        Ok(base.with_v040_details(fed.as_ref(), prof.as_ref()))
    }

    #[cfg(not(unix))]
    pub fn query_identity_status(&self) -> Result<srx_kit::IdentityStatusView, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_ID_DEVICE_LIST` (`0x0D73`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_identity_devices(&self) -> Result<srx_proto::IdDeviceListResp, String> {
        let mut resp: srx_proto::IdDeviceListResp = self.call_empty_json(CMD_ID_DEVICE_LIST)?;
        if let Some(ref mut id) = resp.srx_id {
            *id = scrub_tui_identity_text(id, 256);
        }
        resp.devices.truncate(MAX_TUI_IDENTITY_ITEMS);
        for dev in &mut resp.devices {
            dev.device_label = scrub_tui_identity_text(&dev.device_label, 64);
        }
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn list_identity_devices(&self) -> Result<srx_proto::IdDeviceListResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_ID_FEDERATION_LIST` (`0x0D7D`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_identity_federation(&self) -> Result<srx_proto::IdFederationListResp, String> {
        let mut resp: srx_proto::IdFederationListResp =
            self.call_empty_json(CMD_ID_FEDERATION_LIST)?;
        resp.bindings.truncate(MAX_TUI_IDENTITY_ITEMS);
        for binding in &mut resp.bindings {
            binding.issuer = scrub_tui_identity_text(&binding.issuer, 256);
            binding.subject = scrub_tui_identity_text(&binding.subject, 256);
            binding.audience = scrub_tui_identity_text(&binding.audience, 256);
            binding.jwks_kid = scrub_tui_identity_text(&binding.jwks_kid, 256);
            if let Some(ref mut did) = binding.did_web {
                *did = scrub_tui_identity_text(did, 256);
            }
        }
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn list_identity_federation(&self) -> Result<srx_proto::IdFederationListResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_ID_PROFILE_LIST` (`0x0D7F`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_identity_profiles(&self) -> Result<srx_proto::IdProfileListResp, String> {
        let mut resp: srx_proto::IdProfileListResp = self.call_empty_json(CMD_ID_PROFILE_LIST)?;
        resp.profiles.truncate(MAX_TUI_IDENTITY_ITEMS);
        for profile in &mut resp.profiles {
            profile.slug = scrub_tui_identity_text(&profile.slug, 64);
        }
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn list_identity_profiles(&self) -> Result<srx_proto::IdProfileListResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Dispatches `CMD_ID_DEVICE_ADD` (`0x0D74`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn add_identity_device(
        &self,
        req: &srx_proto::IdDeviceAddReq,
    ) -> Result<srx_proto::IdDeviceAddResp, String> {
        let mut resp: srx_proto::IdDeviceAddResp = self.call_json(CMD_ID_DEVICE_ADD, req)?;
        resp.device.device_label = scrub_tui_identity_text(&resp.device.device_label, 64);
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn add_identity_device(
        &self,
        _req: &srx_proto::IdDeviceAddReq,
    ) -> Result<srx_proto::IdDeviceAddResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Dispatches `CMD_ID_DEVICE_REVOKE` (`0x0D75`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn revoke_identity_device(
        &self,
        req: &srx_proto::IdDeviceRevokeReq,
    ) -> Result<srx_proto::IdDeviceRevokeResp, String> {
        self.call_json(CMD_ID_DEVICE_REVOKE, req)
    }

    #[cfg(not(unix))]
    pub fn revoke_identity_device(
        &self,
        _req: &srx_proto::IdDeviceRevokeReq,
    ) -> Result<srx_proto::IdDeviceRevokeResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Dispatches `CMD_ID_LINK_TV` (`0x0D76`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn link_identity_tv(
        &self,
        req: &srx_proto::IdLinkTvReq,
    ) -> Result<srx_proto::IdLinkTvResp, String> {
        self.call_json(CMD_ID_LINK_TV, req)
    }

    #[cfg(not(unix))]
    pub fn link_identity_tv(
        &self,
        _req: &srx_proto::IdLinkTvReq,
    ) -> Result<srx_proto::IdLinkTvResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Dispatches `CMD_ID_FEDERATION_BIND` (`0x0D7C`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn bind_identity_federation(
        &self,
        req: &srx_proto::IdFederationBindReq,
    ) -> Result<srx_proto::IdFederationBindResp, String> {
        let mut resp: srx_proto::IdFederationBindResp =
            self.call_json(CMD_ID_FEDERATION_BIND, req)?;
        if let Some(ref mut rec) = resp.record {
            rec.issuer = scrub_tui_identity_text(&rec.issuer, 256);
            rec.subject = scrub_tui_identity_text(&rec.subject, 256);
            rec.audience = scrub_tui_identity_text(&rec.audience, 256);
            rec.jwks_kid = scrub_tui_identity_text(&rec.jwks_kid, 256);
            if let Some(ref mut did) = rec.did_web {
                *did = scrub_tui_identity_text(did, 256);
            }
        }
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn bind_identity_federation(
        &self,
        _req: &srx_proto::IdFederationBindReq,
    ) -> Result<srx_proto::IdFederationBindResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Dispatches `CMD_ID_FEDERATION_REVOKE` (`0x0D7E`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn revoke_identity_federation(
        &self,
        req: &srx_proto::IdFederationRevokeReq,
    ) -> Result<srx_proto::IdFederationRevokeResp, String> {
        self.call_json(CMD_ID_FEDERATION_REVOKE, req)
    }

    #[cfg(not(unix))]
    pub fn revoke_identity_federation(
        &self,
        _req: &srx_proto::IdFederationRevokeReq,
    ) -> Result<srx_proto::IdFederationRevokeResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }
}

#[cfg(unix)]
const MAX_TUI_IDENTITY_ITEMS: usize = 256;

#[cfg(unix)]
fn scrub_tui_identity_text(raw: &str, max_bytes: usize) -> String {
    use srx_policy::SecretMatcher as _;
    let matcher = srx_policy::LinearSecretMatcher::new();
    let (redacted_raw, _) = matcher.redact(raw);
    let stripped: String = redacted_raw
        .chars()
        .filter(|c| !srx_proto::is_invisible_or_control(*c))
        .collect();
    let (redacted, _) = matcher.redact(&stripped);
    let lower = redacted.to_ascii_lowercase();
    let cleaned = if lower.contains("srx-rk1-")
        || lower.contains("srx-pqc-sk1:")
        || lower.contains("srx-pqc-wrap1:")
    {
        "[REDACTED]".to_owned()
    } else {
        redacted
    };
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_bytes {
        trimmed.to_owned()
    } else {
        let mut end = max_bytes;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].to_owned()
    }
}

impl DaemonBridge {
    /// Dispatches one [`srx_kit::MeshUiIntent`] against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn dispatch_mesh_intent(
        &self,
        intent: srx_kit::MeshUiIntent,
    ) -> Result<srx_kit::MeshBannerState, String> {
        match intent {
            srx_kit::MeshUiIntent::EnableMesh => {
                let _: serde_json::Value = self.call_empty_json(rpc_kind::CMD_MESH_ENABLE)?;
            }
            srx_kit::MeshUiIntent::PauseDonor { duration_secs } => {
                let _: serde_json::Value = self.call_json(
                    rpc_kind::CMD_MESH_PAUSE,
                    &serde_json::json!({ "duration_secs": duration_secs }),
                )?;
            }
            srx_kit::MeshUiIntent::CancelHold => {
                let _: serde_json::Value = self.call_empty_json(rpc_kind::CMD_MESH_EVICT)?;
            }
            srx_kit::MeshUiIntent::RetryOnMesh | srx_kit::MeshUiIntent::RunLocalFallback => {}
        }
        self.query_mesh_status()
    }

    #[cfg(not(unix))]
    pub fn dispatch_mesh_intent(
        &self,
        _intent: srx_kit::MeshUiIntent,
    ) -> Result<srx_kit::MeshBannerState, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_RELAY_STATUS` (`0x0D60`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn relay_status(&self) -> Result<RelayStatusResp, String> {
        self.call_empty_json(CMD_RELAY_STATUS)
    }

    #[cfg(not(unix))]
    pub fn relay_status(&self) -> Result<RelayStatusResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Runs `CMD_RELAY_PROBE` (`0x0D61`) on `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn relay_probe(&self) -> Result<RelayProbeResp, String> {
        self.call_empty_json(CMD_RELAY_PROBE)
    }

    #[cfg(not(unix))]
    pub fn relay_probe(&self) -> Result<RelayProbeResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_MCP_STATUS` (`0x0340`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn mcp_status(&self) -> Result<McpStatusResp, String> {
        self.call_empty_json(CMD_MCP_STATUS)
    }

    #[cfg(not(unix))]
    pub fn mcp_status(&self) -> Result<McpStatusResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_PROTOCOL_SURFACE_GET` (`0x0360`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn protocol_surface(&self) -> Result<ProtocolSurfaceSnapshotResp, String> {
        let resp: ProtocolSurfaceSnapshotResp = self.call_empty_json(CMD_PROTOCOL_SURFACE_GET)?;
        Ok(ProtocolSurfaceSnapshotResp {
            state: ProtocolSurfaceState::sanitized_from(resp.state),
        })
    }

    #[cfg(not(unix))]
    pub fn protocol_surface(&self) -> Result<ProtocolSurfaceSnapshotResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Runs `CMD_MCP_PROBE` (`0x0341`) on `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn mcp_probe(&self, server_id: Option<String>) -> Result<McpProbeResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd at {}: {e}", sock.display()))?;
        let payload = serde_json::to_vec(&McpProbeReq { server_id })
            .map_err(|e| format!("serialize mcp probe req: {e}"))?;
        let raw = client
            .call_raw(CMD_MCP_PROBE, payload)
            .map_err(|e| format!("srxd mcp probe failed: {e}"))?;
        serde_json::from_slice(&raw).map_err(|e| format!("invalid mcp probe response JSON: {e}"))
    }

    #[cfg(not(unix))]
    pub fn mcp_probe(&self, _server_id: Option<String>) -> Result<McpProbeResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_MCP_GRANT` (`0x0342`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn mcp_grant(&self, req: &McpGrantReq) -> Result<McpGrantDto, String> {
        self.call_json(CMD_MCP_GRANT, req)
    }

    #[cfg(not(unix))]
    pub fn mcp_grant(&self, _req: &McpGrantReq) -> Result<McpGrantDto, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_MCP_REVOKE` (`0x0343`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn mcp_revoke(&self, req: &McpRevokeReq) -> Result<McpRevokeResp, String> {
        self.call_json(CMD_MCP_REVOKE, req)
    }

    #[cfg(not(unix))]
    pub fn mcp_revoke(&self, _req: &McpRevokeReq) -> Result<McpRevokeResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_MCP_GRANTS_LIST` (`0x0344`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn mcp_grants_list(&self, req: &McpGrantsListReq) -> Result<McpGrantsListResp, String> {
        self.call_json(CMD_MCP_GRANTS_LIST, req)
    }

    #[cfg(not(unix))]
    pub fn mcp_grants_list(&self, _req: &McpGrantsListReq) -> Result<McpGrantsListResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_MCP_CALL` (`0x0345`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn mcp_call(&self, req: &McpCallReq) -> Result<McpCallResp, String> {
        self.call_json(CMD_MCP_CALL, req)
    }

    #[cfg(not(unix))]
    pub fn mcp_call(&self, _req: &McpCallReq) -> Result<McpCallResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Dispatches worker and MCP slash commands (`/workers`, `/mcp*`, `/verify-self-test`, `/relay-probe`).
    pub fn dispatch_worker_slash(&self, app: &mut TuiApp, line: &str) -> Result<String, String> {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let cmd = parts.next().unwrap_or("");
        match cmd {
            "/workers" | "/worker-status" => {
                let mut ok_count = 0usize;
                let mut first_err: Option<String> = None;
                match self.index_status() {
                    Ok(mut idx) => {
                        idx.status_line = app.scrub_text(&idx.status_line);
                        app.worker_diag.index_status = Some(idx);
                        ok_count += 1;
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
                match self.verify_status() {
                    Ok(mut vst) => {
                        vst.worker_version = vst.worker_version.map(|v| app.scrub_text(&v));
                        app.worker_diag.verify_status = Some(vst);
                        ok_count += 1;
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
                match self.relay_status() {
                    Ok(mut rst) => {
                        rst.worker_version = rst.worker_version.map(|v| app.scrub_text(&v));
                        app.worker_diag.relay_status = Some(rst);
                        ok_count += 1;
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
                if let Ok(mut mcp) = self.mcp_status() {
                    scrub_mcp_status(&mut mcp, app);
                    app.worker_diag.mcp_status = Some(mcp);
                    ok_count += 1;
                }
                if let Ok(mut list) = self.mcp_grants_list(&McpGrantsListReq::default()) {
                    for g in &mut list.grants {
                        scrub_mcp_grant(g, app);
                    }
                    list.grants.truncate(MAX_TUI_MCP_GRANTS);
                    app.worker_diag.mcp_grants = list.grants;
                }
                if ok_count == 0 {
                    return Err(first_err.unwrap_or_else(|| "worker status unavailable".to_owned()));
                }
                let summary = app.scrub_text(&format!("[srxd] {}", app.worker_diag.summary_line()));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/mcp" | "/mcp-status" => {
                let mut mcp = self.mcp_status()?;
                scrub_mcp_status(&mut mcp, app);
                let summary = app.scrub_text(&format!(
                    "[srxd] mcp proto={} healthy={}/{} tools={}",
                    mcp.protocol_version, mcp.healthy_count, mcp.server_count, mcp.total_tools
                ));
                app.worker_diag.mcp_status = Some(mcp);
                app.worker_diag.last_diagnostic = Some(summary.clone());
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/mcp-probe" => {
                let server_id = parts.next().map(str::to_owned);
                let resp = self.mcp_probe(server_id)?;
                let scrubbed = app.scrub_text(&resp.summary);
                let summary = app.scrub_text(&format!(
                    "[srxd] mcp probe ok={} ({}/{} healthy, {} tools, {} ms): {scrubbed}",
                    resp.ok,
                    resp.healthy_count,
                    resp.probed_count,
                    resp.total_tools,
                    resp.elapsed_ms
                ));
                app.worker_diag.last_diagnostic = Some(summary.clone());
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/mcp-grants" => {
                let session_id = parts.next().map(str::to_owned);
                let server_id = parts.next().map(str::to_owned);
                let mut list = self.mcp_grants_list(&McpGrantsListReq {
                    session_id,
                    server_id,
                })?;
                for g in &mut list.grants {
                    scrub_mcp_grant(g, app);
                }
                list.grants.truncate(MAX_TUI_MCP_GRANTS);
                let count = list.grants.len();
                app.worker_diag.mcp_grants = list.grants;
                let summary = app.scrub_text(&format!("[srxd] mcp grants: {count}"));
                app.worker_diag.last_diagnostic = Some(summary.clone());
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/mcp-grant" => {
                let (Some(session_id), Some(server_id), Some(tool_name)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    return Err(
                        "usage: /mcp-grant <session_id> <server_id> <tool_name> [max_risk] [ttl_secs]"
                            .to_owned(),
                    );
                };
                let max_risk = parts.next().map(parse_action_risk).transpose()?;
                let ttl_secs = match parts.next() {
                    Some(raw) => Some(
                        raw.parse::<u64>()
                            .map_err(|_| format!("invalid ttl_secs '{raw}'"))?,
                    ),
                    None => None,
                };
                let mut grant = self.mcp_grant(&McpGrantReq {
                    session_id: session_id.to_owned(),
                    server_id: server_id.to_owned(),
                    tool_name: tool_name.to_owned(),
                    max_risk,
                    ttl_secs,
                })?;
                scrub_mcp_grant(&mut grant, app);
                if let Ok(mut list) = self.mcp_grants_list(&McpGrantsListReq::default()) {
                    for g in &mut list.grants {
                        scrub_mcp_grant(g, app);
                    }
                    list.grants.truncate(MAX_TUI_MCP_GRANTS);
                    app.worker_diag.mcp_grants = list.grants;
                }
                let summary = app.scrub_text(&format!(
                    "[srxd] mcp grant: session={} tool={}/{} max_risk={:?}",
                    grant.session_id, grant.server_id, grant.tool_name, grant.max_risk
                ));
                app.worker_diag.last_diagnostic = Some(summary.clone());
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/mcp-revoke" => {
                let Some(session_id) = parts.next() else {
                    return Err(
                        "usage: /mcp-revoke <session_id> [server_id] [tool_name]".to_owned()
                    );
                };
                let server_id = parts.next().map(str::to_owned);
                let tool_name = parts.next().map(str::to_owned);
                let resp = self.mcp_revoke(&McpRevokeReq {
                    session_id: session_id.to_owned(),
                    server_id,
                    tool_name,
                })?;
                if let Ok(mut list) = self.mcp_grants_list(&McpGrantsListReq::default()) {
                    for g in &mut list.grants {
                        scrub_mcp_grant(g, app);
                    }
                    list.grants.truncate(MAX_TUI_MCP_GRANTS);
                    app.worker_diag.mcp_grants = list.grants;
                }
                let summary = app.scrub_text(&format!(
                    "[srxd] mcp revoke: revoked={} remaining={}",
                    resp.revoked_count, resp.remaining_grants
                ));
                app.worker_diag.last_diagnostic = Some(summary.clone());
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/mcp-call" => {
                let mut rest_parts = trimmed.splitn(5, char::is_whitespace);
                let _cmd = rest_parts.next();
                let (Some(session_id), Some(server_id), Some(tool_name)) =
                    (rest_parts.next(), rest_parts.next(), rest_parts.next())
                else {
                    return Err(
                        "usage: /mcp-call <session_id> <server_id> <tool_name> [json_args]"
                            .to_owned(),
                    );
                };
                let args_raw = rest_parts.next().map(str::trim).filter(|s| !s.is_empty());
                let arguments_json = Some(args_raw.unwrap_or("{}").to_owned());
                let mut resp = self.mcp_call(&McpCallReq {
                    session_id: session_id.to_owned(),
                    server_id: server_id.to_owned(),
                    tool_name: tool_name.to_owned(),
                    arguments_json,
                    agent_mode: Some("build".to_owned()),
                    action_risk: None,
                    tainted_by_untrusted_read: false,
                    action_consumes_tainted_input: false,
                    human_approved: false,
                    expected_schema_digest_hex: None,
                })?;
                scrub_mcp_call(&mut resp, app);
                let summary = app.scrub_text(&format!(
                    "[srxd] mcp call ok={} tool={}/{} verdict={} redacted={} ({} ms): {}",
                    resp.ok,
                    resp.server_id,
                    resp.tool_name,
                    resp.policy_verdict,
                    resp.redacted_secrets,
                    resp.elapsed_ms,
                    resp.result_json
                ));
                app.worker_diag.last_diagnostic = Some(summary.clone());
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/verify-self-test" => {
                let resp = self.verify_self_test()?;
                let scrubbed = app.scrub_text(&resp.summary);
                let summary = format!(
                    "[srxd] verify self-test ok={} ({} ms): {scrubbed}",
                    resp.ok, resp.elapsed_ms
                );
                app.worker_diag.last_diagnostic = Some(summary.clone());
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/relay-probe" => {
                let resp = self.relay_probe()?;
                let scrubbed = app.scrub_text(&resp.summary);
                let summary = format!(
                    "[srxd] relay probe ok={} ({:?}): {scrubbed}",
                    resp.ok, resp.egress_tier
                );
                app.worker_diag.last_diagnostic = Some(summary.clone());
                app.push_chat_line(&summary);
                Ok(summary)
            }
            _ => Err(
                "usage: /workers, /mcp, /mcp-probe [server_id], /mcp-grants [session_id] [server_id], /mcp-grant <session_id> <server_id> <tool_name> [max_risk] [ttl_secs], /mcp-revoke <session_id> [server_id] [tool_name], /mcp-call <session_id> <server_id> <tool_name> [json_args], /verify-self-test, or /relay-probe"
                    .to_owned(),
            ),
        }
    }

    /// Executes control-plane slash commands (`/wt-*`, `/pty-*`, `/approve`, `/deny`, `/gates`, `/gate-resolve`).
    pub fn dispatch_control_slash(&self, app: &mut TuiApp, line: &str) -> Result<String, String> {
        let trimmed = line.trim();
        let (cmd, rest) = trimmed
            .split_once(char::is_whitespace)
            .map(|(c, r)| (c, r.trim()))
            .unwrap_or((trimmed, ""));
        match cmd {
            "/wt-create" => {
                let req = parse_wt_create_slash_args(rest)?;
                let rec = self.create_worktree(&req)?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let summary = app.scrub_text(&format!(
                    "[srxd] wt created id={} slug={} branch={} state={} cow={}",
                    rec.id,
                    rec.slug,
                    rec.branch,
                    rec.card_state.as_str(),
                    req.cow_seed
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/wt-card" => {
                let req = parse_wt_card_slash_args(rest)?;
                let rec = self.update_worktree_card(&req)?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let summary = app.scrub_text(&format!(
                    "[srxd] wt updated id={} slug={} state={}",
                    rec.id,
                    rec.slug,
                    rec.card_state.as_str()
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/wt-remove" => {
                let req = parse_wt_remove_slash_args(rest)?;
                self.remove_worktree(&req)?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let summary = app.scrub_text(&format!(
                    "[srxd] wt removed id={} force={}",
                    req.id, req.force
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/pty-spawn" => {
                let program = if rest.is_empty() {
                    None
                } else {
                    Some(rest.to_owned())
                };
                let info = self.spawn_session(&SessionSpawnReq {
                    worktree_id: None,
                    cwd: None,
                    program,
                    args: Vec::new(),
                    cols: Some(120),
                    rows: Some(36),
                })?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let summary = app.scrub_text(&format!(
                    "[srxd] pty spawned id={} program={} pid={}",
                    info.session_id, info.program, info.pid
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/pty-write" => {
                let Some((sid, payload)) = rest.split_once(char::is_whitespace) else {
                    return Err("usage: /pty-write <session_id> <text...>".to_owned());
                };
                let text = payload.trim();
                if text.is_empty() {
                    return Err("usage: /pty-write <session_id> <text...>".to_owned());
                }
                let mut data_utf8 = text.to_owned();
                data_utf8.push('\n');
                if data_utf8.len() > 4096 {
                    return Err("pty write payload exceeds 4096 bytes".to_owned());
                }
                self.write_session(&SessionWriteReq {
                    session_id: sid.to_owned(),
                    data_utf8,
                })?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let summary =
                    app.scrub_text(&format!("[srxd] pty wrote {} bytes to {sid}", text.len() + 1));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/pty-read" => {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                let sid = parts
                    .first()
                    .copied()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "usage: /pty-read <session_id> [after_seq]".to_owned())?;
                let explicit_after = match parts.get(1) {
                    Some(raw) => Some(
                        raw.parse::<u64>()
                            .map_err(|_| format!("invalid after_seq '{raw}'"))?,
                    ),
                    None => None,
                };
                let mut tracker = {
                    let guard = self.pty_cursors.lock().unwrap_or_else(|e| e.into_inner());
                    guard.get(sid).copied().unwrap_or_default()
                };
                if let Some(after_seq) = explicit_after {
                    // Explicit cursor overrides tracked offset while keeping adopted generation.
                    let expected_gen = tracker.expected_generation();
                    let mut seeded = srx_kit::TerminalCursorTracker::new();
                    if let Some(g) = expected_gen {
                        let _ = seeded.apply(&srx_proto::SessionReadV2Resp {
                            session_id: sid.to_owned(),
                            generation: g,
                            next_seq: after_seq,
                            oldest_available_seq: 0,
                            truncated: false,
                            data_utf8: String::new(),
                            alive: true,
                            exit_code: None,
                        });
                    }
                    tracker = seeded;
                }
                let (resp, update) = self.read_session_v2(sid, &mut tracker, Some(4096))?;
                {
                    let mut guard = self.pty_cursors.lock().unwrap_or_else(|e| e.into_inner());
                    guard.insert(sid.to_owned(), tracker);
                }
                let scrubbed = app.scrub_text(&resp.data_utf8);
                let single_line = sanitize_chat_excerpt(&scrubbed, 512);
                let resync_tag = match update {
                    srx_kit::CursorUpdate::Reset(reason) => format!(" [resync={reason:?}]"),
                    _ => String::new(),
                };
                let summary = app.scrub_text(&format!(
                    "[srxd] pty read id={sid} gen={} next_seq={} alive={}{resync_tag}: {single_line}",
                    resp.generation, resp.next_seq, resp.alive
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/pty-kill" => {
                let sid = rest
                    .split_whitespace()
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "usage: /pty-kill <session_id>".to_owned())?;
                self.kill_session(&SessionKillReq {
                    session_id: sid.to_owned(),
                })?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let summary = app.scrub_text(&format!("[srxd] pty killed id={sid}"));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/approve" | "/deny" => {
                let allow = cmd == "/approve";
                let (approval_id, note) = match rest.split_once(char::is_whitespace) {
                    Some((id, n)) => {
                        let trimmed_note = n.trim();
                        (
                            id,
                            (!trimmed_note.is_empty()).then(|| trimmed_note.to_owned()),
                        )
                    }
                    None => (rest, None),
                };
                if approval_id.trim().is_empty() {
                    return Err(format!("usage: {cmd} <approval_id> [note...]"));
                }
                let rec = self.decide_approval(&ApprovalDecideReq {
                    approval_id: approval_id.to_owned(),
                    allow,
                    actor: "tui-operator".to_owned(),
                    note,
                    payload_blake3: None,
                })?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let summary = app.scrub_text(&format!(
                    "[srxd] approval id={} status={} title={}",
                    rec.id, rec.status, rec.title
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/gates" => {
                let run_id = rest
                    .split_whitespace()
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "usage: /gates <run_id>".to_owned())?;
                let gates = self.list_gates(run_id)?;
                let mut parts = Vec::new();
                for g in gates.iter().take(8) {
                    let st = match g.status {
                        GateStatus::Open => "open",
                        GateStatus::Resolved => "resolved",
                    };
                    let dec = g.decision.as_deref().unwrap_or("-");
                    parts.push(format!("{} [{st}:{dec}] {}", g.id, g.question));
                }
                let body = if parts.is_empty() {
                    "none".to_owned()
                } else {
                    parts.join(" | ")
                };
                let summary = app.scrub_text(&format!(
                    "[srxd] gates run={run_id} count={}: {body}",
                    gates.len()
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/gate-resolve" => {
                let req = parse_gate_resolve_slash_args(rest)?;
                let resp = self.resolve_gate(&req)?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let st = match resp.gate.status {
                    GateStatus::Open => "open",
                    GateStatus::Resolved => "resolved",
                };
                let summary = app.scrub_text(&format!(
                    "[srxd] gate id={} status={st} decision={} conflict={}",
                    resp.gate.id,
                    resp.gate.decision.as_deref().unwrap_or("-"),
                    resp.conflict
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/orca" => {
                let runs = self.list_runs()?;
                let worktrees = self.list_worktrees()?;
                let (task_count, worker_count) = if let Some(first_run) = runs.first() {
                    (
                        self.list_tasks(&first_run.id).map(|t| t.len()).unwrap_or(0),
                        self.list_workers(&first_run.id)
                            .map(|w| w.len())
                            .unwrap_or(0),
                    )
                } else {
                    (0, 0)
                };
                let summary = app.scrub_text(&format!(
                    "[srxd] orca runs={} worktrees={} tasks_first_run={} workers_first_run={} (selectors: @all @idle @worktree:<id>)",
                    runs.len(),
                    worktrees.len(),
                    task_count,
                    worker_count
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/run-create" => {
                let req = parse_run_create_slash_args(rest)?;
                let rec = self.create_run(&req)?;
                let summary = app.scrub_text(&format!(
                    "[srxd] run created id={} name={} status={}",
                    rec.id, rec.name, rec.status
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/runs" => {
                let runs = self.list_runs()?;
                let preview = runs
                    .iter()
                    .take(10)
                    .map(|r| format!("{} [{}] {}", r.id, r.status, r.name))
                    .collect::<Vec<_>>()
                    .join(" | ");
                let body = if preview.is_empty() {
                    "empty".to_owned()
                } else {
                    preview
                };
                let summary = app.scrub_text(&format!("[srxd] runs count={}: {body}", runs.len()));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/wt-list" => {
                let wts = self.list_worktrees()?;
                let preview = wts
                    .iter()
                    .take(10)
                    .map(|w| {
                        format!(
                            "{} [{}] {} ({})",
                            w.id,
                            w.card_state.as_str(),
                            w.slug,
                            w.branch
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                let body = if preview.is_empty() {
                    "empty".to_owned()
                } else {
                    preview
                };
                let summary =
                    app.scrub_text(&format!("[srxd] worktrees count={}: {body}", wts.len()));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/run-update" => {
                let req = parse_run_update_slash_args(rest)?;
                let rec = self.update_run(&req)?;
                let summary = app.scrub_text(&format!(
                    "[srxd] run updated id={} name={} status={}",
                    rec.id, rec.name, rec.status
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/run-stop" | "/run-resume" | "/run-complete" => {
                let run_id = parse_run_id_only_slash_args(rest, cmd)?;
                let status = match cmd {
                    "/run-stop" => "stopped",
                    "/run-resume" => "active",
                    _ => "completed",
                };
                let rec = self.update_run(&RunUpdateReq {
                    run_id,
                    status: status.to_owned(),
                })?;
                let summary = app.scrub_text(&format!(
                    "[srxd] run updated id={} name={} status={}",
                    rec.id, rec.name, rec.status
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/inbox" => {
                let req = parse_inbox_check_slash_args(rest)?;
                let msgs = self.check_mailbox(&req)?;
                let preview = msgs
                    .iter()
                    .take(5)
                    .map(|m| format!("{}: {}", m.sender, m.body))
                    .collect::<Vec<_>>()
                    .join(" | ");
                let body = if preview.is_empty() {
                    "empty".to_owned()
                } else {
                    preview
                };
                let summary = app.scrub_text(&format!(
                    "[srxd] inbox run={} to={} mark_read={} count={}: {body}",
                    req.run_id,
                    req.recipient,
                    req.mark_read,
                    msgs.len()
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/inbox-send" => {
                let req = parse_inbox_send_slash_args(rest)?;
                let msg = self.send_mailbox(&req)?;
                let summary = app.scrub_text(&format!(
                    "[srxd] inbox sent id={} run={} to={}",
                    msg.id, req.run_id, req.recipient
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/task-create" => {
                let req = parse_task_create_slash_args(rest)?;
                let rec = self.create_task(&req)?;
                let summary = app.scrub_text(&format!(
                    "[srxd] task created id={} run={} status={} title={}",
                    rec.id,
                    rec.run_id,
                    rec.status.as_str(),
                    rec.title
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/task-update" => {
                let req = parse_task_update_slash_args(rest)?;
                let rec = self.update_task(&req)?;
                let note_suffix = rec
                    .note
                    .as_deref()
                    .map(|n| format!(" note={n}"))
                    .unwrap_or_default();
                let summary = app.scrub_text(&format!(
                    "[srxd] task updated id={} run={} status={}{note_suffix}",
                    rec.id,
                    rec.run_id,
                    rec.status.as_str()
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/tasks" => {
                let run_id = match parse_optional_run_id_slash_args(rest, "usage: /tasks [run_id]")?
                {
                    Some(explicit) => explicit,
                    None => self
                        .list_runs()?
                        .into_iter()
                        .next()
                        .map(|r| r.id)
                        .ok_or_else(|| "no active runs (usage: /tasks <run_id>)".to_owned())?,
                };
                let tasks = self.list_tasks(&run_id)?;
                let preview = tasks
                    .iter()
                    .take(10)
                    .map(|t| format!("{} [{}] {}", t.id, t.status.as_str(), t.title))
                    .collect::<Vec<_>>()
                    .join(" | ");
                let body = if preview.is_empty() {
                    "empty".to_owned()
                } else {
                    preview
                };
                let summary = app.scrub_text(&format!(
                    "[srxd] tasks run={run_id} count={}: {body}",
                    tasks.len()
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/gate-create" => {
                let req = parse_gate_create_slash_args(rest)?;
                let rec = self.create_gate(&req)?;
                let summary = app.scrub_text(&format!(
                    "[srxd] gate created id={} run={} status={:?}",
                    rec.id, rec.run_id, rec.status
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/worker-start" => {
                let req = parse_worker_start_slash_args(rest)?;
                let disp = self.start_worker(&req)?;
                let summary = app.scrub_text(&format!(
                    "[srxd] worker started dispatch={} task={} agent={} status={}",
                    disp.dispatch_id, disp.task_id, disp.agent, disp.status
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/worker-done" => {
                let req = parse_worker_done_slash_args(rest)?;
                let disp = self.finish_worker(&req)?;
                let summary = app.scrub_text(&format!(
                    "[srxd] worker settled dispatch={} task={} status={}",
                    disp.dispatch_id, disp.task_id, disp.status
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/worker-list" => {
                let run_id =
                    match parse_optional_run_id_slash_args(rest, "usage: /worker-list [run_id]")? {
                        Some(explicit) => explicit,
                        None => self
                            .list_runs()?
                            .into_iter()
                            .next()
                            .map(|r| r.id)
                            .ok_or_else(|| {
                                "no active runs (usage: /worker-list <run_id>)".to_owned()
                            })?,
                    };
                let workers = self.list_workers(&run_id)?;
                let preview = workers
                    .iter()
                    .take(10)
                    .map(|w| {
                        format!(
                            "{} [{}] {} task={}",
                            w.dispatch_id, w.status, w.agent, w.task_id
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                let body = if preview.is_empty() {
                    "empty".to_owned()
                } else {
                    preview
                };
                let summary = app.scrub_text(&format!(
                    "[srxd] workers run={run_id} count={}: {body}",
                    workers.len()
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            _ => Err(
                "usage: /wt-create, /wt-list, /wt-card, /wt-remove, /pty-spawn, /pty-write, /pty-read, /pty-kill, /approve, /deny, /gates, /gate-create, /gate-resolve, /orca, /run-create, /runs, /run-update, /run-stop, /run-resume, /run-complete, /task-create, /task-update, /tasks, /inbox, /inbox-send, /worker-start, /worker-done, or /worker-list"
                    .to_owned(),
            ),
        }
    }

    #[cfg(unix)]
    fn call_empty_json<Resp: serde::de::DeserializeOwned>(
        &self,
        kind: u16,
    ) -> Result<Resp, String> {
        self.call_json_empty(kind)
    }

    #[cfg(unix)]
    fn call_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        kind: u16,
        req: &Req,
    ) -> Result<Resp, String> {
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        self.with_client(|client| {
            let raw = client
                .call_raw(kind, body.clone())
                .map_err(|e| e.to_string())?;
            serde_json::from_slice(&raw).map_err(|e| format!("invalid srxd response JSON: {e}"))
        })
    }

    #[cfg(unix)]
    fn call_raw_ack<Req: serde::Serialize>(&self, kind: u16, req: &Req) -> Result<(), String> {
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        self.with_client(|client| {
            let _ = client
                .call_raw(kind, body.clone())
                .map_err(|e| e.to_string())?;
            Ok(())
        })
    }

    #[cfg(unix)]
    fn call_postcard<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        kind: u16,
        req: &Req,
    ) -> Result<Resp, String> {
        let body = postcard::to_allocvec(req).map_err(|e| e.to_string())?;
        self.with_client(|client| {
            let raw = client
                .call_raw(kind, body.clone())
                .map_err(|e| e.to_string())?;
            postcard::from_bytes(&raw).map_err(|e| format!("invalid srxd postcard response: {e}"))
        })
    }

    /// Queries active `srx-ptc` worker status over Client-plane IPC (`0x0333`).
    #[cfg(unix)]
    pub fn ptc_status(
        &self,
        req: &srx_proto::PtcStatusReq,
    ) -> Result<srx_proto::PtcStatusRep, String> {
        self.call_postcard(srx_proto::CMD_PTC_STATUS, req)
    }

    /// Cancels an active `srx-ptc` script over Client-plane IPC (`0x0332`).
    #[cfg(unix)]
    pub fn ptc_cancel(&self, req: &srx_proto::PtcCancelReq) -> Result<(), String> {
        let body = postcard::to_allocvec(req).map_err(|e| e.to_string())?;
        self.with_client(|client| {
            let _ = client
                .call_raw(srx_proto::CMD_PTC_CANCEL, body.clone())
                .map_err(|e| e.to_string())?;
            Ok(())
        })
    }

    /// Resumes or denies a suspended `srx-ptc` checkpoint over Client-plane IPC (`0x0331`).
    #[cfg(unix)]
    pub fn ptc_resume(
        &self,
        req: &srx_proto::PtcResumeReq,
    ) -> Result<srx_proto::PtcRunRep, String> {
        self.call_postcard(srx_proto::CMD_PTC_RESUME, req)
    }

    /// Rolls back a completed mutating `srx-ptc` run over Client-plane IPC (`0x033D`).
    #[cfg(unix)]
    pub fn ptc_rollback(
        &self,
        req: &srx_proto::PtcRollbackReq,
    ) -> Result<srx_proto::PtcRollbackRep, String> {
        self.call_postcard(srx_proto::CMD_PTC_ROLLBACK, req)
    }

    /// Reads one scrubbed spilled `CAS` output span over Client-plane IPC (`0x033E`).
    #[cfg(unix)]
    pub fn ptc_read_span(
        &self,
        req: &srx_proto::PtcReadSpanReq,
    ) -> Result<srx_proto::PtcReadSpanRep, String> {
        self.call_postcard(srx_proto::CMD_PTC_READ_SPAN, req)
    }
}

fn parse_worktree_card_state(raw: &str) -> Result<WorktreeCardState, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "todo" => Ok(WorktreeCardState::Todo),
        "in-progress" | "in_progress" => Ok(WorktreeCardState::InProgress),
        "in-review" | "in_review" => Ok(WorktreeCardState::InReview),
        "completed" | "done" => Ok(WorktreeCardState::Completed),
        other => Err(format!(
            "invalid worktree state '{other}'; expected todo, in-progress, in-review, or completed"
        )),
    }
}

fn sanitize_chat_excerpt(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let piece = if ch == '\r' {
            continue;
        } else if ch == '\n' || ch == '\t' {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        if out.len() + piece.len_utf8() > max_bytes {
            break;
        }
        out.push(piece);
    }
    out.trim().to_owned()
}

impl DaemonBridge {
    /// Rasterizes a confined workspace media preview via `srxd` (`CMD_MEDIA_RENDER_PREVIEW`, `0x00D8`).
    #[cfg(unix)]
    pub fn media_render_preview(
        &self,
        req: &srx_proto::MediaRenderPreviewReq,
    ) -> Result<srx_proto::MediaRenderPreviewResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let payload = serde_json::to_vec(req).map_err(|e| format!("encode request failed: {e}"))?;
        let bytes = client
            .call_raw(srx_proto::CMD_MEDIA_RENDER_PREVIEW, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid CMD_MEDIA_RENDER_PREVIEW JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn media_render_preview(
        &self,
        _req: &srx_proto::MediaRenderPreviewReq,
    ) -> Result<srx_proto::MediaRenderPreviewResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Resizes the isolated browser viewport via `srxd` (`CMD_BROWSER_RESIZE`, `0x00C6`).
    #[cfg(unix)]
    pub fn browser_resize(
        &self,
        req: &srx_proto::BrowserResizeReq,
    ) -> Result<srx_proto::BrowserViewportResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let payload = serde_json::to_vec(req).map_err(|e| format!("encode request failed: {e}"))?;
        let bytes = client
            .call_raw(srx_proto::CMD_BROWSER_RESIZE, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid CMD_BROWSER_RESIZE JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn browser_resize(
        &self,
        _req: &srx_proto::BrowserResizeReq,
    ) -> Result<srx_proto::BrowserViewportResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Dispatches validated browser input via `srxd` (`CMD_BROWSER_INPUT`, `0x00C7`).
    #[cfg(unix)]
    pub fn browser_input(
        &self,
        req: &srx_proto::BrowserInputReq,
    ) -> Result<srx_proto::BrowserInputResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let payload = serde_json::to_vec(req).map_err(|e| format!("encode request failed: {e}"))?;
        let bytes = client
            .call_raw(srx_proto::CMD_BROWSER_INPUT, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid CMD_BROWSER_INPUT JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn browser_input(
        &self,
        _req: &srx_proto::BrowserInputReq,
    ) -> Result<srx_proto::BrowserInputResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Steps isolated browser history via `srxd` (`CMD_BROWSER_HISTORY`, `0x00C8`).
    #[cfg(unix)]
    pub fn browser_history(
        &self,
        req: &srx_proto::BrowserHistoryReq,
    ) -> Result<srx_proto::BrowserHistoryResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let payload = serde_json::to_vec(req).map_err(|e| format!("encode request failed: {e}"))?;
        let bytes = client
            .call_raw(srx_proto::CMD_BROWSER_HISTORY, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid CMD_BROWSER_HISTORY JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn browser_history(
        &self,
        _req: &srx_proto::BrowserHistoryReq,
    ) -> Result<srx_proto::BrowserHistoryResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Closes an isolated browser profile via `srxd` (`CMD_BROWSER_CLOSE`, `0x00C9`).
    #[cfg(unix)]
    pub fn browser_close(
        &self,
        req: &srx_proto::BrowserCloseReq,
    ) -> Result<srx_proto::BrowserCloseResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let payload = serde_json::to_vec(req).map_err(|e| format!("encode request failed: {e}"))?;
        let bytes = client
            .call_raw(srx_proto::CMD_BROWSER_CLOSE, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid CMD_BROWSER_CLOSE JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn browser_close(
        &self,
        _req: &srx_proto::BrowserCloseReq,
    ) -> Result<srx_proto::BrowserCloseResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Toggles or queries Design Mode overlays via `srxd` (`CMD_DESIGN_OVERLAY_STATE`, `0x00EF`).
    #[cfg(unix)]
    pub fn design_overlay_state(
        &self,
        req: &srx_proto::DesignOverlayToggleReq,
    ) -> Result<srx_proto::DesignOverlayStateResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let payload = serde_json::to_vec(req).map_err(|e| format!("encode request failed: {e}"))?;
        let bytes = client
            .call_raw(srx_proto::CMD_DESIGN_OVERLAY_STATE, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid CMD_DESIGN_OVERLAY_STATE JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn design_overlay_state(
        &self,
        _req: &srx_proto::DesignOverlayToggleReq,
    ) -> Result<srx_proto::DesignOverlayStateResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Resolves a workspace Source Map v3 location via `srxd` (`CMD_DESIGN_SOURCEMAP_RESOLVE`, `0x00F0`).
    #[cfg(unix)]
    pub fn design_sourcemap_resolve(
        &self,
        req: &srx_proto::DesignSourcemapResolveReq,
    ) -> Result<srx_proto::DesignSourcemapResolveResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let payload = serde_json::to_vec(req).map_err(|e| format!("encode request failed: {e}"))?;
        let bytes = client
            .call_raw(srx_proto::CMD_DESIGN_SOURCEMAP_RESOLVE, payload)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid CMD_DESIGN_SOURCEMAP_RESOLVE JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn design_sourcemap_resolve(
        &self,
        _req: &srx_proto::DesignSourcemapResolveReq,
    ) -> Result<srx_proto::DesignSourcemapResolveResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Lists installed plugins over `srxd` IPC (`0x0F01`, `FF-169`).
    #[cfg(unix)]
    pub fn list_plugins(&self) -> Result<srx_proto::PluginListResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_LIST, Vec::new())
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid PLUGIN_LIST JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn list_plugins(&self) -> Result<srx_proto::PluginListResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Explains one plugin's Cedar decision and CRL state over `srxd` IPC (`0x0F08`, `FF-169`).
    #[cfg(unix)]
    pub fn explain_plugin(&self, plugin_id: &str) -> Result<srx_proto::PluginExplainResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_EXPLAIN, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid PLUGIN_EXPLAIN JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn explain_plugin(&self, _plugin_id: &str) -> Result<srx_proto::PluginExplainResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Lists active validated plugin `UiSlotTree` entries over `srxd` IPC (`0x0F0B`, `FF-169`).
    #[cfg(unix)]
    pub fn list_plugin_slots(&self) -> Result<srx_proto::PluginUiSlotListResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_UI_SLOT_LIST, Vec::new())
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid PLUGIN_UI_SLOT_LIST JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn list_plugin_slots(&self) -> Result<srx_proto::PluginUiSlotListResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Enables an installed plugin over `srxd` IPC (`0x0F03`, `FF-169`).
    #[cfg(unix)]
    pub fn enable_plugin(&self, plugin_id: &str) -> Result<srx_proto::PluginActionResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_ENABLE, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid PLUGIN_ENABLE JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn enable_plugin(&self, _plugin_id: &str) -> Result<srx_proto::PluginActionResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Disables an active plugin over `srxd` IPC (`0x0F04`, `FF-169`).
    #[cfg(unix)]
    pub fn disable_plugin(&self, plugin_id: &str) -> Result<srx_proto::PluginActionResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_DISABLE, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid PLUGIN_DISABLE JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn disable_plugin(&self, _plugin_id: &str) -> Result<srx_proto::PluginActionResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Revokes a plugin monotonically over `srxd` IPC (`0x0F07`, `FF-169`).
    #[cfg(unix)]
    pub fn revoke_plugin(
        &self,
        plugin_id: &str,
        reason: &str,
        epoch: u64,
    ) -> Result<srx_proto::PluginActionResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let body = serde_json::to_vec(&srx_proto::PluginRevokeReq {
            target_kind: srx_proto::PluginRevocationTargetKind::PluginId,
            target_value: plugin_id.to_owned(),
            epoch,
            reason: reason.to_owned(),
            tap_id: "tui-operator".to_owned(),
            expires_ns: None,
        })
        .map_err(|e| e.to_string())?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_REVOKE, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid PLUGIN_REVOKE JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn revoke_plugin(
        &self,
        _plugin_id: &str,
        _reason: &str,
        _epoch: u64,
    ) -> Result<srx_proto::PluginActionResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Removes (uninstalls and purges) an installed plugin over `srxd` IPC (`0x0F05`, `FF-169`).
    #[cfg(unix)]
    pub fn remove_plugin(&self, plugin_id: &str) -> Result<srx_proto::PluginActionResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_REMOVE, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid PLUGIN_REMOVE JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn remove_plugin(&self, _plugin_id: &str) -> Result<srx_proto::PluginActionResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Records a human repository plugin approval over `srxd` IPC (`0x0F06`, `FF-169`).
    #[cfg(unix)]
    pub fn approve_plugin(
        &self,
        req: &srx_proto::PluginApproveReq,
    ) -> Result<srx_proto::PluginActionResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_APPROVE, body)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid PLUGIN_APPROVE JSON: {e}"))
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn approve_plugin(
        &self,
        _req: &srx_proto::PluginApproveReq,
    ) -> Result<srx_proto::PluginActionResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Searches verified marketplace snapshots or display shards over `srxd` IPC (`0x0F81`).
    #[cfg(unix)]
    pub fn search_marketplace(
        &self,
        req: &srx_proto::MarketSearchReq,
    ) -> Result<srx_proto::MarketSearchResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let bytes = client
            .call_raw(rpc_kind::MARKET_SEARCH, body)
            .map_err(|e| e.to_string())?;
        let mut resp: srx_proto::MarketSearchResp = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid MARKET_SEARCH JSON: {e}"))?;
        sanitize_market_search_resp(&mut resp);
        Ok(resp)
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn search_marketplace(
        &self,
        _req: &srx_proto::MarketSearchReq,
    ) -> Result<srx_proto::MarketSearchResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }

    /// Lists committed marketplace display shards over `srxd` IPC (`0x0F82`).
    #[cfg(unix)]
    pub fn list_marketplace_shards(&self) -> Result<srx_proto::MarketShardListResp, String> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| format!("cannot connect to srxd: {e}"))?;
        let bytes = client
            .call_raw(rpc_kind::MARKET_SHARD_LIST, Vec::new())
            .map_err(|e| e.to_string())?;
        let mut resp: srx_proto::MarketShardListResp = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid MARKET_SHARD_LIST JSON: {e}"))?;
        for s in &mut resp.shards {
            sanitize_market_shard_dto(s);
        }
        Ok(resp)
    }

    /// Returns an explicit error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn list_marketplace_shards(&self) -> Result<srx_proto::MarketShardListResp, String> {
        Err("daemon IPC unavailable on this platform".to_owned())
    }
}

#[cfg(unix)]
fn sanitize_market_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !srx_proto::is_invisible_or_control(c))
        .collect()
}

#[cfg(unix)]
fn sanitize_market_shard_dto(s: &mut srx_proto::MarketShardInfoDto) {
    s.shard_id = sanitize_market_text(&s.shard_id);
    s.facet = sanitize_market_text(&s.facet);
    s.sha256 = sanitize_market_text(&s.sha256);
}

#[cfg(unix)]
fn sanitize_market_search_resp(resp: &mut srx_proto::MarketSearchResp) {
    resp.tap = sanitize_market_text(&resp.tap);
    resp.source = sanitize_market_text(&resp.source);
    for row in &mut resp.rows {
        row.coordinate = sanitize_market_text(&row.coordinate);
        row.id = sanitize_market_text(&row.id);
        row.class = sanitize_market_text(&row.class);
        row.version = sanitize_market_text(&row.version);
        row.summary = sanitize_market_text(&row.summary);
        row.license_spdx = sanitize_market_text(&row.license_spdx);
        row.trust_tier = sanitize_market_text(&row.trust_tier);
        row.status = sanitize_market_text(&row.status);
        row.sha256 = sanitize_market_text(&row.sha256);
        row.install_command = row.install_command.take().map(|c| sanitize_market_text(&c));
    }
    for s in &mut resp.shards {
        sanitize_market_shard_dto(s);
    }
}

fn parse_action_risk(raw: &str) -> Result<ActionRisk, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read-only" | "readonly" => Ok(ActionRisk::ReadOnly),
        "local-reversible" => Ok(ActionRisk::LocalReversible),
        "local-state-write" => Ok(ActionRisk::LocalStateWrite),
        "network-read" => Ok(ActionRisk::NetworkRead),
        "external-mutation" => Ok(ActionRisk::ExternalMutation),
        "destructive" | "destructive-or-privilege" => Ok(ActionRisk::DestructiveOrPrivilege),
        other => Err(format!(
            "invalid action risk '{other}'; expected read-only, local-reversible, local-state-write, network-read, external-mutation, or destructive"
        )),
    }
}

fn scrub_mcp_grant(grant: &mut McpGrantDto, app: &TuiApp) {
    grant.session_id = app.scrub_text(&grant.session_id);
    grant.server_id = app.scrub_text(&grant.server_id);
    grant.tool_name = app.scrub_text(&grant.tool_name);
    grant.schema_digest_hex = app.scrub_text(&grant.schema_digest_hex);
    grant.tool_fingerprint_hex = app.scrub_text(&grant.tool_fingerprint_hex);
}

fn scrub_mcp_call(call: &mut McpCallResp, app: &TuiApp) {
    call.session_id = app.scrub_text(&call.session_id);
    call.server_id = app.scrub_text(&call.server_id);
    call.tool_name = app.scrub_text(&call.tool_name);
    call.policy_verdict = app.scrub_text(&call.policy_verdict);
    call.result_json = app.scrub_text(&call.result_json);
    call.error = call.error.take().map(|e| app.scrub_text(&e));
    call.stderr_tail = call.stderr_tail.take().map(|s| app.scrub_text(&s));
}

fn scrub_mcp_status(mcp: &mut McpStatusResp, app: &TuiApp) {
    mcp.protocol_version = app.scrub_text(&mcp.protocol_version);
    mcp.last_diagnostic = mcp.last_diagnostic.take().map(|d| app.scrub_text(&d));
    for srv in &mut mcp.servers {
        srv.lifecycle = app.scrub_text(&srv.lifecycle);
        srv.last_error = srv.last_error.take().map(|e| app.scrub_text(&e));
        srv.stderr_tail = srv.stderr_tail.take().map(|s| app.scrub_text(&s));
    }
    for tool in &mut mcp.tools {
        tool.name = app.scrub_text(&tool.name);
        tool.description = app.scrub_text(&tool.description);
    }
}

/// Formats a pending approval summary including `(id, thread, digest, risk)` when available.
/// Synchronizes `app.approval_modal` with the highest-priority pending daemon approval.
///
/// Prefers a pending approval tied to `app.active_chat_session_id`, preserves selection/dwell/minimized
/// state for the same approval ID, leaves non-daemon local modals untouched, and clears daemon-backed
/// modals once settled.
pub fn sync_pending_approval_modal(app: &mut TuiApp, approvals: &[PendingApprovalRecord]) -> bool {
    let active_sid = app.active_chat_session_id.as_deref();
    let top = approvals
        .iter()
        .find(|a| {
            a.status == "pending" && active_sid.is_some() && a.session_id.as_deref() == active_sid
        })
        .or_else(|| approvals.iter().find(|a| a.status == "pending"));
    match top {
        Some(rec) => {
            if app
                .approval_modal
                .as_ref()
                .and_then(|m| m.daemon_approval_id.as_deref())
                == Some(rec.id.as_str())
            {
                return false;
            }
            if app.approval_modal.is_none()
                || app
                    .approval_modal
                    .as_ref()
                    .is_some_and(|m| m.daemon_approval_id.is_some())
            {
                app.approval_modal = Some(crate::ApprovalModal::from_pending_record(rec));
                return true;
            }
            false
        }
        None => {
            if app
                .approval_modal
                .as_ref()
                .is_some_and(|m| m.daemon_approval_id.is_some())
            {
                app.approval_modal = None;
                return true;
            }
            false
        }
    }
}

pub fn format_pending_approval_summary(
    pending_count: usize,
    top: Option<&PendingApprovalRecord>,
) -> String {
    match top {
        Some(ap) => {
            let thread = ap
                .thread_id
                .as_deref()
                .or(ap.session_id.as_deref())
                .unwrap_or("unbound");
            let digest = ap.action_digest.as_deref().unwrap_or("none");
            let risk = ap.action_risk.as_deref().unwrap_or("unspecified");
            format!(
                "[srxd] {pending_count} pending approval(s) [id={} thread={thread} digest={digest} risk={risk}]",
                ap.id
            )
        }
        None => format!("[srxd] {pending_count} pending approval(s)"),
    }
}

const MAX_TUI_SKILL_BYTES: u64 = 64 * 1024;
/// Built-in Orca parity skill topics served directly from the binary.
pub const TUI_BUILTIN_SKILL_TOPICS: &[(&str, &str)] = &[
    (
        "orchestration",
        "Use `srx worker start <run> <task> <agent> [--on <server>] [--inject <prompt>]`, `srx worker list --run <run>`, and `srx inbox ask` (`@all`, `@idle`, `@worktree:<id>`). TUI slash commands: `/run-create`, `/runs`, `/run-update`, `/task-create`, `/task-update`, `/tasks`, `/worker-start`, `/worker-list`, `/worker-done`.",
    ),
    (
        "worktrees",
        "Create isolated copy-on-write Git worktrees with `srx worktree create <slug> --cow` (falls back cleanly when `.gitmodules` exists).",
    ),
    (
        "terminals",
        "Run multi-PTY decks backed by `alacritty_terminal` with `OSC 7501` status and session fork support.",
    ),
    (
        "gates",
        "Create, list, and resolve decision gates via `/gate-create <run_id> <question>`, `/gates <run_id>`, and `/gate-resolve <gate_id> <decision>`. Open task-scoped gates block worker dispatch until resolved.",
    ),
    (
        "pairing",
        "Pair companion devices with single-use tickets (`srx connect --qr`, `srx pair approve <device_id>`); TV kiosk stays read-only.",
    ),
    (
        "security",
        "Default to `AirgapLocal` egress, fail-closed Cedar policy, OS confinement, and OS keyring pointers (`keychain://`).",
    ),
    (
        "import-orca",
        "Import `orca.yaml` passively with `srx import orca <path>` (dry-run default, `--write` for `0600` output, `auto_run_denied = true`).",
    ),
];

/// Parses `/wt-create <slug> [branch] [base_ref] [--cow]`.
pub fn parse_wt_create_slash_args(rest: &str) -> Result<WorktreeCreateReq, String> {
    let usage = "usage: /wt-create <slug> [branch] [base_ref] [--cow]";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid wt-create arguments — {usage}"));
    }
    let mut cow_seed = false;
    let mut positional: Vec<&str> = Vec::new();
    for tok in rest.split_whitespace() {
        if tok == "--cow" {
            cow_seed = true;
        } else if tok.starts_with('-') {
            return Err(format!("unknown flag '{tok}' — {usage}"));
        } else {
            positional.push(tok);
        }
    }
    if positional.len() > 3 {
        return Err(format!("unexpected argument — {usage}"));
    }
    let slug = positional
        .first()
        .copied()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| usage.to_owned())?;
    validate_orca_worktree_slug(slug)?;
    let branch = match positional.get(1).copied() {
        Some(raw) => {
            validate_orca_git_ref(raw, "branch")?;
            Some(raw.to_owned())
        }
        None => None,
    };
    let base_ref = match positional.get(2).copied() {
        Some(raw) => {
            validate_orca_git_ref(raw, "base_ref")?;
            Some(raw.to_owned())
        }
        None => None,
    };
    Ok(WorktreeCreateReq {
        slug: slug.to_owned(),
        branch,
        base_ref,
        cow_seed,
    })
}

/// Parses `/wt-card <worktree_id> <todo|in-progress|in-review|completed>`.
pub fn parse_wt_card_slash_args(rest: &str) -> Result<WorktreeCardUpdateReq, String> {
    let usage = "usage: /wt-card <worktree_id> <todo|in-progress|in-review|completed>";
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 2 {
        return Err(usage.to_owned());
    }
    validate_orca_id_token(parts[0], "worktree_id", false)?;
    let card_state = parse_worktree_card_state(parts[1])?;
    Ok(WorktreeCardUpdateReq {
        id: parts[0].to_owned(),
        card_state,
    })
}

/// Parses `/wt-remove <worktree_id> [--force]`.
pub fn parse_wt_remove_slash_args(rest: &str) -> Result<WorktreeRemoveReq, String> {
    let usage = "usage: /wt-remove <worktree_id> [--force]";
    let mut force = false;
    let mut id: Option<&str> = None;
    for tok in rest.split_whitespace() {
        if tok == "--force" {
            force = true;
        } else if tok.starts_with('-') {
            return Err(format!("unknown /wt-remove flag '{tok}'; {usage}"));
        } else if id.is_none() {
            id = Some(tok);
        } else {
            return Err(usage.to_owned());
        }
    }
    let Some(id) = id else {
        return Err(usage.to_owned());
    };
    validate_orca_id_token(id, "worktree_id", false)?;
    Ok(WorktreeRemoveReq {
        id: id.to_owned(),
        force,
    })
}

/// Parses `/worker-done <task_id> <dispatch_id> <completed|failed|blocked> [summary...]`.
pub fn parse_worker_done_slash_args(rest: &str) -> Result<WorkerDoneReq, String> {
    let usage =
        "usage: /worker-done <task_id> <dispatch_id> <completed|failed|blocked> [summary...]";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid worker-done arguments — {usage}"));
    }
    let trimmed = rest.trim();
    let (task_id, after_task) = trimmed
        .split_once(char::is_whitespace)
        .ok_or_else(|| usage.to_owned())?;
    let after_task = after_task.trim_start();
    let (dispatch_id, after_dispatch) = after_task
        .split_once(char::is_whitespace)
        .ok_or_else(|| usage.to_owned())?;
    let after_dispatch = after_dispatch.trim_start();
    let (outcome_raw, summary_raw) = match after_dispatch.split_once(char::is_whitespace) {
        Some((o, s)) => (o, Some(s.trim())),
        None => (after_dispatch, None),
    };
    if task_id.is_empty() || dispatch_id.is_empty() || outcome_raw.is_empty() {
        return Err(usage.to_owned());
    }
    validate_orca_id_token(task_id, "task_id", false)?;
    validate_orca_id_token(dispatch_id, "dispatch_id", false)?;
    let outcome = match outcome_raw.to_ascii_lowercase().as_str() {
        "completed" => OrchTaskStatus::Completed,
        "failed" => OrchTaskStatus::Failed,
        "blocked" => OrchTaskStatus::Blocked,
        _ => return Err(format!("invalid outcome '{outcome_raw}' — {usage}")),
    };
    let summary = summary_raw.unwrap_or("").to_owned();
    if !summary.is_empty() {
        validate_orca_free_text(&summary, "summary")?;
    }
    Ok(WorkerDoneReq {
        task_id: task_id.to_owned(),
        dispatch_id: dispatch_id.to_owned(),
        outcome,
        summary,
        expected_step_seq: None,
        expected_step: None,
        expected_state_blake3: None,
    })
}

/// Parses `/gate-create <run_id> <question...>`.
pub fn parse_gate_create_slash_args(rest: &str) -> Result<GateCreateReq, String> {
    let usage = "usage: /gate-create <run_id> <question...>";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid gate-create arguments — {usage}"));
    }
    let trimmed = rest.trim();
    let (run_id, question_raw) = trimmed
        .split_once(char::is_whitespace)
        .ok_or_else(|| usage.to_owned())?;
    let question = question_raw.trim();
    if run_id.is_empty() || question.is_empty() {
        return Err(usage.to_owned());
    }
    validate_orca_id_token(run_id, "run_id", false)?;
    validate_orca_free_text(question, "question")?;
    Ok(GateCreateReq {
        run_id: run_id.to_owned(),
        task_id: None,
        question: question.to_owned(),
        options: vec!["approve".to_owned(), "reject".to_owned()],
    })
}

/// Parses `/gate-resolve <gate_id> <decision> [note...]`.
pub fn parse_gate_resolve_slash_args(rest: &str) -> Result<GateResolveReq, String> {
    let usage = "usage: /gate-resolve <gate_id> <decision> [note...]";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid gate-resolve arguments — {usage}"));
    }
    let trimmed = rest.trim();
    let (gate_id, after_gate) = trimmed
        .split_once(char::is_whitespace)
        .ok_or_else(|| usage.to_owned())?;
    let after_gate = after_gate.trim_start();
    let (decision, note_raw) = match after_gate.split_once(char::is_whitespace) {
        Some((d, n)) => (d, Some(n.trim())),
        None => (after_gate, None),
    };
    if gate_id.is_empty() || decision.is_empty() {
        return Err(usage.to_owned());
    }
    validate_orca_id_token(gate_id, "gate_id", false)?;
    validate_orca_free_text(decision, "decision")?;
    if decision.len() > 256 {
        return Err("invalid decision".to_owned());
    }
    let note = match note_raw.filter(|s| !s.is_empty()) {
        Some(n) => {
            validate_orca_free_text(n, "note")?;
            Some(n.to_owned())
        }
        None => None,
    };
    Ok(GateResolveReq {
        gate_id: gate_id.to_owned(),
        actor: "tui-operator".to_owned(),
        decision: decision.to_owned(),
        note,
    })
}

const MAX_ORCA_ID_BYTES: usize = 128;
const MAX_ORCA_TEXT_BYTES: usize = 4_096;
const MAX_ORCA_RUN_DEPTH: u32 = 8;

fn validate_orca_worktree_slug(raw: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.len() > 64
        || raw.starts_with('-')
        || raw.starts_with('.')
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("invalid worktree slug".to_owned());
    }
    Ok(())
}

fn validate_orca_git_ref(raw: &str, label: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.len() > 128
        || raw.starts_with('-')
        || raw.starts_with('/')
        || raw.starts_with('.')
        || raw.ends_with('/')
        || raw.ends_with('.')
        || raw.ends_with(".lock")
        || raw.contains("..")
        || raw.contains("//")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Err(format!("invalid {label}"));
    }
    Ok(())
}

fn validate_orca_id_token(
    raw: &str,
    label: &str,
    allow_recipient_syntax: bool,
) -> Result<(), String> {
    let valid_chars = raw.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '_' | '-')
            || (allow_recipient_syntax && matches!(c, '@' | ':'))
    });
    if raw.is_empty()
        || raw.len() > MAX_ORCA_ID_BYTES
        || raw.starts_with('-')
        || raw == "."
        || raw == ".."
        || raw.contains("..")
        || raw.contains(['/', '\\'])
        || raw
            .chars()
            .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
        || !valid_chars
    {
        return Err(format!("invalid {label}"));
    }
    Ok(())
}

fn validate_orca_free_text(raw: &str, label: &str) -> Result<(), String> {
    if raw.len() > MAX_ORCA_TEXT_BYTES || raw.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid {label}"));
    }
    Ok(())
}

/// Parses `/task-update <task_id> <pending|ready|completed|failed|blocked> [note...]`.
pub fn parse_task_update_slash_args(rest: &str) -> Result<TaskUpdateReq, String> {
    let usage = "usage: /task-update <task_id> <pending|ready|completed|failed|blocked> [note...]";
    let trimmed = rest.trim();
    let (task_id, after_task) = trimmed
        .split_once(char::is_whitespace)
        .ok_or_else(|| usage.to_owned())?;
    let after_task = after_task.trim_start();
    let (status_raw, note_raw) = match after_task.split_once(char::is_whitespace) {
        Some((s, n)) => (s, Some(n.trim())),
        None => (after_task, None),
    };
    if task_id.is_empty() || status_raw.is_empty() {
        return Err(usage.to_owned());
    }
    validate_orca_id_token(task_id, "task_id", false)?;
    let status = match status_raw.to_ascii_lowercase().as_str() {
        "pending" => OrchTaskStatus::Pending,
        "ready" => OrchTaskStatus::Ready,
        "dispatched" => {
            return Err(
                "cannot set task status directly to dispatched; use /worker-start".to_owned(),
            );
        }
        "completed" => OrchTaskStatus::Completed,
        "failed" => OrchTaskStatus::Failed,
        "blocked" => OrchTaskStatus::Blocked,
        _ => return Err(format!("unknown status — {usage}")),
    };
    let note = match note_raw.filter(|s| !s.is_empty()) {
        Some(n) => {
            validate_orca_free_text(n, "note")?;
            Some(n.to_owned())
        }
        None => None,
    };
    Ok(TaskUpdateReq {
        task_id: task_id.to_owned(),
        status,
        note,
        expected_step_seq: None,
        expected_step: None,
        expected_state_blake3: None,
    })
}

/// Parses `/run-create <name> [--worktree <wt_id>] [--max-depth <n>]`.
pub fn parse_run_create_slash_args(rest: &str) -> Result<RunCreateReq, String> {
    let usage = "usage: /run-create <name> [--worktree <wt_id>] [--max-depth <n>]";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid run-create arguments — {usage}"));
    }
    let mut tokens = rest.split_whitespace();
    let mut name: Option<String> = None;
    let mut worktree_id: Option<String> = None;
    let mut max_depth: Option<u32> = None;
    while let Some(tok) = tokens.next() {
        match tok {
            "--worktree" => {
                if worktree_id.is_some() {
                    return Err(format!("duplicate --worktree flag — {usage}"));
                }
                let val = tokens
                    .next()
                    .ok_or_else(|| format!("missing --worktree value — {usage}"))?;
                validate_orca_id_token(val, "worktree_id", false)?;
                worktree_id = Some(val.to_owned());
            }
            "--max-depth" => {
                if max_depth.is_some() {
                    return Err(format!("duplicate --max-depth flag — {usage}"));
                }
                let val = tokens
                    .next()
                    .ok_or_else(|| format!("missing --max-depth value — {usage}"))?;
                let parsed = val
                    .parse::<u32>()
                    .ok()
                    .filter(|&n| (1..=MAX_ORCA_RUN_DEPTH).contains(&n))
                    .ok_or_else(|| {
                        format!("--max-depth must be an integer 1..={MAX_ORCA_RUN_DEPTH} — {usage}")
                    })?;
                max_depth = Some(parsed);
            }
            _ if tok.starts_with('-') => {
                return Err(format!("unknown flag '{tok}' — {usage}"));
            }
            _ if name.is_none() => {
                validate_orca_id_token(tok, "name", false)?;
                name = Some(tok.to_owned());
            }
            _ => {
                return Err(format!("unexpected argument '{tok}' — {usage}"));
            }
        }
    }
    let name = name.ok_or_else(|| usage.to_owned())?;
    Ok(RunCreateReq {
        name,
        worktree_id,
        max_depth,
    })
}

/// Parses `/run-stop <run_id>`, `/run-resume <run_id>`, or `/run-complete <run_id>`.
pub fn parse_run_id_only_slash_args(rest: &str, cmd: &str) -> Result<String, String> {
    let usage = format!("usage: {cmd} <run_id>");
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid run id — {usage}"));
    }
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 1 {
        return Err(usage);
    }
    let run_id = tokens[0];
    validate_orca_id_token(run_id, "run_id", false)?;
    Ok(run_id.to_owned())
}

/// Parses `/run-update <run_id> <active|stopped|completed>`.
pub fn parse_run_update_slash_args(rest: &str) -> Result<RunUpdateReq, String> {
    let usage = "usage: /run-update <run_id> <active|stopped|completed>";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid run-update arguments — {usage}"));
    }
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 2 {
        return Err(usage.to_owned());
    }
    validate_orca_id_token(tokens[0], "run_id", false)?;
    let status = match tokens[1].to_ascii_lowercase().as_str() {
        "active" => "active",
        "stopped" => "stopped",
        "completed" => "completed",
        _ => return Err(format!("unknown run status — {usage}")),
    };
    Ok(RunUpdateReq {
        run_id: tokens[0].to_owned(),
        status: status.to_owned(),
    })
}

/// Parses an optional `[run_id]` argument for `/tasks` or `/worker-list`.
pub fn parse_optional_run_id_slash_args(rest: &str, usage: &str) -> Result<Option<String>, String> {
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid run_id arguments — {usage}"));
    }
    let mut tokens = rest.split_whitespace();
    let Some(run_id) = tokens.next() else {
        return Ok(None);
    };
    if tokens.next().is_some() {
        return Err(format!("unexpected argument — {usage}"));
    }
    validate_orca_id_token(run_id, "run_id", false)?;
    Ok(Some(run_id.to_owned()))
}

/// Parses `/task-create <run_id> <title...>`.
pub fn parse_task_create_slash_args(rest: &str) -> Result<TaskCreateReq, String> {
    let usage = "usage: /task-create <run_id> <title...>";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid task-create arguments — {usage}"));
    }
    let trimmed = rest.trim();
    let (run_id, title_raw) = trimmed
        .split_once(char::is_whitespace)
        .ok_or_else(|| usage.to_owned())?;
    let title = title_raw.trim();
    if run_id.is_empty() || title.is_empty() {
        return Err(usage.to_owned());
    }
    validate_orca_id_token(run_id, "run_id", false)?;
    validate_orca_free_text(title, "title")?;
    Ok(TaskCreateReq {
        run_id: run_id.to_owned(),
        title: title.to_owned(),
        spec: String::new(),
        depends_on: Vec::new(),
    })
}

/// Parses `/inbox-send <run_id> <recipient> <message...>`.
pub fn parse_inbox_send_slash_args(rest: &str) -> Result<MailboxSendReq, String> {
    let usage = "usage: /inbox-send <run_id> <recipient> <message>";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid inbox-send arguments — {usage}"));
    }
    let trimmed = rest.trim();
    let (run_id, after_run) = trimmed
        .split_once(char::is_whitespace)
        .ok_or_else(|| usage.to_owned())?;
    let after_run = after_run.trim_start();
    let (recipient, message_raw) = after_run
        .split_once(char::is_whitespace)
        .ok_or_else(|| usage.to_owned())?;
    let message = message_raw.trim();
    if run_id.is_empty() || recipient.is_empty() || message.is_empty() {
        return Err(usage.to_owned());
    }
    validate_orca_id_token(run_id, "run_id", false)?;
    validate_orca_id_token(recipient, "recipient", true)?;
    validate_orca_free_text(message, "message")?;
    Ok(MailboxSendReq {
        run_id: run_id.to_owned(),
        sender: "tui-operator".to_owned(),
        recipient: recipient.to_owned(),
        body: message.to_owned(),
    })
}

/// Parses `/inbox <run_id> <recipient> [--mark-read]`.
pub fn parse_inbox_check_slash_args(rest: &str) -> Result<MailboxCheckReq, String> {
    let usage = "usage: /inbox <run_id> <recipient> [--mark-read]";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid inbox arguments — {usage}"));
    }
    let mut mark_read = false;
    let mut positional: Vec<&str> = Vec::new();
    for tok in rest.split_whitespace() {
        if tok == "--mark-read" {
            mark_read = true;
        } else if tok.starts_with('-') {
            return Err(format!("unknown flag — {usage}"));
        } else {
            positional.push(tok);
        }
    }
    if positional.len() != 2 {
        return Err(usage.to_owned());
    }
    validate_orca_id_token(positional[0], "run_id", false)?;
    validate_orca_id_token(positional[1], "recipient", true)?;
    Ok(MailboxCheckReq {
        run_id: positional[0].to_owned(),
        recipient: positional[1].to_owned(),
        mark_read,
    })
}

/// Parses `/worker-start <run_id> <task_id> <agent> [--on <server>] [--inject <prompt...>]`.
pub fn parse_worker_start_slash_args(rest: &str) -> Result<WorkerStartReq, String> {
    let usage =
        "usage: /worker-start <run_id> <task_id> <agent> [--on <server>] [--inject <prompt...>]";
    if rest.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("invalid worker-start arguments — {usage}"));
    }
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 3 {
        return Err(usage.to_owned());
    }
    let run_id = tokens[0];
    let task_id = tokens[1];
    let agent = tokens[2];
    validate_orca_id_token(run_id, "run_id", false)?;
    validate_orca_id_token(task_id, "task_id", false)?;
    validate_orca_id_token(agent, "agent", false)?;
    let mut target_server: Option<String> = None;
    let mut inject_prompt: Option<String> = None;
    let mut idx = 3;
    while idx < tokens.len() {
        match tokens[idx] {
            "--on" => {
                if target_server.is_some() {
                    return Err(format!("duplicate --on flag — {usage}"));
                }
                idx += 1;
                let server = tokens
                    .get(idx)
                    .copied()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| usage.to_owned())?;
                validate_orca_id_token(server, "server", false)?;
                target_server = Some(server.to_owned());
                idx += 1;
            }
            "--inject" => {
                let prompt = tokens[idx + 1..].join(" ");
                if prompt.trim().is_empty() {
                    return Err(usage.to_owned());
                }
                validate_orca_free_text(&prompt, "inject prompt")?;
                inject_prompt = Some(prompt);
                break;
            }
            _ => return Err(format!("unknown flag — {usage}")),
        }
    }
    Ok(WorkerStartReq {
        run_id: run_id.to_owned(),
        task_id: task_id.to_owned(),
        worktree_id: None,
        agent: agent.to_owned(),
        command: Vec::new(),
        parent_depth: 0,
        target_server,
        inject_prompt,
    })
}

fn validate_tui_skill_topic(topic: &str) -> Result<(), String> {
    if topic.is_empty()
        || topic.len() > 64
        || topic.contains("..")
        || topic.contains(['/', '\\'])
        || topic.chars().any(char::is_control)
        || !topic
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("invalid skill topic '{topic}'"));
    }
    Ok(())
}

fn read_confined_skill_file(base: &Path, topic: &str) -> Option<String> {
    let skill_dir = base.join(topic);
    let skill_meta = std::fs::symlink_metadata(&skill_dir).ok()?;
    if skill_meta.file_type().is_symlink() || !skill_meta.file_type().is_dir() {
        return None;
    }
    let path = skill_dir.join("SKILL.md");
    let buf = srx_sys::read_regular_file_capped(&path, MAX_TUI_SKILL_BYTES, "skill file").ok()?;
    String::from_utf8(buf).ok()
}

/// Resolves a TUI `/skills <topic>` entry from built-in topics or confined workspace skill files.
pub fn resolve_tui_skill_topic(
    topic: &str,
    workspace_root: Option<&Path>,
) -> Result<(&'static str, String), String> {
    let trimmed = topic.trim();
    validate_tui_skill_topic(trimmed)?;
    if let Some((_, body)) = TUI_BUILTIN_SKILL_TOPICS
        .iter()
        .find(|(name, _)| *name == trimmed)
    {
        return Ok(("builtin", (*body).to_owned()));
    }
    if let Some(root) = workspace_root {
        for rel in [".agents/skills", ".srx/skills"] {
            if let Some(content) = read_confined_skill_file(&root.join(rel), trimmed) {
                return Ok(("workspace", content));
            }
        }
    }
    Err(format!(
        "unknown skill topic '{trimmed}' (built-ins: orchestration, worktrees, terminals, gates, pairing, security, import-orca)"
    ))
}

const MAX_TUI_ORCA_YAML_BYTES: u64 = 65_536;

fn sanitize_and_redact_tui_text(input: &str) -> String {
    use srx_policy::SecretMatcher as _;
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if srx_proto::is_invisible_format(c) {
            continue;
        }
        if matches!(c, '\r' | '\n' | '\t') {
            out.push(' ');
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
    }
    srx_policy::LinearSecretMatcher::new().redact(&out).0
}

/// Passively previews a confined workspace `orca.yaml` file with `auto_run_denied = true`.
pub fn preview_tui_orca_yaml(
    path_arg: &str,
    workspace_root: Option<&Path>,
) -> Result<String, String> {
    use std::path::Component;

    let Some(root) = workspace_root else {
        return Err("no workspace directory configured".to_owned());
    };
    let rel = {
        let trimmed = path_arg.trim();
        if trimmed.is_empty() {
            "orca.yaml"
        } else {
            trimmed
        }
    };
    if rel
        .chars()
        .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        return Err("invalid path: control or BiDi characters rejected".to_owned());
    }
    if rel.contains('\0') || rel.contains('\\') {
        return Err(format!("invalid path: {rel}"));
    }
    let rel_path = Path::new(rel);
    let mut normal_parts = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => normal_parts.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path escapes workspace root: {rel}"));
            }
        }
    }
    if normal_parts.is_empty() {
        return Err(format!("invalid path: {rel}"));
    }

    let canon_root =
        std::fs::canonicalize(root).map_err(|e| format!("cannot resolve workspace root: {e}"))?;
    let mut cur = canon_root.clone();
    let mut leaf_meta = None;
    let last_idx = normal_parts.len() - 1;
    for (idx, part) in normal_parts.iter().enumerate() {
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("file not found: {rel}")
            } else {
                format!("cannot inspect '{rel}': {e}")
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!("symlink rejected: {rel}"));
        }
        if idx == last_idx {
            leaf_meta = Some(meta);
        } else if !meta.file_type().is_dir() {
            return Err(format!("parent path is not a directory: {rel}"));
        }
    }

    let meta = leaf_meta.ok_or_else(|| format!("file not found: {rel}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("target is not a regular file: {rel}"));
    }
    if meta.len() > MAX_TUI_ORCA_YAML_BYTES {
        return Err(format!(
            "file exceeds {MAX_TUI_ORCA_YAML_BYTES} B limit: {rel} ({} B)",
            meta.len()
        ));
    }

    let canon_target =
        std::fs::canonicalize(&cur).map_err(|e| format!("cannot resolve '{rel}': {e}"))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(format!("canonical path escapes workspace root: {rel}"));
    }

    let bytes = srx_sys::read_regular_file_capped(&canon_target, MAX_TUI_ORCA_YAML_BYTES, rel)
        .map_err(|e| format!("cannot read '{rel}': {e}"))?;
    let raw = String::from_utf8(bytes).map_err(|_| format!("file is not valid UTF-8: {rel}"))?;
    let parsed = srx_kit::import_terminal_config(srx_kit::TerminalImportFormat::OrcaYaml, &raw)
        .map_err(|e| format!("invalid orca.yaml: {e}"))?;
    let safe_rel = sanitize_and_redact_tui_text(rel);
    let theme = sanitize_and_redact_tui_text(parsed.theme_name.as_deref().unwrap_or("default"));
    let font_size = parsed
        .font_size
        .map_or_else(|| "default".to_owned(), |s| s.to_string());
    let ignored = parsed
        .ignored_unsafe_keys
        .iter()
        .map(|k| sanitize_and_redact_tui_text(k))
        .collect::<Vec<_>>()
        .join(", ");
    let summary = format!(
        "[import-orca] file={safe_rel} theme={theme} font_size={font_size} ignored_unsafe=[{ignored}] auto_run_denied=true"
    );
    Ok(sanitize_and_redact_tui_text(&summary))
}

#[cfg(test)]
mod approval_binding_tests {
    use super::*;

    #[test]
    fn parse_inbox_check_accepts_optional_mark_read_and_rejects_invalid() {
        let plain =
            parse_inbox_check_slash_args("run-1 @all").unwrap_or_else(|e| panic!("plain: {e}"));
        assert_eq!(plain.run_id, "run-1");
        assert_eq!(plain.recipient, "@all");
        assert!(!plain.mark_read);

        let end = parse_inbox_check_slash_args("run-1 @idle --mark-read")
            .unwrap_or_else(|e| panic!("end flag: {e}"));
        assert_eq!(end.recipient, "@idle");
        assert!(end.mark_read);

        let mid = parse_inbox_check_slash_args("run-1 --mark-read @all")
            .unwrap_or_else(|e| panic!("mid flag: {e}"));
        assert_eq!(mid.run_id, "run-1");
        assert_eq!(mid.recipient, "@all");
        assert!(mid.mark_read);

        let start = parse_inbox_check_slash_args("--mark-read run-1 @worktree:wt-1")
            .unwrap_or_else(|e| panic!("start flag: {e}"));
        assert_eq!(start.run_id, "run-1");
        assert_eq!(start.recipient, "@worktree:wt-1");
        assert!(start.mark_read);

        assert!(parse_inbox_check_slash_args("").is_err());
        assert!(parse_inbox_check_slash_args("run-1").is_err());
        assert!(parse_inbox_check_slash_args("run-1 @all extra").is_err());
        let bad_flag = parse_inbox_check_slash_args("run-1 @all --bogus\u{202e}")
            .err()
            .unwrap_or_default();
        assert!(!bad_flag.is_empty() && !bad_flag.contains("bogus"));
        assert!(parse_inbox_check_slash_args("../run @all").is_err());
        assert!(parse_inbox_check_slash_args("run-1 @all\u{200b}").is_err());
        assert!(parse_inbox_check_slash_args("-run-1 @all").is_err());
    }

    #[test]
    fn parse_task_update_handles_all_statuses_and_rejects_invalid() {
        for (raw, expected) in [
            ("pending", OrchTaskStatus::Pending),
            ("ready", OrchTaskStatus::Ready),
            ("completed", OrchTaskStatus::Completed),
            ("failed", OrchTaskStatus::Failed),
            ("blocked", OrchTaskStatus::Blocked),
            ("COMPLETED", OrchTaskStatus::Completed),
        ] {
            let req = parse_task_update_slash_args(&format!("t-1 {raw}"))
                .unwrap_or_else(|e| panic!("status {raw}: {e}"));
            assert_eq!(req.task_id, "t-1");
            assert_eq!(req.status, expected);
            assert!(req.note.is_none());
        }
        let disp_err = parse_task_update_slash_args("t-1 dispatched")
            .err()
            .unwrap_or_else(|| panic!("expected reject for dispatched"));
        assert!(disp_err.contains("/worker-start"), "{disp_err}");

        let with_note = parse_task_update_slash_args("t-42 blocked waiting on gate review")
            .unwrap_or_else(|e| panic!("with note: {e}"));
        assert_eq!(with_note.task_id, "t-42");
        assert_eq!(with_note.status, OrchTaskStatus::Blocked);
        assert_eq!(with_note.note.as_deref(), Some("waiting on gate review"));

        let blank_note = parse_task_update_slash_args("t-42 ready   ")
            .unwrap_or_else(|e| panic!("blank note: {e}"));
        assert_eq!(blank_note.note, None);

        let multi_space = parse_task_update_slash_args("t-42   blocked    waiting on gate")
            .unwrap_or_else(|e| panic!("multi-space: {e}"));
        assert_eq!(multi_space.task_id, "t-42");
        assert_eq!(multi_space.status, OrchTaskStatus::Blocked);
        assert_eq!(multi_space.note.as_deref(), Some("waiting on gate"));

        assert!(parse_task_update_slash_args("").is_err());
        assert!(parse_task_update_slash_args("t-1").is_err());
        let bad_status = parse_task_update_slash_args("t-1 bogus\u{202e}")
            .err()
            .unwrap_or_default();
        assert!(!bad_status.is_empty() && !bad_status.contains("bogus"));
        assert!(parse_task_update_slash_args("../t-1 ready").is_err());
        assert!(parse_task_update_slash_args("-t-1 ready").is_err());
        assert!(parse_task_update_slash_args("t-1 ready bad\u{202e}note").is_err());
        assert!(
            parse_task_update_slash_args(&format!(
                "t-1 ready {}",
                "x".repeat(MAX_ORCA_TEXT_BYTES + 1)
            ))
            .is_err()
        );
    }

    #[test]
    fn parse_run_create_handles_optional_flags_and_rejects_invalid() {
        let plain =
            parse_run_create_slash_args("demo").unwrap_or_else(|e| panic!("plain run-create: {e}"));
        assert_eq!(plain.name, "demo");
        assert!(plain.worktree_id.is_none());
        assert!(plain.max_depth.is_none());

        let full = parse_run_create_slash_args("demo --worktree wt-1 --max-depth 4")
            .unwrap_or_else(|e| panic!("full run-create: {e}"));
        assert_eq!(full.name, "demo");
        assert_eq!(full.worktree_id.as_deref(), Some("wt-1"));
        assert_eq!(full.max_depth, Some(4));

        assert!(parse_run_create_slash_args("").is_err());
        assert!(parse_run_create_slash_args("demo --worktree").is_err());
        assert!(parse_run_create_slash_args("demo --worktree wt-1 --worktree wt-2").is_err());
        assert!(parse_run_create_slash_args("demo --max-depth").is_err());
        assert!(parse_run_create_slash_args("demo --max-depth 0").is_err());
        assert!(parse_run_create_slash_args("demo --max-depth 9").is_err());
        assert!(parse_run_create_slash_args("demo --max-depth 2 --max-depth 3").is_err());
        assert!(parse_run_create_slash_args("demo --max-depth abc").is_err());
        assert!(parse_run_create_slash_args("demo --bogus").is_err());
        assert!(parse_run_create_slash_args("demo -x").is_err());
        assert!(parse_run_create_slash_args("../demo").is_err());
        assert!(parse_run_create_slash_args("demo\u{202e}").is_err());
        assert!(parse_run_create_slash_args("demo extra").is_err());
    }

    #[test]
    fn parse_run_update_handles_all_statuses_and_rejects_invalid() {
        for (raw, expected) in [
            ("active", "active"),
            ("stopped", "stopped"),
            ("completed", "completed"),
            ("COMPLETED", "completed"),
        ] {
            let req = parse_run_update_slash_args(&format!("r-1 {raw}"))
                .unwrap_or_else(|e| panic!("status {raw}: {e}"));
            assert_eq!(req.run_id, "r-1");
            assert_eq!(req.status, expected);
        }
        assert!(parse_run_update_slash_args("").is_err());
        assert!(parse_run_update_slash_args("r-1").is_err());
        assert!(parse_run_update_slash_args("r-1 active extra").is_err());
        assert!(parse_run_update_slash_args("r-1 bogus").is_err());
        assert!(parse_run_update_slash_args("../r-1 active").is_err());
        assert!(parse_run_update_slash_args("-r-1 active").is_err());
    }

    #[test]
    fn parse_run_id_only_validates_id_and_rejects_extra_args() {
        assert_eq!(
            parse_run_id_only_slash_args("run-1", "/run-stop"),
            Ok("run-1".to_owned())
        );
        for bad in ["", "   ", "run-1 extra", "../run", "-run", "run\u{202e}"] {
            assert!(
                parse_run_id_only_slash_args(bad, "/run-resume").is_err(),
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn parse_optional_run_id_handles_empty_valid_and_rejects_invalid() {
        let usage = "usage: /worker-list [run_id]";
        assert_eq!(
            parse_optional_run_id_slash_args("", usage).unwrap_or_else(|e| panic!("empty: {e}")),
            None
        );
        assert_eq!(
            parse_optional_run_id_slash_args("   ", usage).unwrap_or_else(|e| panic!("blank: {e}")),
            None
        );
        assert_eq!(
            parse_optional_run_id_slash_args("run-1", usage)
                .unwrap_or_else(|e| panic!("valid: {e}")),
            Some("run-1".to_owned())
        );
        assert!(parse_optional_run_id_slash_args("run-1 extra", usage).is_err());
        assert!(parse_optional_run_id_slash_args("../run", usage).is_err());
        assert!(parse_optional_run_id_slash_args("-run", usage).is_err());
        assert!(parse_optional_run_id_slash_args("run\u{200b}1", usage).is_err());
    }

    #[test]
    fn parse_task_create_handles_valid_and_rejects_invalid() {
        let ok = parse_task_create_slash_args("run-1   ship batch bo")
            .unwrap_or_else(|e| panic!("valid task-create: {e}"));
        assert_eq!(ok.run_id, "run-1");
        assert_eq!(ok.title, "ship batch bo");
        assert!(ok.spec.is_empty());
        assert!(ok.depends_on.is_empty());

        assert!(parse_task_create_slash_args("").is_err());
        assert!(parse_task_create_slash_args("run-1").is_err());
        assert!(parse_task_create_slash_args("run-1   ").is_err());
        assert!(parse_task_create_slash_args("../run-1 title").is_err());
        assert!(parse_task_create_slash_args("-run-1 title").is_err());
        assert!(parse_task_create_slash_args("run-1 bad\u{202e}title").is_err());
        assert!(
            parse_task_create_slash_args(&format!("run-1 {}", "x".repeat(MAX_ORCA_TEXT_BYTES + 1)))
                .is_err()
        );
    }

    #[test]
    fn parse_inbox_send_handles_valid_and_rejects_invalid() {
        let ok = parse_inbox_send_slash_args("run-1   @worktree:wt-1   hello team")
            .unwrap_or_else(|e| panic!("valid inbox-send: {e}"));
        assert_eq!(ok.run_id, "run-1");
        assert_eq!(ok.sender, "tui-operator");
        assert_eq!(ok.recipient, "@worktree:wt-1");
        assert_eq!(ok.body, "hello team");

        assert!(parse_inbox_send_slash_args("").is_err());
        assert!(parse_inbox_send_slash_args("run-1").is_err());
        assert!(parse_inbox_send_slash_args("run-1 @all").is_err());
        assert!(parse_inbox_send_slash_args("run-1 @all   ").is_err());
        assert!(parse_inbox_send_slash_args("../run-1 @all msg").is_err());
        assert!(parse_inbox_send_slash_args("run-1 -@all msg").is_err());
        assert!(parse_inbox_send_slash_args("run-1 @all/../../x msg").is_err());
        assert!(parse_inbox_send_slash_args("run-1 @all bad\u{200b}msg").is_err());
        assert!(
            parse_inbox_send_slash_args(&format!(
                "run-1 @all {}",
                "m".repeat(MAX_ORCA_TEXT_BYTES + 1)
            ))
            .is_err()
        );
    }

    #[test]
    fn parse_wt_create_accepts_cow_flag_in_any_position() {
        let plain =
            parse_wt_create_slash_args("feat-a").unwrap_or_else(|e| panic!("plain failed: {e}"));
        assert_eq!(plain.slug, "feat-a");
        assert!(plain.branch.is_none());
        assert!(plain.base_ref.is_none());
        assert!(!plain.cow_seed);

        let cow_first = parse_wt_create_slash_args("--cow feat-b task/b main")
            .unwrap_or_else(|e| panic!("cow first failed: {e}"));
        assert_eq!(cow_first.slug, "feat-b");
        assert_eq!(cow_first.branch.as_deref(), Some("task/b"));
        assert_eq!(cow_first.base_ref.as_deref(), Some("main"));
        assert!(cow_first.cow_seed);

        let cow_mid = parse_wt_create_slash_args("feat-c --cow task/c")
            .unwrap_or_else(|e| panic!("cow mid failed: {e}"));
        assert_eq!(cow_mid.slug, "feat-c");
        assert_eq!(cow_mid.branch.as_deref(), Some("task/c"));
        assert!(cow_mid.cow_seed);

        let cow_last = parse_wt_create_slash_args("feat-d task/d main --cow")
            .unwrap_or_else(|e| panic!("cow last failed: {e}"));
        assert_eq!(cow_last.slug, "feat-d");
        assert_eq!(cow_last.base_ref.as_deref(), Some("main"));
        assert!(cow_last.cow_seed);

        assert!(parse_wt_create_slash_args("").is_err());
        assert!(parse_wt_create_slash_args("--cow").is_err());
        assert!(parse_wt_create_slash_args("feat-a --bogus").is_err());
        assert!(parse_wt_create_slash_args("../evil").is_err());
        assert!(parse_wt_create_slash_args("feat-a task/bad.lock").is_err());
        assert!(parse_wt_create_slash_args("feat-a b1 main extra").is_err());
        assert!(parse_wt_create_slash_args("feat\u{202e}a").is_err());
    }

    #[test]
    fn parse_wt_card_and_remove_slash_args_validate_flags_and_ids() {
        let card = parse_wt_card_slash_args("wt-1 in-review")
            .unwrap_or_else(|e| panic!("wt-card failed: {e}"));
        assert_eq!(card.id, "wt-1");
        assert_eq!(card.card_state, WorktreeCardState::InReview);
        for bad in [
            "",
            "wt-1",
            "wt-1 in-review extra",
            "wt-1 bogus",
            "wt\u{202e}1 todo",
        ] {
            assert!(
                parse_wt_card_slash_args(bad).is_err(),
                "expected reject for /wt-card {bad:?}"
            );
        }

        let rm =
            parse_wt_remove_slash_args("wt-1").unwrap_or_else(|e| panic!("wt-remove failed: {e}"));
        assert_eq!(rm.id, "wt-1");
        assert!(!rm.force);

        let rm_after = parse_wt_remove_slash_args("wt-1 --force")
            .unwrap_or_else(|e| panic!("wt-remove after failed: {e}"));
        assert_eq!(rm_after.id, "wt-1");
        assert!(rm_after.force);

        let rm_before = parse_wt_remove_slash_args("--force wt-1")
            .unwrap_or_else(|e| panic!("wt-remove before failed: {e}"));
        assert_eq!(rm_before.id, "wt-1");
        assert!(rm_before.force);

        for bad in ["", "--force", "wt-1 --bogus", "wt-1 wt-2", "wt\u{202e}1"] {
            assert!(
                parse_wt_remove_slash_args(bad).is_err(),
                "expected reject for /wt-remove {bad:?}"
            );
        }
    }

    #[test]
    fn parse_worker_done_handles_all_outcomes_and_rejects_invalid() {
        let ok = parse_worker_done_slash_args("t-1 d-2 Completed tests green")
            .unwrap_or_else(|e| panic!("completed failed: {e}"));
        assert_eq!(ok.task_id, "t-1");
        assert_eq!(ok.dispatch_id, "d-2");
        assert_eq!(ok.outcome, OrchTaskStatus::Completed);
        assert_eq!(ok.summary, "tests green");

        let spaced = parse_worker_done_slash_args("  t-1   d-2   completed   ok  ")
            .unwrap_or_else(|e| panic!("multi-space failed: {e}"));
        assert_eq!(spaced.task_id, "t-1");
        assert_eq!(spaced.dispatch_id, "d-2");
        assert_eq!(spaced.outcome, OrchTaskStatus::Completed);
        assert_eq!(spaced.summary, "ok");

        let failed = parse_worker_done_slash_args("t-1 d-2 FAILED")
            .unwrap_or_else(|e| panic!("failed parse failed: {e}"));
        assert_eq!(failed.outcome, OrchTaskStatus::Failed);
        assert_eq!(failed.summary, "");

        let blocked = parse_worker_done_slash_args("t-1 d-2 blocked waiting on gate")
            .unwrap_or_else(|e| panic!("blocked failed: {e}"));
        assert_eq!(blocked.outcome, OrchTaskStatus::Blocked);
        assert_eq!(blocked.summary, "waiting on gate");

        assert!(parse_worker_done_slash_args("t-1 d-2").is_err());
        assert!(parse_worker_done_slash_args("t-1 d-2 pending").is_err());
        assert!(parse_worker_done_slash_args("t-1 d-2 dispatched").is_err());
        assert!(parse_worker_done_slash_args("../t1 d-2 completed").is_err());
        assert!(parse_worker_done_slash_args("t-1 -bad completed").is_err());
        assert!(parse_worker_done_slash_args("t-1 d-2 completed bad\u{202e}note").is_err());
    }

    #[test]
    fn parse_gate_create_and_resolve_slash_args_validate_ids_and_text() {
        let create = parse_gate_create_slash_args("  r-1   Ship v0.1?  ")
            .unwrap_or_else(|e| panic!("gate-create failed: {e}"));
        assert_eq!(create.run_id, "r-1");
        assert_eq!(create.question, "Ship v0.1?");
        assert_eq!(
            create.options,
            vec!["approve".to_owned(), "reject".to_owned()]
        );
        assert!(parse_gate_create_slash_args("r-1").is_err());
        assert!(parse_gate_create_slash_args("-r1 Ship?").is_err());
        assert!(parse_gate_create_slash_args("r-1 Ship\u{202e}?").is_err());

        let resolve_bare = parse_gate_resolve_slash_args("g-1 approve")
            .unwrap_or_else(|e| panic!("gate-resolve bare failed: {e}"));
        assert_eq!(resolve_bare.gate_id, "g-1");
        assert_eq!(resolve_bare.decision, "approve");
        assert!(resolve_bare.note.is_none());

        let resolve_note = parse_gate_resolve_slash_args("  g-1   reject   needs tests  ")
            .unwrap_or_else(|e| panic!("gate-resolve note failed: {e}"));
        assert_eq!(resolve_note.gate_id, "g-1");
        assert_eq!(resolve_note.decision, "reject");
        assert_eq!(resolve_note.note.as_deref(), Some("needs tests"));

        assert!(parse_gate_resolve_slash_args("g-1").is_err());
        assert!(parse_gate_resolve_slash_args("../g1 approve").is_err());
        assert!(parse_gate_resolve_slash_args("g-1 approve\u{202e}").is_err());
        assert!(parse_gate_resolve_slash_args("g-1 approve bad\u{202e}note").is_err());
    }

    #[test]
    fn parse_worker_start_extracts_on_and_inject_and_rejects_short_args() {
        let req = parse_worker_start_slash_args(
            "run-1 task-2 claude --on prod-box --inject run cargo test now",
        )
        .unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert_eq!(req.run_id, "run-1");
        assert_eq!(req.task_id, "task-2");
        assert_eq!(req.agent, "claude");
        assert_eq!(req.target_server.as_deref(), Some("prod-box"));
        assert_eq!(req.inject_prompt.as_deref(), Some("run cargo test now"));
        assert!(parse_worker_start_slash_args("run-1 task-2").is_err());
        assert!(parse_worker_start_slash_args("run-1 task-2 claude --on").is_err());
        assert!(parse_worker_start_slash_args("run-1 task-2 claude --on --inject hi").is_err());
        assert!(parse_worker_start_slash_args("run-1 task-2 claude --on a --on b").is_err());
        assert!(parse_worker_start_slash_args("run-1 task-2 claude --inject").is_err());
        let bad_ws_flag = parse_worker_start_slash_args("run-1 task-2 claude --bogus\u{202e} x")
            .err()
            .unwrap_or_default();
        assert!(!bad_ws_flag.is_empty() && !bad_ws_flag.contains("bogus"));
        assert!(parse_worker_start_slash_args("../run task-2 claude").is_err());
        assert!(parse_worker_start_slash_args("run-1 task-2 claude --inject hi\u{202e}").is_err());
    }

    #[test]
    fn resolve_tui_skill_topic_serves_builtins_and_rejects_traversal() {
        let (src, body) = resolve_tui_skill_topic("orchestration", None)
            .unwrap_or_else(|e| panic!("builtin failed: {e}"));
        assert_eq!(src, "builtin");
        assert!(body.contains("srx worker start"));
        assert!(resolve_tui_skill_topic("../etc/passwd", None).is_err());
        assert!(resolve_tui_skill_topic("a/b", None).is_err());
        assert!(resolve_tui_skill_topic("", None).is_err());
    }

    #[test]
    fn preview_tui_orca_yaml_reads_confined_file_and_blocks_escapes() {
        let dir = std::env::temp_dir().join(format!("srx-tui-import-orca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));

        // Missing workspace & missing file.
        assert!(preview_tui_orca_yaml("", None).is_err());
        let missing = preview_tui_orca_yaml("", Some(&dir))
            .err()
            .unwrap_or_else(|| panic!("expected missing error"));
        assert!(missing.contains("file not found"), "got: {missing}");

        // Valid orca.yaml with unsafe keys.
        let orca_path = dir.join("orca.yaml");
        std::fs::write(
            &orca_path,
            "theme: sharbh-dark\nfont_size: 16\nhooks: echo pwned\ncommand: id\n",
        )
        .unwrap_or_else(|e| panic!("write orca.yaml failed: {e}"));
        let summary =
            preview_tui_orca_yaml("", Some(&dir)).unwrap_or_else(|e| panic!("preview failed: {e}"));
        assert!(summary.contains("theme=sharbh-dark"), "got: {summary}");
        assert!(summary.contains("font_size=16"), "got: {summary}");
        assert!(summary.contains("hooks"), "got: {summary}");
        assert!(summary.contains("command"), "got: {summary}");
        assert!(summary.contains("auto_run_denied=true"), "got: {summary}");

        // Traversal and absolute paths rejected.
        assert!(preview_tui_orca_yaml("../orca.yaml", Some(&dir)).is_err());
        assert!(preview_tui_orca_yaml("/etc/passwd", Some(&dir)).is_err());

        // Oversize (> 64 KiB) rejected.
        let big_path = dir.join("big.yaml");
        let big_buf = vec![b'a'; (MAX_TUI_ORCA_YAML_BYTES as usize) + 1];
        std::fs::write(&big_path, big_buf).unwrap_or_else(|e| panic!("write big.yaml failed: {e}"));
        assert!(preview_tui_orca_yaml("big.yaml", Some(&dir)).is_err());

        // Symlink rejected on Unix.
        #[cfg(unix)]
        {
            let link_path = dir.join("link.yaml");
            std::os::unix::fs::symlink(&orca_path, &link_path)
                .unwrap_or_else(|e| panic!("symlink failed: {e}"));
            let sym_err = preview_tui_orca_yaml("link.yaml", Some(&dir))
                .err()
                .unwrap_or_else(|| panic!("expected symlink rejection"));
            assert!(sym_err.contains("symlink rejected"), "got: {sym_err}");
        }

        let _ = std::fs::remove_dir_all(&dir);
        assert!(resolve_tui_skill_topic("missing-topic-xyz", None).is_err());
    }

    #[test]
    fn preview_tui_orca_yaml_rejects_bidi_paths_and_sanitizes_before_redacting() {
        let dir =
            std::env::temp_dir().join(format!("srx-tui-import-orca-san-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));

        // BiDi/control characters in path_arg are rejected.
        assert!(preview_tui_orca_yaml("orca\u{202E}.yaml", Some(&dir)).is_err());
        assert!(preview_tui_orca_yaml("orca\x1b.yaml", Some(&dir)).is_err());

        // ANSI escapes and BiDi-split secrets in theme / unsafe keys are stripped before redaction.
        let bidi_secret = format!("{}ghp_\u{200B}1234567890abcdefghijklmnop", "tok=");
        let raw = format!(
            "theme: \"\x1b]52;c;ZXY=\x07\x1b[31m{bidi_secret}\x1b[0m\"\nfont_size: 14\nhooks: echo x\n"
        );
        std::fs::write(dir.join("orca.yaml"), raw)
            .unwrap_or_else(|e| panic!("write orca.yaml failed: {e}"));
        let summary =
            preview_tui_orca_yaml("", Some(&dir)).unwrap_or_else(|e| panic!("preview failed: {e}"));
        assert!(!summary.contains('\x1b'), "unexpected ESC in: {summary}");
        assert!(
            !summary.contains('\u{200B}'),
            "unexpected ZWSP in: {summary}"
        );
        assert!(
            !summary.contains("1234567890abcdefghijklmnop"),
            "secret leaked in: {summary}"
        );
        assert!(summary.contains("hooks"), "got: {summary}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_pending_approval_summary_includes_binding_fields() {
        assert_eq!(
            format_pending_approval_summary(2, None),
            "[srxd] 2 pending approval(s)"
        );
        let bound = PendingApprovalRecord {
            id: "ap-9".to_owned(),
            session_id: Some("sess-1".to_owned()),
            title: "Force push".to_owned(),
            scope: "git:force_push".to_owned(),
            status: "pending".to_owned(),
            created_ns: 1,
            decided_ns: None,
            thread_id: Some("thr-4".to_owned()),
            action_digest: Some("0123456789abcdef".to_owned()),
            action_risk: Some("Non-Reversible".to_owned()),
            payload_blake3: None,
            assurance_ext: None,
        };
        assert_eq!(
            format_pending_approval_summary(1, Some(&bound)),
            "[srxd] 1 pending approval(s) [id=ap-9 thread=thr-4 digest=0123456789abcdef risk=Non-Reversible]"
        );
        let fallback = PendingApprovalRecord {
            thread_id: None,
            action_digest: None,
            action_risk: None,
            ..bound
        };
        assert_eq!(
            format_pending_approval_summary(1, Some(&fallback)),
            "[srxd] 1 pending approval(s) [id=ap-9 thread=sess-1 digest=none risk=unspecified]"
        );
    }

    #[cfg(unix)]
    #[test]
    fn tui_bridge_caches_pool_status_by_quota_revision_and_subscribes_quota_events() {
        use srx_proto::{
            FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
            ServerHello, SocketPlane, StreamSeqTracker, read_wire_frame, write_wire_frame,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("tuiq-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let sock = dir.join("client.sock");
        let uds = std::os::unix::net::UnixListener::bind(&sock)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        uds.set_nonblocking(true)
            .unwrap_or_else(|e| panic!("nonblock: {e}"));

        let rev = Arc::new(AtomicU64::new(5));
        let pool_calls = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let rev_s = Arc::clone(&rev);
        let pool_calls_s = Arc::clone(&pool_calls);
        let stop_s = Arc::clone(&stop);

        let server = std::thread::spawn(move || {
            while !stop_s.load(Ordering::Acquire) {
                match uds.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let rev_c = Arc::clone(&rev_s);
                        let pool_c = Arc::clone(&pool_calls_s);
                        let stop_c = Arc::clone(&stop_s);
                        std::thread::spawn(move || {
                            let mut recv_seq = StreamSeqTracker::new();
                            let Ok((_h, hello)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                            else {
                                return;
                            };
                            if hello.kind != KIND_CLIENT_HELLO {
                                return;
                            }
                            let sh = ServerHello {
                                negotiated: ProtoVersion::CURRENT,
                                daemon_nonce: [5u8; 32],
                                requires_reconnect_mac: false,
                                session_caps: 0,
                            };
                            let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                                return;
                            };
                            let sh_env = RpcEnvelope {
                                proto_version: ProtoVersion::CURRENT,
                                kind: KIND_SERVER_HELLO,
                                body_bytes: sh_bytes,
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
                                return;
                            }
                            if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                                return;
                            }
                            let mut send_seq = 1u64;
                            while let Ok((_h, env)) =
                                read_wire_frame(&mut stream, false, &mut recv_seq)
                            {
                                let cur_rev = rev_c.load(Ordering::SeqCst);
                                let body = match env.kind {
                                    rpc_kind::CMD_QUOTA_SUMMARY => serde_json::json!({
                                        "quota_revision": cur_rev,
                                        "active_provider": "openai",
                                        "active_account_fp": "a1b2c3d4e5f6",
                                        "quarantined_accounts": 0,
                                        "draining_accounts": 0,
                                        "windows": []
                                    })
                                    .to_string()
                                    .into_bytes(),
                                    rpc_kind::CMD_POOL_STATUS => {
                                        pool_c.fetch_add(1, Ordering::SeqCst);
                                        serde_json::json!({
                                            "quota_revision": cur_rev,
                                            "accounts": []
                                        })
                                        .to_string()
                                        .into_bytes()
                                    }
                                    rpc_kind::CMD_POOL_ACTION => serde_json::json!({
                                        "ok": true,
                                        "action": "drain",
                                        "account_fp": "a1b2c3d4e5f6",
                                        "token_epoch": 1,
                                        "quota_revision": cur_rev,
                                        "detail": "ok"
                                    })
                                    .to_string()
                                    .into_bytes(),
                                    srx_proto::CMD_EVENTS_SUBSCRIBE => {
                                        br#"{"subscribed":true,"resync_required":false}"#.to_vec()
                                    }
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
                                send_seq = send_seq.saturating_add(1);
                                if env.kind == srx_proto::CMD_EVENTS_SUBSCRIBE {
                                    let ev = srx_proto::DaemonEventFrame {
                                        seq: 12,
                                        topic: "quota.updated".to_owned(),
                                        payload_json: format!(r#"{{"quota_revision":{cur_rev}}}"#),
                                    };
                                    if let Ok(eb) = serde_json::to_vec(&ev) {
                                        let push = RpcEnvelope {
                                            proto_version: ProtoVersion::CURRENT,
                                            kind: srx_proto::CMD_EVENTS_SUBSCRIBE,
                                            body_bytes: eb,
                                            ext_bytes: Vec::new(),
                                        };
                                        let _ = write_wire_frame(
                                            &mut stream,
                                            SocketPlane::Client,
                                            FrameFlags::empty(),
                                            send_seq,
                                            &push,
                                            false,
                                        );
                                    }
                                    while !stop_c.load(Ordering::Acquire) {
                                        std::thread::sleep(Duration::from_millis(10));
                                    }
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let bridge = DaemonBridge::new(dir.clone());
        let (q1, _) = bridge
            .quota_and_pool()
            .unwrap_or_else(|e| panic!("qp1: {e}"));
        assert_eq!(q1.quota_revision, 5);
        assert_eq!(pool_calls.load(Ordering::SeqCst), 1);

        let (q2, _) = bridge
            .quota_and_pool()
            .unwrap_or_else(|e| panic!("qp2: {e}"));
        assert_eq!(q2.quota_revision, 5);
        assert_eq!(pool_calls.load(Ordering::SeqCst), 1);

        rev.store(6, Ordering::SeqCst);
        let (q3, _) = bridge
            .quota_and_pool()
            .unwrap_or_else(|e| panic!("qp3: {e}"));
        assert_eq!(q3.quota_revision, 6);
        assert_eq!(pool_calls.load(Ordering::SeqCst), 2);

        let _ = bridge
            .pool_action(&srx_proto::PoolActionReq {
                action: "drain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: "a1b2c3d4e5f6".to_owned(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("tui".to_owned()),
                scope: None,
                session_id: None,
            })
            .unwrap_or_else(|e| panic!("pool action: {e}"));
        let _ = bridge
            .quota_and_pool()
            .unwrap_or_else(|e| panic!("qp4: {e}"));
        assert_eq!(pool_calls.load(Ordering::SeqCst), 3);

        let evs = bridge
            .subscribe_quota_events(0, Duration::from_millis(250))
            .unwrap_or_else(|e| panic!("sub quota: {e}"));
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].topic, "quota.updated");
        assert_eq!(evs[0].seq, 12);

        stop.store(true, Ordering::Release);
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_session_v2_uses_negotiated_v2_and_falls_back_to_v1_projection() {
        use srx_kit::{CursorResetReason, CursorUpdate, TerminalCursorTracker};
        use srx_proto::{
            CapFlags, ClientHello, FrameFlags, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
            ServerHello, StreamSeqTracker, read_wire_frame, write_wire_frame,
        };
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        fn spawn_mock_pty_server(
            name: &str,
            caps: u64,
        ) -> (
            PathBuf,
            Arc<AtomicBool>,
            Arc<AtomicU64>,
            std::thread::JoinHandle<()>,
        ) {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("srx-tui-{name}-{nanos}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
            let sock = dir.join("client.sock");
            let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));
            let _ = listener.set_nonblocking(true);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);
            let generation = Arc::new(AtomicU64::new(7));
            let gen_c = Arc::clone(&generation);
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
                        daemon_nonce: [3u8; 32],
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
                                    session_id: "sess-1".into(),
                                    generation: gen_c.load(Ordering::Acquire),
                                    next_seq: 4,
                                    oldest_available_seq: 0,
                                    truncated: false,
                                    data_utf8: "ok".into(),
                                    alive: true,
                                    exit_code: None,
                                })
                                .unwrap_or_default()
                            }
                            CMD_SESSION_READ => serde_json::to_vec(&SessionReadResp {
                                session_id: "sess-1".into(),
                                next_seq: 2,
                                data_utf8: "legacy".into(),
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
            (dir, stop, generation, handle)
        }

        // 1. Negotiated v2 path detects generation reset.
        let (dir_v2, stop_v2, gen_v2, h_v2) =
            spawn_mock_pty_server("pty-v2", CapFlags::PTY_CURSOR_V1.bits());
        let bridge_v2 = DaemonBridge::new(dir_v2.clone());
        let mut tracker = TerminalCursorTracker::new();
        let (r1, u1) = bridge_v2
            .read_session_v2("sess-1", &mut tracker, Some(4096))
            .unwrap_or_else(|e| panic!("v2 read1: {e}"));
        assert_eq!(r1.generation, 7);
        assert_eq!(u1, CursorUpdate::Append);
        gen_v2.store(8, Ordering::Release);
        let (r2, u2) = bridge_v2
            .read_session_v2("sess-1", &mut tracker, Some(4096))
            .unwrap_or_else(|e| panic!("v2 read2: {e}"));
        assert_eq!(r2.generation, 8);
        assert_eq!(
            u2,
            CursorUpdate::Reset(CursorResetReason::GenerationChanged)
        );
        stop_v2.store(true, Ordering::Release);
        let _ = h_v2.join();
        let _ = std::fs::remove_dir_all(&dir_v2);

        // 2. Legacy daemon without PTY_CURSOR_V1 projects v1 CMD_SESSION_READ cleanly.
        let (dir_v1, stop_v1, _gen_v1, h_v1) = spawn_mock_pty_server("pty-v1", 0);
        let bridge_v1 = DaemonBridge::new(dir_v1.clone());
        let mut tracker_v1 = TerminalCursorTracker::new();
        let (rv1, uv1) = bridge_v1
            .read_session_v2("sess-1", &mut tracker_v1, Some(4096))
            .unwrap_or_else(|e| panic!("v1 fallback: {e}"));
        assert_eq!(rv1.generation, 0);
        assert_eq!(rv1.data_utf8, "legacy");
        assert_eq!(uv1, CursorUpdate::Append);
        stop_v1.store(true, Ordering::Release);
        let _ = h_v1.join();
        let _ = std::fs::remove_dir_all(&dir_v1);
    }

    #[cfg(unix)]
    #[test]
    fn pty_read_slash_command_tracks_cursor_and_emits_resync_tag() {
        use srx_proto::{
            CapFlags, ClientHello, FrameFlags, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
            ServerHello, StreamSeqTracker, read_wire_frame, write_wire_frame,
        };
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-tui-slash-v2-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let sock = dir.join("client.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));
        let _ = listener.set_nonblocking(true);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let generation = Arc::new(AtomicU64::new(3));
        let gen_c = Arc::clone(&generation);
        let next_seq = Arc::new(AtomicU64::new(5));
        let seq_c = Arc::clone(&next_seq);
        let seen_after = Arc::new(std::sync::Mutex::new(Vec::<(u64, Option<u64>)>::new()));
        let seen_c = Arc::clone(&seen_after);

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
                    daemon_nonce: [4u8; 32],
                    requires_reconnect_mac: false,
                    session_caps: offered & CapFlags::PTY_CURSOR_V1.bits(),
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
                    let body = if env.kind == srx_proto::CMD_SESSION_READ_V2 {
                        if let Ok(req) =
                            serde_json::from_slice::<srx_proto::SessionReadV2Req>(&env.body_bytes)
                        {
                            seen_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push((req.after_seq, req.expected_generation));
                        }
                        serde_json::to_vec(&srx_proto::SessionReadV2Resp {
                            session_id: "sess-1".into(),
                            generation: gen_c.load(Ordering::Acquire),
                            next_seq: seq_c.load(Ordering::Acquire),
                            oldest_available_seq: 0,
                            truncated: false,
                            data_utf8: "chunk".into(),
                            alive: true,
                            exit_code: None,
                        })
                        .unwrap_or_default()
                    } else {
                        b"{}".to_vec()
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

        let bridge = DaemonBridge::new(dir.clone());
        let mut app = TuiApp::default();

        let out1 = bridge
            .dispatch_control_slash(&mut app, "/pty-read sess-1")
            .unwrap_or_else(|e| panic!("slash1: {e}"));
        assert!(
            out1.contains("gen=3 next_seq=5 alive=true: chunk"),
            "{out1}"
        );
        assert!(!out1.contains("resync="), "{out1}");

        next_seq.store(9, Ordering::Release);
        let out2 = bridge
            .dispatch_control_slash(&mut app, "/pty-read sess-1")
            .unwrap_or_else(|e| panic!("slash2: {e}"));
        assert!(out2.contains("gen=3 next_seq=9"), "{out2}");
        assert!(!out2.contains("resync="), "{out2}");

        // Explicit after_seq overrides offset while preserving adopted generation=3.
        generation.store(4, Ordering::Release);
        next_seq.store(2, Ordering::Release);
        let out3 = bridge
            .dispatch_control_slash(&mut app, "/pty-read sess-1 0")
            .unwrap_or_else(|e| panic!("slash3: {e}"));
        assert!(
            out3.contains("[resync=GenerationChanged]"),
            "expected resync tag, got: {out3}"
        );

        let recorded = seen_after.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(recorded, vec![(0, None), (5, Some(3)), (0, Some(3))]);

        stop.store(true, Ordering::Release);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn adr0034_tui_daemon_sanitize_market_text_strips_fillers_and_tag_chars() {
        assert_eq!(
            sanitize_market_text("ok\u{034F}\u{180E}\u{3164}\u{FFA0}\u{FFF9}\u{202E}\u{E0061}txt"),
            "oktxt"
        );
    }

    #[test]
    fn daemon_sync_bounds_threads_and_mesh_peers_and_scrubs_metadata() {
        let mut app = TuiApp::new();
        let threads: Vec<srx_proto::ThreadRecord> = (0..(MAX_TUI_SYNCED_THREADS + 20))
            .map(|i| srx_proto::ThreadRecord {
                id: format!("t-{i}\x1b[31m\u{E0001}"),
                title: format!("title-{i}\n\u{202E}ok"),
                provider: "openai\x1b[32m".to_owned(),
                model: "m1\u{E0061}".to_owned(),
                env_mode: srx_proto::ThreadEnvMode::Local,
                worktree_id: Some("wt\x1b[33m".to_owned()),
                session_id: Some("sess\u{200B}".to_owned()),
                status: srx_proto::ThreadStatus::Idle,
                turn_count: 0,
                queued_count: 0,
                created_ns: 0,
                updated_ns: 0,
            })
            .collect();
        apply_synced_threads(&mut app, threads);
        assert_eq!(app.threads.len(), MAX_TUI_SYNCED_THREADS);
        assert_eq!(app.threads[0].id, "t-0");
        assert!(!app.threads[0].title.contains('\n'));
        assert!(!app.threads[0].title.contains('\u{202E}'));
        assert_eq!(app.threads[0].provider, "openai");
        assert_eq!(app.threads[0].model, "m1");
        assert_eq!(app.threads[0].worktree_id.as_deref(), Some("wt"));
        assert_eq!(app.threads[0].session_id.as_deref(), Some("sess"));

        #[cfg(unix)]
        {
            let status = MeshStatusWire {
                enabled: true,
                paused_until_ns: None,
            };
            let peers: Vec<MeshPeerWire> = (0..(MAX_TUI_MESH_PEERS + 10))
                .map(|i| MeshPeerWire {
                    peer_short_id: format!("p-{i}\x1b[31m\u{E0001}"),
                    trust_tier: Some(srx_proto::MeshTrustTier::PersonalFleet),
                    online: true,
                    active_device: Some("dev\n\u{202E}1".to_owned()),
                })
                .collect();
            let banner = mesh_wire_to_banner(&status, &peers, None);
            assert_eq!(banner.peers.len(), MAX_TUI_MESH_PEERS);
            assert_eq!(banner.peers[0].peer_short_id, "p-0");
            assert_eq!(banner.peers[0].active_device.as_deref(), Some("dev 1"));
        }

        let mut settings = srx_proto::AntigravitySettingsDto {
            active_model: "local".to_owned(),
            thinking_level: "medium".to_owned(),
            preset: "default".to_owned(),
            sandbox_enabled: true,
            non_workspace_file_access: "deny".to_owned(),
            internet_access: "deny".to_owned(),
            notifications_enabled: false,
            keep_awake: false,
            command_allowlist: Vec::new(),
            command_denylist: Vec::new(),
            browser_allowlist: Vec::new(),
            default_thread_provider: "srx\x1b[31m\n".to_owned(),
            default_thread_env_mode: "local\u{202E}".to_owned(),
            default_prompt_delivery: "steer\u{E0001}".to_owned(),
            auto_checkpoint_per_turn: true,
            default_pr_base_branch: "main\x1b[32m".to_owned(),
            control_plane_port: 3773,
            control_plane_port_offset: 0,
            t3_untrusted_hooks_blocked: true,
            require_approval_for_new_devices: true,
            show_byo_quota_telemetry: true,
            default_agent_mode: "build".to_owned(),
            compaction_buffer_pct: 15,
            theme_slug: "sharbh-dark".to_owned(),
            diff_mode: "inline".to_owned(),
            show_thinking: false,
            keymap_mode: "cua".to_owned(),
            two_phase_revert: true,
            voice_safety_gate: true,
            roam_start_app: "chat\n".to_owned(),
            roam_chat_mode_default: "plan\u{202E}".to_owned(),
            roam_transcript_detail_level: 1,
            roam_text_zoom_pct: 100,
            roam_show_all_things: false,
            roam_place_inherit_default: true,
            roam_public_hosts: (0..40).map(|i| format!("host-{i}\x1b[31m")).collect(),
            roam_a2a_enabled: false,
            roam_canvas_follow_enabled: true,
            roam_widgets_sandbox_only: true,
            roam_backup_target: "local\u{E0061}".to_owned(),
            roam_onboarding_completed: false,
            work_mode: "focus\n\u{200B}".to_owned(),
            browser_tab_muted: false,
        };
        apply_synced_settings(&mut app, settings.clone());
        assert_eq!(app.settings_model.default_thread_provider, "srx ");
        assert_eq!(app.settings_model.default_thread_env_mode, "local");
        assert_eq!(app.settings_model.default_prompt_delivery, "steer");
        assert_eq!(
            app.settings_model.roam_public_hosts.len(),
            MAX_TUI_ROAM_PUBLIC_HOSTS
        );
        assert_eq!(app.settings_model.roam_public_hosts[0], "host-0");
        assert_eq!(app.settings_model.roam_backup_target, "local");
        assert_eq!(app.settings_model.work_mode, "focus ");
        settings.roam_start_app = "clean".to_owned();
        let _ = settings;
    }

    #[test]
    fn normalize_tui_agent_mode_and_model_id_map_canonical_values() {
        assert_eq!(DaemonBridge::normalize_tui_agent_mode("plan"), "Plan");
        assert_eq!(DaemonBridge::normalize_tui_agent_mode("EXPLORE"), "Explore");
        assert_eq!(DaemonBridge::normalize_tui_agent_mode("Fast"), "General");
        assert_eq!(DaemonBridge::normalize_tui_agent_mode("general"), "General");
        assert_eq!(DaemonBridge::normalize_tui_agent_mode("Build"), "Build");
        assert_eq!(
            DaemonBridge::normalize_tui_agent_mode("orchestrator"),
            "Orchestrator"
        );
        assert_eq!(
            DaemonBridge::normalize_tui_agent_mode("orch"),
            "Orchestrator"
        );
        assert_eq!(DaemonBridge::normalize_tui_agent_mode("unknown"), "Build");

        assert_eq!(DaemonBridge::normalize_tui_model_id(None), None);
        assert_eq!(DaemonBridge::normalize_tui_model_id(Some("  ")), None);
        assert_eq!(
            DaemonBridge::normalize_tui_model_id(Some("local-default")),
            None
        );
        assert_eq!(DaemonBridge::normalize_tui_model_id(Some("local")), None);
        assert_eq!(
            DaemonBridge::normalize_tui_model_id(Some(" qwen3:8b ")),
            Some("qwen3:8b".to_owned())
        );
    }

    #[test]
    fn sync_pending_approval_modal_opens_prefers_active_session_preserves_state_and_clears_when_settled()
     {
        let mut app = TuiApp::new();
        app.active_chat_session_id = Some("sess-active".to_owned());
        let mk = |id: &str, sid: &str, status: &str| PendingApprovalRecord {
            id: id.to_owned(),
            session_id: Some(sid.to_owned()),
            title: format!("cmd-{id}"),
            scope: "ExecCommand:Tool:echo".to_owned(),
            status: status.to_owned(),
            created_ns: 1,
            decided_ns: None,
            thread_id: Some("turn-1".to_owned()),
            action_digest: None,
            action_risk: Some("local_state_write".to_owned()),
            payload_blake3: Some([7u8; 32]),
            assurance_ext: None,
        };

        let records = vec![
            mk("other-1", "sess-other", "pending"),
            mk("active-1", "sess-active", "pending"),
        ];
        assert!(sync_pending_approval_modal(&mut app, &records));
        assert_eq!(
            app.approval_modal
                .as_ref()
                .and_then(|m| m.daemon_approval_id.as_deref()),
            Some("active-1")
        );

        // Preserve selection/minimized state when the same pending approval stays on top.
        if let Some(m) = app.approval_modal.as_mut() {
            m.selected_index = 0;
            m.minimized = true;
        }
        assert!(!sync_pending_approval_modal(&mut app, &records));
        let kept = app.approval_modal.as_ref();
        assert_eq!(kept.map(|m| m.selected_index), Some(0));
        assert_eq!(kept.map(|m| m.minimized), Some(true));

        // Clear daemon-backed modal when no pending approvals remain.
        let settled = vec![mk("active-1", "sess-active", "allowed")];
        assert!(sync_pending_approval_modal(&mut app, &settled));
        assert!(app.approval_modal.is_none());
    }

    #[test]
    fn load_unified_diff_into_review_preserves_headers_risk_sorting_redaction_and_truncation() {
        let mut app = TuiApp::new();
        let secret = "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef";
        let sample = format!(
            "diff --git a/Cargo.lock b/Cargo.lock\n\
--- a/Cargo.lock\n\
+++ b/Cargo.lock\n\
@@ -1,2 +1,2 @@\n\
-version = \"0.0.1\"\n\
+version = \"0.0.2\"\n\
diff --git a/src/lib.rs b/src/lib.rs\n\
--- a/src/lib.rs\n\
+++ b/src/lib.rs\n\
@@ -1,1 +1,2 @@\n\
 pub fn ok() {{}}\n\
+const KEY: &str = \"{secret}\";\n\
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n\
--- a/.github/workflows/ci.yml\n\
+++ b/.github/workflows/ci.yml\n\
@@ -1,1 +1,1 @@\n\
-runs-on: ubuntu-22.04\n\
+runs-on: ubuntu-24.04\n"
        );

        let count = load_unified_diff_into_review(&mut app, &sample, false);
        assert_eq!(count, 3);
        assert!(!app.diff_truncated);
        assert!(
            app.diff_review
                .hunks
                .iter()
                .any(|l| l.starts_with("diff --git "))
        );
        assert!(
            app.diff_review
                .hunks
                .iter()
                .any(|l| l.starts_with("+++ b/"))
        );
        assert!(
            app.diff_review.hunks.iter().all(|l| !l.contains(secret)),
            "secret token must be redacted"
        );

        let sections = app.diff_review.prioritized_sections();
        assert_eq!(sections.len(), 3);
        assert_eq!(sections[0].path, ".github/workflows/ci.yml");
        assert_eq!(sections[0].risk, srx_kit::DiffHunkRisk::High);
        assert_eq!(sections[1].path, "src/lib.rs");
        assert_eq!(sections[1].risk, srx_kit::DiffHunkRisk::Normal);
        assert_eq!(sections[2].path, "Cargo.lock");
        assert_eq!(sections[2].risk, srx_kit::DiffHunkRisk::Boilerplate);

        let mut oversized = String::from(
            "diff --git a/src/big.rs b/src/big.rs\n+++ b/src/big.rs\n@@ -1,1 +1,2100 @@\n",
        );
        for i in 0..(MAX_DIFF_REVIEW_LINES + 50) {
            oversized.push_str(&format!("+line {i}\n"));
        }
        let _ = load_unified_diff_into_review(&mut app, &oversized, false);
        assert!(app.diff_truncated);
        assert_eq!(app.diff_review.hunks.len(), MAX_DIFF_REVIEW_LINES);

        let empty_count = load_unified_diff_into_review(&mut app, "   \n", false);
        assert_eq!(empty_count, 0);
        assert!(app.diff_review.hunks.is_empty());
        assert!(!app.diff_truncated);
    }

    #[test]
    fn sync_session_diff_reads_cuj1_patch_restore_points_and_rejects_symlinks() {
        use crate::app::{DiffReviewController as _, DiffScopeMode};

        let base = std::env::temp_dir().join(format!(
            "srx-tui-diff-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let sid = "sess_alpha-1";
        let cuj1_dir = base.join("cuj1").join(sid);
        let rp_dir = base.join("restore-points");
        std::fs::create_dir_all(&cuj1_dir).unwrap_or_else(|e| panic!("create cuj1 dir: {e}"));
        std::fs::create_dir_all(&rp_dir)
            .unwrap_or_else(|e| panic!("create restore-points dir: {e}"));

        let patch_diff = "\
diff --git a/src/main.rs b/src/main.rs
+++ b/src/main.rs
@@ -1,1 +1,1 @@
-fn a() {}
+fn b() {}
";
        let rp1 = "\
diff --git a/src/one.rs b/src/one.rs
+++ b/src/one.rs
@@ -1,1 +1,1 @@
-let x = 1;
+let x = 2;
";
        let rp2 = "\
diff --git a/src/two.rs b/src/two.rs
+++ b/src/two.rs
@@ -1,1 +1,1 @@
-let y = 1;
+let y = 2;
";
        std::fs::write(cuj1_dir.join("patch.diff"), patch_diff)
            .unwrap_or_else(|e| panic!("write patch: {e}"));
        std::fs::write(rp_dir.join(format!("{sid}-001.diff")), rp1)
            .unwrap_or_else(|e| panic!("write rp1: {e}"));
        std::fs::write(rp_dir.join(format!("{sid}-002.diff")), rp2)
            .unwrap_or_else(|e| panic!("write rp2: {e}"));
        std::fs::write(rp_dir.join("other-001.diff"), patch_diff)
            .unwrap_or_else(|e| panic!("write unrelated rp: {e}"));

        let bridge = DaemonBridge::new(base.clone());
        let mut app = TuiApp::new();
        app.active_chat_session_id = Some(sid.to_owned());

        // LastTurnOnly prefers cuj1/<sid>/patch.diff.
        app.diff_review.set_scope(DiffScopeMode::LastTurnOnly);
        let last_count = bridge
            .sync_session_diff(&mut app, None)
            .unwrap_or_else(|e| panic!("sync last: {e}"));
        assert_eq!(last_count, 1);
        assert_eq!(
            app.diff_review.prioritized_sections()[0].path,
            "src/main.rs"
        );

        // CumulativeUnreviewed concatenates matching restore-points/<sid>-*.diff.
        app.diff_review
            .set_scope(DiffScopeMode::CumulativeUnreviewed);
        let cum_count = bridge
            .sync_session_diff(&mut app, None)
            .unwrap_or_else(|e| panic!("sync cum: {e}"));
        assert_eq!(cum_count, 2);
        let paths: Vec<String> = app
            .diff_review
            .prioritized_sections()
            .into_iter()
            .map(|s| s.path)
            .collect();
        assert!(paths.contains(&"src/one.rs".to_owned()));
        assert!(paths.contains(&"src/two.rs".to_owned()));

        // Symlinks and unsafe session IDs must be rejected.
        let escape_target = base.join("escape.diff");
        std::fs::write(&escape_target, patch_diff).unwrap_or_else(|e| panic!("write escape: {e}"));
        assert!(
            read_cuj1_session_diff_bytes(&base, "../escape", DiffScopeMode::LastTurnOnly).is_none()
        );
        #[cfg(unix)]
        {
            let sym_sid = "sess_sym";
            let sym_dir = base.join("cuj1").join(sym_sid);
            std::fs::create_dir_all(&sym_dir).unwrap_or_else(|e| panic!("create sym dir: {e}"));
            std::os::unix::fs::symlink(&escape_target, sym_dir.join("patch.diff"))
                .unwrap_or_else(|e| panic!("create patch symlink: {e}"));
            std::os::unix::fs::symlink(&escape_target, rp_dir.join(format!("{sym_sid}-001.diff")))
                .unwrap_or_else(|e| panic!("create rp symlink: {e}"));
            assert!(
                read_cuj1_session_diff_bytes(&base, sym_sid, DiffScopeMode::LastTurnOnly).is_none()
            );
            assert!(
                read_cuj1_session_diff_bytes(&base, sym_sid, DiffScopeMode::CumulativeUnreviewed)
                    .is_none()
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(all(test, unix))]
mod daemon_health_tests {
    use super::*;

    // A lost or restored daemon connection must add exactly one notice, and only on
    // the change. A steady connection and a steady outage add nothing (issue #2240).
    #[test]
    fn daemon_health_notes_only_on_transitions() {
        let mut bridge = DaemonBridge::new(std::path::PathBuf::from("/nonexistent-srx-2240"));
        let mut app = TuiApp::new();
        let base = app.chat_lines.len();

        // First reachable reading: no notice, no redraw.
        assert!(!bridge.note_daemon_health(&mut app, true));
        assert_eq!(app.chat_lines.len(), base);
        // Still reachable: no notice.
        assert!(!bridge.note_daemon_health(&mut app, true));
        assert_eq!(app.chat_lines.len(), base);

        // Connection lost: one notice, and it asks for a redraw.
        assert!(bridge.note_daemon_health(&mut app, false));
        assert_eq!(app.chat_lines.len(), base + 1);
        assert!(app.chat_lines[base].contains("connection lost"));

        // Still lost: no extra notice, no redraw.
        assert!(!bridge.note_daemon_health(&mut app, false));
        assert_eq!(app.chat_lines.len(), base + 1);

        // Connection restored: one notice, and it asks for a redraw.
        assert!(bridge.note_daemon_health(&mut app, true));
        assert_eq!(app.chat_lines.len(), base + 2);
        assert!(app.chat_lines[base + 1].contains("restored"));
    }

    #[test]
    fn read_cuj1_session_todos_formats_items_and_rejects_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "srx-tui-todos-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let sid = "sess_todos_1";
        let dir = base.join("cuj1").join(sid);
        std::fs::create_dir_all(&dir).expect("create cuj1 dir");
        std::fs::write(
            dir.join("todos.json"),
            r#"[
                {"content":"Write tests","status":"completed"},
                {"title":"Wire /todos","status":"in_progress","priority":"high"},
                {"task":"Cleanup","status":"cancelled"},
                "Plain string task"
            ]"#,
        )
        .expect("write todos");

        let lines = read_cuj1_session_todos(&base, sid).expect("read todos");
        assert_eq!(
            lines,
            vec![
                "[x] Write tests".to_owned(),
                "[~] Wire /todos (high)".to_owned(),
                "[-] Cleanup".to_owned(),
                "[ ] Plain string task".to_owned(),
            ]
        );

        let empty_sid = "sess_empty";
        let empty_dir = base.join("cuj1").join(empty_sid);
        std::fs::create_dir_all(&empty_dir).expect("create empty dir");
        std::fs::write(empty_dir.join("todos.json"), "[]").expect("write empty");
        assert_eq!(read_cuj1_session_todos(&base, empty_sid), Some(Vec::new()));

        assert!(read_cuj1_session_todos(&base, "../escape").is_none());

        #[cfg(unix)]
        {
            let sym_sid = "sess_sym";
            let sym_dir = base.join("cuj1").join(sym_sid);
            std::fs::create_dir_all(&sym_dir).expect("create sym dir");
            std::os::unix::fs::symlink(dir.join("todos.json"), sym_dir.join("todos.json"))
                .expect("create symlink");
            assert!(read_cuj1_session_todos(&base, sym_sid).is_none());
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
