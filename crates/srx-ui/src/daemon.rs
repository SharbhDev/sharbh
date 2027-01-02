//! Live `srxd` Unix-socket IPC client, read-only sync bridge, and ORCA-parity desktop actions.

use crate::shell::DesktopShell;
use serde::{Deserialize, Serialize};
use srx_kit::SurfaceError;
use srx_proto::{
    ApprovalDecideReq, DispatchRecord, GateCreateReq, GateListReq, GateRecord, GateResolveReq,
    GateResolveResp, GraphBacklinksReq, GraphBacklinksResp, GraphDatalogQueryReq,
    GraphDatalogQueryResp, GraphForceLayoutReq, GraphForceLayoutResp, GraphNeighborsReq,
    GraphNeighborsResp, GraphPageListReq, GraphPageListResp, GraphQueryReq, GraphQueryResp,
    GraphReindexPathReq, GraphReindexPathResp, GraphResolveRefReq, GraphResolveRefResp,
    GraphStatusReq, GraphStatusResp, IndexStatusResp, LiveSessionInfo, LoopStartRequest,
    LoopStartResponse, MailboxCheckReq, MailboxMessage, MailboxSendReq, MapRpcRequest,
    MapRpcResponse, McpCallReq, McpCallResp, McpGrantDto, McpGrantReq, McpGrantsListReq,
    McpGrantsListResp, McpProbeReq, McpProbeResp, McpRevokeReq, McpRevokeResp, McpStatusResp,
    OutlinerDeletePageReq, OutlinerDeletePageResp, OutlinerPatchFileReq, OutlinerPatchFileResp,
    OutlinerRenamePageReq, OutlinerRenamePageResp, PairCreateReq, PairRevokeReq,
    PairedDeviceRecord, PdfAnnotationListReq, PdfAnnotationListResp, PdfAnnotationUpsertReq,
    PdfAnnotationUpsertResp, PendingApprovalRecord, PlanGetRequest, PlanGetResponse,
    PlanListResponse, PlanMutationOp, PlanMutationResponse, PlanProposalApplyRequest,
    PlanProposalApplyResponse, PlanProposeRequest, PlanProposeResponse, ProtoVersion,
    ProtocolSurfaceClearLspReq, ProtocolSurfaceIngestReq, ProtocolSurfaceSnapshotResp,
    ProtocolSurfaceState, RelayProbeResp, RelayStatusResp, RunCreateReq, RunRecord, RunUpdateReq,
    SessionKillReq, SessionReadReq, SessionReadResp, SessionReadV2Req, SessionReadV2Resp,
    SessionResizeReq, SessionSpawnReq, SessionWriteReq, SrsDueListReq, SrsDueListResp,
    SrsRecordReviewReq, SrsRecordReviewResp, SwarmEventSubscribeRequest, SwarmPushEvent,
    TaskCreateReq, TaskListReq, TaskRecord, TaskUpdateReq, VerifySelfTestResp, VerifyStatusResp,
    WhiteboardLoadReq, WhiteboardLoadResp, WhiteboardPatchReq, WhiteboardPatchResp,
    WorkDispatchRequest, WorkDispatchResponse, WorkerDoneReq, WorkerListReq, WorkerStartReq,
    WorktreeApplyPatchReq, WorktreeApplyPatchResp, WorktreeCardUpdateReq, WorktreeCreateReq,
    WorktreeDiffReq, WorktreeDiffResp, WorktreeRecord, WorktreeRemoveReq,
};
#[cfg(unix)]
use srx_proto::{
    CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_BROWSER_ACT, CMD_BROWSER_ADD_TO_CHAT,
    CMD_BROWSER_LOGS, CMD_BROWSER_NAVIGATE, CMD_BROWSER_OPEN, CMD_BROWSER_SNAPSHOT,
    CMD_CUSTOMIZATION_LIST, CMD_EDITOR_AUDIT_SAVE, CMD_EDITOR_OPEN, CMD_EDITOR_WAIT_EVENT,
    CMD_GATE_CREATE, CMD_GATE_LIST, CMD_GATE_RESOLVE, CMD_GRAPH_BACKLINKS, CMD_GRAPH_DATALOG_QUERY,
    CMD_GRAPH_FORCE_LAYOUT, CMD_GRAPH_NEIGHBORS, CMD_GRAPH_PAGE_LIST, CMD_GRAPH_QUERY,
    CMD_GRAPH_REINDEX_PATH, CMD_GRAPH_RESOLVE_REF, CMD_GRAPH_STATUS, CMD_ID_DEVICE_ADD,
    CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE, CMD_ID_FEDERATION_BIND, CMD_ID_FEDERATION_LIST,
    CMD_ID_FEDERATION_REVOKE, CMD_ID_LINK_TV, CMD_ID_PROFILE_LIST, CMD_ID_STATUS, CMD_INDEX_STATUS,
    CMD_INLINE_EDIT_CANCEL, CMD_INLINE_EDIT_START, CMD_LEARN_APPLY, CMD_LEARN_DRAFT,
    CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND, CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST,
    CMD_MCP_PROBE, CMD_MCP_REVOKE, CMD_MCP_STATUS, CMD_OUTLINER_DELETE_PAGE,
    CMD_OUTLINER_PATCH_FILE, CMD_OUTLINER_RENAME_PAGE, CMD_PAIR_APPROVE, CMD_PAIR_CREATE,
    CMD_PAIR_LIST, CMD_PAIR_REVOKE, CMD_PDF_ANNOTATION_LIST, CMD_PDF_ANNOTATION_UPSERT, CMD_PING,
    CMD_PLAN_GRAPH, CMD_PROTOCOL_SURFACE_CLEAR_LSP, CMD_PROTOCOL_SURFACE_GET,
    CMD_PROTOCOL_SURFACE_INGEST, CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_RUN_CREATE, CMD_RUN_LIST,
    CMD_RUN_UPDATE, CMD_SCHEDULE_CREATE, CMD_SCHEDULE_DELETE, CMD_SCHEDULE_LIST,
    CMD_SCHEDULE_RUN_NOW, CMD_SCHEDULE_TOGGLE, CMD_SESSION_FORK, CMD_SESSION_KILL,
    CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_READ_V2, CMD_SESSION_RESIZE, CMD_SESSION_SPAWN,
    CMD_SESSION_WRITE, CMD_SETTINGS_GET, CMD_SETTINGS_UPDATE, CMD_SRS_DUE_LIST,
    CMD_SRS_RECORD_REVIEW, CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST, CMD_SUBAGENT_MESSAGE,
    CMD_SUBAGENT_SPAWN, CMD_TASK_CREATE, CMD_TASK_LIST, CMD_TASK_UPDATE, CMD_THREAD_ARCHIVE,
    CMD_THREAD_CHECKPOINT_CREATE, CMD_THREAD_CHECKPOINT_LIST, CMD_THREAD_CHECKPOINT_REVERT,
    CMD_THREAD_CREATE, CMD_THREAD_HANDOFF, CMD_THREAD_LIST, CMD_THREAD_QUEUE_LIST,
    CMD_THREAD_QUEUE_PUSH, CMD_THREAD_SETTLE, CMD_THREAD_SWITCH_MODEL, CMD_THREAD_UNSETTLE,
    CMD_USAGE_SUMMARY, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS, CMD_WHITEBOARD_LOAD,
    CMD_WHITEBOARD_PATCH, CMD_WORKER_DONE, CMD_WORKER_LIST, CMD_WORKER_START,
    CMD_WORKTREE_APPLY_PATCH, CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF,
    CMD_WORKTREE_LIST, CMD_WORKTREE_PR_DRAFT, CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE,
    CMD_WORKTREE_UPDATE_CARD, GateStatus, LocalRpcClient, SocketPlane, rpc_kind,
};
use std::path::{Path, PathBuf};

#[cfg(unix)]
const MAX_GATE_RUNS_PER_REFRESH: usize = 16;
#[cfg(unix)]
const MAX_GATES_PER_REFRESH: usize = 64;
#[cfg(unix)]
const MAX_TASKS_PER_REFRESH: usize = 64;
#[cfg(unix)]
const MAX_DISPATCHES_PER_REFRESH: usize = 64;

/// Validated response returned by `CMD_PROXIMITY_PAIR` (`0x0A0D`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ProximityPairView {
    pub paired: bool,
    pub session_id: String,
    pub peer_short_fingerprint: String,
    pub remaining_ttl_secs: u64,
    pub foreground_manual_only: bool,
    pub disclosure: String,
}

fn validate_proximity_fingerprint(fp: &str) -> Result<(), SurfaceError> {
    if !(4..=64).contains(&fp.len()) || !fp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(SurfaceError::Platform(
            "peer_short_fingerprint must be 4..=64 ASCII alphanumeric or '-' chars".to_owned(),
        ));
    }
    Ok(())
}

fn validate_proximity_change_id(change_id: &str) -> Result<(), SurfaceError> {
    if change_id.is_empty() || change_id.len() > 64 {
        return Err(SurfaceError::Platform(
            "change_id length must be within 1..=64".to_owned(),
        ));
    }
    if change_id.starts_with('-') || change_id.contains("..") {
        return Err(SurfaceError::Platform(
            "change_id must not start with '-' or contain '..'".to_owned(),
        ));
    }
    if !change_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SurfaceError::Platform(
            "change_id contains invalid ASCII characters".to_owned(),
        ));
    }
    Ok(())
}

/// Read-only snapshot of live `srxd` state projected into [`DesktopShell`].
#[cfg(unix)]
#[derive(serde::Deserialize)]
struct PingEgressWire {
    #[serde(default)]
    egress_tier: Option<srx_proto::EgressTier>,
    /// Daemon run time in milliseconds, from the process `started_at` instant. The chat
    /// subscriber reads it to tell a same-process reconnect from a restart (uptime resets near 0).
    #[serde(default)]
    uptime_ms: Option<u64>,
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
fn proximity_wire_to_view(
    wire: &ProximityStatusWire,
    egress_tier: Option<srx_proto::EgressTier>,
) -> srx_kit::ProximitySurfaceView {
    if egress_tier == Some(srx_proto::EgressTier::AirgapLocal) {
        return srx_kit::ProximitySurfaceView::for_airgap_override();
    }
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
            .map(|p| srx_kit::MeshPeerBadge {
                peer_short_id: p.peer_short_id.clone(),
                trust_tier: p
                    .trust_tier
                    .unwrap_or(srx_proto::MeshTrustTier::PersonalFleet),
                online: p.online,
                active_device: p.active_device.clone(),
            })
            .collect(),
    }
}

#[cfg(unix)]
fn fetch_mesh_banner(
    client: &mut LocalRpcClient,
    egress_tier: Option<srx_proto::EgressTier>,
) -> srx_kit::MeshBannerState {
    if egress_tier == Some(srx_proto::EgressTier::AirgapLocal) {
        return srx_kit::MeshBannerState::for_airgap_override();
    }
    let Ok(bytes) = client.call_raw(rpc_kind::CMD_MESH_STATUS, Vec::new()) else {
        return srx_kit::MeshBannerState::disabled();
    };
    let Ok(status) = serde_json::from_slice::<MeshStatusWire>(&bytes) else {
        return srx_kit::MeshBannerState::disabled();
    };
    let peers = client
        .call_raw(rpc_kind::CMD_MESH_LIST_PEERS, Vec::new())
        .ok()
        .and_then(|b| serde_json::from_slice::<MeshPeersWire>(&b).ok())
        .map_or_else(Vec::new, |w| w.peers);
    mesh_wire_to_banner(&status, &peers, egress_tier)
}

#[cfg(unix)]
fn fetch_identity_detail(
    client: &mut LocalRpcClient,
    egress_tier: Option<srx_proto::EgressTier>,
) -> srx_kit::IdentityDetailView {
    let Ok(bytes) = client.call_raw(CMD_ID_STATUS, Vec::new()) else {
        return srx_kit::IdentityDetailView::inactive();
    };
    let Ok(status) = serde_json::from_slice::<srx_proto::IdStatusResp>(&bytes) else {
        return srx_kit::IdentityDetailView::inactive();
    };
    if !status.active {
        return srx_kit::IdentityDetailView::from_responses(&status, egress_tier, None, None, None);
    }
    let devices = client
        .call_raw(CMD_ID_DEVICE_LIST, Vec::new())
        .ok()
        .and_then(|b| serde_json::from_slice::<srx_proto::IdDeviceListResp>(&b).ok());
    let fed = client
        .call_raw(CMD_ID_FEDERATION_LIST, Vec::new())
        .ok()
        .and_then(|b| serde_json::from_slice::<srx_proto::IdFederationListResp>(&b).ok());
    let prof = client
        .call_raw(CMD_ID_PROFILE_LIST, Vec::new())
        .ok()
        .and_then(|b| serde_json::from_slice::<srx_proto::IdProfileListResp>(&b).ok());
    srx_kit::IdentityDetailView::from_responses(
        &status,
        egress_tier,
        devices.as_ref(),
        fed.as_ref(),
        prof.as_ref(),
    )
}

#[cfg(any(unix, test))]
fn validate_blob_filter(raw: &str) -> Result<String, SurfaceError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > srx_kit::MAX_BLOB_LABEL_BYTES
        || clean
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
    {
        return Err(SurfaceError::Platform(
            "Blob filter name must be 1..=128 safe bytes without path separators.".to_owned(),
        ));
    }
    Ok(clean.to_owned())
}

#[cfg(any(unix, test))]
fn validate_blob_stop_id(raw: &str) -> Result<String, SurfaceError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > srx_kit::MAX_BLOB_LABEL_BYTES
        || clean
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || srx_policy::is_invisible_format(c))
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
    {
        return Err(SurfaceError::Platform(
            "Blob stop id must be 1..=128 non-whitespace printable bytes.".to_owned(),
        ));
    }
    Ok(clean.to_owned())
}

#[cfg(any(unix, test))]
fn validate_blob_explain_target(raw: &str) -> Result<String, SurfaceError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 2048
        || clean
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return Err(SurfaceError::Platform(
            "Blob explain target must be 1..=2048 bytes without control characters.".to_owned(),
        ));
    }
    Ok(clean.to_owned())
}

#[cfg(unix)]
fn fetch_blob_surface(
    client: &mut LocalRpcClient,
    egress_tier: Option<srx_proto::EgressTier>,
    name: Option<String>,
) -> srx_kit::BlobSurfaceView {
    let Some(tier) = egress_tier.filter(|t| *t != srx_proto::EgressTier::AirgapLocal) else {
        return srx_kit::BlobSurfaceView::for_airgap_override();
    };
    let Ok(body) = serde_json::to_vec(&srx_proto::BlobStatusRequest { name }) else {
        return srx_kit::BlobSurfaceView::empty(tier);
    };
    let Ok(bytes) = client.call_raw(rpc_kind::CMD_BLOB_STATUS, body) else {
        return srx_kit::BlobSurfaceView::empty(tier);
    };
    let Ok(resp) = serde_json::from_slice::<srx_proto::BlobStatusResponse>(&bytes) else {
        return srx_kit::BlobSurfaceView::empty(tier);
    };
    srx_kit::BlobSurfaceView::from_status(tier, &resp)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DaemonSnapshot {
    pub connected: bool,
    pub worktrees: Vec<WorktreeRecord>,
    pub sessions: Vec<LiveSessionInfo>,
    pub pending_approvals: usize,
    pub plugins_safe_mode: bool,
    pub plugins: Vec<srx_proto::PluginSummaryDto>,
    pub plugin_slots: Vec<srx_proto::UiSlotTree>,
    pub egress_tier: Option<srx_proto::EgressTier>,
    pub proximity_view: srx_kit::ProximitySurfaceView,
    pub mesh_banner: srx_kit::MeshBannerState,
    pub identity_view: srx_kit::IdentityStatusView,
    pub identity_detail: srx_kit::IdentityDetailView,
    pub blob_view: srx_kit::BlobSurfaceView,
}

/// Polls a local `srxd` daemon's `client.sock` for worktrees, sessions, and approvals.
#[derive(Debug, Clone)]
pub struct UiDaemonBridge {
    state_dir: PathBuf,
}

#[cfg(unix)]
const MAX_POOLED_BRIDGES: usize = 16;

#[cfg(unix)]
fn ui_bridge_pool() -> &'static std::sync::Mutex<std::collections::BTreeMap<PathBuf, LocalRpcClient>>
{
    static UI_BRIDGE_POOL: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<PathBuf, LocalRpcClient>>,
    > = std::sync::OnceLock::new();
    UI_BRIDGE_POOL.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

#[cfg(unix)]
fn insert_pooled_bridge(state_dir: PathBuf, client: LocalRpcClient) {
    let mut guard = ui_bridge_pool().lock().unwrap_or_else(|e| e.into_inner());
    while guard.len() >= MAX_POOLED_BRIDGES && !guard.contains_key(&state_dir) {
        let _ = guard.pop_first();
    }
    guard.insert(state_dir, client);
}

#[cfg(all(unix, test))]
pub(crate) fn clear_bridge_pool_for_test() {
    let mut guard = ui_bridge_pool().lock().unwrap_or_else(|e| e.into_inner());
    guard.clear();
}

impl UiDaemonBridge {
    /// Creates a daemon bridge bound to `state_dir`.
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    /// Returns the daemon state directory path.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    #[cfg(unix)]
    fn with_pooled_client<T, F>(&self, mut op: F) -> Result<T, SurfaceError>
    where
        F: FnMut(&mut LocalRpcClient) -> Result<T, SurfaceError>,
    {
        let sock = self.state_dir.join("client.sock");
        let (had_cached, mut client) = {
            let mut guard = ui_bridge_pool().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = guard.remove(&self.state_dir) {
                (true, c)
            } else {
                drop(guard);
                let fresh = LocalRpcClient::connect_with_ext_caps(
                    &sock,
                    SocketPlane::Client,
                    srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
                    &[
                        srx_proto::EXT_CAP_HOST_DISCOVERY_V1,
                        srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1,
                    ],
                )
                .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
                (false, fresh)
            }
        };
        match op(&mut client) {
            Ok(val) => {
                insert_pooled_bridge(self.state_dir.clone(), client);
                Ok(val)
            }
            Err(err) if had_cached && is_transport_disconnect(&err) => {
                drop(client);
                let mut fresh = LocalRpcClient::connect_with_ext_caps(
                    &sock,
                    SocketPlane::Client,
                    srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
                    &[
                        srx_proto::EXT_CAP_HOST_DISCOVERY_V1,
                        srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1,
                    ],
                )
                .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
                match op(&mut fresh) {
                    Ok(val) => {
                        insert_pooled_bridge(self.state_dir.clone(), fresh);
                        Ok(val)
                    }
                    Err(retry_err) => {
                        if !is_transport_disconnect(&retry_err) {
                            insert_pooled_bridge(self.state_dir.clone(), fresh);
                        }
                        Err(retry_err)
                    }
                }
            }
            Err(err) => {
                if !is_transport_disconnect(&err) {
                    insert_pooled_bridge(self.state_dir.clone(), client);
                }
                Err(err)
            }
        }
    }

    /// Queries `srxd` over local IPC and returns an offline snapshot when unreachable.
    #[cfg(unix)]
    pub fn poll(&self) -> DaemonSnapshot {
        record_ipc_call_on_current_thread("UiDaemonBridge::poll");
        let Ok(snapshot) = self.with_pooled_client(|client| {
            let mut snapshot = DaemonSnapshot {
                connected: true,
                ..DaemonSnapshot::default()
            };
            if let Ok(bytes) = client.call_raw(CMD_WORKTREE_LIST, Vec::new())
                && let Ok(worktrees) = serde_json::from_slice::<Vec<WorktreeRecord>>(&bytes)
            {
                snapshot.worktrees = worktrees;
            }
            if let Ok(bytes) = client.call_raw(CMD_SESSION_LIST, Vec::new())
                && let Ok(sessions) = serde_json::from_slice::<Vec<LiveSessionInfo>>(&bytes)
            {
                snapshot.sessions = sessions;
            }
            if let Ok(bytes) = client.call_raw(CMD_APPROVAL_LIST, Vec::new())
                && let Ok(approvals) = serde_json::from_slice::<Vec<PendingApprovalRecord>>(&bytes)
            {
                snapshot.pending_approvals =
                    approvals.iter().filter(|a| a.status == "pending").count();
            }
            if let Ok(bytes) = client.call_raw(rpc_kind::PLUGIN_LIST, Vec::new())
                && let Ok(list) = serde_json::from_slice::<srx_proto::PluginListResp>(&bytes)
            {
                snapshot.plugins_safe_mode = list.safe_mode;
                snapshot.plugins = list.plugins;
            }
            if let Ok(bytes) = client.call_raw(rpc_kind::PLUGIN_UI_SLOT_LIST, Vec::new())
                && let Ok(slots) = serde_json::from_slice::<srx_proto::PluginUiSlotListResp>(&bytes)
            {
                snapshot.plugin_slots = slots.slots;
            }
            if let Ok(bytes) = client.call_raw(CMD_PING, Vec::new())
                && let Ok(ping) = serde_json::from_slice::<PingEgressWire>(&bytes)
            {
                snapshot.egress_tier = ping.egress_tier;
            }
            if let Ok(bytes) = client.call_raw(rpc_kind::CMD_PROXIMITY_STATUS, Vec::new())
                && let Ok(wire) = serde_json::from_slice::<ProximityStatusWire>(&bytes)
            {
                snapshot.proximity_view = proximity_wire_to_view(&wire, snapshot.egress_tier);
            } else if snapshot.egress_tier == Some(srx_proto::EgressTier::AirgapLocal) {
                snapshot.proximity_view = srx_kit::ProximitySurfaceView::for_airgap_override();
            }
            snapshot.mesh_banner = fetch_mesh_banner(client, snapshot.egress_tier);
            let identity_detail = fetch_identity_detail(client, snapshot.egress_tier);
            snapshot.identity_view = identity_detail.status.clone();
            snapshot.identity_detail = identity_detail;
            snapshot.blob_view = fetch_blob_surface(client, snapshot.egress_tier, None);
            Ok(snapshot)
        }) else {
            return DaemonSnapshot::default();
        };
        snapshot
    }

    /// Lists installed plugins over `srxd` IPC (`0x0F01`, `FF-169`).
    #[cfg(unix)]
    pub fn list_plugins(&self) -> Result<srx_proto::PluginListResp, SurfaceError> {
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::PLUGIN_LIST, Vec::new())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_LIST JSON: {e}")))
        })
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn list_plugins(&self) -> Result<srx_proto::PluginListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Explains one plugin's Cedar decision and CRL state over `srxd` IPC (`0x0F08`, `FF-169`).
    #[cfg(unix)]
    pub fn explain_plugin(
        &self,
        plugin_id: &str,
    ) -> Result<srx_proto::PluginExplainResp, SurfaceError> {
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::PLUGIN_EXPLAIN, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_EXPLAIN JSON: {e}")))
        })
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn explain_plugin(
        &self,
        _plugin_id: &str,
    ) -> Result<srx_proto::PluginExplainResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Lists active validated plugin `UiSlotTree` entries over `srxd` IPC (`0x0F0B`, `FF-169`).
    #[cfg(unix)]
    pub fn list_plugin_slots(&self) -> Result<srx_proto::PluginUiSlotListResp, SurfaceError> {
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::PLUGIN_UI_SLOT_LIST, Vec::new())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes).map_err(|e| {
                SurfaceError::Platform(format!("invalid PLUGIN_UI_SLOT_LIST JSON: {e}"))
            })
        })
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn list_plugin_slots(&self) -> Result<srx_proto::PluginUiSlotListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Enables an installed plugin over `srxd` IPC (`0x0F03`, `FF-169`).
    #[cfg(unix)]
    pub fn enable_plugin(
        &self,
        plugin_id: &str,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::PLUGIN_ENABLE, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_ENABLE JSON: {e}")))
        })
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn enable_plugin(
        &self,
        _plugin_id: &str,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Disables an active plugin over `srxd` IPC (`0x0F04`, `FF-169`).
    #[cfg(unix)]
    pub fn disable_plugin(
        &self,
        plugin_id: &str,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::PLUGIN_DISABLE, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_DISABLE JSON: {e}")))
        })
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn disable_plugin(
        &self,
        _plugin_id: &str,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Revokes a plugin monotonically over `srxd` IPC (`0x0F07`, `FF-169`).
    #[cfg(unix)]
    pub fn revoke_plugin(
        &self,
        plugin_id: &str,
        reason: &str,
        epoch: u64,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        let body = serde_json::to_vec(&srx_proto::PluginRevokeReq {
            target_kind: srx_proto::PluginRevocationTargetKind::PluginId,
            target_value: plugin_id.to_owned(),
            epoch,
            reason: reason.to_owned(),
            tap_id: "desktop-operator".to_owned(),
            expires_ns: None,
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::PLUGIN_REVOKE, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_REVOKE JSON: {e}")))
        })
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn revoke_plugin(
        &self,
        _plugin_id: &str,
        _reason: &str,
        _epoch: u64,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Removes (uninstalls and purges) an installed plugin over `srxd` IPC (`0x0F05`, `FF-169`).
    #[cfg(unix)]
    pub fn remove_plugin(
        &self,
        plugin_id: &str,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::PLUGIN_REMOVE, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_REMOVE JSON: {e}")))
        })
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn remove_plugin(
        &self,
        _plugin_id: &str,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Records a human repository plugin approval over `srxd` IPC (`0x0F06`, `FF-169`).
    #[cfg(unix)]
    pub fn approve_plugin(
        &self,
        req: &srx_proto::PluginApproveReq,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::PLUGIN_APPROVE, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_APPROVE JSON: {e}")))
        })
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn approve_plugin(
        &self,
        _req: &srx_proto::PluginApproveReq,
    ) -> Result<srx_proto::PluginActionResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Dispatches an interactive plugin UI slot action over `srxd` IPC (`0x0F0D`).
    #[cfg(unix)]
    pub fn plugin_slot_action(
        &self,
        req: &srx_proto::PluginUiSlotActionReq,
    ) -> Result<srx_proto::PluginUiSlotActionResp, SurfaceError> {
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::PLUGIN_UI_SLOT_ACTION, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes).map_err(|e| {
                SurfaceError::Platform(format!("invalid PLUGIN_UI_SLOT_ACTION JSON: {e}"))
            })
        })
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn plugin_slot_action(
        &self,
        _req: &srx_proto::PluginUiSlotActionReq,
    ) -> Result<srx_proto::PluginUiSlotActionResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Searches verified marketplace snapshots or display shards over `srxd` IPC (`0x0F81`).
    #[cfg(unix)]
    pub fn search_marketplace(
        &self,
        req: &srx_proto::MarketSearchReq,
    ) -> Result<srx_proto::MarketSearchResp, SurfaceError> {
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let mut resp: srx_proto::MarketSearchResp = self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::MARKET_SEARCH, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid MARKET_SEARCH JSON: {e}")))
        })?;
        sanitize_market_search_resp(&mut resp);
        Ok(resp)
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn search_marketplace(
        &self,
        _req: &srx_proto::MarketSearchReq,
    ) -> Result<srx_proto::MarketSearchResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Lists committed marketplace display shards over `srxd` IPC (`0x0F82`).
    #[cfg(unix)]
    pub fn list_marketplace_shards(&self) -> Result<srx_proto::MarketShardListResp, SurfaceError> {
        let mut resp: srx_proto::MarketShardListResp = self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(rpc_kind::MARKET_SHARD_LIST, Vec::new())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid MARKET_SHARD_LIST JSON: {e}")))
        })?;
        for s in &mut resp.shards {
            sanitize_market_shard_dto(s);
        }
        Ok(resp)
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn list_marketplace_shards(&self) -> Result<srx_proto::MarketShardListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Sends `CMD_EDITOR_OPEN` (`0x00B0`) to `srxd` to broker a wait handle.
    #[cfg(unix)]
    pub fn send_editor_open(
        &self,
        req: &srx_proto::EditorOpenRequest,
    ) -> Result<srx_proto::EditorOpenResponse, SurfaceError> {
        self.call_json_rpc(CMD_EDITOR_OPEN, req, "CMD_EDITOR_OPEN")
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn send_editor_open(
        &self,
        _req: &srx_proto::EditorOpenRequest,
    ) -> Result<srx_proto::EditorOpenResponse, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Sends `CMD_EDITOR_WAIT_EVENT` (`0x00B1`) to update or release a brokered wait handle.
    #[cfg(unix)]
    pub fn send_editor_wait_event(
        &self,
        req: &srx_proto::EditorWaitEventRequest,
    ) -> Result<srx_proto::EditorWaitEventResponse, SurfaceError> {
        self.call_json_rpc(CMD_EDITOR_WAIT_EVENT, req, "CMD_EDITOR_WAIT_EVENT")
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn send_editor_wait_event(
        &self,
        _req: &srx_proto::EditorWaitEventRequest,
    ) -> Result<srx_proto::EditorWaitEventResponse, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Sends `CMD_EDITOR_AUDIT_SAVE` (`0x00B2`) so `srxd` appends `ProtectedHumanSave`.
    #[cfg(unix)]
    pub fn send_protected_save_audit(
        &self,
        req: &srx_proto::ProtectedSaveAuditRequest,
    ) -> Result<srx_proto::ProtectedSaveAuditResponse, SurfaceError> {
        self.call_json_rpc(CMD_EDITOR_AUDIT_SAVE, req, "CMD_EDITOR_AUDIT_SAVE")
    }

    /// Returns a platform error when Unix IPC is unavailable.
    #[cfg(not(unix))]
    pub fn send_protected_save_audit(
        &self,
        _req: &srx_proto::ProtectedSaveAuditRequest,
    ) -> Result<srx_proto::ProtectedSaveAuditResponse, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    #[cfg(unix)]
    fn call_json_rpc<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        opcode: u16,
        req: &Req,
        label: &str,
    ) -> Result<Resp, SurfaceError> {
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(opcode, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid {label} JSON: {e}")))
        })
    }

    #[cfg(not(unix))]
    fn call_json_rpc<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        _opcode: u16,
        _req: &Req,
        _label: &str,
    ) -> Result<Resp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    #[cfg(unix)]
    fn call_postcard_rpc<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        opcode: u16,
        req: &Req,
        label: &str,
    ) -> Result<Resp, SurfaceError> {
        let body = postcard::to_allocvec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let bytes = client
                .call_raw(opcode, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            postcard::from_bytes(&bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid {label} postcard: {e}")))
        })
    }

    #[cfg(not(unix))]
    fn call_postcard_rpc<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        _opcode: u16,
        _req: &Req,
        _label: &str,
    ) -> Result<Resp, SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Queries active `srx-ptc` worker status over Client-plane IPC (`CMD_PTC_STATUS`, `0x0333`).
    pub fn ptc_status(
        &self,
        req: &srx_proto::PtcStatusReq,
    ) -> Result<srx_proto::PtcStatusRep, SurfaceError> {
        self.call_postcard_rpc(srx_proto::CMD_PTC_STATUS, req, "CMD_PTC_STATUS")
    }

    /// Cancels an active `srx-ptc` execution over Client-plane IPC (`CMD_PTC_CANCEL`, `0x0332`).
    #[cfg(unix)]
    pub fn ptc_cancel(&self, req: &srx_proto::PtcCancelReq) -> Result<(), SurfaceError> {
        let body = postcard::to_allocvec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let _ = client
                .call_raw(srx_proto::CMD_PTC_CANCEL, body.clone())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            Ok(())
        })
    }

    /// Cancels an active `srx-ptc` execution over Client-plane IPC (`CMD_PTC_CANCEL`, `0x0332`).
    #[cfg(not(unix))]
    pub fn ptc_cancel(&self, _req: &srx_proto::PtcCancelReq) -> Result<(), SurfaceError> {
        Err(SurfaceError::Platform(
            "daemon IPC unavailable on this platform".to_owned(),
        ))
    }

    /// Resumes or denies a suspended `srx-ptc` checkpoint (`CMD_PTC_RESUME`, `0x0331`).
    pub fn ptc_resume(
        &self,
        req: &srx_proto::PtcResumeReq,
    ) -> Result<srx_proto::PtcRunRep, SurfaceError> {
        self.call_postcard_rpc(srx_proto::CMD_PTC_RESUME, req, "CMD_PTC_RESUME")
    }

    /// Rolls back a completed mutating `srx-ptc` run (`CMD_PTC_ROLLBACK`, `0x033D`).
    pub fn ptc_rollback(
        &self,
        req: &srx_proto::PtcRollbackReq,
    ) -> Result<srx_proto::PtcRollbackRep, SurfaceError> {
        self.call_postcard_rpc(srx_proto::CMD_PTC_ROLLBACK, req, "CMD_PTC_ROLLBACK")
    }

    /// Reads one scrubbed spilled `CAS` output span (`CMD_PTC_READ_SPAN`, `0x033E`).
    pub fn ptc_read_span(
        &self,
        req: &srx_proto::PtcReadSpanReq,
    ) -> Result<srx_proto::PtcReadSpanRep, SurfaceError> {
        self.call_postcard_rpc(srx_proto::CMD_PTC_READ_SPAN, req, "CMD_PTC_READ_SPAN")
    }

    /// Lists confined entries in a worktree directory (`CMD_WORKSPACE_FILE_LIST`, `0x00C2`).
    pub fn workspace_file_list(
        &self,
        req: &srx_proto::WorkspaceFileListReq,
    ) -> Result<srx_proto::WorkspaceFileListResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_WORKSPACE_FILE_LIST,
            req,
            "CMD_WORKSPACE_FILE_LIST",
        )
    }

    /// Reads a confined UTF-8 slice (`<= 64 KiB`) from a worktree file (`CMD_WORKSPACE_FILE_READ`, `0x00C3`).
    pub fn workspace_file_read(
        &self,
        req: &srx_proto::WorkspaceFileReadReq,
    ) -> Result<srx_proto::WorkspaceFileReadResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_WORKSPACE_FILE_READ,
            req,
            "CMD_WORKSPACE_FILE_READ",
        )
    }

    /// Fetches per-file diff summary rows (`CMD_WORKTREE_DIFF_SUMMARY`, `0x00C4`).
    pub fn worktree_diff_summary(
        &self,
        req: &srx_proto::WorktreeDiffSummaryReq,
    ) -> Result<srx_proto::WorktreeDiffSummaryResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_WORKTREE_DIFF_SUMMARY,
            req,
            "CMD_WORKTREE_DIFF_SUMMARY",
        )
    }

    /// Fetches per-file diff hunks with canonical BLAKE3 hashes (`CMD_WORKTREE_DIFF_FILE`, `0x00C5`).
    pub fn worktree_diff_file(
        &self,
        req: &srx_proto::WorktreeDiffFileReq,
    ) -> Result<srx_proto::WorktreeDiffFileResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_WORKTREE_DIFF_FILE,
            req,
            "CMD_WORKTREE_DIFF_FILE",
        )
    }

    /// Probes media MIME classification and inline preview eligibility (`CMD_MEDIA_STAT_RANGE`, `0x00CA`).
    pub fn media_stat_range(
        &self,
        req: &srx_proto::MediaStatRangeReq,
    ) -> Result<srx_proto::MediaStatRangeResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_MEDIA_STAT_RANGE, req, "CMD_MEDIA_STAT_RANGE")
    }

    /// Requests out-of-process SVG/raster/PDF preview rasterization (`CMD_MEDIA_RENDER_PREVIEW`, `0x00D8`).
    pub fn media_render_preview(
        &self,
        req: &srx_proto::MediaRenderPreviewReq,
    ) -> Result<srx_proto::MediaRenderPreviewResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_MEDIA_RENDER_PREVIEW,
            req,
            "CMD_MEDIA_RENDER_PREVIEW",
        )
    }

    /// Toggles or queries Design Mode overlays (`CMD_DESIGN_OVERLAY_STATE`, `0x00EF`).
    pub fn design_overlay_state(
        &self,
        req: &srx_proto::DesignOverlayToggleReq,
    ) -> Result<srx_proto::DesignOverlayStateResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_DESIGN_OVERLAY_STATE,
            req,
            "CMD_DESIGN_OVERLAY_STATE",
        )
    }

    /// Resolves a generated bundle location through a workspace-confined Source Map v3 (`CMD_DESIGN_SOURCEMAP_RESOLVE`, `0x00F0`).
    pub fn design_sourcemap_resolve(
        &self,
        req: &srx_proto::DesignSourcemapResolveReq,
    ) -> Result<srx_proto::DesignSourcemapResolveResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_DESIGN_SOURCEMAP_RESOLVE,
            req,
            "CMD_DESIGN_SOURCEMAP_RESOLVE",
        )
    }

    /// Resizes the isolated browser viewport (`CMD_BROWSER_RESIZE`, `0x00C6`).
    pub fn browser_resize(
        &self,
        req: &srx_proto::BrowserResizeReq,
    ) -> Result<srx_proto::BrowserViewportResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_BROWSER_RESIZE, req, "CMD_BROWSER_RESIZE")
    }

    /// Dispatches validated browser input (`CMD_BROWSER_INPUT`, `0x00C7`).
    pub fn browser_input(
        &self,
        req: &srx_proto::BrowserInputReq,
    ) -> Result<srx_proto::BrowserInputResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_BROWSER_INPUT, req, "CMD_BROWSER_INPUT")
    }

    /// Steps isolated browser session history (`CMD_BROWSER_HISTORY`, `0x00C8`).
    pub fn browser_history(
        &self,
        req: &srx_proto::BrowserHistoryReq,
    ) -> Result<srx_proto::BrowserHistoryResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_BROWSER_HISTORY, req, "CMD_BROWSER_HISTORY")
    }

    /// Closes an isolated browser profile (`CMD_BROWSER_CLOSE`, `0x00C9`).
    pub fn browser_close(
        &self,
        req: &srx_proto::BrowserCloseReq,
    ) -> Result<srx_proto::BrowserCloseResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_BROWSER_CLOSE, req, "CMD_BROWSER_CLOSE")
    }

    // -----------------------------------------------------------------------
    // Multi-principal Team Spaces RPCs (ADR-0036, 0x0DC0..=0x0DC7)
    // -----------------------------------------------------------------------

    /// Creates a new Team Space (`CMD_SPACE_CREATE`, `0x0DC0`).
    pub fn space_create(
        &self,
        req: &srx_proto::SpaceCreateReq,
    ) -> Result<srx_proto::SpaceSummaryDto, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_SPACE_CREATE, req, "CMD_SPACE_CREATE")
    }

    /// Lists Team Spaces managed by `srxd` (`CMD_SPACE_LIST`, `0x0DC1`).
    pub fn space_list(
        &self,
        req: &srx_proto::SpaceListReq,
    ) -> Result<srx_proto::SpaceListResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_SPACE_LIST, req, "CMD_SPACE_LIST")
    }

    /// Appends a signed DAG node to a Team Space (`CMD_SPACE_DAG_APPEND`, `0x0DC2`).
    pub fn space_dag_append(
        &self,
        req: &srx_proto::SpaceDagAppendReq,
    ) -> Result<srx_proto::SpaceDagAppendResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_SPACE_DAG_APPEND, req, "CMD_SPACE_DAG_APPEND")
    }

    /// Syncs missing DAG nodes and detached epoch header (`CMD_SPACE_DAG_SYNC`, `0x0DC3`).
    pub fn space_dag_sync(
        &self,
        req: &srx_proto::SpaceDagSyncReq,
    ) -> Result<srx_proto::SpaceDagSyncResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_SPACE_DAG_SYNC, req, "CMD_SPACE_DAG_SYNC")
    }

    /// Rotates a Team Space epoch (`CMD_SPACE_ROTATE_EPOCH`, `0x0DC4`).
    pub fn space_rotate_epoch(
        &self,
        req: &srx_proto::SpaceRotateEpochReq,
    ) -> Result<srx_proto::SpaceDagAppendResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_SPACE_ROTATE_EPOCH,
            req,
            "CMD_SPACE_ROTATE_EPOCH",
        )
    }

    /// Grants a role in a Team Space (`CMD_SPACE_ROLE_GRANT`, `0x0DC5`).
    pub fn space_role_grant(
        &self,
        req: &srx_proto::SpaceRoleGrantReq,
    ) -> Result<srx_proto::SpaceDagAppendResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_SPACE_ROLE_GRANT, req, "CMD_SPACE_ROLE_GRANT")
    }

    /// Removes a member and rotates the Space DEK atomically (`CMD_SPACE_MEMBER_REMOVE`, `0x0DC6`).
    pub fn space_member_remove(
        &self,
        req: &srx_proto::SpaceMemberRemoveReq,
    ) -> Result<srx_proto::SpaceDagAppendResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_SPACE_MEMBER_REMOVE,
            req,
            "CMD_SPACE_MEMBER_REMOVE",
        )
    }

    /// Confirms an edited approval request via atomic CAS (`CMD_SPACE_APPROVAL_EDIT_CONFIRM`, `0x0DC7`).
    pub fn space_approval_edit_confirm(
        &self,
        req: &srx_proto::SpaceApprovalEditConfirmReq,
    ) -> Result<srx_proto::SpaceApprovalEditConfirmResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_SPACE_APPROVAL_EDIT_CONFIRM,
            req,
            "CMD_SPACE_APPROVAL_EDIT_CONFIRM",
        )
    }

    // -----------------------------------------------------------------------
    // Split-tier Browser Takeover Viewport RPCs (ADR-0037, 0x0DA0..=0x0DA5)
    // -----------------------------------------------------------------------

    /// Opens an interactive browser viewport session (`CMD_VIEWPORT_SESSION_OPEN`, `0x0DA0`).
    pub fn viewport_open(
        &self,
        req: &srx_proto::ViewportSessionOpenReq,
    ) -> Result<srx_proto::ViewportSessionDto, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_VIEWPORT_SESSION_OPEN,
            req,
            "CMD_VIEWPORT_SESSION_OPEN",
        )
    }

    /// Pulls the latest viewport frame, QOI tiles, or PNG bytes (`CMD_VIEWPORT_FRAME_PULL`, `0x0DA1`).
    #[cfg(unix)]
    pub fn viewport_frame_pull(
        &self,
        req: &srx_proto::ViewportFramePullReq,
    ) -> Result<srx_proto::ViewportFramePullResp, SurfaceError> {
        const MAX_VIEWPORT_PNG_BYTES: usize = 2 * 1024 * 1024;
        const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.with_pooled_client(|client| {
            let env = client
                .call_raw_envelope(
                    srx_proto::CMD_VIEWPORT_FRAME_PULL,
                    body.clone(),
                    Vec::new(),
                )
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            let mut resp: srx_proto::ViewportFramePullResp =
                serde_json::from_slice(&env.body_bytes).map_err(|e| {
                    SurfaceError::Platform(format!("invalid CMD_VIEWPORT_FRAME_PULL JSON: {e}"))
                })?;
            if resp.png_bytes.is_none()
                && !env.ext_bytes.is_empty()
                && let Ok(tlvs) = srx_proto::decode_ext_tlv(
                    &env.ext_bytes,
                    &[srx_proto::EXT_TAG_REQ_ID, srx_proto::EXT_TAG_VIEWPORT_PNG],
                )
                && let Some(entry) = tlvs
                    .into_iter()
                    .find(|e| e.tag == srx_proto::EXT_TAG_VIEWPORT_PNG)
                && entry.value.len() <= MAX_VIEWPORT_PNG_BYTES
                && entry.value.starts_with(&PNG_SIG)
            {
                resp.png_bytes = Some(entry.value);
            }
            Ok(resp)
        })
    }

    /// Pulls the latest viewport frame, QOI tiles, or PNG bytes (`CMD_VIEWPORT_FRAME_PULL`, `0x0DA1`).
    #[cfg(not(unix))]
    pub fn viewport_frame_pull(
        &self,
        req: &srx_proto::ViewportFramePullReq,
    ) -> Result<srx_proto::ViewportFramePullResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_VIEWPORT_FRAME_PULL,
            req,
            "CMD_VIEWPORT_FRAME_PULL",
        )
    }

    /// Sends a validated input event to a viewport session (`CMD_VIEWPORT_INPUT_SEND`, `0x0DA2`).
    pub fn viewport_input_send(
        &self,
        req: &srx_proto::ViewportInputSendReq,
    ) -> Result<srx_proto::ViewportInputSendResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_VIEWPORT_INPUT_SEND,
            req,
            "CMD_VIEWPORT_INPUT_SEND",
        )
    }

    /// Requests or accepts human takeover (`CMD_VIEWPORT_TAKEOVER_REQUEST`, `0x0DA3`).
    pub fn viewport_takeover_request(
        &self,
        req: &srx_proto::ViewportTakeoverReq,
    ) -> Result<srx_proto::ViewportSessionDto, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_VIEWPORT_TAKEOVER_REQUEST,
            req,
            "CMD_VIEWPORT_TAKEOVER_REQUEST",
        )
    }

    /// Resumes agent control on a takeover viewport (`CMD_VIEWPORT_TAKEOVER_RESUME`, `0x0DA4`).
    pub fn viewport_takeover_resume(
        &self,
        req: &srx_proto::ViewportTakeoverResumeReq,
    ) -> Result<srx_proto::ViewportSessionDto, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_VIEWPORT_TAKEOVER_RESUME,
            req,
            "CMD_VIEWPORT_TAKEOVER_RESUME",
        )
    }

    /// Closes an interactive viewport session (`CMD_VIEWPORT_SESSION_CLOSE`, `0x0DA5`).
    pub fn viewport_close(
        &self,
        req: &srx_proto::ViewportSessionCloseReq,
    ) -> Result<srx_proto::ViewportSessionCloseResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_VIEWPORT_SESSION_CLOSE,
            req,
            "CMD_VIEWPORT_SESSION_CLOSE",
        )
    }

    /// Fetches unified background-task rollup (`CMD_BG_TASKS_SUMMARY`, `0x00CB`).
    pub fn bg_tasks_summary(
        &self,
        req: &srx_proto::BgTasksSummaryReq,
    ) -> Result<srx_proto::BgTasksSummaryResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_BG_TASKS_SUMMARY, req, "CMD_BG_TASKS_SUMMARY")
    }

    /// Queries `ADR-0001` `v0.1.0` WebView health posture (`CMD_WEBVIEW_HEALTH`, `0x00CC`).
    pub fn webview_health(&self) -> Result<srx_proto::WebviewHealthResp, SurfaceError> {
        self.call_json_rpc(
            srx_proto::CMD_WEBVIEW_HEALTH,
            &serde_json::json!({}),
            "CMD_WEBVIEW_HEALTH",
        )
    }

    /// Sends a WebView restart request (`CMD_WEBVIEW_RESTART`, `0x00CD`).
    pub fn webview_restart(
        &self,
        req: &srx_proto::WebviewRestartReq,
    ) -> Result<srx_proto::WebviewRestartResp, SurfaceError> {
        self.call_json_rpc(srx_proto::CMD_WEBVIEW_RESTART, req, "CMD_WEBVIEW_RESTART")
    }

    /// Returns an offline snapshot on non-Unix platforms.
    #[cfg(not(unix))]
    pub fn poll(&self) -> DaemonSnapshot {
        DaemonSnapshot::default()
    }

    /// Updates `shell.daemon_snapshot` and returns whether `srxd` was reachable.
    pub fn sync_into(&self, shell: &mut DesktopShell) -> bool {
        shell.daemon_snapshot = self.poll();
        shell.daemon_snapshot.connected
    }
}

/// Live snapshot pulled from `srxd` over `client.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopLiveState {
    pub connected: bool,
    pub daemon_proto: ProtoVersion,
    pub worktrees: Vec<WorktreeRecord>,
    pub runs: Vec<RunRecord>,
    pub sessions: Vec<LiveSessionInfo>,
    pub approvals: Vec<PendingApprovalRecord>,
    pub gates: Vec<GateRecord>,
    #[serde(default)]
    pub tasks: Vec<TaskRecord>,
    #[serde(default)]
    pub dispatches: Vec<DispatchRecord>,
    pub paired_devices: Vec<PairedDeviceRecord>,
    pub threads: Vec<srx_proto::ThreadRecord>,
    #[serde(default)]
    pub thread_checkpoints: Vec<srx_proto::ThreadCheckpointRecord>,
    #[serde(default)]
    pub thread_queue: Vec<srx_proto::ThreadQueueItem>,
    pub pending_approval_count: usize,
    pub open_gate_count: usize,
    pub egress_tier: Option<srx_proto::EgressTier>,
    pub proximity_view: srx_kit::ProximitySurfaceView,
    #[serde(default)]
    pub mesh_banner: srx_kit::MeshBannerState,
    #[serde(default)]
    pub identity_view: srx_kit::IdentityStatusView,
    #[serde(default)]
    pub identity_detail: srx_kit::IdentityDetailView,
    #[serde(default)]
    pub blob_view: srx_kit::BlobSurfaceView,
    #[serde(default)]
    pub plugins_safe_mode: bool,
    #[serde(default)]
    pub plugins: Vec<srx_proto::PluginSummaryDto>,
    #[serde(default)]
    pub plugin_slots: Vec<srx_proto::UiSlotTree>,
    #[serde(default)]
    pub quota_summary: Option<srx_proto::QuotaSummaryResp>,
    #[serde(default)]
    pub pool_status: Option<srx_proto::PoolStatusResp>,
    #[serde(default)]
    pub usage_summary: Option<srx_proto::UsageSummaryResp>,
    #[serde(default)]
    pub host_discovery: Option<srx_proto::HostDiscoveryStatusResp>,
    #[serde(default)]
    pub host_usage_rollup: Option<srx_proto::HostUsageRollupResp>,
}

impl Default for DesktopLiveState {
    fn default() -> Self {
        Self {
            connected: false,
            daemon_proto: ProtoVersion::CURRENT,
            worktrees: Vec::new(),
            runs: Vec::new(),
            sessions: Vec::new(),
            approvals: Vec::new(),
            gates: Vec::new(),
            tasks: Vec::new(),
            dispatches: Vec::new(),
            paired_devices: Vec::new(),
            threads: Vec::new(),
            thread_checkpoints: Vec::new(),
            thread_queue: Vec::new(),
            pending_approval_count: 0,
            open_gate_count: 0,
            egress_tier: None,
            proximity_view: srx_kit::ProximitySurfaceView::disabled(),
            mesh_banner: srx_kit::MeshBannerState::disabled(),
            identity_view: srx_kit::IdentityStatusView::inactive(),
            identity_detail: srx_kit::IdentityDetailView::inactive(),
            blob_view: srx_kit::BlobSurfaceView::for_airgap_override(),
            plugins_safe_mode: false,
            plugins: Vec::new(),
            plugin_slots: Vec::new(),
            quota_summary: None,
            pool_status: None,
            usage_summary: None,
            host_discovery: None,
            host_usage_rollup: None,
        }
    }
}

impl DesktopLiveState {
    /// Converts this live state into the compact read-only [`DaemonSnapshot`].
    pub fn to_snapshot(&self) -> DaemonSnapshot {
        DaemonSnapshot {
            connected: self.connected,
            worktrees: self.worktrees.clone(),
            sessions: self.sessions.clone(),
            pending_approvals: self.pending_approval_count,
            plugins_safe_mode: self.plugins_safe_mode,
            plugins: self.plugins.clone(),
            plugin_slots: self.plugin_slots.clone(),
            egress_tier: self.egress_tier,
            proximity_view: self.proximity_view.clone(),
            mesh_banner: self.mesh_banner.clone(),
            identity_view: self.identity_view.clone(),
            identity_detail: self.identity_detail.clone(),
            blob_view: self.blob_view.clone(),
        }
    }
}

/// Builds the canonical `DesktopGui` approval UX plan (`Alt+A` modal, `FF-169`).
pub fn desktop_plugin_approval_plan(
    prompt: &srx_kit::PluginApprovalPrompt,
    voice_origin: bool,
) -> srx_kit::PluginApprovalSurfacePlan {
    srx_kit::plan_plugin_approval_for_surface(
        prompt,
        srx_proto::SurfaceKind::DesktopGui,
        voice_origin,
    )
}

/// Typed desktop action dispatched to a live `srxd` daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DesktopLiveAction {
    Refresh,
    CreateWorktree(WorktreeCreateReq),
    UpdateWorktreeCard(WorktreeCardUpdateReq),
    RemoveWorktree(WorktreeRemoveReq),
    WorktreeDiff(WorktreeDiffReq),
    WorktreeApplyPatch(WorktreeApplyPatchReq),
    CreateRun(RunCreateReq),
    UpdateRun(RunUpdateReq),
    CreateTask(TaskCreateReq),
    UpdateTask(TaskUpdateReq),
    ListTasks(TaskListReq),
    ListGates(GateListReq),
    CreateGate(GateCreateReq),
    ResolveGate(GateResolveReq),
    StartWorker(WorkerStartReq),
    FinishWorker(WorkerDoneReq),
    SendMailbox(MailboxSendReq),
    CheckMailbox(MailboxCheckReq),
    SpawnSession(SessionSpawnReq),
    WriteSession(SessionWriteReq),
    ReadSession(SessionReadReq),
    ReadSessionV2(SessionReadV2Req),
    ResizeSession(SessionResizeReq),
    KillSession(SessionKillReq),
    DecideApproval(ApprovalDecideReq),
    CreatePair(PairCreateReq),
    RevokePair(PairRevokeReq),
    ProposePlan(PlanProposeRequest),
    ApplyPlanProposal(PlanProposalApplyRequest),
    QueryMap(MapRpcRequest),
    PlanGraph,
    PlanList,
    PlanGet(PlanGetRequest),
    PlanMutate(PlanMutationOp),
    DispatchWork(WorkDispatchRequest),
    StartLoop(LoopStartRequest),
    SubscribeSwarmEvents(SwarmEventSubscribeRequest),
    IndexStatus,
    GraphStatus(GraphStatusReq),
    GraphReindexPath(GraphReindexPathReq),
    GraphPageList(GraphPageListReq),
    GraphBacklinks(GraphBacklinksReq),
    GraphResolveRef(GraphResolveRefReq),
    GraphQuery(GraphQueryReq),
    GraphNeighbors(GraphNeighborsReq),
    OutlinerPatchFile(OutlinerPatchFileReq),
    OutlinerRenamePage(OutlinerRenamePageReq),
    OutlinerDeletePage(OutlinerDeletePageReq),
    GraphDatalogQuery(GraphDatalogQueryReq),
    SrsDueList(SrsDueListReq),
    SrsRecordReview(SrsRecordReviewReq),
    GraphForceLayout(GraphForceLayoutReq),
    WhiteboardLoad(WhiteboardLoadReq),
    WhiteboardPatch(WhiteboardPatchReq),
    PdfAnnotationList(PdfAnnotationListReq),
    PdfAnnotationUpsert(PdfAnnotationUpsertReq),
    VerifyStatus,
    VerifySelfTest,
    RelayStatus,
    RelayProbe,
    McpStatus,
    McpProbe(McpProbeReq),
    McpGrantsList(McpGrantsListReq),
    McpGrant(McpGrantReq),
    McpRevoke(McpRevokeReq),
    McpCall(McpCallReq),
    ProtocolSurfaceGet,
    ProtocolSurfaceIngest(ProtocolSurfaceIngestReq),
    ProtocolSurfaceClearLsp(ProtocolSurfaceClearLspReq),
    UsageSummary,
    ScheduleList,
    ScheduleCreate(srx_proto::ScheduleCreateReq),
    ScheduleDelete(srx_proto::ScheduleIdReq),
    ScheduleToggle(srx_proto::ScheduleToggleReq),
    ScheduleRunNow(srx_proto::ScheduleIdReq),
    CustomizationList,
    SessionFork(srx_proto::SessionForkReq),
    BrowserOpen(srx_proto::BrowserOpenReq),
    BrowserNavigate(srx_proto::BrowserNavigateReq),
    BrowserSnapshot(srx_proto::BrowserSnapshotReq),
    BrowserAct(srx_proto::BrowserActReq),
    BrowserAddToChat(srx_proto::BrowserAddToChatReq),
    BrowserLogs(srx_proto::BrowserLogsReq),
    SubagentList,
    SubagentSpawn(srx_proto::SubagentSpawnReq),
    SubagentMessage(srx_proto::SubagentMessageReq),
    SubagentKill(srx_proto::SubagentKillReq),
    LearnDraft(srx_proto::LearnDraftReq),
    LearnApply(srx_proto::LearnApplyReq),
    CreateThread(srx_proto::ThreadCreateReq),
    SwitchThreadModel(srx_proto::ThreadSwitchModelReq),
    QueueThreadPrompt(srx_proto::ThreadQueuePushReq),
    HandoffThread(srx_proto::ThreadHandoffReq),
    ArchiveThread(srx_proto::ThreadArchiveReq),
    SettleThread(srx_proto::ThreadSettleReq),
    UnsettleThread(srx_proto::ThreadUnsettleReq),
    CreateCheckpoint(srx_proto::ThreadCheckpointCreateReq),
    RevertCheckpoint(srx_proto::ThreadCheckpointRevertReq),
    CommitWorktree(srx_proto::WorktreeCommitReq),
    PushWorktree(srx_proto::WorktreePushReq),
    DraftWorktreePr(srx_proto::WorktreePrDraftReq),
    ApprovePairDevice(srx_proto::PairApproveReq),
    SettingsGet,
    SettingsUpdate(Box<srx_proto::AntigravitySettingsUpdateReq>),
    MeshIntent(srx_kit::MeshUiIntent),
    PoolAction(srx_proto::PoolActionReq),
    BlobStatus(Option<String>),
    BlobStop(String),
    BlobExplain(String),
    IdDeviceAdd(srx_proto::IdDeviceAddReq),
    IdDeviceRevoke(srx_proto::IdDeviceRevokeReq),
    IdLinkTv(srx_proto::IdLinkTvReq),
    IdFederationBind(srx_proto::IdFederationBindReq),
    IdFederationRevoke(srx_proto::IdFederationRevokeReq),
    HostDiscoveryStatus { force_refresh: bool },
    HostUsageRollup { force_rescan: bool },
    ConfigExplain(Vec<String>),
}

impl DesktopLiveAction {
    /// Returns `true` for actions that mutate daemon, workspace, or session state.
    pub const fn is_mutating(&self) -> bool {
        match self {
            Self::Refresh
            | Self::ListTasks(_)
            | Self::ListGates(_)
            | Self::ReadSession(_)
            | Self::ReadSessionV2(_)
            | Self::QueryMap(_)
            | Self::PlanGraph
            | Self::PlanList
            | Self::PlanGet(_)
            | Self::WorktreeDiff(_)
            | Self::SubscribeSwarmEvents(_)
            | Self::IndexStatus
            | Self::VerifyStatus
            | Self::VerifySelfTest
            | Self::RelayStatus
            | Self::RelayProbe
            | Self::McpStatus
            | Self::McpGrantsList(_)
            | Self::UsageSummary
            | Self::ScheduleList
            | Self::CustomizationList
            | Self::BrowserSnapshot(_)
            | Self::BrowserLogs(_)
            | Self::SubagentList
            | Self::DraftWorktreePr(_)
            | Self::SettingsGet
            | Self::BlobStatus(_)
            | Self::BlobExplain(_)
            | Self::ConfigExplain(_) => false,
            Self::HostDiscoveryStatus { force_refresh } => *force_refresh,
            Self::HostUsageRollup { force_rescan } => *force_rescan,
            Self::ProposePlan(req) => !req.dry_run,
            Self::DispatchWork(req) => !req.dry_run,
            Self::StartLoop(req) => !req.dry_run,
            Self::CheckMailbox(req) => req.mark_read,
            Self::CreateWorktree(_)
            | Self::UpdateWorktreeCard(_)
            | Self::RemoveWorktree(_)
            | Self::WorktreeApplyPatch(_)
            | Self::CreateRun(_)
            | Self::UpdateRun(_)
            | Self::CreateTask(_)
            | Self::UpdateTask(_)
            | Self::CreateGate(_)
            | Self::ResolveGate(_)
            | Self::StartWorker(_)
            | Self::FinishWorker(_)
            | Self::SendMailbox(_)
            | Self::SpawnSession(_)
            | Self::WriteSession(_)
            | Self::ResizeSession(_)
            | Self::KillSession(_)
            | Self::DecideApproval(_)
            | Self::CreatePair(_)
            | Self::RevokePair(_)
            | Self::ApplyPlanProposal(_)
            | Self::PlanMutate(_)
            | Self::McpProbe(_)
            | Self::McpGrant(_)
            | Self::McpRevoke(_)
            | Self::McpCall(_)
            | Self::ProtocolSurfaceIngest(_)
            | Self::ProtocolSurfaceClearLsp(_)
            | Self::ScheduleCreate(_)
            | Self::ScheduleDelete(_)
            | Self::ScheduleToggle(_)
            | Self::ScheduleRunNow(_)
            | Self::SessionFork(_)
            | Self::BrowserOpen(_)
            | Self::BrowserNavigate(_)
            | Self::BrowserAct(_)
            | Self::BrowserAddToChat(_)
            | Self::SubagentSpawn(_)
            | Self::SubagentMessage(_)
            | Self::SubagentKill(_)
            | Self::LearnDraft(_)
            | Self::LearnApply(_)
            | Self::CreateThread(_)
            | Self::SwitchThreadModel(_)
            | Self::QueueThreadPrompt(_)
            | Self::HandoffThread(_)
            | Self::ArchiveThread(_)
            | Self::SettleThread(_)
            | Self::UnsettleThread(_)
            | Self::CreateCheckpoint(_)
            | Self::RevertCheckpoint(_)
            | Self::CommitWorktree(_)
            | Self::PushWorktree(_)
            | Self::ApprovePairDevice(_)
            | Self::SettingsUpdate(_)
            | Self::MeshIntent(_)
            | Self::PoolAction(_)
            | Self::BlobStop(_)
            | Self::IdDeviceAdd(_)
            | Self::IdDeviceRevoke(_)
            | Self::IdLinkTv(_)
            | Self::IdFederationBind(_)
            | Self::IdFederationRevoke(_)
            | Self::OutlinerPatchFile(_)
            | Self::OutlinerRenamePage(_)
            | Self::OutlinerDeletePage(_)
            | Self::SrsRecordReview(_)
            | Self::WhiteboardPatch(_)
            | Self::PdfAnnotationUpsert(_)
            | Self::GraphReindexPath(_) => true,
            Self::GraphStatus(_)
            | Self::GraphPageList(_)
            | Self::GraphBacklinks(_)
            | Self::GraphResolveRef(_)
            | Self::GraphQuery(_)
            | Self::GraphNeighbors(_)
            | Self::GraphDatalogQuery(_)
            | Self::SrsDueList(_)
            | Self::GraphForceLayout(_)
            | Self::WhiteboardLoad(_)
            | Self::PdfAnnotationList(_)
            | Self::ProtocolSurfaceGet => false,
        }
    }

    /// Returns `true` when retrying this action after a transport disconnect is safe.
    pub const fn is_idempotent(&self) -> bool {
        !self.is_mutating() || matches!(self, Self::ResizeSession(_))
    }

    /// Assigns this action to a [`DaemonWorker`] priority ingress lane (`design/workbench.md` Wave 3).
    pub const fn ipc_lane(&self) -> IpcLane {
        match self {
            Self::Refresh
            | Self::QueryMap(_)
            | Self::PlanGraph
            | Self::PlanList
            | Self::SubscribeSwarmEvents(_)
            | Self::IndexStatus
            | Self::GraphStatus(_)
            | Self::VerifyStatus
            | Self::VerifySelfTest
            | Self::RelayStatus
            | Self::RelayProbe
            | Self::McpStatus
            | Self::McpGrantsList(_)
            | Self::UsageSummary
            | Self::ScheduleList
            | Self::CustomizationList
            | Self::SubagentList
            | Self::SettingsGet
            | Self::BlobStatus(_)
            | Self::BlobExplain(_) => IpcLane::BackgroundSheddable,
            Self::ResizeSession(_)
            | Self::ReadSession(_)
            | Self::ReadSessionV2(_)
            | Self::WorktreeDiff(_)
            | Self::BrowserSnapshot(_)
            | Self::BrowserLogs(_)
            | Self::PlanGet(_)
            | Self::ListTasks(_)
            | Self::ListGates(_)
            | Self::DraftWorktreePr(_)
            | Self::GraphPageList(_)
            | Self::GraphBacklinks(_)
            | Self::GraphResolveRef(_)
            | Self::GraphQuery(_)
            | Self::GraphNeighbors(_)
            | Self::GraphDatalogQuery(_)
            | Self::SrsDueList(_)
            | Self::GraphForceLayout(_)
            | Self::WhiteboardLoad(_)
            | Self::PdfAnnotationList(_) => IpcLane::InteractiveCoalesced,
            _ => IpcLane::SafetyInput,
        }
    }

    /// Returns a latest-wins coalescing key for Lane 1/Lane 2 actions.
    fn coalesce_key(&self) -> Option<String> {
        match self {
            Self::ResizeSession(r) => Some(format!("resize:{}", r.session_id)),
            Self::ReadSession(r) => Some(format!("read:{}", r.session_id)),
            Self::ReadSessionV2(r) => Some(format!("read-v2:{}", r.session_id)),
            Self::WorktreeDiff(r) => Some(format!("diff:{}:{}", r.id, r.cached)),
            Self::Refresh => Some("refresh".to_owned()),
            Self::UsageSummary => Some("usage".to_owned()),
            Self::ScheduleList => Some("schedules".to_owned()),
            Self::SubagentList => Some("subagents".to_owned()),
            Self::SettingsGet => Some("settings".to_owned()),
            Self::CustomizationList => Some("customizations".to_owned()),
            Self::IndexStatus => Some("index_status".to_owned()),
            Self::GraphStatus(_) => Some("graph_status".to_owned()),
            Self::GraphPageList(_) => Some("graph_page_list".to_owned()),
            Self::GraphBacklinks(r) => Some(format!(
                "graph_backlinks:{}:{}",
                r.target_slug, r.include_unlinked
            )),
            Self::GraphNeighbors(r) => {
                Some(format!("graph_neighbors:{}:{}", r.center_slug, r.depth))
            }
            Self::GraphForceLayout(_) => Some("graph_force_layout".to_owned()),
            Self::VerifyStatus => Some("verify_status".to_owned()),
            Self::RelayStatus => Some("relay_status".to_owned()),
            Self::McpStatus => Some("mcp_status".to_owned()),
            Self::ProtocolSurfaceGet => Some("protocol_surface".to_owned()),
            _ => None,
        }
    }
}

/// Priority ingress lane for [`DaemonWorker`] over one persistent IPC socket (`design/workbench.md` Wave 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcLane {
    /// Non-droppable safety decisions, approvals, PTY writes, and mutations.
    SafetyInput = 0,
    /// Latest-wins coalesced interactive queries and debounced PTY resizes.
    InteractiveCoalesced = 1,
    /// Sheddable background refreshes and periodic status polls.
    BackgroundSheddable = 2,
}

/// Routing and fencing metadata attached to a [`DaemonWorker`] request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerRequestMeta {
    pub req_id: u64,
    pub worktree_id: Option<String>,
    pub session_id: Option<String>,
    pub view_epoch: Option<u64>,
    pub stream_seq: u64,
    pub is_global_control: bool,
}

impl WorkerRequestMeta {
    /// Builds minimal metadata carrying only `req_id`.
    pub const fn simple(req_id: u64) -> Self {
        Self {
            req_id,
            worktree_id: None,
            session_id: None,
            view_epoch: None,
            stream_seq: 0,
            is_global_control: false,
        }
    }
}

/// Completed response envelope emitted by [`DaemonWorker`].
#[derive(Debug, Clone)]
pub struct WorkerResponseEnvelope {
    pub meta: WorkerRequestMeta,
    pub result: Result<DesktopLiveResult, SurfaceError>,
    pub rtt_us: u64,
}

/// Point-in-time queue and IPC health snapshot from [`DaemonWorker`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaemonWorkerMetrics {
    pub queue_depth: usize,
    pub lane0_depth: usize,
    pub lane1_depth: usize,
    pub lane2_depth: usize,
    pub dropped_coalesced_total: u64,
    pub completed_total: u64,
    pub main_thread_calls_total: u64,
}

/// Maximum queued requests inside [`DaemonWorker`] Lane 0 (safety/input).
pub const MAX_IPC_LANE0_DEPTH: usize = 64;
/// Maximum queued requests inside [`DaemonWorker`] Lane 1 (coalesced interactive).
pub const MAX_IPC_LANE1_DEPTH: usize = 64;
/// Maximum queued requests inside [`DaemonWorker`] Lane 2 (sheddable background).
pub const MAX_IPC_LANE2_DEPTH: usize = 128;

static UI_MAIN_THREAD_ID: std::sync::Mutex<Option<std::thread::ThreadId>> =
    std::sync::Mutex::new(None);
static MAIN_THREAD_IPC_CALLS_TOTAL: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
static STRICT_MAIN_THREAD_IPC_GUARD: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Registers the calling thread as the GPUI UI main thread for `srx-ui`-boundary IPC checks.
pub fn register_ui_main_thread() {
    let mut guard = UI_MAIN_THREAD_ID.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(std::thread::current().id());
}

/// Returns total synchronous IPC calls observed on the registered UI main thread.
pub fn main_thread_ipc_calls_total() -> u64 {
    MAIN_THREAD_IPC_CALLS_TOTAL.load(std::sync::atomic::Ordering::Relaxed)
}

/// Enables or disables debug/test panics when synchronous IPC runs on the UI main thread.
pub fn set_strict_main_thread_ipc_guard(enabled: bool) {
    STRICT_MAIN_THREAD_IPC_GUARD.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn reset_main_thread_ipc_calls_for_test() {
    MAIN_THREAD_IPC_CALLS_TOTAL.store(0, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(unix)]
fn record_ipc_call_on_current_thread(op: &str) {
    let is_ui_main = {
        let guard = UI_MAIN_THREAD_ID.lock().unwrap_or_else(|e| e.into_inner());
        *guard == Some(std::thread::current().id())
    };
    if is_ui_main {
        MAIN_THREAD_IPC_CALLS_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(any(debug_assertions, test))]
        if STRICT_MAIN_THREAD_IPC_GUARD.load(std::sync::atomic::Ordering::Relaxed) {
            panic!("synchronous IPC call `{op}` invoked on registered GPUI main thread");
        }
        #[cfg(not(any(debug_assertions, test)))]
        let _ = op;
    }
}

/// Optional wakeup callback invoked when [`DaemonWorker`] publishes a completed response.
pub type WorkerWakeupFn = std::sync::Arc<dyn Fn() + Send + Sync>;

struct WorkerIngressQueue {
    lane0: std::collections::VecDeque<(WorkerRequestMeta, DesktopLiveAction)>,
    lane1: std::collections::VecDeque<(String, WorkerRequestMeta, DesktopLiveAction)>,
    lane2: std::collections::VecDeque<(Option<String>, WorkerRequestMeta, DesktopLiveAction)>,
    dropped_coalesced_total: u64,
    completed_total: u64,
    stopped: bool,
}

impl WorkerIngressQueue {
    fn new() -> Self {
        Self {
            lane0: std::collections::VecDeque::new(),
            lane1: std::collections::VecDeque::new(),
            lane2: std::collections::VecDeque::new(),
            dropped_coalesced_total: 0,
            completed_total: 0,
            stopped: false,
        }
    }

    fn push(
        &mut self,
        meta: WorkerRequestMeta,
        action: DesktopLiveAction,
    ) -> Result<(), SurfaceError> {
        if self.stopped {
            return Err(SurfaceError::Platform("daemon worker stopped".to_owned()));
        }
        match action.ipc_lane() {
            IpcLane::SafetyInput => {
                if self.lane0.len() >= MAX_IPC_LANE0_DEPTH {
                    return Err(SurfaceError::Platform(
                        "daemon worker safety lane full".to_owned(),
                    ));
                }
                self.lane0.push_back((meta, action));
            }
            IpcLane::InteractiveCoalesced => {
                let key = action.coalesce_key().unwrap_or_default();
                if !key.is_empty()
                    && let Some(pos) = self.lane1.iter().position(|(k, _, _)| k == &key)
                {
                    self.lane1[pos] = (key, meta, action);
                    self.dropped_coalesced_total = self.dropped_coalesced_total.saturating_add(1);
                    return Ok(());
                }
                if self.lane1.len() >= MAX_IPC_LANE1_DEPTH {
                    self.lane1.pop_front();
                    self.dropped_coalesced_total = self.dropped_coalesced_total.saturating_add(1);
                }
                self.lane1.push_back((key, meta, action));
            }
            IpcLane::BackgroundSheddable => {
                let key = action.coalesce_key();
                if let Some(ref k) = key
                    && let Some(pos) = self
                        .lane2
                        .iter()
                        .position(|(ek, _, _)| ek.as_deref() == Some(k.as_str()))
                {
                    self.lane2[pos] = (key, meta, action);
                    self.dropped_coalesced_total = self.dropped_coalesced_total.saturating_add(1);
                    return Ok(());
                }
                if self.lane2.len() >= MAX_IPC_LANE2_DEPTH {
                    self.lane2.pop_front();
                    self.dropped_coalesced_total = self.dropped_coalesced_total.saturating_add(1);
                }
                self.lane2.push_back((key, meta, action));
            }
        }
        Ok(())
    }

    fn pop_next(&mut self) -> Option<(WorkerRequestMeta, DesktopLiveAction)> {
        if let Some(item) = self.lane0.pop_front() {
            return Some(item);
        }
        if let Some((_, meta, action)) = self.lane1.pop_front() {
            return Some((meta, action));
        }
        if let Some((_, meta, action)) = self.lane2.pop_front() {
            return Some((meta, action));
        }
        None
    }

    fn snapshot_metrics(&self) -> DaemonWorkerMetrics {
        let l0 = self.lane0.len();
        let l1 = self.lane1.len();
        let l2 = self.lane2.len();
        DaemonWorkerMetrics {
            queue_depth: l0.saturating_add(l1).saturating_add(l2),
            lane0_depth: l0,
            lane1_depth: l1,
            lane2_depth: l2,
            dropped_coalesced_total: self.dropped_coalesced_total,
            completed_total: self.completed_total,
            main_thread_calls_total: main_thread_ipc_calls_total(),
        }
    }
}

/// Typed response returned by [`DesktopDaemonClient::execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DesktopLiveResult {
    Snapshot(Box<DesktopLiveState>),
    Worktree(WorktreeRecord),
    WorktreeDiff(WorktreeDiffResp),
    WorktreePatchApplied(WorktreeApplyPatchResp),
    Run(RunRecord),
    Task(TaskRecord),
    Tasks(Vec<TaskRecord>),
    Gates(Vec<GateRecord>),
    GateCreated(GateRecord),
    Gate(GateResolveResp),
    Dispatch(DispatchRecord),
    MailboxMessage(MailboxMessage),
    MailboxMessages(Vec<MailboxMessage>),
    Session(LiveSessionInfo),
    SessionOutput(SessionReadResp),
    SessionOutputV2(SessionReadV2Resp),
    Approval(PendingApprovalRecord),
    Pair(PairedDeviceRecord),
    PlanProposal(PlanProposeResponse),
    PlanProposalApplied(PlanProposalApplyResponse),
    Map(MapRpcResponse),
    PlanGraph(String),
    PlanList(PlanListResponse),
    PlanDetail(PlanGetResponse),
    PlanMutated(PlanMutationResponse),
    WorkDispatched(WorkDispatchResponse),
    LoopStarted(LoopStartResponse),
    SwarmEvents(Vec<SwarmPushEvent>),
    IndexStatus(IndexStatusResp),
    GraphStatus(GraphStatusResp),
    GraphReindexPath(GraphReindexPathResp),
    GraphPageList(GraphPageListResp),
    GraphBacklinks(GraphBacklinksResp),
    GraphResolveRef(GraphResolveRefResp),
    GraphQuery(GraphQueryResp),
    GraphNeighbors(GraphNeighborsResp),
    OutlinerPatchFile(OutlinerPatchFileResp),
    OutlinerRenamePage(OutlinerRenamePageResp),
    OutlinerDeletePage(OutlinerDeletePageResp),
    GraphDatalogQuery(GraphDatalogQueryResp),
    SrsDueList(SrsDueListResp),
    SrsRecordReview(SrsRecordReviewResp),
    GraphForceLayout(GraphForceLayoutResp),
    WhiteboardLoad(WhiteboardLoadResp),
    WhiteboardPatch(WhiteboardPatchResp),
    PdfAnnotationList(PdfAnnotationListResp),
    PdfAnnotationUpsert(PdfAnnotationUpsertResp),
    VerifyStatus(VerifyStatusResp),
    VerifySelfTest(VerifySelfTestResp),
    RelayStatus(RelayStatusResp),
    RelayProbe(RelayProbeResp),
    McpStatus(McpStatusResp),
    McpProbe(McpProbeResp),
    McpGrantsList(McpGrantsListResp),
    McpGrant(McpGrantDto),
    McpRevoke(McpRevokeResp),
    McpCall(McpCallResp),
    ProtocolSurface(ProtocolSurfaceSnapshotResp),
    UsageSummary(srx_proto::UsageSummaryResp),
    Schedules(Vec<srx_proto::ScheduleRecord>),
    Schedule(srx_proto::ScheduleRecord),
    ScheduleDeleted(bool),
    Customizations(srx_proto::CustomizationListResp),
    SessionForked(srx_proto::SessionForkResp),
    BrowserJson(serde_json::Value),
    BrowserSnapshot(srx_proto::BrowserSnapshotPayload),
    BrowserSelection(srx_proto::BrowserSelectionPayload),
    BrowserLogs(srx_proto::BrowserLogsPayload),
    Subagents(Vec<srx_proto::SubagentDto>),
    Subagent(srx_proto::SubagentDto),
    SubagentMessaged(srx_proto::SubagentMessageResp),
    SubagentKilled(srx_proto::SubagentKillResp),
    LearnDrafted(srx_proto::LearnDraftResp),
    LearnApplied(srx_proto::LearnApplyResp),
    Thread(srx_proto::ThreadRecord),
    ThreadQueueItem(srx_proto::ThreadQueueItem),
    ThreadHandoff(srx_proto::ThreadHandoffResp),
    ThreadCheckpoint(srx_proto::ThreadCheckpointRecord),
    ThreadReverted(srx_proto::ThreadCheckpointRevertResp),
    WorktreeCommitted(srx_proto::WorktreeCommitResp),
    WorktreePushed(srx_proto::WorktreePushResp),
    WorktreePrDraft(srx_proto::WorktreePrDraftResp),
    Settings(Box<srx_proto::AntigravitySettingsDto>),
    MeshBanner(srx_kit::MeshBannerState),
    PoolAction(srx_proto::PoolActionResp),
    BlobSurface(srx_kit::BlobSurfaceView),
    BlobStopped { id: String, stopped: bool },
    BlobExplain(srx_kit::BlobExplainView),
    IdDeviceAdded(srx_proto::IdDeviceAddResp),
    IdDeviceRevoked(srx_proto::IdDeviceRevokeResp),
    IdTvLinked(srx_proto::IdLinkTvResp),
    IdFederationBound(srx_proto::IdFederationBindResp),
    IdFederationRevoked(srx_proto::IdFederationRevokeResp),
    HostDiscovery(Option<srx_proto::HostDiscoveryStatusResp>),
    HostUsageRollup(Option<srx_proto::HostUsageRollupResp>),
    ConfigExplain(Option<srx_proto::ConfigExplainResp>),
    Ack,
}

/// Synchronous zero-`tokio` IPC client connecting `DesktopShell` to `srxd`.
///
/// Reuses one persistent Unix domain socket per client instance (with single
/// reconnect retry on transport disconnect) so consecutive RPCs avoid repeated
/// 3-frame handshakes.
#[derive(Clone)]
pub struct DesktopDaemonClient {
    state_dir: PathBuf,
    #[cfg(unix)]
    conn: std::sync::Arc<std::sync::Mutex<Option<LocalRpcClient>>>,
    #[cfg(unix)]
    quota_pool_cache: std::sync::Arc<std::sync::Mutex<Option<(u64, srx_proto::PoolStatusResp)>>>,
}

impl std::fmt::Debug for DesktopDaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopDaemonClient")
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

impl DesktopDaemonClient {
    /// Creates a client bound to `state_dir`.
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            #[cfg(unix)]
            conn: std::sync::Arc::new(std::sync::Mutex::new(None)),
            #[cfg(unix)]
            quota_pool_cache: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Returns the daemon state directory path.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Spawns a zero-`tokio` background worker thread executing [`DesktopLiveAction`] off the UI thread.
    pub fn spawn_worker(&self) -> DaemonWorker {
        self.spawn_worker_with_wakeup(None)
    }

    /// Spawns a 3-lane priority [`DaemonWorker`] that calls `wakeup` whenever a response arrives.
    pub fn spawn_worker_with_wakeup(&self, wakeup: Option<WorkerWakeupFn>) -> DaemonWorker {
        let ingress = std::sync::Arc::new((
            std::sync::Mutex::new(WorkerIngressQueue::new()),
            std::sync::Condvar::new(),
        ));
        let ingress_bg = std::sync::Arc::clone(&ingress);
        let (resp_tx, resp_rx) = std::sync::mpsc::channel::<WorkerResponseEnvelope>();
        let client = self.clone();
        let handle = std::thread::Builder::new()
            .name("srx-ui-ipc".to_owned())
            .spawn(move || {
                let (lock, cv) = &*ingress_bg;
                loop {
                    let next = {
                        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if let Some(item) = guard.pop_next() {
                                break Some(item);
                            }
                            if guard.stopped {
                                break None;
                            }
                            guard = cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    let Some((meta, action)) = next else {
                        break;
                    };
                    let started = std::time::Instant::now();
                    let result = client.execute(action);
                    let rtt_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    {
                        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        guard.completed_total = guard.completed_total.saturating_add(1);
                    }
                    if resp_tx
                        .send(WorkerResponseEnvelope {
                            meta,
                            result,
                            rtt_us,
                        })
                        .is_err()
                    {
                        break;
                    }
                    if let Some(ref cb) = wakeup {
                        cb();
                    }
                }
            })
            .ok();
        DaemonWorker {
            ingress,
            resp_rx,
            handle,
        }
    }

    /// Spawns a dedicated background push subscriber for `CMD_UI_PRESSURE_SUBSCRIBE` (`0x0329`).
    pub fn spawn_ui_pressure_subscriber(&self) -> UiPressureSubscriber {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel::<srx_proto::UiPressurePush>();
        #[cfg(unix)]
        let handle = {
            let client = self.clone();
            std::thread::Builder::new()
                .name("srx-ui-pressure".to_owned())
                .spawn(move || {
                    let Ok(mut conn) = client.connect() else {
                        return;
                    };
                    if conn
                        .call_raw(rpc_kind::CMD_UI_PRESSURE_SUBSCRIBE, Vec::new())
                        .is_err()
                    {
                        return;
                    }
                    if conn
                        .set_read_timeout(Some(std::time::Duration::from_millis(100)))
                        .is_err()
                    {
                        return;
                    }
                    while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                        match conn.try_recv_push() {
                            Ok(Some((_hdr, env))) if env.kind == rpc_kind::CMD_UI_PRESSURE_PUSH => {
                                if let Ok(ev) = serde_json::from_slice::<srx_proto::UiPressurePush>(
                                    &env.body_bytes,
                                ) && tx.send(ev).is_err()
                                {
                                    break;
                                }
                            }
                            Ok(Some(_)) | Ok(None) => continue,
                            Err(_) => break,
                        }
                    }
                })
                .ok()
        };
        #[cfg(not(unix))]
        let handle: Option<std::thread::JoinHandle<()>> = {
            let _ = (&stop_bg, &tx);
            None
        };
        UiPressureSubscriber { stop, rx, handle }
    }

    /// Spawns a zero-`tokio` push subscriber for `quota.updated` events (`CMD_EVENTS_SUBSCRIBE`, `0x00CE`).
    pub fn spawn_quota_event_subscriber(
        &self,
        wakeup: Option<WorkerWakeupFn>,
    ) -> QuotaEventSubscriber {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel::<srx_proto::DaemonEventFrame>();
        #[cfg(unix)]
        let handle = {
            let client = self.clone();
            std::thread::Builder::new()
                .name("srx-ui-quota-events".to_owned())
                .spawn(move || {
                    let Ok(mut conn) = client.connect() else {
                        return;
                    };
                    let Ok(body) = serde_json::to_vec(&srx_proto::EventsSubscribeReq {
                        last_seq: 0,
                        topics: vec![
                            "quota.updated".to_owned(),
                            srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                            srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
                        ],
                    }) else {
                        return;
                    };
                    if conn
                        .call_raw(srx_proto::CMD_EVENTS_SUBSCRIBE, body)
                        .is_err()
                    {
                        return;
                    }
                    if conn
                        .set_read_timeout(Some(std::time::Duration::from_millis(100)))
                        .is_err()
                    {
                        return;
                    }
                    while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                        match conn.try_recv_push() {
                            Ok(Some((_hdr, env))) if env.kind == srx_proto::CMD_EVENTS_SUBSCRIBE => {
                                if let Ok(ev) = serde_json::from_slice::<srx_proto::DaemonEventFrame>(
                                    &env.body_bytes,
                                ) {
                                    if tx.send(ev).is_err() {
                                        break;
                                    }
                                    if let Some(ref cb) = wakeup {
                                        cb();
                                    }
                                }
                            }
                            Ok(Some(_)) | Ok(None) => continue,
                            Err(_) => break,
                        }
                    }
                })
                .ok()
        };
        #[cfg(not(unix))]
        let handle: Option<std::thread::JoinHandle<()>> = {
            let _ = (&stop_bg, &tx, &wakeup);
            None
        };
        QuotaEventSubscriber { stop, rx, handle }
    }

    /// Spawns a zero-`tokio` push subscriber for `"ui"` events (`CMD_EVENTS_SUBSCRIBE`, `0x00CE`).
    pub fn spawn_ui_event_subscriber(&self, wakeup: Option<WorkerWakeupFn>) -> UiEventSubscriber {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel::<srx_proto::DaemonEventFrame>();
        #[cfg(unix)]
        let handle = {
            let client = self.clone();
            std::thread::Builder::new()
                .name("srx-ui-events".to_owned())
                .spawn(move || {
                    let Ok(mut conn) = client.connect() else {
                        return;
                    };
                    let Ok(body) = serde_json::to_vec(&srx_proto::EventsSubscribeReq {
                        last_seq: 0,
                        topics: vec!["ui".to_owned()],
                    }) else {
                        return;
                    };
                    if conn
                        .call_raw(srx_proto::CMD_EVENTS_SUBSCRIBE, body)
                        .is_err()
                    {
                        return;
                    }
                    if conn
                        .set_read_timeout(Some(std::time::Duration::from_millis(100)))
                        .is_err()
                    {
                        return;
                    }
                    while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                        match conn.try_recv_push() {
                            Ok(Some((_hdr, env))) if env.kind == srx_proto::CMD_EVENTS_SUBSCRIBE => {
                                if let Ok(ev) = serde_json::from_slice::<srx_proto::DaemonEventFrame>(
                                    &env.body_bytes,
                                ) {
                                    if tx.send(ev).is_err() {
                                        break;
                                    }
                                    if let Some(ref cb) = wakeup {
                                        cb();
                                    }
                                }
                            }
                            Ok(Some(_)) | Ok(None) => continue,
                            Err(_) => break,
                        }
                    }
                })
                .ok()
        };
        #[cfg(not(unix))]
        let handle: Option<std::thread::JoinHandle<()>> = {
            let _ = (&stop_bg, &tx, &wakeup);
            None
        };
        UiEventSubscriber { stop, rx, handle }
    }

    /// Subscribes to `CMD_EVENTS_SUBSCRIBE` (`0x00CE`, topic `quota.updated`) and drains up to 16 frames.
    #[cfg(unix)]
    pub fn subscribe_quota_events(
        &self,
        last_seq: u64,
        timeout: std::time::Duration,
    ) -> Result<Vec<srx_proto::DaemonEventFrame>, SurfaceError> {
        const MAX_QUOTA_EVENT_DRAIN: usize = 16;
        let mut client = self.connect()?;
        let body = serde_json::to_vec(&srx_proto::EventsSubscribeReq {
            last_seq,
            topics: vec![
                "quota.updated".to_owned(),
                srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
                srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
            ],
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let _ack = client
            .call_raw(srx_proto::CMD_EVENTS_SUBSCRIBE, body)
            .map_err(|e| SurfaceError::Platform(format!("quota event subscribe failed: {e}")))?;
        client
            .set_read_timeout(Some(timeout))
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let mut events = Vec::new();
        while events.len() < MAX_QUOTA_EVENT_DRAIN {
            match client.try_recv_push() {
                Ok(Some((_hdr, env))) if env.kind == srx_proto::CMD_EVENTS_SUBSCRIBE => {
                    let ev: srx_proto::DaemonEventFrame = serde_json::from_slice(&env.body_bytes)
                        .map_err(|e| {
                        SurfaceError::Platform(format!("invalid quota event JSON: {e}"))
                    })?;
                    events.push(ev);
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) if !events.is_empty() => break,
                Err(e) => return Err(SurfaceError::Platform(e.to_string())),
            }
        }
        Ok(events)
    }

    /// Non-Unix stub for [`Self::subscribe_quota_events`].
    #[cfg(not(unix))]
    pub fn subscribe_quota_events(
        &self,
        _last_seq: u64,
        _timeout: std::time::Duration,
    ) -> Result<Vec<srx_proto::DaemonEventFrame>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Sends `CMD_PALETTE_SUMMON` (`0x00F4`) to wake the Command Palette with optional prefill.
    #[cfg(unix)]
    pub fn palette_summon(
        &self,
        query: Option<String>,
    ) -> Result<srx_proto::PaletteSummonResp, SurfaceError> {
        let mut client = self.connect()?;
        let body = serde_json::to_vec(&srx_proto::PaletteSummonReq { query })
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let resp_bytes = client
            .call_raw(srx_proto::CMD_PALETTE_SUMMON, body)
            .map_err(|e| SurfaceError::Platform(format!("palette summon failed: {e}")))?;
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PaletteSummonResp: {e}")))
    }

    /// Non-Unix stub for [`Self::palette_summon`].
    #[cfg(not(unix))]
    pub fn palette_summon(
        &self,
        _query: Option<String>,
    ) -> Result<srx_proto::PaletteSummonResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Sends raw external URI and origin to `srxd` via `CMD_DEEP_LINK_DISPATCH` (`0x00F5`).
    #[cfg(unix)]
    pub fn deep_link_dispatch(
        &self,
        raw_uri: &str,
        source: srx_proto::DeepLinkSource,
    ) -> Result<srx_proto::DeepLinkDispatchResp, SurfaceError> {
        let mut client = self.connect()?;
        let body = serde_json::to_vec(&srx_proto::DeepLinkDispatchReq {
            raw_uri: raw_uri.to_owned(),
            source,
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let resp_bytes = client
            .call_raw(srx_proto::CMD_DEEP_LINK_DISPATCH, body)
            .map_err(|e| SurfaceError::Platform(format!("deep link dispatch failed: {e}")))?;
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid DeepLinkDispatchResp: {e}")))
    }

    /// Non-Unix stub for [`Self::deep_link_dispatch`].
    #[cfg(not(unix))]
    pub fn deep_link_dispatch(
        &self,
        _raw_uri: &str,
        _source: srx_proto::DeepLinkSource,
    ) -> Result<srx_proto::DeepLinkDispatchResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Sends a paginated read-only `CMD_PALETTE_QUERY` (`0x00F6`) request.
    #[cfg(unix)]
    pub fn palette_query(
        &self,
        req: &srx_proto::PaletteQueryReq,
    ) -> Result<srx_proto::PaletteQueryResp, SurfaceError> {
        let mut client = self.connect()?;
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let resp_bytes = client
            .call_raw(srx_proto::CMD_PALETTE_QUERY, body)
            .map_err(|e| SurfaceError::Platform(format!("palette query failed: {e}")))?;
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PaletteQueryResp: {e}")))
    }

    /// Non-Unix stub for [`Self::palette_query`].
    #[cfg(not(unix))]
    pub fn palette_query(
        &self,
        _req: &srx_proto::PaletteQueryReq,
    ) -> Result<srx_proto::PaletteQueryResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Settles a pending approval with optional `payload_blake3` digest via `CMD_APPROVAL_DECIDE` (`0x0051`).
    #[cfg(unix)]
    pub fn approval_decide_with_digest(
        &self,
        approval_id: &str,
        allow: bool,
        actor: &str,
        payload_blake3: Option<[u8; 32]>,
    ) -> Result<srx_proto::PendingApprovalRecord, SurfaceError> {
        let mut client = self.connect()?;
        let body = serde_json::to_vec(&srx_proto::ApprovalDecideReq {
            approval_id: approval_id.to_owned(),
            allow,
            actor: actor.to_owned(),
            note: None,
            payload_blake3,
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let resp_bytes = client
            .call_raw(CMD_APPROVAL_DECIDE, body)
            .map_err(|e| SurfaceError::Platform(format!("approval decide failed: {e}")))?;
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PendingApprovalRecord: {e}")))
    }

    /// Non-Unix stub for [`Self::approval_decide_with_digest`].
    #[cfg(not(unix))]
    pub fn approval_decide_with_digest(
        &self,
        _approval_id: &str,
        _allow: bool,
        _actor: &str,
        _payload_blake3: Option<[u8; 32]>,
    ) -> Result<srx_proto::PendingApprovalRecord, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Subscribes to `CMD_EVENTS_SUBSCRIBE` (`0x00CE`, topic `"ui"`) and drains up to 16 frames.
    #[cfg(unix)]
    pub fn subscribe_ui_events(
        &self,
        last_seq: u64,
        timeout: std::time::Duration,
    ) -> Result<Vec<srx_proto::DaemonEventFrame>, SurfaceError> {
        const MAX_UI_EVENT_DRAIN: usize = 16;
        let mut client = self.connect()?;
        let body = serde_json::to_vec(&srx_proto::EventsSubscribeReq {
            last_seq,
            topics: vec!["ui".to_owned()],
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let _ack = client
            .call_raw(srx_proto::CMD_EVENTS_SUBSCRIBE, body)
            .map_err(|e| SurfaceError::Platform(format!("ui event subscribe failed: {e}")))?;
        client
            .set_read_timeout(Some(timeout))
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let mut events = Vec::new();
        while events.len() < MAX_UI_EVENT_DRAIN {
            match client.try_recv_push() {
                Ok(Some((_hdr, env))) if env.kind == srx_proto::CMD_EVENTS_SUBSCRIBE => {
                    let ev: srx_proto::DaemonEventFrame = serde_json::from_slice(&env.body_bytes)
                        .map_err(|e| {
                        SurfaceError::Platform(format!("invalid ui event JSON: {e}"))
                    })?;
                    events.push(ev);
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) if !events.is_empty() => break,
                Err(e) => return Err(SurfaceError::Platform(e.to_string())),
            }
        }
        Ok(events)
    }

    /// Non-Unix stub for [`Self::subscribe_ui_events`].
    #[cfg(not(unix))]
    pub fn subscribe_ui_events(
        &self,
        _last_seq: u64,
        _timeout: std::time::Duration,
    ) -> Result<Vec<srx_proto::DaemonEventFrame>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Pulls a complete live snapshot from `client.sock`.
    #[cfg(unix)]
    pub fn refresh(&self) -> Result<DesktopLiveState, SurfaceError> {
        let cache = std::sync::Arc::clone(&self.quota_pool_cache);
        self.with_persistent_client(|client| refresh_on_client_cached(client, &cache))
    }

    #[cfg(not(unix))]
    pub fn refresh(&self) -> Result<DesktopLiveState, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Subscribes to `CMD_UI_PRESSURE_SUBSCRIBE` (`0x0329`) and drains up to 16 push frames.
    #[cfg(unix)]
    pub fn subscribe_ui_pressure(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Vec<srx_proto::UiPressurePush>, SurfaceError> {
        const MAX_UI_PRESSURE_DRAIN: usize = 16;
        let mut client = self.connect()?;
        let _ack = client
            .call_raw(rpc_kind::CMD_UI_PRESSURE_SUBSCRIBE, Vec::new())
            .map_err(|e| SurfaceError::Platform(format!("ui pressure subscribe failed: {e}")))?;
        client
            .set_read_timeout(Some(timeout))
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let mut events = Vec::new();
        while events.len() < MAX_UI_PRESSURE_DRAIN {
            match client.try_recv_push() {
                Ok(Some((_hdr, env))) if env.kind == rpc_kind::CMD_UI_PRESSURE_PUSH => {
                    let ev: srx_proto::UiPressurePush = serde_json::from_slice(&env.body_bytes)
                        .map_err(|e| {
                            SurfaceError::Platform(format!("invalid ui pressure push JSON: {e}"))
                        })?;
                    events.push(ev);
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) if !events.is_empty() => break,
                Err(e) => return Err(SurfaceError::Platform(e.to_string())),
            }
        }
        Ok(events)
    }

    /// Non-Unix stub for [`Self::subscribe_ui_pressure`].
    #[cfg(not(unix))]
    pub fn subscribe_ui_pressure(
        &self,
        _timeout: std::time::Duration,
    ) -> Result<Vec<srx_proto::UiPressurePush>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Reports a [`srx_proto::UiEffectsYieldAck`] to `srxd` (`CMD_UI_EFFECTS_YIELD`, `0x032B`).
    ///
    /// Track A `Gfx-M1` stock GPUI allocates `0 B` of offscreen targets, so live reports send
    /// `reclaimed_bytes = 0`. Advisory `CMD_UI_PRESSURE_PUSH` (`0x032A`) sends zero `ACK`.
    #[cfg(unix)]
    pub fn report_ui_effects_yield_ack(
        &self,
        ack: &srx_proto::UiEffectsYieldAck,
    ) -> Result<srx_proto::UiEffectsYieldAck, SurfaceError> {
        let body = serde_json::to_vec(ack).map_err(|e| {
            SurfaceError::Platform(format!("failed to encode ui effects yield ack: {e}"))
        })?;
        let mut client = self.connect()?;
        let resp = client
            .call_raw(rpc_kind::CMD_UI_EFFECTS_YIELD, body)
            .map_err(|e| SurfaceError::Platform(format!("ui effects yield rpc failed: {e}")))?;
        serde_json::from_slice(&resp)
            .map_err(|e| SurfaceError::Platform(format!("invalid ui effects yield ack JSON: {e}")))
    }

    /// Non-Unix stub for [`Self::report_ui_effects_yield_ack`].
    #[cfg(not(unix))]
    pub fn report_ui_effects_yield_ack(
        &self,
        _ack: &srx_proto::UiEffectsYieldAck,
    ) -> Result<srx_proto::UiEffectsYieldAck, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Executes one typed [`DesktopLiveAction`] against `client.sock`.
    #[cfg(unix)]
    pub fn execute(&self, action: DesktopLiveAction) -> Result<DesktopLiveResult, SurfaceError> {
        if matches!(action, DesktopLiveAction::Refresh) {
            return Ok(DesktopLiveResult::Snapshot(Box::new(self.refresh()?)));
        }
        // Push subscriptions must use a dedicated socket so frames never interleave with RPC replies.
        if let DesktopLiveAction::SubscribeSwarmEvents(req) = action {
            let mut client = self.connect()?;
            return subscribe_swarm_events_on_client(&mut client, &req);
        }
        let is_pool_action = matches!(action, DesktopLiveAction::PoolAction(_));
        let allow_retry = action.is_idempotent();
        let res = self
            .with_persistent_client_opts(allow_retry, |client| execute_on_client(client, &action));
        if is_pool_action && let Ok(mut guard) = self.quota_pool_cache.lock() {
            *guard = None;
        }
        res
    }

    #[cfg(not(unix))]
    pub fn execute(&self, _action: DesktopLiveAction) -> Result<DesktopLiveResult, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    fn with_persistent_client<T, F>(&self, op: F) -> Result<T, SurfaceError>
    where
        F: FnMut(&mut LocalRpcClient) -> Result<T, SurfaceError>,
    {
        self.with_persistent_client_opts(true, op)
    }

    #[cfg(unix)]
    fn with_persistent_client_opts<T, F>(
        &self,
        allow_reconnect_retry: bool,
        mut op: F,
    ) -> Result<T, SurfaceError>
    where
        F: FnMut(&mut LocalRpcClient) -> Result<T, SurfaceError>,
    {
        record_ipc_call_on_current_thread("DesktopDaemonClient::with_persistent_client");
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let had_cached = guard.is_some();
        let mut client = match guard.take() {
            Some(c) => c,
            None => self.connect()?,
        };
        match op(&mut client) {
            Ok(val) => {
                *guard = Some(client);
                Ok(val)
            }
            Err(err) if is_transport_disconnect(&err) => {
                drop(client);
                if had_cached && allow_reconnect_retry {
                    let mut fresh = self.connect()?;
                    match op(&mut fresh) {
                        Ok(val) => {
                            *guard = Some(fresh);
                            Ok(val)
                        }
                        Err(retry_err) => {
                            if !is_transport_disconnect(&retry_err) {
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
    fn connect(&self) -> Result<LocalRpcClient, SurfaceError> {
        record_ipc_call_on_current_thread("DesktopDaemonClient::connect");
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
        .map_err(|e| {
            SurfaceError::Platform(format!("cannot connect to srxd at {}: {e}", sock.display()))
        })
    }
}

/// Non-blocking 3-lane priority zero-`tokio` background worker for `DesktopLiveAction` calls.
pub struct DaemonWorker {
    ingress: std::sync::Arc<(std::sync::Mutex<WorkerIngressQueue>, std::sync::Condvar)>,
    resp_rx: std::sync::mpsc::Receiver<WorkerResponseEnvelope>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl DaemonWorker {
    /// Queues one action for execution on the background IPC thread without blocking.
    pub fn submit(&self, req_id: u64, action: DesktopLiveAction) -> Result<(), SurfaceError> {
        self.submit_with_meta(WorkerRequestMeta::simple(req_id), action)
    }

    /// Queues one action with routing/fencing metadata onto its priority ingress lane.
    pub fn submit_with_meta(
        &self,
        meta: WorkerRequestMeta,
        action: DesktopLiveAction,
    ) -> Result<(), SurfaceError> {
        let (lock, cv) = &*self.ingress;
        let res = {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.push(meta, action)
        };
        if res.is_ok() {
            cv.notify_one();
        }
        res
    }

    /// Pops one completed response without blocking the UI thread.
    pub fn try_recv(&self) -> Option<(u64, Result<DesktopLiveResult, SurfaceError>)> {
        self.resp_rx
            .try_recv()
            .ok()
            .map(|e| (e.meta.req_id, e.result))
    }

    /// Pops one completed [`WorkerResponseEnvelope`] without blocking the UI thread.
    pub fn try_recv_envelope(&self) -> Option<WorkerResponseEnvelope> {
        self.resp_rx.try_recv().ok()
    }

    /// Returns a point-in-time queue and IPC telemetry snapshot.
    pub fn metrics(&self) -> DaemonWorkerMetrics {
        let (lock, _) = &*self.ingress;
        lock.lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot_metrics()
    }
}

impl Drop for DaemonWorker {
    fn drop(&mut self) {
        let (lock, cv) = &*self.ingress;
        {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.stopped = true;
        }
        cv.notify_all();
        // Detach instead of blocking UI teardown on an in-flight socket timeout.
        drop(self.handle.take());
    }
}

/// Background push listener for `CMD_UI_PRESSURE_PUSH` (`0x032A`) frames.
pub struct UiPressureSubscriber {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    rx: std::sync::mpsc::Receiver<srx_proto::UiPressurePush>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl UiPressureSubscriber {
    /// Pops one received pressure push frame without blocking the UI thread.
    pub fn try_recv(&self) -> Option<srx_proto::UiPressurePush> {
        self.rx.try_recv().ok()
    }
}

impl Drop for UiPressureSubscriber {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Background push listener for `quota.updated` events (`CMD_EVENTS_SUBSCRIBE`, `0x00CE`).
pub struct QuotaEventSubscriber {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    rx: std::sync::mpsc::Receiver<srx_proto::DaemonEventFrame>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl QuotaEventSubscriber {
    /// Drains all buffered `quota.updated` frames without blocking the UI thread.
    pub fn drain(&self) -> Vec<srx_proto::DaemonEventFrame> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }
}

impl Drop for QuotaEventSubscriber {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Maximum JSON payload length accepted for a daemon `"ui"` push event (`64 KiB`).
pub const MAX_UI_PUSH_PAYLOAD_BYTES: usize = 65_536;

/// Decoded action emitted by `srxd` on the `"ui"` topic (`CMD_EVENTS_SUBSCRIBE`, `0x00CE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiPushAction {
    PaletteSummon { query: Option<String> },
    DeepLink(srx_proto::DeepLinkDispatchResp),
}

/// Parses one `srxd` `"ui"` topic event frame fail-closed (`design/switchblade.md`).
#[must_use]
pub fn parse_ui_event_frame(frame: &srx_proto::DaemonEventFrame) -> Option<UiPushAction> {
    if frame.topic != "ui" || frame.payload_json.len() > MAX_UI_PUSH_PAYLOAD_BYTES {
        return None;
    }
    let raw: serde_json::Value = serde_json::from_str(&frame.payload_json).ok()?;
    match raw.get("kind").and_then(serde_json::Value::as_str)? {
        "palette_summon" => {
            let query = match raw.get("query") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.clone()),
                Some(_) => return None,
            };
            Some(UiPushAction::PaletteSummon { query })
        }
        "deep_link" => {
            let dispatch_val = raw.get("dispatch")?.clone();
            let resp: srx_proto::DeepLinkDispatchResp =
                serde_json::from_value(dispatch_val).ok()?;
            Some(UiPushAction::DeepLink(resp))
        }
        _ => None,
    }
}

/// Background push listener for `"ui"` events (`CMD_EVENTS_SUBSCRIBE`, `0x00CE`).
pub struct UiEventSubscriber {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    rx: std::sync::mpsc::Receiver<srx_proto::DaemonEventFrame>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl UiEventSubscriber {
    /// Drains all buffered `"ui"` frames without blocking the UI thread.
    pub fn drain(&self) -> Vec<srx_proto::DaemonEventFrame> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }
}

impl Drop for UiEventSubscriber {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(unix)]
/// Canonical message for a lost chat connection, shared by the subscriber and the send path.
pub(crate) const CHAT_STREAM_RESET_MESSAGE: &str =
    "Lost connection to srxd mid-answer. Reload the session to see the latest state.";

pub(crate) fn is_transport_disconnect(err: &SurfaceError) -> bool {
    let SurfaceError::Platform(msg) = err else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("broken pipe")
        || lower.contains("unexpected end of file")
        || lower.contains("connection reset")
        || lower.contains("not connected")
        || lower.contains("response kind mismatch")
        || lower.contains("response plane mismatch")
        || lower.contains("sequence")
        || lower.contains("eof")
        // `read_exact` on a socket the daemon closed mid-frame reports this std message, which
        // has no "eof" text; a dropped daemon connection must still read as a transport loss.
        || lower.contains("failed to fill whole buffer")
}

#[cfg(unix)]
fn refresh_on_client(client: &mut LocalRpcClient) -> Result<DesktopLiveState, SurfaceError> {
    refresh_on_client_cached(client, &std::sync::Mutex::new(None))
}

#[cfg(unix)]
fn refresh_on_client_cached(
    client: &mut LocalRpcClient,
    pool_cache: &std::sync::Mutex<Option<(u64, srx_proto::PoolStatusResp)>>,
) -> Result<DesktopLiveState, SurfaceError> {
    let ping_bytes = client
        .call_raw(CMD_PING, Vec::new())
        .map_err(|e| SurfaceError::Platform(format!("srxd ping failed: {e}")))?;
    let egress_tier = serde_json::from_slice::<PingEgressWire>(&ping_bytes)
        .ok()
        .and_then(|p| p.egress_tier);
    let daemon_proto = client.negotiated;
    let worktrees: Vec<WorktreeRecord> = call_empty(client, CMD_WORKTREE_LIST)?;
    let runs: Vec<RunRecord> = call_empty(client, CMD_RUN_LIST)?;
    let sessions: Vec<LiveSessionInfo> = call_empty(client, CMD_SESSION_LIST)?;
    let approvals: Vec<PendingApprovalRecord> = call_empty(client, CMD_APPROVAL_LIST)?;
    let paired_devices: Vec<PairedDeviceRecord> = call_empty(client, CMD_PAIR_LIST)?;
    let mut gates: Vec<GateRecord> = Vec::new();
    for run in runs.iter().take(MAX_GATE_RUNS_PER_REFRESH) {
        if gates.len() >= MAX_GATES_PER_REFRESH {
            break;
        }
        let req = GateListReq {
            run_id: run.id.clone(),
        };
        match call_json::<_, Vec<GateRecord>>(client, CMD_GATE_LIST, &req) {
            Ok(run_gates) => {
                let remaining = MAX_GATES_PER_REFRESH.saturating_sub(gates.len());
                gates.extend(run_gates.into_iter().take(remaining));
            }
            Err(_) => break,
        }
    }
    let pending_approval_count = approvals.iter().filter(|a| a.status == "pending").count();
    let open_gate_count = gates
        .iter()
        .filter(|g| g.status == GateStatus::Open)
        .count();
    let mut tasks: Vec<TaskRecord> = Vec::new();
    for run in runs.iter().take(MAX_GATE_RUNS_PER_REFRESH) {
        if tasks.len() >= MAX_TASKS_PER_REFRESH {
            break;
        }
        let req = TaskListReq {
            run_id: run.id.clone(),
        };
        match call_json::<_, Vec<TaskRecord>>(client, CMD_TASK_LIST, &req) {
            Ok(run_tasks) => {
                let remaining = MAX_TASKS_PER_REFRESH.saturating_sub(tasks.len());
                tasks.extend(run_tasks.into_iter().take(remaining));
            }
            Err(_) => break,
        }
    }
    let mut dispatches: Vec<DispatchRecord> = Vec::new();
    for run in runs.iter().take(MAX_GATE_RUNS_PER_REFRESH) {
        if dispatches.len() >= MAX_DISPATCHES_PER_REFRESH {
            break;
        }
        let req = WorkerListReq {
            run_id: run.id.clone(),
        };
        match call_json::<_, Vec<DispatchRecord>>(client, CMD_WORKER_LIST, &req) {
            Ok(run_dispatches) => {
                let remaining = MAX_DISPATCHES_PER_REFRESH.saturating_sub(dispatches.len());
                dispatches.extend(run_dispatches.into_iter().take(remaining));
            }
            Err(_) => break,
        }
    }
    let threads: Vec<srx_proto::ThreadRecord> =
        call_empty(client, CMD_THREAD_LIST).unwrap_or_default();
    let mut thread_checkpoints: Vec<srx_proto::ThreadCheckpointRecord> = Vec::new();
    let mut thread_queue: Vec<srx_proto::ThreadQueueItem> = Vec::new();
    for t in threads.iter().take(6) {
        if thread_checkpoints.len() < 16
            && let Ok(cps) = call_json::<_, Vec<srx_proto::ThreadCheckpointRecord>>(
                client,
                CMD_THREAD_CHECKPOINT_LIST,
                &srx_proto::ThreadCheckpointListReq {
                    thread_id: t.id.clone(),
                },
            )
        {
            thread_checkpoints.extend(cps);
        }
        if thread_queue.len() < 16
            && let Ok(items) = call_json::<_, Vec<srx_proto::ThreadQueueItem>>(
                client,
                CMD_THREAD_QUEUE_LIST,
                &srx_proto::ThreadQueueListReq {
                    thread_id: t.id.clone(),
                },
            )
        {
            thread_queue.extend(items);
        }
    }
    thread_checkpoints.truncate(16);
    thread_queue.truncate(16);
    let proximity_view = match client.call_raw(rpc_kind::CMD_PROXIMITY_STATUS, Vec::new()) {
        Ok(bytes) => serde_json::from_slice::<ProximityStatusWire>(&bytes)
            .map(|wire| proximity_wire_to_view(&wire, egress_tier))
            .unwrap_or_else(|_| srx_kit::ProximitySurfaceView::disabled()),
        Err(_) => srx_kit::ProximitySurfaceView::disabled(),
    };
    let mesh_banner = fetch_mesh_banner(client, egress_tier);
    let identity_detail = fetch_identity_detail(client, egress_tier);
    let identity_view = identity_detail.status.clone();
    let blob_view = fetch_blob_surface(client, egress_tier, None);
    let (plugins_safe_mode, plugins) = client
        .call_raw(rpc_kind::PLUGIN_LIST, Vec::new())
        .ok()
        .and_then(|bytes| serde_json::from_slice::<srx_proto::PluginListResp>(&bytes).ok())
        .map_or((false, Vec::new()), |resp| (resp.safe_mode, resp.plugins));
    let plugin_slots = client
        .call_raw(rpc_kind::PLUGIN_UI_SLOT_LIST, Vec::new())
        .ok()
        .and_then(|bytes| serde_json::from_slice::<srx_proto::PluginUiSlotListResp>(&bytes).ok())
        .map_or_else(Vec::new, |resp| resp.slots);
    let quota_summary: Option<srx_proto::QuotaSummaryResp> =
        call_empty(client, rpc_kind::CMD_QUOTA_SUMMARY).ok();
    let pool_status: Option<srx_proto::PoolStatusResp> = if let Some(ref qs) = quota_summary {
        let cached = pool_cache.lock().ok().and_then(|g| {
            g.as_ref()
                .filter(|(rev, _)| *rev == qs.quota_revision)
                .map(|(_, p)| p.clone())
        });
        if let Some(hit) = cached {
            Some(hit)
        } else {
            let fresh: Option<srx_proto::PoolStatusResp> =
                call_empty(client, rpc_kind::CMD_POOL_STATUS).ok();
            if let (Some(p), Ok(mut g)) = (&fresh, pool_cache.lock()) {
                *g = Some((qs.quota_revision, p.clone()));
            }
            fresh
        }
    } else {
        if let Ok(mut g) = pool_cache.lock() {
            *g = None;
        }
        None
    };
    let usage_summary: Option<srx_proto::UsageSummaryResp> =
        call_empty(client, CMD_USAGE_SUMMARY).ok();
    let host_discovery: Option<srx_proto::HostDiscoveryStatusResp> =
        if client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
            call_json(
                client,
                srx_proto::CMD_HOST_DISCOVERY_STATUS,
                &srx_proto::HostDiscoveryStatusReq {
                    force_refresh: false,
                    wait_budget_ms: None,
                    surface_kind: Some("desktop_gui".to_owned()),
                },
            )
            .ok()
        } else {
            None
        };
    let host_usage_rollup: Option<srx_proto::HostUsageRollupResp> =
        if client.has_ext_cap(srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1) {
            call_json(
                client,
                srx_proto::CMD_HOST_USAGE_ROLLUP,
                &srx_proto::HostUsageRollupReq {
                    force_rescan: false,
                    surface_kind: Some("desktop_gui".to_owned()),
                },
            )
            .ok()
        } else {
            None
        };
    Ok(DesktopLiveState {
        connected: true,
        daemon_proto,
        worktrees,
        runs,
        sessions,
        approvals,
        gates,
        tasks,
        dispatches,
        paired_devices,
        threads,
        thread_checkpoints,
        thread_queue,
        pending_approval_count,
        open_gate_count,
        egress_tier,
        proximity_view,
        mesh_banner,
        identity_view,
        identity_detail,
        blob_view,
        plugins_safe_mode,
        plugins,
        plugin_slots,
        quota_summary,
        pool_status,
        usage_summary,
        host_discovery,
        host_usage_rollup,
    })
}

#[cfg(unix)]
fn subscribe_swarm_events_on_client(
    client: &mut LocalRpcClient,
    req: &SwarmEventSubscribeRequest,
) -> Result<DesktopLiveResult, SurfaceError> {
    let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
    let _ack = client
        .call_raw(rpc_kind::SWARM_EVENT_SUBSCRIBE, body)
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    client
        .set_read_timeout(Some(std::time::Duration::from_millis(150)))
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    let limit = if req.max_events == 0 {
        64usize
    } else {
        req.max_events as usize
    };
    let mut events = Vec::new();
    while events.len() < limit {
        match client.try_recv_push() {
            Ok(Some((_hdr, env))) if env.kind == rpc_kind::SWARM_EVENT_PUSH => {
                let ev: SwarmPushEvent = serde_json::from_slice(&env.body_bytes)
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                events.push(ev);
                if events.len() == 1 {
                    let _ = client.set_read_timeout(Some(std::time::Duration::from_millis(30)));
                }
            }
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) if !events.is_empty() => break,
            Err(e) => return Err(SurfaceError::Platform(e.to_string())),
        }
    }
    Ok(DesktopLiveResult::SwarmEvents(events))
}

#[cfg(unix)]
fn execute_on_client(
    client: &mut LocalRpcClient,
    action: &DesktopLiveAction,
) -> Result<DesktopLiveResult, SurfaceError> {
    match action {
        DesktopLiveAction::Refresh => {
            refresh_on_client(client).map(|s| DesktopLiveResult::Snapshot(Box::new(s)))
        }
        DesktopLiveAction::SubscribeSwarmEvents(req) => {
            subscribe_swarm_events_on_client(client, req)
        }
        DesktopLiveAction::CreateWorktree(req) => Ok(DesktopLiveResult::Worktree(call_json(
            client,
            CMD_WORKTREE_CREATE,
            &req,
        )?)),
        DesktopLiveAction::UpdateWorktreeCard(req) => Ok(DesktopLiveResult::Worktree(call_json(
            client,
            CMD_WORKTREE_UPDATE_CARD,
            &req,
        )?)),
        DesktopLiveAction::RemoveWorktree(req) => {
            call_ack(client, CMD_WORKTREE_REMOVE, &req)?;
            Ok(DesktopLiveResult::Ack)
        }
        DesktopLiveAction::WorktreeDiff(req) => Ok(DesktopLiveResult::WorktreeDiff(call_json(
            client,
            CMD_WORKTREE_DIFF,
            &req,
        )?)),
        DesktopLiveAction::WorktreeApplyPatch(req) => Ok(DesktopLiveResult::WorktreePatchApplied(
            call_json(client, CMD_WORKTREE_APPLY_PATCH, &req)?,
        )),
        DesktopLiveAction::CreateRun(req) => Ok(DesktopLiveResult::Run(call_json(
            client,
            CMD_RUN_CREATE,
            &req,
        )?)),
        DesktopLiveAction::UpdateRun(req) => Ok(DesktopLiveResult::Run(call_json(
            client,
            CMD_RUN_UPDATE,
            &req,
        )?)),
        DesktopLiveAction::CreateTask(req) => Ok(DesktopLiveResult::Task(call_json(
            client,
            CMD_TASK_CREATE,
            &req,
        )?)),
        DesktopLiveAction::UpdateTask(req) => Ok(DesktopLiveResult::Task(call_json(
            client,
            CMD_TASK_UPDATE,
            &req,
        )?)),
        DesktopLiveAction::ListTasks(req) => Ok(DesktopLiveResult::Tasks(call_json(
            client,
            CMD_TASK_LIST,
            &req,
        )?)),
        DesktopLiveAction::ListGates(req) => Ok(DesktopLiveResult::Gates(call_json(
            client,
            CMD_GATE_LIST,
            &req,
        )?)),
        DesktopLiveAction::CreateGate(req) => Ok(DesktopLiveResult::GateCreated(call_json(
            client,
            CMD_GATE_CREATE,
            &req,
        )?)),
        DesktopLiveAction::ResolveGate(req) => Ok(DesktopLiveResult::Gate(call_json(
            client,
            CMD_GATE_RESOLVE,
            &req,
        )?)),
        DesktopLiveAction::StartWorker(req) => Ok(DesktopLiveResult::Dispatch(call_json(
            client,
            CMD_WORKER_START,
            &req,
        )?)),
        DesktopLiveAction::FinishWorker(req) => Ok(DesktopLiveResult::Dispatch(call_json(
            client,
            CMD_WORKER_DONE,
            &req,
        )?)),
        DesktopLiveAction::SendMailbox(req) => Ok(DesktopLiveResult::MailboxMessage(call_json(
            client,
            CMD_MAILBOX_SEND,
            &req,
        )?)),
        DesktopLiveAction::CheckMailbox(req) => Ok(DesktopLiveResult::MailboxMessages(call_json(
            client,
            CMD_MAILBOX_CHECK,
            &req,
        )?)),
        DesktopLiveAction::SpawnSession(req) => Ok(DesktopLiveResult::Session(call_json(
            client,
            CMD_SESSION_SPAWN,
            &req,
        )?)),
        DesktopLiveAction::WriteSession(req) => {
            call_ack(client, CMD_SESSION_WRITE, &req)?;
            Ok(DesktopLiveResult::Ack)
        }
        DesktopLiveAction::ReadSession(req) => Ok(DesktopLiveResult::SessionOutput(call_json(
            client,
            CMD_SESSION_READ,
            &req,
        )?)),
        DesktopLiveAction::ReadSessionV2(req) => {
            if client.negotiated_caps() & srx_proto::CapFlags::PTY_CURSOR_V1.bits() != 0 {
                Ok(DesktopLiveResult::SessionOutputV2(call_json(
                    client,
                    CMD_SESSION_READ_V2,
                    &req,
                )?))
            } else {
                let v1: SessionReadResp = call_json(
                    client,
                    CMD_SESSION_READ,
                    &SessionReadReq {
                        session_id: req.session_id.clone(),
                        after_seq: req.after_seq,
                        max_bytes: req.max_bytes.map(|n| n as usize),
                    },
                )?;
                Ok(DesktopLiveResult::SessionOutputV2(SessionReadV2Resp {
                    session_id: v1.session_id,
                    generation: 0,
                    next_seq: v1.next_seq,
                    oldest_available_seq: 0,
                    truncated: false,
                    data_utf8: v1.data_utf8,
                    alive: v1.alive,
                    exit_code: v1.exit_code,
                }))
            }
        }
        DesktopLiveAction::ResizeSession(req) => {
            call_ack(client, CMD_SESSION_RESIZE, &req)?;
            Ok(DesktopLiveResult::Ack)
        }
        DesktopLiveAction::KillSession(req) => {
            call_ack(client, CMD_SESSION_KILL, &req)?;
            Ok(DesktopLiveResult::Ack)
        }
        DesktopLiveAction::DecideApproval(req) => Ok(DesktopLiveResult::Approval(call_json(
            client,
            CMD_APPROVAL_DECIDE,
            &req,
        )?)),
        DesktopLiveAction::CreatePair(req) => Ok(DesktopLiveResult::Pair(call_json(
            client,
            CMD_PAIR_CREATE,
            &req,
        )?)),
        DesktopLiveAction::RevokePair(req) => {
            call_ack(client, CMD_PAIR_REVOKE, &req)?;
            Ok(DesktopLiveResult::Ack)
        }
        DesktopLiveAction::ProposePlan(req) => Ok(DesktopLiveResult::PlanProposal(call_json(
            client,
            rpc_kind::PLAN_PROPOSE,
            &req,
        )?)),
        DesktopLiveAction::ApplyPlanProposal(req) => Ok(DesktopLiveResult::PlanProposalApplied(
            call_json(client, rpc_kind::PLAN_PROPOSE_APPLY, &req)?,
        )),
        DesktopLiveAction::PlanList => Ok(DesktopLiveResult::PlanList(call_empty(
            client,
            rpc_kind::PLAN_LIST,
        )?)),
        DesktopLiveAction::PlanGet(req) => Ok(DesktopLiveResult::PlanDetail(call_json(
            client,
            rpc_kind::PLAN_GET,
            &req,
        )?)),
        DesktopLiveAction::PlanMutate(op) => Ok(DesktopLiveResult::PlanMutated(call_json(
            client,
            rpc_kind::PLAN_MUTATE,
            &op,
        )?)),
        DesktopLiveAction::QueryMap(req) => Ok(DesktopLiveResult::Map(call_json(
            client,
            rpc_kind::INDEX_RANGE_START,
            &req,
        )?)),
        DesktopLiveAction::PlanGraph => {
            let bytes = client
                .call_raw(CMD_PLAN_GRAPH, Vec::new())
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            let markdown = String::from_utf8(bytes)
                .map_err(|e| SurfaceError::Platform(format!("invalid plan graph UTF-8: {e}")))?;
            Ok(DesktopLiveResult::PlanGraph(markdown))
        }
        DesktopLiveAction::DispatchWork(req) => Ok(DesktopLiveResult::WorkDispatched(call_json(
            client,
            rpc_kind::SWARM_WORK_DISPATCH,
            &req,
        )?)),
        DesktopLiveAction::StartLoop(req) => Ok(DesktopLiveResult::LoopStarted(call_json(
            client,
            rpc_kind::SWARM_LOOP_START,
            &req,
        )?)),
        DesktopLiveAction::IndexStatus => Ok(DesktopLiveResult::IndexStatus(call_empty(
            client,
            CMD_INDEX_STATUS,
        )?)),
        DesktopLiveAction::GraphStatus(req) => Ok(DesktopLiveResult::GraphStatus(call_json(
            client,
            CMD_GRAPH_STATUS,
            &req,
        )?)),
        DesktopLiveAction::GraphReindexPath(req) => Ok(DesktopLiveResult::GraphReindexPath(
            call_json(client, CMD_GRAPH_REINDEX_PATH, &req)?,
        )),
        DesktopLiveAction::GraphPageList(req) => Ok(DesktopLiveResult::GraphPageList(call_json(
            client,
            CMD_GRAPH_PAGE_LIST,
            &req,
        )?)),
        DesktopLiveAction::GraphBacklinks(req) => Ok(DesktopLiveResult::GraphBacklinks(call_json(
            client,
            CMD_GRAPH_BACKLINKS,
            &req,
        )?)),
        DesktopLiveAction::GraphResolveRef(req) => Ok(DesktopLiveResult::GraphResolveRef(
            call_json(client, CMD_GRAPH_RESOLVE_REF, &req)?,
        )),
        DesktopLiveAction::GraphQuery(req) => Ok(DesktopLiveResult::GraphQuery(call_json(
            client,
            CMD_GRAPH_QUERY,
            &req,
        )?)),
        DesktopLiveAction::GraphNeighbors(req) => Ok(DesktopLiveResult::GraphNeighbors(call_json(
            client,
            CMD_GRAPH_NEIGHBORS,
            &req,
        )?)),
        DesktopLiveAction::OutlinerPatchFile(req) => Ok(DesktopLiveResult::OutlinerPatchFile(
            call_json(client, CMD_OUTLINER_PATCH_FILE, &req)?,
        )),
        DesktopLiveAction::OutlinerRenamePage(req) => Ok(DesktopLiveResult::OutlinerRenamePage(
            call_json(client, CMD_OUTLINER_RENAME_PAGE, &req)?,
        )),
        DesktopLiveAction::OutlinerDeletePage(req) => Ok(DesktopLiveResult::OutlinerDeletePage(
            call_json(client, CMD_OUTLINER_DELETE_PAGE, &req)?,
        )),
        DesktopLiveAction::GraphDatalogQuery(req) => Ok(DesktopLiveResult::GraphDatalogQuery(
            call_json(client, CMD_GRAPH_DATALOG_QUERY, &req)?,
        )),
        DesktopLiveAction::SrsDueList(req) => Ok(DesktopLiveResult::SrsDueList(call_json(
            client,
            CMD_SRS_DUE_LIST,
            &req,
        )?)),
        DesktopLiveAction::SrsRecordReview(req) => Ok(DesktopLiveResult::SrsRecordReview(
            call_json(client, CMD_SRS_RECORD_REVIEW, &req)?,
        )),
        DesktopLiveAction::GraphForceLayout(req) => Ok(DesktopLiveResult::GraphForceLayout(
            call_json(client, CMD_GRAPH_FORCE_LAYOUT, &req)?,
        )),
        DesktopLiveAction::WhiteboardLoad(req) => Ok(DesktopLiveResult::WhiteboardLoad(call_json(
            client,
            CMD_WHITEBOARD_LOAD,
            &req,
        )?)),
        DesktopLiveAction::WhiteboardPatch(req) => Ok(DesktopLiveResult::WhiteboardPatch(
            call_json(client, CMD_WHITEBOARD_PATCH, &req)?,
        )),
        DesktopLiveAction::PdfAnnotationList(req) => Ok(DesktopLiveResult::PdfAnnotationList(
            call_json(client, CMD_PDF_ANNOTATION_LIST, &req)?,
        )),
        DesktopLiveAction::PdfAnnotationUpsert(req) => Ok(DesktopLiveResult::PdfAnnotationUpsert(
            call_json(client, CMD_PDF_ANNOTATION_UPSERT, &req)?,
        )),
        DesktopLiveAction::VerifyStatus => Ok(DesktopLiveResult::VerifyStatus(call_empty(
            client,
            CMD_VERIFY_STATUS,
        )?)),
        DesktopLiveAction::VerifySelfTest => Ok(DesktopLiveResult::VerifySelfTest(call_empty(
            client,
            CMD_VERIFY_SELF_TEST,
        )?)),
        DesktopLiveAction::RelayStatus => Ok(DesktopLiveResult::RelayStatus(call_empty(
            client,
            CMD_RELAY_STATUS,
        )?)),
        DesktopLiveAction::RelayProbe => Ok(DesktopLiveResult::RelayProbe(call_empty(
            client,
            CMD_RELAY_PROBE,
        )?)),
        DesktopLiveAction::McpStatus => Ok(DesktopLiveResult::McpStatus(call_empty(
            client,
            CMD_MCP_STATUS,
        )?)),
        DesktopLiveAction::McpProbe(req) => Ok(DesktopLiveResult::McpProbe(call_json(
            client,
            CMD_MCP_PROBE,
            &req,
        )?)),
        DesktopLiveAction::McpGrantsList(req) => Ok(DesktopLiveResult::McpGrantsList(call_json(
            client,
            CMD_MCP_GRANTS_LIST,
            &req,
        )?)),
        DesktopLiveAction::McpGrant(req) => Ok(DesktopLiveResult::McpGrant(call_json(
            client,
            CMD_MCP_GRANT,
            &req,
        )?)),
        DesktopLiveAction::McpRevoke(req) => Ok(DesktopLiveResult::McpRevoke(call_json(
            client,
            CMD_MCP_REVOKE,
            &req,
        )?)),
        DesktopLiveAction::McpCall(req) => Ok(DesktopLiveResult::McpCall(call_json(
            client,
            CMD_MCP_CALL,
            &req,
        )?)),
        DesktopLiveAction::ProtocolSurfaceGet => {
            let mut resp: ProtocolSurfaceSnapshotResp =
                call_empty(client, CMD_PROTOCOL_SURFACE_GET)?;
            resp.state = ProtocolSurfaceState::sanitized_from(resp.state);
            Ok(DesktopLiveResult::ProtocolSurface(resp))
        }
        DesktopLiveAction::ProtocolSurfaceIngest(req) => {
            let mut resp: ProtocolSurfaceSnapshotResp =
                call_json(client, CMD_PROTOCOL_SURFACE_INGEST, &req)?;
            resp.state = ProtocolSurfaceState::sanitized_from(resp.state);
            Ok(DesktopLiveResult::ProtocolSurface(resp))
        }
        DesktopLiveAction::ProtocolSurfaceClearLsp(req) => {
            let mut resp: ProtocolSurfaceSnapshotResp =
                call_json(client, CMD_PROTOCOL_SURFACE_CLEAR_LSP, &req)?;
            resp.state = ProtocolSurfaceState::sanitized_from(resp.state);
            Ok(DesktopLiveResult::ProtocolSurface(resp))
        }
        DesktopLiveAction::UsageSummary => Ok(DesktopLiveResult::UsageSummary(call_empty(
            client,
            CMD_USAGE_SUMMARY,
        )?)),
        DesktopLiveAction::ScheduleList => Ok(DesktopLiveResult::Schedules(call_empty(
            client,
            CMD_SCHEDULE_LIST,
        )?)),
        DesktopLiveAction::ScheduleCreate(req) => Ok(DesktopLiveResult::Schedule(call_json(
            client,
            CMD_SCHEDULE_CREATE,
            &req,
        )?)),
        DesktopLiveAction::ScheduleDelete(req) => {
            let val: serde_json::Value = call_json(client, CMD_SCHEDULE_DELETE, &req)?;
            let deleted = val
                .get("deleted")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            Ok(DesktopLiveResult::ScheduleDeleted(deleted))
        }
        DesktopLiveAction::ScheduleToggle(req) => Ok(DesktopLiveResult::Schedule(call_json(
            client,
            CMD_SCHEDULE_TOGGLE,
            &req,
        )?)),
        DesktopLiveAction::ScheduleRunNow(req) => Ok(DesktopLiveResult::Schedule(call_json(
            client,
            CMD_SCHEDULE_RUN_NOW,
            &req,
        )?)),
        DesktopLiveAction::CustomizationList => Ok(DesktopLiveResult::Customizations(call_empty(
            client,
            CMD_CUSTOMIZATION_LIST,
        )?)),
        DesktopLiveAction::SessionFork(req) => Ok(DesktopLiveResult::SessionForked(call_json(
            client,
            CMD_SESSION_FORK,
            &req,
        )?)),
        DesktopLiveAction::BrowserOpen(req) => Ok(DesktopLiveResult::BrowserJson(call_json(
            client,
            CMD_BROWSER_OPEN,
            &req,
        )?)),
        DesktopLiveAction::BrowserNavigate(req) => Ok(DesktopLiveResult::BrowserJson(call_json(
            client,
            CMD_BROWSER_NAVIGATE,
            &req,
        )?)),
        DesktopLiveAction::BrowserSnapshot(req) => Ok(DesktopLiveResult::BrowserSnapshot(
            call_json(client, CMD_BROWSER_SNAPSHOT, &req)?,
        )),
        DesktopLiveAction::BrowserAct(req) => Ok(DesktopLiveResult::BrowserJson(call_json(
            client,
            CMD_BROWSER_ACT,
            &req,
        )?)),
        DesktopLiveAction::BrowserAddToChat(req) => Ok(DesktopLiveResult::BrowserSelection(
            call_json(client, CMD_BROWSER_ADD_TO_CHAT, &req)?,
        )),
        DesktopLiveAction::BrowserLogs(req) => Ok(DesktopLiveResult::BrowserLogs(call_json(
            client,
            CMD_BROWSER_LOGS,
            &req,
        )?)),
        DesktopLiveAction::SubagentList => Ok(DesktopLiveResult::Subagents(call_empty(
            client,
            CMD_SUBAGENT_LIST,
        )?)),
        DesktopLiveAction::SubagentSpawn(req) => Ok(DesktopLiveResult::Subagent(call_json(
            client,
            CMD_SUBAGENT_SPAWN,
            &req,
        )?)),
        DesktopLiveAction::SubagentMessage(req) => Ok(DesktopLiveResult::SubagentMessaged(
            call_json(client, CMD_SUBAGENT_MESSAGE, &req)?,
        )),
        DesktopLiveAction::SubagentKill(req) => Ok(DesktopLiveResult::SubagentKilled(call_json(
            client,
            CMD_SUBAGENT_KILL,
            &req,
        )?)),
        DesktopLiveAction::LearnDraft(req) => Ok(DesktopLiveResult::LearnDrafted(call_json(
            client,
            CMD_LEARN_DRAFT,
            &req,
        )?)),
        DesktopLiveAction::LearnApply(req) => Ok(DesktopLiveResult::LearnApplied(call_json(
            client,
            CMD_LEARN_APPLY,
            &req,
        )?)),
        DesktopLiveAction::CreateThread(req) => Ok(DesktopLiveResult::Thread(call_json(
            client,
            CMD_THREAD_CREATE,
            &req,
        )?)),
        DesktopLiveAction::SwitchThreadModel(req) => Ok(DesktopLiveResult::Thread(call_json(
            client,
            CMD_THREAD_SWITCH_MODEL,
            &req,
        )?)),
        DesktopLiveAction::QueueThreadPrompt(req) => Ok(DesktopLiveResult::ThreadQueueItem(
            call_json(client, CMD_THREAD_QUEUE_PUSH, &req)?,
        )),
        DesktopLiveAction::HandoffThread(req) => Ok(DesktopLiveResult::ThreadHandoff(call_json(
            client,
            CMD_THREAD_HANDOFF,
            &req,
        )?)),
        DesktopLiveAction::ArchiveThread(req) => Ok(DesktopLiveResult::Thread(call_json(
            client,
            CMD_THREAD_ARCHIVE,
            &req,
        )?)),
        DesktopLiveAction::SettleThread(req) => Ok(DesktopLiveResult::Thread(call_json(
            client,
            CMD_THREAD_SETTLE,
            &req,
        )?)),
        DesktopLiveAction::UnsettleThread(req) => Ok(DesktopLiveResult::Thread(call_json(
            client,
            CMD_THREAD_UNSETTLE,
            &req,
        )?)),
        DesktopLiveAction::CreateCheckpoint(req) => Ok(DesktopLiveResult::ThreadCheckpoint(
            call_json(client, CMD_THREAD_CHECKPOINT_CREATE, &req)?,
        )),
        DesktopLiveAction::RevertCheckpoint(req) => Ok(DesktopLiveResult::ThreadReverted(
            call_json(client, CMD_THREAD_CHECKPOINT_REVERT, &req)?,
        )),
        DesktopLiveAction::CommitWorktree(req) => Ok(DesktopLiveResult::WorktreeCommitted(
            call_json(client, CMD_WORKTREE_COMMIT, &req)?,
        )),
        DesktopLiveAction::PushWorktree(req) => Ok(DesktopLiveResult::WorktreePushed(call_json(
            client,
            CMD_WORKTREE_PUSH,
            &req,
        )?)),
        DesktopLiveAction::DraftWorktreePr(req) => Ok(DesktopLiveResult::WorktreePrDraft(
            call_json(client, CMD_WORKTREE_PR_DRAFT, &req)?,
        )),
        DesktopLiveAction::ApprovePairDevice(req) => Ok(DesktopLiveResult::Pair(call_json(
            client,
            CMD_PAIR_APPROVE,
            &req,
        )?)),
        DesktopLiveAction::SettingsGet => Ok(DesktopLiveResult::Settings(Box::new(call_empty(
            client,
            CMD_SETTINGS_GET,
        )?))),
        DesktopLiveAction::SettingsUpdate(req) => Ok(DesktopLiveResult::Settings(Box::new(
            call_json(client, CMD_SETTINGS_UPDATE, req.as_ref())?,
        ))),
        DesktopLiveAction::MeshIntent(intent) => {
            match intent {
                srx_kit::MeshUiIntent::EnableMesh => {
                    let _: serde_json::Value = call_empty(client, rpc_kind::CMD_MESH_ENABLE)?;
                }
                srx_kit::MeshUiIntent::PauseDonor { duration_secs } => {
                    let _: serde_json::Value = call_json(
                        client,
                        rpc_kind::CMD_MESH_PAUSE,
                        &serde_json::json!({ "duration_secs": duration_secs }),
                    )?;
                }
                srx_kit::MeshUiIntent::CancelHold => {
                    let _: serde_json::Value = call_empty(client, rpc_kind::CMD_MESH_EVICT)?;
                }
                srx_kit::MeshUiIntent::RetryOnMesh | srx_kit::MeshUiIntent::RunLocalFallback => {}
            }
            let ping_bytes = client.call_raw(CMD_PING, Vec::new()).ok();
            let egress_tier = ping_bytes
                .as_deref()
                .and_then(|b| serde_json::from_slice::<PingEgressWire>(b).ok())
                .and_then(|p| p.egress_tier);
            Ok(DesktopLiveResult::MeshBanner(fetch_mesh_banner(
                client,
                egress_tier,
            )))
        }
        DesktopLiveAction::PoolAction(req) => Ok(DesktopLiveResult::PoolAction(call_json(
            client,
            rpc_kind::CMD_POOL_ACTION,
            &req,
        )?)),
        DesktopLiveAction::BlobStatus(name) => {
            let clean_name = match name {
                Some(raw) => Some(validate_blob_filter(raw)?),
                None => None,
            };
            let ping_bytes = client.call_raw(CMD_PING, Vec::new()).ok();
            let egress_tier = ping_bytes
                .as_deref()
                .and_then(|b| serde_json::from_slice::<PingEgressWire>(b).ok())
                .and_then(|p| p.egress_tier);
            Ok(DesktopLiveResult::BlobSurface(fetch_blob_surface(
                client,
                egress_tier,
                clean_name,
            )))
        }
        DesktopLiveAction::BlobStop(id) => {
            let clean_id = validate_blob_stop_id(id)?;
            let val: serde_json::Value = call_json(
                client,
                rpc_kind::CMD_BLOB_STOP,
                &srx_proto::BlobStopRequest {
                    id: clean_id.clone(),
                },
            )?;
            let stopped = val
                .get("stopped")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            Ok(DesktopLiveResult::BlobStopped {
                id: clean_id,
                stopped,
            })
        }
        DesktopLiveAction::BlobExplain(target) => {
            let clean_target = validate_blob_explain_target(target)?;
            let resp: srx_proto::BlobExplainResponse = call_json(
                client,
                rpc_kind::CMD_BLOB_EXPLAIN,
                &srx_proto::BlobExplainRequest {
                    target: clean_target,
                },
            )?;
            Ok(DesktopLiveResult::BlobExplain(
                srx_kit::BlobExplainView::from_response(&resp),
            ))
        }
        DesktopLiveAction::IdDeviceAdd(req) => {
            let mut resp: srx_proto::IdDeviceAddResp = call_json(client, CMD_ID_DEVICE_ADD, &req)?;
            scrub_device_add_resp(&mut resp);
            Ok(DesktopLiveResult::IdDeviceAdded(resp))
        }
        DesktopLiveAction::IdDeviceRevoke(req) => Ok(DesktopLiveResult::IdDeviceRevoked(
            call_json(client, CMD_ID_DEVICE_REVOKE, &req)?,
        )),
        DesktopLiveAction::IdLinkTv(req) => Ok(DesktopLiveResult::IdTvLinked(call_json(
            client,
            CMD_ID_LINK_TV,
            &req,
        )?)),
        DesktopLiveAction::IdFederationBind(req) => {
            let mut resp: srx_proto::IdFederationBindResp =
                call_json(client, CMD_ID_FEDERATION_BIND, &req)?;
            scrub_federation_bind_resp(&mut resp);
            Ok(DesktopLiveResult::IdFederationBound(resp))
        }
        DesktopLiveAction::IdFederationRevoke(req) => Ok(DesktopLiveResult::IdFederationRevoked(
            call_json(client, CMD_ID_FEDERATION_REVOKE, &req)?,
        )),
        DesktopLiveAction::HostDiscoveryStatus { force_refresh } => {
            if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
                return Ok(DesktopLiveResult::HostDiscovery(None));
            }
            let resp: srx_proto::HostDiscoveryStatusResp = call_json(
                client,
                srx_proto::CMD_HOST_DISCOVERY_STATUS,
                &srx_proto::HostDiscoveryStatusReq {
                    force_refresh: *force_refresh,
                    wait_budget_ms: None,
                    surface_kind: Some("desktop_gui".to_owned()),
                },
            )?;
            Ok(DesktopLiveResult::HostDiscovery(Some(resp)))
        }
        DesktopLiveAction::HostUsageRollup { force_rescan } => {
            if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1) {
                return Ok(DesktopLiveResult::HostUsageRollup(None));
            }
            let resp: srx_proto::HostUsageRollupResp = call_json(
                client,
                srx_proto::CMD_HOST_USAGE_ROLLUP,
                &srx_proto::HostUsageRollupReq {
                    force_rescan: *force_rescan,
                    surface_kind: Some("desktop_gui".to_owned()),
                },
            )?;
            Ok(DesktopLiveResult::HostUsageRollup(Some(resp)))
        }
        DesktopLiveAction::ConfigExplain(keys) => {
            if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
                return Ok(DesktopLiveResult::ConfigExplain(None));
            }
            let resp: srx_proto::ConfigExplainResp = call_json(
                client,
                srx_proto::CMD_CONFIG_EXPLAIN,
                &srx_proto::ConfigExplainReq {
                    keys: keys.to_vec(),
                },
            )?;
            Ok(DesktopLiveResult::ConfigExplain(Some(resp)))
        }
    }
}

#[cfg(unix)]
const MAX_DESKTOP_IDENTITY_ITEMS: usize = 256;

#[cfg(unix)]
fn strip_ansi_and_invisible(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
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
                Some(next) if (' '..='/').contains(&next) => {
                    let _ = chars.next();
                    for tail in chars.by_ref() {
                        if ('0'..='~').contains(&tail) {
                            break;
                        }
                    }
                }
                Some(next) if ('0'..='~').contains(&next) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            ch,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            while let Some(next) = chars.next() {
                if next == '\x07' || next == '\u{009C}' {
                    break;
                }
                if next == '\x1b' && chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }
        if !srx_proto::is_invisible_or_control(ch) {
            out.push(ch);
        }
    }
    out
}

#[cfg(unix)]
fn contains_sensitive_identity_marker(raw: &str) -> bool {
    let check = |text: &str| {
        let lower = text.to_ascii_lowercase();
        lower.contains("srx-rk1-")
            || lower.contains("srx-pqc-sk1:")
            || lower.contains("srx-pqc-wrap1:")
    };
    if check(raw) {
        return true;
    }
    let stripped = strip_ansi_and_invisible(raw);
    check(&stripped)
}

#[cfg(unix)]
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(unix)]
fn scrub_identity_text(raw: &str, max_bytes: usize) -> String {
    use srx_policy::SecretMatcher as _;
    let matcher = srx_policy::LinearSecretMatcher::new();
    let (redacted_raw, _) = matcher.redact(raw);
    let stripped = strip_ansi_and_invisible(&redacted_raw);
    let (redacted, _) = matcher.redact(&stripped);
    let cleaned = if contains_sensitive_identity_marker(&redacted) {
        "[REDACTED]".to_owned()
    } else {
        redacted
    };
    truncate_utf8_bytes(cleaned.trim(), max_bytes)
}

#[cfg(unix)]
fn scrub_device_list_resp(resp: &mut srx_proto::IdDeviceListResp) {
    if let Some(ref mut id) = resp.srx_id {
        *id = scrub_identity_text(id, 256);
    }
    resp.devices.truncate(MAX_DESKTOP_IDENTITY_ITEMS);
    for dev in &mut resp.devices {
        dev.device_label = scrub_identity_text(&dev.device_label, 64);
    }
}

#[cfg(unix)]
fn scrub_federation_list_resp(resp: &mut srx_proto::IdFederationListResp) {
    resp.bindings.truncate(MAX_DESKTOP_IDENTITY_ITEMS);
    for binding in &mut resp.bindings {
        binding.issuer = scrub_identity_text(&binding.issuer, 256);
        binding.subject = scrub_identity_text(&binding.subject, 256);
        binding.audience = scrub_identity_text(&binding.audience, 256);
        binding.jwks_kid = scrub_identity_text(&binding.jwks_kid, 256);
        if let Some(ref mut did) = binding.did_web {
            *did = scrub_identity_text(did, 256);
        }
    }
}

#[cfg(unix)]
fn scrub_profile_list_resp(resp: &mut srx_proto::IdProfileListResp) {
    resp.profiles.truncate(MAX_DESKTOP_IDENTITY_ITEMS);
    for profile in &mut resp.profiles {
        profile.slug = scrub_identity_text(&profile.slug, 64);
    }
}

#[cfg(unix)]
fn scrub_device_add_resp(resp: &mut srx_proto::IdDeviceAddResp) {
    resp.device.device_label = scrub_identity_text(&resp.device.device_label, 64);
}

#[cfg(unix)]
fn scrub_federation_bind_resp(resp: &mut srx_proto::IdFederationBindResp) {
    if let Some(ref mut rec) = resp.record {
        rec.issuer = scrub_identity_text(&rec.issuer, 256);
        rec.subject = scrub_identity_text(&rec.subject, 256);
        rec.audience = scrub_identity_text(&rec.audience, 256);
        rec.jwks_kid = scrub_identity_text(&rec.jwks_kid, 256);
        if let Some(ref mut did) = rec.did_web {
            *did = scrub_identity_text(did, 256);
        }
    }
}

#[cfg(unix)]
fn call_empty<Resp: for<'de> Deserialize<'de>>(
    client: &mut LocalRpcClient,
    kind: u16,
) -> Result<Resp, SurfaceError> {
    let bytes = client
        .call_raw(kind, Vec::new())
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| SurfaceError::Platform(format!("invalid srxd response JSON: {e}")))
}

#[cfg(unix)]
fn call_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
    client: &mut LocalRpcClient,
    kind: u16,
    req: &Req,
) -> Result<Resp, SurfaceError> {
    let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
    let bytes = client
        .call_raw(kind, body)
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| SurfaceError::Platform(format!("invalid srxd response JSON: {e}")))
}

#[cfg(unix)]
fn call_ack<Req: Serialize>(
    client: &mut LocalRpcClient,
    kind: u16,
    req: &Req,
) -> Result<(), SurfaceError> {
    let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
    let _ = client
        .call_raw(kind, body)
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    Ok(())
}

impl DesktopDaemonClient {
    /// Lists durable chat sessions (`CMD_CHAT_SESSION_LIST`).
    #[cfg(unix)]
    pub fn list_chat_sessions(&self) -> Result<Vec<srx_proto::ChatSessionRecord>, SurfaceError> {
        self.list_chat_sessions_with_archived(false)
    }

    /// Lists durable chat sessions, optionally including archived rows (`CMD_CHAT_SESSION_LIST`).
    #[cfg(unix)]
    pub fn list_chat_sessions_with_archived(
        &self,
        include_archived: bool,
    ) -> Result<Vec<srx_proto::ChatSessionRecord>, SurfaceError> {
        let mut client = self.connect()?;
        if include_archived {
            call_json(
                &mut client,
                srx_proto::CMD_CHAT_SESSION_LIST,
                &srx_proto::ChatSessionListReq {
                    include_archived: true,
                },
            )
        } else {
            call_empty(&mut client, srx_proto::CMD_CHAT_SESSION_LIST)
        }
    }

    /// Updates chat session metadata (`title`, `archived`, `agent_mode`) (`CMD_CHAT_SESSION_UPDATE`).
    #[cfg(unix)]
    pub fn update_chat_session(
        &self,
        req: &srx_proto::ChatSessionUpdateReq,
    ) -> Result<srx_proto::ChatSessionRecord, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_CHAT_SESSION_UPDATE, req)
    }

    /// Reads persisted ADE and OpenCode settings from `srxd` (`CMD_SETTINGS_GET`).
    #[cfg(unix)]
    pub fn get_settings(&self) -> Result<srx_proto::AntigravitySettingsDto, SurfaceError> {
        let mut client = self.connect()?;
        call_empty(&mut client, CMD_SETTINGS_GET)
    }

    /// Updates persisted ADE and OpenCode settings on `srxd` (`CMD_SETTINGS_UPDATE`).
    #[cfg(unix)]
    pub fn update_settings(
        &self,
        req: &srx_proto::AntigravitySettingsUpdateReq,
    ) -> Result<srx_proto::AntigravitySettingsDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, CMD_SETTINGS_UPDATE, req)
    }

    /// Lists discovered local, cloud-proxy, and BYO ACP backends (`CMD_CHAT_BACKEND_LIST`, `0x00F3`).
    #[cfg(unix)]
    pub fn chat_backend_list(&self) -> Result<srx_proto::ChatBackendListResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(
            &mut client,
            srx_proto::CMD_CHAT_BACKEND_LIST,
            &serde_json::json!({}),
        )
    }

    #[cfg(not(unix))]
    pub fn chat_backend_list(&self) -> Result<srx_proto::ChatBackendListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Sends a live prompt (or read-only `/btw`) to `srxd` (`CMD_CHAT_PROMPT`).
    #[cfg(unix)]
    pub fn send_chat_prompt(
        &self,
        req: &srx_proto::ChatPromptReq,
    ) -> Result<srx_proto::ChatPromptResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_CHAT_PROMPT, req)
    }

    /// Syncs pinned session order across desktop and mobile (`CMD_PIN_SYNC`).
    #[cfg(unix)]
    pub fn sync_pins(
        &self,
        req: &srx_proto::PinSyncReq,
    ) -> Result<srx_proto::PinSyncResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_PIN_SYNC, req)
    }

    /// Adds a hash-anchored diff comment (`CMD_DIFF_COMMENT_ADD`).
    #[cfg(unix)]
    pub fn add_diff_comment(
        &self,
        req: &srx_proto::DiffCommentAddReq,
    ) -> Result<srx_proto::DiffCommentRecord, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DIFF_COMMENT_ADD, req)
    }

    /// Lists hash-anchored diff comments (`CMD_DIFF_COMMENT_LIST`).
    #[cfg(unix)]
    pub fn list_diff_comments(
        &self,
        file_path: Option<String>,
    ) -> Result<Vec<srx_proto::DiffCommentRecord>, SurfaceError> {
        let mut client = self.connect()?;
        call_json(
            &mut client,
            srx_proto::CMD_DIFF_COMMENT_LIST,
            &srx_proto::DiffCommentListReq {
                file_path,
                session_id: None,
                worktree_id: None,
            },
        )
    }

    /// Marks a hash-anchored diff comment resolved or reopened (`CMD_DIFF_COMMENT_RESOLVE`).
    #[cfg(unix)]
    pub fn resolve_diff_comment(
        &self,
        req: &srx_proto::DiffCommentResolveReq,
    ) -> Result<srx_proto::DiffCommentResolveResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DIFF_COMMENT_RESOLVE, req)
    }

    #[cfg(not(unix))]
    pub fn resolve_diff_comment(
        &self,
        _req: &srx_proto::DiffCommentResolveReq,
    ) -> Result<srx_proto::DiffCommentResolveResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Re-anchors a diff comment and delivers it to an agent's `session_inbox` (`CMD_DIFF_COMMENT_SEND`).
    #[cfg(unix)]
    pub fn send_diff_comment(
        &self,
        req: &srx_proto::DiffCommentSendReq,
    ) -> Result<srx_proto::DiffCommentSendResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DIFF_COMMENT_SEND, req)
    }

    #[cfg(not(unix))]
    pub fn send_diff_comment(
        &self,
        _req: &srx_proto::DiffCommentSendReq,
    ) -> Result<srx_proto::DiffCommentSendResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Evaluates a voice-log dictation request through `srxd`'s voice safety gate (`CMD_VOICE_SESSION`).
    #[cfg(unix)]
    pub fn voice_session(
        &self,
        req: &srx_proto::VoiceSessionReq,
    ) -> Result<srx_proto::VoiceSessionResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_VOICE_SESSION, req)
    }

    /// Lists configured remote SSH/WSL/relay machines (`CMD_MACHINE_LIST`).
    #[cfg(unix)]
    pub fn list_machines(&self) -> Result<Vec<srx_proto::MachineRecord>, SurfaceError> {
        let mut client = self.connect()?;
        call_empty(&mut client, srx_proto::CMD_MACHINE_LIST)
    }

    /// Creates a durable OpenCode chat session (`CMD_CHAT_SESSION_CREATE`).
    #[cfg(unix)]
    pub fn create_chat_session(
        &self,
        req: &srx_proto::ChatSessionCreateReq,
    ) -> Result<srx_proto::ChatSessionRecord, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_CHAT_SESSION_CREATE, req)
    }

    #[cfg(not(unix))]
    pub fn create_chat_session(
        &self,
        _req: &srx_proto::ChatSessionCreateReq,
    ) -> Result<srx_proto::ChatSessionRecord, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Fetches one durable chat session with nodes and inbox (`CMD_CHAT_SESSION_GET`).
    #[cfg(unix)]
    pub fn get_chat_session(
        &self,
        session_id: &str,
    ) -> Result<srx_proto::ChatSessionDetailResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(
            &mut client,
            srx_proto::CMD_CHAT_SESSION_GET,
            &srx_proto::ChatSessionIdReq {
                session_id: session_id.to_owned(),
            },
        )
    }

    #[cfg(not(unix))]
    pub fn get_chat_session(
        &self,
        _session_id: &str,
    ) -> Result<srx_proto::ChatSessionDetailResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Executes two-phase chat revert (`CMD_CHAT_REVERT`).
    #[cfg(unix)]
    pub fn revert_chat(
        &self,
        req: &srx_proto::ChatRevertReq,
    ) -> Result<srx_proto::ChatRevertResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_CHAT_REVERT, req)
    }

    #[cfg(not(unix))]
    pub fn revert_chat(
        &self,
        _req: &srx_proto::ChatRevertReq,
    ) -> Result<srx_proto::ChatRevertResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Compacts older turns in a chat session (`CMD_CHAT_COMPACT`).
    #[cfg(unix)]
    pub fn compact_chat(
        &self,
        req: &srx_proto::ChatCompactReq,
    ) -> Result<srx_proto::ChatCompactResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_CHAT_COMPACT, req)
    }

    #[cfg(not(unix))]
    pub fn compact_chat(
        &self,
        _req: &srx_proto::ChatCompactReq,
    ) -> Result<srx_proto::ChatCompactResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Adds, updates, or removes a remote SSH/WSL/relay machine (`CMD_MACHINE_MANAGE`).
    #[cfg(unix)]
    pub fn manage_machine(
        &self,
        req: &srx_proto::MachineManageReq,
    ) -> Result<Vec<srx_proto::MachineRecord>, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_MACHINE_MANAGE, req)
    }

    #[cfg(not(unix))]
    pub fn manage_machine(
        &self,
        _req: &srx_proto::MachineManageReq,
    ) -> Result<Vec<srx_proto::MachineRecord>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Manages OS-keychain provider account references (refuses raw secrets) (`CMD_AUTH_PROVIDER`).
    #[cfg(unix)]
    pub fn auth_provider(
        &self,
        req: &srx_proto::AuthProviderReq,
    ) -> Result<srx_proto::AuthProviderResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_AUTH_PROVIDER, req)
    }

    /// Fetches a full Zed Delta provenance snapshot from `srxd` (`CMD_DELTA_SNAPSHOT`).
    #[cfg(unix)]
    pub fn delta_snapshot(&self) -> Result<srx_proto::DeltaSnapshotResp, SurfaceError> {
        let mut client = self.connect()?;
        call_empty(&mut client, srx_proto::CMD_DELTA_SNAPSHOT)
    }

    #[cfg(not(unix))]
    pub fn delta_snapshot(&self) -> Result<srx_proto::DeltaSnapshotResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Records one immutable causal Delta operation inside `srxd` (`CMD_DELTA_RECORD_OP`).
    #[cfg(unix)]
    pub fn delta_record_op(
        &self,
        req: &srx_proto::DeltaRecordOpReq,
    ) -> Result<srx_proto::DeltaRecordOpResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DELTA_RECORD_OP, req)
    }

    /// Starts a Cedar-gated inline edit session (`CMD_INLINE_EDIT_START`, `0x00D5`).
    #[cfg(unix)]
    pub fn start_inline_edit(
        &self,
        req: &srx_proto::InlineEditStartReq,
    ) -> Result<srx_proto::InlineEditStartResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, CMD_INLINE_EDIT_START, req)
    }

    #[cfg(not(unix))]
    pub fn start_inline_edit(
        &self,
        _req: &srx_proto::InlineEditStartReq,
    ) -> Result<srx_proto::InlineEditStartResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Cancels an active inline edit session (`CMD_INLINE_EDIT_CANCEL`, `0x00D7`).
    #[cfg(unix)]
    pub fn cancel_inline_edit(
        &self,
        req: &srx_proto::InlineEditCancelReq,
    ) -> Result<srx_proto::InlineEditCancelResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, CMD_INLINE_EDIT_CANCEL, req)
    }

    #[cfg(not(unix))]
    pub fn cancel_inline_edit(
        &self,
        _req: &srx_proto::InlineEditCancelReq,
    ) -> Result<srx_proto::InlineEditCancelResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn delta_record_op(
        &self,
        _req: &srx_proto::DeltaRecordOpReq,
    ) -> Result<srx_proto::DeltaRecordOpResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Forks a virtual worktree inside `srxd` (`CMD_DELTA_WORKTREE_FORK`).
    #[cfg(unix)]
    pub fn delta_fork_worktree(
        &self,
        req: &srx_proto::DeltaForkReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DELTA_WORKTREE_FORK, req)
    }

    #[cfg(not(unix))]
    pub fn delta_fork_worktree(
        &self,
        _req: &srx_proto::DeltaForkReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Switches the active virtual worktree inside `srxd` (`CMD_DELTA_WORKTREE_SWITCH`).
    #[cfg(unix)]
    pub fn delta_switch_worktree(
        &self,
        req: &srx_proto::DeltaSwitchReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DELTA_WORKTREE_SWITCH, req)
    }

    /// Rewinds a virtual worktree head pointer immutably inside `srxd` (`CMD_DELTA_REWIND`).
    #[cfg(unix)]
    pub fn delta_rewind(
        &self,
        req: &srx_proto::DeltaRewindReq,
    ) -> Result<srx_proto::DeltaWorktreeDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DELTA_REWIND, req)
    }

    /// Queries line-level Agent Blame inside `srxd` (`CMD_DELTA_BLAME`).
    #[cfg(unix)]
    pub fn delta_blame(
        &self,
        req: &srx_proto::DeltaBlameReq,
    ) -> Result<srx_proto::DeltaBlameResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DELTA_BLAME, req)
    }

    /// Adds or resolves an anchored review comment inside `srxd` (`CMD_DELTA_COMMENT`).
    #[cfg(unix)]
    pub fn delta_comment(
        &self,
        req: &srx_proto::DeltaCommentReq,
    ) -> Result<srx_proto::DeltaCommentDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DELTA_COMMENT, req)
    }

    /// Validates and generates a self-hosted thread link inside `srxd` (`CMD_DELTA_SHARE`).
    #[cfg(unix)]
    pub fn delta_share(
        &self,
        req: &srx_proto::DeltaShareReq,
    ) -> Result<srx_proto::DeltaShareResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DELTA_SHARE, req)
    }

    /// Calls an `ADR-0038` `FRONTIER_RANGE` (`0x0DB0..=0x0DBB`) daemon RPC with JSON payloads.
    #[cfg(unix)]
    pub fn frontier_call_json(
        &self,
        opcode: u16,
        req: &serde_json::Value,
    ) -> Result<serde_json::Value, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, opcode, req)
    }

    #[cfg(not(unix))]
    pub fn frontier_call_json(
        &self,
        _opcode: u16,
        _req: &serde_json::Value,
    ) -> Result<serde_json::Value, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Joins a live collaboration room inside `srxd` (`CMD_COLLAB_JOIN`, `0x00D0`).
    #[cfg(unix)]
    pub fn collab_join(
        &self,
        req: &srx_proto::CollabJoinReq,
    ) -> Result<srx_proto::CollabJoinResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_COLLAB_JOIN, req)
    }

    #[cfg(not(unix))]
    pub fn collab_join(
        &self,
        _req: &srx_proto::CollabJoinReq,
    ) -> Result<srx_proto::CollabJoinResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Leaves the active collaboration room inside `srxd` (`CMD_COLLAB_LEAVE`, `0x00D1`).
    #[cfg(unix)]
    pub fn collab_leave(
        &self,
        req: &srx_proto::CollabLeaveReq,
    ) -> Result<srx_proto::CollabLeaveResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_COLLAB_LEAVE, req)
    }

    #[cfg(not(unix))]
    pub fn collab_leave(
        &self,
        _req: &srx_proto::CollabLeaveReq,
    ) -> Result<srx_proto::CollabLeaveResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Updates the followed peer inside `srxd` (`CMD_COLLAB_FOLLOW`, `0x00D2`).
    #[cfg(unix)]
    pub fn collab_follow(
        &self,
        req: &srx_proto::CollabFollowReq,
    ) -> Result<srx_proto::CollabFollowResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_COLLAB_FOLLOW, req)
    }

    #[cfg(not(unix))]
    pub fn collab_follow(
        &self,
        _req: &srx_proto::CollabFollowReq,
    ) -> Result<srx_proto::CollabFollowResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Updates mute/deafen voice state inside `srxd` (`CMD_COLLAB_VOICE_STATE`, `0x00D3`).
    #[cfg(unix)]
    pub fn collab_voice_state(
        &self,
        req: &srx_proto::CollabVoiceStateReq,
    ) -> Result<srx_proto::CollabVoiceStateResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_COLLAB_VOICE_STATE, req)
    }

    #[cfg(not(unix))]
    pub fn collab_voice_state(
        &self,
        _req: &srx_proto::CollabVoiceStateReq,
    ) -> Result<srx_proto::CollabVoiceStateResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries bounded remote peer cursors from `srxd` (`CMD_COLLAB_PEER_CURSORS`, `0x00D4`).
    #[cfg(unix)]
    pub fn collab_peer_cursors(
        &self,
        req: &srx_proto::CollabPeerCursorsReq,
    ) -> Result<srx_proto::CollabPeerCursorsResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_COLLAB_PEER_CURSORS, req)
    }

    #[cfg(not(unix))]
    pub fn collab_peer_cursors(
        &self,
        _req: &srx_proto::CollabPeerCursorsReq,
    ) -> Result<srx_proto::CollabPeerCursorsResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries live `iroh` P2P endpoint invite info from `srxd` (`CMD_COLLAB_P2P_INFO`, `0x00F1`).
    #[cfg(unix)]
    pub fn collab_p2p_info(
        &self,
        req: &srx_proto::CollabP2pInfoReq,
    ) -> Result<srx_proto::CollabP2pInfoResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_COLLAB_P2P_INFO, req)
    }

    #[cfg(not(unix))]
    pub fn collab_p2p_info(
        &self,
        _req: &srx_proto::CollabP2pInfoReq,
    ) -> Result<srx_proto::CollabP2pInfoResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Registers a remote peer `iroh` endpoint JSON on `srxd` (`CMD_COLLAB_ADD_PEER`, `0x00F2`).
    #[cfg(unix)]
    pub fn collab_add_peer(
        &self,
        req: &srx_proto::CollabAddPeerReq,
    ) -> Result<srx_proto::CollabAddPeerResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_COLLAB_ADD_PEER, req)
    }

    #[cfg(not(unix))]
    pub fn collab_add_peer(
        &self,
        _req: &srx_proto::CollabAddPeerReq,
    ) -> Result<srx_proto::CollabAddPeerResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Starts a sandboxed DAP debug worker session via `srxd` (`CMD_DAP_START`, `0x0370`).
    #[cfg(unix)]
    pub fn dap_start(
        &self,
        req: &srx_proto::DapStartReq,
    ) -> Result<srx_proto::DapStartResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DAP_START, req)
    }

    #[cfg(not(unix))]
    pub fn dap_start(
        &self,
        _req: &srx_proto::DapStartReq,
    ) -> Result<srx_proto::DapStartResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Syncs source breakpoints to the active DAP debug worker (`CMD_DAP_SET_BREAKPOINTS`, `0x0371`).
    #[cfg(unix)]
    pub fn dap_set_breakpoints(
        &self,
        req: &srx_proto::DapSetBreakpointsReq,
    ) -> Result<srx_proto::DapSetBreakpointsResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DAP_SET_BREAKPOINTS, req)
    }

    #[cfg(not(unix))]
    pub fn dap_set_breakpoints(
        &self,
        _req: &srx_proto::DapSetBreakpointsReq,
    ) -> Result<srx_proto::DapSetBreakpointsResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Sends a stepping command to the active DAP debug worker (`CMD_DAP_STEP`, `0x0372`).
    #[cfg(unix)]
    pub fn dap_step(
        &self,
        req: &srx_proto::DapStepReq,
    ) -> Result<srx_proto::DapStepResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DAP_STEP, req)
    }

    #[cfg(not(unix))]
    pub fn dap_step(
        &self,
        _req: &srx_proto::DapStepReq,
    ) -> Result<srx_proto::DapStepResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries the active DAP stack trace (`CMD_DAP_STACK_TRACE`, `0x0373`).
    #[cfg(unix)]
    pub fn dap_stack_trace(
        &self,
        req: &srx_proto::DapStackTraceReq,
    ) -> Result<srx_proto::DapStackTraceResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DAP_STACK_TRACE, req)
    }

    #[cfg(not(unix))]
    pub fn dap_stack_trace(
        &self,
        _req: &srx_proto::DapStackTraceReq,
    ) -> Result<srx_proto::DapStackTraceResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries locals/variables for a stack frame (`CMD_DAP_VARIABLES`, `0x0374`).
    #[cfg(unix)]
    pub fn dap_variables(
        &self,
        req: &srx_proto::DapVariablesReq,
    ) -> Result<srx_proto::DapVariablesResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DAP_VARIABLES, req)
    }

    #[cfg(not(unix))]
    pub fn dap_variables(
        &self,
        _req: &srx_proto::DapVariablesReq,
    ) -> Result<srx_proto::DapVariablesResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Evaluates a policy-gated expression on the active DAP session (`CMD_DAP_EVALUATE`, `0x0375`).
    #[cfg(unix)]
    pub fn dap_evaluate(
        &self,
        req: &srx_proto::DapEvaluateReq,
    ) -> Result<srx_proto::DapEvaluateResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DAP_EVALUATE, req)
    }

    #[cfg(not(unix))]
    pub fn dap_evaluate(
        &self,
        _req: &srx_proto::DapEvaluateReq,
    ) -> Result<srx_proto::DapEvaluateResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Stops and tears down the active DAP debug worker (`CMD_DAP_STOP`, `0x0376`).
    #[cfg(unix)]
    pub fn dap_stop(
        &self,
        req: &srx_proto::DapStopReq,
    ) -> Result<srx_proto::DapStopResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_DAP_STOP, req)
    }

    #[cfg(not(unix))]
    pub fn dap_stop(
        &self,
        _req: &srx_proto::DapStopReq,
    ) -> Result<srx_proto::DapStopResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Starts a sandboxed LSP server via `srxd` -> `srx-index serve` (`CMD_LSP_START`, `0x0830`).
    #[cfg(unix)]
    pub fn lsp_start(
        &self,
        req: &srx_proto::LspStartReq,
    ) -> Result<srx_proto::LspStartResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_START, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_start(
        &self,
        _req: &srx_proto::LspStartReq,
    ) -> Result<srx_proto::LspStartResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Sends `textDocument/didOpen` to the active LSP server (`CMD_LSP_DID_OPEN`, `0x0831`).
    #[cfg(unix)]
    pub fn lsp_did_open(
        &self,
        req: &srx_proto::LspDidOpenReq,
    ) -> Result<srx_proto::LspAckResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_DID_OPEN, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_did_open(
        &self,
        _req: &srx_proto::LspDidOpenReq,
    ) -> Result<srx_proto::LspAckResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Sends full `textDocument/didChange` to the active LSP server (`CMD_LSP_DID_CHANGE`, `0x0832`).
    #[cfg(unix)]
    pub fn lsp_did_change(
        &self,
        req: &srx_proto::LspDidChangeReq,
    ) -> Result<srx_proto::LspAckResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_DID_CHANGE, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_did_change(
        &self,
        _req: &srx_proto::LspDidChangeReq,
    ) -> Result<srx_proto::LspAckResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/hover` (`CMD_LSP_HOVER`, `0x0833`).
    #[cfg(unix)]
    pub fn lsp_hover(
        &self,
        req: &srx_proto::LspHoverReq,
    ) -> Result<srx_proto::LspHoverResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_HOVER, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_hover(
        &self,
        _req: &srx_proto::LspHoverReq,
    ) -> Result<srx_proto::LspHoverResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/definition` (`CMD_LSP_DEFINITION`, `0x0834`).
    #[cfg(unix)]
    pub fn lsp_definition(
        &self,
        req: &srx_proto::LspDefinitionReq,
    ) -> Result<srx_proto::LspDefinitionResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_DEFINITION, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_definition(
        &self,
        _req: &srx_proto::LspDefinitionReq,
    ) -> Result<srx_proto::LspDefinitionResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/completion` (`CMD_LSP_COMPLETION`, `0x0835`).
    #[cfg(unix)]
    pub fn lsp_completion(
        &self,
        req: &srx_proto::LspCompletionReq,
    ) -> Result<srx_proto::LspCompletionResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_COMPLETION, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_completion(
        &self,
        _req: &srx_proto::LspCompletionReq,
    ) -> Result<srx_proto::LspCompletionResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Pulls diagnostics via `textDocument/diagnostic` (`CMD_LSP_DIAGNOSTICS`, `0x0836`).
    #[cfg(unix)]
    pub fn lsp_diagnostics(
        &self,
        req: &srx_proto::LspDiagnosticsReq,
    ) -> Result<srx_proto::LspDiagnosticsResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_DIAGNOSTICS, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_diagnostics(
        &self,
        _req: &srx_proto::LspDiagnosticsReq,
    ) -> Result<srx_proto::LspDiagnosticsResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/codeAction` (`CMD_LSP_CODE_ACTIONS`, `0x0837`).
    #[cfg(unix)]
    pub fn lsp_code_actions(
        &self,
        req: &srx_proto::LspCodeActionsReq,
    ) -> Result<srx_proto::LspCodeActionsResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_CODE_ACTIONS, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_code_actions(
        &self,
        _req: &srx_proto::LspCodeActionsReq,
    ) -> Result<srx_proto::LspCodeActionsResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/documentSymbol` (`CMD_LSP_DOC_SYMBOLS`, `0x0838`).
    #[cfg(unix)]
    pub fn lsp_doc_symbols(
        &self,
        req: &srx_proto::LspDocSymbolsReq,
    ) -> Result<srx_proto::LspDocSymbolsResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_DOC_SYMBOLS, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_doc_symbols(
        &self,
        _req: &srx_proto::LspDocSymbolsReq,
    ) -> Result<srx_proto::LspDocSymbolsResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/formatting` (`CMD_LSP_FORMAT`, `0x0839`).
    #[cfg(unix)]
    pub fn lsp_format(
        &self,
        req: &srx_proto::LspFormatReq,
    ) -> Result<srx_proto::LspFormatResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_FORMAT, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_format(
        &self,
        _req: &srx_proto::LspFormatReq,
    ) -> Result<srx_proto::LspFormatResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Stops a sandboxed LSP server (`CMD_LSP_STOP`, `0x083A`).
    #[cfg(unix)]
    pub fn lsp_stop(
        &self,
        req: &srx_proto::LspStopReq,
    ) -> Result<srx_proto::LspAckResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_STOP, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_stop(
        &self,
        _req: &srx_proto::LspStopReq,
    ) -> Result<srx_proto::LspAckResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/references` (`CMD_LSP_REFERENCES`, `0x083B`).
    #[cfg(unix)]
    pub fn lsp_references(
        &self,
        req: &srx_proto::LspReferencesReq,
    ) -> Result<srx_proto::LspReferencesResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_REFERENCES, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_references(
        &self,
        _req: &srx_proto::LspReferencesReq,
    ) -> Result<srx_proto::LspReferencesResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/rename` (`CMD_LSP_RENAME`, `0x083C`).
    #[cfg(unix)]
    pub fn lsp_rename(
        &self,
        req: &srx_proto::LspRenameReq,
    ) -> Result<srx_proto::LspRenameResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_RENAME, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_rename(
        &self,
        _req: &srx_proto::LspRenameReq,
    ) -> Result<srx_proto::LspRenameResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/signatureHelp` (`CMD_LSP_SIGNATURE_HELP`, `0x083D`).
    #[cfg(unix)]
    pub fn lsp_signature_help(
        &self,
        req: &srx_proto::LspSignatureHelpReq,
    ) -> Result<srx_proto::LspSignatureHelpResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_SIGNATURE_HELP, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_signature_help(
        &self,
        _req: &srx_proto::LspSignatureHelpReq,
    ) -> Result<srx_proto::LspSignatureHelpResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `textDocument/inlayHint` (`CMD_LSP_INLAY_HINTS`, `0x083E`).
    #[cfg(unix)]
    pub fn lsp_inlay_hints(
        &self,
        req: &srx_proto::LspInlayHintsReq,
    ) -> Result<srx_proto::LspInlayHintsResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_INLAY_HINTS, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_inlay_hints(
        &self,
        _req: &srx_proto::LspInlayHintsReq,
    ) -> Result<srx_proto::LspInlayHintsResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `workspace/symbol` (`CMD_LSP_WORKSPACE_SYMBOLS`, `0x083F`).
    #[cfg(unix)]
    pub fn lsp_workspace_symbols(
        &self,
        req: &srx_proto::LspWorkspaceSymbolsReq,
    ) -> Result<srx_proto::LspWorkspaceSymbolsResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_LSP_WORKSPACE_SYMBOLS, req)
    }

    #[cfg(not(unix))]
    pub fn lsp_workspace_symbols(
        &self,
        _req: &srx_proto::LspWorkspaceSymbolsReq,
    ) -> Result<srx_proto::LspWorkspaceSymbolsResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn auth_provider(
        &self,
        _req: &srx_proto::AuthProviderReq,
    ) -> Result<srx_proto::AuthProviderResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Interrupts a running durable chat turn (`CMD_CHAT_INTERRUPT`).
    #[cfg(unix)]
    pub fn interrupt_chat(&self, session_id: &str) -> Result<(), SurfaceError> {
        let mut client = self.connect()?;
        let _: serde_json::Value = call_json(
            &mut client,
            srx_proto::CMD_CHAT_INTERRUPT,
            &srx_proto::ChatSessionIdReq {
                session_id: session_id.to_owned(),
            },
        )?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn interrupt_chat(&self, _session_id: &str) -> Result<(), SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Exports a secret-sanitized chat session JSON snapshot (`CMD_CHAT_SESSION_EXPORT`).
    #[cfg(unix)]
    pub fn export_chat_session(
        &self,
        session_id: &str,
    ) -> Result<srx_proto::ChatSessionExportResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(
            &mut client,
            srx_proto::CMD_CHAT_SESSION_EXPORT,
            &srx_proto::ChatSessionIdReq {
                session_id: session_id.to_owned(),
            },
        )
    }

    #[cfg(not(unix))]
    pub fn export_chat_session(
        &self,
        _session_id: &str,
    ) -> Result<srx_proto::ChatSessionExportResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Archives/deletes a durable chat session (`CMD_CHAT_SESSION_DELETE`).
    #[cfg(unix)]
    pub fn delete_chat_session(&self, session_id: &str) -> Result<(), SurfaceError> {
        let mut client = self.connect()?;
        let _: serde_json::Value = call_json(
            &mut client,
            srx_proto::CMD_CHAT_SESSION_DELETE,
            &srx_proto::ChatSessionIdReq {
                session_id: session_id.to_owned(),
            },
        )?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn delete_chat_session(&self, _session_id: &str) -> Result<(), SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Moves a durable chat session to another repo (`CMD_CHAT_SESSION_MOVE`).
    #[cfg(unix)]
    pub fn move_chat_session(
        &self,
        req: &srx_proto::ChatSessionMoveReq,
    ) -> Result<bool, SurfaceError> {
        let mut client = self.connect()?;
        let resp: serde_json::Value =
            call_json(&mut client, srx_proto::CMD_CHAT_SESSION_MOVE, req)?;
        Ok(resp.get("moved").and_then(|v| v.as_bool()).unwrap_or(false))
    }

    #[cfg(not(unix))]
    pub fn move_chat_session(
        &self,
        _req: &srx_proto::ChatSessionMoveReq,
    ) -> Result<bool, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Imports a secret-sanitized chat session snapshot (`CMD_CHAT_SESSION_IMPORT`).
    #[cfg(unix)]
    pub fn import_chat_session(
        &self,
        snapshot: &srx_proto::ChatSessionExportResp,
    ) -> Result<srx_proto::ChatSessionRecord, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_CHAT_SESSION_IMPORT, snapshot)
    }

    #[cfg(not(unix))]
    pub fn import_chat_session(
        &self,
        _snapshot: &srx_proto::ChatSessionExportResp,
    ) -> Result<srx_proto::ChatSessionRecord, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Cancels a pending `session_inbox` entry (`CMD_CHAT_INBOX_CANCEL`).
    #[cfg(unix)]
    pub fn cancel_chat_inbox(
        &self,
        req: &srx_proto::ChatInboxCancelReq,
    ) -> Result<bool, SurfaceError> {
        let mut client = self.connect()?;
        let resp: serde_json::Value =
            call_json(&mut client, srx_proto::CMD_CHAT_INBOX_CANCEL, req)?;
        Ok(resp
            .get("cancelled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    #[cfg(not(unix))]
    pub fn cancel_chat_inbox(
        &self,
        _req: &srx_proto::ChatInboxCancelReq,
    ) -> Result<bool, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn list_chat_sessions(&self) -> Result<Vec<srx_proto::ChatSessionRecord>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn list_chat_sessions_with_archived(
        &self,
        _include_archived: bool,
    ) -> Result<Vec<srx_proto::ChatSessionRecord>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn update_chat_session(
        &self,
        _req: &srx_proto::ChatSessionUpdateReq,
    ) -> Result<srx_proto::ChatSessionRecord, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn get_settings(&self) -> Result<srx_proto::AntigravitySettingsDto, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn update_settings(
        &self,
        _req: &srx_proto::AntigravitySettingsUpdateReq,
    ) -> Result<srx_proto::AntigravitySettingsDto, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn send_chat_prompt(
        &self,
        _req: &srx_proto::ChatPromptReq,
    ) -> Result<srx_proto::ChatPromptResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn sync_pins(
        &self,
        _req: &srx_proto::PinSyncReq,
    ) -> Result<srx_proto::PinSyncResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn add_diff_comment(
        &self,
        _req: &srx_proto::DiffCommentAddReq,
    ) -> Result<srx_proto::DiffCommentRecord, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn list_diff_comments(
        &self,
        _file_path: Option<String>,
    ) -> Result<Vec<srx_proto::DiffCommentRecord>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn voice_session(
        &self,
        _req: &srx_proto::VoiceSessionReq,
    ) -> Result<srx_proto::VoiceSessionResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(not(unix))]
    pub fn list_machines(&self) -> Result<Vec<srx_proto::MachineRecord>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Creates a mobile pairing QR ticket (`CMD_PAIR_CREATE`).
    #[cfg(unix)]
    pub fn create_pair_ticket(
        &self,
        surface: &str,
        ttl_secs: u32,
    ) -> Result<srx_proto::PairedDeviceRecord, SurfaceError> {
        let mut client = self.connect()?;
        call_json(
            &mut client,
            CMD_PAIR_CREATE,
            &srx_proto::PairCreateReq {
                surface: surface.to_owned(),
                ttl_secs: Some(ttl_secs),
            },
        )
    }

    #[cfg(not(unix))]
    pub fn create_pair_ticket(
        &self,
        _surface: &str,
        _ttl_secs: u32,
    ) -> Result<srx_proto::PairedDeviceRecord, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `CMD_ID_STATUS` (`0x0D71`) plus optional `v0.4.0` federation and profile summaries.
    #[cfg(unix)]
    pub fn query_identity_status(&self) -> Result<srx_kit::IdentityStatusView, SurfaceError> {
        let mut client = self.connect()?;
        let status: srx_proto::IdStatusResp = call_empty(&mut client, CMD_ID_STATUS)?;
        let base = srx_kit::IdentityStatusView::from_status_resp(&status, Some(status.egress_tier));
        if !status.active {
            return Ok(base);
        }
        let fed: Option<srx_proto::IdFederationListResp> =
            call_empty(&mut client, CMD_ID_FEDERATION_LIST).ok();
        let prof: Option<srx_proto::IdProfileListResp> =
            call_empty(&mut client, CMD_ID_PROFILE_LIST).ok();
        Ok(base.with_v040_details(fed.as_ref(), prof.as_ref()))
    }

    #[cfg(not(unix))]
    pub fn query_identity_status(&self) -> Result<srx_kit::IdentityStatusView, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `CMD_ID_DEVICE_LIST` (`0x0D73`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_identity_devices(&self) -> Result<srx_proto::IdDeviceListResp, SurfaceError> {
        let mut client = self.connect()?;
        let mut resp: srx_proto::IdDeviceListResp = call_empty(&mut client, CMD_ID_DEVICE_LIST)?;
        scrub_device_list_resp(&mut resp);
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn list_identity_devices(&self) -> Result<srx_proto::IdDeviceListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `CMD_ID_FEDERATION_LIST` (`0x0D7D`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_identity_federation(
        &self,
    ) -> Result<srx_proto::IdFederationListResp, SurfaceError> {
        let mut client = self.connect()?;
        let mut resp: srx_proto::IdFederationListResp =
            call_empty(&mut client, CMD_ID_FEDERATION_LIST)?;
        scrub_federation_list_resp(&mut resp);
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn list_identity_federation(
        &self,
    ) -> Result<srx_proto::IdFederationListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `CMD_ID_PROFILE_LIST` (`0x0D7F`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_identity_profiles(&self) -> Result<srx_proto::IdProfileListResp, SurfaceError> {
        let mut client = self.connect()?;
        let mut resp: srx_proto::IdProfileListResp = call_empty(&mut client, CMD_ID_PROFILE_LIST)?;
        scrub_profile_list_resp(&mut resp);
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn list_identity_profiles(&self) -> Result<srx_proto::IdProfileListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Dispatches `CMD_ID_DEVICE_ADD` (`0x0D74`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn add_identity_device(
        &self,
        req: &srx_proto::IdDeviceAddReq,
    ) -> Result<srx_proto::IdDeviceAddResp, SurfaceError> {
        let mut client = self.connect()?;
        let mut resp: srx_proto::IdDeviceAddResp = call_json(&mut client, CMD_ID_DEVICE_ADD, req)?;
        scrub_device_add_resp(&mut resp);
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn add_identity_device(
        &self,
        _req: &srx_proto::IdDeviceAddReq,
    ) -> Result<srx_proto::IdDeviceAddResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Dispatches `CMD_ID_DEVICE_REVOKE` (`0x0D75`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn revoke_identity_device(
        &self,
        req: &srx_proto::IdDeviceRevokeReq,
    ) -> Result<srx_proto::IdDeviceRevokeResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, CMD_ID_DEVICE_REVOKE, req)
    }

    #[cfg(not(unix))]
    pub fn revoke_identity_device(
        &self,
        _req: &srx_proto::IdDeviceRevokeReq,
    ) -> Result<srx_proto::IdDeviceRevokeResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Dispatches `CMD_ID_LINK_TV` (`0x0D76`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn link_identity_tv(
        &self,
        req: &srx_proto::IdLinkTvReq,
    ) -> Result<srx_proto::IdLinkTvResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, CMD_ID_LINK_TV, req)
    }

    #[cfg(not(unix))]
    pub fn link_identity_tv(
        &self,
        _req: &srx_proto::IdLinkTvReq,
    ) -> Result<srx_proto::IdLinkTvResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Dispatches `CMD_ID_FEDERATION_BIND` (`0x0D7C`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn bind_identity_federation(
        &self,
        req: &srx_proto::IdFederationBindReq,
    ) -> Result<srx_proto::IdFederationBindResp, SurfaceError> {
        let mut client = self.connect()?;
        let mut resp: srx_proto::IdFederationBindResp =
            call_json(&mut client, CMD_ID_FEDERATION_BIND, req)?;
        scrub_federation_bind_resp(&mut resp);
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn bind_identity_federation(
        &self,
        _req: &srx_proto::IdFederationBindReq,
    ) -> Result<srx_proto::IdFederationBindResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Dispatches `CMD_HOST_DISCOVERY_STATUS` (`0x0381`) when supported by `srxd`.
    #[cfg(unix)]
    pub fn host_discovery_status(
        &self,
        force_refresh: bool,
    ) -> Result<Option<srx_proto::HostDiscoveryStatusResp>, SurfaceError> {
        let mut client = self.connect()?;
        if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
            return Ok(None);
        }
        let resp: srx_proto::HostDiscoveryStatusResp = call_json(
            &mut client,
            srx_proto::CMD_HOST_DISCOVERY_STATUS,
            &srx_proto::HostDiscoveryStatusReq {
                force_refresh,
                wait_budget_ms: None,
                surface_kind: Some("desktop_gui".to_owned()),
            },
        )?;
        Ok(Some(resp))
    }

    #[cfg(not(unix))]
    pub fn host_discovery_status(
        &self,
        _force_refresh: bool,
    ) -> Result<Option<srx_proto::HostDiscoveryStatusResp>, SurfaceError> {
        Ok(None)
    }

    /// Dispatches `CMD_CONFIG_EXPLAIN` (`0x0382`) when supported by `srxd`.
    #[cfg(unix)]
    pub fn config_explain(
        &self,
        keys: Vec<String>,
    ) -> Result<Option<srx_proto::ConfigExplainResp>, SurfaceError> {
        let mut client = self.connect()?;
        if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
            return Ok(None);
        }
        let resp: srx_proto::ConfigExplainResp = call_json(
            &mut client,
            srx_proto::CMD_CONFIG_EXPLAIN,
            &srx_proto::ConfigExplainReq { keys },
        )?;
        Ok(Some(resp))
    }

    #[cfg(not(unix))]
    pub fn config_explain(
        &self,
        _keys: Vec<String>,
    ) -> Result<Option<srx_proto::ConfigExplainResp>, SurfaceError> {
        Ok(None)
    }

    /// Dispatches `CMD_HOST_USAGE_ROLLUP` (`0x0383`) when supported by `srxd`.
    #[cfg(unix)]
    pub fn host_usage_rollup(
        &self,
        force_rescan: bool,
    ) -> Result<Option<srx_proto::HostUsageRollupResp>, SurfaceError> {
        let mut client = self.connect()?;
        if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1) {
            return Ok(None);
        }
        let resp: srx_proto::HostUsageRollupResp = call_json(
            &mut client,
            srx_proto::CMD_HOST_USAGE_ROLLUP,
            &srx_proto::HostUsageRollupReq {
                force_rescan,
                surface_kind: Some("desktop_gui".to_owned()),
            },
        )?;
        Ok(Some(resp))
    }

    #[cfg(not(unix))]
    pub fn host_usage_rollup(
        &self,
        _force_rescan: bool,
    ) -> Result<Option<srx_proto::HostUsageRollupResp>, SurfaceError> {
        Ok(None)
    }

    /// Dispatches `CMD_ID_FEDERATION_REVOKE` (`0x0D7E`) against `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn revoke_identity_federation(
        &self,
        req: &srx_proto::IdFederationRevokeReq,
    ) -> Result<srx_proto::IdFederationRevokeResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, CMD_ID_FEDERATION_REVOKE, req)
    }

    #[cfg(not(unix))]
    pub fn revoke_identity_federation(
        &self,
        _req: &srx_proto::IdFederationRevokeReq,
    ) -> Result<srx_proto::IdFederationRevokeResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_plugin_list(&self) -> Result<srx_proto::RoamPluginListResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(
            &mut client,
            srx_proto::CMD_ROAM_PLUGIN_LIST,
            &serde_json::json!({}),
        )
    }

    #[cfg(not(unix))]
    pub fn roam_plugin_list(&self) -> Result<srx_proto::RoamPluginListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_plugin_toggle(
        &self,
        req: &srx_proto::RoamPluginToggleReq,
    ) -> Result<srx_proto::RoamPluginToggleResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_PLUGIN_TOGGLE, req)
    }

    #[cfg(not(unix))]
    pub fn roam_plugin_toggle(
        &self,
        _req: &srx_proto::RoamPluginToggleReq,
    ) -> Result<srx_proto::RoamPluginToggleResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_plugin_apply(&self) -> Result<srx_proto::RoamPluginApplyResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(
            &mut client,
            srx_proto::CMD_ROAM_PLUGIN_APPLY,
            &serde_json::json!({}),
        )
    }

    #[cfg(not(unix))]
    pub fn roam_plugin_apply(&self) -> Result<srx_proto::RoamPluginApplyResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_place_list(
        &self,
        req: &srx_proto::RoamPlaceListReq,
    ) -> Result<srx_proto::RoamPlaceListResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_PLACE_LIST, req)
    }

    #[cfg(not(unix))]
    pub fn roam_place_list(
        &self,
        _req: &srx_proto::RoamPlaceListReq,
    ) -> Result<srx_proto::RoamPlaceListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_inbox_list(&self) -> Result<Vec<srx_proto::RoamInboxItemDto>, SurfaceError> {
        let mut client = self.connect()?;
        call_json(
            &mut client,
            srx_proto::CMD_ROAM_INBOX_LIST,
            &serde_json::json!({}),
        )
    }

    #[cfg(not(unix))]
    pub fn roam_inbox_list(&self) -> Result<Vec<srx_proto::RoamInboxItemDto>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_inbox_respond(
        &self,
        req: &srx_proto::RoamInboxRespondReq,
    ) -> Result<srx_proto::RoamInboxItemDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_INBOX_RESPOND, req)
    }

    #[cfg(not(unix))]
    pub fn roam_inbox_respond(
        &self,
        _req: &srx_proto::RoamInboxRespondReq,
    ) -> Result<srx_proto::RoamInboxItemDto, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_invite_list(&self) -> Result<srx_proto::RoamInviteListResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(
            &mut client,
            srx_proto::CMD_ROAM_INVITE_LIST,
            &serde_json::json!({}),
        )
    }

    #[cfg(not(unix))]
    pub fn roam_invite_list(&self) -> Result<srx_proto::RoamInviteListResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_invite_create(
        &self,
        req: &srx_proto::RoamInviteCreateReq,
    ) -> Result<srx_proto::RoamInviteDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_INVITE_CREATE, req)
    }

    #[cfg(not(unix))]
    pub fn roam_invite_create(
        &self,
        _req: &srx_proto::RoamInviteCreateReq,
    ) -> Result<srx_proto::RoamInviteDto, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_place_upsert(
        &self,
        req: &srx_proto::RoamPlaceDto,
    ) -> Result<srx_proto::RoamPlaceDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_PLACE_UPSERT, req)
    }

    #[cfg(not(unix))]
    pub fn roam_place_upsert(
        &self,
        _req: &srx_proto::RoamPlaceDto,
    ) -> Result<srx_proto::RoamPlaceDto, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_onboarding_sync(
        &self,
        req: &srx_proto::RoamOnboardingDto,
    ) -> Result<srx_proto::RoamOnboardingDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_ONBOARDING_SYNC, req)
    }

    #[cfg(not(unix))]
    pub fn roam_onboarding_sync(
        &self,
        _req: &srx_proto::RoamOnboardingDto,
    ) -> Result<srx_proto::RoamOnboardingDto, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_steps_info(
        &self,
        req: &srx_proto::RoamStepsInfoReq,
    ) -> Result<srx_proto::RoamStepsInfoResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_STEPS_INFO, req)
    }

    #[cfg(not(unix))]
    pub fn roam_steps_info(
        &self,
        _req: &srx_proto::RoamStepsInfoReq,
    ) -> Result<srx_proto::RoamStepsInfoResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_invite_revoke(
        &self,
        req: &srx_proto::RoamInviteRevokeReq,
    ) -> Result<serde_json::Value, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_INVITE_REVOKE, req)
    }

    #[cfg(not(unix))]
    pub fn roam_invite_revoke(
        &self,
        _req: &srx_proto::RoamInviteRevokeReq,
    ) -> Result<serde_json::Value, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_place_archive(
        &self,
        req: &srx_proto::RoamPlaceArchiveReq,
    ) -> Result<srx_proto::RoamPlaceArchiveResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_PLACE_ARCHIVE, req)
    }

    #[cfg(not(unix))]
    pub fn roam_place_archive(
        &self,
        _req: &srx_proto::RoamPlaceArchiveReq,
    ) -> Result<srx_proto::RoamPlaceArchiveResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_canvas_op(
        &self,
        req: &srx_proto::RoamCanvasOpReq,
    ) -> Result<Vec<srx_proto::RoamCanvasOpDto>, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_CANVAS_OP, req)
    }

    #[cfg(not(unix))]
    pub fn roam_canvas_op(
        &self,
        _req: &srx_proto::RoamCanvasOpReq,
    ) -> Result<Vec<srx_proto::RoamCanvasOpDto>, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_handoff_reset(
        &self,
        req: &srx_proto::RoamHandoffResetReq,
    ) -> Result<srx_proto::RoamHandoffResetResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_HANDOFF_RESET, req)
    }

    #[cfg(not(unix))]
    pub fn roam_handoff_reset(
        &self,
        _req: &srx_proto::RoamHandoffResetReq,
    ) -> Result<srx_proto::RoamHandoffResetResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_presence_sync(
        &self,
        req: &srx_proto::RoamPresenceSyncReq,
    ) -> Result<srx_proto::RoamPresenceSyncResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_PRESENCE_SYNC, req)
    }

    #[cfg(not(unix))]
    pub fn roam_presence_sync(
        &self,
        _req: &srx_proto::RoamPresenceSyncReq,
    ) -> Result<srx_proto::RoamPresenceSyncResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_docs_read(
        &self,
        req: &srx_proto::RoamDocsReq,
    ) -> Result<srx_proto::RoamDocsResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_DOCS_READ, req)
    }

    #[cfg(not(unix))]
    pub fn roam_docs_read(
        &self,
        _req: &srx_proto::RoamDocsReq,
    ) -> Result<srx_proto::RoamDocsResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_thing_upsert(
        &self,
        req: &srx_proto::RoamThingDto,
    ) -> Result<srx_proto::RoamThingDto, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_THING_UPSERT, req)
    }

    #[cfg(not(unix))]
    pub fn roam_thing_upsert(
        &self,
        _req: &srx_proto::RoamThingDto,
    ) -> Result<srx_proto::RoamThingDto, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_role_set(
        &self,
        req: &srx_proto::RoamRoleSetReq,
    ) -> Result<srx_proto::RoamRoleSetResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_ROLE_SET, req)
    }

    #[cfg(not(unix))]
    pub fn roam_role_set(
        &self,
        _req: &srx_proto::RoamRoleSetReq,
    ) -> Result<srx_proto::RoamRoleSetResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_place_move(
        &self,
        req: &srx_proto::RoamPlaceMoveReq,
    ) -> Result<srx_proto::RoamPlaceMoveResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_PLACE_MOVE, req)
    }

    #[cfg(not(unix))]
    pub fn roam_place_move(
        &self,
        _req: &srx_proto::RoamPlaceMoveReq,
    ) -> Result<srx_proto::RoamPlaceMoveResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_search_messages(
        &self,
        req: &srx_proto::RoamSearchMessagesReq,
    ) -> Result<srx_proto::RoamSearchMessagesResp, SurfaceError> {
        let mut client = self.connect()?;
        call_json(&mut client, srx_proto::CMD_ROAM_SEARCH_MESSAGES, req)
    }

    #[cfg(not(unix))]
    pub fn roam_search_messages(
        &self,
        _req: &srx_proto::RoamSearchMessagesReq,
    ) -> Result<srx_proto::RoamSearchMessagesResp, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    pub fn roam_read_mark(&self, req: &srx_proto::RoamReadMarkReq) -> Result<(), SurfaceError> {
        let mut client = self.connect()?;
        let _resp: serde_json::Value = call_json(&mut client, srx_proto::CMD_ROAM_READ_MARK, req)?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn roam_read_mark(&self, _req: &srx_proto::RoamReadMarkReq) -> Result<(), SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Queries `CMD_PROXIMITY_STATUS` (`0x0A0B`), returning the `AirgapLocal` override when air-gapped.
    #[cfg(unix)]
    pub fn query_proximity_status(
        &self,
        egress: srx_proto::EgressTier,
    ) -> Result<srx_kit::ProximitySurfaceView, SurfaceError> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Ok(srx_kit::ProximitySurfaceView::for_airgap_override());
        }
        let mut client = self.connect()?;
        let wire: ProximityStatusWire = call_empty(&mut client, rpc_kind::CMD_PROXIMITY_STATUS)?;
        Ok(proximity_wire_to_view(&wire, Some(egress)))
    }

    #[cfg(not(unix))]
    pub fn query_proximity_status(
        &self,
        egress: srx_proto::EgressTier,
    ) -> Result<srx_kit::ProximitySurfaceView, SurfaceError> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Ok(srx_kit::ProximitySurfaceView::for_airgap_override());
        }
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Enables a foreground BLE 5 proximity session (`CMD_PROXIMITY_ENABLE`), failing closed under `AirgapLocal`.
    #[cfg(unix)]
    pub fn enable_proximity(
        &self,
        egress: srx_proto::EgressTier,
        ttl_secs: Option<u64>,
    ) -> Result<srx_kit::ProximitySurfaceView, SurfaceError> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err(SurfaceError::Platform(
                "BLE proximity is blocked under AirgapLocal".to_owned(),
            ));
        }
        if matches!(ttl_secs, Some(0) | Some(86_401..)) {
            return Err(SurfaceError::Platform(
                "Proximity TTL must be within 1..=86400 seconds".to_owned(),
            ));
        }
        #[derive(Serialize)]
        struct EnableBody {
            ttl_secs: Option<u64>,
        }
        let mut client = self.connect()?;
        let wire: ProximityStatusWire = call_json(
            &mut client,
            rpc_kind::CMD_PROXIMITY_ENABLE,
            &EnableBody { ttl_secs },
        )?;
        Ok(proximity_wire_to_view(&wire, Some(egress)))
    }

    #[cfg(not(unix))]
    pub fn enable_proximity(
        &self,
        egress: srx_proto::EgressTier,
        ttl_secs: Option<u64>,
    ) -> Result<srx_kit::ProximitySurfaceView, SurfaceError> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err(SurfaceError::Platform(
                "BLE proximity is blocked under AirgapLocal".to_owned(),
            ));
        }
        if matches!(ttl_secs, Some(0) | Some(86_401..)) {
            return Err(SurfaceError::Platform(
                "Proximity TTL must be within 1..=86400 seconds".to_owned(),
            ));
        }
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Disables the active foreground BLE 5 proximity session (`CMD_PROXIMITY_DISABLE`).
    #[cfg(unix)]
    pub fn disable_proximity(
        &self,
        reason: Option<&str>,
    ) -> Result<srx_kit::ProximitySurfaceView, SurfaceError> {
        #[derive(Serialize)]
        struct DisableBody<'a> {
            reason: Option<&'a str>,
        }
        let mut client = self.connect()?;
        call_ack(
            &mut client,
            rpc_kind::CMD_PROXIMITY_DISABLE,
            &DisableBody { reason },
        )?;
        Ok(srx_kit::ProximitySurfaceView::disabled())
    }

    #[cfg(not(unix))]
    pub fn disable_proximity(
        &self,
        _reason: Option<&str>,
    ) -> Result<srx_kit::ProximitySurfaceView, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Pairs one foreground manual BLE 5 proximity peer (`CMD_PROXIMITY_PAIR`), failing closed under `AirgapLocal`.
    #[cfg(unix)]
    pub fn pair_proximity(
        &self,
        egress: srx_proto::EgressTier,
        peer_short_fingerprint: &str,
        foreground_manual: bool,
    ) -> Result<ProximityPairView, SurfaceError> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err(SurfaceError::Platform(
                "BLE proximity pairing is blocked under AirgapLocal".to_owned(),
            ));
        }
        if !foreground_manual {
            return Err(SurfaceError::Platform(
                "Proximity pairing requires foreground_manual=true".to_owned(),
            ));
        }
        validate_proximity_fingerprint(peer_short_fingerprint)?;
        #[derive(Serialize)]
        struct PairBody<'a> {
            peer_short_fingerprint: &'a str,
            foreground_manual: bool,
        }
        let mut client = self.connect()?;
        call_json(
            &mut client,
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
    ) -> Result<ProximityPairView, SurfaceError> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err(SurfaceError::Platform(
                "BLE proximity pairing is blocked under AirgapLocal".to_owned(),
            ));
        }
        if !foreground_manual {
            return Err(SurfaceError::Platform(
                "Proximity pairing requires foreground_manual=true".to_owned(),
            ));
        }
        validate_proximity_fingerprint(peer_short_fingerprint)?;
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    /// Enqueues a bounded proximity payload (`CMD_PROXIMITY_ENQUEUE`), failing closed under `AirgapLocal`.
    #[cfg(unix)]
    pub fn enqueue_proximity(
        &self,
        egress: srx_proto::EgressTier,
        byte_len: u64,
        confirm_large: bool,
        change_id: Option<&str>,
    ) -> Result<srx_kit::ProximitySurfaceView, SurfaceError> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err(SurfaceError::Platform(
                "BLE proximity enqueue is blocked under AirgapLocal".to_owned(),
            ));
        }
        if byte_len == 0 {
            return Err(SurfaceError::Platform(
                "Proximity payload byte_len must be > 0".to_owned(),
            ));
        }
        if let Some(id) = change_id {
            validate_proximity_change_id(id)?;
        }
        #[derive(Serialize)]
        struct EnqueueBody<'a> {
            byte_len: u64,
            confirm_large: bool,
            change_id: Option<&'a str>,
        }
        let mut client = self.connect()?;
        let wire: ProximityStatusWire = call_json(
            &mut client,
            rpc_kind::CMD_PROXIMITY_ENQUEUE,
            &EnqueueBody {
                byte_len,
                confirm_large,
                change_id,
            },
        )?;
        Ok(proximity_wire_to_view(&wire, Some(egress)))
    }

    #[cfg(not(unix))]
    pub fn enqueue_proximity(
        &self,
        egress: srx_proto::EgressTier,
        byte_len: u64,
        _confirm_large: bool,
        change_id: Option<&str>,
    ) -> Result<srx_kit::ProximitySurfaceView, SurfaceError> {
        if egress == srx_proto::EgressTier::AirgapLocal {
            return Err(SurfaceError::Platform(
                "BLE proximity enqueue is blocked under AirgapLocal".to_owned(),
            ));
        }
        if byte_len == 0 {
            return Err(SurfaceError::Platform(
                "Proximity payload byte_len must be > 0".to_owned(),
            ));
        }
        if let Some(id) = change_id {
            validate_proximity_change_id(id)?;
        }
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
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

#[cfg(test)]
mod ipc_worker_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn adr0034_daemon_sanitize_market_text_strips_fillers_and_tag_chars() {
        assert_eq!(
            sanitize_market_text("ok\u{034F}\u{180E}\u{3164}\u{FFA0}\u{FFF9}\u{202E}\u{E0061}txt"),
            "oktxt"
        );
    }

    #[test]
    fn daemon_worker_fails_closed_offline_and_pressure_subscriber_drops_cleanly() {
        let missing = std::env::temp_dir().join(format!(
            "srx-ui-offline-ipc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let client = DesktopDaemonClient::new(missing);
        let worker = client.spawn_worker();
        assert!(worker.submit(7, DesktopLiveAction::Refresh).is_ok());

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let got = loop {
            if let Some(msg) = worker.try_recv() {
                break Some(msg);
            }
            if std::time::Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        let Some((id, res)) = got else {
            panic!("daemon worker did not return offline failure");
        };
        assert_eq!(id, 7);
        assert!(res.is_err());
        drop(worker);

        let sub = client.spawn_ui_pressure_subscriber();
        assert!(sub.try_recv().is_none());
        drop(sub);
    }

    #[test]
    fn daemon_worker_priority_lanes_coalescing_and_nonblocking_drop() {
        let mut q = WorkerIngressQueue::new();
        assert!(
            q.push(WorkerRequestMeta::simple(1), DesktopLiveAction::Refresh,)
                .is_ok()
        );
        assert!(
            q.push(WorkerRequestMeta::simple(2), DesktopLiveAction::Refresh,)
                .is_ok()
        );
        assert!(
            q.push(
                WorkerRequestMeta::simple(3),
                DesktopLiveAction::ResizeSession(SessionResizeReq {
                    session_id: "s1".to_owned(),
                    cols: 80,
                    rows: 24,
                }),
            )
            .is_ok()
        );
        assert!(
            q.push(
                WorkerRequestMeta::simple(4),
                DesktopLiveAction::ResizeSession(SessionResizeReq {
                    session_id: "s1".to_owned(),
                    cols: 120,
                    rows: 40,
                }),
            )
            .is_ok()
        );
        assert!(
            q.push(
                WorkerRequestMeta::simple(5),
                DesktopLiveAction::WriteSession(SessionWriteReq {
                    session_id: "s1".to_owned(),
                    data_utf8: "ls\n".to_owned(),
                }),
            )
            .is_ok()
        );
        let metrics = q.snapshot_metrics();
        assert_eq!(metrics.lane0_depth, 1);
        assert_eq!(metrics.lane1_depth, 1);
        assert_eq!(metrics.lane2_depth, 1);
        assert_eq!(metrics.dropped_coalesced_total, 2);

        // Strict Lane 0 -> Lane 1 -> Lane 2 drain order.
        let first = q.pop_next();
        let second = q.pop_next();
        let third = q.pop_next();
        assert_eq!(first.map(|(m, _)| m.req_id), Some(5));
        assert_eq!(second.map(|(m, _)| m.req_id), Some(4));
        assert_eq!(third.map(|(m, _)| m.req_id), Some(2));
        assert!(q.pop_next().is_none());

        // Non-droppable Lane 0 rejects cleanly when full.
        for i in 0..MAX_IPC_LANE0_DEPTH {
            assert!(
                q.push(
                    WorkerRequestMeta::simple(100 + i as u64),
                    DesktopLiveAction::WriteSession(SessionWriteReq {
                        session_id: "s1".to_owned(),
                        data_utf8: "x".to_owned(),
                    }),
                )
                .is_ok()
            );
        }
        assert!(
            q.push(
                WorkerRequestMeta::simple(999),
                DesktopLiveAction::WriteSession(SessionWriteReq {
                    session_id: "s1".to_owned(),
                    data_utf8: "overflow".to_owned(),
                }),
            )
            .is_err()
        );
    }

    #[test]
    fn daemon_worker_wakeup_callback_and_meta_envelope() {
        let missing = std::env::temp_dir().join(format!(
            "srx-ui-wakeup-ipc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let wakes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let wakes_cb = std::sync::Arc::clone(&wakes);
        let worker = DesktopDaemonClient::new(missing).spawn_worker_with_wakeup(Some(
            std::sync::Arc::new(move || {
                wakes_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }),
        ));
        let meta = WorkerRequestMeta {
            req_id: 42,
            worktree_id: Some("wt-a".to_owned()),
            session_id: Some("sess-1".to_owned()),
            view_epoch: Some(9),
            stream_seq: 3,
            is_global_control: false,
        };
        assert!(
            worker
                .submit_with_meta(meta.clone(), DesktopLiveAction::Refresh)
                .is_ok()
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let got = loop {
            if let Some(env) = worker.try_recv_envelope() {
                break Some(env);
            }
            if std::time::Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        let Some(env) = got else {
            panic!("daemon worker did not return envelope");
        };
        assert_eq!(env.meta, meta);
        assert!(env.result.is_err());
        assert!(wakes.load(std::sync::atomic::Ordering::Relaxed) >= 1);
    }

    #[test]
    fn daemon_client_idempotency_and_main_thread_counter() {
        assert!(DesktopLiveAction::Refresh.is_idempotent());
        assert!(
            DesktopLiveAction::ResizeSession(SessionResizeReq {
                session_id: "s".to_owned(),
                cols: 80,
                rows: 24,
            })
            .is_idempotent()
        );
        assert!(
            !DesktopLiveAction::WriteSession(SessionWriteReq {
                session_id: "s".to_owned(),
                data_utf8: "rm".to_owned(),
            })
            .is_idempotent()
        );
        assert_eq!(
            DesktopLiveAction::Refresh.ipc_lane(),
            IpcLane::BackgroundSheddable
        );
        assert_eq!(
            DesktopLiveAction::ResizeSession(SessionResizeReq {
                session_id: "s".to_owned(),
                cols: 80,
                rows: 24,
            })
            .ipc_lane(),
            IpcLane::InteractiveCoalesced
        );
        assert_eq!(
            DesktopLiveAction::WriteSession(SessionWriteReq {
                session_id: "s".to_owned(),
                data_utf8: "x".to_owned(),
            })
            .ipc_lane(),
            IpcLane::SafetyInput
        );

        #[cfg(unix)]
        {
            register_ui_main_thread();
            reset_main_thread_ipc_calls_for_test();
            set_strict_main_thread_ipc_guard(false);
            record_ipc_call_on_current_thread("test_op");
            assert_eq!(main_thread_ipc_calls_total(), 1);
            reset_main_thread_ipc_calls_for_test();
        }
    }

    #[test]
    fn approval_dwell_and_binding_formatter_enforce_non_reversible_safety_gate() {
        let non_rev = PendingApprovalRecord {
            id: "ap-nr".to_owned(),
            session_id: Some("s-1".to_owned()),
            title: "Force push".to_owned(),
            scope: "git:force_push".to_owned(),
            status: "pending".to_owned(),
            created_ns: 1,
            decided_ns: None,
            thread_id: Some("thr-42".to_owned()),
            action_digest: Some("0123456789abcdef".to_owned()),
            action_risk: Some("Non-Reversible".to_owned()),
            payload_blake3: None,
            assurance_ext: None,
        };
        assert!(is_non_reversible_approval(&non_rev));
        assert!(check_approval_dwell(&non_rev, true, 0).is_err());
        assert!(check_approval_dwell(&non_rev, true, NON_REVERSIBLE_DWELL_MS - 1).is_err());
        assert!(check_approval_dwell(&non_rev, true, NON_REVERSIBLE_DWELL_MS).is_ok());
        assert!(check_approval_dwell(&non_rev, false, 0).is_ok());
        let line = format_approval_binding(&non_rev);
        assert!(line.contains("id=ap-nr"));
        assert!(line.contains("thread=thr-42"));
        assert!(line.contains("digest=0123456789abcdef"));
        assert!(line.contains("risk=Non-Reversible"));

        let rev = PendingApprovalRecord {
            action_risk: Some("Reversible".to_owned()),
            thread_id: None,
            action_digest: None,
            ..non_rev
        };
        assert!(!is_non_reversible_approval(&rev));
        assert!(check_approval_dwell(&rev, true, 0).is_ok());
        let fallback_line = format_approval_binding(&rev);
        assert!(fallback_line.contains("thread=s-1"));
        assert!(fallback_line.contains("digest=none"));
    }

    #[cfg(unix)]
    #[test]
    fn desktop_client_caches_pool_status_by_quota_revision_and_receives_quota_updated_push() {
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
        let dir = std::env::temp_dir().join(format!("uiq-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let sock = dir.join("client.sock");
        let uds = std::os::unix::net::UnixListener::bind(&sock)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        uds.set_nonblocking(true)
            .unwrap_or_else(|e| panic!("nonblock: {e}"));

        let rev = Arc::new(AtomicU64::new(3));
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
                                daemon_nonce: [2u8; 32],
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
                                    CMD_PING => serde_json::json!({"egress_tier":"lan"})
                                        .to_string()
                                        .into_bytes(),
                                    CMD_WORKTREE_LIST | CMD_RUN_LIST | CMD_SESSION_LIST
                                    | CMD_APPROVAL_LIST | CMD_PAIR_LIST | CMD_THREAD_LIST => {
                                        b"[]".to_vec()
                                    }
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
                                    CMD_USAGE_SUMMARY => serde_json::json!({
                                        "active_model": "gpt-5",
                                        "prompt_tokens": 1200,
                                        "completion_tokens": 300,
                                        "total_usd_micros": 125_000,
                                        "task_usd_cap_micros": 500_000,
                                        "campaign_usd_cap_micros": 2_000_000,
                                        "active_sessions": 1,
                                        "active_schedules": 0,
                                        "circuit_breaker_state": "closed"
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
                                        seq: 7,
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

        let client = DesktopDaemonClient::new(dir.clone());
        let s1 = client.refresh().unwrap_or_else(|e| panic!("refresh1: {e}"));
        assert_eq!(s1.quota_summary.as_ref().map(|q| q.quota_revision), Some(3));
        assert_eq!(pool_calls.load(Ordering::SeqCst), 1);

        let s2 = client.refresh().unwrap_or_else(|e| panic!("refresh2: {e}"));
        assert_eq!(s2.quota_summary.as_ref().map(|q| q.quota_revision), Some(3));
        assert_eq!(pool_calls.load(Ordering::SeqCst), 1);

        rev.store(4, Ordering::SeqCst);
        let s3 = client.refresh().unwrap_or_else(|e| panic!("refresh3: {e}"));
        assert_eq!(s3.quota_summary.as_ref().map(|q| q.quota_revision), Some(4));
        assert_eq!(pool_calls.load(Ordering::SeqCst), 2);

        let _ = client
            .execute(DesktopLiveAction::PoolAction(srx_proto::PoolActionReq {
                action: "drain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: "a1b2c3d4e5f6".to_owned(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: None,
                session_id: None,
            }))
            .unwrap_or_else(|e| panic!("pool action: {e}"));
        let _s4 = client.refresh().unwrap_or_else(|e| panic!("refresh4: {e}"));
        assert_eq!(pool_calls.load(Ordering::SeqCst), 3);

        let evs = client
            .subscribe_quota_events(0, Duration::from_millis(250))
            .unwrap_or_else(|e| panic!("sub quota: {e}"));
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].topic, "quota.updated");
        assert_eq!(evs[0].seq, 7);

        stop.store(true, Ordering::Release);
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Minimum dwell duration in milliseconds before allowing a `Non-Reversible` approval.
pub const NON_REVERSIBLE_DWELL_MS: u64 = 500;

/// Returns `true` when `rec.action_risk` marks a non-reversible or destructive action.
pub fn is_non_reversible_approval(rec: &PendingApprovalRecord) -> bool {
    matches!(
        rec.action_risk
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("non-reversible" | "non_reversible" | "nonreversible" | "destructive")
    )
}

/// Enforces the `>= 500 ms` dwell guard before allowing a `Non-Reversible` approval.
pub fn check_approval_dwell(
    rec: &PendingApprovalRecord,
    allow: bool,
    elapsed_ms: u64,
) -> Result<(), SurfaceError> {
    if !allow || !is_non_reversible_approval(rec) || elapsed_ms >= NON_REVERSIBLE_DWELL_MS {
        return Ok(());
    }
    Err(SurfaceError::Platform(format!(
        "Wait {} ms before allowing non-reversible approval {} (500 ms safety dwell).",
        NON_REVERSIBLE_DWELL_MS - elapsed_ms,
        rec.id
    )))
}

/// Formats the canonical `(id, thread, digest, risk)` binding line shown in the approval capsule.
pub fn format_approval_binding(rec: &PendingApprovalRecord) -> String {
    format!(
        "id={} · thread={} · digest={} · risk={}",
        rec.id,
        rec.thread_id
            .as_deref()
            .or(rec.session_id.as_deref())
            .unwrap_or("unbound"),
        rec.action_digest.as_deref().unwrap_or("none"),
        rec.action_risk.as_deref().unwrap_or("unspecified"),
    )
}

/// Passive preview produced from an `orca.yaml` import inside Desktop inspector (`auto_run_denied = true`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrcaImportPreview {
    pub font_family: Option<String>,
    pub font_size: Option<u16>,
    pub background_hex: Option<String>,
    pub foreground_hex: Option<String>,
    pub theme_name: Option<String>,
    pub ignored_unsafe_keys: Vec<String>,
    pub auto_run_denied: bool,
}

/// Parses `orca.yaml` strictly as passive visual data with zero command/hook execution.
pub fn preview_orca_yaml_import(
    raw: &str,
) -> Result<OrcaImportPreview, srx_kit::TerminalImportError> {
    let parsed = srx_kit::import_terminal_config(srx_kit::TerminalImportFormat::OrcaYaml, raw)?;
    Ok(OrcaImportPreview {
        font_family: parsed.font_family,
        font_size: parsed.font_size,
        background_hex: parsed.background_hex,
        foreground_hex: parsed.foreground_hex,
        theme_name: parsed.theme_name,
        ignored_unsafe_keys: parsed.ignored_unsafe_keys,
        auto_run_denied: true,
    })
}

#[cfg(test)]
#[test]
fn orca_desktop_actions_and_passive_import_preview_fail_closed() {
    let raw = "theme: sharbh-dark\nfont_size: 14\nhooks: run-me\ncommand: rm -rf /\n";
    let preview =
        preview_orca_yaml_import(raw).unwrap_or_else(|e| panic!("preview_orca_yaml_import: {e}"));
    assert!(preview.auto_run_denied);
    assert_eq!(preview.theme_name.as_deref(), Some("sharbh-dark"));
    assert_eq!(preview.font_size, Some(14));
    assert!(preview.ignored_unsafe_keys.iter().any(|k| k == "hooks"));
    assert!(preview.ignored_unsafe_keys.iter().any(|k| k == "command"));

    let act = DesktopLiveAction::StartWorker(WorkerStartReq {
        run_id: "r1".to_owned(),
        task_id: "t1".to_owned(),
        worktree_id: None,
        agent: "claude".to_owned(),
        command: Vec::new(),
        parent_depth: 0,
        target_server: Some("remote-1".to_owned()),
        inject_prompt: Some("check tests".to_owned()),
    });
    assert!(matches!(act, DesktopLiveAction::StartWorker(_)));
}

#[cfg(all(test, unix))]
#[test]
fn ui_bridge_pool_handles_offline_state_dir_without_caching_stale_entries() {
    clear_bridge_pool_for_test();
    let bridge = UiDaemonBridge::new(PathBuf::from("/nonexistent/srx-pool-test-dir"));
    assert!(!bridge.poll().connected);
    assert!(bridge.webview_health().is_err());
    let guard = ui_bridge_pool().lock().unwrap_or_else(|e| e.into_inner());
    assert!(guard.is_empty());
}

#[cfg(all(test, unix))]
#[test]
fn desktop_read_session_v2_uses_negotiated_v2_and_falls_back_to_v1() {
    use srx_proto::{
        CapFlags, ClientHello, FrameFlags, KIND_SERVER_HELLO, RpcEnvelope, ServerHello,
        StreamSeqTracker, read_wire_frame, write_wire_frame,
    };
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn spawn_mock(tag: &str, caps: u64) -> (PathBuf, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-ui-{tag}-{nanos}"));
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
                    daemon_nonce: [2u8; 32],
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
                        CMD_SESSION_READ_V2 => serde_json::to_vec(&SessionReadV2Resp {
                            session_id: "s1".into(),
                            generation: 6,
                            next_seq: 10,
                            oldest_available_seq: 1,
                            truncated: false,
                            data_utf8: "ui-v2".into(),
                            alive: true,
                            exit_code: None,
                        })
                        .unwrap_or_default(),
                        CMD_SESSION_READ => serde_json::to_vec(&SessionReadResp {
                            session_id: "s1".into(),
                            next_seq: 4,
                            data_utf8: "ui-v1".into(),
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

    clear_bridge_pool_for_test();
    let (dir_v2, stop_v2, h_v2) = spawn_mock("v2", CapFlags::PTY_CURSOR_V1.bits());
    let client_v2 = DesktopDaemonClient::new(dir_v2.clone());
    let res_v2 = client_v2
        .execute(DesktopLiveAction::ReadSessionV2(SessionReadV2Req {
            session_id: "s1".to_owned(),
            after_seq: 0,
            expected_generation: None,
            max_bytes: Some(256),
        }))
        .unwrap_or_else(|e| panic!("ui v2: {e}"));
    match res_v2 {
        DesktopLiveResult::SessionOutputV2(r) => {
            assert_eq!(r.generation, 6);
            assert_eq!(r.next_seq, 10);
            assert_eq!(r.data_utf8, "ui-v2");
        }
        other => panic!("expected SessionOutputV2, got {other:?}"),
    }
    stop_v2.store(true, Ordering::Release);
    let _ = h_v2.join();
    let _ = std::fs::remove_dir_all(&dir_v2);

    clear_bridge_pool_for_test();
    let (dir_v1, stop_v1, h_v1) = spawn_mock("v1", 0);
    let client_v1 = DesktopDaemonClient::new(dir_v1.clone());
    let res_v1 = client_v1
        .execute(DesktopLiveAction::ReadSessionV2(SessionReadV2Req {
            session_id: "s1".to_owned(),
            after_seq: 0,
            expected_generation: None,
            max_bytes: Some(256),
        }))
        .unwrap_or_else(|e| panic!("ui v1: {e}"));
    match res_v1 {
        DesktopLiveResult::SessionOutputV2(r) => {
            assert_eq!(r.generation, 0);
            assert_eq!(r.next_seq, 4);
            assert_eq!(r.data_utf8, "ui-v1");
        }
        other => panic!("expected SessionOutputV2 fallback, got {other:?}"),
    }
    stop_v1.store(true, Ordering::Release);
    let _ = h_v1.join();
    let _ = std::fs::remove_dir_all(&dir_v1);
}

// ============================================================================
// Workbench BackendDriver Trait and Mock Echo Seam (`design/workbench.md` M1)
// ============================================================================

/// Callback invoked for each streamed [`srx_proto::ChatStreamEvent`].
pub type ChatEventCallback = Box<dyn Fn(srx_proto::ChatStreamEvent) + Send + Sync>;

/// Backend-agnostic chat driver decoupling GPUI presenters from live `srxd` workers.
pub trait BackendDriver: Send + Sync {
    /// Lists discovered local, cloud-proxy, and BYO ACP backends without external network I/O.
    fn list_backends(&self) -> Result<srx_proto::ChatBackendListResp, SurfaceError>;

    /// Starts a chat turn (inline prompt `<= 48 KiB` or oversized CAS attachment handle).
    fn start_turn(
        &self,
        req: &srx_proto::ChatPromptReq,
    ) -> Result<srx_proto::ChatPromptResp, SurfaceError>;

    /// Cancels an active turn and notifies subscribers.
    fn cancel_turn(&self, session_id: &str, turn_id: &str) -> Result<(), SurfaceError>;

    /// Registers a push-event subscriber starting strictly after `last_seq`.
    fn subscribe_events(
        &self,
        last_seq: u64,
        on_event: ChatEventCallback,
        wakeup: Option<WorkerWakeupFn>,
    ) -> Result<(), SurfaceError>;
}

struct MockSubscriber {
    on_event: std::sync::Arc<ChatEventCallback>,
    wakeup: Option<WorkerWakeupFn>,
}

struct MockEchoState {
    next_seq: u64,
    next_turn: u32,
    ring: std::collections::VecDeque<srx_proto::ChatStreamEvent>,
    subscribers: Vec<MockSubscriber>,
}

impl Default for MockEchoState {
    fn default() -> Self {
        Self {
            next_seq: 1,
            next_turn: 1,
            ring: std::collections::VecDeque::new(),
            subscribers: Vec::new(),
        }
    }
}

type MockTarget = (std::sync::Arc<ChatEventCallback>, Option<WorkerWakeupFn>);
type MockDelivery = (srx_proto::ChatStreamEvent, Vec<MockTarget>);
type MockDeliveryBatch = Vec<MockDelivery>;

impl MockEchoState {
    fn record_event(
        &mut self,
        session_id: &str,
        turn_id: &str,
        kind: srx_proto::ChatStreamEventKind,
    ) -> MockDelivery {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let event = srx_proto::ChatStreamEvent {
            seq,
            session_id: session_id.to_owned(),
            turn_id: turn_id.to_owned(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind,
        };
        if self.ring.len() >= srx_proto::CHAT_EVENT_REPLAY_RING_CAP {
            self.ring.pop_front();
        }
        self.ring.push_back(event.clone());
        let targets = self
            .subscribers
            .iter()
            .map(|sub| (std::sync::Arc::clone(&sub.on_event), sub.wakeup.clone()))
            .collect();
        (event, targets)
    }
}

fn dispatch_batch(batch: MockDeliveryBatch) {
    for (event, targets) in batch {
        for (cb, wake) in targets {
            cb(event.clone());
            if let Some(w) = wake {
                w();
            }
        }
    }
}

/// Deterministic in-process [`BackendDriver`] seam for UI Milestones 3–5 and tests.
#[derive(Default)]
pub struct MockEchoBackendDriver {
    state: std::sync::Mutex<MockEchoState>,
}

/// Wake signal for the chat event subscriber thread.
///
/// The subscriber reconnects on its own for a short transient outage, then parks on `cv` with no
/// timer (`Dormant0Hz`: no idle wakeups). The prompt send path calls [`ChatResubWake::notify`] so
/// the next prompt reconnects after a long outage. `request_stop` also wakes the park for a clean
/// app quit.
struct ChatResubWake {
    wake: std::sync::Mutex<bool>,
    cv: std::sync::Condvar,
    stop: std::sync::atomic::AtomicBool,
}

impl ChatResubWake {
    fn new() -> Self {
        Self {
            wake: std::sync::Mutex::new(false),
            cv: std::sync::Condvar::new(),
            stop: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Wakes a parked subscriber so it reconnects now. Called from the prompt send path.
    fn notify(&self) {
        let mut g = self.wake.lock().unwrap_or_else(|e| e.into_inner());
        *g = true;
        self.cv.notify_all();
    }

    fn request_stop(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut g = self.wake.lock().unwrap_or_else(|e| e.into_inner());
        *g = true;
        self.cv.notify_all();
    }

    fn is_stopped(&self) -> bool {
        self.stop.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Blocks until [`ChatResubWake::notify`] or [`ChatResubWake::request_stop`]. No timer runs.
    /// Returns `false` when stopped.
    fn park(&self) -> bool {
        let mut g = self.wake.lock().unwrap_or_else(|e| e.into_inner());
        while !*g && !self.stop.load(std::sync::atomic::Ordering::Relaxed) {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        *g = false;
        !self.stop.load(std::sync::atomic::Ordering::Relaxed)
    }
}

struct ChatEventSubHandle {
    wake: std::sync::Arc<ChatResubWake>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ChatEventSubHandle {
    fn drop(&mut self) {
        self.wake.request_stop();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Live UDS-backed [`BackendDriver`] connecting GPUI presenters to `srxd`.
pub struct LiveDaemonBackendDriver {
    client: DesktopDaemonClient,
    subs: std::sync::Mutex<Vec<ChatEventSubHandle>>,
    resubscribe: std::sync::Arc<ChatResubWake>,
}

impl LiveDaemonBackendDriver {
    /// Wraps a [`DesktopDaemonClient`] with clean background push-thread lifecycle tracking.
    #[must_use]
    pub fn new(client: DesktopDaemonClient) -> Self {
        Self {
            client,
            subs: std::sync::Mutex::new(Vec::new()),
            resubscribe: std::sync::Arc::new(ChatResubWake::new()),
        }
    }

    /// Returns a reference to the underlying [`DesktopDaemonClient`].
    #[must_use]
    pub const fn client(&self) -> &DesktopDaemonClient {
        &self.client
    }

    /// Wakes a parked chat subscriber so the next user prompt reconnects after a long outage.
    ///
    /// The call does nothing when no subscriber parked, so it is safe on every prompt send.
    pub fn notify_resubscribe(&self) {
        self.resubscribe.notify();
    }
}

/// Chat subscriber tuning: quick in-thread reconnects, then park. No timer runs.
#[cfg(unix)]
const QUICK_RECONNECT_ATTEMPTS: u32 = 5;
#[cfg(unix)]
const INITIAL_BACKOFF_MS: u64 = 100;
#[cfg(unix)]
const MAX_BACKOFF_MS: u64 = 2_000;
/// Daemon uptime climbs monotonically per process, so a decrease across two probes past this
/// jitter tolerance is a restart. This catches a restart even inside the daemon's first second,
/// as long as the earlier probe caught the old daemon older than the new one by this margin.
#[cfg(unix)]
const RESTART_UPTIME_DROP_MS: u64 = 250;
/// Second, complementary restart check: the first probe anchors the daemon's run time to our
/// monotonic session clock, which then climbs together for one process. A reconnect whose uptime
/// falls this far below "anchor uptime + elapsed session time" is a restart. This catches the case
/// the drop check misses, where the old daemon was only ever probed while it was still young.
#[cfg(unix)]
const RESTART_UPTIME_MARGIN_MS: u64 = 1_500;

/// Set of live `(session_id, turn_id)` turns the subscriber must terminate on a lost connection.
#[cfg(unix)]
type ChatTurnSet = std::collections::BTreeSet<(String, String)>;

/// Outcome of the chat read loop.
#[cfg(unix)]
enum ChatReadOutcome {
    /// The app asked the subscriber to stop.
    Stopped,
    /// The connection dropped; the caller must try to reconnect.
    Disconnected,
}

/// Whether the subscriber loop continues or exits.
#[cfg(unix)]
enum ChatRecover {
    Continue,
    Stop,
}

/// Reads the daemon run time (milliseconds) through `CMD_PING`. Returns `None` when the ping
/// fails or carries no uptime, so the caller treats the process identity as unchanged.
#[cfg(unix)]
/// Reads the daemon uptime on a SEPARATE short-lived connection, best effort. A dead, busy, slow,
/// or uptime-less daemon returns `None`; the probe never touches the subscription connection, so a
/// failed or late ping can neither break nor desync the chat stream.
#[cfg(unix)]
fn probe_daemon_uptime(client: &DesktopDaemonClient) -> Option<u64> {
    let mut conn = client.connect().ok()?;
    // Short timeout: a slow daemon yields `None` (ambiguous) instead of delaying the subscribe.
    conn.set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .ok()?;
    let bytes = conn.call_raw(CMD_PING, Vec::new()).ok()?;
    serde_json::from_slice::<PingEgressWire>(&bytes)
        .ok()
        .and_then(|p| p.uptime_ms)
}

/// Terminates every turn that was live when the connection was lost or the daemon restarted.
#[cfg(unix)]
fn emit_stream_resets(
    active: &mut ChatTurnSet,
    hi: u64,
    on_event: &ChatEventCallback,
    wakeup: &Option<WorkerWakeupFn>,
) {
    for (session_id, turn_id) in std::mem::take(active) {
        on_event(srx_proto::ChatStreamEvent {
            seq: hi,
            session_id,
            turn_id,
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind: srx_proto::ChatStreamEventKind::TurnFailed {
                code: srx_proto::ChatErrorCode::StreamReset,
                message: CHAT_STREAM_RESET_MESSAGE.to_owned(),
            },
        });
        if let Some(cb) = wakeup {
            cb();
        }
    }
}

/// Connect-and-subscribe step. Connects, reads the daemon uptime, and on a detected restart
/// terminates the prior live turns and resets the cursor to 0 so the new daemon's events (numbered
/// from 1) arrive. Then subscribes to chat and approval events from the current `highest_seq`.
#[cfg(unix)]
fn chat_connect_and_subscribe(
    client: &DesktopDaemonClient,
    highest_seq: &mut u64,
    anchor: &mut Option<(u64, std::time::Instant)>,
    last_uptime: &mut Option<u64>,
    active_turns: &mut ChatTurnSet,
    on_event: &ChatEventCallback,
    wakeup: &Option<WorkerWakeupFn>,
) -> Result<LocalRpcClient, SurfaceError> {
    // Probe uptime on a SEPARATE short connection FIRST, best effort. A failed, slow, or late probe
    // never touches the subscription connection, so it can neither break nor desync the stream, and
    // the subscription connection below never sits idle waiting for the probe.
    if let Some(uptime) = probe_daemon_uptime(client) {
        let now = std::time::Instant::now();
        // Two complementary restart checks. A drop past the jitter tolerance is a restart. A fall
        // below the anchored run time catches a restart the drop misses, where the old daemon was
        // only ever probed young: the session clock has aged even though both probes read low.
        let dropped =
            last_uptime.is_some_and(|prev| uptime.saturating_add(RESTART_UPTIME_DROP_MS) < prev);
        let aged = anchor.is_some_and(|(base, at)| {
            uptime.saturating_add(RESTART_UPTIME_MARGIN_MS)
                < base.saturating_add(at.elapsed().as_millis() as u64)
        });
        if dropped || aged {
            emit_stream_resets(active_turns, *highest_seq, on_event, wakeup);
            *highest_seq = 0;
            *anchor = Some((uptime, now));
        } else if anchor.is_none() {
            *anchor = Some((uptime, now));
        }
        *last_uptime = Some(uptime);
    }
    // No uptime (dead, busy, or uptime-less daemon) is ambiguous: resume from `highest_seq`. A same
    // process continues with no loss and nothing twice; a restart that defeats both checks here
    // (both this probe and the anchor were taken while the daemon was very young, within the first
    // second of our session) stays silent only until the next reconnect probes and detects it.
    let mut conn = client.connect()?;
    chat_subscribe_on(&mut conn, *highest_seq)?;
    Ok(conn)
}

/// Subscribes the open connection to chat and approval events from `last_seq`.
#[cfg(unix)]
fn chat_subscribe_on(conn: &mut LocalRpcClient, last_seq: u64) -> Result<(), SurfaceError> {
    let body = serde_json::to_vec(&srx_proto::EventsSubscribeReq {
        last_seq,
        topics: vec!["chat".to_owned(), "approval".to_owned()],
    })
    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    conn.call_raw(srx_proto::CMD_EVENTS_SUBSCRIBE, body)
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    conn.set_read_timeout(Some(std::time::Duration::from_millis(100)))
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    Ok(())
}

/// Read loop step. Forwards each chat or approval push to `on_event`, tracks the highest seq and
/// the live-turn set, and returns the reason it left: a stop request or a dropped connection.
#[cfg(unix)]
fn read_chat_stream(
    conn: &mut LocalRpcClient,
    resub: &ChatResubWake,
    highest_seq: &mut u64,
    active_turns: &mut ChatTurnSet,
    on_event: &ChatEventCallback,
    wakeup: &Option<WorkerWakeupFn>,
) -> ChatReadOutcome {
    while !resub.is_stopped() {
        match conn.try_recv_push() {
            Ok(Some((_hdr, env))) if env.kind == srx_proto::CMD_EVENTS_SUBSCRIBE => {
                let Ok(frame) =
                    serde_json::from_slice::<srx_proto::DaemonEventFrame>(&env.body_bytes)
                else {
                    continue;
                };
                let Ok(mut ev) =
                    serde_json::from_str::<srx_proto::ChatStreamEvent>(&frame.payload_json)
                else {
                    continue;
                };
                if ev.seq == 0 {
                    ev.seq = frame.seq;
                }
                *highest_seq = (*highest_seq).max(ev.seq);
                let key = (ev.session_id.clone(), ev.turn_id.clone());
                match ev.kind {
                    srx_proto::ChatStreamEventKind::TurnCompleted { .. }
                    | srx_proto::ChatStreamEventKind::TurnFailed { .. }
                    | srx_proto::ChatStreamEventKind::TurnCancelled => {
                        active_turns.remove(&key);
                    }
                    _ => {
                        if !ev.turn_id.is_empty() {
                            active_turns.insert(key);
                        }
                    }
                }
                on_event(ev);
                if let Some(cb) = wakeup {
                    cb();
                }
            }
            Ok(Some(_)) | Ok(None) => continue,
            Err(_) => return ChatReadOutcome::Disconnected,
        }
    }
    ChatReadOutcome::Stopped
}

/// Backoff-and-park step. Retries quickly for a short blip; once the quick attempts run out it
/// terminates the live turns once and parks with no timer until `notify_resubscribe` or stop.
#[cfg(unix)]
fn backoff_then_maybe_park(
    attempts: &mut u32,
    backoff_ms: &mut u64,
    resub: &ChatResubWake,
    active_turns: &mut ChatTurnSet,
    highest_seq: u64,
    on_event: &ChatEventCallback,
    wakeup: &Option<WorkerWakeupFn>,
) -> ChatRecover {
    *attempts += 1;
    if *attempts > QUICK_RECONNECT_ATTEMPTS {
        emit_stream_resets(active_turns, highest_seq, on_event, wakeup);
        if !resub.park() {
            return ChatRecover::Stop;
        }
        *attempts = 0;
        *backoff_ms = INITIAL_BACKOFF_MS;
    } else {
        std::thread::sleep(std::time::Duration::from_millis(*backoff_ms));
        *backoff_ms = backoff_ms.saturating_mul(2).min(MAX_BACKOFF_MS);
    }
    ChatRecover::Continue
}

impl BackendDriver for LiveDaemonBackendDriver {
    fn list_backends(&self) -> Result<srx_proto::ChatBackendListResp, SurfaceError> {
        self.client.chat_backend_list()
    }

    fn start_turn(
        &self,
        req: &srx_proto::ChatPromptReq,
    ) -> Result<srx_proto::ChatPromptResp, SurfaceError> {
        self.client.send_chat_prompt(req)
    }

    fn cancel_turn(&self, session_id: &str, _turn_id: &str) -> Result<(), SurfaceError> {
        self.client.interrupt_chat(session_id)
    }

    #[cfg(unix)]
    fn subscribe_events(
        &self,
        last_seq: u64,
        on_event: ChatEventCallback,
        wakeup: Option<WorkerWakeupFn>,
    ) -> Result<(), SurfaceError> {
        // The subscriber recovers on its own. A same-process reconnect (uptime kept climbing)
        // resumes from `highest_seq`, so no event is lost or repeated. A restart (uptime reset
        // near 0) resubscribes from 0, so the new daemon's events, numbered from 1, arrive. When
        // the quick attempts run out, or on a restart, each live turn ends with one
        // `TurnFailed(StreamReset)`; an idle or finished turn ends none. The thread then parks
        // with no timer (`Dormant0Hz`); `notify_resubscribe` reconnects it after a long outage.
        let resub = std::sync::Arc::clone(&self.resubscribe);
        let resub_bg = std::sync::Arc::clone(&self.resubscribe);
        let client = self.client.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), SurfaceError>>();
        let handle = std::thread::Builder::new()
            .name("srx-ui-chat-events".to_owned())
            .spawn(move || {
                let mut highest_seq = last_seq;
                let mut anchor: Option<(u64, std::time::Instant)> = None;
                let mut last_uptime: Option<u64> = None;
                let mut active_turns: ChatTurnSet = std::collections::BTreeSet::new();
                let mut attempts: u32 = 0;
                let mut backoff_ms = INITIAL_BACKOFF_MS;
                let mut first = true;

                loop {
                    if resub_bg.is_stopped() {
                        return;
                    }
                    // Step 1: connect, detect a restart from the daemon uptime, and subscribe.
                    let mut conn = match chat_connect_and_subscribe(
                        &client,
                        &mut highest_seq,
                        &mut anchor,
                        &mut last_uptime,
                        &mut active_turns,
                        &on_event,
                        &wakeup,
                    ) {
                        Ok(conn) => conn,
                        Err(e) => {
                            if first {
                                let _ = ready_tx.send(Err(e));
                                return;
                            }
                            // Step 3: back off for a blip, or park after the quick attempts.
                            if matches!(
                                backoff_then_maybe_park(
                                    &mut attempts,
                                    &mut backoff_ms,
                                    &resub_bg,
                                    &mut active_turns,
                                    highest_seq,
                                    &on_event,
                                    &wakeup,
                                ),
                                ChatRecover::Stop
                            ) {
                                return;
                            }
                            continue;
                        }
                    };
                    if first {
                        let _ = ready_tx.send(Ok(()));
                        first = false;
                    }
                    attempts = 0;
                    backoff_ms = INITIAL_BACKOFF_MS;

                    // Step 2: read the stream until a stop request or a dropped connection.
                    match read_chat_stream(
                        &mut conn,
                        &resub_bg,
                        &mut highest_seq,
                        &mut active_turns,
                        &on_event,
                        &wakeup,
                    ) {
                        ChatReadOutcome::Stopped => return,
                        ChatReadOutcome::Disconnected => {
                            if matches!(
                                backoff_then_maybe_park(
                                    &mut attempts,
                                    &mut backoff_ms,
                                    &resub_bg,
                                    &mut active_turns,
                                    highest_seq,
                                    &on_event,
                                    &wakeup,
                                ),
                                ChatRecover::Stop
                            ) {
                                return;
                            }
                        }
                    }
                }
            })
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(())) => {
                let mut subs = self.subs.lock().unwrap_or_else(|e| e.into_inner());
                subs.push(ChatEventSubHandle {
                    wake: resub,
                    handle: Some(handle),
                });
                Ok(())
            }
            Ok(Err(e)) => {
                resub.request_stop();
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                resub.request_stop();
                let _ = handle.join();
                Err(SurfaceError::Platform(
                    "chat event subscriber failed to initialize".to_owned(),
                ))
            }
        }
    }
    #[cfg(not(unix))]
    fn subscribe_events(
        &self,
        _last_seq: u64,
        _on_event: ChatEventCallback,
        _wakeup: Option<WorkerWakeupFn>,
    ) -> Result<(), SurfaceError> {
        Err(SurfaceError::Platform(
            "chat push requires unix socket".to_owned(),
        ))
    }
}

impl MockEchoBackendDriver {
    /// Creates an empty mock echo backend driver with bounded `256`-event replay ring.
    pub fn new() -> Self {
        Self::default()
    }
}

impl BackendDriver for MockEchoBackendDriver {
    fn list_backends(&self) -> Result<srx_proto::ChatBackendListResp, SurfaceError> {
        Ok(srx_proto::ChatBackendListResp {
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            backends: vec![srx_proto::ChatBackendEntry {
                profile_id: "mock-local".to_owned(),
                label: "Mock Echo (Local)".to_owned(),
                provider_id: "mock".to_owned(),
                trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                available: true,
                models: vec!["mock-echo".to_owned()],
                keyring_ref: None,
                detail: Some("in-process Milestone 1 mock seam".to_owned()),
            }],
        })
    }

    fn start_turn(
        &self,
        req: &srx_proto::ChatPromptReq,
    ) -> Result<srx_proto::ChatPromptResp, SurfaceError> {
        let cas_digest = req.cas_prompt_digest();
        if req.prompt.len() > srx_proto::CHAT_INLINE_PROMPT_MAX_BYTES && cas_digest.is_none() {
            return Err(SurfaceError::Platform(
                "prompt exceeds 48 KiB inline cap without CAS attachment".to_owned(),
            ));
        }
        let reply = match cas_digest {
            Some(digest) => format!("echo-cas:{}", digest.chars().take(12).collect::<String>()),
            None => format!("echo:{}", req.prompt),
        };
        let (turn_index, batch) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let turn_index = guard.next_turn;
            guard.next_turn = guard.next_turn.saturating_add(1);
            let turn_id = format!("mock-turn-{turn_index}");
            let mid = reply.len() / 2;
            let split = if reply.is_char_boundary(mid) { mid } else { 0 };
            let mut batch = Vec::new();
            if split > 0 {
                batch.push(guard.record_event(
                    &req.session_id,
                    &turn_id,
                    srx_proto::ChatStreamEventKind::TextDelta {
                        text: reply[..split].to_owned(),
                    },
                ));
            }
            batch.push(guard.record_event(
                &req.session_id,
                &turn_id,
                srx_proto::ChatStreamEventKind::TextDelta {
                    text: reply[split..].to_owned(),
                },
            ));
            batch.push(guard.record_event(
                &req.session_id,
                &turn_id,
                srx_proto::ChatStreamEventKind::TurnCompleted {
                    tokens_in: req.prompt.len() as u64,
                    tokens_out: reply.len() as u64,
                    ttft_ms: 1,
                },
            ));
            (turn_index, batch)
        };
        dispatch_batch(batch);
        Ok(srx_proto::ChatPromptResp {
            session_id: req.session_id.clone(),
            inbox_id: None,
            delivery: req.delivery.as_str().to_owned(),
            btw: req.btw,
            assistant_text: reply,
            turn_index: Some(turn_index),
            model_id: req
                .model_id
                .clone()
                .unwrap_or_else(|| "mock-echo".to_owned()),
            tainted: false,
        })
    }

    fn cancel_turn(&self, session_id: &str, turn_id: &str) -> Result<(), SurfaceError> {
        let item = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.record_event(
                session_id,
                turn_id,
                srx_proto::ChatStreamEventKind::TurnCancelled,
            )
        };
        dispatch_batch(vec![item]);
        Ok(())
    }

    fn subscribe_events(
        &self,
        last_seq: u64,
        on_event: ChatEventCallback,
        wakeup: Option<WorkerWakeupFn>,
    ) -> Result<(), SurfaceError> {
        let cb = std::sync::Arc::new(on_event);
        let batch = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let oldest_seq = guard.ring.front().map(|e| e.seq);
            let latest_seq = guard.ring.back().map(|e| e.seq).unwrap_or(0);
            let target = vec![(std::sync::Arc::clone(&cb), wakeup.clone())];
            let items: MockDeliveryBatch = if let Some(oldest) = oldest_seq
                && last_seq > 0
                && last_seq.saturating_add(1) < oldest
            {
                vec![(
                    srx_proto::ChatStreamEvent {
                        seq: latest_seq,
                        session_id: String::new(),
                        turn_id: String::new(),
                        trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                        kind: srx_proto::ChatStreamEventKind::SnapshotReset { latest_seq },
                    },
                    target,
                )]
            } else {
                guard
                    .ring
                    .iter()
                    .filter(|e| e.seq > last_seq)
                    .cloned()
                    .map(|ev| (ev, target.clone()))
                    .collect()
            };
            guard.subscribers.push(MockSubscriber {
                on_event: cb,
                wakeup,
            });
            items
        };
        dispatch_batch(batch);
        Ok(())
    }
}

const UI_PROVIDER_API_KEY_ENV: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "XAI_API_KEY",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "DEEPSEEK_API_KEY",
    "COHERE_API_KEY",
    "PERPLEXITY_API_KEY",
    "TOGETHER_API_KEY",
    "FIREWORKS_API_KEY",
    "HF_TOKEN",
    "HUGGINGFACE_HUB_TOKEN",
];

/// Resolves the default `srxd` state directory matching `srx` CLI (`XDG_STATE_HOME/srx` or `~/.local/state/srx`).
pub fn default_ui_state_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("srx"))
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join(".local").join("state").join("srx"))
        })
}

fn validate_ui_daemon_dir(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return Err(format!(
            "invalid {label}: empty or contains control/invisible characters"
        ));
    }
    Ok(())
}

fn probe_ui_daemon_ready(state_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        let sock = state_dir.join("client.sock");
        sock.exists()
            && LocalRpcClient::connect(&sock, SocketPlane::Client)
                .and_then(|mut c| c.call_raw(CMD_PING, Vec::new()))
                .is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        false
    }
}

/// Ensures `srxd` is running for the native desktop UI via `srx-sys::daemon_boot`.
pub fn ensure_desktop_daemon_running(
    state_dir: &Path,
    workspace_root: &Path,
) -> Result<PathBuf, String> {
    validate_ui_daemon_dir(state_dir, "state_dir")?;
    validate_ui_daemon_dir(workspace_root, "workspace_root")?;
    let sock = state_dir.join("client.sock");
    let opts = srx_sys::DaemonBootOptions::for_state_dir(state_dir.to_path_buf());
    let log = srx_sys::RotatingPrivateLog::for_state_dir(state_dir);
    let ws = workspace_root.to_path_buf();
    let scrub = |line: &str| {
        use srx_policy::SecretMatcher;
        let matcher = srx_policy::LinearSecretMatcher::new();
        matcher.redact(line).0
    };
    let outcome = srx_sys::ensure_daemon_ready(&opts, probe_ui_daemon_ready, |dir| {
        let srxd_bin = srx_sys::resolve_helper_bin("srxd")
            .unwrap_or_else(|| PathBuf::from(srx_sys::platform_bin_name("srxd")));
        match srx_sys::spawn_detached_daemon(&srxd_bin, dir, &ws, UI_PROVIDER_API_KEY_ENV) {
            Ok(()) => {
                let _ = log.append_line(
                    &format!(
                        "srx-ui spawned srxd workspace={} bin={}",
                        ws.display(),
                        srxd_bin.display()
                    ),
                    Some(&scrub),
                );
                Ok(())
            }
            Err(e) => {
                let msg = format!("srx-ui failed to spawn {}: {e}", srxd_bin.display());
                let _ = log.append_line(&msg, Some(&scrub));
                Err(srx_sys::SysError::Io(msg))
            }
        }
    })
    .map_err(|e| e.to_string())?;
    if outcome == srx_sys::DaemonBootOutcome::ReapedStaleAndStarted {
        let _ = log.append_line(
            "srx-ui reaped stale srxd sockets before start",
            Some(&scrub),
        );
    }
    Ok(sock)
}

#[cfg(test)]
mod daemon_boot_tests {
    use super::*;

    #[test]
    fn ensure_desktop_daemon_running_rejects_invisible_and_symlink_state_dir() {
        assert!(
            ensure_desktop_daemon_running(Path::new("/tmp/bad\u{202E}dir"), Path::new("/tmp"))
                .is_err()
        );
        #[cfg(unix)]
        {
            let base = std::env::temp_dir().join(format!("srx-ui-boot-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let real = base.join("real");
            let link = base.join("link");
            assert!(std::fs::create_dir_all(&real).is_ok());
            assert!(std::os::unix::fs::symlink(&real, &link).is_ok());
            assert!(ensure_desktop_daemon_running(&link, &real).is_err());

            // Stale client.sock gets reaped by ensure_daemon_ready.
            let stale = real.join("client.sock");
            let listener = std::os::unix::net::UnixListener::bind(&stale);
            assert!(listener.is_ok());
            drop(listener);
            assert!(stale.exists());
            let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let rp = std::sync::Arc::clone(&ready);
            let rs = std::sync::Arc::clone(&ready);
            let opts = srx_sys::DaemonBootOptions {
                state_dir: real.clone(),
                startup_timeout: std::time::Duration::from_secs(2),
                initial_backoff: std::time::Duration::from_millis(5),
                max_backoff: std::time::Duration::from_millis(20),
            };
            let out = srx_sys::ensure_daemon_ready(
                &opts,
                move |_| rp.load(std::sync::atomic::Ordering::Acquire),
                move |_| {
                    assert!(!real.join("client.sock").exists());
                    rs.store(true, std::sync::atomic::Ordering::Release);
                    Ok(())
                },
            );
            assert_eq!(
                out.ok(),
                Some(srx_sys::DaemonBootOutcome::ReapedStaleAndStarted)
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }
}

#[cfg(test)]
mod backend_driver_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    #[test]
    fn mock_echo_driver_streams_validates_cas_replays_cancels_and_wakes() {
        reset_main_thread_ipc_calls_for_test();
        let driver = MockEchoBackendDriver::new();

        let listed = driver
            .list_backends()
            .unwrap_or_else(|e| panic!("list_backends: {e}"));
        assert_eq!(listed.egress_tier, srx_proto::EgressTier::AirgapLocal);
        assert_eq!(listed.backends.len(), 1);
        assert_eq!(listed.backends[0].profile_id, "mock-local");

        let events = Arc::new(Mutex::new(Vec::<srx_proto::ChatStreamEvent>::new()));
        let wakeups = Arc::new(AtomicUsize::new(0));
        let ev_sink = Arc::clone(&events);
        let wake_sink = Arc::clone(&wakeups);
        driver
            .subscribe_events(
                0,
                Box::new(move |ev| {
                    ev_sink.lock().unwrap_or_else(|e| e.into_inner()).push(ev);
                }),
                Some(Arc::new(move || {
                    wake_sink.fetch_add(1, Ordering::Relaxed);
                })),
            )
            .unwrap_or_else(|e| panic!("subscribe_events: {e}"));

        let oversized_err = driver.start_turn(&srx_proto::ChatPromptReq {
            session_id: "s1".to_owned(),
            prompt: "a".repeat(srx_proto::CHAT_INLINE_PROMPT_MAX_BYTES + 1),
            delivery: srx_proto::InboxDeliveryMode::Steer,
            agent_mode: "Agent".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        });
        assert!(oversized_err.is_err());

        let cas_digest = "ef".repeat(32);
        let cas_resp = driver
            .start_turn(&srx_proto::ChatPromptReq {
                session_id: "s1".to_owned(),
                prompt: "a".repeat(srx_proto::CHAT_INLINE_PROMPT_MAX_BYTES + 1),
                delivery: srx_proto::InboxDeliveryMode::Steer,
                agent_mode: "Agent".to_owned(),
                model_id: None,
                attachments: vec![srx_proto::ChatPromptReq::prompt_cas_attachment(
                    cas_digest, 60_000,
                )],
                btw: false,
            })
            .unwrap_or_else(|e| panic!("cas turn: {e}"));
        assert!(cas_resp.assistant_text.starts_with("echo-cas:"));

        let resp = driver
            .start_turn(&srx_proto::ChatPromptReq {
                session_id: "s1".to_owned(),
                prompt: "hello".to_owned(),
                delivery: srx_proto::InboxDeliveryMode::Steer,
                agent_mode: "Agent".to_owned(),
                model_id: None,
                attachments: Vec::new(),
                btw: false,
            })
            .unwrap_or_else(|e| panic!("inline turn: {e}"));
        assert_eq!(resp.assistant_text, "echo:hello");

        driver
            .cancel_turn("s1", "mock-turn-2")
            .unwrap_or_else(|e| panic!("cancel_turn: {e}"));

        let captured = events.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            captured
                .iter()
                .any(|e| matches!(e.kind, srx_proto::ChatStreamEventKind::TextDelta { .. }))
        );
        assert!(
            captured
                .iter()
                .any(|e| matches!(e.kind, srx_proto::ChatStreamEventKind::TurnCompleted { .. }))
        );
        assert!(
            captured
                .iter()
                .any(|e| matches!(e.kind, srx_proto::ChatStreamEventKind::TurnCancelled))
        );
        assert_eq!(wakeups.load(Ordering::Relaxed), captured.len());
        drop(captured);

        for i in 0..100 {
            let _ = driver.cancel_turn("s1", &format!("overflow-{i}"));
            let _ = driver.cancel_turn("s1", &format!("overflow2-{i}"));
            let _ = driver.cancel_turn("s1", &format!("overflow3-{i}"));
        }
        let reset_events = Arc::new(Mutex::new(Vec::<srx_proto::ChatStreamEvent>::new()));
        let reset_sink = Arc::clone(&reset_events);
        driver
            .subscribe_events(
                1,
                Box::new(move |ev| {
                    reset_sink
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(ev);
                }),
                None,
            )
            .unwrap_or_else(|e| panic!("late subscribe: {e}"));
        let reset_captured = reset_events.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(reset_captured.len(), 1);
        assert!(matches!(
            reset_captured[0].kind,
            srx_proto::ChatStreamEventKind::SnapshotReset { .. }
        ));
        assert_eq!(main_thread_ipc_calls_total(), 0);
    }
}

#[cfg(test)]
mod plugin_approval_tests {
    use super::*;
    use srx_kit::{PluginApprovalBuckets, PluginApprovalPrompt};
    use srx_proto::{PluginCrlState, TrustRank};

    #[test]
    fn desktop_approval_plan_enforces_alt_a_and_voice_guard() {
        let prompt = PluginApprovalPrompt {
            plugin_id: "acme/lint".to_owned(),
            bundle_cas_digest: "blake3:aa".to_owned(),
            license_spdx: "MIT".to_owned(),
            trust_rank: TrustRank::VerifiedArtifact,
            crl_state: PluginCrlState::Fresh,
            publisher_age_summary: "72h+".to_owned(),
            buckets: PluginApprovalBuckets::default(),
        };
        let plan = desktop_plugin_approval_plan(&prompt, true);
        assert!(plan.can_approve);
        assert_eq!(plan.prompt_mode, "modal_alt_a");
        assert!(plan.requires_non_voice_confirm);
    }

    #[cfg(unix)]
    #[test]
    fn viewport_frame_pull_decodes_shm_ref_ext_png_tlv() {
        use srx_proto::{
            CapFlags, ClientHello, ExtTlvEntry, FrameFlags, KIND_SERVER_HELLO, ProtoVersion,
            RpcEnvelope, ServerHello, SocketPlane, StreamSeqTracker, read_wire_frame,
            write_wire_frame,
        };
        use std::os::unix::net::UnixListener;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-ui-shm-png-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let sock = dir.join("client.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));

        // Build a valid 100 KiB+ PNG payload by encoding a noisy 200x200 image.
        let mut png_bytes = Vec::new();
        {
            let mut img = image::RgbaImage::new(200, 200);
            for (x, y, px) in img.enumerate_pixels_mut() {
                let r = ((x.wrapping_mul(37) ^ y.wrapping_mul(17)) & 0xFF) as u8;
                let g = ((x.wrapping_mul(73) + y.wrapping_mul(29)) & 0xFF) as u8;
                let b = ((x.wrapping_mul(19) ^ y.wrapping_mul(61)) & 0xFF) as u8;
                *px = image::Rgba([r, g, b, 255]);
            }
            let dyn_img = image::DynamicImage::ImageRgba8(img);
            dyn_img
                .write_to(&mut std::io::Cursor::new(&mut png_bytes), image::ImageFormat::Png)
                .unwrap_or_else(|e| panic!("encode png: {e}"));
        }
        assert!(
            png_bytes.len() > srx_proto::INLINE_PAYLOAD_CAP,
            "test PNG must exceed INLINE_PAYLOAD_CAP (got {})",
            png_bytes.len()
        );
        let png_expected = png_bytes.clone();

        let server = std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut rx = StreamSeqTracker::new();
            let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut rx) else {
                return;
            };
            let offered = postcard::from_bytes::<ClientHello>(&hello_env.body_bytes)
                .map(|h| h.client_caps)
                .unwrap_or(0);
            let sh = ServerHello {
                negotiated: ProtoVersion::CURRENT,
                daemon_nonce: [9u8; 32],
                requires_reconnect_mac: false,
                session_caps: offered & CapFlags::PTY_CURSOR_V1.bits(),
            };
            let sh_env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: KIND_SERVER_HELLO,
                body_bytes: postcard::to_allocvec(&sh).unwrap_or_default(),
                ext_bytes: Vec::new(),
            };
            let _ = write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::empty(),
                0,
                &sh_env,
                true,
            );
            let _ = read_wire_frame(&mut stream, true, &mut rx);
            if let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut rx) {
                let body_bytes = serde_json::to_vec(&srx_proto::ViewportFramePullResp {
                    session: srx_proto::ViewportSessionDto {
                        session_id: "vp-shm".to_owned(),
                        tier: srx_proto::ViewportTierDto::TierA,
                        origin: "http://127.0.0.1:8080".to_owned(),
                        width: 200,
                        height: 200,
                        frame_seq: 1,
                        state: srx_proto::ViewportTakeoverStateDto::AgentActive,
                    },
                    dirty_rect_count: 1,
                    byte_len: png_bytes.len() as u64,
                    tiles: Vec::new(),
                    png_bytes: None,
                })
                .unwrap_or_default();
                let ext_bytes = srx_proto::encode_ext_tlv(&[ExtTlvEntry {
                    tag: srx_proto::EXT_TAG_VIEWPORT_PNG,
                    flags: 0,
                    value: png_bytes,
                }])
                .unwrap_or_default();
                let resp = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: env.kind,
                    body_bytes,
                    ext_bytes,
                };
                let _ = write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    FrameFlags::RESPONSE | FrameFlags::SHM_REF,
                    1,
                    &resp,
                    false,
                );
            }
        });

        let pulled = UiDaemonBridge::new(dir.clone())
            .viewport_frame_pull(&srx_proto::ViewportFramePullReq {
                session_id: "vp-shm".to_owned(),
                actor_role: Some("Operator".to_owned()),
                surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
            })
            .unwrap_or_else(|e| panic!("viewport_frame_pull failed: {e}"));
        assert_eq!(pulled.byte_len, png_expected.len() as u64);
        assert_eq!(pulled.png_bytes.as_deref(), Some(png_expected.as_slice()));
        let decoded = pulled
            .png_bytes
            .as_deref()
            .and_then(crate::media::decode_viewport_png_rgba);
        assert!(decoded.is_some(), "decoded PNG RGBA must succeed");

        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
