//! Live `srxd` Unix-socket IPC client, read-only sync bridge, and ORCA-parity desktop actions.

use crate::shell::DesktopShell;
use serde::{Deserialize, Serialize};
use srx_kit::SurfaceError;
use srx_proto::{
    ApprovalDecideReq, DispatchRecord, GateCreateReq, GateListReq, GateRecord, GateResolveReq,
    GateResolveResp, GraphBacklinksReq, GraphBacklinksResp, GraphNeighborsReq, GraphNeighborsResp,
    GraphPageListReq, GraphPageListResp, GraphQueryReq, GraphQueryResp, GraphReindexPathReq,
    GraphReindexPathResp, GraphResolveRefReq, GraphResolveRefResp, GraphStatusReq, GraphStatusResp,
    IndexStatusResp, LiveSessionInfo, LoopStartRequest, LoopStartResponse, MailboxCheckReq,
    MailboxMessage, MailboxSendReq, MapRpcRequest, MapRpcResponse, McpCallReq, McpCallResp,
    McpGrantDto, McpGrantReq, McpGrantsListReq, McpGrantsListResp, McpProbeReq, McpProbeResp,
    McpRevokeReq, McpRevokeResp, McpStatusResp, OutlinerPatchFileReq, OutlinerPatchFileResp,
    PairCreateReq, PairRevokeReq, PairedDeviceRecord, PendingApprovalRecord, PlanGetRequest,
    PlanGetResponse, PlanListResponse, PlanMutationOp, PlanMutationResponse,
    PlanProposalApplyRequest, PlanProposalApplyResponse, PlanProposeRequest, PlanProposeResponse,
    ProtoVersion, RelayProbeResp, RelayStatusResp, RunCreateReq, RunRecord, RunUpdateReq,
    SessionKillReq, SessionReadReq, SessionReadResp, SessionResizeReq, SessionSpawnReq,
    SessionWriteReq, SwarmEventSubscribeRequest, SwarmPushEvent, TaskCreateReq, TaskListReq,
    TaskRecord, VerifySelfTestResp, VerifyStatusResp, WorkDispatchRequest, WorkDispatchResponse,
    WorkerDoneReq, WorkerStartReq, WorktreeApplyPatchReq, WorktreeApplyPatchResp,
    WorktreeCardUpdateReq, WorktreeCreateReq, WorktreeDiffReq, WorktreeDiffResp, WorktreeRecord,
    WorktreeRemoveReq,
};
#[cfg(unix)]
use srx_proto::{
    CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_BROWSER_ACT, CMD_BROWSER_ADD_TO_CHAT,
    CMD_BROWSER_LOGS, CMD_BROWSER_NAVIGATE, CMD_BROWSER_OPEN, CMD_BROWSER_SNAPSHOT,
    CMD_CUSTOMIZATION_LIST, CMD_EDITOR_AUDIT_SAVE, CMD_EDITOR_OPEN, CMD_EDITOR_WAIT_EVENT,
    CMD_GATE_CREATE, CMD_GATE_LIST, CMD_GATE_RESOLVE, CMD_GRAPH_BACKLINKS, CMD_GRAPH_NEIGHBORS,
    CMD_GRAPH_PAGE_LIST, CMD_GRAPH_QUERY, CMD_GRAPH_REINDEX_PATH, CMD_GRAPH_RESOLVE_REF,
    CMD_GRAPH_STATUS, CMD_ID_DEVICE_ADD, CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE,
    CMD_ID_FEDERATION_BIND, CMD_ID_FEDERATION_LIST, CMD_ID_FEDERATION_REVOKE, CMD_ID_LINK_TV,
    CMD_ID_PROFILE_LIST, CMD_ID_STATUS, CMD_INDEX_STATUS, CMD_INLINE_EDIT_CANCEL,
    CMD_INLINE_EDIT_START, CMD_LEARN_APPLY, CMD_LEARN_DRAFT, CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND,
    CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST, CMD_MCP_PROBE, CMD_MCP_REVOKE,
    CMD_MCP_STATUS, CMD_OUTLINER_PATCH_FILE, CMD_PAIR_APPROVE, CMD_PAIR_CREATE, CMD_PAIR_LIST,
    CMD_PAIR_REVOKE, CMD_PING, CMD_PLAN_GRAPH, CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_RUN_CREATE,
    CMD_RUN_LIST, CMD_RUN_UPDATE, CMD_SCHEDULE_CREATE, CMD_SCHEDULE_DELETE, CMD_SCHEDULE_LIST,
    CMD_SCHEDULE_RUN_NOW, CMD_SCHEDULE_TOGGLE, CMD_SESSION_FORK, CMD_SESSION_KILL,
    CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_RESIZE, CMD_SESSION_SPAWN, CMD_SESSION_WRITE,
    CMD_SETTINGS_GET, CMD_SETTINGS_UPDATE, CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST,
    CMD_SUBAGENT_MESSAGE, CMD_SUBAGENT_SPAWN, CMD_TASK_CREATE, CMD_TASK_LIST, CMD_THREAD_ARCHIVE,
    CMD_THREAD_CHECKPOINT_CREATE, CMD_THREAD_CHECKPOINT_LIST, CMD_THREAD_CHECKPOINT_REVERT,
    CMD_THREAD_CREATE, CMD_THREAD_HANDOFF, CMD_THREAD_LIST, CMD_THREAD_QUEUE_LIST,
    CMD_THREAD_QUEUE_PUSH, CMD_THREAD_SWITCH_MODEL, CMD_USAGE_SUMMARY, CMD_VERIFY_SELF_TEST,
    CMD_VERIFY_STATUS, CMD_WORKER_DONE, CMD_WORKER_START, CMD_WORKTREE_APPLY_PATCH,
    CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST,
    CMD_WORKTREE_PR_DRAFT, CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE, CMD_WORKTREE_UPDATE_CARD,
    GateStatus, LocalRpcClient, SocketPlane, rpc_kind,
};
use std::path::{Path, PathBuf};

#[cfg(unix)]
const MAX_GATE_RUNS_PER_REFRESH: usize = 16;
#[cfg(unix)]
const MAX_GATES_PER_REFRESH: usize = 64;

/// Read-only snapshot of live `srxd` state projected into [`DesktopShell`].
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
                let fresh = LocalRpcClient::connect(&sock, SocketPlane::Client)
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
                let mut fresh = LocalRpcClient::connect(&sock, SocketPlane::Client)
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
    CreateCheckpoint(srx_proto::ThreadCheckpointCreateReq),
    RevertCheckpoint(srx_proto::ThreadCheckpointRevertReq),
    CommitWorktree(srx_proto::WorktreeCommitReq),
    PushWorktree(srx_proto::WorktreePushReq),
    DraftWorktreePr(srx_proto::WorktreePrDraftReq),
    ApprovePairDevice(srx_proto::PairApproveReq),
    SettingsGet,
    SettingsUpdate(srx_proto::AntigravitySettingsUpdateReq),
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
}

impl DesktopLiveAction {
    /// Returns `true` for actions that mutate daemon, workspace, or session state.
    pub const fn is_mutating(&self) -> bool {
        match self {
            Self::Refresh
            | Self::ListTasks(_)
            | Self::ListGates(_)
            | Self::ReadSession(_)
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
            | Self::BlobExplain(_) => false,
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
            | Self::GraphReindexPath(_) => true,
            Self::GraphStatus(_)
            | Self::GraphPageList(_)
            | Self::GraphBacklinks(_)
            | Self::GraphResolveRef(_)
            | Self::GraphQuery(_)
            | Self::GraphNeighbors(_) => false,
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
            | Self::WorktreeDiff(_)
            | Self::BrowserSnapshot(_)
            | Self::BrowserLogs(_)
            | Self::PlanGet(_)
            | Self::ListTasks(_)
            | Self::ListGates(_)
            | Self::DraftWorktreePr(_) => IpcLane::InteractiveCoalesced,
            _ => IpcLane::SafetyInput,
        }
    }

    /// Returns a latest-wins coalescing key for Lane 1/Lane 2 actions.
    fn coalesce_key(&self) -> Option<String> {
        match self {
            Self::ResizeSession(r) => Some(format!("resize:{}", r.session_id)),
            Self::ReadSession(r) => Some(format!("read:{}", r.session_id)),
            Self::WorktreeDiff(r) => Some(format!("diff:{}:{}", r.id, r.cached)),
            Self::Refresh => Some("refresh".to_owned()),
            Self::UsageSummary => Some("usage".to_owned()),
            Self::ScheduleList => Some("schedules".to_owned()),
            Self::SubagentList => Some("subagents".to_owned()),
            Self::SettingsGet => Some("settings".to_owned()),
            Self::CustomizationList => Some("customizations".to_owned()),
            Self::IndexStatus => Some("index_status".to_owned()),
            Self::GraphStatus(_) => Some("graph_status".to_owned()),
            Self::VerifyStatus => Some("verify_status".to_owned()),
            Self::RelayStatus => Some("relay_status".to_owned()),
            Self::McpStatus => Some("mcp_status".to_owned()),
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
    Settings(srx_proto::AntigravitySettingsDto),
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

    /// Pulls a complete live snapshot from `client.sock`.
    #[cfg(unix)]
    pub fn refresh(&self) -> Result<DesktopLiveState, SurfaceError> {
        self.with_persistent_client(refresh_on_client)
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

    /// Reports a Phase-B [`srx_proto::UiEffectsYieldAck`] to `srxd` (`CMD_UI_EFFECTS_YIELD`, `0x032B`).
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
        let allow_retry = action.is_idempotent();
        self.with_persistent_client_opts(allow_retry, |client| execute_on_client(client, &action))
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
        LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| {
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

#[cfg(unix)]
fn is_transport_disconnect(err: &SurfaceError) -> bool {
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
}

#[cfg(unix)]
fn refresh_on_client(client: &mut LocalRpcClient) -> Result<DesktopLiveState, SurfaceError> {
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
    let pool_status: Option<srx_proto::PoolStatusResp> = if quota_summary.is_some() {
        call_empty(client, rpc_kind::CMD_POOL_STATUS).ok()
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
        DesktopLiveAction::SettingsGet => Ok(DesktopLiveResult::Settings(call_empty(
            client,
            CMD_SETTINGS_GET,
        )?)),
        DesktopLiveAction::SettingsUpdate(req) => Ok(DesktopLiveResult::Settings(call_json(
            client,
            CMD_SETTINGS_UPDATE,
            &req,
        )?)),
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
        DesktopLiveAction::IdDeviceAdd(req) => Ok(DesktopLiveResult::IdDeviceAdded(call_json(
            client,
            CMD_ID_DEVICE_ADD,
            &req,
        )?)),
        DesktopLiveAction::IdDeviceRevoke(req) => Ok(DesktopLiveResult::IdDeviceRevoked(
            call_json(client, CMD_ID_DEVICE_REVOKE, &req)?,
        )),
        DesktopLiveAction::IdLinkTv(req) => Ok(DesktopLiveResult::IdTvLinked(call_json(
            client,
            CMD_ID_LINK_TV,
            &req,
        )?)),
        DesktopLiveAction::IdFederationBind(req) => Ok(DesktopLiveResult::IdFederationBound(
            call_json(client, CMD_ID_FEDERATION_BIND, &req)?,
        )),
        DesktopLiveAction::IdFederationRevoke(req) => Ok(DesktopLiveResult::IdFederationRevoked(
            call_json(client, CMD_ID_FEDERATION_REVOKE, &req)?,
        )),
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
        call_empty(&mut client, CMD_ID_DEVICE_LIST)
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
        call_empty(&mut client, CMD_ID_FEDERATION_LIST)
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
        call_empty(&mut client, CMD_ID_PROFILE_LIST)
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
        call_json(&mut client, CMD_ID_DEVICE_ADD, req)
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
        call_json(&mut client, CMD_ID_FEDERATION_BIND, req)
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
}

#[cfg(unix)]
fn sanitize_market_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{00AD}'
                        | '\u{061C}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{2029}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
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
