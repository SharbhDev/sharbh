//! Live `srxd` Unix-socket IPC client, read-only sync bridge, and ORCA-parity desktop actions.

use crate::shell::DesktopShell;
use serde::{Deserialize, Serialize};
use srx_kit::SurfaceError;
use srx_proto::{
    ApprovalDecideReq, GateCreateReq, GateListReq, GateRecord, GateResolveReq, GateResolveResp,
    IndexStatusResp, LiveSessionInfo, LoopStartRequest, LoopStartResponse, MapRpcRequest,
    MapRpcResponse, McpCallReq, McpCallResp, McpGrantDto, McpGrantReq, McpGrantsListReq,
    McpGrantsListResp, McpProbeReq, McpProbeResp, McpRevokeReq, McpRevokeResp, McpStatusResp,
    PairCreateReq, PairRevokeReq, PairedDeviceRecord, PendingApprovalRecord, PlanGetRequest,
    PlanGetResponse, PlanListResponse, PlanMutationOp, PlanMutationResponse,
    PlanProposalApplyRequest, PlanProposalApplyResponse, PlanProposeRequest, PlanProposeResponse,
    ProtoVersion, RelayProbeResp, RelayStatusResp, RunCreateReq, RunRecord, RunUpdateReq,
    SessionKillReq, SessionReadReq, SessionReadResp, SessionResizeReq, SessionSpawnReq,
    SessionWriteReq, SwarmEventSubscribeRequest, SwarmPushEvent, TaskCreateReq, TaskListReq,
    TaskRecord, VerifySelfTestResp, VerifyStatusResp, WorkDispatchRequest, WorkDispatchResponse,
    WorktreeApplyPatchReq, WorktreeApplyPatchResp, WorktreeCardUpdateReq, WorktreeCreateReq,
    WorktreeDiffReq, WorktreeDiffResp, WorktreeRecord, WorktreeRemoveReq,
};
#[cfg(unix)]
use srx_proto::{
    CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_BROWSER_ACT, CMD_BROWSER_ADD_TO_CHAT,
    CMD_BROWSER_LOGS, CMD_BROWSER_NAVIGATE, CMD_BROWSER_OPEN, CMD_BROWSER_SNAPSHOT,
    CMD_CUSTOMIZATION_LIST, CMD_EDITOR_AUDIT_SAVE, CMD_EDITOR_OPEN, CMD_EDITOR_WAIT_EVENT,
    CMD_GATE_CREATE, CMD_GATE_LIST, CMD_GATE_RESOLVE, CMD_ID_STATUS, CMD_INDEX_STATUS,
    CMD_LEARN_APPLY, CMD_LEARN_DRAFT, CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST,
    CMD_MCP_PROBE, CMD_MCP_REVOKE, CMD_MCP_STATUS, CMD_PAIR_APPROVE, CMD_PAIR_CREATE,
    CMD_PAIR_LIST, CMD_PAIR_REVOKE, CMD_PING, CMD_PLAN_GRAPH, CMD_RELAY_PROBE, CMD_RELAY_STATUS,
    CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE, CMD_SCHEDULE_CREATE, CMD_SCHEDULE_DELETE,
    CMD_SCHEDULE_LIST, CMD_SCHEDULE_RUN_NOW, CMD_SCHEDULE_TOGGLE, CMD_SESSION_FORK,
    CMD_SESSION_KILL, CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_RESIZE, CMD_SESSION_SPAWN,
    CMD_SESSION_WRITE, CMD_SETTINGS_GET, CMD_SETTINGS_UPDATE, CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST,
    CMD_SUBAGENT_MESSAGE, CMD_SUBAGENT_SPAWN, CMD_TASK_CREATE, CMD_TASK_LIST, CMD_THREAD_ARCHIVE,
    CMD_THREAD_CHECKPOINT_CREATE, CMD_THREAD_CHECKPOINT_REVERT, CMD_THREAD_CREATE,
    CMD_THREAD_HANDOFF, CMD_THREAD_LIST, CMD_THREAD_QUEUE_PUSH, CMD_THREAD_SWITCH_MODEL,
    CMD_USAGE_SUMMARY, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS, CMD_WORKTREE_APPLY_PATCH,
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
fn fetch_identity_status(
    client: &mut LocalRpcClient,
    egress_tier: Option<srx_proto::EgressTier>,
) -> srx_kit::IdentityStatusView {
    let Ok(bytes) = client.call_raw(CMD_ID_STATUS, Vec::new()) else {
        return srx_kit::IdentityStatusView::inactive();
    };
    let Ok(status) = serde_json::from_slice::<srx_proto::IdStatusResp>(&bytes) else {
        return srx_kit::IdentityStatusView::inactive();
    };
    srx_kit::IdentityStatusView::from_status_resp(&status, egress_tier)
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
}

/// Polls a local `srxd` daemon's `client.sock` for worktrees, sessions, and approvals.
#[derive(Debug, Clone)]
pub struct UiDaemonBridge {
    state_dir: PathBuf,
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

    /// Queries `srxd` over local IPC and returns an offline snapshot when unreachable.
    #[cfg(unix)]
    pub fn poll(&self) -> DaemonSnapshot {
        let sock = self.state_dir.join("client.sock");
        let Ok(mut client) = LocalRpcClient::connect(&sock, SocketPlane::Client) else {
            return DaemonSnapshot::default();
        };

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
            snapshot.pending_approvals = approvals.iter().filter(|a| a.status == "pending").count();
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
        snapshot.mesh_banner = fetch_mesh_banner(&mut client, snapshot.egress_tier);
        snapshot.identity_view = fetch_identity_status(&mut client, snapshot.egress_tier);
        snapshot
    }

    /// Lists installed plugins over `srxd` IPC (`0x0F01`, `FF-169`).
    #[cfg(unix)]
    pub fn list_plugins(&self) -> Result<srx_proto::PluginListResp, SurfaceError> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_LIST, Vec::new())
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_LIST JSON: {e}")))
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_EXPLAIN, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_EXPLAIN JSON: {e}")))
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_UI_SLOT_LIST, Vec::new())
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_UI_SLOT_LIST JSON: {e}")))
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_ENABLE, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_ENABLE JSON: {e}")))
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_DISABLE, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_DISABLE JSON: {e}")))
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(&srx_proto::PluginRevokeReq {
            target_kind: srx_proto::PluginRevocationTargetKind::PluginId,
            target_value: plugin_id.to_owned(),
            epoch,
            reason: reason.to_owned(),
            tap_id: "desktop-operator".to_owned(),
            expires_ns: None,
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_REVOKE, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_REVOKE JSON: {e}")))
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(&srx_proto::PluginActionReq {
            plugin_id: plugin_id.to_owned(),
        })
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_REMOVE, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_REMOVE JSON: {e}")))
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(rpc_kind::PLUGIN_APPROVE, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid PLUGIN_APPROVE JSON: {e}")))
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

    /// Searches verified marketplace snapshots or display shards over `srxd` IPC (`0x0F81`).
    #[cfg(unix)]
    pub fn search_marketplace(
        &self,
        req: &srx_proto::MarketSearchReq,
    ) -> Result<srx_proto::MarketSearchResp, SurfaceError> {
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(rpc_kind::MARKET_SEARCH, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let mut resp: srx_proto::MarketSearchResp = serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid MARKET_SEARCH JSON: {e}")))?;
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let bytes = client
            .call_raw(rpc_kind::MARKET_SHARD_LIST, Vec::new())
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let mut resp: srx_proto::MarketShardListResp = serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid MARKET_SHARD_LIST JSON: {e}")))?;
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(CMD_EDITOR_OPEN, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid CMD_EDITOR_OPEN JSON: {e}")))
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(CMD_EDITOR_WAIT_EVENT, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid CMD_EDITOR_WAIT_EVENT JSON: {e}")))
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
        let sock = self.state_dir.join("client.sock");
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| SurfaceError::Platform(format!("connect srxd failed: {e}")))?;
        let body = serde_json::to_vec(req).map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let bytes = client
            .call_raw(CMD_EDITOR_AUDIT_SAVE, body)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid CMD_EDITOR_AUDIT_SAVE JSON: {e}")))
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
    pub pending_approval_count: usize,
    pub open_gate_count: usize,
    pub egress_tier: Option<srx_proto::EgressTier>,
    pub proximity_view: srx_kit::ProximitySurfaceView,
    #[serde(default)]
    pub mesh_banner: srx_kit::MeshBannerState,
    #[serde(default)]
    pub identity_view: srx_kit::IdentityStatusView,
    #[serde(default)]
    pub plugins_safe_mode: bool,
    #[serde(default)]
    pub plugins: Vec<srx_proto::PluginSummaryDto>,
    #[serde(default)]
    pub plugin_slots: Vec<srx_proto::UiSlotTree>,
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
            pending_approval_count: 0,
            open_gate_count: 0,
            egress_tier: None,
            proximity_view: srx_kit::ProximitySurfaceView::disabled(),
            mesh_banner: srx_kit::MeshBannerState::disabled(),
            identity_view: srx_kit::IdentityStatusView::inactive(),
            plugins_safe_mode: false,
            plugins: Vec::new(),
            plugin_slots: Vec::new(),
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
    ListTasks(TaskListReq),
    ListGates(GateListReq),
    CreateGate(GateCreateReq),
    ResolveGate(GateResolveReq),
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
            | Self::SettingsGet => false,
            Self::ProposePlan(req) => !req.dry_run,
            Self::DispatchWork(req) => !req.dry_run,
            Self::StartLoop(req) => !req.dry_run,
            Self::CreateWorktree(_)
            | Self::UpdateWorktreeCard(_)
            | Self::RemoveWorktree(_)
            | Self::WorktreeApplyPatch(_)
            | Self::CreateRun(_)
            | Self::UpdateRun(_)
            | Self::CreateTask(_)
            | Self::CreateGate(_)
            | Self::ResolveGate(_)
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
            | Self::MeshIntent(_) => true,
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
        let (req_tx, req_rx) = std::sync::mpsc::channel::<(u64, DesktopLiveAction)>();
        let (resp_tx, resp_rx) =
            std::sync::mpsc::channel::<(u64, Result<DesktopLiveResult, SurfaceError>)>();
        let client = self.clone();
        let handle = std::thread::Builder::new()
            .name("srx-ui-ipc".to_owned())
            .spawn(move || {
                while let Ok((req_id, action)) = req_rx.recv() {
                    let res = client.execute(action);
                    if resp_tx.send((req_id, res)).is_err() {
                        break;
                    }
                }
            })
            .ok();
        DaemonWorker {
            req_tx: Some(req_tx),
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
        self.with_persistent_client(|client| execute_on_client(client, &action))
    }

    #[cfg(not(unix))]
    pub fn execute(&self, _action: DesktopLiveAction) -> Result<DesktopLiveResult, SurfaceError> {
        Err(SurfaceError::Platform(
            "live UDS desktop client requires Unix".to_owned(),
        ))
    }

    #[cfg(unix)]
    fn with_persistent_client<T, F>(&self, mut op: F) -> Result<T, SurfaceError>
    where
        F: FnMut(&mut LocalRpcClient) -> Result<T, SurfaceError>,
    {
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
                if had_cached {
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
        let sock = self.state_dir.join("client.sock");
        LocalRpcClient::connect(&sock, SocketPlane::Client).map_err(|e| {
            SurfaceError::Platform(format!("cannot connect to srxd at {}: {e}", sock.display()))
        })
    }
}

/// Non-blocking zero-`tokio` background worker for `DesktopLiveAction` calls.
pub struct DaemonWorker {
    req_tx: Option<std::sync::mpsc::Sender<(u64, DesktopLiveAction)>>,
    resp_rx: std::sync::mpsc::Receiver<(u64, Result<DesktopLiveResult, SurfaceError>)>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl DaemonWorker {
    /// Queues one action for execution on the background IPC thread.
    pub fn submit(&self, req_id: u64, action: DesktopLiveAction) -> Result<(), SurfaceError> {
        let Some(tx) = self.req_tx.as_ref() else {
            return Err(SurfaceError::Platform("daemon worker stopped".to_owned()));
        };
        tx.send((req_id, action))
            .map_err(|_| SurfaceError::Platform("daemon worker disconnected".to_owned()))
    }

    /// Pops one completed response without blocking the UI thread.
    pub fn try_recv(&self) -> Option<(u64, Result<DesktopLiveResult, SurfaceError>)> {
        self.resp_rx.try_recv().ok()
    }
}

impl Drop for DaemonWorker {
    fn drop(&mut self) {
        self.req_tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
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
    let proximity_view = match client.call_raw(rpc_kind::CMD_PROXIMITY_STATUS, Vec::new()) {
        Ok(bytes) => serde_json::from_slice::<ProximityStatusWire>(&bytes)
            .map(|wire| proximity_wire_to_view(&wire, egress_tier))
            .unwrap_or_else(|_| srx_kit::ProximitySurfaceView::disabled()),
        Err(_) => srx_kit::ProximitySurfaceView::disabled(),
    };
    let mesh_banner = fetch_mesh_banner(client, egress_tier);
    let identity_view = fetch_identity_status(client, egress_tier);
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
        pending_approval_count,
        open_gate_count,
        egress_tier,
        proximity_view,
        mesh_banner,
        identity_view,
        plugins_safe_mode,
        plugins,
        plugin_slots,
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
            &srx_proto::DiffCommentListReq { file_path },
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

    /// Queries `CMD_ID_STATUS` (`0x0D71`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn query_identity_status(&self) -> Result<srx_kit::IdentityStatusView, SurfaceError> {
        let mut client = self.connect()?;
        let status: srx_proto::IdStatusResp = call_empty(&mut client, CMD_ID_STATUS)?;
        Ok(srx_kit::IdentityStatusView::from_status_resp(
            &status,
            Some(status.egress_tier),
        ))
    }

    #[cfg(not(unix))]
    pub fn query_identity_status(&self) -> Result<srx_kit::IdentityStatusView, SurfaceError> {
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
