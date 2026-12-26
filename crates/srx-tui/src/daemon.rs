//! Optional non-blocking `srxd` live-state sync bridge for `srx-tui`.

use crate::app::TuiApp;
use srx_kit::{SlashDispatchEnvelope, SwarmSlashCommand};
use srx_proto::{
    ActionRisk, ApprovalDecideReq, DispatchRecord, GateRecord, GateResolveReq, GateResolveResp,
    GateStatus, GraphBacklinksReq, GraphBacklinksResp, GraphNeighborsReq, GraphNeighborsResp,
    GraphPageListReq, GraphPageListResp, GraphQueryReq, GraphQueryResp, GraphReindexPathReq,
    GraphReindexPathResp, GraphResolveRefReq, GraphResolveRefResp, GraphStatusReq, GraphStatusResp,
    IndexStatusResp, LiveSessionInfo, LoopConfigDto, LoopStartRequest, LoopStartResponse,
    MailboxCheckReq, MailboxMessage, MailboxSendReq, MapRpcRequest, MapRpcResponse, McpCallReq,
    McpCallResp, McpGrantDto, McpGrantReq, McpGrantsListReq, McpGrantsListResp, McpProbeResp,
    McpRevokeReq, McpRevokeResp, McpStatusResp, OutlinerPatchFileReq, OutlinerPatchFileResp,
    PendingApprovalRecord, PlanListResponse, PlanMutationOp, PlanMutationResponse,
    PlanProposalApplyRequest, PlanProposalApplyResponse, PlanProposalBatch, PlanProposeRequest,
    PlanProposeResponse, RelayProbeResp, RelayStatusResp, RunCreateReq, RunRecord, RunUpdateReq,
    SessionKillReq, SessionReadReq, SessionReadResp, SessionSpawnReq, SessionWriteReq,
    SwarmEventSubscribeRequest, SwarmPushEvent, TaskListReq, TaskRecord, VerifySelfTestResp,
    VerifyStatusResp, WorkDispatchRequest, WorkDispatchResponse, WorkerStartReq, WorktreeCardState,
    WorktreeCardUpdateReq, WorktreeCreateReq, WorktreeDiffReq, WorktreeDiffResp, WorktreeRecord,
    WorktreeRemoveReq,
};
#[cfg(unix)]
use srx_proto::{
    CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_GATE_LIST, CMD_GATE_RESOLVE, CMD_GRAPH_BACKLINKS,
    CMD_GRAPH_NEIGHBORS, CMD_GRAPH_PAGE_LIST, CMD_GRAPH_QUERY, CMD_GRAPH_REINDEX_PATH,
    CMD_GRAPH_RESOLVE_REF, CMD_GRAPH_STATUS, CMD_ID_DEVICE_ADD, CMD_ID_DEVICE_LIST,
    CMD_ID_DEVICE_REVOKE, CMD_ID_FEDERATION_BIND, CMD_ID_FEDERATION_LIST, CMD_ID_FEDERATION_REVOKE,
    CMD_ID_LINK_TV, CMD_ID_PROFILE_LIST, CMD_ID_STATUS, CMD_INDEX_STATUS, CMD_MAILBOX_CHECK,
    CMD_MAILBOX_SEND, CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST, CMD_MCP_PROBE,
    CMD_MCP_REVOKE, CMD_MCP_STATUS, CMD_OUTLINER_PATCH_FILE, CMD_PING, CMD_PLAN_GRAPH,
    CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE,
    CMD_SESSION_KILL, CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_SPAWN, CMD_SESSION_WRITE,
    CMD_TASK_LIST, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS, CMD_WORKER_START, CMD_WORKTREE_CREATE,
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
        LocalRpcClient::connect(&sock, SocketPlane::Client)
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

    /// Sends a live chat prompt (or read-only `/btw` side question) to `srxd` (`CMD_CHAT_PROMPT`).
    #[cfg(unix)]
    pub fn send_chat_prompt(
        &self,
        prompt: &str,
        delivery: srx_proto::InboxDeliveryMode,
        btw: bool,
    ) -> Result<srx_proto::ChatPromptResp, String> {
        self.with_client(|client| {
            let sessions_raw = client
                .call_raw(srx_proto::CMD_CHAT_SESSION_LIST, Vec::new())
                .map_err(|e| e.to_string())?;
            let sessions: Vec<srx_proto::ChatSessionRecord> =
                serde_json::from_slice(&sessions_raw).map_err(|e| e.to_string())?;
            let session_id = if let Some(first) = sessions.first() {
                first.session_id.clone()
            } else {
                let create_raw = client
                    .call_raw(
                        srx_proto::CMD_CHAT_SESSION_CREATE,
                        serde_json::to_vec(&srx_proto::ChatSessionCreateReq::default())
                            .map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                let created: srx_proto::ChatSessionRecord =
                    serde_json::from_slice(&create_raw).map_err(|e| e.to_string())?;
                created.session_id
            };
            let req = srx_proto::ChatPromptReq {
                session_id,
                prompt: prompt.to_owned(),
                delivery,
                agent_mode: "Build".to_owned(),
                model_id: None,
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
        _prompt: &str,
        _delivery: srx_proto::InboxDeliveryMode,
        _btw: bool,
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

    /// Pulls live worktree, session, and approval state into `app` if `srxd` is reachable.
    #[cfg(unix)]
    pub fn sync_into(&mut self, app: &mut TuiApp) -> bool {
        let Some(mut client) = self.take_or_connect() else {
            return false;
        };
        if client.call_raw(srx_proto::CMD_PING, Vec::new()).is_err() {
            drop(client);
            let Ok(mut fresh) = self.connect_fresh() else {
                return false;
            };
            if fresh.call_raw(srx_proto::CMD_PING, Vec::new()).is_err() {
                return false;
            }
            client = fresh;
        }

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
            app.settings_model.default_thread_provider = s.default_thread_provider;
            app.settings_model.default_thread_env_mode = s.default_thread_env_mode;
            app.settings_model.default_prompt_delivery = s.default_prompt_delivery;
            app.settings_model.auto_checkpoint_per_turn = s.auto_checkpoint_per_turn;
            app.settings_model.default_pr_base_branch = s.default_pr_base_branch;
            app.settings_model.control_plane_port = s.control_plane_port;
            app.settings_model.control_plane_port_offset = s.control_plane_port_offset;
            app.settings_model.t3_untrusted_hooks_blocked = s.t3_untrusted_hooks_blocked;
            app.settings_model.require_approval_for_new_devices =
                s.require_approval_for_new_devices;
            app.settings_model.show_byo_quota_telemetry = s.show_byo_quota_telemetry;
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

    /// Sends `CMD_SESSION_SPAWN` (`0x0050`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn spawn_session(&self, req: &SessionSpawnReq) -> Result<LiveSessionInfo, String> {
        self.call_json(CMD_SESSION_SPAWN, req)
    }

    #[cfg(not(unix))]
    pub fn spawn_session(&self, _req: &SessionSpawnReq) -> Result<LiveSessionInfo, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_SESSION_READ` (`0x0053`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn read_session(&self, req: &SessionReadReq) -> Result<SessionReadResp, String> {
        self.call_json(CMD_SESSION_READ, req)
    }

    #[cfg(not(unix))]
    pub fn read_session(&self, _req: &SessionReadReq) -> Result<SessionReadResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_SESSION_WRITE` (`0x0052`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn write_session(&self, req: &SessionWriteReq) -> Result<(), String> {
        self.call_raw_ack(CMD_SESSION_WRITE, req)
    }

    #[cfg(not(unix))]
    pub fn write_session(&self, _req: &SessionWriteReq) -> Result<(), String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_SESSION_KILL` (`0x0055`) to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn kill_session(&self, req: &SessionKillReq) -> Result<(), String> {
        self.call_raw_ack(CMD_SESSION_KILL, req)
    }

    #[cfg(not(unix))]
    pub fn kill_session(&self, _req: &SessionKillReq) -> Result<(), String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Sends `CMD_APPROVAL_DECIDE` (`0x0061`) to `srxd`'s `client.sock`.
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

    /// Sends `CMD_GATE_LIST` (`0x004A`) to `srxd`'s `client.sock`.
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

    /// Sends `CMD_GATE_RESOLVE` (`0x0049`) to `srxd`'s `client.sock`.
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

    /// Sends `CMD_WORKER_START` to `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn start_worker(&self, req: &WorkerStartReq) -> Result<DispatchRecord, String> {
        self.call_json(CMD_WORKER_START, req)
    }

    #[cfg(not(unix))]
    pub fn start_worker(&self, _req: &WorkerStartReq) -> Result<DispatchRecord, String> {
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

    #[cfg(unix)]
    pub fn quota_summary(&self) -> Result<srx_proto::QuotaSummaryResp, String> {
        self.call_json_empty(srx_proto::rpc_kind::CMD_QUOTA_SUMMARY)
    }

    #[cfg(unix)]
    pub fn pool_status(&self) -> Result<srx_proto::PoolStatusResp, String> {
        self.call_json_empty(srx_proto::rpc_kind::CMD_POOL_STATUS)
    }

    #[cfg(unix)]
    pub fn pool_action(
        &self,
        req: &srx_proto::PoolActionReq,
    ) -> Result<srx_proto::PoolActionResp, String> {
        self.call_json(srx_proto::rpc_kind::CMD_POOL_ACTION, req)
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
    pub fn thread_archive(
        &self,
        req: &srx_proto::ThreadArchiveReq,
    ) -> Result<srx_proto::ThreadRecord, String> {
        self.call_json(srx_proto::CMD_THREAD_ARCHIVE, req)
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

    /// Executes a parsed swarm slash envelope against `srxd` and updates `app`.
    pub fn dispatch_swarm_into(
        &self,
        app: &mut TuiApp,
        env: &SlashDispatchEnvelope,
    ) -> Result<String, String> {
        match env.command {
            SwarmSlashCommand::Map | SwarmSlashCommand::Scout => {
                let resp = self.query_map(&MapRpcRequest {
                    query: env.args.topic.clone(),
                    max_depth: 4,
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

    #[cfg(not(unix))]
    pub fn outliner_patch_file(
        &self,
        _req: &OutlinerPatchFileReq,
    ) -> Result<OutlinerPatchFileResp, String> {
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
        self.call_empty_json(CMD_ID_DEVICE_LIST)
    }

    #[cfg(not(unix))]
    pub fn list_identity_devices(&self) -> Result<srx_proto::IdDeviceListResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_ID_FEDERATION_LIST` (`0x0D7D`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_identity_federation(&self) -> Result<srx_proto::IdFederationListResp, String> {
        self.call_empty_json(CMD_ID_FEDERATION_LIST)
    }

    #[cfg(not(unix))]
    pub fn list_identity_federation(&self) -> Result<srx_proto::IdFederationListResp, String> {
        Err("live UDS TUI client requires Unix".to_owned())
    }

    /// Queries `CMD_ID_PROFILE_LIST` (`0x0D7F`) from `srxd`'s `client.sock`.
    #[cfg(unix)]
    pub fn list_identity_profiles(&self) -> Result<srx_proto::IdProfileListResp, String> {
        self.call_empty_json(CMD_ID_PROFILE_LIST)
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
        self.call_json(CMD_ID_DEVICE_ADD, req)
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
        self.call_json(CMD_ID_FEDERATION_BIND, req)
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
                let parts: Vec<&str> = rest.split_whitespace().collect();
                let slug = parts
                    .first()
                    .copied()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "usage: /wt-create <slug> [branch] [base_ref]".to_owned())?;
                let branch = parts.get(1).copied().map(str::to_owned);
                let base_ref = parts.get(2).copied().map(str::to_owned);
                let rec = self.create_worktree(&WorktreeCreateReq {
                    slug: slug.to_owned(),
                    branch,
                    base_ref,
                    cow_seed: false,
                })?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let summary = app.scrub_text(&format!(
                    "[srxd] wt created id={} slug={} branch={} state={}",
                    rec.id,
                    rec.slug,
                    rec.branch,
                    rec.card_state.as_str()
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/wt-card" => {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() != 2 {
                    return Err(
                        "usage: /wt-card <worktree_id> <todo|in-progress|in-review|completed>"
                            .to_owned(),
                    );
                }
                let card_state = parse_worktree_card_state(parts[1])?;
                let rec = self.update_worktree_card(&WorktreeCardUpdateReq {
                    id: parts[0].to_owned(),
                    card_state,
                })?;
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
                let parts: Vec<&str> = rest.split_whitespace().collect();
                let id = parts
                    .first()
                    .copied()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "usage: /wt-remove <worktree_id> [--force]".to_owned())?;
                let force = parts.iter().skip(1).any(|p| *p == "--force");
                self.remove_worktree(&WorktreeRemoveReq {
                    id: id.to_owned(),
                    force,
                })?;
                let _ = Self::new(self.state_dir.clone()).sync_into(app);
                let summary = app.scrub_text(&format!("[srxd] wt removed id={id} force={force}"));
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
                let after_seq = match parts.get(1) {
                    Some(raw) => raw
                        .parse::<u64>()
                        .map_err(|_| format!("invalid after_seq '{raw}'"))?,
                    None => 0,
                };
                let resp = self.read_session(&SessionReadReq {
                    session_id: sid.to_owned(),
                    after_seq,
                    max_bytes: Some(4096),
                })?;
                let scrubbed = app.scrub_text(&resp.data_utf8);
                let single_line = sanitize_chat_excerpt(&scrubbed, 512);
                let summary = app.scrub_text(&format!(
                    "[srxd] pty read id={sid} next_seq={} alive={}: {single_line}",
                    resp.next_seq, resp.alive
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
                let mut it = rest.splitn(3, char::is_whitespace);
                let gate_id = it.next().filter(|s| !s.is_empty()).ok_or_else(|| {
                    "usage: /gate-resolve <gate_id> <decision> [note...]".to_owned()
                })?;
                let decision = it.next().filter(|s| !s.is_empty()).ok_or_else(|| {
                    "usage: /gate-resolve <gate_id> <decision> [note...]".to_owned()
                })?;
                let note = it
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let resp = self.resolve_gate(&GateResolveReq {
                    gate_id: gate_id.to_owned(),
                    actor: "tui-operator".to_owned(),
                    decision: decision.to_owned(),
                    note,
                })?;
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
                let task_count = if let Some(first_run) = runs.first() {
                    self.list_tasks(&first_run.id)
                        .map(|t| t.len())
                        .unwrap_or(0)
                } else {
                    0
                };
                let summary = app.scrub_text(&format!(
                    "[srxd] orca runs={} worktrees={} tasks_first_run={} (selectors: @all @idle @worktree:<id>)",
                    runs.len(),
                    worktrees.len(),
                    task_count
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/inbox" => {
                let mut it = rest.split_whitespace();
                let run_id = it
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "usage: /inbox <run_id> <recipient>".to_owned())?;
                let recipient = it
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "usage: /inbox <run_id> <recipient>".to_owned())?;
                let msgs = self.check_mailbox(&MailboxCheckReq {
                    run_id: run_id.to_owned(),
                    recipient: recipient.to_owned(),
                    mark_read: false,
                })?;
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
                    "[srxd] inbox run={run_id} to={recipient} count={}: {body}",
                    msgs.len()
                ));
                app.push_chat_line(&summary);
                Ok(summary)
            }
            "/inbox-send" => {
                let mut it = rest.splitn(3, char::is_whitespace);
                let run_id = it.next().filter(|s| !s.is_empty()).ok_or_else(|| {
                    "usage: /inbox-send <run_id> <recipient> <message>".to_owned()
                })?;
                let recipient = it.next().filter(|s| !s.is_empty()).ok_or_else(|| {
                    "usage: /inbox-send <run_id> <recipient> <message>".to_owned()
                })?;
                let message = it
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "usage: /inbox-send <run_id> <recipient> <message>".to_owned()
                    })?;
                let msg = self.send_mailbox(&MailboxSendReq {
                    run_id: run_id.to_owned(),
                    sender: "tui-operator".to_owned(),
                    recipient: recipient.to_owned(),
                    body: message.to_owned(),
                })?;
                let summary = app.scrub_text(&format!(
                    "[srxd] inbox sent id={} run={run_id} to={recipient}",
                    msg.id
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
            _ => Err(
                "usage: /wt-create, /wt-card, /wt-remove, /pty-spawn, /pty-write, /pty-read, /pty-kill, /approve, /deny, /gates, /gate-resolve, /orca, /inbox, /inbox-send, or /worker-start"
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
        "Use `srx worker start <run> <task> <agent> [--on <server>] [--inject <prompt>]` and `srx inbox ask` with `@all`, `@idle`, or `@worktree:<id>`.",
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
        "Create and resolve decision gates via `/gates <run_id>` and `/gate-resolve <gate_id> <decision>`.",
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

/// Parses `/worker-start <run_id> <task_id> <agent> [--on <server>] [--inject <prompt...>]`.
pub fn parse_worker_start_slash_args(rest: &str) -> Result<WorkerStartReq, String> {
    let usage =
        "usage: /worker-start <run_id> <task_id> <agent> [--on <server>] [--inject <prompt...>]";
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 3 {
        return Err(usage.to_owned());
    }
    let run_id = tokens[0].to_owned();
    let task_id = tokens[1].to_owned();
    let agent = tokens[2].to_owned();
    let mut target_server: Option<String> = None;
    let mut inject_prompt: Option<String> = None;
    let mut idx = 3;
    while idx < tokens.len() {
        match tokens[idx] {
            "--on" => {
                idx += 1;
                let server = tokens
                    .get(idx)
                    .copied()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| usage.to_owned())?;
                target_server = Some(server.to_owned());
                idx += 1;
            }
            "--inject" => {
                let prompt = tokens[idx + 1..].join(" ");
                if prompt.trim().is_empty() {
                    return Err(usage.to_owned());
                }
                inject_prompt = Some(prompt);
                break;
            }
            _ => return Err(format!("unknown flag '{}' — {usage}", tokens[idx])),
        }
    }
    Ok(WorkerStartReq {
        run_id,
        task_id,
        worktree_id: None,
        agent,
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

// Confined non-symlink bounded reader (`srx-tui` intentionally avoids depending on `srx-sys`).
#[allow(clippy::disallowed_methods)]
fn read_confined_skill_file(base: &Path, topic: &str) -> Option<String> {
    use std::io::Read;
    let skill_dir = base.join(topic);
    let skill_meta = std::fs::symlink_metadata(&skill_dir).ok()?;
    if skill_meta.file_type().is_symlink() || !skill_meta.file_type().is_dir() {
        return None;
    }
    let path = skill_dir.join("SKILL.md");
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_TUI_SKILL_BYTES
    {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        let nofollow = 0x0100;
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
        let nofollow = 0o400000;
        opts.custom_flags(nofollow);
    }
    let file = opts.open(&path).ok()?;
    let mut buf = String::new();
    file.take(MAX_TUI_SKILL_BYTES + 1)
        .read_to_string(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_TUI_SKILL_BYTES {
        return None;
    }
    Some(buf)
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

#[cfg(test)]
mod approval_binding_tests {
    use super::*;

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
        assert!(parse_worker_start_slash_args("run-1 task-2 claude --inject").is_err());
        assert!(parse_worker_start_slash_args("run-1 task-2 claude --bogus x").is_err());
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
        assert!(resolve_tui_skill_topic("missing-topic-xyz", None).is_err());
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
}
