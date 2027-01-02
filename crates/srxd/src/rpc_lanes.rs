//! Admission lanes for synchronous RPC handlers that run on blocking threads.
//!
//! A handler holds one permit of its lane while it runs. Lanes do not wait for each other.

use srx_proto::rpc_kind::{
    ACP_RANGE_END, ACP_RANGE_START, CMD_A2A_NEGOTIATION_STEP, CMD_AUDIT_ENVELOPE,
    CMD_CACHE_EXPLAIN, CMD_CACHE_LEASE_PIN, CMD_CHECKER_LIB_LIST, CMD_CHECKER_LIB_MUTATE,
    CMD_CLI_CATALOG_STATUS, CMD_CONFIG_EXPLAIN, CMD_CONTEXT_IR_EXPORT, CMD_CONTRACT_BATCH_ADVANCE,
    CMD_CONTRACT_BATCH_CREATE, CMD_CONTRACT_BATCH_REVERT, CMD_DELEGATED_ENVELOPE_DRY_RUN,
    CMD_DELEGATED_ENVELOPE_LIST, CMD_DELEGATED_ENVELOPE_MINT, CMD_DELEGATED_ENVELOPE_REVOKE,
    CMD_EDGE_ENDPOINT_DELETE, CMD_EDGE_ENDPOINT_LIST, CMD_EDGE_ENDPOINT_UPSERT,
    CMD_EVOLUTION_CANDIDATE_LIST, CMD_EVOLUTION_CANDIDATE_PROMOTE, CMD_EVOLUTION_FREEZE,
    CMD_GRANT_EXPLAIN, CMD_GRANT_LIST, CMD_GRANT_MINT, CMD_GRANT_RESERVE, CMD_GRANT_REVOKE,
    CMD_GRANT_SETTLE, CMD_HAVO_ESCAPE_RECORD, CMD_HAVO_SAMPLE_REPORT, CMD_HAVO_SUMMARY_GET,
    CMD_HOST_DISCOVERY_STATUS, CMD_HOST_USAGE_ROLLUP, CMD_LEASE_RELEASE, CMD_LEASE_REQUEST,
    CMD_LLM_POOL_HYDRATE, CMD_LLM_POOL_SYNC, CMD_LLM_SPEND, CMD_LORA_ADAPTER_LIST,
    CMD_LORA_ADAPTER_PROMOTE, CMD_LORA_JOB_SUBMIT, CMD_MN_TWIN_REPLAY_STEP,
    CMD_MN_TWIN_SNAPSHOT_DIFF, CMD_MN_TWIN_SPAWN, CMD_MN_TWIN_TEARDOWN, CMD_OUTBOX_DISCARD,
    CMD_OUTBOX_LIST, CMD_OUTBOX_PROMOTE, CMD_POOL_ACTION, CMD_POOL_STATUS, CMD_PRESSURE_UPDATE,
    CMD_PTC_RESUME, CMD_QUOTA_SUMMARY, CMD_RATIFY_PROPOSAL_DECIDE, CMD_RATIFY_PROPOSAL_LIST,
    CMD_REPLAY_BRANCH_FORK, CMD_REPLAY_TAPE_INSPECT, CMD_REPRO_BUNDLE_INGEST, CMD_REPRO_INSPECT,
    CMD_REPRO_RUN_OFFLINE, CMD_REPRO_SHADOW_REPLAY, CMD_REVIEW_DECIDE, CMD_REVIEW_FREEZE_AUTOCLEAR,
    CMD_RULE_INSPECT, CMD_RULE_LIST, CMD_RULE_PROMOTE, CMD_RULE_QUARANTINE,
    CMD_SPECULATE_DRAFT_DISCARD, CMD_SPECULATE_DRAFT_LIST, CMD_SPECULATE_DRAFT_OPEN,
    CMD_SPECULATE_FREEZE, CMD_SYMBOL_LEASE_STATUS, CMD_TASTE_EVENT_RECORD, CMD_TASTE_PRIOR_LIST,
    CMD_TASTE_PRIOR_MUTATE, CMD_XR_INTENT_LIST, CMD_XR_INTENT_STAGE, CMD_XR_SCENE_DELTA_GET,
    DAP_RANGE_END, DAP_RANGE_START, LSP_RANGE_END, LSP_RANGE_START, MANDRH_RANGE_END,
    MANDRH_RANGE_START, MCP_EXT_RANGE_END, MCP_EXT_RANGE_START, REVIEW_RANGE_END,
    REVIEW_RANGE_START, SCIP_RANGE_END, SCIP_RANGE_START, SDLC_RANGE_END, SDLC_RANGE_START,
    SWARM_LOOP_START, SWARM_WORK_DISPATCH,
};
use srx_proto::{
    CMD_APPROVAL_DECIDE, CMD_APPROVAL_DECIDE_SIGNED, CMD_APPROVAL_LIST, CMD_AUTOPILOT_EXPLAIN,
    CMD_CHAT_BACKEND_LIST, CMD_CHAT_INTERRUPT, CMD_CHAT_PROMPT, CMD_CHAT_SESSION_GET,
    CMD_CHAT_SESSION_LIST, CMD_CHAT_WORKER_EVENT, CMD_CHAT_WORKER_REGISTER, CMD_COLLAB_FOLLOW,
    CMD_COLLAB_JOIN, CMD_COLLAB_LEAVE, CMD_COLLAB_PEER_CURSORS, CMD_COLLAB_VOICE_STATE,
    CMD_CONFINEMENT_ACK_RECORD, CMD_DAEMON_DRAIN_RELOAD, CMD_DEEP_LINK_DISPATCH,
    CMD_DIFF_COMMENT_SEND, CMD_ENV_CONTROL, CMD_GRAPH_BACKLINKS, CMD_GRAPH_DATALOG_QUERY,
    CMD_GRAPH_FORCE_LAYOUT, CMD_GRAPH_NEIGHBORS, CMD_GRAPH_PAGE_LIST, CMD_GRAPH_QUERY,
    CMD_GRAPH_REINDEX_PATH, CMD_GRAPH_RESOLVE_REF, CMD_GRAPH_STATUS, CMD_INTERACTION_DECIDE,
    CMD_INTERACTION_ENQUEUE, CMD_INTERACTION_LIST, CMD_MCP_CALL, CMD_MCP_PROBE, CMD_PALETTE_QUERY,
    CMD_PALETTE_SUMMON, CMD_PING, CMD_SESSION_LIST, CMD_SESSION_OSC7501, CMD_SESSION_PIVOT_STATUS,
    CMD_SESSION_READ, CMD_SESSION_READ_V2, CMD_SESSION_RESIZE, CMD_SESSION_WRITE, CMD_SHUTDOWN,
    CMD_SRS_DUE_LIST, CMD_SRS_RECORD_REVIEW, CMD_USAGE_SUMMARY, CMD_WAKEUP_DELETE,
    CMD_WAKEUP_EXPLAIN, CMD_WAKEUP_LIST, CMD_WAKEUP_UPSERT, CMD_WORKTREE_DIFF,
    CMD_WORKTREE_DIFF_FILE, CMD_WORKTREE_DIFF_SUMMARY, CMD_WORKTREE_STATUS,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(unix, test))]
use std::time::Duration;
use tokio::sync::Semaphore;

/// Concurrent `CMD_PING` / `CMD_SHUTDOWN` handlers.
const CONTROL_LANE_PERMITS: u16 = 4;
/// Concurrent MCP handlers; small so hung MCP servers cannot exhaust blocking threads.
const MCP_LANE_PERMITS: u16 = 4;
/// Git reads are short and local; two lets one stall without stopping the other.
const GIT_LANE_PERMITS: u16 = 2;
/// Concurrent PTY read/write/list/resize operations isolated from `Serial`.
const PTY_LANE_PERMITS: u16 = 8;
/// Concurrent quota and credential-pool status/action operations isolated from `Serial`.
const QUOTA_LANE_PERMITS: u16 = 4;
/// Concurrent LSP and SCIP worker RPCs isolated from `Serial` (`ADR-0035`).
const LSP_LANE_PERMITS: u16 = 4;
/// Concurrent live DAP debug worker RPCs isolated from `Serial` (`ADR-0035`).
const DEBUG_LANE_PERMITS: u16 = 2;
/// Concurrent live ACP agent-turn RPCs isolated from `Serial` (`ADR-0035`).
const AGENT_LANE_PERMITS: u16 = 4;
/// Concurrent lazy `srx-index serve` graph RPCs isolated from `Serial`.
const INDEX_LANE_PERMITS: u16 = 2;
/// Concurrent durable bot/routine resume RPCs isolated from `Serial` (`design/bots.md`).
const ROUTINE_LANE_PERMITS: u16 = 2;
/// Concurrent `Mandrh` host substrate sandbox RPCs isolated from `Serial` (`ADR-0040`).
const SANDBOX_LANE_PERMITS: u16 = 2;
/// Concurrent review, receipt fetch, eval, and telemetry RPCs isolated from `Serial` (`ADR-0040`).
const REVIEW_LANE_PERMITS: u16 = 2;
/// Concurrent two-way SDLC connector RPCs isolated from `Serial` (`ADR-0040`).
const SDLC_LANE_PERMITS: u16 = 2;
/// Concurrent approval and interrupt RPCs isolated from blocking chat turns.
const SAFETY_LANE_PERMITS: u16 = 4;
/// Concurrent chat prompt and session query RPCs isolated from `Serial`.
const CHAT_LANE_PERMITS: u16 = 8;
/// Concurrent UI palette summon and deep-link ingress RPCs (`0x00F4..=0x00F6`).
const UI_INGRESS_LANE_PERMITS: u16 = 4;

/// The lane that admits one RPC kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    /// `CMD_PING` and `CMD_SHUTDOWN`. They read and drain the kernel and audit stores behind
    /// their mutexes, so they run beside the other lanes.
    Control,
    /// One permit: stateful handlers run one at a time, in admission order.
    Serial,
    /// One permit: `srx-llm` relay frames keep their mutual order. They touch only the kernel
    /// store, the audit store, and the last pressure level, each behind its mutex.
    Relay,
    /// MCP probe and call. Their state is behind `mcp_state`. When probes overlap, the probe
    /// that finishes last replaces earlier results. A revoke applies to the next call, not to
    /// a call that already runs.
    Mcp,
    /// `git status` and `git diff` with `--no-optional-locks`, so they take no index lock
    /// beside serial Git writers.
    Git,
    /// One permit: swarm runs do not overlap each other. Serial handlers (PTY, subagent,
    /// webview, and llama spawns) can run beside a swarm run; its memory cap ignores them.
    Swarm,
    /// Concurrent PTY I/O, resize, and listing isolated from slow `Serial` operations.
    Pty,
    /// Concurrent quota summaries and pool status/actions isolated from `Serial`.
    Quota,
    /// Lazy `srx-index serve` File Graph RPCs isolated from `Serial`.
    Index,
    /// Concurrent LSP and SCIP operations isolated from `Serial` (`ADR-0035`).
    Lsp,
    /// Concurrent DAP debug operations isolated from `Serial` (`ADR-0035`).
    Debug,
    /// Concurrent ACP agent turn operations isolated from `Serial` (`ADR-0035`).
    Agent,
    /// Concurrent durable routine resume operations isolated from `Serial` (`design/bots.md`).
    Routine,
    /// Concurrent `Mandrh` host substrate sandbox RPCs isolated from `Serial` (`ADR-0040`).
    Sandbox,
    /// Concurrent review, receipt fetch, eval, and telemetry RPCs isolated from `Serial` (`ADR-0040`).
    Review,
    /// Concurrent two-way SDLC connector RPCs isolated from `Serial` (`ADR-0040`).
    Sdlc,
    /// Concurrent approval and interrupt RPCs isolated from `Chat` and `Serial`.
    Safety,
    /// Concurrent chat prompt and session query RPCs isolated from `Serial`.
    Chat,
    /// Concurrent palette summon, deep-link dispatch, and palette query RPCs (`0x00F4..=0x00F6`).
    UiIngress,
}

impl Lane {
    pub const fn for_kind(kind: u16) -> Self {
        match kind {
            CMD_PING
            | CMD_SHUTDOWN
            | CMD_CHAT_BACKEND_LIST
            | CMD_COLLAB_JOIN
            | CMD_COLLAB_LEAVE
            | CMD_COLLAB_FOLLOW
            | CMD_COLLAB_VOICE_STATE
            | CMD_COLLAB_PEER_CURSORS
            | CMD_REPLAY_TAPE_INSPECT
            | CMD_OUTBOX_LIST
            | CMD_CONTEXT_IR_EXPORT
            | CMD_CACHE_EXPLAIN
            | CMD_RULE_LIST
            | CMD_RULE_INSPECT
            | CMD_REVIEW_FREEZE_AUTOCLEAR
            | CMD_CONTRACT_BATCH_REVERT
            | CMD_REPRO_INSPECT
            | CMD_MN_TWIN_TEARDOWN
            | CMD_SPECULATE_FREEZE
            | CMD_DELEGATED_ENVELOPE_REVOKE
            | CMD_EVOLUTION_FREEZE
            | CMD_DAEMON_DRAIN_RELOAD
            | CMD_SESSION_OSC7501
            | CMD_CONFINEMENT_ACK_RECORD => Self::Control,
            CMD_LEASE_REQUEST
            | CMD_LEASE_RELEASE
            | CMD_PRESSURE_UPDATE
            | CMD_LLM_POOL_SYNC
            | CMD_LLM_POOL_HYDRATE
            | CMD_LLM_SPEND
            | CMD_AUDIT_ENVELOPE
            | CMD_CACHE_LEASE_PIN
            | CMD_CHAT_WORKER_REGISTER
            | CMD_CHAT_WORKER_EVENT => Self::Relay,
            CMD_REPLAY_BRANCH_FORK
            | CMD_OUTBOX_PROMOTE
            | CMD_OUTBOX_DISCARD
            | CMD_RULE_PROMOTE
            | CMD_RULE_QUARANTINE
            | CMD_REVIEW_DECIDE
            | CMD_CONTRACT_BATCH_CREATE
            | CMD_CONTRACT_BATCH_ADVANCE
            | CMD_REPRO_BUNDLE_INGEST
            | CMD_REPRO_RUN_OFFLINE
            | CMD_WAKEUP_UPSERT
            | CMD_WAKEUP_LIST
            | CMD_WAKEUP_DELETE
            | CMD_WAKEUP_EXPLAIN
            | CMD_AUTOPILOT_EXPLAIN
            | CMD_ENV_CONTROL
            | CMD_DIFF_COMMENT_SEND
            | CMD_HAVO_SAMPLE_REPORT
            | CMD_TASTE_EVENT_RECORD
            | CMD_TASTE_PRIOR_MUTATE
            | CMD_HAVO_ESCAPE_RECORD
            | CMD_GRANT_MINT
            | CMD_GRANT_LIST
            | CMD_GRANT_REVOKE
            | CMD_GRANT_EXPLAIN
            | CMD_GRANT_RESERVE
            | CMD_GRANT_SETTLE
            | CMD_SPECULATE_DRAFT_OPEN
            | CMD_SPECULATE_DRAFT_DISCARD
            | CMD_CHECKER_LIB_MUTATE
            | CMD_DELEGATED_ENVELOPE_MINT
            | CMD_RATIFY_PROPOSAL_DECIDE
            | CMD_A2A_NEGOTIATION_STEP
            | CMD_LORA_JOB_SUBMIT
            | CMD_LORA_ADAPTER_PROMOTE
            | CMD_EVOLUTION_CANDIDATE_PROMOTE
            | CMD_EDGE_ENDPOINT_UPSERT
            | CMD_EDGE_ENDPOINT_LIST
            | CMD_EDGE_ENDPOINT_DELETE
            | CMD_CLI_CATALOG_STATUS => Self::Serial,
            CMD_MCP_PROBE | CMD_MCP_CALL | MCP_EXT_RANGE_START..=MCP_EXT_RANGE_END => Self::Mcp,
            LSP_RANGE_START..=LSP_RANGE_END | SCIP_RANGE_START..=SCIP_RANGE_END => Self::Lsp,
            DAP_RANGE_START..=DAP_RANGE_END => Self::Debug,
            CMD_INTERACTION_ENQUEUE | CMD_INTERACTION_LIST | CMD_INTERACTION_DECIDE => Self::Safety,
            ACP_RANGE_START..=ACP_RANGE_END => Self::Agent,
            CMD_MN_TWIN_SPAWN | CMD_MN_TWIN_REPLAY_STEP => Self::Sandbox,
            CMD_MN_TWIN_SNAPSHOT_DIFF => Self::Review,
            MANDRH_RANGE_START..=MANDRH_RANGE_END => Self::Sandbox,
            REVIEW_RANGE_START..=REVIEW_RANGE_END
            | CMD_REPRO_SHADOW_REPLAY
            | CMD_HAVO_SUMMARY_GET
            | CMD_TASTE_PRIOR_LIST
            | CMD_SPECULATE_DRAFT_LIST
            | CMD_CHECKER_LIB_LIST
            | CMD_DELEGATED_ENVELOPE_LIST
            | CMD_DELEGATED_ENVELOPE_DRY_RUN
            | CMD_RATIFY_PROPOSAL_LIST
            | CMD_LORA_ADAPTER_LIST
            | CMD_EVOLUTION_CANDIDATE_LIST
            | CMD_SYMBOL_LEASE_STATUS
            | CMD_XR_SCENE_DELTA_GET
            | CMD_XR_INTENT_STAGE
            | CMD_XR_INTENT_LIST => Self::Review,
            SDLC_RANGE_START..=SDLC_RANGE_END => Self::Sdlc,
            CMD_WORKTREE_STATUS
            | CMD_WORKTREE_DIFF
            | CMD_WORKTREE_DIFF_SUMMARY
            | CMD_WORKTREE_DIFF_FILE => Self::Git,
            SWARM_WORK_DISPATCH | SWARM_LOOP_START => Self::Swarm,
            CMD_PTC_RESUME => Self::Routine,
            CMD_SESSION_LIST | CMD_SESSION_READ | CMD_SESSION_READ_V2 | CMD_SESSION_WRITE
            | CMD_SESSION_RESIZE => Self::Pty,
            CMD_USAGE_SUMMARY
            | CMD_QUOTA_SUMMARY
            | CMD_POOL_STATUS
            | CMD_POOL_ACTION
            | CMD_HOST_DISCOVERY_STATUS
            | CMD_CONFIG_EXPLAIN
            | CMD_HOST_USAGE_ROLLUP => Self::Quota,
            CMD_GRAPH_STATUS
            | CMD_GRAPH_REINDEX_PATH
            | CMD_GRAPH_PAGE_LIST
            | CMD_GRAPH_BACKLINKS
            | CMD_GRAPH_RESOLVE_REF
            | CMD_GRAPH_QUERY
            | CMD_GRAPH_NEIGHBORS
            | CMD_GRAPH_DATALOG_QUERY
            | CMD_SRS_DUE_LIST
            | CMD_SRS_RECORD_REVIEW
            | CMD_GRAPH_FORCE_LAYOUT => Self::Index,
            CMD_APPROVAL_LIST
            | CMD_APPROVAL_DECIDE
            | CMD_APPROVAL_DECIDE_SIGNED
            | CMD_CHAT_INTERRUPT => Self::Safety,
            CMD_CHAT_PROMPT
            | CMD_CHAT_SESSION_LIST
            | CMD_CHAT_SESSION_GET
            | CMD_SESSION_PIVOT_STATUS => Self::Chat,
            CMD_PALETTE_SUMMON | CMD_DEEP_LINK_DISPATCH | CMD_PALETTE_QUERY => Self::UiIngress,
            _ => Self::Serial,
        }
    }
}

/// One semaphore per [`Lane`].
pub struct RpcLanes {
    control: Arc<Semaphore>,
    serial: Arc<Semaphore>,
    relay: Arc<Semaphore>,
    mcp: Arc<Semaphore>,
    git: Arc<Semaphore>,
    swarm: Arc<Semaphore>,
    pty: Arc<Semaphore>,
    quota: Arc<Semaphore>,
    index: Arc<Semaphore>,
    lsp: Arc<Semaphore>,
    debug: Arc<Semaphore>,
    agent: Arc<Semaphore>,
    routine: Arc<Semaphore>,
    sandbox: Arc<Semaphore>,
    review: Arc<Semaphore>,
    sdlc: Arc<Semaphore>,
    safety: Arc<Semaphore>,
    chat: Arc<Semaphore>,
    ui_ingress: Arc<Semaphore>,
    protocol_dispatches: [AtomicU64; 4],
    protocol_drops: [AtomicU64; 4],
}

fn protocol_lane_index(lane: Lane) -> Option<usize> {
    match lane {
        Lane::Mcp => Some(0),
        Lane::Lsp => Some(1),
        Lane::Debug => Some(2),
        Lane::Agent => Some(3),
        _ => None,
    }
}

impl Default for RpcLanes {
    fn default() -> Self {
        Self::new()
    }
}

impl RpcLanes {
    pub fn new() -> Self {
        Self {
            control: Arc::new(Semaphore::new(usize::from(CONTROL_LANE_PERMITS))),
            serial: Arc::new(Semaphore::new(1)),
            relay: Arc::new(Semaphore::new(1)),
            mcp: Arc::new(Semaphore::new(usize::from(MCP_LANE_PERMITS))),
            git: Arc::new(Semaphore::new(usize::from(GIT_LANE_PERMITS))),
            swarm: Arc::new(Semaphore::new(1)),
            pty: Arc::new(Semaphore::new(usize::from(PTY_LANE_PERMITS))),
            quota: Arc::new(Semaphore::new(usize::from(QUOTA_LANE_PERMITS))),
            index: Arc::new(Semaphore::new(usize::from(INDEX_LANE_PERMITS))),
            lsp: Arc::new(Semaphore::new(usize::from(LSP_LANE_PERMITS))),
            debug: Arc::new(Semaphore::new(usize::from(DEBUG_LANE_PERMITS))),
            agent: Arc::new(Semaphore::new(usize::from(AGENT_LANE_PERMITS))),
            routine: Arc::new(Semaphore::new(usize::from(ROUTINE_LANE_PERMITS))),
            sandbox: Arc::new(Semaphore::new(usize::from(SANDBOX_LANE_PERMITS))),
            review: Arc::new(Semaphore::new(usize::from(REVIEW_LANE_PERMITS))),
            sdlc: Arc::new(Semaphore::new(usize::from(SDLC_LANE_PERMITS))),
            safety: Arc::new(Semaphore::new(usize::from(SAFETY_LANE_PERMITS))),
            chat: Arc::new(Semaphore::new(usize::from(CHAT_LANE_PERMITS))),
            ui_ingress: Arc::new(Semaphore::new(usize::from(UI_INGRESS_LANE_PERMITS))),
            protocol_dispatches: std::array::from_fn(|_| AtomicU64::new(0)),
            protocol_drops: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Increments the dispatch counter when `lane` is one of the four protocol lanes.
    pub fn record_dispatch(&self, lane: Lane) {
        if let Some(idx) = protocol_lane_index(lane) {
            self.protocol_dispatches[idx].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increments the dropped counter when `lane` is one of the four protocol lanes.
    pub fn record_drop(&self, lane: Lane) {
        if let Some(idx) = protocol_lane_index(lane) {
            self.protocol_drops[idx].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns live dispatch, active permit depth, and drop counters for `mcp`, `lsp`, `dap`, and `acp`.
    pub fn protocol_lane_snapshot(&self) -> BTreeMap<String, srx_proto::ProtocolLaneCountersDto> {
        let mut out = BTreeMap::new();
        for (idx, key, lane, max_permits) in [
            (0usize, "mcp", Lane::Mcp, MCP_LANE_PERMITS),
            (1usize, "lsp", Lane::Lsp, LSP_LANE_PERMITS),
            (2usize, "dap", Lane::Debug, DEBUG_LANE_PERMITS),
            (3usize, "acp", Lane::Agent, AGENT_LANE_PERMITS),
        ] {
            let avail = self.semaphore(lane).available_permits() as u64;
            let queue_depth = u64::from(max_permits).saturating_sub(avail);
            out.insert(
                key.to_owned(),
                srx_proto::ProtocolLaneCountersDto {
                    connections_total: self.protocol_dispatches[idx].load(Ordering::Relaxed),
                    queue_depth,
                    dropped_total: self.protocol_drops[idx].load(Ordering::Relaxed),
                },
            );
        }
        out
    }

    pub const fn semaphore(&self, lane: Lane) -> &Arc<Semaphore> {
        match lane {
            Lane::Control => &self.control,
            Lane::Serial => &self.serial,
            Lane::Relay => &self.relay,
            Lane::Mcp => &self.mcp,
            Lane::Git => &self.git,
            Lane::Swarm => &self.swarm,
            Lane::Pty => &self.pty,
            Lane::Quota => &self.quota,
            Lane::Index => &self.index,
            Lane::Lsp => &self.lsp,
            Lane::Debug => &self.debug,
            Lane::Agent => &self.agent,
            Lane::Routine => &self.routine,
            Lane::Sandbox => &self.sandbox,
            Lane::Review => &self.review,
            Lane::Sdlc => &self.sdlc,
            Lane::Safety => &self.safety,
            Lane::Chat => &self.chat,
            Lane::UiIngress => &self.ui_ingress,
        }
    }

    /// Waits up to `budget` for every running handler outside the control lane, then closes
    /// all lanes. After a timeout, handlers that still run keep their threads; no lane admits
    /// new requests.
    #[cfg(any(unix, test))]
    pub(crate) async fn drain_then_close(&self, budget: Duration) {
        let lanes = [
            (&self.serial, 1),
            (&self.relay, 1),
            (&self.swarm, 1),
            (&self.mcp, MCP_LANE_PERMITS),
            (&self.git, GIT_LANE_PERMITS),
            (&self.pty, PTY_LANE_PERMITS),
            (&self.quota, QUOTA_LANE_PERMITS),
            (&self.index, INDEX_LANE_PERMITS),
            (&self.lsp, LSP_LANE_PERMITS),
            (&self.debug, DEBUG_LANE_PERMITS),
            (&self.agent, AGENT_LANE_PERMITS),
            (&self.routine, ROUTINE_LANE_PERMITS),
            (&self.sandbox, SANDBOX_LANE_PERMITS),
            (&self.review, REVIEW_LANE_PERMITS),
            (&self.sdlc, SDLC_LANE_PERMITS),
            (&self.safety, SAFETY_LANE_PERMITS),
            (&self.chat, CHAT_LANE_PERMITS),
            (&self.ui_ingress, UI_INGRESS_LANE_PERMITS),
        ];
        let mut held = Vec::with_capacity(lanes.len());
        let mut join_set = tokio::task::JoinSet::new();
        for (lane, permits) in lanes {
            let sem = Arc::clone(lane);
            join_set.spawn(async move { sem.acquire_many_owned(u32::from(permits)).await.ok() });
        }
        let _ = tokio::time::timeout(budget, async {
            while let Some(res) = join_set.join_next().await {
                if let Ok(Some(permit)) = res {
                    held.push(permit);
                }
            }
        })
        .await;
        join_set.abort_all();
        for (lane, _) in lanes {
            lane.close();
        }
        self.control.close();
        drop(held);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moved_commands_map_to_their_lanes() {
        // Given: the commands that left the serial lane, plus one stateful command.
        let cases = [
            (CMD_PING, Lane::Control),
            (CMD_SHUTDOWN, Lane::Control),
            (CMD_LEASE_REQUEST, Lane::Relay),
            (CMD_LEASE_RELEASE, Lane::Relay),
            (CMD_PRESSURE_UPDATE, Lane::Relay),
            (CMD_LLM_POOL_SYNC, Lane::Relay),
            (CMD_LLM_POOL_HYDRATE, Lane::Relay),
            (CMD_LLM_SPEND, Lane::Relay),
            (CMD_AUDIT_ENVELOPE, Lane::Relay),
            (CMD_MCP_PROBE, Lane::Mcp),
            (CMD_MCP_CALL, Lane::Mcp),
            (CMD_WORKTREE_STATUS, Lane::Git),
            (CMD_WORKTREE_DIFF, Lane::Git),
            (SWARM_WORK_DISPATCH, Lane::Swarm),
            (SWARM_LOOP_START, Lane::Swarm),
            (CMD_SESSION_LIST, Lane::Pty),
            (CMD_SESSION_READ, Lane::Pty),
            (CMD_SESSION_READ_V2, Lane::Pty),
            (CMD_SESSION_WRITE, Lane::Pty),
            (CMD_SESSION_RESIZE, Lane::Pty),
            (CMD_USAGE_SUMMARY, Lane::Quota),
            (CMD_QUOTA_SUMMARY, Lane::Quota),
            (CMD_POOL_STATUS, Lane::Quota),
            (CMD_POOL_ACTION, Lane::Quota),
            (CMD_GRAPH_STATUS, Lane::Index),
            (CMD_GRAPH_REINDEX_PATH, Lane::Index),
            (CMD_GRAPH_PAGE_LIST, Lane::Index),
            (CMD_GRAPH_BACKLINKS, Lane::Index),
            (CMD_GRAPH_RESOLVE_REF, Lane::Index),
            (CMD_GRAPH_QUERY, Lane::Index),
            (CMD_GRAPH_NEIGHBORS, Lane::Index),
            (CMD_GRAPH_DATALOG_QUERY, Lane::Index),
            (CMD_SRS_DUE_LIST, Lane::Index),
            (CMD_SRS_RECORD_REVIEW, Lane::Index),
            (CMD_GRAPH_FORCE_LAYOUT, Lane::Index),
            (MCP_EXT_RANGE_START, Lane::Mcp),
            (MCP_EXT_RANGE_END, Lane::Mcp),
            (LSP_RANGE_START, Lane::Lsp),
            (LSP_RANGE_END, Lane::Lsp),
            (SCIP_RANGE_START, Lane::Lsp),
            (SCIP_RANGE_END, Lane::Lsp),
            (DAP_RANGE_START, Lane::Debug),
            (DAP_RANGE_END, Lane::Debug),
            (ACP_RANGE_START, Lane::Agent),
            (ACP_RANGE_END, Lane::Agent),
            (MANDRH_RANGE_START, Lane::Sandbox),
            (MANDRH_RANGE_END, Lane::Sandbox),
            (REVIEW_RANGE_START, Lane::Review),
            (REVIEW_RANGE_END, Lane::Review),
            (SDLC_RANGE_START, Lane::Sdlc),
            (SDLC_RANGE_END, Lane::Sdlc),
            (CMD_PTC_RESUME, Lane::Routine),
            (CMD_APPROVAL_LIST, Lane::Safety),
            (CMD_APPROVAL_DECIDE, Lane::Safety),
            (CMD_APPROVAL_DECIDE_SIGNED, Lane::Safety),
            (CMD_INTERACTION_ENQUEUE, Lane::Safety),
            (CMD_INTERACTION_LIST, Lane::Safety),
            (CMD_INTERACTION_DECIDE, Lane::Safety),
            (CMD_CHAT_INTERRUPT, Lane::Safety),
            (CMD_CHAT_PROMPT, Lane::Chat),
            (CMD_CHAT_SESSION_LIST, Lane::Chat),
            (CMD_CHAT_SESSION_GET, Lane::Chat),
            (srx_proto::CMD_SESSION_PIVOT, Lane::Serial),
            (CMD_SESSION_PIVOT_STATUS, Lane::Chat),
            (CMD_SESSION_OSC7501, Lane::Control),
            (CMD_CONFINEMENT_ACK_RECORD, Lane::Control),
            (CMD_PALETTE_SUMMON, Lane::UiIngress),
            (CMD_DEEP_LINK_DISPATCH, Lane::UiIngress),
            (CMD_PALETTE_QUERY, Lane::UiIngress),
            (srx_proto::CMD_OUTLINER_PATCH_FILE, Lane::Serial),
            (srx_proto::CMD_OUTLINER_RENAME_PAGE, Lane::Serial),
            (srx_proto::CMD_OUTLINER_DELETE_PAGE, Lane::Serial),
            (srx_proto::CMD_WHITEBOARD_LOAD, Lane::Serial),
            (srx_proto::CMD_WHITEBOARD_PATCH, Lane::Serial),
            (srx_proto::CMD_PDF_ANNOTATION_LIST, Lane::Serial),
            (srx_proto::CMD_PDF_ANNOTATION_UPSERT, Lane::Serial),
            (srx_proto::CMD_WORKTREE_CREATE, Lane::Serial),
            (CMD_HAVO_SUMMARY_GET, Lane::Review),
            (CMD_HAVO_SAMPLE_REPORT, Lane::Serial),
            (CMD_TASTE_PRIOR_LIST, Lane::Review),
            (CMD_TASTE_EVENT_RECORD, Lane::Serial),
            (CMD_TASTE_PRIOR_MUTATE, Lane::Serial),
            (CMD_HAVO_ESCAPE_RECORD, Lane::Serial),
            (CMD_GRANT_MINT, Lane::Serial),
            (CMD_GRANT_LIST, Lane::Serial),
            (CMD_GRANT_REVOKE, Lane::Serial),
            (CMD_GRANT_EXPLAIN, Lane::Serial),
            (CMD_GRANT_RESERVE, Lane::Serial),
            (CMD_GRANT_SETTLE, Lane::Serial),
            (CMD_SPECULATE_DRAFT_LIST, Lane::Review),
            (CMD_SPECULATE_DRAFT_OPEN, Lane::Serial),
            (CMD_SPECULATE_DRAFT_DISCARD, Lane::Serial),
            (CMD_SPECULATE_FREEZE, Lane::Control),
            (CMD_CHECKER_LIB_LIST, Lane::Review),
            (CMD_CHECKER_LIB_MUTATE, Lane::Serial),
            (CMD_SYMBOL_LEASE_STATUS, Lane::Review),
            (CMD_HOST_DISCOVERY_STATUS, Lane::Quota),
            (CMD_CONFIG_EXPLAIN, Lane::Quota),
            (CMD_HOST_USAGE_ROLLUP, Lane::Quota),
            (CMD_DELEGATED_ENVELOPE_MINT, Lane::Serial),
            (CMD_DELEGATED_ENVELOPE_LIST, Lane::Review),
            (CMD_DELEGATED_ENVELOPE_DRY_RUN, Lane::Review),
            (CMD_DELEGATED_ENVELOPE_REVOKE, Lane::Control),
            (CMD_RATIFY_PROPOSAL_LIST, Lane::Review),
            (CMD_RATIFY_PROPOSAL_DECIDE, Lane::Serial),
            (CMD_A2A_NEGOTIATION_STEP, Lane::Serial),
            (CMD_LORA_JOB_SUBMIT, Lane::Serial),
            (CMD_LORA_ADAPTER_LIST, Lane::Review),
            (CMD_LORA_ADAPTER_PROMOTE, Lane::Serial),
            (CMD_EVOLUTION_CANDIDATE_LIST, Lane::Review),
            (CMD_EVOLUTION_CANDIDATE_PROMOTE, Lane::Serial),
            (CMD_EVOLUTION_FREEZE, Lane::Control),
            (CMD_XR_SCENE_DELTA_GET, Lane::Review),
            (CMD_XR_INTENT_STAGE, Lane::Review),
            (CMD_XR_INTENT_LIST, Lane::Review),
        ];

        // When / Then: each kind maps to its lane.
        for (kind, lane) in cases {
            assert_eq!(Lane::for_kind(kind), lane, "kind {kind:#06x}");
        }
    }

    #[tokio::test]
    async fn drain_then_close_waits_for_inflight_permit_and_closes_all_lanes() {
        let lanes = RpcLanes::new();
        let permit = Arc::clone(lanes.semaphore(Lane::Serial))
            .acquire_owned()
            .await
            .unwrap_or_else(|e| panic!("acquire serial permit: {e}"));

        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(permit);
        });

        let started = std::time::Instant::now();
        lanes.drain_then_close(Duration::from_secs(2)).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(20) && elapsed < Duration::from_secs(2),
            "unexpected drain duration: {elapsed:?}"
        );
        releaser
            .await
            .unwrap_or_else(|e| panic!("releaser panicked: {e}"));

        for lane in [
            Lane::Control,
            Lane::Serial,
            Lane::Relay,
            Lane::Mcp,
            Lane::Git,
            Lane::Swarm,
        ] {
            assert!(
                lanes.semaphore(lane).is_closed(),
                "lane {lane:?} must be closed after drain"
            );
            assert!(
                lanes.semaphore(lane).try_acquire().is_err(),
                "closed lane {lane:?} must reject admissions"
            );
        }
    }

    #[tokio::test]
    async fn drain_then_close_respects_budget_timeout_and_closes_lanes() {
        let lanes = RpcLanes::new();
        let _held = Arc::clone(lanes.semaphore(Lane::Mcp))
            .acquire_owned()
            .await
            .unwrap_or_else(|e| panic!("acquire mcp permit: {e}"));

        let started = std::time::Instant::now();
        lanes.drain_then_close(Duration::from_millis(60)).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "drain exceeded budget margin: {elapsed:?}"
        );
        assert!(lanes.semaphore(Lane::Mcp).is_closed());
        assert!(lanes.semaphore(Lane::Control).is_closed());
        assert!(lanes.semaphore(Lane::Routine).is_closed());
        assert!(lanes.semaphore(Lane::Sandbox).is_closed());
        assert!(lanes.semaphore(Lane::Review).is_closed());
        assert!(lanes.semaphore(Lane::Sdlc).is_closed());
        assert!(lanes.semaphore(Lane::Safety).is_closed());
        assert!(lanes.semaphore(Lane::Chat).is_closed());
    }

    #[test]
    fn convergence_lanes_enforce_two_permits_each() {
        let lanes = RpcLanes::new();
        for lane in [Lane::Sandbox, Lane::Review, Lane::Sdlc] {
            let p1 = lanes
                .semaphore(lane)
                .try_acquire()
                .unwrap_or_else(|e| panic!("permit 1 for {lane:?}: {e}"));
            let p2 = lanes
                .semaphore(lane)
                .try_acquire()
                .unwrap_or_else(|e| panic!("permit 2 for {lane:?}: {e}"));
            assert!(
                lanes.semaphore(lane).try_acquire().is_err(),
                "expected 2-permit cap for {lane:?}"
            );
            drop((p1, p2));
        }
    }

    #[test]
    fn routine_lane_does_not_block_serial_lane() {
        let lanes = RpcLanes::new();
        let serial_permit = lanes
            .semaphore(Lane::Serial)
            .try_acquire()
            .unwrap_or_else(|e| panic!("serial permit: {e}"));
        let r1 = lanes
            .semaphore(Lane::Routine)
            .try_acquire()
            .unwrap_or_else(|e| panic!("routine permit 1: {e}"));
        let r2 = lanes
            .semaphore(Lane::Routine)
            .try_acquire()
            .unwrap_or_else(|e| panic!("routine permit 2: {e}"));
        assert!(lanes.semaphore(Lane::Routine).try_acquire().is_err());
        drop(serial_permit);
        // Holding both Routine permits must not block Serial.
        let _serial_again = lanes
            .semaphore(Lane::Serial)
            .try_acquire()
            .unwrap_or_else(|e| panic!("serial while routine full: {e}"));
        drop((r1, r2));
    }

    #[test]
    fn safety_and_chat_lanes_do_not_deadlock_each_other_or_serial() {
        let lanes = RpcLanes::new();
        let mut chat_permits = Vec::new();
        for i in 0..CHAT_LANE_PERMITS {
            chat_permits.push(
                lanes
                    .semaphore(Lane::Chat)
                    .try_acquire()
                    .unwrap_or_else(|e| panic!("chat permit {i}: {e}")),
            );
        }
        assert!(
            lanes.semaphore(Lane::Chat).try_acquire().is_err(),
            "expected chat lane permit cap"
        );
        // Full Chat lane must not block Safety (interrupt/approval) or Serial.
        let safety_permit = lanes
            .semaphore(Lane::Safety)
            .try_acquire()
            .unwrap_or_else(|e| panic!("safety blocked by chat: {e}"));
        let serial_permit = lanes
            .semaphore(Lane::Serial)
            .try_acquire()
            .unwrap_or_else(|e| panic!("serial blocked by chat: {e}"));
        drop(chat_permits);
        drop(safety_permit);

        // Holding Serial must not block Chat or Safety.
        let _chat_again = lanes
            .semaphore(Lane::Chat)
            .try_acquire()
            .unwrap_or_else(|e| panic!("chat blocked by serial: {e}"));
        let _safety_again = lanes
            .semaphore(Lane::Safety)
            .try_acquire()
            .unwrap_or_else(|e| panic!("safety blocked by serial: {e}"));
        drop(serial_permit);
    }

    #[tokio::test]
    async fn drain_then_close_quiesces_other_lanes_while_serial_is_hung() {
        let lanes = Arc::new(RpcLanes::new());
        let _stuck_serial = Arc::clone(lanes.semaphore(Lane::Serial))
            .acquire_owned()
            .await
            .unwrap_or_else(|e| panic!("acquire serial permit: {e}"));

        let drain_lanes = Arc::clone(&lanes);
        let drainer = tokio::spawn(async move {
            drain_lanes
                .drain_then_close(Duration::from_millis(120))
                .await;
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        for lane in [
            Lane::Relay,
            Lane::Swarm,
            Lane::Mcp,
            Lane::Git,
            Lane::Safety,
            Lane::Chat,
        ] {
            assert!(
                lanes.semaphore(lane).try_acquire().is_err(),
                "expected {lane:?} to be quiesced while Serial is hung"
            );
        }
        let _ = drainer.await;
        assert!(lanes.semaphore(Lane::Serial).is_closed());
        assert!(lanes.semaphore(Lane::Chat).is_closed());
        assert!(lanes.semaphore(Lane::Control).is_closed());
    }

    #[test]
    fn protocol_lane_snapshot_tracks_dispatch_depth_and_drops() {
        let lanes = RpcLanes::new();
        lanes.record_dispatch(Lane::Mcp);
        lanes.record_dispatch(Lane::Lsp);
        lanes.record_dispatch(Lane::Debug);
        lanes.record_dispatch(Lane::Agent);
        lanes.record_dispatch(Lane::Serial);
        lanes.record_drop(Lane::Debug);
        lanes.record_drop(Lane::Control);

        let held_lsp = lanes
            .semaphore(Lane::Lsp)
            .try_acquire()
            .unwrap_or_else(|e| panic!("acquire lsp permit: {e}"));
        let snap = lanes.protocol_lane_snapshot();
        assert_eq!(snap.len(), 4);
        assert_eq!(snap["mcp"].connections_total, 1);
        assert_eq!(snap["mcp"].dropped_total, 0);
        assert_eq!(snap["lsp"].queue_depth, 1);
        assert_eq!(snap["dap"].connections_total, 1);
        assert_eq!(snap["dap"].dropped_total, 1);
        assert_eq!(snap["acp"].connections_total, 1);
        drop(held_lsp);
    }
}
