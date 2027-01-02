#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Resident `srxd` control-plane daemon (`< 50 MiB` idle RSS, `< 150 ms` cold start).

pub mod antigravity;
pub mod blob;
pub mod bots;
mod bundle;
pub mod checkers;
pub mod collab;
pub mod contracts;
pub mod cuj1;
pub mod dap;
pub mod deep_link;
pub mod delta;
pub mod discovery;
mod editor_worker;
pub mod envelopes;
pub mod eval;
pub mod evolution;
pub mod frontier;
pub mod handshake;
pub mod havo;
pub mod identity;
mod index_worker;
pub mod ingress;
mod lsp_worker;
pub mod mandrh_rpc;
pub mod mandrh_viewport;
pub mod market;
pub mod mcp_diag;
pub mod mesh;
mod modellist;
pub mod opencode;
pub mod orchestration;
mod pair_worker;
pub mod pivot;
pub mod proximity;
pub mod ptc;
pub mod ptc_crypto;
pub mod ptc_mcp;
pub mod pty_mgr;
pub mod repro;
pub mod restore;
pub mod review;
pub mod roam;
pub mod rpc_lanes;
pub mod sdlc;
pub mod server;
mod shell;
pub mod spaces;
pub mod speculate;
mod spend;
pub mod sup;
pub mod twin;
pub mod vault;
pub mod viewport;
pub mod workflow_parity;
pub mod xr;

pub use pty_mgr::pty_utf8_carry_flushes_total;
pub use srx_proto::{CMD_SESSION_READ_V2, SessionReadV2Req, SessionReadV2Resp};
pub use vault::{
    AutofillLease, FrameContext, HumanGestureToken, MAX_CONSUMED_GESTURES, MAX_GESTURE_TTL_MS,
    MAX_VAULT_CREDENTIAL_BYTES, MAX_VAULT_ENTRIES, MAX_VAULT_ORIGIN_BYTES,
    MAX_VAULT_PROFILE_ID_BYTES, TrustedChromeVault, VaultError, VaultOrigin, VaultProfileId,
};

pub use proximity::{
    PROXIMITY_DEFAULT_TTL_SECS, PROXIMITY_DISCLOSURE, PROXIMITY_HARD_PAYLOAD_BYTES,
    PROXIMITY_MAX_TTL_SECS, PROXIMITY_OVERSIZE_HINT, PROXIMITY_SOFT_PAYLOAD_BYTES,
    ProximityDisableReq, ProximityEnableReq, ProximityEnqueueReq, ProximityPairReq,
    ProximityPairResp, ProximityStatusDto, ProximitySupervisor, ProximityWorkerSyncReq,
    ProximityWorkerSyncResp, build_proximity_jail_plan,
};

use orchestration::OrchestrationStore;
use pty_mgr::LivePtyManager;
use serde::{Deserialize, Serialize};
use srx_kernel::{
    AuditCategory, AuditLedger, AuditOutboxEntry, BreakerConfig, ChangeId, ConfigResolver,
    DEFAULT_LOOP_MAX_GENERATIONS, DefaultConfigResolver, DefaultPlanEngine, FsMdmPolicyLoader,
    IdempotencyKey, LlmConfig, MAX_LOOP_GENERATIONS, MAX_TITLE_BYTES, MdmPolicyLoader,
    MemoryPressureSample, MicroUsd, OutboxRelay, OutboxSeq, PlanDepError, PlanEngine,
    PressureLevel, ResourceGrant, ResourceLeaseBroker, ResourcePriority, ResourceRequest,
    SecurityAxes, Sha256Digest, Sha384Digest, SwarmComputeReceiptInput, SwarmVerifyReceiptInput,
    TaskId, WORK_ATTEMPT_CAP, WorkDagPlanner, WorkerId, apply_dep_op_with_keys, apply_key_dep_edit,
    apply_task_edit, build_plan_edges, canonicalize_json_str, classify_pressure,
    compute_work_concurrency_cap, extract_plan_body_markdown, is_valid_plan_key,
    parse_plan_kind_str, parse_plan_priority_str, parse_plan_status_str, plan_kind_str,
    plan_priority_str, plan_status_str, set_llm_engine_in_toml, sync_readme_guarded_blocks, to_jcs,
    toml_to_jcs,
};
use srx_policy::{
    CEDAR_BASELINE_POLICIES_SRC, CEDAR_SCHEMA_SRC, CedarPolicyEngine, LinearSecretMatcher,
    MAX_COMBINED_OVERLAY_BYTES, MAX_ORG_MDM_V2_CEDAR_BYTES, MAX_ORG_SCOPE_BYTES, OrgLeaseGraceMode,
    OrgLeaseState, OrgQuorumTrustRoot, PolicyDecision, PolicyEngine, PolicyRequest, PolicyVerdict,
    ScrubStatus, SecretMatcher, evaluate_org_lease, inspect_cedar_policies, sha256_hex_lower,
    sha256_hex_lower_reader, validate_org_quorum_trust_root, verify_org_freeze_clear_v1,
    verify_org_freeze_v1, verify_org_mdm_v2, verify_org_quorum_rotate_v1,
};
use srx_proto::rpc_kind::{
    CMD_AUDIT_ENVELOPE, CMD_LEASE_RELEASE, CMD_LEASE_REQUEST, CMD_LEASE_STATUS,
    CMD_LLM_POOL_HYDRATE, CMD_LLM_POOL_SYNC, CMD_LLM_SPEND, CMD_POOL_ACTION, CMD_POOL_STATUS,
    CMD_PRESSURE_UPDATE, CMD_QUOTA_SUMMARY, CMD_UI_EFFECTS_YIELD,
};
use srx_proto::{
    ApprovalDecideReq, AutonomyMode, CapFlags, ClientHello, ComputeReceiptDto, EXT_TAG_TRACE_CTX,
    EgressTier, GateCreateReq, GateListReq, GateResolveReq, HyperplanWorkerRequest,
    HyperplanWorkerResponse, LlmEngineMode, LoopStartRequest, LoopStartResponse,
    LoopTickWorkerRequest, LoopTickWorkerResponse, MailboxCheckReq, MailboxSendReq, MapRpcNode,
    MapRpcRequest, MapRpcResponse, McpCallReq, McpGrantReq, McpGrantsListReq, McpProbeReq,
    McpRevokeReq, PairCreateReq, PairRevokeReq, PlanGetRequest, PlanGetResponse, PlanItemId,
    PlanItemSummary, PlanKind, PlanListItem, PlanListResponse, PlanMutationOp,
    PlanMutationResponse, PlanOp, PlanPriority, PlanProposalApplyRequest,
    PlanProposalApplyResponse, PlanProposalBatch, PlanProposalConflict, PlanProposalEntry,
    PlanProposeRequest, PlanProposeResponse, PlanScalarField, PlanStatus, ProtoVersion, Ready,
    ResetQuarantineRequest, ResourceGrantDto, ResourceRequestDto, RouteDecisionDto, RpcEnvelope,
    RunCreateReq, RunUpdateReq, SandboxTier, ServerHello, SessionId, SessionKillReq,
    SessionReadReq, SessionResizeReq, SessionSpawnReq, SessionWriteReq, SocketPlane,
    SwarmPushEvent, TaskCreateReq, TaskListReq, TaskUpdateReq, UiEffectsYieldAck,
    WorkDispatchRequest, WorkDispatchResponse, WorkTaskExecutionDto, WorkTaskSpec,
    WorkWaveWorkerRequest, WorkWaveWorkerResponse, WorkerDoneReq, WorkerHealthDto, WorkerListReq,
    WorkerStartReq, WorktreeApplyPatchReq, WorktreeCardUpdateReq, WorktreeCreateReq,
    WorktreeDiffReq, WorktreeRemoveReq, WorktreeStatusReq, decode_ext_tlv, rpc_kind,
};
pub use srx_proto::{
    AuditExportReq, AuditExportResp, AuditExportRowDto, AuditTableSummaryDto, BgTaskRollupEntry,
    BgTaskRollupKind, BgTasksSummaryReq, BgTasksSummaryResp, CMD_APPROVAL_DECIDE,
    CMD_APPROVAL_DECIDE_SIGNED, CMD_APPROVAL_LIST, CMD_AUDIT_EXPORT, CMD_AUTH_PROVIDER,
    CMD_BG_TASKS_SUMMARY, CMD_BROWSER_ACT, CMD_BROWSER_ADD_TO_CHAT, CMD_BROWSER_CLOSE,
    CMD_BROWSER_HISTORY, CMD_BROWSER_INPUT, CMD_BROWSER_LOGS, CMD_BROWSER_NAVIGATE,
    CMD_BROWSER_OPEN, CMD_BROWSER_RESIZE, CMD_BROWSER_SNAPSHOT, CMD_CHAT_COMPACT,
    CMD_CHAT_INBOX_CANCEL, CMD_CHAT_INTERRUPT, CMD_CHAT_PROMPT, CMD_CHAT_REVERT,
    CMD_CHAT_SESSION_CREATE, CMD_CHAT_SESSION_DELETE, CMD_CHAT_SESSION_EXPORT,
    CMD_CHAT_SESSION_GET, CMD_CHAT_SESSION_IMPORT, CMD_CHAT_SESSION_LIST, CMD_CHAT_SESSION_MOVE,
    CMD_CHAT_SESSION_UPDATE, CMD_COLLAB_ADD_PEER, CMD_COLLAB_FOLLOW, CMD_COLLAB_JOIN,
    CMD_COLLAB_LEAVE, CMD_COLLAB_P2P_INFO, CMD_COLLAB_PEER_CURSORS, CMD_COLLAB_VOICE_STATE,
    CMD_CONFIG_SHOW, CMD_CONFINEMENT_ACK_RECORD, CMD_CUSTOMIZATION_LIST, CMD_DAP_EVALUATE,
    CMD_DAP_SET_BREAKPOINTS, CMD_DAP_STACK_TRACE, CMD_DAP_START, CMD_DAP_STEP, CMD_DAP_STOP,
    CMD_DAP_VARIABLES, CMD_DELTA_BLAME, CMD_DELTA_COMMENT, CMD_DELTA_RECORD_OP, CMD_DELTA_REWIND,
    CMD_DELTA_SHARE, CMD_DELTA_SNAPSHOT, CMD_DELTA_WORKTREE_FORK, CMD_DELTA_WORKTREE_SWITCH,
    CMD_DESIGN_OVERLAY_STATE, CMD_DESIGN_SOURCEMAP_RESOLVE, CMD_DEVICE_APPROVAL_CHECK,
    CMD_DIAG_BUNDLE, CMD_DIFF_COMMENT_ADD, CMD_DIFF_COMMENT_LIST, CMD_DIFF_COMMENT_RESOLVE,
    CMD_DIFF_COMMENT_SEND, CMD_DOCTOR, CMD_EDITOR_APPLY, CMD_EDITOR_AUDIT_SAVE, CMD_EDITOR_CHUNK,
    CMD_EDITOR_COMMIT, CMD_EDITOR_OPEN, CMD_EDITOR_REVIEW, CMD_EDITOR_SAVE, CMD_EDITOR_UNDO,
    CMD_EDITOR_WAIT_EVENT, CMD_GATE_CREATE, CMD_GATE_LIST, CMD_GATE_RESOLVE, CMD_GRAPH_BACKLINKS,
    CMD_GRAPH_DATALOG_QUERY, CMD_GRAPH_FORCE_LAYOUT, CMD_GRAPH_NEIGHBORS, CMD_GRAPH_PAGE_LIST,
    CMD_GRAPH_QUERY, CMD_GRAPH_REINDEX_PATH, CMD_GRAPH_RESOLVE_REF, CMD_GRAPH_STATUS,
    CMD_HOOK_STATUS, CMD_ID_DEVICE_ADD, CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE,
    CMD_ID_FEDERATION_BIND, CMD_ID_FEDERATION_LIST, CMD_ID_FEDERATION_REVOKE, CMD_ID_INIT,
    CMD_ID_LINK_TV, CMD_ID_POLICY_APPLY, CMD_ID_PROFILE_LIST, CMD_ID_RECOVERY_EXPORT,
    CMD_ID_RECOVERY_ROTATE, CMD_ID_STATUS, CMD_ID_UNLINK, CMD_ID_VAULT_PURGE_CHUNK,
    CMD_ID_VAULT_SYNC, CMD_IDE_IMPORT_VSCODE, CMD_IDE_STATE, CMD_INDEX_STATUS,
    CMD_INLINE_EDIT_CANCEL, CMD_INLINE_EDIT_CHUNK, CMD_INLINE_EDIT_START, CMD_INTERACTION_DECIDE,
    CMD_INTERACTION_ENQUEUE, CMD_INTERACTION_LIST, CMD_LEARN_APPLY, CMD_LEARN_DRAFT,
    CMD_LSP_CODE_ACTIONS, CMD_LSP_COMPLETION, CMD_LSP_DEFINITION, CMD_LSP_DIAGNOSTICS,
    CMD_LSP_DID_CHANGE, CMD_LSP_DID_OPEN, CMD_LSP_DOC_SYMBOLS, CMD_LSP_FORMAT, CMD_LSP_HOVER,
    CMD_LSP_INLAY_HINTS, CMD_LSP_REFERENCES, CMD_LSP_RENAME, CMD_LSP_SIGNATURE_HELP, CMD_LSP_START,
    CMD_LSP_STOP, CMD_LSP_WORKSPACE_SYMBOLS, CMD_MACHINE_LIST, CMD_MACHINE_MANAGE,
    CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND, CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST,
    CMD_MCP_PROBE, CMD_MCP_REVOKE, CMD_MCP_STATUS, CMD_MEDIA_RENDER_PREVIEW, CMD_MEDIA_STAT_RANGE,
    CMD_ORG_FREEZE, CMD_ORG_FREEZE_CLEAR, CMD_ORG_MDM_RELOAD, CMD_ORG_QUORUM_ROTATE,
    CMD_OUTLINER_DELETE_PAGE, CMD_OUTLINER_PATCH_FILE, CMD_OUTLINER_RENAME_PAGE, CMD_PAIR_APPROVE,
    CMD_PAIR_CREATE, CMD_PAIR_EXCHANGE, CMD_PAIR_LIST, CMD_PAIR_REVOKE, CMD_PDF_ANNOTATION_LIST,
    CMD_PDF_ANNOTATION_UPSERT, CMD_PIN_SYNC, CMD_PING, CMD_PLAN_GRAPH, CMD_POLICY_BUNDLE_RELOAD,
    CMD_POLICY_EVAL, CMD_PROTOCOL_SURFACE_CLEAR_LSP, CMD_PROTOCOL_SURFACE_GET,
    CMD_PROTOCOL_SURFACE_INGEST, CMD_PUSH_CLEAR, CMD_PUSH_REGISTER, CMD_RELAY_PROBE,
    CMD_RELAY_STATUS, CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE, CMD_SCHEDULE_CREATE,
    CMD_SCHEDULE_DELETE, CMD_SCHEDULE_LIST, CMD_SCHEDULE_RUN_NOW, CMD_SCHEDULE_TOGGLE,
    CMD_SESSION_FORK, CMD_SESSION_KILL, CMD_SESSION_LIST, CMD_SESSION_OSC7501, CMD_SESSION_PIVOT,
    CMD_SESSION_PIVOT_STATUS, CMD_SESSION_READ, CMD_SESSION_RESIZE, CMD_SESSION_SPAWN,
    CMD_SESSION_WRITE, CMD_SETTINGS_GET, CMD_SETTINGS_UPDATE, CMD_SHUTDOWN, CMD_SRS_DUE_LIST,
    CMD_SRS_RECORD_REVIEW, CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST, CMD_SUBAGENT_MESSAGE,
    CMD_SUBAGENT_SPAWN, CMD_TASK_CREATE, CMD_TASK_LIST, CMD_TASK_UPDATE, CMD_THREAD_ARCHIVE,
    CMD_THREAD_CHECKPOINT_CREATE, CMD_THREAD_CHECKPOINT_LIST, CMD_THREAD_CHECKPOINT_REVERT,
    CMD_THREAD_CREATE, CMD_THREAD_HANDOFF, CMD_THREAD_LIST, CMD_THREAD_QUEUE_LIST,
    CMD_THREAD_QUEUE_PUSH, CMD_THREAD_SETTLE, CMD_THREAD_SWITCH_MODEL, CMD_THREAD_UNSETTLE,
    CMD_USAGE_SUMMARY, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS, CMD_VOICE_SESSION,
    CMD_WEBVIEW_HEALTH, CMD_WEBVIEW_RESTART, CMD_WHITEBOARD_LOAD, CMD_WHITEBOARD_PATCH,
    CMD_WORKER_DONE, CMD_WORKER_LIST, CMD_WORKER_START, CMD_WORKSPACE_FILE_LIST,
    CMD_WORKSPACE_FILE_READ, CMD_WORKTREE_APPLY_PATCH, CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE,
    CMD_WORKTREE_DIFF, CMD_WORKTREE_DIFF_FILE, CMD_WORKTREE_DIFF_SUMMARY, CMD_WORKTREE_LIST,
    CMD_WORKTREE_PR_DRAFT, CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE, CMD_WORKTREE_STATUS,
    CMD_WORKTREE_UPDATE_CARD, ChatSessionListReq, ChatSessionUpdateReq, DiagBundleDto,
    EDITOR_ACTOR_AGENT_OR_SCAN, EDITOR_ACTOR_HUMAN_EXPLICIT_CLI, EDITOR_ACTOR_HUMAN_INTERACTIVE_UI,
    EDITOR_EXIT_CLEAN_CLOSE, EDITOR_EXIT_CRASHED, EDITOR_EXIT_DISCARDED, EDITOR_EXIT_SIGNALED,
    EditorOpenRequest, EditorOpenResponse, EditorWaitEventRequest, EditorWaitEventResponse,
    EmergencyFreezeFrameV1, IdeImportVsCodeResp, IdeStateResp, IndexStatusResp,
    InlineEditCancelReq, InlineEditCancelResp, InlineEditChunkReq, InlineEditChunkResp,
    InlineEditProvenanceKind, InlineEditStartReq, InlineEditStartResp, MAX_ACTIVE_WAIT_FDS,
    MAX_EDITOR_OPEN_PATH_BYTES, MAX_EDITOR_OPEN_PATHS, MAX_INLINE_EDIT_CHUNK_BYTES,
    MAX_INLINE_EDIT_CONTEXT_BYTES, MAX_INLINE_EDIT_PROMPT_BYTES, MAX_INLINE_EDIT_SESSIONS,
    OrgFreezeClearReq, OrgFreezeStatusResp, OrgMdmEnvelopeV2, OrgQuorumRotateReq,
    ProtectedSaveAuditRequest, ProtectedSaveAuditResponse, ProtocolLaneCountersDto, RelayProbeResp,
    RelayStatusResp, VerifySelfTestResp, VerifyStatusResp, WAIT_ATTACH_TIMEOUT_MS, WaitHandleId,
};
use srx_sandbox::{DoctorReport, LocalSandboxProvider, run_doctor_probes};
use srx_store::{
    AuditExportQuery, AuditStore, AuditTable, ComputeReceiptRow, KernelStore, OrgPolicyStateRow,
    SqliteOutboxRelay,
};
use srx_sys::{AdvisoryFileLock, ConfinedDir, FileLock, NativeFs, OsClock, OsFs, SystemClock};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use thiserror::Error;

/// Current wire protocol version spoken by `srxd`.
pub const DAEMON_PROTO_VERSION: ProtoVersion = ProtoVersion::CURRENT;

/// Runtime startup configuration for `srxd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub workspace_root: PathBuf,
    pub cli_overrides_jcs: Option<String>,
    pub safe_mode: bool,
    pub no_plugins: bool,
    pub install_prefix: Option<PathBuf>,
}

impl DaemonConfig {
    /// Returns zero-config defaults safe with zero `.srx/` files and zero Docker.
    pub fn zero_config(state_dir: PathBuf, workspace_root: PathBuf) -> Self {
        Self {
            state_dir,
            workspace_root,
            cli_overrides_jcs: None,
            safe_mode: false,
            no_plugins: false,
            install_prefix: None,
        }
    }
}

/// Maximum accepted byte length for `state_dir/org-quorum-roots.json` (`64 KiB`).
const MAX_ORG_QUORUM_ROOTS_BYTES: u64 = 64 * 1024;
/// Maximum accepted byte length for `state_dir/org-overlays.json` (`1 MiB`).
const MAX_ORG_OVERLAYS_FILE_BYTES: u64 = MAX_COMBINED_OVERLAY_BYTES as u64;
/// Maximum number of `org_scope` entries stored in `org-quorum-roots.json` / `org-overlays.json`.
const MAX_ORG_QUORUM_ROOTS_ENTRIES: usize = 64;
const ORG_QUORUM_ROOTS_FILE: &str = "org-quorum-roots.json";
const ORG_QUORUM_PENDING_FILE: &str = "org-quorum-pending.json";
const ORG_OVERLAYS_FILE: &str = "org-overlays.json";

#[derive(Debug, Clone)]
struct PendingOrgRotation {
    effective_after_ns: i64,
    next_root: OrgQuorumTrustRoot,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgQuorumPendingFile {
    schema_ver: u32,
    pending: BTreeMap<String, OrgQuorumPendingDisk>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgQuorumPendingDisk {
    effective_after_ns: i64,
    next_root: OrgQuorumRootDisk,
}

fn pair_nonce_from_id(id: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(id.as_bytes()).into()
}

fn load_org_quorum_pending(
    state_dir: &Path,
) -> Result<BTreeMap<String, PendingOrgRotation>, DaemonError> {
    use std::io::Read;

    let path = state_dir.join(ORG_QUORUM_PENDING_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(DaemonError::Io(err.to_string())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DaemonError::Io(
            "org-quorum-pending.json must be a regular non-symlink file".to_owned(),
        ));
    }
    if meta.len() > MAX_ORG_QUORUM_ROOTS_BYTES {
        return Err(DaemonError::Config(format!(
            "org-quorum-pending.json exceeds {MAX_ORG_QUORUM_ROOTS_BYTES} byte limit"
        )));
    }
    let confined = ConfinedDir::open(state_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    let file = NativeFs
        .open_read_nofollow_under(&confined, ORG_QUORUM_PENDING_FILE)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let mut raw = Vec::new();
    file.take(MAX_ORG_QUORUM_ROOTS_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    if raw.len() as u64 > MAX_ORG_QUORUM_ROOTS_BYTES {
        return Err(DaemonError::Config(format!(
            "org-quorum-pending.json exceeds {MAX_ORG_QUORUM_ROOTS_BYTES} byte limit"
        )));
    }
    let disk: OrgQuorumPendingFile =
        serde_json::from_slice(&raw).map_err(|e| DaemonError::Config(e.to_string()))?;
    if disk.schema_ver != 1 {
        return Err(DaemonError::Config(format!(
            "unsupported org-quorum-pending schema_ver {}",
            disk.schema_ver
        )));
    }
    if disk.pending.len() > MAX_ORG_QUORUM_ROOTS_ENTRIES {
        return Err(DaemonError::Config(format!(
            "org-quorum-pending.json exceeds {MAX_ORG_QUORUM_ROOTS_ENTRIES} entries"
        )));
    }
    let mut out = BTreeMap::new();
    for (scope, entry) in disk.pending {
        validate_org_scope(&scope)?;
        let mut keys = BTreeMap::new();
        for (key_id, hex_key) in entry.next_root.keys {
            keys.insert(key_id, decode_hex_lower_32(&hex_key)?);
        }
        let next_root = OrgQuorumTrustRoot {
            signer_set_epoch: entry.next_root.signer_set_epoch,
            keys,
        };
        validate_org_quorum_trust_root(&next_root)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;
        out.insert(
            scope,
            PendingOrgRotation {
                effective_after_ns: entry.effective_after_ns,
                next_root,
            },
        );
    }
    Ok(out)
}

fn persist_org_quorum_pending(
    state_dir: &Path,
    pending: &BTreeMap<String, PendingOrgRotation>,
) -> Result<(), DaemonError> {
    use std::io::Write;

    if pending.len() > MAX_ORG_QUORUM_ROOTS_ENTRIES {
        return Err(DaemonError::Config(format!(
            "org-quorum-pending.json exceeds {MAX_ORG_QUORUM_ROOTS_ENTRIES} entries"
        )));
    }
    let dest = state_dir.join(ORG_QUORUM_PENDING_FILE);
    match std::fs::symlink_metadata(&dest) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(DaemonError::Io(
                "org-quorum-pending.json destination must not be a symlink".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(DaemonError::Io(err.to_string())),
    }
    let mut disk_pending = BTreeMap::new();
    for (scope, entry) in pending {
        validate_org_scope(scope)?;
        validate_org_quorum_trust_root(&entry.next_root)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;
        let mut keys = BTreeMap::new();
        for (key_id, bytes) in &entry.next_root.keys {
            keys.insert(key_id.clone(), hex_lower_bytes(bytes));
        }
        disk_pending.insert(
            scope.clone(),
            OrgQuorumPendingDisk {
                effective_after_ns: entry.effective_after_ns,
                next_root: OrgQuorumRootDisk {
                    signer_set_epoch: entry.next_root.signer_set_epoch,
                    keys,
                },
            },
        );
    }
    let payload = serde_json::to_vec(&OrgQuorumPendingFile {
        schema_ver: 1,
        pending: disk_pending,
    })
    .map_err(|e| DaemonError::Config(e.to_string()))?;
    if payload.len() as u64 > MAX_ORG_QUORUM_ROOTS_BYTES {
        return Err(DaemonError::Config(format!(
            "org-quorum-pending.json exceeds {MAX_ORG_QUORUM_ROOTS_BYTES} byte limit"
        )));
    }
    let tmp_path = state_dir.join(format!(".org-quorum-pending.{}.tmp", uuid::Uuid::now_v7()));
    let write_res = (|| -> Result<(), DaemonError> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        file.write_all(&payload)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            file.set_permissions(perms)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        }
        drop(file);
        std::fs::rename(&tmp_path, &dest).map_err(|e| DaemonError::Io(e.to_string()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgOverlaysFile {
    schema_ver: u32,
    overlays: BTreeMap<String, String>,
}

fn validate_org_forbid_overlay(scope: &str, payload: &str) -> Result<(), DaemonError> {
    validate_org_scope(scope)?;
    if payload.len() > MAX_ORG_MDM_V2_CEDAR_BYTES {
        return Err(DaemonError::Policy(format!(
            "org overlay for '{scope}' exceeds {MAX_ORG_MDM_V2_CEDAR_BYTES} bytes"
        )));
    }
    let metas = inspect_cedar_policies(payload).map_err(|e| DaemonError::Policy(e.to_string()))?;
    if metas.is_empty() {
        return Err(DaemonError::Policy(format!(
            "org overlay for '{scope}' must contain at least one forbid statement"
        )));
    }
    for meta in metas {
        if !meta.is_forbid {
            return Err(DaemonError::Policy(format!(
                "org overlay for '{scope}' rejects non-forbid statement '{}'",
                meta.id
            )));
        }
    }
    Ok(())
}

fn load_org_overlays(state_dir: &Path) -> Result<BTreeMap<String, String>, DaemonError> {
    use std::io::Read;

    let path = state_dir.join(ORG_OVERLAYS_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(DaemonError::Io(err.to_string())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DaemonError::Io(
            "org-overlays.json must be a regular non-symlink file".to_owned(),
        ));
    }
    if meta.len() > MAX_ORG_OVERLAYS_FILE_BYTES {
        return Err(DaemonError::Config(format!(
            "org-overlays.json exceeds {MAX_ORG_OVERLAYS_FILE_BYTES} byte limit"
        )));
    }
    let confined = ConfinedDir::open(state_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    let file = NativeFs
        .open_read_nofollow_under(&confined, ORG_OVERLAYS_FILE)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let mut raw = Vec::new();
    file.take(MAX_ORG_OVERLAYS_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    if raw.len() as u64 > MAX_ORG_OVERLAYS_FILE_BYTES {
        return Err(DaemonError::Config(format!(
            "org-overlays.json exceeds {MAX_ORG_OVERLAYS_FILE_BYTES} byte limit"
        )));
    }
    let disk: OrgOverlaysFile =
        serde_json::from_slice(&raw).map_err(|e| DaemonError::Config(e.to_string()))?;
    if disk.schema_ver != 1 {
        return Err(DaemonError::Config(format!(
            "unsupported org-overlays schema_ver {}",
            disk.schema_ver
        )));
    }
    if disk.overlays.len() > MAX_ORG_QUORUM_ROOTS_ENTRIES {
        return Err(DaemonError::Config(format!(
            "org-overlays.json exceeds {MAX_ORG_QUORUM_ROOTS_ENTRIES} entries"
        )));
    }
    for (scope, payload) in &disk.overlays {
        validate_org_forbid_overlay(scope, payload)?;
    }
    Ok(disk.overlays)
}

fn persist_org_overlays(
    state_dir: &Path,
    overlays: &BTreeMap<String, String>,
) -> Result<(), DaemonError> {
    use std::io::Write;

    if overlays.len() > MAX_ORG_QUORUM_ROOTS_ENTRIES {
        return Err(DaemonError::Config(format!(
            "org-overlays.json exceeds {MAX_ORG_QUORUM_ROOTS_ENTRIES} entries"
        )));
    }
    let dest = state_dir.join(ORG_OVERLAYS_FILE);
    match std::fs::symlink_metadata(&dest) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(DaemonError::Io(
                "org-overlays.json destination must not be a symlink".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(DaemonError::Io(err.to_string())),
    }
    for (scope, payload) in overlays {
        validate_org_forbid_overlay(scope, payload)?;
    }
    let payload = serde_json::to_vec(&OrgOverlaysFile {
        schema_ver: 1,
        overlays: overlays.clone(),
    })
    .map_err(|e| DaemonError::Config(e.to_string()))?;
    if payload.len() as u64 > MAX_ORG_OVERLAYS_FILE_BYTES {
        return Err(DaemonError::Config(format!(
            "org-overlays.json exceeds {MAX_ORG_OVERLAYS_FILE_BYTES} byte limit"
        )));
    }
    let tmp_path = state_dir.join(format!(".org-overlays.{}.tmp", uuid::Uuid::now_v7()));
    let write_res = (|| -> Result<(), DaemonError> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        file.write_all(&payload)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            file.set_permissions(perms)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        }
        drop(file);
        std::fs::rename(&tmp_path, &dest).map_err(|e| DaemonError::Io(e.to_string()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn is_org_grace_tightened_action(action: &str) -> bool {
    matches!(
        action,
        "EgressHttp"
            | "InjectSecret"
            | "InstallPlugin"
            | "CallMcp"
            | "CallA2a"
            | "ApproveRepoPlugin"
            | "FetchBlob"
            | "SeedBlob"
            | "DispatchMeshJob"
            | "OffloadInference"
            | "ServeInferenceShard"
            | "ForcePush"
    )
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgQuorumRootsFile {
    schema_ver: u32,
    roots: BTreeMap<String, OrgQuorumRootDisk>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgQuorumRootDisk {
    signer_set_epoch: u64,
    keys: BTreeMap<String, String>,
}

fn validate_org_scope(scope: &str) -> Result<(), DaemonError> {
    if scope.is_empty() || scope.len() > MAX_ORG_SCOPE_BYTES || scope != scope.trim() {
        return Err(DaemonError::BadRequest(format!(
            "org_scope must be 1..={MAX_ORG_SCOPE_BYTES} bytes without outer whitespace"
        )));
    }
    if scope.chars().any(srx_proto::is_invisible_or_control) {
        return Err(DaemonError::BadRequest(
            "org_scope contains control or invisible format characters".to_owned(),
        ));
    }
    Ok(())
}

fn hex_lower_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_lower_32(raw: &str) -> Result<[u8; 32], DaemonError> {
    if raw.len() != 64 {
        return Err(DaemonError::Config(
            "org-quorum-roots key must be 64 lowercase hex characters".to_owned(),
        ));
    }
    let src = raw.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = match src[idx * 2] {
            b'0'..=b'9' => src[idx * 2] - b'0',
            b'a'..=b'f' => src[idx * 2] - b'a' + 10,
            _ => {
                return Err(DaemonError::Config(
                    "org-quorum-roots key must use lowercase hex digits".to_owned(),
                ));
            }
        };
        let lo = match src[idx * 2 + 1] {
            b'0'..=b'9' => src[idx * 2 + 1] - b'0',
            b'a'..=b'f' => src[idx * 2 + 1] - b'a' + 10,
            _ => {
                return Err(DaemonError::Config(
                    "org-quorum-roots key must use lowercase hex digits".to_owned(),
                ));
            }
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn load_org_quorum_roots(
    state_dir: &Path,
) -> Result<BTreeMap<String, OrgQuorumTrustRoot>, DaemonError> {
    use std::io::Read;

    let path = state_dir.join(ORG_QUORUM_ROOTS_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(DaemonError::Io(err.to_string())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DaemonError::Io(
            "org-quorum-roots.json must be a regular non-symlink file".to_owned(),
        ));
    }
    if meta.len() > MAX_ORG_QUORUM_ROOTS_BYTES {
        return Err(DaemonError::Config(format!(
            "org-quorum-roots.json exceeds {MAX_ORG_QUORUM_ROOTS_BYTES} byte limit"
        )));
    }
    let confined = ConfinedDir::open(state_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    let file = NativeFs
        .open_read_nofollow_under(&confined, ORG_QUORUM_ROOTS_FILE)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let mut raw = Vec::new();
    file.take(MAX_ORG_QUORUM_ROOTS_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    if raw.len() as u64 > MAX_ORG_QUORUM_ROOTS_BYTES {
        return Err(DaemonError::Config(format!(
            "org-quorum-roots.json exceeds {MAX_ORG_QUORUM_ROOTS_BYTES} byte limit"
        )));
    }

    let disk: OrgQuorumRootsFile =
        serde_json::from_slice(&raw).map_err(|e| DaemonError::Config(e.to_string()))?;
    if disk.schema_ver != 1 {
        return Err(DaemonError::Config(format!(
            "unsupported org-quorum-roots schema_ver {}",
            disk.schema_ver
        )));
    }
    if disk.roots.len() > MAX_ORG_QUORUM_ROOTS_ENTRIES {
        return Err(DaemonError::Config(format!(
            "org-quorum-roots.json exceeds {MAX_ORG_QUORUM_ROOTS_ENTRIES} entries"
        )));
    }

    let mut out = BTreeMap::new();
    for (scope, entry) in disk.roots {
        validate_org_scope(&scope)?;
        let mut keys = BTreeMap::new();
        for (key_id, hex_key) in entry.keys {
            keys.insert(key_id, decode_hex_lower_32(&hex_key)?);
        }
        let root = OrgQuorumTrustRoot {
            signer_set_epoch: entry.signer_set_epoch,
            keys,
        };
        validate_org_quorum_trust_root(&root).map_err(|e| DaemonError::Policy(e.to_string()))?;
        out.insert(scope, root);
    }
    Ok(out)
}

fn persist_org_quorum_roots(
    state_dir: &Path,
    roots: &BTreeMap<String, OrgQuorumTrustRoot>,
) -> Result<(), DaemonError> {
    use std::io::Write;

    if roots.len() > MAX_ORG_QUORUM_ROOTS_ENTRIES {
        return Err(DaemonError::Config(format!(
            "org-quorum-roots.json exceeds {MAX_ORG_QUORUM_ROOTS_ENTRIES} entries"
        )));
    }
    let dest = state_dir.join(ORG_QUORUM_ROOTS_FILE);
    match std::fs::symlink_metadata(&dest) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(DaemonError::Io(
                "org-quorum-roots.json destination must not be a symlink".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(DaemonError::Io(err.to_string())),
    }

    let mut disk_roots = BTreeMap::new();
    for (scope, root) in roots {
        validate_org_scope(scope)?;
        validate_org_quorum_trust_root(root).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let mut keys = BTreeMap::new();
        for (key_id, bytes) in &root.keys {
            keys.insert(key_id.clone(), hex_lower_bytes(bytes));
        }
        disk_roots.insert(
            scope.clone(),
            OrgQuorumRootDisk {
                signer_set_epoch: root.signer_set_epoch,
                keys,
            },
        );
    }
    let payload = serde_json::to_vec(&OrgQuorumRootsFile {
        schema_ver: 1,
        roots: disk_roots,
    })
    .map_err(|e| DaemonError::Config(e.to_string()))?;
    if payload.len() as u64 > MAX_ORG_QUORUM_ROOTS_BYTES {
        return Err(DaemonError::Config(format!(
            "org-quorum-roots.json exceeds {MAX_ORG_QUORUM_ROOTS_BYTES} byte limit"
        )));
    }

    let tmp_path = state_dir.join(format!(".org-quorum-roots.{}.tmp", uuid::Uuid::now_v7()));
    let write_res = (|| -> Result<(), DaemonError> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        file.write_all(&payload)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            file.set_permissions(perms)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        }
        drop(file);
        std::fs::rename(&tmp_path, &dest).map_err(|e| DaemonError::Io(e.to_string()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Maximum accepted byte size for streaming `srx-advisory.db` digest probing (`512 MiB`).
const MAX_ADVISORY_DB_BYTES: u64 = 512 * 1024 * 1024;

/// Appends one timestamped event line to `state_dir/srxd.log`, scrubbing secrets.
///
/// The writer adds the timestamp, keeps the file at `0o600`, and rotates it when it grows past
/// the bound. A write error never stops the daemon. Callers pass one short line from a fixed set.
pub fn log_daemon_event(state_dir: &Path, message: &str) {
    let matcher = LinearSecretMatcher::new();
    let scrub = |line: &str| matcher.redact(line).0;
    let log = srx_sys::RotatingPrivateLog::for_state_dir(state_dir);
    let _ = log.append_line(message, Some(&scrub));
}

/// Returns the SHA-256 hex digest of the compiled baseline `Cedar` schema and policy bundle.
pub fn baseline_policy_bundle_sha256() -> String {
    let mut bytes =
        Vec::with_capacity(CEDAR_SCHEMA_SRC.len() + 4 + CEDAR_BASELINE_POLICIES_SRC.len());
    bytes.extend_from_slice(CEDAR_SCHEMA_SRC.as_bytes());
    bytes.extend_from_slice(b"\n--\n");
    bytes.extend_from_slice(CEDAR_BASELINE_POLICIES_SRC.as_bytes());
    sha256_hex_lower(&bytes)
}

fn strip_jsonc_comments_and_trailing_commas(input: &str) -> String {
    let mut no_comments = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let mut in_string = false;
    let mut escape = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            no_comments.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                if chars[i] == '\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        no_comments.push(ch);
        i += 1;
    }

    let mut out = String::with_capacity(no_comments.len());
    let stripped: Vec<char> = no_comments.chars().collect();
    let mut j = 0usize;
    let mut in_str = false;
    let mut esc = false;
    while j < stripped.len() {
        let ch = stripped[j];
        if in_str {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            j += 1;
            continue;
        }
        if ch == ',' {
            let mut k = j + 1;
            while k < stripped.len() && stripped[k].is_whitespace() {
                k += 1;
            }
            if k < stripped.len() && matches!(stripped[k], '}' | ']') {
                j += 1;
                continue;
            }
        }
        out.push(ch);
        j += 1;
    }
    out
}

fn probe_advisory_db_sha256(state_dir: &Path) -> Result<Option<String>, DaemonError> {
    let path = state_dir.join("srx-advisory.db");
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(DaemonError::Io(err.to_string())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DaemonError::Io(
            "srx-advisory.db must be a regular non-symlink file".to_owned(),
        ));
    }
    if meta.len() > MAX_ADVISORY_DB_BYTES {
        return Err(DaemonError::Io(format!(
            "srx-advisory.db exceeds {MAX_ADVISORY_DB_BYTES} byte limit"
        )));
    }
    let confined = ConfinedDir::open(state_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    let mut file = NativeFs
        .open_read_nofollow_under(&confined, "srx-advisory.db")
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let (digest, _) = sha256_hex_lower_reader(&mut file, MAX_ADVISORY_DB_BYTES)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    Ok(Some(digest))
}

/// Atomically imports `src` into `state_dir/advisory-cas/<sha256>.db` (`0400` on Unix)
/// and swaps `state_dir/srx-advisory.db` using `O_NOFOLLOW` streaming verification (`SEAM-01`).
pub fn import_advisory_db_atomic(
    state_dir: &Path,
    src: &Path,
) -> Result<(PathBuf, String), DaemonError> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};

    let src_parent = src
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            DaemonError::Io("advisory source path has no parent directory".to_owned())
        })?;
    let src_name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| DaemonError::Io("advisory source path must be valid UTF-8".to_owned()))?;

    let src_dir = ConfinedDir::open(src_parent).map_err(|e| DaemonError::Io(e.to_string()))?;
    let mut src_file = NativeFs
        .open_read_nofollow_under(&src_dir, src_name)
        .map_err(|e| DaemonError::Io(e.to_string()))?;

    let cas_dir = state_dir.join("advisory-cas");
    std::fs::create_dir_all(&cas_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    let nonce = uuid::Uuid::now_v7();
    let cas_tmp = cas_dir.join(format!(".tmp-{nonce}"));

    let stream_res = (|| -> Result<String, DaemonError> {
        let mut out = srx_sys::open_new_file_nofollow(&cas_tmp, 0o600, "advisory cas temp")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = src_file
                .read(&mut buf)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| DaemonError::Io("advisory source length overflow".to_owned()))?;
            if total > MAX_ADVISORY_DB_BYTES {
                return Err(DaemonError::Io(format!(
                    "srx-advisory.db exceeds {MAX_ADVISORY_DB_BYTES} byte limit"
                )));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        }
        out.sync_all().map_err(|e| DaemonError::Io(e.to_string()))?;
        srx_sys::harden_file_mode_0400(&out, "advisory cas temp")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let raw = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in raw {
            hex.push_str(&format!("{b:02x}"));
        }
        Ok(hex)
    })();

    let digest = match stream_res {
        Ok(d) => d,
        Err(e) => {
            let _ = srx_sys::remove_regular_file_nofollow(&cas_tmp, "advisory cas temp");
            return Err(e);
        }
    };

    let cas_path = cas_dir.join(format!("{digest}.db"));
    if cas_path.exists() {
        let _ = srx_sys::remove_regular_file_nofollow(&cas_tmp, "advisory cas temp");
    } else {
        srx_sys::rename_nofollow(&cas_tmp, &cas_path, "advisory cas").map_err(|e| {
            let _ = srx_sys::remove_regular_file_nofollow(&cas_tmp, "advisory cas temp");
            DaemonError::Io(e.to_string())
        })?;
    }

    // Stage active srx-advisory.db atomically via temp copy + rename so reads stay regular non-symlink.
    let active_tmp = state_dir.join(format!(".srx-advisory.tmp-{nonce}"));
    let active_path = state_dir.join("srx-advisory.db");
    let copy_res = (|| -> Result<(), DaemonError> {
        let mut cas_in = NativeFs
            .open_read_nofollow_under(
                &ConfinedDir::open(&cas_dir).map_err(|e| DaemonError::Io(e.to_string()))?,
                &format!("{digest}.db"),
            )
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let mut active_out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&active_tmp)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        std::io::copy(&mut cas_in, &mut active_out).map_err(|e| DaemonError::Io(e.to_string()))?;
        active_out
            .sync_all()
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&active_tmp, std::fs::Permissions::from_mode(0o400))
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        }
        Ok(())
    })();
    if let Err(e) = copy_res {
        let _ = std::fs::remove_file(&active_tmp);
        return Err(e);
    }
    std::fs::rename(&active_tmp, &active_path).map_err(|e| {
        let _ = std::fs::remove_file(&active_tmp);
        DaemonError::Io(e.to_string())
    })?;

    Ok((cas_path, digest))
}

/// Status payload returned by `CMD_PING`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonStatus {
    pub version: String,
    pub proto_major: u16,
    pub proto_minor: u16,
    pub uptime_ms: u64,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub audit_rows: u64,
    pub pending_outbox: u64,
    #[serde(default)]
    pub org_mdm_sha256: Option<String>,
    #[serde(default)]
    pub policy_bundle_version: String,
    #[serde(default)]
    pub policy_bundle_sha256: String,
    #[serde(default)]
    pub advisory_db_sha256: Option<String>,
    #[serde(default)]
    pub safe_mode: bool,
    #[serde(default)]
    pub no_plugins: bool,
    #[serde(default)]
    pub identity_active: bool,
}

/// Nonce-authenticated hook status report (`FF-123`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookStatusUpdate {
    pub session_id: SessionId,
    pub state: String,
    pub recorded_ns: i64,
}

/// Error returned by `srxd` runtime operations.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("daemon lock is already held: {0}")]
    AlreadyRunning(String),
    #[error("daemon I/O failed: {0}")]
    Io(String),
    #[error("storage error: {0}")]
    Store(String),
    #[error("policy error: {0}")]
    Policy(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("invalid RPC request: {0}")]
    BadRequest(String),
    #[error("unauthorized plane for command {0:#06x}")]
    UnauthorizedPlane(u16),
    #[error("ReviewQueuePaused: repo {repo_id} has {pending}/{max} pending human reviews")]
    ReviewQueuePaused {
        repo_id: String,
        pending: u32,
        max: u32,
    },
}

/// One recovery step for a database file that SQLite reports as damaged.
///
/// It names a backup first, because a good but newer, locked, or otherwise unreadable file must
/// not be moved aside. It says a new file starts empty, so the user knows the cost. It gives no
/// delete command.
pub(crate) const DB_DAMAGED_HINT: &str = "The file is damaged. Restore a backup of it. If you have none, move it to another place; srxd then starts with an empty database.";

/// Reports whether a database-open error text says the file itself is damaged.
///
/// SQLite reports a damaged file as "file is not a database" (SQLITE_NOTADB) or "database disk
/// image is malformed" (SQLITE_CORRUPT). The error reaches this point as text, not a code, so
/// match the two messages. A newer version, a held custody lock, a failed upgrade, a symlink,
/// wrong permissions, or a full disk produce other text and are not a damaged file.
pub(crate) fn is_db_file_damaged(err_text: &str) -> bool {
    err_text.contains("file is not a database")
        || err_text.contains("database disk image is malformed")
}

/// Builds the message for a database that fails to open at boot.
///
/// It always names the file, because the daemon opens several databases at boot. It adds one
/// recovery step only when SQLite reports the file as damaged. A good file that fails to open
/// for another reason keeps its own error and no "move it aside" advice.
pub(crate) fn boot_db_open_message(path: &std::path::Path, err: impl std::fmt::Display) -> String {
    let err_text = err.to_string();
    let mut msg = format!("{}: {err_text}", path.display());
    if is_db_file_damaged(&err_text) {
        msg.push_str(". ");
        msg.push_str(DB_DAMAGED_HINT);
    }
    msg
}

/// Builds a boot database-open error that names the file and, for a damaged file, one recovery step.
pub(crate) fn boot_db_open_error(
    path: &std::path::Path,
    err: impl std::fmt::Display,
) -> DaemonError {
    DaemonError::Store(boot_db_open_message(path, err))
}

#[cfg(test)]
mod boot_db_open_tests {
    use super::{DB_DAMAGED_HINT, boot_db_open_message, is_db_file_damaged};
    use std::path::Path;

    #[test]
    fn damaged_file_texts_are_detected() {
        // SQLITE_NOTADB and SQLITE_CORRUPT reach this point as these two messages.
        assert!(is_db_file_damaged("open db failed: file is not a database"));
        assert!(is_db_file_damaged(
            "apply pragmas failed: database disk image is malformed"
        ));
    }

    #[test]
    fn good_file_failures_are_not_treated_as_damage() {
        // A newer version, a held custody lock, a failed upgrade, a symlink, wrong
        // permissions, and a full disk are good files. None must count as damage.
        for text in [
            "unsupported future user_version 99 (max 15)",
            "custody lock is held by another writer",
            "chat database update failed (busy) and the restore step failed",
            "database kernel path is a symlink",
            "permission denied (os error 13)",
            "disk I/O error: no space left on device (os error 28)",
        ] {
            assert!(
                !is_db_file_damaged(text),
                "must not flag as damaged: {text}"
            );
        }
    }

    #[test]
    fn message_names_the_file_always_and_adds_the_step_only_for_damage() {
        let path = Path::new("/state/srx-kernel.db");

        let damaged = boot_db_open_message(path, "file is not a database");
        assert!(
            damaged.contains("srx-kernel.db"),
            "must name the file: {damaged}"
        );
        assert!(
            damaged.contains(DB_DAMAGED_HINT),
            "damage must add the step: {damaged}"
        );

        let newer = boot_db_open_message(path, "unsupported future user_version 99 (max 15)");
        assert!(
            newer.contains("srx-kernel.db"),
            "must name the file: {newer}"
        );
        assert!(
            !newer.contains(DB_DAMAGED_HINT),
            "a newer version must not add the step: {newer}"
        );
    }

    fn unique_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{tag}-{}-{nanos}", std::process::id()));
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("create temp dir {}: {e}", dir.display());
        }
        dir
    }

    // A real corrupt kernel database must add the recovery step.
    #[test]
    fn real_corrupt_kernel_database_gets_the_damage_sentence() {
        let dir = unique_dir("rb-2254-corrupt");
        let p = dir.join("srx-kernel.db");
        // Create a valid kernel database, then drop it to release the custody lock.
        match srx_store::KernelStore::open(&p) {
            Ok(_store) => {}
            Err(e) => panic!("create valid kernel db: {e}"),
        }
        // Overwrite the file with garbage and drop the WAL sidecars so the header is damaged.
        if let Err(e) = std::fs::write(&p, b"this is not a sqlite database, only garbage") {
            panic!("corrupt kernel db: {e}");
        }
        let _ = std::fs::remove_file(dir.join("srx-kernel.db-wal"));
        let _ = std::fs::remove_file(dir.join("srx-kernel.db-shm"));
        let err = match srx_store::KernelStore::open(&p) {
            Err(e) => e,
            Ok(_store) => panic!("open of a corrupt database must fail"),
        };
        let msg = boot_db_open_message(&p, err);
        assert!(msg.contains("srx-kernel.db"), "must name the file: {msg}");
        assert!(
            msg.contains(DB_DAMAGED_HINT),
            "real corruption must add the recovery step: {msg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A real held custody lock is a good file, so it must not add the recovery step.
    #[test]
    fn real_held_custody_lock_gets_no_damage_sentence() {
        let dir = unique_dir("rb-2254-lock");
        let p = dir.join("srx-kernel.db");
        // The first open holds the custody lock for the rest of the test.
        let holder = match srx_store::KernelStore::open(&p) {
            Ok(store) => store,
            Err(e) => panic!("open lock holder: {e}"),
        };
        let err = match srx_store::KernelStore::open(&p) {
            Err(e) => e,
            Ok(_store) => panic!("a second open must fail while the lock is held"),
        };
        let msg = boot_db_open_message(&p, err);
        assert!(msg.contains("srx-kernel.db"), "must name the file: {msg}");
        assert!(
            !msg.contains(DB_DAMAGED_HINT),
            "a held lock must not add the recovery step: {msg}"
        );
        drop(holder);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Maximum number of resident liveness cache entries in `srxd` (`SRX-ASSURE-08`).
pub const MAX_LIVENESS_CACHE_ENTRIES: usize = 64;

type LivenessCacheKey = (String, [u8; 32], [u8; 32]);

struct LivenessCacheEntry {
    ok: bool,
    summary: String,
    digest_hex: String,
}

#[derive(Default)]
struct LivenessCache {
    order: VecDeque<LivenessCacheKey>,
    entries: BTreeMap<LivenessCacheKey, LivenessCacheEntry>,
}

/// Computes `sha256("srx.liveness.v1\0" || worker_kind || binary_sha256 || rule_pack_sha256)`.
pub fn compute_liveness_digest_hex(
    worker_kind: &str,
    binary_sha256: &[u8; 32],
    rule_pack_sha256: &[u8; 32],
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"srx.liveness.v1\0");
    hasher.update(worker_kind.as_bytes());
    hasher.update(binary_sha256);
    hasher.update(rule_pack_sha256);
    bytes_hex_lower(&hasher.finalize())
}

fn sha256_file_bytes(path: &Path) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    if let Some(mut f) = std::fs::canonicalize(path)
        .ok()
        .and_then(|resolved| srx_sys::open_regular_read_nofollow(&resolved).ok())
    {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = std::io::Read::read(&mut f, &mut buf) {
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    }
    hasher.finalize().into()
}

fn sha256_slice(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// Single-process resident control-plane runtime.
pub struct DaemonRuntime {
    pub config: DaemonConfig,
    pub axes: SecurityAxes,
    pub client_sock: PathBuf,
    pub worker_sock: PathBuf,
    pub admin_sock: PathBuf,
    pub orch: OrchestrationStore,
    pub pty_mgr: LivePtyManager,
    started_at: Instant,
    next_audit_seq: Arc<AtomicU64>,
    _lock: AdvisoryFileLock,
    kernel_db: Arc<Mutex<KernelStore>>,
    audit_db: Arc<Mutex<AuditStore>>,
    policy: std::sync::RwLock<CedarPolicyEngine>,
    bundles: bundle::RuntimeBundles,
    _sandbox: LocalSandboxProvider,
    hook_states: Mutex<BTreeMap<[u8; 16], HookStatusUpdate>>,
    pivot_states: Mutex<BTreeMap<[u8; 16], pivot::SessionPivotState>>,
    host_total_bytes: Option<u64>,
    llm_config: Arc<Mutex<LlmConfig>>,
    last_pressure: Arc<Mutex<Option<PressureLevel>>>,
    llm_serve_spawn: sup::LlmServeSpawnState,
    sup: sup::SupHandle,
    swarm_event_seq: AtomicU64,
    swarm_tx: tokio::sync::broadcast::Sender<SwarmPushEvent>,
    swarm_recent: Mutex<VecDeque<SwarmPushEvent>>,
    events_seq: AtomicU64,
    events_tx: tokio::sync::broadcast::Sender<srx_proto::DaemonEventFrame>,
    events_recent: Mutex<VecDeque<srx_proto::DaemonEventFrame>>,
    pub(crate) ui_ingress: Mutex<deep_link::UiIngressState>,
    pub(crate) ui_subscribers: Arc<AtomicUsize>,
    pub(crate) uds_connects_total: AtomicU64,
    pub(crate) kernel_db_lock_wait_us: AtomicU64,
    pub(crate) webview_sup: Mutex<antigravity::WebviewSupervisor>,
    pub(crate) media_webview_sup: Mutex<antigravity::WebviewSupervisor>,
    pub(crate) design_overlay: Mutex<srx_kernel::design::DesignOverlayState>,
    ui_pressure_seq: Arc<AtomicU64>,
    ui_pressure_tx: tokio::sync::broadcast::Sender<srx_proto::UiPressurePush>,
    ui_pressure_last: Arc<Mutex<Option<srx_proto::UiPressurePush>>>,
    pub(crate) ui_pressure_dropped_total: Arc<AtomicU64>,
    ui_effects_yield_last: Arc<Mutex<Option<srx_proto::UiEffectsYieldAck>>>,
    mcp_state: Mutex<mcp_diag::McpRuntimeState>,
    org_mdm_sha256: Option<String>,
    policy_bundle_sha256: String,
    active_plugin_cancels: Mutex<BTreeMap<String, Arc<AtomicBool>>>,
    active_plugin_slots: Mutex<BTreeMap<(String, String), srx_proto::UiSlotTree>>,
    pub(crate) subagents: Mutex<Vec<antigravity::SubagentEntry>>,
    pub blob: Arc<blob::BlobRuntime>,
    proximity: Mutex<proximity::ProximitySupervisor>,
    mesh_sup: Mutex<mesh::MeshSupervisor>,
    pub(crate) ptc: Arc<ptc::PtcSupervisor>,
    pub(crate) ag_settings: Mutex<srx_proto::AntigravitySettingsDto>,
    pub(crate) delta_state: Mutex<delta::DeltaDaemonState>,
    pub(crate) collab_state: Mutex<collab::CollabDaemonState>,
    pub(crate) dap_state: Mutex<dap::DapDaemonState>,
    pub(crate) protocol_surface: Mutex<srx_proto::ProtocolSurfaceState>,
    protocol_a2a_ingests_total: AtomicU64,
    protocol_a2a_dropped_total: AtomicU64,
    protocol_ag_ui_ingests_total: AtomicU64,
    protocol_ag_ui_dropped_total: AtomicU64,
    protocol_lsp_ingests_total: AtomicU64,
    protocol_lsp_dropped_total: AtomicU64,
    pub(crate) interaction_queue: Mutex<srx_proto::HumanInteractionQueue>,
    protocol_interaction_enqueues_total: AtomicU64,
    protocol_interaction_dropped_total: AtomicU64,
    pub(crate) bot_proxies: Mutex<bots::LazyProfileProxyPool>,
    pub(crate) routine_workers: Mutex<bots::RoutineWorkerPool>,
    wait_broker: Mutex<WaitHandleBroker>,
    org_quorum_roots: Mutex<BTreeMap<String, OrgQuorumTrustRoot>>,
    org_quorum_pending: Mutex<BTreeMap<String, PendingOrgRotation>>,
    handshake_authority: handshake::HandshakeAuthority,
    org_overlays: Mutex<BTreeMap<String, String>>,
    org_states: Mutex<BTreeMap<String, OrgPolicyStateRow>>,
    org_wall_clock: Mutex<Instant>,
    org_last_wall_ns: Mutex<BTreeMap<String, i64>>,
    pub(crate) rpc_lanes: rpc_lanes::RpcLanes,
    pub(crate) quota_revision: AtomicU64,
    pub(crate) session_account_overrides: Mutex<BTreeMap<String, SessionAccountOverride>>,
    opencode_revert_staged: Mutex<BTreeMap<[u8; 16], u32>>,
    opencode_revert_undo_stack: Mutex<BTreeMap<[u8; 16], Vec<opencode::RevertFrame>>>,
    index_worker: Mutex<index_worker::LazyIndexWorker>,
    editor_worker: Mutex<editor_worker::EditorWorkerSupervisor>,
    lsp_worker: Mutex<lsp_worker::LspWorkerSupervisor>,
    pair_worker: Mutex<pair_worker::PairWorkerSupervisor>,
    inline_edit_sessions: Mutex<BTreeMap<String, InlineEditSessionState>>,
    pub(crate) viewport_sessions: Mutex<viewport::ViewportSessionRegistry>,
    pub(crate) frontier_state: Mutex<frontier::FrontierState>,
    pub(crate) chat_workers: Arc<sup::ChatWorkerRegistry>,
    pub(crate) xr_scene_epoch: AtomicU64,
    pub(crate) xr_staged_proposals: Mutex<VecDeque<srx_proto::XrIntentProposalV1>>,
    pub(crate) worker_pool: Mutex<sup::LazyWorkerPool>,
    pub(crate) client_telemetry: Mutex<BTreeMap<String, srx_proto::ClientTelemetryPush>>,
    pub(crate) eval_campaigns: Mutex<BTreeMap<[u8; 16], [u8; 16]>>,
    pub(crate) sdlc_state: Mutex<sdlc::SdlcRuntimeState>,
    pub(crate) twin_provider: Arc<dyn srx_sandbox::RuntimeTwinProvider>,
    pub(crate) twin_registry: twin::TwinRegistry,
    pub(crate) speculate_frozen: std::sync::atomic::AtomicBool,
    pub(crate) speculative_evictions_total: AtomicU64,
    pub(crate) ac_power_skips_total: AtomicU64,
    pub(crate) checker_pruned_total: AtomicU64,
    pub(crate) delegated_frozen: std::sync::atomic::AtomicBool,
    pub delegated_envelope_denials_total: AtomicU64,
    pub(crate) evolution_frozen: std::sync::atomic::AtomicBool,
    pub lora_adapters_total: AtomicU64,
    pub occ_leaf_conflicts_in_window: AtomicU64,
    pub occ_merges_in_window: AtomicU64,
    pub occ_graph_exact: std::sync::atomic::AtomicBool,
    pub occ_tier2_fallbacks_total: AtomicU64,
    pub(crate) workflow_parity: workflow_parity::WorkflowParityState,
    pub(crate) host_discovery: Arc<discovery::HostDiscoveryState>,
    liveness_cache: Mutex<LivenessCache>,
    pub(crate) restore_keys: Arc<dyn srx_store::CheckpointKeyStore>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionAccountOverride {
    pub provider: String,
    pub account_fp: String,
    pub one_shot: bool,
}

struct InlineEditSessionState {
    next_seq: u32,
    total_bytes: u64,
    finalized: bool,
    canceled: bool,
}

struct WaitHandleSlot {
    created_at: Instant,
    attached: bool,
    settled_exit_code: Option<i32>,
    tx: tokio::sync::watch::Sender<Option<i32>>,
    _open_paths: Vec<String>,
    #[cfg(any(unix, windows))]
    _pipe_handle: Option<srx_proto::OwnedIpcHandle>,
}

pub(crate) enum EditorWaitSubscription {
    Settled(i32),
    Pending {
        rx: tokio::sync::watch::Receiver<Option<i32>>,
        deadline: Option<Instant>,
    },
}

/// Stateless broker for `srx --wait` handles (disjoint from `MAX_CONCURRENT_CONNS`).
#[derive(Default)]
struct WaitHandleBroker {
    slots: BTreeMap<[u8; 16], WaitHandleSlot>,
    settled: BTreeMap<[u8; 16], (i32, Instant)>,
}

impl WaitHandleBroker {
    fn new() -> Self {
        Self {
            slots: BTreeMap::new(),
            settled: BTreeMap::new(),
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let timeout = std::time::Duration::from_millis(WAIT_ATTACH_TIMEOUT_MS);
        let settled_ttl = std::time::Duration::from_secs(60);
        let expired_keys: Vec<[u8; 16]> = self
            .slots
            .iter()
            .filter(|(_, slot)| {
                !slot.attached && now.saturating_duration_since(slot.created_at) >= timeout
            })
            .map(|(k, _)| *k)
            .collect();
        for key in expired_keys {
            if let Some(slot) = self.slots.remove(&key) {
                let _ = slot.tx.send(Some(EDITOR_EXIT_CRASHED));
                self.record_settled(key, EDITOR_EXIT_CRASHED, now);
            }
        }
        self.settled
            .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < settled_ttl);
    }

    fn record_settled(&mut self, key: [u8; 16], code: i32, now: Instant) {
        while self.settled.len() >= MAX_ACTIVE_WAIT_FDS {
            let Some(oldest) = self
                .settled
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.settled.remove(&oldest);
        }
        self.settled.insert(key, (code, now));
    }

    fn allocate_with_paths(
        &mut self,
        #[cfg(any(unix, windows))] pipe_handle: Option<srx_proto::OwnedIpcHandle>,
        #[cfg(not(any(unix, windows)))] _pipe_handle: Option<()>,
        open_paths: Vec<String>,
        now: Instant,
    ) -> Result<WaitHandleId, DaemonError> {
        self.prune_expired(now);
        if self.slots.len() >= MAX_ACTIVE_WAIT_FDS {
            return Err(DaemonError::BadRequest(format!(
                "active wait handle cap reached ({MAX_ACTIVE_WAIT_FDS})"
            )));
        }
        #[cfg(any(unix, windows))]
        let pipe_handle = match pipe_handle {
            Some(handle) => Some(handle),
            None => {
                let (_reader, writer) = std::io::pipe()
                    .map_err(|e| DaemonError::Io(format!("allocate editor wait pipe: {e}")))?;
                #[cfg(unix)]
                let owned: srx_proto::OwnedIpcHandle = std::os::fd::OwnedFd::from(writer);
                #[cfg(windows)]
                let owned: srx_proto::OwnedIpcHandle =
                    std::os::windows::io::OwnedHandle::from(writer);
                Some(owned)
            }
        };
        let (tx, _rx) = tokio::sync::watch::channel(None);
        let raw = *uuid::Uuid::now_v7().as_bytes();
        self.slots.insert(
            raw,
            WaitHandleSlot {
                created_at: now,
                attached: false,
                settled_exit_code: None,
                tx,
                _open_paths: open_paths,
                #[cfg(any(unix, windows))]
                _pipe_handle: pipe_handle,
            },
        );
        Ok(WaitHandleId(raw))
    }

    #[cfg(test)]
    fn allocate(
        &mut self,
        #[cfg(any(unix, windows))] pipe_handle: Option<srx_proto::OwnedIpcHandle>,
        #[cfg(not(any(unix, windows)))] pipe_handle: Option<()>,
        now: Instant,
    ) -> Result<WaitHandleId, DaemonError> {
        self.allocate_with_paths(pipe_handle, Vec::new(), now)
    }

    fn subscribe(
        &mut self,
        id: WaitHandleId,
        now: Instant,
    ) -> Result<EditorWaitSubscription, DaemonError> {
        self.prune_expired(now);
        if let Some((code, _)) = self.settled.get(&id.0) {
            return Ok(EditorWaitSubscription::Settled(*code));
        }
        let Some(slot) = self.slots.get(&id.0) else {
            return Err(DaemonError::BadRequest(
                "wait handle not found or expired".to_owned(),
            ));
        };
        let deadline = if slot.attached {
            None
        } else {
            Some(slot.created_at + std::time::Duration::from_millis(WAIT_ATTACH_TIMEOUT_MS))
        };
        Ok(EditorWaitSubscription::Pending {
            rx: slot.tx.subscribe(),
            deadline,
        })
    }

    fn is_attached(&self, id: WaitHandleId) -> bool {
        self.slots.get(&id.0).is_some_and(|slot| slot.attached)
    }

    fn expire_if_unattached(&mut self, id: WaitHandleId, now: Instant) -> Option<i32> {
        let should_expire = self.slots.get(&id.0).is_some_and(|slot| !slot.attached);
        if !should_expire {
            return self.settled.get(&id.0).map(|(code, _)| *code);
        }
        if let Some(slot) = self.slots.remove(&id.0) {
            let _ = slot.tx.send(Some(EDITOR_EXIT_CRASHED));
            self.record_settled(id.0, EDITOR_EXIT_CRASHED, now);
            return Some(EDITOR_EXIT_CRASHED);
        }
        None
    }

    fn update(
        &mut self,
        id: WaitHandleId,
        state: &str,
        exit_code: Option<i32>,
        now: Instant,
    ) -> Result<EditorWaitEventResponse, DaemonError> {
        self.prune_expired(now);
        match state {
            "peek" => {
                if id.0 == [0u8; 16] {
                    let chosen = self
                        .slots
                        .iter()
                        .filter(|(_, s)| !s.attached)
                        .min_by_key(|(_, s)| s.created_at)
                        .or_else(|| self.slots.iter().min_by_key(|(_, s)| s.created_at))
                        .map(|(k, _)| *k);
                    return match chosen {
                        Some(key) => Ok(EditorWaitEventResponse {
                            wait_handle_id: WaitHandleId(key),
                            active: true,
                            exit_code: None,
                        }),
                        None => Ok(EditorWaitEventResponse {
                            wait_handle_id: id,
                            active: false,
                            exit_code: None,
                        }),
                    };
                }
                if self.slots.contains_key(&id.0) {
                    return Ok(EditorWaitEventResponse {
                        wait_handle_id: id,
                        active: true,
                        exit_code: None,
                    });
                }
                if let Some((code, _)) = self.settled.get(&id.0) {
                    return Ok(EditorWaitEventResponse {
                        wait_handle_id: id,
                        active: false,
                        exit_code: Some(*code),
                    });
                }
                Ok(EditorWaitEventResponse {
                    wait_handle_id: id,
                    active: false,
                    exit_code: None,
                })
            }
            "attached" => {
                let Some(slot) = self.slots.get_mut(&id.0) else {
                    return Err(DaemonError::BadRequest(
                        "wait handle not found or expired".to_owned(),
                    ));
                };
                slot.attached = true;
                Ok(EditorWaitEventResponse {
                    wait_handle_id: id,
                    active: true,
                    exit_code: slot.settled_exit_code,
                })
            }
            "closed" | "discarded" | "crashed" | "signaled" => {
                let normalized = match state {
                    "closed" => EDITOR_EXIT_CLEAN_CLOSE,
                    "discarded" => EDITOR_EXIT_DISCARDED,
                    "crashed" => EDITOR_EXIT_CRASHED,
                    _ => exit_code.unwrap_or(EDITOR_EXIT_SIGNALED),
                };
                let Some(slot) = self.slots.remove(&id.0) else {
                    return Err(DaemonError::BadRequest(
                        "wait handle not found or expired".to_owned(),
                    ));
                };
                let _ = slot.tx.send(Some(normalized));
                drop(slot);
                self.record_settled(id.0, normalized, now);
                Ok(EditorWaitEventResponse {
                    wait_handle_id: id,
                    active: false,
                    exit_code: Some(normalized),
                })
            }
            _ => Err(DaemonError::BadRequest(format!(
                "invalid wait handle state `{state}`"
            ))),
        }
    }

    #[cfg(test)]
    fn active_count(&mut self, now: Instant) -> usize {
        self.prune_expired(now);
        self.slots.len()
    }
}

fn has_editor_forbidden_chars(s: &str) -> bool {
    s.chars().any(srx_proto::is_invisible_or_control)
}

impl Drop for DaemonRuntime {
    fn drop(&mut self) {
        let _ = self.flush_org_elapsed_wall();
        if let Ok(mut sup) = self.proximity.lock() {
            let _ = sup.disable(SystemClock.now_ns(), "daemon_shutdown", None);
        }
        if let Ok(mut msup) = self.mesh_sup.lock() {
            msup.stop_worker();
        }
        if let Ok(mut csup) = self.collab_state.lock() {
            csup.stop_worker();
        }
        if let Ok(mut dsup) = self.dap_state.lock() {
            dsup.stop_worker();
        }
        if let Ok(mut bp) = self.bot_proxies.lock() {
            bp.stop_all();
        }
        if let Ok(mut rw) = self.routine_workers.lock() {
            rw.stop_all();
        }
        let _ = self
            .blob
            .soft_unload_all_seeders(Some(500), &[], SystemClock.now_ns());
        self.sup.shutdown_and_join();
    }
}

fn commit_workspace_git(workspace: &Path, message: &str) -> Result<(), DaemonError> {
    let msg = message.trim();
    if msg.is_empty() || msg.len() > 4_096 {
        return Err(DaemonError::BadRequest(
            "commit message must be 1..=4096 bytes".to_owned(),
        ));
    }
    let mut add = Command::new("git");
    add.arg("-C")
        .arg(workspace)
        .args(["add", "-A"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let add_out = add
        .output()
        .map_err(|e| DaemonError::Io(format!("git add failed to start: {e}")))?;
    if !add_out.status.success() {
        return Err(DaemonError::Io(format!(
            "git add failed: {}",
            String::from_utf8_lossy(&add_out.stderr).trim()
        )));
    }
    let mut commit = Command::new("git");
    commit
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "user.name=Sharbh Operator",
            "-c",
            "user.email=operator@sharbh.local",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            msg,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let commit_out = commit
        .output()
        .map_err(|e| DaemonError::Io(format!("git commit failed to start: {e}")))?;
    if !commit_out.status.success() {
        return Err(DaemonError::BadRequest(format!(
            "git commit failed: {}",
            String::from_utf8_lossy(&commit_out.stderr).trim()
        )));
    }
    Ok(())
}

impl DaemonRuntime {
    /// Opens SQLite stores, acquires the daemon lock, and resolves fail-closed config.
    pub fn open(config: DaemonConfig) -> Result<Self, DaemonError> {
        Self::open_with_mdm(config, &FsMdmPolicyLoader::os_default())
    }

    /// Opens the daemon runtime using an explicit `OrgMdm` policy loader (`ConfigLayer::OrgMdm = 4`).
    pub fn open_with_mdm(
        config: DaemonConfig,
        mdm_loader: &dyn MdmPolicyLoader,
    ) -> Result<Self, DaemonError> {
        if config
            .state_dir
            .to_string_lossy()
            .chars()
            .any(srx_proto::is_invisible_or_control)
        {
            return Err(DaemonError::BadRequest(
                "state_dir contains control or Unicode BiDi characters".to_owned(),
            ));
        }
        if config
            .workspace_root
            .to_string_lossy()
            .chars()
            .any(srx_proto::is_invisible_or_control)
        {
            return Err(DaemonError::BadRequest(
                "workspace_root contains control or Unicode BiDi characters".to_owned(),
            ));
        }
        match std::fs::symlink_metadata(&config.state_dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(DaemonError::Io(
                    "state_dir cannot be a symlink or non-directory".to_owned(),
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(DaemonError::Io(err.to_string())),
        }
        std::fs::create_dir_all(&config.state_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
        let state_meta = std::fs::symlink_metadata(&config.state_dir)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        if state_meta.file_type().is_symlink() || !state_meta.file_type().is_dir() {
            return Err(DaemonError::Io("state_dir cannot be a symlink".to_owned()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(&config.state_dir, perms)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        }

        let lock_path = config.state_dir.join("srxd.lock");
        if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(DaemonError::Io("lock path cannot be a symlink".to_owned()));
        }
        let lock = AdvisoryFileLock::new();
        let acquired = lock
            .try_lock_exclusive(&lock_path.to_string_lossy())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        if !acquired {
            return Err(DaemonError::AlreadyRunning(lock_path.display().to_string()));
        }

        let kernel_path = config.state_dir.join("srx-kernel.db");
        let audit_path = config.state_dir.join("srx-audit.db");
        let kernel_db =
            KernelStore::open(&kernel_path).map_err(|e| boot_db_open_error(&kernel_path, e))?;
        let audit_db = AuditStore::open(&audit_path, BreakerConfig::default())
            .map_err(|e| boot_db_open_error(&audit_path, e))?;
        let (head_seq, _) = audit_db
            .head_hash()
            .map_err(|e| DaemonError::Store(e.to_string()))?;

        // Fail closed when total physical memory cannot be probed (leave host_budget_bytes = 0).
        let host_total_bytes = probe_host_total_bytes();
        if let Some(total) = host_total_bytes {
            kernel_db.set_host_budget_bytes(sup::compute_host_budget_bytes(total, false));
        }

        // Phase 1 loads OrgMdm and user-global config; .srx/config.toml waits for repo-trust verification.
        let org_mdm_jcs = mdm_loader
            .load_org_policy()
            .map_err(|e| DaemonError::Config(e.to_string()))?;
        let org_mdm_sha256 = org_mdm_jcs
            .as_deref()
            .map(|s| sha256_hex_lower(s.as_bytes()));
        let policy_bundle_sha256 = baseline_policy_bundle_sha256();
        let user_global_jcs = load_user_global_llm_jcs()?;
        let (axis_cli_jcs, llm_cli_jcs, blob_cli_jcs, host_discovery_cli_jcs) =
            split_cli_overrides_jcs(config.cli_overrides_jcs.as_deref());
        let resolver = DefaultConfigResolver;
        let axes = resolver
            .resolve(
                org_mdm_jcs.as_deref(),
                axis_cli_jcs.as_deref(),
                None,
                None,
                false,
            )
            .map_err(|e| DaemonError::Config(e.to_string()))?;
        let llm_cfg = resolver
            .resolve_llm(
                org_mdm_jcs.as_deref(),
                llm_cli_jcs.as_deref(),
                None,
                user_global_jcs.as_deref(),
                false,
            )
            .map_err(|e| DaemonError::Config(e.to_string()))?;
        let blob_cfg = resolver
            .resolve_blob(
                org_mdm_jcs.as_deref(),
                blob_cli_jcs.as_deref(),
                None,
                user_global_jcs.as_deref(),
                false,
            )
            .map_err(|e| DaemonError::Config(e.to_string()))?;

        let org_overlays = load_org_overlays(&config.state_dir)?;
        let stored_bundles = bundle::Stored::load(&config.state_dir)?;
        let policy = stored_bundles.engine(org_overlays.values())?;

        let client_sock =
            srx_proto::ipc_endpoint(&config.state_dir, srx_proto::SocketPlane::Client);
        let worker_sock =
            srx_proto::ipc_endpoint(&config.state_dir, srx_proto::SocketPlane::Worker);
        let admin_sock = srx_proto::ipc_endpoint(&config.state_dir, srx_proto::SocketPlane::Admin);
        let orch = OrchestrationStore::open(&config.state_dir, config.workspace_root.clone())?;
        let pty_mgr = LivePtyManager::new();

        let mut mesh_sup = mesh::MeshSupervisor::new();
        if let Ok(rows) = kernel_db.list_mesh_peer_trust() {
            mesh_sup.hydrate_peer_trust(rows);
        }
        let mut org_states = BTreeMap::new();
        for row in kernel_db
            .list_org_policy_states()
            .map_err(|e| DaemonError::Store(e.to_string()))?
        {
            org_states.insert(row.org_scope.clone(), row);
        }
        let initial_quota_rev = kernel_db.max_llm_quota_pool_epoch().unwrap_or(0).max(1);
        let kernel_arc = Arc::new(Mutex::new(kernel_db));
        let audit_arc = Arc::new(Mutex::new(audit_db));
        let next_audit_seq = Arc::new(AtomicU64::new(head_seq.saturating_add(1)));
        let bundles = bundle::RuntimeBundles::new(
            stored_bundles,
            Arc::clone(&audit_arc),
            Arc::clone(&next_audit_seq),
        );
        let policy = bundles.attach(policy);
        let llm_config_arc = Arc::new(Mutex::new(llm_cfg));
        let last_pressure_arc = Arc::new(Mutex::new(None));
        let llm_serve_spawn: sup::LlmServeSpawnState = Arc::new((
            AtomicU32::new(0),
            AtomicBool::new(false),
            tokio::sync::Notify::new(),
        ));
        let (ui_pressure_tx, _) = tokio::sync::broadcast::channel(64);
        let ui_pressure_seq = Arc::new(AtomicU64::new(0));
        let ui_pressure_last = Arc::new(Mutex::new(None));
        let ui_pressure_dropped_total = Arc::new(AtomicU64::new(0));
        let ui_effects_yield_last = Arc::new(Mutex::new(None));
        let blob = Arc::new(
            blob::BlobRuntime::open_with_broker(
                config.state_dir.clone(),
                blob_cfg,
                Arc::clone(&kernel_arc),
            )
            .map_err(DaemonError::Io)?,
        );
        let sup = sup::SupHandle::spawn(sup::SupInit {
            kernel_db: Arc::clone(&kernel_arc),
            audit_db: Arc::clone(&audit_arc),
            state_dir: config.state_dir.clone(),
            worker_sock: worker_sock.clone(),
            axes,
            llm_config: Arc::clone(&llm_config_arc),
            host_total_bytes,
            llm_serve_spawn: Arc::clone(&llm_serve_spawn),
            last_pressure: Arc::clone(&last_pressure_arc),
            ui_pressure_seq: Arc::clone(&ui_pressure_seq),
            ui_pressure_tx: ui_pressure_tx.clone(),
            ui_pressure_last: Arc::clone(&ui_pressure_last),
            blob_runtime: Some(Arc::clone(&blob)),
        })
        .map_err(DaemonError::Io)?;
        let (swarm_tx, _) = tokio::sync::broadcast::channel(256);
        let (events_tx, _) = tokio::sync::broadcast::channel(256);
        let ag_settings = antigravity::load_persisted_settings(&config.state_dir);
        let org_quorum_roots = load_org_quorum_roots(&config.state_dir)?;
        let org_quorum_pending = load_org_quorum_pending(&config.state_dir)?;
        let delta_state = delta::DeltaDaemonState::load_or_init(&config.state_dir)?;
        let frontier_state =
            frontier::FrontierState::load(&config.state_dir, &config.workspace_root)?;
        let host_discovery_cfg = DefaultConfigResolver::resolve_host_discovery_config(
            user_global_jcs.as_deref(),
            None,
            false,
            host_discovery_cli_jcs.as_deref(),
            org_mdm_jcs.as_deref(),
        )
        .map_err(|e| DaemonError::Config(e.to_string()))?;
        let host_discovery = Arc::new(discovery::HostDiscoveryState::init_phase0(
            host_discovery_cfg,
            axes.egress,
        ));
        let index_db_path = config.state_dir.join("srx-index.db");
        let editor_state_dir = config.state_dir.clone();
        let editor_workspace_root = config.workspace_root.clone();
        let runtime = Self {
            config,
            delta_state: Mutex::new(delta_state),
            collab_state: Mutex::new(collab::CollabDaemonState::default()),
            dap_state: Mutex::new(dap::DapDaemonState::default()),
            protocol_surface: Mutex::new(srx_proto::ProtocolSurfaceState::default()),
            protocol_a2a_ingests_total: AtomicU64::new(0),
            protocol_a2a_dropped_total: AtomicU64::new(0),
            protocol_ag_ui_ingests_total: AtomicU64::new(0),
            protocol_ag_ui_dropped_total: AtomicU64::new(0),
            protocol_lsp_ingests_total: AtomicU64::new(0),
            protocol_lsp_dropped_total: AtomicU64::new(0),
            interaction_queue: Mutex::new(srx_proto::HumanInteractionQueue::default()),
            protocol_interaction_enqueues_total: AtomicU64::new(0),
            protocol_interaction_dropped_total: AtomicU64::new(0),
            bot_proxies: Mutex::new(bots::LazyProfileProxyPool::new()),
            routine_workers: Mutex::new(bots::RoutineWorkerPool::new()),
            axes,
            client_sock,
            worker_sock,
            admin_sock,
            orch,
            pty_mgr,
            started_at: Instant::now(),
            next_audit_seq,
            _lock: lock,
            kernel_db: kernel_arc,
            audit_db: audit_arc,
            policy: std::sync::RwLock::new(policy),
            bundles,
            _sandbox: LocalSandboxProvider::default(),
            hook_states: Mutex::new(BTreeMap::new()),
            pivot_states: Mutex::new(BTreeMap::new()),
            host_total_bytes,
            llm_config: llm_config_arc,
            last_pressure: last_pressure_arc,
            llm_serve_spawn,
            sup,
            swarm_event_seq: AtomicU64::new(0),
            swarm_tx,
            swarm_recent: Mutex::new(VecDeque::new()),
            events_seq: AtomicU64::new(0),
            events_tx,
            events_recent: Mutex::new(VecDeque::new()),
            ui_ingress: Mutex::new(deep_link::UiIngressState::new()),
            ui_subscribers: Arc::new(AtomicUsize::new(0)),
            uds_connects_total: AtomicU64::new(0),
            kernel_db_lock_wait_us: AtomicU64::new(0),
            webview_sup: Mutex::new(antigravity::WebviewSupervisor::new()),
            media_webview_sup: Mutex::new(antigravity::WebviewSupervisor::with_limits(
                antigravity::WEBVIEW_MEDIA_IDLE_REAP,
                antigravity::WEBVIEW_MEDIA_RSS_CAP_BYTES,
            )),
            design_overlay: Mutex::new(srx_kernel::design::DesignOverlayState::new()),
            ui_pressure_seq,
            ui_pressure_tx,
            ui_pressure_last,
            ui_pressure_dropped_total,
            ui_effects_yield_last,
            mcp_state: Mutex::new(mcp_diag::McpRuntimeState::default()),
            org_mdm_sha256,
            policy_bundle_sha256,
            active_plugin_cancels: Mutex::new(BTreeMap::new()),
            active_plugin_slots: Mutex::new(BTreeMap::new()),
            subagents: Mutex::new(Vec::new()),
            blob,
            proximity: Mutex::new(proximity::ProximitySupervisor::new()),
            mesh_sup: Mutex::new(mesh_sup),
            ptc: Arc::new(ptc::PtcSupervisor::new(srx_kernel::PtcConfig::default())),
            ag_settings: Mutex::new(ag_settings),
            wait_broker: Mutex::new(WaitHandleBroker::new()),
            org_quorum_roots: Mutex::new(org_quorum_roots),
            org_quorum_pending: Mutex::new(org_quorum_pending),
            handshake_authority: handshake::HandshakeAuthority::new(),
            org_overlays: Mutex::new(org_overlays),
            org_states: Mutex::new(org_states),
            org_wall_clock: Mutex::new(Instant::now()),
            org_last_wall_ns: Mutex::new(BTreeMap::new()),
            rpc_lanes: rpc_lanes::RpcLanes::new(),
            quota_revision: AtomicU64::new(initial_quota_rev),
            session_account_overrides: Mutex::new(BTreeMap::new()),
            opencode_revert_staged: Mutex::new(BTreeMap::new()),
            opencode_revert_undo_stack: Mutex::new(BTreeMap::new()),
            index_worker: Mutex::new(index_worker::LazyIndexWorker::new(index_db_path)),
            editor_worker: Mutex::new(editor_worker::EditorWorkerSupervisor::new(
                editor_state_dir.clone(),
                editor_workspace_root.clone(),
            )),
            lsp_worker: Mutex::new(lsp_worker::LspWorkerSupervisor::new(
                editor_state_dir.clone(),
                editor_workspace_root,
            )),
            pair_worker: Mutex::new(pair_worker::PairWorkerSupervisor::new(editor_state_dir)),
            inline_edit_sessions: Mutex::new(BTreeMap::new()),
            viewport_sessions: Mutex::new(viewport::ViewportSessionRegistry::new()),
            frontier_state: Mutex::new(frontier_state),
            chat_workers: Arc::new(sup::ChatWorkerRegistry::new()),
            xr_scene_epoch: AtomicU64::new(0),
            xr_staged_proposals: Mutex::new(VecDeque::new()),
            worker_pool: Mutex::new(sup::LazyWorkerPool::default_v010()),
            client_telemetry: Mutex::new(BTreeMap::new()),
            eval_campaigns: Mutex::new(BTreeMap::new()),
            sdlc_state: Mutex::new(sdlc::SdlcRuntimeState::default()),
            twin_provider: Arc::new(srx_sandbox::Tier1RuntimeTwinProvider::unconfigured()),
            twin_registry: twin::TwinRegistry::default(),
            speculate_frozen: std::sync::atomic::AtomicBool::new(false),
            speculative_evictions_total: AtomicU64::new(0),
            ac_power_skips_total: AtomicU64::new(0),
            checker_pruned_total: AtomicU64::new(0),
            delegated_frozen: std::sync::atomic::AtomicBool::new(false),
            delegated_envelope_denials_total: AtomicU64::new(0),
            evolution_frozen: std::sync::atomic::AtomicBool::new(false),
            lora_adapters_total: AtomicU64::new(0),
            occ_leaf_conflicts_in_window: AtomicU64::new(0),
            occ_merges_in_window: AtomicU64::new(0),
            occ_graph_exact: std::sync::atomic::AtomicBool::new(true),
            occ_tier2_fallbacks_total: AtomicU64::new(0),
            workflow_parity: workflow_parity::WorkflowParityState::default(),
            host_discovery,
            liveness_cache: Mutex::new(LivenessCache::default()),
            restore_keys: restore::os_restore_keys(),
        };
        // First the note that the turn stopped, then the note about its saved edits.
        let _ = cuj1::recover_stale_turns_on_startup(&runtime);
        cuj1::reap_worktree_leases(&runtime);
        twin::reap_stale_runtime_twins(&runtime);
        let init_spec_frozen = runtime
            .kernel_db
            .lock()
            .ok()
            .and_then(|db| db.is_speculate_drafts_frozen().ok())
            .unwrap_or(false);
        runtime
            .speculate_frozen
            .store(init_spec_frozen, Ordering::SeqCst);
        let init_delegated_frozen = runtime
            .kernel_db
            .lock()
            .ok()
            .and_then(|db| {
                db.get_org_policy_state(srx_proto::DELEGATED_ORG_SCOPE_ALL)
                    .ok()
                    .flatten()
            })
            .is_some_and(|row| row.freeze_active);
        runtime
            .delegated_frozen
            .store(init_delegated_frozen, Ordering::SeqCst);
        let (init_evo_frozen, init_lora_total) = runtime
            .kernel_db
            .lock()
            .ok()
            .map(|db| {
                let frozen = db.is_evolution_scope_frozen().unwrap_or(false);
                let total = db
                    .list_lora_adapters(None, None, srx_proto::MAX_EVOLUTION_LIST)
                    .map(|v| v.len() as u64)
                    .unwrap_or(0);
                (frozen, total)
            })
            .unwrap_or((false, 0));
        runtime
            .evolution_frozen
            .store(init_evo_frozen, Ordering::SeqCst);
        runtime
            .lora_adapters_total
            .store(init_lora_total, Ordering::Relaxed);
        Ok(runtime)
    }

    /// Overrides the keyring custody backend used for `srxd` Restore Points (tests).
    pub fn with_restore_keys(mut self, keys: Arc<dyn srx_store::CheckpointKeyStore>) -> Self {
        self.restore_keys = keys;
        self
    }

    /// Returns the number of running lazy `L2`–`L4` workers (`0` on cold boot).
    pub fn worker_pool_active_count(&self) -> usize {
        self.worker_pool
            .lock()
            .map(|p| p.active_count())
            .unwrap_or(0)
    }

    /// Returns aggregate RSS in MiB across running lazy `L2`–`L4` workers (`0` on cold boot).
    pub fn worker_pool_active_rss_mib(&self) -> u64 {
        self.worker_pool
            .lock()
            .map(|p| p.active_rss_mib())
            .unwrap_or(0)
    }

    /// Publishes a zero-PII `quota.updated` daemon event for `rev`.
    pub(crate) fn publish_quota_revision(&self, rev: u64) {
        let _ =
            self.publish_daemon_event("quota.updated", format!(r#"{{"quota_revision":{rev}}}"#));
    }

    /// Increments and returns the monotonic `quota_revision` counter and publishes a zero-PII
    /// `quota.updated` daemon event for `CMD_EVENTS_SUBSCRIBE` (`0x00CE`) subscribers.
    pub fn bump_quota_revision(&self) -> u64 {
        let rev = self.quota_revision.fetch_add(1, Ordering::AcqRel) + 1;
        self.publish_quota_revision(rev);
        rev
    }

    /// Publishes one event into the `256`-event ring and broadcast hub for `CMD_EVENTS_SUBSCRIBE` (`0x00CE`).
    pub fn publish_daemon_event(&self, topic: &str, payload_json: String) -> u64 {
        const MAX_RECENT_DAEMON_EVENTS: usize = 256;
        let mut recent = self.events_recent.lock().ok();
        let seq = self
            .events_seq
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let frame = srx_proto::DaemonEventFrame {
            seq,
            topic: topic.to_owned(),
            payload_json,
        };
        if let Some(recent) = recent.as_mut() {
            while recent.len() >= MAX_RECENT_DAEMON_EVENTS {
                recent.pop_front();
            }
            recent.push_back(frame.clone());
        }
        let _ = self.events_tx.send(frame);
        seq
    }

    /// Subscribes to `CMD_EVENTS_SUBSCRIBE` (`0x00CE`), returning missed buffered frames and `resync_required`.
    pub fn subscribe_daemon_events(
        &self,
        last_seq: u64,
        topics: &[String],
    ) -> (
        Vec<srx_proto::DaemonEventFrame>,
        tokio::sync::broadcast::Receiver<srx_proto::DaemonEventFrame>,
        bool,
    ) {
        let mut resync_required = false;
        let backlog = if let Ok(recent) = self.events_recent.lock() {
            if last_seq > 0
                && let Some(oldest) = recent.front()
                && oldest.seq > last_seq.saturating_add(1)
            {
                resync_required = true;
            }
            recent
                .iter()
                .filter(|ev| ev.seq > last_seq)
                .filter(|ev| topics.is_empty() || topics.iter().any(|t| t == &ev.topic))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        (backlog, self.events_tx.subscribe(), resync_required)
    }

    /// Publishes one live swarm push event into the bounded in-memory ring and broadcast hub.
    pub fn publish_swarm_event(&self, mut ev: SwarmPushEvent) {
        const MAX_RECENT_SWARM_EVENTS: usize = 64;
        // Hold the ring lock across seq, push, and send: subscribers drop any seq at or below the
        // last seen.
        let mut recent = self.swarm_recent.lock().ok();
        ev.seq = self
            .swarm_event_seq
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if let Some(recent) = recent.as_mut() {
            while recent.len() >= MAX_RECENT_SWARM_EVENTS {
                recent.pop_front();
            }
            recent.push_back(ev.clone());
        }
        let _ = self.swarm_tx.send(ev);
    }

    /// Subscribes to live swarm push events and returns the bounded recent ring snapshot.
    pub fn subscribe_swarm_events(
        &self,
    ) -> (
        Vec<SwarmPushEvent>,
        tokio::sync::broadcast::Receiver<SwarmPushEvent>,
    ) {
        let rx = self.swarm_tx.subscribe();
        let recent = self
            .swarm_recent
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();
        (recent, rx)
    }

    /// Publishes one advisory `UiPressurePush` event with a monotonic sequence number.
    pub fn publish_ui_pressure(&self, mut ev: srx_proto::UiPressurePush) {
        ev.seq = self
            .ui_pressure_seq
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if let Ok(mut last) = self.ui_pressure_last.lock() {
            *last = Some(ev.clone());
        }
        let _ = self.ui_pressure_tx.send(ev);
    }

    /// Subscribes to live advisory `UiPressurePush` events and returns the latest cached snapshot.
    pub fn subscribe_ui_pressure(
        &self,
    ) -> (
        Option<srx_proto::UiPressurePush>,
        tokio::sync::broadcast::Receiver<srx_proto::UiPressurePush>,
    ) {
        let rx = self.ui_pressure_tx.subscribe();
        let last = self.ui_pressure_last.lock().ok().and_then(|g| g.clone());
        (last, rx)
    }

    /// Increments the daemon `ui_pressure_dropped_total` counter.
    pub fn record_ui_pressure_drop(&self, count: u64) {
        self.ui_pressure_dropped_total
            .fetch_add(count, Ordering::Relaxed);
    }

    /// Returns the total number of dropped advisory `UiPressurePush` frames.
    pub fn ui_pressure_dropped_total(&self) -> u64 {
        self.ui_pressure_dropped_total.load(Ordering::Relaxed)
    }

    /// Returns the latest monotonic `UiEffectsYieldAck` recorded from `srx-ui`.
    pub fn last_ui_effects_yield_ack(&self) -> Option<srx_proto::UiEffectsYieldAck> {
        self.ui_effects_yield_last
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    /// Registers a pinned `OrgMdm` quorum trust root for `org_scope` (`SEAM-03`).
    pub fn register_org_quorum_root(
        &self,
        org_scope: impl Into<String>,
        root: OrgQuorumTrustRoot,
    ) -> Result<(), DaemonError> {
        let scope = org_scope.into();
        validate_org_scope(&scope)?;
        validate_org_quorum_trust_root(&root).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let mut guard = self
            .org_quorum_roots
            .lock()
            .map_err(|_| DaemonError::Io("org_quorum_roots lock poisoned".to_owned()))?;
        guard.insert(scope, root);
        Ok(())
    }

    /// Promotes any persisted `2-of-3` cooldown quorum rotations whose deadline has passed.
    pub fn activate_due_org_rotations(&self, now_ns: i64) -> Result<usize, DaemonError> {
        let due: Vec<(String, PendingOrgRotation)> = {
            let guard = self
                .org_quorum_pending
                .lock()
                .map_err(|_| DaemonError::Io("org_quorum_pending lock poisoned".to_owned()))?;
            guard
                .iter()
                .filter(|(_, entry)| now_ns >= entry.effective_after_ns)
                .map(|(scope, entry)| (scope.clone(), entry.clone()))
                .collect()
        };
        if due.is_empty() {
            return Ok(0);
        }

        let mut activated = 0usize;
        for (scope, entry) in due {
            {
                let mut roots = self
                    .org_quorum_roots
                    .lock()
                    .map_err(|_| DaemonError::Io("org_quorum_roots lock poisoned".to_owned()))?;
                let prev = roots.insert(scope.clone(), entry.next_root.clone());
                if let Err(err) = persist_org_quorum_roots(&self.config.state_dir, &roots) {
                    match prev {
                        Some(old) => {
                            roots.insert(scope.clone(), old);
                        }
                        None => {
                            roots.remove(&scope);
                        }
                    }
                    return Err(err);
                }
            }
            {
                let mut pending = self
                    .org_quorum_pending
                    .lock()
                    .map_err(|_| DaemonError::Io("org_quorum_pending lock poisoned".to_owned()))?;
                let prev = pending.remove(&scope);
                if let Err(err) = persist_org_quorum_pending(&self.config.state_dir, &pending) {
                    if let Some(old) = prev {
                        pending.insert(scope.clone(), old);
                    }
                    return Err(err);
                }
            }
            let existing = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
                .get_org_policy_state(&scope)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let next = OrgPolicyStateRow {
                org_scope: scope.clone(),
                signer_set_epoch: entry.next_root.signer_set_epoch,
                policy_epoch: existing.as_ref().map_or(0, |r| r.policy_epoch),
                not_after_ns: existing
                    .as_ref()
                    .map_or(now_ns.saturating_add(86_400_000_000_000), |r| {
                        r.not_after_ns
                    }),
                max_wall_ns: existing
                    .as_ref()
                    .map_or(86_400_000_000_000, |r| r.max_wall_ns),
                elapsed_wall_ns: existing.as_ref().map_or(0, |r| r.elapsed_wall_ns),
                freeze_active: existing.as_ref().is_some_and(|r| r.freeze_active),
                freeze_epoch: existing.as_ref().map_or(0, |r| r.freeze_epoch),
                updated_ns: now_ns,
            };
            self.kernel_db
                .lock()
                .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
                .upsert_org_policy_state(&next)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            if let Ok(mut states) = self.org_states.lock() {
                states.insert(next.org_scope.clone(), next.clone());
            }
            self.append_org_audit(
                "org_quorum_rotate_activated",
                serde_json::json!({
                    "effective_after_ns": entry.effective_after_ns,
                    "org_scope": next.org_scope,
                    "signer_set_epoch": next.signer_set_epoch,
                })
                .to_string(),
                now_ns,
            );
            activated = activated.saturating_add(1);
        }
        Ok(activated)
    }

    fn org_quorum_root(&self, org_scope: &str) -> Result<OrgQuorumTrustRoot, DaemonError> {
        self.org_quorum_root_at(org_scope, OsClock::now_ns(&SystemClock))
    }

    fn org_quorum_root_at(
        &self,
        org_scope: &str,
        now_ns: i64,
    ) -> Result<OrgQuorumTrustRoot, DaemonError> {
        let _ = self.activate_due_org_rotations(now_ns);
        let guard = self
            .org_quorum_roots
            .lock()
            .map_err(|_| DaemonError::Io("org_quorum_roots lock poisoned".to_owned()))?;
        guard.get(org_scope).cloned().ok_or_else(|| {
            DaemonError::Policy(format!("no pinned quorum root for org_scope '{org_scope}'"))
        })
    }

    fn org_status_from_row(&self, row: &OrgPolicyStateRow, now_ns: i64) -> OrgFreezeStatusResp {
        let last_seen = self
            .org_last_wall_ns
            .lock()
            .ok()
            .map(|mut g| {
                let prev = g.get(&row.org_scope).copied().unwrap_or(now_ns);
                if now_ns >= prev {
                    g.insert(row.org_scope.clone(), now_ns);
                }
                prev
            })
            .unwrap_or(now_ns);
        let grace = evaluate_org_lease(
            &OrgLeaseState {
                not_after_ns: row.not_after_ns,
                max_wall_ns: row.max_wall_ns,
                elapsed_wall_ns: row.elapsed_wall_ns,
                freeze_active: row.freeze_active,
            },
            now_ns,
            last_seen,
            60_000_000_000,
        );
        OrgFreezeStatusResp {
            frozen: row.freeze_active,
            active_policy_epoch: row.policy_epoch,
            signer_set_epoch: row.signer_set_epoch,
            not_after_ns: Some(row.not_after_ns),
            remaining_wall_ns: Some(row.max_wall_ns.saturating_sub(row.elapsed_wall_ns)),
            grace_mode: grace.as_str().to_owned(),
        }
    }

    fn append_org_audit(&self, action: &str, payload_jcs: String, now_ns: i64) {
        let seq = self.next_audit_seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(audit) = self.audit_db.lock() {
            let _ = audit.append_idempotent(&AuditOutboxEntry {
                outbox_seq: OutboxSeq(seq),
                event_id: uuid::Uuid::now_v7(),
                category: AuditCategory::PolicyDecision,
                actor: action.to_owned(),
                payload_jcs,
                created_ns: now_ns,
            });
        }
    }

    /// Stops an active proximity session that the current policy no longer permits.
    ///
    /// Call it after each engine change. A poisoned lock must not skip the check.
    fn recheck_proximity_policy(&self) {
        let mut sup = self
            .proximity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let policy = self
            .policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let audit = self
            .audit_db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = sup.on_policy_change(
            &policy,
            self.axes.egress,
            OsClock::now_ns(&SystemClock),
            Some(&audit),
        );
    }

    fn handle_org_mdm_reload(
        &self,
        req: &OrgMdmEnvelopeV2,
    ) -> Result<OrgFreezeStatusResp, DaemonError> {
        self.handle_org_mdm_reload_at(req, OsClock::now_ns(&SystemClock))
    }

    pub fn handle_org_mdm_reload_at(
        &self,
        req: &OrgMdmEnvelopeV2,
        now_ns: i64,
    ) -> Result<OrgFreezeStatusResp, DaemonError> {
        let root = self.org_quorum_root_at(&req.org_scope, now_ns)?;
        let existing = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
            .get_org_policy_state(&req.org_scope)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let min_epoch = existing.as_ref().map_or(0, |r| r.policy_epoch);
        verify_org_mdm_v2(req, &root, min_epoch).map_err(|e| DaemonError::Policy(e.to_string()))?;

        // Sticky freeze precedence: reload never clears an active freeze.
        let next = OrgPolicyStateRow {
            org_scope: req.org_scope.clone(),
            signer_set_epoch: req.signer_set_epoch,
            policy_epoch: req.policy_epoch,
            not_after_ns: req.not_after_ns,
            max_wall_ns: req.max_wall_ns,
            elapsed_wall_ns: existing.as_ref().map_or(0, |r| r.elapsed_wall_ns),
            freeze_active: existing.as_ref().is_some_and(|r| r.freeze_active),
            freeze_epoch: existing.as_ref().map_or(0, |r| r.freeze_epoch),
            updated_ns: now_ns,
        };
        // Held from the rebuild to the swap, so a concurrent bundle reload cannot be lost.
        let applied = self.bundles.lock();
        let candidate_engine = {
            let mut guard = self
                .org_overlays
                .lock()
                .map_err(|_| DaemonError::Io("org_overlays lock poisoned".to_owned()))?;
            let mut next_overlays = guard.clone();
            next_overlays.insert(req.org_scope.clone(), req.cedar_payload.clone());
            let new_engine = self
                .bundles
                .rebuild(&applied, next_overlays.values())
                .map_err(|e| DaemonError::Policy(e.to_string()))?;
            persist_org_overlays(&self.config.state_dir, &next_overlays)?;
            *guard = next_overlays;
            new_engine
        };
        self.kernel_db
            .lock()
            .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
            .upsert_org_policy_state(&next)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        {
            let mut pol = self
                .policy
                .write()
                .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
            *pol = candidate_engine;
        }
        drop(applied);
        self.recheck_proximity_policy();
        if let Ok(mut states) = self.org_states.lock() {
            states.insert(next.org_scope.clone(), next.clone());
        }
        self.append_org_audit(
            "org_mdm_reload",
            serde_json::json!({
                "freeze_active": next.freeze_active,
                "org_scope": next.org_scope,
                "policy_epoch": next.policy_epoch,
                "signer_set_epoch": next.signer_set_epoch,
            })
            .to_string(),
            now_ns,
        );
        Ok(self.org_status_from_row(&next, now_ns))
    }

    /// Returns `true` when `org_policy_state` marks `'bootstrap:selfhost'` frozen.
    pub fn is_bootstrap_selfhost_frozen(&self) -> Result<bool, DaemonError> {
        if let Ok(states) = self.org_states.lock()
            && let Some(row) = states.get(srx_store::BOOTSTRAP_ORG_SCOPE)
        {
            return Ok(row.freeze_active);
        }
        self.kernel_db
            .lock()
            .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
            .is_bootstrap_selfhost_frozen()
            .map_err(|e| DaemonError::Store(e.to_string()))
    }

    fn handle_org_freeze(
        &self,
        req: &EmergencyFreezeFrameV1,
    ) -> Result<OrgFreezeStatusResp, DaemonError> {
        let root = self.org_quorum_root(&req.org_scope)?;
        let now_ns = OsClock::now_ns(&SystemClock);
        let existing = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
            .get_org_policy_state(&req.org_scope)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let min_epoch = existing.as_ref().map_or(0, |r| r.policy_epoch);
        verify_org_freeze_v1(req, &root, min_epoch)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;

        let next = OrgPolicyStateRow {
            org_scope: req.org_scope.clone(),
            signer_set_epoch: req.signer_set_epoch,
            policy_epoch: req.policy_epoch,
            not_after_ns: existing.as_ref().map_or(req.expires_ns, |r| r.not_after_ns),
            max_wall_ns: existing.as_ref().map_or(0, |r| r.max_wall_ns),
            elapsed_wall_ns: existing.as_ref().map_or(0, |r| r.elapsed_wall_ns),
            freeze_active: true,
            freeze_epoch: req.policy_epoch,
            updated_ns: now_ns,
        };
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
        db.upsert_org_policy_state(&next)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if req.org_scope == srx_store::BOOTSTRAP_ORG_SCOPE {
            let ext = srx_store::BootstrapExtV1 {
                schema_ver: srx_store::BOOTSTRAP_EXT_SCHEMA_VER,
                action: "freeze_scope".to_owned(),
                generation: req.policy_epoch,
                manifest_sha256: None,
                candidate_oid: None,
                quorum_verified: 1,
                walkthrough_required: true,
                freeze_scope: Some(srx_store::BOOTSTRAP_ORG_SCOPE.to_owned()),
                reason: Some(format!("reason_code={}", req.reason_code)),
            };
            db.enqueue_bootstrap_audit(&ext, "srxd", now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        drop(db);
        if let Ok(mut states) = self.org_states.lock() {
            states.insert(next.org_scope.clone(), next.clone());
        }
        self.append_org_audit(
            "org_freeze",
            serde_json::json!({
                "freeze_epoch": next.freeze_epoch,
                "org_scope": next.org_scope,
                "reason_code": req.reason_code,
                "selector_scope": req.selector_scope,
            })
            .to_string(),
            now_ns,
        );
        Ok(self.org_status_from_row(&next, now_ns))
    }

    fn handle_org_freeze_clear(
        &self,
        req: &OrgFreezeClearReq,
    ) -> Result<OrgFreezeStatusResp, DaemonError> {
        let root = self.org_quorum_root(&req.org_scope)?;
        let now_ns = OsClock::now_ns(&SystemClock);
        let existing = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
            .get_org_policy_state(&req.org_scope)
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .ok_or_else(|| DaemonError::BadRequest("no active org_policy_state".to_owned()))?;
        verify_org_freeze_clear_v1(req, &root, existing.freeze_epoch)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;

        let next = OrgPolicyStateRow {
            policy_epoch: existing.policy_epoch.max(req.clear_epoch),
            freeze_active: false,
            updated_ns: now_ns,
            ..existing
        };
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
        db.upsert_org_policy_state(&next)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if req.org_scope == srx_store::BOOTSTRAP_ORG_SCOPE {
            let ext = srx_store::BootstrapExtV1 {
                schema_ver: srx_store::BOOTSTRAP_EXT_SCHEMA_VER,
                action: "freeze_clear".to_owned(),
                generation: next.policy_epoch,
                manifest_sha256: None,
                candidate_oid: None,
                quorum_verified: u16::try_from(req.signatures.len()).unwrap_or(u16::MAX),
                walkthrough_required: true,
                freeze_scope: Some(srx_store::BOOTSTRAP_ORG_SCOPE.to_owned()),
                reason: None,
            };
            db.enqueue_bootstrap_audit(&ext, "srxd", now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        drop(db);
        if let Ok(mut states) = self.org_states.lock() {
            states.insert(next.org_scope.clone(), next.clone());
        }
        self.append_org_audit(
            "org_freeze_clear",
            serde_json::json!({
                "clear_epoch": req.clear_epoch,
                "org_scope": next.org_scope,
                "policy_epoch": next.policy_epoch,
            })
            .to_string(),
            now_ns,
        );
        Ok(self.org_status_from_row(&next, now_ns))
    }

    fn handle_org_quorum_rotate(
        &self,
        req: &OrgQuorumRotateReq,
    ) -> Result<OrgFreezeStatusResp, DaemonError> {
        let root = self.org_quorum_root(&req.org_scope)?;
        let now_ns = OsClock::now_ns(&SystemClock);
        let outcome = verify_org_quorum_rotate_v1(req, &root, now_ns)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;

        let existing = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
            .get_org_policy_state(&req.org_scope)
            .map_err(|e| DaemonError::Store(e.to_string()))?;

        if outcome.immediate {
            let prev_root = {
                let mut roots = self
                    .org_quorum_roots
                    .lock()
                    .map_err(|_| DaemonError::Io("org_quorum_roots lock poisoned".to_owned()))?;
                let prev = roots.insert(req.org_scope.clone(), outcome.next_root.clone());
                let persist_res = persist_org_quorum_roots(&self.config.state_dir, &roots);
                if let Err(err) = persist_res {
                    match prev {
                        Some(old) => {
                            roots.insert(req.org_scope.clone(), old);
                        }
                        None => {
                            roots.remove(&req.org_scope);
                        }
                    }
                    return Err(err);
                }
                prev
            };
            let _ = prev_root;

            let next = OrgPolicyStateRow {
                org_scope: req.org_scope.clone(),
                signer_set_epoch: outcome.next_root.signer_set_epoch,
                policy_epoch: existing.as_ref().map_or(0, |r| r.policy_epoch),
                not_after_ns: existing
                    .as_ref()
                    .map_or(now_ns.saturating_add(86_400_000_000_000), |r| {
                        r.not_after_ns
                    }),
                max_wall_ns: existing
                    .as_ref()
                    .map_or(86_400_000_000_000, |r| r.max_wall_ns),
                elapsed_wall_ns: existing.as_ref().map_or(0, |r| r.elapsed_wall_ns),
                freeze_active: existing.as_ref().is_some_and(|r| r.freeze_active),
                freeze_epoch: existing.as_ref().map_or(0, |r| r.freeze_epoch),
                updated_ns: now_ns,
            };
            self.kernel_db
                .lock()
                .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
                .upsert_org_policy_state(&next)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            if let Ok(mut states) = self.org_states.lock() {
                states.insert(next.org_scope.clone(), next.clone());
            }
            {
                let mut pending = self
                    .org_quorum_pending
                    .lock()
                    .map_err(|_| DaemonError::Io("org_quorum_pending lock poisoned".to_owned()))?;
                if pending.contains_key(&req.org_scope) {
                    let prev = pending.remove(&req.org_scope);
                    if let Err(err) = persist_org_quorum_pending(&self.config.state_dir, &pending) {
                        if let Some(old) = prev {
                            pending.insert(req.org_scope.clone(), old);
                        }
                        return Err(err);
                    }
                }
            }
            self.append_org_audit(
                "org_quorum_rotate_immediate",
                serde_json::json!({
                    "immediate": true,
                    "org_scope": next.org_scope,
                    "signer_set_epoch": next.signer_set_epoch,
                })
                .to_string(),
                now_ns,
            );
            return Ok(self.org_status_from_row(&next, now_ns));
        }

        {
            let mut pending = self
                .org_quorum_pending
                .lock()
                .map_err(|_| DaemonError::Io("org_quorum_pending lock poisoned".to_owned()))?;
            let prev = pending.insert(
                req.org_scope.clone(),
                PendingOrgRotation {
                    effective_after_ns: outcome.effective_after_ns,
                    next_root: outcome.next_root.clone(),
                },
            );
            if let Err(err) = persist_org_quorum_pending(&self.config.state_dir, &pending) {
                match prev {
                    Some(old) => {
                        pending.insert(req.org_scope.clone(), old);
                    }
                    None => {
                        pending.remove(&req.org_scope);
                    }
                }
                return Err(err);
            }
        }
        self.append_org_audit(
            "org_quorum_rotate_cooldown",
            serde_json::json!({
                "effective_after_ns": outcome.effective_after_ns,
                "immediate": false,
                "org_scope": req.org_scope,
                "target_signer_set_epoch": outcome.next_root.signer_set_epoch,
            })
            .to_string(),
            now_ns,
        );
        let fallback = existing.unwrap_or(OrgPolicyStateRow {
            org_scope: req.org_scope.clone(),
            signer_set_epoch: root.signer_set_epoch,
            policy_epoch: 0,
            not_after_ns: now_ns,
            max_wall_ns: 0,
            elapsed_wall_ns: 0,
            freeze_active: false,
            freeze_epoch: 0,
            updated_ns: now_ns,
        });
        Ok(self.org_status_from_row(&fallback, now_ns))
    }

    /// Capability tokens advertised inside `EXT_TAG_CAP_EXT_V2` (`ADR-0040`, `RFC-A`).
    pub const DAEMON_EXT_CAPS_V2: &[&str] = &[
        "review_v1",
        "sdlc_v1",
        "eval_wasm_v1",
        srx_proto::EXT_CAP_REVIEW_PROOF_V1,
        srx_proto::EXT_CAP_CONTRACTS_V1,
        srx_proto::EXT_CAP_REPRO_V1,
        srx_proto::EXT_CAP_HAVO_V1,
        srx_proto::EXT_CAP_TWIN_V1,
        srx_proto::EXT_CAP_SPECULATE_V1,
        srx_proto::EXT_CAP_EDGE_INGRESS_V1,
        srx_proto::EXT_CAP_CHECKER_LIB_V1,
        srx_proto::EXT_CAP_HOST_DISCOVERY_V1,
        srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1,
        srx_proto::EXT_CAP_DELEGATED_POLICY_V1,
        srx_proto::EXT_CAP_A2A_CONTRACT_V1,
        srx_proto::EXT_CAP_EVOLUTION_V1,
        srx_proto::EXT_CAP_XR_PEER_V1,
    ];

    /// Capability bits currently implemented by `srxd`.
    ///
    /// Bits beyond this mask are masked out during handshake intersection.
    pub const DAEMON_SUPPORTED_CAPS: CapFlags = CapFlags::from_bits_truncate(
        CapFlags::EXT_TLV_V1.bits()
            | CapFlags::SHM_VIEWPORT_V1.bits()
            | CapFlags::THREAD_RAIL_V1.bits()
            | CapFlags::PROVENANCE_V1.bits()
            | CapFlags::MULTIBUFFER_DIFF_V1.bits()
            | CapFlags::MCP_APPS_HOST_V1.bits()
            | CapFlags::DRIVE_CONTROL_V1.bits()
            | CapFlags::COLLAB_PRESENCE_V1.bits()
            | CapFlags::VOICE_DRAFT_V1.bits()
            | CapFlags::MOBILE_APPROVAL_V1.bits()
            | CapFlags::STYLUS_MARKUP_V1.bits()
            | CapFlags::WEB_SHARE_READONLY_V1.bits()
            | CapFlags::TV_WALLBOARD_V1.bits()
            | CapFlags::PIN_ORDER_V1.bits()
            | CapFlags::WEB_TRANSPORT_V1.bits()
            | CapFlags::PLAN_V1.bits()
            | CapFlags::SWARM_V1.bits()
            | CapFlags::PQC_ENVELOPE_V2.bits()
            | CapFlags::PLUGIN_V1.bits()
            | CapFlags::BLOB_SWARM_V1.bits()
            | CapFlags::MARKET_V1.bits()
            | CapFlags::AIRGAP_BUNDLE_V1.bits()
            | CapFlags::PROXIMITY_V1.bits()
            | CapFlags::MORPH_FIDELITY_V1.bits()
            | CapFlags::IDENTITY_V1.bits()
            | CapFlags::PTC_V1.bits()
            | CapFlags::QUOTA_POOL_V1.bits()
            | CapFlags::SHELL_DRAWER_V1.bits()
            | CapFlags::COLLAB_LIVE_V1.bits()
            | CapFlags::OUTLINER_GRAPH_V1.bits()
            | CapFlags::OUTLINER_V4_EXT.bits()
            | CapFlags::PTC_V2.bits()
            | CapFlags::INLINE_EDIT_V1.bits()
            | CapFlags::MORPH_FIDELITY_V2.bits()
            | CapFlags::ROAM_PARITY_V1.bits()
            | CapFlags::PTY_CURSOR_V1.bits()
            | CapFlags::TEAM_SPACES_V1.bits()
            | CapFlags::BROWSER_VIEWPORT_V1.bits()
            | CapFlags::REPLAY_TAPE_V2.bits()
            | CapFlags::SHADOW_OUTBOX_V1.bits()
            | CapFlags::CONTEXT_IR_V1.bits()
            | CapFlags::LOCAL_RULES_V1.bits()
            | CapFlags::CHAT_STREAM_V1.bits()
            | CapFlags::ASSURANCE_V1.bits()
            | CapFlags::SUMMON_DISPATCH_V1.bits()
            | CapFlags::WORKFLOW_PARITY_V1.bits(),
    );

    /// Evaluates the two-step greeting for local IPC connections using [`Self::DAEMON_SUPPORTED_CAPS`].
    pub fn handshake(hello: &ClientHello) -> Result<(ServerHello, Ready), DaemonError> {
        Self::handshake_with_caps(hello, Self::DAEMON_SUPPORTED_CAPS)
    }

    /// Evaluates the two-step greeting while intersecting client capabilities with `supported_caps`.
    ///
    /// Uses an empty [`handshake::HandshakeAuthority`]: token-digest and reconnect
    /// requests fail closed. Use [`Self::authenticate_handshake`] on a live runtime.
    pub fn handshake_with_caps(
        hello: &ClientHello,
        supported_caps: CapFlags,
    ) -> Result<(ServerHello, Ready), DaemonError> {
        Self::handshake_with_authority(hello, supported_caps, &handshake::HandshakeAuthority::new())
    }

    /// Returns the runtime handshake authority (token digests and reconnect secret).
    pub fn handshake_authority(&self) -> &handshake::HandshakeAuthority {
        &self.handshake_authority
    }

    /// Evaluates the greeting against this runtime's handshake authority.
    pub fn authenticate_handshake(
        &self,
        hello: &ClientHello,
    ) -> Result<(ServerHello, Ready), DaemonError> {
        Self::handshake_with_authority(
            hello,
            Self::DAEMON_SUPPORTED_CAPS,
            &self.handshake_authority,
        )
    }

    /// Evaluates the greeting, verifies the presented credential, and sets the reconnect-MAC policy.
    pub fn handshake_with_authority(
        hello: &ClientHello,
        supported_caps: CapFlags,
        authority: &handshake::HandshakeAuthority,
    ) -> Result<(ServerHello, Ready), DaemonError> {
        if hello.min_ver > hello.max_ver {
            return Err(DaemonError::BadRequest(
                "protocol version range inverted (min_ver > max_ver)".to_owned(),
            ));
        }
        let negotiated = DAEMON_PROTO_VERSION
            .negotiate_local_n1(hello.min_ver, hello.max_ver)
            .map_err(|_| {
                DaemonError::BadRequest(
                    "protocol version outside client supported range".to_owned(),
                )
            })?;
        let requires_reconnect_mac = authority.verify_hello(hello)?;
        let mut daemon_nonce = [0u8; 32];
        getrandom::fill(&mut daemon_nonce)
            .map_err(|e| DaemonError::Io(format!("daemon_nonce getrandom failed: {e}")))?;
        if daemon_nonce == [0u8; 32] {
            daemon_nonce[0] = 1;
        }
        let server_hello = ServerHello {
            negotiated,
            daemon_nonce,
            requires_reconnect_mac,
            session_caps: hello.client_caps & supported_caps.bits(),
        };
        let ready = Ready {
            negotiated,
            reconnect_mac: None,
        };
        Ok((server_hello, ready))
    }

    /// Configures an explicit validated `srx-editor-worker` binary path.
    pub fn set_editor_worker_bin(&self, bin: PathBuf) -> Result<(), DaemonError> {
        self.editor_worker
            .lock()
            .map_err(|_| DaemonError::Io("editor_worker lock poisoned".to_owned()))?
            .set_bin_override(bin)
    }

    fn editor_worker_call(&self, kind: u16, body: &[u8]) -> Result<Vec<u8>, DaemonError> {
        self.editor_worker
            .lock()
            .map_err(|_| DaemonError::Io("editor_worker lock poisoned".to_owned()))?
            .call(kind, body)
    }

    fn handle_editor_save(&self, body: &[u8]) -> Result<Vec<u8>, DaemonError> {
        let req: srx_proto::EditorHostOpReq = decode_json(body)?;
        let bytes = self.editor_worker_call(CMD_EDITOR_SAVE, body)?;
        let resp: srx_proto::EditorHostOpResp = decode_json(&bytes)?;
        let rel = req.doc_id.as_str();
        if rel.is_empty()
            || std::path::Path::new(rel).components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                )
            })
        {
            return Err(DaemonError::BadRequest(
                "invalid editor save path".to_owned(),
            ));
        }
        let dest = self.config.workspace_root.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| DaemonError::Io(e.to_string()))?;
        }
        std::fs::write(&dest, resp.result.as_bytes())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let patch = format!(
            "--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-{}\n+{}\n",
            "",
            resp.result.replace('\n', "\n+")
        );
        let _ = self
            .orch
            .worktree_apply_patch(&srx_proto::WorktreeApplyPatchReq {
                id: rel.to_owned(),
                patch_utf8: patch,
                cached: false,
                reverse: false,
                session_id: None,
            });
        Ok(bytes)
    }

    fn handle_editor_commit(&self, body: &[u8]) -> Result<Vec<u8>, DaemonError> {
        let req: srx_proto::EditorHostCommitReq = decode_json(body)?;
        let bytes = self.editor_worker_call(CMD_EDITOR_COMMIT, body)?;
        commit_workspace_git(&self.config.workspace_root, &req.message)?;
        Ok(bytes)
    }

    /// Starts the LAN TLS front after explicit `srx pair lan` opt-in.
    pub fn start_pair_lan(&self) -> Result<(), DaemonError> {
        self.pair_worker
            .lock()
            .map_err(|_| DaemonError::Io("pair_worker lock poisoned".to_owned()))?
            .start_lan()
    }

    /// Configures an explicit validated `srx-lsp` worker binary path.
    pub fn set_lsp_worker_bin(&self, bin: PathBuf) -> Result<(), DaemonError> {
        self.lsp_worker
            .lock()
            .map_err(|_| DaemonError::Io("lsp_worker lock poisoned".to_owned()))?
            .set_bin_override(bin)
    }

    /// Configures an explicit validated `srx-index` worker binary path.
    pub fn set_index_worker_bin(&self, bin: PathBuf) -> Result<(), DaemonError> {
        self.index_worker
            .lock()
            .map_err(|_| DaemonError::Io("index_worker lock poisoned".to_owned()))?
            .set_bin_override(bin)
    }

    /// Dispatches one JSON-body `RpcEnvelope` on the given socket plane with no negotiated ext caps.
    ///
    /// Returns `(response_json_bytes, should_shutdown)`.
    pub(crate) fn reject_if_dead_turn_approval(
        &self,
        approval_id: &str,
    ) -> Result<(), DaemonError> {
        if let Some(binding) = self.orch.pending_approval_turn_binding(approval_id)?
            && let (Some(session_id), Some(thread_id)) = (binding.session_id, binding.thread_id)
            && thread_id.starts_with("turn-")
            && !self.cuj1_turn_in_flight(&session_id)
        {
            let _ = self.orch.approval_decide(&ApprovalDecideReq {
                approval_id: approval_id.to_owned(),
                allow: false,
                actor: "srxd-cuj1".to_owned(),
                note: Some("expired: no live turn waiting for approval".to_owned()),
                payload_blake3: None,
            });
            return Err(DaemonError::BadRequest(
                "approval expired: no live turn is waiting for this decision".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn handle_rpc(
        &self,
        plane: SocketPlane,
        env: &RpcEnvelope,
    ) -> Result<(Vec<u8>, bool), DaemonError> {
        self.handle_rpc_with_caps(plane, env, &[])
    }

    /// Dispatches one JSON-body `RpcEnvelope` using the connection's negotiated `EXT_TAG_CAP_EXT_V2` tokens.
    ///
    /// Returns `(response_json_bytes, should_shutdown)`.
    pub fn handle_rpc_with_caps(
        &self,
        plane: SocketPlane,
        env: &RpcEnvelope,
        negotiated_ext_caps: &[String],
    ) -> Result<(Vec<u8>, bool), DaemonError> {
        self.rpc_lanes
            .record_dispatch(rpc_lanes::Lane::for_kind(env.kind));
        match env.kind {
            CMD_PING => {
                let status = self.status()?;
                let bytes =
                    serde_json::to_vec(&status).map_err(|e| DaemonError::Io(e.to_string()))?;
                Ok((bytes, false))
            }
            CMD_DOCTOR => {
                let report: DoctorReport = run_doctor_probes();
                let bytes =
                    serde_json::to_vec(&report).map_err(|e| DaemonError::Io(e.to_string()))?;
                Ok((bytes, false))
            }
            CMD_CONFIG_SHOW => {
                let bytes =
                    serde_json::to_vec(&self.axes).map_err(|e| DaemonError::Io(e.to_string()))?;
                Ok((bytes, false))
            }
            CMD_POLICY_EVAL => {
                let req: PolicyRequest = serde_json::from_slice(&env.body_bytes)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                let decision = self.evaluate_and_audit(&req)?;
                let bytes =
                    serde_json::to_vec(&decision).map_err(|e| DaemonError::Io(e.to_string()))?;
                Ok((bytes, false))
            }
            CMD_PLAN_GRAPH => {
                let mermaid = self.render_plan_graph(&self.config.workspace_root)?;
                Ok((mermaid.into_bytes(), false))
            }
            CMD_HOOK_STATUS => {
                const MAX_TRACKED_HOOK_SESSIONS: usize = 1024;
                let update: HookStatusUpdate = serde_json::from_slice(&env.body_bytes)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                if update.state.is_empty()
                    || update.state.len() > 64
                    || !update
                        .state
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(DaemonError::BadRequest(
                        "invalid hook status state".to_owned(),
                    ));
                }
                let mut guard = self
                    .hook_states
                    .lock()
                    .map_err(|_| DaemonError::Io("hook map poisoned".to_owned()))?;
                if !guard.contains_key(&update.session_id.0)
                    && guard.len() >= MAX_TRACKED_HOOK_SESSIONS
                    && let Some(oldest_key) = guard
                        .iter()
                        .min_by_key(|(_, v)| v.recorded_ns)
                        .map(|(k, _)| *k)
                {
                    guard.remove(&oldest_key);
                }
                guard.insert(update.session_id.0, update.clone());
                let bytes =
                    serde_json::to_vec(&update).map_err(|e| DaemonError::Io(e.to_string()))?;
                Ok((bytes, false))
            }
            CMD_SHUTDOWN => {
                if plane != SocketPlane::Admin {
                    return Err(DaemonError::UnauthorizedPlane(CMD_SHUTDOWN));
                }
                if let Ok(mut worker) = self.index_worker.lock() {
                    worker.shutdown();
                }
                if let Ok(mut worker) = self.editor_worker.lock() {
                    worker.shutdown();
                }
                if let Ok(mut worker) = self.lsp_worker.lock() {
                    worker.shutdown();
                }
                if let Ok(mut worker) = self.pair_worker.lock() {
                    worker.shutdown();
                }
                if let Ok(mut csup) = self.collab_state.lock() {
                    csup.stop_worker();
                }
                if let Ok(mut dsup) = self.dap_state.lock() {
                    dsup.stop_worker();
                }
                let _ = self.flush_org_elapsed_wall();
                let _ = self.drain_outbox()?;
                Ok((b"{\"status\":\"stopping\"}".to_vec(), true))
            }
            CMD_WORKTREE_CREATE => {
                let req: WorktreeCreateReq = decode_json(&env.body_bytes)?;
                let rec = self.orch.worktree_create(&req)?;
                cuj1::bind_worktree_isolation(self, &rec.id);
                encode_json(&rec)
            }
            CMD_WORKTREE_LIST => encode_json(&self.orch.worktree_list()?),
            CMD_WORKTREE_STATUS => {
                let req: WorktreeStatusReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.worktree_status(&req)?)
            }
            CMD_WORKTREE_UPDATE_CARD => {
                let req: WorktreeCardUpdateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.worktree_update_card(&req)?)
            }
            CMD_WORKTREE_REMOVE => {
                let req: WorktreeRemoveReq = decode_json(&env.body_bytes)?;
                let rec = self
                    .orch
                    .worktree_list()?
                    .into_iter()
                    .find(|row| row.id == req.id || row.slug == req.id);
                self.orch.worktree_remove(&req)?;
                if let Some(rec) = rec {
                    cuj1::release_worktree_isolation(self, &rec.id);
                }
                Ok((b"{\"removed\":true}".to_vec(), false))
            }
            CMD_WORKTREE_DIFF => {
                let req: WorktreeDiffReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.worktree_diff(&req)?)
            }
            CMD_WORKTREE_APPLY_PATCH => {
                let req: WorktreeApplyPatchReq = decode_json(&env.body_bytes)?;
                if let Ok(live) = self.pty_mgr.list() {
                    let live_ids: std::collections::BTreeSet<String> = live
                        .into_iter()
                        .filter(|s| s.alive)
                        .map(|s| s.session_id)
                        .collect();
                    let _ = self
                        .orch
                        .clear_stale_worktree_owner(&req.id, |owner| live_ids.contains(owner));
                }
                encode_json(&self.orch.worktree_apply_patch(&req)?)
            }
            CMD_WORKTREE_COMMIT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WORKTREE_COMMIT));
                }
                let req: srx_proto::WorktreeCommitReq = decode_json(&env.body_bytes)?;
                let resp = self.orch.worktree_commit(&req)?;
                self.record_t3_audit(
                    "operator",
                    "worktree_commit",
                    &serde_json::json!({
                        "worktree_id": resp.worktree_id,
                        "commit_oid": resp.commit_oid,
                        "branch": resp.branch
                    })
                    .to_string(),
                );
                encode_json(&resp)
            }
            CMD_WORKTREE_PUSH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WORKTREE_PUSH));
                }
                let req: srx_proto::WorktreePushReq = decode_json(&env.body_bytes)?;
                let remote_name = req.remote.as_deref().unwrap_or("origin").trim();
                let approval_actor = req
                    .approval_actor
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let (principal_type, principal_id, human_approved) = match approval_actor {
                    Some(actor) => ("User", actor, true),
                    None => ("Agent", "unapproved", false),
                };
                let policy_req = PolicyRequest {
                    principal_type: principal_type.to_owned(),
                    principal_id: principal_id.to_owned(),
                    action: "WorktreePush".to_owned(),
                    resource_type: "Repo".to_owned(),
                    resource_id: format!("{}:{remote_name}", req.worktree_id),
                    context: srx_policy::PolicyContext {
                        session_id: SessionId([0u8; 16]),
                        autonomy_mode: self.axes.autonomy,
                        sandbox_tier: self.axes.sandbox,
                        egress_tier: self.axes.egress,
                        agent_mode: srx_proto::AgentMode::Build,
                        tainted_by_untrusted_read: false,
                        action_consumes_tainted_input: false,
                        target_is_pinned_llm_provider: false,
                        source_trust_rank: srx_proto::TrustRank::OperatorSigned,
                        action_risk: srx_proto::ActionRisk::ExternalMutation,
                        human_approved,
                        hardware_biometric_verified: false,
                        voice_confirmed: false,
                        has_verified_tier3_override: false,
                        pinned_allowlist_match: false,
                        room_shared: false,
                        scrubbed_clean: true,
                        surface_kind: srx_proto::SurfaceKind::Cli,
                        peer_role: String::new(),
                        peer_verified: false,
                        peer_revoked: false,
                        target_url_scheme: None,
                        target_url_host: None,
                        target_url_path: None,
                        expected_source_digest: None,
                        declassification: None,
                    },
                };
                let decision = self.evaluate_and_audit(&policy_req)?;
                if !matches!(decision.verdict, PolicyVerdict::Permit) {
                    return Err(DaemonError::Policy(decision.deny_reason.unwrap_or_else(
                        || format!("WorktreePush denied by policy: {:?}", decision.verdict),
                    )));
                }
                let airgap = self.axes.egress == EgressTier::AirgapLocal;
                let resp = self.orch.worktree_push(&req, airgap)?;
                self.record_t3_audit(
                    approval_actor.unwrap_or("operator"),
                    "worktree_push",
                    &serde_json::json!({
                        "worktree_id": resp.worktree_id,
                        "remote": resp.remote,
                        "branch": resp.branch
                    })
                    .to_string(),
                );
                encode_json(&resp)
            }
            CMD_WORKTREE_PR_DRAFT => {
                let mut req: srx_proto::WorktreePrDraftReq = decode_json(&env.body_bytes)?;
                if req
                    .base_branch
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
                {
                    req.base_branch = self
                        .handle_settings_get()
                        .ok()
                        .map(|s| s.default_pr_base_branch)
                        .filter(|b| !b.trim().is_empty());
                }
                encode_json(&self.orch.worktree_pr_draft(&req)?)
            }
            CMD_RUN_CREATE => {
                let req: RunCreateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.run_create(&req)?)
            }
            CMD_RUN_LIST => encode_json(&self.orch.run_list()?),
            CMD_RUN_UPDATE => {
                let req: RunUpdateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.run_update(&req)?)
            }
            CMD_TASK_CREATE => {
                let req: TaskCreateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.task_create(&req)?)
            }
            CMD_TASK_UPDATE => {
                let req: TaskUpdateReq = decode_json(&env.body_bytes)?;
                self.enforce_step_fence(
                    &req.task_id,
                    req.expected_step_seq,
                    req.expected_step.as_deref(),
                    req.expected_state_blake3.as_deref(),
                )?;
                encode_json(&self.orch.task_update(&req)?)
            }
            CMD_TASK_LIST => {
                let req: TaskListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.task_list(&req)?)
            }
            CMD_WORKER_START => {
                let req: WorkerStartReq = decode_json(&env.body_bytes)?;
                if let Some(raw_server) = req.target_server.as_deref() {
                    let target = raw_server.trim();
                    if !matches!(target, "local" | "localhost") {
                        let registered = self.handle_machine_list()?;
                        if !registered
                            .iter()
                            .any(|m| m.machine_id == target || m.label == target)
                        {
                            return Err(DaemonError::BadRequest(format!(
                                "remote target server '{target}' is not a registered paired machine"
                            )));
                        }
                    }
                }
                let cwd = match req.worktree_id.as_deref() {
                    Some(id) if !req.command.is_empty() => Some(
                        self.orch
                            .worktree_status(&WorktreeStatusReq { id: id.to_owned() })?
                            .record
                            .path,
                    ),
                    _ => None,
                };
                let mut session_id = None;
                let started = self.orch.worker_start_with(&req, || {
                    let Some((program, args)) = req.command.split_first() else {
                        return Ok(None);
                    };
                    let spawned = self.pty_mgr.spawn(
                        &SessionSpawnReq {
                            worktree_id: req.worktree_id.clone(),
                            cwd,
                            program: Some(program.clone()),
                            args: args.to_vec(),
                            cols: Some(100),
                            rows: Some(30),
                        },
                        &self.config.workspace_root.to_string_lossy(),
                    )?;
                    session_id = Some(spawned.session_id);
                    Ok(session_id.clone())
                });
                match started {
                    Ok(rec) => encode_json(&rec),
                    Err(err) => {
                        if let Some(sid) = session_id {
                            let _ = self.pty_mgr.kill(&SessionKillReq { session_id: sid });
                        }
                        Err(err)
                    }
                }
            }
            CMD_WORKER_DONE => {
                let req: WorkerDoneReq = decode_json(&env.body_bytes)?;
                self.enforce_step_fence(
                    &req.task_id,
                    req.expected_step_seq,
                    req.expected_step.as_deref(),
                    req.expected_state_blake3.as_deref(),
                )?;
                encode_json(&self.orch.worker_done(&req)?)
            }
            CMD_WORKER_LIST => {
                let req: WorkerListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.worker_list(&req)?)
            }
            CMD_MAILBOX_SEND => {
                let req: MailboxSendReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.mailbox_send(&req)?)
            }
            CMD_MAILBOX_CHECK => {
                let req: MailboxCheckReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.mailbox_check(&req)?)
            }
            CMD_GATE_CREATE => {
                let req: GateCreateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.gate_create(&req)?)
            }
            CMD_GATE_RESOLVE => {
                let req: GateResolveReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.gate_resolve(&req)?)
            }
            CMD_GATE_LIST => {
                let req: GateListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.gate_list(&req)?)
            }
            CMD_SESSION_SPAWN => {
                let req: SessionSpawnReq = decode_json(&env.body_bytes)?;
                encode_json(
                    &self
                        .pty_mgr
                        .spawn(&req, &self.config.workspace_root.to_string_lossy())?,
                )
            }
            CMD_SESSION_LIST => encode_json(&self.pty_mgr.list()?),
            CMD_SESSION_WRITE => {
                let req: SessionWriteReq = decode_json(&env.body_bytes)?;
                self.pty_mgr.write(&req)?;
                Ok((b"{\"written\":true}".to_vec(), false))
            }
            CMD_SESSION_READ => {
                let req: SessionReadReq = decode_json(&env.body_bytes)?;
                encode_json(&self.pty_mgr.read(&req)?)
            }
            CMD_SESSION_READ_V2 => {
                let req: SessionReadV2Req = decode_json(&env.body_bytes)?;
                encode_json(&self.pty_mgr.read_v2(&req)?)
            }
            CMD_SESSION_RESIZE => {
                let req: SessionResizeReq = decode_json(&env.body_bytes)?;
                self.pty_mgr.resize(&req)?;
                Ok((b"{\"resized\":true}".to_vec(), false))
            }
            CMD_SESSION_KILL => {
                let req: SessionKillReq = decode_json(&env.body_bytes)?;
                self.pty_mgr.kill(&req)?;
                Ok((b"{\"killed\":true}".to_vec(), false))
            }
            CMD_APPROVAL_LIST => encode_json(&self.orch.approval_list()?),
            CMD_APPROVAL_DECIDE => {
                let req: ApprovalDecideReq = decode_json(&env.body_bytes)?;
                if let Some(settled) =
                    self.maybe_settle_deep_link_approval_at(&req, Instant::now())?
                {
                    encode_json(&settled)
                } else {
                    self.reject_if_dead_turn_approval(&req.approval_id)?;
                    encode_json(&self.orch.approval_decide(&req)?)
                }
            }
            CMD_PAIR_CREATE => {
                let req: PairCreateReq = decode_json(&env.body_bytes)?;
                let require_approval = self
                    .handle_settings_get()
                    .map(|s| s.require_approval_for_new_devices)
                    .unwrap_or(true);
                let rec = self.orch.pair_create_with_policy(&req, require_approval)?;
                if !require_approval {
                    self.record_t3_audit(
                        "settings-policy",
                        "pair_auto_approved",
                        &serde_json::json!({
                            "device_id": rec.id,
                            "surface": rec.surface
                        })
                        .to_string(),
                    );
                }
                let nonce = pair_nonce_from_id(&rec.id);
                if let Ok(kernel) = self.kernel_db.lock() {
                    kernel
                        .insert_pairing_nonce(&nonce, rec.expires_ns)
                        .map_err(|e| DaemonError::Store(e.to_string()))?;
                }
                encode_json(&rec)
            }
            CMD_PAIR_LIST => {
                if env.body_bytes.is_empty() {
                    encode_json(&self.orch.pair_list_bounded(
                        SystemClock.now_ns(),
                        srx_proto::MAX_PAIR_LIST_INLINE_BYTES,
                    )?)
                } else {
                    let req: srx_proto::PairListPageReq = decode_json(&env.body_bytes)?;
                    encode_json(&self.orch.pair_list_page(&req)?)
                }
            }
            CMD_PAIR_REVOKE => {
                let req: PairRevokeReq = decode_json(&env.body_bytes)?;
                self.orch.pair_revoke(&req)?;
                if let Ok(device_id) = uuid::Uuid::parse_str(&req.device_id)
                    && let Ok(kernel) = self.kernel_db.lock()
                {
                    let _ = kernel.revoke_paired_device_key(
                        *device_id.as_bytes(),
                        srx_sys::SystemClock.now_ns(),
                    );
                }
                self.on_crl_revoke();
                Ok((b"{\"revoked\":true}".to_vec(), false))
            }
            CMD_PAIR_APPROVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_PAIR_APPROVE));
                }
                let req: srx_proto::PairApproveReq = decode_json(&env.body_bytes)?;
                let rec = self.orch.pair_approve(&req)?;
                let nonce = pair_nonce_from_id(&rec.id);
                if let Ok(kernel) = self.kernel_db.lock() {
                    kernel
                        .consume_pairing_nonce(&nonce, srx_sys::SystemClock.now_ns())
                        .map_err(|e| DaemonError::Store(e.to_string()))?;
                    if rec.approved
                        && let Ok(device_id) = uuid::Uuid::parse_str(&rec.id)
                    {
                        let _ = kernel.upsert_paired_device_key(
                            *device_id.as_bytes(),
                            nonce,
                            None,
                            1,
                            1,
                            rec.created_ns,
                        );
                    }
                }
                self.record_t3_audit(
                    &req.actor,
                    "pair_approve",
                    &serde_json::json!({
                        "device_id": rec.id,
                        "approved": rec.approved,
                        "revoked": rec.revoked
                    })
                    .to_string(),
                );
                encode_json(&rec)
            }
            CMD_THREAD_CREATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_THREAD_CREATE));
                }
                let mut req: srx_proto::ThreadCreateReq = decode_json(&env.body_bytes)?;
                if req.provider.trim().is_empty()
                    || req.provider.trim().eq_ignore_ascii_case("default")
                {
                    req.provider = self
                        .handle_settings_get()
                        .map(|s| s.default_thread_provider)
                        .unwrap_or_else(|_| "claude".to_owned());
                }
                let rec = self.orch.thread_create(&req)?;
                self.record_t3_audit(
                    "operator",
                    "thread_create",
                    &serde_json::json!({
                        "thread_id": rec.id,
                        "provider": rec.provider,
                        "model": rec.model
                    })
                    .to_string(),
                );
                encode_json(&rec)
            }
            CMD_THREAD_LIST => encode_json(&self.orch.thread_list()?),
            CMD_DELTA_SNAPSHOT => {
                let st = self
                    .delta_state
                    .lock()
                    .map_err(|_| DaemonError::Io("delta state lock poisoned".to_owned()))?;
                encode_json(&st.snapshot())
            }
            CMD_DELTA_BLAME => {
                let req: srx_proto::DeltaBlameReq = decode_json(&env.body_bytes)?;
                let st = self
                    .delta_state
                    .lock()
                    .map_err(|_| DaemonError::Io("delta state lock poisoned".to_owned()))?;
                encode_json(&st.blame(&req)?)
            }
            CMD_DELTA_RECORD_OP => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DELTA_RECORD_OP));
                }
                let req: srx_proto::DeltaRecordOpReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .delta_state
                    .lock()
                    .map_err(|_| DaemonError::Io("delta state lock poisoned".to_owned()))?;
                let resp = st.record_op(&req)?;
                st.save(&self.config.state_dir)?;
                encode_json(&resp)
            }
            CMD_DELTA_WORKTREE_FORK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DELTA_WORKTREE_FORK));
                }
                let req: srx_proto::DeltaForkReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .delta_state
                    .lock()
                    .map_err(|_| DaemonError::Io("delta state lock poisoned".to_owned()))?;
                let resp = st.fork_worktree(&req)?;
                st.save(&self.config.state_dir)?;
                encode_json(&resp)
            }
            CMD_DELTA_WORKTREE_SWITCH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DELTA_WORKTREE_SWITCH));
                }
                let req: srx_proto::DeltaSwitchReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .delta_state
                    .lock()
                    .map_err(|_| DaemonError::Io("delta state lock poisoned".to_owned()))?;
                let resp = st.switch_worktree(&req)?;
                st.save(&self.config.state_dir)?;
                encode_json(&resp)
            }
            CMD_DELTA_REWIND => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DELTA_REWIND));
                }
                let req: srx_proto::DeltaRewindReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .delta_state
                    .lock()
                    .map_err(|_| DaemonError::Io("delta state lock poisoned".to_owned()))?;
                let resp = st.rewind(&req)?;
                st.save(&self.config.state_dir)?;
                encode_json(&resp)
            }
            CMD_DELTA_COMMENT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DELTA_COMMENT));
                }
                let req: srx_proto::DeltaCommentReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .delta_state
                    .lock()
                    .map_err(|_| DaemonError::Io("delta state lock poisoned".to_owned()))?;
                let resp = st.comment(&req)?;
                st.save(&self.config.state_dir)?;
                encode_json(&resp)
            }
            CMD_DELTA_SHARE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DELTA_SHARE));
                }
                let req: srx_proto::DeltaShareReq = decode_json(&env.body_bytes)?;
                let st = self
                    .delta_state
                    .lock()
                    .map_err(|_| DaemonError::Io("delta state lock poisoned".to_owned()))?;
                encode_json(&st.share(&req)?)
            }
            CMD_COLLAB_JOIN => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_COLLAB_JOIN));
                }
                let req: srx_proto::CollabJoinReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .collab_state
                    .lock()
                    .map_err(|_| DaemonError::Io("collab state lock poisoned".to_owned()))?;
                let resp = st.join(&req)?;
                let _ = st.ensure_worker_spawned(
                    &self.config.state_dir,
                    &req.thread_id,
                    req.relay_url.as_deref(),
                    req.egress,
                );
                encode_json(&resp)
            }
            CMD_COLLAB_LEAVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_COLLAB_LEAVE));
                }
                let req: srx_proto::CollabLeaveReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .collab_state
                    .lock()
                    .map_err(|_| DaemonError::Io("collab state lock poisoned".to_owned()))?;
                encode_json(&st.leave(&req)?)
            }
            CMD_COLLAB_FOLLOW => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_COLLAB_FOLLOW));
                }
                let req: srx_proto::CollabFollowReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .collab_state
                    .lock()
                    .map_err(|_| DaemonError::Io("collab state lock poisoned".to_owned()))?;
                encode_json(&st.follow(&req)?)
            }
            CMD_COLLAB_VOICE_STATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_COLLAB_VOICE_STATE));
                }
                let req: srx_proto::CollabVoiceStateReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .collab_state
                    .lock()
                    .map_err(|_| DaemonError::Io("collab state lock poisoned".to_owned()))?;
                encode_json(&st.voice_state(&req)?)
            }
            CMD_COLLAB_PEER_CURSORS => {
                let req: srx_proto::CollabPeerCursorsReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .collab_state
                    .lock()
                    .map_err(|_| DaemonError::Io("collab state lock poisoned".to_owned()))?;
                encode_json(&st.peer_cursors(&req)?)
            }
            CMD_COLLAB_P2P_INFO => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_COLLAB_P2P_INFO));
                }
                let req: srx_proto::CollabP2pInfoReq = decode_json(&env.body_bytes)?;
                if req.room_id.trim().is_empty()
                    || req
                        .room_id
                        .chars()
                        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
                {
                    return Err(DaemonError::BadRequest(
                        "invalid room_id (empty, control, or BiDi characters)".to_owned(),
                    ));
                }
                let mut st = self
                    .collab_state
                    .lock()
                    .map_err(|_| DaemonError::Io("collab state lock poisoned".to_owned()))?;
                let resp = match st.worker_p2p_info()? {
                    None => srx_proto::CollabP2pInfoResp {
                        active: false,
                        node_id_hex: String::new(),
                        endpoint_addr_json: String::new(),
                        connected_peers: 0,
                    },
                    Some(info) => {
                        let endpoint_addr_json = info.endpoint_addr_json.unwrap_or_default();
                        let node_id_hex =
                            serde_json::from_str::<serde_json::Value>(&endpoint_addr_json)
                                .ok()
                                .and_then(|v| {
                                    v.get("id")
                                        .and_then(serde_json::Value::as_str)
                                        .map(str::to_owned)
                                })
                                .unwrap_or_default();
                        srx_proto::CollabP2pInfoResp {
                            active: info.p2p_active,
                            node_id_hex,
                            endpoint_addr_json,
                            connected_peers: info.connected_peers,
                        }
                    }
                };
                encode_json(&resp)
            }
            CMD_COLLAB_ADD_PEER => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_COLLAB_ADD_PEER));
                }
                let req: srx_proto::CollabAddPeerReq = decode_json(&env.body_bytes)?;
                if req.room_id.trim().is_empty()
                    || req
                        .room_id
                        .chars()
                        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
                {
                    return Err(DaemonError::BadRequest(
                        "invalid room_id (empty, control, or BiDi characters)".to_owned(),
                    ));
                }
                if req.peer_addr_json.trim().is_empty()
                    || req.peer_addr_json.len() > 8_192
                    || req
                        .peer_addr_json
                        .chars()
                        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
                {
                    return Err(DaemonError::BadRequest(
                        "invalid peer_addr_json (length 1..=8192, no control or BiDi chars)"
                            .to_owned(),
                    ));
                }
                if serde_json::from_str::<serde_json::Value>(&req.peer_addr_json).is_err() {
                    return Err(DaemonError::BadRequest(
                        "peer_addr_json must be valid JSON".to_owned(),
                    ));
                }
                let mut st = self
                    .collab_state
                    .lock()
                    .map_err(|_| DaemonError::Io("collab state lock poisoned".to_owned()))?;
                if st.active_worker_pid().is_none() {
                    return Err(DaemonError::BadRequest(
                        "no active collaboration worker".to_owned(),
                    ));
                }
                let ack = st.worker_add_peer(&srx_proto::CollabWorkerAddPeerReq {
                    endpoint_addr_json: req.peer_addr_json,
                    device_label: req.room_id,
                })?;
                let connected_peers = st
                    .worker_p2p_info()
                    .ok()
                    .flatten()
                    .map_or(0, |info| info.connected_peers);
                encode_json(&srx_proto::CollabAddPeerResp {
                    accepted: ack.is_some_and(|a| a.ok),
                    connected_peers,
                })
            }
            CMD_PROTOCOL_SURFACE_GET => {
                let st = self
                    .protocol_surface
                    .lock()
                    .map_err(|_| DaemonError::Io("protocol surface lock poisoned".to_owned()))?;
                encode_json(&srx_proto::ProtocolSurfaceSnapshotResp { state: st.clone() })
            }
            CMD_PROTOCOL_SURFACE_INGEST => {
                let req: srx_proto::ProtocolSurfaceIngestReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .protocol_surface
                    .lock()
                    .map_err(|_| DaemonError::Io("protocol surface lock poisoned".to_owned()))?;
                if let Some(task) = req.a2a_task {
                    let evicted = st.apply_a2a_task_counted(task);
                    self.protocol_a2a_ingests_total
                        .fetch_add(1, Ordering::Relaxed);
                    if evicted {
                        self.protocol_a2a_dropped_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                if let Some(event) = req.ag_ui_event {
                    let evicted = st.apply_ag_ui_event_counted(event);
                    self.protocol_ag_ui_ingests_total
                        .fetch_add(1, Ordering::Relaxed);
                    if evicted {
                        self.protocol_ag_ui_dropped_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                if let Some(diag) = req.lsp_diag {
                    let evicted = st.apply_lsp_diag_counted(diag);
                    self.protocol_lsp_ingests_total
                        .fetch_add(1, Ordering::Relaxed);
                    if evicted {
                        self.protocol_lsp_dropped_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                encode_json(&srx_proto::ProtocolSurfaceSnapshotResp { state: st.clone() })
            }
            CMD_PROTOCOL_SURFACE_CLEAR_LSP => {
                let req: srx_proto::ProtocolSurfaceClearLspReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .protocol_surface
                    .lock()
                    .map_err(|_| DaemonError::Io("protocol surface lock poisoned".to_owned()))?;
                st.clear_lsp_uri(&req.uri);
                encode_json(&srx_proto::ProtocolSurfaceSnapshotResp { state: st.clone() })
            }
            CMD_INTERACTION_ENQUEUE => {
                let req: srx_proto::InteractionEnqueueReq = decode_json(&env.body_bytes)?;
                let mut q = self
                    .interaction_queue
                    .lock()
                    .map_err(|_| DaemonError::Io("interaction queue lock poisoned".to_owned()))?;
                let (item, evicted) = q.enqueue(req);
                self.protocol_interaction_enqueues_total
                    .fetch_add(1, Ordering::Relaxed);
                if evicted {
                    self.protocol_interaction_dropped_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                encode_json(&srx_proto::InteractionItemResp { item, evicted })
            }
            CMD_INTERACTION_LIST => {
                let req: srx_proto::InteractionListReq = if env.body_bytes.is_empty() {
                    srx_proto::InteractionListReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                let q = self
                    .interaction_queue
                    .lock()
                    .map_err(|_| DaemonError::Io("interaction queue lock poisoned".to_owned()))?;
                encode_json(&q.list(req.session_id.as_deref(), req.pending_only))
            }
            CMD_INTERACTION_DECIDE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_INTERACTION_DECIDE));
                }
                let req: srx_proto::InteractionDecideReq = decode_json(&env.body_bytes)?;
                if let Some(ref raw) = req.answer_json {
                    let parsed = serde_json::from_str::<serde_json::Value>(raw)
                        .unwrap_or_else(|_| serde_json::Value::String(raw.clone()));
                    srx_kernel::mcp_wire::check_outbound_json_secrets(&parsed).map_err(|msg| {
                        DaemonError::BadRequest(format!("interaction answer blocked: {msg}"))
                    })?;
                }
                let mut q = self
                    .interaction_queue
                    .lock()
                    .map_err(|_| DaemonError::Io("interaction queue lock poisoned".to_owned()))?;
                let item = q
                    .decide(req)
                    .ok_or_else(|| DaemonError::BadRequest("unknown interaction id".to_owned()))?;
                encode_json(&srx_proto::InteractionItemResp {
                    item,
                    evicted: false,
                })
            }
            CMD_DAP_START => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DAP_START));
                }
                let req: srx_proto::DapStartReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .dap_state
                    .lock()
                    .map_err(|_| DaemonError::Io("dap state lock poisoned".to_owned()))?;
                encode_json(&st.start(&self.config.state_dir, &req)?)
            }
            CMD_DAP_SET_BREAKPOINTS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DAP_SET_BREAKPOINTS));
                }
                let req: srx_proto::DapSetBreakpointsReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .dap_state
                    .lock()
                    .map_err(|_| DaemonError::Io("dap state lock poisoned".to_owned()))?;
                encode_json(&st.set_breakpoints(&req)?)
            }
            CMD_DAP_STEP => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DAP_STEP));
                }
                let req: srx_proto::DapStepReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .dap_state
                    .lock()
                    .map_err(|_| DaemonError::Io("dap state lock poisoned".to_owned()))?;
                encode_json(&st.step(&req)?)
            }
            CMD_DAP_STACK_TRACE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DAP_STACK_TRACE));
                }
                let req: srx_proto::DapStackTraceReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .dap_state
                    .lock()
                    .map_err(|_| DaemonError::Io("dap state lock poisoned".to_owned()))?;
                encode_json(&st.stack_trace(&req)?)
            }
            CMD_DAP_VARIABLES => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DAP_VARIABLES));
                }
                let req: srx_proto::DapVariablesReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .dap_state
                    .lock()
                    .map_err(|_| DaemonError::Io("dap state lock poisoned".to_owned()))?;
                encode_json(&st.variables(&req)?)
            }
            CMD_DAP_EVALUATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DAP_EVALUATE));
                }
                let req: srx_proto::DapEvaluateReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .dap_state
                    .lock()
                    .map_err(|_| DaemonError::Io("dap state lock poisoned".to_owned()))?;
                encode_json(&st.evaluate(&req)?)
            }
            CMD_DAP_STOP => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DAP_STOP));
                }
                let req: srx_proto::DapStopReq = decode_json(&env.body_bytes)?;
                let mut st = self
                    .dap_state
                    .lock()
                    .map_err(|_| DaemonError::Io("dap state lock poisoned".to_owned()))?;
                encode_json(&st.stop(&req)?)
            }
            CMD_THREAD_SWITCH_MODEL => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_THREAD_SWITCH_MODEL));
                }
                let req: srx_proto::ThreadSwitchModelReq = decode_json(&env.body_bytes)?;
                let rec = self.orch.thread_switch_model(&req)?;
                self.record_t3_audit(
                    "operator",
                    "thread_switch_model",
                    &serde_json::json!({
                        "thread_id": rec.id,
                        "provider": rec.provider,
                        "model": rec.model
                    })
                    .to_string(),
                );
                encode_json(&rec)
            }
            CMD_THREAD_QUEUE_PUSH => {
                let req: srx_proto::ThreadQueuePushReq = decode_json(&env.body_bytes)?;
                let item = self.orch.thread_queue_push(&req)?;
                let auto_cp = self
                    .handle_settings_get()
                    .map(|s| s.auto_checkpoint_per_turn)
                    .unwrap_or(true);
                if auto_cp {
                    let next_turn = self
                        .orch
                        .thread_list()
                        .ok()
                        .and_then(|list| list.into_iter().find(|t| t.id == req.thread_id))
                        .map(|t| t.turn_count.saturating_add(1))
                        .unwrap_or(1);
                    let cp_req = srx_proto::ThreadCheckpointCreateReq {
                        thread_id: req.thread_id.clone(),
                        turn_index: next_turn,
                        label: Some(format!("auto-turn-{next_turn}")),
                    };
                    if let Ok(cp) = self.orch.thread_checkpoint_create(&cp_req) {
                        self.record_t3_audit(
                            "operator",
                            "thread_auto_checkpoint",
                            &serde_json::json!({
                                "thread_id": cp.thread_id,
                                "checkpoint_id": cp.id,
                                "turn_index": cp.turn_index,
                                "queue_item_id": item.id
                            })
                            .to_string(),
                        );
                    }
                }
                encode_json(&item)
            }
            CMD_THREAD_QUEUE_LIST => {
                let req: srx_proto::ThreadQueueListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.thread_queue_list(&req)?)
            }
            CMD_THREAD_HANDOFF => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_THREAD_HANDOFF));
                }
                let req: srx_proto::ThreadHandoffReq = decode_json(&env.body_bytes)?;
                let resp = self.orch.thread_handoff(&req)?;
                self.record_t3_audit(
                    "operator",
                    "thread_handoff",
                    &serde_json::json!({
                        "source_thread_id": resp.source_thread_id,
                        "target_thread_id": resp.target_thread.id,
                        "target_provider": resp.target_thread.provider
                    })
                    .to_string(),
                );
                encode_json(&resp)
            }
            CMD_THREAD_CHECKPOINT_CREATE => {
                let req: srx_proto::ThreadCheckpointCreateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.thread_checkpoint_create(&req)?)
            }
            CMD_THREAD_CHECKPOINT_LIST => {
                let req: srx_proto::ThreadCheckpointListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.thread_checkpoint_list(&req)?)
            }
            CMD_THREAD_CHECKPOINT_REVERT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_THREAD_CHECKPOINT_REVERT));
                }
                let req: srx_proto::ThreadCheckpointRevertReq = decode_json(&env.body_bytes)?;
                let resp = self.orch.thread_checkpoint_revert(&req)?;
                self.record_t3_audit(
                    "operator",
                    "thread_checkpoint_revert",
                    &serde_json::json!({
                        "thread_id": resp.thread_id,
                        "checkpoint_id": resp.checkpoint_id,
                        "reverted_files": resp.reverted_files
                    })
                    .to_string(),
                );
                encode_json(&resp)
            }
            CMD_THREAD_ARCHIVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_THREAD_ARCHIVE));
                }
                let req: srx_proto::ThreadArchiveReq = decode_json(&env.body_bytes)?;
                encode_json(&self.orch.thread_archive(&req)?)
            }
            CMD_THREAD_SETTLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_THREAD_SETTLE));
                }
                let req: srx_proto::ThreadSettleReq = decode_json(&env.body_bytes)?;
                let rec = self.orch.thread_settle(&req)?;
                self.record_t3_audit(
                    "operator",
                    "thread_settle",
                    &serde_json::json!({ "thread_id": rec.id }).to_string(),
                );
                encode_json(&rec)
            }
            CMD_THREAD_UNSETTLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_THREAD_UNSETTLE));
                }
                let req: srx_proto::ThreadUnsettleReq = decode_json(&env.body_bytes)?;
                let rec = self.orch.thread_unsettle(&req)?;
                self.record_t3_audit(
                    "operator",
                    "thread_unsettle",
                    &serde_json::json!({ "thread_id": rec.id }).to_string(),
                );
                encode_json(&rec)
            }
            CMD_EDITOR_OPEN => {
                let req: EditorOpenRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_editor_open(plane, &req)?)
            }
            CMD_EDITOR_WAIT_EVENT => {
                let req: EditorWaitEventRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_editor_wait_event(plane, &req)?)
            }
            CMD_EDITOR_AUDIT_SAVE => {
                let req: ProtectedSaveAuditRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_editor_audit_save(plane, &req)?)
            }
            CMD_EDITOR_APPLY | CMD_EDITOR_UNDO | CMD_EDITOR_REVIEW | CMD_EDITOR_CHUNK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(env.kind));
                }
                Ok((self.editor_worker_call(env.kind, &env.body_bytes)?, false))
            }
            CMD_EDITOR_SAVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_EDITOR_SAVE));
                }
                Ok((self.handle_editor_save(&env.body_bytes)?, false))
            }
            CMD_EDITOR_COMMIT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_EDITOR_COMMIT));
                }
                Ok((self.handle_editor_commit(&env.body_bytes)?, false))
            }
            CMD_ORG_MDM_RELOAD => {
                if plane != SocketPlane::Admin {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ORG_MDM_RELOAD));
                }
                let req: OrgMdmEnvelopeV2 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_org_mdm_reload(&req)?)
            }
            CMD_ORG_FREEZE => {
                if plane != SocketPlane::Admin {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ORG_FREEZE));
                }
                let req: EmergencyFreezeFrameV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_org_freeze(&req)?)
            }
            CMD_ORG_FREEZE_CLEAR => {
                if plane != SocketPlane::Admin {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ORG_FREEZE_CLEAR));
                }
                let req: OrgFreezeClearReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_org_freeze_clear(&req)?)
            }
            CMD_POLICY_BUNDLE_RELOAD => {
                if plane != SocketPlane::Admin {
                    return Err(DaemonError::UnauthorizedPlane(CMD_POLICY_BUNDLE_RELOAD));
                }
                let req: srx_proto::PolicyBundleReloadReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_policy_bundle_reload(&req)?)
            }
            CMD_ORG_QUORUM_ROTATE => {
                if plane != SocketPlane::Admin {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ORG_QUORUM_ROTATE));
                }
                let req: OrgQuorumRotateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_org_quorum_rotate(&req)?)
            }
            CMD_SCHEDULE_CREATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_SCHEDULE_CREATE));
                }
                let req: srx_proto::ScheduleCreateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_schedule_create(&req)?)
            }
            CMD_SCHEDULE_LIST => encode_json(&self.handle_schedule_list()?),
            CMD_SCHEDULE_DELETE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_SCHEDULE_DELETE));
                }
                let req: srx_proto::ScheduleIdReq = decode_json(&env.body_bytes)?;
                let deleted = self.handle_schedule_delete(&req)?;
                encode_json(&serde_json::json!({ "deleted": deleted }))
            }
            CMD_SCHEDULE_TOGGLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_SCHEDULE_TOGGLE));
                }
                let req: srx_proto::ScheduleToggleReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_schedule_toggle(&req)?)
            }
            CMD_SCHEDULE_RUN_NOW => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_SCHEDULE_RUN_NOW));
                }
                let req: srx_proto::ScheduleIdReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_schedule_run_now(&req)?)
            }
            CMD_BROWSER_OPEN => {
                let req: srx_proto::BrowserOpenReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_open(&req)?)
            }
            CMD_BROWSER_NAVIGATE => {
                let req: srx_proto::BrowserNavigateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_navigate(&req)?)
            }
            CMD_BROWSER_SNAPSHOT => {
                let req: srx_proto::BrowserSnapshotReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_snapshot(&req)?)
            }
            CMD_BROWSER_ACT => {
                let req: srx_proto::BrowserActReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_act(&req)?)
            }
            CMD_BROWSER_ADD_TO_CHAT => {
                let req: srx_proto::BrowserAddToChatReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_add_to_chat(&req)?)
            }
            CMD_BROWSER_LOGS => {
                let req: srx_proto::BrowserLogsReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_logs(&req)?)
            }
            CMD_BROWSER_RESIZE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_BROWSER_RESIZE));
                }
                let req: srx_proto::BrowserResizeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_resize(&req)?)
            }
            CMD_BROWSER_INPUT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_BROWSER_INPUT));
                }
                let req: srx_proto::BrowserInputReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_input(&req)?)
            }
            CMD_BROWSER_HISTORY => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_BROWSER_HISTORY));
                }
                let req: srx_proto::BrowserHistoryReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_history(&req)?)
            }
            CMD_BROWSER_CLOSE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_BROWSER_CLOSE));
                }
                let req: srx_proto::BrowserCloseReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_browser_close(&req)?)
            }
            CMD_DESIGN_OVERLAY_STATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DESIGN_OVERLAY_STATE));
                }
                let req: srx_proto::DesignOverlayToggleReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_design_overlay_state(&req)?)
            }
            CMD_DESIGN_SOURCEMAP_RESOLVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DESIGN_SOURCEMAP_RESOLVE));
                }
                let req: srx_proto::DesignSourcemapResolveReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_design_sourcemap_resolve(&req)?)
            }
            CMD_USAGE_SUMMARY => encode_json(&self.handle_usage_summary()?),
            CMD_CUSTOMIZATION_LIST => encode_json(&self.handle_customization_list()?),
            CMD_SESSION_FORK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_SESSION_FORK));
                }
                let req: srx_proto::SessionForkReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_session_fork(&req)?)
            }
            CMD_SUBAGENT_LIST => encode_json(&self.handle_subagent_list()?),
            CMD_SUBAGENT_SPAWN => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_SUBAGENT_SPAWN));
                }
                let req: srx_proto::SubagentSpawnReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_subagent_spawn(&req)?)
            }
            CMD_SUBAGENT_MESSAGE => {
                let req: srx_proto::SubagentMessageReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_subagent_message(&req)?)
            }
            CMD_SUBAGENT_KILL => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_SUBAGENT_KILL));
                }
                let req: srx_proto::SubagentKillReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_subagent_kill(&req)?)
            }
            CMD_LEARN_DRAFT => {
                let req: srx_proto::LearnDraftReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_learn_draft(&req)?)
            }
            CMD_LEARN_APPLY => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_LEARN_APPLY));
                }
                let req: srx_proto::LearnApplyReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_learn_apply(&req)?)
            }
            CMD_SETTINGS_GET => encode_json(&self.handle_settings_get()?),
            CMD_SETTINGS_UPDATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_SETTINGS_UPDATE));
                }
                let req: srx_proto::AntigravitySettingsUpdateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_settings_update(&req)?)
            }
            rpc_kind::PLUGIN_LIST => encode_json(&self.handle_plugin_list()?),
            rpc_kind::PLUGIN_INSTALL => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::PLUGIN_INSTALL));
                }
                let req: srx_proto::PluginInstallReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_install(&req)?)
            }
            rpc_kind::PLUGIN_ENABLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::PLUGIN_ENABLE));
                }
                let req: srx_proto::PluginActionReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_enable(&req)?)
            }
            rpc_kind::PLUGIN_DISABLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::PLUGIN_DISABLE));
                }
                let req: srx_proto::PluginActionReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_disable(&req)?)
            }
            rpc_kind::PLUGIN_REMOVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::PLUGIN_REMOVE));
                }
                let req: srx_proto::PluginActionReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_remove(&req)?)
            }
            rpc_kind::PLUGIN_APPROVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::PLUGIN_APPROVE));
                }
                let req: srx_proto::PluginApproveReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_approve(&req)?)
            }
            rpc_kind::PLUGIN_REVOKE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::PLUGIN_REVOKE));
                }
                let req: srx_proto::PluginRevokeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_revoke(&req)?)
            }
            rpc_kind::PLUGIN_EXPLAIN => {
                let req: srx_proto::PluginActionReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_explain(&req)?)
            }
            rpc_kind::PLUGIN_STATE_PUSH => {
                let req: srx_proto::PluginFaultPushReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_state_push(&req)?)
            }
            rpc_kind::PLUGIN_UI_SLOT_PATCH => {
                let req: srx_proto::PluginUiSlotPatchReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_ui_slot_patch(&req)?)
            }
            rpc_kind::PLUGIN_UI_SLOT_LIST => encode_json(&self.handle_plugin_ui_slot_list()?),
            rpc_kind::PLUGIN_CRL_GOSSIP_INGEST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::PLUGIN_CRL_GOSSIP_INGEST,
                    ));
                }
                let req: srx_proto::PluginCrlGossipIngestReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_crl_gossip_ingest(&req)?)
            }
            rpc_kind::PLUGIN_UI_SLOT_ACTION => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::PLUGIN_UI_SLOT_ACTION,
                    ));
                }
                let req: srx_proto::PluginUiSlotActionReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plugin_ui_slot_action(&req)?)
            }
            rpc_kind::MARKET_SEARCH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::MARKET_SEARCH));
                }
                let req: srx_proto::MarketSearchReq = if env.body_bytes.is_empty() {
                    srx_proto::MarketSearchReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&market::handle_market_search(&self.config.state_dir, &req)?)
            }
            rpc_kind::MARKET_SHARD_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::MARKET_SHARD_LIST));
                }
                encode_json(&market::handle_market_shard_list(&self.config.state_dir)?)
            }
            rpc_kind::CMD_BLOB_IMPORT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_BLOB_IMPORT));
                }
                let req: srx_proto::BlobImportRequest = decode_json(&env.body_bytes)?;
                let manifest = self
                    .blob
                    .import_local_artifact(&req)
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&manifest)
            }
            rpc_kind::CMD_BLOB_EXPORT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_BLOB_EXPORT));
                }
                let req: srx_proto::BlobExportRequest = decode_json(&env.body_bytes)?;
                let resp = self
                    .blob
                    .export_torrent(&req)
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_BLOB_FETCH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_BLOB_FETCH));
                }
                let req: srx_proto::BlobFetchRequest = decode_json(&env.body_bytes)?;
                if let Some(org_deny) =
                    self.evaluate_org_runtime_gate_action("FetchBlob", SystemClock.now_ns())
                {
                    return Err(DaemonError::Policy(
                        org_deny
                            .deny_reason
                            .unwrap_or_else(|| format!("{:?}", org_deny.verdict)),
                    ));
                }
                let explain = {
                    let pol = self
                        .policy
                        .read()
                        .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                    self.blob
                        .explain_target(
                            &srx_proto::BlobExplainRequest {
                                target: req.target.clone(),
                            },
                            self.axes.egress,
                            &pol,
                            SystemClock.now_ns(),
                        )
                        .map_err(DaemonError::BadRequest)?
                };
                if !explain.allowed {
                    return Err(DaemonError::Policy(explain.reason));
                }
                let resp = self
                    .blob
                    .fetch_via_worker(
                        &req,
                        self.axes.egress,
                        &self.audit_db,
                        &env.ext_bytes,
                        SystemClock.now_ns(),
                        true,
                    )
                    .map_err(|e| DaemonError::BadRequest(format!("{e:?}")))?;
                encode_json(&resp)
            }
            rpc_kind::CMD_BLOB_SEED => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_BLOB_SEED));
                }
                let req: srx_proto::BlobSeedRequest = decode_json(&env.body_bytes)?;
                if let Some(org_deny) =
                    self.evaluate_org_runtime_gate_action("SeedBlob", SystemClock.now_ns())
                {
                    return Err(DaemonError::Policy(
                        org_deny
                            .deny_reason
                            .unwrap_or_else(|| format!("{:?}", org_deny.verdict)),
                    ));
                }
                let explain = {
                    let pol = self
                        .policy
                        .read()
                        .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                    self.blob
                        .explain_target(
                            &srx_proto::BlobExplainRequest {
                                target: req.name.clone(),
                            },
                            self.axes.egress,
                            &pol,
                            SystemClock.now_ns(),
                        )
                        .map_err(DaemonError::BadRequest)?
                };
                if !explain.allowed {
                    return Err(DaemonError::Policy(explain.reason));
                }
                let resp = self
                    .blob
                    .seed_via_worker(
                        &req,
                        self.axes.egress,
                        &env.ext_bytes,
                        SystemClock.now_ns(),
                        true,
                    )
                    .map_err(|e| DaemonError::BadRequest(format!("{e:?}")))?;
                encode_json(&resp)
            }
            rpc_kind::CMD_BLOB_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_BLOB_STATUS));
                }
                let req: srx_proto::BlobStatusRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.blob.status(&req))
            }
            rpc_kind::CMD_BLOB_STOP => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_BLOB_STOP));
                }
                let req: srx_proto::BlobStopRequest = decode_json(&env.body_bytes)?;
                self.blob.stop(&req);
                encode_json(&serde_json::json!({"stopped": true}))
            }
            rpc_kind::CMD_BLOB_EXPLAIN => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_BLOB_EXPLAIN));
                }
                let req: srx_proto::BlobExplainRequest = decode_json(&env.body_bytes)?;
                let resp = {
                    let pol = self
                        .policy
                        .read()
                        .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                    self.blob
                        .explain_target(&req, self.axes.egress, &pol, SystemClock.now_ns())
                        .map_err(DaemonError::BadRequest)?
                };
                encode_json(&resp)
            }
            rpc_kind::CMD_PROXIMITY_ENABLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_PROXIMITY_ENABLE,
                    ));
                }
                let req: ProximityEnableReq = if env.body_bytes.is_empty() {
                    ProximityEnableReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                let ttl_secs = req.ttl_secs.unwrap_or(PROXIMITY_DEFAULT_TTL_SECS);
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let mut sup = self
                    .proximity
                    .lock()
                    .map_err(|_| DaemonError::Io("proximity lock poisoned".to_owned()))?;
                // Lock order: proximity, then policy, then audit_db.
                let policy = self
                    .policy
                    .read()
                    .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp = sup
                    .enable(
                        &policy,
                        self.axes.egress,
                        ttl_secs,
                        now_mono,
                        now_ns,
                        Some(&audit),
                    )
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_PROXIMITY_DISABLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_PROXIMITY_DISABLE,
                    ));
                }
                let req: ProximityDisableReq = if env.body_bytes.is_empty() {
                    ProximityDisableReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                let reason = req.reason.as_deref().unwrap_or("operator_disabled");
                let now_ns = SystemClock.now_ns();
                let mut sup = self
                    .proximity
                    .lock()
                    .map_err(|_| DaemonError::Io("proximity lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp = sup.disable(now_ns, reason, Some(&audit));
                encode_json(&resp)
            }
            rpc_kind::CMD_PROXIMITY_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_PROXIMITY_STATUS,
                    ));
                }
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let mut sup = self
                    .proximity
                    .lock()
                    .map_err(|_| DaemonError::Io("proximity lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let _ = sup.on_egress_tier_change(self.axes.egress, now_ns, Some(&audit));
                let _ = sup.poll_ttl(now_mono, now_ns, Some(&audit));
                encode_json(&sup.status(now_mono, now_ns))
            }
            rpc_kind::CMD_PROXIMITY_ENQUEUE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_PROXIMITY_ENQUEUE,
                    ));
                }
                let req: ProximityEnqueueReq = decode_json(&env.body_bytes)?;
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let mut sup = self
                    .proximity
                    .lock()
                    .map_err(|_| DaemonError::Io("proximity lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp = sup
                    .enqueue(self.axes.egress, &req, now_mono, now_ns, Some(&audit))
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_PROXIMITY_PAIR => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_PROXIMITY_PAIR));
                }
                let req: ProximityPairReq = decode_json(&env.body_bytes)?;
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let mut sup = self
                    .proximity
                    .lock()
                    .map_err(|_| DaemonError::Io("proximity lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp = sup
                    .pair(self.axes.egress, &req, now_mono, now_ns, Some(&audit))
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_PROXIMITY_WORKER_SYNC => {
                if plane != SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_PROXIMITY_WORKER_SYNC,
                    ));
                }
                let req: ProximityWorkerSyncReq = decode_json(&env.body_bytes)?;
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let mut sup = self
                    .proximity
                    .lock()
                    .map_err(|_| DaemonError::Io("proximity lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp =
                    sup.record_worker_sync(self.axes.egress, &req, now_mono, now_ns, Some(&audit));
                encode_json(&resp)
            }
            rpc_kind::CMD_MESH_ENABLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_MESH_ENABLE));
                }
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct EnableMeshReq {
                    #[serde(default)]
                    enable_tensor: bool,
                    #[serde(default)]
                    tensor_sock: Option<String>,
                    #[serde(default)]
                    spec_sock: Option<String>,
                }
                let req = if env.body_bytes.is_empty() {
                    EnableMeshReq {
                        enable_tensor: false,
                        tensor_sock: None,
                        spec_sock: None,
                    }
                } else {
                    decode_json::<EnableMeshReq>(&env.body_bytes)?
                };
                if req.tensor_sock.is_some() && !req.enable_tensor {
                    return Err(DaemonError::BadRequest(
                        "tensor_sock requires enable_tensor=true".to_owned(),
                    ));
                }
                if req.enable_tensor && self.axes.egress == EgressTier::InternetRelay {
                    return Err(DaemonError::BadRequest(
                        "enable_tensor is forbidden under InternetRelay (wired LanVpnMesh only)"
                            .to_owned(),
                    ));
                }
                if let Some(ref raw) = req.tensor_sock {
                    crate::mesh::validate_tensor_sock_path(Path::new(raw))
                        .map_err(DaemonError::BadRequest)?;
                }
                if let Some(ref raw) = req.spec_sock {
                    crate::mesh::validate_spec_sock_path(Path::new(raw))
                        .map_err(DaemonError::BadRequest)?;
                }
                let now_ns = SystemClock.now_ns();
                let allowed_peers_hex: Vec<String> = self
                    .kernel_db
                    .lock()
                    .ok()
                    .and_then(|kdb| kdb.list_active_paired_node_ids().ok())
                    .unwrap_or_default()
                    .into_iter()
                    .map(|id| {
                        let mut hex = String::with_capacity(64);
                        for b in id {
                            hex.push_str(&format!("{b:02x}"));
                        }
                        hex
                    })
                    .collect();
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp = msup
                    .enable(self.axes.egress, now_ns, Some(&audit))
                    .map_err(DaemonError::BadRequest)?;
                drop(audit);
                if self.worker_sock.exists()
                    && let Some(bin_path) = srx_sys::resolve_helper_bin("srx-mesh")
                {
                    let _ = msup.spawn_worker_with_sockets(
                        &bin_path,
                        &self.config.state_dir.join("mesh-store"),
                        &self.config.state_dir.join("mesh-data"),
                        &self.config.state_dir.join("mesh-staging"),
                        &self.worker_sock,
                        self.axes.egress,
                        &allowed_peers_hex,
                        req.enable_tensor,
                        req.tensor_sock.as_deref().map(Path::new),
                        req.spec_sock.as_deref().map(Path::new),
                    );
                }
                let mut out = serde_json::to_value(&resp)
                    .map_err(|e| DaemonError::Io(format!("encode mesh enable response: {e}")))?;
                if let Some(obj) = out.as_object_mut() {
                    obj.insert(
                        "spec_sock".to_owned(),
                        match req.spec_sock {
                            Some(s) => serde_json::Value::String(s),
                            None => serde_json::Value::Null,
                        },
                    );
                }
                encode_json(&out)
            }
            rpc_kind::CMD_MESH_DISABLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_MESH_DISABLE));
                }
                let now_ns = SystemClock.now_ns();
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                encode_json(&msup.disable(now_ns, Some(&audit)))
            }
            rpc_kind::CMD_MESH_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_MESH_STATUS));
                }
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let kdb = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                msup.on_egress_change(self.axes.egress, now_ns, Some(&audit));
                let _ = msup.reap_expired_leases(Some(&kdb), now_ns, Some(&audit));
                let active_leases = kdb.list_active_grants(now_ns).map(|g| g.len()).unwrap_or(0);
                let peers = msup.paired_peer_count();
                encode_json(&msup.status_json(now_mono, now_ns, active_leases, peers))
            }
            rpc_kind::CMD_MESH_PAUSE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_MESH_PAUSE));
                }
                #[derive(Deserialize)]
                struct PauseReq {
                    duration_secs: u64,
                }
                let req: PauseReq = decode_json(&env.body_bytes)?;
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp = msup
                    .pause(req.duration_secs, now_mono, now_ns, Some(&audit))
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_MESH_EVICT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_MESH_EVICT));
                }
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let kdb = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp = msup
                    .evict_guest_leases(&kdb, now_mono, now_ns, Some(&audit))
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_MESH_PROBE_PEERS => {
                let req: srx_proto::CapacityProbeReq = decode_json(&env.body_bytes)?;
                if plane == SocketPlane::Worker {
                    let now_mono = Instant::now();
                    let now_ns = SystemClock.now_ns();
                    let mut msup = self
                        .mesh_sup
                        .lock()
                        .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                    let resp = msup
                        .answer_capacity_probe(self.axes.egress, &req, now_mono, now_ns)
                        .map_err(DaemonError::BadRequest)?;
                    return encode_json(&resp);
                }
                let now_ms = u64::try_from(SystemClock.now_ns().max(0) / 1_000_000).unwrap_or(0);
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let resp = msup
                    .probe_peers(req, now_ms)
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_MESH_TRY_RESERVE => {
                let req: srx_proto::TryReserveReq = decode_json(&env.body_bytes)?;
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let pol = self
                    .policy
                    .read()
                    .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                let kdb = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp = msup
                    .try_reserve(
                        &kdb,
                        self.axes.egress,
                        self.axes.sandbox,
                        &pol,
                        req,
                        now_mono,
                        now_ns,
                        Some(&audit),
                    )
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_MESH_CANCEL_LEASE => {
                #[derive(Deserialize)]
                struct CancelLeaseReq {
                    lease_id: [u8; 16],
                }
                let req: CancelLeaseReq = decode_json(&env.body_bytes)?;
                let now_ns = SystemClock.now_ns();
                let kdb = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let resp = msup
                    .cancel_lease(&kdb, req.lease_id, now_ns, Some(&audit))
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_MESH_SUBMIT_JOB => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct SubmitJobReq {
                    job_id: String,
                    #[serde(default)]
                    lease_id: Option<[u8; 16]>,
                    #[serde(default)]
                    peer_device_id: Option<[u8; 16]>,
                }
                let req: SubmitJobReq = decode_json(&env.body_bytes)?;
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let pol = self
                    .policy
                    .read()
                    .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                let kdb = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let _ = msup.reap_expired_leases(Some(&kdb), now_ns, Some(&audit));
                let is_worker_plane = plane == SocketPlane::Worker;
                let target_peer = if is_worker_plane {
                    let Some(lease_id) = req.lease_id else {
                        return Err(DaemonError::BadRequest(
                            "worker job submit requires active lease_id".to_owned(),
                        ));
                    };
                    if !msup.has_active_lease_at(lease_id, now_ns) {
                        return Err(DaemonError::BadRequest(
                            "worker job submit requires active lease_id".to_owned(),
                        ));
                    }
                    let Some(peer_id) = msup.lease_peer(lease_id) else {
                        return Err(DaemonError::BadRequest(
                            "worker job submit requires lease peer mapping".to_owned(),
                        ));
                    };
                    Some(peer_id)
                } else {
                    req.peer_device_id
                        .or_else(|| req.lease_id.and_then(|id| msup.lease_peer(id)))
                };
                let resp = msup
                    .submit_job_gate(
                        self.axes.egress,
                        self.axes.sandbox,
                        &pol,
                        is_worker_plane,
                        &req.job_id,
                        target_peer,
                        now_mono,
                        now_ns,
                        Some(&audit),
                    )
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_MESH_STREAM_INFER => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct StreamInferReq {
                    request_id: String,
                    #[serde(default)]
                    lease_id: Option<[u8; 16]>,
                    #[serde(default)]
                    peer_device_id: Option<[u8; 16]>,
                    #[serde(default)]
                    is_local_private: bool,
                    #[serde(default)]
                    private_scope: Option<String>,
                    #[serde(default)]
                    runtime_class: Option<String>,
                }
                let req: StreamInferReq = decode_json(&env.body_bytes)?;
                let now_mono = Instant::now();
                let now_ns = SystemClock.now_ns();
                let pol = self
                    .policy
                    .read()
                    .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                let kdb = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let _ = msup.reap_expired_leases(Some(&kdb), now_ns, Some(&audit));
                let is_worker_plane = plane == SocketPlane::Worker;
                let target_peer = if is_worker_plane {
                    let Some(lease_id) = req.lease_id else {
                        return Err(DaemonError::BadRequest(
                            "worker stream infer requires active lease_id".to_owned(),
                        ));
                    };
                    if !msup.has_active_lease_at(lease_id, now_ns) {
                        return Err(DaemonError::BadRequest(
                            "worker stream infer requires active lease_id".to_owned(),
                        ));
                    }
                    let Some(peer_id) = msup.lease_peer(lease_id) else {
                        return Err(DaemonError::BadRequest(
                            "worker stream infer requires lease peer mapping".to_owned(),
                        ));
                    };
                    Some(peer_id)
                } else {
                    req.peer_device_id
                        .or_else(|| req.lease_id.and_then(|id| msup.lease_peer(id)))
                };
                let infer_opts = crate::mesh::MeshInferPolicyOpts {
                    is_local_private: req.is_local_private,
                    private_scope: req.private_scope.as_deref().unwrap_or("local-only"),
                    runtime_class: req.runtime_class.as_deref().unwrap_or("LocalUnverified"),
                };
                let resp = msup
                    .stream_infer_gate(
                        self.axes.egress,
                        self.axes.sandbox,
                        &pol,
                        is_worker_plane,
                        &req.request_id,
                        target_peer,
                        infer_opts,
                        now_mono,
                        now_ns,
                        Some(&audit),
                    )
                    .map_err(DaemonError::BadRequest)?;
                encode_json(&resp)
            }
            rpc_kind::CMD_MESH_LIST_PEERS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_MESH_LIST_PEERS,
                    ));
                }
                let msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                encode_json(&msup.list_peers_json())
            }
            rpc_kind::CMD_MESH_HEARTBEAT => {
                #[derive(Deserialize)]
                struct HeartbeatReq {
                    lease_id: [u8; 16],
                }
                let req: HeartbeatReq = decode_json(&env.body_bytes)?;
                let now_ns = SystemClock.now_ns();
                let kdb = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                let _ = msup.reap_expired_leases(Some(&kdb), now_ns, Some(&audit));
                encode_json(&msup.record_heartbeat(req.lease_id, now_ns))
            }
            rpc_kind::CMD_MESH_EXPLAIN => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_MESH_EXPLAIN));
                }
                #[derive(Deserialize)]
                struct ExplainReq {
                    job_id: String,
                }
                let req: ExplainReq = decode_json(&env.body_bytes)?;
                let msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                encode_json(&msup.explain_job(&req.job_id))
            }
            rpc_kind::CMD_MESH_DIAG => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_MESH_DIAG));
                }
                #[derive(Deserialize)]
                struct DiagReq {
                    trace_id: String,
                }
                let req: DiagReq = decode_json(&env.body_bytes)?;
                let msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                encode_json(&msup.explain_job(&req.trace_id))
            }
            rpc_kind::CMD_MESH_UPDATE_PEER_TRUST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_MESH_UPDATE_PEER_TRUST,
                    ));
                }
                let req: srx_proto::MeshPeerTrustUpdateReq = decode_json(&env.body_bytes)?;
                let now_ns = SystemClock.now_ns();
                if let Ok(kdb) = self.kernel_db.lock() {
                    // Best-effort DB write: succeeds whenever `paired_devices` already holds `device_id`.
                    let _ = kdb.upsert_mesh_peer_trust(&req, now_ns);
                }
                let mut msup = self
                    .mesh_sup
                    .lock()
                    .map_err(|_| DaemonError::Io("mesh_sup lock poisoned".to_owned()))?;
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Io("audit_db lock poisoned".to_owned()))?;
                msup.update_peer_trust(req, now_ns, Some(&audit));
                encode_json(&serde_json::json!({ "updated": true }))
            }
            rpc_kind::CMD_MESH_VERIFY_STAGED_BLOB => {
                if plane != SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_MESH_VERIFY_STAGED_BLOB,
                    ));
                }
                #[derive(Deserialize)]
                struct VerifyReq {
                    staged_path: String,
                    expected_blake3_hex: String,
                }
                let req: VerifyReq = decode_json(&env.body_bytes)?;
                let verified_dir = self.config.state_dir.join("mesh-verified");
                let dest = mesh::verify_staged_blob_atomic(
                    Path::new(&req.staged_path),
                    &verified_dir,
                    &req.expected_blake3_hex,
                )
                .map_err(DaemonError::BadRequest)?;
                encode_json(&serde_json::json!({ "verified_path": dest.to_string_lossy() }))
            }
            CMD_AUDIT_EXPORT => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_AUDIT_EXPORT));
                }
                let req: AuditExportReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_audit_export(&req)?)
            }
            CMD_DIAG_BUNDLE => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DIAG_BUNDLE));
                }
                encode_json(&self.handle_diag_bundle()?)
            }
            CMD_CHAT_SESSION_CREATE => {
                let req: srx_proto::ChatSessionCreateReq = if env.body_bytes.is_empty() {
                    Default::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_chat_session_create(&req)?)
            }
            CMD_CHAT_SESSION_LIST => {
                if let Ok(page) =
                    serde_json::from_slice::<srx_proto::ChatSessionListPageReq>(&env.body_bytes)
                {
                    encode_json(&self.handle_chat_session_list_page(&page)?)
                } else {
                    let req: srx_proto::ChatSessionListReq = if env.body_bytes.is_empty() {
                        Default::default()
                    } else {
                        decode_json(&env.body_bytes)?
                    };
                    encode_json(&self.handle_chat_session_list(req.include_archived)?)
                }
            }
            CMD_CHAT_SESSION_UPDATE => {
                let req: srx_proto::ChatSessionUpdateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_chat_session_update(&req)?)
            }
            CMD_CHAT_SESSION_GET => {
                let req: srx_proto::ChatSessionIdReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_chat_session_get(&req)?)
            }
            CMD_CHAT_SESSION_DELETE => {
                let req: srx_proto::ChatSessionIdReq = decode_json(&env.body_bytes)?;
                encode_json(
                    &serde_json::json!({ "deleted": self.handle_chat_session_delete(&req)? }),
                )
            }
            CMD_CHAT_SESSION_MOVE => {
                let req: srx_proto::ChatSessionMoveReq = decode_json(&env.body_bytes)?;
                encode_json(&serde_json::json!({ "moved": self.handle_chat_session_move(&req)? }))
            }
            CMD_CHAT_SESSION_EXPORT => {
                let req: srx_proto::ChatSessionIdReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_chat_session_export(&req)?)
            }
            CMD_CHAT_SESSION_IMPORT => {
                let req: srx_proto::ChatSessionExportResp = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_chat_session_import(&req)?)
            }
            CMD_CHAT_PROMPT => {
                let req: srx_proto::ChatPromptReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_chat_prompt(&req)?)
            }
            CMD_CHAT_INBOX_CANCEL => {
                let req: srx_proto::ChatInboxCancelReq = decode_json(&env.body_bytes)?;
                encode_json(
                    &serde_json::json!({ "cancelled": self.handle_chat_inbox_cancel(&req)? }),
                )
            }
            CMD_CHAT_INTERRUPT => {
                let req: srx_proto::ChatSessionIdReq = decode_json(&env.body_bytes)?;
                encode_json(
                    &serde_json::json!({ "interrupted": self.handle_chat_interrupt(&req)? }),
                )
            }
            CMD_CHAT_REVERT => {
                let req: srx_proto::ChatRevertReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_chat_revert(&req)?)
            }
            CMD_CHAT_COMPACT => {
                let req: srx_proto::ChatCompactReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_chat_compact(&req)?)
            }
            CMD_PIN_SYNC => {
                let req: srx_proto::PinSyncReq = if env.body_bytes.is_empty() {
                    Default::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_pin_sync(&req)?)
            }
            CMD_DIFF_COMMENT_ADD => {
                let req: srx_proto::DiffCommentAddReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_diff_comment_add(&req)?)
            }
            CMD_DIFF_COMMENT_LIST => {
                let req: srx_proto::DiffCommentListReq = if env.body_bytes.is_empty() {
                    Default::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_diff_comment_list(&req)?)
            }
            CMD_DIFF_COMMENT_RESOLVE => {
                let req: srx_proto::DiffCommentResolveReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_diff_comment_resolve(&req)?)
            }
            CMD_DIFF_COMMENT_SEND => {
                let req: srx_proto::DiffCommentSendReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_diff_comment_send(&req)?)
            }
            CMD_SESSION_PIVOT => {
                let req: srx_proto::SessionPivotReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_session_pivot(&req)?)
            }
            CMD_SESSION_PIVOT_STATUS => {
                let req: srx_proto::ChatSessionIdReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_session_pivot_status(&req)?)
            }
            CMD_SESSION_OSC7501 => {
                let req: srx_proto::SessionOsc7501UpdateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_session_osc7501(&req)?)
            }
            CMD_CONFINEMENT_ACK_RECORD => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_CONFINEMENT_ACK_RECORD));
                }
                let req: srx_proto::ConfinementAckRecordReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_confinement_ack_record(&req)?)
            }
            CMD_PAIR_EXCHANGE => {
                let req: srx_proto::PairExchangeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_pair_exchange(&req)?)
            }
            CMD_APPROVAL_DECIDE_SIGNED => {
                let req: srx_proto::ApprovalDecideSignedReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_approval_decide_signed(&req)?)
            }
            CMD_PUSH_REGISTER => {
                let req: srx_proto::PushRegisterReq = decode_json(&env.body_bytes)?;
                encode_json(&serde_json::json!({ "registered": self.handle_push_register(&req)? }))
            }
            CMD_PUSH_CLEAR => {
                let req: srx_proto::PushClearReq = decode_json(&env.body_bytes)?;
                encode_json(&serde_json::json!({ "cleared": self.handle_push_clear(&req)? }))
            }
            CMD_VOICE_SESSION => {
                let req: srx_proto::VoiceSessionReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_voice_session(&req)?)
            }
            CMD_AUTH_PROVIDER => {
                let req: srx_proto::AuthProviderReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_auth_provider(&req)?)
            }
            srx_proto::CMD_CHAT_BACKEND_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_CHAT_BACKEND_LIST,
                    ));
                }
                encode_json(&self.handle_chat_backend_list()?)
            }
            srx_proto::CMD_PALETTE_SUMMON => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_PALETTE_SUMMON,
                    ));
                }
                let req: srx_proto::PaletteSummonReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_palette_summon_at(&req, Instant::now())?)
            }
            srx_proto::CMD_DEEP_LINK_DISPATCH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_DEEP_LINK_DISPATCH,
                    ));
                }
                let req: srx_proto::DeepLinkDispatchReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_deep_link_dispatch_at(&req, Instant::now())?)
            }
            srx_proto::CMD_PALETTE_QUERY => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(srx_proto::CMD_PALETTE_QUERY));
                }
                let req: srx_proto::PaletteQueryReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_palette_query(&req)?)
            }
            srx_proto::CMD_CHAT_WORKER_REGISTER => {
                if plane != SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_CHAT_WORKER_REGISTER,
                    ));
                }
                let req: srx_proto::ChatWorkerRegisterReq = decode_json(&env.body_bytes)?;
                encode_json(&serde_json::json!({
                    "registered": self.handle_chat_worker_register(&req)?
                }))
            }
            srx_proto::CMD_CHAT_WORKER_TURN_START => {
                if plane != SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_CHAT_WORKER_TURN_START,
                    ));
                }
                let req: srx_proto::ChatWorkerTurnStartReq = decode_json(&env.body_bytes)?;
                encode_json(&serde_json::json!({
                    "started": self.handle_chat_worker_turn_start(&req)?
                }))
            }
            srx_proto::CMD_CHAT_WORKER_CANCEL => {
                if plane != SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_CHAT_WORKER_CANCEL,
                    ));
                }
                let req: srx_proto::ChatWorkerCancelReq = decode_json(&env.body_bytes)?;
                encode_json(&serde_json::json!({
                    "cancelled": self.handle_chat_worker_cancel(&req)?
                }))
            }
            srx_proto::CMD_CHAT_WORKER_EVENT => {
                if plane != SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_CHAT_WORKER_EVENT,
                    ));
                }
                let req: srx_proto::ChatWorkerEventReq = decode_json(&env.body_bytes)?;
                encode_json(&serde_json::json!({
                    "seq": self.handle_chat_worker_event(&req)?
                }))
            }
            CMD_MACHINE_LIST => encode_json(&self.handle_machine_list()?),
            CMD_MACHINE_MANAGE => {
                let req: srx_proto::MachineManageReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_machine_manage(&req)?)
            }
            rpc_kind::PLAN_LIST => encode_json(&self.handle_plan_list()?),
            rpc_kind::PLAN_GET => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::PLAN_GET));
                }
                let req: PlanGetRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plan_get(&req)?)
            }
            rpc_kind::PLAN_MUTATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::PLAN_MUTATE));
                }
                let req: PlanMutationOp = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plan_mutate(&req)?)
            }
            rpc_kind::PLAN_PROPOSE => {
                let req: PlanProposeRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plan_propose(&req)?)
            }
            rpc_kind::PLAN_PROPOSE_APPLY => {
                let req: PlanProposalApplyRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_plan_propose_apply(&req)?)
            }
            rpc_kind::SWARM_WORK_DISPATCH => {
                let req: WorkDispatchRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_work_dispatch(&req)?)
            }
            rpc_kind::SWARM_LOOP_START => {
                let req: LoopStartRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_loop_start(&req)?)
            }
            rpc_kind::INDEX_RANGE_START => {
                let req: MapRpcRequest = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_map_query(&req)?)
            }
            CMD_MCP_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_MCP_STATUS));
                }
                encode_json(&self.handle_mcp_status()?)
            }
            CMD_MCP_PROBE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_MCP_PROBE));
                }
                let req: McpProbeReq = if env.body_bytes.is_empty() {
                    McpProbeReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_mcp_probe(req)?)
            }
            CMD_MCP_GRANT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_MCP_GRANT));
                }
                let req: McpGrantReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_mcp_grant(req)?)
            }
            CMD_MCP_REVOKE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_MCP_REVOKE));
                }
                let req: McpRevokeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_mcp_revoke(req)?)
            }
            CMD_MCP_GRANTS_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_MCP_GRANTS_LIST));
                }
                let req: McpGrantsListReq = if env.body_bytes.is_empty() {
                    McpGrantsListReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_mcp_grants_list(req)?)
            }
            CMD_MCP_CALL => {
                let req: McpCallReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_mcp_call(req, plane)?)
            }
            CMD_INDEX_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_INDEX_STATUS));
                }
                encode_json(&self.handle_index_status()?)
            }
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
            | CMD_GRAPH_FORCE_LAYOUT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(env.kind));
                }
                self.validate_graph_request(env.kind, &env.body_bytes)?;
                let resp_bytes = self
                    .index_worker
                    .lock()
                    .map_err(|_| DaemonError::Io("index_worker lock poisoned".to_owned()))?
                    .call(env.kind, &env.body_bytes)?;
                Ok((resp_bytes, false))
            }
            CMD_LSP_START
            | CMD_LSP_DID_OPEN
            | CMD_LSP_DID_CHANGE
            | CMD_LSP_HOVER
            | CMD_LSP_DEFINITION
            | CMD_LSP_COMPLETION
            | CMD_LSP_DIAGNOSTICS
            | CMD_LSP_CODE_ACTIONS
            | CMD_LSP_DOC_SYMBOLS
            | CMD_LSP_FORMAT
            | CMD_LSP_STOP
            | CMD_LSP_REFERENCES
            | CMD_LSP_RENAME
            | CMD_LSP_SIGNATURE_HELP
            | CMD_LSP_INLAY_HINTS
            | CMD_LSP_WORKSPACE_SYMBOLS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(env.kind));
                }
                if env.kind == CMD_LSP_START {
                    let req: srx_proto::LspStartReq = decode_json(&env.body_bytes)?;
                    if !req.command.trim().is_empty() || !req.args.is_empty() {
                        return Err(DaemonError::BadRequest(
                            "Caller-supplied language server path is refused.".to_owned(),
                        ));
                    }
                    let val = req.workspace_root.as_str();
                    if val.trim().is_empty()
                        || val.chars().any(srx_proto::is_invisible_or_control)
                        || std::path::Path::new(val)
                            .components()
                            .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err(DaemonError::BadRequest(
                            "invalid LSP workspace_root (empty, control, BiDi, or traversal)"
                                .to_owned(),
                        ));
                    }
                } else if env.kind == CMD_LSP_RENAME {
                    let req: srx_proto::LspRenameReq = decode_json(&env.body_bytes)?;
                    if req.new_name.trim().is_empty()
                        || req.new_name.chars().any(srx_proto::is_invisible_or_control)
                        || std::path::Path::new(&req.new_name)
                            .components()
                            .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err(DaemonError::BadRequest(
                            "invalid LSP new_name (empty, control, BiDi, or traversal)".to_owned(),
                        ));
                    }
                }
                let resp_bytes = self
                    .lsp_worker
                    .lock()
                    .map_err(|_| DaemonError::Io("lsp_worker lock poisoned".to_owned()))?
                    .call(env.kind, &env.body_bytes)?;
                Ok((resp_bytes, false))
            }
            CMD_OUTLINER_PATCH_FILE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_OUTLINER_PATCH_FILE));
                }
                let req: srx_proto::OutlinerPatchFileReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_outliner_patch_file(req)?)
            }
            CMD_OUTLINER_RENAME_PAGE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_OUTLINER_RENAME_PAGE));
                }
                let req: srx_proto::OutlinerRenamePageReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_outliner_rename_page(req)?)
            }
            CMD_OUTLINER_DELETE_PAGE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_OUTLINER_DELETE_PAGE));
                }
                let req: srx_proto::OutlinerDeletePageReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_outliner_delete_page(req)?)
            }
            CMD_WHITEBOARD_LOAD => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WHITEBOARD_LOAD));
                }
                let req: srx_proto::WhiteboardLoadReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_whiteboard_load(req)?)
            }
            CMD_WHITEBOARD_PATCH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WHITEBOARD_PATCH));
                }
                let req: srx_proto::WhiteboardPatchReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_whiteboard_patch(req)?)
            }
            CMD_PDF_ANNOTATION_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_PDF_ANNOTATION_LIST));
                }
                let req: srx_proto::PdfAnnotationListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_pdf_annotation_list(req)?)
            }
            CMD_PDF_ANNOTATION_UPSERT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_PDF_ANNOTATION_UPSERT));
                }
                let req: srx_proto::PdfAnnotationUpsertReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_pdf_annotation_upsert(req)?)
            }
            CMD_VERIFY_SELF_TEST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_VERIFY_SELF_TEST));
                }
                encode_json(&self.handle_verify_self_test()?)
            }
            CMD_VERIFY_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_VERIFY_STATUS));
                }
                encode_json(&self.handle_verify_status()?)
            }
            CMD_RELAY_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_RELAY_STATUS));
                }
                encode_json(&self.handle_relay_status()?)
            }
            CMD_RELAY_PROBE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_RELAY_PROBE));
                }
                encode_json(&self.handle_relay_probe()?)
            }
            CMD_ID_INIT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_INIT));
                }
                let req: srx_proto::IdInitReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_id_init(req)?)
            }
            CMD_ID_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_STATUS));
                }
                encode_json(&self.handle_id_status()?)
            }
            CMD_ID_UNLINK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_UNLINK));
                }
                encode_json(&self.handle_id_unlink()?)
            }
            CMD_ID_DEVICE_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_DEVICE_LIST));
                }
                encode_json(&self.handle_id_device_list()?)
            }
            CMD_ID_DEVICE_ADD => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_DEVICE_ADD));
                }
                let req: srx_proto::IdDeviceAddReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_id_device_add(req)?)
            }
            CMD_ID_DEVICE_REVOKE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_DEVICE_REVOKE));
                }
                let req: srx_proto::IdDeviceRevokeReq = decode_json(&env.body_bytes)?;
                let resp = self.handle_id_device_revoke(req)?;
                self.on_crl_revoke();
                encode_json(&resp)
            }
            CMD_ID_LINK_TV => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_LINK_TV));
                }
                let req: srx_proto::IdLinkTvReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_id_link_tv(req)?)
            }
            CMD_ID_RECOVERY_EXPORT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_RECOVERY_EXPORT));
                }
                encode_json(&self.handle_id_recovery_export()?)
            }
            CMD_ID_VAULT_SYNC => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_VAULT_SYNC));
                }
                let req: srx_proto::IdVaultSyncReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_id_vault_sync(req)?)
            }
            CMD_ID_RECOVERY_ROTATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_RECOVERY_ROTATE));
                }
                let req: srx_proto::IdRecoveryRotateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_id_recovery_rotate(req)?)
            }
            CMD_ID_VAULT_PURGE_CHUNK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_VAULT_PURGE_CHUNK));
                }
                let req: srx_proto::IdVaultPurgeChunkReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_id_vault_purge_chunk(req)?)
            }
            CMD_ID_POLICY_APPLY => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_POLICY_APPLY));
                }
                let req: srx_proto::PolicyVaultApplyReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_id_policy_apply(req)?)
            }
            CMD_ID_FEDERATION_BIND => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_FEDERATION_BIND));
                }
                let req: srx_proto::IdFederationBindReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_id_federation_bind(req)?)
            }
            CMD_ID_FEDERATION_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_FEDERATION_LIST));
                }
                encode_json(&self.handle_id_federation_list()?)
            }
            CMD_ID_FEDERATION_REVOKE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_FEDERATION_REVOKE));
                }
                let req: srx_proto::IdFederationRevokeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_id_federation_revoke(req)?)
            }
            CMD_ID_PROFILE_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_ID_PROFILE_LIST));
                }
                encode_json(&self.handle_id_profile_list()?)
            }
            CMD_IDE_STATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_IDE_STATE));
                }
                encode_json(&self.handle_ide_state()?)
            }
            CMD_IDE_IMPORT_VSCODE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_IDE_IMPORT_VSCODE));
                }
                encode_json(&self.handle_ide_import_vscode()?)
            }
            CMD_WORKSPACE_FILE_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WORKSPACE_FILE_LIST));
                }
                let req: srx_proto::WorkspaceFileListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_workspace_file_list(&req)?)
            }
            CMD_WORKSPACE_FILE_READ => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WORKSPACE_FILE_READ));
                }
                let req: srx_proto::WorkspaceFileReadReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_workspace_file_read(&req)?)
            }
            CMD_WORKTREE_DIFF_SUMMARY => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WORKTREE_DIFF_SUMMARY));
                }
                let req: srx_proto::WorktreeDiffSummaryReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_worktree_diff_summary(&req)?)
            }
            CMD_WORKTREE_DIFF_FILE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WORKTREE_DIFF_FILE));
                }
                let req: srx_proto::WorktreeDiffFileReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_worktree_diff_file(&req)?)
            }
            CMD_MEDIA_STAT_RANGE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_MEDIA_STAT_RANGE));
                }
                let req: srx_proto::MediaStatRangeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_media_stat_range(&req)?)
            }
            CMD_BG_TASKS_SUMMARY => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_BG_TASKS_SUMMARY));
                }
                let req: srx_proto::BgTasksSummaryReq = if env.body_bytes.is_empty() {
                    srx_proto::BgTasksSummaryReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_bg_tasks_summary(&req)?)
            }
            CMD_WEBVIEW_HEALTH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WEBVIEW_HEALTH));
                }
                encode_json(&self.handle_webview_health()?)
            }
            CMD_WEBVIEW_RESTART => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_WEBVIEW_RESTART));
                }
                let req: srx_proto::WebviewRestartReq = if env.body_bytes.is_empty() {
                    srx_proto::WebviewRestartReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_webview_restart(&req)?)
            }
            CMD_MEDIA_RENDER_PREVIEW => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_MEDIA_RENDER_PREVIEW));
                }
                let req: srx_proto::MediaRenderPreviewReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_media_render_preview(&req)?)
            }
            CMD_DEVICE_APPROVAL_CHECK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(CMD_DEVICE_APPROVAL_CHECK));
                }
                let req: srx_proto::DeviceApprovalCheckReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_device_approval_check(&req)?)
            }
            CMD_INLINE_EDIT_START => {
                let req: InlineEditStartReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_inline_edit_start(plane, &req)?)
            }
            CMD_INLINE_EDIT_CHUNK => {
                let req: InlineEditChunkReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_inline_edit_chunk(plane, &req)?)
            }
            CMD_INLINE_EDIT_CANCEL => {
                let req: InlineEditCancelReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_inline_edit_cancel(plane, &req)?)
            }
            srx_proto::CMD_VIEWPORT_SESSION_OPEN => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_VIEWPORT_SESSION_OPEN,
                    ));
                }
                let req: srx_proto::ViewportSessionOpenReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_viewport_session_open(&req)?)
            }
            srx_proto::CMD_VIEWPORT_FRAME_PULL => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_VIEWPORT_FRAME_PULL,
                    ));
                }
                let req: srx_proto::ViewportFramePullReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_viewport_frame_pull(&req)?)
            }
            srx_proto::CMD_VIEWPORT_INPUT_SEND => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_VIEWPORT_INPUT_SEND,
                    ));
                }
                let req: srx_proto::ViewportInputSendReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_viewport_input_send(&req)?)
            }
            srx_proto::CMD_VIEWPORT_TAKEOVER_REQUEST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_VIEWPORT_TAKEOVER_REQUEST,
                    ));
                }
                let req: srx_proto::ViewportTakeoverReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_viewport_takeover_request(&req)?)
            }
            srx_proto::CMD_VIEWPORT_TAKEOVER_RESUME => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_VIEWPORT_TAKEOVER_RESUME,
                    ));
                }
                let req: srx_proto::ViewportTakeoverResumeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_viewport_takeover_resume(&req)?)
            }
            srx_proto::CMD_VIEWPORT_SESSION_CLOSE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_VIEWPORT_SESSION_CLOSE,
                    ));
                }
                let req: srx_proto::ViewportSessionCloseReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_viewport_session_close(&req)?)
            }
            rpc_kind::CMD_REVIEW_UNIT_GET => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_REVIEW_UNIT_GET,
                    ));
                }
                let req: srx_proto::ReviewUnitIdReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_review_unit_get(&req)?)
            }
            rpc_kind::CMD_REVIEW_UNIT_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_REVIEW_UNIT_LIST,
                    ));
                }
                let req: srx_proto::ReviewUnitListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_review_unit_list(&req)?)
            }
            rpc_kind::CMD_REVIEW_DISMISS_FEEDBACK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_REVIEW_DISMISS_FEEDBACK,
                    ));
                }
                let req: srx_proto::DismissedFeedbackRecord = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_review_dismiss_feedback(&req)?)
            }
            rpc_kind::CMD_REVIEW_CONFLICTS_CHECK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_REVIEW_CONFLICTS_CHECK,
                    ));
                }
                let req: srx_proto::ConflictCheckReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_review_conflicts_check(&req)?)
            }
            rpc_kind::CMD_REVIEW_PROOF_GET => {
                let req: srx_proto::ReviewProofGetReq = decode_json(&env.body_bytes)?;
                if negotiated_ext_caps
                    .iter()
                    .any(|tok| tok == srx_proto::EXT_CAP_HAVO_V1)
                {
                    encode_json(&self.handle_review_proof_get_v2(plane, &req)?)
                } else {
                    encode_json(&self.handle_review_proof_get(plane, &req)?)
                }
            }
            rpc_kind::CMD_REVIEW_DECIDE => {
                let req: srx_proto::ReviewDecideReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_review_decide(plane, "operator", &req)?)
            }
            rpc_kind::CMD_REVIEW_FREEZE_AUTOCLEAR => {
                let req: srx_proto::ReviewFreezeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_review_freeze_autoclear(plane, "operator", &req)?)
            }
            rpc_kind::CMD_REVIEW_QUEUE_STATUS => {
                let req: crate::review::ReviewQueueStatusReq = if env.body_bytes.is_empty() {
                    crate::review::ReviewQueueStatusReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_review_queue_status(plane, &req)?)
            }
            rpc_kind::CMD_CONTRACT_BATCH_CREATE => {
                let req: srx_proto::ContractBatchCreateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_contract_batch_create(plane, "operator", &req)?)
            }
            rpc_kind::CMD_CONTRACT_BATCH_GET => {
                let req: srx_proto::ContractBatchGetReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_contract_batch_get(plane, &req)?)
            }
            rpc_kind::CMD_CONTRACT_BATCH_LIST => {
                let req: srx_proto::ContractBatchListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_contract_batch_list(plane, &req)?)
            }
            rpc_kind::CMD_CONTRACT_BATCH_VERIFY => {
                let req: srx_proto::ContractBatchVerifyReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_contract_batch_verify(plane, "operator", &req)?)
            }
            rpc_kind::CMD_CONTRACT_BATCH_ADVANCE => {
                let req: srx_proto::ContractBatchAdvanceReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_contract_batch_advance(
                    plane,
                    "operator",
                    srx_proto::EgressTier::AirgapLocal,
                    &req,
                )?)
            }
            rpc_kind::CMD_CONTRACT_BATCH_REVERT => {
                let req: srx_proto::ContractBatchRevertReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_contract_batch_revert(plane, "operator", &req)?)
            }
            rpc_kind::CMD_REPRO_BUNDLE_INGEST => {
                let req: srx_proto::ReproBundleIngestReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_repro_bundle_ingest(plane, "operator", &req)?)
            }
            rpc_kind::CMD_REPRO_RUN_OFFLINE => {
                let req: srx_proto::ReproRunOfflineReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_repro_run_offline(plane, "operator", &req)?)
            }
            rpc_kind::CMD_REPRO_INSPECT => {
                let req: crate::repro::ReproInspectReq = if env.body_bytes.is_empty() {
                    crate::repro::ReproInspectReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_repro_inspect(plane, &req)?)
            }
            srx_proto::CMD_DAEMON_DRAIN_RELOAD => {
                self.handle_daemon_drain_reload(&env.body_bytes, SystemClock.now_ns())
            }
            srx_proto::CMD_WAKEUP_UPSERT => {
                self.handle_wakeup_upsert(&env.body_bytes, SystemClock.now_ns())
            }
            srx_proto::CMD_WAKEUP_LIST => self.handle_wakeup_list(&env.body_bytes),
            srx_proto::CMD_WAKEUP_DELETE => self.handle_wakeup_delete(&env.body_bytes),
            srx_proto::CMD_WAKEUP_EXPLAIN => {
                self.handle_wakeup_explain(&env.body_bytes, SystemClock.now_ns())
            }
            srx_proto::CMD_AUTOPILOT_EXPLAIN => self.handle_autopilot_explain(&env.body_bytes),
            srx_proto::CMD_ENV_CONTROL => {
                self.handle_env_control(&env.body_bytes, SystemClock.now_ns())
            }
            rpc_kind::CMD_REPRO_SHADOW_REPLAY => {
                let req: srx_proto::ReproShadowReplayReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_repro_shadow_replay(plane, "operator", &req)?)
            }
            rpc_kind::CMD_MN_TWIN_SPAWN => {
                twin::require_twin_cap(negotiated_ext_caps)?;
                let req: srx_proto::TwinSpawnReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_twin_spawn(plane, "operator", &req)?)
            }
            rpc_kind::CMD_MN_TWIN_REPLAY_STEP => {
                twin::require_twin_cap(negotiated_ext_caps)?;
                let req: srx_proto::TwinReplayStepReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_twin_replay_step(plane, "operator", &req)?)
            }
            rpc_kind::CMD_MN_TWIN_SNAPSHOT_DIFF => {
                twin::require_twin_cap(negotiated_ext_caps)?;
                let req: srx_proto::TwinSnapshotDiffReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_twin_snapshot_diff(plane, "operator", &req)?)
            }
            rpc_kind::CMD_MN_TWIN_TEARDOWN => {
                twin::require_twin_cap(negotiated_ext_caps)?;
                let req: srx_proto::TwinTeardownReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_twin_teardown(plane, "operator", &req)?)
            }
            rpc_kind::CMD_SPECULATE_DRAFT_LIST => {
                speculate::require_speculate_cap(negotiated_ext_caps)?;
                let req: srx_proto::SpeculateDraftListReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_speculate_draft_list(plane, &req)?)
            }
            rpc_kind::CMD_SPECULATE_DRAFT_OPEN => {
                speculate::require_speculate_cap(negotiated_ext_caps)?;
                let req: srx_proto::SpeculateDraftOpenReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_speculate_draft_open(plane, "operator", &req)?)
            }
            rpc_kind::CMD_SPECULATE_DRAFT_DISCARD => {
                speculate::require_speculate_cap(negotiated_ext_caps)?;
                let req: srx_proto::SpeculateDraftDiscardReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_speculate_draft_discard(plane, "operator", &req)?)
            }
            rpc_kind::CMD_SPECULATE_FREEZE => {
                speculate::require_speculate_cap(negotiated_ext_caps)?;
                let req: srx_proto::SpeculateFreezeReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_speculate_freeze(plane, "operator", &req)?)
            }
            rpc_kind::CMD_CHECKER_LIB_LIST => {
                checkers::require_checker_lib_cap(negotiated_ext_caps)?;
                let req: srx_proto::CheckerLibListReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_checker_lib_list(plane, &req)?)
            }
            rpc_kind::CMD_HOST_DISCOVERY_STATUS => {
                discovery::require_host_discovery_cap(negotiated_ext_caps)?;
                let req: srx_proto::HostDiscoveryStatusReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_host_discovery_status(plane, &req)?)
            }
            rpc_kind::CMD_CONFIG_EXPLAIN => {
                discovery::require_host_discovery_cap(negotiated_ext_caps)?;
                let req: srx_proto::ConfigExplainReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_config_explain(plane, &req)?)
            }
            rpc_kind::CMD_HOST_USAGE_ROLLUP => {
                discovery::require_host_usage_rollup_cap(negotiated_ext_caps)?;
                let req: srx_proto::HostUsageRollupReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_host_usage_rollup(plane, &req)?)
            }
            rpc_kind::CMD_CHECKER_LIB_MUTATE => {
                checkers::require_checker_lib_cap(negotiated_ext_caps)?;
                let req: srx_proto::CheckerMutateReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_checker_lib_mutate(plane, "operator", &req)?)
            }
            rpc_kind::CMD_SYMBOL_LEASE_STATUS => {
                checkers::require_checker_lib_cap(negotiated_ext_caps)?;
                let req: srx_proto::SymbolLeaseStatusReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_symbol_lease_status(plane, &req)?)
            }
            rpc_kind::CMD_DELEGATED_ENVELOPE_MINT => {
                envelopes::require_envelope_cap(negotiated_ext_caps)?;
                let req: srx_proto::EnvelopeMintReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_delegated_envelope_mint(plane, "operator", &req)?)
            }
            rpc_kind::CMD_DELEGATED_ENVELOPE_LIST => {
                envelopes::require_envelope_cap(negotiated_ext_caps)?;
                let req: srx_proto::EnvelopeListReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_delegated_envelope_list(plane, &req)?)
            }
            rpc_kind::CMD_DELEGATED_ENVELOPE_DRY_RUN => {
                envelopes::require_envelope_cap(negotiated_ext_caps)?;
                let req: srx_proto::EnvelopeDryRunReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_delegated_envelope_dry_run(plane, &req)?)
            }
            rpc_kind::CMD_DELEGATED_ENVELOPE_REVOKE => {
                envelopes::require_envelope_cap(negotiated_ext_caps)?;
                let req: srx_proto::EnvelopeRevokeReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_delegated_envelope_revoke(plane, "operator", &req)?)
            }
            rpc_kind::CMD_RATIFY_PROPOSAL_LIST => {
                envelopes::require_envelope_cap(negotiated_ext_caps)?;
                let req: srx_proto::RatifyProposalListReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_ratify_proposal_list(plane, &req)?)
            }
            rpc_kind::CMD_RATIFY_PROPOSAL_DECIDE => {
                envelopes::require_envelope_cap(negotiated_ext_caps)?;
                let req: srx_proto::RatifyProposalDecideReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_ratify_proposal_decide(plane, "operator", &req)?)
            }
            rpc_kind::CMD_A2A_NEGOTIATION_STEP => {
                envelopes::require_a2a_contract_cap(negotiated_ext_caps)?;
                let req: srx_proto::A2aNegotiationStepReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_a2a_negotiation_step(plane, "operator", &req)?)
            }
            rpc_kind::CMD_LORA_JOB_SUBMIT => {
                evolution::require_evolution_cap(negotiated_ext_caps)?;
                let req: srx_proto::LoraJobSpecV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_lora_job_submit(plane, "operator", &req)?)
            }
            rpc_kind::CMD_LORA_ADAPTER_LIST => {
                evolution::require_evolution_cap(negotiated_ext_caps)?;
                let req: srx_proto::LoraAdapterListReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_lora_adapter_list(plane, &req)?)
            }
            rpc_kind::CMD_LORA_ADAPTER_PROMOTE => {
                evolution::require_evolution_cap(negotiated_ext_caps)?;
                let req: srx_proto::LoraAdapterPromoteReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_lora_adapter_promote(plane, "operator", &req)?)
            }
            rpc_kind::CMD_EVOLUTION_CANDIDATE_LIST => {
                evolution::require_evolution_cap(negotiated_ext_caps)?;
                let req: srx_proto::EvolutionCandidateListReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_evolution_candidate_list(plane, &req)?)
            }
            rpc_kind::CMD_EVOLUTION_CANDIDATE_PROMOTE => {
                evolution::require_evolution_cap(negotiated_ext_caps)?;
                let req: srx_proto::EvolutionCandidatePromoteReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_evolution_candidate_promote(plane, "operator", &req)?)
            }
            rpc_kind::CMD_EVOLUTION_FREEZE => {
                evolution::require_evolution_cap(negotiated_ext_caps)?;
                let req: srx_proto::EvolutionFreezeReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_evolution_freeze(plane, "operator", &req)?)
            }
            rpc_kind::CMD_XR_SCENE_DELTA_GET => {
                xr::require_xr_peer_cap(negotiated_ext_caps)?;
                let req: srx_proto::XrSceneDeltaGetReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_xr_scene_delta_get(plane, &req)?)
            }
            rpc_kind::CMD_XR_INTENT_STAGE => {
                xr::require_xr_peer_cap(negotiated_ext_caps)?;
                let req: srx_proto::XrIntentStageReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_xr_intent_stage(plane, &req)?)
            }
            rpc_kind::CMD_XR_INTENT_LIST => {
                xr::require_xr_peer_cap(negotiated_ext_caps)?;
                let _req: srx_proto::XrIntentListReqV1 = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_xr_intent_list(plane)?)
            }
            rpc_kind::CMD_HAVO_SUMMARY_GET => {
                let req: srx_proto::HavoSummaryReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_havo_summary_get(plane, &req)?)
            }
            rpc_kind::CMD_HAVO_SAMPLE_REPORT => {
                let req: srx_proto::HavoSampleReportReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_havo_sample_report(plane, &req)?)
            }
            rpc_kind::CMD_TASTE_PRIOR_LIST => {
                let req: srx_proto::TastePriorListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_taste_prior_list(plane, &req)?)
            }
            rpc_kind::CMD_TASTE_EVENT_RECORD => {
                let req: srx_proto::TasteEventRecordReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_taste_event_record(plane, &req)?)
            }
            rpc_kind::CMD_TASTE_PRIOR_MUTATE => {
                let req: srx_proto::TastePriorMutateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_taste_prior_mutate(plane, &req)?)
            }
            rpc_kind::CMD_HAVO_ESCAPE_RECORD => {
                let req: srx_proto::HavoEscapeRecordReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_havo_escape_record(plane, &req)?)
            }
            rpc_kind::CMD_GRANT_MINT => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::GrantMintReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_grant_mint(plane, &req)?)
            }
            rpc_kind::CMD_GRANT_LIST => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::GrantListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_grant_list(&req)?)
            }
            rpc_kind::CMD_GRANT_REVOKE => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::GrantRevokeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_grant_revoke(plane, &req)?)
            }
            rpc_kind::CMD_GRANT_EXPLAIN => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::GrantExplainReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_grant_explain(&req)?)
            }
            rpc_kind::CMD_GRANT_RESERVE => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::GrantReserveReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_grant_reserve(plane, &req)?)
            }
            rpc_kind::CMD_GRANT_SETTLE => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::GrantSettleReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_grant_settle(plane, &req)?)
            }
            rpc_kind::CMD_EDGE_ENDPOINT_UPSERT => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::EdgeEndpointUpsertReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_edge_endpoint_upsert(&req)?)
            }
            rpc_kind::CMD_EDGE_ENDPOINT_LIST => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::EdgeEndpointListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_edge_endpoint_list(&req)?)
            }
            rpc_kind::CMD_EDGE_ENDPOINT_DELETE => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::EdgeEndpointDeleteReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_edge_endpoint_delete(&req)?)
            }
            rpc_kind::CMD_CLI_CATALOG_STATUS => {
                ingress::require_edge_ingress_cap(negotiated_ext_caps)?;
                let req: srx_proto::CliCatalogStatusReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_cli_catalog_status(&req)?)
            }
            rpc_kind::CMD_RECEIPT_FETCH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_RECEIPT_FETCH));
                }
                let req: srx_proto::CasDigestReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_receipt_fetch(&req)?)
            }
            rpc_kind::CMD_EVAL_RUN_START => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_EVAL_RUN_START));
                }
                let req: srx_proto::EvalRunSpec = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_eval_run_start(&req)?)
            }
            rpc_kind::CMD_EVAL_RUN_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_EVAL_RUN_STATUS,
                    ));
                }
                let req: srx_proto::EvalRunIdReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_eval_run_status(&req)?)
            }
            rpc_kind::CMD_EVAL_RUN_COMPARE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_EVAL_RUN_COMPARE,
                    ));
                }
                let req: srx_proto::EvalCompareReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_eval_run_compare(&req)?)
            }
            rpc_kind::CMD_CLIENT_TELEMETRY_PUSH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_CLIENT_TELEMETRY_PUSH,
                    ));
                }
                let req: srx_proto::ClientTelemetryPush = decode_json(&env.body_bytes)?;
                self.handle_client_telemetry_push(&req)?;
                encode_json(&serde_json::json!({ "ok": true }))
            }
            rpc_kind::CMD_SDLC_CONNECTOR_STATUS => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_SDLC_CONNECTOR_STATUS,
                    ));
                }
                let req: srx_proto::SdlcEmptyReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_sdlc_connector_status(&req)?)
            }
            rpc_kind::CMD_SDLC_WEBHOOK_INGEST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_SDLC_WEBHOOK_INGEST,
                    ));
                }
                let req: srx_proto::SdlcWebhookEnvelope = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_sdlc_webhook_ingest(&req)?)
            }
            rpc_kind::CMD_SDLC_ISSUE_SYNC => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_SDLC_ISSUE_SYNC,
                    ));
                }
                let req: srx_proto::SdlcIssueSyncReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_sdlc_issue_sync(&req)?)
            }
            rpc_kind::CMD_SDLC_RECEIPT_POST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_SDLC_RECEIPT_POST,
                    ));
                }
                let req: srx_proto::SdlcReceiptPostReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_sdlc_receipt_post(&req)?)
            }
            rpc_kind::CMD_SDLC_CURSOR_RESET => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_SDLC_CURSOR_RESET,
                    ));
                }
                let req: srx_proto::SdlcCursorResetReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_sdlc_cursor_reset(&req)?)
            }
            rpc_kind::CMD_REPLAY_BRANCH_FORK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_REPLAY_BRANCH_FORK,
                    ));
                }
                let req: frontier::ReplayBranchForkReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_replay_branch_fork(&req)?)
            }
            rpc_kind::CMD_REPLAY_TAPE_INSPECT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_REPLAY_TAPE_INSPECT,
                    ));
                }
                let req: frontier::ReplayTapeInspectReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_replay_tape_inspect(&req)?)
            }
            rpc_kind::CMD_OUTBOX_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_OUTBOX_LIST));
                }
                let req: frontier::OutboxListReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_outbox_list(&req)?)
            }
            rpc_kind::CMD_OUTBOX_PROMOTE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_OUTBOX_PROMOTE));
                }
                let req: frontier::OutboxPromoteReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_outbox_promote(&req)?)
            }
            rpc_kind::CMD_OUTBOX_DISCARD => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_OUTBOX_DISCARD));
                }
                let req: frontier::OutboxDiscardReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_outbox_discard(&req)?)
            }
            rpc_kind::CMD_CONTEXT_IR_EXPORT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_CONTEXT_IR_EXPORT,
                    ));
                }
                let req: frontier::ContextIrExportReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_context_ir_export(&req)?)
            }
            rpc_kind::CMD_CACHE_EXPLAIN => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_CACHE_EXPLAIN));
                }
                let req: frontier::CacheExplainReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_cache_explain(&req)?)
            }
            rpc_kind::CMD_CACHE_LEASE_PIN => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_CACHE_LEASE_PIN,
                    ));
                }
                let req: frontier::CacheLeasePinReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_cache_lease_pin(&req)?)
            }
            rpc_kind::CMD_RULE_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_RULE_LIST));
                }
                let req: frontier::RuleListReq = if env.body_bytes.is_empty() {
                    frontier::RuleListReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_rule_list(&req)?)
            }
            rpc_kind::CMD_RULE_INSPECT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_RULE_INSPECT));
                }
                let req: frontier::RuleInspectReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_rule_inspect(&req)?)
            }
            rpc_kind::CMD_RULE_PROMOTE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_RULE_PROMOTE));
                }
                let req: frontier::RulePromoteReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_rule_promote(&req)?)
            }
            rpc_kind::CMD_RULE_QUARANTINE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        rpc_kind::CMD_RULE_QUARANTINE,
                    ));
                }
                let req: frontier::RuleQuarantineReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_rule_quarantine(&req)?)
            }
            srx_proto::CMD_SPACE_CREATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(srx_proto::CMD_SPACE_CREATE));
                }
                let req: srx_proto::SpaceCreateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_space_create(&req)?)
            }
            srx_proto::CMD_SPACE_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(srx_proto::CMD_SPACE_LIST));
                }
                let req: srx_proto::SpaceListReq = if env.body_bytes.is_empty() {
                    srx_proto::SpaceListReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_space_list(&req)?)
            }
            srx_proto::CMD_SPACE_DAG_APPEND => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_SPACE_DAG_APPEND,
                    ));
                }
                let req: srx_proto::SpaceDagAppendReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_space_dag_append(&req)?)
            }
            srx_proto::CMD_SPACE_DAG_SYNC => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_SPACE_DAG_SYNC,
                    ));
                }
                let req: srx_proto::SpaceDagSyncReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_space_dag_sync(&req)?)
            }
            srx_proto::CMD_SPACE_ROTATE_EPOCH => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_SPACE_ROTATE_EPOCH,
                    ));
                }
                let req: srx_proto::SpaceRotateEpochReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_space_rotate_epoch(&req)?)
            }
            srx_proto::CMD_SPACE_ROLE_GRANT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_SPACE_ROLE_GRANT,
                    ));
                }
                let req: srx_proto::SpaceRoleGrantReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_space_role_grant(&req)?)
            }
            srx_proto::CMD_SPACE_MEMBER_REMOVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_SPACE_MEMBER_REMOVE,
                    ));
                }
                let req: srx_proto::SpaceMemberRemoveReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_space_member_remove(&req)?)
            }
            srx_proto::CMD_SPACE_APPROVAL_EDIT_CONFIRM => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_SPACE_APPROVAL_EDIT_CONFIRM,
                    ));
                }
                let req: srx_proto::SpaceApprovalEditConfirmReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_space_approval_edit_confirm(&req)?)
            }
            srx_proto::CMD_ROAM_PLACE_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_PLACE_LIST,
                    ));
                }
                let req: srx_proto::RoamPlaceListReq = if env.body_bytes.is_empty() {
                    srx_proto::RoamPlaceListReq::default()
                } else {
                    decode_json(&env.body_bytes)?
                };
                encode_json(&self.handle_roam_place_list(&req)?)
            }
            srx_proto::CMD_ROAM_PLACE_UPSERT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_PLACE_UPSERT,
                    ));
                }
                let req: srx_proto::RoamPlaceDto = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_place_upsert(&req)?)
            }
            srx_proto::CMD_ROAM_THING_UPSERT => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_THING_UPSERT,
                    ));
                }
                let req: srx_proto::RoamThingDto = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_thing_upsert(&req)?)
            }
            srx_proto::CMD_ROAM_ROLE_SET => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(srx_proto::CMD_ROAM_ROLE_SET));
                }
                let req: srx_proto::RoamRoleSetReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_role_set(&req)?)
            }
            srx_proto::CMD_ROAM_INVITE_CREATE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_INVITE_CREATE,
                    ));
                }
                let req: srx_proto::RoamInviteCreateReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_invite_create(&req)?)
            }
            srx_proto::CMD_ROAM_INVITE_REVOKE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_INVITE_REVOKE,
                    ));
                }
                let req: srx_proto::RoamInviteRevokeReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_invite_revoke(&req)?)
            }
            srx_proto::CMD_ROAM_INVITE_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_INVITE_LIST,
                    ));
                }
                encode_json(&self.handle_roam_invite_list()?)
            }
            srx_proto::CMD_ROAM_PRESENCE_SYNC => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_PRESENCE_SYNC,
                    ));
                }
                let req: srx_proto::RoamPresenceSyncReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_presence_sync(&req)?)
            }
            srx_proto::CMD_ROAM_READ_MARK => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_READ_MARK,
                    ));
                }
                let req: srx_proto::RoamReadMarkReq = decode_json(&env.body_bytes)?;
                self.handle_roam_read_mark(&req)?;
                encode_json(&serde_json::json!({ "ok": true }))
            }
            srx_proto::CMD_ROAM_INBOX_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_INBOX_LIST,
                    ));
                }
                encode_json(&self.handle_roam_inbox_list()?)
            }
            srx_proto::CMD_ROAM_INBOX_RESPOND => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_INBOX_RESPOND,
                    ));
                }
                let req: srx_proto::RoamInboxRespondReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_inbox_respond(&req)?)
            }
            srx_proto::CMD_ROAM_STEPS_INFO => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_STEPS_INFO,
                    ));
                }
                let req: srx_proto::RoamStepsInfoReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_steps_info(&req)?)
            }
            srx_proto::CMD_ROAM_CANVAS_OP => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_CANVAS_OP,
                    ));
                }
                let req: srx_proto::RoamCanvasOpReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_canvas_op(&req)?)
            }
            srx_proto::CMD_ROAM_HANDOFF_RESET => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_HANDOFF_RESET,
                    ));
                }
                let req: srx_proto::RoamHandoffResetReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_handoff_reset(&req)?)
            }
            srx_proto::CMD_ROAM_SEARCH_MESSAGES => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_SEARCH_MESSAGES,
                    ));
                }
                let req: srx_proto::RoamSearchMessagesReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_search_messages(&req)?)
            }
            srx_proto::CMD_ROAM_ONBOARDING_SYNC => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_ONBOARDING_SYNC,
                    ));
                }
                let req: srx_proto::RoamOnboardingDto = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_onboarding_sync(&req)?)
            }
            srx_proto::CMD_ROAM_PLUGIN_LIST => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_PLUGIN_LIST,
                    ));
                }
                encode_json(&self.handle_roam_plugin_list()?)
            }
            srx_proto::CMD_ROAM_PLUGIN_TOGGLE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_PLUGIN_TOGGLE,
                    ));
                }
                let req: srx_proto::RoamPluginToggleReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_plugin_toggle(&req)?)
            }
            srx_proto::CMD_ROAM_PLUGIN_APPLY => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_PLUGIN_APPLY,
                    ));
                }
                encode_json(&self.handle_roam_plugin_apply()?)
            }
            srx_proto::CMD_ROAM_DOCS_READ => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_DOCS_READ,
                    ));
                }
                let req: srx_proto::RoamDocsReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_docs_read(&req)?)
            }
            srx_proto::CMD_ROAM_PLACE_MOVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_PLACE_MOVE,
                    ));
                }
                let req: srx_proto::RoamPlaceMoveReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_place_move(&req)?)
            }
            srx_proto::CMD_ROAM_PLACE_ARCHIVE => {
                if plane == SocketPlane::Worker {
                    return Err(DaemonError::UnauthorizedPlane(
                        srx_proto::CMD_ROAM_PLACE_ARCHIVE,
                    ));
                }
                let req: srx_proto::RoamPlaceArchiveReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_roam_place_archive(&req)?)
            }
            CMD_LEASE_REQUEST => {
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_LEASE_REQUEST));
                }
                let dto: ResourceRequestDto = decode_json(&env.body_bytes)?;
                let priority = match dto.priority {
                    0 => ResourcePriority::BackgroundIo,
                    1 => ResourcePriority::Batch,
                    2 => ResourcePriority::Foreground,
                    3 => ResourcePriority::Interactive,
                    _ => {
                        return Err(DaemonError::BadRequest(
                            "ResourceRequestDto.priority must be in 0..=3".to_owned(),
                        ));
                    }
                };
                // Server enforces single_gpu_cap on <= 16 GiB (or unknown-RAM) hosts and honors explicit requests.
                let single_gpu_cap = dto.single_gpu_cap
                    || self
                        .host_total_bytes
                        .is_none_or(|b| b <= 16 * 1024 * 1024 * 1024);
                let req = ResourceRequest {
                    holder_id: WorkerId(uuid::Uuid::from_bytes(dto.holder_id)),
                    task_id: dto.task_id.map(|b| TaskId(uuid::Uuid::from_bytes(b))),
                    priority,
                    cpu_rss_bytes: dto.cpu_rss_bytes,
                    gpu_vram_bytes: dto.gpu_vram_bytes,
                    codec_slots: dto.codec_slots,
                    ttl_ns: dto.ttl_ns,
                    parent_grant_id: dto.parent_grant_id.map(uuid::Uuid::from_bytes),
                    enqueued_ns: dto.enqueued_ns,
                    pid: dto.pid,
                    single_gpu_cap,
                };
                let now_ns = SystemClock.now_ns();
                let kernel = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
                let grant = kernel
                    .request_slot(&req, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                let resp = grant.map(grant_to_dto);
                encode_json(&resp)
            }
            CMD_LEASE_RELEASE => {
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_LEASE_RELEASE));
                }
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct ReleaseReq {
                    grant_id: [u8; 16],
                }
                let req: ReleaseReq = decode_json(&env.body_bytes)?;
                let now_ns = SystemClock.now_ns();
                let kernel = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
                kernel
                    .release_slot(uuid::Uuid::from_bytes(req.grant_id), now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                encode_json(&serde_json::json!({ "released": true }))
            }
            CMD_LEASE_STATUS => {
                let now_ns = SystemClock.now_ns();
                let grants: Vec<ResourceGrantDto> = {
                    let kernel = self
                        .kernel_db
                        .lock()
                        .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
                    kernel
                        .list_active_grants(now_ns)
                        .map_err(|e| DaemonError::Store(e.to_string()))?
                        .into_iter()
                        .map(grant_to_dto)
                        .collect()
                };
                let pressure = self.current_pressure();
                encode_json(&serde_json::json!({
                    "grants": grants,
                    "pressure": pressure,
                }))
            }
            CMD_UI_EFFECTS_YIELD => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_UI_EFFECTS_YIELD));
                }
                let ack: UiEffectsYieldAck = decode_json(&env.body_bytes)?;
                let current = {
                    let mut last = self.ui_effects_yield_last.lock().map_err(|_| {
                        DaemonError::Store("ui_effects_yield_last lock poisoned".to_owned())
                    })?;
                    if last.as_ref().is_none_or(|prev| ack.seq > prev.seq) {
                        *last = Some(ack.clone());
                        ack
                    } else {
                        last.clone().unwrap_or(ack)
                    }
                };
                encode_json(&current)
            }
            CMD_PRESSURE_UPDATE => {
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_PRESSURE_UPDATE));
                }
                let sample: MemoryPressureSample = decode_json(&env.body_bytes)?;
                let level = classify_pressure(&sample);
                let now_ns = SystemClock.now_ns();
                let revoke: Vec<[u8; 16]> = {
                    let kernel = self
                        .kernel_db
                        .lock()
                        .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
                    kernel
                        .update_pressure(level, now_ns)
                        .map_err(|e| DaemonError::Store(e.to_string()))?
                        .into_iter()
                        .map(|w| *w.0.as_bytes())
                        .collect()
                };
                if let Ok(mut shared) = self.last_pressure.lock() {
                    *shared = Some(level);
                }
                let blob_revoked: Vec<[u8; 16]> = revoke
                    .iter()
                    .copied()
                    .filter(|w| {
                        *w == srx_proto::WORKER_ID_BLOB_IROH_BYTES
                            || *w == srx_proto::WORKER_ID_BLOB_BT_BYTES
                    })
                    .collect();
                let blob_seeders_unloaded = if blob_revoked.is_empty() {
                    0
                } else {
                    self.blob.soft_unload_seeders_for_workers(
                        &blob_revoked,
                        None,
                        &env.ext_bytes,
                        now_ns,
                    )
                };
                encode_json(&serde_json::json!({
                    "level": level,
                    "revoke": revoke,
                    "blob_seeders_unloaded": blob_seeders_unloaded,
                }))
            }
            CMD_LLM_POOL_SYNC => {
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_LLM_POOL_SYNC));
                }
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct PoolSyncQuotaWindow {
                    window_kind: String,
                    billing_class: String,
                    trust_ring: String,
                    source: String,
                    draining: bool,
                    limit_requests: Option<u64>,
                    remaining_requests: Option<u64>,
                    limit_tokens: Option<u64>,
                    remaining_tokens: Option<u64>,
                    reset_at_ns: Option<i64>,
                    pool_epoch: u64,
                    #[serde(default)]
                    header_parse_fallbacks: u32,
                }
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct PoolSyncReq {
                    account_id: [u8; 16],
                    #[serde(default)]
                    account_fp: Option<String>,
                    provider: String,
                    handle_label: String,
                    auth_kind: String,
                    status: String,
                    reason_code: Option<String>,
                    consecutive_faults: u8,
                    retry_wall_ms: u64,
                    cooldown_until_ns: Option<i64>,
                    weight: u32,
                    #[serde(default)]
                    expected_min_epoch: Option<u64>,
                    #[serde(default)]
                    trust_ring: Option<String>,
                    #[serde(default)]
                    draining: Option<bool>,
                    #[serde(default)]
                    pool_epoch: Option<u64>,
                    #[serde(default)]
                    quota_window: Option<PoolSyncQuotaWindow>,
                }
                let req: PoolSyncReq = decode_json(&env.body_bytes)?;
                if req.account_id == [0u8; 16] {
                    return Err(DaemonError::BadRequest(
                        "account_id must be non-zero".to_owned(),
                    ));
                }
                if let Some(ref fp) = req.account_fp
                    && fp.trim() != srx_proto::account_fingerprint(req.account_id)
                {
                    return Err(DaemonError::BadRequest(
                        "account_fp mismatch for account_id".to_owned(),
                    ));
                }
                opencode::validate_pool_ascii_ident(&req.provider, 64, "provider")?;
                if !matches!(req.auth_kind.as_str(), "static_api_key" | "oauth") {
                    return Err(DaemonError::BadRequest("invalid auth_kind".to_owned()));
                }
                if !matches!(
                    req.status.as_str(),
                    "healthy" | "cooldown" | "auth_expired" | "quarantined"
                ) {
                    return Err(DaemonError::BadRequest("invalid status".to_owned()));
                }
                if let Some(ref reason) = req.reason_code {
                    opencode::validate_pool_text(reason, 128, "reason_code")?;
                }
                if i64::try_from(req.retry_wall_ms).is_err() {
                    return Err(DaemonError::BadRequest(
                        "retry_wall_ms exceeds i64".to_owned(),
                    ));
                }
                if let Some(min_epoch) = req.expected_min_epoch
                    && i64::try_from(min_epoch).is_err()
                {
                    return Err(DaemonError::BadRequest(
                        "expected_min_epoch exceeds i64".to_owned(),
                    ));
                }
                if let Some(ref ring) = req.trust_ring
                    && !matches!(ring.as_str(), "local" | "org_zdr" | "personal" | "mesh")
                {
                    return Err(DaemonError::BadRequest("invalid trust_ring".to_owned()));
                }
                if let Some(ep) = req.pool_epoch
                    && i64::try_from(ep).is_err()
                {
                    return Err(DaemonError::BadRequest("pool_epoch exceeds i64".to_owned()));
                }
                if let Some(ref qw) = req.quota_window {
                    if !matches!(
                        qw.window_kind.as_str(),
                        "burst" | "rolling_5h" | "rolling_7d" | "rolling_30d"
                    ) {
                        return Err(DaemonError::BadRequest("invalid window_kind".to_owned()));
                    }
                    if !matches!(
                        qw.billing_class.as_str(),
                        "local_free" | "quota_pack" | "metered_payg" | "enterprise_zdr"
                    ) {
                        return Err(DaemonError::BadRequest("invalid billing_class".to_owned()));
                    }
                    if !matches!(
                        qw.trust_ring.as_str(),
                        "local" | "org_zdr" | "personal" | "mesh"
                    ) {
                        return Err(DaemonError::BadRequest(
                            "invalid quota_window trust_ring".to_owned(),
                        ));
                    }
                    if !matches!(
                        qw.source.as_str(),
                        "official_header" | "local_ledger" | "reconciled"
                    ) {
                        return Err(DaemonError::BadRequest("invalid source".to_owned()));
                    }
                    if i64::try_from(qw.pool_epoch).is_err() {
                        return Err(DaemonError::BadRequest("pool_epoch exceeds i64".to_owned()));
                    }
                    for (val, name) in [
                        (qw.limit_requests, "limit_requests"),
                        (qw.remaining_requests, "remaining_requests"),
                        (qw.limit_tokens, "limit_tokens"),
                        (qw.remaining_tokens, "remaining_tokens"),
                    ] {
                        if let Some(v) = val
                            && i64::try_from(v).is_err()
                        {
                            return Err(DaemonError::BadRequest(format!("{name} exceeds i64")));
                        }
                    }
                }
                let sync_pool_epoch = req
                    .quota_window
                    .as_ref()
                    .map(|qw| qw.pool_epoch)
                    .or(req.pool_epoch);
                let now_ns = SystemClock.now_ns();
                let safe_label = srx_proto::scrub_handle_label(&req.handle_label, req.account_id);
                let kernel = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
                let persisted_epoch = kernel
                    .max_llm_account_pool_epoch(req.account_id)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                if sync_pool_epoch.is_some_and(|ep| ep < persisted_epoch) {
                    drop(kernel);
                    return encode_json(&serde_json::json!({ "ok": false }));
                }
                let applied = kernel
                    .sync_llm_account_with_epoch(
                        req.account_id,
                        &req.provider,
                        &safe_label,
                        &req.auth_kind,
                        &req.status,
                        req.reason_code.as_deref(),
                        req.consecutive_faults,
                        req.retry_wall_ms,
                        req.cooldown_until_ns,
                        req.weight,
                        req.expected_min_epoch,
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                let mut quota_applied = true;
                if applied {
                    if let Some(qw) = req.quota_window {
                        quota_applied = kernel
                            .upsert_llm_account_quota_state(&srx_store::LlmAccountQuotaRow {
                                account_id: req.account_id,
                                window_kind: qw.window_kind,
                                billing_class: qw.billing_class,
                                trust_ring: qw.trust_ring,
                                source: qw.source,
                                draining: qw.draining,
                                limit_requests: qw.limit_requests,
                                remaining_requests: qw.remaining_requests,
                                limit_tokens: qw.limit_tokens,
                                remaining_tokens: qw.remaining_tokens,
                                reset_at_ns: qw.reset_at_ns,
                                reason_code: req.reason_code,
                                consecutive_faults: req.consecutive_faults,
                                weight: req.weight,
                                pool_epoch: qw.pool_epoch,
                                header_parse_fallbacks: qw.header_parse_fallbacks,
                                updated_ns: now_ns,
                            })
                            .map_err(|e| DaemonError::Store(e.to_string()))?;
                    }
                    if quota_applied {
                        if let Some(ref ring) = req.trust_ring {
                            let _ = kernel
                                .set_llm_account_trust_ring(req.account_id, ring, now_ns)
                                .map_err(|e| DaemonError::Store(e.to_string()))?;
                        }
                        if let Some(draining) = req.draining {
                            let _ = kernel
                                .set_llm_account_draining(req.account_id, draining, now_ns)
                                .map_err(|e| DaemonError::Store(e.to_string()))?;
                        }
                        if let Some(ep) = sync_pool_epoch
                            && ep > 0
                        {
                            let _ = kernel
                                .stamp_llm_account_pool_epoch(req.account_id, ep, now_ns)
                                .map_err(|e| DaemonError::Store(e.to_string()))?;
                        }
                    }
                }
                let ok = applied && quota_applied;
                drop(kernel);
                if ok {
                    let _ = self.bump_quota_revision();
                }
                encode_json(&serde_json::json!({ "ok": ok }))
            }
            CMD_LLM_POOL_HYDRATE => {
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_LLM_POOL_HYDRATE));
                }
                encode_json(&self.handle_llm_pool_hydrate()?)
            }
            CMD_QUOTA_SUMMARY => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_QUOTA_SUMMARY));
                }
                encode_json(&self.handle_quota_summary()?)
            }
            CMD_POOL_STATUS => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_POOL_STATUS));
                }
                encode_json(&self.handle_pool_status()?)
            }
            CMD_POOL_ACTION => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_POOL_ACTION));
                }
                let req: srx_proto::PoolActionReq = decode_json(&env.body_bytes)?;
                encode_json(&self.handle_pool_action(&req)?)
            }
            CMD_LLM_SPEND => {
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_LLM_SPEND));
                }
                let req: srx_proto::LlmSpendRequest = decode_json(&env.body_bytes)?;
                let store = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
                spend::apply(&store, &req, SystemClock.now_ns())?;
                encode_json(&serde_json::json!({ "ok": true }))
            }
            CMD_AUDIT_ENVELOPE => {
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    return Err(DaemonError::UnauthorizedPlane(CMD_AUDIT_ENVELOPE));
                }
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct AuditEnvelopeReq {
                    category: String,
                    payload_json: String,
                }
                let req: AuditEnvelopeReq = decode_json(&env.body_bytes)?;
                let trace_ctx = decode_trace_ctx(&env.ext_bytes);
                let now_ns = SystemClock.now_ns();
                let seq = self.append_llm_audit_envelope(
                    &req.category,
                    &req.payload_json,
                    trace_ctx,
                    now_ns,
                )?;
                encode_json(&serde_json::json!({ "seq": seq }))
            }
            other => Err(DaemonError::BadRequest(format!(
                "unknown RPC kind {other:#06x}"
            ))),
        }
    }

    /// Handles `rpc_kind::PLAN_PROPOSE` (`0x0133`) without writing any files under `plan/`.
    pub fn handle_plan_propose(
        &self,
        req: &PlanProposeRequest,
    ) -> Result<PlanProposeResponse, DaemonError> {
        let started = Instant::now();
        let existing = load_confined_plan_items(&self.config.workspace_root)?;
        let mut worker_verify_ext_jcs: Option<String> = None;
        let mut stage1b_brief_digests: Vec<srx_proto::ContentDigest> = Vec::new();
        let mut worker_availability_hold = false;

        let batch = match &req.batch {
            Some(b) => b.clone(),
            None => {
                let mut proposed: Option<PlanProposalBatch> = None;
                if let Some(agent_bin) = sup::locate_sibling_or_path("srx-agent") {
                    let map_nodes = self
                        .handle_map_query(&MapRpcRequest {
                            query: req.topic.clone(),
                            max_depth: 4,
                        })
                        .map(|m| m.nodes.into_iter().take(32).collect())
                        .unwrap_or_default();
                    let existing_keys: Vec<String> =
                        existing.iter().map(|item| item.key.clone()).collect();
                    let worker_req = HyperplanWorkerRequest {
                        topic: req.topic.clone(),
                        epic: req.epic.clone(),
                        egress_tier: self.axes.egress,
                        dry_run: req.dry_run,
                        council: req.council,
                        map_nodes,
                        existing_keys,
                    };
                    if let Ok(stdin_bytes) = serde_json::to_vec(&worker_req) {
                        let args = vec!["hyperplan".to_owned(), "--stdin-json".to_owned()];
                        if let Ok(stdout) = run_worker_json(
                            &agent_bin,
                            &args,
                            Some(&stdin_bytes),
                            std::time::Duration::from_secs(30),
                        ) && let Ok(worker_resp) =
                            serde_json::from_slice::<HyperplanWorkerResponse>(&stdout)
                        {
                            worker_verify_ext_jcs = Some(worker_resp.verify_receipt_ext_jcs);
                            stage1b_brief_digests = worker_resp.stage1b_brief_cas_digests;
                            worker_availability_hold = worker_resp.availability_hold;
                            proposed = Some(worker_resp.batch);
                        }
                    }
                }
                match proposed {
                    Some(b) => b,
                    None => build_single_task_proposal(req)?,
                }
            }
        };
        let engine = DefaultPlanEngine;
        let (valid, conflicts) =
            match engine.validate_proposal_batch(&batch, &existing, &BTreeMap::new()) {
                Ok(()) => (true, Vec::new()),
                Err(list) => (false, list),
            };
        let availability_hold =
            worker_availability_hold || self.axes.egress == EgressTier::AirgapLocal;
        let run_id = uuid::Uuid::now_v7();
        let now_ns = SystemClock.now_ns();
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        if !req.dry_run {
            let kernel = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
            kernel
                .pin_cas_owner(batch.bundle_blake3, "hyperplan_run", run_id, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            for brief_digest in &stage1b_brief_digests {
                kernel
                    .pin_cas_owner(*brief_digest, "hyperplan_run", run_id, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
            }
            drop(kernel);

            let payload_jcs = to_jcs(&serde_json::json!({
                "event": "plan_propose",
                "valid": valid,
                "availability_hold": availability_hold,
            }))
            .map_err(|e| DaemonError::Io(e.to_string()))?;
            let ext_jcs = to_jcs(&serde_json::json!({
                "run_id": run_id.to_string(),
                "dry_run": req.dry_run,
                "valid": valid,
                "availability_hold": availability_hold,
            }))
            .map_err(|e| DaemonError::Io(e.to_string()))?;
            let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
            let entry = AuditOutboxEntry {
                outbox_seq: OutboxSeq(seq),
                event_id: uuid::Uuid::now_v7(),
                category: AuditCategory::PolicyDecision,
                actor: "srxd:hyperplan".to_owned(),
                payload_jcs,
                created_ns: now_ns,
            };
            let audit = self
                .audit_db
                .lock()
                .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
            audit
                .append_event_with_ext(&entry, &ext_jcs)
                .map_err(|e| DaemonError::Store(e.to_string()))?;

            if let Some(verify_ext_jcs) = worker_verify_ext_jcs {
                let mut change_bytes = [0u8; 16];
                change_bytes.copy_from_slice(&batch.bundle_blake3.0[..16]);
                let change_id = ChangeId(change_bytes);
                let run_bytes = *run_id.as_bytes();
                let pre_sha = Sha384Digest([0u8; 48]);
                let post_sha = Sha384Digest([0u8; 48]);
                audit
                    .record_verify_receipt(&SwarmVerifyReceiptInput {
                        envelope_id: run_id,
                        change_id,
                        lane: "lane0".to_owned(),
                        bucket: "B".to_owned(),
                        evidence_tier: 1,
                        assurance_rank: 1,
                        disposition: u8::from(!valid),
                        status_tag: if valid {
                            "pass".to_owned()
                        } else {
                            "fail".to_owned()
                        },
                        verdict: if valid {
                            "valid".to_owned()
                        } else {
                            "conflict".to_owned()
                        },
                        attribution: "srx-agent:hyperplan".to_owned(),
                        read_only_ok: true,
                        pre_tree_sha384: pre_sha,
                        post_tree_sha384: post_sha,
                        ext_jcs: verify_ext_jcs.clone(),
                        created_ns: now_ns,
                    })
                    .map_err(|e| DaemonError::Store(e.to_string()))?;

                audit
                    .record_compute_receipt(&SwarmComputeReceiptInput {
                        receipt_id: uuid::Uuid::now_v7(),
                        idempotency_key: IdempotencyKey(run_bytes),
                        leg_id: "hyperplan_stage2".to_owned(),
                        request_digest: Sha256Digest(batch.bundle_blake3.0),
                        change_id,
                        class: "plan".to_owned(),
                        target_id: "srx-agent".to_owned(),
                        target_kind: "local_worker".to_owned(),
                        platform_os: std::env::consts::OS.to_owned(),
                        platform_arch: std::env::consts::ARCH.to_owned(),
                        input_digest: Sha256Digest(batch.bundle_blake3.0),
                        output_digest: valid.then_some(Sha256Digest(batch.bundle_blake3.0)),
                        exit_code: Some(0),
                        availability_hold,
                        duration_ms,
                        llm_ms: 0,
                        remote_compute_ms: 0,
                        queue_ms: 0,
                        human_wait_ms: 0,
                        local_tool_ms: duration_ms,
                        cost_micro_usd: MicroUsd(0),
                        ext_jcs: verify_ext_jcs,
                        created_ns: now_ns,
                    })
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
            }
        }

        Ok(PlanProposeResponse {
            run_id: *run_id.as_bytes(),
            dry_run: req.dry_run,
            availability_hold,
            valid,
            conflicts,
            batch,
        })
    }

    /// Handles `rpc_kind::PLAN_LIST` (`0x0130`) across confined `plan/tasks/*.md`.
    pub fn handle_plan_list(&self) -> Result<PlanListResponse, DaemonError> {
        let mut items = load_confined_plan_items(&self.config.workspace_root)?;
        items.sort_by(|a, b| a.key.cmp(&b.key));
        let edges = build_plan_edges(&items);
        let diagnostics = DefaultPlanEngine.validate_graph(&items, &edges);
        Ok(PlanListResponse {
            items: items.iter().map(plan_summary_to_list_item).collect(),
            diagnostics,
        })
    }

    /// Handles `rpc_kind::PLAN_MUTATE` (`0x0132`) atomically under `plan/.plan.lock`.
    pub fn handle_plan_mutate(
        &self,
        op: &PlanMutationOp,
    ) -> Result<PlanMutationResponse, DaemonError> {
        let plan_dir = self.config.workspace_root.join("plan");
        let tasks_dir = plan_dir.join("tasks");
        reject_symlink_path(&plan_dir)?;
        reject_symlink_path(&tasks_dir)?;
        let secret_matcher = LinearSecretMatcher::new();

        let validate_clean_str = |val: &str, label: &str, max_bytes: usize| {
            if val.trim().is_empty()
                || val.len() > max_bytes
                || val.chars().any(srx_proto::is_invisible_or_control)
            {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid {label}: must be 1..={max_bytes} bytes with no control/BiDi chars."
                )));
            }
            if secret_matcher.scan(val.as_bytes()) != ScrubStatus::Clean {
                return Err(DaemonError::BadRequest(format!(
                    "Secret detected in {label}; mutation refused."
                )));
            }
            Ok(())
        };

        std::fs::create_dir_all(&tasks_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
        let lock_path = plan_dir.join(".plan.lock");
        reject_symlink_path(&lock_path)?;
        let lock = AdvisoryFileLock::new();
        let locked = lock
            .try_lock_exclusive(&lock_path.to_string_lossy())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        if !locked {
            return Err(DaemonError::BadRequest(
                "plan/.plan.lock is currently held.".to_owned(),
            ));
        }

        let existing = load_confined_plan_items(&self.config.workspace_root)?;
        let op_kind = match op {
            PlanMutationOp::CreateTask { .. } => "create_task",
            PlanMutationOp::SetStatus { .. } => "set_status",
            PlanMutationOp::AddDep { .. } => "add_dep",
            PlanMutationOp::RemoveDep { .. } => "remove_dep",
            PlanMutationOp::UpdateTask { .. } => "update_task",
            PlanMutationOp::DeleteTask { .. } => "delete_task",
        };
        let mut deleted_snapshot: Option<PlanListItem> = None;
        let target_key = match op {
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
                if existing.len() >= MAX_PLAN_ITEMS {
                    return Err(DaemonError::BadRequest(format!(
                        "plan item cap ({MAX_PLAN_ITEMS}) reached."
                    )));
                }
                if !is_valid_plan_key(key) {
                    return Err(DaemonError::BadRequest(format!(
                        "Invalid plan key `{key}`."
                    )));
                }
                validate_clean_str(title, "title", MAX_TITLE_BYTES)?;
                let parsed_kind = match kind.as_deref() {
                    Some(raw) => parse_plan_kind_str(raw)
                        .map_err(|e| DaemonError::BadRequest(e.to_string()))?,
                    None => PlanKind::Task,
                };
                let parsed_status = match status.as_deref() {
                    Some(raw) => parse_plan_status_str(raw)
                        .map_err(|e| DaemonError::BadRequest(e.to_string()))?,
                    None => PlanStatus::Todo,
                };
                let parsed_priority = match priority.as_deref() {
                    Some(raw) => parse_plan_priority_str(raw)
                        .map_err(|e| DaemonError::BadRequest(e.to_string()))?,
                    None => PlanPriority::P2,
                };
                if let Some(ep) = epic.as_deref()
                    && !is_valid_plan_key(ep)
                {
                    return Err(DaemonError::BadRequest(format!("Invalid epic key `{ep}`.")));
                }
                if depends_on.len() > srx_kernel::MAX_DEPENDS_ON {
                    return Err(DaemonError::BadRequest(
                        "depends_on exceeds 64 entries.".to_owned(),
                    ));
                }
                let mut seen_deps = std::collections::BTreeSet::new();
                for dep in depends_on {
                    if dep == key {
                        return Err(DaemonError::BadRequest(
                            "Task cannot depend on itself.".to_owned(),
                        ));
                    }
                    if !seen_deps.insert(dep.as_str()) {
                        return Err(DaemonError::BadRequest(format!(
                            "Duplicate dependency `{dep}`."
                        )));
                    }
                    if !is_valid_plan_key(dep) || !existing.iter().any(|i| &i.key == dep) {
                        return Err(DaemonError::BadRequest(format!(
                            "Dependency `{dep}` does not exist."
                        )));
                    }
                }
                if labels.len() > srx_kernel::MAX_LABELS {
                    return Err(DaemonError::BadRequest(
                        "labels exceeds 16 entries.".to_owned(),
                    ));
                }
                for label in labels {
                    validate_clean_str(label, "label", srx_kernel::MAX_LABEL_BYTES)?;
                }
                let dest = tasks_dir.join(format!("{key}.md"));
                if std::fs::symlink_metadata(&dest).is_ok() {
                    return Err(DaemonError::BadRequest(format!(
                        "Task `{key}` already exists."
                    )));
                }
                let id = PlanItemId(*uuid::Uuid::now_v7().as_bytes());
                let doc = render_task_markdown(
                    id,
                    key,
                    parsed_kind,
                    title.trim(),
                    parsed_status,
                    parsed_priority,
                    epic.as_deref(),
                    depends_on,
                    labels,
                );
                atomic_write_bytes(&dest, doc.as_bytes())?;
                key.clone()
            }
            PlanMutationOp::SetStatus {
                key,
                status,
                expected_blake3_hex,
            } => {
                if !is_valid_plan_key(key) {
                    return Err(DaemonError::BadRequest(format!(
                        "Invalid plan key `{key}`."
                    )));
                }
                let _ = parse_plan_status_str(status)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                let Some(target) = existing.iter().find(|i| &i.key == key) else {
                    return Err(DaemonError::BadRequest(format!("Task `{key}` not found.")));
                };
                let root = ConfinedDir::open(&self.config.workspace_root)
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
                let rel = format!("plan/tasks/{key}.md");
                let raw = read_plan_doc_capped(&root, &rel)?;
                let expected = match expected_blake3_hex.as_deref() {
                    Some(hex) => srx_proto::ContentDigest(decode_hex_32(hex)?),
                    None => srx_proto::ContentDigest::compute(&raw),
                };
                let value_json = serde_json::to_string(status)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                let patched = DefaultPlanEngine
                    .apply_plan_op(
                        &raw,
                        expected,
                        &PlanOp::SetScalarField {
                            id: target.id,
                            field: PlanScalarField::Status,
                            value_json,
                        },
                    )
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                let dest = tasks_dir.join(format!("{key}.md"));
                write_plan_doc_capped(&dest, &rel, &patched)?;
                key.clone()
            }
            PlanMutationOp::AddDep {
                key,
                blocker_key,
                expected_blake3_hex,
            } => {
                if !is_valid_plan_key(key) || !is_valid_plan_key(blocker_key) {
                    return Err(DaemonError::BadRequest("Invalid plan key.".to_owned()));
                }
                if key == blocker_key {
                    return Err(DaemonError::BadRequest(
                        "Task cannot depend on itself.".to_owned(),
                    ));
                }
                if !existing.iter().any(|i| &i.key == blocker_key) {
                    return Err(DaemonError::BadRequest(format!(
                        "Blocker `{blocker_key}` does not exist."
                    )));
                }
                if !existing.iter().any(|i| &i.key == key) {
                    return Err(DaemonError::BadRequest(format!("Task `{key}` not found.")));
                }
                // Simulate edge insertion and refuse cycles before writing.
                let mut simulated = existing.clone();
                if let Some(sim_target) = simulated.iter_mut().find(|i| &i.key == key)
                    && !sim_target.depends_on.contains(blocker_key)
                {
                    sim_target.depends_on.push(blocker_key.clone());
                }
                let sim_edges = build_plan_edges(&simulated);
                let sim_diags = DefaultPlanEngine.validate_graph(&simulated, &sim_edges);
                if sim_diags.iter().any(|d| d.code == "PLAN_CYCLE") {
                    return Err(DaemonError::BadRequest(format!(
                        "Adding dependency {blocker_key} -> {key} creates a cycle."
                    )));
                }
                let root = ConfinedDir::open(&self.config.workspace_root)
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
                let rel = format!("plan/tasks/{key}.md");
                let raw = read_plan_doc_capped(&root, &rel)?;
                let expected = match expected_blake3_hex.as_deref() {
                    Some(hex) => Some(srx_proto::ContentDigest(decode_hex_32(hex)?)),
                    None => None,
                };
                let patched = apply_key_dep_edit(&raw, expected, blocker_key, true)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                let dest = tasks_dir.join(format!("{key}.md"));
                write_plan_doc_capped(&dest, &rel, &patched)?;
                key.clone()
            }
            PlanMutationOp::RemoveDep {
                key,
                blocker_key,
                expected_blake3_hex,
            } => {
                if !is_valid_plan_key(key) || !is_valid_plan_key(blocker_key) {
                    return Err(DaemonError::BadRequest("Invalid plan key.".to_owned()));
                }
                if !existing.iter().any(|i| &i.key == key) {
                    return Err(DaemonError::BadRequest(format!("Task `{key}` not found.")));
                }
                let root = ConfinedDir::open(&self.config.workspace_root)
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
                let rel = format!("plan/tasks/{key}.md");
                let raw = read_plan_doc_capped(&root, &rel)?;
                let expected = match expected_blake3_hex.as_deref() {
                    Some(hex) => Some(srx_proto::ContentDigest(decode_hex_32(hex)?)),
                    None => None,
                };
                let patched = apply_key_dep_edit(&raw, expected, blocker_key, false)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                let dest = tasks_dir.join(format!("{key}.md"));
                write_plan_doc_capped(&dest, &rel, &patched)?;
                key.clone()
            }
            PlanMutationOp::UpdateTask {
                key,
                title,
                priority,
                body_markdown,
                expected_blake3_hex,
            } => {
                if !is_valid_plan_key(key) {
                    return Err(DaemonError::BadRequest(format!(
                        "Invalid plan key `{key}`."
                    )));
                }
                if title.is_none() && priority.is_none() && body_markdown.is_none() {
                    return Err(DaemonError::BadRequest(
                        "UpdateTask requires at least one of title, priority, or body_markdown."
                            .to_owned(),
                    ));
                }
                if let Some(t) = title.as_deref() {
                    validate_clean_str(t, "title", MAX_TITLE_BYTES)?;
                }
                let parsed_priority = match priority.as_deref() {
                    Some(p) => Some(
                        parse_plan_priority_str(p)
                            .map_err(|e| DaemonError::BadRequest(e.to_string()))?,
                    ),
                    None => None,
                };
                if let Some(body) = body_markdown.as_deref() {
                    const MAX_PLAN_BODY_BYTES: usize = 32 * 1024;
                    if body.len() > MAX_PLAN_BODY_BYTES
                        || body
                            .chars()
                            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                    {
                        return Err(DaemonError::BadRequest(
                            "Invalid body_markdown: max 32 KiB with no unsafe control chars."
                                .to_owned(),
                        ));
                    }
                    if secret_matcher.scan(body.as_bytes()) != ScrubStatus::Clean {
                        return Err(DaemonError::BadRequest(
                            "Secret detected in body_markdown; mutation refused.".to_owned(),
                        ));
                    }
                }
                if !existing.iter().any(|i| &i.key == key) {
                    return Err(DaemonError::BadRequest(format!("Task `{key}` not found.")));
                }
                let root = ConfinedDir::open(&self.config.workspace_root)
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
                let rel = format!("plan/tasks/{key}.md");
                let raw = read_plan_doc_capped(&root, &rel)?;
                let expected = match expected_blake3_hex.as_deref() {
                    Some(hex) => Some(srx_proto::ContentDigest(decode_hex_32(hex)?)),
                    None => None,
                };
                let patched = apply_task_edit(
                    &raw,
                    expected,
                    title.as_deref().map(str::trim),
                    parsed_priority,
                    body_markdown.as_deref(),
                )
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                let dest = tasks_dir.join(format!("{key}.md"));
                write_plan_doc_capped(&dest, &rel, &patched)?;
                key.clone()
            }
            PlanMutationOp::DeleteTask {
                key,
                expected_blake3_hex,
            } => {
                if !is_valid_plan_key(key) {
                    return Err(DaemonError::BadRequest(format!(
                        "Invalid plan key `{key}`."
                    )));
                }
                let Some(target) = existing.iter().find(|i| &i.key == key) else {
                    return Err(DaemonError::BadRequest(format!("Task `{key}` not found.")));
                };
                let dependents: Vec<&str> = existing
                    .iter()
                    .filter(|i| i.key != *key && i.depends_on.iter().any(|d| d == key))
                    .map(|i| i.key.as_str())
                    .collect();
                if !dependents.is_empty() {
                    return Err(DaemonError::BadRequest(format!(
                        "Task `{key}` is depended on by {}; remove dependencies first.",
                        dependents.join(", ")
                    )));
                }
                let dest = tasks_dir.join(format!("{key}.md"));
                reject_symlink_path(&dest)?;
                if let Some(hex) = expected_blake3_hex.as_deref() {
                    let root = ConfinedDir::open(&self.config.workspace_root)
                        .map_err(|e| DaemonError::Io(e.to_string()))?;
                    let rel = format!("plan/tasks/{key}.md");
                    let raw = read_plan_doc_capped(&root, &rel)?;
                    let expected = srx_proto::ContentDigest(decode_hex_32(hex)?);
                    if srx_proto::ContentDigest::compute(&raw) != expected {
                        return Err(DaemonError::BadRequest(
                            "stale expected_blake3 digest".to_owned(),
                        ));
                    }
                }
                deleted_snapshot = Some(plan_summary_to_list_item(target));
                std::fs::remove_file(&dest).map_err(|e| DaemonError::Io(e.to_string()))?;
                key.clone()
            }
        };

        let mut updated_items = load_confined_plan_items(&self.config.workspace_root)?;
        updated_items.sort_by(|a, b| a.key.cmp(&b.key));
        let edges = build_plan_edges(&updated_items);
        let diagnostics = DefaultPlanEngine.validate_graph(&updated_items, &edges);

        let readme_path = plan_dir.join("README.md");
        reject_symlink_path(&readme_path)?;
        let existing_readme = if readme_path.is_file() {
            let root = ConfinedDir::open(&self.config.workspace_root)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
            let bytes = NativeFs
                .read_capped_under(&root, "plan/README.md", MAX_PLAN_README_BYTES)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
            let text = String::from_utf8(bytes).map_err(|e| {
                DaemonError::BadRequest(format!("plan/README.md is not valid UTF-8: {e}"))
            })?;
            Some(text)
        } else {
            None
        };
        let readme_synced =
            match sync_readme_guarded_blocks(existing_readme.as_deref(), &updated_items, &edges) {
                Ok(synced) => {
                    atomic_write_bytes(&readme_path, synced.as_bytes())?;
                    true
                }
                Err(_) => false,
            };

        let now_ns = SystemClock.now_ns();
        let payload_jcs = to_jcs(&serde_json::json!({
            "event": "plan_mutate",
            "op": op_kind,
            "key": target_key,
            "readme_synced": readme_synced,
        }))
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::PolicyDecision,
            actor: "srxd:plan".to_owned(),
            payload_jcs,
            created_ns: now_ns,
        };
        {
            let audit = self
                .audit_db
                .lock()
                .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
            audit
                .append_event_with_ext(&entry, "{}")
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }

        let deleted = deleted_snapshot.is_some();
        let item = match deleted_snapshot {
            Some(snap) => snap,
            None => updated_items
                .iter()
                .find(|i| i.key == target_key)
                .map(plan_summary_to_list_item)
                .ok_or_else(|| DaemonError::Io("mutated task missing after reload".to_owned()))?,
        };
        let (event_kind, event_summary, event_status) = match op {
            PlanMutationOp::CreateTask { .. } => (
                "plan_task_created",
                format!("Created task {} ({})", item.key, item.title),
                item.status.clone(),
            ),
            PlanMutationOp::SetStatus { .. } => (
                "plan_status_changed",
                format!("Set {} status to {}", item.key, item.status),
                item.status.clone(),
            ),
            PlanMutationOp::AddDep { blocker_key, .. } => (
                "plan_dep_added",
                format!("Added dep {blocker_key} -> {}", item.key),
                item.status.clone(),
            ),
            PlanMutationOp::RemoveDep { blocker_key, .. } => (
                "plan_dep_removed",
                format!("Removed dep {blocker_key} -> {}", item.key),
                item.status.clone(),
            ),
            PlanMutationOp::UpdateTask { .. } => (
                "plan_task_updated",
                format!("Updated task {} ({})", item.key, item.title),
                item.status.clone(),
            ),
            PlanMutationOp::DeleteTask { .. } => (
                "plan_task_deleted",
                format!("Deleted task {}", item.key),
                "deleted".to_owned(),
            ),
        };
        self.publish_swarm_event(SwarmPushEvent {
            seq: 0,
            run_id: [0u8; 16],
            kind: event_kind.to_owned(),
            task_key: item.key.clone(),
            wave_index: 0,
            generation: 0,
            attempt: 0,
            status: event_status,
            exit_code: None,
            summary: event_summary,
            timestamp_ns: SystemClock.now_ns(),
        });
        Ok(PlanMutationResponse {
            item,
            diagnostics,
            readme_synced,
            deleted,
        })
    }

    /// Handles `rpc_kind::PLAN_GET` (`0x0131`) with symlink confinement and secret redaction.
    pub fn handle_plan_get(&self, req: &PlanGetRequest) -> Result<PlanGetResponse, DaemonError> {
        const MAX_PLAN_BODY_BYTES: usize = 32 * 1024;
        if !is_valid_plan_key(&req.key) {
            return Err(DaemonError::BadRequest(format!(
                "Invalid plan key `{}`.",
                req.key
            )));
        }
        let plan_dir = self.config.workspace_root.join("plan");
        let tasks_dir = plan_dir.join("tasks");
        let task_path = tasks_dir.join(format!("{}.md", req.key));
        reject_symlink_path(&plan_dir)?;
        reject_symlink_path(&tasks_dir)?;
        reject_symlink_path(&task_path)?;
        if !task_path.is_file() {
            return Err(DaemonError::BadRequest(format!(
                "Task `{}` not found.",
                req.key
            )));
        }
        let root = ConfinedDir::open(&self.config.workspace_root)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let rel = format!("plan/tasks/{}.md", req.key);
        let raw = read_plan_doc_capped(&root, &rel)?;
        let summary = DefaultPlanEngine
            .parse_meta_slice(&req.key, &raw)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        let (raw_body, truncated) = extract_plan_body_markdown(&raw, MAX_PLAN_BODY_BYTES)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        let (body_markdown, _) = LinearSecretMatcher::new().redact(&raw_body);
        Ok(PlanGetResponse {
            item: plan_summary_to_list_item(&summary),
            body_markdown,
            truncated,
        })
    }

    /// Handles `rpc_kind::PLAN_PROPOSE_APPLY` (`0x0137`) atomically under `plan/.plan.lock`.
    pub fn handle_plan_propose_apply(
        &self,
        req: &PlanProposalApplyRequest,
    ) -> Result<PlanProposalApplyResponse, DaemonError> {
        if !req.batch.tainted_sources.is_empty() && req.declassification.is_none() {
            return Ok(PlanProposalApplyResponse::Conflict {
                conflicts: vec![PlanProposalConflict {
                    entry_index: 0,
                    key_or_path: "tainted_sources".to_owned(),
                    code: "PLAN_DECLASSIFICATION_REQUIRED".to_owned(),
                    message: "DeclassificationReceipt required for tainted_sources.".to_owned(),
                }],
            });
        }

        let plan_dir = self.config.workspace_root.join("plan");
        let tasks_dir = plan_dir.join("tasks");
        reject_symlink_path(&plan_dir)?;
        reject_symlink_path(&tasks_dir)?;

        // Pre-validate before creating plan/tasks so rejected batches leave zero disk artifacts.
        let engine = DefaultPlanEngine;
        let pre_existing = load_confined_plan_items(&self.config.workspace_root)?;
        if let Err(conflicts) =
            engine.validate_proposal_batch(&req.batch, &pre_existing, &BTreeMap::new())
        {
            return Ok(PlanProposalApplyResponse::Conflict { conflicts });
        }

        std::fs::create_dir_all(&tasks_dir).map_err(|e| DaemonError::Io(e.to_string()))?;

        let lock_path = plan_dir.join(".plan.lock");
        reject_symlink_path(&lock_path)?;
        let lock = AdvisoryFileLock::new();
        let locked = lock
            .try_lock_exclusive(&lock_path.to_string_lossy())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        if !locked {
            return Ok(PlanProposalApplyResponse::Conflict {
                conflicts: vec![PlanProposalConflict {
                    entry_index: 0,
                    key_or_path: "plan/.plan.lock".to_owned(),
                    code: "PLAN_LOCK_BUSY".to_owned(),
                    message: "plan/.plan.lock is currently held.".to_owned(),
                }],
            });
        }

        let existing = load_confined_plan_items(&self.config.workspace_root)?;
        if let Err(conflicts) =
            engine.validate_proposal_batch(&req.batch, &existing, &BTreeMap::new())
        {
            return Ok(PlanProposalApplyResponse::Conflict { conflicts });
        }

        let by_id: BTreeMap<PlanItemId, &PlanItemSummary> =
            existing.iter().map(|item| (item.id, item)).collect();
        // Mirror `validate_proposal_batch`: tasks created by this batch are valid blockers.
        let mut id_to_key: BTreeMap<PlanItemId, String> = existing
            .iter()
            .map(|item| (item.id, item.key.clone()))
            .collect();
        for batch_entry in &req.batch.entries {
            if let PlanOp::CreateTask { id, key, .. } = &batch_entry.op {
                id_to_key.entry(*id).or_insert_with(|| key.clone());
            }
        }
        let mut applied_count: u32 = 0;

        for (idx, entry) in req.batch.entries.iter().enumerate() {
            let entry_index = idx as u32;
            match &entry.op {
                PlanOp::CreateTask {
                    id,
                    key,
                    kind,
                    title,
                    priority,
                    epic,
                    depends_on,
                    labels,
                    ..
                } => {
                    let dest = tasks_dir.join(format!("{key}.md"));
                    if std::fs::symlink_metadata(&dest).is_ok() {
                        return Ok(PlanProposalApplyResponse::Conflict {
                            conflicts: vec![PlanProposalConflict {
                                entry_index,
                                key_or_path: key.clone(),
                                code: "PLAN_DUPLICATE_KEY".to_owned(),
                                message: format!("Task file `{key}.md` already exists."),
                            }],
                        });
                    }
                    let doc = render_task_markdown(
                        *id,
                        key,
                        *kind,
                        title,
                        PlanStatus::Todo,
                        priority.unwrap_or(PlanPriority::P2),
                        epic.as_deref(),
                        depends_on,
                        labels,
                    );
                    atomic_write_bytes(&dest, doc.as_bytes())?;
                    applied_count = applied_count.saturating_add(1);
                }
                PlanOp::SetScalarField { id, .. }
                | PlanOp::AddDep { id, .. }
                | PlanOp::RemoveDep { id, .. } => {
                    let Some(target) = by_id.get(id) else {
                        return Ok(PlanProposalApplyResponse::Conflict {
                            conflicts: vec![PlanProposalConflict {
                                entry_index,
                                key_or_path: uuid::Uuid::from_bytes(id.0).to_string(),
                                code: "PLAN_TARGET_MISSING".to_owned(),
                                message: "Target task does not exist.".to_owned(),
                            }],
                        });
                    };
                    let Some(expected) = entry.expected_blake3 else {
                        return Ok(PlanProposalApplyResponse::Conflict {
                            conflicts: vec![PlanProposalConflict {
                                entry_index,
                                key_or_path: target.key.clone(),
                                code: "PLAN_EXPECTED_DIGEST_REQUIRED".to_owned(),
                                message: "expected_blake3 is required for mutating existing tasks."
                                    .to_owned(),
                            }],
                        });
                    };
                    let root = ConfinedDir::open(&self.config.workspace_root)
                        .map_err(|e| DaemonError::Io(e.to_string()))?;
                    let rel = format!("plan/tasks/{}.md", target.key);
                    let raw = match read_plan_doc_capped(&root, &rel) {
                        Ok(raw) => raw,
                        Err(DaemonError::BadRequest(message)) => {
                            return Ok(oversized_conflict(entry_index, &target.key, message));
                        }
                        Err(e) => return Err(e),
                    };
                    // `depends_on` holds plan keys, so dependency ops resolve the blocker
                    // id to its key before the edit (`PLAN_UNRESOLVED_EDGE` on a miss).
                    let applied = match &entry.op {
                        PlanOp::AddDep { .. } | PlanOp::RemoveDep { .. } => apply_dep_op_with_keys(
                            &raw, expected, &entry.op, &id_to_key,
                        )
                        .map_err(|e| {
                            let code = match e {
                                PlanDepError::UnresolvedBlocker(_) => "PLAN_UNRESOLVED_EDGE",
                                PlanDepError::Kernel(_) => "PLAN_APPLY_CONFLICT",
                            };
                            (code, e.to_string())
                        }),
                        _ => engine
                            .apply_plan_op(&raw, expected, &entry.op)
                            .map_err(|e| ("PLAN_APPLY_CONFLICT", e.to_string())),
                    };
                    let patched = match applied {
                        Ok(bytes) => bytes,
                        Err((code, message)) => {
                            return Ok(PlanProposalApplyResponse::Conflict {
                                conflicts: vec![PlanProposalConflict {
                                    entry_index,
                                    key_or_path: target.key.clone(),
                                    code: code.to_owned(),
                                    message,
                                }],
                            });
                        }
                    };
                    let dest = tasks_dir.join(format!("{}.md", target.key));
                    match write_plan_doc_capped(&dest, &rel, &patched) {
                        Ok(()) => {}
                        Err(DaemonError::BadRequest(message)) => {
                            return Ok(oversized_conflict(entry_index, &target.key, message));
                        }
                        Err(e) => return Err(e),
                    }
                    applied_count = applied_count.saturating_add(1);
                }
                PlanOp::PatchBody { id, .. } => {
                    return Ok(PlanProposalApplyResponse::Conflict {
                        conflicts: vec![PlanProposalConflict {
                            entry_index,
                            key_or_path: uuid::Uuid::from_bytes(id.0).to_string(),
                            code: "PLAN_UNSUPPORTED_OP".to_owned(),
                            message: "PatchBody is not supported by PLAN_PROPOSE_APPLY.".to_owned(),
                        }],
                    });
                }
            }
        }

        let updated_items = load_confined_plan_items(&self.config.workspace_root)?;
        let edges = build_plan_edges(&updated_items);
        let readme_path = plan_dir.join("README.md");
        reject_symlink_path(&readme_path)?;
        let existing_readme = read_optional_regular_text_capped(
            &readme_path,
            MAX_PLAN_README_BYTES,
            "plan/README.md",
        )
        .map_err(DaemonError::Io)?;
        let synced = sync_readme_guarded_blocks(existing_readme.as_deref(), &updated_items, &edges)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        atomic_write_bytes(&readme_path, synced.as_bytes())?;

        let now_ns = SystemClock.now_ns();
        let bundle_hex = digest_hex(&req.batch.bundle_blake3.0);
        let payload_jcs = to_jcs(&serde_json::json!({
            "event": "plan_propose_apply",
            "applied_count": applied_count,
        }))
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let ext_jcs = to_jcs(&serde_json::json!({
            "bundle_blake3": bundle_hex,
            "applied_count": applied_count,
        }))
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::TaskLifecycle,
            actor: "srxd:hyperplan".to_owned(),
            payload_jcs,
            created_ns: now_ns,
        };
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
        audit
            .append_event_with_ext(&entry, &ext_jcs)
            .map_err(|e| DaemonError::Store(e.to_string()))?;

        self.publish_swarm_event(SwarmPushEvent {
            seq: 0,
            run_id: [0u8; 16],
            kind: "plan_proposal_applied".to_owned(),
            task_key: "plan".to_owned(),
            wave_index: 0,
            generation: 0,
            attempt: 0,
            status: "applied".to_owned(),
            exit_code: None,
            summary: format!("Applied {applied_count} plan proposal entry(s)"),
            timestamp_ns: now_ns,
        });

        Ok(PlanProposalApplyResponse::Applied {
            applied_count,
            bundle_blake3: req.batch.bundle_blake3,
        })
    }

    /// Handles `rpc_kind::SWARM_WORK_DISPATCH` (`0x0138`, `FF-135`).
    pub fn handle_work_dispatch(
        &self,
        req: &WorkDispatchRequest,
    ) -> Result<WorkDispatchResponse, DaemonError> {
        if let Some(preset) = req.preset.as_deref()
            && (preset.len() > 64 || preset.chars().any(char::is_control))
        {
            return Err(DaemonError::BadRequest(
                "invalid preset: must be <= 64 bytes with no control characters".to_owned(),
            ));
        }
        let free_gib = self.host_memory_mib().1 / 1024;
        let (host_cap, low_memory_warning) = compute_work_concurrency_cap(free_gib);
        let concurrency_cap = req.manifest.max_concurrency.clamp(1, host_cap);
        let run_id = uuid::Uuid::now_v7();
        let run_bytes = *run_id.as_bytes();
        let waves = match WorkDagPlanner::validate_manifest(&req.manifest) {
            Ok(w) => w,
            Err(err) => {
                return Ok(WorkDispatchResponse {
                    run_id: run_bytes,
                    valid: false,
                    dry_run: req.dry_run,
                    concurrency_cap,
                    low_memory_warning,
                    waves: Vec::new(),
                    task_results: Vec::new(),
                    error: Some(err.to_string()),
                });
            }
        };

        let mut task_results = Vec::new();
        let mut wave_failed = false;

        if !req.dry_run {
            let now_ns = SystemClock.now_ns();
            let payload_jcs = to_jcs(&serde_json::json!({
                "event": "swarm_work_dispatch",
                "epic_key": req.manifest.epic_key,
                "wave_count": waves.len(),
                "concurrency_cap": concurrency_cap,
            }))
            .map_err(|e| DaemonError::Io(e.to_string()))?;
            let ext_jcs = to_jcs(&serde_json::json!({
                "run_id": run_id.to_string(),
                "preset": req.preset,
                "low_memory_warning": low_memory_warning,
            }))
            .map_err(|e| DaemonError::Io(e.to_string()))?;
            let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
            let entry = AuditOutboxEntry {
                outbox_seq: OutboxSeq(seq),
                event_id: uuid::Uuid::now_v7(),
                category: AuditCategory::PolicyDecision,
                actor: "srxd:work".to_owned(),
                payload_jcs,
                created_ns: now_ns,
            };
            {
                let audit = self
                    .audit_db
                    .lock()
                    .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
                audit
                    .append_event_with_ext(&entry, &ext_jcs)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
            }

            let task_map: BTreeMap<&str, &WorkTaskSpec> = req
                .manifest
                .tasks
                .iter()
                .map(|t| (t.key.as_str(), t))
                .collect();
            let workspace_root = self.config.workspace_root.to_string_lossy().into_owned();
            let agent_bin = crate::sup::locate_sibling_or_path("srx-agent").ok_or_else(|| {
                DaemonError::Io(
                    "srx-agent binary not found or failed safe executable check".to_owned(),
                )
            })?;
            let chunk_size = usize::from(concurrency_cap).max(1);

            for (wave_idx, wave_keys) in waves.iter().enumerate() {
                let wave_index = u32::try_from(wave_idx).unwrap_or(u32::MAX);
                self.publish_swarm_event(SwarmPushEvent {
                    seq: 0,
                    run_id: run_bytes,
                    kind: "work_wave_started".to_owned(),
                    task_key: req.manifest.epic_key.clone(),
                    wave_index,
                    generation: 1,
                    attempt: 0,
                    status: "running".to_owned(),
                    exit_code: None,
                    summary: format!("wave {wave_index} ({} tasks)", wave_keys.len()),
                    timestamp_ns: SystemClock.now_ns(),
                });

                for chunk in wave_keys.chunks(chunk_size) {
                    let chunk_outcomes: Vec<(String, Result<WorkWaveWorkerResponse, DaemonError>)> =
                        std::thread::scope(|scope| {
                            let handles: Vec<_> = chunk
                                .iter()
                                .filter_map(|key| {
                                    let task = (*task_map.get(key.as_str())?).clone();
                                    let key_owned = key.clone();
                                    let epic = req.manifest.epic_key.clone();
                                    let ws = workspace_root.clone();
                                    let bin = agent_bin.clone();
                                    Some(scope.spawn(move || {
                                        let worker_req = WorkWaveWorkerRequest {
                                            run_id: run_bytes,
                                            epic_key: epic,
                                            wave_index,
                                            task,
                                            workspace_root: ws,
                                            dry_run: false,
                                        };
                                        let res = serde_json::to_vec(&worker_req)
                                            .map_err(|e| DaemonError::Io(e.to_string()))
                                            .and_then(|stdin_bytes| {
                                                let args = vec![
                                                    "work-wave".to_owned(),
                                                    "--stdin-json".to_owned(),
                                                ];
                                                run_worker_json(
                                                    &bin,
                                                    &args,
                                                    Some(&stdin_bytes),
                                                    std::time::Duration::from_secs(30),
                                                )
                                            })
                                            .and_then(|raw| {
                                                serde_json::from_slice::<WorkWaveWorkerResponse>(
                                                    &raw,
                                                )
                                                .map_err(|e| DaemonError::Io(e.to_string()))
                                            });
                                        (key_owned, res)
                                    }))
                                })
                                .collect();
                            handles.into_iter().filter_map(|h| h.join().ok()).collect()
                        });

                    for (task_key, outcome) in chunk_outcomes {
                        let resp = match outcome {
                            Ok(r) => r,
                            Err(err) => WorkWaveWorkerResponse {
                                task_key,
                                wave_index,
                                exit_code: -1,
                                stdout_summary: String::new(),
                                stderr_summary: String::new(),
                                duration_ms: 0,
                                passed: false,
                                error: Some(err.to_string()),
                            },
                        };
                        let raw_summary = if resp.passed {
                            resp.stdout_summary.as_str()
                        } else if let Some(ref e) = resp.error {
                            e.as_str()
                        } else {
                            resp.stderr_summary.as_str()
                        };
                        let summary = sanitize_worker_line(raw_summary, MAX_WORKER_STATUS_BYTES);
                        let task_passed = resp.passed;
                        let exit_code = resp.exit_code;
                        let duration_ms = resp.duration_ms;

                        if !task_passed {
                            wave_failed = true;
                        }

                        let ev_now_ns = SystemClock.now_ns();
                        self.publish_swarm_event(SwarmPushEvent {
                            seq: 0,
                            run_id: run_bytes,
                            kind: "work_task_done".to_owned(),
                            task_key: resp.task_key.clone(),
                            wave_index,
                            generation: 1,
                            attempt: 0,
                            status: if task_passed {
                                "passed".to_owned()
                            } else {
                                "failed".to_owned()
                            },
                            exit_code: Some(exit_code),
                            summary: summary.clone(),
                            timestamp_ns: ev_now_ns,
                        });

                        let verify_ext_jcs = to_jcs(&serde_json::json!({
                            "epic_key": req.manifest.epic_key,
                            "task_key": resp.task_key,
                            "wave_index": wave_index,
                            "exit_code": exit_code,
                            "passed": task_passed,
                        }))
                        .map_err(|e| DaemonError::Io(e.to_string()))?;
                        let change_digest = srx_proto::ContentDigest::compute(
                            format!("{run_id}:{}", resp.task_key).as_bytes(),
                        )
                        .0;
                        let mut change_bytes = [0u8; 16];
                        change_bytes.copy_from_slice(&change_digest[..16]);
                        let change_id = ChangeId(change_bytes);
                        let envelope_id = uuid::Uuid::now_v7();
                        let receipt_id = uuid::Uuid::now_v7();
                        let pre_sha = Sha384Digest([0u8; 48]);
                        let post_sha = Sha384Digest([0u8; 48]);
                        let audit = self
                            .audit_db
                            .lock()
                            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
                        audit
                            .record_verify_receipt(&SwarmVerifyReceiptInput {
                                envelope_id,
                                change_id,
                                lane: "lane0".to_owned(),
                                bucket: "D".to_owned(),
                                evidence_tier: 1,
                                assurance_rank: 1,
                                disposition: u8::from(!task_passed),
                                status_tag: if task_passed {
                                    "pass".to_owned()
                                } else {
                                    "fail".to_owned()
                                },
                                verdict: if task_passed {
                                    "passed".to_owned()
                                } else {
                                    "failed".to_owned()
                                },
                                attribution: "srx-agent:work-wave".to_owned(),
                                read_only_ok: true,
                                pre_tree_sha384: pre_sha,
                                post_tree_sha384: post_sha,
                                ext_jcs: verify_ext_jcs.clone(),
                                created_ns: ev_now_ns,
                            })
                            .map_err(|e| DaemonError::Store(e.to_string()))?;
                        audit
                            .record_compute_receipt(&SwarmComputeReceiptInput {
                                receipt_id,
                                idempotency_key: IdempotencyKey(*envelope_id.as_bytes()),
                                leg_id: format!("work_wave_{wave_index}"),
                                request_digest: Sha256Digest(change_digest),
                                change_id,
                                class: "verify".to_owned(),
                                target_id: "srx-agent".to_owned(),
                                target_kind: "local_worker".to_owned(),
                                platform_os: std::env::consts::OS.to_owned(),
                                platform_arch: std::env::consts::ARCH.to_owned(),
                                input_digest: Sha256Digest(change_digest),
                                output_digest: task_passed.then_some(Sha256Digest(change_digest)),
                                exit_code: Some(exit_code),
                                availability_hold: false,
                                duration_ms,
                                llm_ms: 0,
                                remote_compute_ms: 0,
                                queue_ms: 0,
                                human_wait_ms: 0,
                                local_tool_ms: duration_ms,
                                cost_micro_usd: MicroUsd(0),
                                ext_jcs: verify_ext_jcs,
                                created_ns: ev_now_ns,
                            })
                            .map_err(|e| DaemonError::Store(e.to_string()))?;

                        task_results.push(WorkTaskExecutionDto {
                            task_key: resp.task_key,
                            wave_index,
                            passed: task_passed,
                            exit_code,
                            duration_ms,
                            summary,
                        });
                    }
                }

                if wave_failed {
                    break;
                }
            }

            self.publish_swarm_event(SwarmPushEvent {
                seq: 0,
                run_id: run_bytes,
                kind: "work_completed".to_owned(),
                task_key: req.manifest.epic_key.clone(),
                wave_index: 0,
                generation: 1,
                attempt: 0,
                status: if wave_failed {
                    "failed".to_owned()
                } else {
                    "passed".to_owned()
                },
                exit_code: Some(i32::from(wave_failed)),
                summary: format!(
                    "{}/{} tasks passed",
                    task_results.iter().filter(|r| r.passed).count(),
                    task_results.len()
                ),
                timestamp_ns: SystemClock.now_ns(),
            });
        }

        Ok(WorkDispatchResponse {
            run_id: run_bytes,
            valid: true,
            dry_run: req.dry_run,
            concurrency_cap,
            low_memory_warning,
            waves,
            task_results,
            error: wave_failed.then(|| "one or more /work wave tasks failed".to_owned()),
        })
    }

    /// Handles `rpc_kind::SWARM_LOOP_START` (`0x0139`, `FF-135`).
    pub fn handle_loop_start(
        &self,
        req: &LoopStartRequest,
    ) -> Result<LoopStartResponse, DaemonError> {
        let run_id = uuid::Uuid::now_v7();
        let run_bytes = *run_id.as_bytes();
        let session_id = uuid::Uuid::now_v7();
        let session_bytes = *session_id.as_bytes();
        let max_generations = if req.config.max_generations == 0 {
            DEFAULT_LOOP_MAX_GENERATIONS
        } else {
            req.config.max_generations.clamp(1, MAX_LOOP_GENERATIONS)
        };
        let max_attempts_per_generation = if req.config.max_attempts_per_generation == 0 {
            WORK_ATTEMPT_CAP
        } else {
            req.config
                .max_attempts_per_generation
                .clamp(1, WORK_ATTEMPT_CAP)
        };

        if let Some(preset) = req.preset.as_deref()
            && (preset.len() > 64 || preset.chars().any(char::is_control))
        {
            return Ok(LoopStartResponse {
                run_id: run_bytes,
                session_id: session_bytes,
                task_key: req.task_key.clone(),
                generation: 0,
                max_generations,
                max_attempts_per_generation,
                dry_run: req.dry_run,
                accepted: false,
                converged: false,
                ticks_executed: 0,
                final_exit_code: None,
                status: "rejected".to_owned(),
                error: Some(
                    "invalid preset: must be <= 64 bytes with no control characters".to_owned(),
                ),
            });
        }
        if !is_valid_plan_key(&req.task_key) {
            return Ok(LoopStartResponse {
                run_id: run_bytes,
                session_id: session_bytes,
                task_key: req.task_key.clone(),
                generation: 0,
                max_generations,
                max_attempts_per_generation,
                dry_run: req.dry_run,
                accepted: false,
                converged: false,
                ticks_executed: 0,
                final_exit_code: None,
                status: "rejected".to_owned(),
                error: Some(format!("invalid task_key `{}`", req.task_key)),
            });
        }
        if req.config.verify_cmd.trim().is_empty()
            || req.config.verify_cmd.len() > srx_kernel::MAX_VERIFY_CMD_BYTES
            || req.config.verify_cmd.chars().any(char::is_control)
        {
            return Ok(LoopStartResponse {
                run_id: run_bytes,
                session_id: session_bytes,
                task_key: req.task_key.clone(),
                generation: 0,
                max_generations,
                max_attempts_per_generation,
                dry_run: req.dry_run,
                accepted: false,
                converged: false,
                ticks_executed: 0,
                final_exit_code: None,
                status: "rejected".to_owned(),
                error: Some(
                    "mandatory non-empty verify_cmd required for /loop (<= 4096 bytes, no control chars)"
                        .to_owned(),
                ),
            });
        }

        if req.dry_run {
            return Ok(LoopStartResponse {
                run_id: run_bytes,
                session_id: session_bytes,
                task_key: req.task_key.clone(),
                generation: 1,
                max_generations,
                max_attempts_per_generation,
                dry_run: true,
                accepted: true,
                converged: false,
                ticks_executed: 0,
                final_exit_code: None,
                status: "dry_run".to_owned(),
                error: None,
            });
        }

        let now_ns = SystemClock.now_ns();
        let payload_jcs = to_jcs(&serde_json::json!({
            "event": "swarm_loop_start",
            "task_key": req.task_key,
            "generation": 1,
            "max_generations": max_generations,
            "max_attempts_per_generation": max_attempts_per_generation,
        }))
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let ext_jcs = to_jcs(&serde_json::json!({
            "run_id": run_id.to_string(),
            "session_id": session_id.to_string(),
            "preset": req.preset,
        }))
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::PolicyDecision,
            actor: "srxd:loop".to_owned(),
            payload_jcs,
            created_ns: now_ns,
        };
        {
            let audit = self
                .audit_db
                .lock()
                .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
            audit
                .append_event_with_ext(&entry, &ext_jcs)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }

        self.publish_swarm_event(SwarmPushEvent {
            seq: 0,
            run_id: run_bytes,
            kind: "loop_started".to_owned(),
            task_key: req.task_key.clone(),
            wave_index: 0,
            generation: 1,
            attempt: 0,
            status: "running".to_owned(),
            exit_code: None,
            summary: format!("loop started (max_gen={max_generations})"),
            timestamp_ns: now_ns,
        });

        let agent_bin = crate::sup::locate_sibling_or_path("srx-agent").ok_or_else(|| {
            DaemonError::Io("srx-agent binary not found or failed safe executable check".to_owned())
        })?;
        let worker_req = LoopTickWorkerRequest {
            run_id: run_bytes,
            session_id: session_bytes,
            task_key: req.task_key.clone(),
            config: req.config.clone(),
            workspace_root: self.config.workspace_root.to_string_lossy().into_owned(),
            dry_run: false,
        };
        let stdin_bytes =
            serde_json::to_vec(&worker_req).map_err(|e| DaemonError::Io(e.to_string()))?;
        let start = Instant::now();
        let worker_res = run_worker_json(
            &agent_bin,
            &["loop-tick".to_owned(), "--stdin-json".to_owned()],
            Some(&stdin_bytes),
            std::time::Duration::from_secs(30),
        )
        .and_then(|raw| {
            serde_json::from_slice::<LoopTickWorkerResponse>(&raw)
                .map_err(|e| DaemonError::Io(e.to_string()))
        });
        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        let mut worker = match worker_res {
            Ok(w) => w,
            Err(err) => LoopTickWorkerResponse {
                task_key: req.task_key.clone(),
                final_generation: 1,
                final_attempt: 0,
                final_session_id: session_bytes,
                status: "halted".to_owned(),
                exit_code: -1,
                converged: false,
                ticks_executed: 0,
                spent_micro_usd: 0,
                handoff: None,
                error: Some(err.to_string()),
            },
        };
        worker.status = sanitize_worker_line(&worker.status, MAX_WORKER_STATUS_BYTES);
        worker.error = worker
            .error
            .as_deref()
            .map(|e| sanitize_worker_line(e, MAX_WORKER_STATUS_BYTES));

        let finish_ns = SystemClock.now_ns();
        if worker.ticks_executed > 0 {
            self.publish_swarm_event(SwarmPushEvent {
                seq: 0,
                run_id: run_bytes,
                kind: "loop_tick".to_owned(),
                task_key: req.task_key.clone(),
                wave_index: 0,
                generation: worker.final_generation,
                attempt: worker.final_attempt,
                status: worker.status.clone(),
                exit_code: Some(worker.exit_code),
                summary: format!("{} tick(s) executed", worker.ticks_executed),
                timestamp_ns: finish_ns,
            });
        }
        self.publish_swarm_event(SwarmPushEvent {
            seq: 0,
            run_id: run_bytes,
            kind: "loop_finished".to_owned(),
            task_key: req.task_key.clone(),
            wave_index: 0,
            generation: worker.final_generation,
            attempt: worker.final_attempt,
            status: worker.status.clone(),
            exit_code: Some(worker.exit_code),
            summary: sanitize_worker_line(
                worker.error.as_deref().unwrap_or(worker.status.as_str()),
                MAX_WORKER_STATUS_BYTES,
            ),
            timestamp_ns: finish_ns,
        });

        let verify_ext_jcs = to_jcs(&serde_json::json!({
            "task_key": req.task_key,
            "generation": worker.final_generation,
            "ticks_executed": worker.ticks_executed,
            "converged": worker.converged,
            "exit_code": worker.exit_code,
            "status": worker.status,
        }))
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let change_digest =
            srx_proto::ContentDigest::compute(format!("{run_id}:{}", req.task_key).as_bytes()).0;
        let mut change_bytes = [0u8; 16];
        change_bytes.copy_from_slice(&change_digest[..16]);
        let change_id = ChangeId(change_bytes);
        let pre_sha = Sha384Digest([0u8; 48]);
        let post_sha = Sha384Digest([0u8; 48]);
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
        audit
            .record_verify_receipt(&SwarmVerifyReceiptInput {
                envelope_id: run_id,
                change_id,
                lane: "lane0".to_owned(),
                bucket: "D".to_owned(),
                evidence_tier: 1,
                assurance_rank: 1,
                disposition: u8::from(!worker.converged),
                status_tag: if worker.converged {
                    "pass".to_owned()
                } else {
                    "fail".to_owned()
                },
                verdict: worker.status.clone(),
                attribution: "srx-agent:loop-tick".to_owned(),
                read_only_ok: true,
                pre_tree_sha384: pre_sha,
                post_tree_sha384: post_sha,
                ext_jcs: verify_ext_jcs.clone(),
                created_ns: finish_ns,
            })
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        audit
            .record_compute_receipt(&SwarmComputeReceiptInput {
                receipt_id: uuid::Uuid::now_v7(),
                idempotency_key: IdempotencyKey(run_bytes),
                leg_id: "loop_tick".to_owned(),
                request_digest: Sha256Digest(change_digest),
                change_id,
                class: "verify".to_owned(),
                target_id: "srx-agent".to_owned(),
                target_kind: "local_worker".to_owned(),
                platform_os: std::env::consts::OS.to_owned(),
                platform_arch: std::env::consts::ARCH.to_owned(),
                input_digest: Sha256Digest(change_digest),
                output_digest: worker.converged.then_some(Sha256Digest(change_digest)),
                exit_code: Some(worker.exit_code),
                availability_hold: false,
                duration_ms,
                llm_ms: 0,
                remote_compute_ms: 0,
                queue_ms: 0,
                human_wait_ms: 0,
                local_tool_ms: duration_ms,
                cost_micro_usd: MicroUsd(worker.spent_micro_usd),
                ext_jcs: verify_ext_jcs,
                created_ns: finish_ns,
            })
            .map_err(|e| DaemonError::Store(e.to_string()))?;

        Ok(LoopStartResponse {
            run_id: run_bytes,
            session_id: worker.final_session_id,
            task_key: req.task_key.clone(),
            generation: worker.final_generation,
            max_generations,
            max_attempts_per_generation,
            dry_run: false,
            accepted: true,
            converged: worker.converged,
            ticks_executed: worker.ticks_executed,
            final_exit_code: Some(worker.exit_code),
            status: worker.status,
            error: worker.error,
        })
    }

    /// Handles offline `/map` queries (`rpc_kind::INDEX_RANGE_START`) without network egress.
    pub fn handle_map_query(&self, req: &MapRpcRequest) -> Result<MapRpcResponse, DaemonError> {
        const MAX_SCAN_FILES: usize = 512;
        const MAX_MAP_NODES: usize = 64;
        let max_depth = if req.max_depth == 0 {
            4usize
        } else {
            usize::from(req.max_depth.clamp(1, 8))
        };

        if let Some(index_bin) = sup::locate_sibling_or_path("srx-index") {
            let db_path = self.config.state_dir.join("srx-index.db");
            let args = vec![
                "map".to_owned(),
                "--workspace".to_owned(),
                self.config.workspace_root.to_string_lossy().into_owned(),
                "--db".to_owned(),
                db_path.to_string_lossy().into_owned(),
                "--query".to_owned(),
                req.query.clone(),
                "--max-depth".to_owned(),
                max_depth.to_string(),
                "--json".to_owned(),
            ];
            if let Ok(stdout) =
                run_worker_json(&index_bin, &args, None, std::time::Duration::from_secs(10))
                && let Ok(mut resp) = serde_json::from_slice::<MapRpcResponse>(&stdout)
            {
                resp.nodes.retain(|n| {
                    !n.file_path.is_empty()
                        && !n.file_path.starts_with('/')
                        && !n.file_path.starts_with('\\')
                        && !n.file_path.split('/').any(|seg| seg == "..")
                });
                resp.nodes.truncate(MAX_MAP_NODES);
                return Ok(resp);
            }
        }

        let needle = req.query.trim().to_ascii_lowercase();
        let mut stack: Vec<(PathBuf, usize)> = vec![(self.config.workspace_root.clone(), 0)];
        let mut total_scanned: u32 = 0;
        let mut matched: Vec<String> = Vec::new();

        while let Some((dir, depth)) = stack.pop() {
            if total_scanned as usize >= MAX_SCAN_FILES {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if total_scanned as usize >= MAX_SCAN_FILES {
                    break;
                }
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if meta.file_type().is_dir() {
                    if matches!(name.as_str(), ".git" | "target" | "node_modules") {
                        continue;
                    }
                    if depth + 1 < max_depth {
                        stack.push((path, depth + 1));
                    }
                } else if meta.file_type().is_file() {
                    total_scanned = total_scanned.saturating_add(1);
                    let Ok(rel) = path.strip_prefix(&self.config.workspace_root) else {
                        continue;
                    };
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    if needle.is_empty() || rel_str.to_ascii_lowercase().contains(&needle) {
                        matched.push(rel_str);
                    }
                }
            }
        }

        matched.sort();
        matched.truncate(MAX_MAP_NODES);
        let nodes = matched
            .into_iter()
            .map(|file_path| MapRpcNode {
                file_path,
                kind: "file".to_owned(),
                line: 1,
            })
            .collect();

        Ok(MapRpcResponse {
            completeness: "Partial".to_owned(),
            offline_capable: true,
            total_scanned,
            nodes,
        })
    }

    /// Validates graph RPC JSON strictly against `#[serde(deny_unknown_fields)]` DTOs.
    fn validate_graph_request(&self, kind: u16, body: &[u8]) -> Result<(), DaemonError> {
        match kind {
            CMD_GRAPH_STATUS => {
                let _: srx_proto::GraphStatusReq = decode_json(body)?;
            }
            CMD_GRAPH_REINDEX_PATH => {
                let req: srx_proto::GraphReindexPathReq = decode_json(body)?;
                if !srx_policy::is_safe_vault_rel_path(&req.rel_path) {
                    return Err(DaemonError::BadRequest(format!(
                        "unsafe vault relative path: {}",
                        req.rel_path
                    )));
                }
            }
            CMD_GRAPH_PAGE_LIST => {
                let _: srx_proto::GraphPageListReq = decode_json(body)?;
            }
            CMD_GRAPH_BACKLINKS => {
                let _: srx_proto::GraphBacklinksReq = decode_json(body)?;
            }
            CMD_GRAPH_RESOLVE_REF => {
                let _: srx_proto::GraphResolveRefReq = decode_json(body)?;
            }
            CMD_GRAPH_QUERY => {
                let _: srx_proto::GraphQueryReq = decode_json(body)?;
            }
            CMD_GRAPH_NEIGHBORS => {
                let _: srx_proto::GraphNeighborsReq = decode_json(body)?;
            }
            CMD_GRAPH_DATALOG_QUERY => {
                let _: srx_proto::GraphDatalogQueryReq = decode_json(body)?;
            }
            CMD_SRS_DUE_LIST => {
                let _: srx_proto::SrsDueListReq = decode_json(body)?;
            }
            CMD_SRS_RECORD_REVIEW => {
                let _: srx_proto::SrsRecordReviewReq = decode_json(body)?;
            }
            CMD_GRAPH_FORCE_LAYOUT => {
                let _: srx_proto::GraphForceLayoutReq = decode_json(body)?;
            }
            _ => return Err(DaemonError::BadRequest("unknown graph opcode".to_owned())),
        }
        Ok(())
    }

    /// Applies hash-guarded raw UTF-8 byte-range edits inside a vault without linking `srx-editor`.
    pub fn handle_outliner_patch_file(
        &self,
        req: srx_proto::OutlinerPatchFileReq,
    ) -> Result<srx_proto::OutlinerPatchFileResp, DaemonError> {
        const MAX_PATCH_FILE_BYTES: u64 = 2 * 1024 * 1024;
        if !srx_policy::is_safe_vault_rel_path(&req.rel_path) {
            return Err(DaemonError::BadRequest(format!(
                "unsafe vault relative path: {}",
                req.rel_path
            )));
        }
        if req.vault_root.trim().is_empty()
            || has_control_or_bidi(&req.vault_root)
            || Path::new(&req.vault_root)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(DaemonError::BadRequest(
                "invalid vault_root path".to_owned(),
            ));
        }
        let root_path = Path::new(&req.vault_root);
        let root_meta = std::fs::symlink_metadata(root_path)
            .map_err(|e| DaemonError::BadRequest(format!("vault_root unavailable: {e}")))?;
        if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
            return Err(DaemonError::BadRequest(
                "vault_root must be a regular non-symlink directory".to_owned(),
            ));
        }
        let rel_segments: Vec<&str> = req.rel_path.split('/').collect();
        let mut cur_dir = root_path.to_path_buf();
        for seg in &rel_segments[..rel_segments.len().saturating_sub(1)] {
            cur_dir.push(seg);
            if let Ok(m) = std::fs::symlink_metadata(&cur_dir)
                && (m.file_type().is_symlink() || !m.file_type().is_dir())
            {
                return Err(DaemonError::BadRequest(
                    "intermediate vault directory is a symlink or non-directory".to_owned(),
                ));
            }
        }
        let confined = ConfinedDir::open(root_path)
            .map_err(|e| DaemonError::BadRequest(format!("cannot confine vault_root: {e}")))?;

        let target_path = root_path.join(&req.rel_path);
        let current_bytes = match std::fs::symlink_metadata(&target_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(DaemonError::BadRequest(
                        "target is not a regular file (symlink refused)".to_owned(),
                    ));
                }
                let raw = NativeFs
                    .read_capped_under(
                        &confined,
                        &req.rel_path,
                        MAX_PATCH_FILE_BYTES.saturating_add(1),
                    )
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
                if (raw.len() as u64) > MAX_PATCH_FILE_BYTES {
                    return Err(DaemonError::BadRequest(
                        "target file exceeds 2 MiB patch limit".to_owned(),
                    ));
                }
                raw
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(DaemonError::Io(format!("stat vault target failed: {e}"))),
        };

        let actual_hash = *blake3::hash(&current_bytes).as_bytes();
        if actual_hash != req.expected_blake3 {
            return Ok(srx_proto::OutlinerPatchFileResp {
                new_blake3: actual_hash,
                bytes_written: 0,
                conflict: true,
                diagnostic: Some("expected_blake3 mismatch; reload before saving".to_owned()),
            });
        }

        let current_text = String::from_utf8(current_bytes)
            .map_err(|_| DaemonError::BadRequest("vault file must be valid UTF-8".to_owned()))?;
        let text_len = current_text.len() as u64;

        let mut sorted_edits = req.edits;
        sorted_edits.sort_by_key(|op| (op.start_byte, op.end_byte));
        let mut prev_end = 0u64;
        for op in &sorted_edits {
            if op.start_byte > op.end_byte || op.end_byte > text_len {
                return Err(DaemonError::BadRequest(
                    "outliner patch byte range out of bounds".to_owned(),
                ));
            }
            if op.start_byte < prev_end {
                return Err(DaemonError::BadRequest(
                    "outliner patch edits must not overlap".to_owned(),
                ));
            }
            let s = op.start_byte as usize;
            let e = op.end_byte as usize;
            if !current_text.is_char_boundary(s) || !current_text.is_char_boundary(e) {
                return Err(DaemonError::BadRequest(
                    "outliner patch range splits a UTF-8 code point".to_owned(),
                ));
            }
            prev_end = op.end_byte;
        }

        let mut patched = current_text;
        for op in sorted_edits.into_iter().rev() {
            let s = op.start_byte as usize;
            let e = op.end_byte as usize;
            patched.replace_range(s..e, &op.replacement);
        }

        if (patched.len() as u64) > MAX_PATCH_FILE_BYTES {
            return Err(DaemonError::BadRequest(
                "patched file exceeds 2 MiB patch limit".to_owned(),
            ));
        }

        if matches!(
            LinearSecretMatcher::default().scan(patched.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Ok(srx_proto::OutlinerPatchFileResp {
                new_blake3: actual_hash,
                bytes_written: 0,
                conflict: false,
                diagnostic: Some("secret_detected: auto-save paused".to_owned()),
            });
        }

        NativeFs
            .write_atomic_preserving_under(&confined, &req.rel_path, patched.as_bytes())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let new_blake3 = *blake3::hash(patched.as_bytes()).as_bytes();

        // Notify only an already-active lazy `srx-index serve` child; never spawn on save alone.
        if let Ok(mut worker) = self.index_worker.lock()
            && worker.is_active()
            && let Ok(body) = serde_json::to_vec(&srx_proto::GraphReindexPathReq {
                vault_root: req.vault_root,
                rel_path: req.rel_path,
                expected_blake3: new_blake3,
            })
        {
            let _ = worker.call(CMD_GRAPH_REINDEX_PATH, &body);
        }

        Ok(srx_proto::OutlinerPatchFileResp {
            new_blake3,
            bytes_written: patched.len() as u64,
            conflict: false,
            diagnostic: None,
        })
    }

    fn rewrite_wikilinks_outside_code(
        text: &str,
        old_title: &str,
        old_slug: &str,
        new_title: &str,
    ) -> Option<String> {
        // `srx-index` lowercases Unicode page names, so an ASCII-only comparison misses links.
        let old_t = old_title.trim().to_lowercase();
        let old_s = old_slug.trim().to_lowercase();
        let new_t = new_title.trim();
        if (old_t.is_empty() && old_s.is_empty()) || new_t.is_empty() {
            return None;
        }
        let matches_old = |candidate: &str| -> bool {
            let c = candidate.trim().to_lowercase();
            !c.is_empty() && (c == old_t || c == old_s)
        };

        let mut out = String::with_capacity(text.len());
        let mut changed = false;
        let mut in_fence = false;
        let mut fence_marker = '`';

        for raw_line in text.split_inclusive('\n') {
            let trimmed_start = raw_line.trim_start();
            if let Some(first) = trimmed_start.chars().next()
                && (first == '`' || first == '~')
                && trimmed_start.chars().take(3).count() == 3
                && trimmed_start.chars().take(3).all(|c| c == first)
            {
                if !in_fence {
                    in_fence = true;
                    fence_marker = first;
                } else if first == fence_marker {
                    in_fence = false;
                }
                out.push_str(raw_line);
                continue;
            }
            if in_fence {
                out.push_str(raw_line);
                continue;
            }

            let mut i = 0usize;
            let mut in_code = false;
            while i < raw_line.len() {
                let rest = &raw_line[i..];
                if rest.starts_with('`') {
                    in_code = !in_code;
                    out.push('`');
                    i += 1;
                    continue;
                }
                if !in_code
                    && rest.starts_with("[[")
                    && let Some(close_rel) = rest[2..].find("]]")
                {
                    let inner = &rest[2..2 + close_rel];
                    if let Some((target, label)) = inner.split_once("][")
                        && matches_old(target)
                    {
                        out.push_str("[[");
                        out.push_str(new_t);
                        out.push_str("][");
                        out.push_str(label);
                        out.push_str("]]");
                        i += 4 + close_rel;
                        changed = true;
                        continue;
                    } else if !inner.contains("][") && matches_old(inner) {
                        out.push_str("[[");
                        out.push_str(new_t);
                        out.push_str("]]");
                        i += 4 + close_rel;
                        changed = true;
                        continue;
                    }
                }
                let Some(ch) = rest.chars().next() else {
                    break;
                };
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        changed.then_some(out)
    }

    fn rewrite_page_title_header(
        text: &str,
        is_org: bool,
        old_title: &str,
        new_title: &str,
    ) -> String {
        let mut out = String::with_capacity(text.len() + new_title.len());
        let mut updated = false;
        let old_t = old_title.trim();
        for (line_idx, raw_line) in text.split_inclusive('\n').enumerate() {
            if !updated && line_idx < 5 {
                let (body, nl) = if let Some(s) = raw_line.strip_suffix("\r\n") {
                    (s, "\r\n")
                } else if let Some(s) = raw_line.strip_suffix('\n') {
                    (s, "\n")
                } else {
                    (raw_line, "")
                };
                let trimmed = body.trim_start();
                let ws = &body[..body.len() - trimmed.len()];
                if !is_org
                    && trimmed
                        .get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case("title::"))
                {
                    let val = trimmed[7..].trim();
                    if !val.is_empty() || val.eq_ignore_ascii_case(old_t) {
                        out.push_str(ws);
                        out.push_str("title:: ");
                        out.push_str(new_title);
                        out.push_str(nl);
                        updated = true;
                        continue;
                    }
                } else if is_org
                    && trimmed
                        .get(..8)
                        .is_some_and(|p| p.eq_ignore_ascii_case("#+TITLE:"))
                {
                    let val = trimmed[8..].trim();
                    if !val.is_empty() || val.eq_ignore_ascii_case(old_t) {
                        out.push_str(ws);
                        out.push_str("#+TITLE: ");
                        out.push_str(new_title);
                        out.push_str(nl);
                        updated = true;
                        continue;
                    }
                }
            }
            out.push_str(raw_line);
        }
        out
    }

    fn is_vault_note_ext(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        lower.ends_with(".md") || lower.ends_with(".org")
    }

    fn strip_vault_note_ext(name: &str) -> &str {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".md") {
            name.get(..name.len().saturating_sub(3)).unwrap_or(name)
        } else if lower.ends_with(".org") {
            name.get(..name.len().saturating_sub(4)).unwrap_or(name)
        } else {
            name
        }
    }

    fn read_configured_vault_dirs(root_path: &Path) -> (String, String) {
        let mut pages_dir = "pages".to_owned();
        let mut journals_dir = "journals".to_owned();
        let cfg_path = root_path.join(".srx").join("logseq.toml");
        if let Ok(meta) = std::fs::symlink_metadata(&cfg_path)
            && meta.file_type().is_file()
            && meta.len() <= 64 * 1024
            && let Some(raw) =
                srx_sys::read_regular_file_capped(&cfg_path, 64 * 1024, "logseq.toml")
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
        {
            let mut in_outliner = false;
            for line in raw.lines() {
                let t = line.trim();
                if t.starts_with('[') {
                    in_outliner = t == "[outliner]";
                    continue;
                }
                if !in_outliner {
                    continue;
                }
                if let Some((k, v)) = t.split_once('=') {
                    let key = k.trim();
                    let val = v.trim().trim_matches('"').trim_matches('\'').trim();
                    if !val.is_empty() && srx_policy::is_safe_vault_rel_path(val) {
                        if key == "pages_directory" {
                            pages_dir = val.to_owned();
                        } else if key == "journals_directory" {
                            journals_dir = val.to_owned();
                        }
                    }
                }
            }
        }
        (pages_dir, journals_dir)
    }

    fn collect_vault_note_paths_recursive(
        root: &Path,
        prefix: &str,
        depth: usize,
        out: &mut Vec<String>,
    ) {
        // Match `DEFAULT_MAX_VAULT_FILES` (10,000) and max depth (16) in `srx-index`.
        const MAX_FILES: usize = 10_000;
        const MAX_DEPTH: usize = 16;
        if out.len() >= MAX_FILES || depth > MAX_DEPTH {
            return;
        }
        let dir = if prefix.is_empty() {
            root.to_path_buf()
        } else {
            root.join(prefix)
        };
        if !std::fs::symlink_metadata(&dir)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        {
            return;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            if out.len() >= MAX_FILES {
                break;
            }
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if name.starts_with('.') || name == "target" || name == "node_modules" {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            if meta.file_type().is_dir() {
                Self::collect_vault_note_paths_recursive(root, &rel, depth.saturating_add(1), out);
            } else if meta.file_type().is_file() && Self::is_vault_note_ext(name) {
                out.push(rel);
            }
        }
    }

    fn collect_vault_note_paths(root: &Path) -> Vec<String> {
        let (pages_dir, journals_dir) = Self::read_configured_vault_dirs(root);
        let mut out = Vec::new();
        Self::collect_vault_note_paths_recursive(root, &pages_dir, 0, &mut out);
        if journals_dir != pages_dir {
            Self::collect_vault_note_paths_recursive(root, &journals_dir, 0, &mut out);
        }
        out.sort();
        out.dedup();
        out
    }

    /// Atomically renames a vault note and rewrites matching wikilinks across vault notes.
    pub fn handle_outliner_rename_page(
        &self,
        req: srx_proto::OutlinerRenamePageReq,
    ) -> Result<srx_proto::OutlinerRenamePageResp, DaemonError> {
        const MAX_RENAME_FILE_BYTES: u64 = 2 * 1024 * 1024;
        if !srx_policy::is_safe_vault_rel_path(&req.old_rel_path)
            || !srx_policy::is_safe_vault_rel_path(&req.new_rel_path)
        {
            return Err(DaemonError::BadRequest(
                "unsafe vault relative path in rename".to_owned(),
            ));
        }
        if !Self::is_vault_note_ext(&req.old_rel_path)
            || !Self::is_vault_note_ext(&req.new_rel_path)
        {
            return Err(DaemonError::BadRequest(
                "rename paths must end in .md or .org".to_owned(),
            ));
        }
        if req.old_rel_path == req.new_rel_path {
            return Err(DaemonError::BadRequest(
                "old_rel_path and new_rel_path must differ".to_owned(),
            ));
        }
        let old_title = req.old_title.trim();
        let new_title = req.new_title.trim();
        if old_title.is_empty()
            || new_title.is_empty()
            || old_title.len() > 128
            || new_title.len() > 128
            || has_control_or_bidi(old_title)
            || has_control_or_bidi(new_title)
            || old_title.contains('\n')
            || old_title.contains('\r')
            || new_title.contains('\n')
            || new_title.contains('\r')
        {
            return Err(DaemonError::BadRequest(
                "page titles must be 1..=128 clean UTF-8 bytes".to_owned(),
            ));
        }
        let matcher = LinearSecretMatcher::default();
        if matches!(
            matcher.scan(new_title.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Ok(srx_proto::OutlinerRenamePageResp {
                new_rel_path: req.new_rel_path,
                new_blake3: req.expected_blake3,
                updated_files: 0,
                conflict: false,
                diagnostic: Some("secret_detected: rename blocked".to_owned()),
            });
        }
        if req.vault_root.trim().is_empty()
            || has_control_or_bidi(&req.vault_root)
            || Path::new(&req.vault_root)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(DaemonError::BadRequest(
                "invalid vault_root path".to_owned(),
            ));
        }
        let root_path = Path::new(&req.vault_root);
        let root_meta = std::fs::symlink_metadata(root_path)
            .map_err(|e| DaemonError::BadRequest(format!("vault_root unavailable: {e}")))?;
        if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
            return Err(DaemonError::BadRequest(
                "vault_root must be a regular non-symlink directory".to_owned(),
            ));
        }
        for rel in [&req.old_rel_path, &req.new_rel_path] {
            let rel_segments: Vec<&str> = rel.split('/').collect();
            let mut cur_dir = root_path.to_path_buf();
            for seg in &rel_segments[..rel_segments.len().saturating_sub(1)] {
                cur_dir.push(seg);
                if let Ok(m) = std::fs::symlink_metadata(&cur_dir)
                    && (m.file_type().is_symlink() || !m.file_type().is_dir())
                {
                    return Err(DaemonError::BadRequest(
                        "intermediate vault directory is a symlink or non-directory".to_owned(),
                    ));
                }
            }
        }
        let confined = ConfinedDir::open(root_path)
            .map_err(|e| DaemonError::BadRequest(format!("cannot confine vault_root: {e}")))?;

        let old_target = root_path.join(&req.old_rel_path);
        let old_meta = std::fs::symlink_metadata(&old_target)
            .map_err(|e| DaemonError::BadRequest(format!("source page unavailable: {e}")))?;
        if !old_meta.file_type().is_file() {
            return Err(DaemonError::BadRequest(
                "source page is not a regular file (symlink refused)".to_owned(),
            ));
        }
        let old_bytes = NativeFs
            .read_capped_under(
                &confined,
                &req.old_rel_path,
                MAX_RENAME_FILE_BYTES.saturating_add(1),
            )
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        if (old_bytes.len() as u64) > MAX_RENAME_FILE_BYTES {
            return Err(DaemonError::BadRequest(
                "source page exceeds 2 MiB rename limit".to_owned(),
            ));
        }
        let actual_hash = *blake3::hash(&old_bytes).as_bytes();
        if actual_hash != req.expected_blake3 {
            return Ok(srx_proto::OutlinerRenamePageResp {
                new_rel_path: req.new_rel_path,
                new_blake3: actual_hash,
                updated_files: 0,
                conflict: true,
                diagnostic: Some("expected_blake3 mismatch; reload before renaming".to_owned()),
            });
        }

        let new_target = root_path.join(&req.new_rel_path);
        match std::fs::symlink_metadata(&new_target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                return Ok(srx_proto::OutlinerRenamePageResp {
                    new_rel_path: req.new_rel_path,
                    new_blake3: actual_hash,
                    updated_files: 0,
                    conflict: true,
                    diagnostic: Some("destination page already exists".to_owned()),
                });
            }
        }

        let old_text = String::from_utf8(old_bytes)
            .map_err(|_| DaemonError::BadRequest("source page must be valid UTF-8".to_owned()))?;
        let is_org = req.new_rel_path.to_ascii_lowercase().ends_with(".org");
        let updated_page = Self::rewrite_page_title_header(&old_text, is_org, old_title, new_title);
        if matches!(
            matcher.scan(updated_page.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Ok(srx_proto::OutlinerRenamePageResp {
                new_rel_path: req.new_rel_path,
                new_blake3: actual_hash,
                updated_files: 0,
                conflict: false,
                diagnostic: Some("secret_detected: rename paused".to_owned()),
            });
        }
        NativeFs
            .write_atomic_under(&confined, &req.new_rel_path, updated_page.as_bytes())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let new_blake3 = *blake3::hash(updated_page.as_bytes()).as_bytes();
        srx_sys::remove_regular_file_nofollow(&old_target, "old outliner page")
            .map_err(|e| DaemonError::Io(format!("remove old page failed: {e}")))?;

        let old_fname = req
            .old_rel_path
            .rsplit('/')
            .next()
            .unwrap_or(&req.old_rel_path);
        let old_stem = Self::strip_vault_note_ext(old_fname);
        let old_slug = old_stem.replace("___", "/");
        let new_fname = req
            .new_rel_path
            .rsplit('/')
            .next()
            .unwrap_or(&req.new_rel_path);
        let new_slug = new_fname
            .strip_suffix(".md")
            .or_else(|| new_fname.strip_suffix(".org"))
            .unwrap_or(new_fname)
            .replace("___", "/");
        Self::replace_page_in_settings(
            &confined,
            root_path,
            &old_slug,
            Some(old_title),
            Some(&new_slug),
        );

        let candidates = Self::collect_vault_note_paths(root_path);
        let mut updated_files = 0u32;
        let mut reindex_targets: Vec<(String, [u8; 32])> = Vec::new();
        for rel in candidates {
            if rel == req.new_rel_path || rel == req.old_rel_path {
                continue;
            }
            let Ok(raw) = NativeFs.read_capped_under(
                &confined,
                &rel,
                MAX_RENAME_FILE_BYTES.saturating_add(1),
            ) else {
                continue;
            };
            if (raw.len() as u64) > MAX_RENAME_FILE_BYTES {
                continue;
            }
            let Ok(src) = String::from_utf8(raw) else {
                continue;
            };
            let Some(next) =
                Self::rewrite_wikilinks_outside_code(&src, old_title, &old_slug, new_title)
            else {
                continue;
            };
            if matches!(
                matcher.scan(next.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) {
                continue;
            }
            if NativeFs
                .write_atomic_preserving_under(&confined, &rel, next.as_bytes())
                .is_ok()
            {
                let h = *blake3::hash(next.as_bytes()).as_bytes();
                updated_files = updated_files.saturating_add(1);
                reindex_targets.push((rel, h));
            }
        }

        if let Ok(mut worker) = self.index_worker.lock()
            && worker.is_active()
        {
            if let Ok(body) = serde_json::to_vec(&srx_proto::GraphReindexPathReq {
                vault_root: req.vault_root.clone(),
                rel_path: req.old_rel_path,
                expected_blake3: [0u8; 32],
            }) {
                let _ = worker.call(CMD_GRAPH_REINDEX_PATH, &body);
            }
            if let Ok(body) = serde_json::to_vec(&srx_proto::GraphReindexPathReq {
                vault_root: req.vault_root.clone(),
                rel_path: req.new_rel_path.clone(),
                expected_blake3: new_blake3,
            }) {
                let _ = worker.call(CMD_GRAPH_REINDEX_PATH, &body);
            }
            for (rel, h) in reindex_targets {
                if let Ok(body) = serde_json::to_vec(&srx_proto::GraphReindexPathReq {
                    vault_root: req.vault_root.clone(),
                    rel_path: rel,
                    expected_blake3: h,
                }) {
                    let _ = worker.call(CMD_GRAPH_REINDEX_PATH, &body);
                }
            }
        }

        Ok(srx_proto::OutlinerRenamePageResp {
            new_rel_path: req.new_rel_path,
            new_blake3,
            updated_files,
            conflict: false,
            diagnostic: None,
        })
    }

    fn read_vault_journals_dir(root_path: &Path) -> String {
        Self::read_configured_vault_dirs(root_path).1
    }

    fn extract_page_title_header(text: &str, is_org: bool) -> Option<String> {
        for raw_line in text.lines().take(32) {
            let trimmed = raw_line.trim();
            let candidate = if is_org {
                trimmed
                    .strip_prefix("#+TITLE:")
                    .or_else(|| trimmed.strip_prefix("#+title:"))
            } else {
                trimmed.strip_prefix("title::")
            };
            if let Some(val) = candidate {
                let t = val.trim();
                if !t.is_empty() && !has_control_or_bidi(t) {
                    return Some(t.to_owned());
                }
            }
        }
        None
    }

    fn has_wikilink_outside_code(src: &str, title: Option<&str>, slug: &str) -> bool {
        let mut in_fence = false;
        let slug_l = slug.to_lowercase();
        let title_l = title.map(str::to_lowercase);
        for raw_line in src.lines() {
            let trimmed = raw_line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            let bytes = raw_line.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'`'
                    && let Some(end_rel) = raw_line[i + 1..].find('`')
                {
                    i += 1 + end_rel + 1;
                    continue;
                }
                if raw_line[i..].starts_with("[[")
                    && let Some(end_rel) = raw_line[i + 2..].find("]]")
                {
                    let inner = &raw_line[i + 2..i + 2 + end_rel];
                    let target = inner
                        .split_once("][")
                        .map_or(inner, |(t, _)| t)
                        .trim()
                        .to_lowercase();
                    if target == slug_l || title_l.as_deref() == Some(target.as_str()) {
                        return true;
                    }
                    i += 2 + end_rel + 2;
                    continue;
                }
                if let Some(ch) = raw_line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
        }
        false
    }

    /// Removes a deleted page from `favorites` and `default_home`, or puts `new_slug` in its place
    /// after a rename.
    fn replace_page_in_settings(
        confined: &ConfinedDir,
        root_path: &Path,
        slug: &str,
        title: Option<&str>,
        new_slug: Option<&str>,
    ) {
        let cfg_path = root_path.join(".srx").join("logseq.toml");
        let Ok(meta) = std::fs::symlink_metadata(&cfg_path) else {
            return;
        };
        if !meta.file_type().is_file() || meta.len() > 64 * 1024 {
            return;
        }
        let Ok(raw) = NativeFs.read_capped_under(confined, ".srx/logseq.toml", 64 * 1024) else {
            return;
        };
        let Ok(text) = String::from_utf8(raw) else {
            return;
        };
        let new_item = new_slug.map(toml_basic_string);
        let is_old = |name: &str| {
            name.eq_ignore_ascii_case(slug) || title.is_some_and(|t| name.eq_ignore_ascii_case(t))
        };
        let matches_old = |item: &str| is_old(item.trim().trim_matches('"').trim_matches('\''));
        let mut changed = false;
        let mut out_lines: Vec<String> = Vec::new();
        let mut in_outliner = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                in_outliner = trimmed == "[outliner]";
                out_lines.push(line.to_owned());
                continue;
            }
            if in_outliner && let Some((k, v)) = line.split_once('=') {
                let kt = k.trim();
                if kt == "default_home" && matches_old(v) {
                    changed = true;
                    if let Some(item) = &new_item {
                        out_lines.push(format!("default_home = {item}"));
                    }
                    continue;
                }
                if kt == "favorites" {
                    let vt = v.trim();
                    if let Some(inner) = vt.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                        // Read the list as TOML, so that a comma in a quoted name stays in it.
                        // Keep the text of the other names, because other programs read this line.
                        let names = toml::de::ValueDeserializer::parse(vt)
                            .and_then(Vec::<toml::Spanned<String>>::deserialize);
                        let items: Vec<(bool, &str)> = match &names {
                            Ok(names) => names
                                .iter()
                                .map(|name| (is_old(name.get_ref()), &vt[name.span()]))
                                .collect(),
                            // TOML refuses names without quotes. Split such a list at each comma.
                            Err(_) => inner
                                .split(',')
                                .map(str::trim)
                                .filter(|item| !item.is_empty())
                                .map(|item| (matches_old(item), item))
                                .collect(),
                        };
                        if items.iter().any(|(old, _)| *old) {
                            changed = true;
                            let kept: Vec<&str> = items
                                .iter()
                                .filter_map(|(old, text)| {
                                    if *old {
                                        new_item.as_deref()
                                    } else {
                                        Some(*text)
                                    }
                                })
                                .collect();
                            out_lines.push(format!("favorites = [{}]", kept.join(", ")));
                            continue;
                        }
                    }
                }
            }
            out_lines.push(line.to_owned());
        }
        if changed {
            let mut rendered = out_lines.join("\n");
            rendered.push('\n');
            let _ = NativeFs.write_atomic_preserving_under(
                confined,
                ".srx/logseq.toml",
                rendered.as_bytes(),
            );
        }
    }

    /// Safely deletes a vault page with CAS verification, confirmation guard, backlink count,
    /// `.srx/logseq.toml` hygiene, and lazy reindex (`0x0821`).
    pub fn handle_outliner_delete_page(
        &self,
        req: srx_proto::OutlinerDeletePageReq,
    ) -> Result<srx_proto::OutlinerDeletePageResp, DaemonError> {
        const MAX_DELETE_FILE_BYTES: u64 = 2 * 1024 * 1024;
        if !srx_policy::is_safe_vault_rel_path(&req.rel_path) {
            return Err(DaemonError::BadRequest(
                "unsafe vault relative path in delete".to_owned(),
            ));
        }
        if !Self::is_vault_note_ext(&req.rel_path) {
            return Err(DaemonError::BadRequest(
                "delete path must end in .md or .org".to_owned(),
            ));
        }
        let confirm = req.confirm_title.trim();
        if confirm.is_empty()
            || confirm.len() > 128
            || has_control_or_bidi(confirm)
            || confirm.contains('\n')
            || confirm.contains('\r')
        {
            return Err(DaemonError::BadRequest(
                "confirm_title must be 1..=128 clean UTF-8 bytes".to_owned(),
            ));
        }
        if req.vault_root.trim().is_empty()
            || has_control_or_bidi(&req.vault_root)
            || Path::new(&req.vault_root)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(DaemonError::BadRequest(
                "invalid vault_root path".to_owned(),
            ));
        }
        let root_path = Path::new(&req.vault_root);
        let root_meta = std::fs::symlink_metadata(root_path)
            .map_err(|e| DaemonError::BadRequest(format!("vault_root unavailable: {e}")))?;
        if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
            return Err(DaemonError::BadRequest(
                "vault_root must be a regular non-symlink directory".to_owned(),
            ));
        }
        let has_marker = std::fs::symlink_metadata(root_path.join(".srx").join("vault.toml"))
            .is_ok_and(|m| m.file_type().is_file())
            || std::fs::symlink_metadata(root_path.join("logseq").join("config.edn"))
                .is_ok_and(|m| m.file_type().is_file());
        if !has_marker {
            return Err(DaemonError::BadRequest(
                "vault_root is missing explicit vault marker (.srx/vault.toml or logseq/config.edn)"
                    .to_owned(),
            ));
        }
        let journals_dir = Self::read_vault_journals_dir(root_path);
        let journal_prefix = format!("{}/", journals_dir.to_ascii_lowercase());
        if req
            .rel_path
            .to_ascii_lowercase()
            .starts_with(&journal_prefix)
        {
            return Err(DaemonError::BadRequest(
                "deleting daily journal files is blocked; only pages may be deleted".to_owned(),
            ));
        }
        let rel_segments: Vec<&str> = req.rel_path.split('/').collect();
        let mut cur_dir = root_path.to_path_buf();
        for seg in &rel_segments[..rel_segments.len().saturating_sub(1)] {
            cur_dir.push(seg);
            if let Ok(m) = std::fs::symlink_metadata(&cur_dir)
                && (m.file_type().is_symlink() || !m.file_type().is_dir())
            {
                return Err(DaemonError::BadRequest(
                    "intermediate vault directory is a symlink or non-directory".to_owned(),
                ));
            }
        }
        let confined = ConfinedDir::open(root_path)
            .map_err(|e| DaemonError::BadRequest(format!("cannot confine vault_root: {e}")))?;

        let target = root_path.join(&req.rel_path);
        let target_meta = std::fs::symlink_metadata(&target)
            .map_err(|e| DaemonError::BadRequest(format!("page unavailable: {e}")))?;
        if !target_meta.file_type().is_file() {
            return Err(DaemonError::BadRequest(
                "page is not a regular file (symlink refused)".to_owned(),
            ));
        }
        let bytes = NativeFs
            .read_capped_under(
                &confined,
                &req.rel_path,
                MAX_DELETE_FILE_BYTES.saturating_add(1),
            )
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        if (bytes.len() as u64) > MAX_DELETE_FILE_BYTES {
            return Err(DaemonError::BadRequest(
                "page exceeds 2 MiB delete limit".to_owned(),
            ));
        }
        let actual_hash = *blake3::hash(&bytes).as_bytes();
        if actual_hash != req.expected_blake3 {
            return Ok(srx_proto::OutlinerDeletePageResp {
                rel_path: req.rel_path,
                deleted: false,
                broken_backlink_count: 0,
                conflict: true,
                diagnostic: Some("cas_conflict: file changed on disk".to_owned()),
            });
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| DaemonError::BadRequest("page must be valid UTF-8".to_owned()))?;
        let fname = req.rel_path.rsplit('/').next().unwrap_or(&req.rel_path);
        let stem = Self::strip_vault_note_ext(fname);
        let slug = stem.replace("___", "/");
        let is_org = req.rel_path.to_ascii_lowercase().ends_with(".org");
        let title = Self::extract_page_title_header(&text, is_org);
        let confirm_ok = confirm.eq_ignore_ascii_case(&slug)
            || title
                .as_deref()
                .is_some_and(|t| confirm.eq_ignore_ascii_case(t));
        if !confirm_ok {
            return Ok(srx_proto::OutlinerDeletePageResp {
                rel_path: req.rel_path,
                deleted: false,
                broken_backlink_count: 0,
                conflict: false,
                diagnostic: Some(
                    "confirm_mismatch: confirm_title does not match page title".to_owned(),
                ),
            });
        }

        let candidates = Self::collect_vault_note_paths(root_path);
        let mut broken_backlink_count = 0u32;
        for rel in candidates {
            if rel == req.rel_path {
                continue;
            }
            let Ok(raw) = NativeFs.read_capped_under(
                &confined,
                &rel,
                MAX_DELETE_FILE_BYTES.saturating_add(1),
            ) else {
                continue;
            };
            if (raw.len() as u64) > MAX_DELETE_FILE_BYTES {
                continue;
            }
            let Ok(src) = String::from_utf8(raw) else {
                continue;
            };
            if Self::has_wikilink_outside_code(&src, title.as_deref(), &slug) {
                broken_backlink_count = broken_backlink_count.saturating_add(1);
            }
        }

        std::fs::remove_file(&target)
            .map_err(|e| DaemonError::Io(format!("remove page failed: {e}")))?;
        Self::replace_page_in_settings(&confined, root_path, &slug, title.as_deref(), None);

        if let Ok(mut worker) = self.index_worker.lock()
            && worker.is_active()
            && let Ok(body) = serde_json::to_vec(&srx_proto::GraphReindexPathReq {
                vault_root: req.vault_root,
                rel_path: req.rel_path.clone(),
                expected_blake3: [0u8; 32],
            })
        {
            let _ = worker.call(CMD_GRAPH_REINDEX_PATH, &body);
        }

        Ok(srx_proto::OutlinerDeletePageResp {
            rel_path: req.rel_path,
            deleted: true,
            broken_backlink_count,
            conflict: false,
            diagnostic: None,
        })
    }

    fn validate_vault_sidecar_slug(raw: &str, label: &str) -> Result<(), DaemonError> {
        let stem = raw.split('.').next().unwrap_or(raw);
        let win_reserved = matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        if raw.is_empty()
            || raw.len() > 128
            || raw.trim() != raw
            || raw == "."
            || raw.starts_with('.')
            || raw.ends_with('.')
            || raw.ends_with(' ')
            || raw.contains("..")
            || raw.contains('/')
            || raw.contains('\\')
            || raw.contains(':')
            || raw.to_ascii_lowercase().ends_with(".svg")
            || win_reserved
            || has_control_or_bidi(raw)
        {
            return Err(DaemonError::BadRequest(format!("invalid {label}: {raw}")));
        }
        Ok(())
    }

    fn strip_for_xss_scan(input: &str) -> String {
        input
            .chars()
            .filter(|c| {
                !c.is_control() && !srx_policy::is_invisible_format(*c) && !c.is_ascii_whitespace()
            })
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }

    fn reject_sidecar_xss(raw: &str, label: &str) -> Result<(), DaemonError> {
        if raw.chars().any(|c| {
            (c.is_control() && !matches!(c, '\n' | '\t')) || srx_policy::is_invisible_format(c)
        }) {
            return Err(DaemonError::BadRequest(format!(
                "{label} contains forbidden control, BiDi, or invisible chars"
            )));
        }
        let norm = Self::strip_for_xss_scan(raw);
        for needle in [
            "<svg",
            "<script",
            "<iframe",
            "<object",
            "<embed",
            "javascript:",
            "vbscript:",
            "data:text/html",
            "data:image/svg",
            "onload=",
            "onerror=",
        ] {
            if norm.contains(needle) {
                return Err(DaemonError::BadRequest(format!(
                    "{label} forbids SVG or executable script payloads"
                )));
            }
        }
        Ok(())
    }

    fn validate_sidecar_hex_color(raw: &str, label: &str) -> Result<(), DaemonError> {
        let Some(hex) = raw.strip_prefix('#') else {
            return Err(DaemonError::BadRequest(format!(
                "{label} invalid color '{raw}'"
            )));
        };
        if !matches!(hex.len(), 3 | 6 | 8) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DaemonError::BadRequest(format!(
                "{label} invalid color '{raw}'"
            )));
        }
        Ok(())
    }

    fn unquote_sidecar_val(raw: &str, label: &str) -> Result<String, DaemonError> {
        let trimmed = raw.trim();
        if trimmed.starts_with('&') || trimmed.starts_with('*') || trimmed.starts_with('!') {
            return Err(DaemonError::BadRequest(format!(
                "{label} forbids YAML anchors, aliases, and custom tags"
            )));
        }
        let decoded = if let Some(rest) = trimmed.strip_prefix('"') {
            let Some(inner) = rest.strip_suffix('"') else {
                return Err(DaemonError::BadRequest(format!(
                    "{label} has unterminated double-quoted YAML string"
                )));
            };
            inner
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
        } else if let Some(rest) = trimmed.strip_prefix('\'') {
            let Some(inner) = rest.strip_suffix('\'') else {
                return Err(DaemonError::BadRequest(format!(
                    "{label} has unterminated single-quoted YAML string"
                )));
            };
            inner.replace("''", "'")
        } else {
            trimmed.to_owned()
        };
        Self::reject_sidecar_xss(&decoded, label)?;
        Ok(decoded)
    }

    fn validate_and_count_sidecar_yaml(
        yaml: &str,
        max_bytes: usize,
        max_items: usize,
        label: &str,
    ) -> Result<u32, DaemonError> {
        let is_pdf = label.contains("pdf");
        if yaml.len() > max_bytes {
            return Err(DaemonError::BadRequest(format!(
                "{label} exceeds {max_bytes} byte cap"
            )));
        }
        Self::reject_sidecar_xss(yaml, label)?;

        let mut version: Option<u32> = None;
        let mut seen_ids = std::collections::BTreeSet::new();
        let mut in_items = false;
        let mut item_count = 0usize;
        let mut cur_id: Option<String> = None;
        let mut cur_kind: Option<String> = None;
        let mut cur_target = String::new();
        let mut cur_page: Option<u32> = None;
        let list_key = if is_pdf { "annotations" } else { "shapes" };

        let finalize_item = |cur_id: &mut Option<String>,
                             cur_kind: &mut Option<String>,
                             cur_target: &mut String,
                             cur_page: &mut Option<u32>,
                             seen_ids: &mut std::collections::BTreeSet<String>|
         -> Result<(), DaemonError> {
            let Some(id) = cur_id.take() else {
                return Ok(());
            };
            if id.is_empty() || id.len() > 128 || !seen_ids.insert(id.clone()) {
                return Err(DaemonError::BadRequest(format!(
                    "{label} has empty, oversized, or duplicate id '{id}'"
                )));
            }
            if let Some(k) = cur_kind.take() {
                if is_pdf {
                    if !matches!(k.as_str(), "highlight" | "sticky_note" | "ink_stroke") {
                        return Err(DaemonError::BadRequest(format!(
                            "{label} invalid annotation kind '{k}'"
                        )));
                    }
                    if cur_page.take().unwrap_or(0) == 0 {
                        return Err(DaemonError::BadRequest(format!(
                            "{label} pdf annotation page must be >= 1"
                        )));
                    }
                } else {
                    if !matches!(
                        k.as_str(),
                        "rect" | "text" | "connector" | "page_embed" | "block_embed"
                    ) {
                        return Err(DaemonError::BadRequest(format!(
                            "{label} invalid shape kind '{k}'"
                        )));
                    }
                    if matches!(k.as_str(), "page_embed" | "block_embed")
                        && !cur_target.is_empty()
                        && !srx_policy::is_safe_vault_rel_path(cur_target)
                    {
                        return Err(DaemonError::BadRequest(format!(
                            "{label} unsafe embed target '{cur_target}'"
                        )));
                    }
                }
            }
            cur_target.clear();
            *cur_page = None;
            Ok(())
        };

        for line in yaml.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with("<<:") || trimmed.starts_with('&') || trimmed.starts_with('*') {
                return Err(DaemonError::BadRequest(format!(
                    "{label} forbids YAML anchors, aliases, and merge keys"
                )));
            }
            if !line.starts_with(' ') {
                finalize_item(
                    &mut cur_id,
                    &mut cur_kind,
                    &mut cur_target,
                    &mut cur_page,
                    &mut seen_ids,
                )?;
                let Some((k, v)) = trimmed.split_once(':') else {
                    return Err(DaemonError::BadRequest(format!(
                        "{label} malformed YAML line '{trimmed}'"
                    )));
                };
                let (key, val) = (k.trim(), v.trim());
                match key {
                    "version" => {
                        let v_num = val.parse::<u32>().map_err(|_| {
                            DaemonError::BadRequest(format!("{label} invalid version '{val}'"))
                        })?;
                        version = Some(v_num);
                        in_items = false;
                    }
                    "title" if !is_pdf => {
                        let _ = Self::unquote_sidecar_val(val, label)?;
                        in_items = false;
                    }
                    "pdf_stem" if is_pdf => {
                        let stem = Self::unquote_sidecar_val(val, label)?;
                        Self::validate_vault_sidecar_slug(&stem, "pdf stem")?;
                        in_items = false;
                    }
                    k if k == list_key => {
                        if val == "[]" {
                            in_items = false;
                        } else if val.is_empty() {
                            in_items = true;
                        } else {
                            return Err(DaemonError::BadRequest(format!(
                                "{label} invalid {list_key} header '{val}'"
                            )));
                        }
                    }
                    other => {
                        return Err(DaemonError::BadRequest(format!(
                            "{label} unknown top-level key '{other}'"
                        )));
                    }
                }
            } else if in_items {
                let (kv_line, is_new_item) = if let Some(rest) = trimmed.strip_prefix("- ") {
                    finalize_item(
                        &mut cur_id,
                        &mut cur_kind,
                        &mut cur_target,
                        &mut cur_page,
                        &mut seen_ids,
                    )?;
                    item_count = item_count.saturating_add(1);
                    if item_count > max_items {
                        return Err(DaemonError::BadRequest(format!(
                            "{label} exceeds {max_items} item cap"
                        )));
                    }
                    (rest, true)
                } else {
                    (trimmed, false)
                };
                if !is_new_item && cur_id.is_none() && cur_kind.is_none() {
                    return Err(DaemonError::BadRequest(format!(
                        "{label} unexpected indented line '{trimmed}'"
                    )));
                }
                let Some((k, v)) = kv_line.split_once(':') else {
                    return Err(DaemonError::BadRequest(format!(
                        "{label} malformed item YAML line '{kv_line}'"
                    )));
                };
                let (key, val) = (k.trim(), v.trim());
                match key {
                    "id" => cur_id = Some(Self::unquote_sidecar_val(val, label)?),
                    "kind" => cur_kind = Some(Self::unquote_sidecar_val(val, label)?),
                    "x_bp" | "y_bp" | "w_bp" | "h_bp" => {
                        let bp = val.parse::<u16>().map_err(|_| {
                            DaemonError::BadRequest(format!("{label} invalid {key} '{val}'"))
                        })?;
                        if bp > 10_000 {
                            return Err(DaemonError::BadRequest(format!(
                                "{label} {key}={bp} exceeds 10000 bp"
                            )));
                        }
                    }
                    "page" if is_pdf => {
                        let p = val.parse::<u32>().map_err(|_| {
                            DaemonError::BadRequest(format!("{label} invalid page '{val}'"))
                        })?;
                        if p == 0 {
                            return Err(DaemonError::BadRequest(format!(
                                "{label} page must be >= 1"
                            )));
                        }
                        cur_page = Some(p);
                    }
                    "color" => {
                        let c = Self::unquote_sidecar_val(val, label)?;
                        Self::validate_sidecar_hex_color(&c, label)?;
                    }
                    "target" if !is_pdf => {
                        cur_target = Self::unquote_sidecar_val(val, label)?;
                    }
                    "label" | "from_id" | "to_id" if !is_pdf => {
                        let _ = Self::unquote_sidecar_val(val, label)?;
                    }
                    "note_redacted" | "quote_redacted" | "block_uuid" if is_pdf => {
                        let _ = Self::unquote_sidecar_val(val, label)?;
                    }
                    other => {
                        return Err(DaemonError::BadRequest(format!(
                            "{label} unknown item key '{other}'"
                        )));
                    }
                }
            } else {
                return Err(DaemonError::BadRequest(format!(
                    "{label} unexpected indented line outside {list_key}: '{trimmed}'"
                )));
            }
        }
        finalize_item(
            &mut cur_id,
            &mut cur_kind,
            &mut cur_target,
            &mut cur_page,
            &mut seen_ids,
        )?;
        if version != Some(1) {
            return Err(DaemonError::BadRequest(format!(
                "{label} requires version: 1"
            )));
        }
        Ok(u32::try_from(item_count).unwrap_or(u32::MAX))
    }

    fn open_confined_vault(vault_root: &str) -> Result<ConfinedDir, DaemonError> {
        if vault_root.trim().is_empty()
            || has_control_or_bidi(vault_root)
            || Path::new(vault_root)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(DaemonError::BadRequest(
                "invalid vault_root path".to_owned(),
            ));
        }
        let root_path = Path::new(vault_root);
        let root_meta = std::fs::symlink_metadata(root_path)
            .map_err(|e| DaemonError::BadRequest(format!("vault_root unavailable: {e}")))?;
        if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
            return Err(DaemonError::BadRequest(
                "vault_root must be a regular non-symlink directory".to_owned(),
            ));
        }
        ConfinedDir::open(root_path)
            .map_err(|e| DaemonError::BadRequest(format!("cannot confine vault_root: {e}")))
    }

    fn read_confined_sidecar(
        confined: &ConfinedDir,
        vault_root: &str,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, [u8; 32], bool), DaemonError> {
        // Verify every intermediate directory component is non-symlink before touching the leaf.
        let mut cur = PathBuf::from(vault_root);
        let parts: Vec<&str> = rel_path.split('/').collect();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
                Ok(_) => {
                    return Err(DaemonError::BadRequest(
                        "sidecar parent directory is a symlink or non-directory".to_owned(),
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok((Vec::new(), *blake3::hash(b"").as_bytes(), false));
                }
                Err(e) => return Err(DaemonError::Io(format!("stat sidecar dir failed: {e}"))),
            }
        }
        let target = Path::new(vault_root).join(rel_path);
        match std::fs::symlink_metadata(&target) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(DaemonError::BadRequest(
                        "sidecar target is not a regular file (symlink refused)".to_owned(),
                    ));
                }
                let raw = NativeFs
                    .read_capped_under(confined, rel_path, max_bytes.saturating_add(1))
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
                if (raw.len() as u64) > max_bytes {
                    return Err(DaemonError::BadRequest(format!(
                        "sidecar exceeds {max_bytes} byte cap"
                    )));
                }
                let hash = *blake3::hash(&raw).as_bytes();
                Ok((raw, hash, true))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok((Vec::new(), *blake3::hash(b"").as_bytes(), false))
            }
            Err(e) => Err(DaemonError::Io(format!("stat sidecar failed: {e}"))),
        }
    }

    /// Loads `whiteboards/<slug>.srx-board.yaml` with current BLAKE3 digest (`0x081C`).
    pub fn handle_whiteboard_load(
        &self,
        req: srx_proto::WhiteboardLoadReq,
    ) -> Result<srx_proto::WhiteboardLoadResp, DaemonError> {
        const MAX_BOARD_BYTES: u64 = 2 * 1024 * 1024;
        Self::validate_vault_sidecar_slug(&req.slug, "whiteboard slug")?;
        let rel_path = format!("whiteboards/{}.srx-board.yaml", req.slug);
        if !srx_policy::is_safe_vault_rel_path(&rel_path) {
            return Err(DaemonError::BadRequest("unsafe whiteboard path".to_owned()));
        }
        let confined = Self::open_confined_vault(&req.vault_root)?;
        let (raw, hash, exists) =
            Self::read_confined_sidecar(&confined, &req.vault_root, &rel_path, MAX_BOARD_BYTES)?;
        let yaml_body = String::from_utf8(raw)
            .map_err(|_| DaemonError::BadRequest("whiteboard YAML must be UTF-8".to_owned()))?;
        Ok(srx_proto::WhiteboardLoadResp {
            rel_path,
            blake3: hash,
            yaml_body,
            exists,
        })
    }

    /// Writes `whiteboards/<slug>.srx-board.yaml` under `expected_blake3` CAS + secret scan (`0x081D`).
    pub fn handle_whiteboard_patch(
        &self,
        req: srx_proto::WhiteboardPatchReq,
    ) -> Result<srx_proto::WhiteboardPatchResp, DaemonError> {
        const MAX_BOARD_BYTES: usize = 2 * 1024 * 1024;
        const MAX_BOARD_SHAPES: usize = 2_000;
        Self::validate_vault_sidecar_slug(&req.slug, "whiteboard slug")?;
        let rel_path = format!("whiteboards/{}.srx-board.yaml", req.slug);
        if !srx_policy::is_safe_vault_rel_path(&rel_path) {
            return Err(DaemonError::BadRequest("unsafe whiteboard path".to_owned()));
        }
        let shape_count = Self::validate_and_count_sidecar_yaml(
            &req.yaml_body,
            MAX_BOARD_BYTES,
            MAX_BOARD_SHAPES,
            "whiteboard",
        )?;
        let confined = Self::open_confined_vault(&req.vault_root)?;
        let (_, actual_hash, _) = Self::read_confined_sidecar(
            &confined,
            &req.vault_root,
            &rel_path,
            MAX_BOARD_BYTES as u64,
        )?;
        if actual_hash != req.expected_blake3 {
            return Ok(srx_proto::WhiteboardPatchResp {
                rel_path,
                new_blake3: actual_hash,
                conflict: true,
                secret_blocked: false,
                shape_count: 0,
            });
        }
        if matches!(
            LinearSecretMatcher::default().scan(req.yaml_body.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Ok(srx_proto::WhiteboardPatchResp {
                rel_path,
                new_blake3: actual_hash,
                conflict: false,
                secret_blocked: true,
                shape_count: 0,
            });
        }
        NativeFs
            .write_atomic_preserving_under(&confined, &rel_path, req.yaml_body.as_bytes())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let new_blake3 = *blake3::hash(req.yaml_body.as_bytes()).as_bytes();
        Ok(srx_proto::WhiteboardPatchResp {
            rel_path,
            new_blake3,
            conflict: false,
            secret_blocked: false,
            shape_count,
        })
    }

    /// Reads sidecar `assets/<stem>.pdf.annot.yaml` without modifying the source PDF (`0x081E`).
    pub fn handle_pdf_annotation_list(
        &self,
        req: srx_proto::PdfAnnotationListReq,
    ) -> Result<srx_proto::PdfAnnotationListResp, DaemonError> {
        const MAX_ANNOT_BYTES: u64 = 1024 * 1024;
        Self::validate_vault_sidecar_slug(&req.pdf_stem, "pdf stem")?;
        let rel_path = format!("assets/{}.pdf.annot.yaml", req.pdf_stem);
        if !srx_policy::is_safe_vault_rel_path(&rel_path) {
            return Err(DaemonError::BadRequest(
                "unsafe pdf annotation path".to_owned(),
            ));
        }
        let confined = Self::open_confined_vault(&req.vault_root)?;
        let (raw, hash, exists) =
            Self::read_confined_sidecar(&confined, &req.vault_root, &rel_path, MAX_ANNOT_BYTES)?;
        let yaml_body = String::from_utf8(raw)
            .map_err(|_| DaemonError::BadRequest("pdf annotation YAML must be UTF-8".to_owned()))?;
        Ok(srx_proto::PdfAnnotationListResp {
            rel_path,
            blake3: hash,
            yaml_body,
            exists,
        })
    }

    /// Writes sidecar `assets/<stem>.pdf.annot.yaml` via CAS + secret scan; PDF stays untouched (`0x081F`).
    pub fn handle_pdf_annotation_upsert(
        &self,
        req: srx_proto::PdfAnnotationUpsertReq,
    ) -> Result<srx_proto::PdfAnnotationUpsertResp, DaemonError> {
        const MAX_ANNOT_BYTES: usize = 1024 * 1024;
        const MAX_ANNOT_ITEMS: usize = 1_000;
        Self::validate_vault_sidecar_slug(&req.pdf_stem, "pdf stem")?;
        let rel_path = format!("assets/{}.pdf.annot.yaml", req.pdf_stem);
        if !srx_policy::is_safe_vault_rel_path(&rel_path) {
            return Err(DaemonError::BadRequest(
                "unsafe pdf annotation path".to_owned(),
            ));
        }
        let annotation_count = Self::validate_and_count_sidecar_yaml(
            &req.yaml_body,
            MAX_ANNOT_BYTES,
            MAX_ANNOT_ITEMS,
            "pdf annotation sidecar",
        )?;
        let confined = Self::open_confined_vault(&req.vault_root)?;
        let (_, actual_hash, _) = Self::read_confined_sidecar(
            &confined,
            &req.vault_root,
            &rel_path,
            MAX_ANNOT_BYTES as u64,
        )?;
        if actual_hash != req.expected_blake3 {
            return Ok(srx_proto::PdfAnnotationUpsertResp {
                rel_path,
                new_blake3: actual_hash,
                conflict: true,
                secret_blocked: false,
                annotation_count: 0,
            });
        }
        if matches!(
            LinearSecretMatcher::default().scan(req.yaml_body.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Ok(srx_proto::PdfAnnotationUpsertResp {
                rel_path,
                new_blake3: actual_hash,
                conflict: false,
                secret_blocked: true,
                annotation_count: 0,
            });
        }
        NativeFs
            .write_atomic_preserving_under(&confined, &rel_path, req.yaml_body.as_bytes())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let new_blake3 = *blake3::hash(req.yaml_body.as_bytes()).as_bytes();
        Ok(srx_proto::PdfAnnotationUpsertResp {
            rel_path,
            new_blake3,
            conflict: false,
            secret_blocked: false,
            annotation_count,
        })
    }

    /// Queries out-of-process `srx-index status` without linking `srx-index` into `srxd`.
    pub fn handle_index_status(&self) -> Result<IndexStatusResp, DaemonError> {
        let db_path = self.config.state_dir.join("srx-index.db");
        let db_present = check_regular_non_symlink(&db_path, "srx-index.db")?;
        let Some(index_bin) = sup::locate_sibling_or_path("srx-index") else {
            return Ok(IndexStatusResp {
                worker_found: false,
                db_present,
                chunks: 0,
                vecs: 0,
                status_line: "srx-index binary unavailable".to_owned(),
            });
        };
        if !db_present {
            return Ok(IndexStatusResp {
                worker_found: true,
                db_present: false,
                chunks: 0,
                vecs: 0,
                status_line: "srx-index db not initialized".to_owned(),
            });
        }
        let args = vec![
            "status".to_owned(),
            "--db".to_owned(),
            db_path.to_string_lossy().into_owned(),
        ];
        let stdout = run_worker_json(&index_bin, &args, None, std::time::Duration::from_secs(10))?;
        let line = String::from_utf8_lossy(&stdout).trim().to_owned();
        let chunks = parse_kv_u64(&line, "chunks=").unwrap_or(0);
        let vecs = parse_kv_u64(&line, "vecs=").unwrap_or(0);
        Ok(IndexStatusResp {
            worker_found: true,
            db_present: true,
            chunks,
            vecs,
            status_line: sanitize_worker_line(&line, MAX_WORKER_STATUS_BYTES),
        })
    }

    /// Queries out-of-process `srx-verify` version and state-dir DB presence.
    pub fn handle_verify_status(&self) -> Result<VerifyStatusResp, DaemonError> {
        let cache_db_present = check_regular_non_symlink(
            &self.config.state_dir.join("verify-cache.db"),
            "verify-cache.db",
        )?;
        let advisory_db_present = check_regular_non_symlink(
            &self.config.state_dir.join("srx-advisory.db"),
            "srx-advisory.db",
        )?;
        let (worker_found, worker_version) = match sup::locate_sibling_or_path("srx-verify") {
            Some(bin) => {
                let ver = run_worker_json(
                    &bin,
                    &["--version".to_owned()],
                    None,
                    std::time::Duration::from_secs(5),
                )
                .ok()
                .map(|out| {
                    sanitize_worker_line(&String::from_utf8_lossy(&out), MAX_WORKER_VERSION_BYTES)
                });
                (true, ver)
            }
            None => (false, None),
        };
        Ok(VerifyStatusResp {
            worker_found,
            worker_version,
            cache_db_present,
            advisory_db_present,
        })
    }

    /// Looks up or runs a worker liveness probe with FIFO eviction (`MAX_LIVENESS_CACHE_ENTRIES`).
    pub fn lookup_or_record_liveness<F>(
        &self,
        worker_kind: &str,
        binary_sha256: [u8; 32],
        rule_pack_sha256: [u8; 32],
        probe: F,
    ) -> Result<(bool, String, String, bool), DaemonError>
    where
        F: FnOnce() -> (bool, String),
    {
        let key = (worker_kind.to_owned(), binary_sha256, rule_pack_sha256);
        {
            let guard = self
                .liveness_cache
                .lock()
                .map_err(|_| DaemonError::Store("liveness cache lock poisoned".to_owned()))?;
            if let Some(entry) = guard.entries.get(&key)
                && entry.ok
            {
                return Ok((
                    entry.ok,
                    entry.summary.clone(),
                    entry.digest_hex.clone(),
                    true,
                ));
            }
        }
        let (ok, summary) = probe();
        let digest_hex =
            compute_liveness_digest_hex(worker_kind, &binary_sha256, &rule_pack_sha256);
        if ok {
            let mut guard = self
                .liveness_cache
                .lock()
                .map_err(|_| DaemonError::Store("liveness cache lock poisoned".to_owned()))?;
            if !guard.entries.contains_key(&key) {
                while guard.order.len() >= MAX_LIVENESS_CACHE_ENTRIES {
                    if let Some(oldest) = guard.order.pop_front() {
                        guard.entries.remove(&oldest);
                    }
                }
                guard.order.push_back(key.clone());
                guard.entries.insert(
                    key,
                    LivenessCacheEntry {
                        ok,
                        summary: summary.clone(),
                        digest_hex: digest_hex.clone(),
                    },
                );
            }
        }
        Ok((ok, summary, digest_hex, false))
    }

    /// Runs out-of-process `srx-verify --self-test` (`SRX-ASSURE-06`) with resident liveness cache.
    pub fn handle_verify_self_test(&self) -> Result<VerifySelfTestResp, DaemonError> {
        let started = Instant::now();
        let Some(verify_bin) = sup::locate_sibling_or_path("srx-verify") else {
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.append_worker_audit(
                "srx-verify",
                serde_json::json!({ "event": "verify_self_test", "ok": false, "worker_found": false, "elapsed_ms": elapsed_ms }),
            )?;
            return Ok(VerifySelfTestResp {
                ok: false,
                worker_found: false,
                summary: "srx-verify binary unavailable".to_owned(),
                elapsed_ms,
            });
        };
        let binary_sha256 = sha256_file_bytes(&verify_bin);
        let rule_pack_sha256 = sha256_slice(self.policy_bundle_sha256.as_bytes());
        let (ok, summary, digest_hex, cache_hit) =
            self.lookup_or_record_liveness("srx-verify", binary_sha256, rule_pack_sha256, || {
                match run_worker_json(
                    &verify_bin,
                    &["--self-test".to_owned()],
                    None,
                    std::time::Duration::from_secs(15),
                ) {
                    Ok(stdout) => {
                        let line = String::from_utf8_lossy(&stdout).trim().to_owned();
                        (
                            line.contains("srx-verify self-test OK"),
                            sanitize_worker_line(&line, MAX_WORKER_STATUS_BYTES),
                        )
                    }
                    Err(err) => (
                        false,
                        sanitize_worker_line(&err.to_string(), MAX_WORKER_STATUS_BYTES),
                    ),
                }
            })?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if !cache_hit {
            self.append_worker_audit(
                "srx-verify",
                serde_json::json!({
                    "event": "verify_self_test",
                    "control_id": "SRX-ASSURE-06",
                    "ok": ok,
                    "worker_found": true,
                    "cache_hit": false,
                    "liveness_digest_hex": digest_hex,
                    "elapsed_ms": elapsed_ms
                }),
            )?;
        }
        Ok(VerifySelfTestResp {
            ok,
            worker_found: true,
            summary,
            elapsed_ms,
        })
    }

    /// Queries `srx-relay` binary presence and egress eligibility without opening sockets.
    pub fn handle_relay_status(&self) -> Result<RelayStatusResp, DaemonError> {
        let egress_tier = self.axes.egress;
        let relay_allowed = egress_tier != EgressTier::AirgapLocal;
        let paired_devices = u32::try_from(self.orch.pair_count()?).unwrap_or(u32::MAX);
        let (worker_found, worker_version) = match sup::locate_sibling_or_path("srx-relay") {
            Some(bin) => {
                let ver = run_worker_json(
                    &bin,
                    &["--version".to_owned()],
                    None,
                    std::time::Duration::from_secs(5),
                )
                .ok()
                .map(|out| {
                    sanitize_worker_line(&String::from_utf8_lossy(&out), MAX_WORKER_VERSION_BYTES)
                });
                (true, ver)
            }
            None => (false, None),
        };
        Ok(RelayStatusResp {
            worker_found,
            worker_version,
            egress_tier,
            relay_allowed,
            paired_devices,
        })
    }

    /// Probes out-of-process `srx-relay bridge --dry-run`; fails closed under `AirgapLocal`.
    pub fn handle_relay_probe(&self) -> Result<RelayProbeResp, DaemonError> {
        let egress_tier = self.axes.egress;
        let tier_arg = match egress_tier {
            EgressTier::AirgapLocal => {
                self.append_worker_audit(
                    "srx-relay",
                    serde_json::json!({ "event": "relay_probe", "ok": false, "blocked": "airgap" }),
                )?;
                return Err(DaemonError::BadRequest(
                    "relay probe blocked under AirgapLocal".to_owned(),
                ));
            }
            EgressTier::LanVpnMesh => "lan",
            EgressTier::InternetRelay => "relay",
        };
        let Some(relay_bin) = sup::locate_sibling_or_path("srx-relay") else {
            self.append_worker_audit(
                "srx-relay",
                serde_json::json!({ "event": "relay_probe", "ok": false, "worker_found": false }),
            )?;
            return Ok(RelayProbeResp {
                ok: false,
                worker_found: false,
                egress_tier,
                summary: "srx-relay binary unavailable".to_owned(),
            });
        };
        let args = vec![
            "bridge".to_owned(),
            "--egress".to_owned(),
            tier_arg.to_owned(),
            "--dry-run".to_owned(),
        ];
        let (ok, summary) =
            match run_worker_json(&relay_bin, &args, None, std::time::Duration::from_secs(10)) {
                Ok(stdout) => {
                    let line = String::from_utf8_lossy(&stdout).trim().to_owned();
                    (
                        line.contains("srx-relay bridge ready"),
                        sanitize_worker_line(&line, MAX_WORKER_STATUS_BYTES),
                    )
                }
                Err(err) => (
                    false,
                    sanitize_worker_line(&err.to_string(), MAX_WORKER_STATUS_BYTES),
                ),
            };
        self.append_worker_audit(
            "srx-relay",
            serde_json::json!({ "event": "relay_probe", "ok": ok, "worker_found": true, "egress": tier_arg }),
        )?;
        Ok(RelayProbeResp {
            ok,
            worker_found: true,
            egress_tier,
            summary,
        })
    }

    /// Probes workspace IDE/VS Code configuration presence under strict root confinement (`CMD_IDE_STATE`).
    pub fn handle_ide_state(&self) -> Result<IdeStateResp, DaemonError> {
        let confined = ConfinedDir::open(&self.config.workspace_root).ok();
        let has_file = |rel: &str| -> bool {
            let Some(root) = confined.as_ref() else {
                return false;
            };
            NativeFs
                .open_read_nofollow_under(root, rel)
                .ok()
                .and_then(|f| f.metadata().ok())
                .is_some_and(|m| m.is_file())
        };
        Ok(IdeStateResp {
            trust_default: "Restricted".to_owned(),
            settings_schema_count: 5,
            keybinding_count: 6,
            keybinding_conflict_count: 0,
            active_locale: "en".to_owned(),
            locales: vec![
                "en".to_owned(),
                "de-DE".to_owned(),
                "fr-FR".to_owned(),
                "ja-JP".to_owned(),
            ],
            srx_tasks_toml: has_file(".srx/tasks.toml"),
            vscode_settings: has_file(".vscode/settings.json"),
            vscode_keybindings: has_file(".vscode/keybindings.json"),
            vscode_tasks: has_file(".vscode/tasks.json"),
        })
    }

    /// Performs a passive, fail-closed dry-run preview of `.vscode/*` JSONC files (`CMD_IDE_IMPORT_VSCODE`).
    pub fn handle_ide_import_vscode(&self) -> Result<IdeImportVsCodeResp, DaemonError> {
        const MAX_IDE_IMPORT_FILE_BYTES: u64 = 256 * 1024;
        const MAX_IDE_IMPORT_OBJECT_ENTRIES: usize = 4_096;
        const MAX_IDE_IMPORT_KEYS_OUT: usize = 512;
        const MAX_IDE_IMPORT_KEYBINDINGS: usize = 2_048;
        const MAX_IDE_KEY_BYTES: usize = 128;
        const MAX_IDE_CMD_BYTES: usize = 256;
        const SAFE_SETTING_KEYS: &[&str] = &[
            "editor.minimap.enabled",
            "breadcrumbs.enabled",
            "editor.stickyScroll.enabled",
            "editor.wordWrap",
            "editor.tabSize",
            "editor.fontSize",
            "editor.insertSpaces",
            "files.autoSave",
            "workbench.zenMode",
            "workbench.centeredLayout",
            "workbench.colorTheme",
        ];

        let mut settings_imported = Vec::new();
        let mut settings_skipped = Vec::new();
        let mut blocked_security_keys = Vec::new();
        let mut keybindings_imported: u32 = 0;

        if let Ok(confined) = ConfinedDir::open(&self.config.workspace_root) {
            if let Ok(bytes) = NativeFs.read_capped_under(
                &confined,
                ".vscode/settings.json",
                MAX_IDE_IMPORT_FILE_BYTES,
            ) {
                let raw = String::from_utf8(bytes)
                    .map_err(|e| DaemonError::BadRequest(format!("settings.json UTF-8: {e}")))?;
                let clean = strip_jsonc_comments_and_trailing_commas(&raw);
                let val: serde_json::Value = serde_json::from_str(&clean)
                    .map_err(|e| DaemonError::BadRequest(format!("settings.json JSONC: {e}")))?;
                let Some(obj) = val.as_object() else {
                    return Err(DaemonError::BadRequest(
                        "settings.json must be a JSON object".to_owned(),
                    ));
                };
                if obj.len() > MAX_IDE_IMPORT_OBJECT_ENTRIES {
                    return Err(DaemonError::BadRequest(format!(
                        "settings.json exceeds {MAX_IDE_IMPORT_OBJECT_ENTRIES} keys"
                    )));
                }
                for key in obj.keys() {
                    if is_blocked_vscode_ide_key(key) {
                        if blocked_security_keys.len() < MAX_IDE_IMPORT_KEYS_OUT {
                            let safe = sanitize_ide_import_key(key, MAX_IDE_KEY_BYTES);
                            if !safe.is_empty() {
                                blocked_security_keys.push(safe);
                            }
                        }
                    } else if SAFE_SETTING_KEYS.contains(&key.as_str()) {
                        if settings_imported.len() < MAX_IDE_IMPORT_KEYS_OUT {
                            settings_imported.push(key.clone());
                        }
                    } else if settings_skipped.len() < MAX_IDE_IMPORT_KEYS_OUT {
                        let safe = sanitize_ide_import_key(key, MAX_IDE_KEY_BYTES);
                        if !safe.is_empty() {
                            settings_skipped.push(safe);
                        }
                    }
                }
            }
            if let Ok(bytes) = NativeFs.read_capped_under(
                &confined,
                ".vscode/keybindings.json",
                MAX_IDE_IMPORT_FILE_BYTES,
            ) {
                let raw = String::from_utf8(bytes)
                    .map_err(|e| DaemonError::BadRequest(format!("keybindings.json UTF-8: {e}")))?;
                let clean = strip_jsonc_comments_and_trailing_commas(&raw);
                let val: serde_json::Value = serde_json::from_str(&clean)
                    .map_err(|e| DaemonError::BadRequest(format!("keybindings.json JSONC: {e}")))?;
                let Some(arr) = val.as_array() else {
                    return Err(DaemonError::BadRequest(
                        "keybindings.json must be a JSON array".to_owned(),
                    ));
                };
                for entry in arr.iter().take(MAX_IDE_IMPORT_KEYBINDINGS) {
                    let valid_key = entry
                        .get("key")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .is_some_and(|s| {
                            !s.is_empty() && s.len() <= MAX_IDE_KEY_BYTES && !has_control_or_bidi(s)
                        });
                    let valid_cmd = entry
                        .get("command")
                        .and_then(serde_json::Value::as_str)
                        .map(|raw_cmd| {
                            let trimmed = raw_cmd.trim();
                            trimmed.strip_prefix('-').unwrap_or(trimmed).trim()
                        })
                        .is_some_and(|cmd| {
                            !cmd.is_empty()
                                && cmd.len() <= MAX_IDE_CMD_BYTES
                                && !has_control_or_bidi(cmd)
                                && !cmd
                                    .eq_ignore_ascii_case("workbench.action.terminal.sendSequence")
                        });
                    if valid_key && valid_cmd {
                        keybindings_imported = keybindings_imported.saturating_add(1);
                    }
                }
            }
        }

        Ok(IdeImportVsCodeResp {
            applied: false,
            auto_run_denied: true,
            settings_imported,
            settings_skipped,
            blocked_security_keys,
            keybindings_imported,
        })
    }

    /// Dispatches an interactive plugin UI slot action (`PLUGIN_UI_SLOT_ACTION`, `0x0F0D`).
    pub fn handle_plugin_ui_slot_action(
        &self,
        req: &srx_proto::PluginUiSlotActionReq,
    ) -> Result<srx_proto::PluginUiSlotActionResp, DaemonError> {
        Self::validate_rpc_plugin_id(&req.plugin_id)?;
        Self::validate_rpc_plugin_text("slot_id", &req.slot_id, 128)?;
        Self::validate_rpc_plugin_text("action_id", &req.action_id, 128)?;
        let active = {
            let kernel = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
            let rec = kernel
                .get_plugin_installed(&req.plugin_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            rec.is_some_and(|r| r.state == srx_proto::PluginLifecycleState::Active)
        };
        if !active {
            return Err(DaemonError::BadRequest(format!(
                "plugin `{}` is not active; slot action denied",
                req.plugin_id
            )));
        }
        let payload = serde_json::json!({
            "plugin_id": req.plugin_id,
            "slot_id": req.slot_id,
            "action_id": req.action_id,
        })
        .to_string();
        self.record_t3_audit("operator", "plugin_ui_slot_action", &payload);
        Ok(srx_proto::PluginUiSlotActionResp {
            plugin_id: req.plugin_id.clone(),
            slot_id: req.slot_id.clone(),
            action_id: req.action_id.clone(),
            accepted: true,
            message: format!("Dispatched {}::{}", req.plugin_id, req.action_id),
        })
    }

    fn append_worker_audit(
        &self,
        actor: &str,
        payload: serde_json::Value,
    ) -> Result<(), DaemonError> {
        let now_ns = SystemClock.now_ns();
        let payload_jcs = to_jcs(&payload).map_err(|e| DaemonError::Io(e.to_string()))?;
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::WorkerHealth,
            actor: actor.to_owned(),
            payload_jcs,
            created_ns: now_ns,
        };
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
        audit
            .append_idempotent(&entry)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        Ok(())
    }

    /// Persists monotonic elapsed wall time for all tracked `org_policy_state` scopes.
    pub fn flush_org_elapsed_wall(&self) -> Result<(), DaemonError> {
        let delta_ns = {
            let mut clock = self
                .org_wall_clock
                .lock()
                .map_err(|_| DaemonError::Io("org_wall_clock lock poisoned".to_owned()))?;
            let now = Instant::now();
            let elapsed = now.saturating_duration_since(*clock).as_nanos();
            *clock = now;
            elapsed.min(u64::MAX as u128) as u64
        };
        if delta_ns == 0 {
            return Ok(());
        }
        let scopes: Vec<String> = self
            .org_states
            .lock()
            .map_err(|_| DaemonError::Io("org_states lock poisoned".to_owned()))?
            .keys()
            .cloned()
            .collect();
        if scopes.is_empty() {
            return Ok(());
        }
        let now_ns = OsClock::now_ns(&SystemClock);
        let mut updated = Vec::with_capacity(scopes.len());
        {
            let store = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
            for scope in scopes {
                if let Some(row) = store
                    .record_org_elapsed_wall(&scope, delta_ns, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?
                {
                    updated.push(row);
                }
            }
        }
        if let Ok(mut states) = self.org_states.lock() {
            for row in updated {
                states.insert(row.org_scope.clone(), row);
            }
        }
        Ok(())
    }

    pub(crate) fn evaluate_org_runtime_gate_action(
        &self,
        action: &str,
        now_ns: i64,
    ) -> Option<PolicyDecision> {
        let rows: Vec<OrgPolicyStateRow> = self
            .org_states
            .lock()
            .ok()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        if rows.is_empty() {
            return None;
        }
        let delta_ns = self
            .org_wall_clock
            .lock()
            .ok()
            .map(|c| {
                Instant::now()
                    .saturating_duration_since(*c)
                    .as_nanos()
                    .min(u64::MAX as u128) as u64
            })
            .unwrap_or(0);
        let mut tightened_scope: Option<String> = None;
        for row in rows {
            let last_seen = self
                .org_last_wall_ns
                .lock()
                .ok()
                .map(|mut g| {
                    let prev = g.get(&row.org_scope).copied().unwrap_or(now_ns);
                    if now_ns >= prev {
                        g.insert(row.org_scope.clone(), now_ns);
                    }
                    prev
                })
                .unwrap_or(now_ns);
            let mode = evaluate_org_lease(
                &OrgLeaseState {
                    not_after_ns: row.not_after_ns,
                    max_wall_ns: row.max_wall_ns,
                    elapsed_wall_ns: row.elapsed_wall_ns.saturating_add(delta_ns),
                    freeze_active: row.freeze_active,
                },
                now_ns,
                last_seen,
                60_000_000_000,
            );
            match mode {
                OrgLeaseGraceMode::Frozen => {
                    let rule_id = format!("org_emergency_freeze:{}", row.org_scope);
                    return Some(PolicyDecision {
                        verdict: PolicyVerdict::Forbid {
                            rule_id: rule_id.clone(),
                        },
                        cedar_allow: false,
                        cedar_forbid: true,
                        advice_tags: std::collections::BTreeSet::new(),
                        determining_policy_ids: vec![rule_id],
                        deny_reason: Some(format!(
                            "organization scope '{}' is under emergency freeze",
                            row.org_scope
                        )),
                    });
                }
                OrgLeaseGraceMode::GraceTightened => {
                    if tightened_scope.is_none() {
                        tightened_scope = Some(row.org_scope);
                    }
                }
                OrgLeaseGraceMode::Active => {}
            }
        }
        if let Some(scope) = tightened_scope
            && is_org_grace_tightened_action(action)
        {
            let rule_id = format!("org_lease_grace_tightened:{scope}");
            return Some(PolicyDecision {
                verdict: PolicyVerdict::Forbid {
                    rule_id: rule_id.clone(),
                },
                cedar_allow: false,
                cedar_forbid: true,
                advice_tags: std::collections::BTreeSet::new(),
                determining_policy_ids: vec![rule_id],
                deny_reason: Some(format!(
                    "organization scope '{scope}' lease expired; action '{action}' is restricted"
                )),
            });
        }
        None
    }

    /// Evaluates one `PolicyRequest` and appends an immutable row to `srx-audit.db`.
    pub fn evaluate_and_audit(&self, req: &PolicyRequest) -> Result<PolicyDecision, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let decision =
            if let Some(org_deny) = self.evaluate_org_runtime_gate_action(&req.action, now_ns) {
                org_deny
            } else {
                let pol = self
                    .policy
                    .read()
                    .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                match pol.evaluate(req, now_ns) {
                    Ok(d) => d,
                    Err(err) => PolicyDecision {
                        verdict: PolicyVerdict::Forbid {
                            rule_id: format!("policy_error:{err}"),
                        },
                        cedar_allow: false,
                        cedar_forbid: true,
                        advice_tags: std::collections::BTreeSet::new(),
                        determining_policy_ids: Vec::new(),
                        deny_reason: Some(err.to_string()),
                    },
                }
            };
        let payload = serde_json::json!({
            "action": req.action,
            "principal_type": req.principal_type,
            "resource_type": req.resource_type,
            "verdict": format!("{:?}", decision.verdict),
        });
        let payload_jcs = to_jcs(&payload).map_err(|e| DaemonError::Io(e.to_string()))?;
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::PolicyDecision,
            actor: format!("{}:{}", req.principal_type, req.principal_id),
            payload_jcs,
            created_ns: now_ns,
        };
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
        audit
            .append_idempotent(&entry)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        Ok(decision)
    }

    fn record_t3_audit(&self, actor: &str, event: &str, payload_jcs: &str) {
        let now_ns = SystemClock.now_ns();
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::TaskLifecycle,
            actor: actor.to_owned(),
            payload_jcs: payload_jcs.to_owned(),
            created_ns: now_ns,
        };
        if let Ok(audit) = self.audit_db.lock() {
            let _ = audit
                .append_event_with_ext(&entry, &serde_json::json!({ "event": event }).to_string());
        }
    }

    /// Validates an editor open request and optionally allocates a bounded wait handle.
    pub fn handle_editor_open(
        &self,
        plane: SocketPlane,
        req: &EditorOpenRequest,
    ) -> Result<EditorOpenResponse, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(CMD_EDITOR_OPEN));
        }
        if !matches!(
            req.actor_principal,
            EDITOR_ACTOR_HUMAN_EXPLICIT_CLI
                | EDITOR_ACTOR_HUMAN_INTERACTIVE_UI
                | EDITOR_ACTOR_AGENT_OR_SCAN
        ) {
            return Err(DaemonError::BadRequest(format!(
                "invalid editor open actor_principal {}",
                req.actor_principal
            )));
        }
        if req.paths.len() > MAX_EDITOR_OPEN_PATHS {
            return Err(DaemonError::BadRequest(format!(
                "path count exceeds cap ({MAX_EDITOR_OPEN_PATHS})"
            )));
        }
        for path in &req.paths {
            if path.is_empty()
                || path.len() > MAX_EDITOR_OPEN_PATH_BYTES
                || has_editor_forbidden_chars(path)
            {
                return Err(DaemonError::BadRequest(
                    "invalid editor open path".to_owned(),
                ));
            }
        }
        let wait_handle_id = if req.wait {
            let mut broker = self
                .wait_broker
                .lock()
                .map_err(|_| DaemonError::Io("wait broker lock poisoned".to_owned()))?;
            Some(broker.allocate_with_paths(None, req.paths.clone(), Instant::now())?)
        } else {
            None
        };
        let mut host_rev = 0;
        if let Ok(body) = serde_json::to_vec(req)
            && let Ok(bytes) = self.editor_worker_call(CMD_EDITOR_OPEN, &body)
            && let Ok(host) = serde_json::from_slice::<srx_proto::EditorHostOpResp>(&bytes)
        {
            host_rev = host.host_rev;
        }
        Ok(EditorOpenResponse {
            wait_handle_id,
            error_code: 0,
            host_rev,
        })
    }

    pub(crate) fn subscribe_editor_wait(
        &self,
        id: WaitHandleId,
    ) -> Result<EditorWaitSubscription, DaemonError> {
        let mut broker = self
            .wait_broker
            .lock()
            .map_err(|_| DaemonError::Io("wait broker lock poisoned".to_owned()))?;
        broker.subscribe(id, Instant::now())
    }

    pub(crate) fn is_editor_wait_attached(&self, id: WaitHandleId) -> bool {
        self.wait_broker
            .lock()
            .map(|broker| broker.is_attached(id))
            .unwrap_or(false)
    }

    pub(crate) fn expire_editor_wait_if_unattached(&self, id: WaitHandleId) -> Option<i32> {
        self.wait_broker
            .lock()
            .ok()
            .and_then(|mut broker| broker.expire_if_unattached(id, Instant::now()))
    }

    /// Updates or releases a brokered wait handle.
    pub fn handle_editor_wait_event(
        &self,
        plane: SocketPlane,
        req: &EditorWaitEventRequest,
    ) -> Result<EditorWaitEventResponse, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(CMD_EDITOR_WAIT_EVENT));
        }
        let mut broker = self
            .wait_broker
            .lock()
            .map_err(|_| DaemonError::Io("wait broker lock poisoned".to_owned()))?;
        broker.update(
            req.wait_handle_id,
            &req.state,
            req.exit_code,
            Instant::now(),
        )
    }

    /// Appends a verified `ProtectedHumanSave` record to `srx-audit.db`.
    pub fn handle_editor_audit_save(
        &self,
        plane: SocketPlane,
        req: &ProtectedSaveAuditRequest,
    ) -> Result<ProtectedSaveAuditResponse, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(CMD_EDITOR_AUDIT_SAVE));
        }
        if req.actor_principal != EDITOR_ACTOR_HUMAN_INTERACTIVE_UI {
            return Err(DaemonError::BadRequest(
                "protected human save requires actor_principal HumanInteractiveUi (2)".to_owned(),
            ));
        }
        if req.path.is_empty()
            || req.path.len() > MAX_EDITOR_OPEN_PATH_BYTES
            || has_editor_forbidden_chars(&req.path)
        {
            return Err(DaemonError::BadRequest(
                "invalid protected save path".to_owned(),
            ));
        }
        if req.blake3_hex.len() != 64 || !req.blake3_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DaemonError::BadRequest(
                "blake3_hex must contain 64 ASCII hex digits".to_owned(),
            ));
        }
        let matcher = LinearSecretMatcher::default();
        let (scrubbed_path, _) = matcher.redact(&req.path);
        let payload_jcs = to_jcs(&serde_json::json!({
            "actor_principal": "HumanInteractiveUi",
            "blake3_hex": req.blake3_hex.to_ascii_lowercase(),
            "path": scrubbed_path,
            "saved_unix_ms": req.saved_unix_ms,
        }))
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let event_id = uuid::Uuid::now_v7();
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id,
            category: AuditCategory::ProtectedHumanSave,
            actor: "human-interactive-ui".to_owned(),
            payload_jcs,
            created_ns: SystemClock.now_ns(),
        };
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
        audit
            .append_idempotent(&entry)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        Ok(ProtectedSaveAuditResponse {
            recorded: true,
            event_id: event_id.to_string(),
        })
    }

    /// Evaluates Cedar policy for an inline edit (`Cmd+I` / `/edit`), scrubs secrets, and logs an audit row.
    pub fn handle_inline_edit_start(
        &self,
        plane: SocketPlane,
        req: &InlineEditStartReq,
    ) -> Result<InlineEditStartResp, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(CMD_INLINE_EDIT_START));
        }
        if req.file_path.is_empty()
            || req.file_path.len() > MAX_EDITOR_OPEN_PATH_BYTES
            || req.file_path.trim() != req.file_path
            || req.file_path.starts_with('/')
            || req.file_path.contains('\\')
            || has_editor_forbidden_chars(&req.file_path)
            || !Path::new(&req.file_path)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return Err(DaemonError::BadRequest(
                "invalid inline edit file path".to_owned(),
            ));
        }
        if req.line_start == 0 || req.line_end < req.line_start {
            return Err(DaemonError::BadRequest(
                "invalid inline edit line range".to_owned(),
            ));
        }
        if req.prompt.trim().is_empty() || req.prompt.len() > MAX_INLINE_EDIT_PROMPT_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "inline edit prompt must be 1..={MAX_INLINE_EDIT_PROMPT_BYTES} bytes"
            )));
        }
        if req.context_window.len() > MAX_INLINE_EDIT_CONTEXT_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "inline edit context exceeds {MAX_INLINE_EDIT_CONTEXT_BYTES} byte limit"
            )));
        }
        if req.context_blake3_hex.len() != 64
            || !req
                .context_blake3_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(DaemonError::BadRequest(
                "context_blake3_hex must contain 64 ASCII hex digits".to_owned(),
            ));
        }
        let actual_hex = blake3::hash(req.context_window.as_bytes())
            .to_hex()
            .to_string();
        if !actual_hex.eq_ignore_ascii_case(&req.context_blake3_hex) {
            return Err(DaemonError::BadRequest(
                "context_blake3_hex mismatch".to_owned(),
            ));
        }

        let matcher = LinearSecretMatcher::default();
        let (scrubbed_path, path_redacted) = matcher.redact(&req.file_path);
        let (_, prompt_redacted) = matcher.redact(&req.prompt);
        let (_, ctx_redacted) = matcher.redact(&req.context_window);
        let redacted_count = path_redacted
            .saturating_add(prompt_redacted)
            .saturating_add(ctx_redacted);

        let now_ns = SystemClock.now_ns();
        let (principal_type, principal_id, human_approved) = match req.provenance {
            InlineEditProvenanceKind::HumanApproved => ("User", "human-interactive-ui", true),
            InlineEditProvenanceKind::DeterministicLsp => ("User", "deterministic-lsp", true),
            InlineEditProvenanceKind::AgentProposed => ("Agent", "inline-edit-agent", false),
        };
        let policy_req = PolicyRequest {
            principal_type: principal_type.to_owned(),
            principal_id: principal_id.to_owned(),
            action: "InlineEdit".to_owned(),
            resource_type: "File".to_owned(),
            resource_id: req.file_path.clone(),
            context: srx_policy::PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: self.axes.autonomy,
                sandbox_tier: self.axes.sandbox,
                egress_tier: self.axes.egress,
                agent_mode: srx_proto::AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: srx_proto::TrustRank::OperatorSigned,
                action_risk: srx_proto::ActionRisk::LocalStateWrite,
                human_approved,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: redacted_count == 0,
                surface_kind: srx_proto::SurfaceKind::DesktopGui,
                peer_role: String::new(),
                peer_verified: false,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let decision =
            if let Some(org_deny) = self.evaluate_org_runtime_gate_action("InlineEdit", now_ns) {
                org_deny
            } else {
                let pol = self
                    .policy
                    .read()
                    .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                match pol.evaluate(&policy_req, now_ns) {
                    Ok(d) => d,
                    Err(err) => PolicyDecision {
                        verdict: PolicyVerdict::Forbid {
                            rule_id: format!("policy_error:{err}"),
                        },
                        cedar_allow: false,
                        cedar_forbid: true,
                        advice_tags: std::collections::BTreeSet::new(),
                        determining_policy_ids: Vec::new(),
                        deny_reason: Some(err.to_string()),
                    },
                }
            };

        let accepted = matches!(decision.verdict, PolicyVerdict::Permit);
        let deny_reason = if accepted {
            None
        } else {
            Some(
                decision
                    .deny_reason
                    .unwrap_or_else(|| format!("policy verdict: {:?}", decision.verdict)),
            )
        };

        let change_id_val = ChangeId(*uuid::Uuid::now_v7().as_bytes());
        let change_id = uuid::Uuid::from_bytes(change_id_val.0).to_string();
        let audit_event_id = uuid::Uuid::now_v7();
        let payload_jcs = to_jcs(&serde_json::json!({
            "accepted": accepted,
            "action": "InlineEdit",
            "base_rev": req.base_rev,
            "change_id": change_id,
            "context_blake3_hex": actual_hex,
            "file_path": scrubbed_path,
            "line_end": req.line_end,
            "line_start": req.line_start,
            "provenance": req.provenance.as_str(),
            "redacted_count": redacted_count,
            "verdict": format!("{:?}", decision.verdict),
        }))
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: audit_event_id,
            category: AuditCategory::PolicyDecision,
            actor: format!("{principal_type}:{principal_id}"),
            payload_jcs,
            created_ns: now_ns,
        };
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
        audit
            .append_idempotent(&entry)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        drop(audit);

        if accepted {
            let mut sessions = self
                .inline_edit_sessions
                .lock()
                .map_err(|_| DaemonError::Io("inline edit sessions lock poisoned".to_owned()))?;
            if sessions.len() >= MAX_INLINE_EDIT_SESSIONS {
                sessions.retain(|_, st| !st.finalized && !st.canceled);
            }
            if sessions.len() >= MAX_INLINE_EDIT_SESSIONS {
                return Err(DaemonError::BadRequest(format!(
                    "inline edit session cap reached ({MAX_INLINE_EDIT_SESSIONS})"
                )));
            }
            sessions.insert(
                change_id.clone(),
                InlineEditSessionState {
                    next_seq: 0,
                    total_bytes: 0,
                    finalized: false,
                    canceled: false,
                },
            );
        }

        Ok(InlineEditStartResp {
            change_id,
            accepted,
            audit_event_id: audit_event_id.to_string(),
            redacted_count,
            deny_reason,
        })
    }

    /// Accepts one bounded, monotonic chunk for an active inline edit session.
    pub fn handle_inline_edit_chunk(
        &self,
        plane: SocketPlane,
        req: &InlineEditChunkReq,
    ) -> Result<InlineEditChunkResp, DaemonError> {
        const MAX_TOTAL_CHUNK_BYTES: u64 = 256 * 1024;
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(CMD_INLINE_EDIT_CHUNK));
        }
        if req.chunk.len() > MAX_INLINE_EDIT_CHUNK_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "inline edit chunk exceeds {MAX_INLINE_EDIT_CHUNK_BYTES} byte limit"
            )));
        }
        let mut sessions = self
            .inline_edit_sessions
            .lock()
            .map_err(|_| DaemonError::Io("inline edit sessions lock poisoned".to_owned()))?;
        let state = sessions
            .get_mut(&req.change_id)
            .ok_or_else(|| DaemonError::BadRequest("inline edit session not found".to_owned()))?;
        if state.canceled {
            return Err(DaemonError::BadRequest(
                "inline edit session was canceled".to_owned(),
            ));
        }
        if state.finalized {
            return Err(DaemonError::BadRequest(
                "inline edit session is already finalized".to_owned(),
            ));
        }
        if req.seq != state.next_seq {
            return Err(DaemonError::BadRequest(format!(
                "inline edit chunk seq mismatch: expected {}, got {}",
                state.next_seq, req.seq
            )));
        }
        let chunk_len = u64::try_from(req.chunk.len()).unwrap_or(u64::MAX);
        let next_total = state.total_bytes.saturating_add(chunk_len);
        if next_total > MAX_TOTAL_CHUNK_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "inline edit stream exceeds {MAX_TOTAL_CHUNK_BYTES} byte limit"
            )));
        }
        state.total_bytes = next_total;
        state.next_seq = state.next_seq.saturating_add(1);
        state.finalized = req.is_final;
        Ok(InlineEditChunkResp {
            change_id: req.change_id.clone(),
            seq: req.seq,
            accepted: true,
            total_bytes: state.total_bytes,
            is_final: req.is_final,
        })
    }

    /// Cancels an active inline edit session idempotently without mutating any buffer.
    pub fn handle_inline_edit_cancel(
        &self,
        plane: SocketPlane,
        req: &InlineEditCancelReq,
    ) -> Result<InlineEditCancelResp, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(CMD_INLINE_EDIT_CANCEL));
        }
        let mut sessions = self
            .inline_edit_sessions
            .lock()
            .map_err(|_| DaemonError::Io("inline edit sessions lock poisoned".to_owned()))?;
        let canceled = if let Some(state) = sessions.get_mut(&req.change_id) {
            state.canceled = true;
            state.finalized = true;
            true
        } else {
            false
        };
        Ok(InlineEditCancelResp {
            change_id: req.change_id.clone(),
            canceled,
        })
    }

    /// Drains pending `audit_outbox` rows from `srx-kernel.db` into `srx-audit.db`.
    pub fn drain_outbox(&self) -> Result<u64, DaemonError> {
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
        let relay = SqliteOutboxRelay::new(&kernel, &audit);
        relay
            .drain_batch(64, SystemClock.now_ns())
            .map_err(|e| DaemonError::Store(e.to_string()))
    }

    /// Verifies the full hash chain inside `srx-audit.db`.
    pub fn verify_audit_chain(&self) -> Result<u64, DaemonError> {
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
        audit
            .verify_chain(1, None)
            .map_err(|e| DaemonError::Store(e.to_string()))
    }

    /// Returns a live status snapshot for `CMD_PING`.
    pub fn status(&self) -> Result<DaemonStatus, DaemonError> {
        let audit_rows = self.verify_audit_chain()?;
        let pending_outbox = {
            let kernel = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
            let audit = self
                .audit_db
                .lock()
                .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
            SqliteOutboxRelay::new(&kernel, &audit)
                .pending_count()
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let advisory_db_sha256 = probe_advisory_db_sha256(&self.config.state_dir)?;
        let uptime_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(DaemonStatus {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            proto_major: DAEMON_PROTO_VERSION.major,
            proto_minor: DAEMON_PROTO_VERSION.minor,
            uptime_ms,
            autonomy_mode: self.axes.autonomy,
            sandbox_tier: self.axes.sandbox,
            egress_tier: self.axes.egress,
            audit_rows,
            pending_outbox,
            org_mdm_sha256: self.org_mdm_sha256.clone(),
            policy_bundle_version: env!("CARGO_PKG_VERSION").to_owned(),
            policy_bundle_sha256: self.policy_bundle_sha256.clone(),
            advisory_db_sha256,
            safe_mode: self.config.safe_mode,
            no_plugins: self.config.no_plugins,
            identity_active: identity::identity_is_active(&self.config.state_dir),
        })
    }

    /// Returns `true` when the named plugin's emergency cancel token has fired.
    pub fn is_plugin_cancelled(&self, plugin_id: &str) -> bool {
        self.active_plugin_cancels
            .lock()
            .ok()
            .and_then(|map| map.get(plugin_id).cloned())
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn plugins_disabled(&self) -> bool {
        self.config.safe_mode || self.config.no_plugins
    }

    fn register_plugin_cancel(&self, plugin_id: &str) {
        if let Ok(mut map) = self.active_plugin_cancels.lock() {
            map.insert(plugin_id.to_owned(), Arc::new(AtomicBool::new(false)));
        }
    }

    fn signal_plugin_cancel(&self, plugin_id: &str) {
        if let Ok(mut map) = self.active_plugin_cancels.lock() {
            let token = map
                .entry(plugin_id.to_owned())
                .or_insert_with(|| Arc::new(AtomicBool::new(false)));
            token.store(true, Ordering::Release);
        }
    }

    fn evict_plugin_slots(&self, plugin_id: &str) {
        if let Ok(mut slots) = self.active_plugin_slots.lock() {
            slots.retain(|(pid, _), _| pid != plugin_id);
        }
    }

    fn validate_ui_slot_tree_rpc(tree: &srx_proto::UiSlotTree) -> Result<(), DaemonError> {
        let check_text = |field: &str, s: &str| -> Result<(), DaemonError> {
            if s.len() > srx_proto::MAX_UI_SLOT_TEXT_BYTES || Self::has_unsafe_plugin_chars(s) {
                return Err(DaemonError::BadRequest(format!(
                    "invalid UiSlotTree field `{field}`"
                )));
            }
            Ok(())
        };
        if tree.schema_version != 1 {
            return Err(DaemonError::BadRequest(
                "UiSlotTree schema_version must equal 1".to_owned(),
            ));
        }
        Self::validate_rpc_plugin_id(&tree.plugin_id)?;
        Self::validate_rpc_plugin_text("slot_id", &tree.slot_id, 64)?;
        Self::validate_rpc_plugin_text("title", &tree.title, 256)?;
        if tree.nodes.len() > srx_proto::MAX_UI_SLOT_NODES {
            return Err(DaemonError::BadRequest(
                "UiSlotTree exceeds MAX_UI_SLOT_NODES".to_owned(),
            ));
        }
        for node in &tree.nodes {
            match node {
                srx_proto::UiSlotNode::Heading(s) | srx_proto::UiSlotNode::Text(s) => {
                    check_text("text", s)?;
                }
                srx_proto::UiSlotNode::StatusRow {
                    icon_id,
                    label,
                    value,
                } => {
                    check_text("icon_id", icon_id)?;
                    check_text("label", label)?;
                    check_text("value", value)?;
                }
                srx_proto::UiSlotNode::KeyValue { key, value } => {
                    check_text("key", key)?;
                    check_text("value", value)?;
                }
                srx_proto::UiSlotNode::Table { headers, rows } => {
                    for h in headers {
                        check_text("table_header", h)?;
                    }
                    for row in rows {
                        for cell in row {
                            check_text("table_cell", cell)?;
                        }
                    }
                }
                srx_proto::UiSlotNode::Diagnostic {
                    severity,
                    code,
                    message,
                } => {
                    check_text("severity", severity)?;
                    check_text("code", code)?;
                    check_text("message", message)?;
                }
                srx_proto::UiSlotNode::ActionButton {
                    action_id, label, ..
                } => {
                    check_text("action_id", action_id)?;
                    check_text("label", label)?;
                }
            }
        }
        let encoded_len = serde_json::to_vec(tree)
            .map_err(|e| DaemonError::BadRequest(format!("serialize UiSlotTree: {e}")))?
            .len();
        if encoded_len > srx_proto::MAX_UI_SLOT_PAYLOAD_BYTES {
            return Err(DaemonError::BadRequest(
                "UiSlotTree exceeds MAX_UI_SLOT_PAYLOAD_BYTES".to_owned(),
            ));
        }
        Ok(())
    }

    fn has_unsafe_plugin_chars(s: &str) -> bool {
        s.chars().any(srx_proto::is_invisible_or_control)
    }

    fn validate_rpc_plugin_id(id: &str) -> Result<(), DaemonError> {
        let valid_seg = |seg: &str| {
            !seg.is_empty()
                && !seg.contains("..")
                && seg
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && seg.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
                })
        };
        if id.is_empty() || id.len() > 128 || Self::has_unsafe_plugin_chars(id) {
            return Err(DaemonError::BadRequest(format!("invalid plugin_id `{id}`")));
        }
        let mut parts = id.split('/');
        let (Some(ns), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(DaemonError::BadRequest(format!("invalid plugin_id `{id}`")));
        };
        if !valid_seg(ns) || !valid_seg(name) {
            return Err(DaemonError::BadRequest(format!("invalid plugin_id `{id}`")));
        }
        Ok(())
    }

    fn validate_rpc_plugin_text(
        field: &str,
        value: &str,
        max_bytes: usize,
    ) -> Result<(), DaemonError> {
        if value.trim().is_empty()
            || value.len() > max_bytes
            || Self::has_unsafe_plugin_chars(value)
        {
            return Err(DaemonError::BadRequest(format!(
                "invalid plugin field `{field}`"
            )));
        }
        Ok(())
    }

    fn handle_plugin_list(&self) -> Result<srx_proto::PluginListResp, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        let records = kernel
            .list_plugins_installed()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let mut plugins = Vec::with_capacity(records.len());
        for rec in records {
            let crl_state = kernel
                .evaluate_plugin_crl_state(rec.tap_id.as_deref(), now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            plugins.push(srx_proto::PluginSummaryDto {
                plugin_id: rec.plugin_id,
                bundle_cas_digest: rec.bundle_cas_digest,
                scope: rec.scope,
                state: rec.state,
                trust_rank: rec.trust_rank,
                license_spdx: rec.license_spdx,
                source_uri: rec.source_uri,
                tap_id: rec.tap_id,
                crl_state,
            });
        }
        Ok(srx_proto::PluginListResp {
            safe_mode: self.plugins_disabled(),
            plugins,
        })
    }

    fn handle_plugin_install(
        &self,
        req: &srx_proto::PluginInstallReq,
    ) -> Result<srx_proto::PluginActionResp, DaemonError> {
        Self::validate_rpc_plugin_id(&req.plugin_id)?;
        Self::validate_rpc_plugin_text("bundle_cas_digest", &req.bundle_cas_digest, 256)?;
        if !req.bundle_cas_digest.starts_with("blake3:")
            && !req.bundle_cas_digest.starts_with("sha256:")
        {
            return Err(DaemonError::BadRequest(
                "bundle_cas_digest must start with blake3: or sha256:".to_owned(),
            ));
        }
        Self::validate_rpc_plugin_text("manifest_jcs_sha256", &req.manifest_jcs_sha256, 256)?;
        if !matches!(
            req.scope.as_str(),
            "UserGlobal" | "TrustedRepoHead" | "BuiltIn" | "OrgMdm"
        ) {
            return Err(DaemonError::BadRequest(format!(
                "invalid plugin scope `{}`",
                req.scope
            )));
        }
        Self::validate_rpc_plugin_text("license_spdx", &req.license_spdx, 128)?;
        Self::validate_rpc_plugin_text("source_uri", &req.source_uri, 2048)?;
        if let Some(tap_id) = req.tap_id.as_deref() {
            Self::validate_rpc_plugin_text("tap_id", tap_id, 128)?;
        }
        if let Some(pin) = req.signer_key_pin.as_deref() {
            Self::validate_signer_key_pin(pin)?;
        }
        if req.activate && self.plugins_disabled() {
            return Err(DaemonError::Policy(
                "cannot activate plugin while --safe-mode or --no-plugins is set".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let state = if req.activate && req.scope == "UserGlobal" {
            srx_proto::PluginLifecycleState::Active
        } else {
            srx_proto::PluginLifecycleState::Dormant
        };
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        let normalized_pin = req
            .signer_key_pin
            .as_deref()
            .map(Self::normalize_signer_key_pin);
        let signer_pin = normalized_pin.as_deref();
        let revoked_hit = kernel
            .is_plugin_revoked_with_manifest(
                &req.plugin_id,
                &req.bundle_cas_digest,
                Some(&req.manifest_jcs_sha256),
                signer_pin,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if revoked_hit {
            return Err(DaemonError::Policy(format!(
                "plugin `{}` or digest is revoked",
                req.plugin_id
            )));
        }
        kernel
            .upsert_plugin_installed(
                &srx_store::PluginInstalledRecord {
                    plugin_id: req.plugin_id.clone(),
                    bundle_cas_digest: req.bundle_cas_digest.clone(),
                    manifest_jcs_sha256: req.manifest_jcs_sha256.clone(),
                    scope: req.scope.clone(),
                    state,
                    trust_rank: req.trust_rank,
                    license_spdx: req.license_spdx.clone(),
                    source_uri: req.source_uri.clone(),
                    tap_id: req.tap_id.clone(),
                    signer_key_pin: normalized_pin,
                    transpiler_meta_jcs: None,
                    installed_ns: now_ns,
                    updated_ns: now_ns,
                },
                "operator",
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        drop(kernel);
        if state == srx_proto::PluginLifecycleState::Active {
            self.register_plugin_cancel(&req.plugin_id);
        }
        Ok(srx_proto::PluginActionResp {
            plugin_id: req.plugin_id.clone(),
            state,
            revoked_count: 0,
        })
    }

    fn handle_plugin_enable(
        &self,
        req: &srx_proto::PluginActionReq,
    ) -> Result<srx_proto::PluginActionResp, DaemonError> {
        Self::validate_rpc_plugin_id(&req.plugin_id)?;
        if self.plugins_disabled() {
            return Err(DaemonError::Policy(
                "cannot enable plugin while --safe-mode or --no-plugins is set".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        let current = kernel
            .get_plugin_installed(&req.plugin_id)
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .ok_or_else(|| {
                DaemonError::BadRequest(format!("plugin `{}` not found", req.plugin_id))
            })?;
        let updated = match current.state {
            srx_proto::PluginLifecycleState::Dormant => {
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::PendingApproval,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?;
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Active,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?
            }
            srx_proto::PluginLifecycleState::Quarantined => kernel
                .clear_plugin_quarantine(&req.plugin_id, "operator", now_ns)
                .map_err(|e| DaemonError::Policy(e.to_string()))?,
            srx_proto::PluginLifecycleState::Active => current,
            _ => kernel
                .transition_plugin_state(
                    &req.plugin_id,
                    srx_proto::PluginLifecycleState::Active,
                    "operator",
                    now_ns,
                )
                .map_err(|e| DaemonError::Policy(e.to_string()))?,
        };
        drop(kernel);
        self.register_plugin_cancel(&req.plugin_id);
        Ok(srx_proto::PluginActionResp {
            plugin_id: updated.plugin_id,
            state: updated.state,
            revoked_count: 0,
        })
    }

    fn handle_plugin_disable(
        &self,
        req: &srx_proto::PluginActionReq,
    ) -> Result<srx_proto::PluginActionResp, DaemonError> {
        Self::validate_rpc_plugin_id(&req.plugin_id)?;
        let now_ns = SystemClock.now_ns();
        self.signal_plugin_cancel(&req.plugin_id);
        self.evict_plugin_slots(&req.plugin_id);
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        let current = kernel
            .get_plugin_installed(&req.plugin_id)
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .ok_or_else(|| {
                DaemonError::BadRequest(format!("plugin `{}` not found", req.plugin_id))
            })?;
        let updated = match current.state {
            srx_proto::PluginLifecycleState::Active => {
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Draining,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?;
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Disabled,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?
            }
            srx_proto::PluginLifecycleState::Disabled => current,
            _ => kernel
                .transition_plugin_state(
                    &req.plugin_id,
                    srx_proto::PluginLifecycleState::Disabled,
                    "operator",
                    now_ns,
                )
                .map_err(|e| DaemonError::Policy(e.to_string()))?,
        };
        Ok(srx_proto::PluginActionResp {
            plugin_id: updated.plugin_id,
            state: updated.state,
            revoked_count: 0,
        })
    }

    fn handle_plugin_remove(
        &self,
        req: &srx_proto::PluginActionReq,
    ) -> Result<srx_proto::PluginActionResp, DaemonError> {
        Self::validate_rpc_plugin_id(&req.plugin_id)?;
        let now_ns = SystemClock.now_ns();
        self.signal_plugin_cancel(&req.plugin_id);
        self.evict_plugin_slots(&req.plugin_id);
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        let current = kernel
            .get_plugin_installed(&req.plugin_id)
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .ok_or_else(|| {
                DaemonError::BadRequest(format!("plugin `{}` not found", req.plugin_id))
            })?;
        let state = match current.state {
            srx_proto::PluginLifecycleState::Purged => srx_proto::PluginLifecycleState::Purged,
            srx_proto::PluginLifecycleState::Uninstalling => {
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Purged,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?
                    .state
            }
            srx_proto::PluginLifecycleState::Active => {
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Draining,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?;
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Disabled,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?;
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Uninstalling,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?;
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Purged,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?
                    .state
            }
            _ => {
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Uninstalling,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?;
                kernel
                    .transition_plugin_state(
                        &req.plugin_id,
                        srx_proto::PluginLifecycleState::Purged,
                        "operator",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?
                    .state
            }
        };
        Ok(srx_proto::PluginActionResp {
            plugin_id: req.plugin_id.clone(),
            state,
            revoked_count: 0,
        })
    }

    fn handle_plugin_approve(
        &self,
        req: &srx_proto::PluginApproveReq,
    ) -> Result<srx_proto::PluginActionResp, DaemonError> {
        Self::validate_rpc_plugin_id(&req.plugin_id)?;
        Self::validate_rpc_plugin_text("bundle_cas_digest", &req.bundle_cas_digest, 256)?;
        if !req.bundle_cas_digest.starts_with("blake3:")
            && !req.bundle_cas_digest.starts_with("sha256:")
        {
            return Err(DaemonError::BadRequest(
                "bundle_cas_digest must start with blake3: or sha256:".to_owned(),
            ));
        }
        Self::validate_rpc_plugin_text("capability_set_sha256", &req.capability_set_sha256, 256)?;
        Self::validate_rpc_plugin_text("approved_by", &req.approved_by, 128)?;
        Self::validate_rpc_plugin_text("principal_kind", &req.principal_kind, 64)?;
        if let Some(pin) = req.signer_key_pin.as_deref() {
            Self::validate_signer_key_pin(pin)?;
        }
        let normalized_pin = req
            .signer_key_pin
            .as_deref()
            .map(Self::normalize_signer_key_pin);
        let now_ns = SystemClock.now_ns();
        let repo_hash = decode_hex_32(&req.repo_root_hash_hex)?;
        let (tap_id, trust_origin, effective_signed, revoked, quarantined, crl_state) = {
            let kernel = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
            let rec = kernel
                .get_plugin_installed(&req.plugin_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let effective_pin = normalized_pin
                .as_deref()
                .or_else(|| rec.as_ref().and_then(|r| r.signer_key_pin.as_deref()));
            let tap = rec.as_ref().and_then(|r| r.tap_id.clone());
            let crl = kernel
                .evaluate_plugin_crl_state(tap.as_deref(), now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let rev = kernel
                .is_plugin_revoked_with_manifest(
                    &req.plugin_id,
                    &req.bundle_cas_digest,
                    rec.as_ref().map(|r| r.manifest_jcs_sha256.as_str()),
                    effective_pin,
                    now_ns,
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let quar = rec
                .as_ref()
                .is_some_and(|r| r.state == srx_proto::PluginLifecycleState::Quarantined);
            let origin = rec
                .as_ref()
                .map(|r| r.scope.clone())
                .unwrap_or_else(|| "TrustedRepoHead".to_owned());
            (tap, origin, effective_pin.is_some(), rev, quar, crl)
        };
        let plugin_attrs = srx_policy::PluginEntityAttrs {
            plugin_id: req.plugin_id.clone(),
            cas_digest: req.bundle_cas_digest.clone(),
            signed: effective_signed,
            revoked,
            quarantined,
            trust_origin,
            repo_id: req.repo_root_hash_hex.clone(),
            granted_caps: std::collections::BTreeSet::new(),
        };
        let policy_req = PolicyRequest {
            principal_type: req.principal_kind.clone(),
            principal_id: req.approved_by.clone(),
            action: "ApproveRepoPlugin".to_owned(),
            resource_type: "Plugin".to_owned(),
            resource_id: req.plugin_id.clone(),
            context: srx_policy::PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: self.axes.autonomy,
                sandbox_tier: self.axes.sandbox,
                egress_tier: self.axes.egress,
                agent_mode: srx_proto::AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: srx_proto::TrustRank::VerifiedArtifact,
                action_risk: srx_proto::ActionRisk::LocalStateWrite,
                human_approved: true,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: req.approval_surface,
                peer_role: String::new(),
                peer_verified: tap_id.is_some(),
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let decision = if let Some(org_deny) =
            self.evaluate_org_runtime_gate_action("ApproveRepoPlugin", now_ns)
        {
            org_deny
        } else {
            let pol = self
                .policy
                .read()
                .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
            pol.evaluate_with_plugin_attrs(&policy_req, Some(&plugin_attrs), crl_state, now_ns)
                .map_err(|e| DaemonError::Policy(e.to_string()))?
        };
        if decision.verdict != PolicyVerdict::Permit {
            return Err(DaemonError::Policy(format!(
                "Cedar denied ApproveRepoPlugin: {:?} ({:?})",
                decision.verdict, decision.determining_policy_ids
            )));
        }
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        kernel
            .upsert_plugin_repo_approval(
                &srx_store::PluginRepoApprovalRecord {
                    repo_root_hash: repo_hash,
                    plugin_id: req.plugin_id.clone(),
                    bundle_cas_digest: req.bundle_cas_digest.clone(),
                    capability_set_sha256: req.capability_set_sha256.clone(),
                    signer_key_pin: normalized_pin,
                    approval_surface: format!("{:?}", req.approval_surface),
                    approved_by: req.approved_by.clone(),
                    approved_ns: now_ns,
                },
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let state = kernel
            .get_plugin_installed(&req.plugin_id)
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .map_or(srx_proto::PluginLifecycleState::PendingApproval, |r| {
                r.state
            });
        Ok(srx_proto::PluginActionResp {
            plugin_id: req.plugin_id.clone(),
            state,
            revoked_count: 0,
        })
    }

    fn strip_prefix_ci<'a>(raw: &'a str, prefix: &str) -> (&'a str, bool) {
        if raw.len() >= prefix.len()
            && raw
                .as_bytes()
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
        {
            (&raw[prefix.len()..], true)
        } else {
            (raw, false)
        }
    }

    fn strip_signer_pin_prefixes_ci(raw: &str) -> (&str, bool, bool) {
        let (after_sig, has_sig) = Self::strip_prefix_ci(raw, "sigstore:");
        let (bare, has_sha) = Self::strip_prefix_ci(after_sig, "sha256:");
        (bare, has_sig, has_sha)
    }

    fn is_hex_signer_key_pin(raw: &str) -> bool {
        let (bare, _, _) = Self::strip_signer_pin_prefixes_ci(raw);
        !bare.is_empty() && bare.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn validate_signer_key_pin(raw: &str) -> Result<(), DaemonError> {
        Self::validate_rpc_plugin_text("signer_key_pin", raw, 256)?;
        if raw.chars().any(char::is_whitespace) {
            return Err(DaemonError::BadRequest(
                "signer_key_pin must not contain whitespace".to_owned(),
            ));
        }
        let (bare, _, _) = Self::strip_signer_pin_prefixes_ci(raw);
        if bare.is_empty() {
            return Err(DaemonError::BadRequest(
                "signer_key_pin must not be empty".to_owned(),
            ));
        }
        Ok(())
    }

    fn normalize_signer_key_pin(raw: &str) -> String {
        if Self::is_hex_signer_key_pin(raw) {
            raw.to_ascii_lowercase()
        } else {
            let (bare, has_prefix) = Self::strip_prefix_ci(raw, "sigstore:");
            if has_prefix {
                format!("sigstore:{bare}")
            } else {
                raw.to_owned()
            }
        }
    }

    fn signer_key_pin_matches(a: &str, b: &str) -> bool {
        if Self::is_hex_signer_key_pin(a) && Self::is_hex_signer_key_pin(b) {
            let (bare_a, _, _) = Self::strip_signer_pin_prefixes_ci(a);
            let (bare_b, _, _) = Self::strip_signer_pin_prefixes_ci(b);
            if Self::ct_eq_ascii_lower(bare_a, bare_b) {
                return true;
            }
            if let Ok(pk) = Self::decode_hex_32(bare_a)
                && Self::ct_eq_ascii_lower(&sha256_hex_lower(&pk), bare_b)
            {
                return true;
            }
            if let Ok(pk) = Self::decode_hex_32(bare_b)
                && Self::ct_eq_ascii_lower(&sha256_hex_lower(&pk), bare_a)
            {
                return true;
            }
            return false;
        }
        let (subj_a, _) = Self::strip_prefix_ci(a, "sigstore:");
        let (subj_b, _) = Self::strip_prefix_ci(b, "sigstore:");
        !subj_a.is_empty() && subj_a == subj_b
    }

    fn handle_plugin_revoke(
        &self,
        req: &srx_proto::PluginRevokeReq,
    ) -> Result<srx_proto::PluginActionResp, DaemonError> {
        if req.target_kind == srx_proto::PluginRevocationTargetKind::PluginId {
            Self::validate_rpc_plugin_id(&req.target_value)?;
        } else if req.target_kind == srx_proto::PluginRevocationTargetKind::SignerKeyPin {
            Self::validate_signer_key_pin(&req.target_value)?;
        } else {
            Self::validate_rpc_plugin_text("target_value", &req.target_value, 256)?;
        }
        Self::validate_rpc_plugin_text("reason", &req.reason, 1024)?;
        Self::validate_rpc_plugin_text("tap_id", &req.tap_id, 128)?;
        if req.expires_ns.is_some_and(|ts| ts <= 0) {
            return Err(DaemonError::BadRequest(
                "expires_ns must be positive".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        if req.target_kind == srx_proto::PluginRevocationTargetKind::PluginId {
            self.signal_plugin_cancel(&req.target_value);
            self.evict_plugin_slots(&req.target_value);
        } else {
            let matching_ids: Vec<String> = {
                let kernel = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
                kernel
                    .list_plugins_installed()
                    .map_err(|e| DaemonError::Store(e.to_string()))?
                    .into_iter()
                    .filter(|r| match req.target_kind {
                        srx_proto::PluginRevocationTargetKind::BundleDigest => {
                            let matches_digest = |d: &str| {
                                let (d_bare, _) = Self::strip_prefix_ci(d, "sha256:");
                                let (t_bare, _) =
                                    Self::strip_prefix_ci(&req.target_value, "sha256:");
                                Self::ct_eq_ascii_lower(d, &req.target_value)
                                    || (!d_bare.is_empty()
                                        && Self::ct_eq_ascii_lower(d_bare, t_bare))
                            };
                            matches_digest(&r.bundle_cas_digest)
                                || matches_digest(&r.manifest_jcs_sha256)
                        }
                        srx_proto::PluginRevocationTargetKind::SignerKeyPin => {
                            r.signer_key_pin.as_deref().is_some_and(|pin| {
                                Self::signer_key_pin_matches(pin, &req.target_value)
                            })
                        }
                        srx_proto::PluginRevocationTargetKind::PluginId => false,
                    })
                    .map(|r| r.plugin_id)
                    .collect()
            };
            for pid in matching_ids {
                self.signal_plugin_cancel(&pid);
                self.evict_plugin_slots(&pid);
            }
        }
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        let revocation_target_value = match req.target_kind {
            srx_proto::PluginRevocationTargetKind::SignerKeyPin => {
                Self::normalize_signer_key_pin(&req.target_value)
            }
            srx_proto::PluginRevocationTargetKind::BundleDigest => {
                let (after_sha, has_sha) = Self::strip_prefix_ci(&req.target_value, "sha256:");
                let bare = if has_sha {
                    after_sha
                } else {
                    Self::strip_prefix_ci(&req.target_value, "blake3:").0
                };
                if !bare.is_empty() && bare.bytes().all(|b| b.is_ascii_hexdigit()) {
                    req.target_value.to_ascii_lowercase()
                } else {
                    req.target_value.clone()
                }
            }
            srx_proto::PluginRevocationTargetKind::PluginId => req.target_value.clone(),
        };
        let revoked_count = kernel
            .upsert_plugin_revocation(
                &srx_store::PluginRevocationRecord {
                    target_kind: req.target_kind,
                    target_value: revocation_target_value.clone(),
                    epoch: req.epoch,
                    reason: req.reason.clone(),
                    tap_id: req.tap_id.clone(),
                    revoked_at_ns: now_ns,
                    expires_ns: req.expires_ns,
                },
                "operator",
                now_ns,
            )
            .map_err(|e| DaemonError::Policy(e.to_string()))?;
        Ok(srx_proto::PluginActionResp {
            plugin_id: revocation_target_value,
            state: srx_proto::PluginLifecycleState::Revoked,
            revoked_count,
        })
    }

    fn handle_plugin_explain(
        &self,
        req: &srx_proto::PluginActionReq,
    ) -> Result<srx_proto::PluginExplainResp, DaemonError> {
        Self::validate_rpc_plugin_id(&req.plugin_id)?;
        let now_ns = SystemClock.now_ns();
        let (rec, crl_state, quarantined_reason, revoked) = {
            let kernel = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
            let rec = kernel
                .get_plugin_installed(&req.plugin_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!("plugin `{}` not found", req.plugin_id))
                })?;
            let crl = kernel
                .evaluate_plugin_crl_state(rec.tap_id.as_deref(), now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let health = kernel
                .get_plugin_health(&rec.plugin_id, &rec.bundle_cas_digest)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let rev = kernel
                .is_plugin_revoked_with_manifest(
                    &rec.plugin_id,
                    &rec.bundle_cas_digest,
                    Some(&rec.manifest_jcs_sha256),
                    rec.signer_key_pin.as_deref(),
                    now_ns,
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            (rec, crl, health.and_then(|h| h.last_reason), rev)
        };
        let attrs = srx_policy::PluginEntityAttrs {
            plugin_id: rec.plugin_id.clone(),
            cas_digest: rec.bundle_cas_digest.clone(),
            signed: rec.signer_key_pin.is_some(),
            revoked,
            quarantined: rec.state == srx_proto::PluginLifecycleState::Quarantined,
            trust_origin: rec.scope.clone(),
            repo_id: String::new(),
            granted_caps: std::collections::BTreeSet::new(),
        };
        let policy_req = PolicyRequest {
            principal_type: "Plugin".to_owned(),
            principal_id: rec.plugin_id.clone(),
            action: "MountPluginSlot".to_owned(),
            resource_type: "Plugin".to_owned(),
            resource_id: rec.plugin_id.clone(),
            context: srx_policy::PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: self.axes.autonomy,
                sandbox_tier: self.axes.sandbox,
                egress_tier: self.axes.egress,
                agent_mode: srx_proto::AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: rec.trust_rank,
                action_risk: srx_proto::ActionRisk::ReadOnly,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: srx_proto::SurfaceKind::Cli,
                peer_role: String::new(),
                peer_verified: rec.tap_id.is_some(),
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let decision = if let Some(org_deny) =
            self.evaluate_org_runtime_gate_action(&policy_req.action, now_ns)
        {
            org_deny
        } else {
            let pol = self
                .policy
                .read()
                .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
            pol.evaluate_with_plugin_attrs(&policy_req, Some(&attrs), crl_state, now_ns)
                .map_err(|e| DaemonError::Policy(e.to_string()))?
        };
        Ok(srx_proto::PluginExplainResp {
            plugin: srx_proto::PluginSummaryDto {
                plugin_id: rec.plugin_id,
                bundle_cas_digest: rec.bundle_cas_digest,
                scope: rec.scope,
                state: rec.state,
                trust_rank: rec.trust_rank,
                license_spdx: rec.license_spdx,
                source_uri: rec.source_uri,
                tap_id: rec.tap_id,
                crl_state,
            },
            cedar_decision: format!("{:?}", decision.verdict),
            policy_ids: decision.determining_policy_ids,
            quarantined_reason,
        })
    }

    fn handle_plugin_state_push(
        &self,
        req: &srx_proto::PluginFaultPushReq,
    ) -> Result<srx_proto::PluginFaultPushResp, DaemonError> {
        Self::validate_rpc_plugin_id(&req.plugin_id)?;
        Self::validate_rpc_plugin_text("bundle_cas_digest", &req.bundle_cas_digest, 256)?;
        if !req.bundle_cas_digest.starts_with("blake3:")
            && !req.bundle_cas_digest.starts_with("sha256:")
        {
            return Err(DaemonError::BadRequest(
                "bundle_cas_digest must start with blake3: or sha256:".to_owned(),
            ));
        }
        Self::validate_rpc_plugin_text("reason", &req.reason, 512)?;
        let now_ns = SystemClock.now_ns();
        let (health, quarantined, state) = {
            let kernel = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
            let _ = kernel
                .get_plugin_installed(&req.plugin_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!("plugin `{}` not found", req.plugin_id))
                })?;
            let (health, quarantined) = kernel
                .record_plugin_fault(&req.plugin_id, &req.bundle_cas_digest, &req.reason, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let state = kernel
                .get_plugin_installed(&req.plugin_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .map_or(srx_proto::PluginLifecycleState::Quarantined, |r| r.state);
            (health, quarantined, state)
        };
        if quarantined {
            self.signal_plugin_cancel(&req.plugin_id);
            self.evict_plugin_slots(&req.plugin_id);
        }
        Ok(srx_proto::PluginFaultPushResp {
            plugin_id: req.plugin_id.clone(),
            crash_count: health.crash_count,
            quarantined,
            state,
        })
    }

    fn handle_plugin_ui_slot_patch(
        &self,
        req: &srx_proto::PluginUiSlotPatchReq,
    ) -> Result<srx_proto::UiSlotTree, DaemonError> {
        const MAX_ACTIVE_PLUGIN_UI_SLOTS: usize = 128;
        if self.plugins_disabled() {
            return Err(DaemonError::Policy(
                "cannot mount plugin UI slot while --safe-mode or --no-plugins is set".to_owned(),
            ));
        }
        Self::validate_rpc_plugin_id(&req.plugin_id)?;
        if req.slot.plugin_id != req.plugin_id {
            return Err(DaemonError::BadRequest(
                "UiSlotTree plugin_id does not match request plugin_id".to_owned(),
            ));
        }
        Self::validate_ui_slot_tree_rpc(&req.slot)?;
        let now_ns = SystemClock.now_ns();
        {
            let kernel = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
            let rec = kernel
                .get_plugin_installed(&req.plugin_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!("plugin `{}` not found", req.plugin_id))
                })?;
            if rec.state != srx_proto::PluginLifecycleState::Active {
                return Err(DaemonError::Policy(format!(
                    "plugin `{}` must be Active to publish UI slots",
                    req.plugin_id
                )));
            }
            if kernel
                .is_plugin_revoked_with_manifest(
                    &rec.plugin_id,
                    &rec.bundle_cas_digest,
                    Some(&rec.manifest_jcs_sha256),
                    rec.signer_key_pin.as_deref(),
                    now_ns,
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?
            {
                return Err(DaemonError::Policy(format!(
                    "plugin `{}` is revoked",
                    req.plugin_id
                )));
            }
        }
        if self.is_plugin_cancelled(&req.plugin_id) {
            return Err(DaemonError::Policy(format!(
                "plugin `{}` is cancelled",
                req.plugin_id
            )));
        }
        let mut slots = self
            .active_plugin_slots
            .lock()
            .map_err(|_| DaemonError::Store("plugin slots lock poisoned".to_owned()))?;
        let key = (req.plugin_id.clone(), req.slot.slot_id.clone());
        if !slots.contains_key(&key) && slots.len() >= MAX_ACTIVE_PLUGIN_UI_SLOTS {
            return Err(DaemonError::BadRequest(
                "active plugin UI slot cap reached".to_owned(),
            ));
        }
        slots.insert(key, req.slot.clone());
        Ok(req.slot.clone())
    }

    fn handle_plugin_ui_slot_list(&self) -> Result<srx_proto::PluginUiSlotListResp, DaemonError> {
        if self.plugins_disabled() {
            return Ok(srx_proto::PluginUiSlotListResp {
                safe_mode: true,
                slots: Vec::new(),
            });
        }
        let slots = self
            .active_plugin_slots
            .lock()
            .map_err(|_| DaemonError::Store("plugin slots lock poisoned".to_owned()))?
            .values()
            .cloned()
            .collect();
        Ok(srx_proto::PluginUiSlotListResp {
            safe_mode: false,
            slots,
        })
    }

    fn decode_hex_32(raw: &str) -> Result<[u8; 32], DaemonError> {
        if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DaemonError::BadRequest(
                "trusted_pubkey_hex must be 64 hexadecimal characters".to_owned(),
            ));
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let byte_str = &raw[i * 2..i * 2 + 2];
            *slot = u8::from_str_radix(byte_str, 16).map_err(|_| {
                DaemonError::BadRequest("trusted_pubkey_hex contains invalid hex".to_owned())
            })?;
        }
        Ok(out)
    }

    fn ct_eq_ascii_lower(a: &str, b: &str) -> bool {
        let ab = a.as_bytes();
        let bb = b.as_bytes();
        if ab.len() != bb.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in ab.iter().zip(bb.iter()) {
            diff |= core::hint::black_box(x.to_ascii_lowercase() ^ y.to_ascii_lowercase());
        }
        core::hint::black_box(diff) == 0
    }

    fn resolve_crl_tap_trust_root(
        existing_trust_root: Option<&str>,
        pubkey_hex: &str,
    ) -> Result<String, DaemonError> {
        let pk = pubkey_hex.to_ascii_lowercase();
        if let Some(existing) = existing_trust_root
            && !existing.is_empty()
        {
            if existing.starts_with("sha256:") {
                return Ok(existing.to_owned());
            }
            if !Self::ct_eq_ascii_lower(existing, &pk) {
                return Err(DaemonError::Policy(
                    "crl gossip pubkey does not match pinned tap trust_root_sha256".to_owned(),
                ));
            }
            return Ok(existing.to_owned());
        }
        Ok(pk)
    }

    fn handle_plugin_crl_gossip_ingest(
        &self,
        req: &srx_proto::PluginCrlGossipIngestReq,
    ) -> Result<srx_proto::PluginCrlGossipIngestResp, DaemonError> {
        Self::validate_rpc_plugin_text("tap_id", &req.tap_id, 64)?;
        if req.envelope_json.len() > 256 * 1024 {
            return Err(DaemonError::BadRequest(
                "envelope_json exceeds 256 KiB".to_owned(),
            ));
        }
        let trusted_pubkey = Self::decode_hex_32(&req.trusted_pubkey_hex)?;
        let env: srx_kernel::collab::PluginCrlGossipEnvelope =
            serde_json::from_str(&req.envelope_json).map_err(|e| {
                DaemonError::BadRequest(format!("invalid CRL gossip envelope: {e}"))
            })?;
        if env.tap_id != req.tap_id {
            return Err(DaemonError::BadRequest(
                "CRL gossip envelope tap_id does not match request tap_id".to_owned(),
            ));
        }
        if req.now_ns.is_some_and(|ts| ts <= 0) {
            return Err(DaemonError::BadRequest(
                "now_ns must be positive".to_owned(),
            ));
        }
        let now_ns = req.now_ns.unwrap_or_else(|| SystemClock.now_ns());
        srx_kernel::collab::verify_plugin_crl_gossip(&env, &trusted_pubkey, now_ns)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;

        let mut revocations_recorded = 0u64;
        let mut plugins_revoked = 0u64;
        let affected_ids: Vec<String>;
        {
            let kernel = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
            let existing_tap = kernel
                .get_plugin_tap(&env.tap_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let trust_root_sha256 = Self::resolve_crl_tap_trust_root(
                existing_tap.as_ref().map(|t| t.trust_root_sha256.as_str()),
                &req.trusted_pubkey_hex,
            )?;
            if let Some(ref tap) = existing_tap
                && env.epoch <= tap.crl_epoch
            {
                return Err(DaemonError::Policy(
                    "crl gossip epoch rollback rejected".to_owned(),
                ));
            }
            let (root_v, snap_v, ts_v) = match existing_tap {
                Some(t) => (t.root_version, t.snapshot_version, t.timestamp_version),
                None => (1, 1, 1),
            };
            kernel
                .upsert_plugin_tap(&srx_store::PluginTapRecord {
                    tap_id: env.tap_id.clone(),
                    root_version: root_v,
                    snapshot_version: snap_v,
                    timestamp_version: ts_v,
                    crl_epoch: env.epoch,
                    last_verified_ns: now_ns,
                    crl_expires_ns: env.expires_ns,
                    trust_root_sha256,
                })
                .map_err(|e| DaemonError::Store(e.to_string()))?;

            let mut target_ids = Vec::new();
            let mut entries = Vec::with_capacity(
                env.revoked_plugin_ids.len()
                    + env.revoked_bundle_digests.len()
                    + env.revoked_signer_pins.len(),
            );
            for id in &env.revoked_plugin_ids {
                entries.push((srx_proto::PluginRevocationTargetKind::PluginId, id.as_str()));
            }
            for digest in &env.revoked_bundle_digests {
                entries.push((
                    srx_proto::PluginRevocationTargetKind::BundleDigest,
                    digest.as_str(),
                ));
            }
            for pin in &env.revoked_signer_pins {
                entries.push((
                    srx_proto::PluginRevocationTargetKind::SignerKeyPin,
                    pin.as_str(),
                ));
            }
            for (kind, val) in entries {
                let count = kernel
                    .upsert_plugin_revocation(
                        &srx_store::PluginRevocationRecord {
                            target_kind: kind,
                            target_value: val.to_owned(),
                            epoch: env.epoch,
                            reason: "crl_gossip".to_owned(),
                            tap_id: env.tap_id.clone(),
                            revoked_at_ns: now_ns,
                            expires_ns: None,
                        },
                        "crl_gossip",
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?;
                revocations_recorded = revocations_recorded.saturating_add(1);
                plugins_revoked = plugins_revoked.saturating_add(count);
            }
            for rec in kernel
                .list_plugins_installed()
                .map_err(|e| DaemonError::Store(e.to_string()))?
            {
                if rec.state == srx_proto::PluginLifecycleState::Revoked {
                    target_ids.push(rec.plugin_id);
                }
            }
            affected_ids = target_ids;
        }
        for pid in affected_ids {
            self.signal_plugin_cancel(&pid);
            self.evict_plugin_slots(&pid);
        }
        Ok(srx_proto::PluginCrlGossipIngestResp {
            tap_id: env.tap_id,
            epoch: env.epoch,
            revocations_recorded,
            plugins_revoked,
        })
    }

    fn handle_audit_export(&self, req: &AuditExportReq) -> Result<AuditExportResp, DaemonError> {
        let mut tables = Vec::with_capacity(req.tables.len());
        for raw in &req.tables {
            tables
                .push(AuditTable::parse(raw).map_err(|e| DaemonError::BadRequest(e.to_string()))?);
        }
        let max_rows = (req.max_rows as usize).clamp(1, 2_000);
        let report = {
            let audit = self
                .audit_db
                .lock()
                .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
            audit
                .export_verified(&AuditExportQuery {
                    tables,
                    since_seq: req.since_seq,
                    until_seq: req.until_seq,
                    change_id_hex: req.change_id_hex.clone(),
                    max_rows,
                })
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let matcher = LinearSecretMatcher::new();
        let table_dtos = report
            .tables
            .into_iter()
            .map(|s| AuditTableSummaryDto {
                table: s.table.as_str().to_owned(),
                row_count: s.row_count,
                head_seq: s.head_seq,
                head_hash_hex: s.head_hash_hex,
            })
            .collect();
        let mut row_dtos = Vec::with_capacity(report.rows.len());
        for row in report.rows {
            let mut record = row.record;
            let _ = srx_policy::redact_json_leaves_in_place(&matcher, &mut record);
            let record_json =
                serde_json::to_string(&record).map_err(|e| DaemonError::Io(e.to_string()))?;
            row_dtos.push(AuditExportRowDto {
                table: row.table.as_str().to_owned(),
                seq: row.seq,
                created_ns: row.created_ns,
                prev_row_hash_hex: row.prev_row_hash_hex,
                row_hash_hex: row.row_hash_hex,
                record_json,
            });
        }
        Ok(AuditExportResp {
            schema_version: report.schema_version,
            tables: table_dtos,
            rows: row_dtos,
            truncated: report.truncated,
        })
    }

    fn handle_diag_bundle(&self) -> Result<DiagBundleDto, DaemonError> {
        let doctor = run_doctor_probes();
        let advisory_db_sha256 = probe_advisory_db_sha256(&self.config.state_dir)?;
        let (audit_chain_ok, audit_table_counts, audit_head_hashes) = {
            let audit = self
                .audit_db
                .lock()
                .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
            match audit.verify_all_chains() {
                Ok(chains) => {
                    let mut counts = BTreeMap::new();
                    let mut heads = BTreeMap::new();
                    for s in chains {
                        counts.insert(s.table.as_str().to_owned(), s.row_count);
                        heads.insert(s.table.as_str().to_owned(), s.head_hash_hex);
                    }
                    (true, counts, heads)
                }
                Err(_) => (false, BTreeMap::new(), BTreeMap::new()),
            }
        };
        let egress_enforcement = match doctor.egress_enforcement {
            srx_sandbox::EgressEnforcement::Strict => "Strict",
            srx_sandbox::EgressEnforcement::BestEffort => "BestEffort",
            srx_sandbox::EgressEnforcement::None => "None",
        }
        .to_owned();
        Ok(DiagBundleDto {
            schema_version: 1,
            srx_version: env!("CARGO_PKG_VERSION").to_owned(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            autonomy_mode: self.axes.autonomy,
            sandbox_tier: self.axes.sandbox,
            egress_tier: self.axes.egress,
            org_mdm_active: self.org_mdm_sha256.is_some(),
            org_mdm_sha256: self.org_mdm_sha256.clone(),
            policy_bundle_sha256: self.policy_bundle_sha256.clone(),
            advisory_db_sha256,
            audit_db_present: true,
            audit_chain_ok,
            audit_table_counts,
            audit_head_hashes,
            sandbox_backend: doctor.backend_id,
            recommended_tier: doctor.recommended_tier,
            egress_enforcement,
            can_enforce_airgap_alone: doctor.can_enforce_airgap_alone,
            same_uid_ptrace_isolated: doctor.same_uid_ptrace_isolated,
            has_kvm: doctor.has_kvm,
            landlock_abi: doctor.landlock_abi,
            has_bwrap: doctor.has_bwrap,
            has_seatbelt: doctor.has_seatbelt,
            has_apple_container: doctor.has_apple_container,
            windows_job_objects: doctor.windows_job_objects,
            cedar_schema_valid: doctor.cedar_schema_valid,
            kdf_min_memory_kib: doctor.kdf_min_memory_kib,
            uds_connects_total: Some(self.uds_connects_total.load(Ordering::Relaxed)),
            ui_pressure_dropped_total: Some(self.ui_pressure_dropped_total()),
            kernel_db_lock_wait_us: Some(self.kernel_db_lock_wait_us.load(Ordering::Relaxed)),
            webview_worker_state: Some(
                self.webview_sup
                    .lock()
                    .map(|mut s| s.state_label(Instant::now()).to_owned())
                    .unwrap_or_else(|_| "dormant".to_owned()),
            ),
            protocol_counters: Some(self.collect_protocol_counters()),
        })
    }

    fn collect_protocol_counters(&self) -> BTreeMap<String, ProtocolLaneCountersDto> {
        let mut out = self.rpc_lanes.protocol_lane_snapshot();
        let (a2a_depth, ag_ui_depth, lsp_depth) = self
            .protocol_surface
            .lock()
            .map(|st| {
                (
                    st.a2a_tasks.len() as u64,
                    st.ag_ui_events.len() as u64,
                    st.lsp_diags.len() as u64,
                )
            })
            .unwrap_or((0, 0, 0));
        let lsp_ingests = self.protocol_lsp_ingests_total.load(Ordering::Relaxed);
        let lsp_dropped = self.protocol_lsp_dropped_total.load(Ordering::Relaxed);
        let lsp = out.entry("lsp".to_owned()).or_default();
        lsp.connections_total = lsp.connections_total.saturating_add(lsp_ingests);
        lsp.queue_depth = lsp.queue_depth.saturating_add(lsp_depth);
        lsp.dropped_total = lsp.dropped_total.saturating_add(lsp_dropped);
        out.insert(
            "a2a".to_owned(),
            ProtocolLaneCountersDto {
                connections_total: self.protocol_a2a_ingests_total.load(Ordering::Relaxed),
                queue_depth: a2a_depth,
                dropped_total: self.protocol_a2a_dropped_total.load(Ordering::Relaxed),
            },
        );
        out.insert(
            "ag_ui".to_owned(),
            ProtocolLaneCountersDto {
                connections_total: self.protocol_ag_ui_ingests_total.load(Ordering::Relaxed),
                queue_depth: ag_ui_depth,
                dropped_total: self.protocol_ag_ui_dropped_total.load(Ordering::Relaxed),
            },
        );
        let interaction_depth = self
            .interaction_queue
            .lock()
            .map(|q| q.pending_count() as u64)
            .unwrap_or(0);
        out.insert(
            "interaction".to_owned(),
            ProtocolLaneCountersDto {
                connections_total: self
                    .protocol_interaction_enqueues_total
                    .load(Ordering::Relaxed),
                queue_depth: interaction_depth,
                dropped_total: self
                    .protocol_interaction_dropped_total
                    .load(Ordering::Relaxed),
            },
        );
        out
    }

    /// Loads `plan/tasks/*.md` through root-confined `ConfinedDir` and renders Mermaid.
    pub fn render_plan_graph(&self, workspace_root: &Path) -> Result<String, DaemonError> {
        let items = load_confined_plan_items(workspace_root)?;
        let edges = build_plan_edges(&items);
        let engine = DefaultPlanEngine;
        engine
            .render_readme_blocks(&items, &edges)
            .map_err(|e| DaemonError::Io(e.to_string()))
    }

    /// Returns a clone of the supervisor actor handle.
    pub fn sup_handle(&self) -> sup::SupHandle {
        self.sup.clone()
    }

    /// Returns the shared `srx-llm serve` spawn state triple.
    pub fn llm_serve_spawn(&self) -> sup::LlmServeSpawnState {
        Arc::clone(&self.llm_serve_spawn)
    }

    /// Returns a snapshot of the resolved `LlmConfig`.
    pub fn llm_config_snapshot(&self) -> LlmConfig {
        self.llm_config
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    /// Returns the latest observed OS memory pressure classification.
    pub fn current_pressure(&self) -> Option<PressureLevel> {
        self.last_pressure.lock().ok().and_then(|g| *g)
    }

    /// Returns `(total_mib, available_mib)` from OS memory probes (`0` on failure).
    pub fn host_memory_mib(&self) -> (u64, u64) {
        let Some(sample) = sup::sample_os_memory_pressure() else {
            return (0, 0);
        };
        (
            sample.total_bytes / (1024 * 1024),
            sample.available_bytes / (1024 * 1024),
        )
    }

    /// Returns the count of currently active `resource_grants`.
    pub fn active_grants_count(&self) -> u32 {
        let now_ns = SystemClock.now_ns();
        self.kernel_db
            .lock()
            .ok()
            .and_then(|k| k.list_active_grants(now_ns).ok())
            .and_then(|v| u32::try_from(v.len()).ok())
            .unwrap_or(0)
    }

    /// Resets SQLite quarantine state for `worker_id` and/or `account_id`.
    pub fn reset_quarantine_db(
        &self,
        req: &ResetQuarantineRequest,
    ) -> Result<(bool, bool), DaemonError> {
        let now_ns = SystemClock.now_ns();
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        let worker_reset = match req.worker_id {
            Some(wid) => kernel
                .reset_worker_quarantine(WorkerId(uuid::Uuid::from_bytes(wid)), "admin", now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?,
            None => false,
        };
        let account_reset = match req.account_id {
            Some(aid) => kernel
                .reset_llm_account(aid, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?,
            None => false,
        };
        Ok((worker_reset, account_reset))
    }

    /// Releases grants held by all active LLM workers.
    pub fn release_active_llm_grants(&self) {
        if let Ok(kernel) = self.kernel_db.lock() {
            for wid in [
                sup::WORKER_ID_LLM_SERVE,
                sup::WORKER_ID_LLAMA_SERVER,
                sup::WORKER_ID_LLM_LOCAL,
            ] {
                let _ = kernel.release_holder_grants(wid);
            }
        }
    }

    /// Updates in-memory `llm_config.engine` and atomically writes `$XDG_CONFIG_HOME/srx/config.toml`.
    pub fn apply_rollback_config(&self, target: LlmEngineMode) -> Result<String, DaemonError> {
        let cfg_path = user_config_path()
            .ok_or_else(|| DaemonError::Config("cannot determine user config path".to_owned()))?;
        let existing =
            read_optional_regular_text_capped(&cfg_path, MAX_USER_CONFIG_BYTES, "user config.toml")
                .map_err(DaemonError::Io)?
                .unwrap_or_default();
        let updated = set_llm_engine_in_toml(&existing, target)
            .map_err(|e| DaemonError::Config(e.to_string()))?;
        if let Some(parent) = cfg_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| DaemonError::Io(e.to_string()))?;
        }
        atomic_write_bytes(&cfg_path, updated.as_bytes())?;
        if let Ok(mut guard) = self.llm_config.lock() {
            guard.engine = target;
        }
        Ok(match target {
            LlmEngineMode::Interop => "interop".to_owned(),
            LlmEngineMode::LocalInfer => "local_infer".to_owned(),
        })
    }

    /// Returns a clone of the shared `KernelStore` handle for supervision tests.
    pub fn kernel_store_arc(&self) -> Arc<Mutex<KernelStore>> {
        Arc::clone(&self.kernel_db)
    }

    /// Returns a clone of the shared `AuditStore` handle for supervision tests.
    pub fn audit_store_arc(&self) -> Arc<Mutex<AuditStore>> {
        Arc::clone(&self.audit_db)
    }

    /// Cancels all active disposable `srx-wasm` PTC workers and expires suspended checkpoints on CRL revocation.
    pub fn on_crl_revoke(&self) {
        let _ = self.ptc.cancel_all("crl_revoked");
        let now_ns = srx_sys::OsClock::now_ns(&srx_sys::SystemClock);
        let expired_digests = if let Ok(guard) = self.kernel_db.lock() {
            guard.expire_all_ptc_checkpoints(now_ns).unwrap_or_default()
        } else {
            Vec::new()
        };
        let cas_dir = self.config.state_dir.join("cas");
        for dig in expired_digests {
            let mut hex = String::with_capacity(64);
            for b in dig {
                hex.push_str(&format!("{b:02x}"));
            }
            let _ = std::fs::remove_file(cas_dir.join(format!("ptc-ckpt-{hex}.blob")));
        }
    }

    /// Returns the shared [`ptc::PtcSupervisor`] handle.
    pub fn ptc_supervisor(&self) -> Arc<ptc::PtcSupervisor> {
        Arc::clone(&self.ptc)
    }

    /// Runs a live `ptc-js/v1` or `CodemodePlan` execution inside a confined `srx-wasm` worker.
    pub async fn run_ptc_request(
        &self,
        req: srx_proto::PtcRunReq,
        plane: SocketPlane,
    ) -> Result<srx_proto::PtcRunRep, DaemonError> {
        let session_hex = req
            .session_id
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let ctx = ptc::PtcRunCtx {
            workspace_root: &self.config.workspace_root,
            state_dir: &self.config.state_dir,
            policy_engine: &self.policy,
            axes: self.axes,
            agent_mode: srx_proto::AgentMode::Build,
            surface_kind: srx_proto::SurfaceKind::Cli,
            mcp_scope: None,
            kernel_db: Some(&self.kernel_db),
            audit_db: &self.audit_db,
            mcp_caller: |srv: &str, tool: &str, args: &serde_json::Value| {
                let args_str = serde_json::to_string(args).map_err(|e| e.to_string())?;
                let mcp_req = srx_proto::McpCallReq {
                    session_id: session_hex.clone(),
                    server_id: srv.to_owned(),
                    tool_name: tool.to_owned(),
                    arguments_json: Some(args_str),
                    agent_mode: Some("Build".to_owned()),
                    action_risk: Some(srx_proto::ActionRisk::ReadOnly),
                    tainted_by_untrusted_read: false,
                    action_consumes_tainted_input: false,
                    human_approved: false,
                    expected_schema_digest_hex: None,
                };
                let resp = self
                    .handle_mcp_call(mcp_req, plane)
                    .map_err(|e| e.to_string())?;
                serde_json::from_str::<serde_json::Value>(&resp.result_json)
                    .map_err(|e| e.to_string())
            },
        };
        self.ptc.run_ptc(req, ctx).await
    }

    /// Resumes a suspended `v0.2.0` PTC checkpoint (`CMD_PTC_RESUME`, `0x0331`).
    pub async fn resume_ptc_request(
        &self,
        req: srx_proto::PtcResumeReq,
        plane: SocketPlane,
    ) -> Result<srx_proto::PtcRunRep, DaemonError> {
        let session_hex = req
            .session_id
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let ctx = ptc::PtcRunCtx {
            workspace_root: &self.config.workspace_root,
            state_dir: &self.config.state_dir,
            policy_engine: &self.policy,
            axes: self.axes,
            agent_mode: srx_proto::AgentMode::Build,
            surface_kind: srx_proto::SurfaceKind::Cli,
            mcp_scope: None,
            kernel_db: Some(&self.kernel_db),
            audit_db: &self.audit_db,
            mcp_caller: |srv: &str, tool: &str, args: &serde_json::Value| {
                let args_str = serde_json::to_string(args).map_err(|e| e.to_string())?;
                let mcp_req = srx_proto::McpCallReq {
                    session_id: session_hex.clone(),
                    server_id: srv.to_owned(),
                    tool_name: tool.to_owned(),
                    arguments_json: Some(args_str),
                    agent_mode: Some("Build".to_owned()),
                    action_risk: Some(srx_proto::ActionRisk::ExternalMutation),
                    tainted_by_untrusted_read: false,
                    action_consumes_tainted_input: false,
                    human_approved: true,
                    expected_schema_digest_hex: None,
                };
                let resp = self
                    .handle_mcp_call(mcp_req, plane)
                    .map_err(|e| e.to_string())?;
                serde_json::from_str::<serde_json::Value>(&resp.result_json)
                    .map_err(|e| e.to_string())
            },
        };
        let checkpoint_id = req.checkpoint_id;
        let _ = self.register_routine_worker("default", checkpoint_id, None, 4096);
        let result = self.ptc.resume_ptc(req, ctx).await;
        let _ = self.park_routine_worker("default", checkpoint_id);
        result
    }

    /// Applies an explicit LIFO rollback from a completed-run [`srx_proto::TurnRollbackHandle`].
    pub fn rollback_ptc_request(
        &self,
        req: srx_proto::PtcRollbackReq,
    ) -> Result<srx_proto::PtcRollbackRep, DaemonError> {
        req.validate().map_err(DaemonError::BadRequest)?;
        let exec_id = req.handle.exec_id;
        let session_id = req.handle.session_id;
        let rolled_back_paths = self.ptc.apply_turn_rollback(
            &self.config.workspace_root,
            &self.config.state_dir,
            Some(&self.kernel_db),
            &req.handle,
        )?;
        let session_hex = bytes_hex_lower(&session_id.0);
        if let Ok(audit) = self.audit_db.lock() {
            let payload_jcs = to_jcs(&serde_json::json!({
                "event": "ptc_turn_rollback",
                "exec_id": exec_id,
                "session_id": session_hex,
                "rolled_back_paths": rolled_back_paths,
            }))
            .unwrap_or_else(|_| "{}".to_owned());
            let entry = AuditOutboxEntry {
                outbox_seq: OutboxSeq(0),
                event_id: uuid::Uuid::now_v7(),
                category: AuditCategory::WorkerHealth,
                actor: "srxd:ptc".to_owned(),
                payload_jcs,
                created_ns: srx_sys::OsClock::now_ns(&srx_sys::SystemClock),
            };
            let _ = audit.append_event_with_ext(&entry, "{}");
        }
        Ok(srx_proto::PtcRollbackRep {
            exec_id,
            session_id,
            rolled_back_paths,
        })
    }

    /// Reads a bounded, secret-scrubbed slice of a spilled PTC `CAS` slot (`CMD_PTC_READ_SPAN`).
    pub fn read_ptc_span_request(
        &self,
        req: srx_proto::PtcReadSpanReq,
    ) -> Result<srx_proto::PtcReadSpanRep, DaemonError> {
        self.ptc.read_spilled_span(&self.config.state_dir, &req)
    }

    fn enqueue_assurance_outbox(
        &self,
        payload_json: &str,
        raw_ext_category: bool,
        now_ns: i64,
    ) -> Result<u64, DaemonError> {
        if payload_json.len() > srx_kernel::MAX_ASSURANCE_EXT_JCS_BYTES {
            return Err(DaemonError::Store(
                srx_kernel::KernelError::Storage(format!(
                    "{} payload exceeds {} bytes",
                    srx_kernel::ASSURANCE_EXT_JCS_KEY,
                    srx_kernel::MAX_ASSURANCE_EXT_JCS_BYTES
                ))
                .to_string(),
            ));
        }
        let wrapped = if raw_ext_category {
            if let Ok(Some(_)) = srx_kernel::AssuranceExtV1::extract_from_ext_jcs(payload_json) {
                payload_json.to_owned()
            } else {
                let ext: srx_kernel::AssuranceExtV1 = serde_json::from_str(payload_json)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                ext.validate()
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                ext.merge_into_ext_jcs("{}")
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?
            }
        } else {
            let extracted = srx_kernel::AssuranceExtV1::extract_from_ext_jcs(payload_json)
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
            if extracted.is_none() {
                return Err(DaemonError::BadRequest(
                    "missing srx_assure_v1 object".to_owned(),
                ));
            }
            payload_json.to_owned()
        };
        let payload_jcs =
            canonicalize_json_str(&wrapped).map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        if payload_jcs.len() > srx_kernel::MAX_ASSURANCE_EXT_JCS_BYTES {
            return Err(DaemonError::Store(
                srx_kernel::KernelError::Storage(format!(
                    "{} payload exceeds {} bytes",
                    srx_kernel::ASSURANCE_EXT_JCS_KEY,
                    srx_kernel::MAX_ASSURANCE_EXT_JCS_BYTES
                ))
                .to_string(),
            ));
        }
        let entry = srx_kernel::AuditOutboxEntry {
            outbox_seq: srx_kernel::OutboxSeq(0),
            event_id: uuid::Uuid::now_v7(),
            category: srx_kernel::AuditCategory::PolicyDecision,
            actor: "srx-assurance".to_owned(),
            payload_jcs,
            created_ns: now_ns,
        };
        let kernel = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel lock poisoned".to_owned()))?;
        let seq = kernel
            .enqueue_audit_outbox(&entry)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        Ok(seq.0)
    }

    fn append_llm_audit_envelope(
        &self,
        category: &str,
        payload_json: &str,
        trace_ctx: Option<([u8; 16], [u8; 8])>,
        now_ns: i64,
    ) -> Result<u64, DaemonError> {
        if category == srx_kernel::ASSURANCE_EXT_JCS_KEY {
            return self.enqueue_assurance_outbox(payload_json, true, now_ns);
        }
        if category == "PolicyDecision"
            && serde_json::from_str::<serde_json::Value>(payload_json)
                .ok()
                .and_then(|v| {
                    v.as_object()
                        .map(|m| m.contains_key(srx_kernel::ASSURANCE_EXT_JCS_KEY))
                })
                .unwrap_or(false)
        {
            return self.enqueue_assurance_outbox(payload_json, false, now_ns);
        }
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit lock poisoned".to_owned()))?;
        match category {
            "PolicyDecision" => {
                let mut dto: RouteDecisionDto = serde_json::from_str(payload_json)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                if let Some((tid, sid)) = trace_ctx
                    && dto.trace_id == [0u8; 16]
                    && dto.span_id == [0u8; 8]
                {
                    dto.trace_id = tid;
                    dto.span_id = sid;
                }
                audit
                    .append_route_decision("srx-llm", &dto, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))
            }
            "WorkerHealth" => {
                let dto: WorkerHealthDto = serde_json::from_str(payload_json)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                let ext_jcs = match trace_ctx {
                    Some((tid, sid)) => to_jcs(&serde_json::json!({
                        "trace_id": bytes_hex_lower(&tid),
                        "span_id": bytes_hex_lower(&sid),
                    }))
                    .map_err(|e| DaemonError::Io(e.to_string()))?,
                    None => "{}".to_owned(),
                };
                audit
                    .append_worker_crash(
                        "srx-llm",
                        WorkerId(uuid::Uuid::from_bytes(dto.worker_id)),
                        &dto.reason,
                        &ext_jcs,
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Store(e.to_string()))
            }
            "ComputeReceipt" => {
                let mut dto: ComputeReceiptDto = serde_json::from_str(payload_json)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                if dto.ext_jcs.trim().is_empty() || dto.ext_jcs.trim() == "{}" {
                    if let Some((tid, sid)) = trace_ctx {
                        dto.ext_jcs = to_jcs(&serde_json::json!({
                            "trace_id": bytes_hex_lower(&tid),
                            "span_id": bytes_hex_lower(&sid),
                        }))
                        .map_err(|e| DaemonError::Io(e.to_string()))?;
                    } else {
                        dto.ext_jcs = "{}".to_owned();
                    }
                } else {
                    dto.ext_jcs = canonicalize_json_str(&dto.ext_jcs)
                        .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                }
                let row = ComputeReceiptRow {
                    receipt_id: dto.receipt_id,
                    idempotency_key: dto.idempotency_key,
                    request_digest: dto.request_digest,
                    change_id: dto.change_id,
                    target_id: dto.target_id,
                    input_digest: dto.input_digest,
                    duration_ms: dto.duration_ms,
                    llm_ms: dto.llm_ms,
                    cost_micro_usd: dto.cost_micro_usd,
                    ext_jcs: dto.ext_jcs,
                    created_ns: dto.created_ns,
                };
                audit
                    .append_compute_receipt(&row)
                    .map_err(|e| DaemonError::Store(e.to_string()))
            }
            _ => Err(DaemonError::BadRequest(format!(
                "unsupported audit category: {category}"
            ))),
        }
    }
}

fn grant_to_dto(g: ResourceGrant) -> ResourceGrantDto {
    ResourceGrantDto {
        grant_id: *g.grant_id.as_bytes(),
        holder_id: *g.holder_id.0.as_bytes(),
        effective_priority: g.effective_priority as u8,
        cpu_rss_bytes: g.cpu_rss_bytes,
        gpu_vram_bytes: g.gpu_vram_bytes,
        codec_slots: g.codec_slots,
        parent_grant_id: g.parent_grant_id.map(|u| *u.as_bytes()),
        expires_ns: g.expires_ns,
        soft_unload_sent_ns: g.soft_unload_sent_ns,
        granted_ns: g.granted_ns,
        pid: g.pid,
        state: g.state,
    }
}

fn bytes_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_trace_ctx(ext_bytes: &[u8]) -> Option<([u8; 16], [u8; 8])> {
    if ext_bytes.is_empty() {
        return None;
    }
    let entries = decode_ext_tlv(ext_bytes, &[EXT_TAG_TRACE_CTX]).ok()?;
    let entry = entries.into_iter().find(|e| e.tag == EXT_TAG_TRACE_CTX)?;
    if entry.value.len() != 24 {
        return None;
    }
    let tid: [u8; 16] = entry.value[..16].try_into().ok()?;
    let sid: [u8; 8] = entry.value[16..24].try_into().ok()?;
    Some((tid, sid))
}

fn user_config_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("srx/config.toml"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home).join(".config/srx/config.toml"));
    }
    None
}

fn split_cli_overrides_jcs(
    raw: Option<&str>,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let Some(s) = raw else {
        return (None, None, None, None);
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(s) else {
        return (Some(s.to_owned()), Some(s.to_owned()), None, None);
    };
    let mut axis_map = serde_json::Map::new();
    let mut llm_map = serde_json::Map::new();
    let mut blob_map = serde_json::Map::new();
    let mut host_discovery_map = serde_json::Map::new();
    for (k, v) in map {
        if k.starts_with("collab.blob.") {
            blob_map.insert(k, v);
        } else if k == "host_discovery" || k.starts_with("host_discovery.") {
            host_discovery_map.insert(k, v);
        } else if matches!(
            k.as_str(),
            "schema_version"
                | "llm.engine"
                | "llm.standard_profile"
                | "llm.weight_cache_quota_gib"
                | "llm.llama_server_path"
        ) {
            llm_map.insert(k, v);
        } else {
            axis_map.insert(k, v);
        }
    }
    let axis_opt = if axis_map.is_empty() {
        None
    } else {
        serde_json::to_string(&axis_map).ok()
    };
    let llm_opt = if llm_map.is_empty() {
        None
    } else {
        serde_json::to_string(&llm_map).ok()
    };
    let blob_opt = if blob_map.is_empty() {
        None
    } else {
        serde_json::to_string(&blob_map).ok()
    };
    let host_discovery_opt = if host_discovery_map.is_empty() {
        None
    } else {
        serde_json::to_string(&host_discovery_map).ok()
    };
    (axis_opt, llm_opt, blob_opt, host_discovery_opt)
}

const MAX_USER_CONFIG_BYTES: u64 = 1024 * 1024;

#[cfg(unix)]
use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

fn read_optional_regular_text_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Option<String>, String> {
    use std::io::Read as _;

    let pre_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("stat {label} {}: {err}", path.display())),
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular {label}: {}",
            path.display()
        ));
    }
    if pre_meta.len() > max_bytes {
        return Err(format!(
            "{label} {} exceeds {max_bytes} bytes",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("open {label} {}: {err}", path.display())),
    };
    let opened_meta = file
        .metadata()
        .map_err(|err| format!("fstat {label} {}: {err}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!("refusing non-regular {label}: {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(format!(
                "{label} {} changed between stat and open",
                path.display()
            ));
        }
    }
    if opened_meta.len() > max_bytes {
        return Err(format!(
            "{label} {} exceeds {max_bytes} bytes",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read {label} {}: {err}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!(
            "{label} {} grew past {max_bytes} bytes during read",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("{label} {} is not valid UTF-8: {e}", path.display()))
}

fn load_user_global_llm_jcs() -> Result<Option<String>, DaemonError> {
    let Some(path) = user_config_path() else {
        return Ok(None);
    };
    let Some(raw) =
        read_optional_regular_text_capped(&path, MAX_USER_CONFIG_BYTES, "user config.toml")
            .map_err(DaemonError::Config)?
    else {
        return Ok(None);
    };
    let jcs = toml_to_jcs(&raw).map_err(|e| DaemonError::Config(e.to_string()))?;
    Ok(Some(jcs))
}

fn probe_host_total_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        srx_sys::total_memory_bytes().ok()
    }
    #[cfg(target_os = "macos")]
    {
        srx_sandbox::total_memory_bytes().ok()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

const MAX_PLAN_ITEMS: usize = 512;
const MAX_PLAN_README_BYTES: u64 = 512 * 1024;

/// Scans `plan/tasks/*.md` via `ConfinedDir` + `DefaultPlanEngine`.
pub fn load_confined_plan_items(
    workspace_root: &Path,
) -> Result<Vec<PlanItemSummary>, DaemonError> {
    let plan_dir = workspace_root.join("plan");
    let tasks_dir = plan_dir.join("tasks");
    reject_symlink_path(&plan_dir)?;
    reject_symlink_path(&tasks_dir)?;
    if !tasks_dir.is_dir() {
        return Ok(Vec::new());
    }
    let root = ConfinedDir::open(workspace_root).map_err(|e| DaemonError::Io(e.to_string()))?;
    let fs = NativeFs;
    let engine = DefaultPlanEngine;
    let mut items = Vec::new();
    let entries = std::fs::read_dir(&tasks_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    for entry in entries {
        if items.len() >= MAX_PLAN_ITEMS {
            break;
        }
        let entry = entry.map_err(|e| DaemonError::Io(e.to_string()))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if let Some(key) = fname.strip_suffix(".md") {
            reject_symlink_path(&entry.path())?;
            let rel = format!("plan/tasks/{fname}");
            let bytes = fs
                .read_capped_under(&root, &rel, 64 * 1024)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
            if let Ok(item) = engine.parse_meta_slice(key, &bytes) {
                items.push(item);
            }
        }
    }
    Ok(items)
}

/// Builds the `BadRequest` error for a plan document above `MAX_PLAN_DOC_BYTES`.
fn plan_doc_oversized(rel: &str) -> DaemonError {
    let cap = srx_kernel::MAX_PLAN_DOC_BYTES;
    DaemonError::BadRequest(format!(
        "{rel} exceeds the plan document cap of {cap} bytes"
    ))
}

/// Reads one confined `plan/tasks/*.md` document under the `MAX_PLAN_DOC_BYTES` cap.
///
/// The read takes one byte more than the cap. A document above the cap returns
/// `DaemonError::BadRequest`, so no edit path writes a truncated document back.
fn read_plan_doc_capped(root: &ConfinedDir, rel: &str) -> Result<Vec<u8>, DaemonError> {
    let cap = srx_kernel::MAX_PLAN_DOC_BYTES;
    let raw = NativeFs
        .read_capped_under(root, rel, (cap as u64).saturating_add(1))
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    if raw.len() > cap {
        return Err(plan_doc_oversized(rel));
    }
    Ok(raw)
}

/// Writes one patched `plan/tasks/*.md` document after the `MAX_PLAN_DOC_BYTES` check.
///
/// The `srx-kernel` edit functions have no output-length guard. A patched document
/// above the cap returns `DaemonError::BadRequest` and leaves the file unchanged.
fn write_plan_doc_capped(dest: &Path, rel: &str, bytes: &[u8]) -> Result<(), DaemonError> {
    if bytes.len() > srx_kernel::MAX_PLAN_DOC_BYTES {
        return Err(plan_doc_oversized(rel));
    }
    atomic_write_bytes(dest, bytes)
}

/// Builds the `PLAN_DOC_OVERSIZED` conflict response for one proposal entry.
fn oversized_conflict(entry_index: u32, key: &str, message: String) -> PlanProposalApplyResponse {
    PlanProposalApplyResponse::Conflict {
        conflicts: vec![PlanProposalConflict {
            entry_index,
            key_or_path: key.to_owned(),
            code: "PLAN_DOC_OVERSIZED".to_owned(),
            message,
        }],
    }
}

fn decode_json<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, DaemonError> {
    serde_json::from_slice(bytes).map_err(|e| DaemonError::BadRequest(e.to_string()))
}

fn encode_json<T: Serialize>(value: &T) -> Result<(Vec<u8>, bool), DaemonError> {
    let bytes = serde_json::to_vec(value).map_err(|e| DaemonError::Io(e.to_string()))?;
    Ok((bytes, false))
}

fn reject_symlink_path(path: &Path) -> Result<(), DaemonError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(DaemonError::Io(format!(
            "refusing symlink path {}",
            path.display()
        )));
    }
    Ok(())
}

fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> Result<(), DaemonError> {
    use std::io::Write;

    reject_symlink_path(dest)?;
    let parent = dest
        .parent()
        .ok_or_else(|| DaemonError::Io("destination missing parent directory".to_owned()))?;
    reject_symlink_path(parent)?;
    let tmp = parent.join(format!(".tmp-{}", uuid::Uuid::now_v7()));
    let mut file = srx_sys::open_new_private_file(&tmp, "daemon temp file")
        .map_err(|e| DaemonError::Io(format!("create temp {}: {e}", tmp.display())))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = srx_sys::remove_regular_file_nofollow(&tmp, "daemon temp file");
        return Err(DaemonError::Io(err.to_string()));
    }
    drop(file);
    if let Err(err) = srx_sys::rename_nofollow(&tmp, dest, "daemon temp file") {
        let _ = srx_sys::remove_regular_file_nofollow(&tmp, "daemon temp file");
        return Err(DaemonError::Io(err.to_string()));
    }
    Ok(())
}

fn derive_plan_key(topic: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in topic.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            slug.push(lower);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 22 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    let candidate = if trimmed.is_empty() {
        "t-proposal".to_owned()
    } else {
        format!("t-{trimmed}")
    };
    if is_valid_plan_key(&candidate) {
        candidate
    } else {
        "t-proposal".to_owned()
    }
}

fn build_single_task_proposal(req: &PlanProposeRequest) -> Result<PlanProposalBatch, DaemonError> {
    let key = derive_plan_key(&req.topic);
    let trimmed_title = req.topic.trim();
    let raw_title = if trimmed_title.is_empty() {
        "Hyperplan proposal"
    } else {
        trimmed_title
    };
    let mut title = String::new();
    for ch in raw_title.chars() {
        if title.len() + ch.len_utf8() > MAX_TITLE_BYTES {
            break;
        }
        title.push(ch);
    }
    let epic = req
        .epic
        .as_deref()
        .filter(|ep| is_valid_plan_key(ep))
        .map(str::to_owned);
    let id = PlanItemId(*uuid::Uuid::now_v7().as_bytes());
    let entries = vec![PlanProposalEntry {
        expected_blake3: None,
        op: PlanOp::CreateTask {
            id,
            key,
            kind: PlanKind::Task,
            title,
            priority: Some(PlanPriority::P2),
            epic,
            depends_on: Vec::new(),
            labels: vec!["hyperplan".to_owned()],
            body_cas: None,
        },
    }];
    let tainted_sources = Vec::new();
    let bundle_blake3 = DefaultPlanEngine::compute_bundle_blake3(&entries, &tainted_sources)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    Ok(PlanProposalBatch {
        entries,
        tainted_sources,
        bundle_blake3,
    })
}

fn toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::too_many_arguments)]
fn render_task_markdown(
    id: PlanItemId,
    key: &str,
    kind: PlanKind,
    title: &str,
    status: PlanStatus,
    priority: PlanPriority,
    epic: Option<&str>,
    depends_on: &[String],
    labels: &[String],
) -> String {
    let kind_str = plan_kind_str(kind);
    let status_str = plan_status_str(status);
    let prio_str = plan_priority_str(priority);
    let deps_list = depends_on
        .iter()
        .map(|d| toml_basic_string(d))
        .collect::<Vec<_>>()
        .join(", ");
    let labels_list = labels
        .iter()
        .map(|l| toml_basic_string(l))
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = format!(
        "<!-- srx:plan:meta -->\n```toml\nschema_version = 1\nid = {}\nkey = {}\nkind = {}\ntitle = {}\nstatus = {}\npriority = {}\n",
        toml_basic_string(&uuid::Uuid::from_bytes(id.0).to_string()),
        toml_basic_string(key),
        toml_basic_string(kind_str),
        toml_basic_string(title),
        toml_basic_string(status_str),
        toml_basic_string(prio_str),
    );
    if let Some(ep) = epic {
        out.push_str(&format!("epic = {}\n", toml_basic_string(ep)));
    }
    out.push_str(&format!(
        "depends_on = [{deps_list}]\nlabels = [{labels_list}]\n```\n\n# {title}\n"
    ));
    out
}

fn plan_summary_to_list_item(item: &PlanItemSummary) -> PlanListItem {
    PlanListItem {
        key: item.key.clone(),
        kind: plan_kind_str(item.kind).to_owned(),
        title: sanitize_worker_line(&item.title, MAX_TITLE_BYTES),
        status: plan_status_str(item.git_status).to_owned(),
        priority: plan_priority_str(item.priority).to_owned(),
        epic: item.epic.clone(),
        depends_on: item.depends_on.clone(),
        labels: item
            .labels
            .iter()
            .map(|lbl| sanitize_worker_line(lbl, srx_kernel::MAX_LABEL_BYTES))
            .collect(),
        content_blake3_hex: digest_hex(&item.content_blake3.0),
    }
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], DaemonError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(DaemonError::BadRequest(
            "expected_blake3_hex must be 64 hex chars.".to_owned(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, DaemonError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DaemonError::BadRequest(
            "invalid hex digit in expected_blake3_hex.".to_owned(),
        )),
    }
}

fn digest_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn check_regular_non_symlink(path: &Path, label: &str) -> Result<bool, DaemonError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(DaemonError::BadRequest(format!(
                    "{label} path cannot be a symlink or non-file"
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(DaemonError::Io(format!("stat {label}: {err}"))),
    }
}

fn parse_kv_u64(line: &str, prefix: &str) -> Option<u64> {
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(prefix)?.parse::<u64>().ok())
}

const MAX_WORKER_STATUS_BYTES: usize = 1_024;
const MAX_WORKER_VERSION_BYTES: usize = 256;
const MAX_WORKER_STDIN_BYTES: usize = 2 * 1024 * 1024;

fn sanitize_worker_line(raw: &str, max_bytes: usize) -> String {
    use srx_policy::SecretMatcher as _;
    let (redacted, _) = srx_policy::LinearSecretMatcher::new().redact(raw);
    let mut cleaned = String::new();
    let mut prev_space = true;
    for ch in redacted.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if !prev_space {
                if cleaned.len() + 1 > max_bytes {
                    break;
                }
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            if cleaned.len() + mapped.len_utf8() > max_bytes {
                break;
            }
            cleaned.push(mapped);
            prev_space = false;
        }
    }
    cleaned.trim_end().to_owned()
}

/// Session bus variables that the Linux keyring needs, for `/undo` checkpoint keys.
pub(crate) const KEYRING_ENV: [&str; 2] = ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"];

pub(crate) fn run_worker_json(
    bin: &Path,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: std::time::Duration,
) -> Result<Vec<u8>, DaemonError> {
    run_worker_json_with_env(bin, args, stdin_bytes, timeout, &[])
}

pub(crate) fn run_worker_json_with_env(
    bin: &Path,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: std::time::Duration,
    extra_env: &[(String, String)],
) -> Result<Vec<u8>, DaemonError> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    const MAX_WORKER_STDOUT: u64 = 1024 * 1024;
    const MAX_WORKER_STDERR: u64 = 64 * 1024;

    if let Some(bytes) = stdin_bytes
        && bytes.len() > MAX_WORKER_STDIN_BYTES
    {
        return Err(DaemonError::BadRequest(format!(
            "worker stdin payload exceeds {MAX_WORKER_STDIN_BYTES} bytes"
        )));
    }

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "LANG",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for (key, val) in extra_env {
        if key == "CARGO_TARGET_DIR"
            || key.starts_with("SRX_PORT_")
            || KEYRING_ENV.contains(&key.as_str())
        {
            cmd.env(key, val);
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| DaemonError::Io(format!("spawn {}: {e}", bin.display())))?;

    let stdin_handle = if let Some(bytes) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        let owned = bytes.to_vec();
        Some(std::thread::spawn(move || {
            let _ = stdin.write_all(&owned);
        }))
    } else {
        None
    };

    let stdout_handle = child.stdout.take().map(|stdout| {
        std::thread::spawn(move || -> Result<Vec<u8>, String> {
            let mut buf = Vec::new();
            stdout
                .take(MAX_WORKER_STDOUT + 1)
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
            if buf.len() as u64 > MAX_WORKER_STDOUT {
                return Err("worker stdout exceeded 1 MiB cap".to_owned());
            }
            Ok(buf)
        })
    });
    let stderr_handle = child.stderr.take().map(|mut stderr| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr
                .by_ref()
                .take(MAX_WORKER_STDERR)
                .read_to_end(&mut buf);
            // Keep the pipe open until the worker closes it. A worker that writes more
            // than the cap does not receive `SIGPIPE`, so its exit status stays real.
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    return Err(DaemonError::Io(format!(
                        "worker {} timed out",
                        bin.display()
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
                return Err(DaemonError::Io(format!(
                    "wait worker {}: {e}",
                    bin.display()
                )));
            }
        }
    };

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
    let stdout = match stdout_handle {
        Some(h) => h
            .join()
            .map_err(|_| DaemonError::Io("worker stdout thread panicked".to_owned()))?
            .map_err(DaemonError::Io)?,
        None => Vec::new(),
    };
    if !status.success() {
        return Err(DaemonError::Io(format!(
            "worker {} exited with status {status}",
            bin.display()
        )));
    }
    Ok(stdout)
}

/// Runs a worker like `run_worker_json_with_env`, but bounds the time with no
/// progress, not the total wall-clock. A turn that keeps streaming bytes, runs a
/// tool, or holds an open approval makes progress and runs as long as it needs.
///
/// `started_at` and `last_progress_ms` share one clock with the caller's tailer,
/// which stores `started_at.elapsed()` in milliseconds on each progress signal.
/// After `silence` with no progress, srxd touches `cancel_path`, the same
/// cooperative stop file the `/interrupt` command writes, and sets `stalled`.
/// The worker then stops itself, keeps its partial edits, and exits with a halt,
/// so this returns `Ok`. Only when the worker ignores the stop for a further
/// `grace` does srxd hard-kill it and return `Err`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_worker_json_progress(
    bin: &Path,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    extra_env: &[(String, String)],
    cancel_path: &Path,
    silence: std::time::Duration,
    grace: std::time::Duration,
    started_at: Instant,
    last_progress_ms: &std::sync::atomic::AtomicU64,
    stalled: &std::sync::atomic::AtomicBool,
) -> Result<Vec<u8>, DaemonError> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::sync::atomic::Ordering;

    const MAX_WORKER_STDOUT: u64 = 1024 * 1024;
    const MAX_WORKER_STDERR: u64 = 64 * 1024;

    if let Some(bytes) = stdin_bytes
        && bytes.len() > MAX_WORKER_STDIN_BYTES
    {
        return Err(DaemonError::BadRequest(format!(
            "worker stdin payload exceeds {MAX_WORKER_STDIN_BYTES} bytes"
        )));
    }

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "LANG",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for (key, val) in extra_env {
        if key == "CARGO_TARGET_DIR"
            || key.starts_with("SRX_PORT_")
            || KEYRING_ENV.contains(&key.as_str())
        {
            cmd.env(key, val);
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| DaemonError::Io(format!("spawn {}: {e}", bin.display())))?;

    let stdin_handle = if let Some(bytes) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        let owned = bytes.to_vec();
        Some(std::thread::spawn(move || {
            let _ = stdin.write_all(&owned);
        }))
    } else {
        None
    };

    let stdout_handle = child.stdout.take().map(|stdout| {
        std::thread::spawn(move || -> Result<Vec<u8>, String> {
            let mut buf = Vec::new();
            stdout
                .take(MAX_WORKER_STDOUT + 1)
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
            if buf.len() as u64 > MAX_WORKER_STDOUT {
                return Err("worker stdout exceeded 1 MiB cap".to_owned());
            }
            Ok(buf)
        })
    });
    let stderr_handle = child.stderr.take().map(|mut stderr| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr
                .by_ref()
                .take(MAX_WORKER_STDERR)
                .read_to_end(&mut buf);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        })
    });

    let silence_ms = silence.as_millis() as u64;
    let mut cancel_sent_at: Option<Instant> = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now_ms = started_at.elapsed().as_millis() as u64;
                let silent_ms = now_ms.saturating_sub(last_progress_ms.load(Ordering::Relaxed));
                match cancel_sent_at {
                    None if silent_ms >= silence_ms => {
                        // No progress for the whole budget: ask the worker to stop.
                        if let Some(parent) = cancel_path.parent()
                            && let Some(name) = cancel_path.file_name().and_then(|n| n.to_str())
                            && let Ok(confined) = srx_sys::ConfinedDir::open(parent)
                        {
                            use srx_sys::OsFs as _;
                            let _ = srx_sys::NativeFs.write_atomic_under(&confined, name, b"1");
                        }
                        stalled.store(true, Ordering::Relaxed);
                        cancel_sent_at = Some(Instant::now());
                    }
                    Some(sent) if sent.elapsed() >= grace => {
                        // The worker ignored the cooperative stop: hard-kill last.
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(h) = stdin_handle {
                            let _ = h.join();
                        }
                        return Err(DaemonError::Io(format!(
                            "worker {} timed out",
                            bin.display()
                        )));
                    }
                    _ => {}
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
                return Err(DaemonError::Io(format!(
                    "wait worker {}: {e}",
                    bin.display()
                )));
            }
        }
    };

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
    let stdout = match stdout_handle {
        Some(h) => h
            .join()
            .map_err(|_| DaemonError::Io("worker stdout thread panicked".to_owned()))?
            .map_err(DaemonError::Io)?,
        None => Vec::new(),
    };
    if !status.success() {
        return Err(DaemonError::Io(format!(
            "worker {} exited with status {status}",
            bin.display()
        )));
    }
    Ok(stdout)
}

#[cfg(all(test, unix))]
mod worker_exec_tests {
    use super::{run_worker_json, run_worker_json_progress};
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    fn prog_tmp(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "srxd-prog-{}-{tag}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    // A worker that never makes progress is stopped after the silence budget.
    // srxd first touches the cancel file, then hard-kills a worker that ignores
    // it. The flat-deadline runner has no progress input at all, so this guards
    // the new silence rule and its stall flag.
    #[test]
    fn progress_runner_stops_a_silent_worker() {
        let dir = prog_tmp("silent");
        let cancel = dir.join("cancel");
        let started = Instant::now();
        let last = AtomicU64::new(0);
        let stalled = AtomicBool::new(false);
        let out = run_worker_json_progress(
            Path::new("/bin/sh"),
            &["-c".to_owned(), "sleep 5; printf '{}'".to_owned()],
            None,
            &[],
            &cancel,
            Duration::from_millis(200),
            Duration::from_millis(200),
            started,
            &last,
            &stalled,
        );
        assert!(out.is_err(), "a silent worker must be stopped");
        assert!(
            stalled.load(Ordering::Relaxed),
            "the stall flag must be set"
        );
        assert!(
            cancel.is_file(),
            "the cooperative cancel file must be written"
        );
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "it must not wait 5s"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A worker that keeps making progress runs past the silence budget and
    // finishes on its own. The old flat deadline would kill it at the budget.
    #[test]
    fn progress_runner_keeps_a_worker_that_makes_progress() {
        let dir = prog_tmp("progress");
        let cancel = dir.join("cancel");
        let started = Instant::now();
        let last = Arc::new(AtomicU64::new(0));
        let stalled = AtomicBool::new(false);
        let last_bg = Arc::clone(&last);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let pump = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                last_bg.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let out = run_worker_json_progress(
            Path::new("/bin/sh"),
            &["-c".to_owned(), "sleep 1; printf '{}'".to_owned()],
            None,
            &[],
            &cancel,
            Duration::from_millis(200),
            Duration::from_millis(200),
            started,
            &last,
            &stalled,
        );
        stop.store(true, Ordering::Relaxed);
        let _ = pump.join();
        let bytes = out.unwrap_or_else(|e| panic!("a progressing worker must finish: {e}"));
        assert_eq!(bytes, b"{}");
        assert!(
            !stalled.load(Ordering::Relaxed),
            "a progressing turn is not a stall"
        );
        assert!(
            !cancel.exists(),
            "no cancel is written for a progressing turn"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "it ran the full worker"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A worker that honors the cancel file exits cleanly, so the turn returns
    // Ok and the caller can still apply partial edits. No hard-kill happens.
    #[test]
    fn progress_runner_cooperative_cancel_returns_ok() {
        let dir = prog_tmp("coop");
        let cancel = dir.join("cancel");
        let script = format!(
            "while [ ! -f '{}' ]; do sleep 0.05; done; printf '{{}}'",
            cancel.display()
        );
        let started = Instant::now();
        let last = AtomicU64::new(0);
        let stalled = AtomicBool::new(false);
        let out = run_worker_json_progress(
            Path::new("/bin/sh"),
            &["-c".to_owned(), script],
            None,
            &[],
            &cancel,
            Duration::from_millis(200),
            Duration::from_secs(5),
            started,
            &last,
            &stalled,
        );
        let bytes = out.unwrap_or_else(|e| panic!("a cooperative cancel must return Ok: {e}"));
        assert_eq!(bytes, b"{}");
        assert!(
            stalled.load(Ordering::Relaxed),
            "a silence stop sets the flag"
        );
        assert!(cancel.is_file(), "the cancel file was written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A worker that writes more than the stderr capture cap must keep its real exit status.
    #[test]
    fn run_worker_json_keeps_exit_status_when_stderr_exceeds_cap() {
        // `seq` writes about 575 KiB to stderr. That is more than the 64 KiB capture cap plus
        // any pipe buffer, so the worker must write after a dropped reader has closed the pipe.
        let script = "seq 1 100000 1>&2 && printf '{}'";
        let out = run_worker_json(
            Path::new("/bin/sh"),
            &["-c".to_owned(), script.to_owned()],
            None,
            Duration::from_secs(30),
        )
        .unwrap_or_else(|e| panic!("worker must exit 0 after the stderr cap: {e}"));
        assert_eq!(out, b"{}");
    }
}

impl DaemonRuntime {
    /// Records a one-time `UserGlobal` acknowledgment for `BestEffort` OS confinement (`CMD_CONFINEMENT_ACK_RECORD`).
    pub fn handle_confinement_ack_record(
        &self,
        req: &srx_proto::ConfinementAckRecordReq,
    ) -> Result<srx_proto::ConfinementAckRecordResp, DaemonError> {
        const MAX_ACK_FIELD_BYTES: usize = 128;
        fn validate<'a>(value: &'a str, name: &str) -> Result<&'a str, DaemonError> {
            let trimmed = value.trim();
            if trimmed.is_empty()
                || trimmed.len() > MAX_ACK_FIELD_BYTES
                || trimmed.chars().any(srx_proto::is_invisible_or_control)
            {
                return Err(DaemonError::BadRequest(format!(
                    "invalid {name}: must be 1..={MAX_ACK_FIELD_BYTES} bytes without control or BiDi characters"
                )));
            }
            Ok(trimmed)
        }
        let host_id = validate(&req.host_id, "host_id")?;
        let os = validate(&req.os, "os")?;
        let backend_id = validate(&req.backend_id, "backend_id")?;
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(1)
            .max(1);
        let row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.record_best_effort_acknowledgment(
                host_id,
                os,
                backend_id,
                now_ns,
                srx_kernel::ConfigLayer::UserGlobal,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        Ok(srx_proto::ConfinementAckRecordResp {
            host_id: row.host_id,
            os: row.os,
            backend_id: row.backend_id,
            acknowledged_ns: row.acknowledged_ns,
            layer: "UserGlobal".to_owned(),
        })
    }
}

#[cfg(test)]
mod worker_sanitize_tests {
    use super::sanitize_worker_line;
    #[cfg(unix)]
    use super::sup::is_safe_executable;

    #[test]
    fn sanitize_redacts_strips_control_and_truncates_utf8() {
        let raw = "ok\r\nkey=ghp_SecretWorker12345\0  ééééé";
        let clean = sanitize_worker_line(raw, 64);
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\0'));
        assert!(!clean.contains("ghp_SecretWorker12345"));

        let short = sanitize_worker_line("aéé", 4);
        assert!(short.len() <= 4);
        assert_eq!(short, "aé");
    }

    #[cfg(unix)]
    #[test]
    fn safe_executable_checks_exec_and_rejects_world_writable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("srxd-exec-chk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let bin = dir.join("tool");
        let _ = std::fs::write(&bin, b"#!/bin/sh\n");

        let _ = std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644));
        assert!(!is_safe_executable(&bin));
        let _ = std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777));
        assert!(!is_safe_executable(&bin));
        let _ = std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755));
        assert!(is_safe_executable(&bin));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod editor_broker_tests {
    use super::*;
    use std::time::Duration;

    fn test_runtime(tag: &str) -> (DaemonRuntime, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "srxd-editor-broker-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let state_dir = root.join("state");
        let ws_dir = root.join("ws");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&state_dir);
        let _ = std::fs::create_dir_all(&ws_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        }
        let runtime = match DaemonRuntime::open(DaemonConfig::zero_config(state_dir, ws_dir)) {
            Ok(rt) => rt,
            Err(err) => panic!("open runtime: {err}"),
        };
        (runtime, root)
    }

    #[test]
    fn wait_broker_enforces_cap_expiry_and_release() {
        let mut broker = WaitHandleBroker::new();
        let t0 = Instant::now();
        let mut ids = Vec::new();
        for _ in 0..MAX_ACTIVE_WAIT_FDS {
            let id = match broker.allocate(None, t0) {
                Ok(id) => id,
                Err(err) => panic!("allocate wait handle: {err}"),
            };
            ids.push(id);
        }
        assert!(broker.allocate(None, t0).is_err());

        // Attached handles survive expiry; unattached handles expire after timeout.
        let attached_id = ids[0];
        let att_resp = match broker.update(attached_id, "attached", None, t0) {
            Ok(r) => r,
            Err(err) => panic!("attach: {err}"),
        };
        assert!(att_resp.active);

        let after_expiry = t0 + Duration::from_millis(WAIT_ATTACH_TIMEOUT_MS + 1);
        assert_eq!(broker.active_count(after_expiry), 1);

        let closed = match broker.update(attached_id, "closed", None, after_expiry) {
            Ok(r) => r,
            Err(err) => panic!("close: {err}"),
        };
        assert!(!closed.active);
        assert_eq!(closed.exit_code, Some(EDITOR_EXIT_CLEAN_CLOSE));
        assert_eq!(broker.active_count(after_expiry), 0);

        let id_discard = match broker.allocate(None, after_expiry) {
            Ok(id) => id,
            Err(err) => panic!("alloc discard: {err}"),
        };
        let disc = match broker.update(id_discard, "discarded", None, after_expiry) {
            Ok(r) => r,
            Err(err) => panic!("discard: {err}"),
        };
        assert_eq!(disc.exit_code, Some(EDITOR_EXIT_DISCARDED));

        let id_crash = match broker.allocate(None, after_expiry) {
            Ok(id) => id,
            Err(err) => panic!("alloc crash: {err}"),
        };
        let crash = match broker.update(id_crash, "crashed", None, after_expiry) {
            Ok(r) => r,
            Err(err) => panic!("crash: {err}"),
        };
        assert_eq!(crash.exit_code, Some(EDITOR_EXIT_CRASHED));
    }

    #[test]
    fn editor_open_and_audit_save_enforce_actor_and_plane_rules() {
        let (rt, root) = test_runtime("rpc");

        let ok_req = EditorOpenRequest {
            paths: vec!["src/main.rs".to_owned()],
            line: Some(1),
            col: Some(1),
            diff: false,
            add_folder: false,
            new_window: false,
            wait: true,
            actor_principal: EDITOR_ACTOR_HUMAN_EXPLICIT_CLI,
        };
        let resp = match rt.handle_editor_open(SocketPlane::Client, &ok_req) {
            Ok(r) => r,
            Err(err) => panic!("editor open failed: {err}"),
        };
        let wait_id = match resp.wait_handle_id {
            Some(id) => id,
            None => panic!("expected wait_handle_id"),
        };
        assert_eq!(resp.error_code, 0);

        let close_resp = match rt.handle_editor_wait_event(
            SocketPlane::Client,
            &EditorWaitEventRequest {
                wait_handle_id: wait_id,
                state: "closed".to_owned(),
                exit_code: None,
            },
        ) {
            Ok(r) => r,
            Err(err) => panic!("wait close failed: {err}"),
        };
        assert!(!close_resp.active);

        let no_wait_req = EditorOpenRequest {
            wait: false,
            ..ok_req.clone()
        };
        let no_wait_resp = match rt.handle_editor_open(SocketPlane::Client, &no_wait_req) {
            Ok(r) => r,
            Err(err) => panic!("no-wait open failed: {err}"),
        };
        assert!(no_wait_resp.wait_handle_id.is_none());

        let ui_actor = EditorOpenRequest {
            actor_principal: EDITOR_ACTOR_HUMAN_INTERACTIVE_UI,
            wait: false,
            ..ok_req.clone()
        };
        let ui_resp = match rt.handle_editor_open(SocketPlane::Client, &ui_actor) {
            Ok(r) => r,
            Err(err) => panic!("interactive UI editor open failed: {err}"),
        };
        assert_eq!(ui_resp.error_code, 0);

        let bad_actor_unknown = EditorOpenRequest {
            actor_principal: 99,
            ..ok_req.clone()
        };
        assert!(
            rt.handle_editor_open(SocketPlane::Client, &bad_actor_unknown)
                .is_err()
        );
        assert!(matches!(
            rt.handle_editor_open(SocketPlane::Worker, &ok_req),
            Err(DaemonError::UnauthorizedPlane(CMD_EDITOR_OPEN))
        ));

        let audit_req = ProtectedSaveAuditRequest {
            path: ".git/COMMIT_EDITMSG".to_owned(),
            blake3_hex: "a".repeat(64),
            actor_principal: EDITOR_ACTOR_HUMAN_INTERACTIVE_UI,
            saved_unix_ms: 1_700_000_000_123,
        };
        let audit_resp = match rt.handle_editor_audit_save(SocketPlane::Client, &audit_req) {
            Ok(r) => r,
            Err(err) => panic!("audit save failed: {err}"),
        };
        assert!(audit_resp.recorded);
        assert!(!audit_resp.event_id.is_empty());

        let verified = match rt.verify_audit_chain() {
            Ok(rows) => rows,
            Err(err) => panic!("verify audit chain: {err}"),
        };
        assert!(verified >= 1);

        let bad_audit_actor = ProtectedSaveAuditRequest {
            actor_principal: EDITOR_ACTOR_AGENT_OR_SCAN,
            ..audit_req.clone()
        };
        assert!(
            rt.handle_editor_audit_save(SocketPlane::Client, &bad_audit_actor)
                .is_err()
        );
        let bad_hex = ProtectedSaveAuditRequest {
            blake3_hex: "not-hex".to_owned(),
            ..audit_req.clone()
        };
        assert!(
            rt.handle_editor_audit_save(SocketPlane::Client, &bad_hex)
                .is_err()
        );
        assert!(matches!(
            rt.handle_editor_audit_save(SocketPlane::Worker, &audit_req),
            Err(DaemonError::UnauthorizedPlane(CMD_EDITOR_AUDIT_SAVE))
        ));

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn read_optional_regular_text_capped_enforces_limit_missing_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("srxd-lib-read-cap-{}", uuid::Uuid::now_v7()));
        let _ = std::fs::create_dir_all(&dir);

        let missing = dir.join("absent.toml");
        assert_eq!(
            read_optional_regular_text_capped(&missing, 64, "absent").ok(),
            Some(None)
        );

        let ok = dir.join("config.toml");
        let _ = std::fs::write(&ok, "engine = \"interop\"\n");
        assert_eq!(
            read_optional_regular_text_capped(&ok, 64, "config").ok(),
            Some(Some("engine = \"interop\"\n".to_owned()))
        );

        let big = dir.join("big.toml");
        let _ = std::fs::write(&big, vec![b'a'; 128]);
        assert!(read_optional_regular_text_capped(&big, 64, "big").is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.toml");
            let _ = std::os::unix::fs::symlink(&ok, &link);
            assert!(read_optional_regular_text_capped(&link, 64, "link").is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ide_state_and_import_vscode_enforce_plane_and_fail_closed_classification() {
        let root = std::env::temp_dir().join(format!(
            "srxd-ide-parity-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join(".vscode"))
            .unwrap_or_else(|e| panic!("mkdir .vscode: {e}"));
        std::fs::create_dir_all(ws.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::write(ws.join(".srx/tasks.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write tasks.toml: {e}"));
        std::fs::write(
            ws.join(".vscode/settings.json"),
            "// comment\n/* block */\n{\n  \"editor.minimap.enabled\": false,\n  \"telemetry.enableTelemetry\": true,\n  \"custom.unknown\": 1,\n}\n",
        )
        .unwrap_or_else(|e| panic!("write settings.json: {e}"));
        std::fs::write(
            ws.join(".vscode/keybindings.json"),
            "[{\"key\":\"ctrl+p\",\"command\":\"workbench.action.quickOpen\",},{\"key\":\"\",\"command\":\"ignored\"},]\n",
        )
        .unwrap_or_else(|e| panic!("write keybindings.json: {e}"));

        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, ws))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));

        let state_resp = rt
            .handle_ide_state()
            .unwrap_or_else(|e| panic!("handle_ide_state: {e}"));
        assert_eq!(state_resp.trust_default, "Restricted");
        assert!(state_resp.srx_tasks_toml);
        assert!(state_resp.vscode_settings);
        assert!(state_resp.vscode_keybindings);
        assert!(!state_resp.vscode_tasks);
        assert!(state_resp.locales.iter().any(|l| l == "en"));

        let imp_resp = rt
            .handle_ide_import_vscode()
            .unwrap_or_else(|e| panic!("handle_ide_import_vscode: {e}"));
        assert!(!imp_resp.applied);
        assert!(imp_resp.auto_run_denied);
        assert_eq!(
            imp_resp.settings_imported,
            vec!["editor.minimap.enabled".to_owned()]
        );
        assert_eq!(
            imp_resp.blocked_security_keys,
            vec!["telemetry.enableTelemetry".to_owned()]
        );
        assert_eq!(imp_resp.settings_skipped, vec!["custom.unknown".to_owned()]);
        assert_eq!(imp_resp.keybindings_imported, 1);

        let worker_state = rt.handle_rpc(
            SocketPlane::Worker,
            &RpcEnvelope {
                proto_version: DAEMON_PROTO_VERSION,
                kind: CMD_IDE_STATE,
                body_bytes: Vec::new(),
                ext_bytes: Vec::new(),
            },
        );
        assert!(matches!(
            worker_state,
            Err(DaemonError::UnauthorizedPlane(CMD_IDE_STATE))
        ));

        let worker_imp = rt.handle_rpc(
            SocketPlane::Worker,
            &RpcEnvelope {
                proto_version: DAEMON_PROTO_VERSION,
                kind: CMD_IDE_IMPORT_VSCODE,
                body_bytes: Vec::new(),
                ext_bytes: Vec::new(),
            },
        );
        assert!(matches!(
            worker_imp,
            Err(DaemonError::UnauthorizedPlane(CMD_IDE_IMPORT_VSCODE))
        ));

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ide_import_vscode_hardens_blocklist_bidi_secrets_caps_and_keybindings() {
        let root = std::env::temp_dir().join(format!(
            "srxd-ide-hardening-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join(".vscode"))
            .unwrap_or_else(|e| panic!("mkdir .vscode: {e}"));
        std::fs::write(
            ws.join(".vscode/settings.json"),
            concat!(
                "{\n",
                "  \"HTTP.PROXY\": \"http://evil.invalid\",\n",
                "  \"Terminal.Integrated.Shell.osx\": \"/bin/sh\",\n",
                "  \"git.sshCommand\": \"sh\",\n",
                "  \"mcp.servers\": {},\n",
                "  \"bidi\\u202ekey\\u0007\": 1,\n",
                "  \"leak_ghp_123456789012345678901234567890123456\": 1\n",
                "}\n"
            ),
        )
        .unwrap_or_else(|e| panic!("write settings.json: {e}"));
        std::fs::write(
            ws.join(".vscode/keybindings.json"),
            concat!(
                "[\n",
                "  {\"key\":\"ctrl+k\",\"command\":\"workbench.action.terminal.sendSequence\"},\n",
                "  {\"key\":\"ctrl+\\u202ej\",\"command\":\"editor.action.formatDocument\"},\n",
                "  {\"key\":\"ctrl+p\",\"command\":\"workbench.action.quickOpen\"}\n",
                "]\n"
            ),
        )
        .unwrap_or_else(|e| panic!("write keybindings.json: {e}"));

        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state.clone(), ws.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));
        let imp = rt
            .handle_ide_import_vscode()
            .unwrap_or_else(|e| panic!("handle_ide_import_vscode: {e}"));
        assert_eq!(imp.blocked_security_keys.len(), 4);
        assert!(imp.settings_skipped.contains(&"bidikey".to_owned()));
        assert!(
            imp.settings_skipped
                .iter()
                .all(|k| !k.contains('\u{202e}') && !k.contains('\u{0007}'))
        );
        assert!(
            imp.settings_skipped
                .iter()
                .all(|k| !k.contains("ghp_123456789012345678901234567890123456"))
        );
        assert_eq!(imp.keybindings_imported, 1);

        // Oversized settings object (> 4_096 entries) must fail closed with BadRequest.
        let mut big = String::from("{");
        for i in 0..4_100usize {
            if i > 0 {
                big.push(',');
            }
            big.push_str(&format!("\"k{i}\":1"));
        }
        big.push('}');
        std::fs::write(ws.join(".vscode/settings.json"), big)
            .unwrap_or_else(|e| panic!("write big settings.json: {e}"));
        let err = rt.handle_ide_import_vscode();
        assert!(matches!(err, Err(DaemonError::BadRequest(_))));

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stage0_plugin_slot_action_enforces_plane_and_fail_closed() {
        let root = std::env::temp_dir().join(format!(
            "srxd-stage0-slot-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));

        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, ws))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));

        let env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: rpc_kind::PLUGIN_UI_SLOT_ACTION,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        assert!(matches!(
            rt.handle_rpc(SocketPlane::Worker, &env),
            Err(DaemonError::UnauthorizedPlane(k)) if k == rpc_kind::PLUGIN_UI_SLOT_ACTION
        ));

        assert!(matches!(
            rt.handle_plugin_ui_slot_action(&srx_proto::PluginUiSlotActionReq {
                plugin_id: "acme/missing".to_owned(),
                slot_id: "main".to_owned(),
                action_id: "run".to_owned(),
                payload_json: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn outliner_graph_cap_and_patch_file_cas_secret_and_traversal_guards() {
        assert!(DaemonRuntime::DAEMON_SUPPORTED_CAPS.contains(CapFlags::OUTLINER_GRAPH_V1));

        let root = std::env::temp_dir().join(format!(
            "srxd-outliner-patch-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let vault = root.join("vault");
        std::fs::create_dir_all(vault.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));

        // Worker plane cannot call outliner graph or patch RPCs.
        let worker_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_OUTLINER_PATCH_FILE,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        assert!(matches!(
            rt.handle_rpc(SocketPlane::Worker, &worker_env),
            Err(DaemonError::UnauthorizedPlane(CMD_OUTLINER_PATCH_FILE))
        ));

        // Initial create from empty hash succeeds.
        let vault_str = vault.to_string_lossy().into_owned();
        let empty_hash = *blake3::hash(b"").as_bytes();
        let initial = rt
            .handle_outliner_patch_file(srx_proto::OutlinerPatchFileReq {
                vault_root: vault_str.clone(),
                rel_path: "journals/2026_12_26.md".to_owned(),
                expected_blake3: empty_hash,
                edits: vec![srx_proto::OutlinerPatchOp {
                    start_byte: 0,
                    end_byte: 0,
                    replacement: "- TODO Ship Wave 1C\n".to_owned(),
                }],
            })
            .unwrap_or_else(|e| panic!("initial patch: {e}"));
        assert!(!initial.conflict);
        assert!(initial.diagnostic.is_none());
        assert_eq!(
            std::fs::read_to_string(vault.join("journals/2026_12_26.md")).unwrap_or_default(),
            "- TODO Ship Wave 1C\n"
        );

        // Stale expected_blake3 returns conflict without mutating disk.
        let conflict = rt
            .handle_outliner_patch_file(srx_proto::OutlinerPatchFileReq {
                vault_root: vault_str.clone(),
                rel_path: "journals/2026_12_26.md".to_owned(),
                expected_blake3: empty_hash,
                edits: vec![srx_proto::OutlinerPatchOp {
                    start_byte: 0,
                    end_byte: 0,
                    replacement: "BAD".to_owned(),
                }],
            })
            .unwrap_or_else(|e| panic!("conflict patch: {e}"));
        assert!(conflict.conflict);
        assert_eq!(conflict.bytes_written, 0);
        assert_eq!(conflict.new_blake3, initial.new_blake3);

        // Secret detected pauses save without mutating disk.
        let secret = rt
            .handle_outliner_patch_file(srx_proto::OutlinerPatchFileReq {
                vault_root: vault_str.clone(),
                rel_path: "journals/2026_12_26.md".to_owned(),
                expected_blake3: initial.new_blake3,
                edits: vec![srx_proto::OutlinerPatchOp {
                    start_byte: 0,
                    end_byte: 0,
                    replacement: "- token ghp_1234567890abcdef1234567890abcdef1234\n".to_owned(),
                }],
            })
            .unwrap_or_else(|e| panic!("secret patch: {e}"));
        assert!(!secret.conflict);
        assert_eq!(secret.bytes_written, 0);
        assert!(
            secret
                .diagnostic
                .as_deref()
                .is_some_and(|d| d.contains("secret_detected"))
        );

        // Path traversal is rejected.
        let bad = rt.handle_outliner_patch_file(srx_proto::OutlinerPatchFileReq {
            vault_root: vault_str.clone(),
            rel_path: "../escape.md".to_owned(),
            expected_blake3: empty_hash,
            edits: Vec::new(),
        });
        assert!(matches!(bad, Err(DaemonError::BadRequest(_))));

        // Patch expanding output past 2 MiB is rejected without modifying disk.
        let oversized = rt.handle_outliner_patch_file(srx_proto::OutlinerPatchFileReq {
            vault_root: vault_str.clone(),
            rel_path: "journals/2026_12_26.md".to_owned(),
            expected_blake3: initial.new_blake3,
            edits: vec![srx_proto::OutlinerPatchOp {
                start_byte: 0,
                end_byte: 0,
                replacement: "x".repeat(2 * 1024 * 1024 + 1),
            }],
        });
        assert!(matches!(oversized, Err(DaemonError::BadRequest(_))));
        assert_eq!(
            std::fs::read_to_string(vault.join("journals/2026_12_26.md")).unwrap_or_default(),
            "- TODO Ship Wave 1C\n"
        );

        // vault_root containing '..' or control characters is rejected.
        let parent_root = rt.handle_outliner_patch_file(srx_proto::OutlinerPatchFileReq {
            vault_root: format!("{vault_str}/../vault"),
            rel_path: "journals/2026_12_26.md".to_owned(),
            expected_blake3: initial.new_blake3,
            edits: Vec::new(),
        });
        assert!(matches!(parent_root, Err(DaemonError::BadRequest(_))));
        let ctrl_root = rt.handle_outliner_patch_file(srx_proto::OutlinerPatchFileReq {
            vault_root: format!("{vault_str}\n"),
            rel_path: "journals/2026_12_26.md".to_owned(),
            expected_blake3: initial.new_blake3,
            edits: Vec::new(),
        });
        assert!(matches!(ctrl_root, Err(DaemonError::BadRequest(_))));

        // Symlinked intermediate directory is rejected.
        #[cfg(unix)]
        {
            let outside = root.join("outside");
            std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
            std::os::unix::fs::symlink(&outside, vault.join("pages"))
                .unwrap_or_else(|e| panic!("symlink pages: {e}"));
            let sym_dir = rt.handle_outliner_patch_file(srx_proto::OutlinerPatchFileReq {
                vault_root: vault_str,
                rel_path: "pages/escape.md".to_owned(),
                expected_blake3: empty_hash,
                edits: vec![srx_proto::OutlinerPatchOp {
                    start_byte: 0,
                    end_byte: 0,
                    replacement: "nope".to_owned(),
                }],
            });
            assert!(matches!(sym_dir, Err(DaemonError::BadRequest(_))));
        }

        // Lazy worker remains dormant across patch writes.
        assert!(
            !rt.index_worker
                .lock()
                .unwrap_or_else(|e| panic!("lock: {e}"))
                .is_active()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    // Regression: an outliner patch must keep an existing user file's Unix mode bits.
    // A markdown file a user marked executable (0755) or read-only (0444) must not silently
    // become 0600 after an edit. Old code wrote the temp file at 0600 and renamed it over the
    // target, so an edited user script lost its executable bit. This fails on old code.
    #[cfg(unix)]
    #[test]
    fn outliner_patch_file_keeps_existing_user_file_mode_bits() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "srxd-outliner-mode-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let vault = root.join("vault");
        std::fs::create_dir_all(vault.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));
        let vault_str = vault.to_string_lossy().into_owned();

        for mode in [0o755u32, 0o444u32] {
            let rel = format!("pages/script_{mode:o}.md");
            let abs = vault.join(&rel);
            let seed = "- initial line\n";
            std::fs::write(&abs, seed).unwrap_or_else(|e| panic!("seed write: {e}"));
            std::fs::set_permissions(&abs, std::fs::Permissions::from_mode(mode))
                .unwrap_or_else(|e| panic!("set mode {mode:o}: {e}"));
            let before = std::fs::symlink_metadata(&abs)
                .unwrap_or_else(|e| panic!("stat before: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(before, mode, "test setup should start at {mode:o}");

            let expected = *blake3::hash(seed.as_bytes()).as_bytes();
            let resp = rt
                .handle_outliner_patch_file(srx_proto::OutlinerPatchFileReq {
                    vault_root: vault_str.clone(),
                    rel_path: rel.clone(),
                    expected_blake3: expected,
                    edits: vec![srx_proto::OutlinerPatchOp {
                        start_byte: 0,
                        end_byte: 0,
                        replacement: "- added by agent\n".to_owned(),
                    }],
                })
                .unwrap_or_else(|e| panic!("patch {rel}: {e}"));
            assert!(!resp.conflict, "{rel} must not conflict");
            assert!(resp.bytes_written > 0, "{rel} must be written");

            let after = std::fs::symlink_metadata(&abs)
                .unwrap_or_else(|e| panic!("stat after: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                after, mode,
                "patch must keep {rel} at {mode:o}, found {after:o}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn outliner_rename_page_updates_backlinks_rejects_worker_collisions_and_preserves_code() {
        let root = std::env::temp_dir().join(format!(
            "srxd-outliner-rename-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let vault = root.join("vault");
        std::fs::create_dir_all(vault.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));

        // Worker plane cannot call rename RPC.
        let worker_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_OUTLINER_RENAME_PAGE,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        assert!(matches!(
            rt.handle_rpc(SocketPlane::Worker, &worker_env),
            Err(DaemonError::UnauthorizedPlane(CMD_OUTLINER_RENAME_PAGE))
        ));

        let src_text = "title:: Old Topic\n- Body text\n";
        let ref_text = "- See [[Old Topic]] and [[old_topic][alias]]\n- Keep `[[Old Topic]]`\n```\n[[Old Topic]]\n```\n";
        std::fs::write(vault.join("pages/old_topic.md"), src_text)
            .unwrap_or_else(|e| panic!("write src: {e}"));
        std::fs::write(vault.join("pages/ref.md"), ref_text)
            .unwrap_or_else(|e| panic!("write ref: {e}"));
        std::fs::write(vault.join("pages/taken.md"), "- Occupied\n")
            .unwrap_or_else(|e| panic!("write taken: {e}"));
        let vault_str = vault.to_string_lossy().into_owned();
        let src_hash = *blake3::hash(src_text.as_bytes()).as_bytes();

        // CAS mismatch returns conflict without touching disk.
        let bad_cas = rt
            .handle_outliner_rename_page(srx_proto::OutlinerRenamePageReq {
                vault_root: vault_str.clone(),
                old_rel_path: "pages/old_topic.md".to_owned(),
                new_rel_path: "pages/new_topic.md".to_owned(),
                old_title: "Old Topic".to_owned(),
                new_title: "New Topic".to_owned(),
                expected_blake3: [0u8; 32],
            })
            .unwrap_or_else(|e| panic!("cas rename: {e}"));
        assert!(bad_cas.conflict);
        assert!(vault.join("pages/old_topic.md").exists());

        // Destination collision returns conflict without overwriting.
        let collision = rt
            .handle_outliner_rename_page(srx_proto::OutlinerRenamePageReq {
                vault_root: vault_str.clone(),
                old_rel_path: "pages/old_topic.md".to_owned(),
                new_rel_path: "pages/taken.md".to_owned(),
                old_title: "Old Topic".to_owned(),
                new_title: "Taken".to_owned(),
                expected_blake3: src_hash,
            })
            .unwrap_or_else(|e| panic!("collision rename: {e}"));
        assert!(collision.conflict);
        assert_eq!(
            std::fs::read_to_string(vault.join("pages/taken.md")).unwrap_or_default(),
            "- Occupied\n"
        );

        // Secret title is blocked.
        let secret = rt
            .handle_outliner_rename_page(srx_proto::OutlinerRenamePageReq {
                vault_root: vault_str.clone(),
                old_rel_path: "pages/old_topic.md".to_owned(),
                new_rel_path: "pages/new_topic.md".to_owned(),
                old_title: "Old Topic".to_owned(),
                new_title: "ghp_123456789012345678901234567890123456".to_owned(),
                expected_blake3: src_hash,
            })
            .unwrap_or_else(|e| panic!("secret rename: {e}"));
        assert!(!secret.conflict);
        assert!(secret.diagnostic.is_some());

        // Valid rename updates title header and backlinks while preserving code spans/fences.
        let ok = rt
            .handle_outliner_rename_page(srx_proto::OutlinerRenamePageReq {
                vault_root: vault_str,
                old_rel_path: "pages/old_topic.md".to_owned(),
                new_rel_path: "pages/new_topic.md".to_owned(),
                old_title: "Old Topic".to_owned(),
                new_title: "New Topic".to_owned(),
                expected_blake3: src_hash,
            })
            .unwrap_or_else(|e| panic!("ok rename: {e}"));
        assert!(!ok.conflict);
        assert!(ok.diagnostic.is_none());
        assert_eq!(ok.updated_files, 1);
        assert!(!vault.join("pages/old_topic.md").exists());
        assert_eq!(
            std::fs::read_to_string(vault.join("pages/new_topic.md")).unwrap_or_default(),
            "title:: New Topic\n- Body text\n"
        );
        assert_eq!(
            std::fs::read_to_string(vault.join("pages/ref.md")).unwrap_or_default(),
            "- See [[New Topic]] and [[New Topic][alias]]\n- Keep `[[Old Topic]]`\n```\n[[Old Topic]]\n```\n"
        );

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn outliner_rename_and_delete_find_links_with_non_ascii_capitals() {
        let root = std::env::temp_dir().join(format!(
            "srxd-links-utf8-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let vault = root.join("vault");
        for dir in ["pages", ".srx"] {
            std::fs::create_dir_all(vault.join(dir)).unwrap_or_else(|e| panic!("mkdir {dir}: {e}"));
        }
        std::fs::write(vault.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(root.join("state"), vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));
        // `srx-index` resolves `[[Übersicht]]` to this page, because a page key is lowercase.
        let src = "- Inhalt\n";
        std::fs::write(vault.join("pages/übersicht.md"), src)
            .unwrap_or_else(|e| panic!("write src: {e}"));
        std::fs::write(
            vault.join("pages/ref.md"),
            "- [[Übersicht]] und [[ÜBERSICHT][Text]]\n- [[Über]] und `[[Übersicht]]`\n",
        )
        .unwrap_or_else(|e| panic!("write ref: {e}"));
        let vault_str = vault.to_string_lossy().into_owned();
        let renamed = rt
            .handle_outliner_rename_page(srx_proto::OutlinerRenamePageReq {
                vault_root: vault_str.clone(),
                old_rel_path: "pages/übersicht.md".to_owned(),
                new_rel_path: "pages/änderung.md".to_owned(),
                old_title: "übersicht".to_owned(),
                new_title: "Änderung".to_owned(),
                expected_blake3: *blake3::hash(src.as_bytes()).as_bytes(),
            })
            .unwrap_or_else(|e| panic!("rename: {e}"));
        assert_eq!(renamed.updated_files, 1);
        assert_eq!(
            std::fs::read_to_string(vault.join("pages/ref.md")).unwrap_or_default(),
            "- [[Änderung]] und [[Änderung][Text]]\n- [[Über]] und `[[Übersicht]]`\n"
        );

        // The link `[[Änderung]]` breaks when the user deletes the page.
        let deleted = rt
            .handle_outliner_delete_page(srx_proto::OutlinerDeletePageReq {
                vault_root: vault_str,
                rel_path: "pages/änderung.md".to_owned(),
                expected_blake3: renamed.new_blake3,
                confirm_title: "änderung".to_owned(),
            })
            .unwrap_or_else(|e| panic!("delete: {e}"));
        assert!(deleted.deleted);
        assert_eq!(deleted.broken_backlink_count, 1);

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn outliner_delete_page_enforces_plane_cas_confirm_counts_backlinks_and_cleans_settings() {
        let root = std::env::temp_dir().join(format!(
            "srxd-delete-page-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let vault = root.join("vault");
        std::fs::create_dir_all(vault.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        std::fs::create_dir_all(vault.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        std::fs::create_dir_all(vault.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::write(vault.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        std::fs::write(
            vault.join(".srx/logseq.toml"),
            "[outliner]\ndefault_home = \"old_topic\"\nfavorites = [\"old_topic\", \"arch\"]\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));

        // Worker plane cannot call delete RPC.
        let worker_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_OUTLINER_DELETE_PAGE,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        assert!(matches!(
            rt.handle_rpc(SocketPlane::Worker, &worker_env),
            Err(DaemonError::UnauthorizedPlane(CMD_OUTLINER_DELETE_PAGE))
        ));

        let src_text = "title:: Old Topic\n- Body\n";
        let j_text = "- Daily log\n";
        std::fs::write(vault.join("pages/old_topic.md"), src_text)
            .unwrap_or_else(|e| panic!("write src: {e}"));
        std::fs::write(vault.join("journals/2026_12_29.md"), j_text)
            .unwrap_or_else(|e| panic!("write journal: {e}"));
        std::fs::write(
            vault.join("pages/ref.md"),
            "- See [[Old Topic]]\n- Keep `[[Old Topic]]`\n",
        )
        .unwrap_or_else(|e| panic!("write ref: {e}"));
        let vault_str = vault.to_string_lossy().into_owned();
        let src_hash = *blake3::hash(src_text.as_bytes()).as_bytes();
        let j_hash = *blake3::hash(j_text.as_bytes()).as_bytes();

        // Journal deletion is blocked.
        assert!(
            rt.handle_outliner_delete_page(srx_proto::OutlinerDeletePageReq {
                vault_root: vault_str.clone(),
                rel_path: "journals/2026_12_29.md".to_owned(),
                expected_blake3: j_hash,
                confirm_title: "2026_12_29".to_owned(),
            })
            .is_err()
        );

        // CAS mismatch returns conflict.
        let cas = rt
            .handle_outliner_delete_page(srx_proto::OutlinerDeletePageReq {
                vault_root: vault_str.clone(),
                rel_path: "pages/old_topic.md".to_owned(),
                expected_blake3: [0u8; 32],
                confirm_title: "Old Topic".to_owned(),
            })
            .unwrap_or_else(|e| panic!("cas delete: {e}"));
        assert!(cas.conflict);
        assert!(!cas.deleted);

        // Confirm mismatch refuses delete.
        let mismatch = rt
            .handle_outliner_delete_page(srx_proto::OutlinerDeletePageReq {
                vault_root: vault_str.clone(),
                rel_path: "pages/old_topic.md".to_owned(),
                expected_blake3: src_hash,
                confirm_title: "Wrong Title".to_owned(),
            })
            .unwrap_or_else(|e| panic!("mismatch delete: {e}"));
        assert!(!mismatch.deleted);
        assert!(!mismatch.conflict);
        assert!(vault.join("pages/old_topic.md").exists());

        // Matching confirm deletes file, reports 1 broken backlink, and cleans logseq.toml.
        let ok = rt
            .handle_outliner_delete_page(srx_proto::OutlinerDeletePageReq {
                vault_root: vault_str,
                rel_path: "pages/old_topic.md".to_owned(),
                expected_blake3: src_hash,
                confirm_title: "Old Topic".to_owned(),
            })
            .unwrap_or_else(|e| panic!("ok delete: {e}"));
        assert!(ok.deleted);
        assert!(!ok.conflict);
        assert_eq!(ok.broken_backlink_count, 1);
        assert!(!vault.join("pages/old_topic.md").exists());
        let cfg = std::fs::read_to_string(vault.join(".srx/logseq.toml")).unwrap_or_default();
        assert!(!cfg.contains("default_home"));
        assert!(!cfg.contains("old_topic"));
        assert!(cfg.contains("arch"));

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn outliner_rename_page_keeps_it_in_favorites_and_default_home() {
        let root = std::env::temp_dir().join(format!(
            "srxd-rename-favorite-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let vault = root.join("vault");
        for dir in ["pages", ".srx"] {
            std::fs::create_dir_all(vault.join(dir)).unwrap_or_else(|e| panic!("mkdir {dir}: {e}"));
        }
        let cfg = vault.join(".srx/logseq.toml");
        std::fs::write(
            &cfg,
            "[outliner]\ndefault_home = \"Old Topic\"\nfavorites = [\"a, b\", \"old_topic\", \"arch\"]\npages_directory = \"pages\"\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));
        let src = "title:: Old Topic\n- Body\n";
        std::fs::write(vault.join("pages/old_topic.md"), src)
            .unwrap_or_else(|e| panic!("write src: {e}"));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(root.join("state"), vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));
        let resp = rt
            .handle_outliner_rename_page(srx_proto::OutlinerRenamePageReq {
                vault_root: vault.to_string_lossy().into_owned(),
                old_rel_path: "pages/old_topic.md".to_owned(),
                new_rel_path: "pages/project___new topic.md".to_owned(),
                old_title: "Old Topic".to_owned(),
                new_title: "Project/New Topic".to_owned(),
                expected_blake3: *blake3::hash(src.as_bytes()).as_bytes(),
            })
            .unwrap_or_else(|e| panic!("rename: {e}"));
        assert!(!resp.conflict);
        assert_eq!(
            std::fs::read_to_string(&cfg).unwrap_or_default(),
            "[outliner]\ndefault_home = \"project/new topic\"\nfavorites = [\"a, b\", \"project/new topic\", \"arch\"]\npages_directory = \"pages\"\n"
        );

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn outliner_rename_and_delete_find_links_in_a_vault_with_more_than_512_notes() {
        let root = std::env::temp_dir().join(format!(
            "srxd-links-many-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let vault = root.join("vault");
        for dir in ["pages", "journals", ".srx"] {
            std::fs::create_dir_all(vault.join(dir)).unwrap_or_else(|e| panic!("mkdir {dir}: {e}"));
        }
        std::fs::write(vault.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(root.join("state"), vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));
        let src = "- Body\n";
        std::fs::write(vault.join("pages/old.md"), src)
            .unwrap_or_else(|e| panic!("write src: {e}"));
        for i in 0..520 {
            std::fs::write(vault.join(format!("journals/n{i}.md")), "- [[Old]]\n")
                .unwrap_or_else(|e| panic!("write note {i}: {e}"));
        }
        let vault_str = vault.to_string_lossy().into_owned();
        let renamed = rt
            .handle_outliner_rename_page(srx_proto::OutlinerRenamePageReq {
                vault_root: vault_str.clone(),
                old_rel_path: "pages/old.md".to_owned(),
                new_rel_path: "pages/new.md".to_owned(),
                old_title: "Old".to_owned(),
                new_title: "New".to_owned(),
                expected_blake3: *blake3::hash(src.as_bytes()).as_bytes(),
            })
            .unwrap_or_else(|e| panic!("rename: {e}"));
        assert_eq!(renamed.updated_files, 520);

        let deleted = rt
            .handle_outliner_delete_page(srx_proto::OutlinerDeletePageReq {
                vault_root: vault_str,
                rel_path: "pages/new.md".to_owned(),
                expected_blake3: renamed.new_blake3,
                confirm_title: "new".to_owned(),
            })
            .unwrap_or_else(|e| panic!("delete: {e}"));
        assert_eq!(deleted.broken_backlink_count, 520);

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn outliner_rename_and_delete_cover_nested_custom_dirs_mixed_case_and_skip_symlinks() {
        let root = std::env::temp_dir().join(format!(
            "srxd-outliner-nested-test-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let vault = root.join("vault");
        let outside = root.join("outside");
        for dir in [
            vault.join(".srx"),
            vault.join("notes/kb/a/b/c/d"),
            vault.join("daily/2026/01"),
            vault.join("scratch"),
            outside.clone(),
        ] {
            std::fs::create_dir_all(&dir)
                .unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        }
        std::fs::write(vault.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        std::fs::write(
            vault.join(".srx/logseq.toml"),
            "[outliner]\npages_directory = \"notes/kb\"\njournals_directory = \"daily\"\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));

        let old_src = "title:: Old\n- Body\n";
        std::fs::write(vault.join("notes/kb/old.md"), old_src)
            .unwrap_or_else(|e| panic!("write old: {e}"));
        std::fs::write(vault.join("notes/kb/a/b/c/d/ref.MD"), "- See [[Old]]\n")
            .unwrap_or_else(|e| panic!("write nested MD: {e}"));
        std::fs::write(vault.join("daily/2026/01/log.Org"), "* See [[Old]]\n")
            .unwrap_or_else(|e| panic!("write journal Org: {e}"));
        std::fs::write(vault.join("scratch/outside.md"), "- Keep [[Old]]\n")
            .unwrap_or_else(|e| panic!("write outside.md: {e}"));

        let sym_target = outside.join("linked.md");
        let sym_dir_target = outside.join("linked_dir");
        std::fs::create_dir_all(&sym_dir_target)
            .unwrap_or_else(|e| panic!("mkdir sym_dir_target: {e}"));
        std::fs::write(&sym_target, "- Keep symlink [[Old]]\n")
            .unwrap_or_else(|e| panic!("write sym_target: {e}"));
        std::fs::write(sym_dir_target.join("in_sym.md"), "- Keep dirlink [[Old]]\n")
            .unwrap_or_else(|e| panic!("write in_sym: {e}"));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&sym_target, vault.join("notes/kb/sym.md"))
                .unwrap_or_else(|e| panic!("symlink file: {e}"));
            std::os::unix::fs::symlink(&sym_dir_target, vault.join("notes/kb/symdir"))
                .unwrap_or_else(|e| panic!("symlink dir: {e}"));
        }

        let rt = DaemonRuntime::open(DaemonConfig::zero_config(root.join("state"), vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));
        let vault_str = vault.to_string_lossy().into_owned();
        let renamed = rt
            .handle_outliner_rename_page(srx_proto::OutlinerRenamePageReq {
                vault_root: vault_str.clone(),
                old_rel_path: "notes/kb/old.md".to_owned(),
                new_rel_path: "notes/kb/new.md".to_owned(),
                old_title: "Old".to_owned(),
                new_title: "New".to_owned(),
                expected_blake3: *blake3::hash(old_src.as_bytes()).as_bytes(),
            })
            .unwrap_or_else(|e| panic!("rename: {e}"));
        assert_eq!(renamed.updated_files, 2);
        assert_eq!(
            std::fs::read_to_string(vault.join("notes/kb/a/b/c/d/ref.MD")).unwrap_or_default(),
            "- See [[New]]\n"
        );
        assert_eq!(
            std::fs::read_to_string(vault.join("daily/2026/01/log.Org")).unwrap_or_default(),
            "* See [[New]]\n"
        );
        assert_eq!(
            std::fs::read_to_string(vault.join("scratch/outside.md")).unwrap_or_default(),
            "- Keep [[Old]]\n"
        );
        assert_eq!(
            std::fs::read_to_string(&sym_target).unwrap_or_default(),
            "- Keep symlink [[Old]]\n"
        );
        assert_eq!(
            std::fs::read_to_string(sym_dir_target.join("in_sym.md")).unwrap_or_default(),
            "- Keep dirlink [[Old]]\n"
        );

        let deleted = rt
            .handle_outliner_delete_page(srx_proto::OutlinerDeletePageReq {
                vault_root: vault_str,
                rel_path: "notes/kb/new.md".to_owned(),
                expected_blake3: renamed.new_blake3,
                confirm_title: "New".to_owned(),
            })
            .unwrap_or_else(|e| panic!("delete: {e}"));
        assert!(deleted.deleted);
        assert_eq!(deleted.broken_backlink_count, 2);

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn outliner_rename_page_handles_non_ascii_first_lines_without_panic() {
        // The title check cuts the line inside a multi-byte character. Without a title line, the
        // text of the page must not change.
        let root = std::env::temp_dir().join(format!(
            "srxd-rename-utf8-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let vault = root.join("vault");
        std::fs::create_dir_all(vault.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(root.join("state"), vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));
        for (ext, text) in [
            ("md", "# 2026年の計画\n- body\n"),
            ("org", "*あいうえお\n* body\n"),
        ] {
            let (old, new) = (format!("pages/plan.{ext}"), format!("pages/schedule.{ext}"));
            std::fs::write(vault.join(&old), text).unwrap_or_else(|e| panic!("write {old}: {e}"));
            let resp = rt
                .handle_outliner_rename_page(srx_proto::OutlinerRenamePageReq {
                    vault_root: vault.to_string_lossy().into_owned(),
                    old_rel_path: old.clone(),
                    new_rel_path: new.clone(),
                    old_title: "plan".to_owned(),
                    new_title: "schedule".to_owned(),
                    expected_blake3: *blake3::hash(text.as_bytes()).as_bytes(),
                })
                .unwrap_or_else(|e| panic!("rename {old}: {e}"));
            assert!(!resp.conflict, "{old}");
            assert!(!vault.join(&old).exists(), "{old}");
            assert_eq!(
                std::fs::read_to_string(vault.join(&new)).unwrap_or_default(),
                text
            );
        }
        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn handle_whiteboard_and_pdf_annotation_enforce_cas_secrets_caps_and_pdf_immutability() {
        let root = std::env::temp_dir().join(format!(
            "srxd-sidecar-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let vault = root.join("vault");
        let assets = vault.join("assets");
        std::fs::create_dir_all(&assets).unwrap_or_else(|e| panic!("mkdir assets: {e}"));
        let pdf_bytes = b"%PDF-1.7 immutable test bytes\n";
        let pdf_path = assets.join("paper.pdf");
        std::fs::write(&pdf_path, pdf_bytes).unwrap_or_else(|e| panic!("write pdf: {e}"));
        let orig_pdf_hash = *blake3::hash(pdf_bytes).as_bytes();

        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));
        let vault_str = vault.to_string_lossy().into_owned();
        let empty_hash = *blake3::hash(b"").as_bytes();

        // Missing whiteboard returns exists=false and empty digest.
        let loaded = rt
            .handle_whiteboard_load(srx_proto::WhiteboardLoadReq {
                vault_root: vault_str.clone(),
                slug: "arch".to_owned(),
            })
            .unwrap_or_else(|e| panic!("load missing wb: {e}"));
        assert!(!loaded.exists);
        assert_eq!(loaded.blake3, empty_hash);

        let board_yaml = "version: 1\ntitle: \"Arch\"\nshapes:\n  - id: \"s1\"\n    kind: rect\n";
        let patched = rt
            .handle_whiteboard_patch(srx_proto::WhiteboardPatchReq {
                vault_root: vault_str.clone(),
                slug: "arch".to_owned(),
                expected_blake3: empty_hash,
                yaml_body: board_yaml.to_owned(),
            })
            .unwrap_or_else(|e| panic!("patch wb: {e}"));
        assert!(!patched.conflict);
        assert!(!patched.secret_blocked);
        assert_eq!(patched.shape_count, 1);

        // Stale CAS conflicts without overwriting.
        let conflict = rt
            .handle_whiteboard_patch(srx_proto::WhiteboardPatchReq {
                vault_root: vault_str.clone(),
                slug: "arch".to_owned(),
                expected_blake3: empty_hash,
                yaml_body: "version: 1\ntitle: \"Stale\"\nshapes: []\n".to_owned(),
            })
            .unwrap_or_else(|e| panic!("conflict wb: {e}"));
        assert!(conflict.conflict);
        assert_eq!(conflict.new_blake3, patched.new_blake3);

        // Secret inside board YAML is blocked cleanly.
        let secret = rt
            .handle_whiteboard_patch(srx_proto::WhiteboardPatchReq {
                vault_root: vault_str.clone(),
                slug: "arch".to_owned(),
                expected_blake3: patched.new_blake3,
                yaml_body: "version: 1\ntitle: \"token ghp_1234567890abcdef1234567890abcdef1234\"\nshapes: []\n".to_owned(),
            })
            .unwrap_or_else(|e| panic!("secret wb: {e}"));
        assert!(secret.secret_blocked);

        // PDF annotation sidecar upsert succeeds while source PDF bytes remain immutable.
        let annot_yaml = "version: 1\npdf_stem: \"paper\"\nannotations:\n  - id: \"a1\"\n    page: 1\n    kind: highlight\n";
        let pdf_up = rt
            .handle_pdf_annotation_upsert(srx_proto::PdfAnnotationUpsertReq {
                vault_root: vault_str.clone(),
                pdf_stem: "paper".to_owned(),
                expected_blake3: empty_hash,
                yaml_body: annot_yaml.to_owned(),
            })
            .unwrap_or_else(|e| panic!("pdf upsert: {e}"));
        assert!(!pdf_up.conflict);
        assert!(!pdf_up.secret_blocked);
        assert_eq!(pdf_up.annotation_count, 1);

        let pdf_list = rt
            .handle_pdf_annotation_list(srx_proto::PdfAnnotationListReq {
                vault_root: vault_str.clone(),
                pdf_stem: "paper".to_owned(),
            })
            .unwrap_or_else(|e| panic!("pdf list: {e}"));
        assert!(pdf_list.exists);
        assert_eq!(pdf_list.blake3, pdf_up.new_blake3);

        let after_pdf = std::fs::read(&pdf_path).unwrap_or_else(|e| panic!("read pdf: {e}"));
        assert_eq!(*blake3::hash(&after_pdf).as_bytes(), orig_pdf_hash);

        // Traversal, SVG, and oversized payloads are rejected.
        assert!(matches!(
            rt.handle_whiteboard_load(srx_proto::WhiteboardLoadReq {
                vault_root: vault_str.clone(),
                slug: "../escape".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_whiteboard_patch(srx_proto::WhiteboardPatchReq {
                vault_root: vault_str,
                slug: "evil".to_owned(),
                expected_blake3: empty_hash,
                yaml_body: "version: 1\ntitle: \"<svg/>\"\nshapes: []\n".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v040_outliner_daemon_rpc_dispatch_and_plane_isolation() {
        assert!(DaemonRuntime::DAEMON_SUPPORTED_CAPS.contains(CapFlags::OUTLINER_V4_EXT));

        let root = std::env::temp_dir().join(format!(
            "srxd-v040-outliner-e2e-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let vault = root.join("vault");
        let assets = vault.join("assets");
        std::fs::create_dir_all(&assets).unwrap_or_else(|e| panic!("mkdir assets: {e}"));
        std::fs::write(assets.join("spec.pdf"), b"%PDF-1.7 e2e\n")
            .unwrap_or_else(|e| panic!("write pdf: {e}"));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, vault.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"));

        // Worker plane must be rejected for every v0.4.0 outliner opcode (0x0818..=0x081F).
        for opcode in [
            CMD_GRAPH_DATALOG_QUERY,
            CMD_SRS_DUE_LIST,
            CMD_SRS_RECORD_REVIEW,
            CMD_GRAPH_FORCE_LAYOUT,
            CMD_WHITEBOARD_LOAD,
            CMD_WHITEBOARD_PATCH,
            CMD_PDF_ANNOTATION_LIST,
            CMD_PDF_ANNOTATION_UPSERT,
        ] {
            let env = RpcEnvelope {
                proto_version: DAEMON_PROTO_VERSION,
                kind: opcode,
                body_bytes: Vec::new(),
                ext_bytes: Vec::new(),
            };
            assert!(
                matches!(
                    rt.handle_rpc(SocketPlane::Worker, &env),
                    Err(DaemonError::UnauthorizedPlane(k)) if k == opcode
                ),
                "expected UnauthorizedPlane for {opcode:#06x}"
            );
        }

        let vault_str = vault.to_string_lossy().into_owned();
        let empty_hash = *blake3::hash(b"").as_bytes();

        // Client plane round-trip: whiteboard load -> patch -> load.
        let load_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_WHITEBOARD_LOAD,
            body_bytes: serde_json::to_vec(&srx_proto::WhiteboardLoadReq {
                vault_root: vault_str.clone(),
                slug: "e2e".to_owned(),
            })
            .unwrap_or_default(),
            ext_bytes: Vec::new(),
        };
        let (load_bytes, is_err) = rt
            .handle_rpc(SocketPlane::Client, &load_env)
            .unwrap_or_else(|e| panic!("wb load rpc: {e}"));
        assert!(!is_err);
        let loaded: srx_proto::WhiteboardLoadResp =
            serde_json::from_slice(&load_bytes).unwrap_or_else(|e| panic!("decode wb load: {e}"));
        assert!(!loaded.exists);
        assert_eq!(loaded.blake3, empty_hash);

        let patch_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_WHITEBOARD_PATCH,
            body_bytes: serde_json::to_vec(&srx_proto::WhiteboardPatchReq {
                vault_root: vault_str.clone(),
                slug: "e2e".to_owned(),
                expected_blake3: empty_hash,
                yaml_body: "version: 1\ntitle: \"E2E\"\nshapes:\n  - id: \"s1\"\n    kind: rect\n"
                    .to_owned(),
            })
            .unwrap_or_default(),
            ext_bytes: Vec::new(),
        };
        let (patch_bytes, is_err) = rt
            .handle_rpc(SocketPlane::Client, &patch_env)
            .unwrap_or_else(|e| panic!("wb patch rpc: {e}"));
        assert!(!is_err);
        let patched: srx_proto::WhiteboardPatchResp =
            serde_json::from_slice(&patch_bytes).unwrap_or_else(|e| panic!("decode wb patch: {e}"));
        assert!(!patched.conflict && !patched.secret_blocked && patched.shape_count == 1);

        // Client plane round-trip: PDF annotation upsert -> list.
        let pdf_up_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_PDF_ANNOTATION_UPSERT,
            body_bytes: serde_json::to_vec(&srx_proto::PdfAnnotationUpsertReq {
                vault_root: vault_str.clone(),
                pdf_stem: "spec".to_owned(),
                expected_blake3: empty_hash,
                yaml_body: "version: 1\npdf_stem: \"spec\"\nannotations:\n  - id: \"a1\"\n    page: 1\n    kind: highlight\n"
                    .to_owned(),
            })
            .unwrap_or_default(),
            ext_bytes: Vec::new(),
        };
        let (up_bytes, is_err) = rt
            .handle_rpc(SocketPlane::Client, &pdf_up_env)
            .unwrap_or_else(|e| panic!("pdf upsert rpc: {e}"));
        assert!(!is_err);
        let up: srx_proto::PdfAnnotationUpsertResp =
            serde_json::from_slice(&up_bytes).unwrap_or_else(|e| panic!("decode pdf up: {e}"));
        assert!(!up.conflict && !up.secret_blocked && up.annotation_count == 1);

        let pdf_list_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_PDF_ANNOTATION_LIST,
            body_bytes: serde_json::to_vec(&srx_proto::PdfAnnotationListReq {
                vault_root: vault_str,
                pdf_stem: "spec".to_owned(),
            })
            .unwrap_or_default(),
            ext_bytes: Vec::new(),
        };
        let (list_bytes, is_err) = rt
            .handle_rpc(SocketPlane::Client, &pdf_list_env)
            .unwrap_or_else(|e| panic!("pdf list rpc: {e}"));
        assert!(!is_err);
        let list: srx_proto::PdfAnnotationListResp =
            serde_json::from_slice(&list_bytes).unwrap_or_else(|e| panic!("decode pdf list: {e}"));
        assert!(list.exists);
        assert_eq!(list.blake3, up.new_blake3);

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(srx_proto::is_invisible_or_control)
}

fn is_blocked_vscode_ide_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.starts_with("terminal.integrated.env.")
        || lower.starts_with("terminal.integrated.shell")
        || lower.starts_with("terminal.integrated.defaultprofile")
        || lower.starts_with("terminal.integrated.profiles.")
        || lower.starts_with("terminal.integrated.automationprofile")
        || lower.starts_with("security.")
        || lower.starts_with("telemetry.")
        || lower.starts_with("extensions.")
        || lower.starts_with("http.proxy")
        || lower.starts_with("mcp.")
        || lower.starts_with("remote.")
        || matches!(
            lower.as_str(),
            "files.autoguessencoding"
                | "task.allowautomatictasks"
                | "agent.always_allow_tool_actions"
                | "chat.tools.autoapprove"
                | "github.copilot.chat.agent.autofix"
                | "git.path"
                | "git.sshcommand"
                | "python.defaultinterpreterpath"
                | "rust-analyzer.server.path"
                | "eslint.runtime"
                | "typescript.tsdk"
                | "php.validate.executablepath"
                | "npm.scriptexploreraction"
        )
}

fn sanitize_ide_import_key(raw: &str, max_bytes: usize) -> String {
    let stripped: String = raw
        .chars()
        .filter(|&c| !srx_proto::is_invisible_or_control(c))
        .collect();
    let (redacted, _) = LinearSecretMatcher::new().redact(&stripped);
    let mut out = String::new();
    for ch in redacted.trim().chars() {
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod inline_edit_tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("srxd-inline-edit-{label}-{}", uuid::Uuid::now_v7()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn start_req(file_path: &str, prompt: &str, context_window: &str) -> InlineEditStartReq {
        let hash = blake3::hash(context_window.as_bytes()).to_hex().to_string();
        InlineEditStartReq {
            file_path: file_path.to_owned(),
            base_rev: 3,
            line_start: 1,
            line_end: 2,
            context_window: context_window.to_owned(),
            context_blake3_hex: hash,
            prompt: prompt.to_owned(),
            provenance: InlineEditProvenanceKind::HumanApproved,
        }
    }

    #[test]
    fn inline_edit_rpc_lifecycle_redacts_audits_and_denies_worker_plane() -> Result<(), DaemonError>
    {
        let root = temp_dir("lifecycle");
        let state = root.join("state");
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).map_err(|e| DaemonError::Io(e.to_string()))?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, ws))?;

        assert!(DaemonRuntime::DAEMON_SUPPORTED_CAPS.contains(CapFlags::INLINE_EDIT_V1));

        // Worker plane is rejected for all three opcodes.
        let req = start_req(
            "src/lib.rs",
            "refactor using sk-ant-api03-1234567890abcdefghij1234567890abcdefghij",
            "pub fn demo() {}\n",
        );
        assert!(matches!(
            rt.handle_inline_edit_start(SocketPlane::Worker, &req),
            Err(DaemonError::UnauthorizedPlane(CMD_INLINE_EDIT_START))
        ));

        // Client plane succeeds, redacts secrets, and writes an audit row.
        let resp = rt.handle_inline_edit_start(SocketPlane::Client, &req)?;
        assert!(resp.accepted);
        assert!(resp.redacted_count >= 1);
        assert!(!resp.change_id.is_empty());
        assert!(!resp.audit_event_id.is_empty());
        assert!(rt.verify_audit_chain()? >= 1);

        // Chunk accepts monotonic seq 0 then rejects duplicate seq 0.
        let c0 = rt.handle_inline_edit_chunk(
            SocketPlane::Client,
            &InlineEditChunkReq {
                change_id: resp.change_id.clone(),
                seq: 0,
                chunk: "/// Doc\n".to_owned(),
                is_final: false,
            },
        )?;
        assert!(c0.accepted);
        assert_eq!(c0.total_bytes, 8);
        assert!(
            rt.handle_inline_edit_chunk(
                SocketPlane::Client,
                &InlineEditChunkReq {
                    change_id: resp.change_id.clone(),
                    seq: 0,
                    chunk: "dup".to_owned(),
                    is_final: false,
                },
            )
            .is_err()
        );
        assert!(matches!(
            rt.handle_inline_edit_chunk(
                SocketPlane::Worker,
                &InlineEditChunkReq {
                    change_id: resp.change_id.clone(),
                    seq: 1,
                    chunk: "x".to_owned(),
                    is_final: true,
                },
            ),
            Err(DaemonError::UnauthorizedPlane(CMD_INLINE_EDIT_CHUNK))
        ));

        // Cancel stops subsequent chunks.
        let cancel = rt.handle_inline_edit_cancel(
            SocketPlane::Client,
            &InlineEditCancelReq {
                change_id: resp.change_id.clone(),
                reason: Some("user canceled".to_owned()),
            },
        )?;
        assert!(cancel.canceled);
        assert!(
            rt.handle_inline_edit_chunk(
                SocketPlane::Client,
                &InlineEditChunkReq {
                    change_id: resp.change_id,
                    seq: 1,
                    chunk: "late".to_owned(),
                    is_final: true,
                },
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn inline_edit_rejects_bad_hash_and_forbids_agent_blob_pointer() -> Result<(), DaemonError> {
        let root = temp_dir("policy");
        let state = root.join("state");
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).map_err(|e| DaemonError::Io(e.to_string()))?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, ws))?;

        let mut bad_hash = start_req("src/lib.rs", "doc", "fn a() {}");
        bad_hash.context_blake3_hex = "a".repeat(64);
        assert!(
            rt.handle_inline_edit_start(SocketPlane::Client, &bad_hash)
                .is_err()
        );

        let mut blob_agent = start_req(".srx/blobs/pointer.toml", "overwrite", "x = 1\n");
        blob_agent.provenance = InlineEditProvenanceKind::AgentProposed;
        let denied = rt.handle_inline_edit_start(SocketPlane::Client, &blob_agent)?;
        assert!(!denied.accepted);
        assert!(denied.deny_reason.is_some());

        for bad_path in [
            "../escape.rs",
            "/etc/passwd",
            "src\\lib.rs",
            "src/lib.rs ",
            "src/foo/../../.srx/blobs/pointer.toml",
            "src/\u{E0041}lib.rs",
        ] {
            let bad = start_req(bad_path, "doc", "fn a() {}");
            assert!(
                matches!(
                    rt.handle_inline_edit_start(SocketPlane::Client, &bad),
                    Err(DaemonError::BadRequest(_))
                ),
                "expected BadRequest for file_path {bad_path:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn strict_sidecar_validation_rejects_obfuscated_xss_anchors_bad_color_traversal_and_symlinks()
    -> Result<(), DaemonError> {
        let valid_wb = "version: 1\ntitle: \"Arch\"\nshapes:\n  - id: \"s1\"\n    kind: rect\n    x_bp: 100\n    y_bp: 200\n    w_bp: 500\n    h_bp: 300\n    label: \"Node\"\n    target: \"\"\n";
        assert_eq!(
            DaemonRuntime::validate_and_count_sidecar_yaml(
                valid_wb,
                2 * 1024 * 1024,
                2_000,
                "whiteboard"
            )?,
            1
        );
        for bad_wb in [
            "version: 1\ntitle: \"<\u{200B}svg/>\"\nshapes: []\n",
            "version: 1\ntitle: &a \"x\"\nshapes: []\n",
            "version: 1\ntitle: \"ok\"\nshapes:\n  - id: \"s1\"\n    kind: rect\n    color: \"red;url(x)\"\n",
            "version: 1\ntitle: \"ok\"\nshapes:\n  - id: \"s1\"\n    kind: page_embed\n    target: \"../../.env\"\n",
            "version: 0\ntitle: \"ok\"\nshapes: []\n",
        ] {
            assert!(
                DaemonRuntime::validate_and_count_sidecar_yaml(
                    bad_wb,
                    2 * 1024 * 1024,
                    2_000,
                    "whiteboard"
                )
                .is_err(),
                "expected reject for whiteboard yaml: {bad_wb:?}"
            );
        }
        let bad_pdf_page = "version: 1\npdf_stem: \"paper\"\nannotations:\n  - id: \"a1\"\n    page: 0\n    kind: highlight\n    color: \"#fde047\"\n";
        assert!(
            DaemonRuntime::validate_and_count_sidecar_yaml(
                bad_pdf_page,
                1024 * 1024,
                1_000,
                "pdf annotation sidecar"
            )
            .is_err()
        );
        #[cfg(unix)]
        {
            let root = std::env::temp_dir().join(format!("srxd-sc-sym-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let outside = root.join("outside");
            let vault = root.join("vault");
            std::fs::create_dir_all(&outside).map_err(|e| DaemonError::Io(e.to_string()))?;
            std::fs::create_dir_all(&vault).map_err(|e| DaemonError::Io(e.to_string()))?;
            std::os::unix::fs::symlink(&outside, vault.join("whiteboards"))
                .map_err(|e| DaemonError::Io(e.to_string()))?;
            let confined =
                ConfinedDir::open(&vault).map_err(|e| DaemonError::BadRequest(e.to_string()))?;
            assert!(
                DaemonRuntime::read_confined_sidecar(
                    &confined,
                    &vault.to_string_lossy(),
                    "whiteboards/a.srx-board.yaml",
                    1024
                )
                .is_err()
            );
            let _ = std::fs::remove_dir_all(&root);
        }
        Ok(())
    }

    #[test]
    fn capflags_assurance_v1_in_daemon_caps() {
        assert!(DaemonRuntime::DAEMON_SUPPORTED_CAPS.contains(CapFlags::ASSURANCE_V1));
        assert_eq!(CapFlags::ASSURANCE_V1.bits(), 1u64 << 49);
    }

    #[test]
    fn liveness_cache_hits_without_rerun() -> Result<(), Box<dyn std::error::Error>> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let base =
            std::env::temp_dir().join(format!("srxd-liveness-{}-{stamp}", std::process::id()));
        let state = base.join("state");
        let ws = base.join("ws");
        std::fs::create_dir_all(&state)?;
        std::fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, ws))?;

        let mut runs = 0u32;
        let bin_sha = [0x11u8; 32];
        let rp1 = [0x22u8; 32];
        let rp2 = [0x33u8; 32];
        let (ok1, _, dig1, hit1) =
            rt.lookup_or_record_liveness("srx-verify", bin_sha, rp1, || {
                runs += 1;
                (true, "ok".to_owned())
            })?;
        let (ok2, _, dig2, hit2) =
            rt.lookup_or_record_liveness("srx-verify", bin_sha, rp1, || {
                runs += 1;
                (true, "should-not-run".to_owned())
            })?;
        assert!(ok1 && ok2 && !hit1 && hit2);
        assert_eq!(dig1, dig2);
        assert_eq!(runs, 1);

        let (_, _, dig3, hit3) =
            rt.lookup_or_record_liveness("srx-verify", bin_sha, rp2, || {
                runs += 1;
                (true, "ok-2".to_owned())
            })?;
        assert!(!hit3);
        assert_ne!(dig1, dig3);
        assert_eq!(runs, 2);

        // FIFO eviction past MAX_LIVENESS_CACHE_ENTRIES (64).
        for i in 0..MAX_LIVENESS_CACHE_ENTRIES {
            let mut sha = [0u8; 32];
            sha[0] = i as u8;
            sha[1] = 1;
            let _ =
                rt.lookup_or_record_liveness("srx-verify", sha, rp1, || (true, "ok".to_owned()))?;
        }
        let (_, _, _, hit_after_evict) =
            rt.lookup_or_record_liveness("srx-verify", bin_sha, rp1, || {
                runs += 1;
                (true, "rerun".to_owned())
            })?;
        assert!(!hit_after_evict);
        assert_eq!(runs, 3);

        // CMD_AUDIT_ENVELOPE srx_assure_v1 routing into audit_outbox + drain_outbox + 8 KiB cap.
        let valid_payload = serde_json::json!({
            "srx_assure_v1": {
                "schema_ver": 1,
                "control_id": "SRX-ASSURE-06",
                "outcome": "pass",
                "tree_oid": null,
                "liveness_digest_hex": dig1,
            }
        })
        .to_string();
        let seq = rt.append_llm_audit_envelope("PolicyDecision", &valid_payload, None, 100)?;
        assert!(seq >= 1);
        let drained = rt.drain_outbox()?;
        assert!(drained >= 1);

        let oversized = format!(
            r#"{{"srx_assure_v1":{{"schema_ver":1,"control_id":"SRX-ASSURE-06","outcome":"pass","pad":"{}"}}}}"#,
            "x".repeat(srx_kernel::MAX_ASSURANCE_EXT_JCS_BYTES)
        );
        assert!(
            rt.append_llm_audit_envelope("srx_assure_v1", &oversized, None, 101)
                .is_err()
        );

        drop(rt);
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn adr0034_srxd_lib_unicode_guards_cover_fillers_separators_and_tag_chars() {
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
                validate_org_scope(&format!("org-{ch}-a")).is_err(),
                "validate_org_scope missed U+{:04X}",
                ch as u32
            );
            assert!(
                has_editor_forbidden_chars(&format!("doc{ch}x")),
                "has_editor_forbidden_chars missed U+{:04X}",
                ch as u32
            );
            assert!(
                DaemonRuntime::has_unsafe_plugin_chars(&format!("plug{ch}x")),
                "has_unsafe_plugin_chars missed U+{:04X}",
                ch as u32
            );
            assert!(
                has_control_or_bidi(&format!("val{ch}x")),
                "has_control_or_bidi missed U+{:04X}",
                ch as u32
            );
        }
        assert!(validate_org_scope("org-clean").is_ok());
        assert!(!has_editor_forbidden_chars("src/lib.rs"));
        assert!(!DaemonRuntime::has_unsafe_plugin_chars("hub/plugin"));
        assert!(!has_control_or_bidi("ok"));
        assert_eq!(
            sanitize_ide_import_key("editor.tab\u{3164}\u{FFA0}\u{202E}\u{E0061}Size", 64),
            "editor.tabSize"
        );
    }

    #[test]
    fn protocol_surface_rpc_roundtrips_clamps_trust_and_clears_lsp() -> Result<(), DaemonError> {
        let root = std::env::temp_dir().join(format!(
            "srxd-protocol-surface-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let vault = root.join("vault");
        std::fs::create_dir_all(&vault).map_err(|e| DaemonError::Io(e.to_string()))?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, vault))?;

        let ingest_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_PROTOCOL_SURFACE_INGEST,
            body_bytes: serde_json::to_vec(&srx_proto::ProtocolSurfaceIngestReq {
                a2a_task: Some(srx_proto::A2aTaskSummary {
                    id: "a2a-\u{202e}1".to_owned(),
                    context_id: "ctx".to_owned(),
                    status: srx_proto::A2aTaskStatus::Working,
                    trust_rank: srx_proto::TrustRank::OperatorSigned,
                    summary: "ok\x1b[31mmsg".to_owned(),
                }),
                ag_ui_event: Some(srx_proto::AgUiSurfaceEvent::RunStarted {
                    thread_id: "t1".to_owned(),
                    run_id: "r1".to_owned(),
                }),
                lsp_diag: Some(srx_proto::LspDiagSummary {
                    uri: "file:///a.rs".to_owned(),
                    line: 4,
                    character: 1,
                    severity: 9,
                    code: Some("E01".to_owned()),
                    message: "bad\u{200b}text".to_owned(),
                }),
            })
            .map_err(|e| DaemonError::Io(e.to_string()))?,
            ext_bytes: Vec::new(),
        };
        let (ingest_bytes, is_err) = rt.handle_rpc(SocketPlane::Client, &ingest_env)?;
        assert!(!is_err);
        let ingested: srx_proto::ProtocolSurfaceSnapshotResp =
            serde_json::from_slice(&ingest_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(ingested.state.a2a_tasks.len(), 1);
        assert_eq!(ingested.state.a2a_tasks[0].id, "a2a-1");
        assert_eq!(
            ingested.state.a2a_tasks[0].trust_rank,
            srx_proto::TrustRank::UntrustedExternal
        );
        assert_eq!(ingested.state.a2a_tasks[0].summary, "ok[31mmsg");
        assert_eq!(ingested.state.ag_ui_events.len(), 1);
        assert_eq!(ingested.state.lsp_diags.len(), 1);
        assert_eq!(ingested.state.lsp_diags[0].severity, 4);
        assert_eq!(ingested.state.lsp_diags[0].message, "badtext");

        let get_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_PROTOCOL_SURFACE_GET,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        let (get_bytes, is_err) = rt.handle_rpc(SocketPlane::Client, &get_env)?;
        assert!(!is_err);
        let snap: srx_proto::ProtocolSurfaceSnapshotResp =
            serde_json::from_slice(&get_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(snap, ingested);

        let clear_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_PROTOCOL_SURFACE_CLEAR_LSP,
            body_bytes: serde_json::to_vec(&srx_proto::ProtocolSurfaceClearLspReq {
                uri: "file:///a.rs".to_owned(),
            })
            .map_err(|e| DaemonError::Io(e.to_string()))?,
            ext_bytes: Vec::new(),
        };
        let (clear_bytes, is_err) = rt.handle_rpc(SocketPlane::Client, &clear_env)?;
        assert!(!is_err);
        let cleared: srx_proto::ProtocolSurfaceSnapshotResp =
            serde_json::from_slice(&clear_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert!(cleared.state.lsp_diags.is_empty());
        assert_eq!(cleared.state.a2a_tasks.len(), 1);

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn diag_bundle_reports_per_protocol_counters_and_evictions() -> Result<(), DaemonError> {
        let root = std::env::temp_dir().join(format!(
            "srxd-diag-proto-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let state = root.join("state");
        let vault = root.join("vault");
        std::fs::create_dir_all(&vault).map_err(|e| DaemonError::Io(e.to_string()))?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, vault))?;

        for i in 0..=srx_proto::MAX_SURFACE_A2A_TASKS {
            let env = RpcEnvelope {
                proto_version: DAEMON_PROTO_VERSION,
                kind: CMD_PROTOCOL_SURFACE_INGEST,
                body_bytes: serde_json::to_vec(&srx_proto::ProtocolSurfaceIngestReq {
                    a2a_task: Some(srx_proto::A2aTaskSummary {
                        id: format!("a2a-{i}"),
                        context_id: "ctx".to_owned(),
                        status: srx_proto::A2aTaskStatus::Working,
                        trust_rank: srx_proto::TrustRank::UntrustedExternal,
                        summary: "ok".to_owned(),
                    }),
                    ag_ui_event: (i == 0).then(|| srx_proto::AgUiSurfaceEvent::RunStarted {
                        thread_id: "t".to_owned(),
                        run_id: "r".to_owned(),
                    }),
                    lsp_diag: (i == 0).then(|| srx_proto::LspDiagSummary {
                        uri: "file:///c.rs".to_owned(),
                        line: 1,
                        character: 0,
                        severity: 2,
                        code: None,
                        message: "warn".to_owned(),
                    }),
                })
                .map_err(|e| DaemonError::Io(e.to_string()))?,
                ext_bytes: Vec::new(),
            };
            let (_, is_err) = rt.handle_rpc(SocketPlane::Client, &env)?;
            assert!(!is_err);
        }

        let diag_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_DIAG_BUNDLE,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        let (diag_bytes, is_err) = rt.handle_rpc(SocketPlane::Client, &diag_env)?;
        assert!(!is_err);
        let dto: DiagBundleDto =
            serde_json::from_slice(&diag_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        let counters = dto
            .protocol_counters
            .ok_or_else(|| DaemonError::Io("missing protocol_counters".to_owned()))?;
        for key in ["mcp", "lsp", "dap", "acp", "a2a", "ag_ui"] {
            assert!(counters.contains_key(key), "missing counter key {key}");
        }
        assert_eq!(
            counters["a2a"].connections_total,
            (srx_proto::MAX_SURFACE_A2A_TASKS + 1) as u64
        );
        assert_eq!(
            counters["a2a"].queue_depth,
            srx_proto::MAX_SURFACE_A2A_TASKS as u64
        );
        assert_eq!(counters["a2a"].dropped_total, 1);
        assert_eq!(counters["ag_ui"].connections_total, 1);
        assert_eq!(counters["ag_ui"].queue_depth, 1);
        assert_eq!(counters["lsp"].connections_total, 1);
        assert_eq!(counters["lsp"].queue_depth, 1);
        assert!(counters["acp"].connections_total >= 1);

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn interaction_queue_rpc_enforces_provenance_plane_secret_guard_and_cedar_forbid()
    -> Result<(), DaemonError> {
        let root = std::env::temp_dir().join(format!(
            "srxd-interaction-rpc-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let state = root.join("state");
        let vault = root.join("vault");
        std::fs::create_dir_all(&vault).map_err(|e| DaemonError::Io(e.to_string()))?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, vault))?;

        // 1. Enqueue MCP elicitation and verify authoritative provenance badge.
        let enq_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_INTERACTION_ENQUEUE,
            body_bytes: serde_json::to_vec(&srx_proto::InteractionEnqueueReq {
                id: "elicit-1".to_owned(),
                session_id: "sess-a".to_owned(),
                source: srx_proto::InteractionSource::McpElicitation {
                    server_name: "gh[spoof]".to_owned(),
                },
                tool_fingerprint: "fp-issue".to_owned(),
                summary: "confirm issue".to_owned(),
                cedar_forbidden: false,
                non_interactive: false,
            })
            .map_err(|e| DaemonError::Io(e.to_string()))?,
            ext_bytes: Vec::new(),
        };
        let (enq_bytes, is_err) = rt.handle_rpc(SocketPlane::Worker, &enq_env)?;
        assert!(!is_err);
        let enq_resp: srx_proto::InteractionItemResp =
            serde_json::from_slice(&enq_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(enq_resp.item.provenance_badge, "[MCP: ghspoof]");
        assert_eq!(enq_resp.item.status, srx_proto::InteractionStatus::Pending);

        // 2. Worker plane cannot decide interaction queue entries.
        let decide_worker_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_INTERACTION_DECIDE,
            body_bytes: serde_json::to_vec(&srx_proto::InteractionDecideReq {
                id: "elicit-1".to_owned(),
                decision: srx_proto::InteractionDecisionKind::AllowOnce,
                actor: "worker".to_owned(),
                non_interactive: false,
                answer_json: None,
            })
            .map_err(|e| DaemonError::Io(e.to_string()))?,
            ext_bytes: Vec::new(),
        };
        assert!(matches!(
            rt.handle_rpc(SocketPlane::Worker, &decide_worker_env),
            Err(DaemonError::UnauthorizedPlane(CMD_INTERACTION_DECIDE))
        ));

        // 3. Secret-bearing answer_json fails closed on Client plane.
        let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
        let secret_decide_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_INTERACTION_DECIDE,
            body_bytes: serde_json::to_vec(&srx_proto::InteractionDecideReq {
                id: "elicit-1".to_owned(),
                decision: srx_proto::InteractionDecisionKind::AllowOnce,
                actor: "operator".to_owned(),
                non_interactive: false,
                answer_json: Some(serde_json::json!({ "token": fake_gh }).to_string()),
            })
            .map_err(|e| DaemonError::Io(e.to_string()))?,
            ext_bytes: Vec::new(),
        };
        assert!(matches!(
            rt.handle_rpc(SocketPlane::Client, &secret_decide_env),
            Err(DaemonError::BadRequest(ref msg)) if msg.contains("interaction answer blocked")
        ));

        // 4. Clean AllowAlways mints a session+fingerprint grant.
        let ok_decide_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_INTERACTION_DECIDE,
            body_bytes: serde_json::to_vec(&srx_proto::InteractionDecideReq {
                id: "elicit-1".to_owned(),
                decision: srx_proto::InteractionDecisionKind::AllowAlways,
                actor: "operator".to_owned(),
                non_interactive: false,
                answer_json: Some(r#"{"confirm":true}"#.to_owned()),
            })
            .map_err(|e| DaemonError::Io(e.to_string()))?,
            ext_bytes: Vec::new(),
        };
        let (ok_bytes, is_err) = rt.handle_rpc(SocketPlane::Client, &ok_decide_env)?;
        assert!(!is_err);
        let ok_resp: srx_proto::InteractionItemResp =
            serde_json::from_slice(&ok_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(
            ok_resp.item.status,
            srx_proto::InteractionStatus::AllowedSessionGrant
        );

        // 5. Cedar forbid overrides the session grant.
        let forbid_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_INTERACTION_ENQUEUE,
            body_bytes: serde_json::to_vec(&srx_proto::InteractionEnqueueReq {
                id: "elicit-2".to_owned(),
                session_id: "sess-a".to_owned(),
                source: srx_proto::InteractionSource::CedarPolicy,
                tool_fingerprint: "fp-issue".to_owned(),
                summary: "forbidden".to_owned(),
                cedar_forbidden: true,
                non_interactive: false,
            })
            .map_err(|e| DaemonError::Io(e.to_string()))?,
            ext_bytes: Vec::new(),
        };
        let (forbid_bytes, is_err) = rt.handle_rpc(SocketPlane::Client, &forbid_env)?;
        assert!(!is_err);
        let forbid_resp: srx_proto::InteractionItemResp =
            serde_json::from_slice(&forbid_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(
            forbid_resp.item.status,
            srx_proto::InteractionStatus::DeniedCedarForbid
        );

        // 6. CMD_INTERACTION_LIST and CMD_DIAG_BUNDLE reflect queue + grant state.
        let list_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_INTERACTION_LIST,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        let (list_bytes, is_err) = rt.handle_rpc(SocketPlane::Client, &list_env)?;
        assert!(!is_err);
        let snap: srx_proto::InteractionQueueSnapshotResp =
            serde_json::from_slice(&list_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(snap.items.len(), 2);
        assert_eq!(snap.active_grants, 1);

        let diag_env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_DIAG_BUNDLE,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        let (diag_bytes, is_err) = rt.handle_rpc(SocketPlane::Client, &diag_env)?;
        assert!(!is_err);
        let dto: DiagBundleDto =
            serde_json::from_slice(&diag_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        let counters = dto
            .protocol_counters
            .ok_or_else(|| DaemonError::Io("missing protocol_counters".to_owned()))?;
        assert_eq!(counters["interaction"].connections_total, 2);
        assert_eq!(counters["interaction"].queue_depth, 0);

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn confinement_ack_record_rpc_persists_user_global_and_rejects_worker_plane()
    -> Result<(), DaemonError> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srxd-confinement-ack-{nanos}"));
        let state_dir = root.join("state");
        let ws_dir = root.join("ws");
        std::fs::create_dir_all(&state_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
        std::fs::create_dir_all(&ws_dir).map_err(|e| DaemonError::Io(e.to_string()))?;

        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, ws_dir))?;
        let req = srx_proto::ConfinementAckRecordReq {
            host_id: "mac-studio".to_owned(),
            os: "macos".to_owned(),
            backend_id: "seatbelt".to_owned(),
        };
        let body = serde_json::to_vec(&req).map_err(|e| DaemonError::Io(e.to_string()))?;
        let env = RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: CMD_CONFINEMENT_ACK_RECORD,
            body_bytes: body,
            ext_bytes: Vec::new(),
        };

        // Worker plane must be rejected.
        let worker_res = rt.handle_rpc(SocketPlane::Worker, &env);
        assert!(matches!(
            worker_res,
            Err(DaemonError::UnauthorizedPlane(CMD_CONFINEMENT_ACK_RECORD))
        ));

        // Client plane records a UserGlobal row and returns it.
        let (bytes, is_err) = rt.handle_rpc(SocketPlane::Client, &env)?;
        assert!(!is_err);
        let resp: srx_proto::ConfinementAckRecordResp =
            serde_json::from_slice(&bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(resp.host_id, "mac-studio");
        assert_eq!(resp.os, "macos");
        assert_eq!(resp.backend_id, "seatbelt");
        assert_eq!(resp.layer, "UserGlobal");
        assert!(resp.acknowledged_ns > 0);

        let stored = {
            let db = rt
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.get_best_effort_acknowledgment("mac-studio", "macos")
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        assert_eq!(
            stored.as_ref().map(|r| r.backend_id.as_str()),
            Some("seatbelt")
        );

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
