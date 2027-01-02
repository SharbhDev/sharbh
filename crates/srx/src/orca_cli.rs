//! Full ORCA-parity live CLI commands routed over `srxd` Unix sockets (`worktree`, `run`,
//! `task`, `worker`, `inbox`, `gate`, `session`, `approval`, `pair`).

use crate::client::{rpc_call, rpc_call_empty};
use crate::{default_state_dir, print_or_json};

fn parse_pair_device_id(raw: &str) -> Result<[u8; 16], String> {
    let parsed = uuid::Uuid::parse_str(raw.trim())
        .map_err(|e| format!("invalid paired device UUID '{raw}': {e}"))?;
    if parsed.is_nil() {
        return Err("paired device UUID must not be nil".to_owned());
    }
    Ok(*parsed.as_bytes())
}

fn resolve_state_dir(
    state_dir: Option<PathBuf>,
    global: Option<PathBuf>,
) -> Result<PathBuf, String> {
    let Some(dir) = state_dir.or(global) else {
        return Ok(default_state_dir());
    };
    let raw = dir.to_string_lossy();
    if dir.as_os_str().is_empty()
        || raw.trim().is_empty()
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || raw.chars().any(crate::audit::is_unsafe_path_char)
    {
        return Err(
            "invalid --state-dir: must be non-empty and free of '..' traversal, control, BiDi, or Tag characters"
                .to_owned(),
        );
    }
    Ok(dir)
}
use clap::Subcommand;
use serde::Serialize;
use srx_proto::{
    ApprovalDecideReq, CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_GATE_CREATE, CMD_GATE_LIST,
    CMD_GATE_RESOLVE, CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND, CMD_PAIR_APPROVE, CMD_PAIR_CREATE,
    CMD_PAIR_LIST, CMD_PAIR_REVOKE, CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE, CMD_SESSION_KILL,
    CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_SPAWN, CMD_SESSION_WRITE, CMD_TASK_CREATE,
    CMD_TASK_LIST, CMD_TASK_UPDATE, CMD_WORKER_DONE, CMD_WORKER_LIST, CMD_WORKER_START,
    CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST,
    CMD_WORKTREE_PR_DRAFT, CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE, CMD_WORKTREE_STATUS,
    CMD_WORKTREE_UPDATE_CARD, DispatchRecord, GateCreateReq, GateListReq, GateRecord,
    GateResolveReq, GateResolveResp, LiveSessionInfo, MailboxCheckReq, MailboxMessage,
    MailboxSendReq, OrchTaskStatus, PairApproveReq, PairCreateReq, PairRevokeReq,
    PairedDeviceRecord, PendingApprovalRecord, RunCreateReq, RunRecord, RunUpdateReq,
    SessionKillReq, SessionReadReq, SessionReadResp, SessionSpawnReq, SessionWriteReq, SocketPlane,
    TaskCreateReq, TaskListReq, TaskRecord, TaskUpdateReq, WorkerDoneReq, WorkerListReq,
    WorkerStartReq, WorktreeCardState, WorktreeCardUpdateReq, WorktreeCommitReq,
    WorktreeCommitResp, WorktreeCreateReq, WorktreeDiffReq, WorktreeDiffResp, WorktreePrDraftReq,
    WorktreePrDraftResp, WorktreePushReq, WorktreePushResp, WorktreeRecord, WorktreeRemoveReq,
    WorktreeStatusReq, WorktreeStatusResp,
};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum WorktreeAction {
    /// Create an isolated Git worktree card.
    Create {
        slug: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        cow: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List persisted worktree cards.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show live Git status for one worktree.
    Status {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Update the board state of a worktree card.
    Card {
        id: String,
        state: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a worktree directory and database row.
    Remove {
        id: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show bounded unified Git diff for one worktree.
    Diff {
        id: String,
        #[arg(long)]
        cached: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Commit changes inside a managed worktree (hooks disabled).
    Commit {
        id: String,
        #[arg(short = 'm', long)]
        message: String,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Push a worktree branch without --force (requires approval actor; blocked in AirgapLocal).
    Push {
        id: String,
        #[arg(long)]
        remote: Option<String>,
        #[arg(short = 'u', long)]
        set_upstream: bool,
        #[arg(long)]
        actor: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Draft a structured Pull Request summary offline for one worktree.
    PrDraft {
        id: String,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum RunAction {
    /// Create an orchestration run namespace.
    Create {
        name: String,
        #[arg(long)]
        worktree: Option<String>,
        #[arg(long)]
        max_depth: Option<u32>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List orchestration runs.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Update lifecycle status for one run (`active`, `stopped`, or `completed`).
    Update {
        id: String,
        status: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Stop an active orchestration run.
    Stop {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resume a stopped orchestration run.
    Resume {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Mark an orchestration run completed.
    Complete {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum TaskAction {
    /// Create a DAG task inside an orchestration run.
    Create {
        #[arg(long)]
        run: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        spec: String,
        #[arg(long = "dep")]
        deps: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Update status for one task.
    Update {
        id: String,
        status: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List tasks in one orchestration run.
    List {
        #[arg(long)]
        run: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum WorkerAction {
    /// Dispatch a worker for one task.
    Start {
        #[arg(long)]
        run: String,
        #[arg(long)]
        task: String,
        #[arg(long)]
        worktree: Option<String>,
        #[arg(long, default_value = "srx-agent")]
        agent: String,
        #[arg(long = "cmd")]
        command: Vec<String>,
        #[arg(long, default_value_t = 0)]
        parent_depth: u32,
        /// Route dispatch to a registered remote machine (`local` or machine ID/label).
        #[arg(long = "on")]
        target_server: Option<String>,
        /// Secret-scrubbed prompt injected into the worker's FIFO mailbox on dispatch.
        #[arg(long = "inject")]
        inject_prompt: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Settle a dispatched worker (requires both task and dispatch IDs).
    Done {
        #[arg(long)]
        task: String,
        #[arg(long)]
        dispatch: String,
        #[arg(long, default_value = "completed")]
        outcome: String,
        #[arg(long, default_value = "completed")]
        summary: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List worker dispatches for one run.
    List {
        #[arg(long)]
        run: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum InboxAction {
    /// Send a FIFO mailbox message (`@all`, `@idle`, or direct recipient).
    Send {
        #[arg(long)]
        run: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        body: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Read pending mailbox messages for a recipient.
    Check {
        #[arg(long)]
        run: String,
        #[arg(long = "as")]
        recipient: String,
        #[arg(long)]
        mark_read: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Send a question to a recipient and optionally wait for a matching reply.
    Ask {
        #[arg(long)]
        run: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        question: String,
        #[arg(long, default_value_t = 15)]
        timeout_secs: u64,
        #[arg(long)]
        no_wait: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum GateAction {
    /// Create a first-wins decision gate.
    Create {
        #[arg(long)]
        run: String,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        question: String,
        #[arg(long = "option")]
        options: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve an open gate (first answer wins; conflicts return conflict=true).
    Resolve {
        id: String,
        #[arg(long)]
        actor: String,
        #[arg(long)]
        decision: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List gates in one run.
    List {
        #[arg(long)]
        run: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum SessionAction {
    /// Spawn a live interactive OS PTY session inside `srxd`.
    Spawn {
        #[arg(long)]
        worktree: Option<String>,
        #[arg(long)]
        cwd: Option<String>,
        #[arg(long)]
        program: Option<String>,
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List live PTY sessions.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Write UTF-8 input to a live PTY session.
    Send {
        id: String,
        text: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Read sequenced output chunks from a live PTY session.
    Read {
        id: String,
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long)]
        generation: Option<u64>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Terminate a live PTY session.
    Kill {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApprovalAction {
    /// List pending and decided approvals.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Allow or deny a pending approval.
    Decide {
        id: String,
        #[arg(long)]
        allow: bool,
        #[arg(long)]
        deny: bool,
        #[arg(long, default_value = "operator")]
        actor: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum PairAction {
    /// Create a short-lived QR pairing ticket for mobile, tablet, web, TV, or mesh peers.
    Create {
        #[arg(long, default_value = "mobile")]
        surface: String,
        #[arg(long)]
        ttl_secs: Option<u32>,
        /// Optional compute-mesh trust tier (`personal` or `team`).
        #[arg(long)]
        trust: Option<String>,
        /// Optional comma-separated mesh capabilities (`compute,infer`).
        #[arg(long)]
        capabilities: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List paired devices.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke one paired device.
    Revoke {
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Approve or reject a newly paired remote device.
    Approve {
        id: String,
        #[arg(long)]
        reject: bool,
        #[arg(long, default_value = "operator")]
        actor: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

pub fn cmd_worktree(action: WorktreeAction, global: Option<PathBuf>) -> Result<(), String> {
    match action {
        WorktreeAction::Create {
            slug,
            branch,
            base,
            cow,
            state_dir,
            json,
        } => {
            let slug = require_non_empty(&slug, "worktree slug")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: WorktreeRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKTREE_CREATE,
                &WorktreeCreateReq {
                    slug,
                    branch,
                    base_ref: base,
                    cow_seed: cow,
                },
            )?;
            emit(
                &rec,
                json,
                &format!(
                    "created worktree {} ({}) at {}",
                    rec.id, rec.branch, rec.path
                ),
            )
        }
        WorktreeAction::List { state_dir, json } => {
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let items: Vec<WorktreeRecord> =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_WORKTREE_LIST)?;
            let human = items
                .iter()
                .map(|w| {
                    format!(
                        "{}  {}  [{}]  {}",
                        w.id,
                        w.slug,
                        w.card_state.as_str(),
                        w.path
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(no worktrees)"
                } else {
                    &human
                },
            )
        }
        WorktreeAction::Status {
            id,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "worktree id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let st: WorktreeStatusResp = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKTREE_STATUS,
                &WorktreeStatusReq { id },
            )?;
            emit(
                &st,
                json,
                &format!(
                    "{} exists={} dirty={} head={}",
                    st.record.slug,
                    st.exists,
                    st.dirty_files,
                    st.head_oid.as_deref().unwrap_or("-")
                ),
            )
        }
        WorktreeAction::Card {
            id,
            state,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "worktree id")?;
            let card_state = parse_card_state(&state)?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: WorktreeRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKTREE_UPDATE_CARD,
                &WorktreeCardUpdateReq { id, card_state },
            )?;
            emit(
                &rec,
                json,
                &format!("{} -> {}", rec.slug, rec.card_state.as_str()),
            )
        }
        WorktreeAction::Remove {
            id,
            force,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "worktree id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let val: serde_json::Value = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKTREE_REMOVE,
                &WorktreeRemoveReq {
                    id: id.clone(),
                    force,
                },
            )?;
            print_or_json(&val, json, &format!("removed worktree {id}"))
        }
        WorktreeAction::Diff {
            id,
            cached,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "worktree id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let resp: WorktreeDiffResp = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKTREE_DIFF,
                &WorktreeDiffReq { id, cached },
            )?;
            emit(
                &resp,
                json,
                if resp.diff_utf8.is_empty() {
                    "(no diff)"
                } else {
                    &resp.diff_utf8
                },
            )
        }
        WorktreeAction::Commit {
            id,
            message,
            all,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "worktree id")?;
            let message = require_non_empty(&message, "commit message")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let resp: WorktreeCommitResp = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKTREE_COMMIT,
                &WorktreeCommitReq {
                    worktree_id: id,
                    message,
                    stage_all: all,
                },
            )?;
            emit(
                &resp,
                json,
                &format!(
                    "committed {} on {}: {}",
                    resp.commit_oid, resp.branch, resp.summary
                ),
            )
        }
        WorktreeAction::Push {
            id,
            remote,
            set_upstream,
            actor,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "worktree id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let resp: WorktreePushResp = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKTREE_PUSH,
                &WorktreePushReq {
                    worktree_id: id,
                    remote,
                    set_upstream,
                    approval_actor: actor,
                },
            )?;
            emit(
                &resp,
                json,
                &format!("pushed {}/{} ({})", resp.remote, resp.branch, resp.message),
            )
        }
        WorktreeAction::PrDraft {
            id,
            base,
            title,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "worktree id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let resp: WorktreePrDraftResp = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKTREE_PR_DRAFT,
                &WorktreePrDraftReq {
                    worktree_id: id,
                    base_branch: base,
                    title,
                },
            )?;
            emit(
                &resp,
                json,
                &format!("# {}\n\n{}", resp.title, resp.body_markdown),
            )
        }
    }
}

pub fn cmd_run(action: RunAction, global: Option<PathBuf>) -> Result<(), String> {
    match action {
        RunAction::Create {
            name,
            worktree,
            max_depth,
            state_dir,
            json,
        } => {
            let name = require_non_empty(&name, "run name")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: RunRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_RUN_CREATE,
                &RunCreateReq {
                    name,
                    worktree_id: worktree,
                    max_depth,
                },
            )?;
            emit(
                &rec,
                json,
                &format!("created run {} ({})", rec.id, rec.name),
            )
        }
        RunAction::List { state_dir, json } => {
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let items: Vec<RunRecord> = rpc_call_empty(&dir, SocketPlane::Client, CMD_RUN_LIST)?;
            let human = items
                .iter()
                .map(|r| {
                    format!(
                        "{}  {}  [{}]  max_depth={}",
                        r.id, r.name, r.status, r.max_depth
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(no runs)"
                } else {
                    &human
                },
            )
        }
        RunAction::Update {
            id,
            status,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "run id")?;
            let status = parse_run_status(&status)?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: RunRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_RUN_UPDATE,
                &RunUpdateReq { run_id: id, status },
            )?;
            emit(&rec, json, &format!("run {} [{}]", rec.id, rec.status))
        }
        RunAction::Stop {
            id,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "run id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: RunRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_RUN_UPDATE,
                &RunUpdateReq {
                    run_id: id,
                    status: "stopped".to_owned(),
                },
            )?;
            emit(
                &rec,
                json,
                &format!("stopped run {} [{}]", rec.id, rec.status),
            )
        }
        RunAction::Resume {
            id,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "run id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: RunRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_RUN_UPDATE,
                &RunUpdateReq {
                    run_id: id,
                    status: "active".to_owned(),
                },
            )?;
            emit(
                &rec,
                json,
                &format!("resumed run {} [{}]", rec.id, rec.status),
            )
        }
        RunAction::Complete {
            id,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "run id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: RunRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_RUN_UPDATE,
                &RunUpdateReq {
                    run_id: id,
                    status: "completed".to_owned(),
                },
            )?;
            emit(
                &rec,
                json,
                &format!("completed run {} [{}]", rec.id, rec.status),
            )
        }
    }
}

pub fn cmd_task(action: TaskAction, global: Option<PathBuf>) -> Result<(), String> {
    match action {
        TaskAction::Create {
            run,
            title,
            spec,
            deps,
            state_dir,
            json,
        } => {
            let run = require_non_empty(&run, "run id")?;
            let title = require_non_empty(&title, "task title")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: TaskRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_TASK_CREATE,
                &TaskCreateReq {
                    run_id: run,
                    title,
                    spec,
                    depends_on: deps,
                },
            )?;
            emit(
                &rec,
                json,
                &format!("created task {} [{}]", rec.id, rec.status.as_str()),
            )
        }
        TaskAction::Update {
            id,
            status,
            note,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "task id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: TaskRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_TASK_UPDATE,
                &TaskUpdateReq {
                    task_id: id,
                    status: parse_task_update_status(&status)?,
                    note,
                    expected_step_seq: None,
                    expected_step: None,
                    expected_state_blake3: None,
                },
            )?;
            emit(
                &rec,
                json,
                &format!("task {} -> {}", rec.id, rec.status.as_str()),
            )
        }
        TaskAction::List {
            run,
            state_dir,
            json,
        } => {
            let run = require_non_empty(&run, "run id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let items: Vec<TaskRecord> = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_TASK_LIST,
                &TaskListReq { run_id: run },
            )?;
            let human = items
                .iter()
                .map(|t| format!("{}  [{}]  {}", t.id, t.status.as_str(), t.title))
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(no tasks)"
                } else {
                    &human
                },
            )
        }
    }
}

pub fn cmd_worker(action: WorkerAction, global: Option<PathBuf>) -> Result<(), String> {
    match action {
        WorkerAction::Start {
            run,
            task,
            worktree,
            agent,
            command,
            parent_depth,
            target_server,
            inject_prompt,
            state_dir,
            json,
        } => {
            let run = require_non_empty(&run, "run id")?;
            let task = require_non_empty(&task, "task id")?;
            let agent = require_non_empty(&agent, "agent")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: DispatchRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKER_START,
                &WorkerStartReq {
                    run_id: run,
                    task_id: task,
                    worktree_id: worktree,
                    agent,
                    command,
                    parent_depth,
                    target_server,
                    inject_prompt,
                },
            )?;
            emit(
                &rec,
                json,
                &format!(
                    "dispatched {} for task {} (depth={})",
                    rec.dispatch_id, rec.task_id, rec.depth
                ),
            )
        }
        WorkerAction::Done {
            task,
            dispatch,
            outcome,
            summary,
            state_dir,
            json,
        } => {
            let task = require_non_empty(&task, "task id")?;
            let dispatch = require_non_empty(&dispatch, "dispatch id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: DispatchRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKER_DONE,
                &WorkerDoneReq {
                    task_id: task,
                    dispatch_id: dispatch,
                    outcome: parse_worker_outcome(&outcome)?,
                    summary,
                    expected_step_seq: None,
                    expected_step: None,
                    expected_state_blake3: None,
                },
            )?;
            emit(
                &rec,
                json,
                &format!("settled {} for task {}", rec.dispatch_id, rec.task_id),
            )
        }
        WorkerAction::List {
            run,
            state_dir,
            json,
        } => {
            let run = require_non_empty(&run, "run id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let workers: Vec<DispatchRecord> = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKER_LIST,
                &WorkerListReq { run_id: run },
            )?;
            let text = workers
                .iter()
                .map(|d| {
                    format!(
                        "{} task={} agent={} status={}",
                        d.dispatch_id, d.task_id, d.agent, d.status
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit(&workers, json, &text)
        }
    }
}

pub fn cmd_inbox(action: InboxAction, global: Option<PathBuf>) -> Result<(), String> {
    match action {
        InboxAction::Send {
            run,
            from,
            to,
            body,
            state_dir,
            json,
        } => {
            let run = require_non_empty(&run, "run id")?;
            let from = require_non_empty(&from, "sender")?;
            let to = require_non_empty(&to, "recipient")?;
            let body = require_non_empty(&body, "message body")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let msg: MailboxMessage = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MAILBOX_SEND,
                &MailboxSendReq {
                    run_id: run,
                    sender: from,
                    recipient: to,
                    body,
                },
            )?;
            emit(
                &msg,
                json,
                &format!("sent message {} to {}", msg.id, msg.recipient),
            )
        }
        InboxAction::Check {
            run,
            recipient,
            mark_read,
            state_dir,
            json,
        } => {
            let run = require_non_empty(&run, "run id")?;
            let recipient = require_non_empty(&recipient, "recipient")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let msgs: Vec<MailboxMessage> = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MAILBOX_CHECK,
                &MailboxCheckReq {
                    run_id: run,
                    recipient,
                    mark_read,
                },
            )?;
            let human = msgs
                .iter()
                .map(|m| format!("[{} -> {}] {}", m.sender, m.recipient, m.body))
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &msgs,
                json,
                if human.is_empty() {
                    "(inbox empty)"
                } else {
                    &human
                },
            )
        }
        InboxAction::Ask {
            run,
            from,
            to,
            question,
            timeout_secs,
            no_wait,
            state_dir,
            json,
        } => {
            let run = require_non_empty(&run, "run id")?;
            let from = require_non_empty(&from, "sender")?;
            let to = require_non_empty(&to, "recipient")?;
            let question = require_non_empty(&question, "question")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let sent: MailboxMessage = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_MAILBOX_SEND,
                &MailboxSendReq {
                    run_id: run.clone(),
                    sender: from.clone(),
                    recipient: to.clone(),
                    body: question,
                },
            )?;
            if no_wait || timeout_secs == 0 {
                return emit(
                    &serde_json::json!({ "sent": sent, "reply": serde_json::Value::Null }),
                    json,
                    &format!("sent question {} to {}", sent.id, sent.recipient),
                );
            }
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.min(300));
            loop {
                let msgs: Vec<MailboxMessage> = rpc_call(
                    &dir,
                    SocketPlane::Client,
                    CMD_MAILBOX_CHECK,
                    &MailboxCheckReq {
                        run_id: run.clone(),
                        recipient: from.clone(),
                        mark_read: false,
                    },
                )?;
                if let Some(reply) = msgs
                    .into_iter()
                    .find(|m| matches_inbox_ask_reply(m, &sent.id, sent.created_ns, &from, &to))
                {
                    let human = format!("[{} -> {}] {}", reply.sender, reply.recipient, reply.body);
                    return emit(
                        &serde_json::json!({ "sent": sent, "reply": reply }),
                        json,
                        &human,
                    );
                }
                if std::time::Instant::now() >= deadline {
                    return Err(format!(
                        "timed out after {}s waiting for reply from {to} (question id={})",
                        timeout_secs.min(300),
                        sent.id
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        }
    }
}

pub fn cmd_gate(action: GateAction, global: Option<PathBuf>) -> Result<(), String> {
    match action {
        GateAction::Create {
            run,
            task,
            question,
            options,
            state_dir,
            json,
        } => {
            let run = require_non_empty(&run, "run id")?;
            let question = require_non_empty(&question, "gate question")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: GateRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_GATE_CREATE,
                &GateCreateReq {
                    run_id: run,
                    task_id: task,
                    question,
                    options,
                },
            )?;
            emit(&rec, json, &format!("created gate {}", rec.id))
        }
        GateAction::Resolve {
            id,
            actor,
            decision,
            note,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "gate id")?;
            let actor = require_non_empty(&actor, "gate actor")?;
            let decision = require_non_empty(&decision, "gate decision")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let resp: GateResolveResp = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_GATE_RESOLVE,
                &GateResolveReq {
                    gate_id: id,
                    actor,
                    decision,
                    note,
                },
            )?;
            emit(
                &resp,
                json,
                &format!(
                    "gate {} decision={} conflict={}",
                    resp.gate.id,
                    resp.gate.decision.as_deref().unwrap_or("-"),
                    resp.conflict
                ),
            )
        }
        GateAction::List {
            run,
            state_dir,
            json,
        } => {
            let run = require_non_empty(&run, "run id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let items: Vec<GateRecord> = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_GATE_LIST,
                &GateListReq { run_id: run },
            )?;
            let human = items
                .iter()
                .map(|g| format!("{}  {:?}  {}", g.id, g.status, g.question))
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(no gates)"
                } else {
                    &human
                },
            )
        }
    }
}

pub fn cmd_session(action: SessionAction, global: Option<PathBuf>) -> Result<(), String> {
    match action {
        SessionAction::Spawn {
            worktree,
            cwd,
            program,
            args,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let info: LiveSessionInfo = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_SESSION_SPAWN,
                &SessionSpawnReq {
                    worktree_id: worktree,
                    cwd,
                    program,
                    args,
                    cols: Some(100),
                    rows: Some(30),
                },
            )?;
            emit(
                &info,
                json,
                &format!("spawned session {} pid={}", info.session_id, info.pid),
            )
        }
        SessionAction::List { state_dir, json } => {
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let items: Vec<LiveSessionInfo> =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_SESSION_LIST)?;
            let human = items
                .iter()
                .map(|s| {
                    format!(
                        "{}  pid={}  alive={}  {}",
                        s.session_id, s.pid, s.alive, s.program
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(no sessions)"
                } else {
                    &human
                },
            )
        }
        SessionAction::Send {
            id,
            text,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "session id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let val: serde_json::Value = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_SESSION_WRITE,
                &SessionWriteReq {
                    session_id: id.clone(),
                    data_utf8: text,
                },
            )?;
            print_or_json(&val, json, &format!("sent input to session {id}"))
        }
        SessionAction::Read {
            id,
            after,
            generation,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "session id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let resp = read_session_v2_cli(&dir, &id, after, generation)?;
            if !json {
                for notice in session_read_diagnostics(&resp) {
                    eprintln!("{notice}");
                }
            }
            emit(&resp, json, &resp.data_utf8)
        }
        SessionAction::Kill {
            id,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "session id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let val: serde_json::Value = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_SESSION_KILL,
                &SessionKillReq {
                    session_id: id.clone(),
                },
            )?;
            print_or_json(&val, json, &format!("killed session {id}"))
        }
    }
}

/// Builds stderr notices for the text output of `srx session read`.
///
/// The `--json` output already carries `truncated`, `alive`, and `exit_code`.
/// The text output prints only `data_utf8`, so a dropped-output gap or a
/// non-zero exit stays hidden. These notices report both without changing the
/// stdout bytes, so piped output stays intact.
fn session_read_diagnostics(resp: &srx_proto::SessionReadV2Resp) -> Vec<String> {
    let mut notices = Vec::new();
    if resp.truncated {
        notices.push(format!(
            "warning: session {}: the replay ring dropped earlier output. This read starts at sequence {}. The output is not complete.",
            resp.session_id, resp.oldest_available_seq
        ));
    }
    if !resp.alive {
        match resp.exit_code {
            Some(code) => notices.push(format!(
                "[session {} ended with exit code {code}]",
                resp.session_id
            )),
            None => notices.push(format!("[session {} ended]", resp.session_id)),
        }
    }
    notices
}

#[cfg(unix)]
fn read_session_v2_cli(
    state_dir: &std::path::Path,
    session_id: &str,
    after_seq: u64,
    expected_generation: Option<u64>,
) -> Result<srx_proto::SessionReadV2Resp, String> {
    let sock = state_dir.join("client.sock");
    let mut client = srx_proto::LocalRpcClient::connect_with_caps(
        &sock,
        SocketPlane::Client,
        srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
    )
    .map_err(|e| format!("cannot connect to srxd at {}: {e}", sock.display()))?;
    if client.negotiated_caps() & srx_proto::CapFlags::PTY_CURSOR_V1.bits() != 0 {
        let req = srx_proto::SessionReadV2Req {
            session_id: session_id.to_owned(),
            after_seq,
            expected_generation,
            max_bytes: None,
        };
        let body = serde_json::to_vec(&req).map_err(|e| format!("encode SessionReadV2Req: {e}"))?;
        let raw = client
            .call_raw(srx_proto::CMD_SESSION_READ_V2, body)
            .map_err(|e| format!("CMD_SESSION_READ_V2 failed: {e}"))?;
        serde_json::from_slice(&raw).map_err(|e| format!("decode SessionReadV2Resp: {e}"))
    } else {
        let req = SessionReadReq {
            session_id: session_id.to_owned(),
            after_seq,
            max_bytes: None,
        };
        let body = serde_json::to_vec(&req).map_err(|e| format!("encode SessionReadReq: {e}"))?;
        let raw = client
            .call_raw(CMD_SESSION_READ, body)
            .map_err(|e| format!("CMD_SESSION_READ failed: {e}"))?;
        let v1: SessionReadResp =
            serde_json::from_slice(&raw).map_err(|e| format!("decode SessionReadResp: {e}"))?;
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
}

#[cfg(not(unix))]
fn read_session_v2_cli(
    _state_dir: &std::path::Path,
    _session_id: &str,
    _after_seq: u64,
    _expected_generation: Option<u64>,
) -> Result<srx_proto::SessionReadV2Resp, String> {
    Err("live UDS CLI session read requires Unix".to_owned())
}

pub fn cmd_approval(action: ApprovalAction, global: Option<PathBuf>) -> Result<(), String> {
    match action {
        ApprovalAction::List { state_dir, json } => {
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let items: Vec<PendingApprovalRecord> =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_APPROVAL_LIST)?;
            let human = items
                .iter()
                .map(format_approval_list_line)
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(no approvals)"
                } else {
                    &human
                },
            )
        }
        ApprovalAction::Decide {
            id,
            allow,
            deny,
            actor,
            note,
            state_dir,
            json,
        } => {
            if allow == deny {
                return Err("pass exactly one of --allow or --deny".to_owned());
            }
            let id = require_non_empty(&id, "approval id")?;
            let actor = require_non_empty(&actor, "actor")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: PendingApprovalRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_APPROVAL_DECIDE,
                &ApprovalDecideReq {
                    approval_id: id,
                    allow,
                    actor,
                    note,
                    payload_blake3: None,
                },
            )?;
            emit(
                &rec,
                json,
                &format!("approval {} -> {}", rec.id, rec.status),
            )
        }
    }
}

pub fn cmd_pair(action: PairAction, global: Option<PathBuf>) -> Result<(), String> {
    match action {
        PairAction::Create {
            surface,
            ttl_secs,
            trust,
            capabilities,
            state_dir,
            json,
        } => {
            let surface = require_non_empty(&surface, "surface")?;
            let mesh_flags =
                crate::mesh::parse_pair_mesh_flags(trust.as_deref(), capabilities.as_deref())?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: PairedDeviceRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_PAIR_CREATE,
                &PairCreateReq { surface, ttl_secs },
            )?;
            if let Some((trust_tier, allow_compute, allow_infer)) = mesh_flags {
                let device_id = parse_pair_device_id(&rec.id)?;
                let _resp: serde_json::Value = rpc_call(
                    &dir,
                    SocketPlane::Client,
                    srx_proto::rpc_kind::CMD_MESH_UPDATE_PEER_TRUST,
                    &srx_proto::MeshPeerTrustUpdateReq {
                        device_id,
                        trust_tier,
                        allow_compute,
                        allow_infer,
                        max_cache_mib: 16_384,
                    },
                )?;
            }
            emit(
                &rec,
                json,
                &format!(
                    "pair {} ticket={} surface={}",
                    rec.id, rec.ticket_code, rec.surface
                ),
            )
        }
        PairAction::List { state_dir, json } => {
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let items: Vec<PairedDeviceRecord> =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_PAIR_LIST)?;
            let human = items
                .iter()
                .map(|p| {
                    format!(
                        "{}  {}  revoked={}  {}",
                        p.id, p.surface, p.revoked, p.ticket_code
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit(
                &items,
                json,
                if human.is_empty() {
                    "(no paired devices)"
                } else {
                    &human
                },
            )
        }
        PairAction::Revoke {
            id,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "device id")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let val: serde_json::Value = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_PAIR_REVOKE,
                &PairRevokeReq {
                    device_id: id.clone(),
                },
            )?;
            print_or_json(&val, json, &format!("revoked device {id}"))
        }
        PairAction::Approve {
            id,
            reject,
            actor,
            state_dir,
            json,
        } => {
            let id = require_non_empty(&id, "device id")?;
            let actor = require_non_empty(&actor, "actor")?;
            let dir = resolve_state_dir(state_dir, global.clone())?;
            let rec: PairedDeviceRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_PAIR_APPROVE,
                &PairApproveReq {
                    device_id: id,
                    approve: !reject,
                    actor,
                },
            )?;
            emit(
                &rec,
                json,
                &format!(
                    "device {} approved={} revoked={}",
                    rec.id, rec.approved, rec.revoked
                ),
            )
        }
    }
}

fn emit<T: Serialize>(value: &T, json: bool, human: &str) -> Result<(), String> {
    let v = serde_json::to_value(value).map_err(|e| e.to_string())?;
    print_or_json(&v, json, human)
}

fn parse_card_state(raw: &str) -> Result<WorktreeCardState, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "todo" => Ok(WorktreeCardState::Todo),
        "in-progress" => Ok(WorktreeCardState::InProgress),
        "in-review" => Ok(WorktreeCardState::InReview),
        "completed" => Ok(WorktreeCardState::Completed),
        other => Err(format!(
            "invalid card state '{other}' (expected todo, in-progress, in-review, completed)"
        )),
    }
}

fn require_non_empty(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} cannot be empty"));
    }
    Ok(trimmed.to_owned())
}

fn parse_run_status(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "active" => Ok("active".to_owned()),
        "stopped" => Ok("stopped".to_owned()),
        "completed" => Ok("completed".to_owned()),
        other => Err(format!(
            "invalid run status '{other}'; expected active, stopped, or completed"
        )),
    }
}

fn parse_task_update_status(raw: &str) -> Result<OrchTaskStatus, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pending" => Ok(OrchTaskStatus::Pending),
        "ready" => Ok(OrchTaskStatus::Ready),
        "dispatched" => {
            Err("cannot set task status directly to dispatched; use 'srx worker start'".to_owned())
        }
        "completed" => Ok(OrchTaskStatus::Completed),
        "failed" => Ok(OrchTaskStatus::Failed),
        "blocked" => Ok(OrchTaskStatus::Blocked),
        _ => Err(format!("invalid task status '{raw}'")),
    }
}

fn parse_worker_outcome(raw: &str) -> Result<OrchTaskStatus, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "completed" => Ok(OrchTaskStatus::Completed),
        "failed" => Ok(OrchTaskStatus::Failed),
        "blocked" => Ok(OrchTaskStatus::Blocked),
        _ => Err(format!(
            "worker outcome must be completed, failed, or blocked (got '{raw}')"
        )),
    }
}

fn format_approval_list_line(a: &PendingApprovalRecord) -> String {
    let thread = a
        .thread_id
        .as_deref()
        .or(a.session_id.as_deref())
        .unwrap_or("unbound");
    let digest = a.action_digest.as_deref().unwrap_or("none");
    let risk = a.action_risk.as_deref().unwrap_or("unspecified");
    format!(
        "{}  [{}]  {}  (thread={thread} digest={digest} risk={risk})",
        a.id, a.status, a.title
    )
}

pub(crate) fn matches_inbox_ask_reply(
    msg: &MailboxMessage,
    sent_id: &str,
    sent_created_ns: i64,
    from: &str,
    to: &str,
) -> bool {
    if msg.id == sent_id || msg.created_ns < sent_created_ns || msg.sender == from {
        return false;
    }
    if to == "@all" || to == "@idle" {
        return true;
    }
    let expected_sender = to.trim_start_matches('@');
    msg.sender == to || msg.sender == expected_sender
}

#[cfg(test)]
mod approval_binding_tests {
    use super::*;

    fn read_resp(
        truncated: bool,
        alive: bool,
        exit_code: Option<i32>,
    ) -> srx_proto::SessionReadV2Resp {
        srx_proto::SessionReadV2Resp {
            session_id: "s1".to_owned(),
            generation: 7,
            next_seq: 100,
            oldest_available_seq: 42,
            truncated,
            data_utf8: "tail".to_owned(),
            alive,
            exit_code,
        }
    }

    #[test]
    fn session_read_diagnostics_reports_truncation_and_exit() {
        let notices = session_read_diagnostics(&read_resp(true, false, Some(3)));
        assert_eq!(notices.len(), 2, "{notices:?}");
        assert!(notices[0].contains("dropped earlier output"), "{notices:?}");
        assert!(notices[0].contains("sequence 42"), "{notices:?}");
        assert!(notices[0].contains("not complete"), "{notices:?}");
        assert!(notices[1].contains("exit code 3"), "{notices:?}");
    }

    #[test]
    fn session_read_diagnostics_silent_for_live_complete_stream() {
        assert!(session_read_diagnostics(&read_resp(false, true, None)).is_empty());
    }

    #[test]
    fn session_read_diagnostics_reports_clean_exit_and_signal() {
        let clean = session_read_diagnostics(&read_resp(false, false, Some(0)));
        assert_eq!(clean.len(), 1, "{clean:?}");
        assert!(clean[0].contains("exit code 0"), "{clean:?}");
        let signaled = session_read_diagnostics(&read_resp(false, false, None));
        assert_eq!(signaled.len(), 1, "{signaled:?}");
        assert!(signaled[0].contains("ended"), "{signaled:?}");
        assert!(!signaled[0].contains("exit code"), "{signaled:?}");
    }

    #[test]
    fn approval_list_line_formats_thread_digest_and_risk() {
        let bound = PendingApprovalRecord {
            id: "ap-1".to_owned(),
            session_id: Some("sess-1".to_owned()),
            title: "Force push".to_owned(),
            scope: "git:force_push".to_owned(),
            status: "pending".to_owned(),
            created_ns: 1,
            decided_ns: None,
            thread_id: Some("thr-2".to_owned()),
            action_digest: Some("abcdef0123456789".to_owned()),
            action_risk: Some("Non-Reversible".to_owned()),
            payload_blake3: None,
            assurance_ext: None,
        };
        assert_eq!(
            format_approval_list_line(&bound),
            "ap-1  [pending]  Force push  (thread=thr-2 digest=abcdef0123456789 risk=Non-Reversible)"
        );
        let fallback = PendingApprovalRecord {
            session_id: None,
            thread_id: None,
            action_digest: None,
            action_risk: None,
            ..bound
        };
        assert_eq!(
            format_approval_list_line(&fallback),
            "ap-1  [pending]  Force push  (thread=unbound digest=none risk=unspecified)"
        );
    }

    #[test]
    fn matches_inbox_ask_reply_handles_selectors_direct_and_rejects_echo_or_stale() {
        let base = MailboxMessage {
            id: "m-reply".to_owned(),
            run_id: "r1".to_owned(),
            sender: "claude".to_owned(),
            recipient: "coordinator".to_owned(),
            body: "green".to_owned(),
            read: false,
            created_ns: 200,
        };
        assert!(matches_inbox_ask_reply(
            &base,
            "m-sent",
            100,
            "coordinator",
            "@idle"
        ));
        assert!(matches_inbox_ask_reply(
            &base,
            "m-sent",
            100,
            "coordinator",
            "@all"
        ));
        assert!(matches_inbox_ask_reply(
            &base,
            "m-sent",
            100,
            "coordinator",
            "claude"
        ));
        assert!(matches_inbox_ask_reply(
            &base,
            "m-sent",
            100,
            "coordinator",
            "@claude"
        ));
        assert!(!matches_inbox_ask_reply(
            &base,
            "m-sent",
            100,
            "coordinator",
            "codex"
        ));
        // Reject self-echo id, stale timestamp, and sender == from.
        assert!(!matches_inbox_ask_reply(
            &base,
            "m-reply",
            100,
            "coordinator",
            "@all"
        ));
        assert!(!matches_inbox_ask_reply(
            &base,
            "m-sent",
            300,
            "coordinator",
            "@all"
        ));
        let self_msg = MailboxMessage {
            sender: "coordinator".to_owned(),
            ..base
        };
        assert!(!matches_inbox_ask_reply(
            &self_msg,
            "m-sent",
            100,
            "coordinator",
            "@all"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn read_session_v2_cli_uses_negotiated_v2_and_falls_back_to_v1() {
        use srx_proto::{
            CapFlags, ClientHello, FrameFlags, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
            ServerHello, StreamSeqTracker, read_wire_frame, write_wire_frame,
        };
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        fn spawn_mock(
            tag: &str,
            caps: u64,
        ) -> (PathBuf, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("srx-cli-{tag}-{nanos}"));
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
                        daemon_nonce: [5u8; 32],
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
                                let req: srx_proto::SessionReadV2Req =
                                    serde_json::from_slice(&env.body_bytes)
                                        .unwrap_or_else(|e| panic!("decode v2 req: {e}"));
                                assert_eq!(req.expected_generation, Some(9));
                                assert_eq!(req.after_seq, 4);
                                serde_json::to_vec(&srx_proto::SessionReadV2Resp {
                                    session_id: req.session_id,
                                    generation: 9,
                                    next_seq: 12,
                                    oldest_available_seq: 2,
                                    truncated: false,
                                    data_utf8: "v2-cli".into(),
                                    alive: true,
                                    exit_code: None,
                                })
                                .unwrap_or_default()
                            }
                            CMD_SESSION_READ => serde_json::to_vec(&SessionReadResp {
                                session_id: "s1".into(),
                                next_seq: 3,
                                data_utf8: "v1-cli".into(),
                                alive: false,
                                exit_code: Some(0),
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
        let r2 = read_session_v2_cli(&dir_v2, "s1", 4, Some(9))
            .unwrap_or_else(|e| panic!("cli v2: {e}"));
        assert_eq!(r2.generation, 9);
        assert_eq!(r2.next_seq, 12);
        assert_eq!(r2.oldest_available_seq, 2);
        assert_eq!(r2.data_utf8, "v2-cli");
        stop_v2.store(true, Ordering::Release);
        let _ = h_v2.join();
        let _ = std::fs::remove_dir_all(&dir_v2);

        let (dir_v1, stop_v1, h_v1) = spawn_mock("v1", 0);
        let r1 =
            read_session_v2_cli(&dir_v1, "s1", 0, None).unwrap_or_else(|e| panic!("cli v1: {e}"));
        assert_eq!(r1.generation, 0);
        assert_eq!(r1.data_utf8, "v1-cli");
        assert!(!r1.alive);
        assert_eq!(r1.exit_code, Some(0));
        stop_v1.store(true, Ordering::Release);
        let _ = h_v1.join();
        let _ = std::fs::remove_dir_all(&dir_v1);
    }

    #[test]
    fn parse_task_update_status_and_worker_outcome_enforce_invariants() {
        for (raw, expected) in [
            ("todo", WorktreeCardState::Todo),
            ("in-progress", WorktreeCardState::InProgress),
            ("  in-review  ", WorktreeCardState::InReview),
            ("COMPLETED", WorktreeCardState::Completed),
        ] {
            assert_eq!(parse_card_state(raw), Ok(expected));
        }
        for bad in ["", "   ", "archived"] {
            assert!(
                parse_card_state(bad)
                    .err()
                    .is_some_and(|e| e.contains("invalid card state")),
                "expected invalid card state for {bad:?}"
            );
        }

        for (raw, expected) in [
            ("pending", OrchTaskStatus::Pending),
            ("ready", OrchTaskStatus::Ready),
            ("  READY  ", OrchTaskStatus::Ready),
            ("completed", OrchTaskStatus::Completed),
            ("failed", OrchTaskStatus::Failed),
            ("blocked", OrchTaskStatus::Blocked),
            ("BLOCKED", OrchTaskStatus::Blocked),
        ] {
            assert_eq!(parse_task_update_status(raw), Ok(expected));
        }
        for disp in ["dispatched", "  dispatched  "] {
            let disp_err = parse_task_update_status(disp)
                .err()
                .unwrap_or_else(|| panic!("expected reject for {disp:?}"));
            assert!(disp_err.contains("srx worker start"), "{disp_err}");
        }
        assert!(parse_task_update_status("bogus").is_err());

        for (raw, expected) in [
            ("completed", OrchTaskStatus::Completed),
            ("failed", OrchTaskStatus::Failed),
            ("blocked", OrchTaskStatus::Blocked),
            ("FAILED", OrchTaskStatus::Failed),
            ("  BLOCKED  ", OrchTaskStatus::Blocked),
        ] {
            assert_eq!(parse_worker_outcome(raw), Ok(expected));
        }
        for bad in [
            "pending",
            "ready",
            "dispatched",
            "  dispatched  ",
            "unknown",
        ] {
            let err = parse_worker_outcome(bad)
                .err()
                .unwrap_or_else(|| panic!("expected reject for worker outcome {bad}"));
            assert!(err.contains("completed, failed, or blocked"), "{err}");
        }
    }

    #[test]
    fn orca_cli_fail_fast_validation_rejects_blank_args_and_invalid_run_status() {
        for (raw, expected) in [
            ("active", "active"),
            ("stopped", "stopped"),
            ("completed", "completed"),
            ("ACTIVE", "active"),
            (" stopped ", "stopped"),
        ] {
            assert_eq!(parse_run_status(raw), Ok(expected.to_owned()));
        }
        for bad in ["", "bogus", "running"] {
            assert!(
                parse_run_status(bad)
                    .err()
                    .is_some_and(|e| e.contains("invalid run status")),
                "expected invalid run status for {bad:?}"
            );
        }
        assert_eq!(require_non_empty("  r1  ", "run id"), Ok("r1".to_owned()));
        assert!(require_non_empty("", "run id").is_err());
        assert!(require_non_empty("   ", "run id").is_err());

        let missing = PathBuf::from("/nonexistent/srx-orca-w36-never-dial");
        let err = cmd_run(
            RunAction::Update {
                id: "r1".to_owned(),
                status: "bogus".to_owned(),
                state_dir: Some(missing.clone()),
                json: false,
            },
            None,
        )
        .err()
        .unwrap_or_else(|| panic!("expected invalid run status"));
        assert!(err.contains("invalid run status"), "{err}");

        for (label, res) in [
            (
                "run resume",
                cmd_run(
                    RunAction::Resume {
                        id: "   ".to_owned(),
                        state_dir: Some(missing.clone()),
                        json: false,
                    },
                    None,
                ),
            ),
            (
                "task list",
                cmd_task(
                    TaskAction::List {
                        run: "  ".to_owned(),
                        state_dir: Some(missing.clone()),
                        json: false,
                    },
                    None,
                ),
            ),
            (
                "worker start",
                cmd_worker(
                    WorkerAction::Start {
                        run: "r1".to_owned(),
                        task: "t1".to_owned(),
                        worktree: None,
                        agent: "  ".to_owned(),
                        command: Vec::new(),
                        parent_depth: 0,
                        target_server: None,
                        inject_prompt: None,
                        state_dir: Some(missing.clone()),
                        json: false,
                    },
                    None,
                ),
            ),
            (
                "inbox check",
                cmd_inbox(
                    InboxAction::Check {
                        run: " ".to_owned(),
                        recipient: "@all".to_owned(),
                        mark_read: false,
                        state_dir: Some(missing.clone()),
                        json: false,
                    },
                    None,
                ),
            ),
            (
                "gate resolve",
                cmd_gate(
                    GateAction::Resolve {
                        id: "g1".to_owned(),
                        actor: "op".to_owned(),
                        decision: "  ".to_owned(),
                        note: None,
                        state_dir: Some(missing.clone()),
                        json: false,
                    },
                    None,
                ),
            ),
            (
                "session kill",
                cmd_session(
                    SessionAction::Kill {
                        id: "  ".to_owned(),
                        state_dir: Some(missing.clone()),
                        json: false,
                    },
                    None,
                ),
            ),
            (
                "approval decide",
                cmd_approval(
                    ApprovalAction::Decide {
                        id: "  ".to_owned(),
                        allow: true,
                        deny: false,
                        actor: "op".to_owned(),
                        note: None,
                        state_dir: Some(missing.clone()),
                        json: false,
                    },
                    None,
                ),
            ),
            (
                "pair revoke",
                cmd_pair(
                    PairAction::Revoke {
                        id: "  ".to_owned(),
                        state_dir: Some(missing),
                        json: false,
                    },
                    None,
                ),
            ),
        ] {
            let err = res
                .err()
                .unwrap_or_else(|| panic!("expected blank-arg error for {label}"));
            assert!(err.contains("cannot be empty"), "{label}: {err}");
        }
    }

    #[test]
    fn issue424_parse_pair_device_id_and_resolve_state_dir_fail_closed() {
        assert!(super::parse_pair_device_id("not-a-uuid").is_err());
        assert!(super::parse_pair_device_id("00000000-0000-0000-0000-000000000000").is_err());
        let valid_uuid = uuid::Uuid::now_v7();
        assert_eq!(
            super::parse_pair_device_id(&valid_uuid.to_string()),
            Ok(*valid_uuid.as_bytes())
        );

        assert!(super::resolve_state_dir(None, None).is_ok());
        assert!(
            super::resolve_state_dir(Some(PathBuf::from("/tmp/srx-valid-state")), None).is_ok()
        );
        for bad in [
            "",
            "   ",
            "../escape",
            "/tmp/../escape",
            "/tmp/\x1b[31m",
            "/tmp/\u{202E}bad",
            "/tmp/\u{E0061}bad",
        ] {
            assert!(
                super::resolve_state_dir(Some(PathBuf::from(bad)), None).is_err(),
                "expected rejection for state_dir {bad:?}"
            );
        }
    }
}
