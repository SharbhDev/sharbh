//! Full ORCA-parity live CLI commands routed over `srxd` Unix sockets (`worktree`, `run`,
//! `task`, `worker`, `inbox`, `gate`, `session`, `approval`, `pair`).

use crate::client::{rpc_call, rpc_call_empty};
use crate::{default_state_dir, print_or_json};
use clap::Subcommand;
use serde::Serialize;
use srx_proto::{
    ApprovalDecideReq, CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_GATE_CREATE, CMD_GATE_LIST,
    CMD_GATE_RESOLVE, CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND, CMD_PAIR_APPROVE, CMD_PAIR_CREATE,
    CMD_PAIR_LIST, CMD_PAIR_REVOKE, CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE, CMD_SESSION_KILL,
    CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_SPAWN, CMD_SESSION_WRITE, CMD_TASK_CREATE,
    CMD_TASK_LIST, CMD_TASK_UPDATE, CMD_WORKER_DONE, CMD_WORKER_START, CMD_WORKTREE_COMMIT,
    CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST, CMD_WORKTREE_PR_DRAFT,
    CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE, CMD_WORKTREE_STATUS, CMD_WORKTREE_UPDATE_CARD,
    DispatchRecord, GateCreateReq, GateListReq, GateRecord, GateResolveReq, GateResolveResp,
    LiveSessionInfo, MailboxCheckReq, MailboxMessage, MailboxSendReq, OrchTaskStatus,
    PairApproveReq, PairCreateReq, PairRevokeReq, PairedDeviceRecord, PendingApprovalRecord,
    RunCreateReq, RunRecord, RunUpdateReq, SessionKillReq, SessionReadReq, SessionReadResp,
    SessionSpawnReq, SessionWriteReq, SocketPlane, TaskCreateReq, TaskListReq, TaskRecord,
    TaskUpdateReq, WorkerDoneReq, WorkerStartReq, WorktreeCardState, WorktreeCardUpdateReq,
    WorktreeCommitReq, WorktreeCommitResp, WorktreeCreateReq, WorktreeDiffReq, WorktreeDiffResp,
    WorktreePrDraftReq, WorktreePrDraftResp, WorktreePushReq, WorktreePushResp, WorktreeRecord,
    WorktreeRemoveReq, WorktreeStatusReq, WorktreeStatusResp,
};
use std::path::{Component, PathBuf};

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

pub fn cmd_worktree(action: WorktreeAction) -> Result<(), String> {
    match action {
        WorktreeAction::Create {
            slug,
            branch,
            base,
            cow,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let card_state = parse_card_state(&state)?;
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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

pub fn cmd_run(action: RunAction) -> Result<(), String> {
    match action {
        RunAction::Create {
            name,
            worktree,
            max_depth,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
    }
}

pub fn cmd_task(action: TaskAction) -> Result<(), String> {
    match action {
        TaskAction::Create {
            run,
            title,
            spec,
            deps,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
            let rec: TaskRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_TASK_UPDATE,
                &TaskUpdateReq {
                    task_id: id,
                    status: parse_task_status(&status)?,
                    note,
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
            let dir = resolve_state_dir(state_dir)?;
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

pub fn cmd_worker(action: WorkerAction) -> Result<(), String> {
    match action {
        WorkerAction::Start {
            run,
            task,
            worktree,
            agent,
            command,
            parent_depth,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
            let rec: DispatchRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_WORKER_DONE,
                &WorkerDoneReq {
                    task_id: task,
                    dispatch_id: dispatch,
                    outcome: parse_task_status(&outcome)?,
                    summary,
                },
            )?;
            emit(
                &rec,
                json,
                &format!("settled {} for task {}", rec.dispatch_id, rec.task_id),
            )
        }
    }
}

pub fn cmd_inbox(action: InboxAction) -> Result<(), String> {
    match action {
        InboxAction::Send {
            run,
            from,
            to,
            body,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
    }
}

pub fn cmd_gate(action: GateAction) -> Result<(), String> {
    match action {
        GateAction::Create {
            run,
            task,
            question,
            options,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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

pub fn cmd_session(action: SessionAction) -> Result<(), String> {
    match action {
        SessionAction::Spawn {
            worktree,
            cwd,
            program,
            args,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            let resp: SessionReadResp = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_SESSION_READ,
                &SessionReadReq {
                    session_id: id,
                    after_seq: after,
                    max_bytes: None,
                },
            )?;
            emit(&resp, json, &resp.data_utf8)
        }
        SessionAction::Kill {
            id,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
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

pub fn cmd_approval(action: ApprovalAction) -> Result<(), String> {
    match action {
        ApprovalAction::List { state_dir, json } => {
            let dir = resolve_state_dir(state_dir)?;
            let items: Vec<PendingApprovalRecord> =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_APPROVAL_LIST)?;
            let human = items
                .iter()
                .map(|a| format!("{}  [{}]  {}", a.id, a.status, a.title))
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
            let dir = resolve_state_dir(state_dir)?;
            let rec: PendingApprovalRecord = rpc_call(
                &dir,
                SocketPlane::Client,
                CMD_APPROVAL_DECIDE,
                &ApprovalDecideReq {
                    approval_id: id,
                    allow,
                    actor,
                    note,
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

pub fn cmd_pair(action: PairAction) -> Result<(), String> {
    match action {
        PairAction::Create {
            surface,
            ttl_secs,
            trust,
            capabilities,
            state_dir,
            json,
        } => {
            let mesh_flags =
                crate::mesh::parse_pair_mesh_flags(trust.as_deref(), capabilities.as_deref())?;
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
            let dir = resolve_state_dir(state_dir)?;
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
    match raw {
        "todo" => Ok(WorktreeCardState::Todo),
        "in-progress" => Ok(WorktreeCardState::InProgress),
        "in-review" => Ok(WorktreeCardState::InReview),
        "completed" => Ok(WorktreeCardState::Completed),
        other => Err(format!(
            "invalid card state '{other}' (expected todo, in-progress, in-review, completed)"
        )),
    }
}

fn parse_task_status(raw: &str) -> Result<OrchTaskStatus, String> {
    match raw {
        "pending" => Ok(OrchTaskStatus::Pending),
        "ready" => Ok(OrchTaskStatus::Ready),
        "dispatched" => Ok(OrchTaskStatus::Dispatched),
        "completed" => Ok(OrchTaskStatus::Completed),
        "failed" => Ok(OrchTaskStatus::Failed),
        "blocked" => Ok(OrchTaskStatus::Blocked),
        other => Err(format!("invalid task status '{other}'")),
    }
}

fn is_unsafe_cli_char(ch: char) -> bool {
    crate::audit::is_unsafe_path_char(ch) || matches!(ch, '\u{E0000}'..='\u{E007F}')
}

fn resolve_state_dir(state_dir: Option<PathBuf>) -> Result<PathBuf, String> {
    let Some(dir) = state_dir else {
        return Ok(default_state_dir());
    };
    if dir.as_os_str().is_empty()
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || dir.to_string_lossy().chars().any(is_unsafe_cli_char)
    {
        return Err(
            "state_dir must be non-empty without '..' traversal or control/BiDi characters"
                .to_owned(),
        );
    }
    Ok(dir)
}

fn parse_pair_device_id(raw: &str) -> Result<[u8; 16], String> {
    let parsed = uuid::Uuid::parse_str(raw.trim())
        .map_err(|e| format!("daemon returned invalid paired device UUID '{raw}': {e}"))?;
    let bytes = *parsed.as_bytes();
    if bytes == [0u8; 16] {
        return Err("daemon returned nil paired device UUID".to_owned());
    }
    Ok(bytes)
}

#[cfg(test)]
mod orca_cli_hardening_tests {
    use super::*;

    #[test]
    fn parse_pair_device_id_rejects_malformed_and_nil_uuids() {
        assert!(parse_pair_device_id("not-a-uuid").is_err());
        assert!(parse_pair_device_id("00000000-0000-0000-0000-000000000000").is_err());
        let ok = parse_pair_device_id("12345678-1234-5678-1234-567812345678");
        assert!(ok.is_ok());
    }

    #[test]
    fn resolve_state_dir_rejects_empty_traversal_and_unsafe_chars() {
        assert!(resolve_state_dir(Some(PathBuf::from(""))).is_err());
        assert!(resolve_state_dir(Some(PathBuf::from("/tmp/../escape"))).is_err());
        assert!(resolve_state_dir(Some(PathBuf::from("/tmp/bad\u{202E}dir"))).is_err());
        assert!(resolve_state_dir(Some(PathBuf::from("/tmp/bad\u{E0001}dir"))).is_err());
        assert!(resolve_state_dir(Some(PathBuf::from("/tmp/srx-state"))).is_ok());
    }
}
