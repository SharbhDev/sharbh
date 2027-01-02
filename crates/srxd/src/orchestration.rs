//! Durable ORCA-parity worktree, orchestration DAG, mailbox, gate, approval, and pairing store.

use crate::DaemonError;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher, is_protected_path};
use srx_proto::{
    ApprovalDecideReq, DispatchRecord, GateCreateReq, GateListReq, GateRecord, GateResolveReq,
    GateResolveResp, GateStatus, MailboxCheckReq, MailboxMessage, MailboxSendReq, OrchTaskStatus,
    PairApproveReq, PairCreateReq, PairRevokeReq, PairedDeviceRecord, PendingApprovalRecord,
    RunCreateReq, RunRecord, RunUpdateReq, TaskCreateReq, TaskListReq, TaskRecord, TaskUpdateReq,
    ThreadArchiveReq, ThreadCheckpointCreateReq, ThreadCheckpointListReq, ThreadCheckpointRecord,
    ThreadCheckpointRevertReq, ThreadCheckpointRevertResp, ThreadCreateReq, ThreadEnvMode,
    ThreadHandoffReq, ThreadHandoffResp, ThreadQueueItem, ThreadQueueListReq, ThreadQueueMode,
    ThreadQueuePushReq, ThreadRecord, ThreadSettleReq, ThreadStatus, ThreadSwitchModelReq,
    ThreadUnsettleReq, WorkerDoneReq, WorkerListReq, WorkerStartReq, WorktreeApplyPatchReq,
    WorktreeApplyPatchResp, WorktreeCardState, WorktreeCardUpdateReq, WorktreeCommitReq,
    WorktreeCommitResp, WorktreeCreateReq, WorktreeDiffReq, WorktreeDiffResp, WorktreePrDraftReq,
    WorktreePrDraftResp, WorktreePushReq, WorktreePushResp, WorktreeRecord, WorktreeRemoveReq,
    WorktreeStatusReq, WorktreeStatusResp,
};
use srx_sys::{CowClone, NativeCowClone, OsClock, SystemClock};
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Maximum mailbox message body size in bytes (`256 KiB`).
pub const MAX_MAILBOX_BODY_BYTES: usize = 256 * 1024;
const MAX_MAILBOX_ADDR_BYTES: usize = 128;
const MAX_GATE_OPTIONS: usize = 32;
const MAX_TASK_DEPS: usize = 64;
const MAX_ORCH_LABEL_BYTES: usize = 256;
const MAX_ORCH_TEXT_BYTES: usize = 64 * 1024;
const MAX_LIST_RUN_ID_BYTES: usize = 128;

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_bidi_or_invisible(c))
}

fn validate_list_run_id(raw: &str) -> Result<&str, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DaemonError::BadRequest("run id cannot be empty".to_owned()));
    }
    if trimmed.len() > MAX_LIST_RUN_ID_BYTES || has_control_or_bidi(raw) {
        return Err(DaemonError::BadRequest(format!(
            "run id must be 1..={MAX_LIST_RUN_ID_BYTES} bytes without control or invisible characters"
        )));
    }
    Ok(trimmed)
}
/// Maximum unified Git diff payload returned by `worktree_diff` (`256 KiB`).
pub const MAX_WORKTREE_DIFF_BYTES: usize = 256 * 1024;
/// Maximum unified patch payload accepted by `worktree_apply_patch` (`2 MiB`).
pub const MAX_WORKTREE_APPLY_PATCH_BYTES: usize = 2 * 1024 * 1024;
/// Upper bound for read-only Git inspection commands (`status`, `rev-parse`, `diff`).
const GIT_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound for mutating or network Git commands (`worktree`, `apply`, `commit`, `push`).
const GIT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const GIT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_GIT_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_GIT_STDERR_BYTES: usize = 256 * 1024;

fn reject_if_symlink_or_nondir(path: &Path) -> Result<(), DaemonError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(DaemonError::Io(format!(
            "refusing symlink or non-directory: {}",
            path.display()
        )));
    }
    Ok(())
}

fn hardened_git_command(cwd: &Path) -> Command {
    #[cfg(windows)]
    const NULL_DEV: &str = "NUL";
    #[cfg(not(windows))]
    const NULL_DEV: &str = "/dev/null";

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(cwd)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            &format!("core.hooksPath={NULL_DEV}"),
            "-c",
            "protocol.ext.allow=never",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEV)
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
}

fn drain_bounded_stream<R: Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 4_096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                let keep = n.min(remaining);
                if keep > 0 {
                    out.extend_from_slice(&chunk[..keep]);
                }
                if keep < n {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

fn run_command_bounded(
    cmd: &mut Command,
    label: &str,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<BoundedCommandOutput, DaemonError> {
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| DaemonError::Io(format!("{label} failed to start: {e}")))?;

    let stdout_thread = child
        .stdout
        .take()
        .map(|stdout| std::thread::spawn(move || drain_bounded_stream(stdout, max_stdout_bytes)));
    let stderr_thread = child
        .stderr
        .take()
        .map(|stderr| std::thread::spawn(move || drain_bounded_stream(stderr, max_stderr_bytes)));
    let stdin_thread = match (stdin_bytes, child.stdin.take()) {
        (Some(bytes), Some(mut stdin)) => {
            let owned = bytes.to_vec();
            Some(std::thread::spawn(move || stdin.write_all(&owned)))
        }
        _ => None,
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(handle) = stdout_thread {
                        let _ = handle.join();
                    }
                    if let Some(handle) = stderr_thread {
                        let _ = handle.join();
                    }
                    if let Some(handle) = stdin_thread {
                        let _ = handle.join();
                    }
                    return Err(DaemonError::Io(format!(
                        "{label} timed out after {}ms",
                        timeout.as_millis()
                    )));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(GIT_POLL_INTERVAL));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(handle) = stdout_thread {
                    let _ = handle.join();
                }
                if let Some(handle) = stderr_thread {
                    let _ = handle.join();
                }
                if let Some(handle) = stdin_thread {
                    let _ = handle.join();
                }
                return Err(DaemonError::Io(format!("{label} wait failed: {e}")));
            }
        }
    };

    let (stdout, stdout_truncated) = stdout_thread
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let (stderr, _) = stderr_thread
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    if let Some(handle) = stdin_thread {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe && !status.success() => {}
            Ok(Err(e)) => {
                return Err(DaemonError::Io(format!("{label} stdin write failed: {e}")));
            }
            Err(_) => {
                return Err(DaemonError::Io(format!(
                    "{label} stdin writer thread panicked"
                )));
            }
        }
    }

    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

const ORCH_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS worktrees (
    id          TEXT PRIMARY KEY,
    slug        TEXT NOT NULL UNIQUE,
    branch      TEXT NOT NULL,
    path        TEXT NOT NULL,
    base_ref    TEXT NOT NULL,
    card_state  TEXT NOT NULL CHECK (card_state IN ('todo', 'in-progress', 'in-review', 'completed')),
    created_ns  INTEGER NOT NULL,
    updated_ns  INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS runs (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    worktree_id TEXT,
    max_depth   INTEGER NOT NULL CHECK (max_depth BETWEEN 1 AND 8),
    status      TEXT NOT NULL,
    created_ns  INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS tasks (
    id           TEXT PRIMARY KEY,
    run_id       TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    title        TEXT NOT NULL,
    spec         TEXT NOT NULL,
    depends_json TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('pending', 'ready', 'dispatched', 'completed', 'failed', 'blocked')),
    note         TEXT,
    created_ns   INTEGER NOT NULL,
    updated_ns   INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS dispatches (
    dispatch_id TEXT PRIMARY KEY,
    run_id      TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    worktree_id TEXT,
    session_id  TEXT,
    agent       TEXT NOT NULL,
    depth       INTEGER NOT NULL,
    status      TEXT NOT NULL,
    summary     TEXT,
    created_ns  INTEGER NOT NULL,
    settled_ns  INTEGER
) STRICT;

CREATE TABLE IF NOT EXISTS mailbox (
    id         TEXT PRIMARY KEY,
    run_id     TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    sender     TEXT NOT NULL,
    recipient  TEXT NOT NULL,
    body       TEXT NOT NULL,
    read       INTEGER NOT NULL DEFAULT 0 CHECK (read IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS mailbox_all_reads (
    message_id TEXT NOT NULL REFERENCES mailbox(id) ON DELETE CASCADE,
    reader     TEXT NOT NULL,
    PRIMARY KEY (message_id, reader)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS gates (
    id           TEXT PRIMARY KEY,
    run_id       TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    task_id      TEXT,
    question     TEXT NOT NULL,
    options_json TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
    decision     TEXT,
    resolved_by  TEXT,
    note         TEXT,
    created_ns   INTEGER NOT NULL,
    resolved_ns  INTEGER
) STRICT;

CREATE TABLE IF NOT EXISTS approvals (
    id            TEXT PRIMARY KEY,
    session_id    TEXT,
    title         TEXT NOT NULL,
    scope         TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'allowed', 'denied')),
    actor         TEXT,
    note          TEXT,
    created_ns    INTEGER NOT NULL,
    decided_ns    INTEGER,
    thread_id     TEXT,
    action_digest  TEXT,
    action_risk    TEXT,
    payload_blake3 BLOB
) STRICT;

CREATE TABLE IF NOT EXISTS paired_devices (
    id          TEXT PRIMARY KEY,
    surface     TEXT NOT NULL,
    ticket_code TEXT NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    approved    INTEGER NOT NULL DEFAULT 0 CHECK (approved IN (0, 1)),
    created_ns  INTEGER NOT NULL,
    expires_ns  INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_paired_devices_order
    ON paired_devices (created_ns DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_paired_devices_ticket
    ON paired_devices (ticket_code);

CREATE TABLE IF NOT EXISTS threads (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    provider    TEXT NOT NULL,
    model       TEXT NOT NULL,
    env_mode    TEXT NOT NULL CHECK (env_mode IN ('local', 'worktree')),
    worktree_id TEXT,
    session_id  TEXT,
    status      TEXT NOT NULL CHECK (status IN ('active', 'idle', 'settled', 'archived')),
    turn_count  INTEGER NOT NULL DEFAULT 0,
    created_ns  INTEGER NOT NULL,
    updated_ns  INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS thread_queue (
    id         TEXT PRIMARY KEY,
    thread_id  TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
    mode       TEXT NOT NULL CHECK (mode IN ('steer', 'queue')),
    prompt     TEXT NOT NULL,
    delivered  INTEGER NOT NULL DEFAULT 0 CHECK (delivered IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS thread_checkpoints (
    id           TEXT PRIMARY KEY,
    thread_id    TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
    turn_index   INTEGER NOT NULL,
    label        TEXT NOT NULL,
    tree_oid     TEXT NOT NULL,
    diff_summary TEXT NOT NULL,
    reverted     INTEGER NOT NULL DEFAULT 0 CHECK (reverted IN (0, 1)),
    created_ns   INTEGER NOT NULL
) STRICT;
"#;

/// Session and thread binding for a pending approval row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalBinding {
    pub session_id: Option<String>,
    pub thread_id: Option<String>,
}

/// Single-writer SQLite WAL store backing `srxd` live ORCA-parity commands.
pub struct OrchestrationStore {
    conn: Mutex<Connection>,
    workspace_root: PathBuf,
    pub(crate) worktrees_dir: PathBuf,
    // Keep last so Rust drops `Connection` before releasing `<db_path>.lock`.
    _custody_lock: Option<srx_store::DbCustodyLock>,
}

impl OrchestrationStore {
    /// Opens or creates `srx-orchestration.db` inside `state_dir`.
    pub fn open(state_dir: &Path, workspace_root: PathBuf) -> Result<Self, DaemonError> {
        let db_path = state_dir.join("srx-orchestration.db");
        let worktrees_dir = state_dir.join("worktrees");

        reject_if_symlink_or_nondir(&worktrees_dir)?;
        srx_sys::ensure_clean_dir(&worktrees_dir, "worktrees-dir")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        reject_if_symlink_or_nondir(&worktrees_dir)?;

        let custody_lock = srx_store::DbCustodyLock::acquire(&db_path)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        srx_store::prepare_db_and_sidecars_0600(&db_path)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let conn = srx_store::open_db_nofollow(&db_path)
            .map_err(|e| crate::boot_db_open_error(&db_path, e))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA mmap_size = 0;
             PRAGMA trusted_schema = OFF;",
        )
        .map_err(|e| crate::boot_db_open_error(&db_path, e))?;
        conn.execute_batch(ORCH_SCHEMA_SQL)
            .map_err(|e| crate::boot_db_open_error(&db_path, e))?;
        ensure_paired_devices_approved_col(&conn)?;
        ensure_approvals_binding_cols(&conn)?;
        srx_store::verify_sidecars_0600_lstat(&db_path)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let store = Self {
            conn: Mutex::new(conn),
            workspace_root,
            worktrees_dir,
            _custody_lock: Some(custody_lock),
        };
        let _ = store.reconcile_worktrees_on_boot();
        Ok(store)
    }

    /// Creates an isolated Git worktree (or seeded directory fallback) and persists its card.
    pub fn worktree_create(&self, req: &WorktreeCreateReq) -> Result<WorktreeRecord, DaemonError> {
        validate_slug(&req.slug)?;
        let branch = req
            .branch
            .clone()
            .unwrap_or_else(|| format!("task/{}", req.slug));
        validate_git_ref(&branch, "branch")?;
        let base_ref = req.base_ref.clone().unwrap_or_else(|| "HEAD".to_owned());
        validate_git_ref(&base_ref, "base_ref")?;
        reject_if_symlink_or_nondir(&self.worktrees_dir)?;
        let target_path = self.worktrees_dir.join(&req.slug);

        {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            let exists_in_db: Option<String> = conn
                .query_row(
                    "SELECT id FROM worktrees WHERE slug = ?1",
                    params![req.slug],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            if exists_in_db.is_some() {
                return Err(DaemonError::BadRequest(format!(
                    "worktree slug already exists: {}",
                    req.slug
                )));
            }
        }
        if std::fs::symlink_metadata(&target_path).is_ok() {
            // A leftover directory with no store row is the signature of a
            // create that stopped between `git worktree add` and the database
            // insert. Name the recovery step instead of dead-ending.
            return Err(DaemonError::BadRequest(format!(
                "worktree target already exists: {p}; if it is left over from an interrupted create, remove it with `git worktree remove --force {p}` and `git branch -d {branch}`, then try again",
                p = target_path.display()
            )));
        }

        // Run real `git worktree add` when workspace_root is a Git repository.
        let is_git_repo = self.workspace_root.join(".git").exists();
        let branch_existed_before = is_git_repo && self.git_branch_exists(&branch);
        if is_git_repo {
            let t3_lifecycle = load_committed_t3_lifecycle(&self.workspace_root, &base_ref)?;
            let sparse_patterns = match t3_lifecycle
                .as_ref()
                .and_then(|p| p.worktree_sparse_patterns_path.as_deref())
            {
                Some(rel) => Some(load_committed_sparse_patterns(
                    &self.workspace_root,
                    &base_ref,
                    rel,
                )?),
                None => None,
            };
            let use_sparse = sparse_patterns.is_some();
            let has_submodules = self.workspace_root.join(".gitmodules").exists();
            let use_cow_checkout = req.cow_seed && !has_submodules && !use_sparse;
            let mut cmd = hardened_git_command(&self.workspace_root);
            cmd.arg("worktree").arg("add");
            if use_cow_checkout || use_sparse {
                cmd.arg("--no-checkout");
            }
            cmd.arg("-b")
                .arg(&branch)
                .arg("--")
                .arg(&target_path)
                .arg(&base_ref);
            let output = match run_command_bounded(
                &mut cmd,
                "git worktree add",
                None,
                GIT_WRITE_TIMEOUT,
                MAX_GIT_STDOUT_BYTES,
                MAX_GIT_STDERR_BYTES,
            ) {
                Ok(out) => out,
                Err(err) => {
                    self.cleanup_failed_git_worktree(&target_path, &branch, branch_existed_before);
                    return Err(err);
                }
            };
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                self.cleanup_failed_git_worktree(&target_path, &branch, branch_existed_before);
                return Err(DaemonError::Io(format!("git worktree add: {stderr}")));
            }
            if let Some(ref patterns) = sparse_patterns {
                if let Err(err) = apply_worktree_sparse_checkout(&target_path, patterns) {
                    self.cleanup_failed_git_worktree(&target_path, &branch, branch_existed_before);
                    return Err(err);
                }
            } else if use_cow_checkout {
                let cow_ok = seed_git_worktree_cow(&self.workspace_root, &target_path, &base_ref);
                let mut read_tree_ok = false;
                if cow_ok {
                    // Populate the worktree index from HEAD so CoW-cloned files stay clean.
                    let mut rt = hardened_git_command(&target_path);
                    rt.args(["read-tree", "HEAD"]);
                    read_tree_ok = run_command_bounded(
                        &mut rt,
                        "git read-tree",
                        None,
                        GIT_WRITE_TIMEOUT,
                        MAX_GIT_STDOUT_BYTES,
                        MAX_GIT_STDERR_BYTES,
                    )
                    .is_ok_and(|out| out.status.success());
                }
                if cow_ok && read_tree_ok {
                    // Populate any tracked files skipped (e.g. symlinks) and refresh stat cache.
                    let mut ci = hardened_git_command(&target_path);
                    ci.args(["checkout-index", "-a"]);
                    let _ = run_command_bounded(
                        &mut ci,
                        "git checkout-index",
                        None,
                        GIT_WRITE_TIMEOUT,
                        MAX_GIT_STDOUT_BYTES,
                        MAX_GIT_STDERR_BYTES,
                    );
                    let mut ui = hardened_git_command(&target_path);
                    ui.args(["update-index", "-q", "--refresh"]);
                    let _ = run_command_bounded(
                        &mut ui,
                        "git update-index",
                        None,
                        GIT_WRITE_TIMEOUT,
                        MAX_GIT_STDOUT_BYTES,
                        MAX_GIT_STDERR_BYTES,
                    );
                } else {
                    let mut co = hardened_git_command(&target_path);
                    co.args(["checkout", "-f", "HEAD"]);
                    let co_out = match run_command_bounded(
                        &mut co,
                        "git checkout fallback",
                        None,
                        GIT_WRITE_TIMEOUT,
                        MAX_GIT_STDOUT_BYTES,
                        MAX_GIT_STDERR_BYTES,
                    ) {
                        Ok(out) => out,
                        Err(err) => {
                            self.cleanup_failed_git_worktree(
                                &target_path,
                                &branch,
                                branch_existed_before,
                            );
                            return Err(err);
                        }
                    };
                    if !co_out.status.success() {
                        let stderr = String::from_utf8_lossy(&co_out.stderr).trim().to_owned();
                        self.cleanup_failed_git_worktree(
                            &target_path,
                            &branch,
                            branch_existed_before,
                        );
                        return Err(DaemonError::Io(format!(
                            "git checkout fallback failed: {stderr}"
                        )));
                    }
                }
            }
            if let Some(ref plan) = t3_lifecycle
                && let Err(err) = apply_t3_worktree_submodules(
                    &self.workspace_root,
                    &target_path,
                    plan.worktree_submodules,
                    &plan.ignore_repositories,
                )
            {
                self.cleanup_failed_git_worktree(&target_path, &branch, branch_existed_before);
                return Err(err);
            }
            apply_committed_worktreeinclude(&self.workspace_root, &target_path);
        } else if req.cow_seed {
            NativeCowClone
                .clone_tree(
                    &self.workspace_root.to_string_lossy(),
                    &target_path.to_string_lossy(),
                )
                .map_err(|e| DaemonError::Io(format!("cow_seed failed: {e}")))?;
            if !target_path.exists() {
                let _ = srx_sys::ensure_clean_dir(&target_path, "worktree target")
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
            }
        } else {
            let _ = srx_sys::ensure_clean_dir(&target_path, "worktree target")
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        }

        let now_ns = SystemClock.now_ns();
        let rec = WorktreeRecord {
            id: uuid::Uuid::now_v7().to_string(),
            slug: req.slug.clone(),
            branch,
            path: target_path.to_string_lossy().into_owned(),
            base_ref,
            card_state: WorktreeCardState::Todo,
            created_ns: now_ns,
            updated_ns: now_ns,
        };
        let insert_res = {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            conn.execute(
                "INSERT INTO worktrees (id, slug, branch, path, base_ref, card_state, created_ns, updated_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    rec.id,
                    rec.slug,
                    rec.branch,
                    rec.path,
                    rec.base_ref,
                    rec.card_state.as_str(),
                    rec.created_ns,
                    rec.updated_ns,
                ],
            )
            .map_err(store_err)
        };
        if let Err(err) = insert_res {
            if is_git_repo {
                self.cleanup_failed_git_worktree(&target_path, &rec.branch, branch_existed_before);
            } else if target_path.exists() {
                let _ = srx_sys::remove_dir_all_nofollow(&target_path, "worktree-cleanup");
            }
            return Err(err);
        }
        if let Err(err) = self.isolate_worktree_target(&rec) {
            if let Ok(conn) = self.conn.lock() {
                let _ = conn.execute("DELETE FROM worktrees WHERE id = ?1", params![rec.id]);
            }
            if is_git_repo {
                self.cleanup_failed_git_worktree(&target_path, &rec.branch, branch_existed_before);
            } else if target_path.exists() {
                let _ = srx_sys::remove_dir_all_nofollow(&target_path, "worktree-cleanup");
            }
            return Err(err);
        }
        Ok(rec)
    }

    fn git_branch_exists(&self, branch: &str) -> bool {
        let mut cmd = hardened_git_command(&self.workspace_root);
        cmd.args(["show-ref", "--verify", "--quiet", "--"])
            .arg(format!("refs/heads/{branch}"));
        run_command_bounded(
            &mut cmd,
            "git show-ref",
            None,
            GIT_WRITE_TIMEOUT,
            MAX_GIT_STDOUT_BYTES,
            MAX_GIT_STDERR_BYTES,
        )
        .is_ok_and(|out| out.status.success())
    }

    fn cleanup_failed_git_worktree(
        &self,
        target_path: &Path,
        branch: &str,
        branch_existed_before: bool,
    ) {
        let mut rm_cmd = hardened_git_command(&self.workspace_root);
        rm_cmd
            .arg("worktree")
            .arg("remove")
            .arg("--force")
            .arg("--")
            .arg(target_path);
        let _ = run_command_bounded(
            &mut rm_cmd,
            "git worktree remove",
            None,
            GIT_WRITE_TIMEOUT,
            MAX_GIT_STDOUT_BYTES,
            MAX_GIT_STDERR_BYTES,
        );
        let mut prune_cmd = hardened_git_command(&self.workspace_root);
        prune_cmd.args(["worktree", "prune"]);
        let _ = run_command_bounded(
            &mut prune_cmd,
            "git worktree prune",
            None,
            GIT_WRITE_TIMEOUT,
            MAX_GIT_STDOUT_BYTES,
            MAX_GIT_STDERR_BYTES,
        );
        if target_path.exists() {
            let _ = srx_sys::remove_dir_all_nofollow(target_path, "worktree-cleanup");
        }
        if !branch_existed_before {
            let mut br_cmd = hardened_git_command(&self.workspace_root);
            br_cmd.args(["branch", "-D", "--"]).arg(branch);
            let _ = run_command_bounded(
                &mut br_cmd,
                "git branch -D",
                None,
                GIT_WRITE_TIMEOUT,
                MAX_GIT_STDOUT_BYTES,
                MAX_GIT_STDERR_BYTES,
            );
        }
    }

    fn state_root(&self) -> &Path {
        self.worktrees_dir
            .parent()
            .unwrap_or(self.worktrees_dir.as_path())
    }

    fn isolate_worktree_target(&self, rec: &WorktreeRecord) -> Result<(), DaemonError> {
        let target_dir = self.state_root().join("worktree-targets").join(&rec.id);
        srx_sys::ensure_private_dir(&target_dir, "worktree-target")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let env_dir = self.state_root().join("worktree-env");
        let env_root = srx_sys::ensure_private_dir(&env_dir, "worktree-env")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let body = format!("CARGO_TARGET_DIR={}\n", target_dir.display());
        use srx_sys::OsFs;
        srx_sys::NativeFs
            .write_atomic_under(&env_root, &rec.id, body.as_bytes())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        Ok(())
    }

    /// Records the owning session for `worktree_id`.
    pub fn set_worktree_owner(
        &self,
        worktree_id: &str,
        session_id: &str,
    ) -> Result<(), DaemonError> {
        let dir = self.state_root().join("worktree-owners");
        let root = srx_sys::ensure_private_dir(&dir, "worktree-owners")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        use srx_sys::OsFs;
        srx_sys::NativeFs
            .write_atomic_under(&root, worktree_id, session_id.as_bytes())
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        Ok(())
    }

    pub(crate) fn worktree_owner(&self, worktree_id: &str) -> Option<String> {
        let path = self.state_root().join("worktree-owners").join(worktree_id);
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        srx_sys::read_regular_file_capped(&path, 4096, "worktree-owner")
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    /// Removes a stale `worktree-owners/<worktree_id>` sidecar when its owning session is gone.
    pub fn clear_stale_worktree_owner(
        &self,
        worktree_id: &str,
        is_live: impl Fn(&str) -> bool,
    ) -> bool {
        if !is_valid_worktree_id(worktree_id) {
            return false;
        }
        let Some(owner) = self.worktree_owner(worktree_id) else {
            return false;
        };
        if is_live(&owner) {
            return false;
        }
        srx_sys::remove_regular_file_nofollow(
            &self.state_root().join("worktree-owners").join(worktree_id),
            "worktree-owner",
        )
        .is_ok()
    }

    /// Checks whether `path`'s parent matches `worktrees_dir`, canonicalizing symlinked OS prefixes.
    fn worktree_parent_matches(&self, path: &Path) -> bool {
        let Some(parent) = path.parent() else {
            return false;
        };
        if parent == self.worktrees_dir.as_path() {
            return true;
        }
        matches!(
            (
                std::fs::canonicalize(parent),
                std::fs::canonicalize(&self.worktrees_dir),
            ),
            (Ok(canon_p), Ok(canon_w)) if canon_p == canon_w
        )
    }

    /// Removes only the `.git/worktrees/<entry>` admin dir whose `gitdir` targets `target`.
    /// Never runs a global `git worktree prune`, so concurrent `worktree_create` calls stay safe.
    fn remove_stale_git_worktree_admin_entry(&self, target: &Path) -> bool {
        let admin_root = self.workspace_root.join(".git").join("worktrees");
        let Ok(meta) = std::fs::symlink_metadata(&admin_root) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
        let Some(name) = target.file_name() else {
            return false;
        };
        if !self.worktree_parent_matches(target) {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(&admin_root) else {
            return false;
        };
        let mut removed = false;
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let Ok(entry_meta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if entry_meta.file_type().is_symlink() || !entry_meta.file_type().is_dir() {
                continue;
            }
            let gitdir_file = entry_path.join("gitdir");
            let Ok(bytes) = srx_sys::read_regular_file_capped(&gitdir_file, 4096, "gitdir") else {
                continue;
            };
            let recorded = PathBuf::from(String::from_utf8_lossy(&bytes).trim());
            // The leaf no longer exists. Compare its literal name and resolve
            // only the existing parent, which Git may record without aliases.
            if recorded.ends_with(".git")
                && let Some(root) = recorded.parent()
                && root.file_name() == Some(name)
                && self.worktree_parent_matches(root)
                && srx_sys::remove_dir_all_nofollow(&entry_path, "git-worktree-admin").is_ok()
            {
                removed = true;
            }
        }
        removed
    }

    /// Cleans only clearly incomplete `.tmp-*` or empty unregistered dirs left by a crash.
    pub fn reconcile_worktrees_on_boot(&self) -> usize {
        if reject_if_symlink_or_nondir(&self.worktrees_dir).is_err() {
            return 0;
        }
        let Ok(rows) = self.worktree_list() else {
            return 0;
        };
        let known_paths: std::collections::BTreeSet<PathBuf> =
            rows.into_iter().map(|r| PathBuf::from(r.path)).collect();
        let Ok(entries) = std::fs::read_dir(&self.worktrees_dir) else {
            return 0;
        };
        let mut cleaned = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue;
            }
            if known_paths.contains(&path) {
                continue;
            }
            let is_tmp = name_str.starts_with(".tmp-");
            let is_empty = std::fs::read_dir(&path)
                .ok()
                .and_then(|mut it| it.next())
                .is_none();
            if (is_tmp || is_empty)
                && srx_sys::remove_dir_all_nofollow(&path, "worktree-reconcile").is_ok()
            {
                let _ = self.remove_stale_git_worktree_admin_entry(&path);
                cleaned += 1;
            }
        }
        cleaned
    }

    /// Returns the isolated `CARGO_TARGET_DIR` for `worktree_id`.
    pub fn worktree_target_dir(&self, worktree_id: &str) -> PathBuf {
        self.state_root().join("worktree-targets").join(worktree_id)
    }

    pub fn worktree_list(&self) -> Result<Vec<WorktreeRecord>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, slug, branch, path, base_ref, card_state, created_ns, updated_ns
                 FROM worktrees ORDER BY created_ns DESC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(WorktreeRecord {
                    id: r.get(0)?,
                    slug: r.get(1)?,
                    branch: r.get(2)?,
                    path: r.get(3)?,
                    base_ref: r.get(4)?,
                    card_state: parse_card_state(&r.get::<_, String>(5)?),
                    created_ns: r.get(6)?,
                    updated_ns: r.get(7)?,
                })
            })
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    pub fn worktree_status(
        &self,
        req: &WorktreeStatusReq,
    ) -> Result<WorktreeStatusResp, DaemonError> {
        reject_if_symlink_or_nondir(&self.worktrees_dir)?;
        let record = self.find_worktree(&req.id)?;
        let path = Path::new(&record.path);
        if !self.worktree_parent_matches(path) {
            return Err(DaemonError::BadRequest(
                "worktree path escapes state directory".to_owned(),
            ));
        }
        let verified_dir = match std::fs::symlink_metadata(path) {
            Ok(_) => Some(self.verified_worktree_dir(&record)?),
            Err(_) => None,
        };
        let exists = verified_dir.is_some();
        let (dirty_files, head_oid) = if let Some(ref verified) = verified_dir
            && verified.join(".git").exists()
        {
            // Status runs beside serial-lane git writers; skip the optional index refresh lock.
            let mut status_cmd = hardened_git_command(verified);
            status_cmd
                .arg("--no-optional-locks")
                .arg("status")
                .arg("--porcelain");
            let dirty = run_command_bounded(
                &mut status_cmd,
                "git status",
                None,
                GIT_READ_TIMEOUT,
                MAX_GIT_STDOUT_BYTES,
                MAX_GIT_STDERR_BYTES,
            )
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count() as u32
            })
            .unwrap_or(0);
            let mut head_cmd = hardened_git_command(verified);
            head_cmd.arg("rev-parse").arg("HEAD");
            let head = run_command_bounded(
                &mut head_cmd,
                "git rev-parse",
                None,
                GIT_READ_TIMEOUT,
                MAX_GIT_STDOUT_BYTES,
                MAX_GIT_STDERR_BYTES,
            )
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
            (dirty, head)
        } else {
            (0, None)
        };
        Ok(WorktreeStatusResp {
            record,
            exists,
            dirty_files,
            head_oid,
        })
    }

    pub fn worktree_diff(&self, req: &WorktreeDiffReq) -> Result<WorktreeDiffResp, DaemonError> {
        reject_if_symlink_or_nondir(&self.worktrees_dir)?;
        let record = self.find_worktree(&req.id)?;
        let raw_path = Path::new(&record.path);
        if !self.worktree_parent_matches(raw_path) {
            return Err(DaemonError::BadRequest(
                "worktree path escapes state directory".to_owned(),
            ));
        }
        let path = match std::fs::symlink_metadata(raw_path) {
            Ok(_) => self.verified_worktree_dir(&record)?,
            Err(_) => {
                return Ok(WorktreeDiffResp {
                    worktree_id: record.id,
                    diff_utf8: String::new(),
                    truncated: false,
                });
            }
        };
        if !path.join(".git").exists() {
            return Ok(WorktreeDiffResp {
                worktree_id: record.id,
                diff_utf8: String::new(),
                truncated: false,
            });
        }
        let mut cmd = hardened_git_command(&path);
        // Diff runs beside serial-lane git writers; skip the optional index refresh lock.
        cmd.args([
            "-c",
            "diff.external=",
            "-c",
            "core.pager=cat",
            // Git quotes non-ASCII names by default, and `worktree_apply_patch` refuses quotes.
            "-c",
            "core.quotePath=false",
            "--no-optional-locks",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--unified=3",
        ]);
        if req.cached {
            cmd.arg("--cached");
        }
        let output = run_command_bounded(
            &mut cmd,
            "git diff",
            None,
            GIT_READ_TIMEOUT,
            MAX_WORKTREE_DIFF_BYTES.saturating_add(4),
            MAX_GIT_STDERR_BYTES,
        )?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(DaemonError::Io(format!(
                "git diff exited with error: {}",
                stderr.trim()
            )));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let (diff_utf8, truncated) = if text.len() > MAX_WORKTREE_DIFF_BYTES {
            let mut end = MAX_WORKTREE_DIFF_BYTES;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            (text[..end].to_owned(), true)
        } else {
            (text.into_owned(), output.stdout_truncated)
        };
        Ok(WorktreeDiffResp {
            worktree_id: record.id,
            diff_utf8,
            truncated,
        })
    }

    pub fn worktree_apply_patch(
        &self,
        req: &WorktreeApplyPatchReq,
    ) -> Result<WorktreeApplyPatchResp, DaemonError> {
        validate_patch_payload(&req.patch_utf8)?;
        let record = self.find_worktree(&req.id)?;
        if let Some(owner) = self.worktree_owner(&record.id) {
            match req.session_id.as_deref().map(str::trim) {
                Some(sid) if sid == owner => {}
                _ => {
                    return Err(DaemonError::BadRequest(
                        "worktree owner hook refused a write from another session".to_owned(),
                    ));
                }
            }
        }
        let path = self.verified_worktree_dir(&record)?;
        if !path.join(".git").exists() {
            return Err(DaemonError::BadRequest(
                "worktree is not a git repository".to_owned(),
            ));
        }
        let mut cmd = hardened_git_command(&path);
        cmd.args(["apply", "--unidiff-zero"]);
        if req.cached {
            cmd.arg("--cached");
        }
        if req.reverse {
            cmd.arg("--reverse");
        }
        cmd.arg("-");
        let output = run_command_bounded(
            &mut cmd,
            "git apply",
            Some(req.patch_utf8.as_bytes()),
            GIT_WRITE_TIMEOUT,
            MAX_GIT_STDOUT_BYTES,
            MAX_GIT_STDERR_BYTES,
        )?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(DaemonError::Io(format!(
                "git apply failed: {}",
                stderr.trim()
            )));
        }
        Ok(WorktreeApplyPatchResp {
            worktree_id: record.id,
            applied: true,
        })
    }

    pub fn worktree_update_card(
        &self,
        req: &WorktreeCardUpdateReq,
    ) -> Result<WorktreeRecord, DaemonError> {
        if req.id.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "worktree id cannot be empty".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let changed = conn
            .execute(
                "UPDATE worktrees SET card_state = ?1, updated_ns = ?2 WHERE id = ?3 OR slug = ?3",
                params![req.card_state.as_str(), now_ns, req.id],
            )
            .map_err(store_err)?;
        if changed == 0 {
            return Err(DaemonError::BadRequest(format!(
                "worktree not found: {}",
                req.id
            )));
        }
        drop(conn);
        self.find_worktree(&req.id)
    }

    pub fn worktree_remove(&self, req: &WorktreeRemoveReq) -> Result<(), DaemonError> {
        reject_if_symlink_or_nondir(&self.worktrees_dir)?;
        let rec = self.find_worktree(&req.id)?;
        if !req.force {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            let in_use_run: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM runs WHERE worktree_id = ?1 AND status = 'active' LIMIT 1",
                    params![rec.id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            let in_use_dispatch: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM dispatches WHERE worktree_id = ?1 AND status = 'dispatched' LIMIT 1",
                    params![rec.id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            drop(conn);
            if in_use_run.is_some() || in_use_dispatch.is_some() {
                return Err(DaemonError::BadRequest(format!(
                    "worktree {} is in use by active run or dispatch; pass force=true to remove",
                    rec.id
                )));
            }
        }
        let path = Path::new(&rec.path);
        if !self.worktree_parent_matches(path) {
            return Err(DaemonError::BadRequest(format!(
                "refusing to remove worktree outside managed dir: {}",
                path.display()
            )));
        }
        if std::fs::symlink_metadata(path).is_ok() {
            let verified = self.verified_worktree_dir(&rec)?;
            let is_git_wt =
                self.workspace_root.join(".git").exists() && verified.join(".git").exists();
            if is_git_wt {
                let mut cmd = hardened_git_command(&self.workspace_root);
                cmd.arg("worktree").arg("remove");
                if req.force {
                    cmd.arg("--force");
                }
                cmd.arg("--").arg(&verified);
                let output = run_command_bounded(
                    &mut cmd,
                    "git worktree remove",
                    None,
                    GIT_WRITE_TIMEOUT,
                    MAX_GIT_STDOUT_BYTES,
                    MAX_GIT_STDERR_BYTES,
                )?;
                // A locked worktree is a deliberate act, and Git needs `-f -f`
                // on purpose. Refuse it, even with force, and keep the folder
                // and the registration. Name the exact recovery step.
                if !output.status.success()
                    && String::from_utf8_lossy(&output.stderr).contains("locked working tree")
                {
                    return Err(DaemonError::BadRequest(format!(
                        "worktree {} is locked; unlock it first with `git worktree unlock {}`, then remove it again",
                        rec.id,
                        verified.display()
                    )));
                }
                if !output.status.success() && !req.force {
                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                    return Err(DaemonError::Io(format!("git worktree remove: {stderr}")));
                }
            }
            if verified.exists() {
                // A non-git managed directory has no git safety net, so refuse to
                // delete one that still holds files unless force is set.
                if !is_git_wt
                    && !req.force
                    && std::fs::read_dir(&verified)
                        .ok()
                        .and_then(|mut entries| entries.next())
                        .is_some()
                {
                    return Err(DaemonError::BadRequest(format!(
                        "worktree {} has local files; pass force=true to remove",
                        rec.id
                    )));
                }
                srx_sys::remove_dir_all_nofollow(&verified, "worktree-delete")
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
                if is_git_wt {
                    let _ = self.remove_stale_git_worktree_admin_entry(&verified);
                }
            }
        } else if self.workspace_root.join(".git").exists() {
            // The worktree directory is already gone; remove only its own admin entry.
            let _ = self.remove_stale_git_worktree_admin_entry(path);
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute("DELETE FROM worktrees WHERE id = ?1", params![rec.id])
            .map_err(store_err)?;
        drop(conn);
        let _ = srx_sys::remove_regular_file_nofollow(
            &self.state_root().join("worktree-owners").join(&rec.id),
            "worktree-owner",
        );
        let _ = srx_sys::remove_regular_file_nofollow(
            &self.state_root().join("worktree-env").join(&rec.id),
            "worktree-env",
        );
        let _ = srx_sys::remove_dir_all_nofollow(
            &self.worktree_target_dir(&rec.id),
            "worktree-target-dir",
        );
        Ok(())
    }

    /// Forgets a worktree store row and its sidecar files without touching Git.
    ///
    /// The caller already unlinked the Git worktree with a path-scoped command.
    /// This never runs a global prune, so it cannot disturb another worktree.
    pub fn worktree_forget(&self, id: &str) -> Result<(), DaemonError> {
        if id.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "worktree id cannot be empty".to_owned(),
            ));
        }
        {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            conn.execute("DELETE FROM worktrees WHERE id = ?1", params![id])
                .map_err(store_err)?;
        }
        let _ = srx_sys::remove_regular_file_nofollow(
            &self.state_root().join("worktree-owners").join(id),
            "worktree-owner",
        );
        let _ = srx_sys::remove_regular_file_nofollow(
            &self.state_root().join("worktree-env").join(id),
            "worktree-env",
        );
        let _ =
            srx_sys::remove_dir_all_nofollow(&self.worktree_target_dir(id), "worktree-target-dir");
        Ok(())
    }

    pub fn run_create(&self, req: &RunCreateReq) -> Result<RunRecord, DaemonError> {
        if req.name.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "run name cannot be empty".to_owned(),
            ));
        }
        if req.name.len() > MAX_ORCH_LABEL_BYTES || has_control_or_bidi(&req.name) {
            return Err(DaemonError::BadRequest(format!(
                "run name must be 1..={MAX_ORCH_LABEL_BYTES} bytes without control or invisible characters"
            )));
        }
        let (clean_name, _) = LinearSecretMatcher::new().redact(&req.name);
        let max_depth = req.max_depth.unwrap_or(4).clamp(1, 8);
        let rec = RunRecord {
            id: uuid::Uuid::now_v7().to_string(),
            name: clean_name,
            worktree_id: req.worktree_id.clone(),
            max_depth,
            status: "active".to_owned(),
            created_ns: SystemClock.now_ns(),
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        if let Some(wt_id) = req.worktree_id.as_deref() {
            let wt_exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM worktrees WHERE id = ?1",
                    params![wt_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            if wt_exists.is_none() {
                return Err(DaemonError::BadRequest(format!(
                    "worktree not found: {wt_id}"
                )));
            }
        }
        conn.execute(
            "INSERT INTO runs (id, name, worktree_id, max_depth, status, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.id,
                rec.name,
                rec.worktree_id,
                rec.max_depth as i64,
                rec.status,
                rec.created_ns,
            ],
        )
        .map_err(store_err)?;
        Ok(rec)
    }

    pub fn run_list(&self) -> Result<Vec<RunRecord>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, worktree_id, max_depth, status, created_ns
                 FROM runs ORDER BY created_ns DESC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(RunRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    worktree_id: r.get(2)?,
                    max_depth: r.get::<_, i64>(3)?.max(1) as u32,
                    status: r.get(4)?,
                    created_ns: r.get(5)?,
                })
            })
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    pub fn run_update(&self, req: &RunUpdateReq) -> Result<RunRecord, DaemonError> {
        if req.run_id.trim().is_empty() {
            return Err(DaemonError::BadRequest("run id cannot be empty".to_owned()));
        }
        if !matches!(req.status.as_str(), "active" | "stopped" | "completed") {
            return Err(DaemonError::BadRequest(
                "invalid run status; expected active, stopped, or completed".to_owned(),
            ));
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let changed = conn
            .execute(
                "UPDATE runs SET status = ?1 WHERE id = ?2",
                params![req.status, req.run_id],
            )
            .map_err(store_err)?;
        if changed == 0 {
            return Err(DaemonError::BadRequest(format!(
                "run not found: {}",
                req.run_id
            )));
        }
        conn.query_row(
            "SELECT id, name, worktree_id, max_depth, status, created_ns
             FROM runs WHERE id = ?1",
            params![req.run_id],
            |r| {
                Ok(RunRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    worktree_id: r.get(2)?,
                    max_depth: r.get::<_, i64>(3)?.max(1) as u32,
                    status: r.get(4)?,
                    created_ns: r.get(5)?,
                })
            },
        )
        .map_err(store_err)
    }

    pub fn task_create(&self, req: &TaskCreateReq) -> Result<TaskRecord, DaemonError> {
        if req.run_id.trim().is_empty() {
            return Err(DaemonError::BadRequest("run id cannot be empty".to_owned()));
        }
        if req.title.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "task title cannot be empty".to_owned(),
            ));
        }
        if req.title.len() > MAX_ORCH_LABEL_BYTES || has_control_or_bidi(&req.title) {
            return Err(DaemonError::BadRequest(format!(
                "task title must be 1..={MAX_ORCH_LABEL_BYTES} bytes without control or invisible characters"
            )));
        }
        if req.spec.len() > MAX_ORCH_TEXT_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "task spec exceeds maximum of {MAX_ORCH_TEXT_BYTES} bytes"
            )));
        }
        if req.depends_on.len() > MAX_TASK_DEPS {
            return Err(DaemonError::BadRequest(format!(
                "task depends_on exceeds maximum of {MAX_TASK_DEPS}"
            )));
        }
        let mut dedup_deps: Vec<String> = Vec::with_capacity(req.depends_on.len());
        for dep in &req.depends_on {
            if dep.trim().is_empty() {
                return Err(DaemonError::BadRequest(
                    "dependency task id cannot be empty".to_owned(),
                ));
            }
            if !dedup_deps.contains(dep) {
                dedup_deps.push(dep.clone());
            }
        }
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let run_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM runs WHERE id = ?1",
                params![req.run_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_err)?;
        if run_exists.is_none() {
            return Err(DaemonError::BadRequest(format!(
                "run not found: {}",
                req.run_id
            )));
        }
        let mut all_completed = true;
        for dep in &dedup_deps {
            let status: Option<String> = tx
                .query_row(
                    "SELECT status FROM tasks WHERE id = ?1 AND run_id = ?2",
                    params![dep, req.run_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            let Some(status) = status else {
                return Err(DaemonError::BadRequest(format!(
                    "dependency task not found in run {}: {dep}",
                    req.run_id
                )));
            };
            if status != "completed" {
                all_completed = false;
            }
        }
        let initial_status = if all_completed {
            OrchTaskStatus::Ready
        } else {
            OrchTaskStatus::Pending
        };
        let matcher = LinearSecretMatcher::new();
        let (clean_title, _) = matcher.redact(&req.title);
        let (clean_spec, _) = matcher.redact(&req.spec);
        let now_ns = SystemClock.now_ns();
        let rec = TaskRecord {
            id: uuid::Uuid::now_v7().to_string(),
            run_id: req.run_id.clone(),
            title: clean_title,
            spec: clean_spec,
            depends_on: dedup_deps,
            status: initial_status,
            note: None,
            created_ns: now_ns,
            updated_ns: now_ns,
        };
        let deps_json =
            serde_json::to_string(&rec.depends_on).map_err(|e| DaemonError::Io(e.to_string()))?;
        tx.execute(
            "INSERT INTO tasks (id, run_id, title, spec, depends_json, status, note, created_ns, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8)",
            params![
                rec.id,
                rec.run_id,
                rec.title,
                rec.spec,
                deps_json,
                rec.status.as_str(),
                rec.created_ns,
                rec.updated_ns,
            ],
        )
        .map_err(store_err)?;
        tx.commit().map_err(store_err)?;
        Ok(rec)
    }

    pub fn task_update(&self, req: &TaskUpdateReq) -> Result<TaskRecord, DaemonError> {
        if req.task_id.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "task id cannot be empty".to_owned(),
            ));
        }
        if req.status == OrchTaskStatus::Dispatched {
            return Err(DaemonError::BadRequest(
                "cannot set task status directly to dispatched; use worker_start".to_owned(),
            ));
        }
        if req
            .note
            .as_deref()
            .is_some_and(|n| n.len() > MAX_ORCH_TEXT_BYTES)
        {
            return Err(DaemonError::BadRequest(format!(
                "task note exceeds maximum of {MAX_ORCH_TEXT_BYTES} bytes"
            )));
        }
        let now_ns = SystemClock.now_ns();
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let run_id: String = tx
            .query_row(
                "SELECT run_id FROM tasks WHERE id = ?1",
                params![req.task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_err)?
            .ok_or_else(|| DaemonError::BadRequest(format!("task not found: {}", req.task_id)))?;
        let clean_note = req
            .note
            .as_deref()
            .map(|n| LinearSecretMatcher::new().redact(n).0);
        tx.execute(
            "UPDATE tasks SET status = ?1, note = ?2, updated_ns = ?3 WHERE id = ?4",
            params![req.status.as_str(), clean_note, now_ns, req.task_id],
        )
        .map_err(store_err)?;
        if req.status == OrchTaskStatus::Completed {
            promote_ready_tasks(&tx, &run_id, now_ns)?;
        }
        let rec = get_task(&tx, &req.task_id)?;
        tx.commit().map_err(store_err)?;
        Ok(rec)
    }

    pub fn task_list(&self, req: &TaskListReq) -> Result<Vec<TaskRecord>, DaemonError> {
        let run_id = validate_list_run_id(&req.run_id)?;
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, run_id, title, spec, depends_json, status, note, created_ns, updated_ns
                 FROM tasks WHERE run_id = ?1 ORDER BY created_ns ASC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![run_id], map_task_row)
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    /// Starts a worker whose session, if any, already runs.
    pub fn worker_start(
        &self,
        req: &WorkerStartReq,
        session_id: Option<String>,
    ) -> Result<DispatchRecord, DaemonError> {
        self.worker_start_with(req, || Ok(session_id))
    }

    /// Starts a worker and gets its session from `spawn`.
    ///
    /// `spawn` runs after all checks, so a refused request never starts a command.
    /// It runs inside the transaction and must not use this store.
    pub fn worker_start_with(
        &self,
        req: &WorkerStartReq,
        spawn: impl FnOnce() -> Result<Option<String>, DaemonError>,
    ) -> Result<DispatchRecord, DaemonError> {
        if req.run_id.trim().is_empty() || req.task_id.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "run_id and task_id cannot be empty".to_owned(),
            ));
        }
        if req.agent.trim().is_empty() {
            return Err(DaemonError::BadRequest("agent cannot be empty".to_owned()));
        }
        if req.agent.len() > MAX_ORCH_LABEL_BYTES || has_control_or_bidi(&req.agent) {
            return Err(DaemonError::BadRequest(format!(
                "agent must be 1..={MAX_ORCH_LABEL_BYTES} bytes without control or invisible characters"
            )));
        }
        if let Some(raw_server) = req.target_server.as_deref() {
            let trimmed = raw_server.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
                || has_control_or_bidi(raw_server)
            {
                return Err(DaemonError::BadRequest(
                    "target_server must be 1..=128 non-whitespace characters".to_owned(),
                ));
            }
        }
        let scrubbed_prompt = match req.inject_prompt.as_deref() {
            Some(raw) => {
                if raw.trim().is_empty() || raw.len() > 16_384 {
                    return Err(DaemonError::BadRequest(
                        "inject_prompt must be 1..=16384 bytes".to_owned(),
                    ));
                }
                let matcher = LinearSecretMatcher::new();
                Some(matcher.redact(raw).0)
            }
            None => None,
        };
        let now_ns = SystemClock.now_ns();
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let (max_depth_i64, run_status): (i64, String) = tx
            .query_row(
                "SELECT max_depth, status FROM runs WHERE id = ?1",
                params![req.run_id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(store_err)?
            .ok_or_else(|| DaemonError::BadRequest(format!("run not found: {}", req.run_id)))?;
        if run_status != "active" {
            return Err(DaemonError::BadRequest(format!(
                "run {} is {run_status} and cannot dispatch workers",
                req.run_id
            )));
        }
        let max_depth = max_depth_i64.max(1) as u32;
        let next_depth = req.parent_depth.saturating_add(1);
        if next_depth > max_depth {
            return Err(DaemonError::BadRequest(format!(
                "nested worker depth {next_depth} exceeds max_depth {max_depth}"
            )));
        }
        let task_status: String = tx
            .query_row(
                "SELECT status FROM tasks WHERE id = ?1 AND run_id = ?2",
                params![req.task_id, req.run_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_err)?
            .ok_or_else(|| {
                DaemonError::BadRequest(format!(
                    "task {} not found in run {}",
                    req.task_id, req.run_id
                ))
            })?;
        if task_status == "completed" {
            return Err(DaemonError::BadRequest(format!(
                "task {} is already completed",
                req.task_id
            )));
        }
        if task_status == "pending" {
            return Err(DaemonError::BadRequest(format!(
                "task {} has unresolved dependencies (status=pending)",
                req.task_id
            )));
        }
        if task_status == "dispatched" {
            return Err(DaemonError::BadRequest(format!(
                "task {} already has an active dispatch",
                req.task_id
            )));
        }
        let active_dispatch_id: Option<String> = tx
            .query_row(
                "SELECT dispatch_id FROM dispatches WHERE task_id = ?1 AND status = 'dispatched' LIMIT 1",
                params![req.task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_err)?;
        if let Some(existing_dispatch) = active_dispatch_id {
            return Err(DaemonError::BadRequest(format!(
                "task {} already has unsettled dispatch {existing_dispatch}",
                req.task_id
            )));
        }
        let open_gate_id: Option<String> = tx
            .query_row(
                "SELECT id FROM gates WHERE run_id = ?1 AND task_id = ?2 AND status = 'open' LIMIT 1",
                params![req.run_id, req.task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_err)?;
        if let Some(gate_id) = open_gate_id {
            return Err(DaemonError::BadRequest(format!(
                "task {} is blocked by open decision gate {gate_id}",
                req.task_id
            )));
        }
        if let Some(wt_id) = req.worktree_id.as_deref() {
            let wt_exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM worktrees WHERE id = ?1",
                    params![wt_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            if wt_exists.is_none() {
                return Err(DaemonError::BadRequest(format!(
                    "worktree not found: {wt_id}"
                )));
            }
        }
        let session_id = spawn()?;
        let rec = DispatchRecord {
            dispatch_id: uuid::Uuid::now_v7().to_string(),
            run_id: req.run_id.clone(),
            task_id: req.task_id.clone(),
            worktree_id: req.worktree_id.clone(),
            session_id,
            agent: req.agent.clone(),
            depth: next_depth,
            status: "dispatched".to_owned(),
            summary: None,
            created_ns: now_ns,
            settled_ns: None,
        };
        tx.execute(
            "INSERT INTO dispatches (dispatch_id, run_id, task_id, worktree_id, session_id, agent, depth, status, summary, created_ns, settled_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, NULL)",
            params![
                rec.dispatch_id,
                rec.run_id,
                rec.task_id,
                rec.worktree_id,
                rec.session_id,
                rec.agent,
                rec.depth as i64,
                rec.status,
                rec.created_ns,
            ],
        )
        .map_err(store_err)?;
        tx.execute(
            "UPDATE tasks SET status = 'dispatched', updated_ns = ?1 WHERE id = ?2",
            params![now_ns, req.task_id],
        )
        .map_err(store_err)?;
        if let Some(body) = scrubbed_prompt {
            let msg_id = uuid::Uuid::now_v7().to_string();
            let recipient = format!("@dispatch:{}", rec.dispatch_id);
            tx.execute(
                "INSERT INTO mailbox (id, run_id, sender, recipient, body, read, created_ns)
                 VALUES (?1, ?2, 'coordinator', ?3, ?4, 0, ?5)",
                params![msg_id, rec.run_id, recipient, body, now_ns],
            )
            .map_err(store_err)?;
        }
        tx.commit().map_err(store_err)?;
        Ok(rec)
    }

    pub fn worker_done(&self, req: &WorkerDoneReq) -> Result<DispatchRecord, DaemonError> {
        if req.task_id.trim().is_empty() || req.dispatch_id.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "task_id and dispatch_id cannot be empty".to_owned(),
            ));
        }
        if !matches!(
            req.outcome,
            OrchTaskStatus::Completed | OrchTaskStatus::Failed | OrchTaskStatus::Blocked
        ) {
            return Err(DaemonError::BadRequest(format!(
                "worker_done outcome must be completed, failed, or blocked (got {})",
                req.outcome.as_str()
            )));
        }
        if req.summary.len() > MAX_ORCH_TEXT_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "worker_done summary exceeds maximum of {MAX_ORCH_TEXT_BYTES} bytes"
            )));
        }
        let now_ns = SystemClock.now_ns();
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let (run_id, task_id, status): (String, String, String) = tx
            .query_row(
                "SELECT run_id, task_id, status FROM dispatches WHERE dispatch_id = ?1",
                params![req.dispatch_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(store_err)?
            .ok_or_else(|| {
                DaemonError::BadRequest(format!("dispatch not found: {}", req.dispatch_id))
            })?;
        // ORCA invariant: worker_done requires BOTH matching task_id and dispatch_id.
        if task_id != req.task_id {
            return Err(DaemonError::BadRequest(format!(
                "dispatch {} belongs to task {}, not {}",
                req.dispatch_id, task_id, req.task_id
            )));
        }
        if status != "dispatched" {
            return Err(DaemonError::BadRequest(format!(
                "dispatch {} is already settled",
                req.dispatch_id
            )));
        }
        let (clean_summary, _) = LinearSecretMatcher::new().redact(&req.summary);
        tx.execute(
            "UPDATE dispatches SET status = 'settled', summary = ?1, settled_ns = ?2 WHERE dispatch_id = ?3 AND status = 'dispatched'",
            params![clean_summary, now_ns, req.dispatch_id],
        )
        .map_err(store_err)?;
        tx.execute(
            "UPDATE tasks SET status = ?1, note = ?2, updated_ns = ?3 WHERE id = ?4",
            params![req.outcome.as_str(), clean_summary, now_ns, req.task_id],
        )
        .map_err(store_err)?;
        if req.outcome == OrchTaskStatus::Completed {
            promote_ready_tasks(&tx, &run_id, now_ns)?;
        }
        let rec = tx
            .query_row(
                "SELECT dispatch_id, run_id, task_id, worktree_id, session_id, agent, depth, status, summary, created_ns, settled_ns
                 FROM dispatches WHERE dispatch_id = ?1",
                params![req.dispatch_id],
                |r| {
                    Ok(DispatchRecord {
                        dispatch_id: r.get(0)?,
                        run_id: r.get(1)?,
                        task_id: r.get(2)?,
                        worktree_id: r.get(3)?,
                        session_id: r.get(4)?,
                        agent: r.get(5)?,
                        depth: r.get::<_, i64>(6)?.max(0) as u32,
                        status: r.get(7)?,
                        summary: r.get(8)?,
                        created_ns: r.get(9)?,
                        settled_ns: r.get(10)?,
                    })
                },
            )
            .map_err(store_err)?;
        tx.commit().map_err(store_err)?;
        Ok(rec)
    }

    pub fn worker_list(&self, req: &WorkerListReq) -> Result<Vec<DispatchRecord>, DaemonError> {
        let run_id = validate_list_run_id(&req.run_id)?;
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT dispatch_id, run_id, task_id, worktree_id, session_id, agent, depth, status, summary, created_ns, settled_ns
                 FROM dispatches WHERE run_id = ?1 ORDER BY created_ns ASC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![run_id], |r| {
                Ok(DispatchRecord {
                    dispatch_id: r.get(0)?,
                    run_id: r.get(1)?,
                    task_id: r.get(2)?,
                    worktree_id: r.get(3)?,
                    session_id: r.get(4)?,
                    agent: r.get(5)?,
                    depth: r.get::<_, i64>(6)?.max(0) as u32,
                    status: r.get(7)?,
                    summary: r.get(8)?,
                    created_ns: r.get(9)?,
                    settled_ns: r.get(10)?,
                })
            })
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    pub fn mailbox_send(&self, req: &MailboxSendReq) -> Result<MailboxMessage, DaemonError> {
        if req.run_id.trim().is_empty() {
            return Err(DaemonError::BadRequest("run id cannot be empty".to_owned()));
        }
        if req.sender.trim().is_empty()
            || req.recipient.trim().is_empty()
            || req.body.trim().is_empty()
        {
            return Err(DaemonError::BadRequest(
                "mailbox sender, recipient, and body cannot be empty".to_owned(),
            ));
        }
        if req.sender.len() > MAX_MAILBOX_ADDR_BYTES
            || req.recipient.len() > MAX_MAILBOX_ADDR_BYTES
            || has_control_or_bidi(&req.sender)
            || has_control_or_bidi(&req.recipient)
        {
            return Err(DaemonError::BadRequest(format!(
                "mailbox sender and recipient must be 1..={MAX_MAILBOX_ADDR_BYTES} bytes without control or invisible characters"
            )));
        }
        if req.body.len() > MAX_MAILBOX_BODY_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "mailbox body exceeds {MAX_MAILBOX_BODY_BYTES} bytes"
            )));
        }
        let (clean_body, _) = LinearSecretMatcher::new().redact(&req.body);
        let msg = MailboxMessage {
            id: uuid::Uuid::now_v7().to_string(),
            run_id: req.run_id.clone(),
            sender: req.sender.clone(),
            recipient: req.recipient.clone(),
            body: clean_body,
            read: false,
            created_ns: SystemClock.now_ns(),
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let run_exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM runs WHERE id = ?1",
                params![req.run_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_err)?;
        if run_exists.is_none() {
            return Err(DaemonError::BadRequest(format!(
                "run not found: {}",
                req.run_id
            )));
        }
        conn.execute(
            "INSERT INTO mailbox (id, run_id, sender, recipient, body, read, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                msg.id,
                msg.run_id,
                msg.sender,
                msg.recipient,
                msg.body,
                msg.created_ns,
            ],
        )
        .map_err(store_err)?;
        Ok(msg)
    }

    /// Returns the unread messages for one recipient, and marks them as read on request.
    ///
    /// A direct or `@idle` message goes to the first reader. An `@all` message goes
    /// to each reader once, so `mailbox_all_reads` holds who read it.
    pub fn mailbox_check(&self, req: &MailboxCheckReq) -> Result<Vec<MailboxMessage>, DaemonError> {
        if req.run_id.trim().is_empty() {
            return Err(DaemonError::BadRequest("run id cannot be empty".to_owned()));
        }
        if req.recipient.trim().is_empty()
            || req.recipient.len() > MAX_MAILBOX_ADDR_BYTES
            || has_control_or_bidi(&req.recipient)
        {
            return Err(DaemonError::BadRequest(format!(
                "mailbox recipient must be 1..={MAX_MAILBOX_ADDR_BYTES} bytes without control or invisible characters"
            )));
        }
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let msgs = {
            let mut stmt = tx
                .prepare(
                    "SELECT id, run_id, sender, recipient, body, read, created_ns
                     FROM mailbox
                     WHERE run_id = ?1 AND read = 0 AND (recipient = ?2 OR recipient = '@all' OR recipient = '@idle')
                       AND NOT EXISTS (
                           SELECT 1 FROM mailbox_all_reads
                           WHERE message_id = mailbox.id AND reader = ?2)
                     ORDER BY created_ns ASC",
                )
                .map_err(store_err)?;
            let rows = stmt
                .query_map(params![req.run_id, req.recipient], |r| {
                    Ok(MailboxMessage {
                        id: r.get(0)?,
                        run_id: r.get(1)?,
                        sender: r.get(2)?,
                        recipient: r.get(3)?,
                        body: r.get(4)?,
                        read: r.get::<_, i64>(5)? == 1,
                        created_ns: r.get(6)?,
                    })
                })
                .map_err(store_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(store_err)?
        };
        if req.mark_read {
            for msg in &msgs {
                if msg.recipient == "@all" {
                    tx.execute(
                        "INSERT OR IGNORE INTO mailbox_all_reads (message_id, reader) VALUES (?1, ?2)",
                        params![msg.id, req.recipient],
                    )
                } else {
                    tx.execute("UPDATE mailbox SET read = 1 WHERE id = ?1", params![msg.id])
                }
                .map_err(store_err)?;
            }
        }
        tx.commit().map_err(store_err)?;
        Ok(msgs)
    }

    pub fn gate_create(&self, req: &GateCreateReq) -> Result<GateRecord, DaemonError> {
        if req.run_id.trim().is_empty() {
            return Err(DaemonError::BadRequest("run id cannot be empty".to_owned()));
        }
        if req.question.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "gate question cannot be empty".to_owned(),
            ));
        }
        if req.question.len() > MAX_ORCH_TEXT_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "gate question exceeds maximum of {MAX_ORCH_TEXT_BYTES} bytes"
            )));
        }
        if req.options.len() > MAX_GATE_OPTIONS {
            return Err(DaemonError::BadRequest(format!(
                "gate options exceed maximum of {MAX_GATE_OPTIONS}"
            )));
        }
        for opt in &req.options {
            if opt.trim().is_empty() || opt.len() > MAX_ORCH_LABEL_BYTES || has_control_or_bidi(opt)
            {
                return Err(DaemonError::BadRequest(format!(
                    "gate option must be 1..={MAX_ORCH_LABEL_BYTES} bytes without control or invisible characters"
                )));
            }
        }
        let matcher = LinearSecretMatcher::new();
        let (clean_question, _) = matcher.redact(&req.question);
        let clean_options: Vec<String> = req
            .options
            .iter()
            .map(|opt| matcher.redact(opt).0)
            .collect();
        let rec = GateRecord {
            id: uuid::Uuid::now_v7().to_string(),
            run_id: req.run_id.clone(),
            task_id: req.task_id.clone(),
            question: clean_question,
            options: clean_options,
            status: GateStatus::Open,
            decision: None,
            resolved_by: None,
            note: None,
            created_ns: SystemClock.now_ns(),
            resolved_ns: None,
        };
        let opts_json =
            serde_json::to_string(&rec.options).map_err(|e| DaemonError::Io(e.to_string()))?;
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let run_exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM runs WHERE id = ?1",
                params![req.run_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_err)?;
        if run_exists.is_none() {
            return Err(DaemonError::BadRequest(format!(
                "run not found: {}",
                req.run_id
            )));
        }
        if let Some(task_id) = req.task_id.as_deref() {
            let task_exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM tasks WHERE id = ?1 AND run_id = ?2",
                    params![task_id, req.run_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            if task_exists.is_none() {
                return Err(DaemonError::BadRequest(format!(
                    "task {task_id} not found in run {}",
                    req.run_id
                )));
            }
        }
        conn.execute(
            "INSERT INTO gates (id, run_id, task_id, question, options_json, status, decision, resolved_by, note, created_ns, resolved_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, 'open', NULL, NULL, NULL, ?6, NULL)",
            params![
                rec.id,
                rec.run_id,
                rec.task_id,
                rec.question,
                opts_json,
                rec.created_ns,
            ],
        )
        .map_err(store_err)?;
        Ok(rec)
    }

    pub fn gate_resolve(&self, req: &GateResolveReq) -> Result<GateResolveResp, DaemonError> {
        if req.gate_id.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "gate id cannot be empty".to_owned(),
            ));
        }
        if req.actor.trim().is_empty() || req.decision.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "gate actor and decision cannot be empty".to_owned(),
            ));
        }
        if req.actor.len() > MAX_MAILBOX_ADDR_BYTES || has_control_or_bidi(&req.actor) {
            return Err(DaemonError::BadRequest(format!(
                "gate actor must be 1..={MAX_MAILBOX_ADDR_BYTES} bytes without control or invisible characters"
            )));
        }
        if req.decision.len() > MAX_ORCH_LABEL_BYTES || has_control_or_bidi(&req.decision) {
            return Err(DaemonError::BadRequest(format!(
                "gate decision must be 1..={MAX_ORCH_LABEL_BYTES} bytes without control or invisible characters"
            )));
        }
        if req
            .note
            .as_deref()
            .is_some_and(|n| n.len() > MAX_ORCH_TEXT_BYTES)
        {
            return Err(DaemonError::BadRequest(format!(
                "gate note exceeds maximum of {MAX_ORCH_TEXT_BYTES} bytes"
            )));
        }
        let now_ns = SystemClock.now_ns();
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let matcher = LinearSecretMatcher::new();
        let (clean_decision, _) = matcher.redact(&req.decision);
        let clean_note = req.note.as_deref().map(|n| matcher.redact(n).0);
        let existing = get_gate(&tx, &req.gate_id)?;
        // First-wins semantics: return conflict=true if a second decision disagrees.
        if existing.status == GateStatus::Resolved {
            let conflict = existing.decision.as_deref() != Some(clean_decision.as_str());
            return Ok(GateResolveResp {
                gate: existing,
                conflict,
            });
        }
        tx.execute(
            "UPDATE gates SET status = 'resolved', decision = ?1, resolved_by = ?2, note = ?3, resolved_ns = ?4
             WHERE id = ?5 AND status = 'open'",
            params![clean_decision, req.actor, clean_note, now_ns, req.gate_id],
        )
        .map_err(store_err)?;
        let gate = get_gate(&tx, &req.gate_id)?;
        tx.commit().map_err(store_err)?;
        Ok(GateResolveResp {
            gate,
            conflict: false,
        })
    }

    pub fn gate_list(&self, req: &GateListReq) -> Result<Vec<GateRecord>, DaemonError> {
        let run_id = validate_list_run_id(&req.run_id)?;
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, run_id, task_id, question, options_json, status, decision, resolved_by, note, created_ns, resolved_ns
                 FROM gates WHERE run_id = ?1 ORDER BY created_ns ASC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![run_id], map_gate_row)
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    /// Creates a new pending approval record inside `approvals` with default digest and risk.
    pub fn approval_create(
        &self,
        session_id: Option<&str>,
        title: &str,
        scope: &str,
    ) -> Result<PendingApprovalRecord, DaemonError> {
        self.approval_create_bound(session_id, None, title, scope, None, None)
    }

    /// Creates a new pending approval record bound to optional thread, digest, and risk metadata.
    pub fn approval_create_bound(
        &self,
        session_id: Option<&str>,
        thread_id: Option<&str>,
        title: &str,
        scope: &str,
        action_digest: Option<&str>,
        action_risk: Option<&str>,
    ) -> Result<PendingApprovalRecord, DaemonError> {
        if title.trim().is_empty() || scope.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "approval title and scope must be non-empty".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let digest = action_digest
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| default_action_digest(session_id, thread_id, scope, title));
        let risk = action_risk
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| infer_action_risk(scope).to_owned());
        let payload_blake3 = srx_proto::compute_approval_payload_blake3(
            session_id,
            thread_id,
            scope,
            title,
            Some(&digest),
        );
        let rec = PendingApprovalRecord {
            id: uuid::Uuid::now_v7().to_string(),
            session_id: session_id.map(ToOwned::to_owned),
            title: title.to_owned(),
            scope: scope.to_owned(),
            status: "pending".to_owned(),
            created_ns: now_ns,
            decided_ns: None,
            thread_id: thread_id.map(ToOwned::to_owned),
            action_digest: Some(digest),
            action_risk: Some(risk),
            payload_blake3: Some(payload_blake3),
            assurance_ext: None,
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO approvals (id, session_id, title, scope, status, created_ns, thread_id, action_digest, action_risk, payload_blake3)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.id,
                rec.session_id,
                rec.title,
                rec.scope,
                rec.created_ns,
                rec.thread_id,
                rec.action_digest,
                rec.action_risk,
                payload_blake3.as_slice()
            ],
        )
        .map_err(store_err)?;
        Ok(rec)
    }

    pub fn approval_list(&self) -> Result<Vec<PendingApprovalRecord>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, session_id, title, scope, status, created_ns, decided_ns, thread_id, action_digest, action_risk, payload_blake3
                 FROM approvals ORDER BY created_ns DESC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                let blob: Option<Vec<u8>> = r.get(10)?;
                Ok(PendingApprovalRecord {
                    id: r.get(0)?,
                    session_id: r.get(1)?,
                    title: r.get(2)?,
                    scope: r.get(3)?,
                    status: r.get(4)?,
                    created_ns: r.get(5)?,
                    decided_ns: r.get(6)?,
                    thread_id: r.get(7)?,
                    action_digest: r.get(8)?,
                    action_risk: r.get(9)?,
                    payload_blake3: decode_opt_digest32(blob),
                    assurance_ext: None,
                })
            })
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    /// Returns `(status, note)` for a single approval row by ID.
    pub fn approval_status_and_note(
        &self,
        approval_id: &str,
    ) -> Result<Option<(String, Option<String>)>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.query_row(
            "SELECT status, note FROM approvals WHERE id = ?1",
            params![approval_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .optional()
        .map_err(store_err)
    }

    /// Returns `(session_id, thread_id)` for a pending approval row by ID.
    pub fn pending_approval_turn_binding(
        &self,
        approval_id: &str,
    ) -> Result<Option<PendingApprovalBinding>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.query_row(
            "SELECT session_id, thread_id FROM approvals WHERE id = ?1 AND status = 'pending'",
            params![approval_id],
            |r| {
                Ok(PendingApprovalBinding {
                    session_id: r.get::<_, Option<String>>(0)?,
                    thread_id: r.get::<_, Option<String>>(1)?,
                })
            },
        )
        .optional()
        .map_err(store_err)
    }

    /// Marks all pending turn-bound approvals (`thread_id LIKE 'turn-%'`) as denied on startup.
    pub fn expire_stale_turn_approvals(
        &self,
        actor: &str,
        note: &str,
    ) -> Result<usize, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "UPDATE approvals SET status = 'denied', actor = ?1, note = ?2, decided_ns = ?3
             WHERE status = 'pending' AND thread_id LIKE 'turn-%'",
            params![actor, note, now_ns],
        )
        .map_err(store_err)
    }

    pub fn approval_decide(
        &self,
        req: &ApprovalDecideReq,
    ) -> Result<PendingApprovalRecord, DaemonError> {
        if req.actor.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "approval actor cannot be empty".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let status = if req.allow { "allowed" } else { "denied" };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        struct PendingApprovalRow {
            session_id: Option<String>,
            title: String,
            scope: String,
            thread_id: Option<String>,
            action_digest: Option<String>,
            stored_blob: Option<Vec<u8>>,
        }
        let pending_row = conn
            .query_row(
                "SELECT session_id, title, scope, thread_id, action_digest, payload_blake3
                 FROM approvals WHERE id = ?1 AND status = 'pending'",
                params![req.approval_id],
                |r| {
                    Ok(PendingApprovalRow {
                        session_id: r.get(0)?,
                        title: r.get(1)?,
                        scope: r.get(2)?,
                        thread_id: r.get(3)?,
                        action_digest: r.get(4)?,
                        stored_blob: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(store_err)?;
        let Some(row) = pending_row else {
            return Err(DaemonError::BadRequest(format!(
                "pending approval not found: {}",
                req.approval_id
            )));
        };
        let recomputed = srx_proto::compute_approval_payload_blake3(
            row.session_id.as_deref(),
            row.thread_id.as_deref(),
            &row.scope,
            &row.title,
            row.action_digest.as_deref(),
        );
        let expected = match row.stored_blob.as_deref() {
            Some(raw_blob) => {
                let stored: [u8; 32] = raw_blob.try_into().map_err(|_| {
                    DaemonError::Store("corrupted stored approval payload_blake3 length".to_owned())
                })?;
                if ct_eq_32(&stored, &[0u8; 32]) {
                    return Err(DaemonError::Store(
                        "corrupted all-zero stored approval payload_blake3".to_owned(),
                    ));
                }
                if !ct_eq_32(&stored, &recomputed) {
                    return Err(DaemonError::Store(
                        "stored approval payload_blake3 drifted from approval columns".to_owned(),
                    ));
                }
                stored
            }
            None => recomputed,
        };
        if let Some(supplied) = req.payload_blake3 {
            if ct_eq_32(&supplied, &[0u8; 32]) {
                return Err(DaemonError::BadRequest(
                    "approval payload_blake3 cannot be all-zero".to_owned(),
                ));
            }
            if !ct_eq_32(&supplied, &expected) {
                return Err(DaemonError::BadRequest(
                    "approval payload_blake3 mismatch (TOCTOU rejected)".to_owned(),
                ));
            }
        }
        let changed = match row.stored_blob.as_deref() {
            Some(blob_bytes) => conn
                .execute(
                    "UPDATE approvals SET status = ?1, actor = ?2, note = ?3, decided_ns = ?4
                     WHERE id = ?5 AND status = 'pending' AND payload_blake3 = ?6",
                    params![
                        status,
                        req.actor,
                        req.note,
                        now_ns,
                        req.approval_id,
                        blob_bytes
                    ],
                )
                .map_err(store_err)?,
            None => conn
                .execute(
                    "UPDATE approvals SET status = ?1, actor = ?2, note = ?3, decided_ns = ?4
                     WHERE id = ?5 AND status = 'pending' AND payload_blake3 IS NULL",
                    params![status, req.actor, req.note, now_ns, req.approval_id],
                )
                .map_err(store_err)?,
        };
        if changed == 0 {
            return Err(DaemonError::BadRequest(format!(
                "pending approval not found: {}",
                req.approval_id
            )));
        }
        conn.query_row(
            "SELECT id, session_id, title, scope, status, created_ns, decided_ns, thread_id, action_digest, action_risk, payload_blake3
             FROM approvals WHERE id = ?1",
            params![req.approval_id],
            |r| {
                let blob: Option<Vec<u8>> = r.get(10)?;
                Ok(PendingApprovalRecord {
                    id: r.get(0)?,
                    session_id: r.get(1)?,
                    title: r.get(2)?,
                    scope: r.get(3)?,
                    status: r.get(4)?,
                    created_ns: r.get(5)?,
                    decided_ns: r.get(6)?,
                    thread_id: r.get(7)?,
                    action_digest: r.get(8)?,
                    action_risk: r.get(9)?,
                    payload_blake3: decode_opt_digest32(blob),
                    assurance_ext: None,
                })
            },
        )
        .map_err(store_err)
    }

    pub fn pair_create(&self, req: &PairCreateReq) -> Result<PairedDeviceRecord, DaemonError> {
        self.pair_create_with_policy(req, true)
    }

    pub fn pair_create_with_policy(
        &self,
        req: &PairCreateReq,
        require_approval: bool,
    ) -> Result<PairedDeviceRecord, DaemonError> {
        let surface = req.surface.trim();
        if has_control_or_bidi(&req.surface)
            || surface.is_empty()
            || surface.len() > 32
            || !surface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(DaemonError::BadRequest(
                "pair surface must be 1..=32 ASCII [A-Za-z0-9._-] characters".to_owned(),
            ));
        }
        let ttl = req.ttl_secs.unwrap_or(120).clamp(30, 120);
        let now_ns = SystemClock.now_ns();
        let id = uuid::Uuid::now_v7().to_string();
        let rand_uuid = uuid::Uuid::now_v7();
        let rb = rand_uuid.as_bytes();
        let ticket_code = format!(
            "SRX-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            rb[9], rb[10], rb[11], rb[12], rb[13], rb[14]
        );
        let approved = !require_approval;
        let rec = PairedDeviceRecord {
            id,
            surface: surface.to_owned(),
            ticket_code,
            revoked: false,
            approved,
            created_ns: now_ns,
            expires_ns: now_ns.saturating_add(i64::from(ttl) * 1_000_000_000),
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO paired_devices (id, surface, ticket_code, revoked, approved, created_ns, expires_ns)
             VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6)",
            params![
                rec.id,
                rec.surface,
                rec.ticket_code,
                i64::from(approved),
                rec.created_ns,
                rec.expires_ns,
            ],
        )
        .map_err(store_err)?;
        Ok(rec)
    }

    pub fn pair_list(&self) -> Result<Vec<PairedDeviceRecord>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, surface, ticket_code, revoked, approved, created_ns, expires_ns
                 FROM paired_devices ORDER BY created_ns DESC, id DESC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PairedDeviceRecord {
                    id: r.get(0)?,
                    surface: r.get(1)?,
                    ticket_code: r.get(2)?,
                    revoked: r.get::<_, i64>(3)? == 1,
                    approved: r.get::<_, i64>(4)? == 1,
                    created_ns: r.get(5)?,
                    expires_ns: r.get(6)?,
                })
            })
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    pub fn pair_count(&self) -> Result<u64, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM paired_devices", [], |r| r.get(0))
            .map_err(store_err)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    pub fn pair_find_by_ticket(
        &self,
        ticket_code: &str,
    ) -> Result<Option<PairedDeviceRecord>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.query_row(
            "SELECT id, surface, ticket_code, revoked, approved, created_ns, expires_ns
             FROM paired_devices
             WHERE ticket_code = ?1
             ORDER BY created_ns DESC, id DESC
             LIMIT 1",
            params![ticket_code],
            |r| {
                Ok(PairedDeviceRecord {
                    id: r.get(0)?,
                    surface: r.get(1)?,
                    ticket_code: r.get(2)?,
                    revoked: r.get::<_, i64>(3)? == 1,
                    approved: r.get::<_, i64>(4)? == 1,
                    created_ns: r.get(5)?,
                    expires_ns: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(store_err)
    }

    /// Returns a JSON-byte-bounded pair list prioritizing active, approved, unexpired devices.
    ///
    /// Used for legacy empty-body `CMD_PAIR_LIST` calls so replies stay below `INLINE_PAYLOAD_CAP`.
    pub fn pair_list_bounded(
        &self,
        now_ns: i64,
        max_bytes: usize,
    ) -> Result<Vec<PairedDeviceRecord>, DaemonError> {
        if max_bytes < 2 {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, surface, ticket_code, revoked, approved, created_ns, expires_ns
                 FROM paired_devices
                 ORDER BY
                   CASE
                     WHEN revoked = 0 AND approved = 1 AND expires_ns >= ?1 THEN 0
                     WHEN revoked = 0 AND expires_ns >= ?1 THEN 1
                     WHEN expires_ns >= ?1 THEN 2
                     ELSE 3
                   END ASC,
                   created_ns DESC,
                   id DESC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![now_ns], |r| {
                Ok(PairedDeviceRecord {
                    id: r.get(0)?,
                    surface: r.get(1)?,
                    ticket_code: r.get(2)?,
                    revoked: r.get::<_, i64>(3)? == 1,
                    approved: r.get::<_, i64>(4)? == 1,
                    created_ns: r.get(5)?,
                    expires_ns: r.get(6)?,
                })
            })
            .map_err(store_err)?;

        let mut items = Vec::new();
        let mut total_bytes = 2usize; // '[' + ']'
        for row in rows {
            let rec = row.map_err(store_err)?;
            let item_len = serde_json::to_vec(&rec)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .len();
            let sep = usize::from(!items.is_empty());
            if total_bytes.saturating_add(sep).saturating_add(item_len) > max_bytes {
                break;
            }
            total_bytes = total_bytes.saturating_add(sep).saturating_add(item_len);
            items.push(rec);
        }
        Ok(items)
    }

    /// Returns one keyset-paginated slice of `paired_devices` strictly below `MAX_PAIR_LIST_INLINE_BYTES`.
    pub fn pair_list_page(
        &self,
        req: &srx_proto::PairListPageReq,
    ) -> Result<srx_proto::PairListPageResp, DaemonError> {
        let cursor = match (req.after_created_ns, req.after_id.as_deref()) {
            (None, None) => None,
            (Some(ts), Some(id)) => {
                validate_t3_text("after_id", id, 128)?;
                Some((ts, id))
            }
            _ => {
                return Err(DaemonError::BadRequest(
                    "after_created_ns and after_id must both be set or both omitted".to_owned(),
                ));
            }
        };
        let limit = req
            .limit
            .unwrap_or(srx_proto::DEFAULT_PAIR_LIST_PAGE_LIMIT)
            .clamp(1, srx_proto::MAX_PAIR_LIST_PAGE_LIMIT) as usize;
        let fetch_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);

        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let total_raw: i64 = conn
            .query_row("SELECT COUNT(*) FROM paired_devices", [], |r| r.get(0))
            .map_err(store_err)?;
        let total_count = u64::try_from(total_raw).unwrap_or(0);

        let fetched: Vec<PairedDeviceRecord> = match cursor {
            None => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, surface, ticket_code, revoked, approved, created_ns, expires_ns
                         FROM paired_devices
                         ORDER BY created_ns DESC, id DESC
                         LIMIT ?1",
                    )
                    .map_err(store_err)?;
                let rows = stmt
                    .query_map(params![fetch_limit], |r| {
                        Ok(PairedDeviceRecord {
                            id: r.get(0)?,
                            surface: r.get(1)?,
                            ticket_code: r.get(2)?,
                            revoked: r.get::<_, i64>(3)? == 1,
                            approved: r.get::<_, i64>(4)? == 1,
                            created_ns: r.get(5)?,
                            expires_ns: r.get(6)?,
                        })
                    })
                    .map_err(store_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(store_err)?
            }
            Some((after_ns, after_id)) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, surface, ticket_code, revoked, approved, created_ns, expires_ns
                         FROM paired_devices
                         WHERE (created_ns < ?1) OR (created_ns = ?1 AND id < ?2)
                         ORDER BY created_ns DESC, id DESC
                         LIMIT ?3",
                    )
                    .map_err(store_err)?;
                let rows = stmt
                    .query_map(params![after_ns, after_id, fetch_limit], |r| {
                        Ok(PairedDeviceRecord {
                            id: r.get(0)?,
                            surface: r.get(1)?,
                            ticket_code: r.get(2)?,
                            revoked: r.get::<_, i64>(3)? == 1,
                            approved: r.get::<_, i64>(4)? == 1,
                            created_ns: r.get(5)?,
                            expires_ns: r.get(6)?,
                        })
                    })
                    .map_err(store_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(store_err)?
            }
        };

        const ENVELOPE_OVERHEAD_BYTES: usize = 256;
        let max_items_bytes = srx_proto::MAX_PAIR_LIST_INLINE_BYTES
            .saturating_sub(ENVELOPE_OVERHEAD_BYTES)
            .max(2);

        let mut items = Vec::with_capacity(fetched.len().min(limit));
        let mut items_bytes = 2usize; // '[' + ']'
        for rec in fetched.iter().take(limit) {
            let item_len = serde_json::to_vec(rec)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .len();
            let sep = usize::from(!items.is_empty());
            if !items.is_empty()
                && items_bytes.saturating_add(sep).saturating_add(item_len) > max_items_bytes
            {
                break;
            }
            items_bytes = items_bytes.saturating_add(sep).saturating_add(item_len);
            items.push(rec.clone());
        }

        let has_more = fetched.len() > items.len();
        let (next_created_ns, next_id) = if has_more {
            match items.last() {
                Some(last) => (Some(last.created_ns), Some(last.id.clone())),
                None => (None, None),
            }
        } else {
            (None, None)
        };

        Ok(srx_proto::PairListPageResp {
            items,
            next_created_ns,
            next_id,
            has_more,
            total_count,
        })
    }

    pub fn pair_approve(&self, req: &PairApproveReq) -> Result<PairedDeviceRecord, DaemonError> {
        let device_id = req.device_id.trim();
        if device_id.is_empty()
            || device_id.chars().count() > 128
            || device_id.chars().any(char::is_whitespace)
            || has_control_or_bidi(&req.device_id)
        {
            return Err(DaemonError::BadRequest("invalid device_id".to_owned()));
        }
        validate_t3_text("actor", &req.actor, 128)?;
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let changed = if req.approve {
            conn.execute(
                "UPDATE paired_devices SET approved = 1 WHERE id = ?1 AND revoked = 0",
                params![device_id],
            )
            .map_err(store_err)?
        } else {
            conn.execute(
                "UPDATE paired_devices SET approved = 0, revoked = 1 WHERE id = ?1",
                params![device_id],
            )
            .map_err(store_err)?
        };
        if changed == 0 {
            return Err(DaemonError::BadRequest(format!(
                "paired device not found or already revoked: {}",
                req.device_id
            )));
        }
        conn.query_row(
            "SELECT id, surface, ticket_code, revoked, approved, created_ns, expires_ns
             FROM paired_devices WHERE id = ?1",
            params![req.device_id],
            |r| {
                Ok(PairedDeviceRecord {
                    id: r.get(0)?,
                    surface: r.get(1)?,
                    ticket_code: r.get(2)?,
                    revoked: r.get::<_, i64>(3)? == 1,
                    approved: r.get::<_, i64>(4)? == 1,
                    created_ns: r.get(5)?,
                    expires_ns: r.get(6)?,
                })
            },
        )
        .map_err(store_err)
    }

    /// Creates a Multi-Agent Thread Hub thread (`CMD_THREAD_CREATE`).
    pub fn thread_create(&self, req: &ThreadCreateReq) -> Result<ThreadRecord, DaemonError> {
        validate_t3_text("title", &req.title, 200)?;
        let provider = normalize_thread_provider(&req.provider)?;
        validate_t3_text("model", &req.model, 128)?;
        reject_secret("title", &req.title)?;
        let worktree_id = match (&req.worktree_id, req.env_mode) {
            (Some(wt), _) => {
                let rec = self.find_worktree(wt)?;
                Some(rec.id)
            }
            (None, ThreadEnvMode::Worktree) if req.branch.is_some() => {
                // A v7 UUID starts with the time. Only its last digits are random.
                let raw_slug = format!("th-{}", &uuid::Uuid::now_v7().simple().to_string()[24..]);
                let wt = self.worktree_create(&WorktreeCreateReq {
                    slug: raw_slug,
                    branch: req.branch.clone(),
                    base_ref: None,
                    cow_seed: false,
                })?;
                Some(wt.id)
            }
            _ => None,
        };
        let now_ns = SystemClock.now_ns();
        let id = uuid::Uuid::now_v7().to_string();
        let rec = ThreadRecord {
            id,
            title: req.title.trim().to_owned(),
            provider,
            model: req.model.trim().to_owned(),
            env_mode: req.env_mode,
            worktree_id,
            session_id: None,
            status: ThreadStatus::Active,
            turn_count: 0,
            queued_count: 0,
            created_ns: now_ns,
            updated_ns: now_ns,
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO threads (id, title, provider, model, env_mode, worktree_id, session_id, status, turn_count, created_ns, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10)",
            params![
                rec.id,
                rec.title,
                rec.provider,
                rec.model,
                rec.env_mode.as_str(),
                rec.worktree_id,
                rec.session_id,
                rec.status.as_str(),
                rec.created_ns,
                rec.updated_ns,
            ],
        )
        .map_err(store_err)?;
        Ok(rec)
    }

    /// Lists Thread Hub threads ordered by most recently updated.
    pub fn thread_list(&self) -> Result<Vec<ThreadRecord>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT t.id, t.title, t.provider, t.model, t.env_mode, t.worktree_id, t.session_id,
                        t.status, t.turn_count,
                        (SELECT COUNT(*) FROM thread_queue q WHERE q.thread_id = t.id AND q.delivered = 0),
                        t.created_ns, t.updated_ns
                 FROM threads t ORDER BY t.updated_ns DESC",
            )
            .map_err(store_err)?;
        let rows = stmt.query_map([], map_thread_row).map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    /// Swaps provider and model mid-thread (`CMD_THREAD_SWITCH_MODEL`).
    pub fn thread_switch_model(
        &self,
        req: &ThreadSwitchModelReq,
    ) -> Result<ThreadRecord, DaemonError> {
        let provider = normalize_thread_provider(&req.provider)?;
        validate_t3_text("model", &req.model, 128)?;
        if let Some(reason) = req.reason.as_deref() {
            validate_t3_text("reason", reason, 256)?;
        }
        let now_ns = SystemClock.now_ns();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let changed = conn
            .execute(
                "UPDATE threads SET provider = ?1, model = ?2, updated_ns = ?3 WHERE id = ?4",
                params![provider, req.model.trim(), now_ns, req.thread_id],
            )
            .map_err(store_err)?;
        if changed == 0 {
            return Err(DaemonError::BadRequest(format!(
                "thread not found: {}",
                req.thread_id
            )));
        }
        get_thread(&conn, &req.thread_id)
    }

    /// Enqueues or steers a live prompt onto an active thread (`CMD_THREAD_QUEUE_PUSH`).
    pub fn thread_queue_push(
        &self,
        req: &ThreadQueuePushReq,
    ) -> Result<ThreadQueueItem, DaemonError> {
        const MAX_QUEUE_PER_THREAD: i64 = 64;
        const MAX_PROMPT_BYTES: usize = 16 * 1024;
        let prompt = req.prompt.trim();
        if prompt.is_empty() || prompt.len() > MAX_PROMPT_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "prompt length must be in 1..={MAX_PROMPT_BYTES}"
            )));
        }
        if prompt
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(DaemonError::BadRequest(
                "prompt contains disallowed control characters".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let item = ThreadQueueItem {
            id: uuid::Uuid::now_v7().to_string(),
            thread_id: req.thread_id.clone(),
            mode: req.mode,
            prompt: prompt.to_owned(),
            delivered: false,
            created_ns: now_ns,
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let thread = get_thread(&conn, &req.thread_id)?;
        if thread.status == ThreadStatus::Archived {
            return Err(DaemonError::BadRequest(format!(
                "cannot send or queue prompt on archived thread: {}",
                req.thread_id
            )));
        }
        let pending: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM thread_queue WHERE thread_id = ?1 AND delivered = 0",
                params![req.thread_id],
                |r| r.get(0),
            )
            .map_err(store_err)?;
        if pending >= MAX_QUEUE_PER_THREAD {
            return Err(DaemonError::BadRequest(format!(
                "thread queue cap reached ({MAX_QUEUE_PER_THREAD})"
            )));
        }
        conn.execute(
            "INSERT INTO thread_queue (id, thread_id, mode, prompt, delivered, created_ns)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![
                item.id,
                item.thread_id,
                item.mode.as_str(),
                item.prompt,
                item.created_ns,
            ],
        )
        .map_err(store_err)?;
        if thread.status == ThreadStatus::Settled {
            conn.execute(
                "UPDATE threads SET status = 'active', updated_ns = ?1 WHERE id = ?2",
                params![now_ns, req.thread_id],
            )
            .map_err(store_err)?;
        } else {
            conn.execute(
                "UPDATE threads SET updated_ns = ?1 WHERE id = ?2",
                params![now_ns, req.thread_id],
            )
            .map_err(store_err)?;
        }
        Ok(item)
    }

    /// Lists queued/steering prompts for a thread (`CMD_THREAD_QUEUE_LIST`).
    pub fn thread_queue_list(
        &self,
        req: &ThreadQueueListReq,
    ) -> Result<Vec<ThreadQueueItem>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let _ = get_thread(&conn, &req.thread_id)?;
        let mut stmt = conn
            .prepare(
                "SELECT id, thread_id, mode, prompt, delivered, created_ns
                 FROM thread_queue WHERE thread_id = ?1 ORDER BY created_ns ASC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![req.thread_id], |r| {
                let mode_str: String = r.get(2)?;
                Ok(ThreadQueueItem {
                    id: r.get(0)?,
                    thread_id: r.get(1)?,
                    mode: ThreadQueueMode::parse_slug(&mode_str).unwrap_or_default(),
                    prompt: r.get(3)?,
                    delivered: r.get::<_, i64>(4)? == 1,
                    created_ns: r.get(5)?,
                })
            })
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    /// Hands off a thread to another provider/model with secret-scrubbed summary (`CMD_THREAD_HANDOFF`).
    pub fn thread_handoff(&self, req: &ThreadHandoffReq) -> Result<ThreadHandoffResp, DaemonError> {
        let target_provider = normalize_thread_provider(&req.target_provider)?;
        validate_t3_text("target_model", &req.target_model, 128)?;
        let raw_summary = req.summary.as_deref().unwrap_or("Cross-agent handoff");
        if raw_summary.len() > 8 * 1024 {
            return Err(DaemonError::BadRequest(
                "handoff summary exceeds 8 KiB cap".to_owned(),
            ));
        }
        let scrubbed_summary = scrub_secrets(raw_summary);
        let source = {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            get_thread(&conn, &req.source_thread_id)?
        };
        let env_mode = if req.create_worktree {
            ThreadEnvMode::Worktree
        } else {
            source.env_mode
        };
        let branch = if req.create_worktree {
            Some(format!(
                "handoff/{}",
                &uuid::Uuid::now_v7().simple().to_string()[24..]
            ))
        } else {
            None
        };
        let target = self.thread_create(&ThreadCreateReq {
            title: format!("{} -> {target_provider}", source.title),
            provider: target_provider,
            model: req.target_model.clone(),
            env_mode,
            worktree_id: if req.create_worktree {
                None
            } else {
                source.worktree_id.clone()
            },
            branch,
        })?;
        Ok(ThreadHandoffResp {
            source_thread_id: source.id,
            target_thread: target,
            scrubbed_summary,
        })
    }

    /// Settles a thread while keeping it searchable (`CMD_THREAD_SETTLE`).
    pub fn thread_settle(&self, req: &ThreadSettleReq) -> Result<ThreadRecord, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let thread = get_thread(&conn, &req.thread_id)?;
        if thread.status == ThreadStatus::Archived {
            return Err(DaemonError::BadRequest(format!(
                "cannot settle archived thread: {}",
                req.thread_id
            )));
        }
        conn.execute(
            "UPDATE threads SET status = 'settled', updated_ns = ?1 WHERE id = ?2",
            params![now_ns, req.thread_id],
        )
        .map_err(store_err)?;
        get_thread(&conn, &req.thread_id)
    }

    /// Reopens a settled thread back to active (`CMD_THREAD_UNSETTLE`).
    pub fn thread_unsettle(&self, req: &ThreadUnsettleReq) -> Result<ThreadRecord, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let thread = get_thread(&conn, &req.thread_id)?;
        if thread.status == ThreadStatus::Archived {
            return Err(DaemonError::BadRequest(format!(
                "cannot unsettle archived thread: {}",
                req.thread_id
            )));
        }
        conn.execute(
            "UPDATE threads SET status = 'active', updated_ns = ?1 WHERE id = ?2",
            params![now_ns, req.thread_id],
        )
        .map_err(store_err)?;
        get_thread(&conn, &req.thread_id)
    }

    /// Archives a thread (`CMD_THREAD_ARCHIVE`).
    pub fn thread_archive(&self, req: &ThreadArchiveReq) -> Result<ThreadRecord, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let changed = conn
            .execute(
                "UPDATE threads SET status = 'archived', updated_ns = ?1 WHERE id = ?2",
                params![now_ns, req.thread_id],
            )
            .map_err(store_err)?;
        if changed == 0 {
            return Err(DaemonError::BadRequest(format!(
                "thread not found: {}",
                req.thread_id
            )));
        }
        get_thread(&conn, &req.thread_id)
    }

    /// Captures a turn-by-turn Git tree checkpoint for a thread (`CMD_THREAD_CHECKPOINT_CREATE`).
    pub fn thread_checkpoint_create(
        &self,
        req: &ThreadCheckpointCreateReq,
    ) -> Result<ThreadCheckpointRecord, DaemonError> {
        let thread = {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            get_thread(&conn, &req.thread_id)?
        };
        let cwd = self.thread_git_dir(&thread)?;
        let tree_oid = capture_tree_oid(&cwd)?;
        let diff_summary = capture_diff_stat(&cwd)?;
        let label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("turn checkpoint");
        validate_t3_text("label", label, 128)?;
        let now_ns = SystemClock.now_ns();
        let rec = ThreadCheckpointRecord {
            id: uuid::Uuid::now_v7().to_string(),
            thread_id: thread.id.clone(),
            turn_index: req.turn_index,
            label: label.to_owned(),
            tree_oid,
            diff_summary,
            created_ns: now_ns,
            reverted: false,
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO thread_checkpoints (id, thread_id, turn_index, label, tree_oid, diff_summary, reverted, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
            params![
                rec.id,
                rec.thread_id,
                i64::from(rec.turn_index),
                rec.label,
                rec.tree_oid,
                rec.diff_summary,
                rec.created_ns,
            ],
        )
        .map_err(store_err)?;
        conn.execute(
            "UPDATE threads SET turn_count = MAX(turn_count, ?1), updated_ns = ?2 WHERE id = ?3",
            params![i64::from(rec.turn_index), now_ns, rec.thread_id],
        )
        .map_err(store_err)?;
        Ok(rec)
    }

    /// Lists turn checkpoints recorded for a thread (`CMD_THREAD_CHECKPOINT_LIST`).
    pub fn thread_checkpoint_list(
        &self,
        req: &ThreadCheckpointListReq,
    ) -> Result<Vec<ThreadCheckpointRecord>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let _ = get_thread(&conn, &req.thread_id)?;
        let mut stmt = conn
            .prepare(
                "SELECT id, thread_id, turn_index, label, tree_oid, diff_summary, created_ns, reverted
                 FROM thread_checkpoints WHERE thread_id = ?1 ORDER BY created_ns DESC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![req.thread_id], |r| {
                Ok(ThreadCheckpointRecord {
                    id: r.get(0)?,
                    thread_id: r.get(1)?,
                    turn_index: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    label: r.get(3)?,
                    tree_oid: r.get(4)?,
                    diff_summary: r.get(5)?,
                    created_ns: r.get(6)?,
                    reverted: r.get::<_, i64>(7)? == 1,
                })
            })
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    /// Reverts a thread to a saved checkpoint with `expected_tree_oid` guard (`CMD_THREAD_CHECKPOINT_REVERT`).
    pub fn thread_checkpoint_revert(
        &self,
        req: &ThreadCheckpointRevertReq,
    ) -> Result<ThreadCheckpointRevertResp, DaemonError> {
        let (thread, cp) = {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            let t = get_thread(&conn, &req.thread_id)?;
            let c: ThreadCheckpointRecord = conn
                .query_row(
                    "SELECT id, thread_id, turn_index, label, tree_oid, diff_summary, created_ns, reverted
                     FROM thread_checkpoints WHERE id = ?1 AND thread_id = ?2",
                    params![req.checkpoint_id, req.thread_id],
                    |r| {
                        Ok(ThreadCheckpointRecord {
                            id: r.get(0)?,
                            thread_id: r.get(1)?,
                            turn_index: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                            label: r.get(3)?,
                            tree_oid: r.get(4)?,
                            diff_summary: r.get(5)?,
                            created_ns: r.get(6)?,
                            reverted: r.get::<_, i64>(7)? == 1,
                        })
                    },
                )
                .optional()
                .map_err(store_err)?
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!("checkpoint not found: {}", req.checkpoint_id))
                })?;
            (t, c)
        };
        if req.revert_files {
            let cwd = self.thread_git_dir(&thread)?;
            if let Some(expected) = req.expected_tree_oid.as_deref() {
                let current = capture_tree_oid(&cwd)?;
                if current != expected.trim() {
                    return Err(DaemonError::BadRequest(format!(
                        "checkpoint revert conflict: expected tree {expected}, found {current}"
                    )));
                }
            }
            let mut cmd = hardened_git_command(&cwd);
            cmd.args(["read-tree", "--reset", "-u", &cp.tree_oid]);
            let out = run_command_bounded(
                &mut cmd,
                "git read-tree",
                None,
                GIT_WRITE_TIMEOUT,
                MAX_GIT_STDOUT_BYTES,
                MAX_GIT_STDERR_BYTES,
            )?;
            if !out.status.success() {
                return Err(DaemonError::Io(format!(
                    "git read-tree failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
        }
        let now_ns = SystemClock.now_ns();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "UPDATE thread_checkpoints SET reverted = 1 WHERE id = ?1",
            params![cp.id],
        )
        .map_err(store_err)?;
        conn.execute(
            "UPDATE threads SET updated_ns = ?1 WHERE id = ?2",
            params![now_ns, thread.id],
        )
        .map_err(store_err)?;
        Ok(ThreadCheckpointRevertResp {
            checkpoint_id: cp.id,
            thread_id: thread.id,
            reverted_files: req.revert_files,
            restored_tree_oid: cp.tree_oid,
        })
    }

    /// Commits changes inside a managed worktree with hooks disabled (`CMD_WORKTREE_COMMIT`).
    pub fn worktree_commit(
        &self,
        req: &WorktreeCommitReq,
    ) -> Result<WorktreeCommitResp, DaemonError> {
        if req.worktree_id.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "worktree id cannot be empty".to_owned(),
            ));
        }
        let msg = req.message.trim();
        if msg.is_empty() || msg.len() > 4_096 {
            return Err(DaemonError::BadRequest(
                "commit message must be 1..=4096 bytes".to_owned(),
            ));
        }
        if msg
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(DaemonError::BadRequest(
                "commit message contains disallowed control characters".to_owned(),
            ));
        }
        reject_secret("message", msg)?;
        let wt = self.find_worktree(&req.worktree_id)?;
        let cwd = self.verified_worktree_dir(&wt)?;
        if req.stage_all {
            let mut add_cmd = hardened_git_command(&cwd);
            add_cmd.args(["add", "-A"]);
            let add = run_command_bounded(
                &mut add_cmd,
                "git add",
                None,
                GIT_WRITE_TIMEOUT,
                MAX_GIT_STDOUT_BYTES,
                MAX_GIT_STDERR_BYTES,
            )?;
            if !add.status.success() {
                return Err(DaemonError::Io(format!(
                    "git add failed: {}",
                    String::from_utf8_lossy(&add.stderr).trim()
                )));
            }
        }
        let mut commit_cmd = hardened_git_command(&cwd);
        commit_cmd.args([
            "-c",
            "user.name=Sharbh Operator",
            "-c",
            "user.email=operator@sharbh.local",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            msg,
        ]);
        let commit = run_command_bounded(
            &mut commit_cmd,
            "git commit",
            None,
            GIT_WRITE_TIMEOUT,
            MAX_GIT_STDOUT_BYTES,
            MAX_GIT_STDERR_BYTES,
        )?;
        if !commit.status.success() {
            // git prints "nothing to commit" to stdout, so fall back to stdout
            // when stderr is empty to keep the failure reason visible.
            let stderr = String::from_utf8_lossy(&commit.stderr);
            let detail = if stderr.trim().is_empty() {
                String::from_utf8_lossy(&commit.stdout).trim().to_owned()
            } else {
                stderr.trim().to_owned()
            };
            return Err(DaemonError::BadRequest(format!(
                "git commit failed: {detail}"
            )));
        }
        let oid = run_git_stdout(&cwd, &["rev-parse", "HEAD"])?;
        let summary = run_git_stdout(&cwd, &["show", "--stat", "--oneline", "-n", "1"])?;
        Ok(WorktreeCommitResp {
            worktree_id: wt.id,
            commit_oid: oid,
            branch: wt.branch,
            summary,
        })
    }

    /// Pushes a managed worktree branch without `--force`, gated by `AirgapLocal` and `approval_actor` (`CMD_WORKTREE_PUSH`).
    pub fn worktree_push(
        &self,
        req: &WorktreePushReq,
        airgap: bool,
    ) -> Result<WorktreePushResp, DaemonError> {
        if airgap {
            return Err(DaemonError::Policy(
                "worktree push blocked in AirgapLocal egress tier".to_owned(),
            ));
        }
        let actor = req.approval_actor.as_deref().unwrap_or("").trim();
        if actor.is_empty() {
            return Err(DaemonError::Policy(
                "explicit approval_actor is required before git push".to_owned(),
            ));
        }
        validate_t3_text("approval_actor", actor, 128)?;
        let remote = req.remote.as_deref().unwrap_or("origin").trim();
        validate_git_ref(remote, "remote")?;
        let wt = self.find_worktree(&req.worktree_id)?;
        validate_git_ref(&wt.branch, "branch")?;
        let cwd = self.verified_worktree_dir(&wt)?;
        let mut cmd = hardened_git_command(&cwd);
        cmd.arg("push");
        if req.set_upstream {
            cmd.arg("-u");
        }
        cmd.arg("--").arg(remote).arg(&wt.branch);
        let out = run_command_bounded(
            &mut cmd,
            "git push",
            None,
            GIT_WRITE_TIMEOUT,
            MAX_GIT_STDOUT_BYTES,
            MAX_GIT_STDERR_BYTES,
        )?;
        if !out.status.success() {
            return Err(DaemonError::BadRequest(format!(
                "git push failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(WorktreePushResp {
            worktree_id: wt.id,
            remote: remote.to_owned(),
            branch: wt.branch,
            pushed: true,
            message: format!("pushed with approval by {actor}"),
        })
    }

    /// Generates an offline structured Pull Request draft from a worktree (`CMD_WORKTREE_PR_DRAFT`).
    pub fn worktree_pr_draft(
        &self,
        req: &WorktreePrDraftReq,
    ) -> Result<WorktreePrDraftResp, DaemonError> {
        let wt = self.find_worktree(&req.worktree_id)?;
        let cwd = self.verified_worktree_dir(&wt)?;
        let base_branch = req
            .base_branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&wt.base_ref)
            .to_owned();
        validate_git_ref(&base_branch, "base_branch")?;
        let range = format!("{base_branch}..HEAD");
        let log =
            run_git_stdout(&cwd, &["log", "--oneline", "-n", "20", &range]).unwrap_or_default();
        let numstat = run_git_stdout(&cwd, &["diff", "--numstat", &range]).unwrap_or_default();
        let (mut files_changed, mut insertions, mut deletions) = (0u32, 0u32, 0u32);
        for line in numstat.lines() {
            let mut cols = line.split('\t');
            let (Some(ins), Some(del), Some(_)) = (cols.next(), cols.next(), cols.next()) else {
                continue;
            };
            files_changed = files_changed.saturating_add(1);
            if let Ok(v) = ins.parse::<u32>() {
                insertions = insertions.saturating_add(v);
            }
            if let Ok(v) = del.parse::<u32>() {
                deletions = deletions.saturating_add(v);
            }
        }
        let title = req
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("Merge {} into {base_branch}", wt.branch));
        validate_t3_text("title", &title, 200)?;
        let commits_md = if log.trim().is_empty() {
            "* (no commits ahead of base)".to_owned()
        } else {
            log.lines()
                .map(|l| format!("* {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let body_markdown = format!(
            "## Summary\n\nBranch `{}` into `{base_branch}` (`{files_changed}` files, `+{insertions}` / `-{deletions}`).\n\n## Commits\n\n{commits_md}\n",
            wt.branch
        );
        reject_secret("title", &title)?;
        reject_secret("body_markdown", &body_markdown)?;
        Ok(WorktreePrDraftResp {
            worktree_id: wt.id,
            head_branch: wt.branch,
            base_branch,
            title,
            body_markdown,
            files_changed,
            insertions,
            deletions,
        })
    }

    fn thread_git_dir(&self, thread: &ThreadRecord) -> Result<PathBuf, DaemonError> {
        if let Some(wt_id) = thread.worktree_id.as_deref() {
            let wt = self.find_worktree(wt_id)?;
            self.verified_worktree_dir(&wt)
        } else {
            Ok(self.workspace_root.clone())
        }
    }

    pub(crate) fn verified_worktree_dir(
        &self,
        wt: &WorktreeRecord,
    ) -> Result<PathBuf, DaemonError> {
        reject_if_symlink_or_nondir(&self.worktrees_dir)?;
        let path = PathBuf::from(&wt.path);
        if !self.worktree_parent_matches(&path) {
            return Err(DaemonError::BadRequest(
                "worktree path escapes state directory".to_owned(),
            ));
        }
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| DaemonError::BadRequest(format!("worktree directory missing: {e}")))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(DaemonError::BadRequest(format!(
                "refusing symlink or non-directory worktree: {}",
                path.display()
            )));
        }
        let canon_parent = std::fs::canonicalize(&self.worktrees_dir).map_err(|e| {
            DaemonError::BadRequest(format!("cannot canonicalize worktrees dir: {e}"))
        })?;
        let canon_path = std::fs::canonicalize(&path).map_err(|e| {
            DaemonError::BadRequest(format!("cannot canonicalize worktree dir: {e}"))
        })?;
        if !canon_path.starts_with(&canon_parent) || canon_path == canon_parent {
            return Err(DaemonError::BadRequest(
                "worktree path escapes state directory".to_owned(),
            ));
        }
        Ok(canon_path)
    }

    pub fn pair_revoke(&self, req: &PairRevokeReq) -> Result<(), DaemonError> {
        let device_id = req.device_id.trim();
        if device_id.is_empty()
            || device_id.chars().count() > 128
            || device_id.chars().any(char::is_whitespace)
            || has_control_or_bidi(&req.device_id)
        {
            return Err(DaemonError::BadRequest("invalid device_id".to_owned()));
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let changed = conn
            .execute(
                "UPDATE paired_devices SET revoked = 1 WHERE id = ?1",
                params![device_id],
            )
            .map_err(store_err)?;
        if changed == 0 {
            return Err(DaemonError::BadRequest(format!(
                "paired device not found: {device_id}"
            )));
        }
        Ok(())
    }

    pub(crate) fn find_worktree(&self, id_or_slug: &str) -> Result<WorktreeRecord, DaemonError> {
        if id_or_slug.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "worktree id cannot be empty".to_owned(),
            ));
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.query_row(
            "SELECT id, slug, branch, path, base_ref, card_state, created_ns, updated_ns
             FROM worktrees WHERE id = ?1 OR slug = ?1",
            params![id_or_slug],
            |r| {
                Ok(WorktreeRecord {
                    id: r.get(0)?,
                    slug: r.get(1)?,
                    branch: r.get(2)?,
                    path: r.get(3)?,
                    base_ref: r.get(4)?,
                    card_state: parse_card_state(&r.get::<_, String>(5)?),
                    created_ns: r.get(6)?,
                    updated_ns: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(store_err)?
        .ok_or_else(|| DaemonError::BadRequest(format!("worktree not found: {id_or_slug}")))
    }
}

/// Validates a worktree identifier or slug across daemon, UI, web, and relay boundaries.
pub(crate) fn is_valid_worktree_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && !raw.contains("..")
        && !raw.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || srx_policy::is_invisible_format(c)
                || matches!(c, '/' | '\\')
        })
}

fn validate_slug(slug: &str) -> Result<(), DaemonError> {
    if slug.is_empty()
        || slug.len() > 64
        || slug.starts_with('-')
        || slug.starts_with('.')
        || slug.contains("..")
        || !slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(DaemonError::BadRequest(format!(
            "invalid worktree slug: {slug}"
        )));
    }
    Ok(())
}

fn validate_git_ref(raw: &str, field: &str) -> Result<(), DaemonError> {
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
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'/' || b == b'-')
    {
        return Err(DaemonError::BadRequest(format!("invalid {field}: {raw}")));
    }
    Ok(())
}

fn deps_completed(conn: &Connection, deps: &[String]) -> Result<bool, DaemonError> {
    for dep in deps {
        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM tasks WHERE id = ?1",
                params![dep],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_err)?;
        if status.as_deref() != Some("completed") {
            return Ok(false);
        }
    }
    Ok(true)
}

fn promote_ready_tasks(conn: &Connection, run_id: &str, now_ns: i64) -> Result<(), DaemonError> {
    let mut stmt = conn
        .prepare("SELECT id, depends_json FROM tasks WHERE run_id = ?1 AND status = 'pending'")
        .map_err(store_err)?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(store_err)?;
    let pending: Vec<(String, String)> = rows.collect::<Result<Vec<_>, _>>().map_err(store_err)?;
    for (task_id, deps_json) in pending {
        let deps: Vec<String> = serde_json::from_str(&deps_json).unwrap_or_default();
        if deps_completed(conn, &deps)? {
            conn.execute(
                "UPDATE tasks SET status = 'ready', updated_ns = ?1 WHERE id = ?2",
                params![now_ns, task_id],
            )
            .map_err(store_err)?;
        }
    }
    Ok(())
}

fn get_task(conn: &Connection, task_id: &str) -> Result<TaskRecord, DaemonError> {
    conn.query_row(
        "SELECT id, run_id, title, spec, depends_json, status, note, created_ns, updated_ns
         FROM tasks WHERE id = ?1",
        params![task_id],
        map_task_row,
    )
    .optional()
    .map_err(store_err)?
    .ok_or_else(|| DaemonError::BadRequest(format!("task not found: {task_id}")))
}

fn get_gate(conn: &Connection, gate_id: &str) -> Result<GateRecord, DaemonError> {
    conn.query_row(
        "SELECT id, run_id, task_id, question, options_json, status, decision, resolved_by, note, created_ns, resolved_ns
         FROM gates WHERE id = ?1",
        params![gate_id],
        map_gate_row,
    )
    .optional()
    .map_err(store_err)?
    .ok_or_else(|| DaemonError::BadRequest(format!("gate not found: {gate_id}")))
}

fn map_task_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
    let deps_json: String = r.get(4)?;
    let depends_on: Vec<String> = serde_json::from_str(&deps_json).unwrap_or_default();
    Ok(TaskRecord {
        id: r.get(0)?,
        run_id: r.get(1)?,
        title: r.get(2)?,
        spec: r.get(3)?,
        depends_on,
        status: parse_task_status(&r.get::<_, String>(5)?),
        note: r.get(6)?,
        created_ns: r.get(7)?,
        updated_ns: r.get(8)?,
    })
}

fn map_gate_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<GateRecord> {
    let opts_json: String = r.get(4)?;
    let options: Vec<String> = serde_json::from_str(&opts_json).unwrap_or_default();
    let status = if r.get::<_, String>(5)? == "resolved" {
        GateStatus::Resolved
    } else {
        GateStatus::Open
    };
    Ok(GateRecord {
        id: r.get(0)?,
        run_id: r.get(1)?,
        task_id: r.get(2)?,
        question: r.get(3)?,
        options,
        status,
        decision: r.get(6)?,
        resolved_by: r.get(7)?,
        note: r.get(8)?,
        created_ns: r.get(9)?,
        resolved_ns: r.get(10)?,
    })
}

fn parse_card_state(raw: &str) -> WorktreeCardState {
    match raw {
        "in-progress" => WorktreeCardState::InProgress,
        "in-review" => WorktreeCardState::InReview,
        "completed" => WorktreeCardState::Completed,
        _ => WorktreeCardState::Todo,
    }
}

fn parse_task_status(raw: &str) -> OrchTaskStatus {
    match raw {
        "ready" => OrchTaskStatus::Ready,
        "dispatched" => OrchTaskStatus::Dispatched,
        "completed" => OrchTaskStatus::Completed,
        "failed" => OrchTaskStatus::Failed,
        "blocked" => OrchTaskStatus::Blocked,
        _ => OrchTaskStatus::Pending,
    }
}

fn store_err(err: rusqlite::Error) -> DaemonError {
    DaemonError::Store(err.to_string())
}

fn validate_patch_path(raw: &str, allow_dev_null: bool) -> Result<(), DaemonError> {
    let trimmed = raw.trim_end_matches('\r').trim();
    if allow_dev_null && trimmed == "/dev/null" {
        return Ok(());
    }
    if trimmed.is_empty() {
        return Err(DaemonError::BadRequest(
            "patch path cannot be empty".to_owned(),
        ));
    }
    if trimmed.contains('"') || trimmed.contains('\\') || trimmed.contains(':') {
        return Err(DaemonError::BadRequest(format!(
            "patch path contains forbidden quote, escape, or colon: {raw}"
        )));
    }
    let stripped = trimmed
        .strip_prefix("a/")
        .or_else(|| trimmed.strip_prefix("b/"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.starts_with('/') {
        return Err(DaemonError::BadRequest(format!(
            "patch path must be relative: {raw}"
        )));
    }
    for comp in stripped.split('/') {
        if comp.is_empty()
            || comp == "."
            || comp == ".."
            || comp.ends_with('.')
            || comp.ends_with(' ')
        {
            return Err(DaemonError::BadRequest(format!(
                "patch path contains invalid component: {raw}"
            )));
        }
        let lower = comp.to_ascii_lowercase();
        if lower == ".git" || lower == ".githooks" {
            return Err(DaemonError::BadRequest(format!(
                "patch targets protected path: {raw}"
            )));
        }
    }
    if is_protected_path(stripped) {
        return Err(DaemonError::BadRequest(format!(
            "patch targets protected path: {raw}"
        )));
    }
    Ok(())
}

/// Returns the old and new line counts of a hunk header, such as `@@ -1,3 +1,2 @@`.
///
/// It is as strict as `git apply`, which ignores a hunk header that it cannot read.
pub(crate) fn hunk_line_counts(line: &str) -> Option<(u64, u64)> {
    let number = |raw: &str| {
        raw.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| raw.parse::<u64>().ok())
            .flatten()
    };
    let count = |range: &str| match range.split_once(',') {
        Some((start, lines)) => number(start).and(number(lines)),
        None => number(range).and(Some(1)),
    };
    let (old, rest) = line.strip_prefix("@@ -")?.split_once(" +")?;
    let (new, _) = rest.split_once(" @@")?;
    Some((count(old)?, count(new)?))
}

fn validate_patch_payload(patch: &str) -> Result<(), DaemonError> {
    if patch.trim().is_empty() {
        return Err(DaemonError::BadRequest("patch cannot be empty".to_owned()));
    }
    if patch.len() > MAX_WORKTREE_APPLY_PATCH_BYTES {
        return Err(DaemonError::BadRequest(format!(
            "patch exceeds {MAX_WORKTREE_APPLY_PATCH_BYTES} byte limit"
        )));
    }
    if patch.bytes().any(|b| b == 0) {
        return Err(DaemonError::BadRequest(
            "patch contains forbidden NUL byte".to_owned(),
        ));
    }
    if patch.chars().any(srx_proto::is_invisible_format) {
        return Err(DaemonError::BadRequest(
            "patch contains forbidden BiDi override character".to_owned(),
        ));
    }
    // The lines of a hunk are file content, not headers: a removed SQL comment is a `--- ` line.
    // Count them as `git apply` does.
    let (mut old_left, mut new_left) = (0u64, 0u64);
    for raw_line in patch.lines() {
        let line = raw_line.trim_end_matches('\r');
        if old_left > 0 || new_left > 0 {
            let (old, new) = match line.as_bytes().first() {
                Some(b' ') | None => (1, 1),
                Some(b'-') => (1, 0),
                Some(b'+') => (0, 1),
                Some(b'\\') => (0, 0),
                Some(_) => {
                    return Err(DaemonError::BadRequest(format!(
                        "patch hunk contains an invalid line: {line}"
                    )));
                }
            };
            old_left = old_left.saturating_sub(old);
            new_left = new_left.saturating_sub(new);
            continue;
        }
        if let Some(counts) = hunk_line_counts(line) {
            (old_left, new_left) = counts;
            continue;
        }
        for prefix in [
            "new file mode ",
            "old mode ",
            "new mode ",
            "deleted file mode ",
        ] {
            if let Some(mode) = line.strip_prefix(prefix)
                && mode.trim().starts_with("120")
            {
                return Err(DaemonError::BadRequest(format!(
                    "patch contains forbidden symlink mode: {line}"
                )));
            }
        }
        if let Some(rest) = line.strip_prefix("index ")
            && let Some(mode) = rest.split_whitespace().nth(1)
            && mode.starts_with("120")
        {
            return Err(DaemonError::BadRequest(format!(
                "patch contains forbidden symlink mode: {line}"
            )));
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if rest.contains('"') || rest.contains('\\') {
                return Err(DaemonError::BadRequest(format!(
                    "patch header contains forbidden quote or escape: {line}"
                )));
            }
            for token in rest.split_whitespace() {
                validate_patch_path(token, false)?;
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            let path_part = rest.split('\t').next().unwrap_or(rest);
            validate_patch_path(path_part, true)?;
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let path_part = rest.split('\t').next().unwrap_or(rest);
            validate_patch_path(path_part, true)?;
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            validate_patch_path(rest, false)?;
        }
    }
    Ok(())
}

fn lock_err() -> DaemonError {
    DaemonError::Store("orchestration mutex poisoned".to_owned())
}

fn ensure_paired_devices_approved_col(conn: &Connection) -> Result<(), DaemonError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(paired_devices)")
        .map_err(store_err)?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(store_err)?;
    let mut has_approved = false;
    for col in cols {
        if col.map_err(store_err)? == "approved" {
            has_approved = true;
            break;
        }
    }
    if !has_approved {
        conn.execute(
            "ALTER TABLE paired_devices ADD COLUMN approved INTEGER NOT NULL DEFAULT 0 CHECK (approved IN (0, 1))",
            [],
        )
        .map_err(store_err)?;
    }
    Ok(())
}

fn ensure_approvals_binding_cols(conn: &Connection) -> Result<(), DaemonError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(approvals)")
        .map_err(store_err)?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(store_err)?;
    let mut has_thread_id = false;
    let mut has_action_digest = false;
    let mut has_action_risk = false;
    let mut has_payload_blake3 = false;
    for col in cols {
        match col.map_err(store_err)?.as_str() {
            "thread_id" => has_thread_id = true,
            "action_digest" => has_action_digest = true,
            "action_risk" => has_action_risk = true,
            "payload_blake3" => has_payload_blake3 = true,
            _ => {}
        }
    }
    if !has_thread_id {
        conn.execute("ALTER TABLE approvals ADD COLUMN thread_id TEXT", [])
            .map_err(store_err)?;
    }
    if !has_action_digest {
        conn.execute("ALTER TABLE approvals ADD COLUMN action_digest TEXT", [])
            .map_err(store_err)?;
    }
    if !has_action_risk {
        conn.execute("ALTER TABLE approvals ADD COLUMN action_risk TEXT", [])
            .map_err(store_err)?;
    }
    if !has_payload_blake3 {
        conn.execute("ALTER TABLE approvals ADD COLUMN payload_blake3 BLOB", [])
            .map_err(store_err)?;
    }
    Ok(())
}

fn decode_opt_digest32(blob: Option<Vec<u8>>) -> Option<[u8; 32]> {
    let bytes = blob?;
    bytes.as_slice().try_into().ok()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn is_bidi_or_invisible(c: char) -> bool {
    srx_proto::is_invisible_format(c)
}

fn sanitize_pill_utf8_stream(raw_payload: &[u8], max_bytes: usize) -> (String, bool) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum EscState {
        None,
        Esc,
        Csi(usize),
        Osc(usize),
        OscEsc(usize),
    }

    let mut sanitized = String::with_capacity(raw_payload.len().min(max_bytes));
    let mut truncated = false;
    let mut state = EscState::None;

    'outer: for chunk in raw_payload.utf8_chunks() {
        for ch in chunk.valid().chars() {
            match state {
                EscState::None => {
                    if ch == '\x1b' {
                        state = EscState::Esc;
                        continue;
                    }
                }
                EscState::Esc => {
                    state = match ch {
                        '[' => EscState::Csi(0),
                        ']' => EscState::Osc(0),
                        _ => EscState::None,
                    };
                    continue;
                }
                EscState::Csi(len) => {
                    if ('@'..='~').contains(&ch) || len >= 64 || ch == '\n' || ch == '\r' {
                        state = EscState::None;
                    } else {
                        state = EscState::Csi(len + 1);
                    }
                    continue;
                }
                EscState::Osc(len) => {
                    if ch == '\x07' || len >= 64 || ch == '\n' || ch == '\r' {
                        state = EscState::None;
                    } else if ch == '\x1b' {
                        state = EscState::OscEsc(len + 1);
                    } else {
                        state = EscState::Osc(len + 1);
                    }
                    continue;
                }
                EscState::OscEsc(len) => {
                    if ch == '\\' || len >= 64 || ch == '\n' || ch == '\r' {
                        state = EscState::None;
                    } else {
                        state = EscState::Osc(len + 1);
                    }
                    continue;
                }
            }
            let mapped = if ch == '\n' || ch == '\r' || ch == '\t' {
                ' '
            } else if ch.is_control() || is_bidi_or_invisible(ch) {
                continue;
            } else {
                ch
            };
            let next_len = sanitized.len().saturating_add(mapped.len_utf8());
            if next_len > max_bytes {
                truncated = true;
                break 'outer;
            }
            sanitized.push(mapped);
        }
        if !chunk.invalid().is_empty() {
            state = EscState::None;
            let next_len = sanitized
                .len()
                .saturating_add(char::REPLACEMENT_CHARACTER.len_utf8());
            if next_len > max_bytes {
                truncated = true;
                break;
            }
            sanitized.push(char::REPLACEMENT_CHARACTER);
        }
    }
    if !truncated && raw_payload.len() > max_bytes {
        truncated = true;
    }
    (sanitized, truncated)
}

/// Builds a sanitized `<= 2 KiB` inline pill summary and optionally persists the raw payload
/// inside `cas_dir` under `<blake3>.blob` with owner-only permissions (`0o600`).
pub fn build_inline_pill_summary(
    raw_payload: &[u8],
    cas_dir: Option<&Path>,
) -> Result<srx_proto::InlinePillSummary, DaemonError> {
    let hash = blake3::hash(raw_payload);
    let cas_blake3_hex = hash.to_hex().to_string();
    if let Some(dir) = cas_dir {
        reject_if_symlink_or_nondir(dir)?;
        let root = srx_sys::ensure_private_dir(dir, "pill-cas")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        reject_if_symlink_or_nondir(dir)?;
        let blob_name = format!("{cas_blake3_hex}.blob");
        let blob_path = dir.join(&blob_name);
        if let Ok(meta) = std::fs::symlink_metadata(&blob_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(DaemonError::BadRequest(
                    "refusing symlink or non-regular CAS blob target".to_owned(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1
                    || (meta.mode() & 0o077) != 0
                    || meta.len() != raw_payload.len() as u64
                {
                    return Err(DaemonError::BadRequest(
                        "refusing hardlinked, overly permissive, or mismatched CAS blob target"
                            .to_owned(),
                    ));
                }
            }
            #[cfg(not(unix))]
            {
                if meta.len() != raw_payload.len() as u64 {
                    return Err(DaemonError::BadRequest(
                        "refusing mismatched CAS blob target".to_owned(),
                    ));
                }
            }
        } else {
            use srx_sys::OsFs;
            srx_sys::NativeFs
                .write_atomic_under(&root, &blob_name, raw_payload)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        }
    }

    let (sanitized, truncated) =
        sanitize_pill_utf8_stream(raw_payload, srx_proto::MAX_INLINE_PILL_SUMMARY_BYTES);
    Ok(srx_proto::InlinePillSummary {
        cas_blake3_hex,
        summary_utf8: sanitized,
        total_bytes: raw_payload.len() as u64,
        truncated,
    })
}

fn default_action_digest(
    session_id: Option<&str>,
    thread_id: Option<&str>,
    scope: &str,
    title: &str,
) -> String {
    let payload = format!(
        "{}|{}|{scope}|{title}",
        session_id.unwrap_or(""),
        thread_id.unwrap_or("")
    );
    let hex = blake3::hash(payload.as_bytes()).to_hex();
    hex.as_str()[..16].to_owned()
}

fn infer_action_risk(scope: &str) -> &'static str {
    let lower = scope.to_ascii_lowercase();
    if lower.contains("force")
        || lower.contains("delete")
        || lower.contains("destroy")
        || lower.contains("drop")
        || lower.contains("push")
    {
        "Non-Reversible"
    } else {
        "Reversible"
    }
}

fn validate_t3_text(field: &str, value: &str, max_bytes: usize) -> Result<(), DaemonError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        return Err(DaemonError::BadRequest(format!(
            "{field} length must be in 1..={max_bytes}"
        )));
    }
    if has_control_or_bidi(value) {
        return Err(DaemonError::BadRequest(format!(
            "{field} contains control or invisible characters"
        )));
    }
    Ok(())
}

fn normalize_thread_provider(raw: &str) -> Result<String, DaemonError> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "claude" | "codex" | "cursor" | "grok" | "opencode" | "antigravity" | "acp" | "local" => {
            Ok(lower)
        }
        _ => Err(DaemonError::BadRequest(format!(
            "unsupported thread provider '{raw}' (expected claude|codex|cursor|grok|opencode|antigravity|acp|local)"
        ))),
    }
}

fn reject_secret(field: &str, value: &str) -> Result<(), DaemonError> {
    let matcher = LinearSecretMatcher::default();
    if matches!(
        matcher.scan(value.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(DaemonError::Policy(format!("secret detected in {field}")));
    }
    Ok(())
}

fn scrub_secrets(raw: &str) -> String {
    let matcher = LinearSecretMatcher::default();
    matcher.redact(raw).0
}

fn map_thread_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ThreadRecord> {
    let env_str: String = r.get(4)?;
    let status_str: String = r.get(7)?;
    Ok(ThreadRecord {
        id: r.get(0)?,
        title: r.get(1)?,
        provider: r.get(2)?,
        model: r.get(3)?,
        env_mode: ThreadEnvMode::parse_slug(&env_str).unwrap_or_default(),
        worktree_id: r.get(5)?,
        session_id: r.get(6)?,
        status: ThreadStatus::parse_slug(&status_str).unwrap_or_default(),
        turn_count: u32::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
        queued_count: u32::try_from(r.get::<_, i64>(9)?).unwrap_or(0),
        created_ns: r.get(10)?,
        updated_ns: r.get(11)?,
    })
}

fn get_thread(conn: &Connection, id: &str) -> Result<ThreadRecord, DaemonError> {
    conn.query_row(
        "SELECT t.id, t.title, t.provider, t.model, t.env_mode, t.worktree_id, t.session_id,
                t.status, t.turn_count,
                (SELECT COUNT(*) FROM thread_queue q WHERE q.thread_id = t.id AND q.delivered = 0),
                t.created_ns, t.updated_ns
         FROM threads t WHERE t.id = ?1",
        params![id],
        map_thread_row,
    )
    .optional()
    .map_err(store_err)?
    .ok_or_else(|| DaemonError::BadRequest(format!("thread not found: {id}")))
}

fn run_git_stdout(cwd: &Path, args: &[&str]) -> Result<String, DaemonError> {
    let label = format!("git {}", args.join(" "));
    let mut cmd = hardened_git_command(cwd);
    cmd.args(args);
    let out = run_command_bounded(
        &mut cmd,
        &label,
        None,
        GIT_READ_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !out.status.success() {
        return Err(DaemonError::Io(format!(
            "{label} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

struct TempIndexGuard(PathBuf);

impl Drop for TempIndexGuard {
    fn drop(&mut self) {
        let _ = srx_sys::remove_regular_file_nofollow(&self.0, "temp-git-index");
    }
}

fn capture_tree_oid(cwd: &Path) -> Result<String, DaemonError> {
    let temp_dir = std::env::temp_dir();
    if !temp_dir.is_dir() {
        if let Ok(oid) = run_git_stdout(cwd, &["write-tree"])
            && !oid.is_empty()
        {
            return Ok(oid);
        }
        return run_git_stdout(cwd, &["rev-parse", "HEAD^{tree}"]);
    }
    let tmp_idx = temp_dir.join(format!("srx-ckpt-idx-{}", uuid::Uuid::now_v7()));
    let _guard = TempIndexGuard(tmp_idx.clone());

    let mut read_cmd = hardened_git_command(cwd);
    read_cmd.env("GIT_INDEX_FILE", &tmp_idx);
    read_cmd.args(["read-tree", "HEAD"]);
    let _ = run_command_bounded(
        &mut read_cmd,
        "git read-tree HEAD",
        None,
        GIT_WRITE_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    );

    let mut add_cmd = hardened_git_command(cwd);
    add_cmd.env("GIT_INDEX_FILE", &tmp_idx);
    add_cmd.args(["add", "-A"]);
    let add_out = run_command_bounded(
        &mut add_cmd,
        "git add -A",
        None,
        GIT_WRITE_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !add_out.status.success() {
        return Err(DaemonError::Io(format!(
            "git add -A failed: {}",
            String::from_utf8_lossy(&add_out.stderr).trim()
        )));
    }

    let mut write_cmd = hardened_git_command(cwd);
    write_cmd.env("GIT_INDEX_FILE", &tmp_idx);
    write_cmd.args(["write-tree"]);
    let write_out = run_command_bounded(
        &mut write_cmd,
        "git write-tree",
        None,
        GIT_WRITE_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !write_out.status.success() {
        return Err(DaemonError::Io(format!(
            "git write-tree failed: {}",
            String::from_utf8_lossy(&write_out.stderr).trim()
        )));
    }
    let oid = String::from_utf8_lossy(&write_out.stdout).trim().to_owned();
    if oid.is_empty() {
        return Err(DaemonError::Io(
            "git write-tree returned empty OID".to_owned(),
        ));
    }
    Ok(oid)
}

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

fn capture_diff_stat(cwd: &Path) -> Result<String, DaemonError> {
    let mut stat = run_git_stdout(cwd, &["diff", "--shortstat"]).unwrap_or_default();
    if stat.is_empty() {
        stat = run_git_stdout(cwd, &["diff", "--cached", "--shortstat"]).unwrap_or_default();
    }
    if stat.is_empty() {
        stat = "clean working tree".to_owned();
    }
    Ok(truncate_utf8_bytes(&stat, 256))
}

const fn is_invisible_format_char(c: char) -> bool {
    srx_proto::is_invisible_format(c)
}

#[cfg(unix)]
const fn orch_unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn orch_unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn open_regular_nofollow_read(path: &Path) -> Option<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(orch_unix_o_nofollow() | orch_unix_o_nonblock());
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some(file)
}

fn write_new_file_nofollow(dst: &Path, bytes: &[u8]) -> bool {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(orch_unix_o_nofollow());
    }
    let Ok(mut file) = opts.open(dst) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    file.write_all(bytes).is_ok()
}

fn is_safe_worktree_rel_path(rel: &str) -> bool {
    const MAX_PATH_BYTES: usize = 1_024;
    if rel.is_empty()
        || rel.len() > MAX_PATH_BYTES
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains(':')
        || rel.bytes().any(|b| b < 0x20 || b == 0x7f)
        || rel
            .chars()
            .any(|c| c.is_control() || is_invisible_format_char(c))
    {
        return false;
    }
    !rel.split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".git"))
}

fn is_blocked_worktreeinclude_path(rel: &str) -> bool {
    if !is_safe_worktree_rel_path(rel) {
        return true;
    }
    let lower = rel.to_ascii_lowercase();
    for seg in lower.split('/') {
        if seg == ".srx" {
            return true;
        }
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name == ".env"
        || file_name.starts_with(".env.")
        || file_name == ".netrc"
        || file_name == ".npmrc"
        || file_name == ".pypirc"
        || file_name == ".git-credentials"
        || file_name == ".pgpass"
        || file_name == ".my.cnf"
        || file_name.starts_with("id_rsa")
        || file_name.starts_with("id_ed25519")
        || file_name.starts_with("id_ecdsa")
        || file_name.starts_with("id_dsa")
        || (file_name.starts_with("credentials") && file_name.ends_with(".json"))
        || (file_name.starts_with("service-account") && file_name.ends_with(".json"))
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name.ends_with(".p8")
        || file_name.ends_with(".jwk")
        || file_name.ends_with(".age")
        || file_name.ends_with(".p12")
        || file_name.ends_with(".pfx")
        || file_name.ends_with(".jks")
        || file_name.ends_with(".keystore")
        || file_name.ends_with(".kdbx")
        || file_name.ends_with(".tfvars")
        || file_name.starts_with("terraform.tfstate")
        || lower.starts_with(".aws/")
        || lower.contains("/.aws/")
        || lower.starts_with(".ssh/")
        || lower.contains("/.ssh/")
        || lower.starts_with(".gnupg/")
        || lower.contains("/.gnupg/")
        || lower == ".kube/config"
        || lower.ends_with("/.kube/config")
        || lower == ".docker/config.json"
        || lower.ends_with("/.docker/config.json")
}

fn parse_worktreeinclude_entries(raw: &str) -> Vec<String> {
    const MAX_ENTRIES: usize = 256;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        let candidate = if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == "path" {
                v.trim().trim_matches('"').trim_matches('\'')
            } else {
                continue;
            }
        } else {
            trimmed
        };
        if !candidate.is_empty() {
            out.push(candidate.to_owned());
            if out.len() >= MAX_ENTRIES {
                break;
            }
        }
    }
    out
}

fn has_symlink_component(root: &Path, rel: &str) -> bool {
    let mut cur = root.to_path_buf();
    for seg in rel.split('/') {
        cur.push(seg);
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return true;
        }
    }
    false
}

/// Loads and validates committed `t3.json` lifecycle rules at `base_ref`.
fn load_committed_t3_lifecycle(
    src_root: &Path,
    base_ref: &str,
) -> Result<Option<srx_kernel::WorktreeLifecyclePlan>, DaemonError> {
    let mut cmd = hardened_git_command(src_root);
    cmd.args(["show", &format!("{base_ref}:t3.json")]);
    let out = run_command_bounded(
        &mut cmd,
        "git show t3.json",
        None,
        GIT_READ_TIMEOUT,
        srx_kernel::MAX_T3_CONFIG_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    if out.stdout_truncated {
        return Err(DaemonError::BadRequest(format!(
            "t3.json at {base_ref} exceeds size cap"
        )));
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|_| {
        DaemonError::BadRequest(format!("t3.json at {base_ref} is not valid UTF-8"))
    })?;
    let report =
        srx_kernel::import_t3_json(text, srx_kernel::WorkspaceTrustDecision::Restricted)
            .map_err(|e| DaemonError::BadRequest(format!("invalid t3.json at {base_ref}: {e}")))?;
    Ok(Some(report.lifecycle))
}

/// Loads and validates a committed non-cone sparse-checkout pattern file at `base_ref`.
fn load_committed_sparse_patterns(
    src_root: &Path,
    base_ref: &str,
    rel_path: &str,
) -> Result<String, DaemonError> {
    const MAX_SPARSE_PATTERNS_BYTES: usize = 64 * 1024;
    let mut cmd = hardened_git_command(src_root);
    cmd.args(["show", &format!("{base_ref}:{rel_path}")]);
    let out = run_command_bounded(
        &mut cmd,
        "git show sparse patterns",
        None,
        GIT_READ_TIMEOUT,
        MAX_SPARSE_PATTERNS_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !out.status.success() {
        return Err(DaemonError::BadRequest(format!(
            "missing sparse patterns file '{rel_path}' at {base_ref}"
        )));
    }
    if out.stdout_truncated {
        return Err(DaemonError::BadRequest(format!(
            "sparse patterns file '{rel_path}' at {base_ref} exceeds size cap"
        )));
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|_| {
        DaemonError::BadRequest(format!(
            "sparse patterns file '{rel_path}' is not valid UTF-8"
        ))
    })?;
    if text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_invisible_format_char(c)
    }) {
        return Err(DaemonError::BadRequest(format!(
            "sparse patterns file '{rel_path}' contains disallowed control characters"
        )));
    }
    let has_active_pattern = text.lines().any(|line| {
        let t = line.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    if !has_active_pattern {
        return Err(DaemonError::BadRequest(format!(
            "sparse patterns file '{rel_path}' has no active patterns"
        )));
    }
    Ok(text.to_owned())
}

/// Applies non-cone sparse-checkout patterns to a freshly created `--no-checkout` worktree.
fn apply_worktree_sparse_checkout(target_path: &Path, patterns: &str) -> Result<(), DaemonError> {
    let mut init_cmd = hardened_git_command(target_path);
    init_cmd.args(["sparse-checkout", "init", "--no-cone"]);
    let init_out = run_command_bounded(
        &mut init_cmd,
        "git sparse-checkout init",
        None,
        GIT_WRITE_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !init_out.status.success() {
        let stderr = String::from_utf8_lossy(&init_out.stderr).trim().to_owned();
        return Err(DaemonError::Io(format!(
            "git sparse-checkout init: {stderr}"
        )));
    }

    let mut set_cmd = hardened_git_command(target_path);
    set_cmd.args(["sparse-checkout", "set", "--no-cone", "--stdin"]);
    let set_out = run_command_bounded(
        &mut set_cmd,
        "git sparse-checkout set",
        Some(patterns.as_bytes()),
        GIT_WRITE_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !set_out.status.success() {
        let stderr = String::from_utf8_lossy(&set_out.stderr).trim().to_owned();
        return Err(DaemonError::Io(format!(
            "git sparse-checkout set: {stderr}"
        )));
    }

    let mut co_cmd = hardened_git_command(target_path);
    co_cmd.args(["checkout", "-f", "HEAD"]);
    let co_out = run_command_bounded(
        &mut co_cmd,
        "git sparse checkout",
        None,
        GIT_WRITE_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !co_out.status.success() {
        let stderr = String::from_utf8_lossy(&co_out.stderr).trim().to_owned();
        return Err(DaemonError::Io(format!("git sparse checkout: {stderr}")));
    }
    Ok(())
}

/// Initializes locally available submodules declared in `.gitmodules` while honoring `t3.json`
/// `worktreeSubmodules` and `ignoreRepositories` without network fetches or `protocol.file.allow`.
fn apply_t3_worktree_submodules(
    src_root: &Path,
    target_path: &Path,
    mode: srx_kernel::T3WorktreeSubmodules,
    ignore_repositories: &[String],
) -> Result<(), DaemonError> {
    apply_t3_worktree_submodules_depth(src_root, target_path, mode, ignore_repositories, 0)
}

fn resolve_gitlink_commit_oid(
    target_path: &Path,
    sub_path: &str,
) -> Result<Option<String>, DaemonError> {
    let mut cmd = hardened_git_command(target_path);
    cmd.args(["ls-tree", "HEAD", "--", sub_path]);
    let out = run_command_bounded(
        &mut cmd,
        "git ls-tree gitlink",
        None,
        GIT_READ_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let Some(first) = stdout.lines().next() else {
        return Ok(None);
    };
    let Some((meta, _path)) = first.split_once('\t') else {
        return Ok(None);
    };
    let mut parts = meta.split_ascii_whitespace();
    let mode = parts.next();
    let kind = parts.next();
    let oid = parts.next();
    if mode != Some("160000") || kind != Some("commit") {
        return Ok(None);
    }
    let Some(oid) = oid else {
        return Ok(None);
    };
    if (40..=64).contains(&oid.len()) && oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(Some(oid.to_owned()))
    } else {
        Ok(None)
    }
}

fn apply_t3_worktree_submodules_depth(
    src_root: &Path,
    target_path: &Path,
    mode: srx_kernel::T3WorktreeSubmodules,
    ignore_repositories: &[String],
    depth: usize,
) -> Result<(), DaemonError> {
    const MAX_SUBMODULE_DEPTH: usize = 4;
    if mode == srx_kernel::T3WorktreeSubmodules::None || depth >= MAX_SUBMODULE_DEPTH {
        return Ok(());
    }
    if !target_path.join(".gitmodules").is_file() {
        return Ok(());
    }
    let mut cfg_cmd = hardened_git_command(target_path);
    cfg_cmd.args([
        "config",
        "--file",
        ".gitmodules",
        "--get-regexp",
        "^submodule\\..*\\.path$",
    ]);
    let cfg_out = run_command_bounded(
        &mut cfg_cmd,
        "git config .gitmodules",
        None,
        GIT_READ_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !cfg_out.status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&cfg_out.stdout);
    for line in stdout.lines() {
        let Some((_, raw_path)) = line.split_once(|c: char| c.is_ascii_whitespace()) else {
            continue;
        };
        let sub_path = raw_path.trim();
        if sub_path.is_empty()
            || sub_path.starts_with('-')
            || sub_path.starts_with('/')
            || sub_path.contains('\\')
            || has_control_or_bidi(sub_path)
            || sub_path.split('/').any(|seg| seg.is_empty() || seg == "..")
        {
            continue;
        }
        if srx_kernel::is_ignored_repository_path(sub_path, ignore_repositories) {
            continue;
        }
        if has_symlink_component(src_root, sub_path) || has_symlink_component(target_path, sub_path)
        {
            continue;
        }
        let src_sub = src_root.join(sub_path);
        if !src_sub.join(".git").exists() {
            continue;
        }
        let Some(oid) = resolve_gitlink_commit_oid(target_path, sub_path)? else {
            continue;
        };
        let dst_sub = target_path.join(sub_path);
        if let Ok(meta) = std::fs::symlink_metadata(&dst_sub) {
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            if std::fs::remove_dir(&dst_sub).is_err() {
                // Non-empty directory already present; leave untouched.
                continue;
            }
        }
        if let Some(parent) = dst_sub.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| DaemonError::Io(format!("create submodule parent {sub_path}: {e}")))?;
        }
        let mut wt_cmd = hardened_git_command(&src_sub);
        wt_cmd
            .args(["worktree", "add", "--detach", "--"])
            .arg(&dst_sub)
            .arg(&oid);
        let wt_out = run_command_bounded(
            &mut wt_cmd,
            "git submodule worktree add",
            None,
            GIT_WRITE_TIMEOUT,
            MAX_GIT_STDOUT_BYTES,
            MAX_GIT_STDERR_BYTES,
        )?;
        if !wt_out.status.success() {
            let stderr = String::from_utf8_lossy(&wt_out.stderr).trim().to_owned();
            return Err(DaemonError::Io(format!(
                "git submodule worktree add ({sub_path}): {stderr}"
            )));
        }
        if mode == srx_kernel::T3WorktreeSubmodules::Recursive {
            let prefix = format!("{sub_path}/");
            let nested_ignores: Vec<String> = ignore_repositories
                .iter()
                .filter_map(|entry| {
                    let norm = entry.trim().replace('\\', "/");
                    let trimmed = norm.trim_start_matches("./").trim_matches('/');
                    trimmed.strip_prefix(&prefix).map(str::to_owned)
                })
                .collect();
            apply_t3_worktree_submodules_depth(
                &src_sub,
                &dst_sub,
                mode,
                &nested_ignores,
                depth + 1,
            )?;
        }
    }
    Ok(())
}

/// Copies regular, non-secret, non-symlink files declared in committed `HEAD:.worktreeinclude`.
fn apply_committed_worktreeinclude(src_root: &Path, dst_root: &Path) {
    const MAX_MANIFEST_BYTES: usize = 64 * 1024;
    const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;

    let mut cmd = hardened_git_command(src_root);
    cmd.args(["show", "HEAD:.worktreeinclude"]);
    let Ok(out) = run_command_bounded(
        &mut cmd,
        "git show HEAD:.worktreeinclude",
        None,
        GIT_READ_TIMEOUT,
        MAX_MANIFEST_BYTES,
        MAX_GIT_STDERR_BYTES,
    ) else {
        return;
    };
    if !out.status.success() || out.stdout_truncated {
        return;
    }
    let Ok(manifest) = std::str::from_utf8(&out.stdout) else {
        return;
    };
    let matcher = LinearSecretMatcher::new();
    let mut copied_total = 0u64;
    for rel in parse_worktreeinclude_entries(manifest) {
        if is_blocked_worktreeinclude_path(&rel) {
            continue;
        }
        if has_symlink_component(src_root, &rel) || has_symlink_component(dst_root, &rel) {
            continue;
        }
        let src_path = src_root.join(&rel);
        let Ok(meta) = std::fs::symlink_metadata(&src_path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.len() > MAX_FILE_BYTES
            || copied_total.saturating_add(meta.len()) > MAX_TOTAL_BYTES
        {
            continue;
        }
        let Some(file) = open_regular_nofollow_read(&src_path) else {
            continue;
        };
        let Ok(opened_meta) = file.metadata() else {
            continue;
        };
        if opened_meta.len() > MAX_FILE_BYTES
            || copied_total.saturating_add(opened_meta.len()) > MAX_TOTAL_BYTES
        {
            continue;
        }
        let mut bytes = Vec::new();
        if file
            .take(MAX_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() as u64 > MAX_FILE_BYTES
            || copied_total.saturating_add(bytes.len() as u64) > MAX_TOTAL_BYTES
        {
            continue;
        }
        if matcher.scan(&bytes) != ScrubStatus::Clean {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            let stripped: String = text
                .chars()
                .filter(|&c| !c.is_control() && !is_invisible_format_char(c))
                .collect();
            if matcher.scan(stripped.as_bytes()) != ScrubStatus::Clean {
                continue;
            }
        }
        let dst_path = dst_root.join(&rel);
        if std::fs::symlink_metadata(&dst_path).is_ok() {
            continue;
        }
        if let Some(parent) = dst_path.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            continue;
        }
        if write_new_file_nofollow(&dst_path, &bytes) {
            copied_total = copied_total.saturating_add(bytes.len() as u64);
        }
    }
}

fn seed_git_worktree_cow(src_root: &Path, dst_root: &Path, base_ref: &str) -> bool {
    // Only seed tracked files that are equal to `base_ref`, so gitignored secrets (e.g.
    // .env.local), dirty local edits, untracked files, and files of the branch that the
    // workspace has checked out never leak into an isolated worktree.
    let mut ls = hardened_git_command(src_root);
    ls.args(["ls-tree", "-r", "-z", "--name-only", base_ref]);
    let Ok(ls_out) = run_command_bounded(
        &mut ls,
        "git ls-tree",
        None,
        GIT_READ_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    ) else {
        return false;
    };
    if !ls_out.status.success() || ls_out.stdout_truncated {
        return false;
    }
    let mut dirty = std::collections::HashSet::new();
    let mut diff = hardened_git_command(src_root);
    diff.args(["diff-index", "--name-only", "-z", base_ref]);
    if let Ok(diff_out) = run_command_bounded(
        &mut diff,
        "git diff-index",
        None,
        GIT_READ_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    ) && diff_out.status.success()
        && !diff_out.stdout_truncated
    {
        for raw in diff_out.stdout.split(|b| *b == 0) {
            if let Ok(s) = std::str::from_utf8(raw)
                && !s.is_empty()
            {
                dirty.insert(s.to_owned());
            }
        }
    }
    for raw in ls_out.stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        let Ok(rel) = std::str::from_utf8(raw) else {
            return false;
        };
        if dirty.contains(rel) || !is_safe_worktree_rel_path(rel) {
            continue;
        }
        if has_symlink_component(src_root, rel) || has_symlink_component(dst_root, rel) {
            continue;
        }
        let src_path = src_root.join(rel);
        let Some(mut src_file) = open_regular_nofollow_read(&src_path) else {
            continue;
        };
        let dst_path = dst_root.join(rel);
        if let Some(parent) = dst_path.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            return false;
        }
        if std::fs::symlink_metadata(&dst_path).is_ok() {
            continue;
        }
        if clone_cow_file(&src_path, &dst_path) {
            continue;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(orch_unix_o_nofollow());
        }
        let Ok(mut dst_file) = opts.open(&dst_path) else {
            return false;
        };
        if !dst_file.metadata().is_ok_and(|m| m.file_type().is_file()) {
            return false;
        }
        if std::io::copy(&mut src_file, &mut dst_file).is_err() {
            return false;
        }
    }
    true
}

fn clone_cow_file(src_path: &Path, dst_path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("cp")
            .args(["-c", "-P"])
            .arg(src_path)
            .arg(dst_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("cp")
            .args(["--reflink=auto", "--no-dereference", "--"])
            .arg(src_path)
            .arg(dst_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (src_path, dst_path);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn worktree_apply_patch_stages_reverses_and_blocks_unsafe_patches() {
        let base = std::env::temp_dir().join(format!("srxd-patch-test-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        let state = base.join("state");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        std::fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));

        let store =
            OrchestrationStore::open(&state, ws.clone()).unwrap_or_else(|e| panic!("open: {e}"));
        let wt_path = store.worktrees_dir.join("patch-wt");
        std::fs::create_dir_all(&wt_path).unwrap_or_else(|e| panic!("mkdir wt: {e}"));

        run_git(&wt_path, &["init"]);
        run_git(&wt_path, &["config", "user.name", "Sharbh Test"]);
        run_git(&wt_path, &["config", "user.email", "test@sharbh.dev"]);
        let sample = wt_path.join("sample.txt");
        let base_lines: Vec<String> = (1..=12).map(|i| format!("line-{i:02}")).collect();
        std::fs::write(&sample, format!("{}\n", base_lines.join("\n")))
            .unwrap_or_else(|e| panic!("write sample: {e}"));
        run_git(&wt_path, &["add", "sample.txt"]);
        run_git(&wt_path, &["commit", "-m", "init"]);

        let now_ns = SystemClock.now_ns();
        let conn = store.conn.lock().unwrap_or_else(|e| panic!("lock: {e}"));
        conn.execute(
            "INSERT INTO worktrees (id, slug, branch, path, base_ref, card_state, created_ns, updated_ns)
             VALUES ('wt-p1', 'patch-wt', 'task/patch-wt', ?1, 'HEAD', 'in-progress', ?2, ?2)",
            params![wt_path.to_string_lossy().into_owned(), now_ns],
        )
        .unwrap_or_else(|e| panic!("insert wt: {e}"));
        drop(conn);

        // Modify line 2 to stage and line 11 to reverse-apply.
        let mut modified = base_lines;
        modified[1] = "line-02-staged".to_owned();
        modified[10] = "line-11-rev".to_owned();
        std::fs::write(&sample, format!("{}\n", modified.join("\n")))
            .unwrap_or_else(|e| panic!("write mod: {e}"));

        let stage_patch =
            "--- a/sample.txt\n+++ b/sample.txt\n@@ -2,1 +2,1 @@\n-line-02\n+line-02-staged\n";
        let staged = store
            .worktree_apply_patch(&WorktreeApplyPatchReq {
                id: "wt-p1".to_owned(),
                patch_utf8: stage_patch.to_owned(),
                cached: true,
                reverse: false,
                session_id: None,
            })
            .unwrap_or_else(|e| panic!("stage patch: {e}"));
        assert!(staged.applied);

        let cached_diff = store
            .worktree_diff(&WorktreeDiffReq {
                id: "wt-p1".to_owned(),
                cached: true,
            })
            .unwrap_or_else(|e| panic!("cached diff: {e}"));
        assert!(cached_diff.diff_utf8.contains("+line-02-staged"));

        let rev_patch =
            "--- a/sample.txt\n+++ b/sample.txt\n@@ -11,1 +11,1 @@\n-line-11\n+line-11-rev\n";
        let reversed = store
            .worktree_apply_patch(&WorktreeApplyPatchReq {
                id: "wt-p1".to_owned(),
                patch_utf8: rev_patch.to_owned(),
                cached: false,
                reverse: true,
                session_id: None,
            })
            .unwrap_or_else(|e| panic!("reverse patch: {e}"));
        assert!(reversed.applied);
        let after = std::fs::read_to_string(&sample).unwrap_or_else(|e| panic!("read: {e}"));
        assert!(after.contains("line-11\n"));
        assert!(!after.contains("line-11-rev"));

        // Reject unsafe patches fail-closed.
        for bad in [
            "",
            "--- a/sample.txt\n+++ b/sample.txt\n@@ -1,1 +1,1 @@\n-a\n+b\0c\n",
            "--- a/sample.txt\n+++ b/sample.txt\n@@ -1,1 +1,1 @@\n-a\n+\u{202E}b\n",
            "--- a/../outside.txt\n+++ b/../outside.txt\n@@ -1,1 +1,1 @@\n-a\n+b\n",
            "--- a/.githooks/pre-commit\n+++ b/.githooks/pre-commit\n@@ -1,1 +1,1 @@\n-a\n+b\n",
            "--- a/.GIT/config\n+++ b/.GIT/config\n@@ -1,1 +1,1 @@\n-a\n+b\n",
            "--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ] {
            assert!(
                store
                    .worktree_apply_patch(&WorktreeApplyPatchReq {
                        id: "wt-p1".to_owned(),
                        session_id: None,
                        patch_utf8: bad.to_owned(),
                        cached: false,
                        reverse: false,
                    })
                    .is_err(),
                "expected rejection for bad patch: {bad:?}"
            );
        }
        assert!(
            store
                .worktree_apply_patch(&WorktreeApplyPatchReq {
                    id: "wt-p1".to_owned(),
                    patch_utf8: "x".repeat(MAX_WORKTREE_APPLY_PATCH_BYTES + 1),
                    cached: false,
                    reverse: false,
                    session_id: None,
                })
                .is_err()
        );

        store
            .set_worktree_owner("wt-p1", "session-owner")
            .unwrap_or_else(|e| panic!("owner: {e}"));
        assert!(
            store
                .worktree_apply_patch(&WorktreeApplyPatchReq {
                    id: "wt-p1".to_owned(),
                    patch_utf8: stage_patch.to_owned(),
                    cached: true,
                    reverse: false,
                    session_id: Some("other-session".to_owned()),
                })
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn drain_bounded_stream_caps_bytes_and_marks_truncation() {
        let payload = vec![b'a'; 10_000];
        let (kept, truncated) = drain_bounded_stream(payload.as_slice(), 128);
        assert_eq!(kept.len(), 128);
        assert!(truncated);

        let small = b"hello world";
        let (kept_small, trunc_small) = drain_bounded_stream(small.as_slice(), 128);
        assert_eq!(kept_small, small);
        assert!(!trunc_small);
    }

    #[test]
    fn run_command_bounded_kills_hanging_process_on_timeout() {
        #[cfg(windows)]
        let mut cmd = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let mut c = Command::new(format!(r"{sys_root}\System32\ping.exe"));
            c.args(["-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("30");
            c
        };

        let started = Instant::now();
        let err = run_command_bounded(
            &mut cmd,
            "hang-probe",
            None,
            Duration::from_millis(120),
            1_024,
            1_024,
        )
        .err()
        .unwrap_or_else(|| panic!("hanging command must time out"));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "timeout took too long: {elapsed:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("timed out") && msg.contains("hang-probe"),
            "unexpected timeout error: {msg}"
        );
    }

    #[test]
    fn approval_binding_round_trips_and_migrates_legacy_table() {
        let dir = std::env::temp_dir().join(format!("srxd-orch-approval-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let db_path = dir.join("srx-orchestration.db");

        // Seed a legacy approvals table without binding columns.
        {
            let conn = Connection::open(&db_path).unwrap_or_else(|e| panic!("open legacy: {e}"));
            conn.execute_batch(
                "CREATE TABLE approvals (
                    id          TEXT PRIMARY KEY,
                    session_id  TEXT,
                    title       TEXT NOT NULL,
                    scope       TEXT NOT NULL,
                    status      TEXT NOT NULL CHECK (status IN ('pending', 'allowed', 'denied')),
                    actor       TEXT,
                    note        TEXT,
                    created_ns  INTEGER NOT NULL,
                    decided_ns  INTEGER
                ) STRICT;",
            )
            .unwrap_or_else(|e| panic!("seed legacy: {e}"));
        }

        let store = OrchestrationStore::open(&dir, dir.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));

        let bound = store
            .approval_create_bound(
                Some("sess-1"),
                Some("thr-7"),
                "Force push main",
                "git:force_push",
                Some("deadbeefcafebabe"),
                None,
            )
            .unwrap_or_else(|e| panic!("create bound: {e}"));
        assert_eq!(bound.thread_id.as_deref(), Some("thr-7"));
        assert_eq!(bound.action_digest.as_deref(), Some("deadbeefcafebabe"));
        assert_eq!(bound.action_risk.as_deref(), Some("Non-Reversible"));

        let listed = store
            .approval_list()
            .unwrap_or_else(|e| panic!("list approvals: {e}"));
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].thread_id.as_deref(), Some("thr-7"));
        assert_eq!(listed[0].action_digest.as_deref(), Some("deadbeefcafebabe"));
        assert_eq!(listed[0].action_risk.as_deref(), Some("Non-Reversible"));

        let decided = store
            .approval_decide(&ApprovalDecideReq {
                approval_id: bound.id.clone(),
                allow: true,
                actor: "operator".to_owned(),
                note: None,
                payload_blake3: bound.payload_blake3,
            })
            .unwrap_or_else(|e| panic!("decide approval: {e}"));
        assert_eq!(decided.status, "allowed");
        assert_eq!(decided.thread_id.as_deref(), Some("thr-7"));
        assert_eq!(decided.action_digest.as_deref(), Some("deadbeefcafebabe"));
        assert_eq!(decided.action_risk.as_deref(), Some("Non-Reversible"));

        let default_rec = store
            .approval_create(Some("sess-2"), "Read status", "fs:read")
            .unwrap_or_else(|e| panic!("create default: {e}"));
        assert_eq!(default_rec.action_digest.as_deref().map(str::len), Some(16));
        assert_eq!(default_rec.action_risk.as_deref(), Some("Reversible"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn approval_decide_verifies_payload_blake3_and_rejects_toctou_mismatch() {
        let dir = std::env::temp_dir().join(format!("srxd-ap-toctou-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let store = OrchestrationStore::open(&dir, dir.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let rec = store
            .approval_create(Some("s-1"), "Deploy prod", "deploy:prod")
            .unwrap_or_else(|e| panic!("create: {e}"));
        let expected = rec
            .payload_blake3
            .unwrap_or_else(|| panic!("expected payload_blake3"));

        // All-zero digest fails closed leaving approval pending.
        assert!(
            store
                .approval_decide(&ApprovalDecideReq {
                    approval_id: rec.id.clone(),
                    allow: true,
                    actor: "op".to_owned(),
                    note: None,
                    payload_blake3: Some([0u8; 32]),
                })
                .is_err()
        );
        // Mismatched digest fails closed leaving approval pending.
        let mut wrong = expected;
        wrong[0] ^= 0xff;
        assert!(
            store
                .approval_decide(&ApprovalDecideReq {
                    approval_id: rec.id.clone(),
                    allow: true,
                    actor: "op".to_owned(),
                    note: None,
                    payload_blake3: Some(wrong),
                })
                .is_err()
        );
        let still_pending = store
            .approval_list()
            .unwrap_or_else(|e| panic!("list: {e}"));
        assert_eq!(still_pending[0].status, "pending");

        // Exact digest succeeds.
        let decided = store
            .approval_decide(&ApprovalDecideReq {
                approval_id: rec.id.clone(),
                allow: true,
                actor: "op".to_owned(),
                note: Some("verified".to_owned()),
                payload_blake3: Some(expected),
            })
            .unwrap_or_else(|e| panic!("decide: {e}"));
        assert_eq!(decided.status, "allowed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_inline_pill_summary_caps_2kib_strips_bidi_and_writes_cas_blob() {
        let dir = std::env::temp_dir().join(format!("srxd-pill-cas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let mut raw = "safe\u{202E}prefix\tline\n".as_bytes().to_vec();
        raw.extend(std::iter::repeat_n(b'A', 4_500));
        let pill = build_inline_pill_summary(&raw, Some(&dir))
            .unwrap_or_else(|e| panic!("pill summary: {e}"));
        assert!(pill.truncated);
        assert_eq!(pill.total_bytes, raw.len() as u64);
        assert!(pill.summary_utf8.len() <= srx_proto::MAX_INLINE_PILL_SUMMARY_BYTES);
        assert!(!pill.summary_utf8.contains('\u{202E}'));
        assert!(!pill.summary_utf8.contains('\n'));
        assert!(!pill.summary_utf8.contains('\t'));

        let blob_path = dir.join(format!("{}.blob", pill.cas_blake3_hex));
        let saved = std::fs::read(&blob_path).unwrap_or_else(|e| panic!("read blob: {e}"));
        assert_eq!(saved, raw);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&blob_path)
                .unwrap_or_else(|e| panic!("stat blob: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_av_approval_decide_rejects_corrupted_and_drifted_payload_blake3() {
        let dir = std::env::temp_dir().join(format!("srxd-ap-drift-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let store = OrchestrationStore::open(&dir, dir.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));

        // 1. Wrong-length stored blob fails closed.
        let r1 = store
            .approval_create(Some("s-1"), "Deploy staging", "deploy:staging")
            .unwrap_or_else(|e| panic!("create r1: {e}"));
        {
            let conn = store.conn.lock().unwrap_or_else(|e| panic!("lock: {e}"));
            conn.execute(
                "UPDATE approvals SET payload_blake3 = ?1 WHERE id = ?2",
                params![vec![1u8; 16], r1.id],
            )
            .unwrap_or_else(|e| panic!("corrupt len: {e}"));
        }
        assert!(
            store
                .approval_decide(&ApprovalDecideReq {
                    approval_id: r1.id.clone(),
                    allow: true,
                    actor: "op".to_owned(),
                    note: None,
                    payload_blake3: r1.payload_blake3,
                })
                .is_err()
        );

        // 2. All-zero stored blob fails closed.
        let r2 = store
            .approval_create(Some("s-1"), "Deploy canary", "deploy:canary")
            .unwrap_or_else(|e| panic!("create r2: {e}"));
        {
            let conn = store.conn.lock().unwrap_or_else(|e| panic!("lock: {e}"));
            conn.execute(
                "UPDATE approvals SET payload_blake3 = ?1 WHERE id = ?2",
                params![vec![0u8; 32], r2.id],
            )
            .unwrap_or_else(|e| panic!("corrupt zero: {e}"));
        }
        assert!(
            store
                .approval_decide(&ApprovalDecideReq {
                    approval_id: r2.id.clone(),
                    allow: true,
                    actor: "op".to_owned(),
                    note: None,
                    payload_blake3: None,
                })
                .is_err()
        );

        // 3. Column mutation drifting from stored digest fails closed.
        let r3 = store
            .approval_create(Some("s-1"), "Original title", "deploy:prod")
            .unwrap_or_else(|e| panic!("create r3: {e}"));
        {
            let conn = store.conn.lock().unwrap_or_else(|e| panic!("lock: {e}"));
            conn.execute(
                "UPDATE approvals SET title = 'Mutated title' WHERE id = ?1",
                params![r3.id],
            )
            .unwrap_or_else(|e| panic!("mutate title: {e}"));
        }
        assert!(
            store
                .approval_decide(&ApprovalDecideReq {
                    approval_id: r3.id.clone(),
                    allow: true,
                    actor: "op".to_owned(),
                    note: None,
                    payload_blake3: r3.payload_blake3,
                })
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_av_build_inline_pill_strips_ansi_tags_zw_and_guards_existing_blob() {
        let dir = std::env::temp_dir().join(format!("srxd-pill-hard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let raw = "\x1b[31mred\x1b[0m\u{E0041}\u{200B}ok\r\nline".as_bytes();
        let pill =
            build_inline_pill_summary(raw, Some(&dir)).unwrap_or_else(|e| panic!("pill 1: {e}"));
        assert_eq!(pill.summary_utf8, "redok  line");

        // Repeated call on the exact same clean blob succeeds.
        let pill2 =
            build_inline_pill_summary(raw, Some(&dir)).unwrap_or_else(|e| panic!("pill 2: {e}"));
        assert_eq!(pill2.cas_blake3_hex, pill.cas_blake3_hex);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let blob_path = dir.join(format!("{}.blob", pill.cas_blake3_hex));
            // Group/world-readable existing blob is rejected.
            std::fs::set_permissions(&blob_path, std::fs::Permissions::from_mode(0o644))
                .unwrap_or_else(|e| panic!("chmod 644: {e}"));
            assert!(build_inline_pill_summary(raw, Some(&dir)).is_err());

            // Restore 0600 and add hardlink -> rejected.
            std::fs::set_permissions(&blob_path, std::fs::Permissions::from_mode(0o600))
                .unwrap_or_else(|e| panic!("chmod 600: {e}"));
            let link_path = dir.join("extra-link.blob");
            std::fs::hard_link(&blob_path, &link_path).unwrap_or_else(|e| panic!("hard_link: {e}"));
            assert!(build_inline_pill_summary(raw, Some(&dir)).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orca_parity_cow_git_worktree_inject_prompt_and_mailbox_selectors() {
        let dir = std::env::temp_dir().join(format!(
            "srxd-orca-w1-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let repo = dir.join("repo");
        let state = dir.join("state");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(repo.join("sub")).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        std::fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));
        std::fs::write(repo.join("README.md"), "hello orca\n")
            .unwrap_or_else(|e| panic!("write readme: {e}"));
        std::fs::write(repo.join("sub/file.txt"), "nested\n")
            .unwrap_or_else(|e| panic!("write nested: {e}"));

        let init_git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        init_git(&["init", "-b", "main"]);
        init_git(&["config", "user.name", "Test"]);
        init_git(&["config", "user.email", "test@example.com"]);
        init_git(&["add", "."]);
        init_git(&["-c", "commit.gpgsign=false", "commit", "-m", "init"]);

        let store = OrchestrationStore::open(&state, repo.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));

        // 1. CoW Git worktree seeding produces a clean working tree with files present.
        let wt_cow = store
            .worktree_create(&WorktreeCreateReq {
                slug: "cow-wt".to_owned(),
                branch: Some("task/cow-wt".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: true,
            })
            .unwrap_or_else(|e| panic!("cow worktree_create: {e}"));
        assert!(Path::new(&wt_cow.path).join("README.md").is_file());
        assert!(Path::new(&wt_cow.path).join("sub/file.txt").is_file());
        let st = store
            .worktree_status(&WorktreeStatusReq {
                id: wt_cow.id.clone(),
            })
            .unwrap_or_else(|e| panic!("worktree_status: {e}"));
        assert_eq!(st.dirty_files, 0);

        // 2. Fallback cleanly when .gitmodules exists.
        std::fs::write(repo.join(".gitmodules"), "").unwrap_or_else(|e| panic!("gitmodules: {e}"));
        let wt_sub = store
            .worktree_create(&WorktreeCreateReq {
                slug: "sub-wt".to_owned(),
                branch: Some("task/sub-wt".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: true,
            })
            .unwrap_or_else(|e| panic!("sub worktree_create: {e}"));
        assert!(Path::new(&wt_sub.path).join("README.md").is_file());

        // 3. worker_start validates target_server and injects secret-scrubbed prompt into mailbox.
        let run = store
            .run_create(&RunCreateReq {
                name: "orca-run".to_owned(),
                worktree_id: Some(wt_cow.id.clone()),
                max_depth: Some(4),
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));
        let task = store
            .task_create(&TaskCreateReq {
                run_id: run.id.clone(),
                title: "Verify".to_owned(),
                spec: "spec".to_owned(),
                depends_on: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("task_create: {e}"));
        assert!(
            store
                .worker_start(
                    &WorkerStartReq {
                        run_id: run.id.clone(),
                        task_id: task.id.clone(),
                        worktree_id: None,
                        agent: "claude".to_owned(),
                        command: Vec::new(),
                        parent_depth: 0,
                        target_server: Some("bad server".to_owned()),
                        inject_prompt: None,
                    },
                    None,
                )
                .is_err()
        );
        let disp = store
            .worker_start(
                &WorkerStartReq {
                    run_id: run.id.clone(),
                    task_id: task.id,
                    worktree_id: Some(wt_cow.id.clone()),
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: Some("local".to_owned()),
                    inject_prompt: Some("run with sk-1234567890abcdefghijklmnop".to_owned()),
                },
                None,
            )
            .unwrap_or_else(|e| panic!("worker_start: {e}"));
        let msgs = store
            .mailbox_check(&MailboxCheckReq {
                run_id: run.id.clone(),
                recipient: format!("@dispatch:{}", disp.dispatch_id),
                mark_read: true,
            })
            .unwrap_or_else(|e| panic!("mailbox_check dispatch: {e}"));
        assert_eq!(msgs.len(), 1);
        assert!(!msgs[0].body.contains("sk-1234567890abcdefghijklmnop"));

        // 4. Mailbox selectors (@all, @idle, @claude, @codex, @worktree:<id>) preserve FIFO order.
        for recipient in [
            "@all".to_owned(),
            "@idle".to_owned(),
            "@claude".to_owned(),
            "@codex".to_owned(),
            format!("@worktree:{}", wt_cow.id),
        ] {
            store
                .mailbox_send(&MailboxSendReq {
                    run_id: run.id.clone(),
                    sender: "coordinator".to_owned(),
                    recipient: recipient.clone(),
                    body: format!("hello {recipient}"),
                })
                .unwrap_or_else(|e| panic!("mailbox_send {recipient}: {e}"));
        }
        let wt_msgs = store
            .mailbox_check(&MailboxCheckReq {
                run_id: run.id,
                recipient: format!("@worktree:{}", wt_cow.id),
                mark_read: false,
            })
            .unwrap_or_else(|e| panic!("mailbox_check wt: {e}"));
        assert_eq!(wt_msgs.len(), 3);
        assert_eq!(wt_msgs[0].recipient, "@all");
        assert_eq!(wt_msgs[1].recipient, "@idle");
        assert_eq!(wt_msgs[2].recipient, format!("@worktree:{}", wt_cow.id));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_create_cow_seed_uses_the_files_of_the_base_ref() {
        let dir =
            std::env::temp_dir().join(format!("srxd-cow-base-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let write = |name: &str, text: &str| {
            std::fs::write(repo.join(name), text).unwrap_or_else(|e| panic!("write {name}: {e}"));
        };
        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.name", "Test"]);
        run_git(&repo, &["config", "user.email", "test@example.com"]);
        run_git(&repo, &["config", "commit.gpgsign", "false"]);
        write("app.txt", "main\n");
        write("same.txt", "same\n");
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "main"]);
        run_git(&repo, &["checkout", "-b", "feature"]);
        write("app.txt", "feature\n");
        write("feature-only.txt", "new\n");
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "feature"]);

        // The workspace is on `feature`. The worktree starts from `main`.
        let store = OrchestrationStore::open(&dir.join("state"), repo.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let wt = store
            .worktree_create(&WorktreeCreateReq {
                slug: "from-main".to_owned(),
                branch: None,
                base_ref: Some("main".to_owned()),
                cow_seed: true,
            })
            .unwrap_or_else(|e| panic!("worktree_create: {e}"));
        let read = |name: &str| std::fs::read_to_string(Path::new(&wt.path).join(name)).ok();
        assert_eq!(read("app.txt").as_deref(), Some("main\n"));
        assert_eq!(read("same.txt").as_deref(), Some("same\n"));
        assert_eq!(read("feature-only.txt"), None);
        let st = store
            .worktree_status(&WorktreeStatusReq { id: wt.id })
            .unwrap_or_else(|e| panic!("worktree_status: {e}"));
        assert_eq!(st.dirty_files, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_create_applies_committed_worktreeinclude_and_blocks_dirty_and_secrets() {
        let dir =
            std::env::temp_dir().join(format!("srxd-wtinc-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(repo.join("local")).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join(".gitignore"), "local/\n.env.local\n")
            .unwrap_or_else(|e| panic!("write .gitignore: {e}"));
        std::fs::write(
            repo.join(".worktreeinclude"),
            "local/dev.txt\nlocal/has_secret.txt\nlocal/bidi_secret.txt\n.npmrc\n.srx/keys.bin\n.env.local\n../escape.txt\n",
        )
        .unwrap_or_else(|e| panic!("write .worktreeinclude: {e}"));
        std::fs::write(repo.join("README.md"), "hello\n")
            .unwrap_or_else(|e| panic!("write README: {e}"));
        git(&["add", ".gitignore", ".worktreeinclude", "README.md"]);
        git(&["commit", "-m", "init"]);

        // Ignored runtime files in source repo.
        std::fs::write(repo.join("local/dev.txt"), "seed-ok\n")
            .unwrap_or_else(|e| panic!("write dev.txt: {e}"));
        std::fs::write(repo.join("local/dirty-only.txt"), "must-skip\n")
            .unwrap_or_else(|e| panic!("write dirty-only.txt: {e}"));
        std::fs::write(
            repo.join("local/has_secret.txt"),
            "token=ghp_1234567890abcdefghijklmnopqrstuvwxyz1234\n",
        )
        .unwrap_or_else(|e| panic!("write has_secret.txt: {e}"));
        std::fs::write(
            repo.join("local/bidi_secret.txt"),
            "token=ghp_\u{202E}1234567890abcdefghijklmnopqrstuvwxyz1234\n",
        )
        .unwrap_or_else(|e| panic!("write bidi_secret.txt: {e}"));
        std::fs::write(repo.join(".npmrc"), "ok=1\n")
            .unwrap_or_else(|e| panic!("write .npmrc: {e}"));
        std::fs::create_dir_all(repo.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::write(repo.join(".srx/keys.bin"), b"keydata")
            .unwrap_or_else(|e| panic!("write keys.bin: {e}"));
        std::fs::write(repo.join(".env.local"), "API_KEY=secret\n")
            .unwrap_or_else(|e| panic!("write .env.local: {e}"));
        // Dirty uncommitted edit to .worktreeinclude must be ignored.
        std::fs::write(
            repo.join(".worktreeinclude"),
            "local/dev.txt\nlocal/dirty-only.txt\n",
        )
        .unwrap_or_else(|e| panic!("dirty .worktreeinclude: {e}"));

        let store = OrchestrationStore::open(&dir.join("state"), repo)
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let wt = store
            .worktree_create(&WorktreeCreateReq {
                slug: "wtinc-test".to_owned(),
                branch: Some("task/wtinc-test".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: true,
            })
            .unwrap_or_else(|e| panic!("worktree_create: {e}"));
        let wt_path = PathBuf::from(&wt.path);
        assert_eq!(
            std::fs::read_to_string(wt_path.join("local/dev.txt"))
                .ok()
                .as_deref(),
            Some("seed-ok\n")
        );
        assert!(!wt_path.join("local/dirty-only.txt").exists());
        assert!(!wt_path.join("local/has_secret.txt").exists());
        assert!(!wt_path.join("local/bidi_secret.txt").exists());
        assert!(!wt_path.join(".npmrc").exists());
        assert!(!wt_path.join(".srx/keys.bin").exists());
        assert!(!wt_path.join(".env.local").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_commit_explains_nothing_to_commit() {
        let dir = std::env::temp_dir().join(format!("srxd-wtci-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("f"), "x\n").unwrap_or_else(|e| panic!("write f: {e}"));
        git(&["add", "f"]);
        git(&["commit", "-m", "init"]);

        let store = OrchestrationStore::open(&dir.join("state"), repo)
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let wt = store
            .worktree_create(&WorktreeCreateReq {
                slug: "clean".to_owned(),
                branch: Some("task/clean".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("worktree_create: {e}"));

        // The worktree matches HEAD, so commit must explain why it failed.
        let result = store.worktree_commit(&WorktreeCommitReq {
            worktree_id: wt.id,
            message: "noop".to_owned(),
            stage_all: true,
        });
        let Err(err) = result else {
            panic!("commit with no changes must fail");
        };
        assert!(
            format!("{err}").contains("nothing to commit"),
            "commit error must explain nothing to commit, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_diff_of_a_non_ascii_file_name_can_be_staged() {
        let dir =
            std::env::temp_dir().join(format!("srxd-diff-name-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.name", "Test"]);
        run_git(&repo, &["config", "user.email", "test@example.com"]);
        run_git(&repo, &["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("計画.md"), "old\n").unwrap_or_else(|e| panic!("write: {e}"));
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "init"]);

        let store = OrchestrationStore::open(&dir.join("state"), repo)
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let wt = store
            .worktree_create(&WorktreeCreateReq {
                slug: "names".to_owned(),
                branch: None,
                base_ref: None,
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("worktree_create: {e}"));
        std::fs::write(Path::new(&wt.path).join("計画.md"), "new\n")
            .unwrap_or_else(|e| panic!("edit: {e}"));
        let diff = |cached: bool| {
            store
                .worktree_diff(&WorktreeDiffReq {
                    id: wt.id.clone(),
                    cached,
                })
                .unwrap_or_else(|e| panic!("worktree_diff: {e}"))
                .diff_utf8
        };
        let unstaged = diff(false);
        assert!(unstaged.contains("\n+++ b/計画.md\n"), "{unstaged}");

        // The desktop app sends the diff back to stage it.
        store
            .worktree_apply_patch(&WorktreeApplyPatchReq {
                id: wt.id.clone(),
                patch_utf8: unstaged.clone(),
                cached: true,
                reverse: false,
                session_id: None,
            })
            .unwrap_or_else(|e| panic!("worktree_apply_patch: {e}"));
        assert_eq!(diff(true), unstaged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_thread_slugs_differ_for_threads_made_in_one_window() {
        use std::process::Command;
        let dir =
            std::env::temp_dir().join(format!("srxd-th-uniq-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let git = |args: &[&str]| {
            let st = Command::new("git")
                .current_dir(&repo)
                .args(args)
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(st.success(), "git {args:?}");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@e.x"]);
        git(&["config", "user.name", "t"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("a.txt"), "base\n").unwrap_or_else(|e| panic!("w: {e}"));
        git(&["add", "-A"]);
        git(&["commit", "-qm", "base"]);
        let store = OrchestrationStore::open(&dir.join("state"), repo.clone())
            .unwrap_or_else(|e| panic!("open: {e}"));
        let mk = |title: &str, branch: &str| ThreadCreateReq {
            title: title.to_owned(),
            provider: "local".to_owned(),
            model: "m".to_owned(),
            env_mode: ThreadEnvMode::Worktree,
            worktree_id: None,
            branch: Some(branch.to_owned()),
        };
        // Two worktree threads made back to back fall in one millisecond window.
        let t1 = store
            .thread_create(&mk("one", "feat/one"))
            .unwrap_or_else(|e| panic!("t1: {e}"));
        let t2 = store
            .thread_create(&mk("two", "feat/two"))
            .unwrap_or_else(|e| {
                panic!("second worktree thread must not fail on a slug clash: {e}")
            });
        assert_ne!(
            t1.worktree_id, t2.worktree_id,
            "two threads shared one worktree"
        );
        let list = store
            .worktree_list()
            .unwrap_or_else(|e| panic!("list: {e}"));
        assert_eq!(list.len(), 2, "expected two worktrees");
        let slugs: std::collections::HashSet<&String> = list.iter().map(|w| &w.slug).collect();
        assert_eq!(slugs.len(), 2, "worktree slugs collided");

        // Two handoffs of one source, back to back, must each get their own
        // worktree and handoff branch.
        let src = store
            .thread_create(&ThreadCreateReq {
                title: "src".to_owned(),
                provider: "local".to_owned(),
                model: "m".to_owned(),
                env_mode: ThreadEnvMode::Local,
                worktree_id: None,
                branch: None,
            })
            .unwrap_or_else(|e| panic!("src: {e}"));
        let ho = |prov: &str| ThreadHandoffReq {
            source_thread_id: src.id.clone(),
            target_provider: prov.to_owned(),
            target_model: "m".to_owned(),
            summary: None,
            create_worktree: true,
        };
        let h1 = store
            .thread_handoff(&ho("claude"))
            .unwrap_or_else(|e| panic!("h1: {e}"));
        let h2 = store
            .thread_handoff(&ho("codex"))
            .unwrap_or_else(|e| panic!("second handoff must not fail on a slug clash: {e}"));
        assert_ne!(
            h1.target_thread.worktree_id, h2.target_thread.worktree_id,
            "two handoffs shared one worktree"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_remove_keeps_nongit_dir_with_files_without_force() {
        let dir = std::env::temp_dir().join(format!("srxd-wtrm-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        let _ = std::fs::remove_dir_all(&dir);
        // A non-git workspace makes worktree_create build a plain managed directory.
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let store = OrchestrationStore::open(&dir.join("state"), repo)
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let wt = store
            .worktree_create(&WorktreeCreateReq {
                slug: "scratch".to_owned(),
                branch: Some("task/scratch".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("worktree_create: {e}"));
        let wt_path = PathBuf::from(&wt.path);
        std::fs::write(wt_path.join("important.txt"), "precious\n")
            .unwrap_or_else(|e| panic!("write important: {e}"));

        // Without force, a non-git worktree that still holds files must survive.
        let result = store.worktree_remove(&WorktreeRemoveReq {
            id: wt.id.clone(),
            force: false,
        });
        let Err(err) = result else {
            panic!("remove without force must refuse a non-empty non-git worktree");
        };
        assert!(
            format!("{err}").contains("force=true"),
            "unexpected error: {err}"
        );
        assert!(
            wt_path.join("important.txt").is_file(),
            "uncommitted file must survive a non-force remove"
        );

        // With force, the directory is removed.
        store
            .worktree_remove(&WorktreeRemoveReq {
                id: wt.id,
                force: true,
            })
            .unwrap_or_else(|e| panic!("force remove: {e}"));
        assert!(!wt_path.exists(), "force remove must delete the directory");

        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn mailbox_send_redacts_secrets_before_sqlite_persistence() {
        let dir =
            std::env::temp_dir().join(format!("srxd-orch-mailbox-redact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let db = dir.join("orch.sqlite");
        let repo = dir.join("repo");
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let store = OrchestrationStore::open(&db, repo)
            .unwrap_or_else(|e| panic!("OrchestrationStore::open: {e}"));
        let run = store
            .run_create(&RunCreateReq {
                name: "redact-run".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));
        let secret = "sk-1234567890abcdefghijklmnop";
        let sent = store
            .mailbox_send(&MailboxSendReq {
                run_id: run.id.clone(),
                sender: "op".to_owned(),
                recipient: "@all".to_owned(),
                body: format!("token {secret}"),
            })
            .unwrap_or_else(|e| panic!("mailbox_send: {e}"));
        assert!(!sent.body.contains(secret), "sent body leaked secret");
        let msgs = store
            .mailbox_check(&MailboxCheckReq {
                run_id: run.id,
                recipient: "@all".to_owned(),
                mark_read: false,
            })
            .unwrap_or_else(|e| panic!("mailbox_check: {e}"));
        assert_eq!(msgs.len(), 1);
        assert!(!msgs[0].body.contains(secret), "stored body leaked secret");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_create_after_interrupted_create_gives_recovery_hint() {
        let dir =
            std::env::temp_dir().join(format!("srxd-wtorph-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("f"), "x\n").unwrap_or_else(|e| panic!("write f: {e}"));
        git(&["add", "f"]);
        git(&["commit", "-m", "init"]);

        let store = OrchestrationStore::open(&dir.join("state"), repo.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let wt = store
            .worktree_create(&WorktreeCreateReq {
                slug: "orphan".to_owned(),
                branch: Some("task/orphan".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("worktree_create: {e}"));

        // Simulate an interrupted create: drop the store row but keep the Git
        // worktree and its directory, exactly as a crash between `git worktree
        // add` and the database insert would leave them.
        store
            .worktree_forget(&wt.id)
            .unwrap_or_else(|e| panic!("worktree_forget: {e}"));

        // Re-creating the same slug must not dead-end. It must name the recovery.
        let result = store.worktree_create(&WorktreeCreateReq {
            slug: "orphan".to_owned(),
            branch: Some("task/orphan".to_owned()),
            base_ref: Some("HEAD".to_owned()),
            cow_seed: false,
        });
        let Err(err) = result else {
            panic!("re-create must refuse while the leftover directory exists");
        };
        let msg = format!("{err}");
        let commands: Vec<&str> = msg
            .split('`')
            .filter_map(|part| part.strip_prefix("git "))
            .collect();
        assert_eq!(commands.len(), 2, "error must name both commands: {msg}");

        // The named commands must work as they are, and then the create succeeds.
        for command in commands {
            git(&command.split(' ').collect::<Vec<_>>());
        }
        store
            .worktree_create(&WorktreeCreateReq {
                slug: "orphan".to_owned(),
                branch: Some("task/orphan".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("create after the named commands: {e}"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orchestration_writes_redact_secrets_before_sqlite_persistence() {
        let dir = std::env::temp_dir().join(format!("srxd-orch-all-redact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let db = dir.join("orch.sqlite");
        let repo = dir.join("repo");
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let store = OrchestrationStore::open(&db, repo)
            .unwrap_or_else(|e| panic!("OrchestrationStore::open: {e}"));
        let secret = concat!("ghp_", "0123456789abcdefghijklmnopqrstuvwxyz");
        let run = store
            .run_create(&RunCreateReq {
                name: format!("redact-all-run {secret}"),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));
        assert!(!run.name.contains(secret), "run name leaked secret");
        assert!(
            run.name.contains("[REDACTED"),
            "expected redaction marker in run name: {}",
            run.name
        );
        let runs = store.run_list().unwrap_or_else(|e| panic!("run_list: {e}"));
        assert!(
            runs.iter().all(|r| !r.name.contains(secret)),
            "stored run_list leaked secret"
        );

        let created_task = store
            .task_create(&TaskCreateReq {
                run_id: run.id.clone(),
                title: format!("title {secret}"),
                spec: format!("spec {secret}"),
                depends_on: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("task_create: {e}"));
        assert!(
            !created_task.title.contains(secret),
            "task title leaked secret"
        );
        assert!(
            !created_task.spec.contains(secret),
            "task spec leaked secret"
        );
        assert!(
            created_task.title.contains("[REDACTED"),
            "expected redaction marker in task title: {}",
            created_task.title
        );
        assert!(
            created_task.spec.contains("[REDACTED"),
            "expected redaction marker in task spec: {}",
            created_task.spec
        );

        let updated_task = store
            .task_update(&TaskUpdateReq {
                task_id: created_task.id.clone(),
                status: OrchTaskStatus::Ready,
                note: Some(format!("note {secret}")),
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            })
            .unwrap_or_else(|e| panic!("task_update: {e}"));
        let upd_note = updated_task
            .note
            .as_deref()
            .unwrap_or_else(|| panic!("expected updated note"));
        assert!(!upd_note.contains(secret), "task note leaked secret");
        assert!(
            upd_note.contains("[REDACTED"),
            "expected redaction marker in task note: {upd_note}"
        );

        let disp = store
            .worker_start(
                &WorkerStartReq {
                    run_id: run.id.clone(),
                    task_id: created_task.id.clone(),
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .unwrap_or_else(|e| panic!("worker_start: {e}"));
        let settled = store
            .worker_done(&WorkerDoneReq {
                dispatch_id: disp.dispatch_id,
                task_id: created_task.id.clone(),
                outcome: OrchTaskStatus::Completed,
                summary: format!("summary {secret}"),
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            })
            .unwrap_or_else(|e| panic!("worker_done: {e}"));
        let settled_summary = settled
            .summary
            .as_deref()
            .unwrap_or_else(|| panic!("expected settled summary"));
        assert!(
            !settled_summary.contains(secret),
            "worker_done summary leaked secret"
        );
        assert!(
            settled_summary.contains("[REDACTED"),
            "expected redaction marker in summary: {settled_summary}"
        );
        let listed_workers = store
            .worker_list(&WorkerListReq {
                run_id: run.id.clone(),
            })
            .unwrap_or_else(|e| panic!("worker_list: {e}"));
        assert_eq!(listed_workers.len(), 1);
        assert_eq!(listed_workers[0].dispatch_id, settled.dispatch_id);
        assert_eq!(listed_workers[0].status, "settled");
        assert!(
            !listed_workers[0]
                .summary
                .as_deref()
                .unwrap_or_default()
                .contains(secret)
        );

        let tasks = store
            .task_list(&TaskListReq {
                run_id: run.id.clone(),
            })
            .unwrap_or_else(|e| panic!("task_list: {e}"));
        assert_eq!(tasks.len(), 1);
        assert!(!tasks[0].title.contains(secret));
        assert!(!tasks[0].spec.contains(secret));
        assert!(
            !tasks[0]
                .note
                .as_deref()
                .unwrap_or_default()
                .contains(secret)
        );

        let gate = store
            .gate_create(&GateCreateReq {
                run_id: run.id.clone(),
                task_id: Some(created_task.id),
                question: format!("approve {secret}?"),
                options: vec![format!("yes {secret}"), "no".to_owned()],
            })
            .unwrap_or_else(|e| panic!("gate_create: {e}"));
        assert!(
            !gate.question.contains(secret),
            "gate question leaked secret"
        );
        assert!(
            gate.options.iter().all(|o| !o.contains(secret)),
            "gate options leaked secret"
        );
        assert!(
            gate.question.contains("[REDACTED"),
            "expected redaction marker in gate question: {}",
            gate.question
        );
        assert!(
            gate.options[0].contains("[REDACTED"),
            "expected redaction marker in gate option: {}",
            gate.options[0]
        );

        let resolved = store
            .gate_resolve(&GateResolveReq {
                gate_id: gate.id.clone(),
                decision: format!("yes {secret}"),
                actor: "operator".to_owned(),
                note: Some(format!("resolve note {secret}")),
            })
            .unwrap_or_else(|e| panic!("gate_resolve: {e}"));
        assert!(
            !resolved
                .gate
                .decision
                .as_deref()
                .unwrap_or_default()
                .contains(secret),
            "gate decision leaked secret"
        );
        assert!(
            !resolved
                .gate
                .note
                .as_deref()
                .unwrap_or_default()
                .contains(secret),
            "gate note leaked secret"
        );
        assert!(
            resolved
                .gate
                .note
                .as_deref()
                .unwrap_or_default()
                .contains("[REDACTED"),
            "expected redaction marker in gate note"
        );

        let gates = store
            .gate_list(&GateListReq { run_id: run.id })
            .unwrap_or_else(|e| panic!("gate_list: {e}"));
        assert_eq!(gates.len(), 1);
        assert!(!gates[0].question.contains(secret));
        assert!(gates[0].options.iter().all(|o| !o.contains(secret)));
        assert!(
            !gates[0]
                .decision
                .as_deref()
                .unwrap_or_default()
                .contains(secret)
        );
        assert!(
            !gates[0]
                .note
                .as_deref()
                .unwrap_or_default()
                .contains(secret)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orchestration_writes_reject_nonexistent_run_and_cross_run_gate_task() {
        let dir = std::env::temp_dir().join(format!("srxd-orch-fk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let store = OrchestrationStore::open(&dir, dir.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));

        assert!(matches!(
            store.task_create(&TaskCreateReq {
                run_id: "missing-run-id".to_owned(),
                title: "orphan-task".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            store.mailbox_send(&MailboxSendReq {
                run_id: "missing-run-id".to_owned(),
                sender: "op".to_owned(),
                recipient: "@all".to_owned(),
                body: "hello".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            store.gate_create(&GateCreateReq {
                run_id: "missing-run-id".to_owned(),
                task_id: None,
                question: "ship?".to_owned(),
                options: vec!["approve".to_owned()],
            }),
            Err(DaemonError::BadRequest(_))
        ));

        let r1 = store
            .run_create(&RunCreateReq {
                name: "r1".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run r1: {e}"));
        let r2 = store
            .run_create(&RunCreateReq {
                name: "r2".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run r2: {e}"));
        let t1 = store
            .task_create(&TaskCreateReq {
                run_id: r1.id.clone(),
                title: "t1".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("task t1: {e}"));

        assert!(matches!(
            store.gate_create(&GateCreateReq {
                run_id: r2.id.clone(),
                task_id: Some(t1.id.clone()),
                question: "cross-run?".to_owned(),
                options: vec!["approve".to_owned()],
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            store.gate_create(&GateCreateReq {
                run_id: r2.id,
                task_id: Some("missing-task".to_owned()),
                question: "missing-task?".to_owned(),
                options: vec!["approve".to_owned()],
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(
            store
                .gate_create(&GateCreateReq {
                    run_id: r1.id,
                    task_id: Some(t1.id),
                    question: "valid?".to_owned(),
                    options: vec!["approve".to_owned()],
                })
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worker_start_enforces_active_run_dag_dependencies_and_open_gates() {
        let dir = std::env::temp_dir().join(format!("srxd-orch-ws-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let store = OrchestrationStore::open(&dir, dir.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));

        let r1 = store
            .run_create(&RunCreateReq {
                name: "r1".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run r1: {e}"));
        let t1 = store
            .task_create(&TaskCreateReq {
                run_id: r1.id.clone(),
                title: "t1".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("task t1: {e}"));
        let t2 = store
            .task_create(&TaskCreateReq {
                run_id: r1.id.clone(),
                title: "t2".to_owned(),
                spec: String::new(),
                depends_on: vec![t1.id.clone()],
            })
            .unwrap_or_else(|e| panic!("task t2: {e}"));
        assert_eq!(t2.status, OrchTaskStatus::Pending);

        // 1. Pending task with unresolved depends_on is rejected.
        let pending_err = store
            .worker_start(
                &WorkerStartReq {
                    run_id: r1.id.clone(),
                    task_id: t2.id.clone(),
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .err()
            .unwrap_or_else(|| panic!("expected pending task rejection"));
        assert!(
            matches!(&pending_err, DaemonError::BadRequest(msg) if msg.contains("pending")),
            "unexpected pending error: {pending_err:?}"
        );

        // 2. Open task-scoped gate blocks worker_start until resolved.
        let gate = store
            .gate_create(&GateCreateReq {
                run_id: r1.id.clone(),
                task_id: Some(t1.id.clone()),
                question: "approve t1?".to_owned(),
                options: vec!["approve".to_owned()],
            })
            .unwrap_or_else(|e| panic!("gate_create: {e}"));
        let gate_err = store
            .worker_start(
                &WorkerStartReq {
                    run_id: r1.id.clone(),
                    task_id: t1.id.clone(),
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .err()
            .unwrap_or_else(|| panic!("expected open gate rejection"));
        assert!(
            matches!(&gate_err, DaemonError::BadRequest(msg) if msg.contains("open decision gate")),
            "unexpected gate error: {gate_err:?}"
        );

        store
            .gate_resolve(&GateResolveReq {
                gate_id: gate.id,
                actor: "op".to_owned(),
                decision: "approve".to_owned(),
                note: None,
            })
            .unwrap_or_else(|e| panic!("gate_resolve: {e}"));
        let d1 = store
            .worker_start(
                &WorkerStartReq {
                    run_id: r1.id.clone(),
                    task_id: t1.id.clone(),
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .unwrap_or_else(|e| panic!("worker_start t1 after resolve: {e}"));

        // 3. Completing t1 promotes t2 to Ready; stopping r1 blocks dispatch until reactivated.
        store
            .worker_done(&WorkerDoneReq {
                task_id: t1.id,
                dispatch_id: d1.dispatch_id,
                outcome: OrchTaskStatus::Completed,
                summary: "done".to_owned(),
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            })
            .unwrap_or_else(|e| panic!("worker_done t1: {e}"));
        store
            .run_update(&RunUpdateReq {
                run_id: r1.id.clone(),
                status: "stopped".to_owned(),
            })
            .unwrap_or_else(|e| panic!("run_update stopped: {e}"));
        let stopped_err = store
            .worker_start(
                &WorkerStartReq {
                    run_id: r1.id.clone(),
                    task_id: t2.id.clone(),
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .err()
            .unwrap_or_else(|| panic!("expected stopped run rejection"));
        assert!(
            matches!(&stopped_err, DaemonError::BadRequest(msg) if msg.contains("stopped")),
            "unexpected stopped error: {stopped_err:?}"
        );

        store
            .run_update(&RunUpdateReq {
                run_id: r1.id.clone(),
                status: "active".to_owned(),
            })
            .unwrap_or_else(|e| panic!("run_update active: {e}"));
        let d2 = store
            .worker_start(
                &WorkerStartReq {
                    run_id: r1.id,
                    task_id: t2.id,
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .unwrap_or_else(|e| panic!("worker_start t2 after reactivate: {e}"));
        assert_eq!(d2.status, "dispatched");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orchestration_validates_worktree_refs_mailbox_addrs_and_gate_option_cap() {
        let dir = std::env::temp_dir().join(format!("srxd-orch-bounds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let store = OrchestrationStore::open(&dir, dir.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));

        assert!(matches!(
            store.run_create(&RunCreateReq {
                name: "bad-wt-run".to_owned(),
                worktree_id: Some("missing-wt".to_owned()),
                max_depth: Some(2),
            }),
            Err(DaemonError::BadRequest(_))
        ));

        let run = store
            .run_create(&RunCreateReq {
                name: "bounds-run".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));
        let task = store
            .task_create(&TaskCreateReq {
                run_id: run.id.clone(),
                title: "bounds-task".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("task_create: {e}"));

        assert!(matches!(
            store.worker_start(
                &WorkerStartReq {
                    run_id: run.id.clone(),
                    task_id: task.id,
                    worktree_id: Some("missing-wt".to_owned()),
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            ),
            Err(DaemonError::BadRequest(_))
        ));

        let too_long = "a".repeat(MAX_MAILBOX_ADDR_BYTES + 1);
        for (sender, recipient) in [
            (too_long.as_str(), "@all"),
            ("op", too_long.as_str()),
            ("op\nbad", "@all"),
            ("op", "@all\u{202e}"),
        ] {
            assert!(
                matches!(
                    store.mailbox_send(&MailboxSendReq {
                        run_id: run.id.clone(),
                        sender: sender.to_owned(),
                        recipient: recipient.to_owned(),
                        body: "hello".to_owned(),
                    }),
                    Err(DaemonError::BadRequest(_))
                ),
                "expected BadRequest for sender={sender:?} recipient={recipient:?}"
            );
        }

        let too_many_opts: Vec<String> = (0..=MAX_GATE_OPTIONS).map(|i| format!("o{i}")).collect();
        assert!(matches!(
            store.gate_create(&GateCreateReq {
                run_id: run.id.clone(),
                task_id: None,
                question: "too many?".to_owned(),
                options: too_many_opts,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        let max_opts: Vec<String> = (0..MAX_GATE_OPTIONS).map(|i| format!("o{i}")).collect();
        assert!(
            store
                .gate_create(&GateCreateReq {
                    run_id: run.id,
                    task_id: None,
                    question: "exact cap?".to_owned(),
                    options: max_opts,
                })
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orchestration_guards_worker_done_outcome_active_worktree_remove_and_task_deps() {
        let dir = std::env::temp_dir().join(format!("srxd-orch-w28-guards-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        let store =
            OrchestrationStore::open(&state, ws).unwrap_or_else(|e| panic!("open store: {e}"));

        let wt = store
            .worktree_create(&WorktreeCreateReq {
                slug: "wt-active-run".to_owned(),
                branch: None,
                base_ref: None,
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("worktree_create wt: {e}"));

        let run = store
            .run_create(&RunCreateReq {
                name: "w28-run".to_owned(),
                worktree_id: Some(wt.id.clone()),
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));

        // Non-forced remove rejects worktree referenced by an active run.
        let remove_err = store
            .worktree_remove(&WorktreeRemoveReq {
                id: wt.id.clone(),
                force: false,
            })
            .err()
            .unwrap_or_else(|| panic!("expected active-run worktree_remove error"));
        assert!(
            remove_err.to_string().contains("in use"),
            "unexpected remove error: {remove_err}"
        );

        let t1 = store
            .task_create(&TaskCreateReq {
                run_id: run.id.clone(),
                title: "first-task".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("task_create t1: {e}"));

        // Dependency cap and blank dependency ID rejected.
        let too_many_deps: Vec<String> = (0..=MAX_TASK_DEPS).map(|i| format!("d-{i}")).collect();
        assert!(matches!(
            store.task_create(&TaskCreateReq {
                run_id: run.id.clone(),
                title: "too-many-deps".to_owned(),
                spec: String::new(),
                depends_on: too_many_deps,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            store.task_create(&TaskCreateReq {
                run_id: run.id.clone(),
                title: "blank-dep".to_owned(),
                spec: String::new(),
                depends_on: vec!["   ".to_owned()],
            }),
            Err(DaemonError::BadRequest(_))
        ));

        // Duplicate dependency IDs are deduplicated preserving order.
        let t2 = store
            .task_create(&TaskCreateReq {
                run_id: run.id.clone(),
                title: "second-task".to_owned(),
                spec: String::new(),
                depends_on: vec![t1.id.clone(), t1.id.clone()],
            })
            .unwrap_or_else(|e| panic!("task_create t2: {e}"));
        assert_eq!(t2.depends_on, vec![t1.id.clone()]);
        assert_eq!(t2.status, OrchTaskStatus::Pending);

        // Non-terminal worker_done outcomes rejected without settling the dispatch.
        let disp = store
            .worker_start(
                &WorkerStartReq {
                    run_id: run.id.clone(),
                    task_id: t1.id.clone(),
                    worktree_id: Some(wt.id.clone()),
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .unwrap_or_else(|e| panic!("worker_start t1: {e}"));
        for bad_outcome in [
            OrchTaskStatus::Dispatched,
            OrchTaskStatus::Pending,
            OrchTaskStatus::Ready,
        ] {
            let err = store
                .worker_done(&WorkerDoneReq {
                    task_id: t1.id.clone(),
                    dispatch_id: disp.dispatch_id.clone(),
                    outcome: bad_outcome,
                    summary: "nope".to_owned(),
                    expected_step_seq: None,
                    expected_step: None,
                    expected_state_blake3: None,
                })
                .err()
                .unwrap_or_else(|| panic!("expected reject for {bad_outcome:?}"));
            assert!(
                err.to_string().contains("completed, failed, or blocked"),
                "unexpected worker_done error: {err}"
            );
        }

        // Terminal Completed outcome settles dispatch and promotes t2 to Ready.
        let settled = store
            .worker_done(&WorkerDoneReq {
                task_id: t1.id.clone(),
                dispatch_id: disp.dispatch_id,
                outcome: OrchTaskStatus::Completed,
                summary: "done".to_owned(),
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            })
            .unwrap_or_else(|e| panic!("worker_done t1: {e}"));
        assert_eq!(settled.status, "settled");
        let tasks = store
            .task_list(&TaskListReq {
                run_id: run.id.clone(),
            })
            .unwrap_or_else(|e| panic!("task_list: {e}"));
        let t2_after = tasks
            .iter()
            .find(|t| t.id == t2.id)
            .unwrap_or_else(|| panic!("missing t2 after promote"));
        assert_eq!(t2_after.status, OrchTaskStatus::Ready);

        // Stopping the run releases active-run guard so non-forced remove succeeds.
        store
            .run_update(&RunUpdateReq {
                run_id: run.id.clone(),
                status: "stopped".to_owned(),
            })
            .unwrap_or_else(|e| panic!("run_update stopped: {e}"));
        store
            .worktree_remove(&WorktreeRemoveReq {
                id: wt.id,
                force: false,
            })
            .unwrap_or_else(|e| panic!("worktree_remove wt after stop: {e}"));

        // Active-dispatch guard protects a worktree even when run.worktree_id is None.
        let wt2 = store
            .worktree_create(&WorktreeCreateReq {
                slug: "wt-active-disp".to_owned(),
                branch: None,
                base_ref: None,
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("worktree_create wt2: {e}"));
        let run2 = store
            .run_create(&RunCreateReq {
                name: "w28-run-2".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run_create run2: {e}"));
        let t3 = store
            .task_create(&TaskCreateReq {
                run_id: run2.id.clone(),
                title: "dispatch-wt2".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("task_create t3: {e}"));
        store
            .worker_start(
                &WorkerStartReq {
                    run_id: run2.id,
                    task_id: t3.id,
                    worktree_id: Some(wt2.id.clone()),
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .unwrap_or_else(|e| panic!("worker_start t3: {e}"));
        assert!(matches!(
            store.worktree_remove(&WorktreeRemoveReq {
                id: wt2.id.clone(),
                force: false,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        store
            .worktree_remove(&WorktreeRemoveReq {
                id: wt2.id,
                force: true,
            })
            .unwrap_or_else(|e| panic!("worktree_remove wt2 force: {e}"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adr0034_orchestration_guards_cover_fillers_separators_and_tag_chars() {
        assert!(
            validate_patch_payload("--- a/f.rs\n+++ b/f.rs\n@@ -1,1 +1,1 @@\n-a\n+b\n").is_ok()
        );
        for ch in [
            '\u{180E}',
            '\u{2028}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            assert!(
                validate_patch_payload(&format!(
                    "--- a/f.rs\n+++ b/f.rs\n@@ -1,1 +1,1 @@\n-a\n+{ch}b\n"
                ))
                .is_err(),
                "patch guard missed U+{:04X}",
                ch as u32
            );
            assert!(
                is_bidi_or_invisible(ch),
                "is_bidi_or_invisible missed U+{:04X}",
                ch as u32
            );
            assert!(
                is_invisible_format_char(ch),
                "is_invisible_format_char missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_bidi_or_invisible('a'));
        assert!(!is_invisible_format_char('\n'));
    }

    #[test]
    fn orchestration_blocks_direct_dispatched_update_and_enforces_payload_caps() {
        let dir = std::env::temp_dir().join(format!("srxd-orch-w29-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        let store =
            OrchestrationStore::open(&state, ws).unwrap_or_else(|e| panic!("open store: {e}"));

        let too_long_label = "x".repeat(MAX_ORCH_LABEL_BYTES + 1);
        let too_long_text = "y".repeat(MAX_ORCH_TEXT_BYTES + 1);
        let too_long_actor = "a".repeat(MAX_MAILBOX_ADDR_BYTES + 1);

        // run_create rejects oversized and BiDi names.
        for bad_name in [too_long_label.as_str(), "run\u{202e}1"] {
            assert!(matches!(
                store.run_create(&RunCreateReq {
                    name: bad_name.to_owned(),
                    worktree_id: None,
                    max_depth: Some(2),
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }
        let run = store
            .run_create(&RunCreateReq {
                name: "w29-run".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));

        // task_create rejects oversized/BiDi title and oversized spec.
        for (title, spec) in [
            (too_long_label.as_str(), ""),
            ("bad\u{202e}title", ""),
            ("ok-title", too_long_text.as_str()),
        ] {
            assert!(matches!(
                store.task_create(&TaskCreateReq {
                    run_id: run.id.clone(),
                    title: title.to_owned(),
                    spec: spec.to_owned(),
                    depends_on: Vec::new(),
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }
        let task = store
            .task_create(&TaskCreateReq {
                run_id: run.id.clone(),
                title: "valid-task".to_owned(),
                spec: "spec".to_owned(),
                depends_on: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("task_create: {e}"));

        // task_update rejects direct Dispatched transition and oversized note.
        let disp_err = store
            .task_update(&TaskUpdateReq {
                task_id: task.id.clone(),
                status: OrchTaskStatus::Dispatched,
                note: None,
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            })
            .err()
            .unwrap_or_else(|| panic!("expected reject for direct Dispatched update"));
        assert!(
            disp_err.to_string().contains("use worker_start"),
            "unexpected task_update error: {disp_err}"
        );
        assert!(matches!(
            store.task_update(&TaskUpdateReq {
                task_id: task.id.clone(),
                status: OrchTaskStatus::Blocked,
                note: Some(too_long_text.clone()),
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));

        // worker_done rejects oversized summary without settling dispatch.
        let disp = store
            .worker_start(
                &WorkerStartReq {
                    run_id: run.id.clone(),
                    task_id: task.id.clone(),
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .unwrap_or_else(|e| panic!("worker_start: {e}"));
        assert!(matches!(
            store.worker_done(&WorkerDoneReq {
                task_id: task.id.clone(),
                dispatch_id: disp.dispatch_id.clone(),
                outcome: OrchTaskStatus::Completed,
                summary: too_long_text.clone(),
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        let settled = store
            .worker_done(&WorkerDoneReq {
                task_id: task.id.clone(),
                dispatch_id: disp.dispatch_id,
                outcome: OrchTaskStatus::Completed,
                summary: "ok".to_owned(),
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            })
            .unwrap_or_else(|e| panic!("worker_done valid: {e}"));
        assert_eq!(settled.status, "settled");

        // gate_create rejects oversized question and blank/oversized/BiDi options.
        assert!(matches!(
            store.gate_create(&GateCreateReq {
                run_id: run.id.clone(),
                task_id: None,
                question: too_long_text.clone(),
                options: vec!["yes".to_owned()],
            }),
            Err(DaemonError::BadRequest(_))
        ));
        for bad_opt in ["   ", too_long_label.as_str(), "yes\u{202e}"] {
            assert!(matches!(
                store.gate_create(&GateCreateReq {
                    run_id: run.id.clone(),
                    task_id: None,
                    question: "ship?".to_owned(),
                    options: vec![bad_opt.to_owned()],
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }
        let gate = store
            .gate_create(&GateCreateReq {
                run_id: run.id,
                task_id: Some(task.id),
                question: "ship?".to_owned(),
                options: vec!["approve".to_owned(), "reject".to_owned()],
            })
            .unwrap_or_else(|e| panic!("gate_create valid: {e}"));

        // gate_resolve rejects oversized/BiDi actor, decision, and oversized note.
        for (actor, decision, note) in [
            (too_long_actor.as_str(), "approve", None),
            ("op\u{202e}", "approve", None),
            ("op", too_long_label.as_str(), None),
            ("op", "ok\u{202e}", None),
            ("op", "approve", Some(too_long_text.as_str())),
        ] {
            assert!(matches!(
                store.gate_resolve(&GateResolveReq {
                    gate_id: gate.id.clone(),
                    actor: actor.to_owned(),
                    decision: decision.to_owned(),
                    note: note.map(ToOwned::to_owned),
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }
        let resolved = store
            .gate_resolve(&GateResolveReq {
                gate_id: gate.id,
                actor: "operator".to_owned(),
                decision: "approve".to_owned(),
                note: Some("looks good".to_owned()),
            })
            .unwrap_or_else(|e| panic!("gate_resolve valid: {e}"));
        assert_eq!(resolved.gate.status, GateStatus::Resolved);
        assert!(!resolved.conflict);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mailbox_all_message_reaches_each_reader_once() {
        let dir = std::env::temp_dir().join(format!("srxd-orch-all-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let store = OrchestrationStore::open(&dir, dir.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let run = store
            .run_create(&RunCreateReq {
                name: "broadcast".to_owned(),
                worktree_id: None,
                max_depth: None,
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));
        for recipient in ["@all", "@idle"] {
            store
                .mailbox_send(&MailboxSendReq {
                    run_id: run.id.clone(),
                    sender: "lead".to_owned(),
                    recipient: recipient.to_owned(),
                    body: "stop and rebase".to_owned(),
                })
                .unwrap_or_else(|e| panic!("mailbox_send {recipient}: {e}"));
        }
        let read_as = |reader: &str| -> Vec<String> {
            store
                .mailbox_check(&MailboxCheckReq {
                    run_id: run.id.clone(),
                    recipient: reader.to_owned(),
                    mark_read: true,
                })
                .unwrap_or_else(|e| panic!("mailbox_check {reader}: {e}"))
                .into_iter()
                .map(|msg| msg.recipient)
                .collect()
        };
        assert_eq!(read_as("worker-1"), ["@all", "@idle"]);
        // `@idle` is for one reader, and `@all` is for each reader.
        assert_eq!(read_as("worker-2"), ["@all"]);
        assert!(read_as("worker-1").is_empty());
        assert!(read_as("worker-2").is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mailbox_check_rejects_blank_oversized_and_bidi_inputs() {
        let dir =
            std::env::temp_dir().join(format!("srxd-orch-w30-mailbox-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        let store =
            OrchestrationStore::open(&state, ws).unwrap_or_else(|e| panic!("open store: {e}"));

        let run = store
            .run_create(&RunCreateReq {
                name: "w30-mail".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));

        let too_long = "r".repeat(MAX_MAILBOX_ADDR_BYTES + 1);
        for (run_id, recipient) in [
            ("   ", "@all"),
            (run.id.as_str(), "   "),
            (run.id.as_str(), too_long.as_str()),
            (run.id.as_str(), "@all\u{202e}"),
        ] {
            assert!(
                matches!(
                    store.mailbox_check(&MailboxCheckReq {
                        run_id: run_id.to_owned(),
                        recipient: recipient.to_owned(),
                        mark_read: false,
                    }),
                    Err(DaemonError::BadRequest(_))
                ),
                "expected BadRequest for run_id={run_id:?} recipient={recipient:?}"
            );
        }

        store
            .mailbox_send(&MailboxSendReq {
                run_id: run.id.clone(),
                sender: "coord".to_owned(),
                recipient: "@all".to_owned(),
                body: "ping".to_owned(),
            })
            .unwrap_or_else(|e| panic!("mailbox_send: {e}"));
        let msgs = store
            .mailbox_check(&MailboxCheckReq {
                run_id: run.id,
                recipient: "@all".to_owned(),
                mark_read: false,
            })
            .unwrap_or_else(|e| panic!("mailbox_check valid: {e}"));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].body, "ping");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orchestration_list_rpcs_reject_blank_run_id() {
        let dir = std::env::temp_dir().join(format!("srxd-orch-w31-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        let store =
            OrchestrationStore::open(&state, ws).unwrap_or_else(|e| panic!("open store: {e}"));

        let oversized = "r".repeat(MAX_LIST_RUN_ID_BYTES + 1);
        for bad in ["", "   ", oversized.as_str(), "run\n1", "run\u{202e}1"] {
            assert!(matches!(
                store.task_list(&TaskListReq {
                    run_id: bad.to_owned(),
                }),
                Err(DaemonError::BadRequest(_))
            ));
            assert!(matches!(
                store.worker_list(&WorkerListReq {
                    run_id: bad.to_owned(),
                }),
                Err(DaemonError::BadRequest(_))
            ));
            assert!(matches!(
                store.gate_list(&GateListReq {
                    run_id: bad.to_owned(),
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }

        let run = store
            .run_create(&RunCreateReq {
                name: "w31-list".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));
        assert_eq!(
            store
                .task_list(&TaskListReq {
                    run_id: run.id.clone(),
                })
                .unwrap_or_else(|e| panic!("task_list: {e}")),
            Vec::new()
        );
        assert_eq!(
            store
                .worker_list(&WorkerListReq {
                    run_id: run.id.clone(),
                })
                .unwrap_or_else(|e| panic!("worker_list: {e}")),
            Vec::new()
        );
        assert_eq!(
            store
                .gate_list(&GateListReq { run_id: run.id })
                .unwrap_or_else(|e| panic!("gate_list: {e}")),
            Vec::new()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worker_start_blocks_duplicate_active_dispatch_and_control_bidi_agent() {
        let dir =
            std::env::temp_dir().join(format!("srxd-orch-w34-dispatch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        let store =
            OrchestrationStore::open(&state, ws).unwrap_or_else(|e| panic!("open store: {e}"));

        let run = store
            .run_create(&RunCreateReq {
                name: "w34-dispatch".to_owned(),
                worktree_id: None,
                max_depth: Some(2),
            })
            .unwrap_or_else(|e| panic!("run_create: {e}"));
        let task = store
            .task_create(&TaskCreateReq {
                run_id: run.id.clone(),
                title: "single-dispatch".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("task_create: {e}"));

        let oversized_agent = "a".repeat(MAX_ORCH_LABEL_BYTES + 1);
        for (bad_run, bad_task, bad_agent, bad_srv) in [
            ("   ", task.id.as_str(), "claude", None),
            (run.id.as_str(), "   ", "claude", None),
            (
                run.id.as_str(),
                task.id.as_str(),
                oversized_agent.as_str(),
                None,
            ),
            (run.id.as_str(), task.id.as_str(), "claude\u{202e}", None),
            (
                run.id.as_str(),
                task.id.as_str(),
                "claude",
                Some("srv\u{202e}1"),
            ),
        ] {
            assert!(matches!(
                store.worker_start(
                    &WorkerStartReq {
                        run_id: bad_run.to_owned(),
                        task_id: bad_task.to_owned(),
                        worktree_id: None,
                        agent: bad_agent.to_owned(),
                        command: Vec::new(),
                        parent_depth: 0,
                        target_server: bad_srv.map(str::to_owned),
                        inject_prompt: None,
                    },
                    None,
                ),
                Err(DaemonError::BadRequest(_))
            ));
        }

        let d1 = store
            .worker_start(
                &WorkerStartReq {
                    run_id: run.id.clone(),
                    task_id: task.id.clone(),
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .unwrap_or_else(|e| panic!("worker_start d1: {e}"));

        let dup_err = store
            .worker_start(
                &WorkerStartReq {
                    run_id: run.id.clone(),
                    task_id: task.id.clone(),
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .err()
            .unwrap_or_else(|| panic!("expected active dispatch rejection"));
        assert!(
            matches!(&dup_err, DaemonError::BadRequest(msg) if msg.contains("active dispatch")),
            "unexpected dup_err: {dup_err:?}"
        );

        // Moving the task back to Ready while d1 is still unsettled must still block redispatch.
        store
            .task_update(&TaskUpdateReq {
                task_id: task.id.clone(),
                status: OrchTaskStatus::Ready,
                note: None,
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            })
            .unwrap_or_else(|e| panic!("task_update ready: {e}"));
        let unsettled_err = store
            .worker_start(
                &WorkerStartReq {
                    run_id: run.id.clone(),
                    task_id: task.id.clone(),
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .err()
            .unwrap_or_else(|| panic!("expected unsettled dispatch rejection"));
        assert!(
            matches!(&unsettled_err, DaemonError::BadRequest(msg) if msg.contains("unsettled dispatch")),
            "unexpected unsettled_err: {unsettled_err:?}"
        );

        // Settling d1 as failed permits a retry dispatch d2.
        store
            .worker_done(&WorkerDoneReq {
                task_id: task.id.clone(),
                dispatch_id: d1.dispatch_id,
                outcome: OrchTaskStatus::Failed,
                summary: "retry".to_owned(),
                expected_step_seq: None,
                expected_step: None,
                expected_state_blake3: None,
            })
            .unwrap_or_else(|e| panic!("worker_done d1: {e}"));
        let d2 = store
            .worker_start(
                &WorkerStartReq {
                    run_id: run.id,
                    task_id: task.id,
                    worktree_id: None,
                    agent: "claude".to_owned(),
                    command: Vec::new(),
                    parent_depth: 0,
                    target_server: None,
                    inject_prompt: None,
                },
                None,
            )
            .unwrap_or_else(|e| panic!("worker_start d2: {e}"));
        assert_eq!(d2.status, "dispatched");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_patch_payload_rejects_symlinks_renames_quotes_colons_and_trailing_dots() {
        for bad in [
            "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
            "diff --git a/f b/f\nold mode 120000\nnew mode 100644\n",
            "diff --git a/f b/f\nold mode 100644\nnew mode 120000\n",
            "diff --git a/f b/f\nindex 0000000..1111111 120000\n",
            "diff --git a/ok.txt b/ok.txt\nrename from ok.txt\nrename to .git/config\n",
            "diff --git a/ok.txt b/ok.txt\nrename from ../escape\nrename to ok.txt\n",
            "diff --git a/ok.txt b/ok.txt\ncopy from ok.txt\ncopy to .githooks/pre-commit\n",
            "diff --git a/ok.txt b/ok.txt\ncopy from .git/HEAD\ncopy to ok.txt\n",
            "diff --git \"a/foo\" \"b/foo\"\n--- \"a/foo\"\n+++ \"b/foo\"\n",
            "diff --git a/foo\\bar b/foo\\bar\n--- a/foo\\bar\n+++ b/foo\\bar\n",
            "--- a/C:foo.txt\n+++ b/C:foo.txt\n",
            "--- a/foo./bar.txt\n+++ b/foo./bar.txt\n",
            "--- a/file.\n+++ b/file.\n",
        ] {
            assert!(
                validate_patch_payload(bad).is_err(),
                "expected rejection for patch: {bad:?}"
            );
        }
        assert!(
            validate_patch_payload(
                "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n"
            )
            .is_ok()
        );
    }

    #[test]
    fn validate_patch_payload_accepts_removed_and_added_lines_that_look_like_headers() {
        // A removed SQL or Lua comment is a `--- ` line, and an added `++ ` line is `+++ `.
        let sql = "--- a/schema.sql\n+++ b/schema.sql\n@@ -1,3 +1,3 @@\n--- Creates the users table.\n--- See: docs\\schema\n+++ done.\n+-- Users\n CREATE TABLE users (id INT);\n";
        assert!(validate_patch_payload(sql).is_ok(), "{sql}");
        // A header after the last line of a hunk is still a header.
        for bad in [
            "--- a/f.sql\n+++ b/f.sql\n@@ -1 +1 @@\n--- x\n+y\n--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/f.sql\n+++ b/f.sql\n@@ -1 +0,0 @@\n--- x\ndiff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-a\n+b\n",
            // Git ignores a hunk header that it cannot read, so the next line is a header.
            "@@ -1,x +1 @@\n--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n",
            "@@ -x,9 +1,9 @@\n--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n",
            "@@ -1,+9 +1,9 @@\n--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n",
        ] {
            assert!(validate_patch_payload(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn verified_worktree_dir_rejects_escape_and_symlink() {
        let base = std::env::temp_dir().join(format!("srxd-wt-verify-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        let state = base.join("state");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        std::fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));
        let store =
            OrchestrationStore::open(&state, ws.clone()).unwrap_or_else(|e| panic!("open: {e}"));

        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
        let escaped = WorktreeRecord {
            id: "wt-esc".to_owned(),
            slug: "esc".to_owned(),
            branch: "task/esc".to_owned(),
            path: outside.to_string_lossy().into_owned(),
            base_ref: "HEAD".to_owned(),
            card_state: WorktreeCardState::Todo,
            created_ns: 0,
            updated_ns: 0,
        };
        assert!(store.verified_worktree_dir(&escaped).is_err());

        #[cfg(unix)]
        {
            let link_path = store.worktrees_dir.join("sym-wt");
            std::os::unix::fs::symlink(&outside, &link_path)
                .unwrap_or_else(|e| panic!("symlink: {e}"));
            let sym_rec = WorktreeRecord {
                path: link_path.to_string_lossy().into_owned(),
                ..escaped.clone()
            };
            assert!(store.verified_worktree_dir(&sym_rec).is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn truncate_utf8_bytes_respects_char_boundaries() {
        let mut s = "a".repeat(255);
        s.push('é'); // 2 bytes spanning indices 255..257
        let truncated = truncate_utf8_bytes(&s, 256);
        assert_eq!(truncated.len(), 255);
        assert!(truncated.bytes().all(|b| b == b'a'));
        assert_eq!(truncate_utf8_bytes("short", 256), "short");
    }

    #[test]
    fn worktree_operations_reject_blank_ids_fail_fast() {
        let base =
            std::env::temp_dir().join(format!("srxd-orch-w38-wt-blank-ids-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let state = base.join("state");
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        let store =
            OrchestrationStore::open(&state, ws).unwrap_or_else(|e| panic!("open store: {e}"));
        let blank = "   ".to_owned();
        let assert_blank = |res: Result<(), DaemonError>, label: &str| {
            let err = res
                .err()
                .unwrap_or_else(|| panic!("expected blank id error for {label}"));
            assert!(
                matches!(&err, DaemonError::BadRequest(msg) if msg.contains("worktree id cannot be empty")),
                "unexpected error for {label}: {err:?}"
            );
        };
        assert_blank(
            store
                .worktree_status(&WorktreeStatusReq { id: blank.clone() })
                .map(|_| ()),
            "worktree_status",
        );
        assert_blank(
            store
                .worktree_diff(&WorktreeDiffReq {
                    id: blank.clone(),
                    cached: false,
                })
                .map(|_| ()),
            "worktree_diff",
        );
        assert_blank(
            store
                .worktree_update_card(&WorktreeCardUpdateReq {
                    id: blank.clone(),
                    card_state: WorktreeCardState::InProgress,
                })
                .map(|_| ()),
            "worktree_update_card",
        );
        assert_blank(
            store.worktree_remove(&WorktreeRemoveReq {
                id: blank.clone(),
                force: false,
            }),
            "worktree_remove",
        );
        assert_blank(store.worktree_forget(&blank), "worktree_forget");
        assert_blank(
            store
                .worktree_commit(&WorktreeCommitReq {
                    worktree_id: blank.clone(),
                    message: "feat: test".to_owned(),
                    stage_all: false,
                })
                .map(|_| ()),
            "worktree_commit",
        );
        assert_blank(
            store
                .worktree_push(
                    &WorktreePushReq {
                        worktree_id: blank.clone(),
                        remote: Some("origin".to_owned()),
                        set_upstream: false,
                        approval_actor: Some("op".to_owned()),
                    },
                    false,
                )
                .map(|_| ()),
            "worktree_push",
        );
        assert_blank(
            store
                .worktree_pr_draft(&WorktreePrDraftReq {
                    worktree_id: blank,
                    base_branch: None,
                    title: None,
                })
                .map(|_| ()),
            "worktree_pr_draft",
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn worktree_remove_prunes_stale_registration_after_hand_delete() {
        let dir = std::env::temp_dir().join(format!("srxd-wtst-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("f"), "x\n").unwrap_or_else(|e| panic!("write f: {e}"));
        git(&["add", "f"]);
        git(&["commit", "-m", "init"]);

        let store = OrchestrationStore::open(&dir.join("state"), repo.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let wt = store
            .worktree_create(&WorktreeCreateReq {
                slug: "gone".to_owned(),
                branch: Some("task/gone".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("worktree_create: {e}"));
        let wt_path = wt.path.clone();

        // The user deletes the worktree directory by hand.
        std::fs::remove_dir_all(&wt_path).unwrap_or_else(|e| panic!("hand delete: {e}"));

        store
            .worktree_remove(&WorktreeRemoveReq {
                id: wt.id,
                force: false,
            })
            .unwrap_or_else(|e| panic!("worktree_remove: {e}"));

        // The stale Git worktree registration must be pruned, not left dangling.
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "list", "--porcelain"])
            .output()
            .unwrap_or_else(|e| panic!("git worktree list: {e}"));
        let listing = String::from_utf8_lossy(&out.stdout);
        assert!(
            !listing.contains(wt_path.as_str()),
            "stale worktree registration must be pruned, got: {listing}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_remove_refuses_locked_worktree_and_keeps_state() {
        let dir = std::env::temp_dir().join(format!("srxd-wtlk-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("f"), "x\n").unwrap_or_else(|e| panic!("write f: {e}"));
        git(&["add", "f"]);
        git(&["commit", "-m", "init"]);

        let store = OrchestrationStore::open(&dir.join("state"), repo.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let wt = store
            .worktree_create(&WorktreeCreateReq {
                slug: "locked".to_owned(),
                branch: Some("task/locked".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: false,
            })
            .unwrap_or_else(|e| panic!("worktree_create: {e}"));
        let wt_path = wt.path.clone();

        // The user deliberately locks the worktree.
        git(&["worktree", "lock", wt_path.as_str()]);

        // Even a forced remove must refuse and name the lock plus the next step.
        let result = store.worktree_remove(&WorktreeRemoveReq {
            id: wt.id.clone(),
            force: true,
        });
        let Err(err) = result else {
            panic!("remove of a locked worktree must refuse, even with force");
        };
        let msg = format!("{err}");
        assert!(msg.contains("locked"), "error must name the lock: {msg}");
        assert!(
            msg.contains("git worktree unlock"),
            "error must give the unlock step: {msg}"
        );

        // The folder must survive.
        assert!(
            std::path::Path::new(&wt_path).exists(),
            "locked worktree folder must survive a refused remove"
        );
        // The Git registration must survive.
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "list", "--porcelain"])
            .output()
            .unwrap_or_else(|e| panic!("git worktree list: {e}"));
        let listing = String::from_utf8_lossy(&out.stdout);
        assert!(
            listing.contains(wt_path.as_str()),
            "locked worktree registration must survive, got: {listing}"
        );

        // The suggested recovery works literally: unlock, then remove again.
        git(&["worktree", "unlock", wt_path.as_str()]);
        store
            .worktree_remove(&WorktreeRemoveReq {
                id: wt.id,
                force: true,
            })
            .unwrap_or_else(|e| panic!("remove after unlock: {e}"));
        assert!(
            !std::path::Path::new(&wt_path).exists(),
            "an unlocked worktree must remove cleanly"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_failed_git_worktree_deletes_new_branch_and_keeps_existing() {
        let dir = std::env::temp_dir().join(format!("srxd-wtcl-{}", uuid::Uuid::now_v7().simple()));
        let repo = dir.join("repo");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test User"]);
        git(&["config", "user.email", "test@example.com"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap_or_else(|e| panic!("write: {e}"));
        git(&["add", "README.md"]);
        git(&["-c", "commit.gpgsign=false", "commit", "-m", "init"]);

        let store = OrchestrationStore::open(&dir.join("state"), repo.clone())
            .unwrap_or_else(|e| panic!("open store: {e}"));

        // Failing worktree_create with invalid base_ref leaves no stray branch.
        let bad = store.worktree_create(&WorktreeCreateReq {
            slug: "bad-base".to_owned(),
            branch: Some("task/bad-base".to_owned()),
            base_ref: Some("nonexistent-ref".to_owned()),
            cow_seed: false,
        });
        assert!(bad.is_err());
        assert!(!store.git_branch_exists("task/bad-base"));

        // Direct cleanup deletes a newly created branch so retry succeeds.
        let wt_path = store.worktrees_dir.join("failed-wt");
        git(&[
            "worktree",
            "add",
            "-b",
            "task/failed-wt",
            &wt_path.to_string_lossy(),
            "HEAD",
        ]);
        assert!(store.git_branch_exists("task/failed-wt"));
        store.cleanup_failed_git_worktree(&wt_path, "task/failed-wt", false);
        assert!(!store.git_branch_exists("task/failed-wt"));
        assert!(!wt_path.exists());
        let retry = store.worktree_create(&WorktreeCreateReq {
            slug: "failed-wt".to_owned(),
            branch: Some("task/failed-wt".to_owned()),
            base_ref: Some("HEAD".to_owned()),
            cow_seed: false,
        });
        assert!(retry.is_ok(), "retry after cleanup should succeed");

        // cleanup_failed_git_worktree preserves a branch that existed before.
        git(&["branch", "task/preexisting"]);
        store.cleanup_failed_git_worktree(
            &store.worktrees_dir.join("preexisting"),
            "task/preexisting",
            true,
        );
        assert!(store.git_branch_exists("task/preexisting"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_wave0_stale_owner_clear_and_path_scoped_admin_removal()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("srxd-wave0-orch-{}", uuid::Uuid::now_v7()));
        let ws = dir.join("repo");
        let state = dir.join("state");
        std::fs::create_dir_all(&ws)?;
        std::fs::create_dir_all(&state)?;
        let store = OrchestrationStore::open(&state, ws.clone())?;
        let wt = store.worktree_create(&WorktreeCreateReq {
            slug: "wt-keep".to_owned(),
            branch: None,
            base_ref: None,
            cow_seed: false,
        })?;

        // Owner clearance keeps live sessions and drops dead ones.
        store.set_worktree_owner(&wt.id, "sess-live")?;
        assert!(!store.clear_stale_worktree_owner(&wt.id, |o| o == "sess-live"));
        assert_eq!(store.worktree_owner(&wt.id).as_deref(), Some("sess-live"));
        assert!(store.clear_stale_worktree_owner(&wt.id, |_| false));
        assert!(store.worktree_owner(&wt.id).is_none());

        // Path-scoped admin removal touches only the targeted entry.
        let admin_a = ws.join(".git/worktrees/entry-a");
        let admin_b = ws.join(".git/worktrees/entry-b");
        std::fs::create_dir_all(&admin_a)?;
        std::fs::create_dir_all(&admin_b)?;
        let target_a = store.worktrees_dir.join("wt-a");
        let target_b = store.worktrees_dir.join("wt-b");
        #[cfg(unix)]
        let recorded_a = {
            let alias = dir.join("managed-alias");
            std::os::unix::fs::symlink(&store.worktrees_dir, &alias)?;
            alias.join("wt-a")
        };
        #[cfg(not(unix))]
        let recorded_a = target_a.clone();
        std::fs::write(
            admin_a.join("gitdir"),
            format!("{}\n", recorded_a.join(".git").display()),
        )?;
        std::fs::write(
            admin_b.join("gitdir"),
            format!("{}\n", target_b.join(".git").display()),
        )?;
        assert!(!store.remove_stale_git_worktree_admin_entry(&ws.join("wt-a")));
        assert!(admin_a.exists());
        assert!(store.remove_stale_git_worktree_admin_entry(&target_a));
        assert!(!admin_a.exists());
        assert!(admin_b.exists());

        // worktree_parent_matches accepts direct child and rejects escaped path.
        assert!(store.worktree_parent_matches(&PathBuf::from(&wt.path)));
        assert!(!store.worktree_parent_matches(&ws.join("escape")));

        // boot reconciliation removes empty unregistered dir without touching valid worktree.
        let empty_orphan = store.worktrees_dir.join("orphan-empty");
        std::fs::create_dir_all(&empty_orphan)?;
        assert_eq!(store.reconcile_worktrees_on_boot(), 1);
        assert!(!empty_orphan.exists());
        assert!(PathBuf::from(&wt.path).exists());

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
