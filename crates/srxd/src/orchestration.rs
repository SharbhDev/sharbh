//! Durable ORCA-parity worktree, orchestration DAG, mailbox, gate, approval, and pairing store.

use crate::DaemonError;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{
    ApprovalDecideReq, DispatchRecord, GateCreateReq, GateListReq, GateRecord, GateResolveReq,
    GateResolveResp, GateStatus, MailboxCheckReq, MailboxMessage, MailboxSendReq, OrchTaskStatus,
    PairApproveReq, PairCreateReq, PairRevokeReq, PairedDeviceRecord, PendingApprovalRecord,
    RunCreateReq, RunRecord, RunUpdateReq, TaskCreateReq, TaskListReq, TaskRecord, TaskUpdateReq,
    ThreadArchiveReq, ThreadCheckpointCreateReq, ThreadCheckpointListReq, ThreadCheckpointRecord,
    ThreadCheckpointRevertReq, ThreadCheckpointRevertResp, ThreadCreateReq, ThreadEnvMode,
    ThreadHandoffReq, ThreadHandoffResp, ThreadQueueItem, ThreadQueueListReq, ThreadQueueMode,
    ThreadQueuePushReq, ThreadRecord, ThreadStatus, ThreadSwitchModelReq, WorkerDoneReq,
    WorkerStartReq, WorktreeApplyPatchReq, WorktreeApplyPatchResp, WorktreeCardState,
    WorktreeCardUpdateReq, WorktreeCommitReq, WorktreeCommitResp, WorktreeCreateReq,
    WorktreeDiffReq, WorktreeDiffResp, WorktreePrDraftReq, WorktreePrDraftResp, WorktreePushReq,
    WorktreePushResp, WorktreeRecord, WorktreeRemoveReq, WorktreeStatusReq, WorktreeStatusResp,
};
use srx_sys::{CowClone, NativeCowClone, OsClock, SystemClock};
use std::ffi::OsString;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Maximum mailbox message body size in bytes (`256 KiB`).
pub const MAX_MAILBOX_BODY_BYTES: usize = 256 * 1024;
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

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn reject_if_symlink_or_nonfile(path: &Path) -> Result<(), DaemonError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(DaemonError::Io(format!(
            "refusing symlink or non-regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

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

/// Canonicalizes an existing parent directory (so OS symlinks like macOS `/var -> /private/var`
/// work under `SQLITE_OPEN_NOFOLLOW`) while keeping the leaf filename untouched.
fn resolve_nofollow_db_path(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                canon_parent.join(name)
            } else {
                path.to_path_buf()
            }
        }
        _ => path.to_path_buf(),
    }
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
    id          TEXT PRIMARY KEY,
    session_id  TEXT,
    title       TEXT NOT NULL,
    scope       TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('pending', 'allowed', 'denied')),
    actor       TEXT,
    note        TEXT,
    created_ns  INTEGER NOT NULL,
    decided_ns  INTEGER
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

/// Single-writer SQLite WAL store backing `srxd` live ORCA-parity commands.
pub struct OrchestrationStore {
    conn: Mutex<Connection>,
    workspace_root: PathBuf,
    worktrees_dir: PathBuf,
}

impl OrchestrationStore {
    /// Opens or creates `srx-orchestration.db` inside `state_dir`.
    pub fn open(state_dir: &Path, workspace_root: PathBuf) -> Result<Self, DaemonError> {
        let db_path = state_dir.join("srx-orchestration.db");
        let wal_path = sidecar_path(&db_path, "-wal");
        let shm_path = sidecar_path(&db_path, "-shm");
        let worktrees_dir = state_dir.join("worktrees");

        reject_if_symlink_or_nondir(&worktrees_dir)?;
        std::fs::create_dir_all(&worktrees_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
        reject_if_symlink_or_nondir(&worktrees_dir)?;
        reject_if_symlink_or_nonfile(&db_path)?;
        reject_if_symlink_or_nonfile(&wal_path)?;
        reject_if_symlink_or_nonfile(&shm_path)?;

        let resolved = resolve_nofollow_db_path(&db_path);
        let conn = Connection::open_with_flags(
            &resolved,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(store_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::symlink_metadata(&resolved)
                && meta.file_type().is_file()
            {
                std::fs::set_permissions(&resolved, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        DaemonError::Io(format!("chmod 0600 on {}: {e}", db_path.display()))
                    })?;
            }
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA mmap_size = 0;
             PRAGMA trusted_schema = OFF;",
        )
        .map_err(store_err)?;
        conn.execute_batch(ORCH_SCHEMA_SQL).map_err(store_err)?;
        ensure_paired_devices_approved_col(&conn)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let resolved_wal = sidecar_path(&resolved, "-wal");
            let resolved_shm = sidecar_path(&resolved, "-shm");
            for sidecar in [&resolved_wal, &resolved_shm] {
                if let Ok(meta) = std::fs::symlink_metadata(sidecar)
                    && meta.file_type().is_file()
                {
                    std::fs::set_permissions(sidecar, std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| {
                            DaemonError::Io(format!("chmod 0600 on {}: {e}", sidecar.display()))
                        })?;
                }
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
            workspace_root,
            worktrees_dir,
        })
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
            return Err(DaemonError::BadRequest(format!(
                "worktree target already exists: {}",
                target_path.display()
            )));
        }

        // Run real `git worktree add` when workspace_root is a Git repository.
        let is_git_repo = self.workspace_root.join(".git").exists();
        if is_git_repo {
            let mut cmd = hardened_git_command(&self.workspace_root);
            cmd.arg("worktree")
                .arg("add")
                .arg("-b")
                .arg(&branch)
                .arg("--")
                .arg(&target_path)
                .arg(&base_ref);
            let output = run_command_bounded(
                &mut cmd,
                "git worktree add",
                None,
                GIT_WRITE_TIMEOUT,
                MAX_GIT_STDOUT_BYTES,
                MAX_GIT_STDERR_BYTES,
            )?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                return Err(DaemonError::Io(format!("git worktree add: {stderr}")));
            }
        } else if req.cow_seed {
            NativeCowClone
                .clone_tree(
                    &self.workspace_root.to_string_lossy(),
                    &target_path.to_string_lossy(),
                )
                .map_err(|e| DaemonError::Io(format!("cow_seed failed: {e}")))?;
            if !target_path.exists() {
                std::fs::create_dir_all(&target_path)
                    .map_err(|e| DaemonError::Io(e.to_string()))?;
            }
        } else {
            std::fs::create_dir_all(&target_path).map_err(|e| DaemonError::Io(e.to_string()))?;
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
                let mut cmd = hardened_git_command(&self.workspace_root);
                cmd.arg("worktree")
                    .arg("remove")
                    .arg("--force")
                    .arg("--")
                    .arg(&target_path);
                let _ = run_command_bounded(
                    &mut cmd,
                    "git worktree remove",
                    None,
                    GIT_WRITE_TIMEOUT,
                    MAX_GIT_STDOUT_BYTES,
                    MAX_GIT_STDERR_BYTES,
                );
            }
            if target_path.exists() {
                let _ = std::fs::remove_dir_all(&target_path);
            }
            return Err(err);
        }
        Ok(rec)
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
        let record = self.find_worktree(&req.id)?;
        let path = Path::new(&record.path);
        if path.parent() != Some(self.worktrees_dir.as_path()) {
            return Err(DaemonError::BadRequest(
                "worktree path escapes state directory".to_owned(),
            ));
        }
        let exists = match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(DaemonError::BadRequest(format!(
                        "refusing symlink or non-directory worktree: {}",
                        path.display()
                    )));
                }
                true
            }
            Err(_) => false,
        };
        let (dirty_files, head_oid) = if exists && path.join(".git").exists() {
            // Status runs beside serial-lane git writers; skip the optional index refresh lock.
            let mut status_cmd = hardened_git_command(path);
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
            let mut head_cmd = hardened_git_command(path);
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
        let record = self.find_worktree(&req.id)?;
        let path = Path::new(&record.path);
        if path.parent() != Some(self.worktrees_dir.as_path()) {
            return Err(DaemonError::BadRequest(
                "worktree path escapes state directory".to_owned(),
            ));
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(DaemonError::BadRequest(format!(
                    "refusing symlink or non-directory worktree: {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(_) => {
                return Ok(WorktreeDiffResp {
                    worktree_id: record.id,
                    diff_utf8: String::new(),
                    truncated: false,
                });
            }
        }
        if !path.join(".git").exists() {
            return Ok(WorktreeDiffResp {
                worktree_id: record.id,
                diff_utf8: String::new(),
                truncated: false,
            });
        }
        let mut cmd = hardened_git_command(path);
        // Diff runs beside serial-lane git writers; skip the optional index refresh lock.
        cmd.args([
            "-c",
            "diff.external=",
            "-c",
            "core.pager=cat",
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
        let path = Path::new(&record.path);
        if path.parent() != Some(self.worktrees_dir.as_path()) {
            return Err(DaemonError::BadRequest(
                "worktree path escapes state directory".to_owned(),
            ));
        }
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            DaemonError::BadRequest(format!("cannot stat worktree {}: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(DaemonError::BadRequest(format!(
                "refusing symlink or non-directory worktree: {}",
                path.display()
            )));
        }
        if !path.join(".git").exists() {
            return Err(DaemonError::BadRequest(
                "worktree is not a git repository".to_owned(),
            ));
        }
        let mut cmd = hardened_git_command(path);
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
        let path = Path::new(&rec.path);
        if path.parent() != Some(self.worktrees_dir.as_path()) {
            return Err(DaemonError::BadRequest(format!(
                "refusing to remove worktree outside managed dir: {}",
                path.display()
            )));
        }
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(DaemonError::BadRequest(format!(
                    "refusing to remove symlink or non-directory: {}",
                    path.display()
                )));
            }
            let is_git_wt = self.workspace_root.join(".git").exists() && path.join(".git").exists();
            if is_git_wt {
                let mut cmd = hardened_git_command(&self.workspace_root);
                cmd.arg("worktree").arg("remove");
                if req.force {
                    cmd.arg("--force");
                }
                cmd.arg("--").arg(path);
                let output = run_command_bounded(
                    &mut cmd,
                    "git worktree remove",
                    None,
                    GIT_WRITE_TIMEOUT,
                    MAX_GIT_STDOUT_BYTES,
                    MAX_GIT_STDERR_BYTES,
                )?;
                if !output.status.success() && !req.force {
                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                    return Err(DaemonError::Io(format!("git worktree remove: {stderr}")));
                }
            }
            if path.exists() {
                std::fs::remove_dir_all(path).map_err(|e| DaemonError::Io(e.to_string()))?;
                if is_git_wt {
                    let mut prune_cmd = hardened_git_command(&self.workspace_root);
                    prune_cmd.arg("worktree").arg("prune");
                    let _ = run_command_bounded(
                        &mut prune_cmd,
                        "git worktree prune",
                        None,
                        GIT_WRITE_TIMEOUT,
                        MAX_GIT_STDOUT_BYTES,
                        MAX_GIT_STDERR_BYTES,
                    );
                }
            }
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute("DELETE FROM worktrees WHERE id = ?1", params![rec.id])
            .map_err(store_err)?;
        Ok(())
    }

    pub fn run_create(&self, req: &RunCreateReq) -> Result<RunRecord, DaemonError> {
        if req.name.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "run name cannot be empty".to_owned(),
            ));
        }
        let max_depth = req.max_depth.unwrap_or(4).clamp(1, 8);
        let rec = RunRecord {
            id: uuid::Uuid::now_v7().to_string(),
            name: req.name.clone(),
            worktree_id: req.worktree_id.clone(),
            max_depth,
            status: "active".to_owned(),
            created_ns: SystemClock.now_ns(),
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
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
        if req.title.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "task title cannot be empty".to_owned(),
            ));
        }
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let mut all_completed = true;
        for dep in &req.depends_on {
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
        let now_ns = SystemClock.now_ns();
        let rec = TaskRecord {
            id: uuid::Uuid::now_v7().to_string(),
            run_id: req.run_id.clone(),
            title: req.title.clone(),
            spec: req.spec.clone(),
            depends_on: req.depends_on.clone(),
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
        tx.execute(
            "UPDATE tasks SET status = ?1, note = ?2, updated_ns = ?3 WHERE id = ?4",
            params![req.status.as_str(), req.note, now_ns, req.task_id],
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
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, run_id, title, spec, depends_json, status, note, created_ns, updated_ns
                 FROM tasks WHERE run_id = ?1 ORDER BY created_ns ASC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![req.run_id], map_task_row)
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    pub fn worker_start(
        &self,
        req: &WorkerStartReq,
        session_id: Option<String>,
    ) -> Result<DispatchRecord, DaemonError> {
        if req.agent.trim().is_empty() {
            return Err(DaemonError::BadRequest("agent cannot be empty".to_owned()));
        }
        let now_ns = SystemClock.now_ns();
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let max_depth: u32 = tx
            .query_row(
                "SELECT max_depth FROM runs WHERE id = ?1",
                params![req.run_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(store_err)?
            .ok_or_else(|| DaemonError::BadRequest(format!("run not found: {}", req.run_id)))?
            .max(1) as u32;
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
        tx.commit().map_err(store_err)?;
        Ok(rec)
    }

    pub fn worker_done(&self, req: &WorkerDoneReq) -> Result<DispatchRecord, DaemonError> {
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
        tx.execute(
            "UPDATE dispatches SET status = 'settled', summary = ?1, settled_ns = ?2 WHERE dispatch_id = ?3 AND status = 'dispatched'",
            params![req.summary, now_ns, req.dispatch_id],
        )
        .map_err(store_err)?;
        tx.execute(
            "UPDATE tasks SET status = ?1, note = ?2, updated_ns = ?3 WHERE id = ?4",
            params![req.outcome.as_str(), req.summary, now_ns, req.task_id],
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

    pub fn mailbox_send(&self, req: &MailboxSendReq) -> Result<MailboxMessage, DaemonError> {
        if req.sender.trim().is_empty()
            || req.recipient.trim().is_empty()
            || req.body.trim().is_empty()
        {
            return Err(DaemonError::BadRequest(
                "mailbox sender, recipient, and body cannot be empty".to_owned(),
            ));
        }
        if req.body.len() > MAX_MAILBOX_BODY_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "mailbox body exceeds {MAX_MAILBOX_BODY_BYTES} bytes"
            )));
        }
        let msg = MailboxMessage {
            id: uuid::Uuid::now_v7().to_string(),
            run_id: req.run_id.clone(),
            sender: req.sender.clone(),
            recipient: req.recipient.clone(),
            body: req.body.clone(),
            read: false,
            created_ns: SystemClock.now_ns(),
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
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

    pub fn mailbox_check(&self, req: &MailboxCheckReq) -> Result<Vec<MailboxMessage>, DaemonError> {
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
                tx.execute("UPDATE mailbox SET read = 1 WHERE id = ?1", params![msg.id])
                    .map_err(store_err)?;
            }
        }
        tx.commit().map_err(store_err)?;
        Ok(msgs)
    }

    pub fn gate_create(&self, req: &GateCreateReq) -> Result<GateRecord, DaemonError> {
        if req.question.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "gate question cannot be empty".to_owned(),
            ));
        }
        let rec = GateRecord {
            id: uuid::Uuid::now_v7().to_string(),
            run_id: req.run_id.clone(),
            task_id: req.task_id.clone(),
            question: req.question.clone(),
            options: req.options.clone(),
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
        if req.actor.trim().is_empty() || req.decision.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "gate actor and decision cannot be empty".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let existing = get_gate(&tx, &req.gate_id)?;
        // First-wins semantics: return conflict=true if a second decision disagrees.
        if existing.status == GateStatus::Resolved {
            let conflict = existing.decision.as_deref() != Some(req.decision.as_str());
            return Ok(GateResolveResp {
                gate: existing,
                conflict,
            });
        }
        tx.execute(
            "UPDATE gates SET status = 'resolved', decision = ?1, resolved_by = ?2, note = ?3, resolved_ns = ?4
             WHERE id = ?5 AND status = 'open'",
            params![req.decision, req.actor, req.note, now_ns, req.gate_id],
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
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, run_id, task_id, question, options_json, status, decision, resolved_by, note, created_ns, resolved_ns
                 FROM gates WHERE run_id = ?1 ORDER BY created_ns ASC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![req.run_id], map_gate_row)
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
    }

    /// Creates a new pending approval record inside `approvals`.
    pub fn approval_create(
        &self,
        session_id: Option<&str>,
        title: &str,
        scope: &str,
    ) -> Result<PendingApprovalRecord, DaemonError> {
        if title.trim().is_empty() || scope.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "approval title and scope must be non-empty".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let rec = PendingApprovalRecord {
            id: uuid::Uuid::now_v7().to_string(),
            session_id: session_id.map(ToOwned::to_owned),
            title: title.to_owned(),
            scope: scope.to_owned(),
            status: "pending".to_owned(),
            created_ns: now_ns,
            decided_ns: None,
        };
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO approvals (id, session_id, title, scope, status, created_ns)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5)",
            params![rec.id, rec.session_id, rec.title, rec.scope, rec.created_ns],
        )
        .map_err(store_err)?;
        Ok(rec)
    }

    pub fn approval_list(&self) -> Result<Vec<PendingApprovalRecord>, DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, session_id, title, scope, status, created_ns, decided_ns
                 FROM approvals ORDER BY created_ns DESC",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PendingApprovalRecord {
                    id: r.get(0)?,
                    session_id: r.get(1)?,
                    title: r.get(2)?,
                    scope: r.get(3)?,
                    status: r.get(4)?,
                    created_ns: r.get(5)?,
                    decided_ns: r.get(6)?,
                })
            })
            .map_err(store_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_err)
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
        let changed = conn
            .execute(
                "UPDATE approvals SET status = ?1, actor = ?2, note = ?3, decided_ns = ?4
                 WHERE id = ?5 AND status = 'pending'",
                params![status, req.actor, req.note, now_ns, req.approval_id],
            )
            .map_err(store_err)?;
        if changed == 0 {
            return Err(DaemonError::BadRequest(format!(
                "pending approval not found: {}",
                req.approval_id
            )));
        }
        conn.query_row(
            "SELECT id, session_id, title, scope, status, created_ns, decided_ns
             FROM approvals WHERE id = ?1",
            params![req.approval_id],
            |r| {
                Ok(PendingApprovalRecord {
                    id: r.get(0)?,
                    session_id: r.get(1)?,
                    title: r.get(2)?,
                    scope: r.get(3)?,
                    status: r.get(4)?,
                    created_ns: r.get(5)?,
                    decided_ns: r.get(6)?,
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
        if req.surface.trim().is_empty() || req.surface.chars().any(char::is_control) {
            return Err(DaemonError::BadRequest(
                "pair surface must be non-empty and free of control characters".to_owned(),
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
            surface: req.surface.clone(),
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
                 FROM paired_devices ORDER BY created_ns DESC",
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

    pub fn pair_approve(&self, req: &PairApproveReq) -> Result<PairedDeviceRecord, DaemonError> {
        validate_t3_text("actor", &req.actor, 128)?;
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let changed = if req.approve {
            conn.execute(
                "UPDATE paired_devices SET approved = 1 WHERE id = ?1 AND revoked = 0",
                params![req.device_id],
            )
            .map_err(store_err)?
        } else {
            conn.execute(
                "UPDATE paired_devices SET approved = 0, revoked = 1 WHERE id = ?1",
                params![req.device_id],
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
                let raw_slug = format!("th-{}", &uuid::Uuid::now_v7().simple().to_string()[..8]);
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
        let _ = get_thread(&conn, &req.thread_id)?;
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
        conn.execute(
            "UPDATE threads SET updated_ns = ?1 WHERE id = ?2",
            params![now_ns, req.thread_id],
        )
        .map_err(store_err)?;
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
                &uuid::Uuid::now_v7().simple().to_string()[..8]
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
            return Err(DaemonError::BadRequest(format!(
                "git commit failed: {}",
                String::from_utf8_lossy(&commit.stderr).trim()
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

    fn verified_worktree_dir(&self, wt: &WorktreeRecord) -> Result<PathBuf, DaemonError> {
        let path = PathBuf::from(&wt.path);
        if path.parent() != Some(self.worktrees_dir.as_path()) {
            return Err(DaemonError::BadRequest(
                "worktree path escapes state directory".to_owned(),
            ));
        }
        let meta = std::fs::symlink_metadata(&path).map_err(|e| {
            DaemonError::BadRequest(format!("cannot stat worktree {}: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(DaemonError::BadRequest(format!(
                "refusing symlink or non-directory worktree: {}",
                path.display()
            )));
        }
        Ok(path)
    }

    fn thread_git_dir(&self, thread: &ThreadRecord) -> Result<PathBuf, DaemonError> {
        if let Some(wt_id) = thread.worktree_id.as_deref() {
            let wt = self.find_worktree(wt_id)?;
            self.verified_worktree_dir(&wt)
        } else {
            Ok(self.workspace_root.clone())
        }
    }

    pub fn pair_revoke(&self, req: &PairRevokeReq) -> Result<(), DaemonError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let changed = conn
            .execute(
                "UPDATE paired_devices SET revoked = 1 WHERE id = ?1",
                params![req.device_id],
            )
            .map_err(store_err)?;
        if changed == 0 {
            return Err(DaemonError::BadRequest(format!(
                "paired device not found: {}",
                req.device_id
            )));
        }
        Ok(())
    }

    fn find_worktree(&self, id_or_slug: &str) -> Result<WorktreeRecord, DaemonError> {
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

fn validate_patch_path(raw: &str) -> Result<(), DaemonError> {
    let trimmed = raw.trim();
    if trimmed == "/dev/null" || trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.starts_with('"') || trimmed.ends_with('"') || trimmed.contains('"') {
        return Err(DaemonError::BadRequest(format!(
            "quoted or escaped patch paths are rejected: {raw}"
        )));
    }
    let stripped = trimmed
        .strip_prefix("a/")
        .or_else(|| trimmed.strip_prefix("b/"))
        .unwrap_or(trimmed);
    if stripped.starts_with('/')
        || stripped.starts_with('\\')
        || stripped.contains(':')
        || stripped.chars().any(char::is_control)
    {
        return Err(DaemonError::BadRequest(format!(
            "patch path must be a safe relative path: {raw}"
        )));
    }
    for comp in stripped.split(['/', '\\']) {
        if comp == ".." {
            return Err(DaemonError::BadRequest(format!(
                "patch path contains traversal: {raw}"
            )));
        }
        let lower = comp
            .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
            .to_ascii_lowercase();
        if lower == ".git" || lower == ".githooks" {
            return Err(DaemonError::BadRequest(format!(
                "patch targets protected path: {raw}"
            )));
        }
    }
    Ok(())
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
    if patch.chars().any(|c| {
        matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    }) {
        return Err(DaemonError::BadRequest(
            "patch contains forbidden BiDi override character".to_owned(),
        ));
    }
    for line in patch.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            for token in rest.split_whitespace() {
                validate_patch_path(token)?;
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            let path_part = rest.split('\t').next().unwrap_or(rest);
            validate_patch_path(path_part)?;
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let path_part = rest.split('\t').next().unwrap_or(rest);
            validate_patch_path(path_part)?;
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            validate_patch_path(rest)?;
        } else if let Some(mode) = line
            .strip_prefix("new file mode ")
            .or_else(|| line.strip_prefix("new mode "))
            .or_else(|| line.strip_prefix("old mode "))
            && mode.trim().starts_with("120")
        {
            return Err(DaemonError::BadRequest(
                "patch symlink mode (120xxx) is forbidden".to_owned(),
            ));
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

fn validate_t3_text(field: &str, value: &str, max_bytes: usize) -> Result<(), DaemonError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        return Err(DaemonError::BadRequest(format!(
            "{field} length must be in 1..={max_bytes}"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(DaemonError::BadRequest(format!(
            "{field} contains control characters"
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

fn capture_tree_oid(cwd: &Path) -> Result<String, DaemonError> {
    if let Ok(oid) = run_git_stdout(cwd, &["write-tree"])
        && !oid.is_empty()
    {
        return Ok(oid);
    }
    run_git_stdout(cwd, &["rev-parse", "HEAD^{tree}"])
}

fn capture_diff_stat(cwd: &Path) -> Result<String, DaemonError> {
    let mut stat = run_git_stdout(cwd, &["diff", "--shortstat"]).unwrap_or_default();
    if stat.is_empty() {
        stat = run_git_stdout(cwd, &["diff", "--cached", "--shortstat"]).unwrap_or_default();
    }
    if stat.is_empty() {
        stat = "clean working tree".to_owned();
    }
    if stat.len() > 256 {
        let mut end = 256;
        while end > 0 && !stat.is_char_boundary(end) {
            end -= 1;
        }
        stat.truncate(end);
    }
    Ok(stat)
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
        ] {
            assert!(
                store
                    .worktree_apply_patch(&WorktreeApplyPatchReq {
                        id: "wt-p1".to_owned(),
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
    fn validate_patch_payload_rejects_symlinks_renames_quotes_drive_and_trailing_dot_git() {
        for bad in [
            "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
            "diff --git a/foo b/foo\nrename from foo\nrename to .git/hooks/pre-commit\n",
            "diff --git a/foo b/foo\ncopy from foo\ncopy to ../escape.txt\n",
            "--- \"a/.git/config\"\n+++ \"b/.git/config\"\n@@ -1,1 +1,1 @@\n-a\n+b\n",
            "--- a/\\056git/config\n+++ \"b/\\056git/config\"\n@@ -1,1 +1,1 @@\n-a\n+b\n",
            "--- a/.git./config\n+++ b/.git./config\n@@ -1,1 +1,1 @@\n-a\n+b\n",
            "--- C:/Windows/win.ini\n+++ C:/Windows/win.ini\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ] {
            assert!(
                validate_patch_payload(bad).is_err(),
                "expected patch rejection for {bad:?}"
            );
        }
    }
}
