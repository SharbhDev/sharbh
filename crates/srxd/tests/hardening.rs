//! Security hardening regression tests for `srxd` `OrchestrationStore`.

#[cfg(unix)]
use srx_proto::{WorktreeCreateReq, WorktreeDiffReq, WorktreeRemoveReq, WorktreeStatusReq};
#[cfg(unix)]
use srxd::orchestration::OrchestrationStore;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;
#[cfg(unix)]
use uuid::Uuid;

#[cfg(unix)]
fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("srxd-harden-{label}-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    dir
}

#[cfg(unix)]
#[test]
fn orchestration_db_rejects_symlinks_and_sets_0600() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let base = temp_dir("db-nofollow");
    let workspace = base.join("ws");
    let state = base.join("state");
    fs::create_dir_all(&workspace).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));

    let store = OrchestrationStore::open(&state, workspace.clone())
        .unwrap_or_else(|e| panic!("open orchestration db: {e}"));
    let db_path = state.join("srx-orchestration.db");
    let mode = fs::metadata(&db_path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0);
    assert_eq!(mode, 0o600);
    drop(store);

    let state_sym_db = base.join("state-sym-db");
    fs::create_dir_all(&state_sym_db).unwrap_or_else(|e| panic!("mkdir state-sym-db: {e}"));
    symlink(&db_path, state_sym_db.join("srx-orchestration.db"))
        .unwrap_or_else(|e| panic!("symlink db: {e}"));
    assert!(OrchestrationStore::open(&state_sym_db, workspace.clone()).is_err());

    let state_sym_wal = base.join("state-sym-wal");
    fs::create_dir_all(&state_sym_wal).unwrap_or_else(|e| panic!("mkdir state-sym-wal: {e}"));
    let wal_target = base.join("wal-target");
    fs::write(&wal_target, b"x").unwrap_or_else(|e| panic!("write wal target: {e}"));
    fs::write(state_sym_wal.join("srx-orchestration.db"), b"")
        .unwrap_or_else(|e| panic!("write stub db: {e}"));
    symlink(&wal_target, state_sym_wal.join("srx-orchestration.db-wal"))
        .unwrap_or_else(|e| panic!("symlink wal: {e}"));
    assert!(OrchestrationStore::open(&state_sym_wal, workspace).is_err());

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn worktree_create_rejects_dangling_symlink_target() {
    use std::os::unix::fs::symlink;

    let base = temp_dir("dangling-wt");
    let workspace = base.join("ws");
    let state = base.join("state");
    fs::create_dir_all(&workspace).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));

    let store =
        OrchestrationStore::open(&state, workspace).unwrap_or_else(|e| panic!("open store: {e}"));
    let wt_path = state.join("worktrees").join("dangling-wt");
    symlink(base.join("does-not-exist"), &wt_path)
        .unwrap_or_else(|e| panic!("create dangling symlink: {e}"));

    let req = WorktreeCreateReq {
        slug: "dangling-wt".to_owned(),
        branch: Some("task/dangling-wt".to_owned()),
        base_ref: None,
        cow_seed: false,
    };
    assert!(store.worktree_create(&req).is_err());

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn worktree_git_ops_block_malicious_repo_hooks() {
    use std::os::unix::fs::PermissionsExt;

    let base = temp_dir("git-hooks");
    let workspace = base.join("repo");
    let state = base.join("state");
    let hooks_dir = base.join("evil-hooks");
    let sentinel = base.join("hook-ran");
    fs::create_dir_all(&workspace).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
    fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    fs::create_dir_all(&hooks_dir).unwrap_or_else(|e| panic!("mkdir hooks: {e}"));

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&workspace)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&["init", "-b", "main"]);
    fs::write(workspace.join("README.md"), b"hello\n")
        .unwrap_or_else(|e| panic!("write readme: {e}"));
    run_git(&["add", "README.md"]);
    run_git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "init",
    ]);

    let hook_script = hooks_dir.join("post-checkout");
    fs::write(
        &hook_script,
        format!("#!/bin/sh\ntouch '{}'\n", sentinel.display()),
    )
    .unwrap_or_else(|e| panic!("write hook: {e}"));
    fs::set_permissions(&hook_script, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod hook: {e}"));
    run_git(&[
        "config",
        "core.hooksPath",
        hooks_dir.to_string_lossy().as_ref(),
    ]);

    let store = OrchestrationStore::open(&state, workspace.clone())
        .unwrap_or_else(|e| panic!("open store: {e}"));
    let wt = store
        .worktree_create(&WorktreeCreateReq {
            slug: "safe-wt".to_owned(),
            branch: Some("task/safe-wt".to_owned()),
            base_ref: Some("HEAD".to_owned()),
            cow_seed: false,
        })
        .unwrap_or_else(|e| panic!("worktree_create: {e}"));

    let status = store
        .worktree_status(&WorktreeStatusReq { id: wt.id.clone() })
        .unwrap_or_else(|e| panic!("worktree_status: {e}"));
    assert!(status.exists);

    let diff = store
        .worktree_diff(&WorktreeDiffReq {
            id: wt.id.clone(),
            cached: false,
        })
        .unwrap_or_else(|e| panic!("worktree_diff: {e}"));
    assert!(!diff.truncated);

    store
        .worktree_remove(&WorktreeRemoveReq {
            id: wt.id,
            force: true,
        })
        .unwrap_or_else(|e| panic!("worktree_remove: {e}"));

    assert!(
        !sentinel.exists(),
        "malicious core.hooksPath hook executed during orchestration git op"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn daemon_open_rejects_bidi_paths_and_symlink_state_dir() {
    use srxd::{DaemonConfig, DaemonRuntime};
    use std::path::PathBuf;

    let bad_state = PathBuf::from("/tmp/srxd-\u{202E}state");
    let good_ws = std::env::temp_dir();
    assert!(DaemonRuntime::open(DaemonConfig::zero_config(bad_state, good_ws.clone())).is_err());

    let bad_ws = PathBuf::from("/tmp/srxd-\u{0085}ws");
    assert!(DaemonRuntime::open(DaemonConfig::zero_config(good_ws.clone(), bad_ws)).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let base = temp_dir("sym-state-dir");
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
        let sym_state = base.join("state");
        symlink(&outside, &sym_state).unwrap_or_else(|e| panic!("symlink state: {e}"));
        assert!(DaemonRuntime::open(DaemonConfig::zero_config(sym_state, good_ws)).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}

#[test]
fn pty_mgr_rejects_bidi_control_cwd_and_oversized_args() {
    use srx_proto::SessionSpawnReq;
    use srxd::pty_mgr::{LivePtyManager, MAX_PTY_ARG_BYTES};

    let mgr = LivePtyManager::new();
    let bad_prog = SessionSpawnReq {
        worktree_id: None,
        program: Some("/bin/sh\u{202E}".to_owned()),
        args: Vec::new(),
        cwd: None,
        cols: Some(80),
        rows: Some(24),
    };
    assert!(mgr.spawn(&bad_prog, ".").is_err());

    let bad_cwd = SessionSpawnReq {
        worktree_id: None,
        program: Some("/bin/sh".to_owned()),
        args: Vec::new(),
        cwd: Some("/tmp/\u{0085}bad".to_owned()),
        cols: Some(80),
        rows: Some(24),
    };
    assert!(mgr.spawn(&bad_cwd, ".").is_err());

    let huge_arg = SessionSpawnReq {
        worktree_id: None,
        program: Some("/bin/sh".to_owned()),
        args: vec!["a".repeat(MAX_PTY_ARG_BYTES + 1)],
        cwd: None,
        cols: Some(80),
        rows: Some(24),
    };
    assert!(mgr.spawn(&huge_arg, ".").is_err());
}

#[cfg(unix)]
#[test]
fn sup_validate_llama_binary_rejects_bad_paths_symlinks_and_writable_mode() {
    use srxd::sup::validate_llama_binary_path;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    assert!(validate_llama_binary_path(Path::new("-evil"), true).is_err());
    assert!(validate_llama_binary_path(Path::new("/tmp/a\u{202E}b"), true).is_err());
    assert!(validate_llama_binary_path(Path::new("/tmp/a/../b"), true).is_err());

    let base = temp_dir("llama-bin");
    let bin = base.join("llama-server");
    fs::write(&bin, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write bin: {e}"));
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod 0755: {e}"));
    assert!(validate_llama_binary_path(&bin, true).is_ok());

    let link = base.join("llama-link");
    symlink(&bin, &link).unwrap_or_else(|e| panic!("symlink llama: {e}"));
    assert!(validate_llama_binary_path(&link, true).is_err());
    assert!(validate_llama_binary_path(&link, false).is_ok());

    fs::set_permissions(&bin, fs::Permissions::from_mode(0o775))
        .unwrap_or_else(|e| panic!("chmod 0775: {e}"));
    assert!(validate_llama_binary_path(&bin, true).is_err());

    fs::set_permissions(&bin, fs::Permissions::from_mode(0o644))
        .unwrap_or_else(|e| panic!("chmod 0644: {e}"));
    assert!(validate_llama_binary_path(&bin, true).is_err());

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn restart_keeps_user_worktrees_and_reaps_leaked_turn_worktrees() {
    use srx_proto::{CMD_WORKTREE_CREATE, RpcEnvelope, SocketPlane};
    use srx_store::KernelStore;
    use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonRuntime};

    let base = temp_dir("restart-wt");
    let (workspace, state) = (base.join("ws"), base.join("state"));
    fs::create_dir_all(&workspace).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    let start = || {
        DaemonRuntime::open(DaemonConfig::zero_config(state.clone(), workspace.clone()))
            .unwrap_or_else(|e| panic!("open daemon: {e}"))
    };
    let leases = |store: &KernelStore| {
        store
            .list_active_worktree_leases()
            .unwrap_or_else(|e| panic!("list leases: {e}"))
    };
    let open_kernel = || {
        KernelStore::open(&state.join("srx-kernel.db"))
            .unwrap_or_else(|e| panic!("open kernel db: {e}"))
    };

    // Given: two user worktrees and one leaked chat-turn worktree, each with an uncommitted file.
    let daemon = start();
    let paths = ["feature-x", "cuj1-parser", "cuj1-01a2c5ef6754"].map(|slug| {
        let body_bytes = serde_json::to_vec(&WorktreeCreateReq {
            slug: slug.to_owned(),
            branch: None,
            base_ref: None,
            cow_seed: false,
        })
        .unwrap_or_else(|e| panic!("encode request: {e}"));
        daemon
            .handle_rpc(
                SocketPlane::Client,
                &RpcEnvelope {
                    proto_version: DAEMON_PROTO_VERSION,
                    kind: CMD_WORKTREE_CREATE,
                    body_bytes,
                    ext_bytes: Vec::new(),
                },
            )
            .unwrap_or_else(|e| panic!("create worktree {slug}: {e}"));
        let path = state.join("worktrees").join(slug);
        fs::write(path.join("draft.txt"), "uncommitted")
            .unwrap_or_else(|e| panic!("write draft in {slug}: {e}"));
        path
    });
    drop(daemon);

    // A worktree that the user creates must not hold a lease.
    let store = open_kernel();
    let active = leases(&store);
    assert!(active.is_empty(), "unexpected leases: {active:?}");

    // Earlier `srxd` versions also recorded leases for user worktrees. Their owner has exited.
    let mut child = Command::new("git")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn git: {e}"));
    let dead_pid = child.id();
    child.wait().unwrap_or_else(|e| panic!("wait git: {e}"));
    for (id, path) in (1u8..).zip(&paths) {
        store
            .acquire_worktree_lease([id; 16], dead_pid, 1, &path.to_string_lossy(), 1)
            .unwrap_or_else(|e| panic!("seed lease {id}: {e}"));
    }
    drop(store);

    // When: `srxd` starts again.
    drop(start());

    // Then: the user worktrees keep their files, and only the chat-turn worktree is gone.
    let [user, legacy, turn] = &paths;
    for path in [user, legacy] {
        assert_eq!(
            fs::read_to_string(path.join("draft.txt")).unwrap_or_default(),
            "uncommitted",
            "lost {}",
            path.display()
        );
    }
    assert!(!turn.exists(), "leaked turn worktree must be removed");
    let left = leases(&open_kernel());
    assert!(left.is_empty(), "stale leases must be released: {left:?}");

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn exited_sessions_do_not_block_new_sessions() {
    use srx_proto::{SessionKillReq, SessionSpawnReq};
    use srxd::pty_mgr::{LivePtyManager, MAX_LIVE_SESSIONS};
    use std::time::{Duration, Instant};

    let manager = LivePtyManager::new();
    let spawn = |script: &str| {
        manager.spawn(
            &SessionSpawnReq {
                worktree_id: None,
                cwd: None,
                program: Some("/bin/sh".to_owned()),
                args: vec!["-c".to_owned(), script.to_owned()],
                cols: None,
                rows: None,
            },
            "/",
        )
    };
    let first = spawn("exit 0").unwrap_or_else(|e| panic!("spawn first: {e}"));
    let live = spawn("sleep 60").unwrap_or_else(|e| panic!("spawn live: {e}"));
    for i in 2..MAX_LIVE_SESSIONS {
        spawn("exit 0").unwrap_or_else(|e| panic!("spawn {i}: {e}"));
    }
    let ids = |only_live: bool| -> Vec<String> {
        manager
            .list()
            .unwrap_or_else(|e| panic!("list: {e}"))
            .into_iter()
            .filter(|s| s.alive || !only_live)
            .map(|s| s.session_id)
            .collect()
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while ids(true).len() > 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(ids(true), std::slice::from_ref(&live.session_id));

    let next = spawn("exit 0").unwrap_or_else(|e| panic!("spawn after 64 sessions: {e}"));
    let kept = ids(false);
    assert_eq!(kept.len(), MAX_LIVE_SESSIONS);
    assert!(
        !kept.contains(&first.session_id),
        "the oldest exited session goes"
    );
    assert!(kept.contains(&live.session_id), "a live session stays");
    assert!(kept.contains(&next.session_id));

    let _ = manager.kill(&SessionKillReq {
        session_id: live.session_id,
    });
}
