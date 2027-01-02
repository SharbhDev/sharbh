//! Integration tests for T3 Code control-plane parity (`FF-189`..`FF-194`) inside `srxd`.

use srx_proto::{
    PairApproveReq, PairCreateReq, ThreadCheckpointCreateReq, ThreadCheckpointListReq,
    ThreadCheckpointRevertReq, ThreadCreateReq, ThreadEnvMode, ThreadHandoffReq,
    ThreadQueueListReq, ThreadQueueMode, ThreadQueuePushReq, ThreadStatus, ThreadSwitchModelReq,
    WorktreeCommitReq, WorktreeCreateReq, WorktreePrDraftReq, WorktreePushReq,
};
use srxd::orchestration::OrchestrationStore;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(label: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("srxd-t3-{label}-{}", uuid::Uuid::now_v7().simple()));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Test"]);
    run(&["config", "user.email", "test@example.local"]);
    run(&["config", "commit.gpgsign", "false"]);
    let _ = fs::write(dir.join("hello.txt"), "v1\n");
    run(&["add", "hello.txt"]);
    run(&["commit", "-m", "init"]);
}

#[test]
fn thread_hub_queue_handoff_checkpoints_git_and_pair_approval() {
    let root = temp_dir("repo");
    let state = temp_dir("state");
    init_git_repo(&root);

    let store = match OrchestrationStore::open(&state, root.clone()) {
        Ok(s) => s,
        Err(e) => panic!("open store: {e}"),
    };

    // 1. Default-on new-device approval gate (`FF-194`).
    let pair = match store.pair_create(&PairCreateReq {
        surface: "mobile".to_owned(),
        ttl_secs: Some(60),
    }) {
        Ok(p) => p,
        Err(e) => panic!("pair_create: {e}"),
    };
    assert!(!pair.approved);
    assert!(!pair.revoked);

    let approved = match store.pair_approve(&PairApproveReq {
        device_id: pair.id.clone(),
        approve: true,
        actor: "sarvex".to_owned(),
    }) {
        Ok(p) => p,
        Err(e) => panic!("pair_approve: {e}"),
    };
    assert!(approved.approved);
    assert!(!approved.revoked);

    // 2. Create worktree, commit, PR draft, and verify AirgapLocal push denial (`FF-172`).
    let wt = match store.worktree_create(&WorktreeCreateReq {
        slug: "feat-t3".to_owned(),
        branch: Some("feat/t3".to_owned()),
        base_ref: Some("main".to_owned()),
        cow_seed: false,
    }) {
        Ok(w) => w,
        Err(e) => panic!("worktree_create: {e}"),
    };
    let wt_path = PathBuf::from(&wt.path);
    let _ = fs::write(wt_path.join("hello.txt"), "v2\n");
    let commit = match store.worktree_commit(&WorktreeCommitReq {
        worktree_id: wt.id.clone(),
        message: "update hello".to_owned(),
        stage_all: true,
    }) {
        Ok(c) => c,
        Err(e) => panic!("worktree_commit: {e}"),
    };
    assert!(!commit.commit_oid.is_empty());

    let pr = match store.worktree_pr_draft(&WorktreePrDraftReq {
        worktree_id: wt.id.clone(),
        base_branch: Some("main".to_owned()),
        title: None,
    }) {
        Ok(p) => p,
        Err(e) => panic!("worktree_pr_draft: {e}"),
    };
    assert_eq!(pr.files_changed, 1);
    assert_eq!(pr.insertions, 1);
    assert!(pr.body_markdown.contains("update hello"));

    assert!(
        store
            .worktree_push(
                &WorktreePushReq {
                    worktree_id: wt.id.clone(),
                    remote: Some("origin".to_owned()),
                    set_upstream: false,
                    approval_actor: Some("sarvex".to_owned()),
                },
                true
            )
            .is_err()
    );
    assert!(
        store
            .worktree_push(
                &WorktreePushReq {
                    worktree_id: wt.id.clone(),
                    remote: Some("origin".to_owned()),
                    set_upstream: false,
                    approval_actor: None,
                },
                false
            )
            .is_err()
    );

    // 3. Thread Hub lifecycle, mid-thread model swap, prompt queue, and secret-scrubbed handoff (`FF-169`, `FF-170`).
    let thread = match store.thread_create(&ThreadCreateReq {
        title: "Implement hub".to_owned(),
        provider: "claude".to_owned(),
        model: "sonnet-4".to_owned(),
        env_mode: ThreadEnvMode::Worktree,
        worktree_id: Some(wt.id.clone()),
        branch: None,
    }) {
        Ok(t) => t,
        Err(e) => panic!("thread_create: {e}"),
    };
    assert_eq!(thread.provider, "claude");

    let swapped = match store.thread_switch_model(&ThreadSwitchModelReq {
        thread_id: thread.id.clone(),
        provider: "codex".to_owned(),
        model: "gpt-5".to_owned(),
        reason: Some("rate limit".to_owned()),
    }) {
        Ok(t) => t,
        Err(e) => panic!("thread_switch_model: {e}"),
    };
    assert_eq!(swapped.provider, "codex");
    assert_eq!(swapped.model, "gpt-5");

    let q_item = match store.thread_queue_push(&ThreadQueuePushReq {
        thread_id: thread.id.clone(),
        mode: ThreadQueueMode::Steer,
        prompt: "keep changes minimal".to_owned(),
    }) {
        Ok(q) => q,
        Err(e) => panic!("thread_queue_push: {e}"),
    };
    assert_eq!(q_item.mode, ThreadQueueMode::Steer);
    let q_list = match store.thread_queue_list(&ThreadQueueListReq {
        thread_id: thread.id.clone(),
    }) {
        Ok(l) => l,
        Err(e) => panic!("thread_queue_list: {e}"),
    };
    assert_eq!(q_list.len(), 1);

    let handoff = match store.thread_handoff(&ThreadHandoffReq {
        source_thread_id: thread.id.clone(),
        target_provider: "opencode".to_owned(),
        target_model: "local-default".to_owned(),
        summary: Some("token=sk-proj-1234567890abcdefghijklmnop".to_owned()),
        create_worktree: false,
    }) {
        Ok(h) => h,
        Err(e) => panic!("thread_handoff: {e}"),
    };
    assert!(!handoff.scrubbed_summary.contains("sk-proj-"));
    assert_eq!(handoff.target_thread.provider, "opencode");

    // 4. Turn-by-turn checkpoint create (unstaged edits!) + expected_tree_oid conflict guard + revert (`FF-171`).
    let _ = fs::write(wt_path.join("hello.txt"), "v2-unstaged\n");
    let cp = match store.thread_checkpoint_create(&ThreadCheckpointCreateReq {
        thread_id: thread.id.clone(),
        turn_index: 1,
        label: Some("after v2-unstaged".to_owned()),
    }) {
        Ok(c) => c,
        Err(e) => panic!("checkpoint_create: {e}"),
    };
    let cps = match store.thread_checkpoint_list(&ThreadCheckpointListReq {
        thread_id: thread.id.clone(),
    }) {
        Ok(l) => l,
        Err(e) => panic!("checkpoint_list: {e}"),
    };
    assert_eq!(cps.len(), 1);

    // Mutate working tree after checkpoint; stale expected_tree_oid must fail closed.
    let _ = fs::write(wt_path.join("hello.txt"), "dirty-turn2\n");
    assert!(
        store
            .thread_checkpoint_revert(&ThreadCheckpointRevertReq {
                thread_id: thread.id.clone(),
                checkpoint_id: cp.id.clone(),
                revert_files: true,
                expected_tree_oid: Some(cp.tree_oid.clone()),
            })
            .is_err()
    );

    // Unconditional revert_files restores the exact unstaged checkpoint contents.
    let rev = match store.thread_checkpoint_revert(&ThreadCheckpointRevertReq {
        thread_id: thread.id.clone(),
        checkpoint_id: cp.id.clone(),
        revert_files: true,
        expected_tree_oid: None,
    }) {
        Ok(r) => r,
        Err(e) => panic!("checkpoint_revert: {e}"),
    };
    assert!(rev.reverted_files);
    assert_eq!(
        fs::read_to_string(wt_path.join("hello.txt")).unwrap_or_default(),
        "v2-unstaged\n"
    );

    let settled = match store.thread_settle(&srx_proto::ThreadSettleReq {
        thread_id: thread.id.clone(),
    }) {
        Ok(t) => t,
        Err(e) => panic!("thread_settle: {e}"),
    };
    assert_eq!(settled.status, ThreadStatus::Settled);

    let unsettled = match store.thread_unsettle(&srx_proto::ThreadUnsettleReq {
        thread_id: thread.id.clone(),
    }) {
        Ok(t) => t,
        Err(e) => panic!("thread_unsettle: {e}"),
    };
    assert_eq!(unsettled.status, ThreadStatus::Active);

    // Sending/queuing onto a settled thread automatically reopens it to Active.
    let resettled = match store.thread_settle(&srx_proto::ThreadSettleReq {
        thread_id: thread.id.clone(),
    }) {
        Ok(t) => t,
        Err(e) => panic!("thread_settle (2nd): {e}"),
    };
    assert_eq!(resettled.status, ThreadStatus::Settled);
    let _ = store
        .thread_queue_push(&ThreadQueuePushReq {
            thread_id: thread.id.clone(),
            mode: ThreadQueueMode::Queue,
            prompt: "reopen me".to_owned(),
        })
        .unwrap_or_else(|e| panic!("queue_push reopen: {e}"));
    let after_send = store
        .thread_list()
        .unwrap_or_else(|e| panic!("thread_list: {e}"))
        .into_iter()
        .find(|t| t.id == thread.id)
        .unwrap_or_else(|| panic!("thread missing after queue_push"));
    assert_eq!(after_send.status, ThreadStatus::Active);

    let archived = match store.thread_archive(&srx_proto::ThreadArchiveReq {
        thread_id: thread.id.clone(),
    }) {
        Ok(t) => t,
        Err(e) => panic!("thread_archive: {e}"),
    };
    assert_eq!(archived.status, ThreadStatus::Archived);

    // Archived threads fail closed on send/queue, settle, and unsettle.
    assert!(
        store
            .thread_queue_push(&ThreadQueuePushReq {
                thread_id: thread.id.clone(),
                mode: ThreadQueueMode::Steer,
                prompt: "blocked".to_owned(),
            })
            .is_err()
    );
    assert!(
        store
            .thread_settle(&srx_proto::ThreadSettleReq {
                thread_id: thread.id.clone(),
            })
            .is_err()
    );
    assert!(
        store
            .thread_unsettle(&srx_proto::ThreadUnsettleReq {
                thread_id: thread.id.clone(),
            })
            .is_err()
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&state);
}

#[test]
fn live_worktree_commit_policy_gated_push_and_pr_draft_rpc() {
    use srx_proto::{
        CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE, CMD_WORKTREE_PR_DRAFT, CMD_WORKTREE_PUSH,
        ProtoVersion, RpcEnvelope, SocketPlane, WorktreeCommitResp, WorktreePrDraftResp,
        WorktreePushResp, WorktreeRecord,
    };
    use srxd::{DaemonConfig, DaemonError, DaemonRuntime};

    let root = temp_dir("live-repo");
    let bare_remote = temp_dir("live-remote");
    let state_allowed = temp_dir("live-state-ok");
    let state_airgap = temp_dir("live-state-ag");
    init_git_repo(&root);

    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    run_git(&bare_remote, &["init", "--bare"]);
    let remote_str = bare_remote.to_string_lossy().into_owned();
    run_git(&root, &["remote", "add", "origin", &remote_str]);
    run_git(&root, &["push", "-u", "origin", "main"]);

    let mut cfg_ok = DaemonConfig::zero_config(state_allowed.clone(), root.clone());
    cfg_ok.cli_overrides_jcs = Some(r#"{"egress":"LanVpnMesh"}"#.to_owned());
    let rt_ok = DaemonRuntime::open(cfg_ok).unwrap_or_else(|e| panic!("open rt_ok: {e}"));

    let make_env = |kind: u16, body: &[u8]| RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        body_bytes: body.to_vec(),
        ext_bytes: Vec::new(),
    };

    // 1. Create worktree over CMD_WORKTREE_CREATE.
    let wt_body = serde_json::to_vec(&WorktreeCreateReq {
        slug: "live-push".to_owned(),
        branch: Some("feat/live-push".to_owned()),
        base_ref: Some("main".to_owned()),
        cow_seed: false,
    })
    .unwrap_or_else(|e| panic!("encode create: {e}"));
    let (wt_bytes, _) = rt_ok
        .handle_rpc(
            SocketPlane::Client,
            &make_env(CMD_WORKTREE_CREATE, &wt_body),
        )
        .unwrap_or_else(|e| panic!("create rpc: {e}"));
    let wt: WorktreeRecord =
        serde_json::from_slice(&wt_bytes).unwrap_or_else(|e| panic!("decode wt: {e}"));
    let wt_path = PathBuf::from(&wt.path);
    fs::write(wt_path.join("hello.txt"), "v2-live\n")
        .unwrap_or_else(|e| panic!("write hello: {e}"));

    // 2. Commit over CMD_WORKTREE_COMMIT (0x0027).
    let commit_body = serde_json::to_vec(&WorktreeCommitReq {
        worktree_id: wt.id.clone(),
        message: "feat: live commit for push and PR draft".to_owned(),
        stage_all: true,
    })
    .unwrap_or_else(|e| panic!("encode commit: {e}"));
    let (commit_bytes, _) = rt_ok
        .handle_rpc(
            SocketPlane::Client,
            &make_env(CMD_WORKTREE_COMMIT, &commit_body),
        )
        .unwrap_or_else(|e| panic!("commit rpc: {e}"));
    let commit: WorktreeCommitResp =
        serde_json::from_slice(&commit_bytes).unwrap_or_else(|e| panic!("decode commit: {e}"));
    assert!(!commit.commit_oid.is_empty());
    assert_eq!(commit.branch, "feat/live-push");

    // 3. Worker plane denied.
    let approved_push_body = serde_json::to_vec(&WorktreePushReq {
        worktree_id: wt.id.clone(),
        remote: Some("origin".to_owned()),
        set_upstream: true,
        approval_actor: Some("sarvex".to_owned()),
    })
    .unwrap_or_else(|e| panic!("encode push: {e}"));
    let worker_err = rt_ok.handle_rpc(
        SocketPlane::Worker,
        &make_env(CMD_WORKTREE_PUSH, &approved_push_body),
    );
    assert!(matches!(worker_err, Err(DaemonError::UnauthorizedPlane(_))));

    // 4. Unapproved push denied by Cedar WorktreePush policy.
    let unapproved_push_body = serde_json::to_vec(&WorktreePushReq {
        worktree_id: wt.id.clone(),
        remote: Some("origin".to_owned()),
        set_upstream: true,
        approval_actor: None,
    })
    .unwrap_or_else(|e| panic!("encode unapproved push: {e}"));
    let unapproved_err = rt_ok.handle_rpc(
        SocketPlane::Client,
        &make_env(CMD_WORKTREE_PUSH, &unapproved_push_body),
    );
    assert!(
        matches!(unapproved_err, Err(DaemonError::Policy(_))),
        "expected Policy error for unapproved push, got {unapproved_err:?}"
    );

    // 5. AirgapLocal push denied by Cedar even with approval_actor.
    let cfg_ag = DaemonConfig::zero_config(state_airgap.clone(), root.clone());
    let rt_ag = DaemonRuntime::open(cfg_ag).unwrap_or_else(|e| panic!("open rt_ag: {e}"));
    let airgap_err = rt_ag.handle_rpc(
        SocketPlane::Client,
        &make_env(CMD_WORKTREE_PUSH, &approved_push_body),
    );
    assert!(
        matches!(airgap_err, Err(DaemonError::Policy(_))),
        "expected Policy error under AirgapLocal, got {airgap_err:?}"
    );
    drop(rt_ag);

    // 6. Approved push in LanVpnMesh pushes to bare remote over CMD_WORKTREE_PUSH (0x0028).
    let (push_bytes, _) = rt_ok
        .handle_rpc(
            SocketPlane::Client,
            &make_env(CMD_WORKTREE_PUSH, &approved_push_body),
        )
        .unwrap_or_else(|e| panic!("push rpc: {e}"));
    let push: WorktreePushResp =
        serde_json::from_slice(&push_bytes).unwrap_or_else(|e| panic!("decode push: {e}"));
    assert!(push.pushed);
    assert_eq!(push.remote, "origin");
    assert_eq!(push.branch, "feat/live-push");

    let remote_oid = run_git(&bare_remote, &["rev-parse", "refs/heads/feat/live-push"]);
    assert_eq!(remote_oid, commit.commit_oid);

    // 7. Draft PR generation over CMD_WORKTREE_PR_DRAFT (0x0029).
    let pr_body = serde_json::to_vec(&WorktreePrDraftReq {
        worktree_id: wt.id,
        base_branch: Some("main".to_owned()),
        title: Some("Live push draft PR".to_owned()),
    })
    .unwrap_or_else(|e| panic!("encode pr draft: {e}"));
    let (pr_bytes, _) = rt_ok
        .handle_rpc(
            SocketPlane::Client,
            &make_env(CMD_WORKTREE_PR_DRAFT, &pr_body),
        )
        .unwrap_or_else(|e| panic!("pr draft rpc: {e}"));
    let pr: WorktreePrDraftResp =
        serde_json::from_slice(&pr_bytes).unwrap_or_else(|e| panic!("decode pr draft: {e}"));
    assert_eq!(pr.head_branch, "feat/live-push");
    assert_eq!(pr.base_branch, "main");
    assert_eq!(pr.files_changed, 1);
    assert!(pr.insertions >= 1);
    assert!(
        pr.body_markdown
            .contains("feat: live commit for push and PR draft")
    );

    drop(rt_ok);
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&bare_remote);
    let _ = fs::remove_dir_all(&state_allowed);
    let _ = fs::remove_dir_all(&state_airgap);
}

#[test]
fn worktree_create_enforces_t3_json_sparse_patterns_and_fails_closed() {
    let root = temp_dir("t3-sparse-repo");
    let state = temp_dir("t3-sparse-state");
    init_git_repo(&root);

    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    fs::create_dir_all(root.join("keep")).unwrap_or_else(|e| panic!("mkdir keep: {e}"));
    fs::create_dir_all(root.join("drop")).unwrap_or_else(|e| panic!("mkdir drop: {e}"));
    fs::create_dir_all(root.join(".t3")).unwrap_or_else(|e| panic!("mkdir .t3: {e}"));
    fs::write(root.join("keep/a.txt"), "keep\n").unwrap_or_else(|e| panic!("write a: {e}"));
    fs::write(root.join("drop/b.txt"), "drop\n").unwrap_or_else(|e| panic!("write b: {e}"));
    fs::write(root.join(".t3/sparse-checkout"), "/keep/\n/t3.json\n")
        .unwrap_or_else(|e| panic!("write sparse: {e}"));
    fs::write(
        root.join("t3.json"),
        r#"{"worktreeSparsePatternsPath":".t3/sparse-checkout","scripts":[]}"#,
    )
    .unwrap_or_else(|e| panic!("write t3.json: {e}"));
    run_git(&root, &["add", "."]);
    run_git(&root, &["commit", "-m", "add sparse t3.json"]);

    let store = OrchestrationStore::open(&state, root.clone())
        .unwrap_or_else(|e| panic!("open store: {e}"));
    let wt = store
        .worktree_create(&WorktreeCreateReq {
            slug: "sparse-ok".to_owned(),
            branch: Some("feat/sparse-ok".to_owned()),
            base_ref: Some("HEAD".to_owned()),
            cow_seed: true,
        })
        .unwrap_or_else(|e| panic!("sparse worktree_create: {e}"));
    let wt_path = Path::new(&wt.path);
    assert!(wt_path.join("keep/a.txt").is_file());
    assert!(!wt_path.join("drop/b.txt").exists());

    // Missing sparse pattern file fails closed with no leftover worktree or DB row.
    fs::write(
        root.join("t3.json"),
        r#"{"worktreeSparsePatternsPath":".t3/missing-sparse","scripts":[]}"#,
    )
    .unwrap_or_else(|e| panic!("write bad t3.json: {e}"));
    run_git(&root, &["add", "t3.json"]);
    run_git(&root, &["commit", "-m", "break sparse path"]);

    assert!(
        store
            .worktree_create(&WorktreeCreateReq {
                slug: "sparse-bad".to_owned(),
                branch: Some("feat/sparse-bad".to_owned()),
                base_ref: Some("HEAD".to_owned()),
                cow_seed: false,
            })
            .is_err()
    );
    let wts = store
        .worktree_list()
        .unwrap_or_else(|e| panic!("worktree_list: {e}"));
    assert!(!wts.iter().any(|w| w.slug == "sparse-bad"));
    assert!(!state.join("worktrees/sparse-bad").exists());

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&state);
}

#[test]
fn worktree_create_honors_t3_json_worktree_submodules_and_ignore_repositories() {
    let root = temp_dir("t3-submod-repo");
    let state = temp_dir("t3-submod-state");
    let mod_alpha = temp_dir("t3-mod-alpha");
    let mod_ignored = temp_dir("t3-mod-ignored");
    init_git_repo(&root);
    init_git_repo(&mod_alpha);
    init_git_repo(&mod_ignored);

    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    fs::write(mod_alpha.join("alpha.txt"), "alpha\n").unwrap_or_else(|e| panic!("alpha: {e}"));
    run_git(&mod_alpha, &["add", "alpha.txt"]);
    run_git(&mod_alpha, &["commit", "-m", "alpha"]);

    fs::write(mod_ignored.join("big.txt"), "big\n").unwrap_or_else(|e| panic!("big: {e}"));
    run_git(&mod_ignored, &["add", "big.txt"]);
    run_git(&mod_ignored, &["commit", "-m", "big"]);

    let alpha_url = mod_alpha.to_string_lossy().into_owned();
    let ignored_url = mod_ignored.to_string_lossy().into_owned();
    run_git(
        &root,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            &alpha_url,
            "mods/alpha",
        ],
    );
    run_git(
        &root,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            &ignored_url,
            "vendor/big",
        ],
    );
    fs::write(
        root.join("t3.json"),
        r#"{"worktreeSubmodules":"none","scripts":[]}"#,
    )
    .unwrap_or_else(|e| panic!("write t3 none: {e}"));
    run_git(&root, &["add", "."]);
    run_git(&root, &["commit", "-m", "submodules none"]);

    let store = OrchestrationStore::open(&state, root.clone())
        .unwrap_or_else(|e| panic!("open store: {e}"));
    let wt_none = store
        .worktree_create(&WorktreeCreateReq {
            slug: "wt-sub-none".to_owned(),
            branch: Some("feat/wt-sub-none".to_owned()),
            base_ref: Some("HEAD".to_owned()),
            cow_seed: false,
        })
        .unwrap_or_else(|e| panic!("wt_none create: {e}"));
    assert!(
        !Path::new(&wt_none.path)
            .join("mods/alpha/alpha.txt")
            .exists()
    );
    assert!(!Path::new(&wt_none.path).join("vendor/big/big.txt").exists());

    fs::write(
        root.join("t3.json"),
        r#"{"worktreeSubmodules":"top-level","ignoreRepositories":["vendor/big"],"scripts":[]}"#,
    )
    .unwrap_or_else(|e| panic!("write t3 top-level: {e}"));
    run_git(&root, &["add", "t3.json"]);
    run_git(&root, &["commit", "-m", "submodules top-level with ignore"]);

    let wt_top = store
        .worktree_create(&WorktreeCreateReq {
            slug: "wt-sub-top".to_owned(),
            branch: Some("feat/wt-sub-top".to_owned()),
            base_ref: Some("HEAD".to_owned()),
            cow_seed: false,
        })
        .unwrap_or_else(|e| panic!("wt_top create: {e}"));
    assert!(
        Path::new(&wt_top.path)
            .join("mods/alpha/alpha.txt")
            .is_file()
    );
    assert!(!Path::new(&wt_top.path).join("vendor/big/big.txt").exists());

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&state);
    let _ = fs::remove_dir_all(&mod_alpha);
    let _ = fs::remove_dir_all(&mod_ignored);
}
