//! Security hardening regression tests for `srx-vcs` static config audit and `ghost-odb` guards.

use srx_vcs::ConfigAudit;

#[test]
fn config_audit_blocks_dangerous_keys_and_include_bypasses() {
    let cases = [
        "[core]\n\thooksPath = /tmp/evil-hooks\n",
        "[core]\n\tfsmonitor = /tmp/evil.sh\n",
        "[include]\n\tpath = /tmp/evil.gitconfig\n",
        "[filter \"lfs\"]\n\tsmudge = /tmp/evil-smudge\n",
        "[credential]\n\thelper = !/tmp/evil-cred\n",
        "[protocol \"ext\"]\n\tallow = always\n",
    ];
    for raw in cases {
        let report = ConfigAudit::audit_bytes(raw.as_bytes());
        assert!(
            ConfigAudit::enforce_clean(&report).is_err(),
            "expected ConfigAudit to block config:\n{raw}"
        );
    }
}

#[cfg(unix)]
#[test]
fn config_audit_and_ghost_odb_reject_symlinks() {
    use srx_proto::RepoHashAlgo;
    use srx_vcs::{GhostOdbConfig, GhostOdbManager, HardenedGitRunner, RefBackend};
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "srx-vcs-harden-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir base: {e}"));

    // 1. Bare repo dangling symlink `config` fails closed.
    let bare = base.join("bare-repo");
    fs::create_dir_all(&bare).unwrap_or_else(|e| panic!("mkdir bare: {e}"));
    symlink(base.join("missing-config"), bare.join("config"))
        .unwrap_or_else(|e| panic!("symlink bare config: {e}"));
    assert!(ConfigAudit::audit_repo(&bare).is_err());

    // 2. Non-bare repo symlink `.git` fails closed.
    let sym_repo = base.join("sym-repo");
    fs::create_dir_all(&sym_repo).unwrap_or_else(|e| panic!("mkdir sym_repo: {e}"));
    symlink(&bare, sym_repo.join(".git")).unwrap_or_else(|e| panic!("symlink .git: {e}"));
    assert!(ConfigAudit::audit_repo(&sym_repo).is_err());

    // 3. Symlinked ghost-odb root rejected by ensure_initialized and recover_on_startup.
    let real_odb = base.join("real-odb");
    fs::create_dir_all(&real_odb).unwrap_or_else(|e| panic!("mkdir real_odb: {e}"));
    let link_odb = base.join("link-odb");
    symlink(&real_odb, &link_odb).unwrap_or_else(|e| panic!("symlink odb_root: {e}"));
    let mgr_sym_root = GhostOdbManager::new(
        GhostOdbConfig {
            odb_root: link_odb,
            repo_id: "test-sym-root".to_owned(),
        },
        HardenedGitRunner::new(),
    );
    assert!(
        mgr_sym_root
            .ensure_initialized(RepoHashAlgo::Sha256, RefBackend::Files)
            .is_err()
    );
    assert!(mgr_sym_root.recover_on_startup().is_err());

    // 4. Symlinked HEAD inside ghost-odb rejected by ensure_initialized and recover_on_startup.
    let head_odb = base.join("head-odb");
    fs::create_dir_all(&head_odb).unwrap_or_else(|e| panic!("mkdir head_odb: {e}"));
    let fake_head = base.join("fake-head");
    fs::write(&fake_head, b"ref: refs/heads/main\n")
        .unwrap_or_else(|e| panic!("write fake head: {e}"));
    symlink(&fake_head, head_odb.join("HEAD")).unwrap_or_else(|e| panic!("symlink HEAD: {e}"));
    let mgr_sym_head = GhostOdbManager::new(
        GhostOdbConfig {
            odb_root: head_odb,
            repo_id: "test-sym-head".to_owned(),
        },
        HardenedGitRunner::new(),
    );
    assert!(
        mgr_sym_head
            .ensure_initialized(RepoHashAlgo::Sha256, RefBackend::Files)
            .is_err()
    );
    assert!(mgr_sym_head.recover_on_startup().is_err());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn config_audit_blocks_quoted_whitespace_gpg_default_key_protocol_implicit_and_bidi_commondir() {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    let cases = [
        "[gpg \"ssh\"]\n\tdefaultKeyCommand = /tmp/evil\n",
        "[submodule \"x\"]\n\tupdate = \" !/tmp/evil\"\n",
        "[protocol]\n\tallow\n",
        "[protocol \"ext\"]\n\tallow = user\n",
        "[protocol \"https\"]\n\tallow = \" always \"\n",
    ];
    for raw in cases {
        let report = ConfigAudit::audit_bytes(raw.as_bytes());
        assert!(
            ConfigAudit::enforce_clean(&report).is_err(),
            "expected ConfigAudit to block config:\n{raw}"
        );
    }

    let preview_report =
        ConfigAudit::audit_bytes("[core]\n\thooksPath = /tmp/a\u{202E}b\u{200B}c\n".as_bytes());
    assert_eq!(preview_report.findings.len(), 1);
    assert!(
        !preview_report.findings[0]
            .value_preview
            .contains('\u{202E}')
    );
    assert!(
        !preview_report.findings[0]
            .value_preview
            .contains('\u{200B}')
    );

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "srx-vcs-commondir-{}-{nanos}-{seq}",
        std::process::id()
    ));
    let git_dir = base.join(".git");
    fs::create_dir_all(&git_dir).unwrap_or_else(|e| panic!("mkdir .git: {e}"));
    fs::write(git_dir.join("commondir"), "../bad\u{202E}dir\n")
        .unwrap_or_else(|e| panic!("write commondir: {e}"));
    assert!(ConfigAudit::audit_repo(&base).is_err());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn runner_blocks_ssh_user_flag_injection_backslash_authority_bidi_refs_and_unsafe_args_env() {
    use srx_vcs::{
        HardenedGitRunner, MAX_REF_NAME_BYTES, validate_no_flag_prefix, validate_ref_name,
        validate_remote_url,
    };

    for bad_url in [
        "ssh://-oProxyCommand=evil@host/repo",
        "-oProxyCommand=evil@host:repo",
        "ssh://@host/repo",
        "https://evil.com\\@github.com/r.git",
        "https://example.com/\u{200B}repo.git",
        "https://example.com/\u{FEFF}repo.git",
    ] {
        assert!(
            validate_remote_url(bad_url).is_err(),
            "expected validate_remote_url reject: {bad_url:?}"
        );
    }

    let too_long = format!("refs/heads/{}", "a".repeat(MAX_REF_NAME_BYTES));
    for bad_ref in [
        too_long.as_str(),
        "refs/heads/a\u{0085}b",
        "refs/heads/a\u{202E}b",
        "refs/heads/a\u{200B}b",
    ] {
        assert!(
            validate_ref_name(bad_ref, "ref").is_err(),
            "expected validate_ref_name reject: {bad_ref:?}"
        );
    }

    assert!(validate_no_flag_prefix("ok\u{202E}x", "arg").is_err());
    assert!(validate_no_flag_prefix("ok\u{200B}x", "arg").is_err());

    let runner = HardenedGitRunner::new();
    let cwd = std::env::temp_dir();
    assert!(
        runner
            .run_status(&cwd, &["status", "--", "a\0b"], &[])
            .is_err()
    );
    assert!(runner.run_status(&cwd, &["-c"], &[]).is_err());
    for bad_env in [
        "BASH_FUNC_x%%",
        "GIT_COMMON_DIR",
        "GIT_HOOKS_PATH",
        "IFS",
        "PYTHONPATH",
        "BAD\u{200B}KEY",
    ] {
        assert!(
            runner
                .run_status(&cwd, &["--version"], &[(bad_env, "1")])
                .is_err(),
            "expected forbidden env reject: {bad_env:?}"
        );
    }
}

#[test]
fn bootstrap_blocks_bidi_zero_width_protected_dirs_duplicate_toml_keys_and_entry_flood() {
    use srx_proto::{Oid, RepoHashAlgo};
    use srx_vcs::{
        BootstrapEntry, BootstrapLinkKind, SafeWorktreeBootstrapRunner, WorktreeBootstrapRunner,
        WorktreeBootstrapSpec,
    };

    let head = Oid::from_slice(RepoHashAlgo::Sha1, &[0x11; 20])
        .unwrap_or_else(|| panic!("valid sha1 oid"));
    let runner = SafeWorktreeBootstrapRunner::new();

    for bad_path in [
        ".env\u{200B}",
        "\u{202E}txt.env",
        ".gemini/settings.json",
        ".kube/config",
        ".docker/config.json",
    ] {
        let spec = WorktreeBootstrapSpec {
            head_oid: head,
            manifest_path: ".worktreeinclude".to_owned(),
            entries: vec![BootstrapEntry {
                relative_path: bad_path.to_owned(),
                link_kind: BootstrapLinkKind::Copy,
                sandbox_template: false,
            }],
        };
        assert!(
            runner.validate_spec(&spec).is_err(),
            "expected bootstrap reject: {bad_path:?}"
        );
    }

    let dup_toml = "[[entries]]\npath = \"a.txt\"\nrelative_path = \"b.txt\"\n";
    assert!(SafeWorktreeBootstrapRunner::parse_manifest(head, dup_toml).is_err());

    let flood: String = (0..260).map(|i| format!("file-{i}.txt\n")).collect();
    assert!(SafeWorktreeBootstrapRunner::parse_manifest(head, &flood).is_err());
}

#[test]
fn refinery_taste_blame_ghost_and_swimlane_hardening_guards() {
    use srx_proto::{ChangeId, IdempotencyKey, Oid, RepoHashAlgo};
    use srx_vcs::{
        AiBlameSpan, AiBlameStore, AuthorKind, DiffDecision, GhostLedgerEntry, GhostOdbConfig,
        GhostOdbManager, GhostPhase, HardenedGitRunner, InMemoryAiBlameIndex,
        InMemoryTasteDiffFeed, LocalRefineryQueue, MAX_REFINERY_QUEUE_ITEMS, RefBackend,
        RefineryItem, RefineryQueue, RefineryState, SwimlaneCommit, SwimlaneGraph, TasteDiffEvent,
        TasteDiffFeed,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    let oid = Oid::from_slice(RepoHashAlgo::Sha1, &[0x22; 20])
        .unwrap_or_else(|| panic!("valid sha1 oid"));
    let q = LocalRefineryQueue::new();

    // Invalid required_lanes rejected.
    let bad_lane_item = |lanes: Vec<String>| RefineryItem {
        queue_id: 0,
        idempotency_key: IdempotencyKey([1; 16]),
        change_id: ChangeId([2; 16]),
        head_oid: oid,
        target_branch: "refs/heads/main".to_owned(),
        required_lanes: lanes,
        state: RefineryState::Queued,
    };
    assert!(q.enqueue(bad_lane_item(vec![String::new()])).is_err());
    assert!(
        q.enqueue(bad_lane_item(vec!["ci\u{202E}bad".to_owned()]))
            .is_err()
    );
    assert!(
        q.enqueue(bad_lane_item(
            (0..65).map(|i| format!("lane-{i}")).collect()
        ))
        .is_err()
    );

    // Queue capacity enforced.
    for i in 0..MAX_REFINERY_QUEUE_ITEMS {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let item = RefineryItem {
            queue_id: 0,
            idempotency_key: IdempotencyKey(key),
            change_id: ChangeId([3; 16]),
            head_oid: oid,
            target_branch: "refs/heads/main".to_owned(),
            required_lanes: vec!["lint".to_owned()],
            state: RefineryState::Queued,
        };
        assert!(q.enqueue(item).is_ok());
    }
    let overflow = RefineryItem {
        queue_id: 0,
        idempotency_key: IdempotencyKey([0xFF; 16]),
        change_id: ChangeId([3; 16]),
        head_oid: oid,
        target_branch: "refs/heads/main".to_owned(),
        required_lanes: vec!["lint".to_owned()],
        state: RefineryState::Queued,
    };
    assert!(q.enqueue(overflow).is_err());

    // TasteDiffFeed rejects control/BiDi in metadata while permitting multiline unified_hunk.
    let feed = InMemoryTasteDiffFeed::new();
    let good_ev = TasteDiffEvent {
        event_id: "ev-ok".to_owned(),
        change_id: ChangeId([4; 16]),
        repo_id: "sharbh".to_owned(),
        decision: DiffDecision::Accepted,
        file_path: "src/lib.rs".to_owned(),
        unified_hunk: "@@ -1 +1 @@\n-old\n+\tnew\n".to_owned(),
        reason_code: Some("clean".to_owned()),
        reviewer_kind: AuthorKind::Human,
        decided_ns: 1,
    };
    assert!(feed.append(&good_ev).is_ok());
    let mut bad_ev = good_ev.clone();
    bad_ev.event_id = "ev\u{200B}bad".to_owned();
    assert!(feed.append(&bad_ev).is_err());
    let mut bad_ev2 = good_ev;
    bad_ev2.reason_code = Some("bad\nreason".to_owned());
    assert!(feed.append(&bad_ev2).is_err());

    // AiBlameIndex rejects traversal, absolute paths, backslash, BiDi, and bad metadata.
    let blame = InMemoryAiBlameIndex::new();
    let mk_span = |file_path: &str, model_id: Option<&str>, tier: Option<&str>| AiBlameSpan {
        change_id: ChangeId([5; 16]),
        commit_oid: oid,
        file_path: file_path.to_owned(),
        line_start: 1,
        line_end: 2,
        author_kind: AuthorKind::Agent,
        model_id: model_id.map(str::to_owned),
        session_id: None,
        turn_seq: None,
        prompt_digest: None,
        patch_hash: [0; 32],
        verification_tier: tier.map(str::to_owned),
    };
    assert!(
        blame
            .record_span(mk_span("../etc/passwd", None, None))
            .is_err()
    );
    assert!(
        blame
            .record_span(mk_span("/etc/passwd", None, None))
            .is_err()
    );
    assert!(blame.record_span(mk_span("a\\b.rs", None, None)).is_err());
    assert!(
        blame
            .record_span(mk_span("a\u{202E}b.rs", None, None))
            .is_err()
    );
    assert!(
        blame
            .record_span(mk_span("src/a.rs", Some("m\n1"), None))
            .is_err()
    );
    assert!(
        blame
            .record_span(mk_span("src/a.rs", None, Some("t\u{200B}1")))
            .is_err()
    );

    // GhostOdbManager rejects traversal/BiDi odb_root and tampered ledger entries.
    for bad_root in ["/tmp/srx/../evil-odb", "/tmp/srx-\u{202E}odb"] {
        let mgr = GhostOdbManager::new(
            GhostOdbConfig {
                odb_root: PathBuf::from(bad_root),
                repo_id: "bad".to_owned(),
            },
            HardenedGitRunner::new(),
        );
        assert!(
            mgr.ensure_initialized(RepoHashAlgo::Sha1, RefBackend::Files)
                .is_err()
        );
        assert!(mgr.recover_on_startup().is_err());
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let odb = std::env::temp_dir().join(format!(
        "srx-vcs-ledger-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&odb).unwrap_or_else(|e| panic!("mkdir odb: {e}"));
    let bad_entry = GhostLedgerEntry {
        checkpoint_id: "cp1".to_owned(),
        change_id: ChangeId([6; 16]),
        base_oid: oid,
        tree_oid: oid,
        commit_oid: None,
        shadow_ref: "refs/heads/main".to_owned(),
        phase: GhostPhase::Committed,
        created_ns: 1,
        updated_ns: 1,
    };
    let encoded = serde_json::to_vec(&vec![bad_entry]).unwrap_or_else(|e| panic!("encode: {e}"));
    fs::write(odb.join("ledger.json"), encoded).unwrap_or_else(|e| panic!("write ledger: {e}"));
    let mgr = GhostOdbManager::new(
        GhostOdbConfig {
            odb_root: odb.clone(),
            repo_id: "tampered".to_owned(),
        },
        HardenedGitRunner::new(),
    );
    assert!(mgr.recover_on_startup().is_err());
    let _ = fs::remove_dir_all(&odb);

    // Swimlane structs reject unknown JSON fields.
    let bad_commit = r#"{"oid":"a","parents":[],"branch_labels":[],"summary":"s","author":"u","timestamp_secs":0,"extra":true}"#;
    assert!(serde_json::from_str::<SwimlaneCommit>(bad_commit).is_err());
    let bad_graph = r#"{"rows":[],"max_lanes":0,"hooks_disabled":true,"extra":1}"#;
    assert!(serde_json::from_str::<SwimlaneGraph>(bad_graph).is_err());
}

#[test]
fn hardened_git_runner_neutralizes_offline_bundle_hooks_and_filters()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_vcs::HardenedGitRunner;
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "srx-vcs-bundle-{}-{nanos}-{seq}",
        std::process::id()
    ));
    let src = base.join("src");
    let dst = base.join("dst");
    let sentinel = base.join("pwned.txt");
    let bundle = base.join("transfer.bundle");
    fs::create_dir_all(&src)?;
    fs::create_dir_all(&dst)?;

    let run_git = |cwd: &Path, args: &[&str]| -> Result<(), Box<dyn std::error::Error>> {
        let st = Command::new("git").args(args).current_dir(cwd).status()?;
        if !st.success() {
            return Err(format!("git {:?} failed with {st}", args).into());
        }
        Ok(())
    };

    run_git(&src, &["init", "-q", "-b", "main"])?;
    run_git(&src, &["config", "user.name", "Sharbh Test"])?;
    run_git(&src, &["config", "user.email", "test@sharbh.dev"])?;
    fs::write(src.join(".gitattributes"), "*.txt filter=pwn\n")?;
    let payload = b"clean-offline-depot-payload\n";
    fs::write(src.join("payload.txt"), payload)?;
    run_git(&src, &["add", ".gitattributes", "payload.txt"])?;
    run_git(&src, &["commit", "-q", "-m", "seed offline bundle"])?;
    run_git(
        &src,
        &[
            "bundle",
            "create",
            &bundle.to_string_lossy(),
            "refs/heads/main",
        ],
    )?;

    // Configure poison filter and post-checkout hook inside destination repo.
    run_git(&dst, &["init", "-q", "-b", "main"])?;
    let poison_cmd = format!("touch {}; cat", sentinel.display());
    run_git(&dst, &["config", "filter.pwn.clean", &poison_cmd])?;
    run_git(&dst, &["config", "filter.pwn.smudge", &poison_cmd])?;
    let hook_path = dst.join(".git").join("hooks").join("post-checkout");
    fs::write(
        &hook_path,
        format!("#!/bin/sh\ntouch {}\n", sentinel.display()),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&hook_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms)?;
    }

    let runner = HardenedGitRunner::new();
    let _ = runner.run_utf8(&dst, &["bundle", "verify", &bundle.to_string_lossy()], &[])?;
    let _ = runner.run_utf8(
        &dst,
        &[
            "fetch",
            &bundle.to_string_lossy(),
            "refs/heads/main:refs/remotes/depot/main",
        ],
        &[],
    )?;
    let _ = runner.run_utf8(
        &dst,
        &["checkout", "--detach", "refs/remotes/depot/main"],
        &[],
    )?;

    assert!(!sentinel.exists(), "malicious filter or hook executed!");
    let got = fs::read(dst.join("payload.txt"))?;
    assert_eq!(got, payload);

    // Flip 1 byte in bundle pack trailer and confirm HardenedGitRunner rejects it.
    let mut raw = fs::read(&bundle)?;
    if let Some(last) = raw.last_mut() {
        *last ^= 0x01;
    }
    let bad_bundle = base.join("tampered.bundle");
    fs::write(&bad_bundle, raw)?;
    let dst_bad = base.join("dst-bad");
    fs::create_dir_all(&dst_bad)?;
    run_git(&dst_bad, &["init", "-q", "-b", "main"])?;
    assert!(
        runner
            .run_utf8(
                &dst_bad,
                &[
                    "fetch",
                    &bad_bundle.to_string_lossy(),
                    "refs/heads/main:refs/remotes/depot/main",
                ],
                &[],
            )
            .is_err()
    );

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

/// A `git` command that writes more than the stderr capture cap must keep its real exit status.
#[cfg(unix)]
#[test]
fn runner_keeps_exit_status_when_stderr_exceeds_capture_cap() {
    use srx_vcs::{DEFAULT_MAX_STDERR_BYTES, HardenedGitRunner};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let repo =
        std::env::temp_dir().join(format!("srx-vcs-stderr-cap-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&repo).unwrap_or_else(|e| panic!("mkdir repo: {e}"));

    let runner = HardenedGitRunner::new();
    runner
        .run(&repo, &["init", "-q", "-b", "main"], &[])
        .unwrap_or_else(|e| panic!("git init: {e}"));
    fs::write(repo.join(".gitattributes"), "* text=auto\n")
        .unwrap_or_else(|e| panic!("write attributes: {e}"));
    // Each CRLF file makes `git add` print at least one warning line (more than 32 bytes).
    let file_count = DEFAULT_MAX_STDERR_BYTES / 32 + 1;
    for i in 0..file_count {
        fs::write(repo.join(format!("crlf-{i:05}.txt")), b"a\r\nb\r\n")
            .unwrap_or_else(|e| panic!("write file {i}: {e}"));
    }

    let (code, _stdout, stderr) = runner
        .run_status(&repo, &["add", "-A", "--", "."], &[])
        .unwrap_or_else(|e| panic!("git add: {e}"));
    assert_eq!(
        stderr.len(),
        DEFAULT_MAX_STDERR_BYTES,
        "git must write more than the cap and the capture must stop at the cap"
    );
    assert_eq!(
        code, 0,
        "git add must keep exit status 0 after the stderr cap"
    );

    let listed = runner
        .run_utf8(&repo, &["ls-files"], &[])
        .unwrap_or_else(|e| panic!("git ls-files: {e}"));
    assert_eq!(listed.lines().count(), file_count + 1);

    // The stdout cap still fails closed after the drain, with the same error as before.
    let tiny = HardenedGitRunner::new().with_max_stdout_bytes(1);
    match tiny.run_status(&repo, &["ls-files"], &[]) {
        Err(srx_vcs::VcsError::Io(msg)) => assert!(msg.contains("git stdout exceeds 1 bytes")),
        other => panic!("expected the stdout cap error, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&repo);
}
