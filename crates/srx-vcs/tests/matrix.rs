//! Comprehensive verification matrix covering `VCS-01`..`VCS-14`, `FF-004`, `FF-015`, and `W-01`.

use srx_proto::{ChangeId, IdempotencyKey, Oid, RepoHashAlgo};
#[cfg(unix)]
use srx_vcs::NativeCowStrategyBackend;
use srx_vcs::{
    AiBlameSpan, AiBlameStore, AuthorKind, BootstrapEntry, BootstrapLinkKind, ConfigAudit,
    ConflictResolutionAction, CowFailure, CowProbeError, CowStrategyBackend, DiffDecision,
    GhostLedgerEntry, GhostOdbConfig, GhostPhase, GixVcsReader, HardenedGitRunner,
    HardenedGitWriter, InMemoryAiBlameIndex, InMemoryTasteDiffFeed, LocalRefineryQueue,
    PlainFolderGuard, RefBackend, RefineryItem, RefineryQueue, RefineryRecoveryPlan, RefineryState,
    RetryPolicy, SafeWorktreeBootstrapRunner, TasteDiffEvent, TasteDiffFeed, VcsError, VcsReader,
    VcsWriter, WorkspaceKind, WorktreeBootstrapRunner, WorktreeBootstrapSpec,
    WorktreeProvisionOptions, WorktreeStrategy, compute_patch_hash, compute_prompt_digest,
    format_windows_long_path, parse_git_version, retry_on_sharing_violation,
    validate_sql_oid_check, validate_uuid16,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "srx-vcs-matrix-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git_commit_all(dir: &Path, msg: &str) -> Result<(), Box<dyn std::error::Error>> {
    let runner = HardenedGitRunner::new();
    let _ = runner.run(dir, &["add", "-A", "--", "."], &[])?;
    let _ = runner.run(
        dir,
        &["commit", "-m", msg],
        &[
            ("GIT_AUTHOR_NAME", "Sharbh Test"),
            ("GIT_AUTHOR_EMAIL", "test@sharbh.local"),
            ("GIT_COMMITTER_NAME", "Sharbh Test"),
            ("GIT_COMMITTER_EMAIL", "test@sharbh.local"),
        ],
    )?;
    Ok(())
}

fn make_writer(repo: &Path, odb_root: &Path) -> HardenedGitWriter {
    HardenedGitWriter::new(repo.to_path_buf()).with_ghost_odb(GhostOdbConfig {
        odb_root: odb_root.to_path_buf(),
        repo_id: "test-repo".to_owned(),
    })
}

struct FailingCowBackend {
    kind: CowProbeError,
}

impl CowStrategyBackend for FailingCowBackend {
    fn clone_cow(&self, _src: &Path, _dst: &Path) -> Result<WorktreeStrategy, CowFailure> {
        Err(CowFailure {
            kind: self.kind,
            detail: "injected fault".to_owned(),
        })
    }
}

#[test]
fn vcs_01_sha1_and_sha256_reftable_and_cross_algo_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let caps = HardenedGitRunner::new().probe_capabilities()?;
    let tmp1 = TempDir::new("sha1")?;
    let tmp2 = TempDir::new("sha256")?;
    let odb1 = TempDir::new("odb1")?;
    let odb2 = TempDir::new("odb2")?;

    let w1 = make_writer(tmp1.path(), odb1.path());
    w1.init_repo(tmp1.path(), RepoHashAlgo::Sha1, caps.supports_reftable)?;
    fs::write(tmp1.path().join("a.txt"), b"v1\n")?;
    git_commit_all(tmp1.path(), "c1")?;
    let r1 = GixVcsReader::open(tmp1.path())?;
    assert_eq!(r1.repo_algo()?, RepoHashAlgo::Sha1);
    if caps.supports_reftable {
        assert_eq!(r1.ref_backend()?, RefBackend::Reftable);
    }
    let Some(h1) = r1.resolve_ref("HEAD")? else {
        panic!("expected sha1 head");
    };
    let blob_id_raw =
        HardenedGitRunner::new().run_utf8(tmp1.path(), &["rev-parse", "HEAD:a.txt"], &[])?;
    let blob1 = srx_vcs::parse_oid_hex(&blob_id_raw)?;
    assert_eq!(r1.read_blob(&blob1, 64)?, b"v1\n");

    let w2 = make_writer(tmp2.path(), odb2.path());
    w2.init_repo(tmp2.path(), RepoHashAlgo::Sha256, caps.supports_reftable)?;
    fs::write(tmp2.path().join("b.txt"), b"sha256\n")?;
    git_commit_all(tmp2.path(), "s1")?;
    let r2 = GixVcsReader::open(tmp2.path())?;
    assert_eq!(r2.repo_algo()?, RepoHashAlgo::Sha256);
    if caps.supports_reftable {
        assert_eq!(r2.ref_backend()?, RefBackend::Reftable);
    }
    let Some(h2) = r2.resolve_ref("HEAD")? else {
        panic!("expected sha256 head");
    };
    let blob2_raw =
        HardenedGitRunner::new().run_utf8(tmp2.path(), &["rev-parse", "HEAD:b.txt"], &[])?;
    let blob2 = srx_vcs::parse_oid_hex(&blob2_raw)?;
    assert_eq!(r2.read_blob(&blob2, 64)?, b"sha256\n");

    // Cross-algo checks must fail with HashAlgoMismatch.
    assert!(matches!(
        r2.read_blob(&blob1, 64),
        Err(VcsError::HashAlgoMismatch {
            expected: RepoHashAlgo::Sha256,
            found: RepoHashAlgo::Sha1
        })
    ));
    assert!(matches!(
        r2.diff_trees(&h1, &h2),
        Err(VcsError::HashAlgoMismatch {
            expected: RepoHashAlgo::Sha256,
            found: RepoHashAlgo::Sha1
        })
    ));
    assert!(matches!(
        w2.update_ref_cas("refs/heads/other", None, &h1),
        Err(VcsError::HashAlgoMismatch {
            expected: RepoHashAlgo::Sha256,
            found: RepoHashAlgo::Sha1
        })
    ));
    assert!(matches!(
        w2.merge_tree_check(&h1, &h2),
        Err(VcsError::HashAlgoMismatch {
            expected: RepoHashAlgo::Sha256,
            found: RepoHashAlgo::Sha1
        })
    ));
    // Dynamic 64-zero null OID works on SHA-256 repos when old == None.
    w2.update_ref_cas("refs/heads/sha256-branch", None, &h2)?;
    assert_eq!(r2.resolve_ref("refs/heads/sha256-branch")?, Some(h2));
    Ok(())
}

#[test]
fn vcs_02_malicious_git_config_hooks_alias_fsmonitor_blocked()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("evil")?;
    let odb = TempDir::new("evil-odb")?;
    let sentinel = tmp.path().join("pwned.txt");
    let writer = make_writer(tmp.path(), odb.path());
    writer.init_repo(tmp.path(), RepoHashAlgo::Sha1, false)?;

    // Plant an executable post-checkout hook and malicious config keys.
    let hooks_dir = tmp.path().join(".git").join("hooks");
    fs::create_dir_all(&hooks_dir)?;
    let hook_path = hooks_dir.join("post-checkout");
    fs::write(
        &hook_path,
        format!("#!/bin/sh\ntouch {}\n", sentinel.display()),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755))?;
    }

    let evil_cfg = format!(
        "[core]\n\tfsmonitor = true\n\tsshCommand = sh -c evil\n\thooksPath = .git/hooks\n[filter \"x\"]\n\tclean = sh -c evil\n[diff \"d\"]\n\ttextconv = cat\n[merge \"m\"]\n\tdriver = true\n[include]\n\tpath = /etc/passwd\n[alias]\n\tevil = !touch {}\n",
        sentinel.display()
    );
    let report = ConfigAudit::audit_bytes(evil_cfg.as_bytes());
    assert!(report.findings.len() >= 8);
    assert!(matches!(
        ConfigAudit::enforce_clean(&report),
        Err(VcsError::HookExecutionDenied)
    ));

    let cfg_path = tmp.path().join(".git").join("config");
    let orig = fs::read_to_string(&cfg_path)?;
    fs::write(&cfg_path, format!("{orig}\n{evil_cfg}"))?;
    assert!(matches!(
        GixVcsReader::open(tmp.path()),
        Err(VcsError::HookExecutionDenied)
    ));
    assert!(!sentinel.exists());

    // Runner also rejects caller overrides attempting to re-enable hooks or fsmonitor.
    let runner = HardenedGitRunner::new();
    assert!(matches!(
        runner.run(tmp.path(), &["-c", "core.hooksPath=/tmp/h", "status"], &[]),
        Err(VcsError::HookExecutionDenied)
    ));
    assert!(matches!(
        runner.run(tmp.path(), &["-c", "core.fsmonitor=true", "status"], &[]),
        Err(VcsError::UnsafeConfigBlocked { .. })
    ));
    assert!(!sentinel.exists());
    Ok(())
}

#[test]
fn vcs_03_cow_exdev_and_enotsup_fallback() -> Result<(), Box<dyn std::error::Error>> {
    let repo = TempDir::new("cow-repo")?;
    let odb = TempDir::new("cow-odb")?;
    let wt1 = TempDir::new("cow-wt1")?;
    let wt2 = TempDir::new("cow-wt2")?;
    let dst1 = wt1.path().join("tree");
    let dst2 = wt2.path().join("tree");

    let base_writer = make_writer(repo.path(), odb.path());
    base_writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("keep.txt"), b"keep\n")?;
    fs::write(repo.path().join("skip.txt"), b"skip\n")?;
    git_commit_all(repo.path(), "seed")?;
    let head = GixVcsReader::open(repo.path())?
        .resolve_ref("HEAD")?
        .unwrap_or_else(|| panic!("expected HEAD"));

    let w_exdev =
        make_writer(repo.path(), odb.path()).with_cow_backend(Arc::new(FailingCowBackend {
            kind: CowProbeError::CrossDevice,
        }));
    let strat1 = w_exdev.create_worktree(&ChangeId([1; 16]), &head, &dst1)?;
    assert_eq!(strat1, WorktreeStrategy::StandardWorktree);
    assert_eq!(fs::read(dst1.join("keep.txt"))?, b"keep\n");

    let w_sparse =
        make_writer(repo.path(), odb.path()).with_cow_backend(Arc::new(FailingCowBackend {
            kind: CowProbeError::Unsupported,
        }));
    let opts = WorktreeProvisionOptions {
        sparse_paths: vec!["keep.txt".to_owned()],
        ..WorktreeProvisionOptions::default()
    };
    let strat2 = w_sparse.create_worktree_with_options(&ChangeId([2; 16]), &head, &dst2, &opts)?;
    assert_eq!(strat2, WorktreeStrategy::SparseCheckout);
    assert_eq!(fs::read(dst2.join("keep.txt"))?, b"keep\n");
    assert!(!dst2.join("skip.txt").exists());
    Ok(())
}

#[test]
fn vcs_03_cow_io_and_symlink_failures_fall_back() -> Result<(), Box<dyn std::error::Error>> {
    let repo = TempDir::new("cow-fb-repo")?;
    let odb = TempDir::new("cow-fb-odb")?;
    let base_writer = make_writer(repo.path(), odb.path());
    base_writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("keep.txt"), b"keep\n")?;
    git_commit_all(repo.path(), "seed")?;
    let head = GixVcsReader::open(repo.path())?
        .resolve_ref("HEAD")?
        .unwrap_or_else(|| panic!("expected HEAD"));

    // Injected `Io` and `SymlinkBlocked` faults fall back to a standard worktree.
    for (tag, kind) in [
        (0x30u8, CowProbeError::Io),
        (0x31u8, CowProbeError::SymlinkBlocked),
    ] {
        let wt = TempDir::new("cow-fb-wt")?;
        let dst = wt.path().join("tree");
        let writer = make_writer(repo.path(), odb.path())
            .with_cow_backend(Arc::new(FailingCowBackend { kind }));
        let strat = writer.create_worktree(&ChangeId([tag; 16]), &head, &dst)?;
        assert_eq!(strat, WorktreeStrategy::StandardWorktree, "{kind:?}");
        assert_eq!(fs::read(dst.join("keep.txt"))?, b"keep\n", "{kind:?}");
    }

    // `NoSpace` stays fatal and leaves no destination behind.
    let wt_full = TempDir::new("cow-fb-full")?;
    let dst_full = wt_full.path().join("never");
    let w_full =
        make_writer(repo.path(), odb.path()).with_cow_backend(Arc::new(FailingCowBackend {
            kind: CowProbeError::NoSpace,
        }));
    assert!(matches!(
        w_full.create_worktree(&ChangeId([0x32; 16]), &head, &dst_full),
        Err(VcsError::CowFallbackExhausted { .. })
    ));
    assert!(!dst_full.exists());

    // The native backend stops at an untracked symlink; the worktree still gets created.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("keep.txt", repo.path().join("link"))?;
        let wt = TempDir::new("cow-fb-native")?;
        let dst = wt.path().join("tree");
        let writer = make_writer(repo.path(), odb.path())
            .with_cow_backend(Arc::new(NativeCowStrategyBackend));
        let strat = writer.create_worktree(&ChangeId([0x33; 16]), &head, &dst)?;
        assert_eq!(strat, WorktreeStrategy::StandardWorktree);
        assert_eq!(fs::read(dst.join("keep.txt"))?, b"keep\n");
        assert!(fs::symlink_metadata(dst.join("link")).is_err());
    }
    Ok(())
}

#[test]
fn vcs_04_ghost_rollback_expected_tree_guard_and_startup_gc()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempDir::new("ghost-repo")?;
    let odb = TempDir::new("ghost-odb")?;
    let writer = make_writer(repo.path(), odb.path());
    writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("doc.txt"), b"base\n")?;
    git_commit_all(repo.path(), "base")?;

    // Capture dirty edit + untracked file into isolated ghost-odb.
    fs::write(repo.path().join("doc.txt"), b"cp1\n")?;
    fs::write(repo.path().join("untracked.txt"), b"u1\n")?;
    let change_id = ChangeId([0x33; 16]);
    let ghost = writer.write_ghost_commit(repo.path(), &change_id, "cp-1")?;
    let cp1_tree = writer.snapshot_worktree_tree_oid(repo.path())?;
    assert_eq!(cp1_tree, ghost.tree_oid);

    // Diverge with uncommitted edits; stale expected_tree_oid must fail closed and preserve edits.
    fs::write(repo.path().join("doc.txt"), b"dirty-new\n")?;
    let stale_err = writer.rollback_to_ghost(repo.path(), &ghost, &cp1_tree);
    assert!(matches!(stale_err, Err(VcsError::RefCasConflict { .. })));
    assert_eq!(fs::read(repo.path().join("doc.txt"))?, b"dirty-new\n");

    // Passing current expected_tree_oid succeeds and restores cp-1 state.
    let current_tree = writer.snapshot_worktree_tree_oid(repo.path())?;
    let report = writer.rollback_to_ghost(repo.path(), &ghost, &current_tree)?;
    assert_eq!(report.restored_tree_oid, ghost.tree_oid);
    assert_eq!(fs::read(repo.path().join("doc.txt"))?, b"cp1\n");
    assert_eq!(fs::read(repo.path().join("untracked.txt"))?, b"u1\n");

    // Seed orphan Preparing and RollingBack entries + stray tmp-idx file; startup GC clears them.
    let orphan_oid = ghost.base_oid;
    writer.record_ghost_phase_for_recovery(GhostLedgerEntry {
        checkpoint_id: "orphan-prep".to_owned(),
        change_id,
        base_oid: orphan_oid,
        tree_oid: orphan_oid,
        commit_oid: None,
        shadow_ref: format!("refs/sharbh/ghost/{}/orphan-prep", "33".repeat(16)),
        phase: GhostPhase::Preparing,
        created_ns: 1,
        updated_ns: 1,
    })?;
    writer.record_ghost_phase_for_recovery(GhostLedgerEntry {
        checkpoint_id: "orphan-rb".to_owned(),
        change_id,
        base_oid: orphan_oid,
        tree_oid: orphan_oid,
        commit_oid: None,
        shadow_ref: format!("refs/sharbh/ghost/{}/orphan-rb", "33".repeat(16)),
        phase: GhostPhase::RollingBack,
        created_ns: 2,
        updated_ns: 2,
    })?;
    fs::write(odb.path().join("tmp-idx-stray-1"), b"junk")?;
    let gc = writer.recover_ghost_odb_on_startup()?;
    assert_eq!(gc.orphans_removed, 2);
    assert_eq!(gc.tmp_indexes_removed, 1);
    Ok(())
}

#[test]
fn vcs_05_ai_blame_keyed_digest_rebase_and_taste_feed_dedup()
-> Result<(), Box<dyn std::error::Error>> {
    // Seeded 256-case deterministic property check for keyed prompt digest & patch hash invariance.
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..256 {
        let mut k1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        k1[..8].copy_from_slice(&next_u64().to_le_bytes());
        k2[..8].copy_from_slice(&next_u64().to_le_bytes());
        if k1 == k2 {
            k2[0] ^= 0xff;
        }
        let val = next_u64();
        let prompt = format!("prompt-{val}");
        assert_ne!(
            compute_prompt_digest(&k1, prompt.as_bytes()),
            compute_prompt_digest(&k2, prompt.as_bytes())
        );
        let d_lf =
            format!("commit aaa\nindex 1..2 100644\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n+{val}\n");
        let d_crlf = format!(
            "commit bbb\r\nindex 9..8 100644\r\n--- a/f\r\n+++ b/f\r\n@@ -1 +1 @@\r\n+{val}\r\n"
        );
        assert_eq!(
            compute_patch_hash(d_lf.as_bytes()),
            compute_patch_hash(d_crlf.as_bytes())
        );
    }

    let repo = TempDir::new("blame-repo")?;
    let odb = TempDir::new("blame-odb")?;
    let writer = make_writer(repo.path(), odb.path());
    writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("lib.rs"), b"fn a() {}\n")?;
    git_commit_all(repo.path(), "base")?;

    let runner = HardenedGitRunner::new();
    let _ = runner.run(repo.path(), &["checkout", "-b", "feat"], &[])?;
    let cid = ChangeId([0xaa; 16]);
    fs::write(repo.path().join("lib.rs"), b"fn a() {}\nfn b() {}\n")?;
    git_commit_all(
        repo.path(),
        &format!("add b\n\nSharbh-Change-Id: {}", "aa".repeat(16)),
    )?;
    let orig_oid = GixVcsReader::open(repo.path())?
        .resolve_ref("HEAD")?
        .unwrap_or_else(|| panic!("expected feat head"));
    let diff = runner.run(
        repo.path(),
        &[
            "show",
            "--no-ext-diff",
            "--no-textconv",
            "--format=",
            "HEAD",
            "--",
            "lib.rs",
        ],
        &[],
    )?;
    let patch_hash = compute_patch_hash(&diff);

    let store = Arc::new(InMemoryAiBlameIndex::new());
    store.record_span(AiBlameSpan {
        change_id: cid,
        commit_oid: orig_oid,
        file_path: "lib.rs".to_owned(),
        line_start: 2,
        line_end: 2,
        author_kind: AuthorKind::Agent,
        model_id: Some("claude-sonnet-4".to_owned()),
        session_id: Some([1; 16]),
        turn_seq: Some(3),
        prompt_digest: Some(compute_prompt_digest(&[7; 32], b"add fn b")),
        patch_hash,
        verification_tier: Some("Lane1".to_owned()),
    })?;

    // Advance default branch and rebase `feat`, changing commit OID.
    let _ = runner.run(repo.path(), &["checkout", "-"], &[])?;
    fs::write(repo.path().join("other.txt"), b"main move\n")?;
    git_commit_all(repo.path(), "advance main")?;
    let _ = runner.run(repo.path(), &["checkout", "feat"], &[])?;
    let _ = runner.run(
        repo.path(),
        &["rebase", "-"],
        &[
            ("GIT_COMMITTER_NAME", "Sharbh Test"),
            ("GIT_COMMITTER_EMAIL", "test@sharbh.local"),
        ],
    )?;
    let reader = GixVcsReader::open(repo.path())?.with_blame_store(store);
    let rebased_oid = reader
        .resolve_ref("HEAD")?
        .unwrap_or_else(|| panic!("expected rebased head"));
    assert_ne!(orig_oid, rebased_oid);
    let spans = reader.blame_ai("lib.rs", &rebased_oid)?;
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].change_id, cid);

    // TasteDiffFeed deduplicates identical event_id, rejects conflict, and blocks secrets.
    let feed = InMemoryTasteDiffFeed::new();
    let ev = TasteDiffEvent {
        event_id: "ev-dup".to_owned(),
        change_id: cid,
        repo_id: "sharbh".to_owned(),
        decision: DiffDecision::Accepted,
        file_path: "lib.rs".to_owned(),
        unified_hunk: "+fn b() {}".to_owned(),
        reason_code: None,
        reviewer_kind: AuthorKind::Human,
        decided_ns: 42,
    };
    feed.append(&ev)?;
    feed.append(&ev)?;
    assert_eq!(feed.read_since(0, 10)?.len(), 1);
    let mut bad = ev.clone();
    bad.decision = DiffDecision::Rejected;
    assert!(matches!(
        feed.append(&bad),
        Err(VcsError::RefCasConflict { .. })
    ));
    let mut secret = ev;
    secret.event_id = "ev-sec".to_owned();
    secret.unified_hunk = "+let tok = \"ghp_1234567890abcdefghijklmnopqrstuv\";".to_owned();
    assert!(matches!(
        feed.append(&secret),
        Err(VcsError::BootstrapSecretRejected { .. })
    ));
    Ok(())
}

#[test]
fn vcs_06_and_09_refinery_idempotency_branch_lock_bisect_and_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    let oid1 =
        Oid::from_slice(RepoHashAlgo::Sha1, &[1; 20]).unwrap_or_else(|| panic!("valid oid1"));
    let oid2 =
        Oid::from_slice(RepoHashAlgo::Sha1, &[2; 20]).unwrap_or_else(|| panic!("valid oid2"));
    let oid3 =
        Oid::from_slice(RepoHashAlgo::Sha1, &[3; 20]).unwrap_or_else(|| panic!("valid oid3"));
    let q = LocalRefineryQueue::new();

    let item = |key_b: u8, oid: Oid, branch: &str| RefineryItem {
        queue_id: 0,
        idempotency_key: IdempotencyKey([key_b; 16]),
        change_id: ChangeId([key_b; 16]),
        head_oid: oid,
        target_branch: branch.to_owned(),
        required_lanes: vec!["Lane0".to_owned()],
        state: RefineryState::Queued,
    };

    let id1 = q.enqueue(item(1, oid1, "main"))?;
    assert_eq!(q.enqueue(item(1, oid1, "main"))?, id1);
    assert!(matches!(
        q.enqueue(item(1, oid2, "main")),
        Err(VcsError::RefCasConflict { .. })
    ));
    let _ = q.enqueue(item(2, oid1, "main"))?;
    let _ = q.enqueue(item(3, oid1, "main"))?;
    let _ = q.enqueue(item(4, oid1, "main"))?;
    let _ = q.enqueue(item(5, oid2, "release"))?;

    // Batch 1 claims only "main" (4 items); next batch claims "release" (1 item) because "main" is locked.
    let b_main = q
        .claim_batch(8)?
        .unwrap_or_else(|| panic!("expected main batch"));
    assert_eq!(b_main.item_ids.len(), 4);
    let b_rel = q
        .claim_batch(8)?
        .unwrap_or_else(|| panic!("expected release batch"));
    assert_eq!(b_rel.item_ids.len(), 1);
    assert!(q.claim_batch(8)?.is_none());

    // Bisect 4-item batch into [1,2] and [3,4] with bisect_depth == 1.
    let (left, right) = q
        .bisect_batch(b_main.batch_id)?
        .unwrap_or_else(|| panic!("expected bisect pair"));
    assert_eq!(left.item_ids.len(), 2);
    assert_eq!(right.item_ids.len(), 2);
    assert_eq!(left.bisect_depth, 1);

    // Split-brain CAS mismatch moves active batch into ConflictWaiting requiring VerifyLane re-run.
    let plan = q.reconcile_after_crash("main", &oid3, Some(&oid2))?;
    assert!(matches!(
        plan,
        RefineryRecoveryPlan::ConflictWaiting {
            requires_verify_lane_rerun: true,
            ..
        }
    ));
    let resolved = q.resolve_conflict(
        left.batch_id,
        ConflictResolutionAction::RebaseOntoTipAndReverify,
        Some(oid3),
    )?;
    assert_eq!(resolved.state, RefineryState::Verifying);
    assert_eq!(resolved.head_oid, oid3);

    // Illegal backward transition rejected.
    q.record_batch_state(resolved.batch_id, RefineryState::Landed)?;
    assert!(
        q.record_batch_state(resolved.batch_id, RefineryState::Queued)
            .is_err()
    );
    Ok(())
}

#[test]
fn vcs_07_worktreeinclude_head_only_toml_linelist_and_atomic_apply()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempDir::new("wtinc-repo")?;
    let wt = TempDir::new("wtinc-wt")?;
    let odb = TempDir::new("wtinc-odb")?;
    let writer = make_writer(repo.path(), odb.path());
    writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("cache.txt"), b"cache-ok\n")?;
    fs::write(
        repo.path().join(".worktreeinclude"),
        b"[[entries]]\npath = \"cache.txt\"\nlink_kind = \"copy\"\n",
    )?;
    git_commit_all(repo.path(), "with-manifest")?;
    let head = GixVcsReader::open(repo.path())?
        .resolve_ref("HEAD")?
        .unwrap_or_else(|| panic!("expected HEAD"));

    // Dirty working-tree edit to .worktreeinclude must be ignored by read_from_head.
    fs::write(repo.path().join(".worktreeinclude"), b"../evil\n")?;
    let runner = SafeWorktreeBootstrapRunner::for_repo(repo.path().to_path_buf());
    let spec = runner
        .read_from_head(&head)?
        .unwrap_or_else(|| panic!("expected manifest from HEAD"));
    assert_eq!(spec.entries.len(), 1);
    assert_eq!(spec.entries[0].relative_path, "cache.txt");
    runner.apply_atomic(wt.path(), &spec)?;
    assert_eq!(fs::read(wt.path().join("cache.txt"))?, b"cache-ok\n");

    // Line-list parser, symlink rejection, and K-INV-12 secret content scan.
    let parsed_lines =
        SafeWorktreeBootstrapRunner::parse_manifest(head, "# comment\nfoo/bar.txt\n")?;
    assert_eq!(parsed_lines.entries[0].relative_path, "foo/bar.txt");

    let sym_spec = WorktreeBootstrapSpec {
        head_oid: head,
        manifest_path: ".worktreeinclude".to_owned(),
        entries: vec![BootstrapEntry {
            relative_path: "cache.txt".to_owned(),
            link_kind: BootstrapLinkKind::Symlink,
            sandbox_template: false,
        }],
    };
    assert!(matches!(
        runner.validate_spec(&sym_spec),
        Err(VcsError::BootstrapPathRejected { .. })
    ));

    fs::write(
        repo.path().join("leaky.txt"),
        b"token=ghp_1234567890abcdefghijklmnopqrstuv\n",
    )?;
    let leak_spec = WorktreeBootstrapSpec {
        head_oid: head,
        manifest_path: ".worktreeinclude".to_owned(),
        entries: vec![BootstrapEntry {
            relative_path: "leaky.txt".to_owned(),
            link_kind: BootstrapLinkKind::Copy,
            sandbox_template: false,
        }],
    };
    assert!(matches!(
        runner.apply_atomic(wt.path(), &leak_spec),
        Err(VcsError::BootstrapSecretRejected { .. })
    ));

    // PlainFolderGuard rejects symlinked .git spoofing.
    #[cfg(unix)]
    {
        let spoof = TempDir::new("spoof")?;
        std::os::unix::fs::symlink(repo.path().join(".git"), spoof.path().join(".git"))?;
        assert_eq!(
            PlainFolderGuard::classify(spoof.path()),
            WorkspaceKind::PlainFolder
        );
    }
    Ok(())
}

#[test]
fn vcs_08_and_13_staging_cleanup_enospc_and_long_paths() -> Result<(), Box<dyn std::error::Error>> {
    let repo = TempDir::new("stg-repo")?;
    let odb = TempDir::new("stg-odb")?;
    let staging = TempDir::new("stg-root")?;
    let outside = TempDir::new("stg-outside")?;
    fs::write(outside.path().join("keep.txt"), b"safe")?;

    let nested = staging.path().join("op-1").join("sub");
    fs::create_dir_all(&nested)?;
    let ro_file = nested.join("ro.lock");
    fs::write(&ro_file, b"lock")?;
    let mut perms = fs::metadata(&ro_file)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.path(), staging.path().join("op-1").join("sym"))?;
    }

    let writer = make_writer(repo.path(), odb.path());
    writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("f.txt"), b"ok\n")?;
    git_commit_all(repo.path(), "init")?;
    let head = GixVcsReader::open(repo.path())?
        .resolve_ref("HEAD")?
        .unwrap_or_else(|| panic!("expected head"));

    let sweep = writer.cleanup_staging(staging.path())?;
    assert!(sweep.files_removed >= 1);
    assert!(sweep.dirs_removed >= 1);
    assert!(sweep.worktrees_pruned);
    assert!(outside.path().join("keep.txt").is_file());

    // ENOSPC failure during CoW aborts cleanly without creating destination.
    let dst = TempDir::new("enospc-dst")?.path().join("never");
    let w_enospc =
        make_writer(repo.path(), odb.path()).with_cow_backend(Arc::new(FailingCowBackend {
            kind: CowProbeError::NoSpace,
        }));
    assert!(matches!(
        w_enospc.create_worktree(&ChangeId([9; 16]), &head, &dst),
        Err(VcsError::CowFallbackExhausted { .. })
    ));
    assert!(!dst.exists());

    // Native CoW rejects symlinks inside source tree.
    #[cfg(unix)]
    {
        let src = TempDir::new("sym-src")?;
        let d = TempDir::new("sym-dst")?;
        std::os::unix::fs::symlink(outside.path().join("keep.txt"), src.path().join("bad"))?;
        let res = NativeCowStrategyBackend.clone_cow(src.path(), d.path());
        assert!(matches!(
            res,
            Err(CowFailure {
                kind: CowProbeError::SymlinkBlocked,
                ..
            })
        ));
    }

    let long = format!("C:\\{}", "a".repeat(260));
    assert!(format_windows_long_path(&long).starts_with(r"\\?\"));
    Ok(())
}

#[test]
fn vcs_10_11_12_14_retry_isolation_empty_sha256_probe_and_schema()
-> Result<(), Box<dyn std::error::Error>> {
    // VCS-10: 5-attempt jittered retry succeeds on attempt 5.
    let calls = AtomicU8::new(0);
    let policy = RetryPolicy {
        max_attempts: 5,
        base_delay_ms: 1,
    };
    let val = retry_on_sharing_violation(policy, |attempt| {
        calls.fetch_add(1, Ordering::SeqCst);
        if attempt < 5 {
            Err(VcsError::Io(
                "ERROR_SHARING_VIOLATION (os error 32)".to_owned(),
            ))
        } else {
            Ok("ok")
        }
    })?;
    assert_eq!(val, "ok");
    assert_eq!(calls.load(Ordering::SeqCst), 5);

    // VCS-11: isolated 0700 ghost-odb leaks zero refs/objects on git push --mirror.
    let repo = TempDir::new("iso-repo")?;
    let odb = TempDir::new("iso-odb")?;
    let bare = TempDir::new("iso-bare")?;
    let writer = make_writer(repo.path(), odb.path());
    writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("pub.txt"), b"public\n")?;
    git_commit_all(repo.path(), "public")?;

    fs::write(repo.path().join("secret_draft.txt"), b"draft-only\n")?;
    let _g = writer.write_ghost_commit(repo.path(), &ChangeId([0x77; 16]), "iso-1")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(odb.path())?.permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0);
    }

    let runner = HardenedGitRunner::new();
    let _ = runner.run(bare.path(), &["init", "--bare"], &[])?;
    let bare_str = bare.path().to_string_lossy().into_owned();
    let _ = runner.run(repo.path(), &["push", "--mirror", "--", &bare_str], &[])?;
    let remote_refs =
        runner.run_utf8(bare.path(), &["for-each-ref", "--format=%(refname)"], &[])?;
    assert!(!remote_refs.contains("refs/sharbh/ghost/"));
    assert_eq!(writer.garbage_collect_ghosts(&[])?, 1);

    // VCS-12: empty bare SHA-256 remote detected cleanly + old git warning.
    let empty_sha256 = TempDir::new("empty-sha256")?;
    let _ = runner.run(
        empty_sha256.path(),
        &["init", "--bare", "--object-format=sha256"],
        &[],
    )?;
    let detected = writer.probe_remote_algo(&empty_sha256.path().to_string_lossy())?;
    assert_eq!(detected, RepoHashAlgo::Sha256);
    let old_ver = parse_git_version("git version 2.44.0")?;
    assert_eq!((old_ver.major, old_ver.minor, old_ver.patch), (2, 44, 0));

    // VCS-14: canonical OID zero-padding checks & UUID16 validation.
    let mut bad_sha1 = [0u8; 32];
    bad_sha1[25] = 0x01;
    assert!(validate_sql_oid_check(1, &bad_sha1).is_err());
    let good_sha1 = [0u8; 32];
    assert!(validate_sql_oid_check(1, &good_sha1).is_ok());
    let good_sha256 = [0xab; 32];
    assert!(validate_sql_oid_check(2, &good_sha256).is_ok());
    assert!(validate_uuid16(&[0; 15], "change_id").is_err());
    assert!(validate_uuid16(&[0; 16], "change_id").is_ok());
    Ok(())
}

#[test]
fn wave2_audit_and_runner_bypass_regressions() -> Result<(), Box<dyn std::error::Error>> {
    // Comment line ending with backslash must not swallow the next config line.
    let comment_cont = "# harmless comment \\\n[core]\n\thooksPath = .git/hooks\n";
    let r1 = ConfigAudit::audit_bytes(comment_cont.as_bytes());
    assert!(matches!(
        ConfigAudit::enforce_clean(&r1),
        Err(VcsError::HookExecutionDenied)
    ));

    // Inline key after section header, URL-scoped credential helper, valueless fsmonitor, and no-space includeIf.
    let cases = [
        "[core] sshCommand = sh -c evil\n",
        "[credential \"https://evil.example\"]\n\thelper = !sh\n",
        "[core]\n\tfsmonitor\n",
        "[includeIf\"gitdir:/\"]\n\tpath = /tmp/evil\n",
    ];
    for cfg in cases {
        let report = ConfigAudit::audit_bytes(cfg.as_bytes());
        assert!(
            !report.findings.is_empty(),
            "expected audit finding for: {cfg:?}"
        );
        assert!(ConfigAudit::enforce_clean(&report).is_err());
    }

    let tmp = TempDir::new("runner-bypass")?;
    let odb = TempDir::new("runner-odb")?;
    let writer = make_writer(tmp.path(), odb.path());
    writer.init_repo(tmp.path(), RepoHashAlgo::Sha1, false)?;
    let runner = HardenedGitRunner::new();

    // Global config-env and -C overrides must fail closed before `--`.
    assert!(
        runner
            .run(
                tmp.path(),
                &["--config-env=core.sshCommand=EVIL", "status"],
                &[]
            )
            .is_err()
    );
    assert!(
        runner
            .run(tmp.path(), &["-C", "/tmp", "status"], &[])
            .is_err()
    );
    // extra_env must not weaken hardening or inject dynamic loader variables.
    assert!(
        runner
            .run(tmp.path(), &["status"], &[("GIT_CONFIG_NOSYSTEM", "0")])
            .is_err()
    );
    assert!(
        runner
            .run(tmp.path(), &["status"], &[("LD_PRELOAD", "/tmp/evil.so")])
            .is_err()
    );
    // Remote helper `::` URL transport syntax must be blocked.
    assert!(writer.probe_remote_algo("evil::/foo").is_err());
    Ok(())
}

#[test]
fn wave2_blame_patch_hash_and_exact_ref_lookup() -> Result<(), Box<dyn std::error::Error>> {
    // Patch hash ignores volatile @@ line numbers when hunk content is identical.
    let d1 = "--- a/f.rs\n+++ b/f.rs\n@@ -1,2 +1,2 @@\n fn a() {}\n+fn b() {}\n";
    let d2 = "--- a/f.rs\n+++ b/f.rs\n@@ -50,2 +51,2 @@\n fn a() {}\n+fn b() {}\n";
    assert_eq!(
        compute_patch_hash(d1.as_bytes()),
        compute_patch_hash(d2.as_bytes())
    );

    // Exact ref lookup must not match a longer prefix sibling branch.
    let repo = TempDir::new("exact-ref")?;
    let odb = TempDir::new("exact-ref-odb")?;
    let writer = make_writer(repo.path(), odb.path());
    writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("x.txt"), b"x\n")?;
    git_commit_all(repo.path(), "init")?;
    let head = GixVcsReader::open(repo.path())?
        .resolve_ref("HEAD")?
        .unwrap_or_else(|| panic!("expected HEAD"));
    writer.update_ref_cas("refs/heads/feat/sub", None, &head)?;

    let reader = GixVcsReader::open(repo.path())?;
    assert_eq!(reader.resolve_ref("refs/heads/feat")?, None);
    assert_eq!(reader.resolve_ref("refs/heads/feat/sub")?, Some(head));
    Ok(())
}

#[test]
fn wave2_ghost_rollback_preserves_checkpoint_and_exact_gc() -> Result<(), Box<dyn std::error::Error>>
{
    let repo = TempDir::new("ghost-w2")?;
    let odb = TempDir::new("ghost-w2-odb")?;
    let writer = make_writer(repo.path(), odb.path());
    writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("doc.txt"), b"base\n")?;
    git_commit_all(repo.path(), "base")?;

    let c1 = ChangeId([0x11; 16]);
    let c2 = ChangeId([0x22; 16]);
    fs::write(repo.path().join("doc.txt"), b"v1\n")?;
    let g1 = writer.write_ghost_commit(repo.path(), &c1, "same-leaf")?;
    fs::write(repo.path().join("doc.txt"), b"v2\n")?;
    let g2 = writer.write_ghost_commit(repo.path(), &c2, "same-leaf")?;

    // Crash during rollback writes a separate RollingBack row without deleting g1's Committed ref.
    writer.record_ghost_phase_for_recovery(GhostLedgerEntry {
        checkpoint_id: "rb-crash".to_owned(),
        change_id: c1,
        base_oid: g1.base_oid,
        tree_oid: g1.tree_oid,
        commit_oid: None,
        shadow_ref: format!("refs/sharbh/rollback/{}/rb-crash", "11".repeat(16)),
        phase: GhostPhase::RollingBack,
        created_ns: 10,
        updated_ns: 10,
    })?;
    let gc = writer.recover_ghost_odb_on_startup()?;
    assert_eq!(gc.orphans_removed, 1);

    // Rollback to g1 still succeeds because its Committed checkpoint was preserved.
    let current = writer.snapshot_worktree_tree_oid(repo.path())?;
    let _ = writer.rollback_to_ghost(repo.path(), &g1, &current)?;
    assert_eq!(fs::read(repo.path().join("doc.txt"))?, b"v1\n");

    // Passing full shadow_ref deletes only g1 and keeps g2 even with identical checkpoint leaf.
    assert_eq!(
        writer.garbage_collect_ghosts(std::slice::from_ref(&g1.shadow_ref))?,
        1
    );
    assert_eq!(writer.garbage_collect_ghosts(&[g2.shadow_ref])?, 1);
    Ok(())
}

#[test]
fn wave2_bootstrap_template_and_plain_folder_guard() -> Result<(), Box<dyn std::error::Error>> {
    let repo = TempDir::new("bs-w2")?;
    let odb = TempDir::new("bs-w2-odb")?;
    let writer = make_writer(repo.path(), odb.path());
    writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("ok.txt"), b"ok\n")?;
    git_commit_all(repo.path(), "init")?;
    let head = GixVcsReader::open(repo.path())?
        .resolve_ref("HEAD")?
        .unwrap_or_else(|| panic!("expected HEAD"));
    let runner = SafeWorktreeBootstrapRunner::for_repo(repo.path().to_path_buf());

    // sandbox_template = true must not bypass workflow paths or raw .env files.
    for blocked in [".github/workflows/ci.yml", ".github/workflows/.env.example"] {
        let spec = WorktreeBootstrapSpec {
            head_oid: head,
            manifest_path: ".worktreeinclude".to_owned(),
            entries: vec![BootstrapEntry {
                relative_path: blocked.to_owned(),
                link_kind: BootstrapLinkKind::Copy,
                sandbox_template: true,
            }],
        };
        assert!(
            matches!(
                runner.validate_spec(&spec),
                Err(VcsError::BootstrapPathRejected { .. })
            ),
            "expected BootstrapPathRejected for {blocked}"
        );
    }

    let raw_env = WorktreeBootstrapSpec {
        head_oid: head,
        manifest_path: ".worktreeinclude".to_owned(),
        entries: vec![BootstrapEntry {
            relative_path: ".env".to_owned(),
            link_kind: BootstrapLinkKind::Copy,
            sandbox_template: true,
        }],
    };
    assert!(matches!(
        runner.validate_spec(&raw_env),
        Err(VcsError::BootstrapSecretRejected { .. })
    ));

    // `.env.example` is allowed when sandbox_template = true.
    let allowed = WorktreeBootstrapSpec {
        head_oid: head,
        manifest_path: ".worktreeinclude".to_owned(),
        entries: vec![BootstrapEntry {
            relative_path: ".env.example".to_owned(),
            link_kind: BootstrapLinkKind::Copy,
            sandbox_template: true,
        }],
    };
    runner.validate_spec(&allowed)?;

    // Regular `.git` file without `gitdir:` prefix must classify as PlainFolder.
    let plain = TempDir::new("plain-dotgit")?;
    fs::write(plain.path().join(".git"), b"not a gitdir pointer\n")?;
    assert_eq!(
        PlainFolderGuard::classify(plain.path()),
        WorkspaceKind::PlainFolder
    );
    Ok(())
}

#[test]
fn wave2_refinery_locks_bisect_and_taste_feed_bounds() -> Result<(), Box<dyn std::error::Error>> {
    let oid1 = Oid::from_slice(RepoHashAlgo::Sha1, &[1; 20]).unwrap_or_else(|| panic!("oid1"));
    let oid2 = Oid::from_slice(RepoHashAlgo::Sha1, &[2; 20]).unwrap_or_else(|| panic!("oid2"));
    let q = LocalRefineryQueue::new();
    let item = |key_b: u8, oid: Oid| RefineryItem {
        queue_id: 0,
        idempotency_key: IdempotencyKey([key_b; 16]),
        change_id: ChangeId([key_b; 16]),
        head_oid: oid,
        target_branch: "main".to_owned(),
        required_lanes: vec!["Lane0".to_owned()],
        state: RefineryState::Queued,
    };

    // step_next locks branch until complete_item releases it.
    let _ = q.enqueue(item(1, oid1))?;
    let _ = q.enqueue(item(2, oid2))?;
    let stepped = q
        .step_next()?
        .unwrap_or_else(|| panic!("expected stepped item"));
    assert!(q.claim_batch(4)?.is_none());
    q.complete_item(stepped.queue_id, RefineryState::Landed)?;
    let _ = q.enqueue(item(3, oid1))?;
    let batch = q
        .claim_batch(4)?
        .unwrap_or_else(|| panic!("expected batch"));
    assert_eq!(batch.item_ids.len(), 2);

    // bisect_batch keeps branch locked until both left and right reach terminal states.
    let (left, right) = q
        .bisect_batch(batch.batch_id)?
        .unwrap_or_else(|| panic!("expected split"));
    let _ = q.enqueue(item(4, oid2))?;
    q.record_batch_state(left.batch_id, RefineryState::Landed)?;
    assert!(q.claim_batch(4)?.is_none());
    q.record_batch_state(right.batch_id, RefineryState::Rejected)?;
    assert!(q.claim_batch(4)?.is_some());

    // TasteDiffFeed rejects secrets in metadata fields and oversized metadata.
    let feed = InMemoryTasteDiffFeed::new();
    let base_ev = TasteDiffEvent {
        event_id: "ev-meta-1".to_owned(),
        change_id: ChangeId([0x55; 16]),
        repo_id: "sharbh".to_owned(),
        decision: DiffDecision::Rejected,
        file_path: "lib.rs".to_owned(),
        unified_hunk: "-bad".to_owned(),
        reason_code: Some("ghp_1234567890abcdefghijklmnopqrstuv".to_owned()),
        reviewer_kind: AuthorKind::Human,
        decided_ns: 1,
    };
    assert!(matches!(
        feed.append(&base_ev),
        Err(VcsError::BootstrapSecretRejected { .. })
    ));
    let mut path_secret = base_ev.clone();
    path_secret.event_id = "ev-meta-2".to_owned();
    path_secret.reason_code = None;
    path_secret.file_path = "dir/ghp_1234567890abcdefghijklmnopqrstuv.txt".to_owned();
    assert!(matches!(
        feed.append(&path_secret),
        Err(VcsError::BootstrapSecretRejected { .. })
    ));
    let mut big_meta = base_ev;
    big_meta.event_id = "ev-meta-3".to_owned();
    big_meta.reason_code = Some("r".repeat(2048));
    assert!(big_meta.append_is_err(&feed));
    Ok(())
}

trait AppendIsErr {
    fn append_is_err(&self, feed: &InMemoryTasteDiffFeed) -> bool;
}

impl AppendIsErr for TasteDiffEvent {
    fn append_is_err(&self, feed: &InMemoryTasteDiffFeed) -> bool {
        feed.append(self).is_err()
    }
}

#[test]
fn wave2_cow_scrubs_dirty_secrets_and_promote_blocks_non_ff()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempDir::new("cow-scrub")?;
    let odb = TempDir::new("cow-scrub-odb")?;
    let wt = TempDir::new("cow-scrub-wt")?;
    let dst = wt.path().join("clean");
    let writer = make_writer(repo.path(), odb.path());
    writer.init_repo(repo.path(), RepoHashAlgo::Sha1, false)?;
    fs::write(repo.path().join("base.txt"), b"base\n")?;
    git_commit_all(repo.path(), "base")?;
    let base_head = GixVcsReader::open(repo.path())?
        .resolve_ref("HEAD")?
        .unwrap_or_else(|| panic!("expected base HEAD"));

    // Plant dirty untracked secret in repo_root; CoW worktree must scrub it out.
    fs::write(repo.path().join(".env"), b"SECRET=supersecret\n")?;
    let _strat = writer.create_worktree(&ChangeId([0x44; 16]), &base_head, &dst)?;
    assert!(!dst.join(".env").exists());
    assert_eq!(fs::read(dst.join("base.txt"))?, b"base\n");

    // Advance main so ghost commit based on base_head becomes non-fast-forward.
    fs::write(repo.path().join("ghost_file.txt"), b"draft\n")?;
    let ghost = writer.write_ghost_commit(repo.path(), &ChangeId([0x45; 16]), "nonff")?;
    let _ = fs::remove_file(repo.path().join("ghost_file.txt"));
    let _ = fs::remove_file(repo.path().join(".env"));
    fs::write(repo.path().join("base.txt"), b"moved\n")?;
    git_commit_all(repo.path(), "advance")?;
    let branch = HardenedGitRunner::new().run_utf8(
        repo.path(),
        &["symbolic-ref", "--short", "HEAD"],
        &[],
    )?;
    assert!(matches!(
        writer.promote_ghost_commit(&ghost, &branch),
        Err(VcsError::RefCasConflict { .. })
    ));
    Ok(())
}
