use srx_flow::doors::{
    CANONICAL_HOOKS_PATH, CANONICAL_RULE_PATH, DOOR_SOURCES_DIR, GENERATED_MARKER,
    LEGACY_DOOR_SOURCES_DIR, check_doors, render_doors,
};
use srx_flow::fragment::{CHANGELOG_DIR, fold_changelog_fragments};
use srx_flow::guard::{
    GuardDecision, check_commit_env_with, check_pre_push, check_pre_push_with,
    check_ref_transaction, escape_json_str, eval_hook_guard, evaluate_check_runs_json,
    format_guard_output, is_prebuilt_fresh, redact_secrets,
};
use srx_flow::issue::{CommentMode, parse_github_remote, prepare_comment_body};
use srx_flow::json::parse_json;
use srx_flow::lock::FlowLock;
use srx_flow::queue::{
    BisectOutcome, EVENTS_FILE_NAME, FailureAttribution, LEGACY_VERIFIED_REF, QueueRow,
    REFINERY_TARGET_DIR_NAME, STAGE_WORKTREE_NAME, VERIFIED_REF, bisect_batch, build_env_for_stage,
    check_dependency_lane, cleanup_legacy_verified_ref, promote_manifest, status_summary,
    step_queue, touches_dependency_manifests,
};
use srx_flow::report::{
    file_report, prepare_report, redact_local_paths, report_schema, scan_secret_residue,
    validate_report,
};
use srx_flow::worktree::{
    META_FILE_NAME, cleanup_worktree, common_git_dir, list_worktrees, start_worktree,
    sweep_worktrees, validate_slug, validate_worktree_root,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempGitFixture {
    base: PathBuf,
    repo: PathBuf,
    wt_root: PathBuf,
}

impl TempGitFixture {
    fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        // Test fixture uses CARGO_TARGET_TMPDIR or OS temp outside SRX_WORKTREE_ROOT check.
        let base =
            std::env::temp_dir().join(format!("srx-flow-unit-{name}-{}", std::process::id()));
        if base.exists() {
            fs::remove_dir_all(&base)?;
        }
        let repo = base.join("repo");
        let wt_root = base.join("persistent-wt");
        fs::create_dir_all(&repo)?;
        fs::create_dir_all(&wt_root)?;
        let f = Self {
            base,
            repo,
            wt_root,
        };
        f.git(&["init", "-b", "main"])?;
        f.git(&["config", "user.name", "Sarvex"])?;
        f.git(&["config", "user.email", "sarvex.jatasra@gmail.com"])?;
        f.git(&["config", "commit.gpgsign", "false"])?;
        fs::write(f.repo.join("README.md"), "# Test\n")?;
        f.git(&["add", "README.md"])?;
        f.git(&["commit", "-m", "chore: initial"])?;
        Ok(f)
    }

    fn git(&self, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(args)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }
}

impl Drop for TempGitFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[test]
fn slug_and_root_validation() {
    assert!(validate_slug("alpha-1").is_ok());
    assert!(validate_slug("a").is_ok());
    assert!(validate_slug("Upper").is_err());
    assert!(validate_slug("-lead").is_err());
    assert!(validate_slug("trail-").is_err());
    assert!(validate_slug("bad/slash").is_err());
    assert!(validate_worktree_root(Path::new("/tmp/foo")).is_err());
    assert!(validate_worktree_root(Path::new("/private/tmp/bar")).is_err());
    assert!(validate_worktree_root(Path::new("/Users/sarvex/Knowledge/worktrees")).is_ok());
}

#[test]
fn json_escaping_and_hook_guard_format() {
    let raw = "quote \"here\"\nline\\end\tctrl\u{07}";
    let escaped = escape_json_str(raw);
    assert!(escaped.contains("\\\"here\\\""));
    assert!(escaped.contains("\\n"));
    assert!(escaped.contains("\\\\"));
    assert!(escaped.contains("\\t"));
    assert!(escaped.contains("\\u0007"));

    let deny = GuardDecision::Deny {
        reason: "blocked \"path\"".to_owned(),
    };
    let (code_ag, out_ag) = format_guard_output("antigravity", &deny);
    assert_eq!(code_ag, 0);
    assert_eq!(
        out_ag,
        "{\"decision\":\"deny\",\"reason\":\"blocked \\\"path\\\"\"}"
    );
    let (code_gen, out_gen) = format_guard_output("generic", &deny);
    assert_eq!(code_gen, 2);
    assert!(out_gen.starts_with("DENY:"));
}

#[test]
fn flow_lock_keeps_file_and_writes_holder() -> TestResult {
    let fix = TempGitFixture::new("lock")?;
    let common = common_git_dir(&fix.repo)?;
    let lock_file = common.join("srx-flow").join("refinery.lock");
    {
        let _guard = FlowLock::acquire(&common)?;
        assert!(lock_file.is_file());
        let holder = FlowLock::try_read_holder(&common).ok_or("missing holder")?;
        assert!(holder.contains("pid="));
    }
    // Lock file must remain intact after drop (never unlinked).
    assert!(lock_file.is_file());
    let holder_after = FlowLock::try_read_holder(&common).ok_or("missing holder after drop")?;
    assert!(holder_after.contains("released_epoch="));
    Ok(())
}

#[test]
fn commit_env_guard_blocks_identity_override_and_allows_xdg() -> TestResult {
    let fix = TempGitFixture::new("env")?;
    let mut env_ok = HashMap::new();
    env_ok.insert("XDG_CONFIG_HOME", "/custom/xdg");
    env_ok.insert("GIT_CONFIG_NOSYSTEM", "1");
    env_ok.insert("GIT_CONFIG_GLOBAL", "/dev/null");
    env_ok.insert("GIT_AUTHOR_NAME", "Sarvex");
    env_ok.insert("GIT_AUTHOR_EMAIL", "sarvex.jatasra@gmail.com");
    assert!(
        check_commit_env_with(&fix.repo, false, |k| env_ok.get(k).map(|s| (*s).to_owned())).is_ok()
    );

    let mut env_ws = HashMap::new();
    env_ws.insert("GIT_AUTHOR_EMAIL", "   ");
    assert!(
        check_commit_env_with(&fix.repo, false, |k| env_ws.get(k).map(|s| (*s).to_owned()))
            .is_err()
    );

    let mut env_bad = HashMap::new();
    env_bad.insert("GIT_AUTHOR_EMAIL", "spoof@evil.test");
    assert!(
        check_commit_env_with(&fix.repo, false, |k| env_bad
            .get(k)
            .map(|s| (*s).to_owned()))
        .is_err()
    );

    let mut env_cfg = HashMap::new();
    env_cfg.insert("GIT_CONFIG_PARAMETERS", "'user.email=spoof@evil.test'");
    assert!(
        check_commit_env_with(&fix.repo, false, |k| env_cfg
            .get(k)
            .map(|s| (*s).to_owned()))
        .is_err()
    );

    let mut env_cnt = HashMap::new();
    env_cnt.insert("GIT_CONFIG_COUNT", "1");
    env_cnt.insert("GIT_CONFIG_KEY_0", "core.hooksPath");
    assert!(
        check_commit_env_with(&fix.repo, false, |k| env_cnt
            .get(k)
            .map(|s| (*s).to_owned()))
        .is_err()
    );
    Ok(())
}

#[test]
fn hook_guard_blocks_foreign_worktree_owner() -> TestResult {
    let fix = TempGitFixture::new("guard")?;
    let wt = fix.base.join("wt-owned");
    fs::create_dir_all(&wt)?;
    fs::write(wt.join(META_FILE_NAME), "slug=owned\nowner=session-a\n")?;
    let file_in_wt = wt.join("file.rs");
    fs::write(&file_in_wt, "fn main() {}\n")?;

    let deny = eval_hook_guard(&fix.repo, Some(&file_in_wt), Some("session-b"), false);
    assert!(matches!(deny, GuardDecision::Deny { .. }));
    let allow = eval_hook_guard(&fix.repo, Some(&file_in_wt), Some("session-a"), false);
    assert_eq!(allow, GuardDecision::Allow);
    Ok(())
}

#[test]
fn worktree_lifecycle_and_refinery_queue_roundtrip() -> TestResult {
    let fix = TempGitFixture::new("queue")?;
    // Use a non-/tmp path test? Skip start_worktree's /tmp guard only by checking via helper:
    // Here temp_dir() on macOS is /var/folders/... which is allowed (not /tmp or /private/tmp).
    let wt_root_str = fix.wt_root.to_string_lossy().into_owned();
    if wt_root_str.starts_with("/tmp") || wt_root_str.starts_with("/private/tmp") {
        return Ok(());
    }
    // Note: unsafe not allowed; test APIs using SRX_WORKTREE_ROOT via direct env only in child or set_var is unsafe in Rust 2024.
    // Instead run srx-flow binary against the temp fixture with env("SRX_WORKTREE_ROOT", ...).
    let bin = env!("CARGO_BIN_EXE_srx-flow");
    let run_bin = |args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new(bin)
            .env("SRX_WORKTREE_ROOT", &fix.wt_root)
            .args(args)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "srx-flow {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };

    let repo_s = fix.repo.to_string_lossy().into_owned();
    let wt_out = run_bin(&[
        "start", "demo-wt", "--base", "main", "--owner", "agent-1", "--repo", &repo_s,
    ])?;
    let wt_path = PathBuf::from(&wt_out);
    assert!(wt_path.is_dir());

    // Verify list sees it clean.
    let list_out = run_bin(&["list", "--repo", &repo_s])?;
    assert!(list_out.contains("demo-wt"));
    assert!(list_out.contains("clean"));

    // Make a commit inside the worktree.
    fs::write(wt_path.join("notes.txt"), "hello\n")?;
    let wt_str = wt_path.to_string_lossy().into_owned();
    let _ = Command::new("git")
        .args(["-C", &wt_str, "add", "notes.txt"])
        .output()?;
    let commit_out = Command::new("git")
        .args([
            "-C",
            &wt_str,
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "feat: add notes",
        ])
        .output()?;
    assert!(commit_out.status.success());

    // Enqueue twice -> idempotent.
    let r1 = enqueue_with_wt_root(&fix.repo, &wt_path, "main")?;
    let r2 = enqueue_with_wt_root(&fix.repo, &wt_path, "main")?;
    assert_eq!(r1, r2);

    // Step dry-run and real step -> advances refinery/verified.
    let status = status_summary(&fix.repo, 4)?;
    assert!(status.contains("ready_queue_len=1"));
    let dry = step_queue(&fix.repo, 4, 4, true, None)?;
    assert!(dry.dry_run);
    let real_out = run_bin(&["step", "--max-batch", "4", "--repo", &repo_s])?;
    assert!(real_out.contains("landed=1"));
    let verified = fix.git(&["rev-parse", VERIFIED_REF])?;
    assert!(real_out.contains(&verified));

    let events_path = common_git_dir(&fix.repo)?
        .join("srx-flow")
        .join(EVENTS_FILE_NAME);
    assert!(events_path.is_file());

    // Dirty worktree refuses plain cleanup, succeeds with --archive-ghost.
    fs::write(wt_path.join("untracked.txt"), "wip\n")?;
    let fail_clean = Command::new(bin)
        .env("SRX_WORKTREE_ROOT", &fix.wt_root)
        .args(["cleanup", "demo-wt", "--repo", &repo_s])
        .output()?;
    assert!(!fail_clean.status.success());

    let archived = run_bin(&["cleanup", "demo-wt", "--archive-ghost", "--repo", &repo_s])?;
    assert!(archived.contains("refs/sharbh/ghost/flow-demo-wt-"));
    assert!(!wt_path.exists());

    // Ensure library helper symbols stay exercised.
    let _ = list_worktrees(&fix.repo)?;
    let _ = sweep_worktrees(&fix.repo, 72, "main")?;
    let _ = start_worktree as fn(&Path, &str, &str, bool, Option<&str>) -> Result<PathBuf, String>;
    let _ = cleanup_worktree as fn(&Path, &str, bool, bool) -> Result<Option<String>, String>;
    Ok(())
}

fn enqueue_with_wt_root(
    repo: &Path,
    wt_path: &Path,
    target: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    // Run the CLI binary with SRX_WORKTREE_ROOT so we never call unsafe set_var.
    let bin = env!("CARGO_BIN_EXE_srx-flow");
    let wt_root = wt_path.parent().ok_or("no wt parent")?;
    let out = Command::new(bin)
        .env("SRX_WORKTREE_ROOT", wt_root)
        .args([
            "enqueue",
            "demo-wt",
            "--target",
            target,
            "--repo",
            &repo.to_string_lossy(),
        ])
        .output()?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned().into());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let num = stdout
        .split('#')
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .ok_or("could not parse queue id")?;
    Ok(num.parse::<u64>()?)
}

#[test]
fn cleanup_archive_ghost_fails_closed_when_git_cannot_snapshot() -> TestResult {
    let fix = TempGitFixture::new("ghost-lock")?;
    let wt_root_str = fix.wt_root.to_string_lossy().into_owned();
    if wt_root_str.starts_with("/tmp") || wt_root_str.starts_with("/private/tmp") {
        return Ok(());
    }
    let bin = env!("CARGO_BIN_EXE_srx-flow");
    let repo_s = fix.repo.to_string_lossy().into_owned();
    let started = Command::new(bin)
        .env("SRX_WORKTREE_ROOT", &fix.wt_root)
        .args(["start", "ghost-wt", "--base", "main", "--repo", &repo_s])
        .output()?;
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let wt_path = PathBuf::from(String::from_utf8_lossy(&started.stdout).trim());
    let wt_str = wt_path.to_string_lossy().into_owned();
    let wip = wt_path.join("wip.txt");
    fs::write(&wip, "uncommitted work\n")?;

    let cleanup = || {
        Command::new(bin)
            .env("SRX_WORKTREE_ROOT", &fix.wt_root)
            .args(["cleanup", "ghost-wt", "--archive-ghost", "--repo", &repo_s])
            .output()
    };
    let git_path = |name: &str| -> Result<PathBuf, Box<dyn std::error::Error>> {
        let out = Command::new("git")
            .args(["-C", &wt_str, "rev-parse", "--git-path", name])
            .output()?;
        assert!(out.status.success());
        let raw = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        Ok(if raw.is_absolute() {
            raw
        } else {
            wt_path.join(raw)
        })
    };

    // A stale index.lock makes `git add -A` and `git write-tree` fail. The worktree must survive.
    let lock = git_path("index.lock")?;
    fs::write(&lock, "")?;
    let locked = cleanup()?;
    assert!(
        !locked.status.success(),
        "cleanup must fail when the ghost snapshot cannot stage changes: {}",
        String::from_utf8_lossy(&locked.stdout)
    );
    assert!(
        wip.is_file(),
        "cleanup removed the worktree without a usable snapshot"
    );
    fs::remove_file(&lock)?;

    // A corrupt index makes `git status` fail; an unknown state must not count as clean.
    let index = git_path("index")?;
    fs::write(&index, b"not an index")?;
    let unknown = cleanup()?;
    assert!(
        !unknown.status.success(),
        "cleanup must fail when it cannot read the worktree status: {}",
        String::from_utf8_lossy(&unknown.stdout)
    );
    assert!(
        wip.is_file(),
        "cleanup removed a worktree whose status was unknown"
    );
    fs::remove_file(&index)?;
    let rebuilt = Command::new("git")
        .args(["-C", &wt_str, "read-tree", "HEAD"])
        .output()?;
    assert!(rebuilt.status.success());

    // An unreadable file makes `git add -A` fail while `git status` and `git write-tree`
    // succeed. The snapshot must not drop the file in silence.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let sealed = wt_path.join("sealed.txt");
        fs::write(&sealed, "unreadable work\n")?;
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o000))?;
        // A privileged user can still read the file; assert only when the trigger is real.
        if fs::read(&sealed).is_err() {
            let partial = cleanup()?;
            assert!(
                !partial.status.success(),
                "cleanup must fail when the ghost snapshot cannot stage every file: {}",
                String::from_utf8_lossy(&partial.stdout)
            );
            assert!(
                wip.is_file(),
                "cleanup removed the worktree with a partial snapshot"
            );
        }
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o644))?;
    }

    // With Git healthy again, the archive path succeeds and the snapshot holds the work.
    let archived = cleanup()?;
    assert!(
        archived.status.success(),
        "{}",
        String::from_utf8_lossy(&archived.stderr)
    );
    let stdout = String::from_utf8_lossy(&archived.stdout);
    let ghost_ref = stdout
        .split_whitespace()
        .find(|t| t.starts_with("refs/sharbh/ghost/flow-ghost-wt-"))
        .ok_or("ghost ref missing from cleanup output")?;
    let files = fix.git(&["ls-tree", "-r", "--name-only", ghost_ref])?;
    assert!(files.lines().any(|l| l == "wip.txt"), "{files}");
    assert!(!wt_path.exists());
    Ok(())
}

fn make_row(id: u64, slug: &str) -> QueueRow {
    QueueRow {
        queue_id: id,
        slug: slug.to_owned(),
        head_oid: format!("{id:040x}"),
        target_branch: "main".to_owned(),
        state: "Queued".to_owned(),
        enqueued_epoch: 100,
        updated_epoch: 100,
        note: "pending".to_owned(),
    }
}

#[test]
fn changelog_fragment_folding_and_idempotency() -> TestResult {
    let fix = TempGitFixture::new("frag")?;
    let changelog = fix.repo.join("CHANGELOG.md");
    fs::write(
        &changelog,
        "# Changelog\n\n## [Unreleased]\n\n### Added\n\n* Existing entry.\n\n## [0.0.1]\n\n### Added\n\n* Initial.\n",
    )?;
    let frag_dir = fix.repo.join(CHANGELOG_DIR);
    fs::create_dir_all(&frag_dir)?;
    fs::write(frag_dir.join("README.md"), "# Fragment instructions\n")?;
    fs::write(
        frag_dir.join("01-added.md"),
        "- Existing entry.\n- New added entry.\n",
    )?;
    fs::write(
        frag_dir.join("02-fixed.md"),
        "section: Fixed\n* Fixed race condition.\n",
    )?;

    // Dry-run reports changes without modifying files.
    let dry = fold_changelog_fragments(&fix.repo, true)?;
    assert_eq!(dry.fragments_folded, 2);
    assert_eq!(dry.bullets_added, 2);
    assert_eq!(dry.files_removed, 0);
    assert!(frag_dir.join("01-added.md").is_file());

    // Real fold inserts deduplicated bullets, creates missing ### Fixed, removes fragments, keeps README.md.
    let folded = fold_changelog_fragments(&fix.repo, false)?;
    assert_eq!(folded.fragments_folded, 2);
    assert_eq!(folded.bullets_added, 2);
    assert_eq!(folded.files_removed, 2);
    assert!(frag_dir.join("README.md").is_file());
    assert!(!frag_dir.join("01-added.md").exists());
    assert!(!frag_dir.join("02-fixed.md").exists());

    let updated = fs::read_to_string(&changelog)?;
    assert_eq!(updated.matches("* Existing entry.").count(), 1);
    assert!(updated.contains("* New added entry."));
    assert!(updated.contains("### Fixed"));
    assert!(updated.contains("* Fixed race condition."));

    // Second run is a no-op.
    let again = fold_changelog_fragments(&fix.repo, false)?;
    assert_eq!(again.fragments_folded, 0);
    assert_eq!(again.bullets_added, 0);
    assert_eq!(again.files_removed, 0);

    // Reject conflict markers.
    fs::write(
        frag_dir.join("03-bad.md"),
        "<<<<<<< HEAD\n* bad\n=======\n* worse\n>>>>>>> branch\n",
    )?;
    assert!(fold_changelog_fragments(&fix.repo, false).is_err());
    Ok(())
}

#[test]
fn changelog_fold_rejects_header_metadata_bullets_and_prose() -> TestResult {
    let fix = TempGitFixture::new("fraghdr")?;
    let changelog = fix.repo.join("CHANGELOG.md");
    let original = "# Changelog\n\n## [Unreleased]\n\n### Added\n\n* Existing entry.\n";
    fs::write(&changelog, original)?;
    let frag_dir = fix.repo.join(CHANGELOG_DIR);
    fs::create_dir_all(&frag_dir)?;
    let bad = frag_dir.join("01-header.md");
    let bad_text =
        "# t\n\n* **Author:** X\n* **Version:** 0.0.1\n\nSummary prose.\n\n* Real entry.\n";
    fs::write(&bad, bad_text)?;

    // Doc-header bullets fail closed in dry-run and real mode; nothing changes on disk.
    let dry = fold_changelog_fragments(&fix.repo, true);
    assert!(dry.is_err(), "header bullets folded without error: {dry:?}");
    let msg = dry.err().unwrap_or_default();
    assert!(
        msg.contains("01-header.md"),
        "error names the fragment: {msg}"
    );
    assert!(msg.contains("line 3"), "error names the line: {msg}");
    assert!(
        msg.contains("**Author:**"),
        "error shows the line text: {msg}"
    );
    assert!(fold_changelog_fragments(&fix.repo, false).is_err());
    assert_eq!(fs::read_to_string(&changelog)?, original);
    assert_eq!(fs::read_to_string(&bad)?, bad_text);

    // Prose that is neither a heading, a section line, nor a bullet fails closed.
    fs::write(&bad, "# t\n\nSummary prose.\n\n* Real entry.\n")?;
    let prose = fold_changelog_fragments(&fix.repo, true);
    assert!(prose.is_err(), "prose line folded without error: {prose:?}");
    let msg = prose.err().unwrap_or_default();
    assert!(
        msg.contains("line 3") && msg.contains("Summary prose."),
        "{msg}"
    );
    assert_eq!(fs::read_to_string(&changelog)?, original);

    // A valid fragment with a heading and a section line still folds.
    fs::write(&bad, "# t\n\nsection: Fixed\n\n* Real entry.\n")?;
    let folded = fold_changelog_fragments(&fix.repo, false)?;
    assert_eq!(folded.fragments_folded, 1);
    assert_eq!(folded.bullets_added, 1);
    let updated = fs::read_to_string(&changelog)?;
    assert!(updated.contains("### Fixed"));
    assert!(updated.contains("* Real entry."));
    assert!(!updated.contains("**Author:**"));
    assert!(!updated.contains("Summary prose."));
    Ok(())
}

#[test]
fn bisect_batch_isolates_culprit_halts_on_toolchain_and_detects_interaction() {
    let rows = vec![
        make_row(1, "a"),
        make_row(2, "b"),
        make_row(3, "c"),
        make_row(4, "d"),
    ];

    // 1. Single culprit isolated cleanly.
    let out = bisect_batch(&rows, 4, &mut |subset| {
        if subset.iter().any(|r| r.slug == "c") {
            Err(FailureAttribution::CodeDefect)
        } else {
            Ok("tip-ok".to_owned())
        }
    });
    match out {
        BisectOutcome::Partial {
            passed,
            culprits,
            interaction_conflicts,
            ..
        } => {
            let p: Vec<&str> = passed.iter().map(|r| r.slug.as_str()).collect();
            let c: Vec<&str> = culprits.iter().map(|r| r.slug.as_str()).collect();
            assert_eq!(p, vec!["a", "b", "d"]);
            assert_eq!(c, vec!["c"]);
            assert!(interaction_conflicts.is_empty());
        }
        other => panic!("expected Partial, got {other:?}"),
    }

    // 2. Non-CodeDefect halts immediately without rejecting items.
    let halt = bisect_batch(&rows, 4, &mut |_subset| {
        Err(FailureAttribution::ToolchainFault)
    });
    assert!(matches!(
        halt,
        BisectOutcome::Halted {
            attribution: FailureAttribution::ToolchainFault,
            ref untouched,
        } if untouched.len() == 4
    ));

    // 3. Interaction conflict: both halves pass solo, combined batch fails.
    let pair = vec![make_row(1, "x"), make_row(2, "y")];
    let interact = bisect_batch(&pair, 4, &mut |subset| {
        if subset.len() == 2 {
            Err(FailureAttribution::CodeDefect)
        } else {
            Ok("solo-ok".to_owned())
        }
    });
    match interact {
        BisectOutcome::Partial {
            passed,
            culprits,
            interaction_conflicts,
            ..
        } => {
            assert!(passed.is_empty());
            assert!(culprits.is_empty());
            assert_eq!(interaction_conflicts.len(), 2);
        }
        other => panic!("expected interaction Partial, got {other:?}"),
    }
}

#[test]
fn pre_push_and_ref_transaction_guards() -> TestResult {
    let fix = TempGitFixture::new("guards")?;
    let base_oid = fix.git(&["rev-parse", "HEAD"])?;
    fix.git(&["checkout", "-b", "side"])?;
    fs::write(fix.repo.join("side.txt"), "side\n")?;
    fix.git(&["add", "side.txt"])?;
    fix.git(&["commit", "-m", "feat: side"])?;
    let side_oid = fix.git(&["rev-parse", "HEAD"])?;
    fix.git(&["checkout", "main"])?;
    fs::write(fix.repo.join("main.txt"), "main\n")?;
    fix.git(&["add", "main.txt"])?;
    fix.git(&["commit", "-m", "feat: main"])?;
    let main_oid = fix.git(&["rev-parse", "HEAD"])?;

    let zeros = "0".repeat(40);
    // Deletion of refs/heads/main blocked.
    let del_line = format!("(delete) {zeros} refs/heads/main {main_oid}\n");
    assert!(check_pre_push(&fix.repo, &del_line).is_err());

    // Non-FF push to refs/heads/main blocked.
    let non_ff_line = format!("refs/heads/side {side_oid} refs/heads/main {main_oid}\n");
    assert!(check_pre_push(&fix.repo, &non_ff_line).is_err());

    // Phase 2 warn-window (default unset) warns but permits a clean fast-forward push to main.
    let ff_line = format!("refs/heads/main {main_oid} refs/heads/main {base_oid}\n");
    assert!(
        check_pre_push_with(
            &fix.repo,
            &ff_line,
            |_| None,
            |_| Err("no staging ref yet".to_owned()),
            |_, _| Err("gh offline".to_owned())
        )
        .is_ok()
    );

    // With SRX_STAGING_PRE_PUSH=enforce, unverified fast-forward push fails closed.
    let enforce_env = |k: &str| (k == "SRX_STAGING_PRE_PUSH").then(|| "enforce".to_owned());
    assert!(
        check_pre_push_with(
            &fix.repo,
            &ff_line,
            enforce_env,
            |_| Err("no staging ref".to_owned()),
            |_, _| Err("gh offline".to_owned())
        )
        .is_err()
    );

    // Non-main ref deletion allowed.
    let other_del = format!("(delete) {zeros} refs/heads/feature {side_oid}\n");
    assert!(check_pre_push(&fix.repo, &other_del).is_ok());

    // Legacy local staging refs are unconditionally blocked from push.
    let staging_push = format!("refs/refinery/staging/foo {side_oid} refs/heads/main {main_oid}\n");
    assert!(check_pre_push(&fix.repo, &staging_push).is_err());
    let staging_dst = format!("refs/heads/main {main_oid} refs/refinery/staging/foo {base_oid}\n");
    assert!(check_pre_push(&fix.repo, &staging_dst).is_err());
    let legacy_refinery =
        format!("refs/heads/refinery/verified {side_oid} refs/heads/main {main_oid}\n");
    assert!(check_pre_push(&fix.repo, &legacy_refinery).is_err());

    // refs/heads/refinery/verified requires SRX_STAGE_PUSH=1 or held lock.
    let stage_dst = format!(
        "refs/heads/refinery/verified {main_oid} refs/heads/refinery/verified {base_oid}\n"
    );
    assert!(
        check_pre_push_with(
            &fix.repo,
            &stage_dst,
            |_| None,
            |_| Err("unused".into()),
            |_, _| Err("unused".into())
        )
        .is_err()
    );
    assert!(
        check_pre_push_with(
            &fix.repo,
            &stage_dst,
            |k| (k == "SRX_STAGE_PUSH").then(|| "1".to_owned()),
            |_| Err("unused".into()),
            |_, _| Err("unused".into())
        )
        .is_ok()
    );

    // Legacy staging push blocked even with SRX_STAGE_PUSH=1.
    assert!(
        check_pre_push_with(
            &fix.repo,
            &staging_dst,
            |k| (k == "SRX_STAGE_PUSH").then(|| "1".to_owned()),
            |_| Err("unused".into()),
            |_, _| Err("unused".into())
        )
        .is_err()
    );

    // Validated CiTier 1 push matching (tree_oid, base_oid) succeeds.
    let ok_checks = r#"{"check_runs":[{"name":"ubuntu-latest","status":"completed","conclusion":"success"},{"name":"supply-chain","status":"completed","conclusion":"success"},{"name":"android-native-check","status":"completed","conclusion":"skipped"}]}"#;
    assert!(
        check_pre_push_with(
            &fix.repo,
            &ff_line,
            enforce_env,
            |_| Ok(main_oid.clone()),
            |_, _| Ok(ok_checks.to_owned())
        )
        .is_ok()
    );

    // Mismatched tree_oid fails closed.
    assert!(
        check_pre_push_with(
            &fix.repo,
            &ff_line,
            enforce_env,
            |_| Ok(side_oid.clone()),
            |_, _| Ok(ok_checks.to_owned())
        )
        .is_err()
    );

    // Mismatched base_oid fails closed.
    let bad_base = format!("refs/heads/main {main_oid} refs/heads/main {side_oid}\n");
    assert!(
        check_pre_push_with(
            &fix.repo,
            &bad_base,
            enforce_env,
            |_| Ok(main_oid.clone()),
            |_, _| Ok(ok_checks.to_owned())
        )
        .is_err()
    );

    // gh failure fails closed.
    assert!(
        check_pre_push_with(
            &fix.repo,
            &ff_line,
            enforce_env,
            |_| Ok(main_oid.clone()),
            |_, _| Err("gh offline".to_owned())
        )
        .is_err()
    );

    // Check-runs edge cases including multi-page pagination.
    let paged_ok = concat!(
        r#"{"check_runs":[{"name":"ubuntu-latest","status":"completed","conclusion":"success"}]}"#,
        "\n",
        r#"{"check_runs":[{"name":"supply-chain","status":"completed","conclusion":"success"}]}"#
    );
    assert!(evaluate_check_runs_json(paged_ok).is_ok());
    assert!(
        evaluate_check_runs_json(
            r#"{"check_runs":[{"name":"ubuntu-latest","status":"completed","conclusion":"success"}]}"#
        )
        .is_err()
    );
    assert!(
        evaluate_check_runs_json(
            r#"{"check_runs":[{"name":"ubuntu-latest","status":"completed","conclusion":"success"},{"name":"supply-chain","status":"completed","conclusion":"success"},{"name":"custom-job","status":"completed","conclusion":"skipped"}]}"#
        )
        .is_err()
    );
    assert!(
        evaluate_check_runs_json(
            r#"{"check_runs":[{"name":"ubuntu-latest","status":"in_progress","conclusion":null},{"name":"supply-chain","status":"completed","conclusion":"success"}]}"#
        )
        .is_err()
    );
    assert!(
        evaluate_check_runs_json(
            r#"{"check_runs":[{"name":"ubuntu-latest","status":"completed","conclusion":"failure"},{"name":"supply-chain","status":"completed","conclusion":"success"}]}"#
        )
        .is_err()
    );

    // Cleanup of legacy staging verified ref removes stale ref cleanly.
    fix.git(&["update-ref", LEGACY_VERIFIED_REF, &main_oid])?;
    cleanup_legacy_verified_ref(&fix.repo);
    assert!(
        fix.git(&["rev-parse", "--verify", LEGACY_VERIFIED_REF])
            .is_err()
    );

    // reference-transaction blocks main deletion only in prepared phase.
    let tx_del = format!("{main_oid} {zeros} refs/heads/main\n");
    assert!(check_ref_transaction("prepared", &tx_del).is_err());
    assert!(check_ref_transaction("committed", &tx_del).is_ok());
    assert!(check_ref_transaction("aborted", &tx_del).is_ok());
    let tx_upd = format!("{base_oid} {main_oid} refs/heads/main\n");
    assert!(check_ref_transaction("prepared", &tx_upd).is_ok());
    Ok(())
}

#[test]
fn end_to_end_step_folds_changelog_and_advances_verified_ref() -> TestResult {
    let fix = TempGitFixture::new("e2e-fold")?;
    let wt_root_str = fix.wt_root.to_string_lossy().into_owned();
    if wt_root_str.starts_with("/tmp") || wt_root_str.starts_with("/private/tmp") {
        return Ok(());
    }

    fs::write(
        fix.repo.join("CHANGELOG.md"),
        "# Changelog\n\n## [Unreleased]\n\n### Added\n\n* Base item.\n",
    )?;
    fix.git(&["add", "CHANGELOG.md"])?;
    fix.git(&["commit", "-m", "docs: add base changelog"])?;

    let bin = env!("CARGO_BIN_EXE_srx-flow");
    let run_bin = |args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new(bin)
            .env("SRX_WORKTREE_ROOT", &fix.wt_root)
            .args(args)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "srx-flow {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };

    let repo_s = fix.repo.to_string_lossy().into_owned();
    let wt_out = run_bin(&[
        "start", "frag-wt", "--base", "main", "--owner", "worker-1", "--repo", &repo_s,
    ])?;
    let wt_path = PathBuf::from(&wt_out);
    fs::create_dir_all(wt_path.join(CHANGELOG_DIR))?;
    fs::write(
        wt_path.join(CHANGELOG_DIR).join("demo.md"),
        "- Added demo feature via Refinery.\n",
    )?;
    let wt_str = wt_path.to_string_lossy().into_owned();
    let add_out = Command::new("git")
        .args(["-C", &wt_str, "add", "CHANGELOG.d/demo.md"])
        .output()?;
    assert!(add_out.status.success());
    let commit_out = Command::new("git")
        .args([
            "-C",
            &wt_str,
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "feat: add demo fragment",
        ])
        .output()?;
    assert!(commit_out.status.success());

    let _ = run_bin(&["enqueue", "frag-wt", "--target", "main", "--repo", &repo_s])?;
    let step_out = run_bin(&[
        "step",
        "--max-batch",
        "4",
        "--max-bisect-depth",
        "3",
        "--verify-cmd",
        "test -f CHANGELOG.md && test ! -f CHANGELOG.d/demo.md",
        "--repo",
        &repo_s,
    ])?;
    assert!(step_out.contains("landed=1"));
    assert!(step_out.contains("attribution=Ok"));

    let verified = fix.git(&["rev-parse", VERIFIED_REF])?;
    let changelog_at_tip = fix.git(&["show", &format!("{verified}:CHANGELOG.md")])?;
    assert!(changelog_at_tip.contains("* Added demo feature via Refinery."));

    let tree_files = fix.git(&["ls-tree", "-r", "--name-only", &verified])?;
    assert!(!tree_files.lines().any(|l| l == "CHANGELOG.d/demo.md"));

    // Stage worktree must be cleaned up automatically.
    assert!(!fix.wt_root.join(STAGE_WORKTREE_NAME).exists());

    let _ = run_bin(&["cleanup", "frag-wt", "--repo", &repo_s])?;
    Ok(())
}

#[test]
fn step_lands_every_commit_of_a_diverged_multi_commit_worktree() -> TestResult {
    let fix = TempGitFixture::new("e2e-range")?;
    let wt_root_str = fix.wt_root.to_string_lossy().into_owned();
    if wt_root_str.starts_with("/tmp") || wt_root_str.starts_with("/private/tmp") {
        return Ok(());
    }

    let bin = env!("CARGO_BIN_EXE_srx-flow");
    let run_bin = |args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new(bin)
            .env("SRX_WORKTREE_ROOT", &fix.wt_root)
            .args(args)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "srx-flow {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };
    let commit_file = |wt: &Path, name: &str| -> TestResult {
        fs::write(wt.join(name), format!("{name}\n"))?;
        let wt_str = wt.to_string_lossy().into_owned();
        let add_out = Command::new("git")
            .args(["-C", &wt_str, "add", name])
            .output()?;
        assert!(add_out.status.success(), "git add {name} failed");
        let subject = format!("feat: add {name}");
        let commit_out = Command::new("git")
            .args([
                "-C",
                &wt_str,
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                &subject,
            ])
            .output()?;
        assert!(commit_out.status.success(), "git commit {name} failed");
        Ok(())
    };

    // wt-a carries one commit; wt-b carries two commits. Both branch from main.
    let repo_s = fix.repo.to_string_lossy().into_owned();
    let wt_a = PathBuf::from(run_bin(&[
        "start", "wt-a", "--base", "main", "--owner", "worker-a", "--repo", &repo_s,
    ])?);
    let wt_b = PathBuf::from(run_bin(&[
        "start", "wt-b", "--base", "main", "--owner", "worker-b", "--repo", &repo_s,
    ])?);
    commit_file(&wt_a, "a.txt")?;
    commit_file(&wt_b, "b1.txt")?;
    commit_file(&wt_b, "b2.txt")?;

    let _ = run_bin(&["enqueue", "wt-a", "--target", "main", "--repo", &repo_s])?;
    let _ = run_bin(&["enqueue", "wt-b", "--target", "main", "--repo", &repo_s])?;
    let step_out = run_bin(&["step", "--max-batch", "4", "--repo", &repo_s])?;
    assert!(step_out.contains("landed=2"), "step output: {step_out}");
    assert!(
        step_out.contains("attribution=Ok"),
        "step output: {step_out}"
    );

    // After wt-a lands by fast-forward, wt-b diverges from the stage tip and must be
    // cherry-picked as a range. Every commit after the merge base must reach the verified tip.
    let tree_files = fix.git(&["ls-tree", "-r", "--name-only", VERIFIED_REF])?;
    for name in ["a.txt", "b1.txt", "b2.txt"] {
        assert!(
            tree_files.lines().any(|l| l == name),
            "{name} missing from verified tree: {tree_files}"
        );
    }
    let range = format!("main..{VERIFIED_REF}");
    let subjects = fix.git(&["log", "--reverse", "--format=%s", &range])?;
    assert_eq!(
        subjects.lines().collect::<Vec<_>>(),
        ["feat: add a.txt", "feat: add b1.txt", "feat: add b2.txt"],
        "verified tip must carry every worktree commit in order"
    );

    assert!(!fix.wt_root.join(STAGE_WORKTREE_NAME).exists());
    let _ = run_bin(&["cleanup", "wt-a", "--repo", &repo_s])?;
    let _ = run_bin(&["cleanup", "wt-b", "--repo", &repo_s])?;
    Ok(())
}

#[test]
fn secret_redaction_and_build_env_isolation() -> TestResult {
    let raw = "tok=ghp_abc123456 auth='Bearer eyJhbGci.xyz' key=sk-ant-999 aws=AKIAIOSFODNN7EXAMPLE disk-error ok";
    let redacted = redact_secrets(raw);
    assert!(redacted.contains("ghp_[REDACTED]"));
    assert!(redacted.contains("Bearer [REDACTED]"));
    assert!(redacted.contains("sk-ant-[REDACTED]"));
    assert!(redacted.contains("AKIA[REDACTED]"));
    assert!(!redacted.contains("abc123456"));
    assert!(!redacted.contains("eyJhbGci.xyz"));
    assert!(!redacted.contains("999"));
    assert!(!redacted.contains("IOSFODNN7EXAMPLE"));
    assert!(redacted.contains("disk-error ok"));

    let fix = TempGitFixture::new("env-iso")?;
    let stage = fix.wt_root.join(STAGE_WORKTREE_NAME);
    let vars = build_env_for_stage(&fix.wt_root, &stage);
    let expected_target = fix
        .wt_root
        .join(REFINERY_TARGET_DIR_NAME)
        .to_string_lossy()
        .into_owned();
    assert!(
        vars.iter()
            .any(|(k, v)| k == "CARGO_TARGET_DIR" && v == &expected_target)
    );
    assert!(
        vars.iter()
            .any(|(k, v)| k == "CARGO_INCREMENTAL" && v == "0")
    );
    Ok(())
}

#[test]
fn promote_manifest_deterministic_sha256_and_json() -> TestResult {
    let fix = TempGitFixture::new("promote")?;
    let base_oid = fix.git(&["rev-parse", "HEAD"])?;
    fix.git(&["update-ref", "refs/remotes/origin/main", &base_oid])?;

    fs::write(
        fix.repo.join("CHANGELOG.md"),
        "# Changelog\n\n## [Unreleased]\n\n* Ready.\n",
    )?;
    fix.git(&["add", "CHANGELOG.md"])?;
    fix.git(&["commit", "-m", "feat: ready batch"])?;
    let tip = fix.git(&["rev-parse", "HEAD"])?;
    fix.git(&["update-ref", VERIFIED_REF, &tip])?;

    let text1 = promote_manifest(&fix.repo, false)?;
    let text2 = promote_manifest(&fix.repo, false)?;
    assert_eq!(text1, text2);
    let sha_line = text1
        .lines()
        .find(|l| l.trim_start().starts_with("manifest_sha256:"))
        .ok_or("missing manifest_sha256 line")?;
    let hex = sha_line
        .split(':')
        .nth(1)
        .map(str::trim)
        .ok_or("missing sha256 value")?;
    assert_eq!(hex.len(), 64);
    assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));

    let json = promote_manifest(&fix.repo, true)?;
    assert!(json.contains("\"manifest_sha256\":\""));
    assert!(json.contains("\"tree_oid\":\""));
    assert!(json.contains("\"head_oid\":\""));
    assert!(json.contains(hex));
    assert!(text1.contains("Signed-off-by:"));
    assert!(text1.contains(&format!("Refinery-Attestation: sha256:{hex}")));
    assert!(!text1.contains("git push origin refs/refinery/staging/verified:main"));
    assert!(!text1.contains("git push origin refs/heads/refinery/verified:main"));
    assert!(text1.contains("git commit-tree"));
    Ok(())
}

#[test]
fn check_deps_detects_cargo_manifest_changes() -> TestResult {
    let fix = TempGitFixture::new("deps")?;
    let base_oid = fix.git(&["rev-parse", "HEAD"])?;

    fs::write(fix.repo.join("notes.md"), "# Notes\n")?;
    fix.git(&["add", "notes.md"])?;
    fix.git(&["commit", "-m", "docs: notes"])?;
    assert!(!touches_dependency_manifests(&fix.repo, &base_oid));
    let clean_msg = check_dependency_lane(&fix.repo, &base_oid, false)
        .map_err(|a| format!("unexpected failure: {a}"))?;
    assert!(clean_msg.contains("clean"));

    fs::write(
        fix.repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.0.1\"\n",
    )?;
    fix.git(&["add", "Cargo.toml"])?;
    fix.git(&["commit", "-m", "chore: add Cargo.toml"])?;
    assert!(touches_dependency_manifests(&fix.repo, &base_oid));
    let skip_msg = check_dependency_lane(&fix.repo, &base_oid, false)
        .map_err(|a| format!("unexpected failure: {a}"))?;
    assert!(skip_msg.contains("skipped"));
    Ok(())
}

#[test]
fn json_rejects_duplicate_keys() -> TestResult {
    let ok = parse_json("{\"a\":1,\"b\":[true,\"ok\"]}")?;
    assert_eq!(ok.get_i64("a"), Some(1));
    assert!(parse_json("{\"dup\":1,\"dup\":2}").is_err());
    assert!(parse_json("{\"nested\":{\"x\":1,\"x\":2}}").is_err());
    Ok(())
}

#[test]
fn doors_render_check_orphan_and_preserves_hand_authored_skills() -> TestResult {
    let fix = TempGitFixture::new("doors")?;
    let src_dir = fix.repo.join(DOOR_SOURCES_DIR);
    fs::create_dir_all(&src_dir)?;

    // Hand-authored skills must remain untouched.
    let hand_dir = fix.repo.join(".agents/skills/worktree-commit");
    fs::create_dir_all(&hand_dir)?;
    let hand_skill = hand_dir.join("SKILL.md");
    fs::write(&hand_skill, "# Hand Authored\n")?;
    let research_dir = fix.repo.join(".agents/skills/research");
    fs::create_dir_all(&research_dir)?;
    let research_skill = research_dir.join("SKILL.md");
    fs::write(&research_skill, "# Research Skill\n")?;

    // Canonical rule and hooks sources.
    let rules_path = fix.repo.join(CANONICAL_RULE_PATH);
    fs::create_dir_all(rules_path.parent().ok_or("no rule parent")?)?;
    fs::write(&rules_path, "# Canonical Rules\n\nFollow MIT rules.\n")?;
    let hooks_path = fix.repo.join(CANONICAL_HOOKS_PATH);
    fs::write(
        &hooks_path,
        "sharbh-flow:\n  PreToolUse:\n    - matcher: \"run_command\"\n      hooks:\n        - type: command\n          command: \"srx-flow hook-guard --runtime antigravity\"\n",
    )?;

    fs::write(
        src_dir.join("alpha.md"),
        "---\ndescription: Run alpha checks.\nmanual: true\n---\n\nRun check for $ARGUMENTS.\n",
    )?;

    // 6 door outputs + 4 rule outputs (incl. GEMINI.md) + 2 mirrored skills + 4 hook outputs = 16.
    let touched = render_doors(&fix.repo, false)?;
    assert_eq!(touched.len(), 16);
    assert!(check_doors(&fix.repo)?.is_empty());

    // Verify canonical rules projection.
    assert_eq!(
        fs::read_to_string(fix.repo.join("AGENTS.md"))?,
        "# Canonical Rules\n\nFollow MIT rules.\n"
    );
    assert_eq!(
        fs::read_to_string(fix.repo.join("GEMINI.md"))?,
        "# Canonical Rules\n\nFollow MIT rules.\n"
    );
    assert_eq!(
        fs::read_to_string(fix.repo.join(".claude/rules/sharbh.md"))?,
        "# Canonical Rules\n\nFollow MIT rules.\n"
    );
    // Verify mirrored hand-authored skills under .claude/skills/.
    assert_eq!(
        fs::read_to_string(fix.repo.join(".claude/skills/worktree-commit/SKILL.md"))?,
        "# Hand Authored\n"
    );
    assert_eq!(
        fs::read_to_string(fix.repo.join(".claude/skills/research/SKILL.md"))?,
        "# Research Skill\n"
    );
    let cursor_rule = fs::read_to_string(fix.repo.join(".cursor/rules/sharbh.mdc"))?;
    assert!(cursor_rule.contains("alwaysApply: true"));
    assert!(cursor_rule.contains("# Canonical Rules"));

    // Verify generated hook JSON files parse cleanly.
    for rel in [
        ".claude/settings.json",
        ".gemini/settings.json",
        ".codex/hooks.json",
        ".cursor/hooks.json",
    ] {
        let raw = fs::read_to_string(fix.repo.join(rel))?;
        let _ = parse_json(&raw)?;
    }

    // Verify runtime-specific argument substitution and Codex policy.
    let skill = fs::read_to_string(fix.repo.join(".agents/skills/alpha/SKILL.md"))?;
    assert!(skill.contains("disable-model-invocation: true"));
    assert!(skill.contains("<argument>"));
    assert!(skill.contains(GENERATED_MARKER));
    let policy = fs::read_to_string(fix.repo.join(".agents/skills/alpha/agents/openai.yaml"))?;
    assert!(policy.contains("allow_implicit_invocation: false"));
    let gemini = fs::read_to_string(fix.repo.join(".gemini/commands/alpha.toml"))?;
    assert!(gemini.contains("{{args}}"));
    let cursor = fs::read_to_string(fix.repo.join(".cursor/commands/alpha.md"))?;
    assert!(cursor.contains("<argument>"));
    let claude = fs::read_to_string(fix.repo.join(".claude/commands/alpha.md"))?;
    assert!(claude.contains("$ARGUMENTS"));

    // Drift detection catches manual edits to doors, rules, and hooks.
    fs::write(fix.repo.join(".claude/commands/alpha.md"), "drifted\n")?;
    assert!(!check_doors(&fix.repo)?.is_empty());
    let _ = render_doors(&fix.repo, false)?;
    assert!(check_doors(&fix.repo)?.is_empty());

    fs::write(fix.repo.join("AGENTS.md"), "drifted\n")?;
    assert!(!check_doors(&fix.repo)?.is_empty());
    let _ = render_doors(&fix.repo, false)?;
    assert!(check_doors(&fix.repo)?.is_empty());

    fs::write(fix.repo.join("GEMINI.md"), "drifted\n")?;
    assert!(!check_doors(&fix.repo)?.is_empty());
    let _ = render_doors(&fix.repo, false)?;
    assert!(check_doors(&fix.repo)?.is_empty());

    fs::write(
        fix.repo.join(".claude/skills/worktree-commit/SKILL.md"),
        "drifted\n",
    )?;
    assert!(!check_doors(&fix.repo)?.is_empty());
    let _ = render_doors(&fix.repo, false)?;
    assert!(check_doors(&fix.repo)?.is_empty());

    fs::write(fix.repo.join(".claude/settings.json"), "{}\n")?;
    assert!(!check_doors(&fix.repo)?.is_empty());
    let _ = render_doors(&fix.repo, false)?;
    assert!(check_doors(&fix.repo)?.is_empty());

    // Orphan detection flags stale generated files, while ignoring hand-authored skills.
    let stale_cmd = fix.repo.join(".cursor/commands/stale.md");
    fs::write(&stale_cmd, "stale\n")?;
    let stale_rule = fix.repo.join(".claude/rules/old.md");
    fs::write(&stale_rule, "old rule\n")?;
    let stale_claude_skill_dir = fix.repo.join(".claude/skills/obsolete");
    fs::create_dir_all(&stale_claude_skill_dir)?;
    fs::write(stale_claude_skill_dir.join("SKILL.md"), "old skill\n")?;
    let stale_skill_dir = fix.repo.join(".agents/skills/old-door");
    fs::create_dir_all(&stale_skill_dir)?;
    fs::write(
        stale_skill_dir.join("SKILL.md"),
        format!("old\n{GENERATED_MARKER}\n"),
    )?;
    let issues = check_doors(&fix.repo)?;
    assert!(issues.iter().any(|i| i.contains("stale.md")));
    assert!(issues.iter().any(|i| i.contains(".claude/rules/old.md")));
    assert!(
        issues
            .iter()
            .any(|i| i.contains(".claude/skills/obsolete/SKILL.md"))
    );
    assert!(issues.iter().any(|i| i.contains("old-door")));
    assert!(!issues.iter().any(|i| i.contains("worktree-commit")));
    assert!(!issues.iter().any(|i| i.contains("research")));

    let _ = render_doors(&fix.repo, false)?;
    assert!(!stale_cmd.exists());
    assert!(!stale_rule.exists());
    assert!(!stale_claude_skill_dir.exists());
    assert!(!stale_skill_dir.exists());
    assert_eq!(fs::read_to_string(&hand_skill)?, "# Hand Authored\n");
    assert_eq!(fs::read_to_string(&research_skill)?, "# Research Skill\n");

    // Legacy templates/doors directory is flagged.
    let legacy = fix.repo.join(LEGACY_DOOR_SOURCES_DIR);
    fs::create_dir_all(&legacy)?;
    assert!(
        check_doors(&fix.repo)?
            .iter()
            .any(|i| i.contains(LEGACY_DOOR_SOURCES_DIR))
    );
    fs::remove_dir_all(&legacy)?;

    // Reject oversized doors and forbidden tokens.
    let big = format!(
        "---\ndescription: Too large.\n---\n\n{}\n",
        "x".repeat(3600)
    );
    fs::write(src_dir.join("big.md"), big)?;
    assert!(render_doors(&fix.repo, true).is_err());
    fs::remove_file(src_dir.join("big.md"))?;

    fs::write(
        src_dir.join("bad.md"),
        "---\ndescription: Uses forbidden tool.\n---\n\nRun uv run foo.\n",
    )?;
    assert!(render_doors(&fix.repo, true).is_err());
    fs::remove_file(src_dir.join("bad.md"))?;

    fs::write(
        src_dir.join("ste.md"),
        "---\ndescription: Ensure clean state.\n---\n\nLeverage tools.\n",
    )?;
    assert!(render_doors(&fix.repo, true).is_err());
    Ok(())
}

#[test]
fn flw_swm_01_twelve_doors_disable_model_invocation_and_hook_guard() -> TestResult {
    let fix = TempGitFixture::new("flw-swm-01")?;
    let src_dir = fix.repo.join(DOOR_SOURCES_DIR);
    fs::create_dir_all(&src_dir)?;

    let rules_path = fix.repo.join(CANONICAL_RULE_PATH);
    fs::create_dir_all(rules_path.parent().ok_or("no rule parent")?)?;
    fs::write(&rules_path, "# Canonical Rules\n\nFollow MIT rules.\n")?;
    let hooks_path = fix.repo.join(CANONICAL_HOOKS_PATH);
    fs::write(
        &hooks_path,
        "sharbh-flow:\n  PreToolUse:\n    - matcher: \"run_command\"\n      hooks:\n        - type: command\n          command: \"srx-flow hook-guard --runtime antigravity\"\n",
    )?;

    let stems = [
        "brainstorm",
        "fix",
        "hyperplan",
        "land",
        "map",
        "promote",
        "report",
        "review",
        "scout",
        "ship",
        "start",
        "triage",
    ];
    for stem in stems {
        fs::write(
            src_dir.join(format!("{stem}.md")),
            format!(
                "---\ndescription: Run {stem} workflow.\nmanual: true\n---\n\nRun {stem} for $ARGUMENTS.\n"
            ),
        )?;
    }

    // 12 doors x 6 outputs (SKILL.md + openai.yaml + 4 command dirs) + 4 rules + 4 hooks = 80.
    let touched = render_doors(&fix.repo, false)?;
    assert_eq!(touched.len(), 80);
    assert!(check_doors(&fix.repo)?.is_empty());

    for stem in stems {
        let skill = fs::read_to_string(fix.repo.join(format!(".agents/skills/{stem}/SKILL.md")))?;
        assert!(skill.contains("disable-model-invocation: true"));
        let policy = fs::read_to_string(
            fix.repo
                .join(format!(".agents/skills/{stem}/agents/openai.yaml")),
        )?;
        assert!(policy.contains("allow_implicit_invocation: false"));
    }

    // Planted fault 1: missing disable-model-invocation flag is caught.
    let hyperplan_skill = fix.repo.join(".agents/skills/hyperplan/SKILL.md");
    let stripped =
        fs::read_to_string(&hyperplan_skill)?.replace("disable-model-invocation: true\n", "");
    fs::write(&hyperplan_skill, stripped)?;
    assert!(!check_doors(&fix.repo)?.is_empty());
    let _ = render_doors(&fix.repo, false)?;
    assert!(check_doors(&fix.repo)?.is_empty());

    // Planted fault 2: legacy shell script hook in .agents/hooks.yaml is rejected.
    fs::write(
        &hooks_path,
        "sharbh-flow:\n  PreToolUse:\n    - matcher: \"run_command\"\n      hooks:\n        - type: command\n          command: \"./scripts/flow.sh hook-guard --runtime antigravity\"\n",
    )?;
    let err = check_doors(&fix.repo).err().ok_or("expected .sh error")?;
    assert!(
        err.contains("legacy shell script hook forbidden"),
        "unexpected error: {err}"
    );
    Ok(())
}

#[test]
fn report_prepare_validate_secret_scan_and_offline_file() -> TestResult {
    let fix = TempGitFixture::new("report")?;
    fs::write(fix.repo.join("VERSION"), "0.0.1\n")?;

    let bug_schema = report_schema("bug")?;
    assert!(bug_schema.len() <= 2048);
    let feat_schema = report_schema("feature")?;
    assert!(feat_schema.len() <= 2048);

    // Unmodified skeleton fails due to TODO placeholders.
    let bug_skel = prepare_report(&fix.repo, "bug", Some("cli"), Some("srx-flow"))?;
    assert!(validate_report(&fix.repo, &bug_skel).is_err());

    // Valid bug report with repo path gets redacted cleanly.
    let repo_str = fix.repo.to_string_lossy().into_owned();
    let (redacted, count) =
        redact_local_paths(&format!("error in {repo_str}/src/main.rs"), &fix.repo);
    assert!(count >= 1);
    assert!(redacted.contains("<REPO>/src/main.rs"));

    let valid_bug = format!(
        r#"{{
  "schema": "sharbh.report/v1",
  "title": "Sample parser defect",
  "surface": "cli",
  "symptom_kind": "wrong-result",
  "os": "macos aarch64",
  "version": "0.0.1",
  "git_head": "abc123456789",
  "crate": "srx-flow",
  "steps": ["Run command in {}", "Observe wrong exit code"],
  "expected": "Exit code 0",
  "actual": "Exit code 1",
  "diagnostics": "trace in {}/out.log"
}}"#,
        escape_json_str(&repo_str),
        escape_json_str(&repo_str)
    );
    let validated = validate_report(&fix.repo, &valid_bug)?;
    assert_eq!(validated.kind, "bug");
    assert!(validated.redactions >= 2);
    assert!(validated.rendered_body.contains("<REPO>/out.log"));
    assert_eq!(validated.body_sha256.len(), 64);

    // Secret scanner catches PEM, ghp_, sk-, and private email.
    assert!(!scan_secret_residue("-----BEGIN OPENSSH PRIVATE KEY-----").is_empty());
    assert!(!scan_secret_residue("token ghp_1234567890abcdef123456").is_empty());
    assert!(!scan_secret_residue("key sk-123456789012345678901234").is_empty());
    assert!(!scan_secret_residue("contact alice@company.internal").is_empty());
    assert!(scan_secret_residue("contact sarvex.jatasra@gmail.com or user@example.com").is_empty());

    let leaky_bug = valid_bug.replace("Exit code 1", "token ghp_supersecretvalue");
    assert!(validate_report(&fix.repo, &leaky_bug).is_err());

    // Digest mismatch fails closed.
    let out_dir = fix.base.join("offline-out");
    assert!(file_report(&fix.repo, &valid_bug, "0000", None, Some(&out_dir)).is_err());

    // Matching digest writes offline sanitized bundle with zero network.
    let filed = file_report(
        &fix.repo,
        &valid_bug,
        &validated.body_sha256,
        None,
        Some(&out_dir),
    )?;
    assert!(filed.contains("offline sanitized bundle"));
    let short = &validated.body_sha256[..12];
    assert!(out_dir.join(format!("report-{short}.md")).is_file());
    assert!(out_dir.join(format!("report-{short}.json")).is_file());

    // Feature report roundtrip.
    let feat_json = r#"{
  "schema": "sharbh.feature/v1",
  "title": "Add JSON schema check",
  "surface": "cli",
  "target_release": "v0.1.0",
  "problem": "Manual checks miss drift.",
  "proposal": "Add pure-Rust validator in srx-flow.",
  "license_impact": "Zero new crates (Apache-2.0 std-only).",
  "acceptance_criteria": ["Exits 0 on valid input", "Exits non-zero on invalid input"]
}"#;
    let feat = validate_report(&fix.repo, feat_json)?;
    assert_eq!(feat.kind, "feature");
    assert!(feat.title.starts_with("[feature]:"));
    assert!(feat.labels.is_empty());
    Ok(())
}

#[test]
fn issue_repo_url_parsing_and_secret_scan_on_comment() -> TestResult {
    assert_eq!(
        parse_github_remote("git@github.com:Tantrh/sharbh.git")?,
        "Tantrh/sharbh"
    );
    assert_eq!(
        parse_github_remote("https://github.com/Tantrh/sharbh.git")?,
        "Tantrh/sharbh"
    );
    assert_eq!(
        parse_github_remote("ssh://git@github.com/Tantrh/sharbh")?,
        "Tantrh/sharbh"
    );
    assert!(parse_github_remote("https://gitlab.com/group/repo.git").is_err());

    assert_eq!(
        prepare_comment_body("Keep fail-closed default.", CommentMode::Decision)?,
        "Decision: Keep fail-closed default."
    );
    assert!(
        prepare_comment_body("Use key sk-ant-api03-1234567890abcdef", CommentMode::Plain).is_err()
    );
    Ok(())
}

#[test]
fn prebuilt_freshness_detects_stale_source_edits() -> TestResult {
    let base = std::env::temp_dir().join(format!(
        "srx-flow-freshness-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let crate_dir = base.join("crates/srx-demo");
    let src_dir = crate_dir.join("src");
    let bin_path = base.join("bin/srx-demo");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(base.join("bin"))?;

    // Missing binary is not fresh.
    assert!(!is_prebuilt_fresh(&bin_path, &crate_dir));

    fs::write(
        crate_dir.join("Cargo.toml"),
        "[package]\nname = \"srx-demo\"\n",
    )?;
    fs::write(src_dir.join("lib.rs"), "pub fn v() -> u8 { 1 }\n")?;
    std::thread::sleep(std::time::Duration::from_millis(25));
    fs::write(&bin_path, b"bin")?;
    assert!(is_prebuilt_fresh(&bin_path, &crate_dir));

    std::thread::sleep(std::time::Duration::from_millis(25));
    fs::write(src_dir.join("lib.rs"), "pub fn v() -> u8 { 2 }\n")?;
    assert!(!is_prebuilt_fresh(&bin_path, &crate_dir));

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn canonical_doors_and_skills_enforce_apache2_core_license() -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let banned = [
        "core sharbh license stays `mit`",
        "core license stated as `mit`",
        "`mit` core license",
        "clean-room `mit` allowlist",
    ];

    let mut targets = Vec::new();
    for entry in fs::read_dir(root.join(".agents/doors"))? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            targets.push(path);
        }
    }
    for entry in fs::read_dir(root.join(".agents/skills"))? {
        let skill = entry?.path().join("SKILL.md");
        if skill.is_file() {
            targets.push(skill);
        }
    }
    let claude_design_refresh = root.join(".claude/skills/design-refresh/SKILL.md");
    if claude_design_refresh.is_file() {
        targets.push(claude_design_refresh);
    }

    for path in &targets {
        let text = fs::read_to_string(path)?;
        let lower = text.to_ascii_lowercase();
        for needle in banned {
            assert!(
                !lower.contains(needle),
                "stale MIT core-license rule '{needle}' in {}",
                path.display()
            );
        }
    }

    for rel in [
        ".agents/doors/brainstorm.md",
        ".agents/doors/scout.md",
        ".agents/skills/design-refresh/SKILL.md",
    ] {
        let text = fs::read_to_string(root.join(rel))?;
        assert!(
            text.contains("Apache-2.0"),
            "expected Apache-2.0 core license in {rel}"
        );
    }
    Ok(())
}

#[test]
fn rfc3339_parsing_and_claim_age_edge_cases() -> TestResult {
    use srx_flow::lock::{age_since_rfc3339_secs, parse_rfc3339_epoch_secs};

    let epoch_2000 = parse_rfc3339_epoch_secs("2000-02-29T00:00:00Z")?;
    assert_eq!(epoch_2000, 951_782_400);
    let epoch_2024 = parse_rfc3339_epoch_secs("2024-02-29T12:30:45Z")?;
    assert_eq!(
        parse_rfc3339_epoch_secs("2024-02-29T18:00:45.999+05:30")?,
        epoch_2024
    );
    assert_eq!(
        parse_rfc3339_epoch_secs("2024-02-29T07:00:45-05:30")?,
        epoch_2024
    );
    assert!(parse_rfc3339_epoch_secs("2025-02-29T00:00:00Z").is_err());
    assert!(parse_rfc3339_epoch_secs("2100-02-29T00:00:00Z").is_err());

    assert_eq!(
        age_since_rfc3339_secs("2024-02-29T12:30:45Z", epoch_2024 + 3600)?,
        3600
    );
    assert_eq!(
        age_since_rfc3339_secs("2024-02-29T12:30:45Z", epoch_2024 - 10)?,
        0
    );
    Ok(())
}

#[test]
fn guard_secret_redaction_scan_credentials_and_gh_semver() {
    use srx_flow::guard::{parse_gh_semver, scan_credentials};

    let pgp = "before\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----\nsk-live-1234567890";
    let redacted = redact_secrets(pgp);
    assert!(redacted.contains("[REDACTED PRIVATE KEY]"));
    assert!(redacted.contains("sk-live-[REDACTED]"));
    assert!(!redacted.contains("1234567890"));

    assert!(!scan_credentials(pgp).is_empty());
    assert!(scan_credentials("Signed-off-by: Alice <alice@company.internal>").is_empty());
    assert!(scan_credentials("let token = x;").is_empty());

    assert_eq!(
        parse_gh_semver("gh version 2.65.0 (2025-01-01)"),
        Some((2, 65, 0))
    );
    assert_eq!(parse_gh_semver("gh version 2.108.0-rc1"), Some((2, 108, 0)));
    assert_eq!(parse_gh_semver("invalid"), None);
}

#[test]
fn worktree_repo_prefix_uses_origin_then_basename() -> TestResult {
    use srx_flow::worktree::repo_prefix_for;

    let fix = TempGitFixture::new("prefix")?;
    assert_eq!(repo_prefix_for(&fix.repo), "sharbh");
    fix.git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/Tantrh/prangri.git",
    ])?;
    assert_eq!(repo_prefix_for(&fix.repo), "prangri");
    fix.git(&[
        "remote",
        "set-url",
        "origin",
        "git@github.com:Tantrh/shulni.git",
    ])?;
    assert_eq!(repo_prefix_for(&fix.repo), "shulni");
    Ok(())
}

#[test]
fn issue_intake_validation_and_banned_label() -> TestResult {
    use srx_flow::issue::{validate_gh_label, validate_intake_json};

    assert!(validate_gh_label("under-review").is_err());
    assert!(validate_gh_label("UNDER-REVIEW").is_err());
    assert!(validate_gh_label("claimed").is_ok());

    let valid_bug = r####"{
      "number": 42,
      "issueType": {"name": "Bug"},
      "labels": {"nodes": []},
      "body": "### Surface\ncli\n\n### Symptom Kind\nwrong-result\n\n### Operating System and Version\nmacos-aarch64\n\n### Steps to Reproduce\n1. Run srx.\n\n### Expected Behavior\nExit 0.\n\n### Actual Behavior\nExit 1.\n"
    }"####;
    let r = validate_intake_json(valid_bug, "sharbh")?;
    assert!(r.valid, "unexpected errors: {:?}", r.errors);
    assert!(!r.security_redirect);

    let legacy_bug = r####"{
      "number": 43,
      "issueType": {"name": "Bug"},
      "labels": {"nodes": [{"name": "under-review"}]},
      "body": "### Surface\nCLI / TUI\n\n### Expected vs Actual Behavior\nExpected ok got err\n"
    }"####;
    let rl = validate_intake_json(legacy_bug, "sharbh")?;
    assert!(!rl.valid);
    assert!(rl.errors.iter().any(|e| e.code == "BANNED_LABEL"));

    let sec_bug = r####"{
      "number": 44,
      "issueType": {"name": "Bug"},
      "labels": {"nodes": []},
      "body": "### Surface\ncli\n\n### Symptom Kind\nsecurity-policy\n\n### Operating System and Version\nlinux\n\n### Steps to Reproduce\n1. Exploit sandbox.\n\n### Expected Behavior\nBlocked.\n\n### Actual Behavior\nRemote code execution CVE-2026-0001.\n"
    }"####;
    let rs = validate_intake_json(sec_bug, "sharbh")?;
    assert!(!rs.valid);
    assert!(rs.security_redirect);

    let valid_feat = r####"{
      "number": 45,
      "issueType": {"name": "Feature"},
      "labels": {"nodes": []},
      "body": "### Surface\ncli\n\n### Problem Statement\nNeed intake validation.\n\n### Pure-Rust Proposal\nAdd static validator.\n\n### License and Security Impact\nZero new crates (Apache-2.0).\n\n### Acceptance Criteria\n- Returns exit 0 on valid input.\n"
    }"####;
    let rf = validate_intake_json(valid_feat, "sharbh")?;
    assert!(rf.valid, "unexpected errors: {:?}", rf.errors);
    Ok(())
}

#[test]
fn pr_dco_and_full_diff_scan_invariants() -> TestResult {
    use srx_flow::pr::{MAX_PR_DIFF_BYTES, scan_pr_diff, validate_dco_commit_message};

    let ok =
        validate_dco_commit_message("feat: x\n\nSigned-off-by: Alice Dev <alice@example.com>")?;
    assert_eq!(ok.len(), 1);
    assert!(validate_dco_commit_message("feat: x\n\nNo trailer").is_err());
    assert!(
        validate_dco_commit_message(
            "feat: x\n\nSigned-off-by: Alice <alice@example.com>\nSigned-off-by: Broken"
        )
        .is_err()
    );
    assert!(
        validate_dco_commit_message(
            "feat: x\n# ------------------------ >8 ------------------------\nSigned-off-by: Broken"
        )
        .is_err()
    );
    assert!(
        validate_dco_commit_message("feat: x\n\nSigned-off-by: Alice\u{202E} <alice@example.com>")
            .is_err()
    );

    let mut big_diff = String::from(
        "rename from Cargo.toml\nrename to Cargo.bak\n--- a/.github/workflows/ci.yml\n+++ b/.github/helper.py\n+print('hi')\n+++ b/scripts/bad.sh\n+echo hi\n+++ b/src/lib.rs\n+pub fn x() {}\n",
    );
    big_diff.push_str(&format!("+{}\n", "a".repeat(MAX_PR_DIFF_BYTES + 256)));
    big_diff.push_str("+let leaked = \"ghp_supersecrettokenvalue123456\";\n");
    big_diff.push_str("+let bidi = \"\u{202E}rev\";\n");

    let scan = scan_pr_diff(&big_diff, MAX_PR_DIFF_BYTES)?;
    assert!(scan.diff_truncated);
    assert!(scan.emitted_diff.len() <= MAX_PR_DIFF_BYTES);
    assert!(
        !scan.secret_hits.is_empty(),
        "must catch secret past slice cap"
    );
    assert_eq!(scan.bidi_hits, 1);
    assert!(scan.script_hits.iter().any(|s| s == ".github/helper.py"));
    assert!(scan.script_hits.iter().any(|s| s == "scripts/bad.sh"));
    assert!(scan.sensitive_hits.iter().any(|s| s == "Cargo.toml"));
    assert!(
        scan.sensitive_hits
            .iter()
            .any(|s| s == ".github/workflows/ci.yml")
    );
    Ok(())
}

#[test]
fn doors_render_multi_repo_profile_rules() -> TestResult {
    for profile in ["prangri", "shulni"] {
        let fix = TempGitFixture::new(&format!("doors-{profile}"))?;
        fix.git(&[
            "remote",
            "add",
            "origin",
            &format!("https://github.com/Tantrh/{profile}.git"),
        ])?;
        let src_dir = fix.repo.join(DOOR_SOURCES_DIR);
        fs::create_dir_all(&src_dir)?;
        let rules_path = fix.repo.join(format!(".agents/rules/{profile}.md"));
        fs::create_dir_all(rules_path.parent().ok_or("no rule parent")?)?;
        fs::write(&rules_path, format!("# {profile} Rules\n"))?;
        fs::write(
            fix.repo.join(CANONICAL_HOOKS_PATH),
            "flow:\n  PreToolUse:\n    - matcher: \"run_command\"\n      hooks:\n        - type: command\n          command: \"srx-flow hook-guard --runtime antigravity\"\n",
        )?;
        fs::write(
            src_dir.join("fix.md"),
            "---\ndescription: Run fix.\nmanual: true\n---\n\nFix $ARGUMENTS.\n",
        )?;

        let _ = render_doors(&fix.repo, false)?;
        assert!(check_doors(&fix.repo)?.is_empty());
        assert!(
            fix.repo
                .join(format!(".claude/rules/{profile}.md"))
                .is_file()
        );
        assert!(
            fix.repo
                .join(format!(".cursor/rules/{profile}.mdc"))
                .is_file()
        );
    }
    Ok(())
}

#[test]
fn founder_key_guard_sees_global_signingkey() -> TestResult {
    let fix = TempGitFixture::new("founder-global")?;
    let srx_dir = fix.repo.join(".srx");
    fs::create_dir_all(&srx_dir)?;
    fs::write(
        srx_dir.join("allowed_signers"),
        "sarvex@sharbh ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST\n",
    )?;
    let founder_pub = fix.base.join("founder.pub");
    fs::write(
        &founder_pub,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST sarvex\n",
    )?;
    fix.git(&["config", "user.email", "other@example.com"])?;

    // The signing key lives only in the user global config, as the rules require.
    let global_with_key = fix.base.join("gitconfig-with-key");
    fs::write(
        &global_with_key,
        format!(
            "[user]\n\tsigningkey = {}\n",
            founder_pub.to_string_lossy().replace('\\', "/")
        ),
    )?;
    let global_empty = fix.base.join("gitconfig-empty");
    fs::write(&global_empty, "")?;

    let bin = env!("CARGO_BIN_EXE_srx-flow");
    let repo_s = fix.repo.to_string_lossy().into_owned();
    let check_commit = |global: &Path| -> Result<std::process::Output, Box<dyn std::error::Error>> {
        Ok(Command::new(bin)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", global)
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_AUTHOR_EMAIL")
            .env_remove("GIT_COMMITTER_EMAIL")
            .env_remove("EMAIL")
            .args(["check-commit", "--repo", &repo_s])
            .output()?)
    };

    let denied = check_commit(&global_with_key)?;
    let denied_err = String::from_utf8_lossy(&denied.stderr).into_owned();
    assert!(
        !denied.status.success(),
        "check-commit passed with the founder key in the global config: {denied_err}"
    );
    let expected = "user.email is 'other@example.com'; expected 'sarvex.jatasra@gmail.com' \
                    for the founder signing key.";
    assert!(
        denied_err.contains(expected),
        "unexpected check-commit error: {denied_err}"
    );

    let allowed = check_commit(&global_empty)?;
    assert!(
        allowed.status.success(),
        "check-commit failed without a global signing key: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    Ok(())
}
