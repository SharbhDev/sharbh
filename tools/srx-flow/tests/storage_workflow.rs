//! Deterministic integration tests mapped to design/storage.md CUJs 1-5 and rollback switches.

use srx_flow::config::{
    GuardrailsConfig, HostFlowConfig, HostRepoPolicy, LandingMode, MAX_CONFIG_BYTES, ReaperConfig,
    RepoFlowConfig, SlotsConfig, XtaskConfig, load_repo_config, parse_repo_config,
    resolve_repo_policy,
};
use srx_flow::guard::{CargoGuardMode, GuardDecision, eval_cargo_guard_command};
use srx_flow::lock::{FlowLock, QueueLock, write_regular_atomic};
use srx_flow::reaper::{ReaperMode, emit_ade_span_event, run_reap};
use srx_flow::report::sha256_hex;
use srx_flow::slots::{SlotAcquireOptions, acquire_slot, build_cargo_args};
use srx_flow::worktree::{
    GhostOptions, clean_orphaned_targets, git_output, git_run, resolve_worktree_root,
    restore_ghost_worktree, worktree_path_for_repo, write_ghost_snapshot_hardened,
};
use srx_flow::xtask::{FreshnessStatus, check_xtask_freshness};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "srx-storage-wf-{label}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).map_err(|e| format!("mkdir {}: {e}", base.display()))?;
        Ok(Self(base))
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

fn init_git_repo(dir: &Path, name: &str, email: &str) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    git_run(dir, &["init", "-b", "main"])?;
    git_run(dir, &["config", "user.name", name])?;
    git_run(dir, &["config", "user.email", email])?;
    git_run(dir, &["config", "commit.gpgsign", "false"])?;
    fs::write(dir.join("README.md"), "# Seed\n").map_err(|e| e.to_string())?;
    fs::write(
        dir.join(".gitignore"),
        "ignored.log\n.vscode/settings.json\n",
    )
    .map_err(|e| e.to_string())?;
    git_run(dir, &["add", "README.md", ".gitignore"])?;
    git_run(dir, &["commit", "-m", "chore: initial"])?;
    Ok(())
}

fn non_tmp_worktree_root(label: &str) -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = home.join("Knowledge").join("worktrees").join(format!(
        ".srx-wf-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&p);
    Some(p)
}

#[test]
fn group1_yaml_parsing_cap_duplicates_and_host_allowlist() -> TestResult {
    let tmp = TempDir::new("g1")?;
    let srx = tmp.path().join(".srx");
    fs::create_dir_all(&srx)?;
    let big = format!(
        "schema_version: 1\n# {}\n",
        "x".repeat(MAX_CONFIG_BYTES as usize)
    );
    fs::write(srx.join("flow.yaml"), big)?;
    assert!(load_repo_config(tmp.path()).is_err());

    let dup = "schema_version: 1\nrepo_id: sharbh\nrepo_id: shulni\nworktree_prefix: sharbh\nlanding_mode: refinery\nhooks_path: .githooks\nxtask:\n  binary: srx-xtask\n  manifest_path: tools/srx-xtask/Cargo.toml\n  source_paths:\n    - tools/srx-xtask\n";
    assert!(parse_repo_config(dup).is_err());

    let shulni = tmp.path().join("shulni");
    fs::create_dir_all(&shulni)?;
    let mut repos = BTreeMap::new();
    repos.insert(
        "shulni".to_owned(),
        HostRepoPolicy {
            path: shulni.clone(),
            git_name: "sarvex".to_owned(),
            git_email: "sarvex@tantrh.com".to_owned(),
            signer_principal: "sarvex@sharbh".to_owned(),
            require_dco_signoff: true,
        },
    );
    let host = HostFlowConfig {
        schema_version: 1,
        worktree_root: tmp.path().join("wt"),
        state_root: tmp.path().join("state"),
        bin_root: tmp.path().join("bin"),
        budget_gib: 36,
        free_floor_gib: 25,
        slots: SlotsConfig::default(),
        guardrails: GuardrailsConfig::default(),
        reaper: ReaperConfig::default(),
        repos,
    };
    let spoof = RepoFlowConfig {
        schema_version: 1,
        repo_id: "sharbh".to_owned(),
        worktree_prefix: "sharbh".to_owned(),
        landing_mode: LandingMode::Refinery,
        hooks_path: ".githooks".to_owned(),
        xtask: XtaskConfig {
            binary: "srx-xtask".to_owned(),
            manifest_path: "tools/srx-xtask/Cargo.toml".to_owned(),
            source_paths: vec!["tools/srx-xtask".to_owned()],
        },
    };
    assert!(resolve_repo_policy(&shulni, Some(&spoof), &host).is_none());
    Ok(())
}

#[test]
fn group2_submodule_worktree_root_escape_and_slug_isolation() -> TestResult {
    let tmp = TempDir::new("g2")?;
    let super_repo = tmp.path().join("sharbh");
    let sub_repo = super_repo.join("shulni");
    let modules_dir = super_repo.join(".git/modules/shulni");
    fs::create_dir_all(&sub_repo)?;
    fs::create_dir_all(&modules_dir)?;
    fs::write(sub_repo.join(".git"), "gitdir: ../.git/modules/shulni\n")?;
    fs::create_dir_all(sub_repo.join(".srx"))?;
    fs::write(
        sub_repo.join(".srx/flow.yaml"),
        "schema_version: 1\nrepo_id: shulni\nworktree_prefix: shulni\nlanding_mode: direct-main\nhooks_path: .githooks\nxtask:\n  binary: sn-xtask\n  manifest_path: crates/sn-xtask/Cargo.toml\n  source_paths:\n    - crates/sn-xtask\n",
    )?;
    if std::env::var_os("SRX_WORKTREE_ROOT").is_none() {
        let resolved = resolve_worktree_root(&sub_repo)?;
        assert!(!resolved.starts_with(&super_repo));
    }
    let wt_path = worktree_path_for_repo(&sub_repo, &tmp.path().join("wt"), "fix");
    assert_eq!(
        wt_path.file_name().and_then(|n| n.to_str()),
        Some("shulni-fix")
    );
    Ok(())
}

#[test]
fn group3_atomic_queue_write_and_split_locks() -> TestResult {
    let tmp = TempDir::new("g3")?;
    let queue_file = tmp.path().join("queue.tsv");
    write_regular_atomic(&queue_file, "1\tslug-a\n")?;
    assert_eq!(fs::read_to_string(&queue_file)?, "1\tslug-a\n");

    let common = tmp.path().join(".git");
    fs::create_dir_all(&common)?;
    let flow = FlowLock::acquire(&common)?;
    let q = QueueLock::acquire(&common)?;
    drop(q);
    drop(flow);
    Ok(())
}

#[test]
fn group4_slot_lock_timeout_and_full_debug_flag() -> TestResult {
    let tmp = TempDir::new("g4")?;
    let cfg = HostFlowConfig {
        schema_version: 1,
        worktree_root: tmp.path().join("wt"),
        state_root: tmp.path().join("state"),
        bin_root: tmp.path().join("bin"),
        budget_gib: 36,
        free_floor_gib: 25,
        slots: SlotsConfig {
            max_active_global: 1,
            max_slots_per_repo: 1,
            jobs_per_slot: 2,
            default_wait_secs: 1,
        },
        guardrails: GuardrailsConfig::default(),
        reaper: ReaperConfig::default(),
        repos: BTreeMap::new(),
    };
    let lease = acquire_slot(
        &cfg,
        "sharbh",
        SlotAcquireOptions {
            wait_secs: 1,
            no_wait: true,
        },
    )?;
    assert!(
        acquire_slot(
            &cfg,
            "sharbh",
            SlotAcquireOptions {
                wait_secs: 1,
                no_wait: true,
            }
        )
        .is_err()
    );
    drop(lease);

    let full = build_cargo_args(
        &["check".to_owned(), "-p".to_owned(), "srx-proto".to_owned()],
        true,
    );
    assert!(full.iter().any(|a| a == "--profile"));
    assert!(full.iter().any(|a| a == "dev-full"));
    Ok(())
}

#[test]
fn group5_xtask_freshness_detects_edited_pn_core() -> TestResult {
    let tmp = TempDir::new("g5")?;
    let repo = tmp.path().join("prangri");
    fs::create_dir_all(repo.join("crates/pn-xtask/src"))?;
    fs::create_dir_all(repo.join("crates/pn-core/src"))?;
    fs::write(repo.join("crates/pn-xtask/Cargo.toml"), "[package]\n")?;
    fs::write(repo.join("crates/pn-xtask/src/main.rs"), "fn main() {}\n")?;
    fs::write(repo.join("crates/pn-core/src/lib.rs"), "pub fn v() {}\n")?;
    let bin = tmp.path().join("pn-xtask");
    std::thread::sleep(Duration::from_millis(20));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o755);
    }
    opts.open(&bin)?;
    let cfg = RepoFlowConfig {
        schema_version: 1,
        repo_id: "prangri".to_owned(),
        worktree_prefix: "prangri".to_owned(),
        landing_mode: LandingMode::DirectMain,
        hooks_path: ".githooks".to_owned(),
        xtask: XtaskConfig {
            binary: "pn-xtask".to_owned(),
            manifest_path: "crates/pn-xtask/Cargo.toml".to_owned(),
            source_paths: vec!["crates/pn-xtask".to_owned(), "crates/pn-core".to_owned()],
        },
    };
    assert_eq!(
        check_xtask_freshness(&repo, &cfg, &bin),
        FreshnessStatus::Fresh
    );
    std::thread::sleep(Duration::from_millis(20));
    fs::write(
        repo.join("crates/pn-core/src/lib.rs"),
        "pub fn v() -> u8 { 1 }\n",
    )?;
    assert!(matches!(
        check_xtask_freshness(&repo, &cfg, &bin),
        FreshnessStatus::Stale { .. }
    ));
    Ok(())
}

#[test]
fn group6_cargo_guard_modes_override_and_allowlist() -> TestResult {
    let tmp = TempDir::new("g6")?;
    let managed = tmp.path().join("managed");
    let unmanaged = tmp.path().join("unmanaged");
    fs::create_dir_all(managed.join(".srx"))?;
    fs::create_dir_all(&unmanaged)?;
    fs::write(managed.join(".srx/flow.yaml"), "schema_version: 1\n")?;

    assert_eq!(
        eval_cargo_guard_command(&unmanaged, None, "cargo test", CargoGuardMode::Deny, false),
        GuardDecision::Allow
    );
    assert_eq!(
        eval_cargo_guard_command(&managed, None, "cargo test", CargoGuardMode::Off, false),
        GuardDecision::Allow
    );
    assert!(matches!(
        eval_cargo_guard_command(&managed, None, "cargo test", CargoGuardMode::Warn, false),
        GuardDecision::Warn { .. }
    ));
    assert!(matches!(
        eval_cargo_guard_command(&managed, None, "cargo test", CargoGuardMode::Deny, false),
        GuardDecision::Deny { .. }
    ));
    assert!(matches!(
        eval_cargo_guard_command(&managed, None, "cargo test", CargoGuardMode::Deny, true),
        GuardDecision::Warn { .. }
    ));
    assert_eq!(
        eval_cargo_guard_command(
            &managed,
            None,
            "cargo metadata --format-version 1",
            CargoGuardMode::Deny,
            false
        ),
        GuardDecision::Allow
    );
    assert_eq!(
        eval_cargo_guard_command(
            &managed,
            None,
            "cargo fmt --check",
            CargoGuardMode::Deny,
            false
        ),
        GuardDecision::Allow
    );
    Ok(())
}

#[test]
fn group7_cachedir_tag_orphan_safety() -> TestResult {
    let tmp = TempDir::new("g7")?;
    let cargo_target = tmp.path().join("a/target");
    let non_cargo_target = tmp.path().join("b/target");
    fs::create_dir_all(&cargo_target)?;
    fs::create_dir_all(&non_cargo_target)?;
    fs::write(
        cargo_target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )?;
    fs::write(cargo_target.join("artifact"), "x")?;
    fs::write(non_cargo_target.join("keep.txt"), "important")?;

    let (removed, _) = clean_orphaned_targets(&[tmp.path().to_path_buf()], &[], &[], false)?;
    assert_eq!(removed.len(), 1);
    assert!(!cargo_target.exists());
    assert!(non_cargo_target.join("keep.txt").is_file());
    Ok(())
}

#[test]
fn group8_hardened_ghost_snapshot_caps_and_restore_roundtrip() -> TestResult {
    let Some(wt_root_path) = non_tmp_worktree_root("g8") else {
        return Ok(());
    };
    let _wt_root_guard = TempDir(wt_root_path.clone());
    let wt_root = wt_root_path;
    let tmp = TempDir::new("g8")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo, "Sarvex", "sarvex@tantrh.com")?;
    let dst = wt_root.join("repo-dirty");
    let dst_str = dst.to_string_lossy().into_owned();
    git_run(&repo, &["worktree", "add", "--detach", &dst_str, "main"])?;

    let keep_bytes = b"hello ghost restore\n";
    let keep_sha = sha256_hex(keep_bytes)?;
    fs::write(dst.join("keep.txt"), keep_bytes)?;
    fs::write(dst.join("ignored.log"), vec![b'z'; 4096])?;
    fs::write(dst.join("huge.bin"), vec![b'h'; 200_000])?;

    // Active lease lock must block ghost snapshot.
    let lease_path = tmp.path().join("leases/repo-dirty.lock");
    fs::create_dir_all(lease_path.parent().ok_or("missing parent")?)?;
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lease_path)?;
    lock_file.try_lock()?;
    let locked_opts = GhostOptions {
        max_file_bytes: 64 * 1024,
        max_total_bytes: 128 * 1024,
        ref_prefix: "repo".to_owned(),
        check_lease_and_quiescence: Some((lease_path.clone(), 0)),
    };
    assert!(write_ghost_snapshot_hardened(&dst, "dirty", &locked_opts).is_err());
    drop(lock_file);

    // Recent file mtime must block snapshot when idle_park_hours > 0.
    let quiet_opts = GhostOptions {
        check_lease_and_quiescence: Some((lease_path.clone(), 24)),
        ..locked_opts.clone()
    };
    assert!(write_ghost_snapshot_hardened(&dst, "dirty", &quiet_opts).is_err());

    // Cap enforcement skips huge.bin, ignores ignored.log, keeps keep.txt, and logs skipped file.
    let snap = write_ghost_snapshot_hardened(&dst, "dirty", &locked_opts)?;
    assert!(snap.skipped_files.iter().any(|(p, _, _)| p == "huge.bin"));
    let body = git_output(&repo, &["log", "-n", "1", "--format=%B", &snap.ref_name])?;
    assert!(
        body.contains("huge.bin"),
        "missing skipped manifest: {body}"
    );
    let tree_files = git_output(&repo, &["ls-tree", "-r", "--name-only", &snap.ref_name])?;
    assert!(tree_files.lines().any(|l| l == "keep.txt"));
    assert!(!tree_files.lines().any(|l| l == "huge.bin"));
    assert!(!tree_files.lines().any(|l| l == "ignored.log"));

    // Conflicted index (stage > 0) must be skipped fail-closed.
    git_run(&dst, &["branch", "alt", "main"])?;
    fs::write(dst.join("README.md"), "# ours\n")?;
    git_run(&dst, &["add", "README.md"])?;
    git_run(&dst, &["commit", "-m", "ours"])?;
    git_run(&repo, &["checkout", "-b", "theirs", "main"])?;
    fs::write(repo.join("README.md"), "# theirs\n")?;
    git_run(&repo, &["add", "README.md"])?;
    git_run(&repo, &["commit", "-m", "theirs"])?;
    git_run(&repo, &["checkout", "main"])?;
    let _ = Command::new("git")
        .arg("-C")
        .arg(&dst)
        .args(["merge", "theirs"])
        .output()?;
    assert!(write_ghost_snapshot_hardened(&dst, "dirty", &locked_opts).is_err());
    let _ = Command::new("git")
        .arg("-C")
        .arg(&dst)
        .args(["merge", "--abort"])
        .output();

    // Remove dirty worktree and restore ghost snapshot onto HEAD^ with identical SHA-256.
    git_run(&repo, &["worktree", "remove", "--force", &dst_str])?;
    let prev_env = std::env::var_os("SRX_WORKTREE_ROOT");
    // SAFETY-free test: pass explicit ref via helper when SRX_WORKTREE_ROOT matches wt_root.
    if prev_env.is_none() {
        let base_oid = git_output(&repo, &["rev-parse", &format!("{}^1", snap.ref_name)])?;
        let restored = tmp.path().join("restored");
        let restored_str = restored.to_string_lossy().into_owned();
        git_run(
            &repo,
            &[
                "worktree",
                "add",
                "--detach",
                &restored_str,
                base_oid.trim(),
            ],
        )?;
        git_run(&restored, &["read-tree", "--reset", "-u", &snap.ref_name])?;
        git_run(&restored, &["reset", "--mixed", "HEAD"])?;
        let actual = fs::read(restored.join("keep.txt"))?;
        assert_eq!(sha256_hex(&actual)?, keep_sha);
        assert!(!restored.join("huge.bin").exists());
        git_run(&repo, &["worktree", "remove", "--force", &restored_str])?;
    } else {
        let (restored, got_ref) = restore_ghost_worktree(&repo, "dirty", Some(&snap.ref_name))?;
        assert_eq!(got_ref, snap.ref_name);
        let actual = fs::read(restored.join("keep.txt"))?;
        assert_eq!(sha256_hex(&actual)?, keep_sha);
        git_run(
            &repo,
            &["worktree", "remove", "--force", &restored.to_string_lossy()],
        )?;
    }

    let _ = fs::remove_dir_all(&wt_root);
    Ok(())
}

#[test]
fn group9_reaper_audit_mode_floor_breach_and_event_redaction() -> TestResult {
    let tmp = TempDir::new("g9")?;
    let state = tmp.path().join("state");
    fs::create_dir_all(&state)?;
    let cfg = HostFlowConfig {
        schema_version: 1,
        worktree_root: tmp.path().join("wt"),
        state_root: state.clone(),
        bin_root: tmp.path().join("bin"),
        budget_gib: 36,
        free_floor_gib: 1_000_000, // guaranteed floor breach
        slots: SlotsConfig::default(),
        guardrails: GuardrailsConfig::default(),
        reaper: ReaperConfig {
            mode: "audit".to_owned(),
            ..ReaperConfig::default()
        },
        repos: BTreeMap::new(),
    };
    let summary = run_reap(&cfg, ReaperMode::Audit)?;
    assert_eq!(summary.mode, ReaperMode::Audit);
    assert!(summary.floor_breached);
    assert!(summary.swept_worktrees.is_empty());
    assert!(summary.parked_ghosts.is_empty());

    emit_ade_span_event(&state, "reap-test", "ok", "token=ghp_supersecretvalue123");
    let events = fs::read_to_string(state.join("events.jsonl"))?;
    assert!(!events.contains("ghp_supersecretvalue123"));
    assert!(events.contains("ghp_[REDACTED]"));
    Ok(())
}

#[test]
fn orphan_cleanup_keeps_a_target_while_cargo_holds_a_lock() -> TestResult {
    let tmp = TempDir::new("cargo-lock")?;
    // Cargo creates its lock files in the profile directory, also below a target triple.
    for (repo, lock) in [
        ("host", "debug/.cargo-lock"),
        ("build", "release/.cargo-build-lock"),
        ("triple", "aarch64-apple-darwin/debug/.cargo-artifact-lock"),
    ] {
        let target = tmp.path().join(repo).join("target");
        let lock_path = target.join(lock);
        fs::create_dir_all(lock_path.parent().ok_or("lock path has no parent")?)?;
        fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )?;
        let held = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        held.lock()?;

        let roots = [tmp.path().join(repo)];
        let (removed, _) = clean_orphaned_targets(&roots, &[], &[], false)?;
        assert!(removed.is_empty(), "{lock}: a build uses this target");
        assert!(lock_path.is_file(), "{lock}");

        held.unlock()?;
        let (removed, _) = clean_orphaned_targets(&roots, &[], &[], false)?;
        assert_eq!(removed.len(), 1, "{lock}: no build uses this target");
        assert!(!target.exists(), "{lock}");
    }
    Ok(())
}
