//! Hardened out-of-process `git` writer with isolated `ghost-odb` and CoW worktrees.

use crate::audit::{ConfigAudit, ConfigAuditReport, is_bidi_override};
use crate::cow::{
    CowProbeError, CowStrategyBackend, NativeCowStrategyBackend, StagingCleanup,
    StagingCleanupReport, WorktreeProvisionOptions, clear_dir_except_git, remove_tree_clear_ro,
};
use crate::ghost::{
    GhostGcReport, GhostLedgerEntry, GhostOdbConfig, GhostOdbManager, GhostRollbackReport,
};
use crate::gix_reader::{probe_ref_backend, probe_repo_algo};
use crate::refinery::MergeTreeOutcome;
use crate::runner::{
    HardenedGitRunner, oid_to_hex, parse_oid_hex, stderr_tail, validate_no_flag_prefix,
    validate_ref_name, validate_remote_url, validate_single_segment, zero_oid_hex,
};
use crate::schema::validate_canonical_oid;
use crate::{
    GhostCommit, SafeWorktreeBootstrapRunner, VcsError, VcsWriter, WorktreeBootstrapRunner,
    WorktreeStrategy,
};
use srx_proto::{ChangeId, Oid, RepoHashAlgo};
use srx_sys::{CowClone, NativeCowClone};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_writer_path(path: &Path, field: &str) -> Result<(), VcsError> {
    if path.as_os_str().is_empty() {
        return Err(VcsError::Io(format!("{field}: path cannot be empty")));
    }
    let lossy = path.to_string_lossy();
    validate_no_flag_prefix(&lossy, field)?;
    if lossy != lossy.trim()
        || lossy
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(VcsError::Io(format!(
            "{field}: path contains padded whitespace, control, or invisible characters"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(VcsError::Io(format!(
            "{field}: path must not contain '..' traversal"
        )));
    }
    Ok(())
}

/// Out-of-process `git` write adapter with hardened environment, `ghost-odb`, and CoW worktrees.
pub struct HardenedGitWriter {
    repo_root: PathBuf,
    runner: HardenedGitRunner,
    ghost_config: GhostOdbConfig,
    cow_backend: Arc<dyn CowStrategyBackend>,
    bootstrap_runner: Option<Arc<dyn WorktreeBootstrapRunner>>,
}

impl HardenedGitWriter {
    /// Creates a hardened writer bound to `repo_root`.
    pub fn new(repo_root: PathBuf) -> Self {
        let ghost_config = GhostOdbConfig::default_for_repo(&repo_root);
        Self {
            repo_root,
            runner: HardenedGitRunner::new(),
            ghost_config,
            cow_backend: Arc::new(NativeCowStrategyBackend),
            bootstrap_runner: None,
        }
    }

    /// Overrides the isolated `0700` `ghost-odb` configuration (`VCS-11`).
    pub fn with_ghost_odb(mut self, config: GhostOdbConfig) -> Self {
        self.ghost_config = config;
        self
    }

    /// Injects a custom [`CowStrategyBackend`] for fault-injection tests (`VCS-03`).
    pub fn with_cow_backend(mut self, backend: Arc<dyn CowStrategyBackend>) -> Self {
        self.cow_backend = backend;
        self
    }

    /// Attaches a `.worktreeinclude` [`WorktreeBootstrapRunner`] (`W-01`, `VCS-07`).
    pub fn with_bootstrap_runner(mut self, runner: Arc<dyn WorktreeBootstrapRunner>) -> Self {
        self.bootstrap_runner = Some(runner);
        self
    }

    /// Overrides the underlying [`HardenedGitRunner`].
    pub fn with_runner(mut self, runner: HardenedGitRunner) -> Self {
        self.runner = runner;
        self
    }

    /// Returns the active [`GhostOdbConfig`].
    pub fn ghost_odb_config(&self) -> &GhostOdbConfig {
        &self.ghost_config
    }

    /// Audits repository-local `.git/config` for unsafe hooks or execution keys (`VCS-02`).
    pub fn audit_repo_config(&self) -> Result<ConfigAuditReport, VcsError> {
        ConfigAudit::audit_repo(&self.repo_root)
    }

    /// Calculates the current tree OID of the worktree inside `ghost-odb`. Does not modify main `.git`.
    pub fn snapshot_worktree_tree_oid(&self, worktree: &Path) -> Result<Oid, VcsError> {
        self.enforce_repo_clean()?;
        let algo = probe_repo_algo(&self.runner, worktree)?;
        let ref_backend = probe_ref_backend(&self.runner, worktree)?;
        self.ghost_manager()
            .snapshot_worktree_tree_oid(worktree, algo, ref_backend)
    }

    /// Verifies `expected_tree_oid` before it reverts `worktree` to `ghost` (`FF-004`).
    pub fn rollback_to_ghost(
        &self,
        worktree: &Path,
        ghost: &GhostCommit,
        expected_tree_oid: &Oid,
    ) -> Result<GhostRollbackReport, VcsError> {
        self.enforce_repo_clean()?;
        let algo = probe_repo_algo(&self.runner, worktree)?;
        let ref_backend = probe_ref_backend(&self.runner, worktree)?;
        self.ghost_manager().rollback_to_ghost(
            worktree,
            algo,
            ref_backend,
            ghost,
            expected_tree_oid,
        )
    }

    /// Runs startup garbage collection over `Preparing` and `RollingBack` ghost rows (`VCS-04`).
    pub fn recover_ghost_odb_on_startup(&self) -> Result<GhostGcReport, VcsError> {
        self.ghost_manager().recover_on_startup()
    }

    /// Records a durable ghost phase row to test crash recovery (`VCS-04`).
    pub fn record_ghost_phase_for_recovery(&self, entry: GhostLedgerEntry) -> Result<(), VcsError> {
        self.ghost_manager().record_phase(entry)
    }

    /// Runs cross-algorithm guarded `git merge-tree --write-tree` for speculative batches.
    pub fn merge_tree_check(&self, base: &Oid, head: &Oid) -> Result<MergeTreeOutcome, VcsError> {
        self.enforce_repo_clean()?;
        let algo = probe_repo_algo(&self.runner, &self.repo_root)?;
        validate_canonical_oid(base)?;
        validate_canonical_oid(head)?;
        if base.algo != algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: algo,
                found: base.algo,
            });
        }
        if head.algo != algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: algo,
                found: head.algo,
            });
        }
        let base_hex = oid_to_hex(base);
        let head_hex = oid_to_hex(head);
        let (code, stdout, stderr) = self.runner.run_status(
            &self.repo_root,
            &["merge-tree", "--write-tree", &base_hex, &head_hex],
            &[],
        )?;
        let out_str = String::from_utf8_lossy(&stdout);
        let mut lines = out_str.lines();
        let first_oid = lines
            .next()
            .map(str::trim)
            .and_then(|s| parse_oid_hex(s).ok());
        if code == 0 {
            let tree_oid =
                first_oid.ok_or_else(|| VcsError::Io("missing merge-tree OID".to_owned()))?;
            return Ok(MergeTreeOutcome::Clean { tree_oid });
        }
        if code == 1 {
            let mut paths = BTreeSet::new();
            for line in lines {
                let trimmed = line.trim();
                if let Some((_, path)) = trimmed.split_once('\t') {
                    paths.insert(path.to_owned());
                } else if trimmed.starts_with("CONFLICT") {
                    paths.insert(trimmed.to_owned());
                }
            }
            return Ok(MergeTreeOutcome::Conflict {
                tree_oid: first_oid,
                conflicting_paths: paths.into_iter().collect(),
            });
        }
        Err(VcsError::SubprocessFailed {
            exit_code: code,
            stderr_tail: stderr_tail(&stderr),
        })
    }

    /// Creates an isolated worktree inside `.staging/` with CoW fallback and optional `.worktreeinclude`.
    ///
    /// Every CoW clone failure except `CowProbeError::NoSpace` falls back to a sparse or standard
    /// checkout (`VCS-03`, `VCS-13`). A `NoSpace` failure returns `CowFallbackExhausted`.
    pub fn create_worktree_with_options(
        &self,
        id: &ChangeId,
        base: &Oid,
        dst: &Path,
        opts: &WorktreeProvisionOptions,
    ) -> Result<WorktreeStrategy, VcsError> {
        self.enforce_repo_clean()?;
        let repo_algo = probe_repo_algo(&self.runner, &self.repo_root)?;
        validate_canonical_oid(base)?;
        if base.algo != repo_algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: repo_algo,
                found: base.algo,
            });
        }
        validate_writer_path(dst, "worktree_dst")?;
        if dst == self.repo_root {
            return Err(VcsError::Io(
                "worktree_dst: destination worktree cannot equal repo_root".to_owned(),
            ));
        }
        let dst_str = dst.to_string_lossy().into_owned();
        if let Ok(meta) = fs::symlink_metadata(dst)
            && meta.file_type().is_symlink()
        {
            return Err(VcsError::CowFallbackExhausted {
                reason: "destination worktree path is a symlink".to_owned(),
            });
        }
        if let Some(ref custom_staging) = opts.staging_root {
            validate_writer_path(custom_staging, "staging_root")?;
        }

        let staging_root = opts.staging_root.clone().unwrap_or_else(|| {
            dst.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join(".staging")
        });
        if let Ok(smeta) = fs::symlink_metadata(&staging_root)
            && smeta.file_type().is_symlink()
        {
            return Err(VcsError::CowFallbackExhausted {
                reason: "staging root is a symlink".to_owned(),
            });
        }
        fs::create_dir_all(&staging_root).map_err(|e| VcsError::CowFallbackExhausted {
            reason: e.to_string(),
        })?;

        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let change_hex: String = id.0.iter().map(|b| format!("{b:02x}")).collect();
        let staged_dir = staging_root.join(format!("{change_hex}-{}-{seq}", std::process::id()));
        let staged_str = staged_dir.to_string_lossy().into_owned();
        let base_hex = oid_to_hex(base);

        let mut moved_to_dst = false;
        let provision_res: Result<WorktreeStrategy, VcsError> = (|| {
            let _ = self.runner.run(
                &self.repo_root,
                &[
                    "worktree",
                    "add",
                    "--no-checkout",
                    "--detach",
                    "--",
                    &staged_str,
                    &base_hex,
                ],
                &[],
            )?;

            let strategy = match self.cow_backend.clone_cow(&self.repo_root, &staged_dir) {
                Ok(strat) => {
                    // Scrub any dirty, untracked, or secret files copied from the source tree.
                    let _ = self
                        .runner
                        .run(&staged_dir, &["reset", "--mixed", &base_hex], &[])?;
                    let _ = self.runner.run(&staged_dir, &["clean", "-fdx"], &[])?;
                    let _ =
                        self.runner
                            .run(&staged_dir, &["checkout", "--force", "--", "."], &[])?;
                    strat
                }
                // The CoW clone only seeds the checkout. A symlink, a file cap, or an I/O
                // fault must not stop worktree creation. Only `NoSpace` stays fatal: a full
                // volume also blocks the checkout, and the `ENOSPC` matrix test expects
                // `CowFallbackExhausted`.
                Err(fail) if fail.kind != CowProbeError::NoSpace => {
                    clear_dir_except_git(&staged_dir)?;
                    if !opts.sparse_paths.is_empty() {
                        let mut sparse_args = vec!["sparse-checkout", "set", "--no-cone", "--"];
                        for p in &opts.sparse_paths {
                            validate_no_flag_prefix(p, "sparse_path")?;
                            sparse_args.push(p.as_str());
                        }
                        let _ = self.runner.run(&staged_dir, &sparse_args, &[])?;
                        let _ = self.runner.run(
                            &staged_dir,
                            &["checkout", "--detach", &base_hex],
                            &[],
                        )?;
                        WorktreeStrategy::SparseCheckout
                    } else {
                        let _ = self.runner.run(
                            &staged_dir,
                            &["checkout", "--detach", &base_hex],
                            &[],
                        )?;
                        WorktreeStrategy::StandardWorktree
                    }
                }
                Err(fail) => {
                    return Err(VcsError::CowFallbackExhausted {
                        reason: format!("{:?}: {}", fail.kind, fail.detail),
                    });
                }
            };

            if opts.apply_worktreeinclude {
                let default_runner = SafeWorktreeBootstrapRunner::for_repo(self.repo_root.clone());
                let runner: &dyn WorktreeBootstrapRunner = match &self.bootstrap_runner {
                    Some(custom) => custom.as_ref(),
                    None => &default_runner,
                };
                if let Some(spec) = runner.read_from_head(base)? {
                    runner.apply_atomic(&staged_dir, &spec)?;
                }
            }

            if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Ok(pmeta) = fs::symlink_metadata(parent)
                    && pmeta.file_type().is_symlink()
                {
                    return Err(VcsError::CowFallbackExhausted {
                        reason: "destination worktree parent is a symlink".to_owned(),
                    });
                }
                fs::create_dir_all(parent).map_err(|e| VcsError::CowFallbackExhausted {
                    reason: e.to_string(),
                })?;
            }
            let (move_code, _, _) = self.runner.run_status(
                &self.repo_root,
                &["worktree", "move", "--", &staged_str, &dst_str],
                &[],
            )?;
            if move_code != 0 {
                fs::rename(&staged_dir, dst).map_err(|e| VcsError::CowFallbackExhausted {
                    reason: format!("rename staged worktree failed: {e}"),
                })?;
                moved_to_dst = true;
                let _ = self.runner.run(
                    &self.repo_root,
                    &["worktree", "repair", "--", &dst_str],
                    &[],
                )?;
            }
            Ok(strategy)
        })();

        if provision_res.is_err() {
            let mut cleanup = StagingCleanupReport::default();
            if moved_to_dst {
                let _ = remove_tree_clear_ro(dst, &mut cleanup);
            } else {
                let _ = remove_tree_clear_ro(&staged_dir, &mut cleanup);
            }
            let _ = self.runner.run_status(
                &self.repo_root,
                &["worktree", "prune", "--expire=now"],
                &[],
            );
        }
        provision_res
    }

    /// Sweeps an orphaned `.staging/` directory and prunes stale worktrees (`VCS-08`).
    pub fn cleanup_staging(&self, staging_root: &Path) -> Result<StagingCleanupReport, VcsError> {
        StagingCleanup::sweep(staging_root, Some(&self.repo_root), &self.runner)
    }

    fn ghost_manager(&self) -> GhostOdbManager {
        GhostOdbManager::new(self.ghost_config.clone(), self.runner.clone())
    }

    fn enforce_repo_clean(&self) -> Result<(), VcsError> {
        let report = ConfigAudit::audit_repo(&self.repo_root)?;
        ConfigAudit::enforce_clean(&report)
    }
}

impl VcsWriter for HardenedGitWriter {
    fn init_repo(&self, path: &Path, algo: RepoHashAlgo, reftable: bool) -> Result<(), VcsError> {
        validate_writer_path(path, "repo_path")?;
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(VcsError::Io(
                "repo_path: repo path must not be a symlink".to_owned(),
            ));
        }
        fs::create_dir_all(path).map_err(|e| VcsError::Io(e.to_string()))?;
        let obj_fmt = match algo {
            RepoHashAlgo::Sha1 => "--object-format=sha1",
            RepoHashAlgo::Sha256 => "--object-format=sha256",
        };
        let mut args = vec!["init", obj_fmt];
        if reftable {
            args.push("--ref-format=reftable");
        }
        let _ = self.runner.run(path, &args, &[])?;
        Ok(())
    }

    fn probe_remote_algo(&self, remote_url: &str) -> Result<RepoHashAlgo, VcsError> {
        validate_remote_url(remote_url)?;
        let scratch = create_private_scratch_dir()?;
        let res = self.runner.run_status(
            &scratch,
            &["ls-remote", "--symref", "--", remote_url, "HEAD"],
            &[("GIT_TRACE_PACKET", "2")],
        );
        let _ = fs::remove_dir_all(&scratch);
        let (code, stdout, stderr) = res?;
        if code != 0 {
            return Err(VcsError::SubprocessFailed {
                exit_code: code,
                stderr_tail: stderr_tail(&stderr),
            });
        }
        let packet_trace = String::from_utf8_lossy(&stderr);
        for line in packet_trace.lines() {
            let after_pkt = line
                .split_once("ls-remote<")
                .or_else(|| line.split_once("git<"))
                .map(|(_, rest)| rest.trim());
            if let Some(payload) = after_pkt
                && payload
                    .split(|c: char| c.is_ascii_whitespace() || c == '\0')
                    .any(|tok| tok == "object-format=sha256")
            {
                return Ok(RepoHashAlgo::Sha256);
            }
        }
        let out_str = String::from_utf8_lossy(&stdout);
        for line in out_str.lines() {
            let token = line.split_whitespace().next().unwrap_or("");
            if token == "ref:" || token.is_empty() {
                continue;
            }
            if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(RepoHashAlgo::Sha256);
            }
            if token.len() == 40 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(RepoHashAlgo::Sha1);
            }
        }
        Ok(RepoHashAlgo::Sha1)
    }

    fn create_worktree(
        &self,
        id: &ChangeId,
        base: &Oid,
        dst: &Path,
    ) -> Result<WorktreeStrategy, VcsError> {
        self.create_worktree_with_options(id, base, dst, &WorktreeProvisionOptions::default())
    }

    fn write_ghost_commit(
        &self,
        worktree: &Path,
        change_id: &ChangeId,
        checkpoint_id: &str,
    ) -> Result<GhostCommit, VcsError> {
        self.enforce_repo_clean()?;
        let algo = probe_repo_algo(&self.runner, worktree)?;
        let ref_backend = probe_ref_backend(&self.runner, worktree)?;
        self.ghost_manager().write_ghost_commit(
            worktree,
            algo,
            ref_backend,
            change_id,
            checkpoint_id,
        )
    }

    fn promote_ghost_commit(&self, ghost: &GhostCommit, branch: &str) -> Result<Oid, VcsError> {
        self.enforce_repo_clean()?;
        validate_single_segment(&ghost.checkpoint_id, "checkpoint_id")?;
        validate_ref_name(branch, "branch")?;
        if branch == "HEAD" || branch.starts_with("refs/") {
            return Err(VcsError::Io(
                "branch: must be a short branch name, not HEAD or refs/*".to_owned(),
            ));
        }
        validate_canonical_oid(&ghost.base_oid)?;
        let algo = probe_repo_algo(&self.runner, &self.repo_root)?;
        if ghost.base_oid.algo != algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: algo,
                found: ghost.base_oid.algo,
            });
        }
        let ref_name = format!("refs/heads/{branch}");
        let (code, stdout, _) = self.runner.run_status(
            &self.repo_root,
            &[
                "for-each-ref",
                "--format=%(refname) %(objectname)",
                "--",
                &ref_name,
            ],
            &[],
        )?;
        let mut existing_old: Option<Oid> = None;
        if code == 0 {
            let text = String::from_utf8_lossy(&stdout);
            for line in text.lines() {
                if let Some((found_name, hex)) = line.trim().split_once(' ')
                    && found_name == ref_name
                {
                    existing_old = parse_oid_hex(hex.trim()).ok();
                    break;
                }
            }
        }
        // Require fast-forward from ghost.base_oid before importing objects into the main repository.
        if let Some(tip) = existing_old
            && tip != ghost.base_oid
        {
            return Err(VcsError::RefCasConflict { ref_name });
        }
        let commit_oid = self
            .ghost_manager()
            .fetch_into_main(&self.repo_root, algo, ghost)?;
        self.update_ref_cas(&ref_name, existing_old.as_ref(), &commit_oid)?;
        Ok(commit_oid)
    }

    fn garbage_collect_ghosts(&self, keep_ids: &[String]) -> Result<u64, VcsError> {
        self.ghost_manager().garbage_collect(keep_ids)
    }

    fn update_ref_cas(&self, ref_name: &str, old: Option<&Oid>, new: &Oid) -> Result<(), VcsError> {
        self.enforce_repo_clean()?;
        validate_ref_name(ref_name, "ref_name")?;
        validate_canonical_oid(new)?;
        let repo_algo = probe_repo_algo(&self.runner, &self.repo_root)?;
        if new.algo != repo_algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: repo_algo,
                found: new.algo,
            });
        }
        if let Some(old_oid) = old {
            validate_canonical_oid(old_oid)?;
            if old_oid.algo != repo_algo {
                return Err(VcsError::HashAlgoMismatch {
                    expected: repo_algo,
                    found: old_oid.algo,
                });
            }
        }
        let new_hex = oid_to_hex(new);
        let old_hex = match old {
            Some(oid) => oid_to_hex(oid),
            None => zero_oid_hex(repo_algo).to_owned(),
        };
        let (code, _, stderr) = self.runner.run_status(
            &self.repo_root,
            &["update-ref", ref_name, &new_hex, &old_hex],
            &[],
        )?;
        if code == 0 {
            return Ok(());
        }
        let err = stderr_tail(&stderr);
        let lower = err.to_ascii_lowercase();
        if lower.contains("cannot lock ref")
            || lower.contains("expected")
            || lower.contains("is at")
            || lower.contains("does not match")
            || (lower.contains("unable to create") && lower.contains(".lock"))
        {
            return Err(VcsError::RefCasConflict {
                ref_name: ref_name.to_owned(),
            });
        }
        Err(VcsError::SubprocessFailed {
            exit_code: code,
            stderr_tail: err,
        })
    }

    fn drop_worktree(&self, path: &Path) -> Result<(), VcsError> {
        self.enforce_repo_clean()?;
        validate_writer_path(path, "worktree_path")?;
        if path == self.repo_root {
            return Err(VcsError::Io(
                "worktree_path: refusing to drop main repository root".to_owned(),
            ));
        }
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(VcsError::Io(
                "worktree_path: worktree path must not be a symlink".to_owned(),
            ));
        }
        let path_str = path.to_string_lossy().into_owned();
        let _ = self.runner.run(
            &self.repo_root,
            &["worktree", "remove", "--force", "--", &path_str],
            &[],
        )?;
        Ok(())
    }
}

/// Helper that calls `srx-sys::NativeCowClone` for safe recursive copies.
pub fn clone_worktree_cow(src: &Path, dst: &Path) -> Result<(), VcsError> {
    NativeCowClone
        .clone_tree(&src.to_string_lossy(), &dst.to_string_lossy())
        .map_err(|e| VcsError::CowFallbackExhausted {
            reason: e.to_string(),
        })
}

fn create_private_scratch_dir() -> Result<PathBuf, VcsError> {
    create_private_scratch_dir_with_clock(&crate::SystemVcsClock)
}

fn create_private_scratch_dir_with_clock(
    clock: &dyn crate::EngineClock,
) -> Result<PathBuf, VcsError> {
    for _ in 0..8 {
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let now_ns = u64::try_from(clock.now_ns()).unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "srx-vcs-probe-{}-{seq}-{now_ns:x}",
            std::process::id()
        ));
        let res = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&path)
            }
            #[cfg(not(unix))]
            {
                fs::create_dir(&path)
            }
        };
        match res {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(VcsError::Io(format!("create scratch dir failed: {e}"))),
        }
    }
    Err(VcsError::Io(
        "unable to create unique scratch dir".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_writer_path_rejects_traversal_flags_padding_and_invisibles() {
        assert!(validate_writer_path(Path::new("/tmp/wt-1"), "worktree_dst").is_ok());
        for bad in [
            "",
            "-evil",
            " /tmp/wt",
            "/tmp/../wt",
            "/tmp/wt\u{202E}",
            "/tmp/wt\u{E0001}",
        ] {
            assert!(
                validate_writer_path(Path::new(bad), "worktree_dst").is_err(),
                "expected reject: {bad}"
            );
        }
    }

    #[test]
    fn private_scratch_dir_uses_injected_clock() -> Result<(), VcsError> {
        let dir = create_private_scratch_dir_with_clock(&crate::FixedClock(42))?;
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let _ = fs::remove_dir(&dir);
        assert!(name.ends_with("-2a"), "unexpected scratch dir name: {name}");
        Ok(())
    }
}
