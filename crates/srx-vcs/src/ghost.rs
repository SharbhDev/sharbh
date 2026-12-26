//! Isolated `0700` `ghost-odb` storage, rollback guard, and crash garbage collection (`FF-004`, `VCS-04, 11`).

use crate::audit::is_bidi_override;
use crate::gix_reader::{probe_ref_backend, probe_repo_algo};
use crate::runner::{
    HardenedGitRunner, oid_to_hex, parse_oid_hex, validate_ref_name, validate_single_segment,
};
use crate::schema::validate_canonical_oid;
use crate::{GhostCommit, RefBackend, VcsError};
use serde::{Deserialize, Serialize};
use srx_proto::{ChangeId, Oid, RepoHashAlgo};
use srx_sys::{AdvisoryFileLock, ConfinedDir, FileLock, NativeFs, OsClock, OsFs, SystemClock};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const LEDGER_FILE: &str = "ledger.json";
const MAX_LEDGER_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LEDGER_ENTRIES: usize = 4_096;
const MAX_ODB_SCAN_ENTRIES: usize = 16_384;
static TMP_INDEX_SEQ: AtomicU64 = AtomicU64::new(1);

fn validate_odb_root_path(path: &Path) -> Result<(), VcsError> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_bidi_override(c))
    {
        return Err(VcsError::Io(
            "ghost-odb path is empty or contains traversal, control, or bidi character".to_owned(),
        ));
    }
    Ok(())
}

fn reject_if_symlink_or_nonfile(path: &Path, label: &str) -> Result<bool, VcsError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(VcsError::Io(format!(
                    "{label} must be a regular non-symlink file: {}",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(VcsError::Io(format!("stat {label}: {e}"))),
    }
}

fn reject_if_symlink_or_nondir(path: &Path, label: &str) -> Result<bool, VcsError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(VcsError::Io(format!(
                    "{label} must be a regular non-symlink directory: {}",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(VcsError::Io(format!("stat {label}: {e}"))),
    }
}

/// Lifecycle phase of one durable `ghost-odb` checkpoint row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GhostPhase {
    Preparing,
    Committed,
    RollingBack,
    Reverted,
    Degraded,
}

/// Configuration that points to a local-only `0700` `ghost-odb` directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostOdbConfig {
    pub odb_root: PathBuf,
    pub repo_id: String,
}

impl GhostOdbConfig {
    /// Builds a default local-only `ghost-odb` path for `repo_root`.
    pub fn default_for_repo(repo_root: &Path) -> Self {
        let canon = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let hash = blake3::hash(canon.to_string_lossy().as_bytes());
        let repo_id: String = hash.as_bytes()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .map(|h| h.join(".local").join("share"))
            })
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("srx-data-{}", std::process::id()))
            });
        Self {
            odb_root: base.join("srx").join("ghost-odb").join(&repo_id),
            repo_id,
        }
    }
}

/// Durable journal record stored inside `ghost-odb/ledger.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GhostLedgerEntry {
    pub checkpoint_id: String,
    pub change_id: ChangeId,
    pub base_oid: Oid,
    pub tree_oid: Oid,
    pub commit_oid: Option<Oid>,
    pub shadow_ref: String,
    pub phase: GhostPhase,
    pub created_ns: i64,
    pub updated_ns: i64,
}

/// Counters that `ghost-odb` garbage collection reports (`VCS-04`, `VCS-11`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GhostGcReport {
    pub orphans_removed: u64,
    pub tmp_indexes_removed: u64,
    pub refs_removed: u64,
}

/// Result after a guarded `FF-004` rollback to a ghost checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostRollbackReport {
    pub checkpoint_id: String,
    pub restored_tree_oid: Oid,
    pub verified_expected_tree_oid: Oid,
}

/// Manages an isolated bare `0700` `ghost-odb` store separate from main `.git`.
pub struct GhostOdbManager {
    config: GhostOdbConfig,
    runner: HardenedGitRunner,
}

impl GhostOdbManager {
    /// Creates a manager bound to `config` and `runner`.
    pub fn new(config: GhostOdbConfig, runner: HardenedGitRunner) -> Self {
        Self { config, runner }
    }

    /// Returns the active [`GhostOdbConfig`].
    pub fn config(&self) -> &GhostOdbConfig {
        &self.config
    }

    /// Creates or validates the `0700` isolated bare `ghost-odb` repository.
    pub fn ensure_initialized(
        &self,
        algo: RepoHashAlgo,
        ref_backend: RefBackend,
    ) -> Result<(), VcsError> {
        ensure_private_dir(&self.config.odb_root)?;
        let head_path = self.config.odb_root.join("HEAD");
        if reject_if_symlink_or_nonfile(&head_path, "ghost-odb HEAD")? {
            let existing_algo = probe_repo_algo(&self.runner, &self.config.odb_root)?;
            if existing_algo != algo {
                return Err(VcsError::HashAlgoMismatch {
                    expected: algo,
                    found: existing_algo,
                });
            }
            let _existing_backend = probe_ref_backend(&self.runner, &self.config.odb_root)?;
        } else {
            let obj_fmt = match algo {
                RepoHashAlgo::Sha1 => "--object-format=sha1",
                RepoHashAlgo::Sha256 => "--object-format=sha256",
            };
            let mut args = vec!["init", "--bare", obj_fmt];
            if ref_backend == RefBackend::Reftable {
                args.push("--ref-format=reftable");
            }
            let _ = self.runner.run(&self.config.odb_root, &args, &[])?;
        }
        Ok(())
    }

    /// Captures dirty and untracked worktree files into isolated `ghost-odb` only (`VCS-11`).
    pub fn write_ghost_commit(
        &self,
        worktree: &Path,
        algo: RepoHashAlgo,
        ref_backend: RefBackend,
        change_id: &ChangeId,
        checkpoint_id: &str,
    ) -> Result<GhostCommit, VcsError> {
        validate_single_segment(checkpoint_id, "checkpoint_id")?;
        self.ensure_initialized(algo, ref_backend)?;
        let _ledger_lock = self.acquire_lock("ledger.lock", checkpoint_id)?;

        let (base_oid, unborn) = resolve_worktree_head(&self.runner, worktree, algo)?;
        let main_objects = resolve_main_objects_dir(&self.runner, worktree)?;
        let change_hex = change_id_hex(change_id);
        let shadow_ref = format!("refs/sharbh/ghost/{change_hex}/{checkpoint_id}");
        let now_ns = SystemClock.now_ns();

        self.upsert_ledger_entry_locked(GhostLedgerEntry {
            checkpoint_id: checkpoint_id.to_owned(),
            change_id: *change_id,
            base_oid,
            tree_oid: base_oid,
            commit_oid: None,
            shadow_ref: shadow_ref.clone(),
            phase: GhostPhase::Preparing,
            created_ns: now_ns,
            updated_ns: now_ns,
        })?;

        let tmp_idx = self.alloc_tmp_index(checkpoint_id);
        let res = (|| {
            let odb_str = self.config.odb_root.to_string_lossy().into_owned();
            let wt_str = worktree.to_string_lossy().into_owned();
            let alt_str = main_objects.to_string_lossy().into_owned();
            let idx_str = tmp_idx.to_string_lossy().into_owned();
            let env = [
                ("GIT_DIR", odb_str.as_str()),
                ("GIT_WORK_TREE", wt_str.as_str()),
                ("GIT_ALTERNATE_OBJECT_DIRECTORIES", alt_str.as_str()),
                ("GIT_INDEX_FILE", idx_str.as_str()),
                ("GIT_AUTHOR_NAME", "Sharbh"),
                ("GIT_AUTHOR_EMAIL", "ghost@sharbh.local"),
                ("GIT_COMMITTER_NAME", "Sharbh"),
                ("GIT_COMMITTER_EMAIL", "ghost@sharbh.local"),
            ];

            if !unborn {
                let base_hex = oid_to_hex(&base_oid);
                let _ = self.runner.run(worktree, &["read-tree", &base_hex], &env)?;
            }
            let _ = self.runner.run(worktree, &["add", "-A", "--", "."], &env)?;
            let tree_hex = self.runner.run_utf8(worktree, &["write-tree"], &env)?;
            let tree_oid = parse_oid_hex(&tree_hex)?;
            validate_canonical_oid(&tree_oid)?;
            if tree_oid.algo != algo {
                return Err(VcsError::HashAlgoMismatch {
                    expected: algo,
                    found: tree_oid.algo,
                });
            }

            let msg = format!("sharbh ghost checkpoint {checkpoint_id}");
            let commit_hex = if unborn {
                self.runner
                    .run_utf8(worktree, &["commit-tree", &tree_hex, "-m", &msg], &env)?
            } else {
                let base_hex = oid_to_hex(&base_oid);
                self.runner.run_utf8(
                    worktree,
                    &["commit-tree", &tree_hex, "-p", &base_hex, "-m", &msg],
                    &env,
                )?
            };
            let commit_oid = parse_oid_hex(&commit_hex)?;
            validate_canonical_oid(&commit_oid)?;
            if commit_oid.algo != algo {
                return Err(VcsError::HashAlgoMismatch {
                    expected: algo,
                    found: commit_oid.algo,
                });
            }
            let _ = self
                .runner
                .run(worktree, &["update-ref", &shadow_ref, &commit_hex], &env)?;

            Ok((tree_oid, commit_oid))
        })();
        let _ = fs::remove_file(&tmp_idx);
        let (tree_oid, commit_oid) = res?;

        let done_ns = SystemClock.now_ns();
        self.upsert_ledger_entry_locked(GhostLedgerEntry {
            checkpoint_id: checkpoint_id.to_owned(),
            change_id: *change_id,
            base_oid,
            tree_oid,
            commit_oid: Some(commit_oid),
            shadow_ref: shadow_ref.clone(),
            phase: GhostPhase::Committed,
            created_ns: now_ns,
            updated_ns: done_ns,
        })?;

        Ok(GhostCommit {
            change_id: *change_id,
            checkpoint_id: checkpoint_id.to_owned(),
            base_oid,
            tree_oid,
            shadow_ref,
            created_ns: now_ns,
        })
    }

    /// Calculates the current tree OID of the worktree with a temporary index in `ghost-odb`.
    pub fn snapshot_worktree_tree_oid(
        &self,
        worktree: &Path,
        algo: RepoHashAlgo,
        ref_backend: RefBackend,
    ) -> Result<Oid, VcsError> {
        self.ensure_initialized(algo, ref_backend)?;
        let (base_oid, unborn) = resolve_worktree_head(&self.runner, worktree, algo)?;
        let main_objects = resolve_main_objects_dir(&self.runner, worktree)?;
        let tmp_idx = self.alloc_tmp_index("snap");
        let res = (|| {
            let odb_str = self.config.odb_root.to_string_lossy().into_owned();
            let wt_str = worktree.to_string_lossy().into_owned();
            let alt_str = main_objects.to_string_lossy().into_owned();
            let idx_str = tmp_idx.to_string_lossy().into_owned();
            let env = [
                ("GIT_DIR", odb_str.as_str()),
                ("GIT_WORK_TREE", wt_str.as_str()),
                ("GIT_ALTERNATE_OBJECT_DIRECTORIES", alt_str.as_str()),
                ("GIT_INDEX_FILE", idx_str.as_str()),
            ];
            if !unborn {
                let base_hex = oid_to_hex(&base_oid);
                let _ = self.runner.run(worktree, &["read-tree", &base_hex], &env)?;
            }
            let _ = self.runner.run(worktree, &["add", "-A", "--", "."], &env)?;
            let tree_hex = self.runner.run_utf8(worktree, &["write-tree"], &env)?;
            let oid = parse_oid_hex(&tree_hex)?;
            validate_canonical_oid(&oid)?;
            if oid.algo != algo {
                return Err(VcsError::HashAlgoMismatch {
                    expected: algo,
                    found: oid.algo,
                });
            }
            Ok(oid)
        })();
        let _ = fs::remove_file(&tmp_idx);
        res
    }

    /// Verifies `expected_tree_oid` before it reverts `worktree` to `ghost` (`FF-004`).
    pub fn rollback_to_ghost(
        &self,
        worktree: &Path,
        algo: RepoHashAlgo,
        ref_backend: RefBackend,
        ghost: &GhostCommit,
        expected_tree_oid: &Oid,
    ) -> Result<GhostRollbackReport, VcsError> {
        validate_ghost_ref(ghost)?;
        validate_canonical_oid(&ghost.base_oid)?;
        validate_canonical_oid(&ghost.tree_oid)?;
        validate_canonical_oid(expected_tree_oid)?;
        if ghost.base_oid.algo != algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: algo,
                found: ghost.base_oid.algo,
            });
        }
        if ghost.tree_oid.algo != algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: algo,
                found: ghost.tree_oid.algo,
            });
        }
        if expected_tree_oid.algo != algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: algo,
                found: expected_tree_oid.algo,
            });
        }

        self.ensure_initialized(algo, ref_backend)?;
        let wt_hash = blake3::hash(
            fs::canonicalize(worktree)
                .unwrap_or_else(|_| worktree.to_path_buf())
                .to_string_lossy()
                .as_bytes(),
        );
        let wt_lock_name = format!(
            "rb-{}.lock",
            wt_hash.as_bytes()[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let _wt_lock = self.acquire_lock(&wt_lock_name, &ghost.checkpoint_id)?;
        let _ledger_lock = self.acquire_lock("ledger.lock", &ghost.checkpoint_id)?;

        // Confirm target tree exists inside ghost-odb before touching the worktree.
        let ghost_tree_hex = oid_to_hex(&ghost.tree_oid);
        let (exists_code, _, _) = self.runner.run_status(
            &self.config.odb_root,
            &["cat-file", "-e", &format!("{ghost_tree_hex}^{{tree}}")],
            &[],
        )?;
        if exists_code != 0 {
            return Err(VcsError::Io(format!(
                "ghost tree {ghost_tree_hex} is missing from ghost-odb"
            )));
        }

        let actual_tree = self.snapshot_worktree_tree_oid(worktree, algo, ref_backend)?;
        if actual_tree != *expected_tree_oid {
            return Err(VcsError::RefCasConflict {
                ref_name: format!("ghost-tree-mismatch:{}", ghost.checkpoint_id),
            });
        }

        // Write rollback intent under a separate journal record so Committed checkpoints stay intact.
        let rb_seq = TMP_INDEX_SEQ.fetch_add(1, Ordering::Relaxed);
        let rb_key = format!("refs/sharbh/rollback/{}/op-{rb_seq}", ghost.checkpoint_id);
        let now_ns = SystemClock.now_ns();
        self.upsert_ledger_entry_locked(GhostLedgerEntry {
            checkpoint_id: format!("rb-{}", ghost.checkpoint_id),
            change_id: ghost.change_id,
            base_oid: ghost.base_oid,
            tree_oid: ghost.tree_oid,
            commit_oid: None,
            shadow_ref: rb_key.clone(),
            phase: GhostPhase::RollingBack,
            created_ns: now_ns,
            updated_ns: now_ns,
        })?;

        let main_objects = resolve_main_objects_dir(&self.runner, worktree)?;
        let exclude_args = read_info_exclude_patterns(worktree);
        let tmp_idx = self.alloc_tmp_index("rollback");
        let res = (|| {
            let odb_str = self.config.odb_root.to_string_lossy().into_owned();
            let wt_str = worktree.to_string_lossy().into_owned();
            let alt_str = main_objects.to_string_lossy().into_owned();
            let idx_str = tmp_idx.to_string_lossy().into_owned();
            let env = [
                ("GIT_DIR", odb_str.as_str()),
                ("GIT_WORK_TREE", wt_str.as_str()),
                ("GIT_ALTERNATE_OBJECT_DIRECTORIES", alt_str.as_str()),
                ("GIT_INDEX_FILE", idx_str.as_str()),
            ];
            let _ = self.runner.run(
                worktree,
                &["read-tree", "--reset", "-u", &ghost_tree_hex],
                &env,
            )?;
            let mut clean_args: Vec<String> = vec!["clean".to_owned(), "-fd".to_owned()];
            for pat in &exclude_args {
                clean_args.push("-e".to_owned());
                clean_args.push(pat.clone());
            }
            let clean_refs: Vec<&str> = clean_args.iter().map(String::as_str).collect();
            let _ = self.runner.run(worktree, &clean_refs, &env)?;
            Ok(())
        })();
        let _ = fs::remove_file(&tmp_idx);
        res?;

        self.remove_ledger_entry_locked(&rb_key)?;

        Ok(GhostRollbackReport {
            checkpoint_id: ghost.checkpoint_id.clone(),
            restored_tree_oid: ghost.tree_oid,
            verified_expected_tree_oid: *expected_tree_oid,
        })
    }

    /// Fetches only one ghost ref into `main_repo` and returns its commit [`Oid`].
    pub fn fetch_into_main(
        &self,
        main_repo: &Path,
        algo: RepoHashAlgo,
        ghost: &GhostCommit,
    ) -> Result<Oid, VcsError> {
        validate_ghost_ref(ghost)?;
        validate_canonical_oid(&ghost.base_oid)?;
        validate_canonical_oid(&ghost.tree_oid)?;
        if ghost.base_oid.algo != algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: algo,
                found: ghost.base_oid.algo,
            });
        }
        if ghost.tree_oid.algo != algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: algo,
                found: ghost.tree_oid.algo,
            });
        }
        let oid_hex = self.runner.run_utf8(
            &self.config.odb_root,
            &["rev-parse", "--verify", "--", &ghost.shadow_ref],
            &[],
        )?;
        let commit_oid = parse_oid_hex(&oid_hex)?;
        validate_canonical_oid(&commit_oid)?;
        if commit_oid.algo != algo {
            return Err(VcsError::HashAlgoMismatch {
                expected: algo,
                found: commit_oid.algo,
            });
        }
        let odb_str = self.config.odb_root.to_string_lossy().into_owned();
        let _ = self.runner.run(
            main_repo,
            &["fetch", "--no-tags", "--", &odb_str, &ghost.shadow_ref],
            &[],
        )?;
        Ok(commit_oid)
    }

    /// Saves one ledger row to test durable two-phase recovery (`VCS-04`).
    pub fn record_phase(&self, entry: GhostLedgerEntry) -> Result<(), VcsError> {
        ensure_private_dir(&self.config.odb_root)?;
        let _lock = self.acquire_lock("ledger.lock", &entry.checkpoint_id)?;
        self.upsert_ledger_entry_locked(entry)
    }

    /// Deletes orphan `Preparing` and `RollingBack` entries, unused temporary indexes, and unreachable objects (`VCS-04`).
    pub fn recover_on_startup(&self) -> Result<GhostGcReport, VcsError> {
        validate_odb_root_path(&self.config.odb_root)?;
        let mut report = GhostGcReport::default();
        if !reject_if_symlink_or_nondir(&self.config.odb_root, "ghost-odb root")? {
            return Ok(report);
        }
        let _lock = self.acquire_lock("ledger.lock", "startup-gc")?;
        let mut entries = self.read_ledger()?;
        let mut kept = Vec::with_capacity(entries.len());
        let has_repo =
            reject_if_symlink_or_nonfile(&self.config.odb_root.join("HEAD"), "ghost-odb HEAD")?;
        for entry in entries.drain(..) {
            if matches!(entry.phase, GhostPhase::Preparing | GhostPhase::RollingBack) {
                report.orphans_removed = report.orphans_removed.saturating_add(1);
                // Only remove Preparing ghost refs; RollingBack journal rows never delete Committed refs.
                if entry.phase == GhostPhase::Preparing
                    && has_repo
                    && entry.shadow_ref.starts_with("refs/sharbh/ghost/")
                    && validate_ref_name(&entry.shadow_ref, "shadow_ref").is_ok()
                {
                    let (code, _, _) = self.runner.run_status(
                        &self.config.odb_root,
                        &["update-ref", "-d", &entry.shadow_ref],
                        &[],
                    )?;
                    if code == 0 {
                        report.refs_removed = report.refs_removed.saturating_add(1);
                    }
                }
            } else {
                kept.push(entry);
            }
        }
        self.write_ledger(&kept)?;

        let mut scanned = 0usize;
        for item in fs::read_dir(&self.config.odb_root)
            .map_err(|e| VcsError::Io(format!("read ghost-odb failed: {e}")))?
        {
            bump_odb_scan_count(&mut scanned)?;
            let item = item.map_err(|e| VcsError::Io(format!("ghost-odb entry failed: {e}")))?;
            let name = item.file_name().to_string_lossy().into_owned();
            if name.starts_with("tmp-idx-")
                && item
                    .file_type()
                    .is_ok_and(|ft| !ft.is_symlink() && ft.is_file())
                && fs::remove_file(item.path()).is_ok()
            {
                report.tmp_indexes_removed = report.tmp_indexes_removed.saturating_add(1);
            }
        }

        if has_repo {
            let _ =
                self.runner
                    .run_status(&self.config.odb_root, &["prune", "--expire=now"], &[])?;
        }
        Ok(report)
    }

    /// Removes unreferenced ghost refs and prunes unreachable objects inside `ghost-odb` (`VCS-11`).
    /// Accepts either full `refs/sharbh/ghost/<change>/<checkpoint>` refs or exact leaf `checkpoint_id` values.
    pub fn garbage_collect(&self, keep_ids: &[String]) -> Result<u64, VcsError> {
        validate_odb_root_path(&self.config.odb_root)?;
        if !reject_if_symlink_or_nondir(&self.config.odb_root, "ghost-odb root")? {
            return Ok(0);
        }
        if !reject_if_symlink_or_nonfile(&self.config.odb_root.join("HEAD"), "ghost-odb HEAD")? {
            return Ok(0);
        }
        let _lock = self.acquire_lock("ledger.lock", "gc")?;
        let listing = self.runner.run_utf8(
            &self.config.odb_root,
            &["for-each-ref", "--format=%(refname)", "refs/sharbh/ghost/"],
            &[],
        )?;
        let mut removed = 0u64;
        for line in listing.lines() {
            let r = line.trim();
            if r.is_empty() {
                continue;
            }
            let keep = keep_ids.iter().any(|k| {
                if k.starts_with("refs/sharbh/ghost/") {
                    k == r
                } else {
                    r.rsplit('/').next() == Some(k.as_str())
                }
            });
            if !keep {
                let _ = self
                    .runner
                    .run(&self.config.odb_root, &["update-ref", "-d", r], &[])?;
                removed = removed.saturating_add(1);
            }
        }
        let mut entries = self.read_ledger()?;
        entries.retain(|e| {
            keep_ids.iter().any(|k| {
                if k.starts_with("refs/sharbh/ghost/") {
                    k == &e.shadow_ref
                } else {
                    k == &e.checkpoint_id
                }
            })
        });
        self.write_ledger(&entries)?;
        let _ = self
            .runner
            .run_status(&self.config.odb_root, &["prune", "--expire=now"], &[])?;
        Ok(removed)
    }

    fn acquire_lock(&self, name: &str, label: &str) -> Result<AdvisoryFileLock, VcsError> {
        let lock_path = self.config.odb_root.join(name);
        let lock = AdvisoryFileLock::new();
        let acquired = lock
            .try_lock_exclusive(&lock_path.to_string_lossy())
            .map_err(|e| VcsError::Io(format!("ghost-odb lock failed: {e}")))?;
        if !acquired {
            return Err(VcsError::RefCasConflict {
                ref_name: format!("ghost-lock:{label}"),
            });
        }
        Ok(lock)
    }

    fn alloc_tmp_index(&self, tag: &str) -> PathBuf {
        let seq = TMP_INDEX_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        self.config
            .odb_root
            .join(format!("tmp-idx-{tag}-{pid}-{seq}"))
    }

    fn read_ledger(&self) -> Result<Vec<GhostLedgerEntry>, VcsError> {
        let path = self.config.odb_root.join(LEDGER_FILE);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(VcsError::UnsafeConfigBlocked {
                        key: "ghost_odb.ledger_symlink".to_owned(),
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(VcsError::Io(format!("inspect ghost ledger failed: {e}"))),
        }
        let confined = ConfinedDir::open(&self.config.odb_root)
            .map_err(|e| VcsError::Io(format!("open ghost-odb failed: {e}")))?;
        let bytes = NativeFs
            .read_capped_under(&confined, LEDGER_FILE, MAX_LEDGER_BYTES)
            .map_err(|e| VcsError::Io(format!("read ghost ledger failed: {e}")))?;
        let entries: Vec<GhostLedgerEntry> = serde_json::from_slice(&bytes)
            .map_err(|e| VcsError::Io(format!("parse ghost ledger failed: {e}")))?;
        if entries.len() > MAX_LEDGER_ENTRIES {
            return Err(VcsError::Io(
                "ghost ledger exceeds maximum entry count".to_owned(),
            ));
        }
        for entry in &entries {
            validate_canonical_oid(&entry.base_oid)?;
            validate_canonical_oid(&entry.tree_oid)?;
            if let Some(ref c) = entry.commit_oid {
                validate_canonical_oid(c)?;
            }
            validate_single_segment(&entry.checkpoint_id, "checkpoint_id")?;
            let valid_prefix = entry.shadow_ref.starts_with("refs/sharbh/ghost/")
                || entry.shadow_ref.starts_with("refs/sharbh/rollback/");
            if !valid_prefix || validate_ref_name(&entry.shadow_ref, "shadow_ref").is_err() {
                return Err(VcsError::Io(
                    "ghost ledger contains invalid shadow_ref".to_owned(),
                ));
            }
        }
        Ok(entries)
    }

    fn write_ledger(&self, entries: &[GhostLedgerEntry]) -> Result<(), VcsError> {
        let bytes = serde_json::to_vec_pretty(entries)
            .map_err(|e| VcsError::Io(format!("serialize ghost ledger failed: {e}")))?;
        let confined = ConfinedDir::open(&self.config.odb_root)
            .map_err(|e| VcsError::Io(format!("open ghost-odb failed: {e}")))?;
        NativeFs
            .write_atomic_under(&confined, LEDGER_FILE, &bytes)
            .map_err(|e| VcsError::Io(format!("write ghost ledger failed: {e}")))
    }

    fn upsert_ledger_entry_locked(&self, entry: GhostLedgerEntry) -> Result<(), VcsError> {
        let mut entries = self.read_ledger()?;
        if let Some(pos) = entries
            .iter()
            .position(|e| e.shadow_ref == entry.shadow_ref)
        {
            entries[pos] = entry;
        } else {
            entries.push(entry);
        }
        self.write_ledger(&entries)
    }

    fn remove_ledger_entry_locked(&self, shadow_ref: &str) -> Result<(), VcsError> {
        let mut entries = self.read_ledger()?;
        entries.retain(|e| e.shadow_ref != shadow_ref);
        self.write_ledger(&entries)
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), VcsError> {
    validate_odb_root_path(path)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(VcsError::UnsafeConfigBlocked {
                key: "ghost_odb.symlink".to_owned(),
            });
        }
        if !meta.is_dir() {
            return Err(VcsError::Io("ghost-odb path is not a directory".to_owned()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|e| VcsError::Io(format!("chmod 0700 ghost-odb failed: {e}")))?;
            }
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| VcsError::Io(format!("create ghost-odb failed: {e}")))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| VcsError::Io(format!("chmod 0700 ghost-odb failed: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
            .map_err(|e| VcsError::Io(format!("create ghost-odb failed: {e}")))?;
    }
    Ok(())
}

fn resolve_worktree_head(
    runner: &HardenedGitRunner,
    worktree: &Path,
    algo: RepoHashAlgo,
) -> Result<(Oid, bool), VcsError> {
    let (code, stdout, _) =
        runner.run_status(worktree, &["rev-parse", "--verify", "--quiet", "HEAD"], &[])?;
    if code != 0 {
        let zero = vec![0u8; algo.byte_len()];
        let oid = Oid::from_slice(algo, &zero)
            .ok_or_else(|| VcsError::Io("invalid zero OID".to_owned()))?;
        return Ok((oid, true));
    }
    let hex = String::from_utf8_lossy(&stdout).trim().to_owned();
    let oid = parse_oid_hex(&hex)?;
    if oid.algo != algo {
        return Err(VcsError::HashAlgoMismatch {
            expected: algo,
            found: oid.algo,
        });
    }
    Ok((oid, false))
}

fn resolve_main_objects_dir(
    runner: &HardenedGitRunner,
    worktree: &Path,
) -> Result<PathBuf, VcsError> {
    let (code, stdout, _) = runner.run_status(
        worktree,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ],
        &[],
    )?;
    if code == 0 {
        let raw = String::from_utf8_lossy(&stdout).trim().to_owned();
        if !raw.is_empty() {
            return Ok(PathBuf::from(raw));
        }
    }
    let rel = runner.run_utf8(worktree, &["rev-parse", "--git-path", "objects"], &[])?;
    let p = PathBuf::from(rel);
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(worktree.join(p))
    }
}

fn read_info_exclude_patterns(worktree: &Path) -> Vec<String> {
    let dot_git = worktree.join(".git");
    let Ok(git_meta) = fs::symlink_metadata(&dot_git) else {
        return Vec::new();
    };
    if git_meta.file_type().is_symlink() || !git_meta.file_type().is_dir() {
        return Vec::new();
    }
    let info_dir = dot_git.join("info");
    let Ok(info_meta) = fs::symlink_metadata(&info_dir) else {
        return Vec::new();
    };
    if info_meta.file_type().is_symlink() || !info_meta.file_type().is_dir() {
        return Vec::new();
    }
    let exclude = info_dir.join("exclude");
    let Ok(bytes) = crate::audit::read_file_nofollow_capped(&exclude, 64 * 1024) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn validate_ghost_ref(ghost: &GhostCommit) -> Result<(), VcsError> {
    validate_single_segment(&ghost.checkpoint_id, "checkpoint_id")?;
    let expected = format!(
        "refs/sharbh/ghost/{}/{}",
        change_id_hex(&ghost.change_id),
        ghost.checkpoint_id
    );
    if ghost.shadow_ref != expected {
        return Err(VcsError::Io("ghost shadow_ref mismatch".to_owned()));
    }
    Ok(())
}

fn bump_odb_scan_count(scanned: &mut usize) -> Result<(), VcsError> {
    if *scanned >= MAX_ODB_SCAN_ENTRIES {
        return Err(VcsError::Io(format!(
            "ghost-odb directory entry count exceeds {MAX_ODB_SCAN_ENTRIES}"
        )));
    }
    *scanned += 1;
    Ok(())
}

fn change_id_hex(id: &ChangeId) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bump_odb_scan_count_enforces_entry_cap() {
        let mut scanned = MAX_ODB_SCAN_ENTRIES - 1;
        assert!(bump_odb_scan_count(&mut scanned).is_ok());
        assert_eq!(scanned, MAX_ODB_SCAN_ENTRIES);
        assert!(bump_odb_scan_count(&mut scanned).is_err());
    }
}
