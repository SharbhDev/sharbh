//! Live Git Source Control parser and confined worktree operations for `ActivityBarView::SourceControl`.

use crate::gpui::state::parse_unified_diff_with_headers;
use crate::gpui_app::{ReviewSubTab, ScmFileStatus, SharbhDesktopView};
use crate::ide::ScmGraphCommit;
use crate::workspace::{
    is_protected_write_path_for_human, is_sensitive_search_path, resolve_confined_new_path,
    resolve_confined_path,
};
use srx_kit::{PartRegion, SurfaceError, ToolId};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Maximum status entries retained in each SCM section (`staged` and `unstaged`).
pub const MAX_SCM_FILES: usize = 1_024;
const MAX_SCM_COMMITS: usize = 20;
const MAX_GIT_HEAD_BYTES: u64 = 512;

/// Reads the current branch or short detached SHA from `.git/HEAD` without spawning `git`.
#[must_use]
pub fn read_git_head_branch(root: &Path) -> Option<String> {
    let dot_git = root.join(".git");
    let head_path = if dot_git.is_dir() {
        dot_git.join("HEAD")
    } else if dot_git.is_file() {
        let ptr_bytes =
            srx_sys::read_regular_file_capped(&dot_git, MAX_GIT_HEAD_BYTES, "gitdir pointer")
                .ok()?;
        let ptr_text = std::str::from_utf8(&ptr_bytes).ok()?;
        let first_line = ptr_text.lines().next()?.trim();
        let raw_dir = first_line.strip_prefix("gitdir:")?.trim();
        if raw_dir.is_empty() || raw_dir.chars().any(srx_proto::is_invisible_or_control) {
            return None;
        }
        let gitdir = Path::new(raw_dir);
        let raw_resolved = if gitdir.is_absolute() {
            gitdir.to_path_buf()
        } else {
            root.join(gitdir)
        };
        let mut normalized = PathBuf::new();
        for comp in raw_resolved.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if !normalized.pop() {
                        return None;
                    }
                }
                other => normalized.push(other.as_os_str()),
            }
        }
        normalized.join("HEAD")
    } else {
        return None;
    };
    let head_bytes =
        srx_sys::read_regular_file_capped(&head_path, MAX_GIT_HEAD_BYTES, "git HEAD").ok()?;
    let head_text = std::str::from_utf8(&head_bytes).ok()?;
    let line = head_text.lines().next()?.trim();
    if let Some(branch) = line.strip_prefix("ref: refs/heads/") {
        let clean = branch.trim();
        if clean.is_empty() || clean.chars().any(srx_proto::is_invisible_or_control) {
            return None;
        }
        return Some(clean.to_owned());
    }
    if let Some(ref_name) = line.strip_prefix("ref: ") {
        let clean = ref_name.trim();
        let tail = clean.rsplit('/').next().unwrap_or(clean).trim();
        if tail.is_empty() || tail.chars().any(srx_proto::is_invisible_or_control) {
            return None;
        }
        return Some(tail.to_owned());
    }
    if line.len() >= 7 && line.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(format!("@{}", &line[..7]));
    }
    None
}

fn parse_branch_header(header: &str) -> String {
    let body = header.strip_prefix("## ").unwrap_or(header).trim();
    if let Some(rest) = body.strip_prefix("No commits yet on ") {
        return rest.split("...").next().unwrap_or(rest).trim().to_owned();
    }
    if let Some(rest) = body.strip_prefix("Initial commit on ") {
        return rest.split("...").next().unwrap_or(rest).trim().to_owned();
    }
    body.split("...")
        .next()
        .unwrap_or(body)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_owned()
}

/// Parses NUL-delimited `git status --porcelain=v1 -z -b` output into `(branch, staged, unstaged)`.
#[must_use]
pub fn parse_git_porcelain_v1_z(bytes: &[u8]) -> (String, Vec<ScmFileStatus>, Vec<ScmFileStatus>) {
    let mut branch = String::new();
    let mut staged = Vec::new();
    let mut unstaged = Vec::new();

    let mut records = bytes.split(|&b| b == 0).filter(|r| !r.is_empty());
    while let Some(raw) = records.next() {
        let Ok(rec) = std::str::from_utf8(raw) else {
            continue;
        };
        if rec.starts_with("## ") {
            branch = parse_branch_header(rec);
            continue;
        }
        if rec.len() < 4 || rec.as_bytes().get(2) != Some(&b' ') {
            continue;
        }
        let mut chars = rec.chars();
        let Some(index_status) = chars.next() else {
            continue;
        };
        let Some(worktree_status) = chars.next() else {
            continue;
        };
        let path = rec[3..].to_owned();
        if matches!(index_status, 'R' | 'C') {
            // In `-z` format, renames and copies follow with the original path record.
            let _ = records.next();
        }
        if index_status == '?' && worktree_status == '?' {
            if unstaged.len() < MAX_SCM_FILES {
                unstaged.push(ScmFileStatus {
                    path,
                    index_status,
                    worktree_status,
                    staged: false,
                    untracked: true,
                });
            }
            continue;
        }
        if index_status != ' ' && staged.len() < MAX_SCM_FILES {
            staged.push(ScmFileStatus {
                path: path.clone(),
                index_status,
                worktree_status,
                staged: true,
                untracked: false,
            });
        }
        if worktree_status != ' ' && unstaged.len() < MAX_SCM_FILES {
            unstaged.push(ScmFileStatus {
                path,
                index_status,
                worktree_status,
                staged: false,
                untracked: false,
            });
        }
    }
    (branch, staged, unstaged)
}

fn normalize_scm_path(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('/')
        .trim_start_matches("./")
        .to_owned()
}

fn validate_scm_rel_path(
    root: &Path,
    rel_path: &str,
    must_exist: bool,
    reject_protected: bool,
) -> Result<String, SurfaceError> {
    let rel = normalize_scm_path(rel_path);
    if rel.is_empty()
        || rel.len() > crate::workspace::MAX_WORKSPACE_PATH_BYTES
        || rel.chars().any(srx_proto::is_invisible_or_control)
        || rel.starts_with('/')
        || rel.contains('\\')
        || is_sensitive_search_path(&rel)
    {
        return Err(SurfaceError::Platform(format!(
            "invalid SCM path: {rel_path}"
        )));
    }
    for comp in Path::new(&rel).components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SurfaceError::Platform(format!(
                    "SCM path escape rejected: {rel_path}"
                )));
            }
        }
    }
    if reject_protected {
        if is_protected_write_path_for_human(&rel) {
            return Err(SurfaceError::Platform(format!(
                "protected path write denied: {rel}"
            )));
        }
        let _ = if must_exist {
            resolve_confined_path(root, &rel)?
        } else {
            resolve_confined_new_path(root, &rel)?
        };
    } else if must_exist {
        let _ = resolve_confined_path(root, &rel)?;
    }
    Ok(rel)
}

fn run_git(root: &Path, args: &[&str]) -> Result<std::process::Output, SurfaceError> {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| SurfaceError::Platform(format!("git invocation failed: {e}")))
}

fn git_stderr_summary(output: &std::process::Output) -> String {
    let msg = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if msg.is_empty() {
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    } else {
        msg
    }
}

fn workspace_root(view: &SharbhDesktopView) -> Result<PathBuf, SurfaceError> {
    view.workspace
        .root
        .clone()
        .ok_or_else(|| SurfaceError::Platform("no workspace directory configured".to_owned()))
}

fn is_unborn_head_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("unknown revision")
        || lower.contains("ambiguous argument 'head'")
        || lower.contains("not a valid object name")
        || lower.contains("needed a single revision")
}

impl SharbhDesktopView {
    /// Refreshes live Git status and recent commit graph for `workspace.root` (read-only safe).
    pub fn scm_refresh(&mut self) -> Result<(), SurfaceError> {
        let root = workspace_root(self)?;
        let status_out = run_git(&root, &["status", "--porcelain=v1", "-z", "-b", "-uall"])?;
        if !status_out.status.success() {
            let err = git_stderr_summary(&status_out);
            self.scm.branch.clear();
            self.scm.staged.clear();
            self.scm.unstaged.clear();
            self.scm.last_error = Some(err.clone());
            self.mark_region_dirty(PartRegion::WorkspaceRail);
            return Err(SurfaceError::Platform(format!("git status failed: {err}")));
        }

        let (branch, staged, unstaged) = parse_git_porcelain_v1_z(&status_out.stdout);
        self.scm.branch = branch;
        self.scm.staged = staged;
        self.scm.unstaged = unstaged;
        self.scm.last_error = None;

        let log_count = MAX_SCM_COMMITS.to_string();
        if let Ok(log_out) = run_git(
            &root,
            &["log", "-n", &log_count, "--pretty=format:%H%x1f%an%x1f%s"],
        ) && log_out.status.success()
        {
            let text = String::from_utf8_lossy(&log_out.stdout);
            let commits: Vec<ScmGraphCommit> = text
                .lines()
                .filter_map(|line| {
                    let mut parts = line.splitn(3, '\x1f');
                    let oid = parts.next()?.trim();
                    let author = parts.next()?.trim();
                    let msg = parts.next()?.trim();
                    (!oid.is_empty()).then(|| ScmGraphCommit {
                        oid: oid.to_owned(),
                        short_message: msg.to_owned(),
                        author: author.to_owned(),
                        parents: Vec::new(),
                        refs: Vec::new(),
                        lane: 0,
                    })
                })
                .collect();
            self.shell.ide_mut().scm_graph.set_commits(commits);
        } else {
            self.shell.ide_mut().scm_graph.set_commits(Vec::new());
        }

        self.mark_region_dirty(PartRegion::WorkspaceRail);
        Ok(())
    }

    /// Stages one confined file path via `git add -- <rel>`.
    pub fn scm_stage_file(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = workspace_root(self)?;
        let rel = validate_scm_rel_path(&root, rel_path, false, false)?;
        let out = run_git(&root, &["add", "--", &rel])?;
        if !out.status.success() {
            return Err(SurfaceError::Platform(format!(
                "git add failed: {}",
                git_stderr_summary(&out)
            )));
        }
        self.scm_refresh()?;
        self.status_message = format!("Staged {rel}.");
        Ok(())
    }

    /// Unstages one confined file path, falling back to `git rm --cached` on unborn HEAD.
    pub fn scm_unstage_file(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = workspace_root(self)?;
        let rel = validate_scm_rel_path(&root, rel_path, false, false)?;
        let out = run_git(&root, &["reset", "-q", "HEAD", "--", &rel])?;
        if !out.status.success() {
            let err = git_stderr_summary(&out);
            if is_unborn_head_error(&err) {
                let rm_out = run_git(&root, &["rm", "--cached", "-q", "--", &rel])?;
                if !rm_out.status.success() {
                    return Err(SurfaceError::Platform(format!(
                        "git unstage failed: {}",
                        git_stderr_summary(&rm_out)
                    )));
                }
            } else {
                return Err(SurfaceError::Platform(format!("git unstage failed: {err}")));
            }
        }
        self.scm_refresh()?;
        self.status_message = format!("Unstaged {rel}.");
        Ok(())
    }

    /// Stages all workspace changes via `git add -A`.
    pub fn scm_stage_all(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = workspace_root(self)?;
        let out = run_git(&root, &["add", "-A"])?;
        if !out.status.success() {
            return Err(SurfaceError::Platform(format!(
                "git add -A failed: {}",
                git_stderr_summary(&out)
            )));
        }
        self.scm_refresh()?;
        self.status_message = "Staged all changes.".to_owned();
        Ok(())
    }

    /// Unstages all staged entries, falling back to `git rm --cached -r -q .` on unborn HEAD.
    pub fn scm_unstage_all(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = workspace_root(self)?;
        let out = run_git(&root, &["reset", "-q", "HEAD"])?;
        if !out.status.success() {
            let err = git_stderr_summary(&out);
            if is_unborn_head_error(&err) {
                let rm_out = run_git(&root, &["rm", "--cached", "-r", "-q", "."])?;
                if !rm_out.status.success() {
                    return Err(SurfaceError::Platform(format!(
                        "git unstage all failed: {}",
                        git_stderr_summary(&rm_out)
                    )));
                }
            } else {
                return Err(SurfaceError::Platform(format!(
                    "git unstage all failed: {err}"
                )));
            }
        }
        self.scm_refresh()?;
        self.status_message = "Unstaged all changes.".to_owned();
        Ok(())
    }

    /// Discards unstaged changes for one confined non-protected file (or deletes an untracked file).
    pub fn scm_discard_file(
        &mut self,
        rel_path: &str,
        untracked: bool,
    ) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = workspace_root(self)?;
        let rel = validate_scm_rel_path(&root, rel_path, untracked, true)?;
        if untracked {
            self.explorer_delete_path(&rel)?;
        } else {
            let out = run_git(&root, &["checkout", "--", &rel])?;
            if !out.status.success() {
                return Err(SurfaceError::Platform(format!(
                    "git checkout failed: {}",
                    git_stderr_summary(&out)
                )));
            }
            if self
                .workspace
                .active_doc
                .as_ref()
                .is_some_and(|d| d.rel_path == rel)
            {
                let _ = self.open_workspace_file(&rel);
            }
        }
        self.scm_refresh()?;
        self.status_message = format!("Discarded changes in {rel}.");
        Ok(())
    }

    /// Opens the live unified diff for `rel_path` in the right `Review / Diff` drawer (read-only safe).
    pub fn scm_open_file_diff(
        &mut self,
        rel_path: &str,
        staged: bool,
        untracked: bool,
    ) -> Result<(), SurfaceError> {
        let root = workspace_root(self)?;
        let rel = validate_scm_rel_path(&root, rel_path, untracked, false)?;
        if untracked {
            return self.open_workspace_file(&rel);
        }
        let out = if staged {
            run_git(&root, &["diff", "--cached", "--", &rel])?
        } else {
            run_git(&root, &["diff", "--", &rel])?
        };
        if !out.status.success() {
            return Err(SurfaceError::Platform(format!(
                "git diff failed: {}",
                git_stderr_summary(&out)
            )));
        }
        let diff_text = String::from_utf8_lossy(&out.stdout);
        let (hunks, headers, _truncated) = parse_unified_diff_with_headers(&diff_text);
        let count = hunks.len();
        self.shell.diff_review.hunks = hunks;
        self.hunk_headers = headers;
        self.selected_hunk_index = 0;
        self.set_drawer_view(ToolId::Review, Some(ReviewSubTab::Diff));
        self.inspector_open = true;
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.status_message = format!(
            "Opened {} diff for {rel} ({count} hunk(s)).",
            if staged { "staged" } else { "unstaged" }
        );
        Ok(())
    }

    /// Commits staged changes with DCO sign-off (`git commit -s -m`), preserving hooks and signing.
    pub fn scm_commit_staged(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let msg = self.scm.commit_message.trim().to_owned();
        if msg.is_empty() {
            return Err(SurfaceError::Platform(
                "commit message cannot be empty".to_owned(),
            ));
        }
        let root = workspace_root(self)?;
        if self.scm.staged.is_empty() {
            let _ = self.scm_refresh();
        }
        if self.scm.staged.is_empty() {
            return Err(SurfaceError::Platform(
                "no staged changes to commit".to_owned(),
            ));
        }
        let out = run_git(&root, &["commit", "-s", "-m", &msg])?;
        if !out.status.success() {
            return Err(SurfaceError::Platform(format!(
                "git commit failed: {}",
                git_stderr_summary(&out)
            )));
        }
        self.scm.commit_message.clear();
        self.scm_refresh()?;
        let summary = format!("Committed: {msg}");
        self.status_message = summary.clone();
        Ok(summary)
    }
}
