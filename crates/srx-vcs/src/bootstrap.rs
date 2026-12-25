//! `PlainFolder` trust guard and committed-`HEAD` `.worktreeinclude` bootstrap runner (`W-01`, `VCS-07`).

use crate::audit::is_bidi_override;
use crate::runner::{HardenedGitRunner, oid_to_hex, stderr_tail};
use crate::schema::validate_canonical_oid;
use crate::{
    BootstrapEntry, BootstrapLinkKind, VcsError, WorktreeBootstrapRunner, WorktreeBootstrapSpec,
};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher, is_protected_path};
use srx_proto::{ConfigLayer, Oid};
use srx_sys::{ConfinedDir, NativeFs, OsFs, SysError};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const DEFAULT_MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES: usize = 128 * 1024 * 1024;
const MAX_BOOTSTRAP_ENTRIES: usize = 256;
const MAX_BOOTSTRAP_PATH_BYTES: usize = 1_024;

/// Detected workspace VCS classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceKind {
    GitRepo,
    PlainFolder,
}

/// Disables `ConfigLayer::TrustedRepoHead` permanently for non-Git folders.
pub struct PlainFolderGuard;

impl PlainFolderGuard {
    /// Classifies `root`. Does not follow symlinks or load `.srx/` files.
    pub fn classify(root: &Path) -> WorkspaceKind {
        let dot_git = root.join(".git");
        match fs::symlink_metadata(&dot_git) {
            Ok(meta) if meta.file_type().is_symlink() => WorkspaceKind::PlainFolder,
            Ok(meta) if meta.is_dir() => WorkspaceKind::GitRepo,
            Ok(meta) if meta.is_file() && meta.len() <= 4096 => {
                match crate::audit::read_file_nofollow_capped(&dot_git, 4096) {
                    Ok(bytes)
                        if std::str::from_utf8(&bytes)
                            .is_ok_and(|content| content.trim_start().starts_with("gitdir:")) =>
                    {
                        WorkspaceKind::GitRepo
                    }
                    _ => WorkspaceKind::PlainFolder,
                }
            }
            _ => WorkspaceKind::PlainFolder,
        }
    }

    /// Returns whether `layer` may load for the given workspace kind.
    pub fn allows_config_layer(kind: WorkspaceKind, layer: ConfigLayer) -> bool {
        !(kind == WorkspaceKind::PlainFolder && layer == ConfigLayer::TrustedRepoHead)
    }
}

const EXTRA_SECRET_FILE_PATTERNS: &[&str] = &[
    ".env",
    ".envrc",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    ".vault-token",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials.json",
    "master.key",
    "terraform.tfstate",
];

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const ALLOWED_TEMPLATE_SUFFIXES: &[&str] = &[".example", ".template", ".sample", ".dist"];

/// Validates and applies `.worktreeinclude` specs that come only from committed `HEAD`.
#[derive(Default)]
pub struct SafeWorktreeBootstrapRunner {
    repo_root: Option<PathBuf>,
    runner: HardenedGitRunner,
    matcher: LinearSecretMatcher,
    allow_symlinks: bool,
    max_file_bytes: usize,
    max_total_bytes: usize,
}

impl SafeWorktreeBootstrapRunner {
    /// Creates a validation-only bootstrap runner with default limits.
    pub fn new() -> Self {
        Self {
            repo_root: None,
            runner: HardenedGitRunner::new(),
            matcher: LinearSecretMatcher::new(),
            allow_symlinks: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }

    /// Creates a runner bound to `repo_root` for `HEAD` blob reads and atomic copies.
    pub fn for_repo(repo_root: PathBuf) -> Self {
        Self {
            repo_root: Some(repo_root),
            ..Self::new()
        }
    }

    /// Overrides whether `BootstrapLinkKind::Symlink` passes validation (default: `false`).
    pub fn with_allow_symlinks(mut self, allow: bool) -> Self {
        self.allow_symlinks = allow;
        self
    }

    /// Overrides the maximum byte size that this runner copies for one file.
    pub fn with_max_file_bytes(mut self, max_bytes: usize) -> Self {
        self.max_file_bytes = max_bytes.max(1);
        self
    }

    /// Overrides the maximum total bytes that this runner copies across one manifest.
    pub fn with_max_total_bytes(mut self, max_bytes: usize) -> Self {
        self.max_total_bytes = max_bytes.max(1);
        self
    }

    /// Parses a `.worktreeinclude` TOML subset or line-list manifest.
    pub fn parse_manifest(head_oid: Oid, raw: &str) -> Result<WorktreeBootstrapSpec, VcsError> {
        validate_canonical_oid(&head_oid)?;
        if raw.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: "manifest exceeds 64 KiB limit".to_owned(),
            });
        }
        let entries = if looks_like_toml(raw) {
            parse_toml_entries(raw)?
        } else {
            parse_linelist_entries(raw)?
        };
        Ok(WorktreeBootstrapSpec {
            head_oid,
            manifest_path: ".worktreeinclude".to_owned(),
            entries,
        })
    }

    fn is_protected_dir_path(rel: &str) -> bool {
        let lower = rel.to_ascii_lowercase();
        let segments: Vec<&str> = lower.split('/').collect();
        segments.is_empty()
            || segments[0] == "plan"
            || (segments.len() >= 2 && segments[0] == ".github" && segments[1] == "workflows")
            || segments.iter().any(|seg| {
                matches!(
                    *seg,
                    ".srx"
                        | ".cargo"
                        | ".git"
                        | ".githooks"
                        | ".agents"
                        | ".claude"
                        | ".codex"
                        | ".cursor"
                        | ".gemini"
                        | ".kube"
                        | ".docker"
                        | ".aws"
                        | ".ssh"
                        | ".gnupg"
                        | ".azure"
                )
            })
    }

    fn is_allowed_env_template(rel: &str) -> bool {
        if Self::is_protected_dir_path(rel) {
            return false;
        }
        let lower = rel.to_ascii_lowercase();
        let last = lower.rsplit('/').next().unwrap_or(&lower);
        last.starts_with(".env.")
            && ALLOWED_TEMPLATE_SUFFIXES
                .iter()
                .any(|suf| last.ends_with(suf))
    }

    fn is_secret_path(rel: &str) -> bool {
        let lower = rel.to_ascii_lowercase();
        let file_name = lower.rsplit('/').next().unwrap_or(&lower);
        EXTRA_SECRET_FILE_PATTERNS.contains(&file_name)
            || file_name.starts_with(".env.")
            || file_name.starts_with("id_rsa")
            || file_name.starts_with("id_ed25519")
            || file_name.starts_with("id_ecdsa")
            || file_name.starts_with("id_dsa")
            || (file_name.starts_with("credentials") && file_name.ends_with(".json"))
            || (file_name.starts_with("service-account") && file_name.ends_with(".json"))
            || file_name.ends_with(".pem")
            || file_name.ends_with(".key")
            || file_name.ends_with(".p12")
            || file_name.ends_with(".pfx")
            || file_name.ends_with(".jks")
            || file_name.ends_with(".keystore")
            || file_name.ends_with(".kdbx")
            || file_name.ends_with(".tfvars")
            || file_name.starts_with("terraform.tfstate")
            || lower.contains("/.aws/")
            || lower.starts_with(".aws/")
            || lower.contains("/.ssh/")
            || lower.starts_with(".ssh/")
            || lower.contains("/.gnupg/")
            || lower.starts_with(".gnupg/")
            || lower.contains("/.azure/")
            || lower.starts_with(".azure/")
            || lower.contains("/.config/gcloud/")
            || lower.starts_with(".config/gcloud/")
            || lower == ".kube/config"
            || lower.ends_with("/.kube/config")
            || lower == ".docker/config.json"
            || lower.ends_with("/.docker/config.json")
            || lower == ".bundle/config"
            || lower.ends_with("/.bundle/config")
            || lower == ".gem/credentials"
            || lower.ends_with("/.gem/credentials")
            || lower == ".composer/auth.json"
            || lower.ends_with("/.composer/auth.json")
            || (file_name.starts_with("credentials") && lower.contains(".cargo/"))
    }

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

    fn is_forbidden_structural_path(rel: &str) -> Result<(), String> {
        if rel.is_empty()
            || rel.len() > MAX_BOOTSTRAP_PATH_BYTES
            || rel.starts_with('/')
            || rel.starts_with('\\')
            || rel.contains('\\')
            || rel.contains('\0')
            || rel.contains(':')
            || rel.bytes().any(|b| b < 0x20 || b == 0x7f)
            || rel
                .chars()
                .any(|c| c.is_control() || Self::is_invisible_format(c))
        {
            return Err(
                "absolute, control, invisible, drive, or backslash path rejected".to_owned(),
            );
        }
        let lower = rel.to_ascii_lowercase();
        for seg in lower.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err("traversal or empty path segment rejected".to_owned());
            }
            if seg.starts_with(' ') || seg.ends_with(' ') || seg.ends_with('.') {
                return Err("path segment starts or ends with a space or dot".to_owned());
            }
            if seg == ".git" || seg == ".srx" {
                return Err("protected VCS or config directory rejected".to_owned());
            }
            let stem = seg.split('.').next().unwrap_or(seg);
            if WINDOWS_RESERVED_NAMES.contains(&stem) {
                return Err("reserved device name rejected".to_owned());
            }
        }
        Ok(())
    }
}

impl WorktreeBootstrapRunner for SafeWorktreeBootstrapRunner {
    fn read_from_head(&self, head_oid: &Oid) -> Result<Option<WorktreeBootstrapSpec>, VcsError> {
        validate_canonical_oid(head_oid)?;
        let Some(repo_root) = &self.repo_root else {
            return Ok(None);
        };
        let hex = oid_to_hex(head_oid);
        let (code, ls_out, ls_err) =
            self.runner
                .run_status(repo_root, &["ls-tree", &hex, "--", ".worktreeinclude"], &[])?;
        if code != 0 {
            return Err(VcsError::SubprocessFailed {
                exit_code: code,
                stderr_tail: stderr_tail(&ls_err),
            });
        }
        let ls_text = String::from_utf8_lossy(&ls_out);
        let Some(first) = ls_text.lines().next() else {
            return Ok(None);
        };
        let mode = first.split_whitespace().next().unwrap_or("");
        if mode != "100644" && mode != "100755" {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: format!("manifest mode {mode} is not a regular file"),
            });
        }
        let spec_ref = format!("{hex}:.worktreeinclude");
        let size_str = self
            .runner
            .run_utf8(repo_root, &["cat-file", "-s", &spec_ref], &[])?;
        let size: u64 = size_str
            .parse()
            .map_err(|_| VcsError::Io(format!("invalid manifest size '{size_str}'")))?;
        if size > MAX_MANIFEST_BYTES {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: "manifest exceeds 64 KiB limit".to_owned(),
            });
        }
        let raw_bytes = self
            .runner
            .run(repo_root, &["cat-file", "blob", &spec_ref], &[])?;
        let raw = String::from_utf8(raw_bytes).map_err(|_| VcsError::BootstrapPathRejected {
            path: ".worktreeinclude".to_owned(),
            reason: "manifest is not valid UTF-8".to_owned(),
        })?;
        Self::parse_manifest(*head_oid, &raw).map(Some)
    }

    fn validate_spec(&self, spec: &WorktreeBootstrapSpec) -> Result<(), VcsError> {
        validate_canonical_oid(&spec.head_oid)?;
        if spec.manifest_path != ".worktreeinclude" {
            return Err(VcsError::BootstrapPathRejected {
                path: spec.manifest_path.clone(),
                reason: "manifest must be .worktreeinclude".to_owned(),
            });
        }
        if spec.entries.len() > MAX_BOOTSTRAP_ENTRIES {
            return Err(VcsError::BootstrapPathRejected {
                path: spec.manifest_path.clone(),
                reason: "manifest entry count exceeds limit".to_owned(),
            });
        }
        let mut seen = HashSet::new();
        for entry in &spec.entries {
            let p = &entry.relative_path;
            if let Err(reason) = Self::is_forbidden_structural_path(p) {
                return Err(VcsError::BootstrapPathRejected {
                    path: p.clone(),
                    reason,
                });
            }
            if entry.link_kind == BootstrapLinkKind::Symlink && !self.allow_symlinks {
                return Err(VcsError::BootstrapPathRejected {
                    path: p.clone(),
                    reason: "agent worktrees do not permit symlink entries".to_owned(),
                });
            }
            let key = p.to_ascii_lowercase();
            if !seen.insert(key) {
                return Err(VcsError::BootstrapPathRejected {
                    path: p.clone(),
                    reason: "duplicate bootstrap entry rejected".to_owned(),
                });
            }
            if Self::is_protected_dir_path(p) {
                return Err(VcsError::BootstrapPathRejected {
                    path: p.clone(),
                    reason: "protected repository directory rejected".to_owned(),
                });
            }
            if Self::is_secret_path(p)
                && !(entry.sandbox_template && Self::is_allowed_env_template(p))
            {
                return Err(VcsError::BootstrapSecretRejected { path: p.clone() });
            }
            if is_protected_path(p) && !(entry.sandbox_template && Self::is_allowed_env_template(p))
            {
                return Err(VcsError::BootstrapPathRejected {
                    path: p.clone(),
                    reason: "protected repository path rejected".to_owned(),
                });
            }
        }
        Ok(())
    }

    fn apply_atomic(&self, worktree: &Path, spec: &WorktreeBootstrapSpec) -> Result<(), VcsError> {
        self.validate_spec(spec)?;
        let dst_confined =
            ConfinedDir::open(worktree).map_err(|e| VcsError::BootstrapPathRejected {
                path: worktree.display().to_string(),
                reason: e.to_string(),
            })?;
        let src_confined = match &self.repo_root {
            Some(repo) => ConfinedDir::open(repo).map_err(|e| VcsError::BootstrapPathRejected {
                path: repo.display().to_string(),
                reason: e.to_string(),
            })?,
            None => ConfinedDir::open(worktree).map_err(|e| VcsError::BootstrapPathRejected {
                path: worktree.display().to_string(),
                reason: e.to_string(),
            })?,
        };

        // Phase 1: read full bytes (fail closed on truncation, symlink, or IO) and scan for secrets.
        let mut staged_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(spec.entries.len());
        let mut total_bytes = 0usize;
        for entry in &spec.entries {
            let cap = (self.max_file_bytes as u64).saturating_add(1);
            let bytes = match NativeFs.read_capped_under(&src_confined, &entry.relative_path, cap) {
                Ok(b) => b,
                Err(SysError::PathTraversal(reason)) => {
                    return Err(VcsError::BootstrapPathRejected {
                        path: entry.relative_path.clone(),
                        reason,
                    });
                }
                Err(e) => {
                    return Err(VcsError::BootstrapPathRejected {
                        path: entry.relative_path.clone(),
                        reason: e.to_string(),
                    });
                }
            };
            if bytes.len() > self.max_file_bytes {
                return Err(VcsError::BootstrapPathRejected {
                    path: entry.relative_path.clone(),
                    reason: "bootstrap file exceeds per-file byte limit".to_owned(),
                });
            }
            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > self.max_total_bytes {
                return Err(VcsError::BootstrapPathRejected {
                    path: entry.relative_path.clone(),
                    reason: "bootstrap manifest exceeds total byte limit".to_owned(),
                });
            }
            if matches!(self.matcher.scan(&bytes), ScrubStatus::SecretFound { .. }) {
                return Err(VcsError::BootstrapSecretRejected {
                    path: entry.relative_path.clone(),
                });
            }
            if self.repo_root.is_some() {
                staged_files.push((entry.relative_path.clone(), bytes));
            }
        }

        // Phase 2: snapshot pre-existing targets and restore them on mid-batch write error.
        let mut backups: Vec<(String, Option<Vec<u8>>)> = Vec::with_capacity(staged_files.len());
        for (rel, bytes) in &staged_files {
            let dst_target = worktree.join(rel);
            let prev = match fs::symlink_metadata(&dst_target) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(VcsError::BootstrapPathRejected {
                            path: rel.clone(),
                            reason: "existing destination target is not a regular file".to_owned(),
                        });
                    }
                    let cap = (self.max_file_bytes as u64).saturating_add(1);
                    let existing = NativeFs
                        .read_capped_under(&dst_confined, rel, cap)
                        .map_err(|e| VcsError::BootstrapPathRejected {
                            path: rel.clone(),
                            reason: format!("cannot snapshot existing target: {e}"),
                        })?;
                    if existing.len() > self.max_file_bytes {
                        return Err(VcsError::BootstrapPathRejected {
                            path: rel.clone(),
                            reason: "existing destination target exceeds backup byte limit"
                                .to_owned(),
                        });
                    }
                    Some(existing)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(VcsError::BootstrapPathRejected {
                        path: rel.clone(),
                        reason: format!("cannot stat destination target: {e}"),
                    });
                }
            };
            if let Err(err) = NativeFs.write_atomic_under(&dst_confined, rel, bytes) {
                for (prior_rel, prior_bytes) in backups.iter().rev() {
                    if let Some(old_data) = prior_bytes {
                        let _ = NativeFs.write_atomic_under(&dst_confined, prior_rel, old_data);
                    } else {
                        let prior_path = worktree.join(prior_rel);
                        if let Ok(m) = fs::symlink_metadata(&prior_path)
                            && !m.file_type().is_symlink()
                            && m.file_type().is_file()
                        {
                            let _ = fs::remove_file(&prior_path);
                        }
                        remove_empty_parents(worktree, prior_rel);
                    }
                }
                return Err(VcsError::Io(format!(
                    "atomic bootstrap write failed for {rel}: {err}"
                )));
            }
            backups.push((rel.clone(), prev));
        }
        Ok(())
    }
}

fn remove_empty_parents(root: &Path, rel: &str) {
    let mut cur = PathBuf::from(rel);
    while let Some(parent) = cur.parent() {
        if parent.as_os_str().is_empty() {
            break;
        }
        let abs = root.join(parent);
        let Ok(meta) = fs::symlink_metadata(&abs) else {
            break;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            break;
        }
        if fs::remove_dir(&abs).is_err() {
            break;
        }
        cur = parent.to_path_buf();
    }
}

fn looks_like_toml(raw: &str) -> bool {
    raw.lines().any(|line| {
        let t = line.trim();
        t == "[[entries]]"
            || t.split_once('=')
                .is_some_and(|(k, _)| matches!(k.trim(), "paths" | "include"))
    })
}

fn parse_linelist_entries(raw: &str) -> Result<Vec<BootstrapEntry>, VcsError> {
    let mut entries = Vec::new();
    for line in raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if entries.len() >= MAX_BOOTSTRAP_ENTRIES {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: "manifest entry count exceeds limit".to_owned(),
            });
        }
        entries.push(BootstrapEntry {
            relative_path: line.to_owned(),
            link_kind: BootstrapLinkKind::Copy,
            sandbox_template: false,
        });
    }
    Ok(entries)
}

fn parse_toml_entries(raw: &str) -> Result<Vec<BootstrapEntry>, VcsError> {
    let mut entries = Vec::new();
    let mut current: Option<(Option<String>, Option<BootstrapLinkKind>, Option<bool>)> = None;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[entries]]" {
            if let Some((path_opt, link_kind_opt, sandbox_opt)) = current.take() {
                let Some(relative_path) = path_opt else {
                    return Err(VcsError::BootstrapPathRejected {
                        path: ".worktreeinclude".to_owned(),
                        reason: "TOML [[entries]] block does not have path".to_owned(),
                    });
                };
                if entries.len() >= MAX_BOOTSTRAP_ENTRIES {
                    return Err(VcsError::BootstrapPathRejected {
                        path: ".worktreeinclude".to_owned(),
                        reason: "manifest entry count exceeds limit".to_owned(),
                    });
                }
                entries.push(BootstrapEntry {
                    relative_path,
                    link_kind: link_kind_opt.unwrap_or(BootstrapLinkKind::Copy),
                    sandbox_template: sandbox_opt.unwrap_or(false),
                });
            }
            current = Some((None, None, None));
            continue;
        }
        if line.starts_with('[') {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: format!("unsupported TOML section {line}"),
            });
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: format!("invalid TOML line {line}"),
            });
        };
        let key = k.trim();
        let val = v.trim();
        if let Some((ref mut path_opt, ref mut link_kind, ref mut sandbox_template)) = current {
            match key {
                "relative_path" | "path" => {
                    if path_opt.is_some() {
                        return Err(VcsError::BootstrapPathRejected {
                            path: ".worktreeinclude".to_owned(),
                            reason: "duplicate path key in TOML [[entries]] block".to_owned(),
                        });
                    }
                    *path_opt = Some(parse_toml_string(val)?);
                }
                "link_kind" => {
                    if link_kind.is_some() {
                        return Err(VcsError::BootstrapPathRejected {
                            path: ".worktreeinclude".to_owned(),
                            reason: "duplicate link_kind key in TOML [[entries]] block".to_owned(),
                        });
                    }
                    let s = parse_toml_string(val)?;
                    *link_kind = Some(match s.as_str() {
                        "copy" | "Copy" => BootstrapLinkKind::Copy,
                        "symlink" | "Symlink" => BootstrapLinkKind::Symlink,
                        other => {
                            return Err(VcsError::BootstrapPathRejected {
                                path: ".worktreeinclude".to_owned(),
                                reason: format!("invalid link_kind '{other}'"),
                            });
                        }
                    });
                }
                "sandbox_template" => {
                    if sandbox_template.is_some() {
                        return Err(VcsError::BootstrapPathRejected {
                            path: ".worktreeinclude".to_owned(),
                            reason: "duplicate sandbox_template key in TOML [[entries]] block"
                                .to_owned(),
                        });
                    }
                    *sandbox_template = Some(match val {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(VcsError::BootstrapPathRejected {
                                path: ".worktreeinclude".to_owned(),
                                reason: format!("invalid sandbox_template boolean '{val}'"),
                            });
                        }
                    });
                }
                other => {
                    return Err(VcsError::BootstrapPathRejected {
                        path: ".worktreeinclude".to_owned(),
                        reason: format!("unknown TOML key '{other}'"),
                    });
                }
            }
        } else if key == "paths" || key == "include" {
            let list = parse_toml_string_array(val)?;
            for rel in list {
                if entries.len() >= MAX_BOOTSTRAP_ENTRIES {
                    return Err(VcsError::BootstrapPathRejected {
                        path: ".worktreeinclude".to_owned(),
                        reason: "manifest entry count exceeds limit".to_owned(),
                    });
                }
                entries.push(BootstrapEntry {
                    relative_path: rel,
                    link_kind: BootstrapLinkKind::Copy,
                    sandbox_template: false,
                });
            }
        } else {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: format!("unknown top-level TOML key '{key}'"),
            });
        }
    }

    if let Some((path_opt, link_kind_opt, sandbox_opt)) = current.take() {
        let Some(relative_path) = path_opt else {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: "TOML [[entries]] block does not have path".to_owned(),
            });
        };
        if entries.len() >= MAX_BOOTSTRAP_ENTRIES {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: "manifest entry count exceeds limit".to_owned(),
            });
        }
        entries.push(BootstrapEntry {
            relative_path,
            link_kind: link_kind_opt.unwrap_or(BootstrapLinkKind::Copy),
            sandbox_template: sandbox_opt.unwrap_or(false),
        });
    }
    Ok(entries)
}

fn parse_toml_string(raw: &str) -> Result<String, VcsError> {
    let trimmed = raw.trim();
    let (quote, inner) =
        if let Some(s) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            ('"', s)
        } else if let Some(s) = trimmed
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
        {
            ('\'', s)
        } else {
            return Err(VcsError::BootstrapPathRejected {
                path: ".worktreeinclude".to_owned(),
                reason: format!("expected quoted TOML string, found '{trimmed}'"),
            });
        };
    if inner.contains(quote)
        || inner
            .chars()
            .any(|c| c.is_control() || SafeWorktreeBootstrapRunner::is_invisible_format(c))
    {
        return Err(VcsError::BootstrapPathRejected {
            path: ".worktreeinclude".to_owned(),
            reason: "TOML string contains embedded quote or control/invisible character".to_owned(),
        });
    }
    Ok(inner.to_owned())
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, VcsError> {
    let inner = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| VcsError::BootstrapPathRejected {
            path: ".worktreeinclude".to_owned(),
            reason: format!("expected TOML array, found '{raw}'"),
        })?;
    let mut out = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        out.push(parse_toml_string(p)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_proto::RepoHashAlgo;

    fn sample_oid() -> Oid {
        let mut bytes = [0u8; 32];
        bytes[..20].fill(0x11);
        Oid {
            algo: RepoHashAlgo::Sha1,
            bytes,
        }
    }

    #[test]
    fn bootstrap_rejects_zero_width_and_unicode_tag_paths() {
        let runner = SafeWorktreeBootstrapRunner::new();
        for bad in [".env\u{200B}", ".git\u{E0001}/config", "cfg\u{FEFF}.toml"] {
            let spec = WorktreeBootstrapSpec {
                head_oid: sample_oid(),
                manifest_path: ".worktreeinclude".to_owned(),
                entries: vec![BootstrapEntry {
                    relative_path: bad.to_owned(),
                    link_kind: BootstrapLinkKind::Copy,
                    sandbox_template: false,
                }],
            };
            assert!(
                runner.validate_spec(&spec).is_err(),
                "expected reject {bad}"
            );
        }
    }

    #[test]
    fn toml_manifest_parses_tight_assignment_and_rejects_dup_keys_and_embedded_quotes() {
        let oid = sample_oid();
        let parsed =
            SafeWorktreeBootstrapRunner::parse_manifest(oid, "paths=[\"config/app.toml\"]");
        assert!(parsed.is_ok());

        let dup = "[[entries]]\npath = \"a.txt\"\nlink_kind = \"copy\"\nlink_kind = \"copy\"";
        assert!(SafeWorktreeBootstrapRunner::parse_manifest(oid, dup).is_err());

        let embedded = "paths = [\"a\"b.txt\"]";
        assert!(SafeWorktreeBootstrapRunner::parse_manifest(oid, embedded).is_err());
    }
}
