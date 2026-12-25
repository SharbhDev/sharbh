//! Canonical case-folded protected-path matching for `Cedar` Invariant 3c.

/// Returns `true` when `rel_path` matches a protected path or fails canonicalization.
pub fn is_protected_path(rel_path: &str) -> bool {
    if rel_path
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        // Fail closed on control characters, invisible format chars, or Bidi override spoofing.
        return true;
    }
    if rel_path.trim() != rel_path {
        // Fail closed on leading or trailing whitespace evasion.
        return true;
    }
    let trimmed = rel_path;
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        // Fail closed on empty, NUL, backslash, drive-prefix, or NTFS ADS paths.
        return true;
    }

    let mut normalized = trimmed;
    while let Some(rest) = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
    {
        normalized = rest;
    }
    if normalized.is_empty() {
        return true;
    }

    let lower = normalized.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == ".." || s.ends_with('.') || s.ends_with(' '))
    {
        // Fail closed on traversal, unnormalized segments, or NTFS trailing-dot/space evasion.
        return true;
    }

    let first = segments[0];
    let last = segments[segments.len() - 1];

    if first == "plan"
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
                    | ".ssh"
                    | ".gnupg"
                    | ".aws"
                    | ".kube"
                    | ".vscode"
                    | ".devcontainer"
            )
        })
    {
        return true;
    }

    if segments.windows(2).any(|w| {
        w[0] == ".github"
            && matches!(
                w[1],
                "workflows" | "actions" | "codeowners" | "dependabot.yml" | "dependabot.yaml"
            )
    }) {
        return true;
    }

    if last.starts_with("rust-toolchain") || last == ".env" || last.starts_with(".env.") {
        return true;
    }

    if segments.len() == 1 && last == "plugin.toml" {
        return true;
    }

    matches!(
        last,
        "cargo.toml"
            | "deny.toml"
            | "build.rs"
            | "package.json"
            | "pnpm-workspace.yaml"
            | "pyproject.toml"
            | "setup.py"
            | "makefile"
            | "justfile"
            | "cmakelists.txt"
            | ".envrc"
            | ".npmrc"
            | ".netrc"
            | ".pypirc"
            | ".yarnrc"
            | ".yarnrc.yml"
            | ".pip.conf"
            | "dockerfile"
            | "containerfile"
            | "agents.md"
            | "claude.md"
            | "gemini.md"
            | "design.md"
            | "skill.md"
            | "codeowners"
            | ".mcp.json"
            | ".gitmodules"
            | ".gitconfig"
    )
}

/// Returns `true` when `rel_path` matches a protected path for `RFC-A` review elevation.
///
/// Covers everything in [`is_protected_path`] plus `Cargo.lock`, DDL/migration files, `auth`
/// path segments, and security-critical Track A crate roots (`design/review.md`).
pub fn is_review_protected_path(rel_path: &str) -> bool {
    if is_protected_path(rel_path) {
        return true;
    }
    let mut normalized = rel_path;
    while let Some(rest) = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
    {
        normalized = rest;
    }
    let lower = normalized.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    let last = segments.last().copied().unwrap_or("");
    if matches!(last, "cargo.lock" | "ddl.rs") {
        return true;
    }
    if segments
        .iter()
        .any(|seg| matches!(*seg, "migrations" | "auth"))
    {
        return true;
    }
    const REVIEW_PROTECTED_CRATES: &[&str] = &[
        "srx-policy",
        "srx-sandbox",
        "srx-proto",
        "srx-store",
        "srx-vcs",
        "srxd",
        "srx-verify",
        "srx-oracle",
        "srx-kernel",
        "srx-sys",
        "srx-web",
    ];
    segments.len() >= 2 && segments[0] == "crates" && REVIEW_PROTECTED_CRATES.contains(&segments[1])
}

/// Returns `true` when `rel_path` is a safe relative path confined inside a File Graph vault.
///
/// Rejects traversal (`..`), absolute paths, backslashes, drive prefixes, control/Bidi chars,
/// Windows reserved device names, and `.srx`/`.git` internal directories.
pub fn is_safe_vault_rel_path(rel_path: &str) -> bool {
    if rel_path
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return false;
    }
    if rel_path.trim() != rel_path {
        return false;
    }
    let trimmed = rel_path;
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        return false;
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    for seg in &segments {
        if seg.is_empty() || *seg == "." || *seg == ".." || seg.ends_with('.') || seg.ends_with(' ')
        {
            return false;
        }
        let lower = seg.to_ascii_lowercase();
        if matches!(lower.as_str(), ".git" | ".srx" | "plan" | ".ssh" | ".gnupg") {
            return false;
        }
        let stem = lower.split('.').next().unwrap_or(&lower);
        if matches!(
            stem,
            "con"
                | "prn"
                | "aux"
                | "nul"
                | "com1"
                | "com2"
                | "com3"
                | "com4"
                | "com5"
                | "com6"
                | "com7"
                | "com8"
                | "com9"
                | "lpt1"
                | "lpt2"
                | "lpt3"
                | "lpt4"
                | "lpt5"
                | "lpt6"
                | "lpt7"
                | "lpt8"
                | "lpt9"
        ) {
            return false;
        }
    }
    true
}

/// Returns `true` when `rel_path` targets `.srx/blobs` (or contains `.srx` + `blobs` with
/// unsafe canonicalization characters/segments). Leaves unrelated paths as `false`.
pub fn is_blob_pointer_path(rel_path: &str) -> bool {
    let lower_raw = rel_path.to_ascii_lowercase();
    let mentions_blob_dir = lower_raw.contains(".srx") && lower_raw.contains("blobs");
    if rel_path
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return mentions_blob_dir;
    }
    if rel_path.trim() != rel_path {
        return false;
    }
    let trimmed = rel_path;
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains('\0') || trimmed.contains('\\') || trimmed.contains(':') {
        return mentions_blob_dir;
    }

    let mut normalized = trimmed;
    while let Some(rest) = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
    {
        normalized = rest;
    }
    if normalized.is_empty() {
        return false;
    }

    let lower = normalized.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == ".." || s.ends_with('.') || s.ends_with(' '))
    {
        return mentions_blob_dir;
    }

    segments
        .windows(2)
        .any(|w| w[0] == ".srx" && w[1] == "blobs")
}

/// Closed allowlist of transient Git files permitted for explicit human edits, relative to `<git_dir>`.
pub const TRANSIENT_GIT_RELPATH_ALLOWLIST: &[&str] = &[
    "COMMIT_EDITMSG",
    "MERGE_MSG",
    "SQUASH_MSG",
    "TAG_EDITMSG",
    "addp-hunk-edit.diff",
    "rebase-merge/git-rebase-todo",
];

/// Caller principal evaluated by [`is_protected_write_path`] (`Invariant 3c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActorPrincipal {
    HumanExplicitCli,
    HumanInteractiveUi,
    AgentOrScan,
}

/// Cross-platform regular-file metadata returned by [`PathCheckFs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub is_regular: bool,
    pub owner_uid: u32,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
}

/// Errors emitted by [`PathCheckFs`] and [`validate_linked_worktree_gitfile`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathPolicyError {
    #[error("path policy denied: {0}")]
    Denied(String),
    #[error("target is not a regular file")]
    NotRegularFile,
    #[error("symlink or traversal rejected")]
    SymlinkOrTraversal,
    #[error("owner mismatch: expected uid {expected}, actual {actual}")]
    OwnerMismatch { expected: u32, actual: u32 },
    #[error("invalid linked-worktree gitfile: {0}")]
    InvalidGitFile(String),
    #[error("path check I/O error: {0}")]
    Io(String),
}

/// Pure filesystem abstraction keeping `srx-policy` free of direct OS I/O.
pub trait PathCheckFs {
    fn open_nofollow_nonblock_regular(
        &self,
        path: &std::path::Path,
    ) -> Result<FileMeta, PathPolicyError>;
    fn read_small_regular(
        &self,
        path: &std::path::Path,
        max_bytes: usize,
    ) -> Result<Vec<u8>, PathPolicyError>;
    fn current_uid(&self) -> u32;
}

/// Returns `true` when `rel_path` matches a sensitive path that search/indexers must skip.
pub fn is_sensitive_search_path(rel_path: &str) -> bool {
    if rel_path
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return true;
    }
    if rel_path.trim() != rel_path {
        // Fail closed on leading or trailing whitespace evasion.
        return true;
    }
    let trimmed = rel_path;
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        return true;
    }
    let mut normalized = trimmed;
    while let Some(rest) = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
    {
        normalized = rest;
    }
    if normalized.is_empty() {
        return true;
    }
    let lower = normalized.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == ".." || s.ends_with('.') || s.ends_with(' '))
    {
        return true;
    }
    if segments
        .iter()
        .any(|seg| matches!(*seg, ".git" | ".ssh" | ".gnupg" | ".aws" | ".kube" | ".srx"))
    {
        return true;
    }
    let last = segments[segments.len() - 1];
    last == ".env"
        || last.starts_with(".env.")
        || matches!(
            last,
            ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".pgpass"
                | "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
        )
        || last.ends_with(".pem")
        || last.ends_with(".key")
        || last.ends_with(".p12")
        || last.ends_with(".pfx")
        || last.ends_with(".kdbx")
}

/// Returns `true` when `git_rel_path` (relative to `<git_dir>`) matches [`TRANSIENT_GIT_RELPATH_ALLOWLIST`].
pub fn is_allowlisted_transient_git_relpath(git_rel_path: &str) -> bool {
    if git_rel_path.is_empty()
        || git_rel_path.trim() != git_rel_path
        || git_rel_path.chars().any(|c| {
            c.is_control() || crate::is_invisible_format(c) || matches!(c, '\u{2028}' | '\u{2029}')
        })
    {
        return false;
    }
    if git_rel_path.contains('\0') || git_rel_path.contains('\\') || git_rel_path.contains(':') {
        return false;
    }
    let mut normalized = git_rel_path;
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    if normalized.starts_with('/') {
        return false;
    }
    TRANSIENT_GIT_RELPATH_ALLOWLIST.contains(&normalized)
}

/// Evaluates `Invariant 3c` write protection for `rel_path` given `actor`.
///
/// Automated/agent actors remain blocked on every protected path. Explicit human actors may edit
/// only exact allowlisted transient Git commit/rebase files under `.git/`.
/// Padded names fail closed for every actor.
pub fn is_protected_write_path(rel_path: &str, actor: ActorPrincipal) -> bool {
    if !is_protected_path(rel_path) {
        return false;
    }
    if actor == ActorPrincipal::AgentOrScan {
        return true;
    }
    if rel_path.trim() != rel_path
        || rel_path
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        // Fail closed on padded, control, or invisible characters before the human allowlist.
        return true;
    }
    let mut normalized = rel_path;
    while let Some(rest) = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
    {
        normalized = rest;
    }
    let Some(after_git) = normalized.strip_prefix(".git/") else {
        return true;
    };
    !is_allowlisted_transient_git_relpath(after_git)
}

/// Validates a linked-worktree `.git` gitfile and resolves one allowlisted transient target.
///
/// Verifies symlink-free regular reads, current-UID ownership, and the `worktrees/<name>/gitdir`
/// back-pointer before returning `<resolved_gitdir>/<target_rel_inside_gitdir>`.
pub fn validate_linked_worktree_gitfile<F: PathCheckFs>(
    fs: &F,
    dot_git_file: &std::path::Path,
    target_rel_inside_gitdir: &str,
) -> Result<std::path::PathBuf, PathPolicyError> {
    if dot_git_file.file_name().and_then(|n| n.to_str()) != Some(".git") {
        return Err(PathPolicyError::InvalidGitFile(
            "linked worktree pointer must be named .git".to_owned(),
        ));
    }
    if !is_allowlisted_transient_git_relpath(target_rel_inside_gitdir) {
        return Err(PathPolicyError::Denied(format!(
            "git target not allowlisted: {target_rel_inside_gitdir}"
        )));
    }
    let uid = fs.current_uid();
    let dot_meta = fs.open_nofollow_nonblock_regular(dot_git_file)?;
    if !dot_meta.is_regular {
        return Err(PathPolicyError::NotRegularFile);
    }
    if dot_meta.owner_uid != uid {
        return Err(PathPolicyError::OwnerMismatch {
            expected: uid,
            actual: dot_meta.owner_uid,
        });
    }
    let raw = fs.read_small_regular(dot_git_file, 4_096)?;
    let content = std::str::from_utf8(&raw)
        .map_err(|_| PathPolicyError::InvalidGitFile("non-UTF8 .git file".to_owned()))?;
    let trimmed = content.trim();
    if trimmed
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(PathPolicyError::InvalidGitFile(
            "control or invisible character in .git file".to_owned(),
        ));
    }
    let Some(gitdir_raw) = trimmed.strip_prefix("gitdir:") else {
        return Err(PathPolicyError::InvalidGitFile(
            "missing gitdir: prefix".to_owned(),
        ));
    };
    let gitdir_str = gitdir_raw.trim();
    if gitdir_str.is_empty() || gitdir_str.contains('\0') {
        return Err(PathPolicyError::InvalidGitFile("empty gitdir".to_owned()));
    }
    let raw_gitdir_path = std::path::Path::new(gitdir_str);
    let resolved_gitdir = if raw_gitdir_path.is_absolute() {
        raw_gitdir_path.to_path_buf()
    } else if let Some(parent) = dot_git_file.parent() {
        parent.join(raw_gitdir_path)
    } else {
        raw_gitdir_path.to_path_buf()
    };

    // Check back-pointer `<resolved_gitdir>/gitdir` points back to `dot_git_file`.
    let back_ptr_path = resolved_gitdir.join("gitdir");
    let back_meta = fs.open_nofollow_nonblock_regular(&back_ptr_path)?;
    if !back_meta.is_regular {
        return Err(PathPolicyError::NotRegularFile);
    }
    if back_meta.owner_uid != uid {
        return Err(PathPolicyError::OwnerMismatch {
            expected: uid,
            actual: back_meta.owner_uid,
        });
    }
    let back_raw = fs.read_small_regular(&back_ptr_path, 4_096)?;
    let back_str = std::str::from_utf8(&back_raw)
        .map_err(|_| PathPolicyError::InvalidGitFile("non-UTF8 back-pointer".to_owned()))?
        .trim();
    if back_str.chars().any(|c| {
        c.is_control() || crate::is_invisible_format(c) || matches!(c, '\u{2028}' | '\u{2029}')
    }) {
        return Err(PathPolicyError::InvalidGitFile(
            "control or invisible character in back-pointer".to_owned(),
        ));
    }
    if std::path::Path::new(back_str) != dot_git_file {
        return Err(PathPolicyError::InvalidGitFile(
            "worktree back-pointer does not match .git file".to_owned(),
        ));
    }

    Ok(resolved_gitdir.join(target_rel_inside_gitdir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    struct MockFs {
        uid: u32,
        files: BTreeMap<PathBuf, (FileMeta, Vec<u8>)>,
    }

    impl PathCheckFs for MockFs {
        fn open_nofollow_nonblock_regular(&self, path: &Path) -> Result<FileMeta, PathPolicyError> {
            self.files
                .get(path)
                .map(|(m, _)| *m)
                .ok_or_else(|| PathPolicyError::Io(format!("missing: {}", path.display())))
        }

        fn read_small_regular(
            &self,
            path: &Path,
            max_bytes: usize,
        ) -> Result<Vec<u8>, PathPolicyError> {
            let Some((meta, data)) = self.files.get(path) else {
                return Err(PathPolicyError::Io("missing".to_owned()));
            };
            if !meta.is_regular {
                return Err(PathPolicyError::NotRegularFile);
            }
            if data.len() > max_bytes {
                return Err(PathPolicyError::Denied("file too large".to_owned()));
            }
            Ok(data.clone())
        }

        fn current_uid(&self) -> u32 {
            self.uid
        }
    }

    #[test]
    fn transient_git_allowlist_and_actor_rules() {
        assert!(!is_protected_write_path(
            ".git/COMMIT_EDITMSG",
            ActorPrincipal::HumanExplicitCli
        ));
        assert!(!is_protected_write_path(
            ".git/rebase-merge/git-rebase-todo",
            ActorPrincipal::HumanInteractiveUi
        ));
        assert!(is_protected_write_path(
            ".git/COMMIT_EDITMSG",
            ActorPrincipal::AgentOrScan
        ));
        assert!(is_protected_write_path(
            ".git/hooks/COMMIT_EDITMSG",
            ActorPrincipal::HumanExplicitCli
        ));
        assert!(is_protected_write_path(
            ".git/config",
            ActorPrincipal::HumanInteractiveUi
        ));
        assert!(is_sensitive_search_path(".env.production"));
        assert!(is_sensitive_search_path("keys/id_ed25519"));
        assert!(!is_sensitive_search_path("src/main.rs"));
        for padded in [
            ".git/COMMIT_EDITMSG\n",
            " .git/COMMIT_EDITMSG",
            ".git/COMMIT_EDITMSG\t",
            ".git/COMMIT_EDITMSG\u{85}",
        ] {
            assert!(
                is_protected_write_path(padded, ActorPrincipal::HumanExplicitCli),
                "expected protected write path: {padded:?}"
            );
            assert!(
                is_protected_write_path(padded, ActorPrincipal::HumanInteractiveUi),
                "expected protected write path: {padded:?}"
            );
        }
    }

    #[test]
    fn linked_worktree_gitfile_validates_backpointer_and_rejects_spoof() {
        let dot_git = PathBuf::from("/repo-wt/.git");
        let worktree_gitdir = PathBuf::from("/repo/.git/worktrees/wt1");
        let back_ptr = worktree_gitdir.join("gitdir");
        let ok_meta = FileMeta {
            is_regular: true,
            owner_uid: 501,
            dev: 1,
            ino: 10,
            size: 32,
        };
        let mut files = BTreeMap::new();
        files.insert(
            dot_git.clone(),
            (
                ok_meta,
                format!("gitdir: {}\n", worktree_gitdir.display()).into_bytes(),
            ),
        );
        files.insert(
            back_ptr.clone(),
            (ok_meta, format!("{}\n", dot_git.display()).into_bytes()),
        );
        let fs = MockFs { uid: 501, files };
        let resolved = validate_linked_worktree_gitfile(&fs, &dot_git, "COMMIT_EDITMSG");
        assert_eq!(resolved.ok(), Some(worktree_gitdir.join("COMMIT_EDITMSG")));

        let mut spoof_files = BTreeMap::new();
        spoof_files.insert(
            dot_git.clone(),
            (
                ok_meta,
                format!("gitdir: {}\n", worktree_gitdir.display()).into_bytes(),
            ),
        );
        spoof_files.insert(back_ptr, (ok_meta, b"/other/.git\n".to_vec()));
        let spoof_fs = MockFs {
            uid: 501,
            files: spoof_files,
        };
        assert!(validate_linked_worktree_gitfile(&spoof_fs, &dot_git, "COMMIT_EDITMSG").is_err());

        // Non-.git file name and whitespace-padded transient target must be rejected.
        assert!(
            validate_linked_worktree_gitfile(
                &fs,
                &PathBuf::from("/repo-wt/not-git"),
                "COMMIT_EDITMSG"
            )
            .is_err()
        );
        assert!(validate_linked_worktree_gitfile(&fs, &dot_git, " COMMIT_EDITMSG ").is_err());
        assert!(is_protected_path("sub/.github/workflows/ci.yml"));
        assert!(is_protected_path(".gitmodules"));
        assert!(is_protected_path(".gitconfig"));
        assert!(is_sensitive_search_path("keys/id_ecdsa"));
        assert!(is_sensitive_search_path("certs/client.p12"));
    }

    #[test]
    fn vault_rel_path_blocks_traversal_reserved_names_and_protected_dirs() {
        assert!(is_safe_vault_rel_path("journals/2026_12_26.md"));
        assert!(is_safe_vault_rel_path("pages/arch___v1.md"));
        assert!(!is_safe_vault_rel_path("../secret.md"));
        assert!(!is_safe_vault_rel_path("/etc/passwd"));
        assert!(!is_safe_vault_rel_path("pages/CON.md"));
        assert!(!is_safe_vault_rel_path("plan/tasks/t-01.md"));
        assert!(!is_safe_vault_rel_path(".srx/vault.toml"));
        assert!(!is_safe_vault_rel_path("pages\\evil.md"));
        assert!(!is_safe_vault_rel_path("pages/note.md "));
        assert!(!is_safe_vault_rel_path(" pages/note.md"));
    }
}
