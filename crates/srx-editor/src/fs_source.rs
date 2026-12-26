//! Confined pure-Rust host filesystem backend for `srx-editor` two-pass workspace search.

use crate::markdown::is_unsafe_invisible_or_bidi;
use crate::search::{
    MAX_GITIGNORE_BYTES, WorkspaceCandidate, WorkspaceFileRead, WorkspaceSearchConfig,
    WorkspaceSearchError, WorkspaceSearchReport, WorkspaceSearchSource, WorkspaceWalkResult,
    search_workspace_source,
};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

const MAX_REL_PATH_BYTES: usize = 4_096;

fn open_regular_nofollow(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    let file = {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
            .open(path)?
    };
    #[cfg(not(unix))]
    let file = {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "symlink or non-regular file rejected",
            ));
        }
        File::open(path)?
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "non-regular file rejected",
        ));
    }
    Ok(file)
}

/// Default maximum directory traversal depth for [`FsWorkspaceSource`].
pub const DEFAULT_MAX_WALK_DEPTH: usize = 64;
/// Maximum number of directories visited during a single [`FsWorkspaceSource`] walk.
pub const MAX_WALK_DIRS: usize = 32_768;
/// Maximum total directory entries scanned during a single [`FsWorkspaceSource`] walk.
pub const MAX_WALK_ENTRIES: usize = 262_144;
/// Maximum number of `.gitignore` files loaded during a single [`FsWorkspaceSource`] walk.
pub const MAX_GITIGNORE_FILES: usize = 4_096;

/// Host filesystem [`WorkspaceSearchSource`] confined to one canonical non-symlink root directory.
#[derive(Debug, Clone)]
pub struct FsWorkspaceSource {
    root: PathBuf,
    max_depth: usize,
}

impl FsWorkspaceSource {
    /// Creates a confined workspace search source rooted at `root`.
    ///
    /// Rejects missing paths, symlink roots, and non-directory paths.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, WorkspaceSearchError> {
        let raw = root.into();
        if raw.as_os_str().is_empty()
            || raw
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control() || is_unsafe_invisible_or_bidi(c))
        {
            return Err(WorkspaceSearchError::Source(
                "workspace root is empty or contains control or bidi characters".to_owned(),
            ));
        }
        let meta = fs::symlink_metadata(&raw).map_err(|e| {
            WorkspaceSearchError::Source(format!("cannot stat workspace root: {e}"))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(WorkspaceSearchError::Source(
                "workspace root must be a regular non-symlink directory".to_owned(),
            ));
        }
        let canonical = fs::canonicalize(&raw).map_err(|e| {
            WorkspaceSearchError::Source(format!("cannot canonicalize workspace root: {e}"))
        })?;
        Ok(Self {
            root: canonical,
            max_depth: DEFAULT_MAX_WALK_DEPTH,
        })
    }

    /// Sets the maximum directory walk depth (clamped to at least `1`).
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth.max(1);
        self
    }

    /// Returns the canonicalized workspace root path.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

fn resolve_confined_segments(rel_path: &str) -> Option<Vec<&str>> {
    if rel_path.is_empty()
        || rel_path.len() > MAX_REL_PATH_BYTES
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || rel_path
            .chars()
            .any(|c| c.is_control() || is_unsafe_invisible_or_bidi(c))
    {
        return None;
    }
    let mut segments = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments)
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

fn read_gitignore_capped(path: &Path) -> Option<String> {
    let link_meta = fs::symlink_metadata(path).ok()?;
    if link_meta.file_type().is_symlink()
        || !link_meta.file_type().is_file()
        || link_meta.len() > MAX_GITIGNORE_BYTES as u64
    {
        return None;
    }
    let file = open_regular_nofollow(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_GITIGNORE_BYTES as u64 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            return None;
        }
    }
    let mut buf = Vec::new();
    let limit = (MAX_GITIGNORE_BYTES as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_GITIGNORE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

impl WorkspaceSearchSource for FsWorkspaceSource {
    fn walk_candidates(
        &self,
        max_files: usize,
    ) -> Result<WorkspaceWalkResult, WorkspaceSearchError> {
        let mut result = WorkspaceWalkResult::default();
        let mut stack: Vec<(PathBuf, String, usize)> = vec![(self.root.clone(), String::new(), 0)];
        let mut visited_dirs = 0usize;
        let mut visited_entries = 0usize;

        while let Some((dir_path, rel_dir, depth)) = stack.pop() {
            visited_dirs = visited_dirs.saturating_add(1);
            if visited_dirs > MAX_WALK_DIRS {
                result.truncated_files = true;
                return Ok(result);
            }
            if depth > 0 {
                let Ok(dir_meta) = fs::symlink_metadata(&dir_path) else {
                    continue;
                };
                if dir_meta.file_type().is_symlink() {
                    result.skipped_symlinks = result.skipped_symlinks.saturating_add(1);
                    continue;
                }
                if !dir_meta.file_type().is_dir() {
                    continue;
                }
            }
            let Ok(read_dir) = fs::read_dir(&dir_path) else {
                continue;
            };
            let mut entries: Vec<(String, PathBuf)> = Vec::new();
            for entry_res in read_dir {
                visited_entries = visited_entries.saturating_add(1);
                if visited_entries > MAX_WALK_ENTRIES {
                    result.truncated_files = true;
                    break;
                }
                let Ok(entry) = entry_res else {
                    continue;
                };
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if name == ".git" {
                    continue;
                }
                entries.push((name, entry.path()));
            }
            if result.truncated_files {
                return Ok(result);
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            let mut subdirs: Vec<(PathBuf, String, usize)> = Vec::new();
            for (name, entry_path) in entries {
                let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                    continue;
                };
                let ft = meta.file_type();
                if ft.is_symlink() {
                    result.skipped_symlinks = result.skipped_symlinks.saturating_add(1);
                    continue;
                }
                let rel_child = join_rel(&rel_dir, &name);
                if ft.is_dir() {
                    if depth < self.max_depth {
                        subdirs.push((entry_path, rel_child, depth + 1));
                    }
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                if name == ".gitignore" {
                    if result.gitignore_files.len() < MAX_GITIGNORE_FILES
                        && let Some(content) = read_gitignore_capped(&entry_path)
                    {
                        result.gitignore_files.push((rel_dir.clone(), content));
                    }
                    continue;
                }
                if result.candidates.len() >= max_files {
                    result.truncated_files = true;
                    return Ok(result);
                }
                result.candidates.push(WorkspaceCandidate {
                    rel_path: rel_child,
                    size_bytes: meta.len(),
                    is_symlink: false,
                });
            }

            // Push subdirectories in reverse sorted order so stack pop visits them lexicographically.
            for sub in subdirs.into_iter().rev() {
                stack.push(sub);
            }
        }

        Ok(result)
    }

    fn read_file_capped(&self, rel_path: &str, max_bytes: u64) -> WorkspaceFileRead {
        let Some(segments) = resolve_confined_segments(rel_path) else {
            return WorkspaceFileRead::NotFoundOrDenied;
        };
        let mut cur = self.root.clone();
        let last_idx = segments.len().saturating_sub(1);
        let mut leaf_meta: Option<fs::Metadata> = None;

        for (idx, seg) in segments.iter().enumerate() {
            cur.push(seg);
            let Ok(meta) = fs::symlink_metadata(&cur) else {
                return WorkspaceFileRead::NotFoundOrDenied;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                return WorkspaceFileRead::SkippedSymlink;
            }
            if idx < last_idx {
                if !ft.is_dir() {
                    return WorkspaceFileRead::NotFoundOrDenied;
                }
            } else {
                if !ft.is_file() {
                    return WorkspaceFileRead::SkippedNonRegular;
                }
                if meta.len() > max_bytes {
                    return WorkspaceFileRead::Oversize;
                }
                leaf_meta = Some(meta);
            }
        }

        let Ok(canonical) = fs::canonicalize(&cur) else {
            return WorkspaceFileRead::NotFoundOrDenied;
        };
        if !canonical.starts_with(&self.root) {
            return WorkspaceFileRead::NotFoundOrDenied;
        }

        let Ok(file) = open_regular_nofollow(&canonical) else {
            return WorkspaceFileRead::NotFoundOrDenied;
        };
        let Ok(open_meta) = file.metadata() else {
            return WorkspaceFileRead::NotFoundOrDenied;
        };
        if !open_meta.file_type().is_file() {
            return WorkspaceFileRead::SkippedNonRegular;
        }
        #[cfg(unix)]
        if let Some(ref expected) = leaf_meta {
            use std::os::unix::fs::MetadataExt;
            if (open_meta.dev(), open_meta.ino()) != (expected.dev(), expected.ino()) {
                return WorkspaceFileRead::NotFoundOrDenied;
            }
        }
        #[cfg(not(unix))]
        let _ = &leaf_meta;
        if open_meta.len() > max_bytes {
            return WorkspaceFileRead::Oversize;
        }

        let mut buf = Vec::new();
        let cap = max_bytes.saturating_add(1);
        if file.take(cap).read_to_end(&mut buf).is_err() {
            return WorkspaceFileRead::NotFoundOrDenied;
        }
        if (buf.len() as u64) > max_bytes {
            return WorkspaceFileRead::Oversize;
        }
        WorkspaceFileRead::Bytes(buf)
    }
}

/// Runs two-pass workspace search directly against a confined host directory root.
pub fn search_workspace_fs(
    root: &Path,
    config: &WorkspaceSearchConfig,
) -> Result<WorkspaceSearchReport, WorkspaceSearchError> {
    let source = FsWorkspaceSource::new(root)?;
    search_workspace_source(&source, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fs_workspace_source_walk_discovers_regular_files_and_skips_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-editor-fs-source-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(dir.join("sub")) {
            panic!("mkdir failed: {e}");
        }
        if let Err(e) = fs::write(dir.join("sub/a.rs"), b"fn a() {}\n") {
            panic!("write failed: {e}");
        }
        let src = match FsWorkspaceSource::new(&dir) {
            Ok(s) => s,
            Err(e) => panic!("source init failed: {e}"),
        };
        let walk = match src.walk_candidates(16) {
            Ok(w) => w,
            Err(e) => panic!("walk failed: {e}"),
        };
        assert!(!walk.truncated_files);
        assert_eq!(walk.candidates.len(), 1);
        assert_eq!(walk.candidates[0].rel_path, "sub/a.rs");
        let _ = fs::remove_dir_all(&dir);
    }
}
