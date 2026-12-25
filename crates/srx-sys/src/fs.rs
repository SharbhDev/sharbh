//! Root-confined filesystem operations rejecting symlinks, FIFOs, and path traversal.

use crate::{OsFs, SysError};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Opaque validated directory root handle for confined filesystem access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinedDir(PathBuf);

impl ConfinedDir {
    /// Opens and validates an existing non-symlink directory root.
    pub fn open(path: &Path) -> Result<Self, SysError> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| SysError::Io(format!("stat root {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(SysError::PathTraversal(format!(
                "root is a symlink: {}",
                path.display()
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(SysError::Io(format!(
                "root is not a directory: {}",
                path.display()
            )));
        }
        let canonical = std::fs::canonicalize(path)
            .map_err(|e| SysError::Io(format!("canonicalize root {}: {e}", path.display())))?;
        Ok(Self(canonical))
    }

    /// Returns the canonical root path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

pub(crate) fn validate_rel_components(rel_path: &str) -> Result<Vec<String>, SysError> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains(':')
        || rel_path
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_or_invisible(c))
    {
        return Err(SysError::PathTraversal(rel_path.to_owned()));
    }
    let path = Path::new(rel_path);
    if path.is_absolute() {
        return Err(SysError::PathTraversal(rel_path.to_owned()));
    }
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| SysError::PathTraversal(rel_path.to_owned()))?;
                if s.is_empty()
                    || s.contains('\\')
                    || s.ends_with('.')
                    || s.starts_with(' ')
                    || s.ends_with(' ')
                    || crate::is_windows_reserved_name(s)
                {
                    return Err(SysError::PathTraversal(rel_path.to_owned()));
                }
                parts.push(s.to_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SysError::PathTraversal(rel_path.to_owned()));
            }
        }
    }
    if parts.is_empty() {
        return Err(SysError::PathTraversal(rel_path.to_owned()));
    }
    Ok(parts)
}

/// Default root-confined OS filesystem adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeFs;

#[cfg(unix)]
mod imp {
    use super::*;
    use rustix::fs::{
        AtFlags, FileType, Mode, OFlags, Stat, fstat, fsync, openat, renameat, unlinkat,
    };
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn open_root_dir(root: &ConfinedDir) -> Result<OwnedFd, SysError> {
        let fd = openat(
            rustix::fs::CWD,
            root.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| SysError::PathTraversal(format!("open root failed: {e}")))?;
        Ok(fd)
    }

    fn walk_parents(
        root: &ConfinedDir,
        parents: &[String],
        create: bool,
    ) -> Result<OwnedFd, SysError> {
        let mut dir_fd = open_root_dir(root)?;
        for seg in parents {
            if create {
                let _ = rustix::fs::mkdirat(&dir_fd, seg.as_str(), Mode::from_bits_truncate(0o755));
            }
            dir_fd = openat(
                &dir_fd,
                seg.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| SysError::PathTraversal(format!("segment `{seg}` rejected: {e}")))?;
        }
        Ok(dir_fd)
    }

    fn open_stage_dir(
        root: &ConfinedDir,
        parent_fd: &OwnedFd,
    ) -> Result<(OwnedFd, bool), SysError> {
        let root_fd = open_root_dir(root)?;
        if let Ok(git_fd) = openat(
            &root_fd,
            ".git",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            let _ = rustix::fs::mkdirat(&git_fd, "srx-tmp", Mode::from_bits_truncate(0o700));
            if let Ok(tmp_fd) = openat(
                &git_fd,
                "srx-tmp",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                return Ok((tmp_fd, true));
            }
        }
        let cloned = rustix::io::dup(parent_fd)
            .map_err(|e| SysError::Io(format!("dup stage dir failed: {e}")))?;
        Ok((cloned, false))
    }

    pub(super) fn open_read_nofollow_under(
        root: &ConfinedDir,
        rel_path: &str,
    ) -> Result<File, SysError> {
        let parts = validate_rel_components(rel_path)?;
        let (leaf, parents) = match parts.split_last() {
            Some(pair) => pair,
            None => return Err(SysError::PathTraversal(rel_path.to_owned())),
        };
        let parent_fd = walk_parents(root, parents, false)?;
        let file_fd = openat(
            &parent_fd,
            leaf.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| SysError::PathTraversal(format!("open `{rel_path}` rejected: {e}")))?;

        let st: Stat = fstat(&file_fd).map_err(|e| SysError::Io(format!("fstat failed: {e}")))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(SysError::PathTraversal(format!(
                "non-regular file rejected: {rel_path}"
            )));
        }

        Ok(File::from(file_fd))
    }

    pub(super) fn read_capped_under(
        root: &ConfinedDir,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, SysError> {
        let file = open_read_nofollow_under(root, rel_path)?;
        let mut out = Vec::new();
        file.take(max_bytes)
            .read_to_end(&mut out)
            .map_err(|e| SysError::Io(format!("read `{rel_path}` failed: {e}")))?;
        Ok(out)
    }

    pub(super) fn write_atomic_under(
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        let parts = validate_rel_components(rel_path)?;
        let (leaf, parents) = match parts.split_last() {
            Some(pair) => pair,
            None => return Err(SysError::PathTraversal(rel_path.to_owned())),
        };
        let parent_fd = walk_parents(root, parents, true)?;

        // Reject pre-existing symlink or non-regular file at the target name before writing.
        if let Ok(st) = rustix::fs::statat(&parent_fd, leaf.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        {
            return Err(SysError::PathTraversal(format!(
                "target is not a regular file: {rel_path}"
            )));
        }

        let (stage_fd, in_git_tmp) = open_stage_dir(root, &parent_fd)?;
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".srx-tmp-{}-{seq}", std::process::id());
        let tmp_fd = openat(
            &stage_fd,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| SysError::Io(format!("create temp failed: {e}")))?;

        let mut tmp_file = File::from(tmp_fd);
        let write_res = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all());
        if let Err(e) = write_res {
            let _ = unlinkat(&stage_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(SysError::Io(format!("write temp failed: {e}")));
        }
        drop(tmp_file);

        if let Err(e) = renameat(&stage_fd, tmp_name.as_str(), &parent_fd, leaf.as_str()) {
            let _ = unlinkat(&stage_fd, tmp_name.as_str(), AtFlags::empty());
            if in_git_tmp {
                return write_atomic_sibling(&parent_fd, leaf, bytes);
            }
            return Err(SysError::Io(format!("atomic rename failed: {e}")));
        }
        fsync(&parent_fd).map_err(|e| SysError::Io(format!("parent fsync failed: {e}")))?;
        Ok(())
    }

    fn write_atomic_sibling(parent_fd: &OwnedFd, leaf: &str, bytes: &[u8]) -> Result<(), SysError> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".srx-tmp-{}-{seq}", std::process::id());
        let tmp_fd = openat(
            parent_fd,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| SysError::Io(format!("create sibling temp failed: {e}")))?;
        let mut tmp_file = File::from(tmp_fd);
        if let Err(e) = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all()) {
            let _ = unlinkat(parent_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(SysError::Io(format!("write sibling temp failed: {e}")));
        }
        drop(tmp_file);
        if let Err(e) = renameat(parent_fd, tmp_name.as_str(), parent_fd, leaf) {
            let _ = unlinkat(parent_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(SysError::Io(format!("sibling rename failed: {e}")));
        }
        fsync(parent_fd).map_err(|e| SysError::Io(format!("parent fsync failed: {e}")))?;
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn resolve_under(root: &ConfinedDir, rel_path: &str) -> Result<PathBuf, SysError> {
        let parts = validate_rel_components(rel_path)?;
        let mut cur = root.as_path().to_path_buf();
        for (idx, seg) in parts.iter().enumerate() {
            cur.push(seg);
            if idx + 1 < parts.len() {
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                        return Err(SysError::PathTraversal(rel_path.to_owned()));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(SysError::Io(format!("stat {}: {e}", cur.display())));
                    }
                }
            }
        }
        Ok(cur)
    }

    pub(super) fn open_read_nofollow_under(
        root: &ConfinedDir,
        rel_path: &str,
    ) -> Result<File, SysError> {
        let target = resolve_under(root, rel_path)?;
        let meta = fs::symlink_metadata(&target)
            .map_err(|e| SysError::Io(format!("stat {}: {e}", target.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SysError::PathTraversal(rel_path.to_owned()));
        }
        let file = File::open(&target)
            .map_err(|e| SysError::Io(format!("open {}: {e}", target.display())))?;
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("stat {}: {e}", target.display())))?;
        if !fmeta.file_type().is_file() {
            return Err(SysError::PathTraversal(rel_path.to_owned()));
        }
        Ok(file)
    }

    pub(super) fn read_capped_under(
        root: &ConfinedDir,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, SysError> {
        let file = open_read_nofollow_under(root, rel_path)?;
        let mut out = Vec::new();
        file.take(max_bytes)
            .read_to_end(&mut out)
            .map_err(|e| SysError::Io(format!("read `{rel_path}` failed: {e}")))?;
        Ok(out)
    }

    pub(super) fn write_atomic_under(
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        let target = resolve_under(root, rel_path)?;
        let parent = target
            .parent()
            .ok_or_else(|| SysError::PathTraversal(rel_path.to_owned()))?;
        fs::create_dir_all(parent)
            .map_err(|e| SysError::Io(format!("mkdir {}: {e}", parent.display())))?;
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(SysError::PathTraversal(rel_path.to_owned()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SysError::Io(format!("stat {}: {e}", target.display())));
            }
        }
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".srx-tmp-{}-{seq}", std::process::id()));
        let mut tmp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| SysError::Io(format!("create temp: {e}")))?;
        if let Err(e) = tmp.write_all(bytes).and_then(|()| tmp.sync_all()) {
            drop(tmp);
            let _ = fs::remove_file(&tmp_path);
            return Err(SysError::Io(format!("write temp: {e}")));
        }
        drop(tmp);
        if let Err(e) = fs::rename(&tmp_path, &target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SysError::Io(format!("rename temp: {e}")));
        }
        Ok(())
    }
}

impl NativeFs {
    /// Opens a regular file strictly beneath `root` using `O_NOFOLLOW` for bounded streaming reads.
    pub fn open_read_nofollow_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
    ) -> Result<std::fs::File, SysError> {
        imp::open_read_nofollow_under(root, rel_path)
    }
}

impl OsFs for NativeFs {
    fn read_capped_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, SysError> {
        imp::read_capped_under(root, rel_path, max_bytes)
    }

    fn write_atomic_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        imp::write_atomic_under(root, rel_path, bytes)
    }
}

/// Validates each relative path before any write.
/// Writes each file atomically under `root`. Earlier files stay written if a later write fails.
pub fn write_atomic_batch_under(
    fs: &dyn OsFs,
    root: &ConfinedDir,
    files: &[(&str, &[u8])],
) -> Result<(), SysError> {
    let mut seen = std::collections::BTreeSet::new();
    for &(rel_path, _) in files {
        let parts = validate_rel_components(rel_path)?;
        let normalized_lower = parts.join("/").to_ascii_lowercase();
        if !seen.insert(normalized_lower.clone()) {
            return Err(SysError::PathTraversal(format!(
                "duplicate batch target: {rel_path}"
            )));
        }
        let prefix = format!("{normalized_lower}/");
        if seen.iter().any(|existing| {
            existing != &normalized_lower
                && (existing.starts_with(&prefix)
                    || normalized_lower.starts_with(&format!("{existing}/")))
        }) {
            return Err(SysError::PathTraversal(format!(
                "batch target conflicts with parent or child path: {rel_path}"
            )));
        }
        let mut cur = root.as_path().to_path_buf();
        let last_idx = parts.len().saturating_sub(1);
        for (idx, part) in parts.iter().enumerate() {
            cur.push(part);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SysError::PathTraversal(format!(
                            "symlink rejected in batch path: {rel_path}"
                        )));
                    }
                    if idx < last_idx && !meta.file_type().is_dir() {
                        return Err(SysError::Io(format!(
                            "parent component is not a directory: {rel_path}"
                        )));
                    }
                    if idx == last_idx && !meta.file_type().is_file() {
                        return Err(SysError::Io(format!(
                            "batch target is not a regular file: {rel_path}"
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(SysError::Io(format!(
                        "cannot read metadata for {rel_path}: {e}"
                    )));
                }
            }
        }
    }
    for &(rel_path, bytes) in files {
        fs.write_atomic_under(root, rel_path, bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod fs_atomic_tests {
    use super::{ConfinedDir, NativeFs, OsFs};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn write_atomic_under_writes_file_and_rejects_directory_target() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-sys-fs-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(dir.join("sub_dir"));
        let root = ConfinedDir::open(&dir).unwrap_or_else(|e| panic!("open root: {e}"));

        assert!(
            NativeFs
                .write_atomic_under(&root, "ok.txt", b"hello")
                .is_ok()
        );
        assert_eq!(
            NativeFs.read_capped_under(&root, "ok.txt", 64).ok(),
            Some(b"hello".to_vec())
        );
        assert!(
            NativeFs
                .write_atomic_under(&root, "sub_dir", b"bad")
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_batch_rejects_case_insensitive_duplicates_and_conflicts() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-sys-fs-batch-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let root = ConfinedDir::open(&dir).unwrap_or_else(|e| panic!("open root: {e}"));

        assert!(
            super::write_atomic_batch_under(
                &NativeFs,
                &root,
                &[("Config.toml", b"a"), ("config.toml", b"b")],
            )
            .is_err()
        );
        assert!(
            super::write_atomic_batch_under(
                &NativeFs,
                &root,
                &[("SubDir", b"a"), ("subdir/child.txt", b"b")],
            )
            .is_err()
        );
        assert!(!dir.join("Config.toml").exists());
        assert!(!dir.join("SubDir").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
