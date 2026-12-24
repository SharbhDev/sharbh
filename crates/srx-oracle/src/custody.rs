//! Descriptor-pinned `O_RDONLY | O_NOFOLLOW` SHA-384 tree custody walker (`specs/pty.md` §3.6).

use crate::{CustodyEntry, OracleError};
use sha2::{Digest, Sha384};
use srx_proto::Sha384Digest;
use std::io::Read;
use std::path::Path;

const CHUNK_BYTES: usize = 64 * 1024;
/// Maximum directory recursion depth permitted during custody walk.
pub const MAX_CUSTODY_DEPTH: usize = 64;
/// Maximum regular file count permitted during custody walk.
pub const MAX_CUSTODY_FILES: usize = 65_536;
/// Maximum total directory entries visited during custody walk.
pub const MAX_CUSTODY_VISITED_ENTRIES: usize = MAX_CUSTODY_FILES * 4;
/// Maximum byte size permitted for a single regular file during custody walk.
pub const MAX_CUSTODY_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum aggregate byte size permitted across a custody walk.
pub const MAX_CUSTODY_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

/// Walks `root` rejecting symlinks, FIFOs, sockets, and devices, returning a sorted
/// deterministic SHA-384 aggregate digest and per-file [`CustodyEntry`] list.
pub fn walk_tree_custody(root: &Path) -> Result<(Sha384Digest, Vec<CustodyEntry>), OracleError> {
    if root.as_os_str().is_empty()
        || root
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(OracleError::IsolationCheckFailed {
            reason: "custody root path must be non-empty and free of control or invisible chars"
                .to_owned(),
        });
    }
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    let mut visited_entries = 0usize;
    imp::walk_root(root, &mut entries, &mut total_bytes, &mut visited_entries)?;
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut agg = Sha384::new();
    for entry in &entries {
        agg.update(entry.rel_path.as_bytes());
        agg.update([0u8]);
        agg.update(entry.size.to_le_bytes());
        agg.update(entry.sha384.0);
        agg.update([0u8]);
    }
    let digest = agg.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    Ok((Sha384Digest(out), entries))
}

fn stream_sha384(
    reader: &mut impl Read,
    total_bytes: &mut u64,
) -> Result<(u64, Sha384Digest), OracleError> {
    let mut hasher = Sha384::new();
    let mut buf = [0u8; CHUNK_BYTES];
    let mut file_total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("custody read failed: {e}"),
            })?;
        if n == 0 {
            break;
        }
        let chunk_len = n as u64;
        file_total =
            file_total
                .checked_add(chunk_len)
                .ok_or_else(|| OracleError::IsolationCheckFailed {
                    reason: "custody file size overflow".to_owned(),
                })?;
        if file_total > MAX_CUSTODY_FILE_BYTES {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("custody file exceeds {MAX_CUSTODY_FILE_BYTES} bytes"),
            });
        }
        *total_bytes = total_bytes.checked_add(chunk_len).ok_or_else(|| {
            OracleError::IsolationCheckFailed {
                reason: "custody aggregate size overflow".to_owned(),
            }
        })?;
        if *total_bytes > MAX_CUSTODY_TOTAL_BYTES {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("custody tree exceeds {MAX_CUSTODY_TOTAL_BYTES} bytes"),
            });
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    Ok((file_total, Sha384Digest(out)))
}

#[cfg(unix)]
mod imp {
    use super::*;
    use rustix::fs::{Dir, FileType, Mode, OFlags, fstat, openat};
    use rustix::io::Errno;
    use std::fs::File;
    use std::os::fd::OwnedFd;

    fn map_open_err(err: Errno, rel_path: String) -> OracleError {
        if matches!(err, Errno::LOOP | Errno::NOTDIR | Errno::MLINK) {
            OracleError::CustodySymlinkRejected { rel_path }
        } else {
            OracleError::IsolationCheckFailed {
                reason: format!("open {rel_path}: {err}"),
            }
        }
    }

    pub(super) fn walk_root(
        root: &Path,
        out: &mut Vec<CustodyEntry>,
        total_bytes: &mut u64,
        visited_entries: &mut usize,
    ) -> Result<(), OracleError> {
        let root_fd = openat(
            rustix::fs::CWD,
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| map_open_err(e, ".".to_owned()))?;
        walk_dir_fd(&root_fd, "", 0, out, total_bytes, visited_entries)
    }

    fn walk_dir_fd(
        dir_fd: &OwnedFd,
        prefix: &str,
        depth: usize,
        out: &mut Vec<CustodyEntry>,
        total_bytes: &mut u64,
        visited_entries: &mut usize,
    ) -> Result<(), OracleError> {
        if depth > MAX_CUSTODY_DEPTH {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("custody directory depth exceeds {MAX_CUSTODY_DEPTH}"),
            });
        }
        let mut names = Vec::new();
        let dup_fd = rustix::io::fcntl_dupfd_cloexec(dir_fd, 0).map_err(|e| {
            OracleError::IsolationCheckFailed {
                reason: format!("dupfd failed: {e}"),
            }
        })?;
        let mut dir = Dir::read_from(&dup_fd).map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("opendir failed: {e}"),
        })?;
        while let Some(entry_res) = dir.read() {
            let entry = entry_res.map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("readdir failed: {e}"),
            })?;
            let raw = entry.file_name().to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            if *visited_entries >= MAX_CUSTODY_VISITED_ENTRIES {
                return Err(OracleError::IsolationCheckFailed {
                    reason: format!(
                        "custody visited directory entries exceed {MAX_CUSTODY_VISITED_ENTRIES}"
                    ),
                });
            }
            *visited_entries = visited_entries.saturating_add(1);
            let name =
                std::str::from_utf8(raw).map_err(|_| OracleError::CustodySymlinkRejected {
                    rel_path: format!("{prefix}<non-utf8>"),
                })?;
            if name
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            {
                return Err(OracleError::CustodySymlinkRejected {
                    rel_path: if prefix.is_empty() {
                        "<control-or-invisible>".to_owned()
                    } else {
                        format!("{prefix}/<control-or-invisible>")
                    },
                });
            }
            names.push(name.to_owned());
        }
        names.sort();

        for name in names {
            let rel_path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let fd = openat(
                dir_fd,
                name.as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|e| map_open_err(e, rel_path.clone()))?;
            let st = fstat(&fd).map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("fstat {rel_path}: {e}"),
            })?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => {
                    walk_dir_fd(&fd, &rel_path, depth + 1, out, total_bytes, visited_entries)?;
                }
                FileType::RegularFile => {
                    if out.len() >= MAX_CUSTODY_FILES {
                        return Err(OracleError::IsolationCheckFailed {
                            reason: format!("custody file count exceeds {MAX_CUSTODY_FILES}"),
                        });
                    }
                    let mut file = File::from(fd);
                    let (size, sha384) = stream_sha384(&mut file, total_bytes)?;
                    let mtime_ns = (st.st_mtime as i64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add(st.st_mtime_nsec as i64);
                    out.push(CustodyEntry {
                        rel_path,
                        dev: st.st_dev as u64,
                        ino: st.st_ino as u64,
                        size,
                        mtime_ns,
                        sha384,
                    });
                }
                _ => {
                    return Err(OracleError::CustodySymlinkRejected { rel_path });
                }
            }
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod imp {
    use super::*;
    use std::fs::{self, File};
    use std::time::UNIX_EPOCH;

    pub(super) fn walk_root(
        root: &Path,
        out: &mut Vec<CustodyEntry>,
        total_bytes: &mut u64,
        visited_entries: &mut usize,
    ) -> Result<(), OracleError> {
        let meta = fs::symlink_metadata(root).map_err(|_| OracleError::CustodySymlinkRejected {
            rel_path: ".".to_owned(),
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(OracleError::CustodySymlinkRejected {
                rel_path: ".".to_owned(),
            });
        }
        walk_dir(root, "", 0, out, total_bytes, visited_entries)
    }

    fn walk_dir(
        dir: &Path,
        prefix: &str,
        depth: usize,
        out: &mut Vec<CustodyEntry>,
        total_bytes: &mut u64,
        visited_entries: &mut usize,
    ) -> Result<(), OracleError> {
        if depth > MAX_CUSTODY_DEPTH {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("custody directory depth exceeds {MAX_CUSTODY_DEPTH}"),
            });
        }
        let mut children = Vec::new();
        for res in fs::read_dir(dir).map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("read_dir failed: {e}"),
        })? {
            if *visited_entries >= MAX_CUSTODY_VISITED_ENTRIES {
                return Err(OracleError::IsolationCheckFailed {
                    reason: format!(
                        "custody visited directory entries exceed {MAX_CUSTODY_VISITED_ENTRIES}"
                    ),
                });
            }
            *visited_entries = visited_entries.saturating_add(1);
            let entry = res.map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("dir entry failed: {e}"),
            })?;
            let name = entry
                .file_name()
                .to_str()
                .ok_or_else(|| OracleError::CustodySymlinkRejected {
                    rel_path: format!("{prefix}<non-utf8>"),
                })?
                .to_owned();
            if name
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            {
                return Err(OracleError::CustodySymlinkRejected {
                    rel_path: if prefix.is_empty() {
                        "<control-or-invisible>".to_owned()
                    } else {
                        format!("{prefix}/<control-or-invisible>")
                    },
                });
            }
            children.push((name, entry.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in children {
            let rel_path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta =
                fs::symlink_metadata(&path).map_err(|_| OracleError::CustodySymlinkRejected {
                    rel_path: rel_path.clone(),
                })?;
            if meta.file_type().is_symlink() {
                return Err(OracleError::CustodySymlinkRejected { rel_path });
            }
            if meta.file_type().is_dir() {
                walk_dir(
                    &path,
                    &rel_path,
                    depth + 1,
                    out,
                    total_bytes,
                    visited_entries,
                )?;
            } else if meta.file_type().is_file() {
                if out.len() >= MAX_CUSTODY_FILES {
                    return Err(OracleError::IsolationCheckFailed {
                        reason: format!("custody file count exceeds {MAX_CUSTODY_FILES}"),
                    });
                }
                let mut file =
                    File::open(&path).map_err(|e| OracleError::IsolationCheckFailed {
                        reason: format!("open {rel_path}: {e}"),
                    })?;
                let fmeta = file
                    .metadata()
                    .map_err(|e| OracleError::IsolationCheckFailed {
                        reason: format!("stat {rel_path}: {e}"),
                    })?;
                if !fmeta.file_type().is_file() {
                    return Err(OracleError::CustodySymlinkRejected { rel_path });
                }
                let (size, sha384) = stream_sha384(&mut file, total_bytes)?;
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
                    .unwrap_or(0);
                out.push(CustodyEntry {
                    rel_path,
                    dev: 0,
                    ino: 0,
                    size,
                    mtime_ns,
                    sha384,
                });
            } else {
                return Err(OracleError::CustodySymlinkRejected { rel_path });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custody_walk_enforces_visited_entry_cap() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-oracle-custody-cap-{}-{stamp}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = std::fs::create_dir_all(dir.join("empty-subdir")) {
            panic!("mkdir failed: {e}");
        }

        let mut entries = Vec::new();
        let mut total_bytes = 0u64;
        let mut visited = MAX_CUSTODY_VISITED_ENTRIES;
        let res = imp::walk_root(&dir, &mut entries, &mut total_bytes, &mut visited);
        assert!(matches!(res, Err(OracleError::IsolationCheckFailed { .. })));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
