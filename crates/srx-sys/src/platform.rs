//! Default clock, env, CoW/copy tree cloner, and loopback port scanner adapters.

use crate::{ConfinedDir, CowClone, NativeFs, OsClock, OsEnv, OsFs, PortScanner, SysError};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum directory recursion depth permitted during tree cloning.
pub const MAX_CLONE_DEPTH: usize = 64;
/// Maximum regular file count permitted during tree cloning.
pub const MAX_CLONE_FILES: usize = 65_536;
/// Maximum byte size permitted for one regular file during tree cloning.
pub const MAX_CLONE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum aggregate byte size permitted across one tree clone.
pub const MAX_CLONE_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

/// Wall-clock nanosecond provider backed by `std::time::SystemTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl OsClock for SystemClock {
    fn now_ns(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
}

/// Process environment reader backed by `std::env::var`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemEnv;

impl OsEnv for SystemEnv {
    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// Symlink-rejecting recursive tree cloner (safe fallback copy without hardlinks).
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeCowClone;

impl CowClone for NativeCowClone {
    fn clone_tree(&self, src: &str, dst: &str) -> Result<(), SysError> {
        let src_dir = ConfinedDir::open(Path::new(src))?;
        let dst_path = Path::new(dst);
        match fs::symlink_metadata(dst_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(SysError::PathTraversal(format!(
                    "clone destination must be a real directory: {dst}"
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = dst_path.parent()
                    && !parent.as_os_str().is_empty()
                    && let Ok(meta) = fs::symlink_metadata(parent)
                    && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
                {
                    return Err(SysError::PathTraversal(format!(
                        "clone destination parent must be a real directory: {}",
                        parent.display()
                    )));
                }
                let existing = canonical_existing_ancestor(dst_path)?;
                if existing.starts_with(src_dir.as_path()) {
                    return Err(SysError::PathTraversal(format!(
                        "clone destination lies inside source: {dst}"
                    )));
                }
                fs::create_dir_all(dst_path)
                    .map_err(|e| SysError::Io(format!("create dst `{dst}` failed: {e}")))?;
            }
            Err(e) => {
                return Err(SysError::Io(format!("stat dst `{dst}` failed: {e}")));
            }
        }
        let dst_dir = ConfinedDir::open(dst_path)?;
        if dst_dir.as_path().starts_with(src_dir.as_path())
            || src_dir.as_path().starts_with(dst_dir.as_path())
        {
            return Err(SysError::PathTraversal(format!(
                "clone source and destination must not nest: `{src}` and `{dst}`"
            )));
        }
        let mut files_copied = 0usize;
        let mut total_bytes = 0u64;
        copy_recursive(
            &src_dir,
            &dst_dir,
            src_dir.as_path(),
            0,
            &mut files_copied,
            &mut total_bytes,
        )
    }
}

/// Returns the canonical path of `path` or of its nearest ancestor that exists.
fn canonical_existing_ancestor(path: &Path) -> Result<PathBuf, SysError> {
    for anc in path.ancestors() {
        let probe = if anc.as_os_str().is_empty() {
            Path::new(".")
        } else {
            anc
        };
        match fs::symlink_metadata(probe) {
            Ok(_) => {
                return fs::canonicalize(probe).map_err(|e| {
                    SysError::Io(format!("canonicalize `{}` failed: {e}", probe.display()))
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SysError::Io(format!(
                    "stat ancestor `{}` failed: {e}",
                    probe.display()
                )));
            }
        }
    }
    Err(SysError::Io(format!(
        "no existing ancestor for `{}`",
        path.display()
    )))
}

fn copy_recursive(
    src_root: &ConfinedDir,
    dst_root: &ConfinedDir,
    src_dir: &Path,
    depth: usize,
    files_copied: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), SysError> {
    if depth > MAX_CLONE_DEPTH {
        return Err(SysError::Io(format!(
            "clone directory depth exceeds maximum of {MAX_CLONE_DEPTH}"
        )));
    }
    let mut children = Vec::new();
    for entry in fs::read_dir(src_dir).map_err(|e| SysError::Io(format!("read_dir failed: {e}")))? {
        let entry = entry.map_err(|e| SysError::Io(format!("dir entry failed: {e}")))?;
        children.push(entry.path());
    }
    children.sort();

    for src_path in children {
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| SysError::Io(format!("stat {}: {e}", src_path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(SysError::PathTraversal(format!(
                "symlink rejected during clone: {}",
                src_path.display()
            )));
        }
        let rel = src_path
            .strip_prefix(src_root.as_path())
            .map_err(|_| SysError::PathTraversal(src_path.display().to_string()))?;
        let rel_str = rel
            .to_str()
            .ok_or_else(|| SysError::PathTraversal(src_path.display().to_string()))?
            .replace('\\', "/");
        if rel_str.is_empty() || rel_str.starts_with('/') || rel_str.contains("..") {
            return Err(SysError::PathTraversal(rel_str));
        }
        if meta.file_type().is_dir() {
            let dst_sub = dst_root.as_path().join(rel);
            if let Ok(dmeta) = fs::symlink_metadata(&dst_sub)
                && (dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir())
            {
                return Err(SysError::PathTraversal(format!(
                    "clone destination subdir must be a real directory: {}",
                    dst_sub.display()
                )));
            }
            fs::create_dir_all(&dst_sub)
                .map_err(|e| SysError::Io(format!("mkdir {}: {e}", dst_sub.display())))?;
            copy_recursive(
                src_root,
                dst_root,
                &src_path,
                depth + 1,
                files_copied,
                total_bytes,
            )?;
        } else if meta.file_type().is_file() {
            if *files_copied >= MAX_CLONE_FILES {
                return Err(SysError::Io(format!(
                    "clone file count exceeds maximum of {MAX_CLONE_FILES}"
                )));
            }
            if meta.len() > MAX_CLONE_FILE_BYTES {
                return Err(SysError::Io(format!(
                    "clone file exceeds size limit ({MAX_CLONE_FILE_BYTES} B): {}",
                    src_path.display()
                )));
            }
            let bytes = NativeFs.read_capped_under(
                src_root,
                &rel_str,
                MAX_CLONE_FILE_BYTES.saturating_add(1),
            )?;
            if bytes.len() as u64 > MAX_CLONE_FILE_BYTES {
                return Err(SysError::Io(format!(
                    "clone file exceeds size limit ({MAX_CLONE_FILE_BYTES} B): {}",
                    src_path.display()
                )));
            }
            let next_total = total_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| SysError::Io("clone aggregate size overflow".to_owned()))?;
            if next_total > MAX_CLONE_TOTAL_BYTES {
                return Err(SysError::Io(format!(
                    "clone exceeds total size limit of {MAX_CLONE_TOTAL_BYTES} bytes"
                )));
            }
            NativeFs.write_atomic_under(dst_root, &rel_str, &bytes)?;
            *files_copied = files_copied.saturating_add(1);
            *total_bytes = next_total;
        } else {
            return Err(SysError::PathTraversal(format!(
                "special file rejected during clone: {}",
                src_path.display()
            )));
        }
    }
    Ok(())
}

/// Loopback TCP port scanner.
#[derive(Debug, Default, Clone, Copy)]
pub struct LoopbackPortScanner;

impl PortScanner for LoopbackPortScanner {
    fn list_loopback_ports(&self) -> Result<Vec<u16>, SysError> {
        #[cfg(target_os = "linux")]
        {
            let text = crate::memory::read_bounded_proc_text(
                Path::new("/proc/net/tcp"),
                crate::memory::MAX_PROC_NET_TCP_BYTES,
            )
            .map_err(|e| SysError::Io(format!("read /proc/net/tcp: {e}")))?;
            let mut ports = Vec::new();
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4
                    && cols[3] == "0A"
                    && let Some((addr, hex_port)) = cols[1].split_once(':')
                    && addr == "0100007F"
                    && let Ok(port) = u16::from_str_radix(hex_port, 16)
                {
                    ports.push(port);
                }
            }
            ports.sort_unstable();
            ports.dedup();
            Ok(ports)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Vec::new())
        }
    }
}
