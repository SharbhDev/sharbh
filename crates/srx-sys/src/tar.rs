//! Deterministic pure-Rust USTAR tar writer rejecting symlinks and path traversal.

use crate::{ConfinedDir, NativeFs, OsFs, SysError, TarArchive};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

const MAX_USTAR_FILE_SIZE: u64 = 0o77_777_777_777;
/// Maximum number of archive entries accepted during safe extraction (`FF-010`).
pub const MAX_TAR_EXTRACT_ENTRIES: usize = 10_000;
/// Maximum cumulative extracted byte count (`256 MiB`, `FF-010`).
pub const MAX_TAR_EXTRACT_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum PAX extended header `path=` length in bytes (`FF-010`).
pub const MAX_PAX_PATH_BYTES: usize = 4_096;
/// Maximum byte length accepted for a single PAX extended header payload (`FF-010`).
pub const MAX_PAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum expansion ratio permitted when reading tar streams (`100:1`, `FF-164`).
pub const MAX_TAR_DECOMPRESS_RATIO: u64 = 100;

/// Summary returned by safe tar extraction (`FF-010`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarExtractReport {
    pub files_extracted: usize,
    pub total_bytes: u64,
}
/// Maximum directory recursion depth permitted when creating a USTAR archive.
pub const MAX_TAR_DEPTH: usize = 64;
/// Maximum regular file count permitted in a single USTAR archive.
pub const MAX_TAR_FILES: usize = 65_536;
/// Maximum total directory entries scanned when creating a USTAR archive.
pub const MAX_TAR_SCAN_ENTRIES: usize = 131_072;
/// Maximum byte size permitted for one regular file in a USTAR archive.
pub const MAX_TAR_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum aggregate byte size permitted across all entries in a USTAR archive.
pub const MAX_TAR_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// Writes byte-deterministic USTAR archives normalized for reproducible builds.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicTarArchive;

impl TarArchive for DeterministicTarArchive {
    fn write_deterministic(&self, root: &str, dst: &str) -> Result<(), SysError> {
        let confined = ConfinedDir::open(Path::new(root))?;
        let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut total_bytes = 0u64;
        let mut visited = 0usize;
        collect_regular_files(
            &confined,
            confined.as_path(),
            0,
            &mut visited,
            &mut total_bytes,
            &mut entries,
        )?;

        let mut tar_bytes = Vec::new();
        for (rel, data) in entries {
            write_ustar_entry(&mut tar_bytes, &rel, &data)?;
        }
        // End-of-archive marker: two 512-byte zero blocks.
        tar_bytes.resize(tar_bytes.len() + 1024, 0);

        let dst_path = Path::new(dst);
        if let Some(parent) = dst_path.parent()
            && !parent.as_os_str().is_empty()
        {
            if let Ok(meta) = fs::symlink_metadata(parent)
                && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
            {
                return Err(SysError::PathTraversal(format!(
                    "tar parent directory is a symlink or non-directory: {}",
                    parent.display()
                )));
            }
            fs::create_dir_all(parent)
                .map_err(|e| SysError::Io(format!("create tar parent failed: {e}")))?;
        }
        match fs::symlink_metadata(dst_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(SysError::PathTraversal(format!(
                    "tar destination must be a regular non-symlink file: {dst}"
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SysError::Io(format!("stat tar `{dst}` failed: {e}")));
            }
        }
        let mut out = open_tar_dst(dst_path, dst)?;
        let out_meta = out
            .metadata()
            .map_err(|e| SysError::Io(format!("stat opened tar `{dst}` failed: {e}")))?;
        if !out_meta.file_type().is_file() {
            return Err(SysError::PathTraversal(format!(
                "tar destination must be a regular non-symlink file: {dst}"
            )));
        }
        out.write_all(&tar_bytes)
            .and_then(|()| out.sync_all())
            .map_err(|e| SysError::Io(format!("write tar `{dst}` failed: {e}")))?;
        Ok(())
    }
}

fn open_tar_dst(dst_path: &Path, dst: &str) -> Result<File, SysError> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, openat};
        match openat(
            rustix::fs::CWD,
            dst_path,
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::TRUNC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o644),
        ) {
            Ok(fd) => Ok(File::from(fd)),
            Err(rustix::io::Errno::LOOP) => Err(SysError::PathTraversal(format!(
                "tar destination is a symlink: {dst}"
            ))),
            Err(e) => Err(SysError::Io(format!("create tar `{dst}` failed: {e}"))),
        }
    }
    #[cfg(not(unix))]
    {
        File::create(dst_path).map_err(|e| SysError::Io(format!("create tar `{dst}` failed: {e}")))
    }
}

fn bump_tar_scan_entries(visited: &mut usize) -> Result<(), SysError> {
    if *visited >= MAX_TAR_SCAN_ENTRIES {
        return Err(SysError::Io(format!(
            "tar directory scan exceeds maximum of {MAX_TAR_SCAN_ENTRIES} entries"
        )));
    }
    *visited += 1;
    Ok(())
}

fn collect_regular_files(
    confined: &ConfinedDir,
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    total_bytes: &mut u64,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), SysError> {
    if depth > MAX_TAR_DEPTH {
        return Err(SysError::Io(format!(
            "tar directory depth exceeds maximum of {MAX_TAR_DEPTH}"
        )));
    }
    let root = confined.as_path();
    let mut children = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| SysError::Io(format!("read_dir failed: {e}")))? {
        bump_tar_scan_entries(visited)?;
        let entry = entry.map_err(|e| SysError::Io(format!("dir entry failed: {e}")))?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| SysError::Io(format!("stat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(SysError::PathTraversal(format!(
                "symlink rejected in tar: {}",
                path.display()
            )));
        }
        if meta.file_type().is_dir() {
            collect_regular_files(confined, &path, depth + 1, visited, total_bytes, out)?;
        } else if meta.file_type().is_file() {
            if out.len() >= MAX_TAR_FILES {
                return Err(SysError::Io(format!(
                    "tar file count exceeds maximum of {MAX_TAR_FILES}"
                )));
            }
            let file_cap = MAX_TAR_FILE_BYTES.min(MAX_USTAR_FILE_SIZE);
            if meta.len() > file_cap {
                return Err(SysError::Io(format!(
                    "tar entry exceeds size limit ({file_cap} B): {}",
                    path.display()
                )));
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|_| SysError::PathTraversal(path.display().to_string()))?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| SysError::PathTraversal(path.display().to_string()))?
                .replace('\\', "/");
            if rel_str.starts_with('/') || rel_str.contains("..") {
                return Err(SysError::PathTraversal(rel_str));
            }
            let bytes =
                NativeFs.read_capped_under(confined, &rel_str, file_cap.saturating_add(1))?;
            if bytes.len() as u64 > file_cap {
                return Err(SysError::Io(format!(
                    "tar entry exceeds size limit ({file_cap} B): {}",
                    path.display()
                )));
            }
            let next_total = total_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| SysError::Io("tar aggregate size overflow".to_owned()))?;
            if next_total > MAX_TAR_TOTAL_BYTES {
                return Err(SysError::Io(format!(
                    "tar archive exceeds total size limit of {MAX_TAR_TOTAL_BYTES} bytes"
                )));
            }
            *total_bytes = next_total;
            out.insert(rel_str, bytes);
        } else {
            return Err(SysError::PathTraversal(format!(
                "special file rejected in tar: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn split_ustar_path(path: &str) -> Result<(&str, &str), SysError> {
    if path.contains('\0') {
        return Err(SysError::PathTraversal(format!(
            "tar entry name contains NUL byte: {path}"
        )));
    }
    if path.len() <= 100 {
        return Ok(("", path));
    }
    let mut best: Option<(&str, &str)> = None;
    for (idx, ch) in path.char_indices() {
        if ch != '/' {
            continue;
        }
        let prefix = &path[..idx];
        let name = &path[idx + 1..];
        if !prefix.is_empty() && !name.is_empty() && prefix.len() <= 155 && name.len() <= 100 {
            best = Some((prefix, name));
        }
    }
    best.ok_or_else(|| {
        SysError::Io(format!(
            "tar entry name exceeds USTAR 255-byte prefix/name limit: {path}"
        ))
    })
}

fn write_ustar_entry(out: &mut Vec<u8>, path: &str, data: &[u8]) -> Result<(), SysError> {
    if path.contains('\0') {
        return Err(SysError::PathTraversal(format!(
            "tar entry name contains NUL byte: {path}"
        )));
    }
    if path.len() > MAX_PAX_PATH_BYTES {
        return Err(SysError::Io(format!(
            "tar entry name exceeds {MAX_PAX_PATH_BYTES} bytes: {path}"
        )));
    }
    let mut hdr = [0u8; 512];
    match split_ustar_path(path) {
        Ok((prefix, name)) => {
            hdr[0..name.len()].copy_from_slice(name.as_bytes());
            if !prefix.is_empty() {
                hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
            }
        }
        Err(_) => {
            let pax_payload = format_pax_path_record(path);
            let mut pax_hdr = [0u8; 512];
            let pax_name = "PaxHeaders.0/entry";
            pax_hdr[0..pax_name.len()].copy_from_slice(pax_name.as_bytes());
            write_octal(&mut pax_hdr[100..108], 0o644)?;
            write_octal(&mut pax_hdr[108..116], 0)?;
            write_octal(&mut pax_hdr[116..124], 0)?;
            write_octal(&mut pax_hdr[124..136], pax_payload.len() as u64)?;
            write_octal(&mut pax_hdr[136..148], 0)?;
            pax_hdr[148..156].fill(b' ');
            pax_hdr[156] = b'x';
            pax_hdr[257..263].copy_from_slice(b"ustar\0");
            pax_hdr[263..265].copy_from_slice(b"00");
            let pax_sum: u32 = pax_hdr.iter().map(|b| u32::from(*b)).sum();
            pax_hdr[148..156].copy_from_slice(format!("{pax_sum:06o}\0 ").as_bytes());
            out.extend_from_slice(&pax_hdr);
            out.extend_from_slice(pax_payload.as_bytes());
            let pax_pad = (512 - (pax_payload.len() % 512)) % 512;
            out.resize(out.len() + pax_pad, 0);

            let mut end = path.len().min(100);
            while end > 0 && !path.is_char_boundary(end) {
                end -= 1;
            }
            hdr[0..end].copy_from_slice(&path.as_bytes()[..end]);
        }
    }
    write_octal(&mut hdr[100..108], 0o644)?;
    write_octal(&mut hdr[108..116], 0)?;
    write_octal(&mut hdr[116..124], 0)?;
    write_octal(&mut hdr[124..136], data.len() as u64)?;
    write_octal(&mut hdr[136..148], 0)?;
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    let chksum: u32 = hdr.iter().map(|b| u32::from(*b)).sum();
    let chksum_str = format!("{chksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chksum_str.as_bytes());

    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    out.resize(out.len() + pad, 0);
    Ok(())
}

fn format_pax_path_record(path: &str) -> String {
    let body = format!(" path={path}\n");
    let mut len = body.len() + 1;
    loop {
        let candidate = format!("{len}{body}");
        if candidate.len() == len {
            return candidate;
        }
        len = candidate.len();
    }
}

fn parse_pax_path(payload: &[u8]) -> Result<Option<String>, SysError> {
    if payload.len() > MAX_PAX_PAYLOAD_BYTES {
        return Err(SysError::Io(format!(
            "PAX header payload exceeds {MAX_PAX_PAYLOAD_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(payload)
        .map_err(|_| SysError::Io("PAX header is not valid UTF-8".to_owned()))?;
    let mut pos = 0usize;
    let mut found = None;
    while pos < text.len() {
        let rest = &text[pos..];
        let Some(space_rel) = rest.find(' ') else {
            return Err(SysError::Io(
                "malformed PAX record: missing space".to_owned(),
            ));
        };
        let rec_len = rest[..space_rel]
            .parse::<usize>()
            .map_err(|_| SysError::Io("invalid PAX record length".to_owned()))?;
        let next_pos = pos
            .checked_add(rec_len)
            .ok_or_else(|| SysError::Io("PAX record length overflow".to_owned()))?;
        if rec_len <= space_rel + 1 || next_pos > text.len() || !rest.is_char_boundary(rec_len) {
            return Err(SysError::Io("malformed or truncated PAX record".to_owned()));
        }
        let record = &rest[..rec_len];
        if !record.ends_with('\n') {
            return Err(SysError::Io(
                "malformed PAX record: missing trailing newline".to_owned(),
            ));
        }
        let kv = &rest[space_rel + 1..rec_len - 1];
        if kv.starts_with("linkpath=") || kv.starts_with("size=") {
            return Err(SysError::PathTraversal(
                "disallowed PAX override key rejected".to_owned(),
            ));
        }
        if let Some(p) = kv.strip_prefix("path=") {
            if found.is_some() {
                return Err(SysError::PathTraversal(
                    "duplicate PAX path record rejected".to_owned(),
                ));
            }
            if p.is_empty()
                || p.len() > MAX_PAX_PATH_BYTES
                || p.chars()
                    .any(|c| c.is_control() || crate::is_bidi_or_invisible(c))
            {
                return Err(SysError::PathTraversal(
                    "PAX path is empty, oversized, or contains control/BiDi/invisible chars"
                        .to_owned(),
                ));
            }
            found = Some(p.to_owned());
        }
        pos = next_pos;
    }
    Ok(found)
}

fn parse_octal(slot: &[u8]) -> Result<u64, SysError> {
    let s = std::str::from_utf8(slot)
        .map_err(|_| SysError::Io("invalid UTF-8 in tar octal field".to_owned()))?;
    let trimmed = s.trim_matches(|c: char| c == '\0' || c == ' ');
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|_| SysError::Io(format!("invalid tar octal field: {trimmed}")))
}

fn validate_extract_rel_path(raw: &str) -> Result<String, SysError> {
    if raw.is_empty()
        || raw.len() > MAX_PAX_PATH_BYTES
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains(':')
        || raw
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_or_invisible(c))
    {
        return Err(SysError::PathTraversal(format!(
            "unsafe tar entry path rejected: {raw}"
        )));
    }
    let normalized = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".."
            || seg.ends_with('.')
            || seg.starts_with(' ')
            || seg.ends_with(' ')
            || crate::is_windows_reserved_name(seg)
        {
            return Err(SysError::PathTraversal(format!(
                "unsafe tar path segment rejected: {raw}"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(SysError::PathTraversal(format!(
            "empty normalized tar path rejected: {raw}"
        )));
    }
    if parts.len() > MAX_TAR_DEPTH {
        return Err(SysError::PathTraversal(format!(
            "tar path depth exceeds maximum of {MAX_TAR_DEPTH}: {raw}"
        )));
    }
    Ok(parts.join("/"))
}

#[cfg(target_os = "macos")]
fn is_system_root_symlink(path: &Path) -> bool {
    matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
}

#[cfg(not(target_os = "macos"))]
fn is_system_root_symlink(_path: &Path) -> bool {
    false
}

fn check_dst_ancestors_no_symlink(dst_dir: &Path) -> Result<(), SysError> {
    for anc in dst_dir.ancestors() {
        if anc.as_os_str().is_empty() || is_system_root_symlink(anc) {
            continue;
        }
        match fs::symlink_metadata(anc) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(SysError::PathTraversal(format!(
                    "extract destination ancestor is a symlink or non-directory: {}",
                    anc.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SysError::Io(format!(
                    "stat extract destination {}: {e}",
                    anc.display()
                )));
            }
        }
    }
    Ok(())
}

fn create_dir_under_confined(confined: &ConfinedDir, rel: &str) -> Result<(), SysError> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, mkdirat, openat};
        let mut dir_fd = openat(
            rustix::fs::CWD,
            confined.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| SysError::PathTraversal(format!("open extract root failed: {e}")))?;
        for seg in rel.split('/') {
            match mkdirat(&dir_fd, seg, Mode::from_bits_truncate(0o755)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => {
                    return Err(SysError::Io(format!(
                        "create extracted dir segment `{seg}` in `{rel}`: {e}"
                    )));
                }
            }
            dir_fd = openat(
                &dir_fd,
                seg,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                if matches!(e, rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) {
                    SysError::PathTraversal(format!(
                        "pre-existing symlink or non-dir rejected during extract: {rel}"
                    ))
                } else {
                    SysError::Io(format!(
                        "open extracted dir segment `{seg}` in `{rel}`: {e}"
                    ))
                }
            })?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut target = confined.as_path().to_path_buf();
        for seg in rel.split('/') {
            target.push(seg);
            match fs::symlink_metadata(&target) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                    return Err(SysError::PathTraversal(format!(
                        "pre-existing symlink or non-dir rejected during extract: {rel}"
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&target).map_err(|err| {
                        SysError::Io(format!("create extracted dir {rel}: {err}"))
                    })?;
                }
                Err(e) => {
                    return Err(SysError::Io(format!("stat extracted dir {rel}: {e}")));
                }
            }
        }
        Ok(())
    }
}

fn read_archive_nofollow(archive_path: &Path) -> Result<Vec<u8>, SysError> {
    let pre_meta = match fs::symlink_metadata(archive_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SysError::PathTraversal(format!(
                "tar archive is a symlink: {}",
                archive_path.display()
            )));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(SysError::PathTraversal(format!(
                "tar archive is not a regular file: {}",
                archive_path.display()
            )));
        }
        Ok(meta) => meta,
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat tar archive {}: {e}",
                archive_path.display()
            )));
        }
    };
    use std::io::Read;
    #[cfg(unix)]
    {
        use rustix::fs::{OFlags, openat};
        use std::os::unix::fs::MetadataExt;
        let fd = openat(
            rustix::fs::CWD,
            archive_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| {
            if e == rustix::io::Errno::LOOP {
                SysError::PathTraversal(format!(
                    "tar archive is a symlink: {}",
                    archive_path.display()
                ))
            } else {
                SysError::Io(format!("open tar archive {}: {e}", archive_path.display()))
            }
        })?;
        let mut f = File::from(fd);
        let opened_meta = f
            .metadata()
            .map_err(|e| SysError::Io(format!("stat opened tar archive: {e}")))?;
        if !opened_meta.file_type().is_file() {
            return Err(SysError::PathTraversal(format!(
                "tar archive is not a regular file: {}",
                archive_path.display()
            )));
        }
        if (opened_meta.dev(), opened_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(SysError::PathTraversal(format!(
                "tar archive changed between stat and open: {}",
                archive_path.display()
            )));
        }
        let mut buf = Vec::new();
        (&mut f)
            .take(MAX_TAR_EXTRACT_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| SysError::Io(format!("read tar archive: {e}")))?;
        if buf.len() as u64 > MAX_TAR_EXTRACT_BYTES {
            return Err(SysError::Io(
                "tar archive exceeds extraction cap".to_owned(),
            ));
        }
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        let mut f = File::open(archive_path).map_err(|e| {
            SysError::Io(format!("open tar archive {}: {e}", archive_path.display()))
        })?;
        let opened_meta = f
            .metadata()
            .map_err(|e| SysError::Io(format!("stat opened tar archive: {e}")))?;
        if !opened_meta.file_type().is_file() {
            return Err(SysError::PathTraversal(format!(
                "tar archive is not a regular file: {}",
                archive_path.display()
            )));
        }
        if opened_meta.len() != pre_meta.len() {
            return Err(SysError::PathTraversal(format!(
                "tar archive changed between stat and open: {}",
                archive_path.display()
            )));
        }
        let mut buf = Vec::new();
        (&mut f)
            .take(MAX_TAR_EXTRACT_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| SysError::Io(format!("read tar archive: {e}")))?;
        if buf.len() as u64 > MAX_TAR_EXTRACT_BYTES {
            return Err(SysError::Io(
                "tar archive exceeds extraction cap".to_owned(),
            ));
        }
        Ok(buf)
    }
}

impl DeterministicTarArchive {
    /// Safely extracts a USTAR/PAX archive file into `dst_dir` rejecting symlinks and traversal (`FF-010`).
    pub fn extract_safe(
        &self,
        archive_path: &str,
        dst_dir: &str,
    ) -> Result<TarExtractReport, SysError> {
        let tar_bytes = read_archive_nofollow(Path::new(archive_path))?;
        Self::extract_safe_bytes(&tar_bytes, Path::new(dst_dir))
    }

    /// Safely extracts deterministic USTAR/PAX archive bytes into `dst_dir` (`FF-010`).
    pub fn extract_safe_bytes(
        tar_bytes: &[u8],
        dst_dir: &Path,
    ) -> Result<TarExtractReport, SysError> {
        Self::extract_bytes_inner(tar_bytes, dst_dir, false)
    }

    /// Extracts archive bytes while enforcing deterministic metadata (`uid=0`, `gid=0`, `mtime=0`, sorted paths).
    pub fn extract_deterministic_bytes(
        tar_bytes: &[u8],
        dst_dir: &Path,
    ) -> Result<TarExtractReport, SysError> {
        Self::extract_bytes_inner(tar_bytes, dst_dir, true)
    }

    /// Reads an archive stream with a `100:1` expansion ratio cap before safe extraction (`FF-164`).
    pub fn extract_safe_reader<R: Read>(
        reader: &mut R,
        compressed_len: u64,
        dst_dir: &Path,
    ) -> Result<TarExtractReport, SysError> {
        if compressed_len == 0 {
            return Err(SysError::Io(
                "compressed archive length must be greater than zero".to_owned(),
            ));
        }
        let byte_cap =
            MAX_TAR_EXTRACT_BYTES.min(compressed_len.saturating_mul(MAX_TAR_DECOMPRESS_RATIO));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let n = reader
                .read(&mut chunk)
                .map_err(|e| SysError::Io(format!("read tar stream: {e}")))?;
            if n == 0 {
                break;
            }
            let next_len = (buf.len() as u64)
                .checked_add(n as u64)
                .ok_or_else(|| SysError::Io("tar stream byte count overflow".to_owned()))?;
            if next_len > byte_cap {
                return Err(SysError::Io(
                    "tar decompression ratio or byte cap exceeded".to_owned(),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Self::extract_safe_bytes(&buf, dst_dir)
    }

    fn extract_bytes_inner(
        tar_bytes: &[u8],
        dst_dir: &Path,
        require_deterministic: bool,
    ) -> Result<TarExtractReport, SysError> {
        check_dst_ancestors_no_symlink(dst_dir)?;
        fs::create_dir_all(dst_dir)
            .map_err(|e| SysError::Io(format!("create extract dst dir failed: {e}")))?;
        let confined = ConfinedDir::open(dst_dir)?;
        let mut pos = 0usize;
        let mut entries_seen = 0usize;
        let mut files_extracted = 0usize;
        let mut total_bytes = 0u64;
        let mut pending_pax_path: Option<String> = None;
        let mut seen_paths: BTreeSet<String> = BTreeSet::new();
        let mut seen_lower_paths: BTreeSet<String> = BTreeSet::new();
        let mut prev_path: Option<String> = None;

        while pos + 512 <= tar_bytes.len() {
            let hdr = &tar_bytes[pos..pos + 512];
            pos += 512;
            if hdr.iter().all(|b| *b == 0) {
                break;
            }
            let stored_sum = parse_octal(&hdr[148..156])?;
            let computed_sum: u32 = hdr
                .iter()
                .enumerate()
                .map(|(idx, b)| {
                    if (148..156).contains(&idx) {
                        u32::from(b' ')
                    } else {
                        u32::from(*b)
                    }
                })
                .sum();
            if stored_sum != u64::from(computed_sum) {
                return Err(SysError::Io("tar header checksum mismatch".to_owned()));
            }

            let uid = parse_octal(&hdr[108..116])?;
            let gid = parse_octal(&hdr[116..124])?;
            let mtime = parse_octal(&hdr[136..148])?;
            if require_deterministic && (uid != 0 || gid != 0 || mtime != 0) {
                return Err(SysError::Io(format!(
                    "non-deterministic tar metadata rejected (uid={uid}, gid={gid}, mtime={mtime})"
                )));
            }

            let size = parse_octal(&hdr[124..136])?;
            let padded = size
                .checked_add(511)
                .map(|v| (v / 512) * 512)
                .ok_or_else(|| SysError::Io("tar entry size overflow".to_owned()))?;
            let data_end = pos
                .checked_add(
                    usize::try_from(size)
                        .map_err(|_| SysError::Io("tar size overflow".to_owned()))?,
                )
                .ok_or_else(|| SysError::Io("tar entry end overflow".to_owned()))?;
            let next_pos = pos
                .checked_add(
                    usize::try_from(padded)
                        .map_err(|_| SysError::Io("tar pad overflow".to_owned()))?,
                )
                .ok_or_else(|| SysError::Io("tar next offset overflow".to_owned()))?;
            if next_pos > tar_bytes.len() {
                return Err(SysError::Io("truncated tar entry payload".to_owned()));
            }
            let payload = &tar_bytes[pos..data_end];
            pos = next_pos;

            let typeflag = hdr[156];
            entries_seen = entries_seen.saturating_add(1);
            if entries_seen > MAX_TAR_EXTRACT_ENTRIES {
                return Err(SysError::Io("tar entry count exceeds cap".to_owned()));
            }
            if typeflag == b'x' {
                if pending_pax_path.is_some() {
                    return Err(SysError::Io(
                        "consecutive PAX extended headers rejected".to_owned(),
                    ));
                }
                pending_pax_path = parse_pax_path(payload)?;
                continue;
            }

            let raw_name = match pending_pax_path.take() {
                Some(p) => p,
                None => {
                    let end = hdr[0..100].iter().position(|b| *b == 0).unwrap_or(100);
                    let base = std::str::from_utf8(&hdr[0..end]).map_err(|_| {
                        SysError::Io("tar entry name is not valid UTF-8".to_owned())
                    })?;
                    let pend = hdr[345..500].iter().position(|b| *b == 0).unwrap_or(155);
                    if pend > 0 {
                        let prefix = std::str::from_utf8(&hdr[345..345 + pend]).map_err(|_| {
                            SysError::Io("tar prefix is not valid UTF-8".to_owned())
                        })?;
                        format!("{prefix}/{base}")
                    } else {
                        base.to_owned()
                    }
                }
            };

            match typeflag {
                b'0' | b'\0' => {
                    if raw_name.ends_with('/') || raw_name.ends_with('\\') {
                        return Err(SysError::PathTraversal(format!(
                            "regular tar file entry must not end with separator: {raw_name}"
                        )));
                    }
                    let rel = validate_extract_rel_path(&raw_name)?;
                    let lower = rel.to_ascii_lowercase();
                    if !seen_paths.insert(rel.clone()) {
                        return Err(SysError::PathTraversal(format!(
                            "duplicate tar entry rejected: {rel}"
                        )));
                    }
                    if !seen_lower_paths.insert(lower) {
                        return Err(SysError::PathTraversal(format!(
                            "case-insensitive tar entry collision rejected: {rel}"
                        )));
                    }
                    if require_deterministic
                        && prev_path
                            .as_deref()
                            .is_some_and(|prev| prev >= rel.as_str())
                    {
                        return Err(SysError::Io(format!("unsorted tar entry rejected: {rel}")));
                    }
                    prev_path = Some(rel.clone());
                    total_bytes = total_bytes
                        .checked_add(size)
                        .ok_or_else(|| SysError::Io("tar extracted bytes overflow".to_owned()))?;
                    if total_bytes > MAX_TAR_EXTRACT_BYTES {
                        return Err(SysError::Io("tar extracted bytes exceed cap".to_owned()));
                    }
                    let mut check = confined.as_path().to_path_buf();
                    for seg in rel.split('/') {
                        check.push(seg);
                        if let Ok(meta) = fs::symlink_metadata(&check)
                            && meta.file_type().is_symlink()
                        {
                            return Err(SysError::PathTraversal(format!(
                                "pre-existing symlink rejected during extract: {rel}"
                            )));
                        }
                    }
                    NativeFs.write_atomic_under(&confined, &rel, payload)?;
                    files_extracted += 1;
                }
                b'5' => {
                    if require_deterministic {
                        return Err(SysError::PathTraversal(format!(
                            "directory entry rejected in deterministic tar: {raw_name}"
                        )));
                    }
                    if size != 0 {
                        return Err(SysError::Io(
                            "tar directory entry must have zero payload size".to_owned(),
                        ));
                    }
                    let rel = validate_extract_rel_path(raw_name.trim_end_matches('/'))?;
                    let lower = rel.to_ascii_lowercase();
                    if !seen_paths.insert(rel.clone()) {
                        return Err(SysError::PathTraversal(format!(
                            "duplicate tar entry rejected: {rel}"
                        )));
                    }
                    if !seen_lower_paths.insert(lower) {
                        return Err(SysError::PathTraversal(format!(
                            "case-insensitive tar entry collision rejected: {rel}"
                        )));
                    }
                    create_dir_under_confined(&confined, &rel)?;
                }
                b'2' | b'1' => {
                    return Err(SysError::PathTraversal(format!(
                        "tar link entry rejected (typeflag={}): {raw_name}",
                        typeflag as char
                    )));
                }
                other => {
                    return Err(SysError::PathTraversal(format!(
                        "unsupported tar entry typeflag={other}: {raw_name}"
                    )));
                }
            }
        }
        if pending_pax_path.is_some() {
            return Err(SysError::Io(
                "dangling PAX extended header without target entry".to_owned(),
            ));
        }

        Ok(TarExtractReport {
            files_extracted,
            total_bytes,
        })
    }
}

fn write_octal(slot: &mut [u8], value: u64) -> Result<(), SysError> {
    let width = slot.len() - 1;
    let formatted = format!("{value:0width$o}");
    let bytes = formatted.as_bytes();
    if bytes.len() > width {
        return Err(SysError::Io(format!(
            "tar octal field overflow: {value} does not fit in {width} digits"
        )));
    }
    slot[..bytes.len()].copy_from_slice(bytes);
    slot[width] = 0;
    Ok(())
}

#[cfg(test)]
mod scan_limit_tests {
    use super::*;

    #[test]
    fn bump_tar_scan_entries_enforces_limit() {
        let mut visited = MAX_TAR_SCAN_ENTRIES - 1;
        assert!(bump_tar_scan_entries(&mut visited).is_ok());
        assert_eq!(visited, MAX_TAR_SCAN_ENTRIES);
        assert!(bump_tar_scan_entries(&mut visited).is_err());
    }
}
