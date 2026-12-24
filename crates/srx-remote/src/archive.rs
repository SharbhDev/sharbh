//! Pure-Rust deterministic POSIX ustar/PAX archive builder and validator (`design/mesh.md`).

use crate::{RemoteError, sha256_bytes};
use srx_proto::{HoldReason, TransferCaps};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path};

const TAR_BLOCK_SIZE: usize = 512;
const USTAR_MAGIC: &[u8; 6] = b"ustar\0";
const USTAR_VERSION: &[u8; 2] = b"00";
const TYPEFLAG_REGULAR: u8 = b'0';
const TYPEFLAG_REGULAR_ALT: u8 = 0;
const TYPEFLAG_HARDLINK: u8 = b'1';
const TYPEFLAG_SYMLINK: u8 = b'2';
const TYPEFLAG_CHARDEV: u8 = b'3';
const TYPEFLAG_BLOCKDEV: u8 = b'4';
const TYPEFLAG_FIFO: u8 = b'6';
const TYPEFLAG_PAX_EXT: u8 = b'x';

/// Maximum relative path length in bytes accepted by [`DeterministicTarArchive`].
pub const MAX_ARCHIVE_REL_PATH_BYTES: usize = 4_096;
/// Maximum single path segment length in bytes accepted by [`DeterministicTarArchive`].
pub const MAX_ARCHIVE_SEGMENT_BYTES: usize = 255;
/// Maximum directory recursion depth permitted by [`DeterministicTarArchive::from_directory`].
pub const MAX_ARCHIVE_DIR_DEPTH: usize = 64;
/// Maximum PAX extended header payload size in bytes accepted by [`DeterministicTarArchive`].
pub const MAX_PAX_RECORD_BYTES: usize = 16_384;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

/// One regular file entry packed into or parsed from a [`DeterministicTarArchive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub rel_path: String,
    pub contents: Vec<u8>,
    pub executable: bool,
}

/// Deterministic, confinement-validated POSIX ustar/PAX tar archive (`mtime=0`, `uid/gid=0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicTarArchive {
    bytes: Vec<u8>,
    file_count: u32,
}

/// Validates that an archive entry path is relative, normalized, and free of traversal or BiDi chars.
pub fn validate_archive_rel_path(rel_path: &str) -> Result<(), RemoteError> {
    if rel_path.is_empty()
        || rel_path.len() > MAX_ARCHIVE_REL_PATH_BYTES
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.contains("//")
        || rel_path
            .chars()
            .any(|c| c == '\0' || c.is_control() || crate::is_bidi_or_invisible(c))
    {
        return Err(RemoteError::InvalidInput(format!(
            "invalid archive path '{rel_path}'"
        )));
    }
    let bytes = rel_path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(RemoteError::InvalidInput(format!(
            "drive-prefixed archive path rejected: '{rel_path}'"
        )));
    }
    for seg in rel_path.split('/') {
        if seg.is_empty()
            || seg.len() > MAX_ARCHIVE_SEGMENT_BYTES
            || seg == "."
            || seg == ".."
            || seg.eq_ignore_ascii_case(".git")
        {
            return Err(RemoteError::InvalidInput(format!(
                "path traversal, oversized, .git, or dot segment rejected: '{rel_path}'"
            )));
        }
    }
    Ok(())
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn register_archive_path(
    seen_files: &mut BTreeSet<String>,
    seen_dirs: &mut BTreeSet<String>,
    rel_path: &str,
) -> Result<(), RemoteError> {
    let lower = rel_path.to_ascii_lowercase();
    if seen_files.contains(&lower) {
        return Err(RemoteError::InvalidInput(format!(
            "duplicate or case-colliding archive path '{rel_path}'"
        )));
    }
    if seen_dirs.contains(&lower) {
        return Err(RemoteError::InvalidInput(format!(
            "archive path '{rel_path}' collides with directory prefix"
        )));
    }
    let mut prefix = String::new();
    let mut parts = lower.split('/').peekable();
    while let Some(seg) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if seen_files.contains(&prefix) {
            return Err(RemoteError::InvalidInput(format!(
                "archive path '{rel_path}' collides with file '{prefix}'"
            )));
        }
        seen_dirs.insert(prefix.clone());
    }
    seen_files.insert(lower);
    Ok(())
}

fn write_octal_field(field: &mut [u8], value: u64) -> Result<(), RemoteError> {
    let digits = field.len().saturating_sub(1);
    let max_val = if digits >= 21 {
        u64::MAX
    } else {
        (1u64 << (digits * 3)).saturating_sub(1)
    };
    if value > max_val {
        return Err(RemoteError::InvalidInput(
            "tar octal field overflow".to_owned(),
        ));
    }
    let formatted = format!("{value:0width$o}", width = digits);
    field[..digits].copy_from_slice(formatted.as_bytes());
    field[digits] = 0;
    Ok(())
}

fn parse_octal_field(field: &[u8]) -> Result<u64, RemoteError> {
    let nul_pos = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let mut slice = &field[..nul_pos];
    while let Some((&b' ', rest)) = slice.split_first() {
        slice = rest;
    }
    while let Some((&b' ', rest)) = slice.split_last() {
        slice = rest;
    }
    if slice.is_empty() {
        return Ok(0);
    }
    if !slice.iter().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(RemoteError::InvalidInput(
            "invalid tar octal digit".to_owned(),
        ));
    }
    let s = std::str::from_utf8(slice)
        .map_err(|_| RemoteError::InvalidInput("non-ASCII tar octal field".to_owned()))?;
    u64::from_str_radix(s, 8)
        .map_err(|_| RemoteError::InvalidInput(format!("invalid tar octal value '{s}'")))
}

fn compute_header_checksum(header: &[u8; TAR_BLOCK_SIZE]) -> u32 {
    header
        .iter()
        .enumerate()
        .map(|(idx, &b)| {
            if (148..156).contains(&idx) {
                u32::from(b' ')
            } else {
                u32::from(b)
            }
        })
        .sum()
}

fn build_ustar_header(
    name: &str,
    mode: u64,
    size: u64,
    typeflag: u8,
) -> Result<[u8; TAR_BLOCK_SIZE], RemoteError> {
    if name.len() > 100 {
        return Err(RemoteError::InvalidInput(
            "ustar header name exceeds 100 bytes".to_owned(),
        ));
    }
    let mut hdr = [0u8; TAR_BLOCK_SIZE];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    write_octal_field(&mut hdr[100..108], mode)?;
    write_octal_field(&mut hdr[108..116], 0)?; // uid = 0
    write_octal_field(&mut hdr[116..124], 0)?; // gid = 0
    write_octal_field(&mut hdr[124..136], size)?;
    write_octal_field(&mut hdr[136..148], 0)?; // mtime = 0
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(USTAR_MAGIC);
    hdr[263..265].copy_from_slice(USTAR_VERSION);
    let cksum = compute_header_checksum(&hdr);
    let cksum_str = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_str.as_bytes());
    Ok(hdr)
}

fn build_pax_path_record(rel_path: &str) -> Vec<u8> {
    let tail = format!(" path={rel_path}\n");
    let mut total_len = tail.len() + 1;
    loop {
        let len_str = total_len.to_string();
        let candidate = len_str.len() + tail.len();
        if candidate == total_len {
            let mut out = Vec::with_capacity(candidate);
            out.extend_from_slice(len_str.as_bytes());
            out.extend_from_slice(tail.as_bytes());
            return out;
        }
        total_len = candidate;
    }
}

fn parse_pax_path(data: &[u8]) -> Result<String, RemoteError> {
    if data.is_empty() || data.len() > MAX_PAX_RECORD_BYTES {
        return Err(RemoteError::InvalidInput(
            "PAX extended header empty or exceeds maximum size".to_owned(),
        ));
    }
    let mut pos = 0usize;
    let mut found_path: Option<String> = None;
    while pos < data.len() {
        let rest = &data[pos..];
        let Some(space_rel) = rest.iter().position(|&b| b == b' ') else {
            return Err(RemoteError::InvalidInput(
                "malformed PAX extended record (missing space)".to_owned(),
            ));
        };
        let len_bytes = &rest[..space_rel];
        if len_bytes.is_empty() || len_bytes[0] == b'0' || !len_bytes.iter().all(u8::is_ascii_digit)
        {
            return Err(RemoteError::InvalidInput(
                "invalid PAX record length prefix".to_owned(),
            ));
        }
        let len_str = std::str::from_utf8(len_bytes)
            .map_err(|_| RemoteError::InvalidInput("invalid PAX record length".to_owned()))?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|_| RemoteError::InvalidInput("non-numeric PAX record length".to_owned()))?;
        if rec_len == 0 || rec_len > rest.len() || rec_len <= space_rel + 1 {
            return Err(RemoteError::InvalidInput(
                "out-of-bounds PAX record length".to_owned(),
            ));
        }
        let raw_kv = &rest[space_rel + 1..rec_len];
        let Some(kv) = raw_kv.strip_suffix(b"\n") else {
            return Err(RemoteError::InvalidInput(
                "PAX record missing trailing newline".to_owned(),
            ));
        };
        let Some(val) = kv.strip_prefix(b"path=") else {
            return Err(RemoteError::InvalidInput(
                "unsupported PAX extended header keyword".to_owned(),
            ));
        };
        if found_path.is_some() {
            return Err(RemoteError::InvalidInput(
                "duplicate PAX path keyword".to_owned(),
            ));
        }
        let path = std::str::from_utf8(val)
            .map_err(|_| RemoteError::InvalidInput("non-UTF8 PAX path".to_owned()))?;
        found_path = Some(path.to_owned());
        pos += rec_len;
    }
    found_path.ok_or_else(|| RemoteError::InvalidInput("PAX header missing path record".to_owned()))
}

fn pad_to_block(buf: &mut Vec<u8>, data_len: usize) {
    let rem = data_len % TAR_BLOCK_SIZE;
    if rem != 0 {
        buf.resize(buf.len() + (TAR_BLOCK_SIZE - rem), 0);
    }
}

fn is_all_zero_block(block: &[u8]) -> bool {
    block.iter().all(|&b| b == 0)
}

fn collect_dir_entries(
    root: &Path,
    current: &Path,
    depth: usize,
    caps: TransferCaps,
    accumulated_bytes: &mut u64,
    out: &mut Vec<ArchiveEntry>,
) -> Result<(), RemoteError> {
    if depth > MAX_ARCHIVE_DIR_DEPTH {
        return Err(RemoteError::InvalidInput(format!(
            "archive directory depth exceeds {MAX_ARCHIVE_DIR_DEPTH}"
        )));
    }
    let mut items: Vec<_> = fs::read_dir(current)
        .map_err(|e| RemoteError::Io(format!("read_dir {}: {e}", current.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| RemoteError::Io(format!("read_dir entry: {e}")))?;
    items.sort_by_key(|e| e.file_name());

    for item in items {
        let path = item.path();
        let name = item.file_name();
        if name.to_string_lossy().eq_ignore_ascii_case(".git") {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| RemoteError::Io(format!("symlink_metadata {}: {e}", path.display())))?;
        let ftype = meta.file_type();
        if ftype.is_symlink() {
            return Err(RemoteError::InvalidInput(format!(
                "symlink rejected in DeterministicTarArchive: {}",
                path.display()
            )));
        }
        if ftype.is_dir() {
            collect_dir_entries(
                root,
                &path,
                depth.saturating_add(1),
                caps,
                accumulated_bytes,
                out,
            )?;
            continue;
        }
        if !ftype.is_file() {
            return Err(RemoteError::InvalidInput(format!(
                "non-regular file rejected in DeterministicTarArchive: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return Err(RemoteError::InvalidInput(format!(
                    "hardlink rejected in DeterministicTarArchive: {}",
                    path.display()
                )));
            }
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| RemoteError::InvalidInput("archive entry escaped root".to_owned()))?;
        let mut rel_parts = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg.to_str().ok_or_else(|| {
                        RemoteError::InvalidInput("non-UTF8 archive path".to_owned())
                    })?;
                    rel_parts.push(s);
                }
                _ => {
                    return Err(RemoteError::InvalidInput(
                        "non-normal archive path component rejected".to_owned(),
                    ));
                }
            }
        }
        let rel_str = rel_parts.join("/");
        validate_archive_rel_path(&rel_str)?;
        if out.len() >= caps.max_file_count as usize {
            return Err(RemoteError::Hold {
                reason: HoldReason::TransferCapExceeded,
                detail: format!("archive file count exceeds cap {}", caps.max_file_count),
            });
        }
        if meta.len() > caps.max_single_file_bytes {
            return Err(RemoteError::Hold {
                reason: HoldReason::TransferCapExceeded,
                detail: format!(
                    "file '{rel_str}' size {} exceeds cap {}",
                    meta.len(),
                    caps.max_single_file_bytes
                ),
            });
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        let file = opts
            .open(&path)
            .map_err(|e| RemoteError::Io(format!("open {}: {e}", path.display())))?;
        let file_meta = file
            .metadata()
            .map_err(|e| RemoteError::Io(format!("fstat {}: {e}", path.display())))?;
        if !file_meta.file_type().is_file() {
            return Err(RemoteError::InvalidInput(format!(
                "opened entry is not a regular file: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if file_meta.nlink() > 1 {
                return Err(RemoteError::InvalidInput(format!(
                    "hardlink rejected after open in DeterministicTarArchive: {}",
                    path.display()
                )));
            }
            if (file_meta.dev(), file_meta.ino()) != (meta.dev(), meta.ino()) {
                return Err(RemoteError::InvalidInput(format!(
                    "archive entry changed between stat and open: {}",
                    path.display()
                )));
            }
        }
        if file_meta.len() > caps.max_single_file_bytes {
            return Err(RemoteError::Hold {
                reason: HoldReason::TransferCapExceeded,
                detail: format!(
                    "file '{rel_str}' size {} exceeds cap {}",
                    file_meta.len(),
                    caps.max_single_file_bytes
                ),
            });
        }
        let max_payload_budget = caps
            .max_archive_bytes
            .saturating_sub(accumulated_bytes.saturating_add((3 * TAR_BLOCK_SIZE) as u64));
        let read_cap = caps.max_single_file_bytes.min(max_payload_budget);
        let mut contents = Vec::new();
        file.take(read_cap.saturating_add(1))
            .read_to_end(&mut contents)
            .map_err(|e| RemoteError::Io(format!("read {}: {e}", path.display())))?;
        if (contents.len() as u64) > read_cap {
            return Err(RemoteError::Hold {
                reason: HoldReason::TransferCapExceeded,
                detail: format!(
                    "file '{rel_str}' grew past read cap {read_cap} bytes during archive read"
                ),
            });
        }
        let padded_len = (contents.len() as u64)
            .div_ceil(TAR_BLOCK_SIZE as u64)
            .saturating_mul(TAR_BLOCK_SIZE as u64);
        *accumulated_bytes = accumulated_bytes
            .saturating_add(TAR_BLOCK_SIZE as u64)
            .saturating_add(padded_len);
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            (file_meta.permissions().mode() & 0o111) != 0
        };
        #[cfg(not(unix))]
        let executable = false;
        out.push(ArchiveEntry {
            rel_path: rel_str,
            contents,
            executable,
        });
    }
    Ok(())
}

impl DeterministicTarArchive {
    /// Builds a sorted, zero-timestamp POSIX ustar/PAX archive enforcing `caps`.
    pub fn from_entries(
        mut entries: Vec<ArchiveEntry>,
        caps: TransferCaps,
    ) -> Result<Self, RemoteError> {
        if entries.len() > caps.max_file_count as usize {
            return Err(RemoteError::Hold {
                reason: HoldReason::TransferCapExceeded,
                detail: format!(
                    "archive file count {} exceeds cap {}",
                    entries.len(),
                    caps.max_file_count
                ),
            });
        }
        entries.sort_by(|a, b| a.rel_path.as_bytes().cmp(b.rel_path.as_bytes()));

        let mut seen_files = BTreeSet::new();
        let mut seen_dirs = BTreeSet::new();
        let mut buf = Vec::new();
        for entry in &entries {
            validate_archive_rel_path(&entry.rel_path)?;
            register_archive_path(&mut seen_files, &mut seen_dirs, &entry.rel_path)?;
            let size = entry.contents.len() as u64;
            if size > caps.max_single_file_bytes {
                return Err(RemoteError::Hold {
                    reason: HoldReason::TransferCapExceeded,
                    detail: format!(
                        "file '{}' size {size} exceeds cap {}",
                        entry.rel_path, caps.max_single_file_bytes
                    ),
                });
            }
            let header_name = if entry.rel_path.len() > 100 {
                let pax = build_pax_path_record(&entry.rel_path);
                let pax_hdr = build_ustar_header(
                    "PaxHeaders/entry",
                    0o644,
                    pax.len() as u64,
                    TYPEFLAG_PAX_EXT,
                )?;
                buf.extend_from_slice(&pax_hdr);
                buf.extend_from_slice(&pax);
                pad_to_block(&mut buf, pax.len());
                truncate_utf8_bytes(&entry.rel_path, 100)
            } else {
                entry.rel_path.as_str()
            };
            let mode = if entry.executable { 0o755 } else { 0o644 };
            let hdr = build_ustar_header(header_name, mode, size, TYPEFLAG_REGULAR)?;
            buf.extend_from_slice(&hdr);
            buf.extend_from_slice(&entry.contents);
            pad_to_block(&mut buf, entry.contents.len());

            if (buf.len() as u64).saturating_add((2 * TAR_BLOCK_SIZE) as u64)
                > caps.max_archive_bytes
            {
                return Err(RemoteError::Hold {
                    reason: HoldReason::TransferCapExceeded,
                    detail: format!("archive size exceeds cap {} bytes", caps.max_archive_bytes),
                });
            }
        }
        buf.resize(buf.len() + 2 * TAR_BLOCK_SIZE, 0);
        if buf.len() as u64 > caps.max_archive_bytes {
            return Err(RemoteError::Hold {
                reason: HoldReason::TransferCapExceeded,
                detail: format!(
                    "archive size {} exceeds cap {}",
                    buf.len(),
                    caps.max_archive_bytes
                ),
            });
        }
        let file_count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        Ok(Self {
            bytes: buf,
            file_count,
        })
    }

    /// Walks `root` without following symlinks, rejects special files/hardlinks, and packs entries.
    pub fn from_directory(root: &Path, caps: TransferCaps) -> Result<Self, RemoteError> {
        let root_meta = fs::symlink_metadata(root)
            .map_err(|e| RemoteError::Io(format!("stat archive root: {e}")))?;
        if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
            return Err(RemoteError::InvalidInput(
                "archive root must be a non-symlink directory".to_owned(),
            ));
        }
        let mut entries = Vec::new();
        let mut accumulated_bytes = 0u64;
        collect_dir_entries(root, root, 0, caps, &mut accumulated_bytes, &mut entries)?;
        Self::from_entries(entries, caps)
    }

    /// Returns the deterministic raw tar archive bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the number of regular files in this archive.
    pub fn file_count(&self) -> u32 {
        self.file_count
    }

    /// Returns the canonical SHA-256 digest of the deterministic archive bytes.
    pub fn sha256_digest(&self) -> [u8; 32] {
        sha256_bytes(&self.bytes)
    }

    /// Parses and strictly validates an untrusted ustar/PAX archive against `caps`.
    ///
    /// Rejects symlinks, hardlinks, FIFOs, device nodes, traversal paths, duplicates, and caps.
    pub fn parse_and_validate(
        archive_bytes: &[u8],
        caps: TransferCaps,
    ) -> Result<Vec<ArchiveEntry>, RemoteError> {
        if archive_bytes.len() as u64 > caps.max_archive_bytes {
            return Err(RemoteError::Hold {
                reason: HoldReason::TransferCapExceeded,
                detail: format!(
                    "archive size {} exceeds cap {}",
                    archive_bytes.len(),
                    caps.max_archive_bytes
                ),
            });
        }
        if archive_bytes.is_empty() || !archive_bytes.len().is_multiple_of(TAR_BLOCK_SIZE) {
            return Err(RemoteError::InvalidInput(
                "archive length must be non-empty and a multiple of 512 bytes".to_owned(),
            ));
        }

        let mut offset = 0usize;
        let mut pending_pax_path: Option<String> = None;
        let mut saw_eof = false;
        let mut seen_files = BTreeSet::new();
        let mut seen_dirs = BTreeSet::new();
        let mut entries = Vec::new();

        while offset + TAR_BLOCK_SIZE <= archive_bytes.len() {
            let hdr_slice = &archive_bytes[offset..offset + TAR_BLOCK_SIZE];
            offset += TAR_BLOCK_SIZE;
            if is_all_zero_block(hdr_slice) {
                if pending_pax_path.is_some() {
                    return Err(RemoteError::InvalidInput(
                        "dangling PAX extended header before EOF".to_owned(),
                    ));
                }
                if offset + TAR_BLOCK_SIZE > archive_bytes.len() {
                    return Err(RemoteError::InvalidInput(
                        "truncated tar EOF trailer (requires two zero blocks)".to_owned(),
                    ));
                }
                if !archive_bytes[offset..].iter().all(|&b| b == 0) {
                    return Err(RemoteError::InvalidInput(
                        "non-zero trailing bytes after tar EOF marker".to_owned(),
                    ));
                }
                saw_eof = true;
                break;
            }
            let hdr: [u8; TAR_BLOCK_SIZE] = hdr_slice
                .try_into()
                .map_err(|_| RemoteError::InvalidInput("truncated tar header".to_owned()))?;
            let stored_cksum = parse_octal_field(&hdr[148..156])?;
            let computed_cksum = u64::from(compute_header_checksum(&hdr));
            if stored_cksum != computed_cksum {
                return Err(RemoteError::InvalidInput(
                    "tar header checksum mismatch".to_owned(),
                ));
            }
            if &hdr[257..263] != USTAR_MAGIC || &hdr[263..265] != USTAR_VERSION {
                return Err(RemoteError::InvalidInput(
                    "invalid ustar magic or version".to_owned(),
                ));
            }
            if hdr[157..257].iter().any(|&b| b != 0) {
                return Err(RemoteError::InvalidInput(
                    "non-zero tar linkname field rejected".to_owned(),
                ));
            }
            if hdr[345..500].iter().any(|&b| b != 0) {
                return Err(RemoteError::InvalidInput(
                    "non-zero ustar prefix field rejected".to_owned(),
                ));
            }
            let typeflag = hdr[156];
            let size = parse_octal_field(&hdr[124..136])?;
            let size_usize = usize::try_from(size)
                .map_err(|_| RemoteError::InvalidInput("tar entry size overflow".to_owned()))?;
            let padded_size = size_usize
                .div_ceil(TAR_BLOCK_SIZE)
                .checked_mul(TAR_BLOCK_SIZE)
                .ok_or_else(|| RemoteError::InvalidInput("tar padded size overflow".to_owned()))?;
            let data_end = offset
                .checked_add(size_usize)
                .ok_or_else(|| RemoteError::InvalidInput("tar data offset overflow".to_owned()))?;
            let next_offset = offset
                .checked_add(padded_size)
                .ok_or_else(|| RemoteError::InvalidInput("tar next offset overflow".to_owned()))?;
            if next_offset > archive_bytes.len() {
                return Err(RemoteError::InvalidInput(
                    "truncated tar entry payload".to_owned(),
                ));
            }
            if !archive_bytes[data_end..next_offset].iter().all(|&b| b == 0) {
                return Err(RemoteError::InvalidInput(
                    "non-zero padding bytes in tar data block".to_owned(),
                ));
            }
            let payload = &archive_bytes[offset..data_end];
            offset = next_offset;

            match typeflag {
                TYPEFLAG_PAX_EXT => {
                    if pending_pax_path.is_some() {
                        return Err(RemoteError::InvalidInput(
                            "consecutive PAX extended headers rejected".to_owned(),
                        ));
                    }
                    if size_usize > MAX_PAX_RECORD_BYTES {
                        return Err(RemoteError::InvalidInput(
                            "PAX extended header exceeds maximum size".to_owned(),
                        ));
                    }
                    pending_pax_path = Some(parse_pax_path(payload)?);
                }
                TYPEFLAG_HARDLINK => {
                    return Err(RemoteError::InvalidInput(
                        "hardlink entry rejected in tar archive".to_owned(),
                    ));
                }
                TYPEFLAG_SYMLINK => {
                    return Err(RemoteError::InvalidInput(
                        "symlink entry rejected in tar archive".to_owned(),
                    ));
                }
                TYPEFLAG_CHARDEV => {
                    return Err(RemoteError::InvalidInput(
                        "character device entry rejected in tar archive".to_owned(),
                    ));
                }
                TYPEFLAG_BLOCKDEV => {
                    return Err(RemoteError::InvalidInput(
                        "block device entry rejected in tar archive".to_owned(),
                    ));
                }
                TYPEFLAG_FIFO => {
                    return Err(RemoteError::InvalidInput(
                        "FIFO entry rejected in tar archive".to_owned(),
                    ));
                }
                TYPEFLAG_REGULAR | TYPEFLAG_REGULAR_ALT => {
                    if entries.len() >= caps.max_file_count as usize {
                        return Err(RemoteError::Hold {
                            reason: HoldReason::TransferCapExceeded,
                            detail: format!(
                                "archive file count exceeds cap {}",
                                caps.max_file_count
                            ),
                        });
                    }
                    if size > caps.max_single_file_bytes {
                        return Err(RemoteError::Hold {
                            reason: HoldReason::TransferCapExceeded,
                            detail: format!(
                                "archive entry size {size} exceeds cap {}",
                                caps.max_single_file_bytes
                            ),
                        });
                    }
                    let rel_path = if let Some(pax_path) = pending_pax_path.take() {
                        pax_path
                    } else {
                        let raw_name = hdr[..100]
                            .iter()
                            .copied()
                            .take_while(|&b| b != 0)
                            .collect::<Vec<u8>>();
                        String::from_utf8(raw_name).map_err(|_| {
                            RemoteError::InvalidInput("non-UTF8 tar entry name".to_owned())
                        })?
                    };
                    validate_archive_rel_path(&rel_path)?;
                    register_archive_path(&mut seen_files, &mut seen_dirs, &rel_path)?;
                    let mode = parse_octal_field(&hdr[100..108])?;
                    entries.push(ArchiveEntry {
                        rel_path,
                        contents: payload.to_vec(),
                        executable: (mode & 0o111) != 0,
                    });
                }
                other => {
                    return Err(RemoteError::InvalidInput(format!(
                        "unsupported tar entry typeflag {other:#04x}"
                    )));
                }
            }
        }
        if !saw_eof || pending_pax_path.is_some() {
            return Err(RemoteError::InvalidInput(
                "missing tar EOF marker or dangling PAX header".to_owned(),
            ));
        }
        Ok(entries)
    }
}
