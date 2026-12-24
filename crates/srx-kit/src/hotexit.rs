//! Shared non-`wasm32` single-writer delta hot-exit journal codec and storage (`FF-176`).
//!
//! Used by `srx-ui`, `srx-tui`, and `srx-web`'s native `WebServer`. Scans every dirty buffer
//! (file-backed and scratch) with [`LinearSecretMatcher`] before persisting, enforces per-buffer
//! and aggregate caps, writes atomically (`tmp -> fsync -> rename`), and quarantines corrupt
//! manifests with a FIFO cap.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// On-disk hot-exit schema version.
pub const HOT_EXIT_SCHEMA_VERSION: u32 = 1;

/// Per-buffer hot-exit delta cap on Desktop (`16 MiB`).
pub const HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES: usize = 16 * 1024 * 1024;

/// Per-buffer hot-exit delta cap on SSH TUI and Web (`4 MiB`).
pub const HOT_EXIT_MAX_BUFFER_COMPACT_BYTES: usize = 4 * 1024 * 1024;

/// Aggregate hot-exit journal cap (`128 MiB`).
pub const HOT_EXIT_MAX_TOTAL_BYTES: usize = 128 * 1024 * 1024;

/// Maximum quarantined corrupt manifest files retained (`FIFO`).
pub const HOT_EXIT_MAX_QUARANTINE_FILES: usize = 16;

const MANIFEST_FILENAME: &str = "manifest.bin";
const HOT_EXIT_MAX_MANIFEST_FILE_BYTES: u64 = (HOT_EXIT_MAX_TOTAL_BYTES as u64) + 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn unix_o_nofollow() -> i32 {
    0x0100
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const fn unix_o_nofollow() -> i32 {
    0o100000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const fn unix_o_nofollow() -> i32 {
    0o400000
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn unix_o_nonblock() -> i32 {
    0x0004
}

#[cfg(target_os = "linux")]
const fn unix_o_nonblock() -> i32 {
    0o4000
}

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
const fn unix_o_nonblock() -> i32 {
    0
}

fn reject_symlink_dir(path: &Path) -> Result<(), HotExitError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            Err(HotExitError::Io(format!(
                "refusing symlink or non-directory path: {}",
                path.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(HotExitError::Io(e.to_string())),
    }
}

fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, HotExitError> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(HotExitError::Io(e.to_string())),
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(HotExitError::Io(format!(
            "refusing symlink or non-regular hot-exit file: {}",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| HotExitError::Io(e.to_string()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| HotExitError::Io(e.to_string()))?;
    if !opened_meta.file_type().is_file() {
        return Err(HotExitError::Io(format!(
            "opened hot-exit path is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(HotExitError::Io(format!(
                "hot-exit file changed between stat and open: {}",
                path.display()
            )));
        }
    }
    if opened_meta.len() > max_bytes {
        let bytes = usize::try_from(opened_meta.len()).unwrap_or(usize::MAX);
        return Err(HotExitError::TotalCapExceeded {
            bytes,
            limit: HOT_EXIT_MAX_TOTAL_BYTES,
        });
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| HotExitError::Io(e.to_string()))?;
    if (bytes.len() as u64) > max_bytes {
        return Err(HotExitError::TotalCapExceeded {
            bytes: bytes.len(),
            limit: HOT_EXIT_MAX_TOTAL_BYTES,
        });
    }
    Ok(Some(bytes))
}

/// Single dirty-buffer delta entry stored inside [`HotExitManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HotExitDeltaEntry {
    pub doc_id: String,
    pub path: Option<String>,
    pub base_blake3_hex: String,
    pub delta_bytes: Vec<u8>,
    pub updated_unix_ms: u64,
}

/// Profile-scoped hot-exit manifest persisted as `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HotExitManifest {
    pub schema_version: u32,
    pub profile_hash: String,
    pub entries: Vec<HotExitDeltaEntry>,
}

/// Errors emitted by hot-exit secret scanning, sizing, coding, or persistence.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HotExitError {
    #[error("secret detected in buffer {doc_id}; omitted from hot-exit journal")]
    SecretDetected { doc_id: String },
    #[error("buffer {doc_id} delta ({bytes} B) exceeds cap ({limit} B)")]
    BufferCapExceeded {
        doc_id: String,
        bytes: usize,
        limit: usize,
    },
    #[error("hot-exit journal ({bytes} B) exceeds total cap ({limit} B)")]
    TotalCapExceeded { bytes: usize, limit: usize },
    #[error("hot-exit schema mismatch: expected {expected}, found {actual}")]
    SchemaMismatch { expected: u32, actual: u32 },
    #[error("hot-exit codec error: {0}")]
    Codec(String),
    #[error("hot-exit I/O error: {0}")]
    Io(String),
}

/// Derives the `FF-013` 8-hex-character profile hash from `canonical_profile_path`.
pub fn profile_hash_8hex(canonical_profile_path: &str) -> String {
    let digest = Sha256::digest(canonical_profile_path.as_bytes());
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

/// Scans every entry for secrets, enforces byte caps, and encodes `manifest` with `postcard`.
pub fn encode_manifest_checked(
    manifest: &HotExitManifest,
    max_buf_bytes: usize,
) -> Result<Vec<u8>, HotExitError> {
    if manifest.schema_version != HOT_EXIT_SCHEMA_VERSION {
        return Err(HotExitError::SchemaMismatch {
            expected: HOT_EXIT_SCHEMA_VERSION,
            actual: manifest.schema_version,
        });
    }
    let matcher = LinearSecretMatcher::default();
    let mut total = 0usize;
    for entry in &manifest.entries {
        if entry.delta_bytes.len() > max_buf_bytes {
            return Err(HotExitError::BufferCapExceeded {
                doc_id: entry.doc_id.clone(),
                bytes: entry.delta_bytes.len(),
                limit: max_buf_bytes,
            });
        }
        if matches!(
            matcher.scan(&entry.delta_bytes),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(HotExitError::SecretDetected {
                doc_id: entry.doc_id.clone(),
            });
        }
        total = total.saturating_add(entry.delta_bytes.len());
        if total > HOT_EXIT_MAX_TOTAL_BYTES {
            return Err(HotExitError::TotalCapExceeded {
                bytes: total,
                limit: HOT_EXIT_MAX_TOTAL_BYTES,
            });
        }
    }
    postcard::to_allocvec(manifest).map_err(|e| HotExitError::Codec(e.to_string()))
}

/// Decodes and schema-checks a `postcard`-encoded [`HotExitManifest`].
pub fn decode_manifest(bytes: &[u8]) -> Result<HotExitManifest, HotExitError> {
    let manifest: HotExitManifest =
        postcard::from_bytes(bytes).map_err(|e| HotExitError::Codec(e.to_string()))?;
    if manifest.schema_version != HOT_EXIT_SCHEMA_VERSION {
        return Err(HotExitError::SchemaMismatch {
            expected: HOT_EXIT_SCHEMA_VERSION,
            actual: manifest.schema_version,
        });
    }
    Ok(manifest)
}

/// Writes `manifest` atomically into `dir/manifest.bin` (`0700` dir, `0600` file on Unix).
pub fn write_manifest_atomic(
    dir: &Path,
    manifest: &HotExitManifest,
    max_buf_bytes: usize,
) -> Result<PathBuf, HotExitError> {
    let encoded = encode_manifest_checked(manifest, max_buf_bytes)?;
    reject_symlink_dir(dir)?;
    fs::create_dir_all(dir).map_err(|e| HotExitError::Io(e.to_string()))?;
    reject_symlink_dir(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }

    let final_path = dir.join(MANIFEST_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&final_path)
        && meta.file_type().is_symlink()
    {
        return Err(HotExitError::Io(format!(
            "refusing symlink destination: {}",
            final_path.display()
        )));
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(
        ".{MANIFEST_FILENAME}.tmp.{}.{seq}",
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(unix_o_nofollow());
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| HotExitError::Io(e.to_string()))?;
    if let Err(e) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(HotExitError::Io(e.to_string()));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HotExitError::Io(e.to_string()));
    }
    Ok(final_path)
}

/// Reads `dir/manifest.bin` or moves corrupt bytes to `dir/corrupt/<now_unix_secs>/` (FIFO cap 16).
pub fn read_manifest_or_quarantine(
    dir: &Path,
    now_unix_secs: u64,
) -> Result<Option<HotExitManifest>, HotExitError> {
    reject_symlink_dir(dir)?;
    let path = dir.join(MANIFEST_FILENAME);
    let Some(bytes) = read_regular_file_capped(&path, HOT_EXIT_MAX_MANIFEST_FILE_BYTES)? else {
        return Ok(None);
    };
    match decode_manifest(&bytes) {
        Ok(m) => Ok(Some(m)),
        Err(_) => {
            quarantine_file(dir, &path, now_unix_secs)?;
            Ok(None)
        }
    }
}

fn quarantine_file(dir: &Path, bad_file: &Path, now_unix_secs: u64) -> Result<(), HotExitError> {
    let quarantine_root = dir.join("corrupt");
    reject_symlink_dir(&quarantine_root)?;
    let bucket = quarantine_root.join(now_unix_secs.to_string());
    reject_symlink_dir(&bucket)?;
    fs::create_dir_all(&bucket).map_err(|e| HotExitError::Io(e.to_string()))?;
    reject_symlink_dir(&quarantine_root)?;
    reject_symlink_dir(&bucket)?;
    let dest = bucket.join(MANIFEST_FILENAME);
    fs::rename(bad_file, &dest).map_err(|e| HotExitError::Io(e.to_string()))?;

    // Prune oldest quarantine directories beyond HOT_EXIT_MAX_QUARANTINE_FILES.
    if let Ok(read_dir) = fs::read_dir(&quarantine_root) {
        let mut names: Vec<PathBuf> = read_dir.filter_map(Result::ok).map(|e| e.path()).collect();
        names.sort();
        while names.len() > HOT_EXIT_MAX_QUARANTINE_FILES {
            let oldest = names.remove(0);
            if fs::symlink_metadata(&oldest).is_ok_and(|m| !m.file_type().is_symlink()) {
                let _ = fs::remove_dir_all(oldest);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_hash_is_8_lowercase_hex_chars() {
        let h = profile_hash_8hex("/home/user/.config/srx/default");
        assert_eq!(h.len(), 8);
        assert!(
            h.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn secret_scan_rejects_file_backed_dirty_buffer() {
        let manifest = HotExitManifest {
            schema_version: HOT_EXIT_SCHEMA_VERSION,
            profile_hash: profile_hash_8hex("default"),
            entries: vec![HotExitDeltaEntry {
                doc_id: "doc-1".to_owned(),
                path: Some("src/main.rs".to_owned()),
                base_blake3_hex: "00".repeat(32),
                delta_bytes: b"AWS=AKIAIOSFODNN7EXAMPLE".to_vec(),
                updated_unix_ms: 1,
            }],
        };
        let err = encode_manifest_checked(&manifest, HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES);
        assert!(matches!(err, Err(HotExitError::SecretDetected { .. })));
    }

    #[test]
    fn atomic_write_read_and_quarantine_work() {
        let dir = std::env::temp_dir().join(format!("srx-hotexit-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let manifest = HotExitManifest {
            schema_version: HOT_EXIT_SCHEMA_VERSION,
            profile_hash: profile_hash_8hex("prof"),
            entries: vec![HotExitDeltaEntry {
                doc_id: "doc-2".to_owned(),
                path: Some("notes.md".to_owned()),
                base_blake3_hex: "ab".repeat(32),
                delta_bytes: b"ordinary edit text".to_vec(),
                updated_unix_ms: 42,
            }],
        };
        let _ = write_manifest_atomic(&dir, &manifest, HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES);
        let loaded = read_manifest_or_quarantine(&dir, 100);
        assert_eq!(loaded.ok().flatten(), Some(manifest));

        let _ = fs::write(dir.join(MANIFEST_FILENAME), b"corrupt-bytes");
        let after = read_manifest_or_quarantine(&dir, 200);
        assert_eq!(after.ok().flatten(), None);
        assert!(dir.join("corrupt/200/manifest.bin").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_regular_file_capped_enforces_size_limit_and_rejects_symlinks() {
        let dir = std::env::temp_dir().join(format!("srx-hotexit-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let oversized = dir.join("big.bin");
        fs::write(&oversized, vec![b'a'; 512]).unwrap_or_else(|e| panic!("write big: {e}"));
        let err = read_regular_file_capped(&oversized, 128);
        assert!(matches!(err, Err(HotExitError::TotalCapExceeded { .. })));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = dir.join("real.bin");
            fs::write(&target, b"real").unwrap_or_else(|e| panic!("write real: {e}"));
            let link = dir.join(MANIFEST_FILENAME);
            symlink(&target, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(read_manifest_or_quarantine(&dir, 300).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
