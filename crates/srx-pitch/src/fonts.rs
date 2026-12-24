//! Build-time Apache-2.0 font staging from `srx-font` into gitignored `.srx/pitch-cache/fonts/`.

use crate::error::PitchError;
use srx_font::{build_all_variants, verify_ttf};
use srx_research::sha256::sha256_hex;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_PITCH_FONT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

/// Ensures `dir` exists as a non-symlink directory.
pub fn ensure_non_symlink_dir(dir: &Path) -> Result<(), PitchError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PitchError::VerificationFailed(format!(
                    "Output directory must be a non-symlink directory: {}",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            Ok(())
        }
        Err(err) => Err(PitchError::Io(err)),
    }
}

/// Atomically writes `bytes` to `path` via a `create_new` + `O_NOFOLLOW` temp file without
/// following symlinks at the parent directory or destination path.
pub fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), PitchError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(PitchError::VerificationFailed(format!(
            "Output directory must be a non-symlink directory: {}",
            parent.display()
        )));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(PitchError::VerificationFailed(format!(
            "Refusing to overwrite symlink or non-regular file: {}",
            path.display()
        )));
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        PitchError::VerificationFailed(format!("Invalid output file name: {}", path.display()))
    })?;
    let seq = NEXT_PITCH_FONT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(PitchError::Io(err));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(PitchError::VerificationFailed(format!(
            "Refusing to overwrite symlink or non-regular file: {}",
            path.display()
        )));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(PitchError::Io(err));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct StagedFontReport {
    pub font_count: usize,
    pub total_bytes: u64,
    pub sums_sha256: String,
    pub missing_ascii_chars: Vec<char>,
}

/// Builds, verifies (`Apache-2.0` clean-room SFNT check), and writes `srx-font` TTFs into `cache_dir`.
pub fn stage_fonts(
    cache_dir: &Path,
    used_chars: &BTreeSet<char>,
) -> Result<StagedFontReport, PitchError> {
    ensure_non_symlink_dir(cache_dir)?;
    let variants = build_all_variants()
        .map_err(|e| PitchError::VerificationFailed(format!("srx-font build failed: {e}")))?;

    let mut sums = String::new();
    let mut total_bytes = 0u64;
    for v in &variants {
        let audit = verify_ttf(&v.bytes, true).map_err(|e| {
            PitchError::VerificationFailed(format!(
                "srx-font SFNT verification failed for {}: {e}",
                v.spec.filename
            ))
        })?;
        let actual_sha = sha256_hex(&v.bytes);
        if actual_sha != audit.sha256 {
            return Err(PitchError::VerificationFailed(format!(
                "SHA-256 mismatch for {}: audit={}, actual={actual_sha}.",
                v.spec.filename, audit.sha256
            )));
        }
        let dst = cache_dir.join(v.spec.filename);
        write_atomic_nofollow(&dst, &v.bytes)?;
        total_bytes = total_bytes.saturating_add(v.bytes.len() as u64);
        let _ = writeln!(sums, "{actual_sha}  {}", v.spec.filename);
    }

    // Check ASCII printable glyph coverage (U+0020..=U+007E) against all strings used in deck + script.
    let missing_ascii_chars: Vec<char> = used_chars
        .iter()
        .copied()
        .filter(|c| c.is_ascii() && !c.is_ascii_graphic() && *c != ' ')
        .collect();

    let sums_path = cache_dir.join("SHA256SUMS");
    write_atomic_nofollow(&sums_path, sums.as_bytes())?;
    let sums_sha256 = sha256_hex(sums.as_bytes());

    Ok(StagedFontReport {
        font_count: variants.len(),
        total_bytes,
        sums_sha256,
        missing_ascii_chars,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_nofollow_writes_regular_file() {
        let dir = std::env::temp_dir().join(format!("srx-pitch-fonts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ensure_non_symlink_dir(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let out = dir.join("SHA256SUMS");
        write_atomic_nofollow(&out, b"abc  font.ttf\n")
            .unwrap_or_else(|e| panic!("write failed: {e}"));
        let got = fs::read_to_string(&out).unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(got, "abc  font.ttf\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_nofollow_and_ensure_dir_reject_symlinks() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("srx-pitch-fonts-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("cache");
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let sentinel = base.join("sentinel.ttf");
        fs::write(&sentinel, b"orig").unwrap_or_else(|e| panic!("write sentinel: {e}"));
        let link = dir.join("SHA256SUMS");
        symlink(&sentinel, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        let file_err = write_atomic_nofollow(&link, b"tampered")
            .err()
            .unwrap_or_else(|| panic!("expected symlink file rejection"));
        assert!(matches!(file_err, PitchError::VerificationFailed(_)));
        let after = fs::read(&sentinel).unwrap_or_else(|e| panic!("read sentinel: {e}"));
        assert_eq!(after, b"orig");

        let link_dir = base.join("cache-link");
        symlink(&dir, &link_dir).unwrap_or_else(|e| panic!("symlink dir: {e}"));
        let dir_err = ensure_non_symlink_dir(&link_dir)
            .err()
            .unwrap_or_else(|| panic!("expected symlink dir rejection"));
        assert!(matches!(dir_err, PitchError::VerificationFailed(_)));

        let _ = fs::remove_dir_all(&base);
    }
}
