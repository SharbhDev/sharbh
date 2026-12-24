//! Emits the `srx-island` ES module loader (`boot.js`) with zero tracked `.js` files.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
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
}

fn write_boot_atomic_nofollow(out: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(format!(
                    "Refusing symlink or non-directory parent '{}'",
                    parent.display()
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create '{}': {e}", parent.display()))?;
            }
            Err(err) => {
                return Err(format!("Failed to stat '{}': {err}", parent.display()));
            }
        }
    }
    match fs::symlink_metadata(out) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular target '{}'",
                out.display()
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!("Failed to stat '{}': {err}", out.display()));
        }
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        out.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("boot.js"),
        std::process::id()
    );
    let tmp_path = out.with_file_name(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow());
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temp '{}': {e}", tmp_path.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write '{}': {err}", tmp_path.display()));
    }
    drop(file);
    fs::rename(&tmp_path, out).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to rename temp onto '{}': {e}", out.display())
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 2 || args[0] != "--out" {
        eprintln!("Usage: srx-island-boot --out <path>");
        return ExitCode::from(2);
    }
    let out = PathBuf::from(&args[1]);
    if let Err(err) = write_boot_atomic_nofollow(&out, srx_island::boot::STUDIO_BOOT_JS.as_bytes())
    {
        eprintln!("{err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::write_boot_atomic_nofollow;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn write_boot_atomic_nofollow_writes_regular_and_rejects_symlinks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-island-boot-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let out = dir.join("boot.js");
        assert!(write_boot_atomic_nofollow(&out, b"export const ok = 1;\n").is_ok());
        assert_eq!(
            fs::read(&out).ok(),
            Some(b"export const ok = 1;\n".to_vec())
        );

        #[cfg(unix)]
        {
            let target = dir.join("target.js");
            let _ = fs::write(&target, b"untouched");
            let link = dir.join("link.js");
            let _ = std::os::unix::fs::symlink(&target, &link);
            assert!(write_boot_atomic_nofollow(&link, b"overwrite").is_err());
            assert_eq!(fs::read(&target).ok(), Some(b"untouched".to_vec()));

            let link_dir = dir.join("link_dir");
            let _ = std::os::unix::fs::symlink(&dir, &link_dir);
            assert!(write_boot_atomic_nofollow(&link_dir.join("new.js"), b"x").is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
