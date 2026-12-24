use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LOCK_FILE_NAME: &str = "refinery.lock";
pub const HOLDER_FILE_NAME: &str = "lock-holder.txt";
const MAX_HOLDER_BYTES: u64 = 4096;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const fn unix_o_nofollow() -> i32 {
    0x0100
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const fn unix_o_nonblock() -> i32 {
    0x0004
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
pub(crate) const fn unix_o_nofollow() -> i32 {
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
pub(crate) const fn unix_o_nofollow() -> i32 {
    0o400000
}

#[cfg(target_os = "linux")]
pub(crate) const fn unix_o_nonblock() -> i32 {
    0x0800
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
pub(crate) const fn unix_o_nonblock() -> i32 {
    0
}

pub(crate) fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "path {} must be a regular non-symlink file",
            path.display()
        ));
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
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("path {} must be a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "path {} changed between stat and open",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "path {} exceeds {max_bytes} byte cap",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))
}

pub(crate) fn reject_if_symlink_or_nonfile(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "path {} must be a regular non-symlink file",
            path.display()
        ));
    }
    Ok(())
}

/// Exclusive advisory lock on a permanent non-unlinked file (`std::fs::File::lock`, Rust 1.89+).
pub struct FlowLock {
    _file: File,
    pub dir: PathBuf,
}

impl FlowLock {
    pub fn acquire(common_git_dir: &Path) -> Result<Self, String> {
        let dir = common_git_dir.join("srx-flow");
        if let Ok(meta) = fs::symlink_metadata(&dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(format!(
                "lock directory {} must be a real non-symlink directory",
                dir.display()
            ));
        }
        fs::create_dir_all(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
        let lock_path = dir.join(LOCK_FILE_NAME);
        let holder_path = dir.join(HOLDER_FILE_NAME);
        reject_if_symlink_or_nonfile(&lock_path)?;
        reject_if_symlink_or_nonfile(&holder_path)?;

        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(unix_o_nofollow() | unix_o_nonblock())
                .open(&lock_path)
                .map_err(|e| format!("failed to open {}: {e}", lock_path.display()))?
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("failed to open {}: {e}", lock_path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("failed to stat {}: {e}", lock_path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "lock file {} must be a regular file",
                lock_path.display()
            ));
        }
        file.lock()
            .map_err(|e| format!("failed to lock {}: {e}", lock_path.display()))?;
        let ts = now_epoch_secs();
        let pid = std::process::id();
        let body = format!("pid={pid}\nacquired_epoch={ts}\n");
        let _ = write_holder_nofollow(&holder_path, body.as_bytes());
        Ok(Self { _file: file, dir })
    }

    pub fn try_read_holder(common_git_dir: &Path) -> Option<String> {
        let path = common_git_dir.join("srx-flow").join(HOLDER_FILE_NAME);
        let text = read_regular_utf8_capped(&path, MAX_HOLDER_BYTES).ok()?;
        let compact = text.lines().collect::<Vec<_>>().join(" ");
        if compact.is_empty() {
            None
        } else {
            Some(compact)
        }
    }

    /// Return `true` if another process or handle currently holds the Refinery advisory lock.
    pub fn is_held(common_git_dir: &Path) -> bool {
        let lock_path = common_git_dir.join("srx-flow").join(LOCK_FILE_NAME);
        let Ok(meta) = fs::symlink_metadata(&lock_path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return false;
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
        }
        let Ok(file) = opts.open(&lock_path) else {
            return false;
        };
        match file.try_lock() {
            Ok(()) => false,
            Err(std::fs::TryLockError::WouldBlock) => true,
            Err(_) => false,
        }
    }
}

fn write_holder_nofollow(path: &Path, body: &[u8]) -> Result<(), String> {
    reject_if_symlink_or_nonfile(path)?;
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(unix_o_nofollow() | unix_o_nonblock())
            .open(path)
            .map_err(|e| format!("failed to open {}: {e}", path.display()))?
    };
    #[cfg(not(unix))]
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("path {} must be a regular file", path.display()));
    }
    f.write_all(body)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

impl Drop for FlowLock {
    fn drop(&mut self) {
        // Never unlink the lock file; removing it breaks inode-based mutual exclusion.
        let holder_path = self.dir.join(HOLDER_FILE_NAME);
        let body = format!("released_epoch={}\n", now_epoch_secs());
        let _ = write_holder_nofollow(&holder_path, body.as_bytes());
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Convert civil Gregorian date (Y-M-D) to days since Unix epoch (1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse an RFC-3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into Unix epoch seconds.
/// Non-ASCII input returns `Err` before any byte-offset slice.
pub fn parse_rfc3339_epoch_secs(ts: &str) -> Result<u64, String> {
    let s = ts.trim();
    if !s.is_ascii() {
        return Err(format!("non-ASCII byte in RFC-3339 timestamp '{ts}'"));
    }
    let bytes = s.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(format!("invalid RFC-3339 timestamp '{ts}'"));
    }
    let parse_u = |slice: &str, label: &str| -> Result<u32, String> {
        if !slice.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid {label} in RFC-3339 timestamp '{ts}'"));
        }
        slice
            .parse::<u32>()
            .map_err(|_| format!("invalid {label} in RFC-3339 timestamp '{ts}'"))
    };
    let year = parse_u(&s[0..4], "year")? as i64;
    let month = parse_u(&s[5..7], "month")?;
    let day = parse_u(&s[8..10], "day")?;
    let hour = parse_u(&s[11..13], "hour")?;
    let minute = parse_u(&s[14..16], "minute")?;
    let second = parse_u(&s[17..19], "second")?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(format!("out-of-range RFC-3339 timestamp '{ts}'"));
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return Err(format!("invalid fractional seconds in '{ts}'"));
        }
        rest = &after_dot[frac_len..];
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.starts_with('+') { 1i64 } else { -1i64 };
        let oh = parse_u(&rest[1..3], "offset hour")?;
        let om = parse_u(&rest[4..6], "offset minute")?;
        if oh > 23 || om > 59 {
            return Err(format!("out-of-range timezone offset in '{ts}'"));
        }
        sign * ((oh as i64) * 3600 + (om as i64) * 60)
    } else {
        return Err(format!(
            "invalid timezone offset in RFC-3339 timestamp '{ts}'"
        ));
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .saturating_mul(86_400)
        .saturating_add((hour as i64) * 3600 + (minute as i64) * 60 + (second as i64))
        .saturating_sub(offset_secs);
    if secs < 0 {
        return Err(format!("RFC-3339 timestamp precedes Unix epoch: '{ts}'"));
    }
    Ok(secs as u64)
}

/// Elapsed seconds since an RFC-3339 timestamp; future timestamps saturate to `0`.
pub fn age_since_rfc3339_secs(ts: &str, now_epoch: u64) -> Result<u64, String> {
    let parsed = parse_rfc3339_epoch_secs(ts)?;
    Ok(now_epoch.saturating_sub(parsed))
}
