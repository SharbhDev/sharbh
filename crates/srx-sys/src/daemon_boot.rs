//! Zero-dependency OS daemon bootstrap primitives, stale-socket reap, and `0o600` rotating log.

use crate::{AdvisoryFileLock, FileLock, SysError};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default maximum size of `srxd.log` before rotation (`4 MiB`).
pub const MAX_DAEMON_LOG_BYTES: u64 = 4 * 1024 * 1024;
/// Number of rotated log backups retained alongside `srxd.log`.
pub const MAX_DAEMON_LOG_ROTATIONS: usize = 3;
/// Maximum byte length permitted for one sanitized daemon bootstrap log line (`16 KiB`).
pub const MAX_DAEMON_LOG_LINE_BYTES: usize = 16 * 1024;

fn sanitize_log_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_DAEMON_LOG_LINE_BYTES));
    for ch in raw.chars() {
        let mapped = match ch {
            '\r' | '\n' => ' ',
            c if c.is_control() || crate::is_invisible_format(c) => continue,
            c => c,
        };
        if out.len().saturating_add(mapped.len_utf8()) > MAX_DAEMON_LOG_LINE_BYTES {
            break;
        }
        out.push(mapped);
    }
    out
}

/// Options controlling [`ensure_daemon_ready`].
#[derive(Clone, Debug)]
pub struct DaemonBootOptions {
    pub state_dir: PathBuf,
    pub startup_timeout: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl DaemonBootOptions {
    /// Builds default bootstrap options (`5 s` timeout, `25 ms -> 200 ms` backoff).
    pub fn for_state_dir(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            startup_timeout: Duration::from_secs(5),
            initial_backoff: Duration::from_millis(25),
            max_backoff: Duration::from_millis(200),
        }
    }
}

/// Outcome returned by [`ensure_daemon_ready`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonBootOutcome {
    AlreadyRunning,
    Started,
    ReapedStaleAndStarted,
}

/// Deterministic Windows Named Pipe parity path matching `srxd::server::NamedPipeSecuritySpec`.
pub fn windows_named_pipe_path_stub(state_dir: &Path, plane: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in state_dir.to_string_lossy().as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let safe_plane: String = plane
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    let plane_tag = if safe_plane.is_empty() {
        "client"
    } else {
        safe_plane.as_str()
    };
    let bytes = hash.to_be_bytes();
    format!(
        r"\\.\pipe\srxd-{:02x}{:02x}{:02x}{:02x}-{plane_tag}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

/// Removes a non-symlink Unix socket file only if connecting returns `ConnectionRefused` or `NotFound`.
///
/// Never removes a live listening socket, regular file, directory, or symlink.
pub fn reap_stale_socket_if_refused(sock_path: &Path) -> Result<bool, SysError> {
    let raw = sock_path
        .to_str()
        .ok_or_else(|| SysError::PathTraversal("socket path must be valid UTF-8".to_owned()))?;
    if raw.is_empty()
        || raw.chars().any(crate::is_invisible_format)
        || sock_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(SysError::PathTraversal(
            "socket path contains traversal or invisible characters".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        use std::os::unix::net::UnixStream;
        let meta = match fs::symlink_metadata(sock_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(SysError::Io(format!(
                    "stat socket {}: {e}",
                    sock_path.display()
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(SysError::Io(format!(
                "refusing to reap non-socket path {}",
                sock_path.display()
            )));
        }
        match UnixStream::connect(sock_path) {
            Ok(_) => Ok(false),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) || e.raw_os_error() == Some(61) =>
            {
                let recheck = match fs::symlink_metadata(sock_path) {
                    Ok(m) => m,
                    Err(re) if re.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                    Err(re) => {
                        return Err(SysError::Io(format!(
                            "re-stat socket {}: {re}",
                            sock_path.display()
                        )));
                    }
                };
                if recheck.file_type().is_symlink() || !recheck.file_type().is_socket() {
                    return Err(SysError::Io(format!(
                        "refusing to reap non-socket path {}",
                        sock_path.display()
                    )));
                }
                let parent = sock_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let resolved_parent = crate::fs::resolve_parent_dir(parent)?;
                let leaf = sock_path.file_name().ok_or_else(|| {
                    SysError::PathTraversal(format!(
                        "missing socket name for {}",
                        sock_path.display()
                    ))
                })?;
                let parent_fd = rustix::fs::openat(
                    rustix::fs::CWD,
                    &resolved_parent,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|re| {
                    SysError::Io(format!(
                        "open socket parent {}: {re}",
                        resolved_parent.display()
                    ))
                })?;
                match rustix::fs::unlinkat(&parent_fd, leaf, rustix::fs::AtFlags::empty()) {
                    Ok(()) => Ok(true),
                    Err(rustix::io::Errno::NOENT) => Ok(false),
                    Err(re) => Err(SysError::Io(format!(
                        "remove stale socket {}: {re}",
                        sock_path.display()
                    ))),
                }
            }
            Err(_) => Ok(false),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = sock_path;
        Ok(false)
    }
}

fn ensure_private_state_dir(dir: &Path) -> Result<(), SysError> {
    crate::validate_clean_dir_path(dir, "state_dir")?;
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SysError::PathTraversal(format!(
                "state_dir must be a regular non-symlink directory: {}",
                dir.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o002) != 0 {
                return Err(SysError::PathTraversal(format!(
                    "state_dir must not be world-writable: {}",
                    dir.display()
                )));
            }
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| SysError::Io(format!("create state_dir {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .map_err(|e| SysError::Io(format!("create state_dir {}: {e}", dir.display())))?;
    }
    Ok(())
}

fn daemon_lock_is_free(path: &Path) -> bool {
    AdvisoryFileLock::new()
        .try_lock_exclusive(&path.to_string_lossy())
        .unwrap_or(false)
}

/// Ensures `srxd` is running and ready using an advisory boot lock and stale-socket reaping.
pub fn ensure_daemon_ready<FProbe, FSpawn>(
    opts: &DaemonBootOptions,
    probe_ready: FProbe,
    spawn_daemon: FSpawn,
) -> Result<DaemonBootOutcome, SysError>
where
    FProbe: Fn(&Path) -> bool,
    FSpawn: Fn(&Path) -> Result<(), SysError>,
{
    if probe_ready(&opts.state_dir) {
        return Ok(DaemonBootOutcome::AlreadyRunning);
    }
    ensure_private_state_dir(&opts.state_dir)?;

    let boot_lock_path = opts.state_dir.join("srxd-boot.lock");
    let boot_lock = AdvisoryFileLock::new();
    let mut deadline = Instant::now() + opts.startup_timeout;
    let mut backoff = opts.initial_backoff.max(Duration::from_millis(5));
    let max_backoff = opts.max_backoff.max(backoff);

    let acquired = loop {
        if probe_ready(&opts.state_dir) {
            return Ok(DaemonBootOutcome::AlreadyRunning);
        }
        match boot_lock.try_lock_exclusive(&boot_lock_path.to_string_lossy()) {
            Ok(true) => break true,
            Ok(false) => {
                if Instant::now() >= deadline {
                    return Err(SysError::Io(
                        "timed out waiting for concurrent srxd bootstrap lock".to_owned(),
                    ));
                }
                std::thread::sleep(backoff);
                backoff = backoff.saturating_mul(2).min(max_backoff);
            }
            Err(e) => return Err(SysError::Io(format!("acquire srxd-boot.lock: {e}"))),
        }
    };
    let _ = acquired;

    // Re-check after acquiring lock in case another process finished starting srxd.
    if probe_ready(&opts.state_dir) {
        return Ok(DaemonBootOutcome::AlreadyRunning);
    }

    let daemon_lock_path = opts.state_dir.join("srxd.lock");
    let mut reaped = false;
    let mut spawned = false;
    let mut wait = opts.initial_backoff.max(Duration::from_millis(5));
    loop {
        // Reap stale sockets only when srxd.lock is not held by a live daemon. A daemon that
        // stops releases the lock last, so look at the lock again until it is free.
        if !spawned && daemon_lock_is_free(&daemon_lock_path) {
            spawned = true;
            deadline = Instant::now() + opts.startup_timeout;
            for name in ["client.sock", "worker.sock", "admin.sock"] {
                if reap_stale_socket_if_refused(&opts.state_dir.join(name))? {
                    reaped = true;
                }
            }
            if let Err(err) = spawn_daemon(&opts.state_dir) {
                // Concurrent launcher races may surface as AlreadyRunning; keep polling probe_ready.
                if !err.to_string().to_ascii_lowercase().contains("already") {
                    return Err(err);
                }
            }
        }
        if probe_ready(&opts.state_dir) {
            return Ok(if reaped {
                DaemonBootOutcome::ReapedStaleAndStarted
            } else {
                DaemonBootOutcome::Started
            });
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(wait);
        wait = wait.saturating_mul(2).min(max_backoff);
    }
    Err(SysError::Io(format!(
        "srxd did not become ready in {} within {:?}",
        opts.state_dir.display(),
        opts.startup_timeout
    )))
}

/// Spawns a detached daemon helper binary with null stdio and stripped environment keys.
pub fn spawn_detached_daemon(
    bin: &Path,
    state_dir: &Path,
    workspace_root: &Path,
    strip_env_keys: &[&str],
) -> Result<(), SysError> {
    let mut cmd = std::process::Command::new(bin);
    cmd.arg("--state-dir")
        .arg(state_dir)
        .arg("--workspace")
        .arg(workspace_root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for key in strip_env_keys {
        cmd.env_remove(key);
    }
    cmd.spawn()
        .map(|_child| ())
        .map_err(|e| SysError::Io(format!("spawn {}: {e}", bin.display())))
}

/// Bounded `0o600` rotating private log writer with optional caller-provided scrubber callback.
pub struct RotatingPrivateLog {
    path: PathBuf,
    max_bytes: u64,
    max_rotations: usize,
}

impl RotatingPrivateLog {
    /// Creates a rotating log handle targeting `path`.
    pub fn new(path: PathBuf, max_bytes: u64, max_rotations: usize) -> Self {
        Self {
            path,
            max_bytes: max_bytes.max(1024),
            max_rotations: max_rotations.max(1),
        }
    }

    /// Creates the default `state_dir/srxd.log` writer (`4 MiB`, `3` rotations).
    pub fn for_state_dir(state_dir: &Path) -> Self {
        Self::new(
            state_dir.join("srxd.log"),
            MAX_DAEMON_LOG_BYTES,
            MAX_DAEMON_LOG_ROTATIONS,
        )
    }

    /// Returns the active log file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one line (optionally scrubbed via `scrubber`), rotating when exceeding `max_bytes`.
    pub fn append_line(
        &self,
        line: &str,
        scrubber: Option<&dyn Fn(&str) -> String>,
    ) -> Result<(), SysError> {
        if let Some(parent) = self.path.parent() {
            ensure_private_state_dir(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(SysError::Io(format!(
                    "refusing non-regular log path {}",
                    self.path.display()
                )));
            }
            if meta.len() >= self.max_bytes {
                self.rotate()?;
            }
        }
        let cleaned = match scrubber {
            Some(f) => sanitize_log_line(&f(line)),
            None => sanitize_log_line(line),
        };
        // One clock read per line. A clock that fails, or a time before the Unix epoch, writes
        // the line without a timestamp. The log write never fails because of the clock.
        let stamped = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(since) => format!(
                "{} {cleaned}",
                crate::timezone::format_rfc3339_utc(since.as_secs())
            ),
            Err(_) => cleaned,
        };
        let mut file = crate::fs::open_private_lock_file(&self.path, "daemon log")?;
        writeln!(file, "{stamped}")
            .map_err(|e| SysError::Io(format!("write log {}: {e}", self.path.display())))?;
        Ok(())
    }

    fn rotate(&self) -> Result<(), SysError> {
        let cur_meta = fs::symlink_metadata(&self.path)
            .map_err(|e| SysError::Io(format!("stat log {}: {e}", self.path.display())))?;
        if cur_meta.file_type().is_symlink() || !cur_meta.file_type().is_file() {
            return Err(SysError::Io(format!(
                "refusing to rotate non-regular log path {}",
                self.path.display()
            )));
        }
        for idx in (1..self.max_rotations).rev() {
            let src = rotated_path(&self.path, idx);
            let dst = rotated_path(&self.path, idx + 1);
            match fs::symlink_metadata(&src) {
                Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => {}
                Ok(_) => {
                    return Err(SysError::Io(format!(
                        "refusing to rotate non-regular backup {}",
                        src.display()
                    )));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(SysError::Io(format!("stat backup {}: {e}", src.display())));
                }
            }
            if let Ok(dm) = fs::symlink_metadata(&dst)
                && (dm.file_type().is_symlink() || dm.file_type().is_dir())
            {
                return Err(SysError::Io(format!(
                    "refusing to overwrite unsafe rotation target {}",
                    dst.display()
                )));
            }
            #[cfg(unix)]
            {
                let _ = rustix::fs::renameat(rustix::fs::CWD, &src, rustix::fs::CWD, &dst);
            }
            #[cfg(not(unix))]
            {
                let _ = fs::rename(&src, &dst);
            }
        }
        let first = rotated_path(&self.path, 1);
        if let Ok(dm) = fs::symlink_metadata(&first)
            && (dm.file_type().is_symlink() || dm.file_type().is_dir())
        {
            return Err(SysError::Io(format!(
                "refusing to overwrite unsafe rotation target {}",
                first.display()
            )));
        }
        #[cfg(unix)]
        rustix::fs::renameat(rustix::fs::CWD, &self.path, rustix::fs::CWD, &first)
            .map_err(|e| SysError::Io(format!("rotate log {}: {e}", self.path.display())))?;
        #[cfg(not(unix))]
        fs::rename(&self.path, &first)
            .map_err(|e| SysError::Io(format!("rotate log {}: {e}", self.path.display())))?;
        Ok(())
    }
}

fn rotated_path(base: &Path, idx: usize) -> PathBuf {
    let name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "srxd.log".to_owned());
    base.with_file_name(format!("{name}.{idx}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("srx-sys-db-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[cfg(unix)]
    #[test]
    fn reaps_stale_socket_and_leaves_live_socket_intact() {
        use std::os::unix::net::UnixListener;
        let dir = temp_dir("sock");
        let stale = dir.join("client.sock");
        let listener = UnixListener::bind(&stale);
        assert!(listener.is_ok());
        assert_eq!(reap_stale_socket_if_refused(&stale).ok(), Some(false));
        assert!(stale.exists());
        drop(listener);
        // Sibling tests spawning subprocesses can briefly hold a duplicate of the CLOEXEC
        // listener fd during fork->exec, keeping connect() succeeding for a few milliseconds.
        let mut reaped = false;
        for _ in 0..50 {
            if reap_stale_socket_if_refused(&stale).ok() == Some(true) {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(reaped);
        assert!(!stale.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_daemon_ready_converges_after_already_running_race() {
        let dir = temp_dir("race");
        let opts = DaemonBootOptions {
            state_dir: dir.clone(),
            startup_timeout: Duration::from_secs(2),
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
        };
        let ready = Arc::new(AtomicBool::new(false));
        let ready_p = Arc::clone(&ready);
        let ready_s = Arc::clone(&ready);
        let out = ensure_daemon_ready(
            &opts,
            move |_| ready_p.load(Ordering::Acquire),
            move |_| {
                ready_s.store(true, Ordering::Release);
                Err(SysError::Io("already running".to_owned()))
            },
        );
        assert_eq!(out.ok(), Some(DaemonBootOutcome::Started));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_line_prefixes_an_rfc3339_utc_timestamp() {
        let dir = temp_dir("stamp");
        let log = RotatingPrivateLog::new(dir.join("srxd.log"), 4096, 2);
        assert!(log.append_line("srxd ready", None).is_ok());
        let body = fs::read_to_string(log.path()).unwrap_or_default();
        let line = body.lines().next().unwrap_or_default();
        // Shape: YYYY-MM-DDTHH:MM:SSZ<space>message.
        let (ts, msg) = line.split_once(' ').unwrap_or_default();
        assert_eq!(ts.len(), 20, "timestamp width: {line:?}");
        assert!(ts.ends_with('Z'), "timestamp ends with Z: {line:?}");
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[10..11], "T");
        assert_eq!(&ts[13..14], ":");
        assert_eq!(msg, "srxd ready");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotating_private_log_scrubs_and_rotates_with_0600() {
        let dir = temp_dir("log");
        let log = RotatingPrivateLog::new(dir.join("srxd.log"), 1024, 2);
        let scrub = |s: &str| s.replace("SECRET123", "[REDACTED]");
        for i in 0..40 {
            let line = format!("entry-{i:02} token=SECRET123 {}", "a".repeat(32));
            assert!(log.append_line(&line, Some(&scrub)).is_ok());
        }
        let current = fs::read_to_string(log.path()).unwrap_or_default();
        assert!(!current.contains("SECRET123"));
        assert!(current.contains("[REDACTED]"));
        assert!(rotated_path(log.path(), 1).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(log.path())
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_boot_sanitizes_log_lines_pipe_plane_and_rejects_unsafe_paths() {
        let dir = temp_dir("hardening");
        let pipe = windows_named_pipe_path_stub(&dir, "../bad\\plane\n");
        assert!(pipe.ends_with("-badplane"));
        let empty_pipe = windows_named_pipe_path_stub(&dir, "../\\");
        assert!(empty_pipe.ends_with("-client"));

        let cleaned = sanitize_log_line(&format!(
            "a\nb\rc\u{202E}{}",
            "x".repeat(MAX_DAEMON_LOG_LINE_BYTES)
        ));
        assert!(!cleaned.contains('\n'));
        assert!(!cleaned.contains('\r'));
        assert!(!cleaned.contains('\u{202E}'));
        assert!(cleaned.len() <= MAX_DAEMON_LOG_LINE_BYTES);

        #[cfg(unix)]
        {
            let log = RotatingPrivateLog::new(dir.join("srxd.log"), 4096, 2);
            use std::os::unix::fs::PermissionsExt;
            assert!(fs::write(log.path(), "old\n").is_ok());
            assert!(fs::set_permissions(log.path(), fs::Permissions::from_mode(0o644)).is_ok());
            assert!(log.append_line("new\nline\u{202E}", None).is_ok());
            let mode = fs::metadata(log.path())
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o600);
            let body = fs::read_to_string(log.path()).unwrap_or_default();
            assert!(body.contains("new line"));
            assert!(!body.contains('\u{202E}'));

            let link_path = dir.join("link.log");
            assert!(std::os::unix::fs::symlink(log.path(), &link_path).is_ok());
            let link_log = RotatingPrivateLog::new(link_path, 4096, 2);
            assert!(link_log.append_line("evil", None).is_err());

            let ww_dir = dir.join("ww");
            assert!(fs::create_dir_all(&ww_dir).is_ok());
            assert!(fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).is_ok());
            assert!(ensure_private_state_dir(&ww_dir).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
