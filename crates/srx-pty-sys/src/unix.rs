//! Clean-room Unix PTY creation, `flock` socket claims, `O_NOFOLLOW` pipe logs, and group signals.

use crate::{PtySysError, SpawnPtyRequest, validate_windows_batch_args};
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Serializes PTY spawn operations so macOS fd/ctty setup stays deterministic.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Maximum Unix `sun_path` byte length on macOS (`104` bytes including NUL).
pub const MAX_MACOS_SUN_PATH_BYTES: usize = 104;

/// Owned master and slave PTY file descriptors.
pub struct PtyPair {
    pub master: OwnedFd,
    pub slave: OwnedFd,
}

/// Handle to one spawned Unix PTY child process group.
pub struct SpawnedPty {
    pub master: OwnedFd,
    pub pid: u32,
    pub pgid: i32,
    child: Child,
}

impl SpawnedPty {
    /// Returns the exit code if the child already exited.
    pub fn try_wait(&mut self) -> Result<Option<i32>, PtySysError> {
        self.child
            .try_wait()
            .map(|opt| opt.map(|s| s.code().unwrap_or(-1)))
            .map_err(|e| PtySysError::Io(e.to_string()))
    }

    /// Waits for the child to exit and returns the exit code.
    pub fn wait(&mut self) -> Result<i32, PtySysError> {
        self.child
            .wait()
            .map(|s| s.code().unwrap_or(-1))
            .map_err(|e| PtySysError::Io(e.to_string()))
    }
}

/// Exclusive advisory `flock(LOCK_EX | LOCK_NB)` guard for `<sock>.claim.lock`.
pub struct SocketClaimGuard {
    _file: File,
    pub lock_path: PathBuf,
}

/// Opens a new Unix PTY pair and applies initial dimensions.
pub fn open_pty(
    cols: u16,
    rows: u16,
    cell_width_px: u16,
    cell_height_px: u16,
) -> Result<PtyPair, PtySysError> {
    if cols == 0 || rows == 0 {
        return Err(PtySysError::Io(
            "PTY dimensions must be non-zero".to_owned(),
        ));
    }
    let mut master_raw: libc::c_int = -1;
    let mut slave_raw: libc::c_int = -1;
    let mut ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: cols.saturating_mul(cell_width_px),
        ws_ypixel: rows.saturating_mul(cell_height_px),
    };
    let rc = {
        #[allow(unsafe_code, clippy::unnecessary_mut_passed)]
        // SAFETY: `master_raw`, `slave_raw`, and `ws` are valid initialized stack values.
        unsafe {
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut ws,
            )
        }
    };
    if rc != 0 {
        return Err(PtySysError::Io(format!(
            "openpty failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let (master, slave) = {
        #[allow(unsafe_code)]
        // SAFETY: `openpty` returned zero, so both raw FDs are valid newly owned descriptors.
        unsafe {
            (
                OwnedFd::from_raw_fd(master_raw),
                OwnedFd::from_raw_fd(slave_raw),
            )
        }
    };
    set_cloexec(master.as_raw_fd())?;
    set_cloexec(slave.as_raw_fd())?;
    Ok(PtyPair { master, slave })
}

fn set_cloexec(fd: libc::c_int) -> Result<(), PtySysError> {
    let flags = {
        #[allow(unsafe_code)]
        // SAFETY: Valid owned descriptor; `F_GETFD` reads current descriptor flags.
        unsafe {
            libc::fcntl(fd, libc::F_GETFD)
        }
    };
    if flags < 0 {
        return Err(PtySysError::Io(format!(
            "fcntl(F_GETFD) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let rc = {
        #[allow(unsafe_code)]
        // SAFETY: Valid owned descriptor; preserve existing flags while setting `FD_CLOEXEC`.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC)
        }
    };
    if rc != 0 {
        return Err(PtySysError::Io(format!(
            "fcntl(FD_CLOEXEC) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Spawns a child process attached to a new Unix PTY session.
///
/// Omits `PR_SET_PDEATHSIG` so live shells survive `srxd` restarts.
pub fn spawn_pty(req: &SpawnPtyRequest) -> Result<SpawnedPty, PtySysError> {
    if req.program.is_empty() || req.program.contains('\0') {
        return Err(PtySysError::Io("invalid PTY program name".to_owned()));
    }
    if req.args.iter().any(|a| a.contains('\0')) {
        return Err(PtySysError::Io("PTY argument contains NUL byte".to_owned()));
    }
    if req.cwd.is_empty() || req.cwd.contains('\0') || !Path::new(&req.cwd).is_dir() {
        return Err(PtySysError::Io(
            "PTY cwd is not an existing directory".to_owned(),
        ));
    }
    if req
        .env
        .iter()
        .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
    {
        return Err(PtySysError::Io("invalid PTY environment entry".to_owned()));
    }
    validate_windows_batch_args(&req.program, &req.args)?;
    let _guard = SPAWN_LOCK
        .lock()
        .map_err(|_| PtySysError::Io("SPAWN_LOCK poisoned".to_owned()))?;

    let pair = open_pty(req.cols, req.rows, req.cell_width_px, req.cell_height_px)?;
    let slave_raw = pair.slave.as_raw_fd();

    let stdin_fd = pair
        .slave
        .try_clone()
        .map_err(|e| PtySysError::Io(e.to_string()))?;
    let stdout_fd = pair
        .slave
        .try_clone()
        .map_err(|e| PtySysError::Io(e.to_string()))?;
    let stderr_fd = pair
        .slave
        .try_clone()
        .map_err(|e| PtySysError::Io(e.to_string()))?;

    let mut cmd = Command::new(&req.program);
    cmd.args(&req.args);
    cmd.current_dir(&req.cwd);
    cmd.env_clear();
    cmd.envs(&req.env);
    cmd.stdin(stdin_fd);
    cmd.stdout(stdout_fd);
    cmd.stderr(stderr_fd);

    // SAFETY: `setsid` and `ioctl(TIOCSCTTY)` are async-signal-safe and allocate zero heap.
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0) == -1 {
                // Ignore EPERM on containers that disallow ctty claim.
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EPERM) {
                    return Err(err);
                }
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| PtySysError::Io(e.to_string()))?;
    drop(pair.slave);
    let pid = child.id();
    let pgid = i32::try_from(pid).map_err(|_| PtySysError::Io("invalid child pid".to_owned()))?;
    if pgid <= 1 {
        return Err(PtySysError::Io("invalid child process group id".to_owned()));
    }
    Ok(SpawnedPty {
        master: pair.master,
        pid,
        pgid,
        child,
    })
}

/// Applies a window resize to a Unix PTY master descriptor.
pub fn resize_pty(
    master: &OwnedFd,
    cols: u16,
    rows: u16,
    cell_width_px: u16,
    cell_height_px: u16,
) -> Result<(), PtySysError> {
    if cols == 0 || rows == 0 {
        return Err(PtySysError::Io(
            "PTY dimensions must be non-zero".to_owned(),
        ));
    }
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: cols.saturating_mul(cell_width_px),
        ws_ypixel: rows.saturating_mul(cell_height_px),
    };
    let rc = {
        #[allow(unsafe_code)]
        // SAFETY: `master` is a valid PTY master descriptor and `ws` is initialized.
        unsafe {
            libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws)
        }
    };
    if rc != 0 {
        return Err(PtySysError::Io(format!(
            "TIOCSWINSZ failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Queries the foreground process group ID of a PTY master descriptor.
pub fn foreground_pgid(master: &OwnedFd) -> Result<u32, PtySysError> {
    let pgid = {
        #[allow(unsafe_code)]
        // SAFETY: `master` is a valid open PTY descriptor.
        unsafe {
            libc::tcgetpgrp(master.as_raw_fd())
        }
    };
    if pgid < 0 {
        return Err(PtySysError::Io(format!(
            "tcgetpgrp failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    u32::try_from(pgid).map_err(|_| PtySysError::Io("negative foreground pgid".to_owned()))
}

/// Returns `true` when the terminal `ECHO` flag is enabled on `master`.
pub fn is_echo_enabled(master: &OwnedFd) -> Result<bool, PtySysError> {
    let mut termios = std::mem::MaybeUninit::<libc::termios>::zeroed();
    let rc = {
        #[allow(unsafe_code)]
        // SAFETY: `master` is a valid PTY descriptor and `termios` points to writable stack memory.
        unsafe {
            libc::tcgetattr(master.as_raw_fd(), termios.as_mut_ptr())
        }
    };
    if rc != 0 {
        return Err(PtySysError::Io(format!(
            "tcgetattr failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let t = {
        #[allow(unsafe_code)]
        // SAFETY: `tcgetattr` returned zero, so `termios` is initialized.
        unsafe {
            termios.assume_init()
        }
    };
    Ok((t.c_lflag & libc::ECHO) != 0)
}

/// Terminates a process group with `SIGTERM`, waits up to `grace_ms`, then sends `SIGKILL`.
pub fn terminate_group(pgid: i32, grace_ms: u64) -> Result<(), PtySysError> {
    if pgid <= 1 {
        return Err(PtySysError::Io("invalid process group id".to_owned()));
    }
    const MAX_GRACE_MS: u64 = 60_000;
    send_group_signal(pgid, libc::SIGTERM);
    let now = Instant::now();
    let deadline = now
        .checked_add(Duration::from_millis(grace_ms.min(MAX_GRACE_MS)))
        .unwrap_or(now);
    while Instant::now() < deadline {
        if !group_exists(pgid) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    send_group_signal(pgid, libc::SIGKILL);
    Ok(())
}

/// Escalates `SIGINT` (0 ms) -> `SIGTERM` (80 ms) -> `SIGKILL` (160 ms) within `200 ms`.
pub fn instant_cancel_200ms(pgid: i32) -> Result<(), PtySysError> {
    if pgid <= 1 {
        return Err(PtySysError::Io("invalid process group id".to_owned()));
    }
    let start = Instant::now();
    send_group_signal(pgid, libc::SIGINT);
    if wait_group_gone(pgid, start + Duration::from_millis(80)) {
        return Ok(());
    }
    send_group_signal(pgid, libc::SIGTERM);
    if wait_group_gone(pgid, start + Duration::from_millis(160)) {
        return Ok(());
    }
    send_group_signal(pgid, libc::SIGKILL);
    let _ = wait_group_gone(pgid, start + Duration::from_millis(200));
    Ok(())
}

fn send_group_signal(pgid: i32, sig: libc::c_int) {
    let _ = {
        #[allow(unsafe_code)]
        // SAFETY: Caller verified `pgid > 0`; `-pgid` targets that isolated group.
        unsafe {
            libc::kill(-pgid, sig)
        }
    };
}

fn group_exists(pgid: i32) -> bool {
    let rc = {
        #[allow(unsafe_code)]
        // SAFETY: Signal `0` performs existence check without delivering a signal.
        unsafe {
            libc::kill(-pgid, 0)
        }
    };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn wait_group_gone(pgid: i32, deadline: Instant) -> bool {
    while Instant::now() < deadline {
        if !group_exists(pgid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    !group_exists(pgid)
}

fn verify_regular_owned_0600(file: &File, path: &Path, label: &str) -> Result<(), PtySysError> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let rc = {
        #[allow(unsafe_code)]
        // SAFETY: `file` is a valid owned descriptor and `st` is writable stack memory.
        unsafe {
            libc::fstat(file.as_raw_fd(), st.as_mut_ptr())
        }
    };
    if rc != 0 {
        return Err(PtySysError::Io(format!(
            "fstat failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let st = {
        #[allow(unsafe_code)]
        // SAFETY: `fstat` succeeded, so `st` is initialized.
        unsafe {
            st.assume_init()
        }
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(PtySysError::SymlinkRejected(path.display().to_string()));
    }
    let euid = {
        #[allow(unsafe_code)]
        // SAFETY: `geteuid()` cannot fail and takes no pointers.
        unsafe {
            libc::geteuid()
        }
    };
    if st.st_uid != euid {
        return Err(PtySysError::Io(format!("{label} owned by different uid")));
    }
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|e| PtySysError::Io(format!("chmod 0600 {label} failed: {e}")))?;
    Ok(())
}

fn reject_traversal_or_nul(path: &Path, label: &str) -> Result<(), PtySysError> {
    use std::os::unix::ffi::OsStrExt;
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.ends_with(b"/") || raw.contains(&0) {
        return Err(PtySysError::Io(format!(
            "{label} path is empty, contains NUL, or ends with separator"
        )));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(PtySysError::Io(format!(
            "{label} path must not contain parent traversal"
        )));
    }
    Ok(())
}

/// Acquires an exclusive non-blocking `flock` on `<sock_path>.claim.lock`.
pub fn claim_socket_lock(sock_path: &Path) -> Result<SocketClaimGuard, PtySysError> {
    reject_traversal_or_nul(sock_path, "socket")?;
    let mut lock_os = sock_path.as_os_str().to_os_string();
    lock_os.push(".claim.lock");
    let lock_path = PathBuf::from(lock_os);
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(PtySysError::SymlinkRejected(
                        parent.to_string_lossy().into_owned(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent).map_err(|err| PtySysError::Io(err.to_string()))?;
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
            Err(e) => return Err(PtySysError::Io(e.to_string())),
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| PtySysError::Io(format!("open claim lock failed: {e}")))?;
    verify_regular_owned_0600(&file, &lock_path, "claim lock")?;

    let rc = {
        #[allow(unsafe_code)]
        // SAFETY: `file` is a valid owned file descriptor.
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)
        }
    };
    if rc != 0 {
        return Err(PtySysError::SocketClaimHeld(
            lock_path.to_string_lossy().into_owned(),
        ));
    }
    Ok(SocketClaimGuard {
        _file: file,
        lock_path,
    })
}

/// Formats a short Unix socket path guaranteed to fit inside `sun_path <= 104 B`.
pub fn format_socket_path(group_hex_16: &str) -> Result<PathBuf, PtySysError> {
    if group_hex_16.len() != 16 || !group_hex_16.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PtySysError::SocketPathTooLong(
            "expected 16 hex characters for socket name".to_owned(),
        ));
    }
    let uid = {
        #[allow(unsafe_code)]
        // SAFETY: `geteuid()` cannot fail and takes no pointers.
        unsafe {
            libc::geteuid()
        }
    };
    let path = PathBuf::from(format!("/tmp/srx-{uid}/{group_hex_16}.sock"));
    if path.as_os_str().len() >= MAX_MACOS_SUN_PATH_BYTES {
        return Err(PtySysError::SocketPathTooLong(
            path.to_string_lossy().into_owned(),
        ));
    }
    Ok(path)
}

/// Opens a pipe-mode log file with `O_NOFOLLOW`, verifies `S_ISREG` and owner UID, and enforces `0600`.
pub fn open_pipe_log_nofollow(path: &Path) -> Result<File, PtySysError> {
    reject_traversal_or_nul(path, "pipe log")?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let meta = std::fs::symlink_metadata(parent)
            .map_err(|e| PtySysError::Io(format!("stat pipe log parent failed: {e}")))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(PtySysError::SymlinkRejected(
                parent.to_string_lossy().into_owned(),
            ));
        }
    }
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| PtySysError::SymlinkRejected(format!("{}: {e}", path.display())))?;
    verify_regular_owned_0600(&file, path, "pipe log")?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_socket_lock_and_pipe_log_reject_traversal_nul_and_symlink_parent()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(claim_socket_lock(Path::new("/tmp/../evil.sock")).is_err());
        assert!(claim_socket_lock(Path::new("bad .sock")).is_err());
        assert!(open_pipe_log_nofollow(Path::new("/tmp/../evil.log")).is_err());
        assert!(open_pipe_log_nofollow(Path::new("/tmp/dir/")).is_err());

        let base = std::env::temp_dir().join(format!("srx-pty-unix-unit-{}", std::process::id()));
        let real = base.join("real");
        let link = base.join("link");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&real)?;
        std::os::unix::fs::symlink(&real, &link)?;

        let res = open_pipe_log_nofollow(&link.join("out.log"));
        let _ = std::fs::remove_dir_all(&base);
        assert!(matches!(res, Err(PtySysError::SymlinkRejected(_))));
        Ok(())
    }
}
