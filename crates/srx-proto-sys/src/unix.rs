//! Unix peer credential queries, private directory verification, and `SCM_RIGHTS` FD passing.

use crate::{MAX_ANCILLARY_FDS, OsPeerCred, OsSocketProbe, SysIpcError};
use std::ffi::CString;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::ptr;

/// Creates an anonymous close-on-exec `AF_UNIX` stream socket pair.
pub fn socketpair_cloexec() -> Result<(UnixStream, UnixStream), SysIpcError> {
    let mut fds = [-1 as RawFd; 2];
    #[cfg(target_os = "linux")]
    let ty = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let ty = libc::SOCK_STREAM;

    #[allow(unsafe_code)]
    // SAFETY: `fds` points to a valid writable array of two `c_int` descriptors.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(SysIpcError::Io(io::Error::last_os_error()));
    }

    #[allow(unsafe_code)]
    // SAFETY: `socketpair` succeeded and returned two newly allocated unique descriptors.
    let a = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    #[allow(unsafe_code)]
    // SAFETY: `socketpair` succeeded and returned two newly allocated unique descriptors.
    let b = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    #[cfg(not(target_os = "linux"))]
    {
        set_cloexec(a.as_raw_fd())?;
        set_cloexec(b.as_raw_fd())?;
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    {
        set_nosigpipe(a.as_raw_fd())?;
        set_nosigpipe(b.as_raw_fd())?;
    }

    Ok((UnixStream::from(a), UnixStream::from(b)))
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
fn set_nosigpipe(fd: RawFd) -> Result<(), SysIpcError> {
    let one: libc::c_int = 1;
    #[allow(unsafe_code)]
    // SAFETY: `fd` is a valid open socket descriptor and `one` matches `SO_NOSIGPIPE`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&one as *const libc::c_int).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(SysIpcError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

/// Validates and adopts an inherited anonymous worker socket or pipe descriptor.
///
/// Rejects stdio descriptors (`0..=2`), out-of-range values, closed descriptors,
/// and non-socket/non-pipe descriptors. Sets `FD_CLOEXEC` after adoption.
pub fn adopt_inherited_worker_fd(raw_fd: u64) -> Result<OwnedFd, SysIpcError> {
    if raw_fd < 3 || raw_fd > i32::MAX as u64 {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "worker fd must be an open non-stdio descriptor",
        )));
    }
    let fd = raw_fd as RawFd;
    #[allow(unsafe_code)]
    // SAFETY: `fd` is range-checked above; `F_GETFD` probes whether `fd` is open.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(SysIpcError::Io(io::Error::last_os_error()));
    }
    let mut stat: libc::stat = {
        #[allow(unsafe_code)]
        // SAFETY: `libc::stat` is a plain C struct valid when zero-initialized.
        unsafe {
            mem::zeroed()
        }
    };
    #[allow(unsafe_code)]
    // SAFETY: `fd` is verified open and `stat` is writable stack storage.
    let stat_rc = unsafe { libc::fstat(fd, &mut stat) };
    if stat_rc != 0 {
        return Err(SysIpcError::Io(io::Error::last_os_error()));
    }
    let file_type = stat.st_mode & libc::S_IFMT;
    if file_type != libc::S_IFSOCK && file_type != libc::S_IFIFO {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "worker fd must reference a socket or pipe",
        )));
    }
    #[allow(unsafe_code)]
    // SAFETY: `fd` is verified open and `FD_CLOEXEC` is a valid descriptor flag bit.
    let set_rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    if set_rc != 0 {
        return Err(SysIpcError::Io(io::Error::last_os_error()));
    }
    #[allow(unsafe_code)]
    // SAFETY: `fd` is verified open, non-stdio, a socket or pipe, and exclusively
    // transferred to this worker process via `--worker-fd`.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(not(target_os = "linux"))]
fn set_cloexec(fd: RawFd) -> Result<(), SysIpcError> {
    #[allow(unsafe_code)]
    // SAFETY: `fd` is a valid open descriptor owned by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(SysIpcError::Io(io::Error::last_os_error()));
    }
    #[allow(unsafe_code)]
    // SAFETY: `fd` is valid and `FD_CLOEXEC` is a valid descriptor flag bit.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    if rc != 0 {
        return Err(SysIpcError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn is_disallowed_socket_dir_char(c: char) -> bool {
    crate::is_bidi_control(c)
        || matches!(
            c,
            '\u{0080}'..='\u{009F}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{2060}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Verifies that `dir` is a real directory (not a symlink) with zero group, world, or special bits.
pub fn verify_private_socket_dir(dir: &Path) -> Result<OsSocketProbe, SysIpcError> {
    let raw_display = dir.to_string_lossy();
    let display = crate::sanitize_display_path(&raw_display);
    let raw_bytes = dir.as_os_str().as_bytes();
    if raw_bytes.is_empty() {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty socket directory path",
        )));
    }
    if raw_bytes.len() > crate::MAX_SOCKET_DIR_PATH_BYTES {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket directory path exceeds maximum length",
        )));
    }
    if raw_bytes.iter().any(|&b| b < 0x20 || b == 0x7F)
        || raw_display.chars().any(is_disallowed_socket_dir_char)
    {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket directory path contains control, bidi, or invisible characters",
        )));
    }
    if raw_bytes
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket directory path must not contain '.' or '..' segments",
        )));
    }
    let mut trimmed = raw_bytes;
    while trimmed.len() > 1 && trimmed.ends_with(b"/") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let c_path = CString::new(trimmed)
        .map_err(|e| SysIpcError::Io(io::Error::new(io::ErrorKind::InvalidInput, e)))?;

    let mut lstat_buf: libc::stat = {
        #[allow(unsafe_code)]
        // SAFETY: `libc::stat` is a plain C struct valid when zero-initialized.
        unsafe {
            mem::zeroed()
        }
    };
    #[allow(unsafe_code)]
    // SAFETY: `c_path` is NUL-terminated and `lstat_buf` is valid writable storage.
    let lrc = unsafe { libc::lstat(c_path.as_ptr(), &mut lstat_buf) };
    if lrc != 0 {
        return Err(SysIpcError::Io(io::Error::last_os_error()));
    }
    if (lstat_buf.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(SysIpcError::SymlinkRejected(display));
    }

    #[allow(unsafe_code)]
    // SAFETY: `c_path` is NUL-terminated and flags open a directory without following symlinks.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(SysIpcError::SymlinkRejected(display));
        }
        return Err(SysIpcError::Io(err));
    }
    #[allow(unsafe_code)]
    // SAFETY: `open` succeeded and returned a unique open directory descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut stat_buf: libc::stat = {
        #[allow(unsafe_code)]
        // SAFETY: `libc::stat` is a plain C struct valid when zero-initialized.
        unsafe {
            mem::zeroed()
        }
    };
    #[allow(unsafe_code)]
    // SAFETY: `fd` is a valid open descriptor and `stat_buf` is valid writable storage.
    let frc = unsafe { libc::fstat(fd.as_raw_fd(), &mut stat_buf) };
    if frc != 0 {
        return Err(SysIpcError::Io(io::Error::last_os_error()));
    }
    if (stat_buf.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path is not a directory",
        )));
    }
    if lstat_buf.st_dev != stat_buf.st_dev || lstat_buf.st_ino != stat_buf.st_ino {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "socket directory changed during verification",
        )));
    }

    #[allow(clippy::useless_conversion)]
    let mode = u32::from(stat_buf.st_mode) & 0o7777;
    if (mode & 0o7077) != 0 {
        return Err(SysIpcError::InsecurePermissions {
            path: display,
            mode,
        });
    }

    #[allow(unsafe_code)]
    // SAFETY: `geteuid` takes no pointers and is always safe to call.
    let euid = unsafe { libc::geteuid() };
    if stat_buf.st_uid != euid {
        return Err(SysIpcError::WrongOwner {
            path: display,
            expected_uid: euid,
            actual_uid: stat_buf.st_uid,
        });
    }

    #[allow(clippy::useless_conversion)]
    let dev = stat_buf.st_dev as u64;
    #[allow(clippy::useless_conversion)]
    let ino = stat_buf.st_ino as u64;
    Ok(OsSocketProbe::UnixDir { dev, ino })
}

/// Queries OS kernel peer credentials for a connected Unix domain stream.
pub fn query_unix_peer_cred(stream: &UnixStream) -> Result<OsPeerCred, SysIpcError> {
    let fd = stream.as_raw_fd();

    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = {
            #[allow(unsafe_code)]
            // SAFETY: `libc::ucred` is a plain C struct valid when zero-initialized.
            unsafe {
                mem::zeroed()
            }
        };
        let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
        #[allow(unsafe_code)]
        // SAFETY: `fd` is a valid connected Unix socket and `cred`/`len` match `SO_PEERCRED`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(SysIpcError::Io(io::Error::last_os_error()));
        }
        if len as usize != mem::size_of::<libc::ucred>() || cred.pid <= 0 {
            return Err(SysIpcError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SO_PEERCRED payload",
            )));
        }
        Ok(OsPeerCred::Linux {
            pid: cred.pid as u32,
            uid: cred.uid,
            gid: cred.gid,
        })
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    {
        let mut cred: libc::xucred = {
            #[allow(unsafe_code)]
            // SAFETY: `libc::xucred` is a plain C struct valid when zero-initialized.
            unsafe {
                mem::zeroed()
            }
        };
        let mut cred_len = mem::size_of::<libc::xucred>() as libc::socklen_t;
        #[allow(unsafe_code)]
        // SAFETY: `fd` is a valid connected Unix socket and `cred`/`cred_len` match `LOCAL_PEERCRED`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERCRED,
                (&mut cred as *mut libc::xucred).cast(),
                &mut cred_len,
            )
        };
        if rc != 0 {
            return Err(SysIpcError::Io(io::Error::last_os_error()));
        }
        if cred_len as usize != mem::size_of::<libc::xucred>()
            || cred.cr_version != libc::XUCRED_VERSION
            || cred.cr_ngroups <= 0
            || (cred.cr_ngroups as usize) > cred.cr_groups.len()
        {
            return Err(SysIpcError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid LOCAL_PEERCRED payload",
            )));
        }

        let mut pid: libc::pid_t = 0;
        let mut pid_len = mem::size_of::<libc::pid_t>() as libc::socklen_t;
        #[allow(unsafe_code)]
        // SAFETY: `fd` is a valid connected Unix socket and `pid`/`pid_len` match `LOCAL_PEERPID`.
        let rc_pid = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut pid_len,
            )
        };
        if rc_pid != 0 {
            return Err(SysIpcError::Io(io::Error::last_os_error()));
        }
        if pid_len as usize != mem::size_of::<libc::pid_t>() || pid <= 0 {
            return Err(SysIpcError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid LOCAL_PEERPID payload",
            )));
        }

        let mut audit_token = [0u32; 8];
        let mut token_len = mem::size_of::<[u32; 8]>() as libc::socklen_t;
        #[allow(unsafe_code)]
        // SAFETY: `fd` is a valid connected Unix socket and `audit_token` is 32 writable bytes.
        let rc_tok = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                audit_token.as_mut_ptr().cast(),
                &mut token_len,
            )
        };
        if rc_tok != 0 {
            return Err(SysIpcError::Io(io::Error::last_os_error()));
        }
        if token_len as usize != mem::size_of::<[u32; 8]>() || audit_token == [0u32; 8] {
            return Err(SysIpcError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid LOCAL_PEERTOKEN payload",
            )));
        }

        let gid = cred.cr_groups[0];
        Ok(OsPeerCred::MacOs {
            pid: pid as u32,
            uid: cred.cr_uid,
            gid,
            audit_token,
        })
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos"
    )))]
    {
        let _ = fd;
        Err(SysIpcError::Unsupported("unix peer credentials"))
    }
}

/// Sends bytes with up to [`MAX_ANCILLARY_FDS`] `SCM_RIGHTS` file descriptors.
pub fn send_with_fds(
    stream: &UnixStream,
    data: &[u8],
    fds: &[BorrowedFd<'_>],
) -> Result<(), SysIpcError> {
    if fds.len() > MAX_ANCILLARY_FDS {
        return Err(SysIpcError::TooManyFds {
            count: fds.len(),
            limit: MAX_ANCILLARY_FDS,
        });
    }
    if data.is_empty() {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "send_with_fds requires at least one payload byte",
        )));
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    {
        let _ = set_nosigpipe(stream.as_raw_fd());
    }

    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };

    let mut raw_fds = [0 as RawFd; MAX_ANCILLARY_FDS];
    for (idx, fd) in fds.iter().enumerate() {
        raw_fds[idx] = fd.as_raw_fd();
    }

    #[allow(unsafe_code)]
    // SAFETY: `CMSG_SPACE` is a pure size calculation on a valid byte length.
    let cmsg_space = unsafe { libc::CMSG_SPACE(mem::size_of_val(&raw_fds) as u32) } as usize;
    let mut cmsg_buf = vec![0u64; cmsg_space.div_ceil(mem::size_of::<u64>())];

    let mut msg: libc::msghdr = {
        #[allow(unsafe_code)]
        // SAFETY: `libc::msghdr` is a plain C struct valid when zero-initialized.
        unsafe {
            mem::zeroed()
        }
    };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        let fds_bytes_len = fds.len() * mem::size_of::<RawFd>();
        #[allow(unsafe_code)]
        // SAFETY: `CMSG_SPACE` is a pure size calculation on the active descriptor byte length.
        let control_len = unsafe { libc::CMSG_SPACE(fds_bytes_len as u32) } as usize;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        #[allow(clippy::useless_conversion)]
        {
            msg.msg_controllen = control_len as _;
        }

        let mut cmsg_err = false;
        #[allow(unsafe_code)]
        // SAFETY: `msg.msg_control` is properly aligned (`u64`) and large enough for one `cmsghdr` plus `fds_bytes_len`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                cmsg_err = true;
            } else {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes_len as u32) as _;
                ptr::copy_nonoverlapping(
                    raw_fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    fds_bytes_len,
                );
            }
        }
        if cmsg_err {
            return Err(SysIpcError::Io(io::Error::other(
                "CMSG_FIRSTHDR returned null",
            )));
        }
    }

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    let sent = loop {
        #[allow(unsafe_code)]
        // SAFETY: `stream` holds a valid socket descriptor and all pointers inside `msg` remain live for the call.
        let rc = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(SysIpcError::Io(err));
        }
        break rc;
    };
    if sent as usize != data.len() {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::WriteZero,
            "short sendmsg write",
        )));
    }
    Ok(())
}

/// Receives bytes and up to [`MAX_ANCILLARY_FDS`] `SCM_RIGHTS` descriptors.
pub fn recv_with_fds(
    stream: &UnixStream,
    buf: &mut [u8],
) -> Result<(usize, Vec<OwnedFd>), SysIpcError> {
    if buf.is_empty() {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "recv_with_fds requires a non-empty buffer",
        )));
    }
    const MAX_CONTROL_FDS: usize = 16;
    let max_fd_bytes = MAX_CONTROL_FDS * mem::size_of::<RawFd>();
    #[allow(unsafe_code)]
    // SAFETY: `CMSG_SPACE` is a pure size calculation on a bounded byte count.
    let cmsg_space = unsafe { libc::CMSG_SPACE(max_fd_bytes as u32) } as usize;
    let mut cmsg_buf = vec![0u64; cmsg_space.div_ceil(mem::size_of::<u64>())];

    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = {
        #[allow(unsafe_code)]
        // SAFETY: `libc::msghdr` is a plain C struct valid when zero-initialized.
        unsafe {
            mem::zeroed()
        }
    };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    #[allow(clippy::useless_conversion)]
    {
        msg.msg_controllen = cmsg_space as _;
    }

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    let received = loop {
        #[allow(unsafe_code)]
        // SAFETY: `stream` is valid and `msg` buffers stay live and properly aligned throughout `recvmsg`.
        let rc = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(SysIpcError::Io(err));
        }
        break rc;
    };

    let cmsg_buf_start = cmsg_buf.as_ptr().cast::<u8>();
    let effective_space = (msg.msg_controllen as usize).min(cmsg_space);
    let mut owned_fds = Vec::new();
    let mut overflow = false;
    let mut malformed_cmsg = false;
    let mut saw_negative_fd = false;
    #[allow(unsafe_code)]
    // SAFETY: `recvmsg` populated `msg` control headers within `cmsg_buf`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        #[allow(unsafe_code)]
        // SAFETY: `cmsg` was produced by `CMSG_FIRSTHDR`/`CMSG_NXTHDR` inside `cmsg_buf`.
        let offset = unsafe { cmsg.cast::<u8>().offset_from(cmsg_buf_start) };
        if offset < 0
            || (offset as usize)
                .checked_add(mem::size_of::<libc::cmsghdr>())
                .is_none_or(|end| end > effective_space)
        {
            malformed_cmsg = true;
            break;
        }
        let remaining = effective_space - offset as usize;

        #[allow(unsafe_code)]
        // SAFETY: `cmsg` is non-null and its full `cmsghdr` fits within `effective_space`.
        let (level, ty, cmsg_len, data_ptr) = unsafe {
            (
                (*cmsg).cmsg_level,
                (*cmsg).cmsg_type,
                (*cmsg).cmsg_len as usize,
                libc::CMSG_DATA(cmsg),
            )
        };
        if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS {
            #[allow(unsafe_code)]
            // SAFETY: `CMSG_LEN(0)` is a pure header-size calculation.
            let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
            if cmsg_len < hdr_len || cmsg_len > remaining {
                malformed_cmsg = true;
                break;
            }
            let data_bytes = cmsg_len - hdr_len;
            let fd_count = data_bytes / mem::size_of::<RawFd>();
            #[allow(unsafe_code)]
            // SAFETY: `data_ptr` is derived from `cmsg` inside `cmsg_buf`.
            let data_offset = unsafe { data_ptr.offset_from(cmsg_buf_start) };
            let total_fd_bytes = fd_count.checked_mul(mem::size_of::<RawFd>());
            let data_in_bounds = data_offset >= 0
                && total_fd_bytes
                    .and_then(|n| (data_offset as usize).checked_add(n))
                    .is_some_and(|end| end <= effective_space);
            if !data_in_bounds {
                malformed_cmsg = true;
                break;
            }
            for idx in 0..fd_count {
                let mut raw_fd: RawFd = -1;
                #[allow(unsafe_code)]
                // SAFETY: `idx` is bounded by `fd_count` within `effective_space`.
                unsafe {
                    ptr::copy_nonoverlapping(
                        data_ptr.add(idx * mem::size_of::<RawFd>()),
                        (&mut raw_fd as *mut RawFd).cast::<u8>(),
                        mem::size_of::<RawFd>(),
                    );
                }
                if raw_fd < 0 {
                    saw_negative_fd = true;
                    continue;
                }
                #[allow(unsafe_code)]
                // SAFETY: The kernel transferred ownership of valid non-negative `raw_fd` via `SCM_RIGHTS`.
                let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                if owned_fds.len() >= MAX_ANCILLARY_FDS {
                    overflow = true;
                }
                owned_fds.push(fd);
            }
        }
        cmsg = {
            #[allow(unsafe_code)]
            // SAFETY: `cmsg` is valid inside `msg`'s control buffer.
            unsafe {
                libc::CMSG_NXTHDR(&msg, cmsg)
            }
        };
    }

    if malformed_cmsg {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "control message header out of bounds",
        )));
    }
    if saw_negative_fd {
        return Err(SysIpcError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "negative fd in SCM_RIGHTS",
        )));
    }
    if overflow || (msg.msg_flags & libc::MSG_CTRUNC) != 0 || owned_fds.len() > MAX_ANCILLARY_FDS {
        return Err(SysIpcError::TooManyFds {
            count: owned_fds.len().max(MAX_ANCILLARY_FDS + 1),
            limit: MAX_ANCILLARY_FDS,
        });
    }
    #[cfg(not(target_os = "linux"))]
    for fd in &owned_fds {
        set_cloexec(fd.as_raw_fd())?;
    }

    Ok((received as usize, owned_fds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-proto-sys-{name}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    #[cfg_attr(miri, ignore = "invokes OS socket/stat syscalls unsupported by Miri")]
    fn socketpair_peer_cred_matches_current_process() {
        let (a, _b) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("socketpair failed: {e}"),
        };
        let cred = match query_unix_peer_cred(&a) {
            Ok(c) => c,
            Err(e) => panic!("peer cred failed: {e}"),
        };
        let my_pid = std::process::id();
        match cred {
            OsPeerCred::Linux { pid, .. } | OsPeerCred::MacOs { pid, .. } => {
                assert_eq!(pid, my_pid);
            }
            OsPeerCred::Windows { .. } => panic!("unexpected windows cred on unix"),
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "invokes OS socket/stat syscalls unsupported by Miri")]
    fn scm_rights_passes_fds_and_rejects_excess() {
        let (a, b) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("socketpair failed: {e}"),
        };
        let (extra_a, extra_b) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("extra socketpair failed: {e}"),
        };
        let fds = [extra_a.as_fd()];
        if let Err(e) = send_with_fds(&a, b"ping", &fds) {
            panic!("send_with_fds failed: {e}");
        }
        let mut buf = [0u8; 16];
        let (len, received_fds) = match recv_with_fds(&b, &mut buf) {
            Ok(res) => res,
            Err(e) => panic!("recv_with_fds failed: {e}"),
        };
        assert_eq!(&buf[..len], b"ping");
        assert_eq!(received_fds.len(), 1);

        let too_many = [
            extra_a.as_fd(),
            extra_b.as_fd(),
            extra_a.as_fd(),
            extra_b.as_fd(),
            extra_a.as_fd(),
        ];
        assert!(matches!(
            send_with_fds(&a, b"x", &too_many),
            Err(SysIpcError::TooManyFds { count: 5, limit: 4 })
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore = "invokes OS socket/stat syscalls unsupported by Miri")]
    fn private_socket_dir_accepts_0700_and_rejects_0755_and_symlink() {
        let dir = temp_dir("perm");
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("create_dir_all failed: {e}");
        }
        if let Err(e) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)) {
            panic!("set_permissions 0700 failed: {e}");
        }
        assert!(matches!(
            verify_private_socket_dir(&dir),
            Ok(OsSocketProbe::UnixDir { .. })
        ));

        let link = temp_dir("link");
        if let Err(e) = std::os::unix::fs::symlink(&dir, &link) {
            panic!("symlink failed: {e}");
        }
        assert!(matches!(
            verify_private_socket_dir(&link),
            Err(SysIpcError::SymlinkRejected(_))
        ));

        if let Err(e) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)) {
            panic!("set_permissions 0755 failed: {e}");
        }
        assert!(matches!(
            verify_private_socket_dir(&dir),
            Err(SysIpcError::InsecurePermissions { .. })
        ));

        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg_attr(miri, ignore = "invokes OS socket/stat syscalls unsupported by Miri")]
    fn send_with_fds_rejects_empty_payload_with_fd() {
        let (a, _b) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("socketpair failed: {e}"),
        };
        let (extra_a, _extra_b) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("extra socketpair failed: {e}"),
        };
        let fds = [extra_a.as_fd()];
        match send_with_fds(&a, b"", &fds) {
            Err(SysIpcError::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::InvalidInput),
            other => panic!("expected InvalidInput io error, got {other:?}"),
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "invokes OS socket/stat syscalls unsupported by Miri")]
    fn private_socket_dir_verifies_owner_uid() {
        let dir = temp_dir("owner");
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("create_dir_all failed: {e}");
        }
        if let Err(e) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)) {
            panic!("set_permissions 0700 failed: {e}");
        }
        assert!(matches!(
            verify_private_socket_dir(&dir),
            Ok(OsSocketProbe::UnixDir { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg_attr(miri, ignore = "invokes OS socket/stat syscalls unsupported by Miri")]
    fn private_socket_dir_rejects_trailing_slash_symlink_and_setgid() {
        let dir = temp_dir("special");
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("create_dir_all failed: {e}");
        }
        if let Err(e) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)) {
            panic!("set_permissions 0700 failed: {e}");
        }
        let link = temp_dir("slashlink");
        if let Err(e) = std::os::unix::fs::symlink(&dir, &link) {
            panic!("symlink failed: {e}");
        }
        let slash_link = std::path::PathBuf::from(format!("{}/", link.display()));
        assert!(matches!(
            verify_private_socket_dir(&slash_link),
            Err(SysIpcError::SymlinkRejected(_))
        ));
        assert!(matches!(
            verify_private_socket_dir(Path::new("")),
            Err(SysIpcError::Io(err)) if err.kind() == io::ErrorKind::InvalidInput
        ));

        if let Err(e) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o2700)) {
            panic!("set_permissions 2700 failed: {e}");
        }
        // macOS silently strips S_ISGID (0o2000) for non-members of the directory's group.
        let actual_setgid = fs::metadata(&dir)
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0);
        if (actual_setgid & 0o2000) != 0 {
            assert!(matches!(
                verify_private_socket_dir(&dir),
                Err(SysIpcError::InsecurePermissions { .. })
            ));
        }
        // Sticky bit (0o1700) is preserved on both Linux and macOS and must be rejected.
        if let Err(e) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o1700)) {
            panic!("set_permissions 1700 failed: {e}");
        }
        assert!(matches!(
            verify_private_socket_dir(&dir),
            Err(SysIpcError::InsecurePermissions { .. })
        ));

        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg_attr(miri, ignore = "invokes OS socket/stat syscalls unsupported by Miri")]
    fn recv_with_fds_rejects_empty_buffer_and_excess_fds() {
        let (a, b) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("socketpair failed: {e}"),
        };
        let mut empty = [];
        match recv_with_fds(&b, &mut empty) {
            Err(SysIpcError::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::InvalidInput),
            other => panic!("expected InvalidInput for empty recv buffer, got {other:?}"),
        }
        match send_with_fds(&a, b"", &[]) {
            Err(SysIpcError::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::InvalidInput),
            other => panic!("expected InvalidInput for empty send payload, got {other:?}"),
        }

        // Send 5 FDs using raw sendmsg and verify recv_with_fds rejects them cleanly.
        let (e1, e2) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("extra socketpair failed: {e}"),
        };
        let (e3, e4) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("extra socketpair 2 failed: {e}"),
        };
        let (e5, _e6) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("extra socketpair 3 failed: {e}"),
        };
        let raw_fds: [RawFd; 5] = [
            e1.as_raw_fd(),
            e2.as_raw_fd(),
            e3.as_raw_fd(),
            e4.as_raw_fd(),
            e5.as_raw_fd(),
        ];
        let payload = *b"x";
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        let fds_bytes_len = mem::size_of_val(&raw_fds);
        #[allow(unsafe_code)]
        // SAFETY: `CMSG_SPACE` is a pure size calculation on a small stack array size.
        let control_len = unsafe { libc::CMSG_SPACE(fds_bytes_len as u32) } as usize;
        let mut cmsg_buf = vec![0u64; control_len.div_ceil(mem::size_of::<u64>())];
        let mut msg: libc::msghdr = {
            #[allow(unsafe_code)]
            // SAFETY: `libc::msghdr` is valid when zero-initialized.
            unsafe {
                mem::zeroed()
            }
        };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        #[allow(clippy::useless_conversion)]
        {
            msg.msg_controllen = control_len as _;
        }
        #[allow(unsafe_code)]
        // SAFETY: `cmsg_buf` is aligned to `u64` and sized by `CMSG_SPACE(fds_bytes_len)`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes_len as u32) as _;
            ptr::copy_nonoverlapping(
                raw_fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                fds_bytes_len,
            );
            let sent = libc::sendmsg(a.as_raw_fd(), &msg, 0);
            assert_eq!(sent, 1);
        }

        let mut buf = [0u8; 8];
        assert!(matches!(
            recv_with_fds(&b, &mut buf),
            Err(SysIpcError::TooManyFds { count: 5, limit: 4 })
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore = "invokes OS socket/stat syscalls unsupported by Miri")]
    fn socketpair_and_received_fds_have_cloexec_set() {
        let (a, b) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("socketpair failed: {e}"),
        };
        for fd in [a.as_raw_fd(), b.as_raw_fd()] {
            #[allow(unsafe_code)]
            // SAFETY: `fd` is a valid open socket descriptor owned by this test.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0);
            assert_ne!(flags & libc::FD_CLOEXEC, 0, "socketpair fd missing CLOEXEC");
        }

        let (extra_a, _extra_b) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("extra socketpair failed: {e}"),
        };
        if let Err(e) = send_with_fds(&a, b"c", &[extra_a.as_fd()]) {
            panic!("send_with_fds failed: {e}");
        }
        let mut buf = [0u8; 8];
        let (_len, received) = match recv_with_fds(&b, &mut buf) {
            Ok(res) => res,
            Err(e) => panic!("recv_with_fds failed: {e}"),
        };
        assert_eq!(received.len(), 1);
        #[allow(unsafe_code)]
        // SAFETY: `received[0]` is a valid open descriptor owned by this test.
        let recv_flags = unsafe { libc::fcntl(received[0].as_raw_fd(), libc::F_GETFD) };
        assert!(recv_flags >= 0);
        assert_ne!(
            recv_flags & libc::FD_CLOEXEC,
            0,
            "received SCM_RIGHTS fd missing CLOEXEC"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "invokes OS socket/stat syscalls unsupported by Miri")]
    fn adopt_inherited_worker_fd_validates_and_sets_cloexec() {
        for bad in [0u64, 1, 2, (i32::MAX as u64) + 1] {
            let err = adopt_inherited_worker_fd(bad);
            assert!(
                matches!(err, Err(SysIpcError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidInput),
                "expected InvalidInput for fd {bad}, got {err:?}"
            );
        }

        let (a, _b) = match socketpair_cloexec() {
            Ok(pair) => pair,
            Err(e) => panic!("socketpair failed: {e}"),
        };
        #[allow(unsafe_code)]
        // SAFETY: `a` is a valid open socket descriptor owned by this test.
        let dup_fd = unsafe { libc::dup(a.as_raw_fd()) };
        assert!(dup_fd >= 3);
        let adopted = match adopt_inherited_worker_fd(dup_fd as u64) {
            Ok(fd) => fd,
            Err(e) => panic!("adopt_inherited_worker_fd failed: {e}"),
        };
        #[allow(unsafe_code)]
        // SAFETY: `adopted` is a valid open descriptor owned by this test.
        let flags = unsafe { libc::fcntl(adopted.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0, "adopted fd missing CLOEXEC");
        drop(adopted);

        assert!(
            adopt_inherited_worker_fd(dup_fd as u64).is_err(),
            "closed fd must be rejected"
        );
    }

    #[test]
    fn private_socket_dir_rejects_c1_zero_width_and_unicode_tag_chars() {
        for bad in [
            "/tmp/srx-\u{0085}-dir",
            "/tmp/srx-\u{200B}-dir",
            "/tmp/srx-\u{FEFF}-dir",
            "/tmp/srx-\u{E0001}-dir",
        ] {
            let err = verify_private_socket_dir(Path::new(bad));
            assert!(
                matches!(err, Err(SysIpcError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidInput),
                "expected InvalidInput for {bad:?}, got {err:?}"
            );
        }
    }
}
