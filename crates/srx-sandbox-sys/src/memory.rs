//! Safe OS memory probes, Darwin `libproc` port-to-PID discovery, and `MappedWeightFile`.

use crate::SandboxSysError;
use std::path::Path;

/// Returns the effective UID of the current process on Unix (`Unsupported` elsewhere).
pub fn current_euid() -> Result<u32, SandboxSysError> {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid()` takes no arguments, cannot fail, and returns the process euid.
        #[allow(unsafe_code)]
        let uid = unsafe { libc::geteuid() };
        Ok(uid)
    }
    #[cfg(not(unix))]
    {
        Err(SandboxSysError::Unsupported("unsupported OS".into()))
    }
}

/// Returns total physical host memory in bytes on macOS (`Unsupported` elsewhere).
pub fn total_memory_bytes() -> Result<u64, SandboxSysError> {
    #[cfg(target_os = "macos")]
    {
        let mut mib: [libc::c_int; 2] = [libc::CTL_HW, libc::HW_MEMSIZE];
        let mut mem: u64 = 0;
        let mut len = core::mem::size_of::<u64>();
        // SAFETY: `mib` has 2 elements, `mem` is valid writable memory of size `len`.
        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                (&mut mem as *mut u64).cast::<libc::c_void>(),
                &mut len,
                core::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return Err(SandboxSysError::SpawnFailed(format!(
                "sysctl HW_MEMSIZE failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if len != core::mem::size_of::<u64>() || mem == 0 {
            return Err(SandboxSysError::SpawnFailed(
                "sysctl HW_MEMSIZE returned invalid length or zero".into(),
            ));
        }
        Ok(mem)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(SandboxSysError::Unsupported("unsupported OS".into()))
    }
}

/// Returns estimated available memory in bytes on macOS (`(free + inactive) * page_size`).
pub fn available_memory_bytes() -> Result<u64, SandboxSysError> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: Mach host/port symbols provided by macOS libSystem.
        #[allow(unsafe_code)]
        unsafe extern "C" {
            static mach_task_self_: libc::mach_port_t;
            fn mach_host_self() -> libc::mach_port_t;
            fn host_page_size(
                host: libc::mach_port_t,
                out_page_size: *mut libc::vm_size_t,
            ) -> libc::kern_return_t;
            fn mach_port_deallocate(
                task: libc::mach_port_t,
                name: libc::mach_port_t,
            ) -> libc::kern_return_t;
        }
        // SAFETY: `mach_host_self()` returns a send right that we deallocate below.
        #[allow(unsafe_code)]
        let host = unsafe { mach_host_self() };
        let mut page_size: libc::vm_size_t = 0;
        // SAFETY: `host` is a valid mach host port and `page_size` is valid writable storage.
        #[allow(unsafe_code)]
        let ps_rc = unsafe { host_page_size(host, &mut page_size) };
        let mut vm_stat: libc::vm_statistics64 = {
            // SAFETY: `vm_statistics64` is a plain-old-data C struct where all-zero is valid.
            #[allow(unsafe_code)]
            unsafe {
                core::mem::zeroed()
            }
        };
        let mut count = (core::mem::size_of::<libc::vm_statistics64>()
            / core::mem::size_of::<libc::integer_t>())
            as libc::mach_msg_type_number_t;
        // SAFETY: `host`, `vm_stat`, and `count` match `HOST_VM_INFO64` ABI.
        #[allow(unsafe_code)]
        let st_rc = unsafe {
            libc::host_statistics64(
                host,
                libc::HOST_VM_INFO64,
                (&mut vm_stat as *mut libc::vm_statistics64).cast::<libc::integer_t>(),
                &mut count,
            )
        };
        // SAFETY: Releases the send right returned by `mach_host_self()`.
        #[allow(unsafe_code)]
        unsafe {
            mach_port_deallocate(mach_task_self_, host);
        }
        if ps_rc != libc::KERN_SUCCESS || st_rc != libc::KERN_SUCCESS {
            return Err(SandboxSysError::SpawnFailed(
                "host_statistics64 / host_page_size failed".into(),
            ));
        }
        if page_size == 0 {
            return Err(SandboxSysError::SpawnFailed(
                "host_page_size returned zero".into(),
            ));
        }
        let free = u64::from(vm_stat.free_count);
        let inactive = u64::from(vm_stat.inactive_count);
        let ps = u64::try_from(page_size).unwrap_or(4096);
        Ok(free.saturating_add(inactive).saturating_mul(ps))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(SandboxSysError::Unsupported("unsupported OS".into()))
    }
}

/// Resolves the executable path for `pid` on macOS via `libproc::proc_pidpath`.
pub fn proc_pidpath(pid: u32) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let pid_i32 = i32::try_from(pid).ok()?;
        if pid_i32 <= 0 {
            return None;
        }
        let mut buf = [0u8; PROC_PIDPATHINFO_MAXSIZE];
        // SAFETY: `buf` is valid writable storage of length `PROC_PIDPATHINFO_MAXSIZE`.
        #[allow(unsafe_code)]
        let n = unsafe {
            darwin_proc::proc_pidpath(
                pid_i32,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len() as u32,
            )
        };
        if n <= 0 {
            return None;
        }
        let len = usize::try_from(n).ok()?.min(buf.len());
        let slice = &buf[..len];
        let trimmed = slice
            .iter()
            .position(|&b| b == 0)
            .map_or(slice, |idx| &slice[..idx]);
        String::from_utf8(trimmed.to_vec()).ok()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

/// Finds the PID listening on loopback TCP `port` on macOS via Darwin `libproc`.
pub fn listener_pid_for_port(port: u16) -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        darwin_proc::find_listener_pid(port)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = port;
        None
    }
}

#[cfg(target_os = "macos")]
const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

#[cfg(target_os = "macos")]
mod darwin_proc {
    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDLISTFDS: libc::c_int = 1;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_TCP: libc::c_int = 2;
    const TSI_S_LISTEN: libc::c_int = 1;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcFdInfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InSockInfo {
        _pad0: [u8; 4],
        insi_lport: libc::c_int,
        _pad1: [u8; 16],
        insi_vflag: u8,
        _pad2: [u8; 23],
        /// Offset `48`: `ina_6` spans `0..16`; IPv4 `i46a_addr4` sits at offset `60` (`12..16`).
        insi_laddr: [u8; 16],
        _pad3: [u8; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TcpSockInfo {
        tcpsi_ini: InSockInfo,
        tcpsi_state: libc::c_int,
        _pad: [u8; 36],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union SocketProto {
        pri_tcp: TcpSockInfo,
        _pad: [u8; 528],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SocketInfo {
        _pad0: [u8; 160],
        soi_family: libc::c_int,
        _pad1: [u8; 68],
        soi_kind: libc::c_int,
        _pad2: [u8; 4],
        soi_proto: SocketProto,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SocketFdInfo {
        _pfi: [u8; 24],
        psi: SocketInfo,
    }

    const _: () = assert!(core::mem::size_of::<ProcFdInfo>() == 8);
    const _: () = assert!(core::mem::size_of::<InSockInfo>() == 80);
    const _: () = assert!(core::mem::size_of::<TcpSockInfo>() == 120);
    const _: () = assert!(core::mem::size_of::<SocketInfo>() == 768);
    const _: () = assert!(core::mem::size_of::<SocketFdInfo>() == 792);

    // SAFETY: External `libproc` symbols provided by macOS libSystem.
    #[allow(unsafe_code)]
    unsafe extern "C" {
        pub(super) fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
        fn proc_listpids(
            r#type: u32,
            typeinfo: u32,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidfdinfo(
            pid: libc::c_int,
            fd: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    fn is_exact_loopback(vflag: u8, laddr: &[u8; 16]) -> bool {
        if (vflag & INI_IPV4) != 0 && laddr[12..16] == [127, 0, 0, 1] {
            return true;
        }
        if (vflag & INI_IPV6) != 0
            && (*laddr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                || *laddr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1])
        {
            return true;
        }
        false
    }

    fn is_unspecified(vflag: u8, laddr: &[u8; 16]) -> bool {
        if (vflag & INI_IPV4) != 0 && laddr[12..16] == [0, 0, 0, 0] {
            return true;
        }
        if (vflag & INI_IPV6) != 0 && *laddr == [0u8; 16] {
            return true;
        }
        false
    }

    pub(super) fn find_listener_pid(port: u16) -> Option<u32> {
        if port == 0 {
            return None;
        }
        const MAX_PID_CAP: usize = 131_072;
        const MAX_FD_CAP: usize = 65_536;
        // SAFETY: Query required buffer size with null buffer.
        #[allow(unsafe_code)]
        let needed = unsafe { proc_listpids(PROC_ALL_PIDS, 0, core::ptr::null_mut(), 0) };
        if needed <= 0 {
            return None;
        }
        let pid_cap = (needed as usize / core::mem::size_of::<libc::c_int>())
            .saturating_add(64)
            .min(MAX_PID_CAP);
        let mut pids = vec![0 as libc::c_int; pid_cap];
        let pid_buf_bytes = i32::try_from(
            pids.len()
                .saturating_mul(core::mem::size_of::<libc::c_int>()),
        )
        .ok()?;
        // SAFETY: `pids` is valid writable storage of size `pid_buf_bytes`.
        #[allow(unsafe_code)]
        let filled = unsafe {
            proc_listpids(
                PROC_ALL_PIDS,
                0,
                pids.as_mut_ptr().cast::<libc::c_void>(),
                pid_buf_bytes,
            )
        };
        if filled <= 0 {
            return None;
        }
        let pid_count = (filled as usize) / core::mem::size_of::<libc::c_int>();
        let mut wildcard_pid: Option<u32> = None;

        for &pid in pids[..pid_count.min(pids.len())].iter().rev() {
            if pid <= 0 {
                continue;
            }
            // SAFETY: Query FD buffer size for `pid`.
            #[allow(unsafe_code)]
            let fd_bytes =
                unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, core::ptr::null_mut(), 0) };
            if fd_bytes <= 0 {
                continue;
            }
            let fd_cap = (fd_bytes as usize / core::mem::size_of::<ProcFdInfo>())
                .saturating_add(8)
                .min(MAX_FD_CAP);
            let mut fds = vec![
                ProcFdInfo {
                    proc_fd: 0,
                    proc_fdtype: 0,
                };
                fd_cap
            ];
            let fd_buf_len =
                i32::try_from(fds.len().saturating_mul(core::mem::size_of::<ProcFdInfo>()))
                    .unwrap_or(i32::MAX);
            // SAFETY: `fds` is valid writable storage of size `fd_buf_len`.
            #[allow(unsafe_code)]
            let fd_filled = unsafe {
                proc_pidinfo(
                    pid,
                    PROC_PIDLISTFDS,
                    0,
                    fds.as_mut_ptr().cast::<libc::c_void>(),
                    fd_buf_len,
                )
            };
            if fd_filled <= 0 {
                continue;
            }
            let fd_count = (fd_filled as usize) / core::mem::size_of::<ProcFdInfo>();
            for fd in &fds[..fd_count.min(fds.len())] {
                if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                    continue;
                }
                let mut info: SocketFdInfo = {
                    // SAFETY: `SocketFdInfo` is a plain C struct; all-zero is valid before kernel fill.
                    #[allow(unsafe_code)]
                    unsafe {
                        core::mem::zeroed()
                    }
                };
                let info_len = core::mem::size_of::<SocketFdInfo>() as libc::c_int;
                // SAFETY: `info` is valid writable storage matching `PROC_PIDFDSOCKETINFO` size.
                #[allow(unsafe_code)]
                let got = unsafe {
                    proc_pidfdinfo(
                        pid,
                        fd.proc_fd,
                        PROC_PIDFDSOCKETINFO,
                        (&mut info as *mut SocketFdInfo).cast::<libc::c_void>(),
                        info_len,
                    )
                };
                if got < info_len
                    || info.psi.soi_kind != SOCKINFO_TCP
                    || (info.psi.soi_family != libc::AF_INET
                        && info.psi.soi_family != libc::AF_INET6)
                {
                    continue;
                }
                // SAFETY: `soi_kind == SOCKINFO_TCP` guarantees `pri_tcp` is active.
                #[allow(unsafe_code)]
                let tcp = unsafe { info.psi.soi_proto.pri_tcp };
                if tcp.tcpsi_state != TSI_S_LISTEN {
                    continue;
                }
                if !(0..=0xFFFF).contains(&tcp.tcpsi_ini.insi_lport) {
                    continue;
                }
                let local_port = u16::from_be(tcp.tcpsi_ini.insi_lport as u16);
                if local_port != port {
                    continue;
                }
                let Ok(pid_u32) = u32::try_from(pid) else {
                    continue;
                };
                if is_exact_loopback(tcp.tcpsi_ini.insi_vflag, &tcp.tcpsi_ini.insi_laddr) {
                    return Some(pid_u32);
                }
                if is_unspecified(tcp.tcpsi_ini.insi_vflag, &tcp.tcpsi_ini.insi_laddr)
                    && wildcard_pid.is_none()
                {
                    wildcard_pid = Some(pid_u32);
                }
            }
        }
        wildcard_pid
    }
}

/// Safe owned read-only `MAP_PRIVATE` memory mapping for local model weight files.
#[cfg(unix)]
pub struct MappedWeightFile {
    ptr: *mut libc::c_void,
    len: usize,
}

// SAFETY: `MappedWeightFile` owns an immutable `PROT_READ | MAP_PRIVATE` mapping and unmaps only on `Drop`.
#[allow(unsafe_code)]
unsafe impl Send for MappedWeightFile {}
// SAFETY: Shared immutable `&[u8]` reads across threads are sound for `PROT_READ | MAP_PRIVATE`.
#[allow(unsafe_code)]
unsafe impl Sync for MappedWeightFile {}

#[cfg(unix)]
const fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

#[cfg(unix)]
fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

#[cfg(unix)]
impl MappedWeightFile {
    /// Opens a regular non-empty file with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and maps it read-only.
    pub fn open_readonly(path: &Path) -> Result<Self, SandboxSysError> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let raw_bytes = path.as_os_str().as_bytes();
        if raw_bytes.is_empty() || raw_bytes.ends_with(b"/") {
            return Err(SandboxSysError::SpawnFailed(
                "weight path is empty or ends with separator".into(),
            ));
        }
        if raw_bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
            || path.to_string_lossy().chars().any(is_invisible_or_bidi)
        {
            return Err(SandboxSysError::SpawnFailed(
                "weight path contains control, BiDi, or invisible characters".into(),
            ));
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(SandboxSysError::SpawnFailed(
                "weight path must not contain parent traversal".into(),
            ));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            for ancestor in parent.ancestors() {
                if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
                    continue;
                }
                let meta = std::fs::symlink_metadata(ancestor).map_err(|e| {
                    SandboxSysError::SpawnFailed(format!("stat weight ancestor failed: {e}"))
                })?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(SandboxSysError::SpawnFailed(
                        "weight path ancestor must be a real non-symlink directory".into(),
                    ));
                }
            }
        }
        let c_path = CString::new(raw_bytes)
            .map_err(|_| SandboxSysError::SpawnFailed("weight path contains NUL byte".into()))?;
        // SAFETY: `c_path` is a valid NUL-terminated path string; flags prevent symlink follow, FIFO hang, and exec leak.
        #[allow(unsafe_code)]
        let raw_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(SandboxSysError::SpawnFailed(format!(
                "open weight file failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `raw_fd` was just returned by `open()` and has no other owner.
        #[allow(unsafe_code)]
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut st: libc::stat = {
            // SAFETY: `libc::stat` is a C POD struct filled by `fstat`.
            #[allow(unsafe_code)]
            unsafe {
                core::mem::zeroed()
            }
        };
        // SAFETY: `fd` is an open descriptor and `st` is valid writable storage.
        #[allow(unsafe_code)]
        let st_rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) };
        if st_rc != 0 {
            return Err(SandboxSysError::SpawnFailed(format!(
                "fstat weight file failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(SandboxSysError::SpawnFailed(
                "weight path is not a regular file".into(),
            ));
        }
        if (st.st_mode & 0o002) != 0 {
            return Err(SandboxSysError::SpawnFailed(
                "weight file must not be world-writable".into(),
            ));
        }
        if st.st_size <= 0 {
            return Err(SandboxSysError::SpawnFailed("weight file is empty".into()));
        }
        const MAX_MAPPED_WEIGHT_BYTES: u64 = 1_099_511_627_776;
        let size_u64 = u64::try_from(st.st_size)
            .map_err(|_| SandboxSysError::SpawnFailed("weight file size overflow".into()))?;
        if size_u64 > MAX_MAPPED_WEIGHT_BYTES || size_u64 > (isize::MAX as u64) {
            return Err(SandboxSysError::SpawnFailed(
                "weight file exceeds maximum mapping size".into(),
            ));
        }
        let len = usize::try_from(size_u64)
            .map_err(|_| SandboxSysError::SpawnFailed("weight file exceeds usize".into()))?;

        // SAFETY: `fd` is a valid open regular file of length `len > 0`; mapping is `PROT_READ | MAP_PRIVATE`.
        #[allow(unsafe_code)]
        let ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd.as_raw_fd(),
                0,
            )
        };
        drop(fd);
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return Err(SandboxSysError::SpawnFailed(format!(
                "mmap weight file failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { ptr, len })
    }

    /// Returns the mapped immutable bytes.
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` points to a valid `PROT_READ` mapping of length `len` for `&self`'s lifetime.
        #[allow(unsafe_code)]
        unsafe {
            core::slice::from_raw_parts(self.ptr.cast::<u8>(), self.len)
        }
    }

    /// Returns the mapped byte length.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether the mapping length is zero.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Advises the OS to reclaim clean mapped pages (`MADV_FREE_REUSABLE` on macOS, `MADV_DONTNEED` on Linux).
    pub fn reclaim_clean_pages(&self) -> Result<(), SandboxSysError> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: `ptr..ptr+len` is a valid private read-only mapping owned by `self`.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::madvise(self.ptr, self.len, libc::MADV_FREE_REUSABLE) };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) {
                // Darwin rejects `MADV_FREE_REUSABLE` with `EPERM` on read-only file-backed mappings;
                // fall back to `MADV_DONTNEED` to advise clean page reclamation.
                // SAFETY: `ptr..ptr+len` is a valid private read-only mapping owned by `self`.
                #[allow(unsafe_code)]
                let fb_rc = unsafe { libc::madvise(self.ptr, self.len, libc::MADV_DONTNEED) };
                if fb_rc == 0 {
                    return Ok(());
                }
                return Err(SandboxSysError::SpawnFailed(format!(
                    "madvise MADV_DONTNEED fallback failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Err(SandboxSysError::SpawnFailed(format!(
                "madvise MADV_FREE_REUSABLE failed: {err}"
            )))
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `ptr..ptr+len` is a valid private read-only mapping owned by `self`.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::madvise(self.ptr, self.len, libc::MADV_DONTNEED) };
            if rc != 0 {
                return Err(SandboxSysError::SpawnFailed(format!(
                    "madvise MADV_DONTNEED failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Err(SandboxSysError::Unsupported("unsupported OS".into()))
        }
    }
}

#[cfg(unix)]
impl Drop for MappedWeightFile {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` match a live mapping created in `open_readonly` and dropped once.
        #[allow(unsafe_code)]
        unsafe {
            let _ = libc::munmap(self.ptr, self.len);
        }
    }
}

/// Non-Unix stub for [`MappedWeightFile`].
#[cfg(not(unix))]
pub struct MappedWeightFile;

#[cfg(not(unix))]
impl MappedWeightFile {
    pub fn open_readonly(_path: &Path) -> Result<Self, SandboxSysError> {
        Err(SandboxSysError::Unsupported("unsupported OS".into()))
    }

    pub fn as_slice(&self) -> &[u8] {
        &[]
    }

    pub fn len(&self) -> usize {
        0
    }

    pub fn is_empty(&self) -> bool {
        true
    }

    pub fn reclaim_clean_pages(&self) -> Result<(), SandboxSysError> {
        Err(SandboxSysError::Unsupported("unsupported OS".into()))
    }
}

/// Applies a best-effort OS hint to bypass page cache for staging/sequential blob I/O (`ADR-0016`).
///
/// Never call on active `WeightCasStore` `mmap` seeding file descriptors.
pub fn apply_nocache_hint(file: &std::fs::File) -> Result<(), SandboxSysError> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        #[allow(unsafe_code)]
        // SAFETY: `file.as_raw_fd()` is a live open descriptor owned by `file`.
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) };
        if rc != 0 {
            return Err(SandboxSysError::JailFailed(format!(
                "fcntl(F_NOCACHE) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = file;
    Ok(())
}

/// Flushes dirty staging bytes (`fdatasync`) before requesting Linux `POSIX_FADV_DONTNEED`.
///
/// Never call on active `WeightCasStore` `mmap` seeding file descriptors.
pub fn flush_and_drop_page_cache(
    file: &std::fs::File,
    offset: u64,
    len: u64,
) -> Result<(), SandboxSysError> {
    if offset.checked_add(len).is_none() {
        return Err(SandboxSysError::JailFailed(
            "page cache offset + len overflow".into(),
        ));
    }
    file.sync_data()
        .map_err(|e| SandboxSysError::JailFailed(format!("sync_data before drop: {e}")))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let off = i64::try_from(offset)
            .map_err(|_| SandboxSysError::JailFailed("page cache offset overflow".into()))?;
        let length = i64::try_from(len)
            .map_err(|_| SandboxSysError::JailFailed("page cache length overflow".into()))?;
        #[allow(unsafe_code)]
        // SAFETY: `file.as_raw_fd()` is a live open descriptor; `off` and `length` are non-negative.
        let rc = unsafe {
            libc::posix_fadvise(file.as_raw_fd(), off, length, libc::POSIX_FADV_DONTNEED)
        };
        if rc != 0 {
            return Err(SandboxSysError::JailFailed(format!(
                "posix_fadvise(POSIX_FADV_DONTNEED) failed: errno {rc}"
            )));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (offset, len);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flush_and_drop_page_cache_rejects_offset_len_overflow() -> Result<(), std::io::Error> {
        let path =
            std::env::temp_dir().join(format!("srx-mem-overflow-{}.tmp", std::process::id()));
        let file = std::fs::File::create(&path)?;
        let res = flush_and_drop_page_cache(&file, u64::MAX, 1);
        drop(file);
        let _ = std::fs::remove_file(&path);
        assert!(res.is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn mapped_weight_file_rejects_traversal_and_symlink_parent() -> Result<(), std::io::Error> {
        assert!(MappedWeightFile::open_readonly(Path::new("/tmp/../weights.bin")).is_err());

        let base = std::env::temp_dir().join(format!("srx-mmap-sym-{}", std::process::id()));
        let real = base.join("real");
        let link = base.join("link");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&real)?;
        std::fs::write(real.join("w.bin"), b"weights")?;
        std::os::unix::fs::symlink(&real, &link)?;

        let res = MappedWeightFile::open_readonly(&link.join("w.bin"));
        assert!(res.is_err());

        let nested = real.join("nested");
        std::fs::create_dir_all(&nested)?;
        std::fs::write(nested.join("w2.bin"), b"weights2")?;
        assert!(MappedWeightFile::open_readonly(&link.join("nested").join("w2.bin")).is_err());

        assert!(MappedWeightFile::open_readonly(Path::new("/tmp/bad\u{E0041}.bin")).is_err());
        assert!(MappedWeightFile::open_readonly(Path::new("/tmp/bad\u{200B}.bin")).is_err());

        use std::os::unix::fs::PermissionsExt;
        let ww = real.join("world_writable.bin");
        std::fs::write(&ww, b"weights3")?;
        std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o646))?;
        assert!(MappedWeightFile::open_readonly(&ww).is_err());

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }
}
