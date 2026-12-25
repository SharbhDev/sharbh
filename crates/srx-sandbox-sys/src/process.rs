//! Confined child process launch, Linux jail hook, and tree termination.

use crate::SandboxSysError;
use crate::env::scrub_child_env;
use std::collections::BTreeMap;
use std::time::Duration;

/// Plan describing one OS-confined process execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailPlan {
    pub worktree_root: String,
    pub read_only_mounts: Vec<String>,
    pub writable_dirs: Vec<String>,
    pub command: Vec<String>,
    pub clean_env: BTreeMap<String, String>,
    pub deny_network: bool,
    pub allow_loopback_port: Option<u16>,
    pub allow_loopback_bind: bool,
    pub allow_network_bind: bool,
    pub allow_network_inbound: bool,
    pub allow_udp: bool,
    pub allow_unix_socket_dir: Option<String>,
    pub allow_metal: bool,
    pub metal_cache_dir: Option<String>,
    pub restrict_socket_umask: bool,
    pub stdio_piped: bool,
    pub use_seatbelt_if_available: bool,
}

/// Handle to one launched confined child process tree.
#[derive(Debug)]
pub struct ChildProcessHandle {
    pub pid: u32,
    #[cfg(unix)]
    pub pgid: i32,
    #[cfg(windows)]
    job: Option<std::os::windows::io::OwnedHandle>,
    child: std::process::Child,
}

impl ChildProcessHandle {
    /// Returns the child exit code if the process exited already.
    pub fn try_wait(&mut self) -> Result<Option<i32>, SandboxSysError> {
        self.child
            .try_wait()
            .map(|opt| opt.map(|s| s.code().unwrap_or(-1)))
            .map_err(|e| SandboxSysError::SpawnFailed(e.to_string()))
    }

    /// Waits until the child exits and returns the exit code.
    pub fn wait(&mut self) -> Result<i32, SandboxSysError> {
        self.child
            .wait()
            .map(|s| s.code().unwrap_or(-1))
            .map_err(|e| SandboxSysError::SpawnFailed(e.to_string()))
    }

    /// Takes the piped `stdin` handle if `stdio_piped` was enabled.
    pub fn take_stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.child.stdin.take()
    }

    /// Takes the piped `stdout` handle if `stdio_piped` was enabled.
    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    /// Takes the piped `stderr` handle if `stdio_piped` was enabled.
    pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.stderr.take()
    }
}

fn is_unsafe_path_char(c: char) -> bool {
    c.is_control()
        || matches!(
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
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_jail_path(path: &str, label: &str) -> Result<(), SandboxSysError> {
    if path.trim().is_empty()
        || path.chars().any(is_unsafe_path_char)
        || std::path::Path::new(path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(SandboxSysError::SpawnFailed(format!(
            "{label} is empty, contains control/invisible characters, or traverses '..'"
        )));
    }
    Ok(())
}

/// Validates `.cmd`, `.bat`, `.btm`, `cmd.exe`, and `command.com` arguments against CVE-2024-24576 command injection.
pub fn validate_windows_batch_args(program: &str, args: &[String]) -> Result<(), SandboxSysError> {
    if program.trim().is_empty() || program.chars().any(is_unsafe_path_char) {
        return Err(SandboxSysError::UnsafeBatchArgument(program.to_owned()));
    }
    let unquoted = program.trim().trim_matches('"');
    let basename_raw = unquoted.rsplit(['\\', '/']).next().unwrap_or(unquoted);
    if basename_raw.contains(':') {
        return Err(SandboxSysError::UnsafeBatchArgument(program.to_owned()));
    }
    let trimmed = unquoted
        .trim()
        .trim_end_matches([' ', '.'])
        .to_ascii_lowercase();
    let basename = trimmed.rsplit(['\\', '/']).next().unwrap_or(&trimmed);
    let is_batch = trimmed.ends_with(".cmd")
        || trimmed.ends_with(".bat")
        || trimmed.ends_with(".btm")
        || basename == "cmd"
        || basename == "cmd.exe"
        || basename == "command"
        || basename == "command.com";
    if !is_batch {
        return Ok(());
    }
    for arg in args {
        if arg.chars().any(is_unsafe_path_char)
            || arg.contains(['"', '%', '&', '|', '<', '>', '^', '!', '(', ')', ';'])
        {
            return Err(SandboxSysError::UnsafeBatchArgument(arg.clone()));
        }
    }
    Ok(())
}

/// Spawns a confined child process with cleared environment and isolated process group.
pub fn spawn_confined_process(plan: &JailPlan) -> Result<ChildProcessHandle, SandboxSysError> {
    let Some((program, args)) = plan.command.split_first() else {
        return Err(SandboxSysError::EmptyCommand);
    };
    if program.trim().is_empty() || program.chars().any(is_unsafe_path_char) {
        return Err(SandboxSysError::SpawnFailed("invalid program name".into()));
    }
    if args.iter().any(|a| a.contains('\0')) {
        return Err(SandboxSysError::SpawnFailed(
            "argument contains NUL byte".into(),
        ));
    }
    validate_jail_path(&plan.worktree_root, "worktree_root")?;
    if !std::path::Path::new(&plan.worktree_root).is_dir() {
        return Err(SandboxSysError::SpawnFailed(
            "worktree_root is not an existing directory".into(),
        ));
    }
    for ro in &plan.read_only_mounts {
        validate_jail_path(ro, "read_only_mounts")?;
    }
    for wdir in &plan.writable_dirs {
        validate_jail_path(wdir, "writable_dirs")?;
    }
    if let Some(sock_dir) = &plan.allow_unix_socket_dir {
        validate_jail_path(sock_dir, "allow_unix_socket_dir")?;
    }
    if let Some(cache_dir) = &plan.metal_cache_dir {
        validate_jail_path(cache_dir, "metal_cache_dir")?;
    }
    validate_windows_batch_args(program, args)?;
    let scrubbed = scrub_child_env(&plan.clean_env);

    #[cfg(target_os = "macos")]
    let mut cmd = if plan.use_seatbelt_if_available
        && std::path::Path::new("/usr/bin/sandbox-exec").is_file()
    {
        let profile = crate::sbpl::generate_sbpl_profile(&crate::sbpl::SbplConfig {
            worktree_root: plan.worktree_root.clone(),
            read_only_mounts: plan.read_only_mounts.clone(),
            writable_dirs: plan.writable_dirs.clone(),
            deny_network: plan.deny_network,
            allow_loopback_port: plan.allow_loopback_port,
            allow_loopback_bind: plan.allow_loopback_bind,
            allow_network_bind: plan.allow_network_bind,
            allow_network_inbound: plan.allow_network_inbound,
            allow_udp: plan.allow_udp,
            allow_unix_socket_dir: plan.allow_unix_socket_dir.clone(),
            allow_metal: plan.allow_metal,
            metal_cache_dir: plan.metal_cache_dir.clone(),
        });
        let mut c = std::process::Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile).arg("--").arg(program).args(args);
        c
    } else {
        let mut c = std::process::Command::new(program);
        c.args(args);
        c
    };

    #[cfg(not(target_os = "macos"))]
    let mut cmd = {
        let mut c = std::process::Command::new(program);
        c.args(args);
        c
    };

    cmd.current_dir(&plan.worktree_root);
    cmd.env_clear();
    cmd.envs(&scrubbed);
    if plan.stdio_piped {
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let restrict_umask = plan.restrict_socket_umask;
        // SAFETY: `setpgid(0, 0)` and `umask(0o077)` are async-signal-safe and allocate zero memory.
        #[allow(unsafe_code)]
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if restrict_umask {
                    libc::umask(0o077);
                }
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| SandboxSysError::SpawnFailed(e.to_string()))?;
    let pid = child.id();
    #[cfg(unix)]
    let pgid =
        i32::try_from(pid).map_err(|_| SandboxSysError::SpawnFailed("invalid pid".into()))?;
    #[cfg(unix)]
    if pgid <= 1 {
        return Err(SandboxSysError::SpawnFailed(
            "invalid process group id".into(),
        ));
    }
    #[cfg(windows)]
    let job = match assign_child_kill_on_close_job(&child) {
        Ok(h) => Some(h),
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    #[cfg(not(windows))]
    let _ = &mut child;
    Ok(ChildProcessHandle {
        pid,
        #[cfg(unix)]
        pgid,
        #[cfg(windows)]
        job,
        child,
    })
}

#[cfg(windows)]
fn assign_child_kill_on_close_job(
    child: &std::process::Child,
) -> Result<std::os::windows::io::OwnedHandle, SandboxSysError> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    #[allow(unsafe_code)]
    // SAFETY: Creating an anonymous Job Object with null security attributes and name is valid.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(SandboxSysError::SpawnFailed(format!(
            "CreateJobObjectW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(unsafe_code)]
    // SAFETY: `job` is a non-null owned Win32 Job Object handle returned by `CreateJobObjectW`.
    let handle = unsafe { OwnedHandle::from_raw_handle(job) };
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = {
        #[allow(unsafe_code)]
        // SAFETY: All-zero initialization is valid for this Win32 POD struct.
        unsafe {
            std::mem::zeroed()
        }
    };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let info_len = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
        .map_err(|_| SandboxSysError::SpawnFailed("job info size overflow".into()))?;
    #[allow(unsafe_code)]
    // SAFETY: `info` is properly initialized and `handle` is a valid Job Object handle.
    let set_ok = unsafe {
        SetInformationJobObject(
            handle.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            info_len,
        )
    };
    if set_ok == 0 {
        return Err(SandboxSysError::SpawnFailed(format!(
            "SetInformationJobObject failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(unsafe_code)]
    // SAFETY: `child.as_raw_handle()` is a live process handle owned by `child`.
    let assign_ok =
        unsafe { AssignProcessToJobObject(handle.as_raw_handle(), child.as_raw_handle()) };
    if assign_ok == 0 {
        return Err(SandboxSysError::SpawnFailed(format!(
            "AssignProcessToJobObject failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(handle)
}

/// Terminates a spawned process group using graceful `SIGTERM` then `SIGKILL`.
pub fn terminate_process_group(
    handle: &mut ChildProcessHandle,
    grace: Duration,
) -> Result<(), SandboxSysError> {
    #[cfg(unix)]
    {
        if handle.pgid <= 1 {
            return Err(SandboxSysError::SpawnFailed(
                "invalid process group id".into(),
            ));
        }
        if handle.try_wait()?.is_some() {
            return Ok(());
        }
        let _ = {
            #[allow(unsafe_code)]
            // SAFETY: Negative pgid targets the isolated child process group created in `pre_exec`.
            unsafe {
                libc::kill(-handle.pgid, libc::SIGTERM)
            }
        };
        let start = std::time::Instant::now();
        let total_deadline = start + Duration::from_secs(5);
        let max_grace = Duration::from_secs(5).saturating_sub(Duration::from_millis(250));
        let deadline = start + grace.min(max_grace);
        while std::time::Instant::now() < deadline {
            if handle.try_wait()?.is_some() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if handle.try_wait()?.is_some() {
            return Ok(());
        }
        let _ = {
            #[allow(unsafe_code)]
            // SAFETY: Negative pgid targets the isolated child process group created in `pre_exec`.
            unsafe {
                libc::kill(-handle.pgid, libc::SIGKILL)
            }
        };
        while std::time::Instant::now() < total_deadline {
            if handle.try_wait()?.is_some() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if handle.try_wait()?.is_some() {
            return Ok(());
        }
        Err(SandboxSysError::SpawnFailed("reap timeout".into()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let _ = grace;
        if let Some(job) = &handle.job {
            #[allow(unsafe_code)]
            // SAFETY: `job` is a valid owned Job Object handle assigned to the child tree.
            let _ = unsafe {
                windows_sys::Win32::System::JobObjects::TerminateJobObject(job.as_raw_handle(), 1)
            };
        }
        let _ = handle.child.kill();
        let _ = handle.wait();
        Ok(())
    }
}

/// Applies Linux Landlock and `seccompiler` BPF restrictions in the current process.
///
/// Intended exclusively for the single-threaded `srx-jail` helper right before `exec`.
#[cfg(all(target_os = "linux", feature = "jail"))]
pub fn apply_linux_jail_in_current_process(plan: &JailPlan) -> Result<(), SandboxSysError> {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
        Ruleset, RulesetAttr, RulesetCreatedAttr,
    };
    use std::path::Path;

    if plan.restrict_socket_umask {
        // SAFETY: `umask(0o077)` is async-signal-safe and restricts created sockets/files to the owner.
        #[allow(unsafe_code)]
        unsafe {
            libc::umask(0o077);
        }
    }

    let abi = ABI::V5;
    let mut builder = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| SandboxSysError::JailFailed(format!("landlock handle_access: {e}")))?;
    if plan.deny_network {
        if !crate::probe::probe_host_sandbox()
            .landlock_abi
            .is_some_and(|v| v >= 4)
        {
            return Err(SandboxSysError::JailFailed(
                "strict network denial requires Landlock ABI >= 4".into(),
            ));
        }
        builder = builder
            .handle_access(AccessNet::from_all(abi))
            .map_err(|e| SandboxSysError::JailFailed(format!("landlock handle_net: {e}")))?;
    }
    let mut ruleset = builder
        .create()
        .map_err(|e| SandboxSysError::JailFailed(format!("landlock create: {e}")))?;

    if plan.deny_network {
        if plan.allow_loopback_port == Some(0) {
            return Err(SandboxSysError::JailFailed(
                "allow_loopback_port must be > 0".into(),
            ));
        }
        if let Some(port) = plan.allow_loopback_port {
            ruleset = ruleset
                .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                .map_err(|e| {
                    SandboxSysError::JailFailed(format!("landlock net port {port}: {e}"))
                })?;
        }
        if plan.allow_loopback_bind {
            ruleset = ruleset
                .add_rule(NetPort::new(0, AccessNet::BindTcp))
                .map_err(|e| SandboxSysError::JailFailed(format!("landlock bind port 0: {e}")))?;
        }
    }

    if let Some(sock_dir) = &plan.allow_unix_socket_dir
        && Path::new(sock_dir).exists()
    {
        let fd = PathFd::new(sock_dir)
            .map_err(|e| SandboxSysError::JailFailed(format!("landlock sock_dir fd: {e}")))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, AccessFs::from_all(abi)))
            .map_err(|e| SandboxSysError::JailFailed(format!("landlock sock_dir rule: {e}")))?;
    }

    for ro in ["/usr", "/bin", "/lib", "/lib64", "/etc", "/dev/null"] {
        if Path::new(ro).exists() {
            let fd = PathFd::new(ro)
                .map_err(|e| SandboxSysError::JailFailed(format!("landlock fd {ro}: {e}")))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, AccessFs::from_read(abi)))
                .map_err(|e| SandboxSysError::JailFailed(format!("landlock ro {ro}: {e}")))?;
        }
    }

    let wt_fd = PathFd::new(&plan.worktree_root)
        .map_err(|e| SandboxSysError::JailFailed(format!("landlock worktree fd: {e}")))?;
    let wt_access = if plan.writable_dirs.is_empty() {
        AccessFs::from_all(abi)
    } else {
        AccessFs::from_read(abi)
    };
    ruleset = ruleset
        .add_rule(PathBeneath::new(wt_fd, wt_access))
        .map_err(|e| SandboxSysError::JailFailed(format!("landlock worktree rule: {e}")))?;

    for wdir in &plan.writable_dirs {
        if Path::new(wdir).exists() {
            let fd = PathFd::new(wdir).map_err(|e| {
                SandboxSysError::JailFailed(format!("landlock writable_dir fd: {e}"))
            })?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, AccessFs::from_all(abi)))
                .map_err(|e| {
                    SandboxSysError::JailFailed(format!("landlock writable_dir rule: {e}"))
                })?;
        }
    }

    for ro in &plan.read_only_mounts {
        if Path::new(ro).exists() {
            let fd = PathFd::new(ro)
                .map_err(|e| SandboxSysError::JailFailed(format!("landlock mount fd: {e}")))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, AccessFs::from_read(abi)))
                .map_err(|e| SandboxSysError::JailFailed(format!("landlock mount rule: {e}")))?;
        }
    }

    let status = ruleset
        .restrict_self()
        .map_err(|e| SandboxSysError::JailFailed(format!("landlock restrict_self: {e}")))?;
    if status.ruleset == landlock::RulesetStatus::NotEnforced {
        return Err(SandboxSysError::JailFailed(
            "landlock ruleset not enforced by kernel".into(),
        ));
    }

    let nnp_rc = {
        #[allow(unsafe_code)]
        // SAFETY: PR_SET_NO_NEW_PRIVS takes constant integer arguments and cannot cause UB.
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        }
    };
    if nnp_rc != 0 {
        return Err(SandboxSysError::JailFailed(format!(
            "prctl PR_SET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    apply_seccomp_filter(plan.allow_udp)?;
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "jail"))]
fn apply_seccomp_filter(allow_udp: bool) -> Result<(), SandboxSysError> {
    use seccompiler::{
        BpfMap, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch, apply_filter,
    };
    use std::collections::BTreeMap;

    let arch = if cfg!(target_arch = "x86_64") {
        TargetArch::x86_64
    } else if cfg!(target_arch = "aarch64") {
        TargetArch::aarch64
    } else {
        return Err(SandboxSysError::JailFailed(
            "unsupported Linux architecture for seccompiler".to_owned(),
        ));
    };

    let mut rules = BTreeMap::new();
    for nr in [
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_bpf,
        libc::SYS_userfaultfd,
        libc::SYS_ptrace,
        libc::SYS_keyctl,
        libc::SYS_kexec_load,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_perf_event_open,
        libc::SYS_open_by_handle_at,
    ] {
        rules.insert(nr, vec![]);
    }

    // Block TIOCSTI (0x5412) and TIOCLINUX (0x541C) terminal input injection via ioctl.
    let tiocsti_cond = SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, 0x5412)
        .map_err(|e| SandboxSysError::JailFailed(format!("seccomp tiocsti cond: {e}")))?;
    let tiocsti_rule = SeccompRule::new(vec![tiocsti_cond])
        .map_err(|e| SandboxSysError::JailFailed(format!("seccomp tiocsti rule: {e}")))?;
    let tioclinux_cond =
        SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, 0x541C)
            .map_err(|e| SandboxSysError::JailFailed(format!("seccomp tioclinux cond: {e}")))?;
    let tioclinux_rule = SeccompRule::new(vec![tioclinux_cond])
        .map_err(|e| SandboxSysError::JailFailed(format!("seccomp tioclinux rule: {e}")))?;
    rules.insert(libc::SYS_ioctl, vec![tiocsti_rule, tioclinux_rule]);

    // Block raw packet sockets (AF_PACKET) and SOCK_RAW on every jailed process;
    // block IPv4/IPv6 SOCK_DGRAM strictly when `allow_udp` is false so QUIC/iroh profiles work.
    let af_packet_cond = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::AF_PACKET as u64,
    )
    .map_err(|e| SandboxSysError::JailFailed(format!("seccomp af_packet cond: {e}")))?;
    let af_packet_rule = SeccompRule::new(vec![af_packet_cond])
        .map_err(|e| SandboxSysError::JailFailed(format!("seccomp af_packet rule: {e}")))?;
    let sock_raw_cond = SeccompCondition::new(
        1,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(0xF),
        libc::SOCK_RAW as u64,
    )
    .map_err(|e| SandboxSysError::JailFailed(format!("seccomp sock_raw cond: {e}")))?;
    let sock_raw_rule = SeccompRule::new(vec![sock_raw_cond])
        .map_err(|e| SandboxSysError::JailFailed(format!("seccomp sock_raw rule: {e}")))?;
    let mut socket_rules = vec![af_packet_rule, sock_raw_rule];
    if !allow_udp {
        for domain in [libc::AF_INET as u64, libc::AF_INET6 as u64] {
            let domain_cond =
                SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, domain)
                    .map_err(|e| {
                        SandboxSysError::JailFailed(format!("seccomp udp domain cond: {e}"))
                    })?;
            let dgram_cond = SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(0xF),
                libc::SOCK_DGRAM as u64,
            )
            .map_err(|e| SandboxSysError::JailFailed(format!("seccomp udp dgram cond: {e}")))?;
            let rule = SeccompRule::new(vec![domain_cond, dgram_cond])
                .map_err(|e| SandboxSysError::JailFailed(format!("seccomp udp rule: {e}")))?;
            socket_rules.push(rule);
        }
    }
    rules.insert(libc::SYS_socket, socket_rules);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(|e| SandboxSysError::JailFailed(format!("seccomp filter build: {e}")))?;
    let bpf: BpfMap = BpfMap::from([(
        "srx_jail".to_owned(),
        filter
            .try_into()
            .map_err(|e| SandboxSysError::JailFailed(format!("seccomp compile: {e}")))?,
    )]);
    if let Some(program) = bpf.get("srx_jail") {
        apply_filter(program)
            .map_err(|e| SandboxSysError::JailFailed(format!("seccomp apply: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod process_hardening_tests {
    use super::*;

    #[test]
    fn batch_validator_blocks_ads_quoted_batch_and_unicode_controls() {
        assert!(validate_windows_batch_args("tool.bat::$DATA", &["ok".to_owned()]).is_err());
        assert!(validate_windows_batch_args("cmd.exe:stream", &["ok".to_owned()]).is_err());
        assert!(validate_windows_batch_args("\"tool.bat\"", &["a&b".to_owned()]).is_err());
        assert!(validate_windows_batch_args("command", &["a|b".to_owned()]).is_err());
        assert!(validate_windows_batch_args("tool.bat", &["a\u{2028}b".to_owned()]).is_err());
        assert!(validate_windows_batch_args("tool\u{202E}.exe", &[]).is_err());
    }

    #[test]
    fn validate_jail_path_rejects_traversal_and_control_injection() {
        assert!(validate_jail_path("", "worktree_root").is_err());
        assert!(validate_jail_path("/tmp/../etc", "worktree_root").is_err());
        assert!(validate_jail_path("/tmp/ws\n(allow default)", "worktree_root").is_err());
        assert!(validate_jail_path("/tmp/ws\u{202E}", "writable_dirs").is_err());
        assert!(validate_jail_path("/tmp/ws", "worktree_root").is_ok());
    }
}
