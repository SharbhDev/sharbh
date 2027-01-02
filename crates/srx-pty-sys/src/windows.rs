//! Clean-room Windows ConPTY and nested Job Object support.

use crate::{PtySysError, SpawnPtyRequest, validate_windows_batch_args};
use std::fs::File;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTUPINFOEXW,
    UpdateProcThreadAttribute,
};

/// Handle to one Windows ConPTY session and nested Job Object.
pub struct SpawnedPty {
    pub pid: u32,
    pub pgid: i32,
    pub input: File,
    pub output: File,
    hpc: HPCON,
    job: OwnedHandle,
    process: OwnedHandle,
}

#[test]
fn spawned_pty_can_move_to_a_daemon_worker() {
    fn assert_send<T: Send>() {}
    assert_send::<SpawnedPty>();
}

impl SpawnedPty {
    /// Resizes the ConPTY viewport.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), PtySysError> {
        if cols == 0 || rows == 0 {
            return Err(PtySysError::Io(
                "PTY dimensions must be non-zero".to_owned(),
            ));
        }
        let size = COORD {
            X: i16::try_from(cols).unwrap_or(i16::MAX),
            Y: i16::try_from(rows).unwrap_or(i16::MAX),
        };
        let hr = {
            #[allow(unsafe_code)]
            // SAFETY: `self.hpc` is an active owned pseudoconsole handle.
            unsafe {
                ResizePseudoConsole(self.hpc, size)
            }
        };
        if hr != 0 {
            return Err(PtySysError::Io(format!(
                "ResizePseudoConsole failed: 0x{hr:x}"
            )));
        }
        Ok(())
    }

    /// Queries the first active process ID inside the nested Job Object.
    pub fn foreground_pid(&self) -> Result<u32, PtySysError> {
        let mut list = JOBOBJECT_BASIC_PROCESS_ID_LIST {
            NumberOfAssignedProcesses: 0,
            NumberOfProcessIdsInList: 0,
            ProcessIdList: [0; 1],
        };
        let mut ret_len: u32 = 0;
        let ok = {
            #[allow(unsafe_code)]
            // SAFETY: `self.job` is a valid Job Object handle and `list` is initialized writable memory.
            unsafe {
                QueryInformationJobObject(
                    self.job.as_raw_handle(),
                    JobObjectBasicProcessIdList,
                    (&mut list as *mut JOBOBJECT_BASIC_PROCESS_ID_LIST).cast(),
                    std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() as u32,
                    &mut ret_len,
                )
            }
        };
        if ok == 0 || list.NumberOfProcessIdsInList == 0 {
            return Err(PtySysError::Io(
                "QueryInformationJobObject failed or returned no processes".to_owned(),
            ));
        }
        let pid = list.ProcessIdList[0];
        u32::try_from(pid).map_err(|_| PtySysError::Io("invalid job pid".to_owned()))
    }

    /// Terminates the nested Job Object and closes the pseudoconsole on a worker thread.
    pub fn terminate_and_close(self) -> Result<(), PtySysError> {
        drop(self);
        Ok(())
    }

    /// Returns the exit code if the child already exited.
    pub fn try_wait(&mut self) -> Result<Option<i32>, PtySysError> {
        wait_process(self.process.as_raw_handle(), 0)
    }

    /// Waits for the child to exit and returns the exit code.
    pub fn wait(&mut self) -> Result<i32, PtySysError> {
        wait_process(self.process.as_raw_handle(), u32::MAX)?
            .ok_or_else(|| PtySysError::Io("ConPTY wait returned without an exit code".to_owned()))
    }

    fn close_handles(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: The job remains open through this call. OwnedHandle closes it on drop.
        unsafe {
            TerminateJobObject(self.job.as_raw_handle(), 1);
        }
        if self.hpc != 0 {
            let hpc = self.hpc;
            self.hpc = 0;
            let _ = std::thread::spawn(move || {
                #[allow(unsafe_code)]
                // SAFETY: Closing `HPCON` on a dedicated worker avoids draining deadlocks.
                unsafe {
                    ClosePseudoConsole(hpc);
                }
            })
            .join();
        }
    }
}

fn wait_process(process: HANDLE, timeout_ms: u32) -> Result<Option<i32>, PtySysError> {
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    if process.is_null() || process == INVALID_HANDLE_VALUE {
        return Err(PtySysError::Io(
            "ConPTY process handle is invalid".to_owned(),
        ));
    }
    let wait = {
        #[allow(unsafe_code)]
        // SAFETY: `process` is an owned valid process handle.
        unsafe {
            WaitForSingleObject(process, timeout_ms)
        }
    };
    if wait == WAIT_TIMEOUT {
        return Ok(None);
    }
    if wait != WAIT_OBJECT_0 {
        return Err(PtySysError::Io("WaitForSingleObject failed".to_owned()));
    }
    let mut code: u32 = 0;
    let ok = {
        #[allow(unsafe_code)]
        // SAFETY: `process` is signaled and `code` is writable stack storage.
        unsafe {
            GetExitCodeProcess(process, &mut code)
        }
    };
    if ok == 0 {
        return Err(PtySysError::Io("GetExitCodeProcess failed".to_owned()));
    }
    Ok(Some(i32::try_from(code).unwrap_or(-1)))
}

impl Drop for SpawnedPty {
    fn drop(&mut self) {
        self.close_handles();
    }
}

/// Creates a nested Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub fn create_nested_kill_on_close_job() -> Result<HANDLE, PtySysError> {
    let job = {
        #[allow(unsafe_code)]
        // SAFETY: Creating an anonymous Job Object with null attributes performs no global mutation.
        unsafe {
            CreateJobObjectW(std::ptr::null(), std::ptr::null())
        }
    };
    if job.is_null() || job == INVALID_HANDLE_VALUE {
        return Err(PtySysError::Io("CreateJobObjectW failed".to_owned()));
    }
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = {
        #[allow(unsafe_code)]
        // SAFETY: All-zero initialization is valid for this Win32 POD struct.
        unsafe {
            std::mem::zeroed()
        }
    };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = {
        #[allow(unsafe_code)]
        // SAFETY: `job` is valid and `info` has the exact struct size expected by the API.
        unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
    };
    if ok == 0 {
        {
            #[allow(unsafe_code)]
            // SAFETY: `job` is owned and must be closed on failure.
            unsafe {
                CloseHandle(job);
            }
        }
        return Err(PtySysError::Io("SetInformationJobObject failed".to_owned()));
    }
    Ok(job)
}

/// Creates a ConPTY pseudoconsole over caller-supplied anonymous pipe handles.
///
/// # Safety
///
/// `input_read` and `output_write` must be valid Win32 pipe handles owned by the caller.
#[allow(unsafe_code)]
pub unsafe fn create_conpty_handle(
    cols: u16,
    rows: u16,
    input_read: HANDLE,
    output_write: HANDLE,
) -> Result<HPCON, PtySysError> {
    if input_read.is_null()
        || input_read == INVALID_HANDLE_VALUE
        || output_write.is_null()
        || output_write == INVALID_HANDLE_VALUE
    {
        return Err(PtySysError::Io(
            "ConPTY pipe handles must be valid".to_owned(),
        ));
    }
    if cols == 0 || rows == 0 {
        return Err(PtySysError::Io(
            "PTY dimensions must be non-zero".to_owned(),
        ));
    }
    let size = COORD {
        X: i16::try_from(cols).unwrap_or(i16::MAX),
        Y: i16::try_from(rows).unwrap_or(i16::MAX),
    };
    let mut hpc: HPCON = 0;
    // SAFETY: Pipe handles and `hpc` output pointer are valid for the duration of the call.
    let hr = unsafe { CreatePseudoConsole(size, input_read, output_write, 0, &mut hpc) };
    if hr != 0 || hpc == 0 {
        return Err(PtySysError::Io(format!(
            "CreatePseudoConsole failed: 0x{hr:x}"
        )));
    }
    Ok(hpc)
}

fn to_wide(raw: &str) -> Vec<u16> {
    raw.encode_utf16().chain(std::iter::once(0)).collect()
}

fn close_raw(handle: HANDLE) {
    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        #[allow(unsafe_code)]
        // SAFETY: `handle` is an owned Win32 handle closed exactly once on this path.
        unsafe {
            CloseHandle(handle);
        }
    }
}

/// Validates batch arguments and launches a ConPTY child.
pub fn spawn_pty(req: &SpawnPtyRequest) -> Result<SpawnedPty, PtySysError> {
    if req.cols == 0 || req.rows == 0 {
        return Err(PtySysError::Io(
            "PTY dimensions must be non-zero".to_owned(),
        ));
    }
    if req.program.is_empty()
        || req
            .program
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_or_invisible(c))
    {
        return Err(PtySysError::Io("invalid PTY program name".to_owned()));
    }
    if req.args.len() > crate::MAX_PTY_ARGS {
        return Err(PtySysError::Io("PTY args exceed MAX_PTY_ARGS".to_owned()));
    }
    if req.args.iter().any(|a| a.contains('\0')) {
        return Err(PtySysError::Io("PTY argument contains NUL byte".to_owned()));
    }
    if req.cwd.is_empty()
        || req
            .cwd
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_or_invisible(c))
    {
        return Err(PtySysError::Io("invalid PTY cwd".to_owned()));
    }
    if req.env.len() > crate::MAX_PTY_ENV {
        return Err(PtySysError::Io("PTY env exceeds MAX_PTY_ENV".to_owned()));
    }
    if req.env.iter().any(|(k, v)| {
        k.is_empty()
            || k.len() > 256
            || k.contains(['=', '\0'])
            || k.chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::is_bidi_or_invisible(c))
            || v.contains('\0')
    }) {
        return Err(PtySysError::Io("invalid PTY environment entry".to_owned()));
    }
    validate_windows_batch_args(&req.program, &req.args)?;
    let job = create_nested_kill_on_close_job()?;

    let mut input_read: HANDLE = std::ptr::null_mut();
    let mut input_write: HANDLE = std::ptr::null_mut();
    let mut output_read: HANDLE = std::ptr::null_mut();
    let mut output_write: HANDLE = std::ptr::null_mut();
    let pipe_ok = {
        #[allow(unsafe_code)]
        // SAFETY: Output pointers receive owned anonymous pipe handles on success.
        unsafe {
            CreatePipe(&mut input_read, &mut input_write, std::ptr::null(), 0) != 0
                && CreatePipe(&mut output_read, &mut output_write, std::ptr::null(), 0) != 0
        }
    };
    if !pipe_ok {
        close_raw(input_read);
        close_raw(input_write);
        close_raw(output_read);
        close_raw(output_write);
        close_raw(job);
        return Err(PtySysError::Io("CreatePipe failed".to_owned()));
    }
    #[allow(unsafe_code)]
    // SAFETY: Parent-side pipe handles must not inherit into the child.
    unsafe {
        SetHandleInformation(input_write, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(output_read, HANDLE_FLAG_INHERIT, 0);
    }

    let hpc = {
        #[allow(unsafe_code)]
        // SAFETY: Pipe handles are valid owned handles created above.
        unsafe {
            create_conpty_handle(req.cols, req.rows, input_read, output_write)
        }
    };
    close_raw(input_read);
    close_raw(output_write);
    let hpc = match hpc {
        Ok(hpc) => hpc,
        Err(err) => {
            close_raw(input_write);
            close_raw(output_read);
            close_raw(job);
            return Err(err);
        }
    };

    let mut attr_size: usize = 0;
    #[allow(unsafe_code)]
    // SAFETY: First call queries the required attribute-list size.
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
    }
    let mut attr_buf = vec![0u8; attr_size];
    let attr_list = attr_buf.as_mut_ptr().cast();
    let init_ok = {
        #[allow(unsafe_code)]
        // SAFETY: `attr_buf` is allocated to `attr_size` bytes.
        unsafe {
            InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size)
        }
    };
    if init_ok == 0 {
        close_raw(input_write);
        close_raw(output_read);
        close_raw(job);
        return Err(PtySysError::Io(
            "InitializeProcThreadAttributeList failed".to_owned(),
        ));
    }
    let update_ok = {
        #[allow(unsafe_code)]
        // SAFETY: `attr_list` is initialized and `hpc` is a valid pseudoconsole.
        unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                hpc as *mut _,
                std::mem::size_of::<HPCON>(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        }
    };
    if update_ok == 0 {
        #[allow(unsafe_code)]
        // SAFETY: `attr_list` was initialized above.
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
        }
        close_raw(input_write);
        close_raw(output_read);
        close_raw(job);
        return Err(PtySysError::Io(
            "UpdateProcThreadAttribute failed".to_owned(),
        ));
    }

    let mut cmdline = req.program.clone();
    for arg in &req.args {
        cmdline.push(' ');
        cmdline.push_str(arg);
    }
    let mut cmdline_w = to_wide(&cmdline);
    let cwd_w = to_wide(&req.cwd);
    let mut env_block: Vec<u16> = Vec::new();
    for (k, v) in &req.env {
        env_block.extend(format!("{k}={v}").encode_utf16());
        env_block.push(0);
    }
    env_block.push(0);

    let mut si: STARTUPINFOEXW = {
        #[allow(unsafe_code)]
        // SAFETY: All-zero initialization is valid before setting required STARTUPINFO fields.
        unsafe {
            std::mem::zeroed()
        }
    };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.lpAttributeList = attr_list;
    let mut pi: PROCESS_INFORMATION = {
        #[allow(unsafe_code)]
        // SAFETY: All-zero initialization is valid for PROCESS_INFORMATION output.
        unsafe {
            std::mem::zeroed()
        }
    };
    let created = {
        #[allow(unsafe_code)]
        // SAFETY: Command line, cwd, environment, and attribute list stay alive across the call.
        unsafe {
            CreateProcessW(
                std::ptr::null(),
                cmdline_w.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_mut_ptr().cast(),
                cwd_w.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            )
        }
    };
    #[allow(unsafe_code)]
    // SAFETY: `attr_list` was initialized above.
    unsafe {
        DeleteProcThreadAttributeList(attr_list);
    }
    if created == 0 {
        close_raw(input_write);
        close_raw(output_read);
        close_raw(job);
        return Err(PtySysError::Io("CreateProcessW failed".to_owned()));
    }
    close_raw(pi.hThread);
    let assign_ok = {
        #[allow(unsafe_code)]
        // SAFETY: `job` and `pi.hProcess` are valid owned handles.
        unsafe {
            AssignProcessToJobObject(job, pi.hProcess)
        }
    };
    if assign_ok == 0 {
        close_raw(pi.hProcess);
        close_raw(input_write);
        close_raw(output_read);
        close_raw(job);
        return Err(PtySysError::Io(
            "AssignProcessToJobObject failed".to_owned(),
        ));
    }

    #[allow(unsafe_code)]
    // SAFETY: Parent pipe handles transfer into owned File wrappers.
    let input = unsafe { File::from_raw_handle(input_write as _) };
    #[allow(unsafe_code)]
    // SAFETY: Parent pipe handles transfer into owned File wrappers.
    let output = unsafe { File::from_raw_handle(output_read as _) };
    #[allow(unsafe_code)]
    // SAFETY: Job creation and process assignment succeeded. No other owner
    // closes either of these handles after this point.
    let (job, process) = unsafe {
        (
            OwnedHandle::from_raw_handle(job),
            OwnedHandle::from_raw_handle(pi.hProcess),
        )
    };

    Ok(SpawnedPty {
        pid: pi.dwProcessId,
        pgid: i32::try_from(pi.dwProcessId).unwrap_or(0),
        input,
        output,
        hpc,
        job,
        process,
    })
}

/// Formats a Windows owner-scoped Named Pipe path for one workspace group.
pub fn format_socket_path(group_hex_16: &str) -> Result<PathBuf, PtySysError> {
    if group_hex_16.len() != 16 || !group_hex_16.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PtySysError::SocketPathTooLong(
            "expected 16 hex characters for socket name".to_owned(),
        ));
    }
    let hex = group_hex_16.to_ascii_lowercase();
    Ok(PathBuf::from(format!(r"\\.\pipe\srx-pty-{hex}")))
}
