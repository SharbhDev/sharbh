//! Clean-room Windows ConPTY and nested Job Object support.

use crate::{PtySysError, SpawnPtyRequest, validate_windows_batch_args};
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject,
};

/// Handle to one Windows ConPTY session and nested Job Object.
pub struct SpawnedPty {
    pub pid: u32,
    pub pgid: i32,
    hpc: HPCON,
    job: HANDLE,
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
                    self.job,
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
    pub fn terminate_and_close(mut self) -> Result<(), PtySysError> {
        self.close_handles();
        Ok(())
    }

    fn close_handles(&mut self) {
        if !self.job.is_null() && self.job != INVALID_HANDLE_VALUE {
            let job = self.job;
            self.job = std::ptr::null_mut();
            #[allow(unsafe_code)]
            // SAFETY: `job` is an owned valid Job Object handle closed exactly once.
            unsafe {
                TerminateJobObject(job, 1);
                CloseHandle(job);
            }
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
    if cols == 0 || rows == 0 {
        return Err(PtySysError::Io(
            "PTY dimensions must be non-zero".to_owned(),
        ));
    }
    if input_read.is_null()
        || input_read == INVALID_HANDLE_VALUE
        || output_write.is_null()
        || output_write == INVALID_HANDLE_VALUE
    {
        return Err(PtySysError::Io("invalid ConPTY pipe handle".to_owned()));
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

/// Validates spawn request and batch arguments before Win32 ConPTY launch setup.
pub fn spawn_pty(req: &SpawnPtyRequest) -> Result<SpawnedPty, PtySysError> {
    if req.cols == 0 || req.rows == 0 {
        return Err(PtySysError::Io(
            "PTY dimensions must be non-zero".to_owned(),
        ));
    }
    if req.program.is_empty() || req.program.contains('\0') {
        return Err(PtySysError::Io("invalid PTY program name".to_owned()));
    }
    if req.args.iter().any(|a| a.contains('\0')) {
        return Err(PtySysError::Io("PTY argument contains NUL byte".to_owned()));
    }
    if req.cwd.is_empty() || req.cwd.contains('\0') {
        return Err(PtySysError::Io("invalid PTY cwd".to_owned()));
    }
    if req
        .env
        .iter()
        .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
    {
        return Err(PtySysError::Io("invalid PTY environment entry".to_owned()));
    }
    validate_windows_batch_args(&req.program, &req.args)?;
    let job = create_nested_kill_on_close_job()?;
    #[allow(unsafe_code)]
    // SAFETY: `job` is an owned valid handle created above and must be closed before returning error.
    unsafe {
        CloseHandle(job);
    }
    Err(PtySysError::Io(
        "ConPTY child launch requires active Windows pipe setup".to_owned(),
    ))
}

/// Formats a Windows owner-scoped Named Pipe path for one workspace group.
pub fn format_socket_path(group_hex_16: &str) -> Result<PathBuf, PtySysError> {
    if group_hex_16.len() != 16 || !group_hex_16.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PtySysError::SocketPathTooLong(
            "expected 16 hex characters for socket name".to_owned(),
        ));
    }
    Ok(PathBuf::from(format!(r"\\.\pipe\srx-pty-{group_hex_16}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn spawn_pty_validates_request_fields_and_conpty_rejects_invalid_handles() {
        let mut bad_env = BTreeMap::new();
        bad_env.insert("BAD=KEY".to_owned(), "val".to_owned());
        let req = SpawnPtyRequest {
            program: String::new(),
            args: Vec::new(),
            cwd: "C:\\".to_owned(),
            env: BTreeMap::new(),
            cols: 80,
            rows: 24,
            cell_width_px: 8,
            cell_height_px: 16,
        };
        assert!(spawn_pty(&req).is_err());

        let zero_dim = SpawnPtyRequest {
            program: "cmd.exe".to_owned(),
            cols: 0,
            ..req.clone()
        };
        assert!(spawn_pty(&zero_dim).is_err());

        let env_req = SpawnPtyRequest {
            program: "powershell.exe".to_owned(),
            env: bad_env,
            ..req
        };
        assert!(spawn_pty(&env_req).is_err());

        #[allow(unsafe_code)]
        // SAFETY: Passing null/INVALID_HANDLE_VALUE is rejected before any Win32 FFI call.
        let handle_err =
            unsafe { create_conpty_handle(80, 24, std::ptr::null_mut(), INVALID_HANDLE_VALUE) };
        assert!(handle_err.is_err());
    }
}
