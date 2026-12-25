//! Live OS PTY session manager inside `srxd` backed by `srx-pty-sys` (zero `unsafe`).

use crate::DaemonError;
use srx_proto::{
    LiveSessionInfo, SessionKillReq, SessionReadReq, SessionReadResp, SessionResizeReq,
    SessionSpawnReq, SessionWriteReq,
};
use srx_sys::{OsClock, SystemClock};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Maximum buffered scrollback bytes retained per live PTY session (`4 MiB`).
const MAX_RING_BYTES: usize = 4 * 1024 * 1024;
/// Default max bytes returned by one `CMD_SESSION_READ` poll (`64 KiB`).
const DEFAULT_READ_BYTES: usize = 64 * 1024;
/// Maximum live PTY sessions tracked concurrently by `srxd`.
pub const MAX_LIVE_SESSIONS: usize = 64;
/// Maximum argument count accepted when spawning a PTY session.
pub const MAX_PTY_ARGS: usize = 256;
/// Maximum byte length accepted for a PTY program path.
pub const MAX_PTY_PROGRAM_BYTES: usize = 4_096;
/// Maximum byte length accepted for a PTY working directory path.
pub const MAX_PTY_CWD_BYTES: usize = 4_096;
/// Maximum byte length accepted for one PTY argument (`16 KiB`).
pub const MAX_PTY_ARG_BYTES: usize = 16 * 1024;
/// Maximum combined byte length accepted across all PTY arguments (`64 KiB`).
pub const MAX_PTY_TOTAL_ARG_BYTES: usize = 64 * 1024;
/// Maximum byte length accepted per `CMD_SESSION_WRITE` call (`1 MiB`).
pub const MAX_PTY_WRITE_BYTES: usize = 1024 * 1024;

fn is_invisible_format(c: char) -> bool {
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
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn validate_session_id(session_id: &str) -> Result<(), DaemonError> {
    if session_id.is_empty()
        || session_id.len() > 128
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(DaemonError::BadRequest(
            "session_id must be 1..=128 ASCII identifier characters".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Default)]
#[cfg_attr(not(unix), allow(dead_code))]
struct SessionBuffer {
    chunks: VecDeque<(u64, Vec<u8>)>,
    total_bytes: usize,
    next_seq: u64,
    alive: bool,
    exit_code: Option<i32>,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl SessionBuffer {
    fn push(&mut self, bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(bytes.len());
        self.chunks.push_back((seq, bytes));
        while self.total_bytes > MAX_RING_BYTES {
            let Some((_, oldest)) = self.chunks.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(oldest.len());
        }
    }

    fn read_after(&self, after_seq: u64, max_bytes: usize) -> (u64, Vec<u8>) {
        let mut out = Vec::new();
        let mut cursor = after_seq;
        for (seq, bytes) in &self.chunks {
            if *seq < after_seq {
                continue;
            }
            if !out.is_empty() && out.len().saturating_add(bytes.len()) > max_bytes {
                break;
            }
            out.extend_from_slice(bytes);
            cursor = seq.saturating_add(1);
        }
        (cursor, out)
    }
}

struct ManagedPty {
    info: LiveSessionInfo,
    buffer: Arc<Mutex<SessionBuffer>>,
    #[cfg(unix)]
    writer: std::fs::File,
    #[cfg(unix)]
    pgid: i32,
}

/// Manages live interactive PTY child sessions across client disconnects.
#[derive(Default)]
pub struct LivePtyManager {
    sessions: Mutex<BTreeMap<String, ManagedPty>>,
}

impl LivePtyManager {
    /// Creates an empty live PTY session manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawns a real OS PTY child process and begins buffering output chunks.
    pub fn spawn(
        &self,
        req: &SessionSpawnReq,
        default_cwd: &str,
    ) -> Result<LiveSessionInfo, DaemonError> {
        let cols = req.cols.unwrap_or(100).clamp(20, 400);
        let rows = req.rows.unwrap_or(30).clamp(5, 200);
        let cwd = req
            .cwd
            .clone()
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| default_cwd.to_owned());
        let program = req
            .program
            .clone()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_owned()));
        if program.trim().is_empty()
            || program.trim() != program
            || program.len() > MAX_PTY_PROGRAM_BYTES
            || program
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(DaemonError::BadRequest(
                "program must be non-empty, <= 4096 bytes, and free of control/invisible characters"
                    .to_owned(),
            ));
        }
        if cwd.trim().is_empty()
            || cwd.len() > MAX_PTY_CWD_BYTES
            || std::path::Path::new(&cwd)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || cwd
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(DaemonError::BadRequest(
                "cwd must be non-empty, <= 4096 bytes, and free of traversal/control/invisible chars"
                    .to_owned(),
            ));
        }
        if let Some(ref wt_id) = req.worktree_id
            && (wt_id.is_empty()
                || wt_id.len() > 128
                || wt_id.trim() != wt_id
                || wt_id
                    .chars()
                    .any(|c| c.is_control() || is_invisible_format(c)))
        {
            return Err(DaemonError::BadRequest(
                "worktree_id must be 1..=128 clean characters".to_owned(),
            ));
        }
        if req.args.len() > MAX_PTY_ARGS {
            return Err(DaemonError::BadRequest(format!(
                "PTY args count {} exceeds cap {MAX_PTY_ARGS}",
                req.args.len()
            )));
        }
        let mut total_arg_bytes = 0usize;
        for arg in &req.args {
            if arg.contains('\0') {
                return Err(DaemonError::BadRequest(
                    "PTY arguments cannot contain NUL".to_owned(),
                ));
            }
            if arg.len() > MAX_PTY_ARG_BYTES {
                return Err(DaemonError::BadRequest(format!(
                    "PTY argument exceeds cap {MAX_PTY_ARG_BYTES} bytes"
                )));
            }
            total_arg_bytes = total_arg_bytes.saturating_add(arg.len());
            if total_arg_bytes > MAX_PTY_TOTAL_ARG_BYTES {
                return Err(DaemonError::BadRequest(format!(
                    "PTY total args size exceeds cap {MAX_PTY_TOTAL_ARG_BYTES} bytes"
                )));
            }
        }
        {
            let guard = self.sessions.lock().map_err(|_| lock_err())?;
            if guard.len() >= MAX_LIVE_SESSIONS {
                return Err(DaemonError::BadRequest(
                    "live PTY session cap reached".to_owned(),
                ));
            }
        }
        let session_id = uuid::Uuid::now_v7().to_string();
        let now_ns = SystemClock.now_ns();

        #[cfg(unix)]
        {
            let mut pty_env = BTreeMap::new();
            for key in ["PATH", "HOME", "USER", "SHELL", "LANG", "LC_ALL"] {
                if let Ok(val) = std::env::var(key) {
                    pty_env.insert(key.to_owned(), val);
                }
            }
            pty_env
                .entry("PATH".to_owned())
                .or_insert_with(|| "/usr/bin:/bin:/usr/sbin:/sbin".to_owned());
            pty_env
                .entry("TERM".to_owned())
                .or_insert_with(|| "xterm-256color".to_owned());

            let mut spawned = srx_pty_sys::spawn_pty(&srx_pty_sys::SpawnPtyRequest {
                program: program.clone(),
                args: req.args.clone(),
                cwd: cwd.clone(),
                env: pty_env,
                cols,
                rows,
                cell_width_px: 8,
                cell_height_px: 16,
            })
            .map_err(|e| DaemonError::Io(format!("spawn_pty failed: {e}")))?;

            let pid = spawned.pid;
            let pgid = spawned.pgid;
            let mut reader_file = std::fs::File::from(
                spawned
                    .master
                    .try_clone()
                    .map_err(|e| DaemonError::Io(format!("clone pty reader failed: {e}")))?,
            );
            let writer = std::fs::File::from(
                spawned
                    .master
                    .try_clone()
                    .map_err(|e| DaemonError::Io(format!("clone pty writer failed: {e}")))?,
            );

            let buffer = Arc::new(Mutex::new(SessionBuffer {
                alive: true,
                ..SessionBuffer::default()
            }));
            let reader_buf = Arc::clone(&buffer);
            std::thread::spawn(move || {
                use std::io::Read;
                let mut tmp = [0u8; 4096];
                loop {
                    match reader_file.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = reader_buf.lock() {
                                guard.push(tmp[..n].to_vec());
                            }
                        }
                        Err(_) => break,
                    }
                }
                let exit_code = spawned.wait().ok();
                if let Ok(mut guard) = reader_buf.lock() {
                    guard.alive = false;
                    guard.exit_code = exit_code;
                }
            });

            let info = LiveSessionInfo {
                session_id: session_id.clone(),
                worktree_id: req.worktree_id.clone(),
                cwd,
                program,
                pid,
                cols,
                rows,
                last_seq: 0,
                alive: true,
                exit_code: None,
                created_ns: now_ns,
            };
            let mut guard = self.sessions.lock().map_err(|_| lock_err())?;
            if guard.len() >= MAX_LIVE_SESSIONS {
                drop(guard);
                let _ = srx_pty_sys::terminate_group(pgid, 100);
                return Err(DaemonError::BadRequest(
                    "live PTY session cap reached".to_owned(),
                ));
            }
            guard.insert(
                session_id,
                ManagedPty {
                    info: info.clone(),
                    buffer,
                    writer,
                    pgid,
                },
            );
            Ok(info)
        }

        #[cfg(not(unix))]
        {
            let _ = (cols, rows, cwd, program, session_id, now_ns);
            Err(DaemonError::Io(
                "Windows ConPTY live wiring lands in Phase 1B".to_owned(),
            ))
        }
    }

    /// Lists all active and recently exited PTY sessions.
    pub fn list(&self) -> Result<Vec<LiveSessionInfo>, DaemonError> {
        let guard = self.sessions.lock().map_err(|_| lock_err())?;
        let mut out = Vec::with_capacity(guard.len());
        for entry in guard.values() {
            let mut info = entry.info.clone();
            if let Ok(buf) = entry.buffer.lock() {
                info.last_seq = buf.next_seq;
                info.alive = buf.alive;
                info.exit_code = buf.exit_code;
            }
            out.push(info);
        }
        Ok(out)
    }

    /// Writes UTF-8 bytes to a live PTY session's master input descriptor.
    pub fn write(&self, req: &SessionWriteReq) -> Result<(), DaemonError> {
        validate_session_id(&req.session_id)?;
        if req.data_utf8.len() > MAX_PTY_WRITE_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "write payload exceeds {MAX_PTY_WRITE_BYTES} bytes"
            )));
        }
        #[cfg(unix)]
        {
            use std::io::Write;
            let mut writer = {
                let guard = self.sessions.lock().map_err(|_| lock_err())?;
                let entry = guard.get(&req.session_id).ok_or_else(|| {
                    DaemonError::BadRequest(format!("session not found: {}", req.session_id))
                })?;
                entry
                    .writer
                    .try_clone()
                    .map_err(|e| DaemonError::Io(e.to_string()))?
            };
            writer
                .write_all(req.data_utf8.as_bytes())
                .map_err(|e| DaemonError::Io(e.to_string()))?;
            writer.flush().map_err(|e| DaemonError::Io(e.to_string()))?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = req;
            Err(DaemonError::Io("PTY write unavailable".to_owned()))
        }
    }

    /// Reads sequenced output chunks produced at or after `req.after_seq`.
    pub fn read(&self, req: &SessionReadReq) -> Result<SessionReadResp, DaemonError> {
        validate_session_id(&req.session_id)?;
        let guard = self.sessions.lock().map_err(|_| lock_err())?;
        let entry = guard.get(&req.session_id).ok_or_else(|| {
            DaemonError::BadRequest(format!("session not found: {}", req.session_id))
        })?;
        let max_bytes = req
            .max_bytes
            .unwrap_or(DEFAULT_READ_BYTES)
            .clamp(64, MAX_RING_BYTES);
        let buf = entry.buffer.lock().map_err(|_| lock_err())?;
        let (next_seq, raw) = buf.read_after(req.after_seq, max_bytes);
        Ok(SessionReadResp {
            session_id: req.session_id.clone(),
            next_seq,
            data_utf8: String::from_utf8_lossy(&raw).into_owned(),
            alive: buf.alive,
            exit_code: buf.exit_code,
        })
    }

    /// Resizes a live PTY session window (`TIOCSWINSZ`).
    pub fn resize(&self, req: &SessionResizeReq) -> Result<(), DaemonError> {
        validate_session_id(&req.session_id)?;
        #[cfg(unix)]
        {
            let cols = req.cols.clamp(20, 400);
            let rows = req.rows.clamp(5, 200);
            let cloned_fd: std::os::fd::OwnedFd = {
                let guard = self.sessions.lock().map_err(|_| lock_err())?;
                let entry = guard.get(&req.session_id).ok_or_else(|| {
                    DaemonError::BadRequest(format!("session not found: {}", req.session_id))
                })?;
                entry
                    .writer
                    .try_clone()
                    .map_err(|e| DaemonError::Io(e.to_string()))?
                    .into()
            };
            srx_pty_sys::resize_pty(&cloned_fd, cols, rows, 8, 16)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
            let mut guard = self.sessions.lock().map_err(|_| lock_err())?;
            if let Some(entry) = guard.get_mut(&req.session_id) {
                entry.info.cols = cols;
                entry.info.rows = rows;
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = req;
            Err(DaemonError::Io("PTY resize unavailable".to_owned()))
        }
    }

    /// Terminates a live PTY process group and removes it from the registry.
    pub fn kill(&self, req: &SessionKillReq) -> Result<(), DaemonError> {
        validate_session_id(&req.session_id)?;
        #[cfg(unix)]
        {
            let entry = {
                let mut guard = self.sessions.lock().map_err(|_| lock_err())?;
                guard.remove(&req.session_id).ok_or_else(|| {
                    DaemonError::BadRequest(format!("session not found: {}", req.session_id))
                })?
            };
            let _ = srx_pty_sys::terminate_group(entry.pgid, 200);
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = req;
            Err(DaemonError::Io("PTY kill unavailable".to_owned()))
        }
    }

    /// Terminates all active PTY sessions on daemon shutdown.
    pub fn kill_all(&self) {
        #[cfg(unix)]
        {
            let entries = match self.sessions.lock() {
                Ok(mut guard) => std::mem::take(&mut *guard),
                Err(_) => return,
            };
            for (_, entry) in entries {
                let _ = srx_pty_sys::terminate_group(entry.pgid, 100);
            }
        }
    }
}

fn lock_err() -> DaemonError {
    DaemonError::Io("pty manager mutex poisoned".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invisible_program_traversal_cwd_bad_worktree_and_ansi_session_id() {
        let mgr = LivePtyManager::new();

        let bad_prog = SessionSpawnReq {
            worktree_id: None,
            cwd: Some("/tmp".to_owned()),
            program: Some("/bin/sh\u{200B}".to_owned()),
            args: Vec::new(),
            cols: None,
            rows: None,
        };
        assert!(matches!(
            mgr.spawn(&bad_prog, "/tmp"),
            Err(DaemonError::BadRequest(_))
        ));

        let bad_cwd = SessionSpawnReq {
            worktree_id: None,
            cwd: Some("/tmp/../etc".to_owned()),
            program: Some("/bin/sh".to_owned()),
            args: Vec::new(),
            cols: None,
            rows: None,
        };
        assert!(matches!(
            mgr.spawn(&bad_cwd, "/tmp"),
            Err(DaemonError::BadRequest(_))
        ));

        let bad_wt = SessionSpawnReq {
            worktree_id: Some("wt\u{202E}1".to_owned()),
            cwd: Some("/tmp".to_owned()),
            program: Some("/bin/sh".to_owned()),
            args: Vec::new(),
            cols: None,
            rows: None,
        };
        assert!(matches!(
            mgr.spawn(&bad_wt, "/tmp"),
            Err(DaemonError::BadRequest(_))
        ));

        let bad_read = SessionReadReq {
            session_id: "sess\x1b[31m1".to_owned(),
            after_seq: 0,
            max_bytes: None,
        };
        let err = mgr.read(&bad_read);
        assert!(matches!(err, Err(DaemonError::BadRequest(msg)) if !msg.contains('\x1b')));
    }
}
