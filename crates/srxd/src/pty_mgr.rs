//! Live OS PTY session manager inside `srxd` backed by `srx-pty-sys` (zero `unsafe`).

use crate::DaemonError;
use srx_proto::{
    LiveSessionInfo, MAX_CLIENT_INLINE_PAGE_BYTES, SessionKillReq, SessionReadReq, SessionReadResp,
    SessionReadV2Req, SessionReadV2Resp, SessionResizeReq, SessionSpawnReq, SessionWriteReq,
};
use srx_sys::{OsClock, SystemClock};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Maximum buffered scrollback bytes retained per live PTY session (`4 MiB`).
const MAX_RING_BYTES: usize = 4 * 1024 * 1024;
/// Default max bytes returned by one `CMD_SESSION_READ` poll (`64 KiB`).
const DEFAULT_READ_BYTES: usize = 64 * 1024;
/// Default max bytes returned by one `CMD_SESSION_READ_V2` poll (`16 KiB`).
const DEFAULT_READ_V2_BYTES: usize = 16 * 1024;
/// Hard max raw bytes requested per `CMD_SESSION_READ_V2` poll (`32 KiB`).
const MAX_READ_V2_BYTES: usize = 32 * 1024;
/// Conservative byte budget reserved for fixed `SessionReadV2Resp` JSON fields.
const READ_V2_JSON_OVERHEAD_BYTES: usize = 512;

static PTY_UTF8_CARRY_FLUSHES_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Returns total invalid-byte or EOF UTF-8 carry flushes recorded by `SessionBuffer` (`K-INV-12`).
pub fn pty_utf8_carry_flushes_total() -> u64 {
    PTY_UTF8_CARRY_FLUSHES_TOTAL.load(Ordering::Relaxed)
}
/// Maximum PTY sessions tracked concurrently by `srxd`. A new session replaces the oldest exited
/// session at this limit, so only live sessions can block a spawn.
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

#[cfg_attr(not(unix), allow(dead_code))]
struct SessionBuffer {
    chunks: VecDeque<(u64, String)>,
    total_bytes: usize,
    next_seq: u64,
    oldest_available_seq: u64,
    generation: u64,
    carry: [u8; 4],
    carry_len: u8,
    alive: bool,
    exit_code: Option<i32>,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl SessionBuffer {
    fn try_new() -> Result<Self, DaemonError> {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw)
            .map_err(|e| DaemonError::Io(format!("session generation getrandom failed: {e}")))?;
        let generation = match u64::from_le_bytes(raw) {
            0 => 1,
            v => v,
        };
        Ok(Self {
            chunks: VecDeque::new(),
            total_bytes: 0,
            next_seq: 0,
            oldest_available_seq: 0,
            generation,
            carry: [0u8; 4],
            carry_len: 0,
            alive: true,
            exit_code: None,
        })
    }

    fn push_normalized_chunk(&mut self, text: String) {
        if text.is_empty() {
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(text.len());
        self.chunks.push_back((seq, text));
        while self.total_bytes > MAX_RING_BYTES {
            let Some((_, oldest)) = self.chunks.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(oldest.len());
        }
        self.oldest_available_seq = self
            .chunks
            .front()
            .map(|(s, _)| *s)
            .unwrap_or(self.next_seq);
    }

    fn push(&mut self, incoming: &[u8]) {
        if incoming.is_empty() {
            return;
        }
        let mut owned: Vec<u8>;
        let mut remaining: &[u8] = if self.carry_len == 0 {
            incoming
        } else {
            let carry_n = usize::from(self.carry_len);
            owned = Vec::with_capacity(carry_n + incoming.len());
            owned.extend_from_slice(&self.carry[..carry_n]);
            owned.extend_from_slice(incoming);
            self.carry_len = 0;
            &owned
        };
        let mut out = String::with_capacity(remaining.len());
        while !remaining.is_empty() {
            match std::str::from_utf8(remaining) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0
                        && let Ok(prefix) = std::str::from_utf8(&remaining[..valid_up_to])
                    {
                        out.push_str(prefix);
                    }
                    remaining = &remaining[valid_up_to..];
                    match err.error_len() {
                        Some(bad_len) => {
                            out.push('\u{FFFD}');
                            PTY_UTF8_CARRY_FLUSHES_TOTAL.fetch_add(1, Ordering::Relaxed);
                            remaining = &remaining[bad_len..];
                        }
                        None => {
                            let hold = remaining.len().min(self.carry.len());
                            self.carry[..hold].copy_from_slice(&remaining[..hold]);
                            self.carry_len = hold as u8;
                            break;
                        }
                    }
                }
            }
        }
        self.push_normalized_chunk(out);
    }

    fn flush_carry_eof(&mut self) {
        if self.carry_len > 0 {
            self.carry_len = 0;
            PTY_UTF8_CARRY_FLUSHES_TOTAL.fetch_add(1, Ordering::Relaxed);
            self.push_normalized_chunk("\u{FFFD}".to_owned());
        }
    }

    fn read_after(&self, after_seq: u64, max_bytes: usize) -> (u64, String) {
        let mut out = String::new();
        let mut cursor = after_seq;
        for (seq, text) in &self.chunks {
            if *seq < after_seq {
                continue;
            }
            if !out.is_empty() && out.len().saturating_add(text.len()) > max_bytes {
                break;
            }
            out.push_str(text);
            cursor = seq.saturating_add(1);
        }
        (cursor, out)
    }

    fn read_v2(&self, req: &SessionReadV2Req) -> SessionReadV2Resp {
        let max_bytes = usize::try_from(req.max_bytes.unwrap_or(DEFAULT_READ_V2_BYTES as u32))
            .unwrap_or(DEFAULT_READ_V2_BYTES)
            .clamp(64, MAX_READ_V2_BYTES);
        let gen_mismatch = req
            .expected_generation
            .is_some_and(|g| g != self.generation);
        let ahead_of_tail = req.after_seq > self.next_seq;
        let truncated =
            !gen_mismatch && !ahead_of_tail && req.after_seq < self.oldest_available_seq;
        let reset = gen_mismatch || ahead_of_tail || truncated;
        let start_seq = if reset {
            self.oldest_available_seq
        } else {
            req.after_seq
        };
        let json_budget = MAX_CLIENT_INLINE_PAGE_BYTES.saturating_sub(READ_V2_JSON_OVERHEAD_BYTES);
        let mut data_utf8 = String::new();
        let mut json_len = 2usize; // surrounding quotes ""
        let mut cursor = start_seq;
        let mut included = false;
        for (seq, chunk) in &self.chunks {
            if *seq < start_seq {
                continue;
            }
            let chunk_json_len = serde_json::to_string(chunk)
                .map(|s| s.len().saturating_sub(2))
                .unwrap_or(chunk.len().saturating_mul(6));
            if included
                && (data_utf8.len().saturating_add(chunk.len()) > max_bytes
                    || json_len.saturating_add(chunk_json_len) > json_budget)
            {
                break;
            }
            data_utf8.push_str(chunk);
            json_len = json_len.saturating_add(chunk_json_len);
            cursor = seq.saturating_add(1);
            included = true;
        }
        let next_seq = if included {
            cursor
        } else if reset {
            self.oldest_available_seq
        } else {
            req.after_seq
        };
        SessionReadV2Resp {
            session_id: req.session_id.clone(),
            generation: self.generation,
            next_seq,
            oldest_available_seq: self.oldest_available_seq,
            truncated,
            data_utf8,
            alive: self.alive,
            exit_code: self.exit_code,
        }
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

impl ManagedPty {
    /// Returns false after the child exits. An unreadable state counts as live.
    fn is_live(&self) -> bool {
        self.buffer.lock().map_or(true, |buf| buf.alive)
    }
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
            || program.len() > MAX_PTY_PROGRAM_BYTES
            || program.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err(DaemonError::BadRequest(
                "program must be non-empty, <= 4096 bytes, and free of control/BiDi characters"
                    .to_owned(),
            ));
        }
        if cwd.len() > MAX_PTY_CWD_BYTES || cwd.chars().any(srx_proto::is_invisible_or_control) {
            return Err(DaemonError::BadRequest(
                "cwd must be <= 4096 bytes and free of control/BiDi characters".to_owned(),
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
            if guard.values().filter(|s| s.is_live()).count() >= MAX_LIVE_SESSIONS {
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

            let buffer = Arc::new(Mutex::new(SessionBuffer::try_new()?));
            let reader_buf = Arc::clone(&buffer);
            std::thread::spawn(move || {
                use std::io::Read;
                let mut tmp = [0u8; 4096];
                loop {
                    match reader_file.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = reader_buf.lock() {
                                guard.push(&tmp[..n]);
                            }
                        }
                        Err(_) => break,
                    }
                }
                let exit_code = spawned.wait().ok();
                if let Ok(mut guard) = reader_buf.lock() {
                    guard.flush_carry_eof();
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
                // UUIDv7 keys sort by creation time, so the first match is the oldest one.
                let oldest_exited = guard
                    .iter()
                    .find(|(_, s)| !s.is_live())
                    .map(|(id, _)| id.clone());
                let Some(id) = oldest_exited else {
                    drop(guard);
                    let _ = srx_pty_sys::terminate_group(pgid, 100);
                    return Err(DaemonError::BadRequest(
                        "live PTY session cap reached".to_owned(),
                    ));
                };
                guard.remove(&id);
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
        if req.session_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "session_id cannot be empty".to_owned(),
            ));
        }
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

    /// Reads sequenced UTF-8-normalized output chunks produced at or after `req.after_seq`.
    pub fn read(&self, req: &SessionReadReq) -> Result<SessionReadResp, DaemonError> {
        let guard = self.sessions.lock().map_err(|_| lock_err())?;
        let entry = guard.get(&req.session_id).ok_or_else(|| {
            DaemonError::BadRequest(format!("session not found: {}", req.session_id))
        })?;
        let max_bytes = req
            .max_bytes
            .unwrap_or(DEFAULT_READ_BYTES)
            .clamp(64, MAX_RING_BYTES);
        let buf = entry.buffer.lock().map_err(|_| lock_err())?;
        let (next_seq, data_utf8) = buf.read_after(req.after_seq, max_bytes);
        Ok(SessionReadResp {
            session_id: req.session_id.clone(),
            next_seq,
            data_utf8,
            alive: buf.alive,
            exit_code: buf.exit_code,
        })
    }

    /// Reads cursor- and generation-aware UTF-8-normalized output chunks (`CMD_SESSION_READ_V2`).
    pub fn read_v2(&self, req: &SessionReadV2Req) -> Result<SessionReadV2Resp, DaemonError> {
        let guard = self.sessions.lock().map_err(|_| lock_err())?;
        let entry = guard.get(&req.session_id).ok_or_else(|| {
            DaemonError::BadRequest(format!("session not found: {}", req.session_id))
        })?;
        let buf = entry.buffer.lock().map_err(|_| lock_err())?;
        Ok(buf.read_v2(req))
    }

    /// Resizes a live PTY session window (`TIOCSWINSZ`).
    pub fn resize(&self, req: &SessionResizeReq) -> Result<(), DaemonError> {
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

    fn req_v2(
        after_seq: u64,
        expected_generation: Option<u64>,
        max_bytes: Option<u32>,
    ) -> SessionReadV2Req {
        SessionReadV2Req {
            session_id: "s-1".to_owned(),
            after_seq,
            expected_generation,
            max_bytes,
        }
    }

    #[test]
    fn split_4byte_utf8_across_pushes_produces_zero_replacement() {
        let before = pty_utf8_carry_flushes_total();
        let mut buf = SessionBuffer::try_new().unwrap_or_else(|e| panic!("try_new: {e}"));
        assert_ne!(buf.generation, 0);
        let emoji = "hi🚀!".as_bytes();
        buf.push(&emoji[..4]);
        buf.push(&emoji[4..]);
        let resp = buf.read_v2(&req_v2(0, Some(buf.generation), None));
        assert_eq!(resp.data_utf8, "hi🚀!");
        assert!(!resp.data_utf8.contains('\u{FFFD}'));
        assert_eq!(pty_utf8_carry_flushes_total(), before);
    }

    #[test]
    fn invalid_utf8_and_eof_carry_emit_replacement_and_count() {
        let before = pty_utf8_carry_flushes_total();
        let mut buf = SessionBuffer::try_new().unwrap_or_else(|e| panic!("try_new: {e}"));
        buf.push(&[b'a', 0xFF, b'b']);
        buf.push(&[0xF0, 0x9F]);
        buf.flush_carry_eof();
        let resp = buf.read_v2(&req_v2(0, Some(buf.generation), None));
        assert_eq!(resp.data_utf8, "a\u{FFFD}b\u{FFFD}");
        assert!(pty_utf8_carry_flushes_total() >= before + 2);
    }

    #[test]
    fn ring_eviction_sets_truncated_and_generation_reset_reads_from_oldest() {
        let mut buf = SessionBuffer::try_new().unwrap_or_else(|e| panic!("try_new: {e}"));
        let chunk = vec![b'x'; 4096];
        for _ in 0..1100 {
            buf.push(&chunk);
        }
        assert!(buf.oldest_available_seq > 0);
        let trunc = buf.read_v2(&req_v2(0, Some(buf.generation), Some(4096)));
        assert!(trunc.truncated);
        assert_eq!(trunc.oldest_available_seq, buf.oldest_available_seq);
        assert!(trunc.next_seq > buf.oldest_available_seq);

        let gen_reset = buf.read_v2(&req_v2(
            999_999,
            Some(buf.generation.wrapping_add(1)),
            Some(4096),
        ));
        assert!(!gen_reset.truncated);
        assert!(!gen_reset.data_utf8.is_empty());
        assert_eq!(gen_reset.next_seq, buf.oldest_available_seq + 1);

        let ahead = buf.read_v2(&req_v2(buf.next_seq + 50, Some(buf.generation), Some(4096)));
        assert!(!ahead.data_utf8.is_empty());
        assert_eq!(ahead.next_seq, buf.oldest_available_seq + 1);
    }

    #[test]
    fn heavy_ansi_output_respects_inline_page_cap() {
        let mut buf = SessionBuffer::try_new().unwrap_or_else(|e| panic!("try_new: {e}"));
        let ansi = vec![0x1b; 4096];
        for _ in 0..4 {
            buf.push(&ansi);
        }
        let resp = buf.read_v2(&req_v2(
            0,
            Some(buf.generation),
            Some(MAX_READ_V2_BYTES as u32),
        ));
        let encoded = serde_json::to_vec(&resp).unwrap_or_else(|e| panic!("json enc: {e}"));
        assert!(
            encoded.len() < srx_proto::INLINE_PAYLOAD_CAP,
            "encoded len {} must stay below {}",
            encoded.len(),
            srx_proto::INLINE_PAYLOAD_CAP
        );
        assert!(
            resp.next_seq < 4,
            "must stop before exceeding 48 KiB JSON page"
        );
    }

    #[test]
    fn adr0034_pty_mgr_rejects_invisible_fillers_and_tag_chars() {
        let mgr = LivePtyManager::new();
        for bad in ["/bin/\u{3164}sh", "/bin/\u{E0001}sh"] {
            let req = SessionSpawnReq {
                worktree_id: None,
                cwd: Some("/tmp".to_owned()),
                program: Some(bad.to_owned()),
                args: Vec::new(),
                cols: None,
                rows: None,
            };
            assert!(
                matches!(mgr.spawn(&req, "/tmp"), Err(DaemonError::BadRequest(_))),
                "expected BadRequest for program {bad:?}"
            );
        }
        for bad_cwd in ["/tmp/\u{3164}dir", "/tmp/\u{E0001}dir"] {
            let req = SessionSpawnReq {
                worktree_id: None,
                cwd: Some(bad_cwd.to_owned()),
                program: Some("/bin/sh".to_owned()),
                args: Vec::new(),
                cols: None,
                rows: None,
            };
            assert!(
                matches!(mgr.spawn(&req, "/tmp"), Err(DaemonError::BadRequest(_))),
                "expected BadRequest for cwd {bad_cwd:?}"
            );
        }
    }
}
