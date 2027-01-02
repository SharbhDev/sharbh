//! Zero-leak, single-thread Unix confined subprocess pipe I/O (`poll` + `waitid(WNOWAIT)`).
//!
//! Uses non-blocking pipes and `waitid(P_PID, ..., WEXITED | WNOHANG | WNOWAIT)` so the
//! leader zombie pins its process group ID until the parent terminates any surviving
//! same-PGID grandchildren and then reaps the leader via `Child::wait()`.

use crate::kill_process_group;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, ExitStatus};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

/// Grace period after leader exit to drain remaining stdout/stderr before killing the PGID.
pub const CONFINED_PIPE_EXIT_GRACE: Duration = Duration::from_millis(200);

const POLL_SLICE: Duration = Duration::from_millis(10);
const READ_CHUNK_BYTES: usize = 4096;

/// Output captured from a confined child process after clean exit and pipe drain.
#[derive(Debug)]
pub struct ConfinedPipeOutput {
    /// Exit status returned by `Child::wait()`.
    pub status: ExitStatus,
    /// Captured stdout bytes (strictly `<= max_stdout`).
    pub stdout: Vec<u8>,
    /// Captured stderr bytes (strictly `<= max_stderr`).
    pub stderr: Vec<u8>,
}

/// Fail-closed error returned by [`run_confined_pipes_unix`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfinedPipeError {
    /// Leader did not exit before `timeout`.
    Timeout,
    /// Descendant held stdout or stderr open past [`CONFINED_PIPE_EXIT_GRACE`] after exit.
    PipeHeldOpenAfterExit,
    /// Child stdout exceeded `max_stdout` bytes.
    StdoutLimitExceeded,
    /// Underlying OS, pipe, clock, or `poll` error.
    Io(String),
}

struct ChildReapGuard<'a> {
    child: &'a mut Child,
    armed: bool,
    leader_reaped: bool,
}

impl Drop for ChildReapGuard<'_> {
    fn drop(&mut self) {
        if self.armed && !self.leader_reaped {
            kill_process_group(self.child.id());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[derive(Default)]
struct PipeEvents {
    stdin_ready: bool,
    stdin_close: bool,
    stdin_hup_or_err: bool,
    stdout_ready: bool,
    stdout_hup_or_err: bool,
    stdout_in: bool,
    stderr_ready: bool,
    stderr_close: bool,
    stderr_hup_or_err: bool,
    stderr_in: bool,
}

struct PipeState {
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    stdin_pos: usize,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
}

impl PipeState {
    fn close_all(&mut self) {
        self.stdin = None;
        self.stdout = None;
        self.stderr = None;
    }

    fn outputs_closed(&self) -> bool {
        self.stdout.is_none() && self.stderr.is_none()
    }

    fn all_closed(&self) -> bool {
        self.stdin.is_none() && self.outputs_closed()
    }
}

fn set_nonblocking<F: AsFd>(fd: &F) -> Result<(), ConfinedPipeError> {
    let flags = fcntl_getfl(fd).map_err(|e| ConfinedPipeError::Io(format!("fcntl_getfl: {e}")))?;
    if !flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(fd, flags | OFlags::NONBLOCK)
            .map_err(|e| ConfinedPipeError::Io(format!("fcntl_setfl: {e}")))?;
    }
    Ok(())
}

fn take_pipes(
    child: &mut Child,
    stdin_bytes: &[u8],
    max_stderr: usize,
) -> Result<PipeState, ConfinedPipeError> {
    let stdin = if stdin_bytes.is_empty() {
        drop(child.stdin.take());
        None
    } else {
        child.stdin.take()
    };
    let stdout = child.stdout.take();
    let stderr = if max_stderr == 0 {
        drop(child.stderr.take());
        None
    } else {
        child.stderr.take()
    };
    if let Some(ref s) = stdin {
        set_nonblocking(s)?;
    }
    if let Some(ref s) = stdout {
        set_nonblocking(s)?;
    }
    if let Some(ref s) = stderr {
        set_nonblocking(s)?;
    }
    Ok(PipeState {
        stdin,
        stdout,
        stderr,
        stdin_pos: 0,
        stdout_buf: Vec::new(),
        stderr_buf: Vec::new(),
    })
}

fn leader_has_exited(guard: &mut ChildReapGuard<'_>) -> Result<bool, ConfinedPipeError> {
    #[cfg(not(any(target_os = "openbsd", target_os = "redox")))]
    {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        let raw_pid = i32::try_from(guard.child.id())
            .map_err(|_| ConfinedPipeError::Io("child pid exceeds i32::MAX".to_owned()))?;
        let Some(pid) = Pid::from_raw(raw_pid) else {
            return Err(ConfinedPipeError::Io("invalid child pid 0".to_owned()));
        };
        let opts = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        match waitid(WaitId::Pid(pid), opts) {
            Ok(Some(_)) => Ok(true),
            Ok(None) | Err(rustix::io::Errno::INTR) => Ok(false),
            Err(e) => Err(ConfinedPipeError::Io(format!("waitid failed: {e}"))),
        }
    }
    #[cfg(any(target_os = "openbsd", target_os = "redox"))]
    {
        match guard.child.try_wait() {
            Ok(Some(_)) => {
                // `try_wait` already reaped the leader zombie; disarm PGID killing immediately.
                guard.leader_reaped = true;
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) => Err(ConfinedPipeError::Io(format!("try_wait failed: {e}"))),
        }
    }
}

fn next_wait_duration(
    deadline: Instant,
    leader_exited_at: Option<Instant>,
) -> Result<Duration, ConfinedPipeError> {
    let now = Instant::now();
    match leader_exited_at {
        Some(exited) => {
            let pipe_deadline = exited
                .checked_add(CONFINED_PIPE_EXIT_GRACE)
                .ok_or_else(|| ConfinedPipeError::Io("pipe exit deadline overflow".to_owned()))?;
            if now >= pipe_deadline {
                return Err(ConfinedPipeError::PipeHeldOpenAfterExit);
            }
            Ok(pipe_deadline.saturating_duration_since(now).min(POLL_SLICE))
        }
        None => {
            if now >= deadline {
                return Err(ConfinedPipeError::Timeout);
            }
            Ok(deadline.saturating_duration_since(now).min(POLL_SLICE))
        }
    }
}

fn poll_once(pipes: &PipeState, wait_dur: Duration) -> Result<PipeEvents, ConfinedPipeError> {
    let ts = Timespec::try_from(wait_dur)
        .map_err(|e| ConfinedPipeError::Io(format!("poll timeout overflow: {e}")))?;

    let mut fds: [Option<PollFd<'_>>; 3] = [None, None, None];
    let mut len = 0usize;
    let stdin_idx = pipes.stdin.as_ref().map(|s| {
        let idx = len;
        fds[idx] = Some(PollFd::new(s, PollFlags::OUT));
        len += 1;
        idx
    });
    let stdout_idx = pipes.stdout.as_ref().map(|s| {
        let idx = len;
        fds[idx] = Some(PollFd::new(s, PollFlags::IN));
        len += 1;
        idx
    });
    let stderr_idx = pipes.stderr.as_ref().map(|s| {
        let idx = len;
        fds[idx] = Some(PollFd::new(s, PollFlags::IN));
        len += 1;
        idx
    });

    let dummy = fallback_fd(pipes);
    let [fd0, fd1, fd2] = fds;
    let mut compact: [PollFd<'_>; 3] = [
        fd0.unwrap_or_else(|| PollFd::new(&dummy, PollFlags::empty())),
        fd1.unwrap_or_else(|| PollFd::new(&dummy, PollFlags::empty())),
        fd2.unwrap_or_else(|| PollFd::new(&dummy, PollFlags::empty())),
    ];
    let ready = match poll(&mut compact[..len], Some(&ts)) {
        Ok(n) => n,
        Err(rustix::io::Errno::INTR) => return Ok(PipeEvents::default()),
        Err(e) => return Err(ConfinedPipeError::Io(format!("poll failed: {e}"))),
    };
    if ready == 0 {
        return Ok(PipeEvents::default());
    }
    decode_events(&compact[..len], stdin_idx, stdout_idx, stderr_idx)
}

fn fallback_fd(pipes: &PipeState) -> BorrowedFd<'_> {
    if let Some(ref s) = pipes.stdin {
        return s.as_fd();
    }
    if let Some(ref s) = pipes.stdout {
        return s.as_fd();
    }
    if let Some(ref s) = pipes.stderr {
        return s.as_fd();
    }
    unreachable!("poll_once called only when at least one pipe is open")
}

fn decode_events(
    fds: &[PollFd<'_>],
    stdin_idx: Option<usize>,
    stdout_idx: Option<usize>,
    stderr_idx: Option<usize>,
) -> Result<PipeEvents, ConfinedPipeError> {
    let mut ev = PipeEvents::default();
    if let Some(i) = stdin_idx {
        let rev = fds[i].revents();
        if rev.contains(PollFlags::NVAL) {
            return Err(ConfinedPipeError::Io(
                "stdin poll returned POLLNVAL".to_owned(),
            ));
        }
        ev.stdin_hup_or_err = rev.intersects(PollFlags::HUP | PollFlags::ERR);
        if rev.contains(PollFlags::HUP)
            || (rev.contains(PollFlags::ERR) && !rev.contains(PollFlags::OUT))
        {
            ev.stdin_close = true;
        } else if rev.contains(PollFlags::OUT) {
            ev.stdin_ready = true;
        }
    }
    if let Some(i) = stdout_idx {
        let rev = fds[i].revents();
        if rev.contains(PollFlags::NVAL) {
            return Err(ConfinedPipeError::Io(
                "stdout poll returned POLLNVAL".to_owned(),
            ));
        }
        ev.stdout_in = rev.contains(PollFlags::IN);
        ev.stdout_hup_or_err = rev.intersects(PollFlags::HUP | PollFlags::ERR);
        ev.stdout_ready = ev.stdout_in || ev.stdout_hup_or_err;
    }
    if let Some(i) = stderr_idx {
        let rev = fds[i].revents();
        if rev.contains(PollFlags::NVAL) {
            ev.stderr_close = true;
        } else {
            ev.stderr_in = rev.contains(PollFlags::IN);
            ev.stderr_hup_or_err = rev.intersects(PollFlags::HUP | PollFlags::ERR);
            ev.stderr_ready = ev.stderr_in || ev.stderr_hup_or_err;
        }
    }
    Ok(ev)
}

fn drain_stdout<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_stdout: usize,
    close_on_would_block: bool,
) -> Result<bool, ConfinedPipeError> {
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                let next_len = buf
                    .len()
                    .checked_add(n)
                    .ok_or(ConfinedPipeError::StdoutLimitExceeded)?;
                if next_len > max_stdout {
                    return Err(ConfinedPipeError::StdoutLimitExceeded);
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(close_on_would_block),
            Err(e) => return Err(ConfinedPipeError::Io(format!("stdout read failed: {e}"))),
        }
    }
}

fn drain_stderr<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_stderr: usize,
    close_on_would_block: bool,
) -> Result<bool, ConfinedPipeError> {
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        let remaining = max_stderr.saturating_sub(buf.len());
        if remaining == 0 {
            return Ok(true);
        }
        let slice_len = remaining.min(chunk.len());
        match reader.read(&mut chunk[..slice_len]) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= max_stderr {
                    return Ok(true);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(close_on_would_block),
            Err(e) => return Err(ConfinedPipeError::Io(format!("stderr read failed: {e}"))),
        }
    }
}

fn write_stdin<W: Write>(
    writer: &mut W,
    payload: &[u8],
    pos: &mut usize,
    close_on_would_block: bool,
) -> Result<bool, ConfinedPipeError> {
    while *pos < payload.len() {
        match writer.write(&payload[*pos..]) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                *pos = pos.saturating_add(n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(close_on_would_block),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(true),
            Err(e) => return Err(ConfinedPipeError::Io(format!("stdin write failed: {e}"))),
        }
    }
    Ok(true)
}

fn apply_pipe_events(
    pipes: &mut PipeState,
    ev: PipeEvents,
    stdin_bytes: &[u8],
    max_stdout: usize,
    max_stderr: usize,
) -> Result<(), ConfinedPipeError> {
    if ev.stdin_close {
        pipes.stdin = None;
    } else if ev.stdin_ready
        && let Some(ref mut w) = pipes.stdin
        && write_stdin(w, stdin_bytes, &mut pipes.stdin_pos, ev.stdin_hup_or_err)?
    {
        pipes.stdin = None;
    }
    if ev.stdout_ready
        && let Some(ref mut r) = pipes.stdout
    {
        let close_wb = ev.stdout_hup_or_err && !ev.stdout_in;
        if drain_stdout(r, &mut pipes.stdout_buf, max_stdout, close_wb)? {
            pipes.stdout = None;
        }
    }
    if ev.stderr_close {
        pipes.stderr = None;
    } else if ev.stderr_ready
        && let Some(ref mut r) = pipes.stderr
    {
        let close_wb = ev.stderr_hup_or_err && !ev.stderr_in;
        if drain_stderr(r, &mut pipes.stderr_buf, max_stderr, close_wb)? {
            pipes.stderr = None;
        }
    }
    Ok(())
}

/// Drives a spawned Unix process-group leader's stdio pipes on the caller thread.
///
/// Preconditions:
/// - `child` MUST have been spawned with `CommandExt::process_group(0)` and piped stdio.
/// - Host process MUST keep `SIGCHLD` at default disposition (not `SIG_IGN`).
/// - Post-exit pipe draining adds at most [`CONFINED_PIPE_EXIT_GRACE`] (`200 ms`).
pub fn run_confined_pipes_unix(
    child: &mut Child,
    stdin_bytes: &[u8],
    max_stdout: usize,
    max_stderr: usize,
    timeout: Duration,
) -> Result<ConfinedPipeOutput, ConfinedPipeError> {
    let mut guard = ChildReapGuard {
        child,
        armed: true,
        leader_reaped: false,
    };
    let mut pipes = take_pipes(guard.child, stdin_bytes, max_stderr)?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| ConfinedPipeError::Io("timeout deadline overflow".to_owned()))?;
    let mut leader_exited_at: Option<Instant> = None;

    loop {
        if leader_exited_at.is_none() && leader_has_exited(&mut guard)? {
            leader_exited_at = Some(Instant::now());
            pipes.stdin = None;
        }
        if leader_exited_at.is_some() && pipes.outputs_closed() {
            break;
        }
        let wait_dur = match next_wait_duration(deadline, leader_exited_at) {
            Ok(d) => d,
            Err(err) => {
                pipes.close_all();
                return Err(err);
            }
        };
        if pipes.all_closed() {
            std::thread::sleep(wait_dur);
            continue;
        }
        let ev = match poll_once(&pipes, wait_dur) {
            Ok(ev) => ev,
            Err(err) => {
                pipes.close_all();
                return Err(err);
            }
        };
        if let Err(err) = apply_pipe_events(&mut pipes, ev, stdin_bytes, max_stdout, max_stderr) {
            pipes.close_all();
            return Err(err);
        }
    }

    pipes.close_all();
    guard.armed = false;
    let status = guard
        .child
        .wait()
        .map_err(|e| ConfinedPipeError::Io(format!("wait failed: {e}")))?;
    Ok(ConfinedPipeOutput {
        status,
        stdout: pipes.stdout_buf,
        stderr: pipes.stderr_buf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct PidfileGuard(PathBuf);

    impl Drop for PidfileGuard {
        fn drop(&mut self) {
            if let Ok(text) = std::fs::read_to_string(&self.0) {
                let pid = text.trim();
                if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
                    let _ = Command::new("/bin/kill").args(["-9", pid]).status();
                }
            }
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn spawn_sh(script: &str, args: &[&str]) -> Child {
        Command::new("/bin/sh")
            .args(["-c", script, "sh"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap_or_else(|e| panic!("spawn sh failed: {e}"))
    }

    #[test]
    fn roundtrip_stdin_stdout_and_stderr() {
        let mut child = spawn_sh("cat; printf 'warn' >&2", &[]);
        let out = run_confined_pipes_unix(
            &mut child,
            b"hello-pipe",
            1024,
            1024,
            Duration::from_secs(2),
        )
        .unwrap_or_else(|e| panic!("expected ok: {e:?}"));
        assert!(out.status.success());
        assert_eq!(out.stdout, b"hello-pipe");
        assert_eq!(out.stderr, b"warn");
    }

    #[test]
    fn drains_buffered_stdout_and_stderr_on_fast_exit() {
        let mut child = spawn_sh("printf 'fast-out'; printf 'fast-err' >&2; exit 0", &[]);
        let out = run_confined_pipes_unix(&mut child, b"", 1024, 1024, Duration::from_secs(2))
            .unwrap_or_else(|e| panic!("expected ok: {e:?}"));
        assert!(out.status.success());
        assert_eq!(out.stdout, b"fast-out");
        assert_eq!(out.stderr, b"fast-err");
    }

    #[test]
    fn rejects_stdout_above_limit_and_huge_timeout() {
        let mut child = spawn_sh("printf '0123456789abcdef'", &[]);
        let err = run_confined_pipes_unix(&mut child, b"", 8, 64, Duration::from_secs(2));
        assert_eq!(err.err(), Some(ConfinedPipeError::StdoutLimitExceeded));

        let mut child2 = spawn_sh("exit 0", &[]);
        let err2 = run_confined_pipes_unix(&mut child2, b"", 64, 64, Duration::MAX);
        assert!(matches!(err2, Err(ConfinedPipeError::Io(_))));
    }

    #[test]
    fn times_out_sleeping_child() {
        let mut child = spawn_sh("/bin/sleep 10", &[]);
        let start = Instant::now();
        let err = run_confined_pipes_unix(&mut child, b"", 64, 64, Duration::from_millis(120));
        assert_eq!(err.err(), Some(ConfinedPipeError::Timeout));
        assert!(start.elapsed() < Duration::from_millis(1500));
    }

    #[test]
    fn kills_same_pgid_grandchild_when_leader_exits_early() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pidfile = PidfileGuard(std::env::temp_dir().join(format!(
            "srx-confined-io-{}-{nanos}.pid",
            std::process::id()
        )));
        let pid_arg = pidfile.0.to_string_lossy().into_owned();
        let mut child = spawn_sh("/bin/sleep 10 &\necho $! > \"$1\"\nexit 0", &[&pid_arg]);
        let start = Instant::now();
        let err = run_confined_pipes_unix(&mut child, b"", 64, 64, Duration::from_secs(2));
        assert_eq!(err.err(), Some(ConfinedPipeError::PipeHeldOpenAfterExit));
        assert!(start.elapsed() < Duration::from_millis(1500));

        let pid_text = std::fs::read_to_string(&pidfile.0).unwrap_or_default();
        let pid = pid_text.trim();
        assert!(
            !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()),
            "missing valid grandchild pid in {}",
            pidfile.0.display()
        );
        let mut dead = false;
        for _ in 0..50 {
            let alive = Command::new("/bin/kill")
                .args(["-0", pid])
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !alive {
                dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(dead, "expected same-PGID grandchild {pid} to be terminated");
    }
}
