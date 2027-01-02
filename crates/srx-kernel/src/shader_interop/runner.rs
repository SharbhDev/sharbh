//! Confined `--stdio` subprocess runner with bounded pipes, timeouts, and `K-INV-12` scrubbing.

use super::sentinel::{is_macos_root_symlink, validate_path_syntax};
use super::{
    DEFAULT_SN_SHADER_TIMEOUT_MS, MAX_CONFINED_ARGS, MAX_SN_SHADER_ENVELOPE_BYTES,
    MAX_SN_SHADER_STDERR_BYTES, MAX_SN_SHADER_TIMEOUT_MS, is_variation_selector,
};
use crate::MAX_USER_SHADER_BYTES;
use crate::dag::KernelError;
use srx_policy::{LinearSecretMatcher, SecretMatcher};
#[cfg(not(unix))]
use std::io::{Read, Write};
use std::path::Path;
#[cfg(not(unix))]
use std::process::{Child, ChildStdin};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
#[cfg(not(unix))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(unix))]
use std::sync::{Arc, mpsc};
use std::time::Duration;
#[cfg(not(unix))]
use std::time::Instant;

const MAX_STDERR_MSG_CHARS: usize = 512;
#[cfg(not(unix))]
const TERMINATE_GRACE: Duration = Duration::from_millis(200);
#[cfg(not(unix))]
const WRITER_NORMAL_GRACE: Duration = Duration::from_millis(50);

static SECRET_MATCHER: OnceLock<LinearSecretMatcher> = OnceLock::new();

fn secret_matcher() -> &'static LinearSecretMatcher {
    SECRET_MATCHER.get_or_init(LinearSecretMatcher::new)
}

fn validate_bin_ancestors(bin: &Path) -> Result<(), KernelError> {
    #[cfg(unix)]
    let euid = srx_sys::current_euid();
    for anc in bin.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || is_macos_root_symlink(anc) {
            continue;
        }
        let anc_meta = std::fs::symlink_metadata(anc).map_err(|e| {
            KernelError::PolicyDenied(format!(
                "cannot stat confined command binary ancestor {}: {e}",
                anc.display()
            ))
        })?;
        if anc_meta.file_type().is_symlink() || !anc_meta.file_type().is_dir() {
            return Err(KernelError::PolicyDenied(format!(
                "confined command binary ancestor must be a non-symlink directory: {}",
                anc.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let anc_mode = anc_meta.mode();
            if (anc_mode & 0o022) != 0 && (anc_mode & 0o1000) == 0 {
                return Err(KernelError::PolicyDenied(format!(
                    "confined command binary ancestor must not be group/other writable without sticky bit (mode={:o}): {}",
                    anc_mode & 0o7777,
                    anc.display()
                )));
            }
            if anc_meta.uid() != euid && anc_meta.uid() != 0 {
                return Err(KernelError::PolicyDenied(format!(
                    "confined command binary ancestor owner uid {} must match euid {euid} or root: {}",
                    anc_meta.uid(),
                    anc.display()
                )));
            }
        }
    }
    Ok(())
}

fn validate_executable_bin(bin: &Path) -> Result<(), KernelError> {
    validate_path_syntax(bin, "confined command binary")?;
    validate_bin_ancestors(bin)?;
    let meta = std::fs::symlink_metadata(bin).map_err(|e| {
        KernelError::PolicyDenied(format!("cannot stat confined command binary: {e}"))
    })?;
    if meta.file_type().is_symlink() {
        return Err(KernelError::PolicyDenied(
            "confined command binary must not be a symlink".to_owned(),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(KernelError::PolicyDenied(
            "confined command binary must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode();
        if (mode & 0o111) == 0 {
            return Err(KernelError::PolicyDenied(
                "confined command binary must be executable".to_owned(),
            ));
        }
        if (mode & 0o022) != 0 {
            return Err(KernelError::PolicyDenied(format!(
                "confined command binary must not be group/other writable (mode={:o})",
                mode & 0o777
            )));
        }
        let euid = srx_sys::current_euid();
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(KernelError::PolicyDenied(format!(
                "confined command binary owner uid {} must match euid {euid} or root",
                meta.uid()
            )));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_bounded_pipe<R: Read>(
    mut reader: R,
    cap: usize,
    overflow_flag: Option<Arc<AtomicBool>>,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut overflow = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = cap.saturating_sub(out.len());
                if n > remaining {
                    out.extend_from_slice(&chunk[..remaining]);
                    overflow = true;
                    if let Some(flag) = &overflow_flag {
                        flag.store(true, Ordering::Release);
                    }
                    break;
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, overflow)
}

pub(super) fn strip_ansi_control_invisible(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                Some(nc) if ('@'..='_').contains(&nc) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if c.is_control()
            || ('\u{0080}'..='\u{009F}').contains(&c)
            || crate::is_invisible_format(c)
            || is_variation_selector(c)
        {
            continue;
        }
        out.push(c);
    }
    out
}

fn scrub_stderr_message(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let matcher = secret_matcher();
    // Redact both stripped-first (catches split secrets like `sk-\x08proj-...` without
    // truncating at the embedded control byte) and raw (catches delimiter-dependent rules).
    let stripped = strip_ansi_control_invisible(&text);
    let (stripped_redacted, stripped_hits) = matcher.redact(&stripped);
    let (raw_redacted, raw_hits) = matcher.redact(&text);
    let chosen = if raw_hits > stripped_hits {
        let re_stripped = strip_ansi_control_invisible(&raw_redacted);
        matcher.redact(&re_stripped).0
    } else {
        matcher
            .redact(&strip_ansi_control_invisible(&stripped_redacted))
            .0
    };
    strip_ansi_control_invisible(&chosen)
        .chars()
        .take(MAX_STDERR_MSG_CHARS)
        .collect()
}

#[cfg(not(unix))]
fn spawn_pipe_reader<R: Read + Send + 'static>(
    reader: R,
    cap: usize,
    overflow_flag: Option<Arc<AtomicBool>>,
) -> Result<mpsc::Receiver<(Vec<u8>, bool)>, KernelError> {
    // Bounded single-slot channel: worker sends exactly one summary and exits, so
    // the send never blocks even if the caller drops the receiver on timeout.
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("srx-shader-pipe".to_owned())
        .spawn(move || {
            let _ = tx.send(read_bounded_pipe(reader, cap, overflow_flag));
        })
        .map_err(|e| {
            KernelError::PolicyDenied(format!("failed to spawn confined pipe reader: {e}"))
        })?;
    Ok(rx)
}

#[cfg(not(unix))]
fn spawn_stdin_writer(
    mut stdin: ChildStdin,
    payload: Vec<u8>,
) -> Result<mpsc::Receiver<()>, KernelError> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("srx-shader-stdin".to_owned())
        .spawn(move || {
            let _ = stdin.write_all(&payload);
            let _ = stdin.flush();
            drop(stdin);
            let _ = tx.send(());
        })
        .map_err(|e| {
            KernelError::PolicyDenied(format!("failed to spawn confined stdin writer: {e}"))
        })?;
    Ok(rx)
}

#[cfg(not(unix))]
fn recv_with_deadline<T>(
    rx: &mpsc::Receiver<T>,
    deadline: Instant,
) -> Result<T, mpsc::RecvTimeoutError> {
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
}

#[cfg(not(unix))]
fn pipe_recv_err(err: mpsc::RecvTimeoutError) -> KernelError {
    match err {
        mpsc::RecvTimeoutError::Timeout => {
            KernelError::PolicyDenied("sn-shader timeout: pipe held open after exit".to_owned())
        }
        mpsc::RecvTimeoutError::Disconnected => {
            KernelError::PolicyDenied("sn-shader pipe reader disconnected".to_owned())
        }
    }
}

#[cfg(not(unix))]
struct ChildKillGuard<'a> {
    child: &'a mut Child,
    armed: bool,
}

#[cfg(not(unix))]
impl Drop for ChildKillGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            srx_sys::kill_process_group(self.child.id());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(not(unix))]
fn terminate_and_join(
    child: &mut Child,
    writer_rx: Option<mpsc::Receiver<()>>,
    stdout_rx: Option<mpsc::Receiver<(Vec<u8>, bool)>>,
    stderr_rx: Option<mpsc::Receiver<(Vec<u8>, bool)>>,
) {
    srx_sys::kill_process_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
    let deadline = Instant::now() + TERMINATE_GRACE;
    if let Some(rx) = writer_rx {
        let _ = recv_with_deadline(&rx, deadline);
    }
    if let Some(rx) = stdout_rx {
        let _ = recv_with_deadline(&rx, deadline);
    }
    if let Some(rx) = stderr_rx {
        let _ = recv_with_deadline(&rx, deadline);
    }
}

/// Runs an external executable with cleared environment, bounded stdio pipes, and a hard timeout.
pub fn run_confined_stdio_command(
    bin: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    timeout_ms: u32,
) -> Result<Vec<u8>, KernelError> {
    if args.len() > MAX_CONFINED_ARGS {
        return Err(KernelError::PolicyDenied(format!(
            "confined command argument count {} exceeds {MAX_CONFINED_ARGS}",
            args.len()
        )));
    }
    if stdin_bytes.len() > MAX_USER_SHADER_BYTES {
        return Err(KernelError::PolicyDenied(format!(
            "confined command stdin length {} exceeds {MAX_USER_SHADER_BYTES}",
            stdin_bytes.len()
        )));
    }
    validate_executable_bin(bin)?;
    for arg in args {
        if arg.len() > super::MAX_CONFINED_ARG_BYTES
            || arg.chars().any(super::is_disallowed_path_char)
        {
            return Err(KernelError::PolicyDenied(
                "confined command argument exceeds length cap or contains disallowed control/BiDi character"
                    .to_owned(),
            ));
        }
    }
    let effective_ms = if timeout_ms == 0 {
        DEFAULT_SN_SHADER_TIMEOUT_MS
    } else {
        timeout_ms.min(MAX_SN_SHADER_TIMEOUT_MS)
    };
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| KernelError::PolicyDenied(format!("failed to spawn confined command: {e}")))?;

    #[cfg(unix)]
    let (status, stdout_bytes, stderr_bytes) = {
        let out = srx_sys::run_confined_pipes_unix(
            &mut child,
            stdin_bytes,
            MAX_SN_SHADER_ENVELOPE_BYTES,
            MAX_SN_SHADER_STDERR_BYTES,
            Duration::from_millis(u64::from(effective_ms)),
        )
        .map_err(|err| match err {
            srx_sys::ConfinedPipeError::Timeout => {
                KernelError::PolicyDenied("sn-shader timeout".to_owned())
            }
            srx_sys::ConfinedPipeError::PipeHeldOpenAfterExit => {
                KernelError::PolicyDenied("sn-shader timeout: pipe held open after exit".to_owned())
            }
            srx_sys::ConfinedPipeError::StdoutLimitExceeded => KernelError::PolicyDenied(format!(
                "confined command stdout exceeds {MAX_SN_SHADER_ENVELOPE_BYTES} byte limit"
            )),
            srx_sys::ConfinedPipeError::Io(msg) => {
                KernelError::PolicyDenied(format!("confined command I/O failed: {msg}"))
            }
        })?;
        (out.status, out.stdout, out.stderr)
    };

    #[cfg(not(unix))]
    let (status, stdout_bytes, stderr_bytes) = {
        let stdout_overflow_flag = Arc::new(AtomicBool::new(false));
        let mut guard = ChildKillGuard {
            child: &mut child,
            armed: true,
        };
        let writer_rx = guard
            .child
            .stdin
            .take()
            .map(|stdin| spawn_stdin_writer(stdin, stdin_bytes.to_vec()))
            .transpose()?;
        let stdout_rx = guard
            .child
            .stdout
            .take()
            .map(|stdout| {
                spawn_pipe_reader(
                    stdout,
                    MAX_SN_SHADER_ENVELOPE_BYTES,
                    Some(Arc::clone(&stdout_overflow_flag)),
                )
            })
            .transpose()?;
        let stderr_rx = guard
            .child
            .stderr
            .take()
            .map(|stderr| spawn_pipe_reader(stderr, MAX_SN_SHADER_STDERR_BYTES, None))
            .transpose()?;
        guard.armed = false;
        drop(guard);

        let deadline = Instant::now() + Duration::from_millis(u64::from(effective_ms));
        let status = loop {
            if stdout_overflow_flag.load(Ordering::Acquire) {
                terminate_and_join(&mut child, writer_rx, stdout_rx, stderr_rx);
                return Err(KernelError::PolicyDenied(format!(
                    "confined command stdout exceeds {MAX_SN_SHADER_ENVELOPE_BYTES} byte limit"
                )));
            }
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        terminate_and_join(&mut child, writer_rx, stdout_rx, stderr_rx);
                        return Err(KernelError::PolicyDenied("sn-shader timeout".to_owned()));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    terminate_and_join(&mut child, writer_rx, stdout_rx, stderr_rx);
                    return Err(KernelError::PolicyDenied(format!(
                        "confined command wait failed: {e}"
                    )));
                }
            }
        };

        // Never call kill_process_group after try_wait has reaped the leader PID (PID-reuse risk).
        let pipe_deadline = Instant::now() + TERMINATE_GRACE;
        let (stdout_bytes, stdout_overflow) = match stdout_rx {
            Some(rx) => match recv_with_deadline(&rx, pipe_deadline) {
                Ok(pair) => pair,
                Err(_) if stdout_overflow_flag.load(Ordering::Acquire) => {
                    return Err(KernelError::PolicyDenied(format!(
                        "confined command stdout exceeds {MAX_SN_SHADER_ENVELOPE_BYTES} byte limit"
                    )));
                }
                Err(err) => return Err(pipe_recv_err(err)),
            },
            None => (Vec::new(), false),
        };
        // Check overflow before waiting on stderr so a descendant holding stderr open never masks it.
        if stdout_overflow || stdout_overflow_flag.load(Ordering::Acquire) {
            return Err(KernelError::PolicyDenied(format!(
                "confined command stdout exceeds {MAX_SN_SHADER_ENVELOPE_BYTES} byte limit"
            )));
        }
        let (stderr_bytes, _) = match stderr_rx {
            Some(rx) => recv_with_deadline(&rx, pipe_deadline).map_err(pipe_recv_err)?,
            None => (Vec::new(), false),
        };
        if let Some(rx) = writer_rx {
            let _ = recv_with_deadline(&rx, Instant::now() + WRITER_NORMAL_GRACE);
        }
        (status, stdout_bytes, stderr_bytes)
    };

    if !status.success() {
        let safe_err = scrub_stderr_message(&stderr_bytes);
        return Err(KernelError::PolicyDenied(format!(
            "confined command exited with {status}: {safe_err}"
        )));
    }
    Ok(stdout_bytes)
}
