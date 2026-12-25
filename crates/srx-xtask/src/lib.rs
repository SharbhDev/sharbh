pub mod airgap;
pub mod arcade;
pub mod attest;
pub mod backlog;
pub mod bench;
pub mod dispatch;
pub mod enterprise;
pub mod flagship;
pub mod gui;
pub mod hook;
pub mod island;
pub mod journeys;
pub mod morph;
pub mod package;
pub mod pqc;
pub mod ratchet;
pub mod release;
pub mod repro;
pub mod sha256;
pub mod site;
pub mod sn;
pub mod soak;
pub mod tdd;
pub mod validate;

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CARGO_CAPTURE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CARGO_CAPTURE_STDOUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_CARGO_CAPTURE_STDERR_BYTES: usize = 256 * 1024;
const CARGO_CAPTURE_POLL_INTERVAL: Duration = Duration::from_millis(10);

fn drain_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(cap).read_to_end(&mut buf);
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        (buf, true)
    } else {
        (buf, false)
    }
}

pub fn capture_cargo_stdout(repo_root: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to run cargo {:?}: {e}", args))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "stdout pipe missing".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "stderr pipe missing".to_owned())?;
    let stdout_handle = std::thread::spawn(move || {
        drain_bounded_stream(stdout_pipe, MAX_CARGO_CAPTURE_STDOUT_BYTES)
    });
    let stderr_handle = std::thread::spawn(move || {
        drain_bounded_stream(stderr_pipe, MAX_CARGO_CAPTURE_STDERR_BYTES)
    });

    let deadline = Instant::now() + CARGO_CAPTURE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "cargo {:?} timed out after {}s",
                        args,
                        CARGO_CAPTURE_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(CARGO_CAPTURE_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("Failed waiting for cargo {:?}: {e}", args));
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let (stderr, _) = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    if !status.success() {
        return Err(format!(
            "cargo {:?} failed: {}",
            args,
            String::from_utf8_lossy(&stderr)
        ));
    }
    if stdout_truncated {
        return Err(format!(
            "cargo {:?} output exceeded {MAX_CARGO_CAPTURE_STDOUT_BYTES} bytes",
            args
        ));
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

fn normalize_crate_byte(b: u8) -> u8 {
    if b == b'_' {
        b'-'
    } else {
        b.to_ascii_lowercase()
    }
}

pub fn tree_contains_crate(tree: &str, name: &str) -> bool {
    tree.lines().any(|line| {
        let trimmed = line.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        let pkg = trimmed.split_whitespace().next().unwrap_or("");
        pkg.len() == name.len()
            && pkg
                .bytes()
                .zip(name.bytes())
                .all(|(a, b)| normalize_crate_byte(a) == normalize_crate_byte(b))
    })
}

#[cfg(test)]
mod tests {
    use super::drain_bounded_stream;

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"tree"), 4);
        assert_eq!(exact, b"tree");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"tree-overflow"), 4);
        assert_eq!(capped, b"tree");
        assert!(trunc_over);
    }
}
