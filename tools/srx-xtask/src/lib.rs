pub mod airgap;
pub mod arcade;
pub mod arch;
pub mod attest;
pub mod backlog;
pub mod bench;
pub mod cdp;
pub mod claims;
pub mod cuj1;
pub mod dispatch;
pub mod enterprise;
pub mod evidence;
pub mod ffi_header;
pub mod flagship;
pub mod gui;
pub mod hook;
pub mod island;
pub mod journeys;
pub mod learn;
pub mod learn_core;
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
pub mod surface;
pub mod tdd;
pub mod tdd_metrics;
pub mod tiers;
pub mod validate;
pub mod wall;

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

/// Returns `true` for Unicode bidirectional override and isolate controls (ADR-0034).
pub const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` for the canonical superset of bidi-override and invisible format scalars (ADR-0034).
pub const fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Returns `true` for Unicode control characters or any scalar matched by [`is_invisible_format`].
pub fn is_invisible_or_control(ch: char) -> bool {
    ch.is_control() || is_invisible_format(ch)
}

#[cfg(test)]
mod tests {
    use super::{
        drain_bounded_stream, is_bidi_override, is_invisible_format, is_invisible_or_control,
    };

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"tree"), 4);
        assert_eq!(exact, b"tree");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"tree-overflow"), 4);
        assert_eq!(capped, b"tree");
        assert!(trunc_over);
    }

    #[test]
    fn adr0034_canonical_invisible_format_and_control_predicates() {
        for ch in [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}',
        ] {
            assert!(is_bidi_override(ch));
            assert!(is_invisible_format(ch));
            assert!(is_invisible_or_control(ch));
        }
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{180E}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{2065}',
            '\u{206A}',
            '\u{206F}',
            '\u{3164}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{FFFA}',
            '\u{FFFB}',
            '\u{E0000}',
            '\u{E007F}',
        ] {
            assert!(is_invisible_format(ch), "missing U+{:04X}", ch as u32);
            assert!(is_invisible_or_control(ch), "missing U+{:04X}", ch as u32);
        }
        for ch in ['\0', '\n', '\r', '\t', '\x1b', '\u{0085}'] {
            assert!(is_invisible_or_control(ch));
        }
        for ch in ['a', ' ', 'é', '0', '/'] {
            assert!(!is_bidi_override(ch));
            assert!(!is_invisible_format(ch));
            assert!(!is_invisible_or_control(ch));
        }
    }
}
