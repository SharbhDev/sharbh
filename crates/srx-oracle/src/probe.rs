//! Bounded, streaming command holdout probe with timeout and output-size enforcement.

use crate::{AuthorView, HoldoutProbe, OracleError, ProbeLiveness, ProbeRunOutcome};
use sha2::{Digest, Sha256};
use srx_proto::{
    Bucket, ChangeId, ContentDigest, EvidenceTier, Oid, ProtoVersion, RepoHashAlgo, Verdict,
    VerificationEnvelope, VerificationStatus,
};
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Default wall-clock timeout for a command probe in milliseconds.
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 30_000;
/// Maximum allowed wall-clock timeout for a command probe in milliseconds.
pub const MAX_PROBE_TIMEOUT_MS: u64 = 300_000;
/// Default per-stream output byte cap for a command probe.
pub const DEFAULT_PROBE_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
/// Minimum allowed per-stream output byte cap for a command probe.
pub const MIN_PROBE_OUTPUT_BYTES: u64 = 1024;
/// Maximum allowed per-stream output byte cap for a command probe.
pub const MAX_PROBE_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum byte length allowed for a probe executable path or name.
pub const MAX_PROBE_PROGRAM_BYTES: usize = 1_024;
/// Maximum argument count allowed for a probe invocation.
pub const MAX_PROBE_ARGS: usize = 256;
/// Maximum byte length allowed for one probe argument.
pub const MAX_PROBE_ARG_BYTES: usize = 16 * 1024;
/// Maximum combined byte length across all probe arguments.
pub const MAX_PROBE_TOTAL_ARG_BYTES: usize = 64 * 1024;

const POLL_INTERVAL: Duration = Duration::from_millis(5);
const STREAM_CHUNK_BYTES: usize = 16 * 1024;

/// Maps a process exit code to a [`VerificationStatus`].
pub fn classify_exit_code(code: Option<i32>) -> VerificationStatus {
    if code == Some(0) {
        VerificationStatus::Verified
    } else {
        VerificationStatus::Violated
    }
}

/// Command-backed [`HoldoutProbe`] that hashes stdout/stderr in O(1) memory and kills runaway children.
#[derive(Clone, Debug)]
pub struct BoundedCommandProbe {
    program: String,
    args: Vec<String>,
    timeout_ms: u64,
    max_output_bytes: u64,
}

impl BoundedCommandProbe {
    /// Creates a probe with default timeout and output caps.
    pub fn new(program: String, args: Vec<String>) -> Self {
        Self {
            program,
            args,
            timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
            max_output_bytes: DEFAULT_PROBE_OUTPUT_BYTES,
        }
    }

    /// Sets the wall-clock timeout in milliseconds (`1..=MAX_PROBE_TIMEOUT_MS`).
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Result<Self, OracleError> {
        if timeout_ms == 0 || timeout_ms > MAX_PROBE_TIMEOUT_MS {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("probe timeout_ms must be between 1 and {MAX_PROBE_TIMEOUT_MS}"),
            });
        }
        self.timeout_ms = timeout_ms;
        Ok(self)
    }

    /// Sets the per-stream output cap in bytes (`MIN_PROBE_OUTPUT_BYTES..=MAX_PROBE_OUTPUT_BYTES`).
    pub fn with_max_output_bytes(mut self, max_bytes: u64) -> Result<Self, OracleError> {
        if !(MIN_PROBE_OUTPUT_BYTES..=MAX_PROBE_OUTPUT_BYTES).contains(&max_bytes) {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!(
                    "probe max_output_bytes must be between {MIN_PROBE_OUTPUT_BYTES} and {MAX_PROBE_OUTPUT_BYTES}"
                ),
            });
        }
        self.max_output_bytes = max_bytes;
        Ok(self)
    }
}

fn drain_stream_hashed<R: Read>(
    mut reader: R,
    max_bytes: u64,
    exceeded: Arc<AtomicBool>,
) -> Result<(u64, [u8; 32]), String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    exceeded.store(true, Ordering::Release);
                    return Ok((total, [0u8; 32]));
                }
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok((total, out))
}

fn join_stream(
    handle: thread::JoinHandle<Result<(u64, [u8; 32]), String>>,
    label: &str,
) -> Result<(u64, [u8; 32]), OracleError> {
    match handle.join() {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(e)) => Err(OracleError::IsolationCheckFailed {
            reason: format!("probe {label} read failed: {e}"),
        }),
        Err(_) => Err(OracleError::IsolationCheckFailed {
            reason: format!("probe {label} reader thread panicked"),
        }),
    }
}

impl HoldoutProbe for BoundedCommandProbe {
    fn run_liveness(&self) -> Result<ProbeLiveness, OracleError> {
        let clean_control_ok = matches!(classify_exit_code(Some(0)), VerificationStatus::Verified);
        let planted_positive_ok =
            matches!(classify_exit_code(Some(1)), VerificationStatus::Violated);
        Ok(ProbeLiveness {
            detector_id: "oracle-cmd-probe".to_owned(),
            detector_version: env!("CARGO_PKG_VERSION").to_owned(),
            clean_control_ok,
            planted_positive_ok,
        })
    }

    fn run_probe(
        &self,
        target_root: &Path,
        view: &AuthorView,
    ) -> Result<ProbeRunOutcome, OracleError> {
        let safe_prog = crate::sanitize_oracle_text(&self.program, 128);
        if self.timeout_ms == 0 || self.timeout_ms > MAX_PROBE_TIMEOUT_MS {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("probe timeout_ms must be between 1 and {MAX_PROBE_TIMEOUT_MS}"),
            });
        }
        if !(MIN_PROBE_OUTPUT_BYTES..=MAX_PROBE_OUTPUT_BYTES).contains(&self.max_output_bytes) {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!(
                    "probe max_output_bytes must be between {MIN_PROBE_OUTPUT_BYTES} and {MAX_PROBE_OUTPUT_BYTES}"
                ),
            });
        }
        if self.program.trim().is_empty()
            || self.program.trim() != self.program
            || self.program.starts_with('-')
            || self.program.len() > MAX_PROBE_PROGRAM_BYTES
            || Path::new(&self.program)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || self
                .program
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!(
                    "probe program must be a trimmed 1..={MAX_PROBE_PROGRAM_BYTES} byte path without leading '-', parent traversal, control, or invisible chars"
                ),
            });
        }
        #[cfg(unix)]
        if (self.program.contains('/') || Path::new(&self.program).exists())
            && let Ok(prog_meta) = std::fs::metadata(&self.program)
        {
            use std::os::unix::fs::PermissionsExt;
            if (prog_meta.permissions().mode() & 0o002) != 0 {
                return Err(OracleError::IsolationCheckFailed {
                    reason: format!("probe program '{safe_prog}' must not be world-writable"),
                });
            }
        }
        let total_arg_bytes = self
            .args
            .iter()
            .try_fold(0usize, |acc, a| acc.checked_add(a.len()))
            .unwrap_or(usize::MAX);
        if self.args.len() > MAX_PROBE_ARGS
            || total_arg_bytes > MAX_PROBE_TOTAL_ARG_BYTES
            || self.args.iter().any(|a| {
                a.len() > MAX_PROBE_ARG_BYTES
                    || a.contains('\0')
                    || a.chars().any(crate::is_invisible_format)
            })
        {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!(
                    "probe args must be <= {MAX_PROBE_ARGS} entries of <= {MAX_PROBE_ARG_BYTES} bytes (<= {MAX_PROBE_TOTAL_ARG_BYTES} total) without NUL or invisible chars"
                ),
            });
        }
        if target_root.as_os_str().is_empty()
            || target_root
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || target_root
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(OracleError::IsolationCheckFailed {
                reason: "probe target_root must be non-empty without parent traversal, control, or invisible chars".to_owned(),
            });
        }
        let root_meta = std::fs::symlink_metadata(target_root).map_err(|e| {
            OracleError::IsolationCheckFailed {
                reason: format!("inspect probe target_root failed: {e}"),
            }
        })?;
        if root_meta.file_type().is_symlink() {
            return Err(OracleError::CustodySymlinkRejected {
                rel_path: target_root.display().to_string(),
            });
        }
        if !root_meta.file_type().is_dir() {
            return Err(OracleError::IsolationCheckFailed {
                reason: "probe target_root must be a regular directory".to_owned(),
            });
        }

        let safe_path = if cfg!(windows) {
            r"C:\Windows\System32"
        } else {
            "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"
        };
        let timeout = Duration::from_millis(self.timeout_ms);
        let start = Instant::now();
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .current_dir(target_root)
            .env_clear()
            .env("PATH", safe_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("probe command '{safe_prog}' failed to spawn: {e}"),
            })?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| OracleError::IsolationCheckFailed {
                reason: format!("probe command '{safe_prog}' missing stdout pipe"),
            })?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| OracleError::IsolationCheckFailed {
                reason: format!("probe command '{safe_prog}' missing stderr pipe"),
            })?;

        let stdout_exceeded = Arc::new(AtomicBool::new(false));
        let stderr_exceeded = Arc::new(AtomicBool::new(false));
        let max_bytes = self.max_output_bytes;

        let out_flag = Arc::clone(&stdout_exceeded);
        let stdout_handle = thread::spawn(move || drain_stream_hashed(stdout, max_bytes, out_flag));
        let err_flag = Arc::clone(&stderr_exceeded);
        let stderr_handle = thread::spawn(move || drain_stream_hashed(stderr, max_bytes, err_flag));

        let status = loop {
            if stdout_exceeded.load(Ordering::Acquire) || stderr_exceeded.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(OracleError::IsolationCheckFailed {
                    reason: format!(
                        "probe command '{safe_prog}' exceeded output limit of {} bytes",
                        self.max_output_bytes
                    ),
                });
            }
            if start.elapsed() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(OracleError::IsolationCheckFailed {
                    reason: format!(
                        "probe command '{safe_prog}' timed out after {} ms",
                        self.timeout_ms
                    ),
                });
            }
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => thread::sleep(POLL_INTERVAL),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(OracleError::IsolationCheckFailed {
                        reason: format!("wait probe command '{safe_prog}' failed: {e}"),
                    });
                }
            }
        };

        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (stdout_len, stdout_hash) = join_stream(stdout_handle, "stdout")?;
        let (stderr_len, stderr_hash) = join_stream(stderr_handle, "stderr")?;

        if stdout_exceeded.load(Ordering::Relaxed) || stderr_exceeded.load(Ordering::Relaxed) {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!(
                    "probe command '{safe_prog}' exceeded output limit of {} bytes",
                    self.max_output_bytes
                ),
            });
        }

        let mut hasher = Sha256::new();
        hasher.update(b"srx.oracle.probe/v2\0");
        hasher.update(status.code().unwrap_or(-1).to_le_bytes());
        hasher.update(stdout_len.to_le_bytes());
        hasher.update(stdout_hash);
        hasher.update(stderr_len.to_le_bytes());
        hasher.update(stderr_hash);
        let digest = hasher.finalize();
        let mut evidence_bytes = [0u8; 32];
        evidence_bytes.copy_from_slice(&digest);

        let verify_status = classify_exit_code(status.code());
        let verdict = verify_status.to_verdict();
        let summary = if matches!(verdict, Verdict::Pass) {
            "holdout probe command exited 0".to_owned()
        } else {
            format!(
                "holdout probe command exited {:?}",
                status.code().unwrap_or(-1)
            )
        };

        Ok(ProbeRunOutcome {
            bucket: Bucket::Deterministic,
            envelope: VerificationEnvelope {
                schema_version: ProtoVersion::CURRENT,
                envelope_id: *Uuid::now_v7().as_bytes(),
                change_id: ChangeId(view.run_id),
                tree_oid: Oid {
                    algo: RepoHashAlgo::Sha256,
                    bytes: view.candidate_bundle_sha256.0,
                },
                pre_tree_sha384: view.candidate_tree_sha384,
                post_tree_sha384: view.candidate_tree_sha384,
                bucket: Bucket::Deterministic,
                tier: EvidenceTier::BoundedProof,
                status: verify_status,
                verdict,
                verifier_id: "srx-oracle-cmd".to_owned(),
                tool_version: env!("CARGO_PKG_VERSION").to_owned(),
                eval_utc: view.eval_utc.0.clone(),
                duration_ms,
                evidence_digest: ContentDigest(evidence_bytes),
                read_only_verified: false,
                summary,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EvalUtc;
    use srx_proto::{Sha256Digest, Sha384Digest};

    fn dummy_view() -> AuthorView {
        AuthorView {
            run_id: [1u8; 16],
            task_id: "task-1".to_owned(),
            candidate_bundle_sha256: Sha256Digest([2u8; 32]),
            candidate_tree_sha384: Sha384Digest([3u8; 48]),
            eval_utc: EvalUtc("2026-12-25T00:00:00Z".to_owned()),
            requested_suite_id: "suite-1".to_owned(),
        }
    }

    #[test]
    fn probe_rejects_untrimmed_leading_dash_parent_traversal_and_total_arg_overflow() {
        let dir = std::env::temp_dir();
        let view = dummy_view();
        for bad_prog in [" /bin/true", "/bin/true ", "-v", "/usr/../bin/true"] {
            let probe = BoundedCommandProbe::new(bad_prog.to_owned(), Vec::new());
            assert!(
                matches!(
                    probe.run_probe(&dir, &view),
                    Err(OracleError::IsolationCheckFailed { .. })
                ),
                "expected rejection for program {bad_prog:?}"
            );
        }

        let big_args = vec!["a".repeat(MAX_PROBE_ARG_BYTES); 5];
        let probe = BoundedCommandProbe::new("true".to_owned(), big_args);
        assert!(matches!(
            probe.run_probe(&dir, &view),
            Err(OracleError::IsolationCheckFailed { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn probe_rejects_world_writable_executable() -> Result<(), std::io::Error> {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-probe-ww-{nanos}"));
        std::fs::create_dir_all(&dir)?;
        let prog = dir.join("probe.sh");
        std::fs::write(&prog, "#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o777))?;

        let probe = BoundedCommandProbe::new(prog.to_string_lossy().into_owned(), Vec::new());
        let res = probe.run_probe(&dir, &dummy_view());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(res, Err(OracleError::IsolationCheckFailed { .. })));
        Ok(())
    }
}
