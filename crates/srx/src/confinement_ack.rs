//! One-time `UserGlobal` acknowledgment gate for `EgressEnforcement::BestEffort` OS confinement (`S-05`, `Q3`).
//!
//! Stores a single host-scoped row in `srx-kernel.db` (`KERNEL_V18_DDL`) under `ConfigLayer::UserGlobal`.
//! Strictly non-destructive when queried from `srx doctor` (`KernelStore::open_read_only`).

use serde::Serialize;
use srx_kernel::ConfigLayer;
use srx_proto::{
    CMD_CONFINEMENT_ACK_RECORD, ConfinementAckRecordReq, ConfinementAckRecordResp, SocketPlane,
    is_invisible_format,
};
use srx_sandbox::{DoctorReport, EgressEnforcement};
use srx_store::{BestEffortAcknowledgment, KernelStore};
use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// SQLite filename inside the Sharbh state directory.
pub const KERNEL_DB_FILENAME: &str = "srx-kernel.db";

const MAX_HOST_ID_BYTES: usize = 255;

/// Diagnostic status emitted by `srx doctor` for `BestEffort` OS confinement acknowledgment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BestEffortDoctorStatus {
    pub required: bool,
    pub acknowledged: bool,
    pub scope: &'static str,
    pub host_id: String,
    pub os: String,
    pub egress_tier: String,
    pub backend_id: String,
    pub acknowledged_ns: Option<i64>,
}

/// Outcome of checking or recording the one-time `UserGlobal` acknowledgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BestEffortGateOutcome {
    NotRequired,
    AlreadyAcknowledged(BestEffortAcknowledgment),
    RecordedNow(BestEffortAcknowledgment),
}

fn sanitize_host_id(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format(*c))
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut out = cleaned;
    if out.len() > MAX_HOST_ID_BYTES {
        let mut end = MAX_HOST_ID_BYTES;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Resolves a bounded, control-free host identifier without unsafe code.
pub fn current_host_id() -> String {
    #[cfg(unix)]
    {
        if let Ok(val) = std::env::var("HOSTNAME")
            && let Some(clean) = sanitize_host_id(&val)
        {
            return clean;
        }
        if let Ok(canonical) = fs::canonicalize("/etc/hostname")
            && let Ok(bytes) = srx_sys::read_regular_file_capped(&canonical, 1024, "hostname")
            && let Ok(raw) = String::from_utf8(bytes)
            && let Some(clean) = sanitize_host_id(&raw)
        {
            return clean;
        }
        if let Ok(output) = std::process::Command::new("hostname").output()
            && output.status.success()
            && let Ok(text) = String::from_utf8(output.stdout)
            && let Some(clean) = sanitize_host_id(&text)
        {
            return clean;
        }
    }
    #[cfg(windows)]
    {
        if let Ok(val) = std::env::var("COMPUTERNAME")
            && let Some(clean) = sanitize_host_id(&val)
        {
            return clean;
        }
    }
    "localhost".to_owned()
}

fn current_unix_ns() -> i64 {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    i64::try_from(ns).unwrap_or(i64::MAX).max(1)
}

fn query_existing_row(
    state_dir: &Path,
    host_id: &str,
    os: &str,
) -> Option<BestEffortAcknowledgment> {
    let db_path = state_dir.join(KERNEL_DB_FILENAME);
    if !db_path.is_file() {
        return None;
    }
    let store = KernelStore::open_read_only(&db_path).ok()?;
    store.get_best_effort_acknowledgment(host_id, os).ok()?
}

/// Queries the `BestEffort` acknowledgment status non-destructively for `srx doctor`.
///
/// Never creates `state_dir` or `srx-kernel.db`.
pub fn query_best_effort_status(state_dir: &Path, report: &DoctorReport) -> BestEffortDoctorStatus {
    let host_id = current_host_id();
    let required = report.egress_enforcement == EgressEnforcement::BestEffort;
    let row = query_existing_row(state_dir, &host_id, &report.os);
    BestEffortDoctorStatus {
        required,
        acknowledged: row.is_some(),
        scope: "UserGlobal",
        host_id,
        os: report.os.clone(),
        egress_tier: format!("{:?}", report.egress_enforcement),
        backend_id: report.backend_id.clone(),
        acknowledged_ns: row.map(|r| r.acknowledged_ns),
    }
}

fn ensure_state_dir(state_dir: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(state_dir)
        .map_err(|e| format!("failed to create state dir '{}': {e}", state_dir.display()))
}

fn record_row(
    state_dir: &Path,
    host_id: &str,
    os: &str,
    backend_id: &str,
) -> Result<BestEffortAcknowledgment, String> {
    ensure_state_dir(state_dir)?;
    let db_path = state_dir.join(KERNEL_DB_FILENAME);
    let store = match KernelStore::open(&db_path) {
        Ok(store) => store,
        Err(e) => {
            let raw = e.to_string();
            if raw.contains("custody lock") && raw.contains("another writer") {
                // Record via the running daemon when `srxd` owns the kernel store lock.
                let rpc_req = ConfinementAckRecordReq {
                    host_id: host_id.to_owned(),
                    os: os.to_owned(),
                    backend_id: backend_id.to_owned(),
                };
                if let Ok(resp) =
                    crate::client::rpc_call::<ConfinementAckRecordReq, ConfinementAckRecordResp>(
                        state_dir,
                        SocketPlane::Client,
                        CMD_CONFINEMENT_ACK_RECORD,
                        &rpc_req,
                    )
                {
                    return Ok(BestEffortAcknowledgment {
                        host_id: resp.host_id,
                        os: resp.os,
                        egress_tier: "BestEffort".to_owned(),
                        backend_id: resp.backend_id,
                        acknowledged_ns: resp.acknowledged_ns,
                        scope: resp.layer,
                    });
                }
                let dir = format!(
                    "'{}'",
                    state_dir.display().to_string().replace('\'', "'\\''")
                );
                return Err(format!(
                    "cannot record the one-time acknowledgment while srxd runs. Run these commands, then try again:\n  srx daemon stop --state-dir {dir}\n  srx --acknowledge-best-effort --state-dir {dir}\n  srx daemon start --state-dir {dir}"
                ));
            }
            return Err(format!(
                "failed to open kernel store '{}': {e}",
                db_path.display()
            ));
        }
    };
    store
        .record_best_effort_acknowledgment(
            host_id,
            os,
            backend_id,
            current_unix_ns(),
            ConfigLayer::UserGlobal,
        )
        .map_err(|e| format!("failed to record UserGlobal BestEffort acknowledgment: {e}"))
}

/// Records the one-time `UserGlobal` acknowledgment row using the host `DoctorReport`.
pub fn record_best_effort_ack(
    state_dir: &Path,
    report: &DoctorReport,
    host_id: &str,
) -> Result<BestEffortAcknowledgment, String> {
    record_row(state_dir, host_id, &report.os, &report.backend_id)
}

/// Enforces the one-time `UserGlobal` acknowledgment gate using caller-supplied I/O streams.
#[allow(clippy::too_many_arguments)]
pub fn ensure_best_effort_acknowledged_with_io<R: BufRead, W: Write>(
    state_dir: &Path,
    egress_enforcement: EgressEnforcement,
    backend_id: &str,
    os: &str,
    host_id: &str,
    interactive_tty: bool,
    explicit_ack_flag: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<BestEffortGateOutcome, String> {
    if egress_enforcement != EgressEnforcement::BestEffort {
        return Ok(BestEffortGateOutcome::NotRequired);
    }
    if let Some(existing) = query_existing_row(state_dir, host_id, os) {
        return Ok(BestEffortGateOutcome::AlreadyAcknowledged(existing));
    }
    if explicit_ack_flag {
        let row = record_row(state_dir, host_id, os, backend_id)?;
        return Ok(BestEffortGateOutcome::RecordedNow(row));
    }
    if !interactive_tty {
        return Err(format!(
            "BestEffort OS confinement on {os} (backend={backend_id}, host={host_id}) requires a one-time UserGlobal acknowledgment; run interactively or pass --acknowledge-best-effort"
        ));
    }
    let _ = writeln!(
        writer,
        "WARNING: OS backend '{backend_id}' on {os} provides BestEffort egress enforcement (cannot enforce strict airgap alone)."
    );
    let _ = write!(
        writer,
        "Type 'yes' to record a one-time UserGlobal acknowledgment for host '{host_id}' [yes/no]: "
    );
    let _ = writer.flush();
    let mut line = String::new();
    let read_bytes = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed to read BestEffort acknowledgment response: {e}"))?;
    if read_bytes == 0 {
        return Err(
            "BestEffort confinement acknowledgment cancelled (no input); session blocked"
                .to_owned(),
        );
    }
    let answer = line.trim().to_ascii_lowercase();
    if answer == "yes" || answer == "y" {
        let row = record_row(state_dir, host_id, os, backend_id)?;
        return Ok(BestEffortGateOutcome::RecordedNow(row));
    }
    Err(
        "BestEffort confinement acknowledgment declined; session blocked until UserGlobal acknowledgment is recorded"
            .to_owned(),
    )
}

/// Enforces the one-time `UserGlobal` acknowledgment gate using process stdin and stderr.
pub fn ensure_best_effort_acknowledged(
    state_dir: &Path,
    report: &DoctorReport,
    interactive_tty: bool,
    explicit_ack_flag: bool,
) -> Result<BestEffortGateOutcome, String> {
    let host_id = current_host_id();
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = std::io::stderr();
    ensure_best_effort_acknowledged_with_io(
        state_dir,
        report.egress_enforcement,
        &report.backend_id,
        &report.os,
        &host_id,
        interactive_tty,
        explicit_ack_flag,
        &mut reader,
        &mut stderr,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use uuid::Uuid;

    fn temp_state_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("srx-ack-{tag}-{}", Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn interactive_first_run_prompts_once_and_later_runs_skip_prompt() -> Result<(), String> {
        let sd = temp_state_dir("interactive");
        let mut out1 = Vec::new();
        let mut in1 = Cursor::new(b"yes\n");
        let first = ensure_best_effort_acknowledged_with_io(
            &sd,
            EgressEnforcement::BestEffort,
            "macos-seatbelt",
            "macos",
            "host-a",
            true,
            false,
            &mut in1,
            &mut out1,
        )?;
        assert!(matches!(first, BestEffortGateOutcome::RecordedNow(_)));
        let prompt = String::from_utf8_lossy(&out1);
        assert!(prompt.contains("BestEffort"));
        assert!(prompt.contains("UserGlobal"));

        let mut out2 = Vec::new();
        let mut in2 = Cursor::new(b"");
        let second = ensure_best_effort_acknowledged_with_io(
            &sd,
            EgressEnforcement::BestEffort,
            "macos-seatbelt",
            "macos",
            "host-a",
            true,
            false,
            &mut in2,
            &mut out2,
        )?;
        assert!(matches!(
            second,
            BestEffortGateOutcome::AlreadyAcknowledged(_)
        ));
        assert!(
            out2.is_empty(),
            "second session must not prompt: {}",
            String::from_utf8_lossy(&out2)
        );
        let _ = fs::remove_dir_all(&sd);
        Ok(())
    }

    #[test]
    fn decline_and_eof_block_without_recording() {
        let sd = temp_state_dir("decline");
        let mut out = Vec::new();
        let mut no_in = Cursor::new(b"no\n");
        assert!(
            ensure_best_effort_acknowledged_with_io(
                &sd,
                EgressEnforcement::BestEffort,
                "macos-seatbelt",
                "macos",
                "host-b",
                true,
                false,
                &mut no_in,
                &mut out,
            )
            .is_err()
        );
        let mut eof_in = Cursor::new(b"");
        assert!(
            ensure_best_effort_acknowledged_with_io(
                &sd,
                EgressEnforcement::BestEffort,
                "macos-seatbelt",
                "macos",
                "host-b",
                true,
                false,
                &mut eof_in,
                &mut out,
            )
            .is_err()
        );
        assert!(!sd.join(KERNEL_DB_FILENAME).exists());
        let _ = fs::remove_dir_all(&sd);
    }

    #[test]
    fn non_tty_blocks_until_explicit_flag_then_allows_subsequent_runs() -> Result<(), String> {
        let sd = temp_state_dir("nontty");
        let mut out = Vec::new();
        let mut empty = Cursor::new(b"");
        let blocked = ensure_best_effort_acknowledged_with_io(
            &sd,
            EgressEnforcement::BestEffort,
            "macos-seatbelt",
            "macos",
            "host-c",
            false,
            false,
            &mut empty,
            &mut out,
        );
        assert!(blocked.is_err());

        let recorded = ensure_best_effort_acknowledged_with_io(
            &sd,
            EgressEnforcement::BestEffort,
            "macos-seatbelt",
            "macos",
            "host-c",
            false,
            true,
            &mut empty,
            &mut out,
        )?;
        assert!(matches!(recorded, BestEffortGateOutcome::RecordedNow(_)));

        let later = ensure_best_effort_acknowledged_with_io(
            &sd,
            EgressEnforcement::BestEffort,
            "macos-seatbelt",
            "macos",
            "host-c",
            false,
            false,
            &mut empty,
            &mut out,
        )?;
        assert!(matches!(
            later,
            BestEffortGateOutcome::AlreadyAcknowledged(_)
        ));
        let _ = fs::remove_dir_all(&sd);
        Ok(())
    }

    #[test]
    fn strict_enforcement_skips_prompt_and_doctor_is_non_destructive() -> Result<(), String> {
        let sd = temp_state_dir("strict");
        let mut out = Vec::new();
        let mut empty = Cursor::new(b"");
        let res = ensure_best_effort_acknowledged_with_io(
            &sd,
            EgressEnforcement::Strict,
            "linux-jail",
            "linux",
            "host-d",
            false,
            false,
            &mut empty,
            &mut out,
        )?;
        assert_eq!(res, BestEffortGateOutcome::NotRequired);
        assert!(!sd.join(KERNEL_DB_FILENAME).exists());

        let report = srx_sandbox::run_doctor_probes();
        let status = query_best_effort_status(&sd, &report);
        assert!(!status.acknowledged);
        assert!(!sd.join(KERNEL_DB_FILENAME).exists());
        let _ = fs::remove_dir_all(&sd);
        Ok(())
    }

    #[test]
    fn running_daemon_lock_yields_actionable_recovery_message() -> Result<(), String> {
        let sd = temp_state_dir("locked");
        fs::create_dir_all(&sd).map_err(|e| e.to_string())?;
        let db_path = sd.join(KERNEL_DB_FILENAME);
        // Simulate a running srxd that holds the kernel-store custody lock.
        let _daemon = KernelStore::open(&db_path).map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        let mut yes_in = Cursor::new(b"yes\n");
        let err = match ensure_best_effort_acknowledged_with_io(
            &sd,
            EgressEnforcement::BestEffort,
            "macos-seatbelt",
            "macos",
            "host-lock",
            true,
            false,
            &mut yes_in,
            &mut out,
        ) {
            Ok(_) => {
                return Err("recording must fail while another writer holds the lock".to_owned());
            }
            Err(e) => e,
        };
        assert!(
            err.contains("srx daemon stop"),
            "message must tell the user the recovery step: {err}"
        );
        assert!(
            !err.contains("custody lock") && !err.contains("another writer"),
            "message must not leak the raw storage fault: {err}"
        );
        let _ = fs::remove_dir_all(&sd);
        Ok(())
    }
}
