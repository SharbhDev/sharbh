//! Single-active lease records, worker crash quarantine helpers, and port leases.

use crate::{Generation, KernelError, LeaseId, NodeState, TaskId, WorkerId};
use serde::{Deserialize, Serialize};

/// Sliding window for worker crash quarantine (`60 s`).
pub const WORKER_CRASH_WINDOW_NS: i64 = 60_000_000_000;

/// Crash count inside [`WORKER_CRASH_WINDOW_NS`] that triggers quarantine.
pub const WORKER_QUARANTINE_THRESHOLD: usize = 5;

/// Exponential restart backoff steps (`200 ms`, `2 s`, `10 s`, `30 s` cap).
pub const BACKOFF_STEPS_NS: [i64; 4] = [200_000_000, 2_000_000_000, 10_000_000_000, 30_000_000_000];

/// Maximum persisted UTF-8 byte length for a sanitized quarantine reason.
pub const MAX_QUARANTINE_REASON_BYTES: usize = 512;

fn is_invisible_or_bidi(c: char) -> bool {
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
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_quarantine_reason(reason: &str) -> String {
    let mut cleaned = String::with_capacity(reason.len().min(MAX_QUARANTINE_REASON_BYTES));
    let mut prev_space = true;
    for ch in reason.chars() {
        if is_invisible_or_bidi(ch) {
            continue;
        }
        let mapped = if matches!(ch, '\n' | '\r' | '\t') {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if cleaned.len() + mapped.len_utf8() > MAX_QUARANTINE_REASON_BYTES {
            break;
        }
        cleaned.push(mapped);
    }
    while cleaned.ends_with(' ') {
        cleaned.pop();
    }
    if cleaned.is_empty() {
        "unspecified".to_owned()
    } else {
        cleaned
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRecord {
    pub lease_id: LeaseId,
    pub task_id: TaskId,
    pub worker_id: WorkerId,
    pub generation: Generation,
    pub fencing_token: u64,
    pub acquired_ns: i64,
    pub expires_ns: i64,
    pub heartbeat_ns: i64,
    pub released_ns: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerState {
    Idle,
    Active,
    Backoff,
    Quarantined,
    Evicted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerHealth {
    pub worker_id: WorkerId,
    pub role: String,
    pub state: WorkerState,
    pub crash_timestamps_ns: Vec<i64>,
    pub backoff_step: u8,
    pub next_eligible_ns: i64,
    pub quarantine_reason: Option<String>,
}

/// Applies one worker crash using the `5`-in-`60 s` sliding-window quarantine rule.
pub fn apply_worker_crash(health: &mut WorkerHealth, reason: &str, now_ns: i64) {
    let cutoff = now_ns.saturating_sub(WORKER_CRASH_WINDOW_NS);
    // Drop both expired crashes and future-skewed timestamps from backward clock steps.
    health
        .crash_timestamps_ns
        .retain(|&ts| ts >= cutoff && ts <= now_ns);
    health.crash_timestamps_ns.push(now_ns);
    if health.crash_timestamps_ns.len() > WORKER_QUARANTINE_THRESHOLD {
        let excess = health.crash_timestamps_ns.len() - WORKER_QUARANTINE_THRESHOLD;
        health.crash_timestamps_ns.drain(..excess);
    }

    if health.crash_timestamps_ns.len() >= WORKER_QUARANTINE_THRESHOLD {
        health.state = WorkerState::Quarantined;
        health.quarantine_reason = Some(sanitize_quarantine_reason(reason));
        health.backoff_step = 3;
        health.next_eligible_ns = i64::MAX;
    } else {
        health.state = WorkerState::Backoff;
        let idx = (health.crash_timestamps_ns.len().saturating_sub(1)).min(3);
        health.backoff_step = idx as u8;
        health.next_eligible_ns = now_ns.saturating_add(BACKOFF_STEPS_NS[idx]);
    }
}

pub trait TaskLeaseStore: Send + Sync {
    fn claim_lease(
        &self,
        task_id: TaskId,
        worker_id: WorkerId,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<LeaseRecord, KernelError>;
    fn renew_lease(
        &self,
        lease_id: LeaseId,
        fencing_token: u64,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<LeaseRecord, KernelError>;
    fn release_lease(
        &self,
        lease_id: LeaseId,
        fencing_token: u64,
        outcome: NodeState,
        now_ns: i64,
    ) -> Result<(), KernelError>;
    fn reclaim_expired(&self, now_ns: i64) -> Result<u64, KernelError>;
    fn record_worker_crash(
        &self,
        worker_id: WorkerId,
        reason: &str,
        now_ns: i64,
    ) -> Result<WorkerHealth, KernelError>;
    fn clear_quarantine(
        &self,
        worker_id: WorkerId,
        operator_actor: &str,
        now_ns: i64,
    ) -> Result<(), KernelError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortLease {
    pub lease_id: LeaseId,
    pub worktree_id: String,
    pub port: u16,
    pub env_var: String,
    pub allocated_ns: i64,
    pub released_ns: Option<i64>,
}

pub trait PortLeaseRegistry: Send + Sync {
    fn allocate_port(
        &self,
        worktree_id: &str,
        env_var: &str,
        now_ns: i64,
    ) -> Result<PortLease, KernelError>;
    fn release_port(&self, lease_id: LeaseId, now_ns: i64) -> Result<(), KernelError>;
    fn release_worktree(&self, worktree_id: &str, now_ns: i64) -> Result<u64, KernelError>;
    fn list_active(&self, worktree_id: &str) -> Result<Vec<PortLease>, KernelError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_health(timestamps: Vec<i64>) -> WorkerHealth {
        WorkerHealth {
            worker_id: WorkerId(uuid::Uuid::from_bytes([1u8; 16])),
            role: "executor".to_owned(),
            state: WorkerState::Active,
            crash_timestamps_ns: timestamps,
            backoff_step: 0,
            next_eligible_ns: 0,
            quarantine_reason: None,
        }
    }

    #[test]
    fn prunes_future_skewed_crash_timestamps_and_caps_history() {
        let now = 100_000_000_000;
        let mut health = sample_health(vec![
            now + 10_000_000_000,
            now + 20_000_000_000,
            now + 30_000_000_000,
            now + 40_000_000_000,
        ]);
        apply_worker_crash(&mut health, "oom", now);
        assert_eq!(health.state, WorkerState::Backoff);
        assert_eq!(health.crash_timestamps_ns, vec![now]);

        // Pre-populated oversized history inside the window is bounded to threshold.
        let mut bloated = sample_health(vec![now - 1; 50]);
        apply_worker_crash(&mut bloated, "panic", now);
        assert_eq!(bloated.state, WorkerState::Quarantined);
        assert_eq!(
            bloated.crash_timestamps_ns.len(),
            WORKER_QUARANTINE_THRESHOLD
        );
    }

    #[test]
    fn sanitizes_and_bounds_quarantine_reason() {
        let now = 100_000_000_000;
        let mut health = sample_health(vec![now - 4, now - 3, now - 2, now - 1]);
        let dirty = format!(
            "  crash\u{202E}\u{200B}\u{E0041}\x1b\nline2\t{}  ",
            "x".repeat(MAX_QUARANTINE_REASON_BYTES + 64)
        );
        apply_worker_crash(&mut health, &dirty, now);
        assert_eq!(health.state, WorkerState::Quarantined);
        let reason = health.quarantine_reason.as_deref().unwrap_or("");
        assert!(reason.starts_with("crash line2 "));
        assert!(reason.len() <= MAX_QUARANTINE_REASON_BYTES);
        assert!(
            !reason
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi(c))
        );

        let mut empty_reason = sample_health(vec![now - 4, now - 3, now - 2, now - 1]);
        apply_worker_crash(&mut empty_reason, "\u{200B}\x00\n\t", now);
        assert_eq!(
            empty_reason.quarantine_reason.as_deref(),
            Some("unspecified")
        );
    }
}
