//! Admission lanes for synchronous RPC handlers that run on blocking threads.
//!
//! A handler holds one permit of its lane while it runs. Lanes do not wait for each other.

use srx_proto::rpc_kind::{
    CMD_AUDIT_ENVELOPE, CMD_LEASE_RELEASE, CMD_LEASE_REQUEST, CMD_LLM_POOL_SYNC,
    CMD_PRESSURE_UPDATE, SWARM_LOOP_START, SWARM_WORK_DISPATCH,
};
use srx_proto::{
    CMD_MCP_CALL, CMD_MCP_PROBE, CMD_PING, CMD_SHUTDOWN, CMD_WORKTREE_DIFF, CMD_WORKTREE_STATUS,
};
use std::sync::Arc;
#[cfg(any(unix, test))]
use std::time::Duration;
use tokio::sync::Semaphore;

/// Concurrent `CMD_PING` / `CMD_SHUTDOWN` handlers.
const CONTROL_LANE_PERMITS: u16 = 4;
/// Concurrent MCP handlers; small so hung MCP servers cannot exhaust blocking threads.
const MCP_LANE_PERMITS: u16 = 4;
/// Git reads are short and local; two lets one stall without stopping the other.
const GIT_LANE_PERMITS: u16 = 2;

/// The lane that admits one RPC kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    /// `CMD_PING` and `CMD_SHUTDOWN`. They read and drain the kernel and audit stores behind
    /// their mutexes, so they run beside the other lanes.
    Control,
    /// One permit: stateful handlers run one at a time, in admission order.
    Serial,
    /// One permit: `srx-llm` relay frames keep their mutual order. They touch only the kernel
    /// store, the audit store, and the last pressure level, each behind its mutex.
    Relay,
    /// MCP probe and call. Their state is behind `mcp_state`. When probes overlap, the probe
    /// that finishes last replaces earlier results. A revoke applies to the next call, not to
    /// a call that already runs.
    Mcp,
    /// `git status` and `git diff` with `--no-optional-locks`, so they take no index lock
    /// beside serial Git writers.
    Git,
    /// One permit: swarm runs do not overlap each other. Serial handlers (PTY, subagent,
    /// webview, and llama spawns) can run beside a swarm run; its memory cap ignores them.
    Swarm,
}

impl Lane {
    pub(crate) const fn for_kind(kind: u16) -> Self {
        match kind {
            CMD_PING | CMD_SHUTDOWN => Self::Control,
            CMD_LEASE_REQUEST | CMD_LEASE_RELEASE | CMD_PRESSURE_UPDATE | CMD_LLM_POOL_SYNC
            | CMD_AUDIT_ENVELOPE => Self::Relay,
            CMD_MCP_PROBE | CMD_MCP_CALL => Self::Mcp,
            CMD_WORKTREE_STATUS | CMD_WORKTREE_DIFF => Self::Git,
            SWARM_WORK_DISPATCH | SWARM_LOOP_START => Self::Swarm,
            _ => Self::Serial,
        }
    }
}

/// One semaphore per [`Lane`].
pub(crate) struct RpcLanes {
    control: Arc<Semaphore>,
    serial: Arc<Semaphore>,
    relay: Arc<Semaphore>,
    mcp: Arc<Semaphore>,
    git: Arc<Semaphore>,
    swarm: Arc<Semaphore>,
}

impl RpcLanes {
    pub(crate) fn new() -> Self {
        Self {
            control: Arc::new(Semaphore::new(usize::from(CONTROL_LANE_PERMITS))),
            serial: Arc::new(Semaphore::new(1)),
            relay: Arc::new(Semaphore::new(1)),
            mcp: Arc::new(Semaphore::new(usize::from(MCP_LANE_PERMITS))),
            git: Arc::new(Semaphore::new(usize::from(GIT_LANE_PERMITS))),
            swarm: Arc::new(Semaphore::new(1)),
        }
    }

    pub(crate) const fn semaphore(&self, lane: Lane) -> &Arc<Semaphore> {
        match lane {
            Lane::Control => &self.control,
            Lane::Serial => &self.serial,
            Lane::Relay => &self.relay,
            Lane::Mcp => &self.mcp,
            Lane::Git => &self.git,
            Lane::Swarm => &self.swarm,
        }
    }

    /// Waits up to `budget` for every running handler outside the control lane, then closes
    /// all lanes. After a timeout, handlers that still run keep their threads; no lane admits
    /// new requests.
    #[cfg(any(unix, test))]
    pub(crate) async fn drain_then_close(&self, budget: Duration) {
        let mut held_serial = None;
        let mut held_relay = None;
        let mut held_swarm = None;
        let mut held_mcp = None;
        let mut held_git = None;
        let _ = tokio::time::timeout(budget, async {
            tokio::join!(
                async {
                    held_serial = Arc::clone(&self.serial).acquire_many_owned(1).await.ok();
                },
                async {
                    held_relay = Arc::clone(&self.relay).acquire_many_owned(1).await.ok();
                },
                async {
                    held_swarm = Arc::clone(&self.swarm).acquire_many_owned(1).await.ok();
                },
                async {
                    held_mcp = Arc::clone(&self.mcp)
                        .acquire_many_owned(u32::from(MCP_LANE_PERMITS))
                        .await
                        .ok();
                },
                async {
                    held_git = Arc::clone(&self.git)
                        .acquire_many_owned(u32::from(GIT_LANE_PERMITS))
                        .await
                        .ok();
                },
            );
        })
        .await;
        for lane in [
            &self.serial,
            &self.relay,
            &self.swarm,
            &self.mcp,
            &self.git,
            &self.control,
        ] {
            lane.close();
        }
        drop((held_serial, held_relay, held_swarm, held_mcp, held_git));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moved_commands_map_to_their_lanes() {
        // Given: the commands that left the serial lane, plus one stateful command.
        let cases = [
            (CMD_PING, Lane::Control),
            (CMD_SHUTDOWN, Lane::Control),
            (CMD_LEASE_REQUEST, Lane::Relay),
            (CMD_LEASE_RELEASE, Lane::Relay),
            (CMD_PRESSURE_UPDATE, Lane::Relay),
            (CMD_LLM_POOL_SYNC, Lane::Relay),
            (CMD_AUDIT_ENVELOPE, Lane::Relay),
            (CMD_MCP_PROBE, Lane::Mcp),
            (CMD_MCP_CALL, Lane::Mcp),
            (CMD_WORKTREE_STATUS, Lane::Git),
            (CMD_WORKTREE_DIFF, Lane::Git),
            (SWARM_WORK_DISPATCH, Lane::Swarm),
            (SWARM_LOOP_START, Lane::Swarm),
            (srx_proto::CMD_WORKTREE_CREATE, Lane::Serial),
        ];

        // When / Then: each kind maps to its lane.
        for (kind, lane) in cases {
            assert_eq!(Lane::for_kind(kind), lane, "kind {kind:#06x}");
        }
    }

    #[tokio::test]
    async fn drain_then_close_waits_for_inflight_permit_and_closes_all_lanes() {
        let lanes = RpcLanes::new();
        let permit = Arc::clone(lanes.semaphore(Lane::Serial))
            .acquire_owned()
            .await
            .unwrap_or_else(|e| panic!("acquire serial permit: {e}"));

        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(permit);
        });

        let started = std::time::Instant::now();
        lanes.drain_then_close(Duration::from_secs(2)).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(20) && elapsed < Duration::from_secs(2),
            "unexpected drain duration: {elapsed:?}"
        );
        releaser
            .await
            .unwrap_or_else(|e| panic!("releaser panicked: {e}"));

        for lane in [
            Lane::Control,
            Lane::Serial,
            Lane::Relay,
            Lane::Mcp,
            Lane::Git,
            Lane::Swarm,
        ] {
            assert!(
                lanes.semaphore(lane).is_closed(),
                "lane {lane:?} must be closed after drain"
            );
            assert!(
                lanes.semaphore(lane).try_acquire().is_err(),
                "closed lane {lane:?} must reject admissions"
            );
        }
    }

    #[tokio::test]
    async fn drain_then_close_respects_budget_timeout_and_closes_lanes() {
        let lanes = RpcLanes::new();
        let _held = Arc::clone(lanes.semaphore(Lane::Mcp))
            .acquire_owned()
            .await
            .unwrap_or_else(|e| panic!("acquire mcp permit: {e}"));

        let started = std::time::Instant::now();
        lanes.drain_then_close(Duration::from_millis(60)).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "drain exceeded budget margin: {elapsed:?}"
        );
        assert!(lanes.semaphore(Lane::Mcp).is_closed());
        assert!(lanes.semaphore(Lane::Control).is_closed());
    }

    #[tokio::test]
    async fn drain_then_close_quiesces_other_lanes_while_serial_is_hung() {
        let lanes = Arc::new(RpcLanes::new());
        let _stuck_serial = Arc::clone(lanes.semaphore(Lane::Serial))
            .acquire_owned()
            .await
            .unwrap_or_else(|e| panic!("acquire serial permit: {e}"));

        let drain_lanes = Arc::clone(&lanes);
        let drainer = tokio::spawn(async move {
            drain_lanes
                .drain_then_close(Duration::from_millis(120))
                .await;
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        for lane in [Lane::Relay, Lane::Swarm, Lane::Mcp, Lane::Git] {
            assert!(
                lanes.semaphore(lane).try_acquire().is_err(),
                "lane {lane:?} must stop admitting new work even while Serial is hung"
            );
        }

        drainer
            .await
            .unwrap_or_else(|e| panic!("drainer panicked: {e}"));
        assert!(lanes.semaphore(Lane::Serial).is_closed());
        assert!(lanes.semaphore(Lane::Mcp).is_closed());
        assert!(lanes.semaphore(Lane::Control).is_closed());
    }
}
