//! Facade re-exporting pure `shodh::types` plus `worker`-gated `srx-debug` runtime traits and records.

#[cfg(feature = "worker")]
use async_trait::async_trait;
#[cfg(feature = "worker")]
use srx_proto::{ContentDigest, SessionId};

pub use shodh::types::{
    DebugError, DebugHypothesis, DebugWorkflowScope, EngineClock, FixedClock, HypothesisState,
};

/// Wall-clock [`EngineClock`] backed by `srx_sys::SystemClock`.
#[cfg(feature = "worker")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDebugClock;

#[cfg(feature = "worker")]
impl EngineClock for SystemDebugClock {
    fn now_ns(&self) -> u64 {
        use srx_sys::OsClock;
        u64::try_from(srx_sys::SystemClock.now_ns()).unwrap_or(0)
    }
}

/// Temporary DAP logpoint or reversible source marker tracked for guaranteed cleanup.
#[cfg(feature = "worker")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRecord {
    pub probe_id: [u8; 16],
    pub session: SessionId,
    pub file_id: String,
    pub line: u32,
    pub expression: String,
    pub is_source_marker: bool,
    pub removed: bool,
}

/// Continuous profiler and flamegraph artifact stored in CAS (`W-12`, `V-DBG-03`).
#[cfg(feature = "worker")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfilerCapture {
    pub capture_id: ContentDigest,
    /// Fixed default format: `"collapsed-stacks"`.
    pub format: String,
    pub duration_ms: u64,
    pub top_frames: Vec<String>,
    pub alloc_delta_bytes: i64,
    pub captured_ns: i64,
}

#[cfg(feature = "worker")]
impl ProfilerCapture {
    pub const COLLAPSED_STACKS: &'static str = "collapsed-stacks";
}

/// DAP temporary log-probe controller with guaranteed crash-recovery cleanup.
#[cfg(feature = "worker")]
#[async_trait]
pub trait DebugController: Send + Sync + 'static {
    async fn register_hypotheses(
        &self,
        session: SessionId,
        items: Vec<DebugHypothesis>,
    ) -> Result<(), DebugError>;
    async fn attach_probe(&self, probe: ProbeRecord) -> Result<(), DebugError>;
    async fn cleanup_session_probes(&self, session: SessionId) -> Result<u32, DebugError>;
    async fn verify_zero_active_probes(&self, session: SessionId) -> Result<(), DebugError>;
}
