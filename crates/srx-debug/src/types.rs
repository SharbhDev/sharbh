//! Normative `srx-debug` types, `DebugController` trait, and workflow scope (`specs/agent.md` §2.5).

#[cfg(feature = "worker")]
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
#[cfg(feature = "worker")]
use srx_proto::{ContentDigest, SessionId};
use thiserror::Error;

/// Deterministic nanosecond clock injected by host runtimes (zero direct `SystemTime::now()`).
pub trait EngineClock: Send + Sync {
    fn now_ns(&self) -> i64;
}

/// Fixed nanosecond clock for deterministic tests and pure headless hosts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FixedClock(pub i64);

impl EngineClock for FixedClock {
    fn now_ns(&self) -> i64 {
        self.0
    }
}

/// Wall-clock [`EngineClock`] backed by `srx_sys::SystemClock`.
#[cfg(feature = "worker")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDebugClock;

#[cfg(feature = "worker")]
impl EngineClock for SystemDebugClock {
    fn now_ns(&self) -> i64 {
        use srx_sys::OsClock;
        srx_sys::SystemClock.now_ns()
    }
}

/// Lifecycle state for a ranked root-cause hypothesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HypothesisState {
    Proposed,
    Supported,
    Refuted,
    Confirmed,
}

impl HypothesisState {
    /// Maps a [`HypothesisState`] to the `srx-kernel.db` `debug_hypotheses.status` column value.
    pub const fn as_db_status(self) -> &'static str {
        match self {
            Self::Proposed | Self::Supported => "open",
            Self::Confirmed => "confirmed",
            Self::Refuted => "refuted",
        }
    }

    /// Parses a `debug_hypotheses.status` value back into [`HypothesisState`].
    pub fn from_db_status(raw: &str) -> Self {
        match raw {
            "confirmed" => Self::Confirmed,
            "refuted" => Self::Refuted,
            _ => Self::Proposed,
        }
    }
}

/// Ranked root-cause hypothesis persisted during an active `/debug` workflow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugHypothesis {
    pub id: String,
    pub summary: String,
    pub state: HypothesisState,
    pub probe_ids: Vec<[u8; 16]>,
    pub evidence_count: u32,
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

/// Typed errors returned by `srx-debug` operations (ASD-STE100 messages).
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum DebugError {
    #[error("dap transport failed: {detail}")]
    DapFailure { detail: String },
    #[error("unremoved probe blocks diff promotion: {count}")]
    ActiveProbesRemain { count: u32 },
    #[error("debug adapter executable is not allowlisted: {0}")]
    AdapterNotAllowlisted(String),
    #[error("path escapes workspace root: {0}")]
    WorkspaceEscape(String),
    #[error("policy denied debug action: {0}")]
    PolicyDenied(String),
    #[error("dap evaluation mutation requires explicit approval: {0}")]
    EvalMutationDenied(String),
    #[error("invalid dap frame: {0}")]
    InvalidFrame(String),
    #[error("debug store error: {0}")]
    Storage(String),
    #[error("profiler capture error: {0}")]
    ProfilerError(String),
}

/// Tracks opt-in `/debug` workflow activation (`V-DBG-04`, `V-DBG-05`).
///
/// Outside `/debug`, `require_hypothesis_before_edit` stays `false` and zero DAP
/// adapter process spawns (`0 MB` idle RSS).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DebugWorkflowScope {
    debug_mode_active: bool,
    dap_spawned: bool,
}

impl DebugWorkflowScope {
    pub const fn is_debug_mode_active(&self) -> bool {
        self.debug_mode_active
    }

    pub const fn is_dap_spawned(&self) -> bool {
        self.dap_spawned
    }

    /// Returns `true` only while an explicit `/debug` workflow is active (`V-DBG-04`).
    pub const fn require_hypothesis_before_edit(&self) -> bool {
        self.debug_mode_active
    }

    /// Explicitly activates `/debug` mode (`V-DBG-05`).
    pub fn enter_debug_mode(&mut self) {
        self.debug_mode_active = true;
    }

    /// Records that a sandboxed DAP adapter spawned during active `/debug` mode.
    pub fn mark_dap_spawned(&mut self) -> Result<(), DebugError> {
        if !self.debug_mode_active {
            return Err(DebugError::PolicyDenied(
                "DAP adapter spawn requires active /debug workflow.".to_owned(),
            ));
        }
        self.dap_spawned = true;
        Ok(())
    }

    /// Exits `/debug` mode and clears active workflow flags.
    pub fn exit_debug_mode(&mut self) {
        self.debug_mode_active = false;
        self.dap_spawned = false;
    }
}
