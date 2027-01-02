//! Sandboxed DAP debugger, disassembly view, ANSI console scrubber,
//! durable hypothesis/probe store, and `collapsed-stacks` profiler CAS (`FF-056`).

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

pub mod dap;
pub mod disasm;
#[cfg(feature = "worker")]
pub mod recovery;
#[cfg(feature = "worker")]
pub mod sandbox;
#[cfg(feature = "worker")]
pub mod store;
pub mod types;
#[cfg(feature = "worker")]
pub mod worker;

pub use dap::{
    BreakpointSpec, BreakpointState, DapMessage, DapSessionState, MAX_DAP_FRAME_BYTES,
    MAX_DAP_HEADER_BYTES, MAX_DAP_HEADERS, decode_dap_frame, encode_dap_frame,
    exchange_dap_request_with_clock, read_dap_frame_from_bufread, read_dap_frame_from_reader,
};
#[cfg(feature = "worker")]
pub use dap::{SandboxedDapClient, exchange_dap_request};
#[cfg(feature = "worker")]
pub use disasm::scrub_debug_secrets;
#[cfg(not(feature = "worker"))]
pub use disasm::scrub_debug_secrets_pure;
pub use disasm::{
    AnsiDebugConsole, ConsoleCategory, ConsoleEntry, DisassemblyInstruction, DisassemblyView,
    MAX_CONSOLE_ENTRIES, MAX_CONSOLE_LINE_BYTES, MAX_DISASM_INSTRUCTIONS,
    strip_all_escapes_and_controls,
};
#[cfg(feature = "worker")]
pub use recovery::{
    CrashRecoveryManifest, CrashRecoveryReport, DebugTargetMode, MAX_RECOVERY_MANIFEST_BYTES,
    MAX_RECOVERY_PROBES, MAX_RECOVERY_TARGETS, ProbeRecoveryItem, ProbeRecoveryStatus,
    RECOVERY_MANIFEST_SCHEMA_VER, TargetReapDecision, TargetRecoveryItem, TrackedProbeFile,
    TrackedTargetProcess, blake3_hex_lower, evaluate_target_reap_decision, recover_crash_manifest,
};
#[cfg(feature = "worker")]
pub use sandbox::{
    AdapterAllowlist, ConfinedAdapterPlan, DEFAULT_ALLOWED_ADAPTER_NAMES, MAX_ADAPTER_ARGS,
    MAX_ADAPTER_BINARY_BYTES, MAX_DAP_EVAL_BYTES, build_confined_adapter_plan,
    evaluate_dap_expression_policy, is_mutating_or_sensitive_eval,
};
#[cfg(feature = "worker")]
pub use store::{
    MAX_HYPOTHESES_PER_BATCH, MAX_PROFILER_STACKS_BYTES, MAX_SOURCE_FILE_BYTES,
    SOURCE_MARKER_PREFIX, StoredDebugController,
};
#[cfg(feature = "worker")]
pub use types::{DebugController, ProbeRecord, ProfilerCapture, SystemDebugClock};
pub use types::{
    DebugError, DebugHypothesis, DebugWorkflowScope, EngineClock, FixedClock, HypothesisState,
};
#[cfg(feature = "worker")]
pub use worker::{MAX_DAP_WORKER_FRAME_BYTES, run_stdio_worker_loop};
