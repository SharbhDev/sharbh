//! Shared `no_std`-compatible Programmatic Tool Calling (`Code Mode`, `FF-039`) contracts.
//!
//! Co-locates `HARD_MAX_PTC_*`, [`PtcScriptLimits`], [`McpScopePolicy`], opcode constants
//! (`0x0330..=0x0339`), [`WORKER_ID_WASM_PTC_BYTES`], and all binary IPC DTOs in `srx-proto`
//! (`0A`) so `srxd`, `srx-agent`, `srx-wit`, `srx-mcp`, and `srx-wasm` share one source of truth.

use crate::{
    ActionRisk, ApprovalReceipt, ConfigLayer, ContentDigest, DeclassificationReceipt, SessionId,
    TrustRank,
};
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Deterministic supervisor worker ID for disposable `srx-wasm` PTC workers (`...0007`).
pub const WORKER_ID_WASM_PTC_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0007u128.to_be_bytes();

/// `srx-agent -> srxd`: run a `ptc-js/v1` script or lowered `CodemodePlan`.
pub const CMD_PTC_RUN: u16 = 0x0330;
/// `srx-agent -> srxd`: resume a suspended PTC checkpoint (`v0.2.0`, `CapFlags::PTC_V2`).
pub const CMD_PTC_RESUME: u16 = 0x0331;
/// `srx-agent -> srxd`: cancel an active PTC execution.
pub const CMD_PTC_CANCEL: u16 = 0x0332;
/// `srx-agent -> srxd`: query active PTC worker status and resource meters.
pub const CMD_PTC_STATUS: u16 = 0x0333;
/// `srxd -> srx-wasm`: first frame after anonymous pipe spawn (`exec_id`, script, limits).
pub const CMD_PTC_WORKER_START: u16 = 0x0334;
/// `srx-wasm -> srxd`: yield a sequential call, `Promise.all` wave, or `read_cas_span`.
pub const CMD_PTC_WORKER_BATCH_REQ: u16 = 0x0335;
/// `srxd -> srx-wasm`: return scrubbed inline replies (`<= 48 KiB` total) or `PtcCasHandle`.
pub const CMD_PTC_WORKER_BATCH_REP: u16 = 0x0336;
/// `srx-wasm -> srxd`: return final [`PtcScriptOutcome`], usage meters, and trace.
pub const CMD_PTC_WORKER_DONE: u16 = 0x0337;
/// `srxd -> srx-wasm`: signal cooperative cancellation before grace timer kill.
pub const CMD_PTC_WORKER_CANCEL: u16 = 0x0338;
/// `srx-agent -> srxd`: query compact MCP `.d.ts` stubs for `search_tools`.
pub const CMD_MCP_SEARCH: u16 = 0x0339;
/// `srxd -> srx-wasm`: freeze VM at pending batch and emit a checkpoint (`v0.2.0`).
pub const CMD_PTC_WORKER_SUSPEND: u16 = 0x033A;
/// `srx-wasm -> srxd`: return serialized VM checkpoint bytes (`v0.2.0`).
pub const CMD_PTC_WORKER_CHECKPOINT: u16 = 0x033B;
/// `srxd -> srx-wasm --resume`: first frame carrying checkpoint and resolved reply (`v0.2.0`).
pub const CMD_PTC_WORKER_RESUME: u16 = 0x033C;
/// `client/agent -> srxd`: apply an explicit LIFO rollback from a [`TurnRollbackHandle`].
pub const CMD_PTC_ROLLBACK: u16 = 0x033D;
/// `client/agent -> srxd`: read a bounded, scrubbed slice of a spilled PTC `CAS` slot.
pub const CMD_PTC_READ_SPAN: u16 = 0x033E;

/// Maximum UTF-8 slice length returned by one `CMD_PTC_READ_SPAN` call (`32 KiB`).
pub const HARD_MAX_PTC_READ_SPAN_BYTES: u32 = 32 * 1024;

/// Maximum UTF-8 script size accepted by `srx-ptc` (`64 KiB`).
pub const PTC_MAX_SCRIPT_BYTES: usize = 64 * 1024;
/// Maximum plaintext VM checkpoint bytes carried over `SocketPlane::Worker` (`15 MiB`).
pub const PTC_MAX_CHECKPOINT_BYTES: usize = 15 * 1024 * 1024;
/// Aggregate inline payload budget inside one `CMD_PTC_WORKER_BATCH_REP` (`48 KiB`).
pub const PTC_BATCH_INLINE_CAP_BYTES: usize = 48 * 1024;
/// Maximum `log()` / `console.log()` output buffer retained per run (`4 KiB`).
pub const PTC_MAX_LOG_BYTES: usize = 4 * 1024;

/// Maximum file pre-image entries carried in a single [`TurnRollbackHandle`].
pub const MAX_PTC_ROLLBACK_ENTRIES: usize = 256;
/// Maximum UTF-8 byte length of a relative path inside [`PtcPreimageEntry`].
pub const MAX_PTC_ROLLBACK_PATH_BYTES: usize = 4_096;

/// Hard ceiling on [`PtcScriptLimits::max_vm_ops`].
pub const HARD_MAX_PTC_VM_OPS: u64 = 1_000_000;
/// Hard ceiling on [`PtcScriptLimits::max_heap_bytes`] (`64 MiB`).
pub const HARD_MAX_PTC_HEAP_BYTES: u64 = 64 * 1024 * 1024;
/// Hard ceiling on [`PtcScriptLimits::max_bindings`].
pub const HARD_MAX_PTC_BINDINGS: u32 = 2_048;
/// Hard ceiling on [`PtcScriptLimits::vm_cpu_timeout_ms`] (`10 s`).
pub const HARD_MAX_PTC_VM_CPU_TIMEOUT_MS: u64 = 10_000;
/// Hard ceiling on [`PtcScriptLimits::per_host_call_timeout_ms`] (`60 s`).
pub const HARD_MAX_PTC_HOST_CALL_TIMEOUT_MS: u64 = 60_000;
/// Hard ceiling on [`PtcScriptLimits::total_wall_timeout_ms`] (`120 s`).
pub const HARD_MAX_PTC_TOTAL_WALL_TIMEOUT_MS: u64 = 120_000;
/// Hard ceiling on [`PtcScriptLimits::max_host_calls`].
pub const HARD_MAX_PTC_HOST_CALLS: u32 = 256;
/// Hard ceiling on [`PtcScriptLimits::max_parallel_fanout`].
pub const HARD_MAX_PTC_PARALLEL_FANOUT: u32 = 16;
/// Hard ceiling on [`PtcScriptLimits::max_output_bytes`] (`64 KiB`).
pub const HARD_MAX_PTC_OUTPUT_BYTES: u32 = 64 * 1024;
/// Hard ceiling on declared capability names in [`PtcRunReq`].
pub const MAX_PTC_DECLARED_CAPABILITIES: usize = 64;
/// Hard ceiling on UTF-8 byte length of one declared capability name.
pub const MAX_PTC_CAPABILITY_NAME_BYTES: usize = 128;
/// Hard ceiling on UTF-8 byte length of an [`McpSearchReq`] query.
pub const MAX_MCP_SEARCH_QUERY_BYTES: usize = 256;
/// Hard ceiling on [`McpSearchReq::max_results`].
pub const HARD_MAX_MCP_SEARCH_RESULTS: u32 = 100;

/// Returns `true` for control scalars and the canonical invisible-format table (`ADR-0034`).
fn is_unsafe_ptc_char(c: char) -> bool {
    crate::unicode::is_invisible_or_control(c)
}

/// Typed validation error for [`PtcScriptLimits`].
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PtcLimitsError {
    #[error("ptc limit `{field}` value {value} must be within 1..={max}")]
    OutOfRange { field: String, value: u64, max: u64 },
}

/// Execution budget enforced across `srx-agent`, `srxd`, `srx-wit`, and `srx-wasm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcScriptLimits {
    pub max_vm_ops: u64,
    pub max_heap_bytes: u64,
    pub max_bindings: u32,
    pub vm_cpu_timeout_ms: u64,
    pub per_host_call_timeout_ms: u64,
    pub total_wall_timeout_ms: u64,
    pub max_host_calls: u32,
    pub max_parallel_fanout: u32,
    pub max_output_bytes: u32,
}

impl Default for PtcScriptLimits {
    fn default() -> Self {
        Self {
            max_vm_ops: 100_000,
            max_heap_bytes: 16 * 1024 * 1024,
            max_bindings: 512,
            vm_cpu_timeout_ms: 2_000,
            per_host_call_timeout_ms: 10_000,
            total_wall_timeout_ms: 30_000,
            max_host_calls: 32,
            max_parallel_fanout: 16,
            max_output_bytes: 4 * 1024,
        }
    }
}

impl PtcScriptLimits {
    /// Checks every axis is strictly within `1..=HARD_MAX_PTC_*`.
    pub fn validate(&self) -> Result<(), PtcLimitsError> {
        check_range("max_vm_ops", self.max_vm_ops, HARD_MAX_PTC_VM_OPS)?;
        check_range(
            "max_heap_bytes",
            self.max_heap_bytes,
            HARD_MAX_PTC_HEAP_BYTES,
        )?;
        check_range(
            "max_bindings",
            u64::from(self.max_bindings),
            u64::from(HARD_MAX_PTC_BINDINGS),
        )?;
        check_range(
            "vm_cpu_timeout_ms",
            self.vm_cpu_timeout_ms,
            HARD_MAX_PTC_VM_CPU_TIMEOUT_MS,
        )?;
        check_range(
            "per_host_call_timeout_ms",
            self.per_host_call_timeout_ms,
            HARD_MAX_PTC_HOST_CALL_TIMEOUT_MS,
        )?;
        check_range(
            "total_wall_timeout_ms",
            self.total_wall_timeout_ms,
            HARD_MAX_PTC_TOTAL_WALL_TIMEOUT_MS,
        )?;
        check_range(
            "max_host_calls",
            u64::from(self.max_host_calls),
            u64::from(HARD_MAX_PTC_HOST_CALLS),
        )?;
        check_range(
            "max_parallel_fanout",
            u64::from(self.max_parallel_fanout),
            u64::from(HARD_MAX_PTC_PARALLEL_FANOUT),
        )?;
        check_range(
            "max_output_bytes",
            u64::from(self.max_output_bytes),
            u64::from(HARD_MAX_PTC_OUTPUT_BYTES),
        )?;
        Ok(())
    }

    /// Clamps `requested` so callers can only tighten, never widen, these bounds,
    /// and always enforces `1..=HARD_MAX_PTC_*` even if `self` is out of range.
    pub fn clamp(&self, requested: &Self) -> Self {
        Self {
            max_vm_ops: self
                .max_vm_ops
                .min(HARD_MAX_PTC_VM_OPS)
                .min(requested.max_vm_ops.max(1))
                .max(1),
            max_heap_bytes: self
                .max_heap_bytes
                .min(HARD_MAX_PTC_HEAP_BYTES)
                .min(requested.max_heap_bytes.max(1))
                .max(1),
            max_bindings: self
                .max_bindings
                .min(HARD_MAX_PTC_BINDINGS)
                .min(requested.max_bindings.max(1))
                .max(1),
            vm_cpu_timeout_ms: self
                .vm_cpu_timeout_ms
                .min(HARD_MAX_PTC_VM_CPU_TIMEOUT_MS)
                .min(requested.vm_cpu_timeout_ms.max(1))
                .max(1),
            per_host_call_timeout_ms: self
                .per_host_call_timeout_ms
                .min(HARD_MAX_PTC_HOST_CALL_TIMEOUT_MS)
                .min(requested.per_host_call_timeout_ms.max(1))
                .max(1),
            total_wall_timeout_ms: self
                .total_wall_timeout_ms
                .min(HARD_MAX_PTC_TOTAL_WALL_TIMEOUT_MS)
                .min(requested.total_wall_timeout_ms.max(1))
                .max(1),
            max_host_calls: self
                .max_host_calls
                .min(HARD_MAX_PTC_HOST_CALLS)
                .min(requested.max_host_calls.max(1))
                .max(1),
            max_parallel_fanout: self
                .max_parallel_fanout
                .min(HARD_MAX_PTC_PARALLEL_FANOUT)
                .min(requested.max_parallel_fanout.max(1))
                .max(1),
            max_output_bytes: self
                .max_output_bytes
                .min(HARD_MAX_PTC_OUTPUT_BYTES)
                .min(requested.max_output_bytes.max(1))
                .max(1),
        }
    }
}

fn check_range(field: &str, value: u64, max: u64) -> Result<(), PtcLimitsError> {
    if value == 0 || value > max {
        return Err(PtcLimitsError::OutOfRange {
            field: String::from(field),
            value,
            max,
        });
    }
    Ok(())
}

/// Canonical per-mode and per-session MCP server allowlist (`U-05`, `FF-133`, `FF-039`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpScopePolicy {
    pub session_id: SessionId,
    pub mode: String,
    pub allowed_servers: Vec<String>,
    pub config_layer: ConfigLayer,
    /// Operator-pinned `(server_id, tool_name)` pairs permitted as read-only in `Plan`/`Explore` and `0G` PTC.
    #[serde(default)]
    pub plan_readonly_allowlist: Vec<(String, String)>,
}

impl McpScopePolicy {
    /// Returns `true` when `server_id` is in the session allowlist.
    pub fn allows_server(&self, server_id: &str) -> bool {
        self.allowed_servers.iter().any(|s| s == server_id)
    }

    /// Returns `true` when `server_id` is in scope and `(server_id, tool_name)` is pinned read-only.
    pub fn allows_plan_readonly_tool(&self, server_id: &str, tool_name: &str) -> bool {
        if server_id.is_empty() || tool_name.is_empty() {
            return false;
        }
        self.allows_server(server_id)
            && self
                .plan_readonly_allowlist
                .iter()
                .any(|(srv, tool)| srv == server_id && tool == tool_name)
    }
}

/// Compact `srxd`-owned taint origin tag tracked per VM value (`Clean | Single(slot_id) | Multi`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PtcOrigin {
    #[default]
    Clean,
    Single(u32),
    Multi,
}

impl PtcOrigin {
    /// Joins two origin tags in the fail-closed lattice.
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Clean, x) | (x, Self::Clean) => x,
            (Self::Single(a), Self::Single(b)) if a == b => Self::Single(a),
            _ => Self::Multi,
        }
    }
}

/// Opaque per-`exec_id` handle minted solely inside `srxd` for a spilled `CAS` reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcCasHandle {
    pub slot_id: u32,
    pub byte_len: u64,
}

/// Stable diagnostic codes emitted by `srx-ptc` and `srxd` (`design/ptc.md` §3).
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum PtcDiagCode {
    E001UnsupportedSyntax = 1,
    E002DynamicToolLookup = 2,
    E003UnknownTool = 3,
    E004MutationForbidden = 4,
    E005MixedPromiseAll = 5,
    E006UndeclaredCapability = 6,
    E007UndefinedBinding = 7,
    E008BudgetExceeded = 8,
    E009PolicyBlocked = 9,
    E010TaintViolation = 10,
    E011CheckpointDrift = 11,
}

impl PtcDiagCode {
    /// Returns the canonical wire identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::E001UnsupportedSyntax => "PTC_E001_UNSUPPORTED_SYNTAX",
            Self::E002DynamicToolLookup => "PTC_E002_DYNAMIC_TOOL_LOOKUP",
            Self::E003UnknownTool => "PTC_E003_UNKNOWN_TOOL",
            Self::E004MutationForbidden => "PTC_E004_MUTATION_FORBIDDEN",
            Self::E005MixedPromiseAll => "PTC_E005_MIXED_PROMISE_ALL",
            Self::E006UndeclaredCapability => "PTC_E006_UNDECLARED_CAPABILITY",
            Self::E007UndefinedBinding => "PTC_E007_UNDEFINED_BINDING",
            Self::E008BudgetExceeded => "PTC_E008_BUDGET_EXCEEDED",
            Self::E009PolicyBlocked => "PTC_E009_POLICY_BLOCKED",
            Self::E010TaintViolation => "PTC_E010_TAINT_VIOLATION",
            Self::E011CheckpointDrift => "PTC_E011_CHECKPOINT_DRIFT",
        }
    }
}

/// Compact summary of one completed inner host tool call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcCallSummary {
    pub index: u32,
    pub tool_name: String,
    pub ok: bool,
    pub byte_len: u64,
    pub trust_rank: TrustRank,
}

/// One failing item reported inside a `Promise.all` preflight diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcBatchItemError {
    pub index: u32,
    pub tool_name: String,
    pub code: PtcDiagCode,
    pub rule_id: String,
}

/// Structured, secret-scrubbed diagnostic returned on `srx-ptc` errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcDiagnostic {
    pub code: PtcDiagCode,
    pub line: u32,
    pub col: u32,
    pub span_len: u32,
    pub message: String,
    pub fix_hint: String,
    pub batch_errors: Vec<PtcBatchItemError>,
    pub completed_calls: Vec<PtcCallSummary>,
    pub retryable: bool,
}

/// Per-file `CAS` pre-image/post-image digest record captured during sequential PTC mutations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcPreimageEntry {
    pub rel_path: String,
    pub pre_digest: Option<ContentDigest>,
    pub post_digest: Option<ContentDigest>,
}

/// Reversible local-file rollback handle returned behind `OverlayKind::UndoToast` (`v0.2.0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnRollbackHandle {
    pub exec_id: u64,
    pub session_id: SessionId,
    pub entries: Vec<PtcPreimageEntry>,
}

impl TurnRollbackHandle {
    /// Validates entry count and workspace-relative paths (rejecting traversal and unsafe chars).
    pub fn validate(&self) -> Result<(), String> {
        if self.entries.len() > MAX_PTC_ROLLBACK_ENTRIES {
            return Err(alloc::format!(
                "rollback entry count {} exceeds {MAX_PTC_ROLLBACK_ENTRIES}",
                self.entries.len()
            ));
        }
        for entry in &self.entries {
            let p = entry.rel_path.as_str();
            if p.trim().is_empty()
                || p.len() > MAX_PTC_ROLLBACK_PATH_BYTES
                || p.chars().any(is_unsafe_ptc_char)
                || p.starts_with('/')
                || p.starts_with('\\')
                || p.as_bytes().get(1) == Some(&b':')
                || p.split(['/', '\\']).any(|seg| seg == "..")
            {
                return Err(String::from("invalid rollback entry rel_path"));
            }
        }
        Ok(())
    }
}

/// Request payload for `CMD_PTC_RESUME` (`0x0331`, `v0.2.0` `CapFlags::PTC_V2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcResumeReq {
    pub checkpoint_id: [u8; 16],
    pub session_id: SessionId,
    pub approval_nonce: [u8; 32],
    pub approved: bool,
    pub approval_receipt: Option<ApprovalReceipt>,
    pub declassification: Option<DeclassificationReceipt>,
}

impl PtcResumeReq {
    /// Validates non-zero checkpoint/nonce bindings and optional receipt correlation.
    pub fn validate(&self) -> Result<(), String> {
        if self.checkpoint_id == [0u8; 16] {
            return Err(String::from("checkpoint_id must be non-zero"));
        }
        if self.session_id.0 == [0u8; 16] {
            return Err(String::from("session_id must be non-zero"));
        }
        if self.approval_nonce == [0u8; 32] {
            return Err(String::from("approval_nonce must be non-zero"));
        }
        if let Some(ref receipt) = self.approval_receipt {
            if receipt.receipt_id == [0u8; 16] {
                return Err(String::from("approval_receipt receipt_id must be non-zero"));
            }
            if receipt.request_id != self.checkpoint_id {
                return Err(String::from("approval_receipt request_id mismatch"));
            }
            if receipt.session_id != self.session_id
                || receipt.challenge_nonce != self.approval_nonce
            {
                return Err(String::from(
                    "approval_receipt session_id or challenge_nonce mismatch",
                ));
            }
            if self.approved && receipt.decision == crate::ApprovalDecision::Deny {
                return Err(String::from(
                    "approved resume cannot carry a Deny approval_receipt",
                ));
            }
        }
        if let Some(ref dec) = self.declassification
            && (dec.receipt_id == [0u8; 16]
                || dec.destination_scope.trim().is_empty()
                || dec.destination_scope.chars().any(is_unsafe_ptc_char))
        {
            return Err(String::from("invalid declassification receipt metadata"));
        }
        Ok(())
    }
}

/// Terminal or suspended execution outcome (`Suspended` gated behind `CapFlags::PTC_V2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PtcScriptOutcome {
    Completed {
        output_json: Vec<u8>,
    },
    Failed {
        diagnostic: PtcDiagnostic,
    },
    PolicyBlocked {
        diagnostic: PtcDiagnostic,
    },
    BudgetExceeded {
        kind: String,
    },
    Cancelled {
        reason: String,
    },
    Suspended {
        checkpoint_id: [u8; 16],
        approval_nonce: [u8; 32],
        tool_name: String,
        server_id: Option<String>,
        resource_path: String,
        action_risk: ActionRisk,
        non_reversible: bool,
        reason: String,
        expires_ns: i64,
    },
}

/// Audit-grade resource and taint trace captured per `execute_code` run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcExecutionTrace {
    pub exec_id: u64,
    pub script_sha256: ContentDigest,
    pub vm_ops_used: u64,
    pub host_calls_used: u32,
    pub peak_heap_bytes: u64,
    pub wall_ms: u64,
    pub taint_rank_in: TrustRank,
    pub taint_rank_out: TrustRank,
    pub rule_id: Option<String>,
    pub redacted_hits: u32,
    pub completed_calls: Vec<PtcCallSummary>,
    #[serde(default)]
    pub rolled_back_paths: Vec<String>,
    #[serde(default)]
    pub rollback_handle: Option<TurnRollbackHandle>,
}

/// Request payload for `CMD_PTC_RUN` (`0x0330`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcRunReq {
    pub exec_id: u64,
    pub session_id: SessionId,
    pub script_utf8: Vec<u8>,
    pub is_codemode_plan_json: bool,
    pub limits: PtcScriptLimits,
    pub declared_capabilities: Vec<String>,
}

impl PtcRunReq {
    /// Validates script size/UTF-8, execution limits, and declared capabilities.
    pub fn validate(&self) -> Result<(), String> {
        if self.script_utf8.is_empty() || self.script_utf8.len() > PTC_MAX_SCRIPT_BYTES {
            return Err(alloc::format!(
                "script_utf8 length {} must be in 1..={PTC_MAX_SCRIPT_BYTES}",
                self.script_utf8.len()
            ));
        }
        if core::str::from_utf8(&self.script_utf8).is_err() {
            return Err(String::from("script_utf8 must be valid UTF-8"));
        }
        self.limits.validate().map_err(|e| alloc::format!("{e}"))?;
        if self.declared_capabilities.len() > MAX_PTC_DECLARED_CAPABILITIES {
            return Err(alloc::format!(
                "declared_capabilities count {} exceeds {MAX_PTC_DECLARED_CAPABILITIES}",
                self.declared_capabilities.len()
            ));
        }
        for cap in &self.declared_capabilities {
            if cap.trim().is_empty()
                || cap.len() > MAX_PTC_CAPABILITY_NAME_BYTES
                || cap.chars().any(is_unsafe_ptc_char)
            {
                return Err(String::from("invalid declared capability name"));
            }
        }
        Ok(())
    }
}

/// Response payload for `CMD_PTC_RUN` (`0x0330`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcRunRep {
    pub outcome: PtcScriptOutcome,
    pub log_utf8: Vec<u8>,
    pub trace: PtcExecutionTrace,
}

/// Request payload for `CMD_PTC_CANCEL` (`0x0332`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcCancelReq {
    pub exec_id: u64,
    pub session_id: SessionId,
}

/// Request payload for `CMD_PTC_ROLLBACK` (`0x033D`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcRollbackReq {
    pub handle: TurnRollbackHandle,
}

impl PtcRollbackReq {
    /// Validates non-zero identifiers, non-empty entries, and workspace-relative paths.
    pub fn validate(&self) -> Result<(), String> {
        if self.handle.exec_id == 0 {
            return Err(String::from("exec_id must be non-zero"));
        }
        if self.handle.session_id.0 == [0u8; 16] {
            return Err(String::from("session_id must be non-zero"));
        }
        if self.handle.entries.is_empty() {
            return Err(String::from("rollback handle entries must be non-empty"));
        }
        self.handle.validate()
    }
}

/// Response payload for `CMD_PTC_ROLLBACK` (`0x033D`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcRollbackRep {
    pub exec_id: u64,
    pub session_id: SessionId,
    pub rolled_back_paths: Vec<String>,
}

/// Request payload for `CMD_PTC_READ_SPAN` (`0x033E`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcReadSpanReq {
    pub session_id: SessionId,
    pub exec_id: u64,
    pub slot_id: u32,
    pub offset: u64,
    pub max_bytes: u32,
}

impl PtcReadSpanReq {
    /// Validates non-zero identifiers and bounded span byte length.
    pub fn validate(&self) -> Result<(), String> {
        if self.session_id.0 == [0u8; 16] {
            return Err(String::from("session_id must be non-zero"));
        }
        if self.exec_id == 0 {
            return Err(String::from("exec_id must be non-zero"));
        }
        if self.slot_id == 0 {
            return Err(String::from("slot_id must be non-zero"));
        }
        if self.max_bytes == 0 || self.max_bytes > HARD_MAX_PTC_READ_SPAN_BYTES {
            return Err(alloc::format!(
                "max_bytes must be in 1..={HARD_MAX_PTC_READ_SPAN_BYTES}"
            ));
        }
        Ok(())
    }
}

/// Response payload for `CMD_PTC_READ_SPAN` (`0x033E`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcReadSpanRep {
    pub exec_id: u64,
    pub slot_id: u32,
    pub offset: u64,
    pub total_bytes: u64,
    pub data_utf8: String,
    pub eof: bool,
}

/// Request payload for `CMD_PTC_STATUS` (`0x0333`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcStatusReq {
    pub exec_id: Option<u64>,
}

/// Response payload for `CMD_PTC_STATUS` (`0x0333`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcStatusRep {
    pub active_workers: u32,
    pub max_workers: u32,
    pub vm_ops_used: u64,
    pub host_calls_used: u32,
    pub peak_heap_bytes: u64,
}

/// Payload for `CMD_PTC_WORKER_START` (`0x0334`, `srxd -> srx-wasm`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcWorkerStart {
    pub exec_id: u64,
    pub script_utf8: Vec<u8>,
    pub is_codemode_plan_json: bool,
    pub limits: PtcScriptLimits,
    pub allowed_tool_names: Vec<String>,
}

/// One tool call inside [`PtcWorkerBatchReq`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcWorkerCallItem {
    pub tool_name: String,
    pub server_id: Option<String>,
    pub args_json: Vec<u8>,
    pub origin: PtcOrigin,
    pub min_trust_rank: TrustRank,
}

/// Payload for `CMD_PTC_WORKER_BATCH_REQ` (`0x0335`, `srx-wasm -> srxd`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcWorkerBatchReq {
    pub exec_id: u64,
    pub batch_id: u32,
    pub calls: Vec<PtcWorkerCallItem>,
}

impl PtcWorkerBatchReq {
    /// Validates batch fanout and per-call tool/server/args bounds.
    pub fn validate(&self) -> Result<(), String> {
        let max_fanout = HARD_MAX_PTC_PARALLEL_FANOUT as usize;
        if self.calls.is_empty() || self.calls.len() > max_fanout {
            return Err(alloc::format!(
                "batch call count {} must be in 1..={max_fanout}",
                self.calls.len()
            ));
        }
        for call in &self.calls {
            if call.tool_name.trim().is_empty()
                || call.tool_name.len() > MAX_PTC_CAPABILITY_NAME_BYTES
                || call.tool_name.chars().any(is_unsafe_ptc_char)
            {
                return Err(String::from("invalid batch call tool_name"));
            }
            if let Some(ref srv) = call.server_id
                && (srv.trim().is_empty()
                    || srv.len() > MAX_PTC_CAPABILITY_NAME_BYTES
                    || srv.contains([':', '/', '\\'])
                    || srv.chars().any(is_unsafe_ptc_char))
            {
                return Err(String::from("invalid batch call server_id"));
            }
            if call.args_json.len() > PTC_BATCH_INLINE_CAP_BYTES {
                return Err(alloc::format!(
                    "batch call args_json length {} exceeds {PTC_BATCH_INLINE_CAP_BYTES}",
                    call.args_json.len()
                ));
            }
        }
        Ok(())
    }
}

/// One reply entry inside [`PtcWorkerBatchRep`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PtcWorkerCallReply {
    Inline {
        json_utf8: Vec<u8>,
        slot_id: u32,
        trust_rank: TrustRank,
    },
    Spilled {
        handle: PtcCasHandle,
        trust_rank: TrustRank,
    },
    ToolError {
        message: String,
        retryable: bool,
    },
}

/// Payload for `CMD_PTC_WORKER_BATCH_REP` (`0x0336`, `srxd -> srx-wasm`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcWorkerBatchRep {
    pub exec_id: u64,
    pub batch_id: u32,
    pub replies: Vec<PtcWorkerCallReply>,
    pub redacted_hits: u32,
    pub policy_abort: Option<PtcDiagnostic>,
}

/// Payload for `CMD_PTC_WORKER_DONE` (`0x0337`, `srx-wasm -> srxd`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcWorkerDone {
    pub exec_id: u64,
    pub outcome: PtcScriptOutcome,
    pub log_utf8: Vec<u8>,
    pub vm_ops_used: u64,
    pub peak_heap_bytes: u64,
    pub completed_calls: Vec<PtcCallSummary>,
}

/// Payload for `CMD_PTC_WORKER_CANCEL` (`0x0338`, `srxd -> srx-wasm`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcWorkerCancel {
    pub exec_id: u64,
    pub reason: String,
}

/// Payload for `CMD_PTC_WORKER_SUSPEND` (`0x033A`, `srxd -> srx-wasm`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcWorkerSuspend {
    pub exec_id: u64,
    pub batch_id: u32,
    pub reason: String,
}

/// Payload for `CMD_PTC_WORKER_CHECKPOINT` (`0x033B`, `srx-wasm -> srxd`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcWorkerCheckpoint {
    pub exec_id: u64,
    pub checkpoint_bytes: Vec<u8>,
    pub pending_call_hash: [u8; 32],
    pub log_utf8: Vec<u8>,
    pub vm_ops_used: u64,
    pub peak_heap_bytes: u64,
    pub completed_calls: Vec<PtcCallSummary>,
}

/// Payload for `CMD_PTC_WORKER_RESUME` (`0x033C`, `srxd -> srx-wasm --resume`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcWorkerResumeStart {
    pub exec_id: u64,
    pub script_utf8: Vec<u8>,
    pub is_codemode_plan_json: bool,
    pub limits: PtcScriptLimits,
    pub allowed_tool_names: Vec<String>,
    pub checkpoint_bytes: Vec<u8>,
    pub resolved_batch_rep: PtcWorkerBatchRep,
}

/// Request payload for `CMD_MCP_SEARCH` (`0x0339`, `srx-agent -> srxd`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSearchReq {
    pub session_id: SessionId,
    pub query: String,
    pub max_results: u32,
}

impl McpSearchReq {
    /// Validates query length/characters and result ceiling.
    pub fn validate(&self) -> Result<(), String> {
        if self.query.len() > MAX_MCP_SEARCH_QUERY_BYTES
            || self.query.chars().any(is_unsafe_ptc_char)
        {
            return Err(String::from("invalid MCP search query"));
        }
        if self.max_results == 0 || self.max_results > HARD_MAX_MCP_SEARCH_RESULTS {
            return Err(alloc::format!(
                "max_results {} must be in 1..={HARD_MAX_MCP_SEARCH_RESULTS}",
                self.max_results
            ));
        }
        Ok(())
    }
}

/// Compact `.d.ts` tool stub returned by `CMD_MCP_SEARCH`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSearchStub {
    pub server_id: String,
    pub tool_name: String,
    pub dts_signature: String,
    pub pinned_readonly: bool,
    pub schema_digest: ContentDigest,
}

/// Response payload for `CMD_MCP_SEARCH` (`0x0339`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSearchRep {
    pub stubs: Vec<McpSearchStub>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn limits_validate_and_clamp_tighten_only() {
        let def = PtcScriptLimits::default();
        assert!(def.validate().is_ok());

        let mut bad = def;
        bad.max_vm_ops = 0;
        assert!(matches!(
            bad.validate(),
            Err(PtcLimitsError::OutOfRange { field, .. }) if field == "max_vm_ops"
        ));

        let mut over = def;
        over.total_wall_timeout_ms = HARD_MAX_PTC_TOTAL_WALL_TIMEOUT_MS + 1;
        assert!(matches!(
            over.validate(),
            Err(PtcLimitsError::OutOfRange { field, .. }) if field == "total_wall_timeout_ms"
        ));

        let wider = PtcScriptLimits {
            max_vm_ops: HARD_MAX_PTC_VM_OPS,
            max_heap_bytes: HARD_MAX_PTC_HEAP_BYTES,
            max_bindings: HARD_MAX_PTC_BINDINGS,
            vm_cpu_timeout_ms: HARD_MAX_PTC_VM_CPU_TIMEOUT_MS,
            per_host_call_timeout_ms: HARD_MAX_PTC_HOST_CALL_TIMEOUT_MS,
            total_wall_timeout_ms: HARD_MAX_PTC_TOTAL_WALL_TIMEOUT_MS,
            max_host_calls: HARD_MAX_PTC_HOST_CALLS,
            max_parallel_fanout: HARD_MAX_PTC_PARALLEL_FANOUT,
            max_output_bytes: HARD_MAX_PTC_OUTPUT_BYTES,
        };
        assert_eq!(def.clamp(&wider), def);

        let tighter = PtcScriptLimits {
            max_vm_ops: 5_000,
            max_parallel_fanout: 4,
            ..def
        };
        let clamped = def.clamp(&tighter);
        assert_eq!(clamped.max_vm_ops, 5_000);
        assert_eq!(clamped.max_parallel_fanout, 4);
        assert_eq!(clamped.max_host_calls, def.max_host_calls);
    }

    #[test]
    fn origin_lattice_joins_fail_closed() {
        assert_eq!(
            PtcOrigin::Clean.join(PtcOrigin::Single(3)),
            PtcOrigin::Single(3)
        );
        assert_eq!(
            PtcOrigin::Single(3).join(PtcOrigin::Clean),
            PtcOrigin::Single(3)
        );
        assert_eq!(
            PtcOrigin::Single(3).join(PtcOrigin::Single(3)),
            PtcOrigin::Single(3)
        );
        assert_eq!(
            PtcOrigin::Single(3).join(PtcOrigin::Single(4)),
            PtcOrigin::Multi
        );
        assert_eq!(
            PtcOrigin::Multi.join(PtcOrigin::Single(3)),
            PtcOrigin::Multi
        );
    }

    #[test]
    fn mcp_scope_policy_allowlist_and_serde_compat() {
        let legacy = serde_json::json!({
            "session_id": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            "mode": "plan",
            "allowed_servers": ["alpha"],
            "config_layer": ConfigLayer::UserGlobal as u8
        });
        let scope: McpScopePolicy =
            serde_json::from_value(legacy).unwrap_or_else(|e| panic!("deserialize legacy: {e}"));
        assert!(scope.plan_readonly_allowlist.is_empty());
        assert!(!scope.allows_plan_readonly_tool("alpha", "read_item"));

        let pinned = McpScopePolicy {
            plan_readonly_allowlist: vec![(String::from("alpha"), String::from("read_item"))],
            ..scope
        };
        assert!(pinned.allows_plan_readonly_tool("alpha", "read_item"));
        assert!(!pinned.allows_plan_readonly_tool("alpha", "write_item"));
        assert!(!pinned.allows_plan_readonly_tool("beta", "read_item"));
    }

    #[test]
    fn postcard_roundtrip_all_ptc_dtos() {
        let diag = PtcDiagnostic {
            code: PtcDiagCode::E005MixedPromiseAll,
            line: 2,
            col: 5,
            span_len: 10,
            message: String::from("mixed batch"),
            fix_hint: String::from("remove write call"),
            batch_errors: vec![PtcBatchItemError {
                index: 1,
                tool_name: String::from("write_file"),
                code: PtcDiagCode::E004MutationForbidden,
                rule_id: String::from("ptc-mutation-forbidden"),
            }],
            completed_calls: vec![PtcCallSummary {
                index: 0,
                tool_name: String::from("read_file"),
                ok: true,
                byte_len: 42,
                trust_rank: TrustRank::RepoUnverified,
            }],
            retryable: false,
        };
        let trace = PtcExecutionTrace {
            exec_id: 7,
            script_sha256: ContentDigest([0xAA; 32]),
            vm_ops_used: 99,
            host_calls_used: 1,
            peak_heap_bytes: 1024,
            wall_ms: 12,
            taint_rank_in: TrustRank::OperatorSigned,
            taint_rank_out: TrustRank::RepoUnverified,
            rule_id: Some(String::from("ptc-mutation-forbidden")),
            redacted_hits: 0,
            completed_calls: diag.completed_calls.clone(),
            rolled_back_paths: Vec::new(),
            rollback_handle: None,
        };
        let run_req = PtcRunReq {
            exec_id: 7,
            session_id: SessionId([2u8; 16]),
            script_utf8: b"return 1;".to_vec(),
            is_codemode_plan_json: false,
            limits: PtcScriptLimits::default(),
            declared_capabilities: vec![String::from("read_file")],
        };
        let run_rep = PtcRunRep {
            outcome: PtcScriptOutcome::PolicyBlocked {
                diagnostic: diag.clone(),
            },
            log_utf8: b"hi".to_vec(),
            trace,
        };
        let batch_req = PtcWorkerBatchReq {
            exec_id: 7,
            batch_id: 1,
            calls: vec![PtcWorkerCallItem {
                tool_name: String::from("read_file"),
                server_id: None,
                args_json: b"{}".to_vec(),
                origin: PtcOrigin::Single(1),
                min_trust_rank: TrustRank::RepoUnverified,
            }],
        };
        let batch_rep = PtcWorkerBatchRep {
            exec_id: 7,
            batch_id: 1,
            replies: vec![
                PtcWorkerCallReply::Inline {
                    json_utf8: b"{}".to_vec(),
                    slot_id: 1,
                    trust_rank: TrustRank::RepoUnverified,
                },
                PtcWorkerCallReply::Spilled {
                    handle: PtcCasHandle {
                        slot_id: 2,
                        byte_len: 90_000,
                    },
                    trust_rank: TrustRank::UntrustedExternal,
                },
            ],
            redacted_hits: 1,
            policy_abort: Some(diag),
        };
        let search_rep = McpSearchRep {
            stubs: vec![McpSearchStub {
                server_id: String::from("alpha"),
                tool_name: String::from("list"),
                dts_signature: String::from(
                    "declare function alpha__list(): unknown; // [read-only]",
                ),
                pinned_readonly: true,
                schema_digest: ContentDigest([3u8; 32]),
            }],
        };

        let bytes = postcard::to_allocvec(&run_req).unwrap_or_else(|e| panic!("enc run_req: {e}"));
        let dec: PtcRunReq =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("dec run_req: {e}"));
        assert_eq!(dec, run_req);

        let bytes = postcard::to_allocvec(&run_rep).unwrap_or_else(|e| panic!("enc run_rep: {e}"));
        let dec: PtcRunRep =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("dec run_rep: {e}"));
        assert_eq!(dec, run_rep);

        let bytes =
            postcard::to_allocvec(&batch_req).unwrap_or_else(|e| panic!("enc batch_req: {e}"));
        let dec: PtcWorkerBatchReq =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("dec batch_req: {e}"));
        assert_eq!(dec, batch_req);

        let bytes =
            postcard::to_allocvec(&batch_rep).unwrap_or_else(|e| panic!("enc batch_rep: {e}"));
        let dec: PtcWorkerBatchRep =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("dec batch_rep: {e}"));
        assert_eq!(dec, batch_rep);

        let bytes =
            postcard::to_allocvec(&search_rep).unwrap_or_else(|e| panic!("enc search_rep: {e}"));
        let dec: McpSearchRep =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("dec search_rep: {e}"));
        assert_eq!(dec, search_rep);
        assert_eq!(WORKER_ID_WASM_PTC_BYTES[15], 0x07);
        assert_eq!(
            PtcDiagCode::E010TaintViolation.as_str(),
            "PTC_E010_TAINT_VIOLATION"
        );
    }

    #[test]
    fn clamp_and_dto_validators_enforce_hard_bounds() {
        let out_of_bounds = PtcScriptLimits {
            max_vm_ops: 0,
            max_heap_bytes: HARD_MAX_PTC_HEAP_BYTES.saturating_mul(2),
            max_bindings: 0,
            vm_cpu_timeout_ms: HARD_MAX_PTC_VM_CPU_TIMEOUT_MS + 10,
            per_host_call_timeout_ms: 0,
            total_wall_timeout_ms: HARD_MAX_PTC_TOTAL_WALL_TIMEOUT_MS + 10,
            max_host_calls: HARD_MAX_PTC_HOST_CALLS + 1,
            max_parallel_fanout: 0,
            max_output_bytes: HARD_MAX_PTC_OUTPUT_BYTES + 1,
        };
        let clamped = out_of_bounds.clamp(&PtcScriptLimits::default());
        assert!(clamped.validate().is_ok());

        let base_run = PtcRunReq {
            exec_id: 1,
            session_id: SessionId([1u8; 16]),
            script_utf8: b"return 1;".to_vec(),
            is_codemode_plan_json: false,
            limits: PtcScriptLimits::default(),
            declared_capabilities: vec![String::from("read_file")],
        };
        assert!(base_run.validate().is_ok());
        assert!(
            PtcRunReq {
                script_utf8: Vec::new(),
                ..base_run.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcRunReq {
                script_utf8: vec![0xFF, 0xFE],
                ..base_run.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcRunReq {
                declared_capabilities: (0..=MAX_PTC_DECLARED_CAPABILITIES)
                    .map(|_| String::from("read_file"))
                    .collect(),
                ..base_run.clone()
            }
            .validate()
            .is_err()
        );
        for cap in ["fs\u{FFFA}read", "fs\u{3164}read", "fs\u{206A}read"] {
            assert!(
                PtcRunReq {
                    declared_capabilities: vec![String::from(cap)],
                    ..base_run.clone()
                }
                .validate()
                .is_err(),
                "capability {cap:?}"
            );
        }
        assert!(
            PtcRunReq {
                declared_capabilities: vec![String::from("bad\u{202E}cap")],
                ..base_run
            }
            .validate()
            .is_err()
        );

        assert!(
            PtcWorkerBatchReq {
                exec_id: 1,
                batch_id: 1,
                calls: Vec::new(),
            }
            .validate()
            .is_err()
        );
        let spoof_call = PtcWorkerCallItem {
            tool_name: String::from("list"),
            server_id: Some(String::from("a:b")),
            args_json: b"{}".to_vec(),
            origin: PtcOrigin::Clean,
            min_trust_rank: TrustRank::ToolOutput,
        };
        assert!(
            PtcWorkerBatchReq {
                exec_id: 1,
                batch_id: 1,
                calls: vec![spoof_call],
            }
            .validate()
            .is_err()
        );

        let too_many_calls: Vec<PtcWorkerCallItem> = (0..=HARD_MAX_PTC_PARALLEL_FANOUT)
            .map(|_| PtcWorkerCallItem {
                tool_name: String::from("read_file"),
                server_id: None,
                args_json: b"{}".to_vec(),
                origin: PtcOrigin::Clean,
                min_trust_rank: TrustRank::RepoUnverified,
            })
            .collect();
        assert!(
            PtcWorkerBatchReq {
                exec_id: 1,
                batch_id: 1,
                calls: too_many_calls,
            }
            .validate()
            .is_err()
        );

        assert!(
            McpSearchReq {
                session_id: SessionId([1u8; 16]),
                query: String::from("list"),
                max_results: 10,
            }
            .validate()
            .is_ok()
        );
        assert!(
            McpSearchReq {
                session_id: SessionId([1u8; 16]),
                query: String::from("list"),
                max_results: 0,
            }
            .validate()
            .is_err()
        );
        assert!(
            McpSearchReq {
                session_id: SessionId([1u8; 16]),
                query: String::from("list"),
                max_results: HARD_MAX_MCP_SEARCH_RESULTS + 1,
            }
            .validate()
            .is_err()
        );
        assert!(
            McpSearchReq {
                session_id: SessionId([1u8; 16]),
                query: String::from("bad\u{202E}q"),
                max_results: 10,
            }
            .validate()
            .is_err()
        );
        for ch in ['\u{00AD}', '\u{2062}', '\u{206A}', '\u{3164}', '\u{FFF9}'] {
            assert!(
                McpSearchReq {
                    session_id: SessionId([1u8; 16]),
                    query: alloc::format!("x{ch}y"),
                    max_results: 10,
                }
                .validate()
                .is_err(),
                "U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn ptc_v2_cap_resume_rollback_and_suspended_roundtrip() {
        use crate::{ApprovalDecision, CapFlags, HardwareSig, Sha256Digest};

        assert_eq!(CapFlags::PTC_V2.bits(), 1u64 << 33);
        assert_ne!(CapFlags::PTC_V2.bits(), CapFlags::COLLAB_LIVE_V1.bits());
        assert_ne!(CapFlags::PTC_V2.bits(), CapFlags::OUTLINER_GRAPH_V1.bits());
        assert_eq!(
            PtcDiagCode::E011CheckpointDrift.as_str(),
            "PTC_E011_CHECKPOINT_DRIFT"
        );

        let sid = SessionId([0x11u8; 16]);
        let ckpt_id = [0x22u8; 16];
        let nonce = [0x33u8; 32];
        let receipt = ApprovalReceipt {
            receipt_id: [0x44u8; 16],
            host_node_id: [0x55u8; 32],
            device_id: [0x66u8; 16],
            session_id: sid,
            request_id: ckpt_id,
            challenge_nonce: nonce,
            card_display_digest: Sha256Digest([0x77u8; 32]),
            action_digest: ContentDigest([0x88u8; 32]),
            decision: ApprovalDecision::ApproveOnce,
            expires_ns: 9_999,
            signature: HardwareSig::Ed25519([0x99u8; 64]),
        };
        let valid_resume = PtcResumeReq {
            checkpoint_id: ckpt_id,
            session_id: sid,
            approval_nonce: nonce,
            approved: true,
            approval_receipt: Some(receipt.clone()),
            declassification: None,
        };
        assert!(valid_resume.validate().is_ok());

        let bytes =
            postcard::to_allocvec(&valid_resume).unwrap_or_else(|e| panic!("enc resume: {e}"));
        let dec: PtcResumeReq =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("dec resume: {e}"));
        assert_eq!(dec, valid_resume);

        assert!(
            PtcResumeReq {
                checkpoint_id: [0u8; 16],
                ..valid_resume.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcResumeReq {
                approval_nonce: [0u8; 32],
                ..valid_resume.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcResumeReq {
                approval_receipt: Some(ApprovalReceipt {
                    session_id: SessionId([0xEEu8; 16]),
                    ..receipt.clone()
                }),
                ..valid_resume.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcResumeReq {
                approval_receipt: Some(ApprovalReceipt {
                    challenge_nonce: [0xEEu8; 32],
                    ..receipt
                }),
                ..valid_resume
            }
            .validate()
            .is_err()
        );

        let handle = TurnRollbackHandle {
            exec_id: 42,
            session_id: sid,
            entries: vec![PtcPreimageEntry {
                rel_path: String::from("src/lib.rs"),
                pre_digest: Some(ContentDigest([0x01u8; 32])),
                post_digest: Some(ContentDigest([0x02u8; 32])),
            }],
        };
        assert!(handle.validate().is_ok());
        for bad_path in [
            "",
            "/etc/passwd",
            "\\windows\\a",
            "../escape.rs",
            "a\u{202E}b",
        ] {
            let bad = TurnRollbackHandle {
                exec_id: 42,
                session_id: sid,
                entries: vec![PtcPreimageEntry {
                    rel_path: String::from(bad_path),
                    pre_digest: None,
                    post_digest: None,
                }],
            };
            assert!(bad.validate().is_err(), "expected err for {bad_path:?}");
        }
        let too_many = TurnRollbackHandle {
            exec_id: 42,
            session_id: sid,
            entries: (0..=MAX_PTC_ROLLBACK_ENTRIES)
                .map(|_| PtcPreimageEntry {
                    rel_path: String::from("a.rs"),
                    pre_digest: None,
                    post_digest: None,
                })
                .collect(),
        };
        assert!(too_many.validate().is_err());

        let outcome = PtcScriptOutcome::Suspended {
            checkpoint_id: ckpt_id,
            approval_nonce: nonce,
            tool_name: String::from("deploy"),
            server_id: Some(String::from("ops")),
            resource_path: String::from("prod"),
            action_risk: ActionRisk::ExternalMutation,
            non_reversible: true,
            reason: String::from("ptc_external_mutation_non_reversible"),
            expires_ns: 12_345,
        };
        let trace = PtcExecutionTrace {
            exec_id: 42,
            script_sha256: ContentDigest([0xAA; 32]),
            vm_ops_used: 10,
            host_calls_used: 2,
            peak_heap_bytes: 512,
            wall_ms: 4,
            taint_rank_in: TrustRank::OperatorSigned,
            taint_rank_out: TrustRank::OperatorSigned,
            rule_id: None,
            redacted_hits: 0,
            completed_calls: Vec::new(),
            rolled_back_paths: vec![String::from("src/lib.rs")],
            rollback_handle: Some(handle),
        };
        let rep = PtcRunRep {
            outcome,
            log_utf8: Vec::new(),
            trace,
        };
        let rep_bytes = postcard::to_allocvec(&rep).unwrap_or_else(|e| panic!("enc rep: {e}"));
        let rep_dec: PtcRunRep =
            postcard::from_bytes(&rep_bytes).unwrap_or_else(|e| panic!("dec rep: {e}"));
        assert_eq!(rep_dec, rep);

        let suspend = PtcWorkerSuspend {
            exec_id: 42,
            batch_id: 3,
            reason: String::from("require_approval"),
        };
        let s_bytes = postcard::to_allocvec(&suspend).unwrap_or_else(|e| panic!("enc susp: {e}"));
        let s_dec: PtcWorkerSuspend =
            postcard::from_bytes(&s_bytes).unwrap_or_else(|e| panic!("dec susp: {e}"));
        assert_eq!(s_dec, suspend);

        let ckpt = PtcWorkerCheckpoint {
            exec_id: 42,
            checkpoint_bytes: vec![1, 2, 3, 4],
            pending_call_hash: [0x5Au8; 32],
            log_utf8: b"log".to_vec(),
            vm_ops_used: 15,
            peak_heap_bytes: 256,
            completed_calls: Vec::new(),
        };
        let c_bytes = postcard::to_allocvec(&ckpt).unwrap_or_else(|e| panic!("enc ckpt: {e}"));
        let c_dec: PtcWorkerCheckpoint =
            postcard::from_bytes(&c_bytes).unwrap_or_else(|e| panic!("dec ckpt: {e}"));
        assert_eq!(c_dec, ckpt);

        let resume_start = PtcWorkerResumeStart {
            exec_id: 42,
            script_utf8: b"return 1;".to_vec(),
            is_codemode_plan_json: false,
            limits: PtcScriptLimits::default(),
            allowed_tool_names: vec![String::from("write_file")],
            checkpoint_bytes: vec![1, 2, 3, 4],
            resolved_batch_rep: PtcWorkerBatchRep {
                exec_id: 42,
                batch_id: 3,
                replies: Vec::new(),
                redacted_hits: 0,
                policy_abort: None,
            },
        };
        let r_bytes =
            postcard::to_allocvec(&resume_start).unwrap_or_else(|e| panic!("enc rstart: {e}"));
        let r_dec: PtcWorkerResumeStart =
            postcard::from_bytes(&r_bytes).unwrap_or_else(|e| panic!("dec rstart: {e}"));
        assert_eq!(r_dec, resume_start);
    }

    #[test]
    fn ptc_resume_and_rollback_reject_zero_ids_mismatched_receipt_and_drive_letter() {
        use crate::{ApprovalDecision, HardwareSig, Sha256Digest};

        let sid = SessionId([0x11; 16]);
        let ckpt_id = [0x22; 16];
        let nonce = [0x33; 32];
        let base_receipt = ApprovalReceipt {
            receipt_id: [0x44; 16],
            host_node_id: [0x55; 32],
            device_id: [0x66; 16],
            session_id: sid,
            request_id: ckpt_id,
            challenge_nonce: nonce,
            card_display_digest: Sha256Digest([0x77; 32]),
            action_digest: ContentDigest([0x88; 32]),
            decision: ApprovalDecision::ApproveOnce,
            expires_ns: 9_999,
            signature: HardwareSig::Ed25519([0x99; 64]),
        };
        let valid = PtcResumeReq {
            checkpoint_id: ckpt_id,
            session_id: sid,
            approval_nonce: nonce,
            approved: true,
            approval_receipt: Some(base_receipt.clone()),
            declassification: None,
        };
        assert!(valid.validate().is_ok());

        // Zero session_id.
        assert!(
            PtcResumeReq {
                session_id: SessionId([0u8; 16]),
                ..valid.clone()
            }
            .validate()
            .is_err()
        );
        // Zero receipt_id.
        assert!(
            PtcResumeReq {
                approval_receipt: Some(ApprovalReceipt {
                    receipt_id: [0u8; 16],
                    ..base_receipt.clone()
                }),
                ..valid.clone()
            }
            .validate()
            .is_err()
        );
        // Mismatched request_id.
        assert!(
            PtcResumeReq {
                approval_receipt: Some(ApprovalReceipt {
                    request_id: [0xEE; 16],
                    ..base_receipt.clone()
                }),
                ..valid.clone()
            }
            .validate()
            .is_err()
        );
        // Approved=true with Deny receipt.
        assert!(
            PtcResumeReq {
                approval_receipt: Some(ApprovalReceipt {
                    decision: ApprovalDecision::Deny,
                    ..base_receipt
                }),
                ..valid
            }
            .validate()
            .is_err()
        );
        // Drive-letter relative path rejected in rollback handle.
        let bad_drive = TurnRollbackHandle {
            exec_id: 1,
            session_id: sid,
            entries: vec![PtcPreimageEntry {
                rel_path: String::from("C:foo.rs"),
                pre_digest: None,
                post_digest: None,
            }],
        };
        assert!(bad_drive.validate().is_err());

        for bad_ch in ['\u{3164}', '\u{2028}', '\u{E0001}'] {
            assert!(
                McpSearchReq {
                    session_id: sid,
                    query: alloc::format!("read{bad_ch}file"),
                    max_results: 4,
                }
                .validate()
                .is_err(),
                "McpSearchReq must reject U+{:04X}",
                bad_ch as u32
            );
        }
    }

    #[test]
    fn rollback_and_read_span_requests_validate_bounds() {
        let sid = SessionId([0x44; 16]);
        let valid_handle = TurnRollbackHandle {
            exec_id: 9,
            session_id: sid,
            entries: vec![PtcPreimageEntry {
                rel_path: String::from("src/lib.rs"),
                pre_digest: Some(ContentDigest([0x01; 32])),
                post_digest: Some(ContentDigest([0x02; 32])),
            }],
        };
        assert!(
            PtcRollbackReq {
                handle: valid_handle.clone()
            }
            .validate()
            .is_ok()
        );
        assert!(
            PtcRollbackReq {
                handle: TurnRollbackHandle {
                    exec_id: 0,
                    ..valid_handle.clone()
                }
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcRollbackReq {
                handle: TurnRollbackHandle {
                    session_id: SessionId([0; 16]),
                    ..valid_handle.clone()
                }
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcRollbackReq {
                handle: TurnRollbackHandle {
                    entries: Vec::new(),
                    ..valid_handle
                }
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcRollbackReq {
                handle: TurnRollbackHandle {
                    exec_id: 1,
                    session_id: sid,
                    entries: vec![PtcPreimageEntry {
                        rel_path: String::from("../escape.rs"),
                        pre_digest: None,
                        post_digest: None,
                    }],
                }
            }
            .validate()
            .is_err()
        );

        let valid_span = PtcReadSpanReq {
            session_id: sid,
            exec_id: 9,
            slot_id: 3,
            offset: 0,
            max_bytes: 2_048,
        };
        assert!(valid_span.validate().is_ok());
        assert!(
            PtcReadSpanReq {
                session_id: SessionId([0; 16]),
                ..valid_span
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcReadSpanReq {
                exec_id: 0,
                ..valid_span
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcReadSpanReq {
                slot_id: 0,
                ..valid_span
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcReadSpanReq {
                max_bytes: 0,
                ..valid_span
            }
            .validate()
            .is_err()
        );
        assert!(
            PtcReadSpanReq {
                max_bytes: HARD_MAX_PTC_READ_SPAN_BYTES + 1,
                ..valid_span
            }
            .validate()
            .is_err()
        );
    }
}
