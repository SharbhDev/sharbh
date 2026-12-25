//! Typed Codemode multi-step tool-chaining contracts and IPC envelopes (`FF-039`).

use crate::capability::{WitCapability, WitCapabilitySet};
use crate::error::WitError;
use serde::{Deserialize, Serialize};
use srx_proto::SessionId;
use std::collections::BTreeSet;
use std::time::Duration;

/// Hard upper bound on steps inside a single [`CodemodePlan`].
pub const MAX_CODEMODE_STEPS: usize = 64;

/// Hard upper bound on serialized Codemode IPC frame payloads (`256 KiB`).
pub const MAX_CODEMODE_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_CODEMODE_ARGS_JSON_DEPTH: usize = 32;
const MAX_CODEMODE_ARGS_JSON_NODES: usize = 4_096;

/// Hard upper bound on [`PtcLimits::max_instruction_steps`].
pub const HARD_MAX_PTC_STEPS: u64 = 1_000_000;
/// Hard upper bound on [`PtcLimits::wall_timeout_ms`] (`60 s`).
pub const HARD_MAX_PTC_WALL_TIMEOUT_MS: u64 = 60_000;

// Re-export single-source `0A` PTC wire contracts and limits (`crates/srx-proto/src/ptc.rs`).
pub use srx_proto::ptc::{
    HARD_MAX_PTC_BINDINGS, HARD_MAX_PTC_HEAP_BYTES, HARD_MAX_PTC_HOST_CALL_TIMEOUT_MS,
    HARD_MAX_PTC_HOST_CALLS, HARD_MAX_PTC_OUTPUT_BYTES, HARD_MAX_PTC_PARALLEL_FANOUT,
    HARD_MAX_PTC_TOTAL_WALL_TIMEOUT_MS, HARD_MAX_PTC_VM_CPU_TIMEOUT_MS, HARD_MAX_PTC_VM_OPS,
    McpSearchRep, McpSearchReq, McpSearchStub, PTC_BATCH_INLINE_CAP_BYTES, PTC_MAX_LOG_BYTES,
    PTC_MAX_SCRIPT_BYTES, PtcBatchItemError, PtcCallSummary, PtcCancelReq, PtcCasHandle,
    PtcDiagCode, PtcDiagnostic, PtcExecutionTrace, PtcLimitsError, PtcOrigin, PtcRunRep, PtcRunReq,
    PtcScriptLimits, PtcScriptOutcome, PtcStatusRep, PtcStatusReq, PtcWorkerBatchRep,
    PtcWorkerBatchReq, PtcWorkerCallItem, PtcWorkerCallReply, PtcWorkerCancel, PtcWorkerDone,
    PtcWorkerStart,
};

/// Execution limits enforced by `PtcRuntime` (`specs/sandbox.md` §2.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcLimits {
    pub max_instruction_steps: u64,
    pub max_heap_bytes: u64,
    pub wall_timeout_ms: u64,
    pub max_host_calls: u32,
}

impl Default for PtcLimits {
    fn default() -> Self {
        Self {
            max_instruction_steps: 10_000,
            max_heap_bytes: 16 * 1024 * 1024,
            wall_timeout_ms: 5_000,
            max_host_calls: 32,
        }
    }
}

impl PtcLimits {
    pub const fn wall_timeout(&self) -> Duration {
        Duration::from_millis(self.wall_timeout_ms)
    }

    /// Validates non-zero bounded PTC limits.
    pub fn validate(&self) -> Result<(), WitError> {
        if self.max_instruction_steps == 0 || self.max_instruction_steps > HARD_MAX_PTC_STEPS {
            return Err(WitError::InvalidCodemodePlan(format!(
                "max_instruction_steps must be within 1..={HARD_MAX_PTC_STEPS}"
            )));
        }
        if self.max_heap_bytes == 0 || self.max_heap_bytes > HARD_MAX_PTC_HEAP_BYTES {
            return Err(WitError::InvalidCodemodePlan(format!(
                "max_heap_bytes must be within 1..={HARD_MAX_PTC_HEAP_BYTES}"
            )));
        }
        if self.wall_timeout_ms == 0 || self.wall_timeout_ms > HARD_MAX_PTC_WALL_TIMEOUT_MS {
            return Err(WitError::InvalidCodemodePlan(format!(
                "wall_timeout_ms must be within 1..={HARD_MAX_PTC_WALL_TIMEOUT_MS}"
            )));
        }
        if self.max_host_calls == 0 || self.max_host_calls > HARD_MAX_PTC_HOST_CALLS {
            return Err(WitError::InvalidCodemodePlan(format!(
                "max_host_calls must be within 1..={HARD_MAX_PTC_HOST_CALLS}"
            )));
        }
        Ok(())
    }

    /// Clamps `requested` so a caller can only tighten, never widen, these ceilings.
    pub fn clamp(&self, requested: &Self) -> Self {
        Self {
            max_instruction_steps: self
                .max_instruction_steps
                .min(HARD_MAX_PTC_STEPS)
                .min(requested.max_instruction_steps.max(1)),
            max_heap_bytes: self
                .max_heap_bytes
                .min(HARD_MAX_PTC_HEAP_BYTES)
                .min(requested.max_heap_bytes.max(1)),
            wall_timeout_ms: self
                .wall_timeout_ms
                .min(HARD_MAX_PTC_WALL_TIMEOUT_MS)
                .min(requested.wall_timeout_ms.max(1)),
            max_host_calls: self
                .max_host_calls
                .min(HARD_MAX_PTC_HOST_CALLS)
                .min(requested.max_host_calls.max(1)),
        }
    }
}

/// Outcome returned by `PtcRuntime::run_script` and `resume_checkpoint`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PtcOutcome {
    Completed {
        output_json: Vec<u8>,
        steps_used: u64,
    },
    Suspended {
        checkpoint_bytes: Vec<u8>,
        pending_call_id: String,
    },
    PolicyBlocked {
        reason: String,
    },
    BudgetExceeded {
        kind: String,
    },
}

/// Single step in a declarative Codemode tool chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodemodeStep {
    pub step_id: String,
    pub capability: WitCapability,
    pub tool_name: String,
    pub args_json: serde_json::Value,
    #[serde(default)]
    pub bind_output_as: Option<String>,
    #[serde(default)]
    pub requires_approval: bool,
}

/// Validated multi-step Codemode plan passed from `srx-agent` to `srx-wasm` over IPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodemodePlan {
    pub plan_id: String,
    pub declared_capabilities: Vec<WitCapability>,
    pub steps: Vec<CodemodeStep>,
}

fn is_valid_plan_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && !s.starts_with('-')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_json_depth(value: &serde_json::Value, max_depth: usize) -> Result<(), WitError> {
    let mut stack = vec![(value, 0usize)];
    let mut visited = 0usize;
    while let Some((node, depth)) = stack.pop() {
        visited = visited.saturating_add(1);
        if visited > MAX_CODEMODE_ARGS_JSON_NODES {
            return Err(WitError::InvalidCodemodePlan(format!(
                "args_json node count exceeds {MAX_CODEMODE_ARGS_JSON_NODES}"
            )));
        }
        if depth > max_depth {
            return Err(WitError::InvalidCodemodePlan(format!(
                "args_json nesting depth exceeds {max_depth}"
            )));
        }
        match node {
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push((item, depth.saturating_add(1)));
                }
            }
            serde_json::Value::Object(map) => {
                for child in map.values() {
                    stack.push((child, depth.saturating_add(1)));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_valid_tool_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && !s.starts_with('-')
        && !s.ends_with('.')
        && !s.contains("..")
        && !s.starts_with(':')
        && !s.ends_with(':')
        && !s.contains("::")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn is_valid_output_alias(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && !matches!(s, "prev" | "__proto__" | "constructor" | "prototype")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl CodemodePlan {
    /// Validates step bounds, unique identifiers, and declared-capability coverage.
    pub fn validate(&self) -> Result<WitCapabilitySet, WitError> {
        if !is_valid_plan_ident(&self.plan_id) {
            return Err(WitError::InvalidCodemodePlan(
                "plan_id must be 1..=64 safe ASCII identifier bytes".to_owned(),
            ));
        }
        if self.steps.is_empty() || self.steps.len() > MAX_CODEMODE_STEPS {
            return Err(WitError::InvalidCodemodePlan(format!(
                "steps count must be within 1..={MAX_CODEMODE_STEPS}"
            )));
        }
        if self.declared_capabilities.len() > MAX_CODEMODE_STEPS * 2 {
            return Err(WitError::InvalidCodemodePlan(
                "declared_capabilities exceeds bound".to_owned(),
            ));
        }
        let encoded_len = serde_json::to_vec(self)
            .map_err(|e| WitError::InvalidCodemodePlan(e.to_string()))?
            .len();
        if encoded_len > MAX_CODEMODE_PAYLOAD_BYTES {
            return Err(WitError::InvalidCodemodePlan(format!(
                "plan payload size {encoded_len} exceeds {MAX_CODEMODE_PAYLOAD_BYTES} bytes"
            )));
        }
        let cap_set = WitCapabilitySet::from_declared(self.declared_capabilities.clone())?;
        let mut seen_ids = BTreeSet::new();
        let mut seen_aliases = BTreeSet::new();
        for step in &self.steps {
            if !is_valid_plan_ident(&step.step_id) {
                return Err(WitError::InvalidCodemodePlan(
                    "step_id must be 1..=64 safe ASCII identifier bytes".to_owned(),
                ));
            }
            if !seen_ids.insert(step.step_id.as_str()) {
                return Err(WitError::InvalidCodemodePlan(format!(
                    "duplicate step_id '{}'",
                    step.step_id
                )));
            }
            if !is_valid_tool_name(&step.tool_name) {
                return Err(WitError::InvalidCodemodePlan(format!(
                    "step '{}' has invalid tool_name",
                    step.step_id
                )));
            }
            validate_json_depth(&step.args_json, MAX_CODEMODE_ARGS_JSON_DEPTH)?;
            if let Some(ref alias) = step.bind_output_as {
                if !is_valid_output_alias(alias) {
                    return Err(WitError::InvalidCodemodePlan(format!(
                        "step '{}' has invalid bind_output_as alias '{alias}'",
                        step.step_id
                    )));
                }
                if !seen_aliases.insert(alias.as_str()) {
                    return Err(WitError::InvalidCodemodePlan(format!(
                        "duplicate bind_output_as alias '{alias}'"
                    )));
                }
            }
            cap_set.validate_required_imports(std::slice::from_ref(&step.capability))?;
            if let WitCapability::ToolInvoke { ref tool_name } = step.capability
                && tool_name != &step.tool_name
            {
                return Err(WitError::InvalidCodemodePlan(format!(
                    "step '{}' tool_name '{}' does not match capability '{}'",
                    step.step_id, step.tool_name, tool_name
                )));
            }
        }
        for alias in &seen_aliases {
            if seen_ids.contains(alias) {
                return Err(WitError::InvalidCodemodePlan(format!(
                    "bind_output_as alias '{alias}' collides with a step_id"
                )));
            }
        }
        Ok(cap_set)
    }
}

/// Host tool invocation request emitted by the Codemode runner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodemodeToolCall {
    pub call_id: String,
    pub step_id: String,
    pub capability: WitCapability,
    pub tool_name: String,
    pub args_json: serde_json::Value,
}

/// Bounded IPC request sent from `srx-agent` to `srx-wasm` (no `srx-wasm` crate linkage).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum CodemodeIpcRequest {
    RunPlan {
        session_id: SessionId,
        plan: CodemodePlan,
        limits: PtcLimits,
    },
    ResumeCheckpoint {
        session_id: SessionId,
        checkpoint_bytes: Vec<u8>,
        host_reply_json: Vec<u8>,
        limits: PtcLimits,
    },
}

/// Bounded IPC response returned from `srx-wasm` to `srx-agent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", deny_unknown_fields)]
pub enum CodemodeIpcResponse {
    Ok { outcome: PtcOutcome },
    Err { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_codemode_plan_capabilities_and_uniqueness() -> Result<(), WitError> {
        let cap = WitCapability::ToolInvoke {
            tool_name: "read_file".to_owned(),
        };
        let valid = CodemodePlan {
            plan_id: "p1".to_owned(),
            declared_capabilities: vec![cap.clone()],
            steps: vec![CodemodeStep {
                step_id: "s1".to_owned(),
                capability: cap.clone(),
                tool_name: "read_file".to_owned(),
                args_json: serde_json::json!({ "path": "src/lib.rs" }),
                bind_output_as: Some("file".to_owned()),
                requires_approval: false,
            }],
        };
        assert_eq!(valid.validate()?.len(), 1);

        let mut dup = valid.clone();
        dup.steps.push(dup.steps[0].clone());
        assert!(matches!(
            dup.validate(),
            Err(WitError::InvalidCodemodePlan(_))
        ));

        let mut missing_cap = valid;
        missing_cap.declared_capabilities.clear();
        assert!(matches!(
            missing_cap.validate(),
            Err(WitError::UndeclaredCapability(_))
        ));
        Ok(())
    }

    #[test]
    fn codemode_rejects_flat_json_flood_leading_dot_and_clamps_hard_ceilings() {
        let cap = WitCapability::ToolInvoke {
            tool_name: "read_file".to_owned(),
        };
        let huge = CodemodePlan {
            plan_id: "p1".to_owned(),
            declared_capabilities: vec![cap.clone()],
            steps: vec![CodemodeStep {
                step_id: "s1".to_owned(),
                capability: cap.clone(),
                tool_name: "read_file".to_owned(),
                args_json: serde_json::Value::Array(vec![
                    serde_json::Value::Null;
                    MAX_CODEMODE_ARGS_JSON_NODES + 1
                ]),
                bind_output_as: None,
                requires_approval: false,
            }],
        };
        assert!(huge.validate().is_err());

        let hidden = CodemodePlan {
            plan_id: ".hidden".to_owned(),
            declared_capabilities: vec![cap.clone()],
            steps: vec![CodemodeStep {
                step_id: "s1".to_owned(),
                capability: cap,
                tool_name: "read_file".to_owned(),
                args_json: serde_json::json!({}),
                bind_output_as: None,
                requires_approval: false,
            }],
        };
        assert!(hidden.validate().is_err());

        let oversized = PtcLimits {
            max_instruction_steps: u64::MAX,
            max_heap_bytes: u64::MAX,
            wall_timeout_ms: u64::MAX,
            max_host_calls: u32::MAX,
        };
        let clamped = oversized.clamp(&oversized);
        assert_eq!(clamped.max_instruction_steps, HARD_MAX_PTC_STEPS);
        assert_eq!(clamped.max_heap_bytes, HARD_MAX_PTC_HEAP_BYTES);
        assert_eq!(clamped.wall_timeout_ms, HARD_MAX_PTC_WALL_TIMEOUT_MS);
        assert_eq!(clamped.max_host_calls, HARD_MAX_PTC_HOST_CALLS);
    }
}
