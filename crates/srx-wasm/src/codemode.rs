//! Sandboxed Codemode multi-step tool chaining (`PtcRuntime`, `FF-039`).

use crate::error::WasmError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_policy::{LinearSecretMatcher, PolicyVerdict, SecretMatcher};
use srx_proto::SessionId;
use srx_wit::{CodemodePlan, CodemodeStep, CodemodeToolCall, PtcLimits, PtcOutcome};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

/// Optional ephemeral PTC runtime trait (`specs/sandbox.md` §2.5).
pub trait PtcRuntime: Send + Sync {
    fn run_script(
        &self,
        session_id: SessionId,
        script: &str,
        limits: &PtcLimits,
    ) -> Result<PtcOutcome, WasmError>;
    fn resume_checkpoint(
        &self,
        session_id: SessionId,
        checkpoint_bytes: &[u8],
        host_reply_json: &[u8],
        limits: &PtcLimits,
    ) -> Result<PtcOutcome, WasmError>;
}

/// Host tool execution callback invoked by [`CodemodeRunner`] after policy checks pass.
pub trait CodemodeToolHandler: Send + Sync {
    fn invoke_tool(&self, call: &CodemodeToolCall) -> Result<Value, WasmError>;
}

/// Policy gate evaluated before every Codemode step executes.
pub trait CodemodePolicyChecker: Send + Sync {
    fn check_step(&self, session_id: SessionId, call: &CodemodeToolCall) -> PolicyVerdict;
}

/// Maximum accepted Codemode plan script JSON byte length (`1 MiB`).
pub const MAX_CODEMODE_SCRIPT_BYTES: usize = 1024 * 1024;
/// Maximum accepted Codemode checkpoint JSON byte length (`2 MiB`).
pub const MAX_CODEMODE_CHECKPOINT_BYTES: usize = 2 * 1024 * 1024;
const MAX_SUBSTITUTION_DEPTH: usize = 32;
const MAX_SUBSTITUTION_NODES: usize = 4_096;
const MAX_CODEMODE_BINDINGS: usize = 512;
const MAX_CODEMODE_TOOL_NAME_BYTES: usize = 128;
const HARD_MAX_PTC_STEPS: u64 = 1_000_000;
const HARD_MAX_PTC_HEAP_BYTES: u64 = 64 * 1024 * 1024;
const HARD_MAX_PTC_WALL_TIMEOUT_MS: u64 = 60_000;
const HARD_MAX_PTC_HOST_CALLS: u32 = 256;

fn map_plan_validation_error(err: srx_wit::WitError) -> WasmError {
    match err {
        srx_wit::WitError::UndeclaredCapability(msg) => WasmError::UndeclaredCapability(msg),
        other => WasmError::GuestTrap(other.to_string()),
    }
}

fn validate_ptc_limits(limits: &PtcLimits) -> Result<(), WasmError> {
    if limits.max_instruction_steps == 0 || limits.max_instruction_steps > HARD_MAX_PTC_STEPS {
        return Err(WasmError::InvalidModule(format!(
            "max_instruction_steps must be within 1..={HARD_MAX_PTC_STEPS}"
        )));
    }
    if limits.max_heap_bytes == 0 || limits.max_heap_bytes > HARD_MAX_PTC_HEAP_BYTES {
        return Err(WasmError::InvalidModule(format!(
            "max_heap_bytes must be within 1..={HARD_MAX_PTC_HEAP_BYTES}"
        )));
    }
    if limits.wall_timeout_ms == 0 || limits.wall_timeout_ms > HARD_MAX_PTC_WALL_TIMEOUT_MS {
        return Err(WasmError::InvalidModule(format!(
            "wall_timeout_ms must be within 1..={HARD_MAX_PTC_WALL_TIMEOUT_MS}"
        )));
    }
    if limits.max_host_calls == 0 || limits.max_host_calls > HARD_MAX_PTC_HOST_CALLS {
        return Err(WasmError::InvalidModule(format!(
            "max_host_calls must be within 1..={HARD_MAX_PTC_HOST_CALLS}"
        )));
    }
    Ok(())
}

/// Fail-closed default gate combining `LinearSecretMatcher` with explicit approval signals.
#[derive(Debug, Default)]
pub struct DefaultCodemodePolicyGate;

impl CodemodePolicyChecker for DefaultCodemodePolicyGate {
    fn check_step(&self, _session_id: SessionId, call: &CodemodeToolCall) -> PolicyVerdict {
        if call.tool_name.is_empty()
            || call.tool_name != call.tool_name.trim()
            || call.tool_name.len() > MAX_CODEMODE_TOOL_NAME_BYTES
            || call.step_id.is_empty()
            || call.step_id != call.step_id.trim()
            || call.step_id.len() > MAX_CODEMODE_TOOL_NAME_BYTES
            || call.call_id.is_empty()
            || call.call_id != call.call_id.trim()
            || call
                .tool_name
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            || call
                .step_id
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            || call
                .call_id
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return PolicyVerdict::Forbid {
                rule_id: "codemode-invalid-tool-name".to_owned(),
            };
        }
        let Ok(encoded) = serde_json::to_string(&call.args_json) else {
            return PolicyVerdict::Forbid {
                rule_id: "codemode-args-serialize-error".to_owned(),
            };
        };
        let (_, hits) = LinearSecretMatcher::new().redact(&encoded);
        if hits > 0 {
            return PolicyVerdict::Forbid {
                rule_id: "codemode-secret-in-args".to_owned(),
            };
        }
        PolicyVerdict::Permit
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CodemodeCheckpoint {
    session_id: SessionId,
    plan: CodemodePlan,
    next_step_index: usize,
    pending_call_id: String,
    steps_used: u64,
    host_calls_used: u32,
    bindings: BTreeMap<String, Value>,
    last_output: Option<Value>,
}

/// Deterministic Codemode tool-chaining runner enforcing step, heap, host-call, and policy gates.
pub struct CodemodeRunner {
    handler: Arc<dyn CodemodeToolHandler>,
    policy: Arc<dyn CodemodePolicyChecker>,
    enabled: bool,
}

impl CodemodeRunner {
    /// Creates an enabled Codemode runner backed by `handler` and `policy`.
    pub fn new(
        handler: Arc<dyn CodemodeToolHandler>,
        policy: Arc<dyn CodemodePolicyChecker>,
    ) -> Self {
        Self {
            handler,
            policy,
            enabled: true,
        }
    }

    /// Creates a disabled runner that fails closed with [`WasmError::PtcDisabled`].
    pub fn disabled(handler: Arc<dyn CodemodeToolHandler>) -> Self {
        Self {
            handler,
            policy: Arc::new(DefaultCodemodePolicyGate),
            enabled: false,
        }
    }

    fn charge_bytes(budget: &mut usize, amount: usize) -> bool {
        if amount > *budget {
            return false;
        }
        *budget -= amount;
        true
    }

    fn estimate_value_bytes(val: &Value, depth: usize, budget: &mut usize) -> bool {
        if depth > MAX_SUBSTITUTION_DEPTH {
            return false;
        }
        match val {
            Value::Null => Self::charge_bytes(budget, 4),
            Value::Bool(b) => Self::charge_bytes(budget, if *b { 4 } else { 5 }),
            Value::Number(n) => Self::charge_bytes(budget, n.to_string().len().max(1)),
            Value::String(s) => Self::charge_bytes(budget, s.len().saturating_add(2)),
            Value::Array(items) => {
                if !Self::charge_bytes(budget, 2) {
                    return false;
                }
                for item in items {
                    if !Self::estimate_value_bytes(item, depth + 1, budget) {
                        return false;
                    }
                }
                true
            }
            Value::Object(map) => {
                if !Self::charge_bytes(budget, 2) {
                    return false;
                }
                for (k, v) in map {
                    if !Self::charge_bytes(budget, k.len().saturating_add(3))
                        || !Self::estimate_value_bytes(v, depth + 1, budget)
                    {
                        return false;
                    }
                }
                true
            }
        }
    }

    fn substitute_value(
        val: &Value,
        bindings: &BTreeMap<String, Value>,
        prev: Option<&Value>,
        depth: usize,
        remaining_nodes: &mut usize,
        remaining_bytes: &mut usize,
    ) -> Result<Value, WasmError> {
        if depth > MAX_SUBSTITUTION_DEPTH || *remaining_nodes == 0 {
            return Err(WasmError::GuestTrap(
                "substitution depth or node budget exceeded".to_owned(),
            ));
        }
        *remaining_nodes -= 1;
        match val {
            Value::String(s) => {
                if s == "$prev" {
                    let bound = prev.unwrap_or(&Value::Null);
                    if !Self::estimate_value_bytes(bound, depth, remaining_bytes) {
                        return Err(WasmError::MemoryLimitExceeded);
                    }
                    return Ok(bound.clone());
                }
                if let Some(key) = s.strip_prefix("$steps.") {
                    let bound = bindings.get(key).unwrap_or(&Value::Null);
                    if !Self::estimate_value_bytes(bound, depth, remaining_bytes) {
                        return Err(WasmError::MemoryLimitExceeded);
                    }
                    return Ok(bound.clone());
                }
                if !Self::charge_bytes(remaining_bytes, s.len().saturating_add(2)) {
                    return Err(WasmError::MemoryLimitExceeded);
                }
                Ok(val.clone())
            }
            Value::Array(items) => {
                if !Self::charge_bytes(remaining_bytes, 2) {
                    return Err(WasmError::MemoryLimitExceeded);
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::substitute_value(
                        item,
                        bindings,
                        prev,
                        depth + 1,
                        remaining_nodes,
                        remaining_bytes,
                    )?);
                }
                Ok(Value::Array(out))
            }
            Value::Object(map) => {
                if !Self::charge_bytes(remaining_bytes, 2) {
                    return Err(WasmError::MemoryLimitExceeded);
                }
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if !Self::charge_bytes(remaining_bytes, k.len().saturating_add(3)) {
                        return Err(WasmError::MemoryLimitExceeded);
                    }
                    out.insert(
                        k.clone(),
                        Self::substitute_value(
                            v,
                            bindings,
                            prev,
                            depth + 1,
                            remaining_nodes,
                            remaining_bytes,
                        )?,
                    );
                }
                Ok(Value::Object(out))
            }
            other => {
                if !Self::estimate_value_bytes(other, depth, remaining_bytes) {
                    return Err(WasmError::MemoryLimitExceeded);
                }
                Ok(other.clone())
            }
        }
    }

    fn run_from(
        &self,
        mut ckpt: CodemodeCheckpoint,
        limits: &PtcLimits,
    ) -> Result<PtcOutcome, WasmError> {
        let deadline = Instant::now() + limits.wall_timeout();
        let matcher = LinearSecretMatcher::new();

        while ckpt.next_step_index < ckpt.plan.steps.len() {
            if Instant::now() > deadline {
                return Err(WasmError::Timeout);
            }
            if ckpt.steps_used >= limits.max_instruction_steps {
                return Ok(PtcOutcome::BudgetExceeded {
                    kind: "instruction_steps".to_owned(),
                });
            }
            if ckpt.host_calls_used >= limits.max_host_calls {
                return Ok(PtcOutcome::BudgetExceeded {
                    kind: "host_calls".to_owned(),
                });
            }
            let est_heap = serde_json::to_vec(&ckpt.bindings)
                .map(|b| b.len() as u64)
                .unwrap_or(u64::MAX);
            if est_heap > limits.max_heap_bytes {
                return Ok(PtcOutcome::BudgetExceeded {
                    kind: "heap_bytes".to_owned(),
                });
            }

            let step: &CodemodeStep = &ckpt.plan.steps[ckpt.next_step_index];
            let mut remaining_nodes = MAX_SUBSTITUTION_NODES;
            let mut remaining_bytes = limits
                .max_heap_bytes
                .min(MAX_CODEMODE_CHECKPOINT_BYTES as u64)
                as usize;
            let resolved_args = Self::substitute_value(
                &step.args_json,
                &ckpt.bindings,
                ckpt.last_output.as_ref(),
                0,
                &mut remaining_nodes,
                &mut remaining_bytes,
            )?;
            let args_bytes = serde_json::to_vec(&resolved_args)
                .map_err(|e| WasmError::GuestTrap(format!("serialize args failed: {e}")))?;
            if args_bytes.len() as u64 > limits.max_heap_bytes {
                return Ok(PtcOutcome::BudgetExceeded {
                    kind: "heap_bytes".to_owned(),
                });
            }

            let call_id = format!("{}:{}", ckpt.plan.plan_id, step.step_id);
            let call = CodemodeToolCall {
                call_id: call_id.clone(),
                step_id: step.step_id.clone(),
                capability: step.capability.clone(),
                tool_name: step.tool_name.clone(),
                args_json: resolved_args,
            };

            let verdict = self.policy.check_step(ckpt.session_id, &call);
            match verdict {
                PolicyVerdict::Forbid { rule_id } => {
                    return Ok(PtcOutcome::PolicyBlocked { reason: rule_id });
                }
                PolicyVerdict::RequireDeclassification { rule_id, .. } => {
                    return Ok(PtcOutcome::PolicyBlocked { reason: rule_id });
                }
                PolicyVerdict::RequireApproval { .. } => {
                    ckpt.pending_call_id = call_id.clone();
                    let checkpoint_bytes = serde_json::to_vec(&ckpt).map_err(|e| {
                        WasmError::GuestTrap(format!("encode checkpoint failed: {e}"))
                    })?;
                    if checkpoint_bytes.len() > MAX_CODEMODE_CHECKPOINT_BYTES {
                        return Ok(PtcOutcome::BudgetExceeded {
                            kind: "heap_bytes".to_owned(),
                        });
                    }
                    return Ok(PtcOutcome::Suspended {
                        checkpoint_bytes,
                        pending_call_id: call_id,
                    });
                }
                PolicyVerdict::Permit => {}
            }

            if step.requires_approval {
                ckpt.pending_call_id = call_id.clone();
                let checkpoint_bytes = serde_json::to_vec(&ckpt)
                    .map_err(|e| WasmError::GuestTrap(format!("encode checkpoint failed: {e}")))?;
                if checkpoint_bytes.len() > MAX_CODEMODE_CHECKPOINT_BYTES {
                    return Ok(PtcOutcome::BudgetExceeded {
                        kind: "heap_bytes".to_owned(),
                    });
                }
                return Ok(PtcOutcome::Suspended {
                    checkpoint_bytes,
                    pending_call_id: call_id,
                });
            }

            ckpt.steps_used = ckpt.steps_used.saturating_add(1);
            ckpt.host_calls_used = ckpt.host_calls_used.saturating_add(1);

            let out_val = self.handler.invoke_tool(&call)?;
            let out_str = serde_json::to_string(&out_val)
                .map_err(|e| WasmError::GuestTrap(format!("serialize output failed: {e}")))?;
            if out_str.len() as u64 > limits.max_heap_bytes {
                return Ok(PtcOutcome::BudgetExceeded {
                    kind: "heap_bytes".to_owned(),
                });
            }
            let (scrubbed_str, hits) = matcher.redact(&out_str);
            let final_val = if hits > 0 {
                serde_json::from_str::<Value>(&scrubbed_str).unwrap_or(Value::String(scrubbed_str))
            } else {
                out_val
            };

            if !ckpt.bindings.contains_key(&step.step_id)
                && ckpt.bindings.len() >= MAX_CODEMODE_BINDINGS
            {
                return Ok(PtcOutcome::BudgetExceeded {
                    kind: "heap_bytes".to_owned(),
                });
            }
            ckpt.bindings
                .insert(step.step_id.clone(), final_val.clone());
            if let Some(ref alias) = step.bind_output_as {
                if !ckpt.bindings.contains_key(alias)
                    && ckpt.bindings.len() >= MAX_CODEMODE_BINDINGS
                {
                    return Ok(PtcOutcome::BudgetExceeded {
                        kind: "heap_bytes".to_owned(),
                    });
                }
                ckpt.bindings.insert(alias.clone(), final_val.clone());
            }
            ckpt.last_output = Some(final_val);
            ckpt.next_step_index += 1;
        }

        let output_json = serde_json::to_vec(&ckpt.last_output.unwrap_or(Value::Null))
            .map_err(|e| WasmError::GuestTrap(format!("serialize final output failed: {e}")))?;
        if (output_json.len() as u64) > limits.max_heap_bytes {
            return Ok(PtcOutcome::BudgetExceeded {
                kind: "heap_bytes".to_owned(),
            });
        }
        Ok(PtcOutcome::Completed {
            output_json,
            steps_used: ckpt.steps_used,
        })
    }
}

impl PtcRuntime for CodemodeRunner {
    fn run_script(
        &self,
        session_id: SessionId,
        script: &str,
        limits: &PtcLimits,
    ) -> Result<PtcOutcome, WasmError> {
        if !self.enabled {
            return Err(WasmError::PtcDisabled);
        }
        validate_ptc_limits(limits)?;
        if script.len() > MAX_CODEMODE_SCRIPT_BYTES || (script.len() as u64) > limits.max_heap_bytes
        {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let plan: CodemodePlan = serde_json::from_str(script)
            .map_err(|e| WasmError::InvalidModule(format!("invalid CodemodePlan JSON: {e}")))?;
        plan.validate().map_err(map_plan_validation_error)?;

        let ckpt = CodemodeCheckpoint {
            session_id,
            plan,
            next_step_index: 0,
            pending_call_id: String::new(),
            steps_used: 0,
            host_calls_used: 0,
            bindings: BTreeMap::new(),
            last_output: None,
        };
        self.run_from(ckpt, limits)
    }

    fn resume_checkpoint(
        &self,
        session_id: SessionId,
        checkpoint_bytes: &[u8],
        host_reply_json: &[u8],
        limits: &PtcLimits,
    ) -> Result<PtcOutcome, WasmError> {
        if !self.enabled {
            return Err(WasmError::PtcDisabled);
        }
        validate_ptc_limits(limits)?;
        if checkpoint_bytes.len() > MAX_CODEMODE_CHECKPOINT_BYTES
            || (host_reply_json.len() as u64) > limits.max_heap_bytes
        {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let mut ckpt: CodemodeCheckpoint = serde_json::from_slice(checkpoint_bytes)
            .map_err(|e| WasmError::InvalidModule(format!("invalid checkpoint JSON: {e}")))?;
        if ckpt.session_id != session_id {
            return Err(WasmError::PolicyDenied(
                "checkpoint session_id does not match active session".to_owned(),
            ));
        }
        if ckpt.bindings.len() > MAX_CODEMODE_BINDINGS {
            return Ok(PtcOutcome::BudgetExceeded {
                kind: "heap_bytes".to_owned(),
            });
        }
        for key in ckpt.bindings.keys() {
            if key.is_empty()
                || key != key.trim()
                || key.len() > MAX_CODEMODE_TOOL_NAME_BYTES
                || key
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c))
            {
                return Err(WasmError::PolicyDenied(
                    "checkpoint contains invalid binding key".to_owned(),
                ));
            }
        }
        ckpt.plan.validate().map_err(map_plan_validation_error)?;
        if ckpt.steps_used >= limits.max_instruction_steps {
            return Ok(PtcOutcome::BudgetExceeded {
                kind: "instruction_steps".to_owned(),
            });
        }
        if ckpt.host_calls_used >= limits.max_host_calls {
            return Ok(PtcOutcome::BudgetExceeded {
                kind: "host_calls".to_owned(),
            });
        }
        let step =
            ckpt.plan.steps.get(ckpt.next_step_index).ok_or_else(|| {
                WasmError::GuestTrap("checkpoint step index out of range".to_owned())
            })?;
        let expected_call_id = format!("{}:{}", ckpt.plan.plan_id, step.step_id);
        if ckpt.pending_call_id != expected_call_id {
            return Err(WasmError::PolicyDenied(
                "checkpoint pending_call_id mismatch".to_owned(),
            ));
        }
        let raw_reply: Value = serde_json::from_slice(host_reply_json)
            .map_err(|e| WasmError::InvalidModule(format!("invalid host reply JSON: {e}")))?;
        let mut reply_budget = limits
            .max_heap_bytes
            .min(MAX_CODEMODE_CHECKPOINT_BYTES as u64) as usize;
        if !Self::estimate_value_bytes(&raw_reply, 0, &mut reply_budget) {
            return Err(WasmError::MemoryLimitExceeded);
        }
        let reply_str = serde_json::to_string(&raw_reply)
            .map_err(|e| WasmError::GuestTrap(format!("serialize reply failed: {e}")))?;
        if (reply_str.len() as u64) > limits.max_heap_bytes {
            return Ok(PtcOutcome::BudgetExceeded {
                kind: "heap_bytes".to_owned(),
            });
        }
        let (scrubbed, hits) = LinearSecretMatcher::new().redact(&reply_str);
        let reply_val = if hits > 0 {
            serde_json::from_str::<Value>(&scrubbed).unwrap_or(Value::String(scrubbed))
        } else {
            raw_reply
        };

        let est_bindings = serde_json::to_vec(&ckpt.bindings)
            .map(|b| b.len() as u64)
            .unwrap_or(u64::MAX);
        if est_bindings.saturating_add(reply_str.len() as u64) > limits.max_heap_bytes {
            return Ok(PtcOutcome::BudgetExceeded {
                kind: "heap_bytes".to_owned(),
            });
        }
        let step_id = step.step_id.clone();
        let alias = step.bind_output_as.clone();
        if !ckpt.bindings.contains_key(&step_id) && ckpt.bindings.len() >= MAX_CODEMODE_BINDINGS {
            return Ok(PtcOutcome::BudgetExceeded {
                kind: "heap_bytes".to_owned(),
            });
        }
        ckpt.bindings.insert(step_id, reply_val.clone());
        if let Some(a) = alias {
            if !ckpt.bindings.contains_key(&a) && ckpt.bindings.len() >= MAX_CODEMODE_BINDINGS {
                return Ok(PtcOutcome::BudgetExceeded {
                    kind: "heap_bytes".to_owned(),
                });
            }
            ckpt.bindings.insert(a, reply_val.clone());
        }
        ckpt.last_output = Some(reply_val);
        ckpt.steps_used = ckpt.steps_used.saturating_add(1);
        ckpt.host_calls_used = ckpt.host_calls_used.saturating_add(1);
        ckpt.next_step_index += 1;

        self.run_from(ckpt, limits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopHandler;

    impl CodemodeToolHandler for NoopHandler {
        fn invoke_tool(&self, _call: &CodemodeToolCall) -> Result<Value, WasmError> {
            Ok(Value::Null)
        }
    }

    #[test]
    fn policy_gate_rejects_padded_and_empty_identifiers() {
        let gate = DefaultCodemodePolicyGate;
        let sid = SessionId([1u8; 16]);
        let bad_calls = [
            CodemodeToolCall {
                call_id: "p:s1".to_owned(),
                step_id: "s1".to_owned(),
                capability: srx_wit::WitCapability::ToolInvoke {
                    tool_name: "read_file".to_owned(),
                },
                tool_name: " read_file".to_owned(),
                args_json: Value::Null,
            },
            CodemodeToolCall {
                call_id: "p:s1".to_owned(),
                step_id: " s1 ".to_owned(),
                capability: srx_wit::WitCapability::ToolInvoke {
                    tool_name: "read_file".to_owned(),
                },
                tool_name: "read_file".to_owned(),
                args_json: Value::Null,
            },
            CodemodeToolCall {
                call_id: String::new(),
                step_id: "s1".to_owned(),
                capability: srx_wit::WitCapability::ToolInvoke {
                    tool_name: "read_file".to_owned(),
                },
                tool_name: "read_file".to_owned(),
                args_json: Value::Null,
            },
        ];
        for call in bad_calls {
            assert!(matches!(
                gate.check_step(sid, &call),
                PolicyVerdict::Forbid { .. }
            ));
        }
    }

    #[test]
    fn resume_checkpoint_rejects_excessive_and_invalid_binding_keys() -> Result<(), String> {
        let runner =
            CodemodeRunner::new(Arc::new(NoopHandler), Arc::new(DefaultCodemodePolicyGate));
        let sid = SessionId([2u8; 16]);
        let plan = CodemodePlan {
            plan_id: "p1".to_owned(),
            declared_capabilities: vec![srx_wit::WitCapability::ToolInvoke {
                tool_name: "read_file".to_owned(),
            }],
            steps: vec![CodemodeStep {
                step_id: "s1".to_owned(),
                capability: srx_wit::WitCapability::ToolInvoke {
                    tool_name: "read_file".to_owned(),
                },
                tool_name: "read_file".to_owned(),
                args_json: Value::Null,
                requires_approval: true,
                bind_output_as: None,
            }],
        };
        let mut bad_bindings = BTreeMap::new();
        bad_bindings.insert(" padded".to_owned(), Value::Null);
        let bad_key_ckpt = CodemodeCheckpoint {
            session_id: sid,
            plan: plan.clone(),
            next_step_index: 0,
            pending_call_id: "p1:s1".to_owned(),
            steps_used: 0,
            host_calls_used: 0,
            bindings: bad_bindings,
            last_output: None,
        };
        let bytes = serde_json::to_vec(&bad_key_ckpt).map_err(|e| e.to_string())?;
        let limits = PtcLimits::default();
        assert!(matches!(
            runner.resume_checkpoint(sid, &bytes, b"null", &limits),
            Err(WasmError::PolicyDenied(_))
        ));

        let mut many_bindings = BTreeMap::new();
        for idx in 0..=MAX_CODEMODE_BINDINGS {
            many_bindings.insert(format!("k{idx}"), Value::Null);
        }
        let many_ckpt = CodemodeCheckpoint {
            session_id: sid,
            plan,
            next_step_index: 0,
            pending_call_id: "p1:s1".to_owned(),
            steps_used: 0,
            host_calls_used: 0,
            bindings: many_bindings,
            last_output: None,
        };
        let many_bytes = serde_json::to_vec(&many_ckpt).map_err(|e| e.to_string())?;
        assert!(matches!(
            runner.resume_checkpoint(sid, &many_bytes, b"null", &limits),
            Ok(PtcOutcome::BudgetExceeded { .. })
        ));
        Ok(())
    }
}
