//! Airgap gate, grammar validator, and VRAM residency guard (`V-LLM-05, 07, 08, 12`).

use crate::{GrammarConstraint, LlmError, LlmTransport, ModelIntent};
use serde_json::Value;
use srx_proto::EgressTier;
use std::time::Duration;

/// Default wait time in milliseconds for cooperative VRAM unload (`2 s`).
pub const DEFAULT_SOFT_UNLOAD_MS: u64 = 2_000;
/// Hysteresis window in milliseconds for Two-Tier Residency (`V-LLM-12`).
pub const TWO_TIER_HYSTERESIS_MS: u64 = 30_000;
/// Default unified-memory host threshold for `16 GiB` residency checks.
pub const UNIFIED_16GB_MB: u32 = 16_384;
/// Active-build spike reserve subtracted from live `available_mib` (`2.5 GiB`).
pub const SPIKE_RESERVE_MIB: u32 = 2_560;

/// Blocks remote provider routes under [`EgressTier::AirgapLocal`] (`V-LLM-08`).
#[derive(Clone, Copy, Debug)]
pub struct AirgapLlmGate {
    egress_tier: EgressTier,
}

impl AirgapLlmGate {
    /// Creates an egress gate bound to `egress_tier`.
    pub fn new(egress_tier: EgressTier) -> Self {
        Self { egress_tier }
    }

    /// Rejects non-supervised calls under `AirgapLocal` and `LocalPrivate` unless
    /// `PersonalMeshSupervised` is explicitly opted in via `MeshPrivateScope::PersonalFleet`.
    pub fn check_remote_allowed(
        &self,
        intent: ModelIntent,
        class: Option<crate::RuntimeClass>,
        scope: srx_proto::MeshPrivateScope,
    ) -> Result<(), LlmError> {
        let is_local_supervised = class == Some(crate::RuntimeClass::SupervisedAirgap);
        let is_personal_mesh_ok = self.egress_tier != EgressTier::AirgapLocal
            && scope == srx_proto::MeshPrivateScope::PersonalFleet
            && class == Some(crate::RuntimeClass::PersonalMeshSupervised);
        if self.egress_tier == EgressTier::AirgapLocal && !is_local_supervised {
            return Err(LlmError::AirgapBlocked);
        }
        if intent == ModelIntent::LocalPrivate && !(is_local_supervised || is_personal_mesh_ok) {
            return Err(LlmError::AirgapBlocked);
        }
        Ok(())
    }

    /// Routes `intent` to [`ModelIntent::LocalPrivate`] under `AirgapLocal`.
    pub fn route_intent(&self, intent: ModelIntent) -> ModelIntent {
        if self.egress_tier == EgressTier::AirgapLocal {
            ModelIntent::LocalPrivate
        } else {
            intent
        }
    }
}

const MAX_SCHEMA_DEPTH: usize = 16;
const MAX_GRAMMAR_PAYLOAD_BYTES: usize = 256 * 1024;

fn check_json_depth(value: &Value, depth: usize) -> Result<(), LlmError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(LlmError::GrammarRejected);
    }
    match value {
        Value::Array(items) => {
            for item in items {
                check_json_depth(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for val in map.values() {
                check_json_depth(val, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Validates model outputs against a [`GrammarConstraint`] (`V-LLM-07`).
#[derive(Clone, Copy, Debug, Default)]
pub struct GrammarValidator;

impl GrammarValidator {
    /// Validates `payload` against `constraint` and returns `GrammarRejected` on mismatch.
    pub fn validate(constraint: &GrammarConstraint, payload: &str) -> Result<(), LlmError> {
        match constraint {
            GrammarConstraint::None => Ok(()),
            GrammarConstraint::JsonObject => {
                if payload.len() > MAX_GRAMMAR_PAYLOAD_BYTES {
                    return Err(LlmError::GrammarRejected);
                }
                let parsed: Value =
                    serde_json::from_str(payload).map_err(|_| LlmError::GrammarRejected)?;
                check_json_depth(&parsed, 0)?;
                if parsed.is_object() {
                    Ok(())
                } else {
                    Err(LlmError::GrammarRejected)
                }
            }
            GrammarConstraint::JsonSchema(schema_str) => {
                if schema_str.len() > srx_proto::MAX_GRAMMAR_BYTES
                    || payload.len() > MAX_GRAMMAR_PAYLOAD_BYTES
                {
                    return Err(LlmError::GrammarRejected);
                }
                let schema: Value =
                    serde_json::from_str(schema_str).map_err(|_| LlmError::GrammarRejected)?;
                check_json_depth(&schema, 0)?;
                let parsed: Value =
                    serde_json::from_str(payload).map_err(|_| LlmError::GrammarRejected)?;
                check_json_depth(&parsed, 0)?;
                validate_json_schema(&schema, &parsed, 0)
            }
            GrammarConstraint::Ebnf(_) => {
                // Fail closed until this crate links an EBNF decoder.
                Err(LlmError::GrammarRejected)
            }
        }
    }
}

fn validate_json_schema(schema: &Value, value: &Value, depth: usize) -> Result<(), LlmError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(LlmError::GrammarRejected);
    }
    let Some(schema_obj) = schema.as_object() else {
        return Err(LlmError::GrammarRejected);
    };
    const SUPPORTED_KEYWORDS: &[&str] = &[
        "type",
        "enum",
        "required",
        "properties",
        "additionalProperties",
        "items",
        "$schema",
        "title",
        "description",
    ];
    if schema_obj
        .keys()
        .any(|k| !SUPPORTED_KEYWORDS.contains(&k.as_str()))
    {
        return Err(LlmError::GrammarRejected);
    }
    if let Some(type_val) = schema_obj.get("type") {
        let Some(expected_type) = type_val.as_str() else {
            return Err(LlmError::GrammarRejected);
        };
        let type_ok = match expected_type {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "number" => value.is_number(),
            "integer" => value.is_i64() || value.is_u64(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            _ => false,
        };
        if !type_ok {
            return Err(LlmError::GrammarRejected);
        }
    }
    if let Some(enum_val) = schema_obj.get("enum") {
        let Some(allowed) = enum_val.as_array() else {
            return Err(LlmError::GrammarRejected);
        };
        if !allowed.iter().any(|candidate| candidate == value) {
            return Err(LlmError::GrammarRejected);
        }
    }
    if let Some(required_val) = schema_obj.get("required") {
        let Some(required) = required_val.as_array() else {
            return Err(LlmError::GrammarRejected);
        };
        let Some(obj) = value.as_object() else {
            return Err(LlmError::GrammarRejected);
        };
        for req_key in required {
            let Some(key) = req_key.as_str() else {
                return Err(LlmError::GrammarRejected);
            };
            if !obj.contains_key(key) {
                return Err(LlmError::GrammarRejected);
            }
        }
    }
    if let Some(props_val) = schema_obj.get("properties") {
        let Some(props) = props_val.as_object() else {
            return Err(LlmError::GrammarRejected);
        };
        let Some(obj) = value.as_object() else {
            return Err(LlmError::GrammarRejected);
        };
        for (prop_key, prop_schema) in props {
            if let Some(field_val) = obj.get(prop_key) {
                validate_json_schema(prop_schema, field_val, depth + 1)?;
            }
        }
    }
    if let Some(additional) = schema_obj.get("additionalProperties") {
        match additional {
            Value::Bool(true) => {}
            Value::Bool(false) => {
                let Some(obj) = value.as_object() else {
                    return Err(LlmError::GrammarRejected);
                };
                let props = match schema_obj.get("properties") {
                    Some(p) => Some(p.as_object().ok_or(LlmError::GrammarRejected)?),
                    None => None,
                };
                for key in obj.keys() {
                    let allowed = props.is_some_and(|p| p.contains_key(key));
                    if !allowed {
                        return Err(LlmError::GrammarRejected);
                    }
                }
            }
            _ => return Err(LlmError::GrammarRejected),
        }
    }
    if let Some(items_schema) = schema_obj.get("items") {
        let Some(arr) = value.as_array() else {
            return Err(LlmError::GrammarRejected);
        };
        for item in arr {
            validate_json_schema(items_schema, item, depth + 1)?;
        }
    }
    Ok(())
}

/// Model residency request checked against unified-memory limits (`V-LLM-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelResidencyRequest {
    pub model_label: String,
    pub weights_mb: u32,
    pub kv_cache_q8_mb: u32,
    pub kv_quant: String,
}

/// Enforces cooperative `soft_unload` timeouts and `16 GiB` residency caps (`V-LLM-05`, `V-LLM-12`).
#[derive(Clone, Debug)]
pub struct VramLeaseGuard {
    pub host_memory_mb: u32,
    pub soft_unload_timeout_ms: u64,
    pub hysteresis_ms: u64,
    last_transition_ns: Option<i64>,
    force_killed: bool,
}

impl Default for VramLeaseGuard {
    fn default() -> Self {
        Self::new(UNIFIED_16GB_MB)
    }
}

impl VramLeaseGuard {
    /// Creates a guard with a `2 s` unload timeout and `30 s` hysteresis.
    pub fn new(host_memory_mb: u32) -> Self {
        Self {
            host_memory_mb,
            soft_unload_timeout_ms: DEFAULT_SOFT_UNLOAD_MS,
            hysteresis_ms: TWO_TIER_HYSTERESIS_MS,
            last_transition_ns: None,
            force_killed: false,
        }
    }

    /// Checks if `req` fits in `available_mib - SPIKE_RESERVE_MIB` with `Q8_0`/`Q4_0` KV quant.
    pub fn admit_model(
        &mut self,
        req: &ModelResidencyRequest,
        available_mib: u32,
        now_ns: i64,
    ) -> Result<(), LlmError> {
        let effective_avail = available_mib.min(self.host_memory_mb);
        let usable_mb = effective_avail.saturating_sub(SPIKE_RESERVE_MIB);
        if req.weights_mb == 0 {
            return Err(LlmError::InsufficientMemory {
                required_mb: 0,
                budget_mb: usable_mb,
            });
        }
        let Some(required_mb) = req.weights_mb.checked_add(req.kv_cache_q8_mb) else {
            return Err(LlmError::InsufficientMemory {
                required_mb: u32::MAX,
                budget_mb: usable_mb,
            });
        };
        if required_mb > usable_mb {
            return Err(LlmError::InsufficientMemory {
                required_mb,
                budget_mb: usable_mb,
            });
        }
        if !req.kv_quant.eq_ignore_ascii_case("Q8_0") && !req.kv_quant.eq_ignore_ascii_case("Q4_0")
        {
            return Err(LlmError::UnsupportedKvQuant {
                quant: req.kv_quant.clone(),
            });
        }
        let hyst_ns = i64::try_from(self.hysteresis_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000);
        if let Some(prev) = self.last_transition_ns {
            let elapsed_ns = now_ns.saturating_sub(prev).max(0);
            if elapsed_ns < hyst_ns {
                let remaining_ns = hyst_ns.saturating_sub(elapsed_ns).max(0) as u64;
                let retry_after_ms = remaining_ns.div_ceil(1_000_000);
                return Err(LlmError::ResidencyHysteresisActive { retry_after_ms });
            }
        }
        self.last_transition_ns = Some(now_ns);
        Ok(())
    }

    /// Waits for `soft_unload` acknowledgment before it records a forced stop.
    pub async fn revoke_lease<T: LlmTransport>(&mut self, transport: &T) -> Result<(), LlmError> {
        let timeout_ms = self.soft_unload_timeout_ms;
        let result = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            transport.soft_unload(timeout_ms),
        )
        .await;
        match result {
            Ok(Ok(())) => {
                self.force_killed = false;
                Ok(())
            }
            Ok(Err(e)) => {
                self.force_killed = true;
                Err(e)
            }
            Err(_) => {
                self.force_killed = true;
                Err(LlmError::UnloadTimeout { timeout_ms })
            }
        }
    }

    /// Returns `true` when the last lease revocation used a forced stop.
    pub fn was_force_killed(&self) -> bool {
        self.force_killed
    }
}

#[cfg(test)]
mod guard_hardening_tests {
    use super::*;

    #[test]
    fn grammar_validator_bounds_schema_size_and_payload_nesting_depth() {
        let oversized_schema = format!(
            "{{\"title\":\"{}\"}}",
            "a".repeat(srx_proto::MAX_GRAMMAR_BYTES)
        );
        assert!(matches!(
            GrammarValidator::validate(&GrammarConstraint::JsonSchema(oversized_schema), "{}"),
            Err(LlmError::GrammarRejected)
        ));

        let mut deep = String::new();
        for _ in 0..20 {
            deep.push_str("{\"a\":");
        }
        deep.push('1');
        for _ in 0..20 {
            deep.push('}');
        }
        assert!(matches!(
            GrammarValidator::validate(&GrammarConstraint::JsonObject, &deep),
            Err(LlmError::GrammarRejected)
        ));
    }

    #[test]
    fn vram_lease_guard_enforces_host_memory_cap_nonzero_weights_and_overflow() {
        let mut guard = VramLeaseGuard::new(UNIFIED_16GB_MB);
        let huge = ModelResidencyRequest {
            model_label: "huge".to_owned(),
            weights_mb: 15_000,
            kv_cache_q8_mb: 500,
            kv_quant: "Q8_0".to_owned(),
        };
        // Even if probe reports > host_memory_mb, host_memory_mb cap must hold.
        assert!(matches!(
            guard.admit_model(&huge, 65_536, 100),
            Err(LlmError::InsufficientMemory { .. })
        ));

        let zero_w = ModelResidencyRequest {
            model_label: "zero".to_owned(),
            weights_mb: 0,
            kv_cache_q8_mb: 512,
            kv_quant: "Q8_0".to_owned(),
        };
        assert!(matches!(
            guard.admit_model(&zero_w, 12_000, 100),
            Err(LlmError::InsufficientMemory { .. })
        ));

        let overflow = ModelResidencyRequest {
            model_label: "ovf".to_owned(),
            weights_mb: u32::MAX,
            kv_cache_q8_mb: 1,
            kv_quant: "Q8_0".to_owned(),
        };
        assert!(matches!(
            guard.admit_model(&overflow, 12_000, 100),
            Err(LlmError::InsufficientMemory { .. })
        ));
    }
}
