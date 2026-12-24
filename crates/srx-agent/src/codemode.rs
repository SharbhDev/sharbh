//! Typed `srx-wit` Codemode IPC client for `srx-agent` (zero `srx-wasm` or `wasmtime` linkage).

use crate::prompt::cached_secret_matcher;
use srx_policy::{ScrubStatus, SecretMatcher};
use srx_proto::SessionId;
use srx_wit::{
    CodemodeIpcRequest, CodemodeIpcResponse, CodemodePlan, HARD_MAX_LINEAR_MEMORY_BYTES,
    MAX_CODEMODE_PAYLOAD_BYTES, PtcLimits, PtcOutcome, WitError,
};

/// Maximum permitted instruction steps in one Codemode invocation.
pub const MAX_PTC_INSTRUCTION_STEPS: u64 = 1_000_000;
/// Minimum permitted heap budget in one Codemode invocation (`64 KiB`).
pub const MIN_PTC_HEAP_BYTES: u64 = 64 * 1024;
/// Maximum permitted wall timeout in one Codemode invocation (`60 s`).
pub const MAX_PTC_WALL_TIMEOUT_MS: u64 = 60_000;
/// Maximum permitted host tool calls in one Codemode invocation.
pub const MAX_PTC_HOST_CALLS: u32 = 128;

fn validate_ptc_limits(limits: &PtcLimits) -> Result<(), WitError> {
    if !(1..=MAX_PTC_INSTRUCTION_STEPS).contains(&limits.max_instruction_steps) {
        return Err(WitError::InvalidCodemodePlan(format!(
            "max_instruction_steps {} outside 1..={MAX_PTC_INSTRUCTION_STEPS}",
            limits.max_instruction_steps
        )));
    }
    if !(MIN_PTC_HEAP_BYTES..=HARD_MAX_LINEAR_MEMORY_BYTES).contains(&limits.max_heap_bytes) {
        return Err(WitError::InvalidCodemodePlan(format!(
            "max_heap_bytes {} outside {MIN_PTC_HEAP_BYTES}..={HARD_MAX_LINEAR_MEMORY_BYTES}",
            limits.max_heap_bytes
        )));
    }
    if !(1..=MAX_PTC_WALL_TIMEOUT_MS).contains(&limits.wall_timeout_ms) {
        return Err(WitError::InvalidCodemodePlan(format!(
            "wall_timeout_ms {} outside 1..={MAX_PTC_WALL_TIMEOUT_MS}",
            limits.wall_timeout_ms
        )));
    }
    if !(1..=MAX_PTC_HOST_CALLS).contains(&limits.max_host_calls) {
        return Err(WitError::InvalidCodemodePlan(format!(
            "max_host_calls {} outside 1..={MAX_PTC_HOST_CALLS}",
            limits.max_host_calls
        )));
    }
    Ok(())
}

const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn check_clean_field(field: &str, value: &str) -> Result<(), WitError> {
    if value
        .chars()
        .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(WitError::InvalidCodemodePlan(format!(
            "{field} contains control or BiDi character"
        )));
    }
    let (_, hits) = cached_secret_matcher().redact(value);
    if hits > 0 {
        return Err(WitError::InvalidCodemodePlan(format!(
            "{field} rejected by secret matcher"
        )));
    }
    Ok(())
}

/// Encodes and validates bounded Codemode IPC frames for dispatch to the `srx-wasm` worker.
#[derive(Debug, Default, Clone, Copy)]
pub struct AgentCodemodeClient;

impl AgentCodemodeClient {
    /// Creates a new stateless Codemode IPC client.
    pub const fn new() -> Self {
        Self
    }

    /// Validates `plan` for limits, capability coverage, secret hygiene, and frame size, then
    /// encodes a [`CodemodeIpcRequest::RunPlan`] JSON frame.
    pub fn encode_run_plan(
        &self,
        session_id: SessionId,
        plan: CodemodePlan,
        limits: PtcLimits,
    ) -> Result<Vec<u8>, WitError> {
        validate_ptc_limits(&limits)?;
        let _ = plan.validate()?;
        check_clean_field("plan_id", &plan.plan_id)?;
        let matcher = cached_secret_matcher();
        for step in &plan.steps {
            check_clean_field("step_id", &step.step_id)?;
            check_clean_field("tool_name", &step.tool_name)?;
            if let Some(ref bind) = step.bind_output_as {
                check_clean_field("bind_output_as", bind)?;
            }
            let args_text = serde_json::to_string(&step.args_json).map_err(|e| {
                WitError::InvalidCodemodePlan(format!("serialize step args failed: {e}"))
            })?;
            let (_, hits) = matcher.redact(&args_text);
            if hits > 0 {
                return Err(WitError::InvalidCodemodePlan(format!(
                    "step '{}' args rejected by secret matcher",
                    step.step_id
                )));
            }
        }
        let req = CodemodeIpcRequest::RunPlan {
            session_id,
            plan,
            limits,
        };
        let encoded = serde_json::to_vec(&req)
            .map_err(|e| WitError::InvalidCodemodePlan(format!("encode RunPlan failed: {e}")))?;
        if encoded.len() > MAX_CODEMODE_PAYLOAD_BYTES {
            return Err(WitError::BlobTooLarge {
                bytes: encoded.len(),
                limit: MAX_CODEMODE_PAYLOAD_BYTES,
            });
        }
        Ok(encoded)
    }

    /// Validates and encodes a [`CodemodeIpcRequest::ResumeCheckpoint`] JSON frame.
    pub fn encode_resume_checkpoint(
        &self,
        session_id: SessionId,
        checkpoint_bytes: Vec<u8>,
        host_reply_json: Vec<u8>,
        limits: PtcLimits,
    ) -> Result<Vec<u8>, WitError> {
        validate_ptc_limits(&limits)?;
        if checkpoint_bytes.is_empty() {
            return Err(WitError::InvalidCodemodePlan(
                "checkpoint_bytes must not be empty".to_owned(),
            ));
        }
        if checkpoint_bytes.len() > MAX_CODEMODE_PAYLOAD_BYTES {
            return Err(WitError::BlobTooLarge {
                bytes: checkpoint_bytes.len(),
                limit: MAX_CODEMODE_PAYLOAD_BYTES,
            });
        }
        if host_reply_json.len() > MAX_CODEMODE_PAYLOAD_BYTES {
            return Err(WitError::BlobTooLarge {
                bytes: host_reply_json.len(),
                limit: MAX_CODEMODE_PAYLOAD_BYTES,
            });
        }
        let matcher = cached_secret_matcher();
        if matches!(
            matcher.scan(&checkpoint_bytes),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(WitError::InvalidCodemodePlan(
                "checkpoint_bytes rejected by secret matcher".to_owned(),
            ));
        }
        let reply_str = std::str::from_utf8(&host_reply_json).map_err(|_| {
            WitError::InvalidCodemodePlan("host_reply_json must be UTF-8".to_owned())
        })?;
        let _: serde_json::Value = serde_json::from_str(reply_str).map_err(|e| {
            WitError::InvalidCodemodePlan(format!("host_reply_json must be valid JSON: {e}"))
        })?;
        let (_, hits) = matcher.redact(reply_str);
        if hits > 0 {
            return Err(WitError::InvalidCodemodePlan(
                "host_reply_json rejected by secret matcher".to_owned(),
            ));
        }
        let req = CodemodeIpcRequest::ResumeCheckpoint {
            session_id,
            checkpoint_bytes,
            host_reply_json,
            limits,
        };
        let encoded = serde_json::to_vec(&req).map_err(|e| {
            WitError::InvalidCodemodePlan(format!("encode ResumeCheckpoint failed: {e}"))
        })?;
        if encoded.len() > MAX_CODEMODE_PAYLOAD_BYTES {
            return Err(WitError::BlobTooLarge {
                bytes: encoded.len(),
                limit: MAX_CODEMODE_PAYLOAD_BYTES,
            });
        }
        Ok(encoded)
    }

    /// Decodes a bounded [`CodemodeIpcResponse`] frame into a scrubbed [`PtcOutcome`].
    pub fn decode_response(&self, raw_json: &[u8]) -> Result<PtcOutcome, WitError> {
        if raw_json.len() > MAX_CODEMODE_PAYLOAD_BYTES {
            return Err(WitError::BlobTooLarge {
                bytes: raw_json.len(),
                limit: MAX_CODEMODE_PAYLOAD_BYTES,
            });
        }
        let matcher = cached_secret_matcher();
        let resp: CodemodeIpcResponse = serde_json::from_slice(raw_json)
            .map_err(|e| WitError::InvalidCodemodePlan(format!("decode response failed: {e}")))?;
        match resp {
            CodemodeIpcResponse::Ok { outcome } => match outcome {
                PtcOutcome::Completed {
                    output_json,
                    steps_used,
                } => {
                    if output_json.len() > MAX_CODEMODE_PAYLOAD_BYTES {
                        return Err(WitError::BlobTooLarge {
                            bytes: output_json.len(),
                            limit: MAX_CODEMODE_PAYLOAD_BYTES,
                        });
                    }
                    let scrubbed = match String::from_utf8(output_json) {
                        Ok(text) => matcher.redact(&text).0.into_bytes(),
                        Err(e) => {
                            let bytes = e.into_bytes();
                            if matches!(matcher.scan(&bytes), ScrubStatus::SecretFound { .. }) {
                                let lossy = String::from_utf8_lossy(&bytes);
                                matcher.redact(&lossy).0.into_bytes()
                            } else {
                                bytes
                            }
                        }
                    };
                    Ok(PtcOutcome::Completed {
                        output_json: scrubbed,
                        steps_used,
                    })
                }
                PtcOutcome::Suspended {
                    checkpoint_bytes,
                    pending_call_id,
                } => {
                    if checkpoint_bytes.is_empty() {
                        return Err(WitError::InvalidCodemodePlan(
                            "suspended checkpoint_bytes must not be empty".to_owned(),
                        ));
                    }
                    if checkpoint_bytes.len() > MAX_CODEMODE_PAYLOAD_BYTES {
                        return Err(WitError::BlobTooLarge {
                            bytes: checkpoint_bytes.len(),
                            limit: MAX_CODEMODE_PAYLOAD_BYTES,
                        });
                    }
                    if matches!(
                        matcher.scan(&checkpoint_bytes),
                        ScrubStatus::SecretFound { .. }
                    ) {
                        return Err(WitError::InvalidCodemodePlan(
                            "suspended checkpoint_bytes rejected by secret matcher".to_owned(),
                        ));
                    }
                    let (clean_id, _) = matcher.redact(&pending_call_id);
                    Ok(PtcOutcome::Suspended {
                        checkpoint_bytes,
                        pending_call_id: clean_id,
                    })
                }
                PtcOutcome::PolicyBlocked { reason } => Ok(PtcOutcome::PolicyBlocked {
                    reason: matcher.redact(&reason).0,
                }),
                PtcOutcome::BudgetExceeded { kind } => Ok(PtcOutcome::BudgetExceeded {
                    kind: matcher.redact(&kind).0,
                }),
            },
            CodemodeIpcResponse::Err { message } => {
                Err(WitError::InvalidCodemodePlan(matcher.redact(&message).0))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_utf8_secrets_in_checkpoints_and_outputs_are_blocked_or_scrubbed() {
        let client = AgentCodemodeClient::new();
        let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
        let mut tainted = vec![0xFFu8, b' '];
        tainted.extend_from_slice(fake_gh.as_bytes());

        assert!(
            client
                .encode_resume_checkpoint(
                    SessionId([1u8; 16]),
                    tainted.clone(),
                    b"{}".to_vec(),
                    PtcLimits::default(),
                )
                .is_err()
        );

        let completed_resp = serde_json::to_vec(&CodemodeIpcResponse::Ok {
            outcome: PtcOutcome::Completed {
                output_json: tainted.clone(),
                steps_used: 1,
            },
        })
        .unwrap_or_default();
        let decoded = client.decode_response(&completed_resp);
        match decoded {
            Ok(PtcOutcome::Completed { output_json, .. }) => {
                let text = String::from_utf8_lossy(&output_json);
                assert!(!text.contains(&fake_gh), "raw secret leaked in output_json");
            }
            other => panic!("unexpected decode_response outcome: {other:?}"),
        }

        let suspended_resp = serde_json::to_vec(&CodemodeIpcResponse::Ok {
            outcome: PtcOutcome::Suspended {
                checkpoint_bytes: tainted,
                pending_call_id: "call-1".to_owned(),
            },
        })
        .unwrap_or_default();
        assert!(client.decode_response(&suspended_resp).is_err());

        assert!(check_clean_field("plan_id", "plan\u{202E}1").is_err());
    }
}
