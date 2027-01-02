#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tool-call JSON ingress canonicalization and Unicode scanning (`SRX-ASSURE-01`).

use crate::types::AgentError;
use serde_json::Value;
use srx_kernel::{ASSURANCE_EXT_SCHEMA_VER, AssuranceExtV1};
use srx_policy::{
    LinearSecretMatcher, MAX_JSON_DEPTH, SecretMatcher, UnicodeScanMode, has_forbidden_unicode,
    parse_json_no_duplicate_keys,
};
use srx_proto::{
    ActionRisk, MAX_TOOL_WHY_BYTES, action_risk_requires_why, validate_tool_why_syntax,
};

/// Maximum raw JSON byte length accepted for a single tool-call argument payload (`256 KiB`).
pub const MAX_TOOL_ARGS_BYTES: usize = 256 * 1024;

/// Closed allowlist of JSON keys whose direct string values may contain line breaks, tabs, ZWJ,
/// ZWNJ, and VS-16.
pub const CONTENT_VALUE_KEYS: &[&str] = &[
    "content",
    "body",
    "text",
    "source",
    "patch",
    "diff",
    "replacement",
    "new_str",
    "old_str",
    "new_text",
    "old_text",
    "message",
    "summary",
    "note",
];

fn scan_value(value: &Value, parent_key: Option<&str>) -> Result<(), AgentError> {
    match value {
        Value::String(s) => {
            let mode = if parent_key.is_some_and(|k| CONTENT_VALUE_KEYS.contains(&k)) {
                UnicodeScanMode::ContentText
            } else {
                UnicodeScanMode::StrictIdentifier
            };
            if has_forbidden_unicode(s, mode) {
                return Err(AgentError::PolicyDenied {
                    reason: format!(
                        "SRX-ASSURE-01: forbidden Unicode character in value for key '{}'",
                        parent_key.unwrap_or("<root>")
                    ),
                });
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                scan_value(item, parent_key)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if has_forbidden_unicode(k, UnicodeScanMode::StrictIdentifier) {
                    return Err(AgentError::PolicyDenied {
                        reason: "SRX-ASSURE-01: forbidden Unicode character in JSON key".to_owned(),
                    });
                }
                scan_value(v, Some(k.as_str()))?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn validate_identity_field(field: &str, raw: &str) -> Result<(), AgentError> {
    if raw.is_empty()
        || raw.len() > 128
        || raw.trim() != raw
        || has_forbidden_unicode(raw, UnicodeScanMode::StrictIdentifier)
    {
        return Err(AgentError::PolicyDenied {
            reason: format!("SRX-ASSURE-01: invalid tool call {field}"),
        });
    }
    Ok(())
}

/// Validates tool-call `id` and `name` against length, trim, and strict control/Unicode rules.
pub fn validate_tool_call_identity(id: &str, name: &str) -> Result<(), AgentError> {
    validate_identity_field("id", id)?;
    validate_identity_field("name", name)?;
    Ok(())
}

/// Validates and canonicalizes a tool-call JSON object before `Cedar` policy evaluation and execution.
pub fn canonicalize_tool_args(raw_json: &str) -> Result<String, AgentError> {
    if raw_json.len() > MAX_TOOL_ARGS_BYTES {
        return Err(AgentError::PolicyDenied {
            reason: format!("SRX-ASSURE-01: tool arguments exceed {MAX_TOOL_ARGS_BYTES} bytes"),
        });
    }
    let value = parse_json_no_duplicate_keys(raw_json.as_bytes(), MAX_JSON_DEPTH).map_err(|e| {
        AgentError::PolicyDenied {
            reason: format!("SRX-ASSURE-01: invalid tool JSON: {e}"),
        }
    })?;
    if !value.is_object() {
        return Err(AgentError::PolicyDenied {
            reason: "SRX-ASSURE-01: tool arguments must be a JSON object".to_owned(),
        });
    }
    scan_value(&value, None)?;
    srx_kernel::to_jcs(&value).map_err(|e| AgentError::PolicyDenied {
        reason: format!("SRX-ASSURE-01: JCS canonicalization failed: {e}"),
    })
}

/// Validates the mandatory `why` justification field on mutating and exec tool calls
/// (`design/grounding.md`, `K-INV-12`).
///
/// `ToolWhy` is strictly display and audit metadata; callers MUST NOT read it inside `Cedar`
/// policy evaluation to widen permissions.
pub fn validate_tool_why_in_args(
    risk: ActionRisk,
    canonical_json: &str,
) -> Result<Option<String>, AgentError> {
    let value =
        parse_json_no_duplicate_keys(canonical_json.as_bytes(), MAX_JSON_DEPTH).map_err(|e| {
            AgentError::PolicyDenied {
                reason: format!("ToolWhy: invalid tool JSON: {e}"),
            }
        })?;
    let Some(obj) = value.as_object() else {
        return Err(AgentError::PolicyDenied {
            reason: "ToolWhy: tool arguments must be a JSON object".to_owned(),
        });
    };
    let Some(raw_why_val) = obj.get("why") else {
        if action_risk_requires_why(risk) {
            return Err(AgentError::PolicyDenied {
                reason: "ToolWhy: missing required `why` justification for mutating or exec tool"
                    .to_owned(),
            });
        }
        return Ok(None);
    };
    let Some(raw_why) = raw_why_val.as_str() else {
        return Err(AgentError::PolicyDenied {
            reason: "ToolWhy: `why` must be a string".to_owned(),
        });
    };
    let validated = validate_tool_why_syntax(raw_why).map_err(|e| AgentError::PolicyDenied {
        reason: format!("ToolWhy: {e}"),
    })?;
    let (redacted, _) = LinearSecretMatcher::new().redact(&validated);
    let trimmed_base = redacted.trim();
    let mut end = trimmed_base.len().min(MAX_TOOL_WHY_BYTES);
    while end > 0 && !trimmed_base.is_char_boundary(end) {
        end -= 1;
    }
    let final_why = trimmed_base[..end].trim();
    if final_why.is_empty() {
        return Err(AgentError::PolicyDenied {
            reason: "ToolWhy: `why` is empty after redaction".to_owned(),
        });
    }
    Ok(Some(final_why.to_owned()))
}

/// Builds a canonical `"srx_assure_v1"` denial extension JSON object for audit recording.
pub fn build_ingress_denial_ext_jcs() -> Result<String, AgentError> {
    AssuranceExtV1 {
        schema_ver: ASSURANCE_EXT_SCHEMA_VER,
        control_id: "SRX-ASSURE-01".to_owned(),
        outcome: "deny".to_owned(),
        tree_oid: None,
        liveness_digest_hex: None,
        evidence_cas_blake3: None,
    }
    .merge_into_ext_jcs("{}")
    .map_err(|e| AgentError::PolicyDenied {
        reason: format!("SRX-ASSURE-01: audit ext failed: {e}"),
    })
}

/// Builds a canonical `"srx_assure_v1"` denial extension for `SRX-ASSURE-04` memory amplification.
pub fn build_memory_amplification_denial_ext_jcs() -> Result<String, AgentError> {
    AssuranceExtV1 {
        schema_ver: ASSURANCE_EXT_SCHEMA_VER,
        control_id: "SRX-ASSURE-04".to_owned(),
        outcome: "deny".to_owned(),
        tree_oid: None,
        liveness_digest_hex: None,
        evidence_cas_blake3: None,
    }
    .merge_into_ext_jcs("{}")
    .map_err(|e| AgentError::PolicyDenied {
        reason: format!("SRX-ASSURE-04: audit ext failed: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_rejects_caps_escaped_bidi_and_key_zwj() {
        let oversized = format!(r#"{{"content":"{}"}}"#, "a".repeat(MAX_TOOL_ARGS_BYTES));
        assert!(canonicalize_tool_args(&oversized).is_err());
        assert!(canonicalize_tool_args(r#"["not","object"]"#).is_err());
        assert!(canonicalize_tool_args(r#"{"cmd":"ls","cmd":"rm"}"#).is_err());
        assert!(canonicalize_tool_args(r#"{"cmd":"\u202Els"}"#).is_err());
        assert!(canonicalize_tool_args("{\"cmd\":\"a\u{E0001}b\"}").is_err());
        assert!(canonicalize_tool_args("{\"a\u{200D}b\":\"ok\"}").is_err());
        assert!(canonicalize_tool_args("{\"path\":\"/tmp/a\u{200D}b\"}").is_err());
        assert!(canonicalize_tool_args(r#"{"cmd":"ls\u0000"}"#).is_err());
        assert!(canonicalize_tool_args(r#"{"cmd":"\u001b[31mls"}"#).is_err());
        assert!(canonicalize_tool_args(r#"{"content":"ok\u0000"}"#).is_err());
        assert!(canonicalize_tool_args(r#"{"content":"ok\u001b[31m"}"#).is_err());

        assert!(validate_tool_call_identity("call-1", "read_file").is_ok());
        assert!(validate_tool_call_identity("", "read_file").is_err());
        assert!(validate_tool_call_identity("call-1", "").is_err());
        assert!(validate_tool_call_identity(&"x".repeat(129), "read_file").is_err());
        assert!(validate_tool_call_identity("call-1", "read\u{202E}file").is_err());
        assert!(validate_tool_call_identity("call\n1", "read_file").is_err());
    }

    #[test]
    fn ingress_allows_indic_zwj_and_vs16_in_content() {
        let input = r#"{"z":1,"content":"नमस्ते\u200Dदुनिया ❤️"}"#;
        let out = canonicalize_tool_args(input).unwrap_or_else(|e| panic!("unexpected err: {e}"));
        assert!(out.starts_with(r#"{"content":"#));
        assert!(out.ends_with(r#","z":1}"#));
        let ext = build_ingress_denial_ext_jcs().unwrap_or_else(|e| panic!("ext err: {e}"));
        assert!(ext.contains(r#""srx_assure_v1""#));
        assert!(ext.contains(r#""SRX-ASSURE-01""#));
        let mem_ext = build_memory_amplification_denial_ext_jcs()
            .unwrap_or_else(|e| panic!("mem ext err: {e}"));
        assert!(mem_ext.contains(r#""srx_assure_v1""#));
        assert!(mem_ext.contains(r#""SRX-ASSURE-04""#));
    }

    #[test]
    fn ingress_allows_multiline_source_and_blocks_hazards() {
        let ok = canonicalize_tool_args(
            r#"{"source":"const x = 1;\nconsole.log(x);\n","source_format":"ptc-js/v1"}"#,
        );
        assert!(ok.is_ok(), "multiline source must be allowed: {ok:?}");
        assert!(
            canonicalize_tool_args("{\"source\":\"const x = \\\"\u{202E}bad\\\";\\n\"}").is_err()
        );
        assert!(canonicalize_tool_args(r#"{"source":"bad\u0000"}"#).is_err());
    }

    #[test]
    fn tool_why_enforced_for_mutating_and_exec_risks_and_scrubbed()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            validate_tool_why_in_args(ActionRisk::ReadOnly, r#"{"path":"a.rs"}"#)?,
            None
        );
        assert_eq!(
            validate_tool_why_in_args(ActionRisk::NetworkRead, r#"{"url":"https://x.test"}"#)?,
            None
        );
        for risk in [
            ActionRisk::LocalReversible,
            ActionRisk::LocalStateWrite,
            ActionRisk::ExternalMutation,
            ActionRisk::DestructiveOrPrivilege,
        ] {
            assert!(validate_tool_why_in_args(risk, r#"{"path":"a.rs"}"#).is_err());
        }
        assert!(validate_tool_why_in_args(ActionRisk::LocalStateWrite, r#"{"why":123}"#).is_err());
        assert!(validate_tool_why_in_args(ActionRisk::LocalStateWrite, r#"{"why":""}"#).is_err());
        assert!(
            validate_tool_why_in_args(ActionRisk::LocalStateWrite, r#"{"why":"a\nb"}"#).is_err()
        );
        assert!(
            validate_tool_why_in_args(ActionRisk::LocalStateWrite, r#"{"why":"bad\u202Ebidi"}"#)
                .is_err()
        );
        let over = format!(r#"{{"why":"{}"}}"#, "x".repeat(MAX_TOOL_WHY_BYTES + 1));
        assert!(validate_tool_why_in_args(ActionRisk::LocalStateWrite, &over).is_err());
        let with_secret = r#"{"why":"fix ghp_1234567890abcdefghij1234567890123456 config"}"#;
        let scrubbed = validate_tool_why_in_args(ActionRisk::LocalStateWrite, with_secret)?
            .ok_or("Expected a scrubbed reason")?;
        assert!(!scrubbed.contains("ghp_1234567890"));
        Ok(())
    }
}
