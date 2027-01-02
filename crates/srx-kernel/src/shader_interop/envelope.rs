//! `sn-shader` `EnvelopeV1` JSON validator and static cost-receipt enforcement.

use super::{
    MAX_SN_SHADER_ENVELOPE_BYTES, MAX_SN_SHADER_JSON_DEPTH, MAX_SN_SHADER_LOCAL_BYTES,
    MAX_SN_SHADER_MAX_LOOP_TRIP, MAX_SN_SHADER_PAYLOAD_BYTES, MAX_SN_SHADER_UNIFORM_BYTES,
    MAX_SN_SHADER_UNIFORM_STR_BYTES, MAX_SN_SHADER_UNIFORMS, MAX_SN_SHADER_WEIGHTED_IR_OPS,
    SN_SHADER_PROFILE_TIER, is_disallowed_path_char, is_variation_selector,
};
use crate::MAX_USER_SHADER_BYTES;
use crate::dag::KernelError;
use srx_policy::{decode_base64_bounded, parse_json_no_duplicate_keys};
use std::collections::BTreeSet;
use subtle::ConstantTimeEq as _;

const ALLOWED_SHADER_TARGETS: &[&str] = &["wgsl", "msl", "hlsl", "spv"];
const ALLOWED_ENVELOPE_KEYS: &[&str] = &[
    "schema_ver",
    "no_fast_math",
    "profile_tier",
    "source_blake3",
    "payload_blake3",
    "payload_utf8",
    "payload_b64",
    "cost_receipt",
    "compiler_ver",
    "target",
    "target_model",
    "uniforms",
];
const ALLOWED_RECEIPT_KEYS: &[&str] = &[
    "source_bytes",
    "weighted_ir_ops",
    "texture_samples",
    "uniform_bytes",
    "local_bytes",
    "max_loop_trip",
];
const ALLOWED_UNIFORM_KEYS: &[&str] = &["name", "ty", "offset_bytes"];

fn is_disallowed_shader_text_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        || crate::is_invisible_format(c)
        || is_variation_selector(c)
}

/// Verified cost receipt embedded inside an `sn-shader` compilation envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShaderCostReceipt {
    pub source_bytes: u64,
    pub weighted_ir_ops: u64,
    pub texture_samples: u64,
    pub uniform_bytes: u64,
    pub local_bytes: u64,
    pub max_loop_trip: u64,
}

/// Encoding format of the compiled shader payload inside an `sn-shader` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShaderPayloadKind {
    /// Text shader target (`wgsl`, `msl`, `hlsl`) encoded in `payload_utf8`.
    Utf8,
    /// Binary SPIR-V target (`spv`) encoded as canonical RFC 4648 base64 in `payload_b64`.
    Base64Spv,
}

/// Validated JSON envelope returned by an out-of-process `sn-shader` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedShaderEnvelope {
    pub schema_ver: u64,
    pub no_fast_math: bool,
    pub profile_tier: String,
    pub target: Option<String>,
    pub source_blake3: String,
    pub payload_blake3: String,
    pub payload_kind: ShaderPayloadKind,
    pub payload_bytes: Vec<u8>,
    pub cost_receipt: ShaderCostReceipt,
}

fn decode_lower_hex_32(hex: &str, label: &str) -> Result<[u8; 32], KernelError> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must be 64 lowercase ASCII hex characters"
        )));
    }
    let mut out = [0u8; 32];
    for (idx, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => {
                return Err(KernelError::PolicyDenied(format!(
                    "{label} contains non-lowercase-hex byte"
                )));
            }
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => {
                return Err(KernelError::PolicyDenied(format!(
                    "{label} contains non-lowercase-hex byte"
                )));
            }
        };
        out[idx] = (hi << 4) | lo;
    }
    if out.iter().all(|&b| b == 0) {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must not be all-zero"
        )));
    }
    Ok(out)
}

fn req_u64(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u64, KernelError> {
    obj.get(key)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| KernelError::PolicyDenied(format!("shader envelope missing u64 '{key}'")))
}

fn req_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<&'a str, KernelError> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| KernelError::PolicyDenied(format!("shader envelope missing string '{key}'")))
}

fn validate_allowed_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&str],
    label: &str,
) -> Result<(), KernelError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(KernelError::PolicyDenied(format!(
                "{label} contains unknown key '{}'",
                super::sanitize_label(key, 64)
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_target_allowlist(target: &str) -> Result<(), KernelError> {
    if !ALLOWED_SHADER_TARGETS.contains(&target) {
        return Err(KernelError::PolicyDenied(format!(
            "unsupported shader target '{}'; allowed: wgsl, msl, hlsl, spv",
            super::sanitize_label(target, 64)
        )));
    }
    Ok(())
}

/// Validates an `sn-shader` JSON envelope against schema, digest, and cost-receipt limits.
pub fn validate_sn_shader_envelope_json(
    json: &str,
    expected_source_blake3: &str,
) -> Result<ValidatedShaderEnvelope, KernelError> {
    validate_sn_shader_envelope_json_with_source_len(json, expected_source_blake3, None)
}

/// Validates an `sn-shader` JSON envelope and optionally cross-checks `cost_receipt.source_bytes`.
pub fn validate_sn_shader_envelope_json_with_source_len(
    json: &str,
    expected_source_blake3: &str,
    expected_source_len: Option<usize>,
) -> Result<ValidatedShaderEnvelope, KernelError> {
    if json.len() > MAX_SN_SHADER_ENVELOPE_BYTES {
        return Err(KernelError::PolicyDenied(format!(
            "shader envelope exceeds {MAX_SN_SHADER_ENVELOPE_BYTES} byte limit"
        )));
    }
    let expected_bytes = decode_lower_hex_32(expected_source_blake3, "expected_source_blake3")?;
    let val =
        parse_json_no_duplicate_keys(json.as_bytes(), MAX_SN_SHADER_JSON_DEPTH).map_err(|e| {
            KernelError::PolicyDenied(format!(
                "invalid shader envelope JSON: {}",
                super::sanitize_label(&e.to_string(), 256)
            ))
        })?;
    let obj = val
        .as_object()
        .ok_or_else(|| KernelError::PolicyDenied("shader envelope must be a JSON object".into()))?;
    validate_allowed_keys(obj, ALLOWED_ENVELOPE_KEYS, "shader envelope")?;

    let schema_ver = req_u64(obj, "schema_ver")?;
    if schema_ver != 1 {
        return Err(KernelError::PolicyDenied(format!(
            "unsupported shader envelope schema_ver: {schema_ver}"
        )));
    }
    let no_fast_math = obj
        .get("no_fast_math")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| KernelError::PolicyDenied("shader envelope missing no_fast_math".into()))?;
    if !no_fast_math {
        return Err(KernelError::PolicyDenied(
            "shader envelope must set no_fast_math=true".to_owned(),
        ));
    }
    let profile_tier = req_str(obj, "profile_tier")?;
    if profile_tier != SN_SHADER_PROFILE_TIER {
        return Err(KernelError::PolicyDenied(format!(
            "shader envelope profile_tier must be {SN_SHADER_PROFILE_TIER}"
        )));
    }
    let target = match obj.get("target") {
        Some(v) => {
            let t = v.as_str().ok_or_else(|| {
                KernelError::PolicyDenied("shader envelope 'target' must be a string".to_owned())
            })?;
            validate_target_allowlist(t)?;
            Some(t.to_owned())
        }
        None => None,
    };
    for opt_key in ["compiler_ver", "target_model"] {
        if let Some(v) = obj.get(opt_key) {
            let s = v.as_str().ok_or_else(|| {
                KernelError::PolicyDenied(format!("shader envelope '{opt_key}' must be a string"))
            })?;
            if s.trim().is_empty() || s.len() > 128 {
                return Err(KernelError::PolicyDenied(format!(
                    "shader envelope '{opt_key}' must be 1..=128 non-empty bytes"
                )));
            }
            if s.chars().any(is_disallowed_path_char) {
                return Err(KernelError::PolicyDenied(format!(
                    "shader envelope '{opt_key}' contains disallowed control/BiDi character"
                )));
            }
        }
    }
    let uniforms_arr = obj
        .get("uniforms")
        .map(|v| {
            v.as_array().ok_or_else(|| {
                KernelError::PolicyDenied("shader envelope 'uniforms' must be an array".to_owned())
            })
        })
        .transpose()?;

    let source_blake3 = req_str(obj, "source_blake3")?;
    let source_bytes_digest = decode_lower_hex_32(source_blake3, "source_blake3")?;
    if !bool::from(source_bytes_digest.ct_eq(&expected_bytes)) {
        return Err(KernelError::PolicyDenied(
            "shader envelope source_blake3 mismatch".to_owned(),
        ));
    }

    let payload_blake3 = req_str(obj, "payload_blake3")?;
    let expected_payload_digest = decode_lower_hex_32(payload_blake3, "payload_blake3")?;

    let (payload_kind, payload_bytes) =
        extract_and_validate_payload(obj, target.as_deref(), &expected_payload_digest)?;

    let receipt_obj = obj
        .get("cost_receipt")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            KernelError::PolicyDenied("shader envelope missing cost_receipt object".to_owned())
        })?;
    validate_allowed_keys(receipt_obj, ALLOWED_RECEIPT_KEYS, "shader cost_receipt")?;
    let cost_receipt = ShaderCostReceipt {
        source_bytes: req_u64(receipt_obj, "source_bytes")?,
        weighted_ir_ops: req_u64(receipt_obj, "weighted_ir_ops")?,
        texture_samples: req_u64(receipt_obj, "texture_samples")?,
        uniform_bytes: req_u64(receipt_obj, "uniform_bytes")?,
        local_bytes: req_u64(receipt_obj, "local_bytes")?,
        max_loop_trip: req_u64(receipt_obj, "max_loop_trip")?,
    };
    validate_cost_receipt(cost_receipt)?;
    if let Some(arr) = uniforms_arr {
        validate_uniforms_array(arr, cost_receipt.uniform_bytes)?;
    }
    if let Some(expected_len) = expected_source_len
        && cost_receipt.source_bytes != expected_len as u64
    {
        return Err(KernelError::PolicyDenied(format!(
            "shader cost_receipt source_bytes {} does not match input length {expected_len}",
            cost_receipt.source_bytes
        )));
    }

    Ok(ValidatedShaderEnvelope {
        schema_ver,
        no_fast_math,
        profile_tier: profile_tier.to_owned(),
        target,
        source_blake3: source_blake3.to_owned(),
        payload_blake3: payload_blake3.to_owned(),
        payload_kind,
        payload_bytes,
        cost_receipt,
    })
}

fn extract_and_validate_payload(
    obj: &serde_json::Map<String, serde_json::Value>,
    target: Option<&str>,
    expected_payload_digest: &[u8; 32],
) -> Result<(ShaderPayloadKind, Vec<u8>), KernelError> {
    let utf8_field = obj.get("payload_utf8");
    let b64_field = obj.get("payload_b64");
    let (kind, bytes) = match (utf8_field, b64_field) {
        (Some(v), None) => {
            if target == Some("spv") {
                return Err(KernelError::PolicyDenied(
                    "spv shader envelope must use payload_b64, not payload_utf8".to_owned(),
                ));
            }
            let text = v.as_str().ok_or_else(|| {
                KernelError::PolicyDenied("shader envelope 'payload_utf8' must be a string".into())
            })?;
            if text.is_empty() {
                return Err(KernelError::PolicyDenied(
                    "shader envelope payload_utf8 must not be empty".to_owned(),
                ));
            }
            if text.len() > MAX_SN_SHADER_PAYLOAD_BYTES {
                return Err(KernelError::PolicyDenied(format!(
                    "shader envelope payload_utf8 exceeds {MAX_SN_SHADER_PAYLOAD_BYTES} byte limit"
                )));
            }
            if text.chars().any(is_disallowed_shader_text_char) {
                return Err(KernelError::PolicyDenied(
                    "shader envelope payload_utf8 contains disallowed control/BiDi character"
                        .to_owned(),
                ));
            }
            (ShaderPayloadKind::Utf8, text.as_bytes().to_vec())
        }
        (None, Some(v)) => {
            if let Some(t) = target
                && t != "spv"
            {
                return Err(KernelError::PolicyDenied(format!(
                    "target '{t}' shader envelope must use payload_utf8, not payload_b64"
                )));
            }
            let b64 = v.as_str().ok_or_else(|| {
                KernelError::PolicyDenied("shader envelope 'payload_b64' must be a string".into())
            })?;
            let decoded = decode_base64_bounded(b64, MAX_SN_SHADER_PAYLOAD_BYTES).map_err(|e| {
                KernelError::PolicyDenied(format!("invalid shader payload_b64: {e}"))
            })?;
            validate_spirv_header(&decoded)?;
            (ShaderPayloadKind::Base64Spv, decoded)
        }
        (Some(_), Some(_)) => {
            return Err(KernelError::PolicyDenied(
                "shader envelope must not contain both payload_utf8 and payload_b64".to_owned(),
            ));
        }
        (None, None) => {
            return Err(KernelError::PolicyDenied(
                "shader envelope missing payload_utf8 or payload_b64".to_owned(),
            ));
        }
    };
    let actual_digest = blake3::hash(&bytes);
    if !bool::from(actual_digest.as_bytes().ct_eq(expected_payload_digest)) {
        return Err(KernelError::PolicyDenied(
            "shader envelope payload_blake3 mismatch".to_owned(),
        ));
    }
    Ok((kind, bytes))
}

fn validate_spirv_header(bytes: &[u8]) -> Result<(), KernelError> {
    const SPIRV_MAGIC_LE: [u8; 4] = [0x03, 0x02, 0x23, 0x07];
    const MIN_SPIRV_BYTES: usize = 20;
    const SPIRV_VER_MIN: u32 = 0x0001_0000;
    const SPIRV_VER_MAX: u32 = 0x0001_0300;
    const SPIRV_VER_RESERVED_MASK: u32 = 0xFF00_00FF;
    const MAX_SPIRV_ID_BOUND: u32 = 65_536;

    if bytes.len() < MIN_SPIRV_BYTES
        || !bytes.len().is_multiple_of(4)
        || !bytes.starts_with(&SPIRV_MAGIC_LE)
    {
        return Err(KernelError::PolicyDenied(
            "shader envelope payload_b64 has invalid SPIR-V header or alignment".to_owned(),
        ));
    }
    let version = u32::from_le_bytes(
        bytes
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| KernelError::PolicyDenied("truncated SPIR-V version word".to_owned()))?,
    );
    if (version & SPIRV_VER_RESERVED_MASK) != 0
        || !(SPIRV_VER_MIN..=SPIRV_VER_MAX).contains(&version)
    {
        return Err(KernelError::PolicyDenied(
            "shader envelope payload_b64 has unsupported SPIR-V version word".to_owned(),
        ));
    }
    let bound = u32::from_le_bytes(
        bytes
            .get(12..16)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| KernelError::PolicyDenied("truncated SPIR-V bound word".to_owned()))?,
    );
    if bound == 0 || bound > MAX_SPIRV_ID_BOUND {
        return Err(KernelError::PolicyDenied(
            "shader envelope payload_b64 SPIR-V ID bound out of range".to_owned(),
        ));
    }
    let schema = u32::from_le_bytes(
        bytes
            .get(16..20)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| KernelError::PolicyDenied("truncated SPIR-V schema word".to_owned()))?,
    );
    if schema != 0 {
        return Err(KernelError::PolicyDenied(
            "shader envelope payload_b64 SPIR-V reserved schema word must be zero".to_owned(),
        ));
    }
    Ok(())
}

fn validate_cost_receipt(receipt: ShaderCostReceipt) -> Result<(), KernelError> {
    if receipt.source_bytes > MAX_USER_SHADER_BYTES as u64 {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt source_bytes exceeds 16384".to_owned(),
        ));
    }
    if receipt.weighted_ir_ops > MAX_SN_SHADER_WEIGHTED_IR_OPS {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt weighted_ir_ops exceeds 256".to_owned(),
        ));
    }
    if receipt.texture_samples != 0 {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt texture_samples must equal 0".to_owned(),
        ));
    }
    if receipt.uniform_bytes > MAX_SN_SHADER_UNIFORM_BYTES {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt uniform_bytes exceeds 256".to_owned(),
        ));
    }
    if receipt.local_bytes > MAX_SN_SHADER_LOCAL_BYTES {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt local_bytes exceeds 1024".to_owned(),
        ));
    }
    if receipt.max_loop_trip > MAX_SN_SHADER_MAX_LOOP_TRIP {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt max_loop_trip exceeds 16".to_owned(),
        ));
    }
    Ok(())
}

fn is_ascii_shader_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_uniforms_array(
    arr: &[serde_json::Value],
    uniform_bytes: u64,
) -> Result<(), KernelError> {
    if arr.len() > MAX_SN_SHADER_UNIFORMS {
        return Err(KernelError::PolicyDenied(format!(
            "shader envelope uniforms count {} exceeds {MAX_SN_SHADER_UNIFORMS}",
            arr.len()
        )));
    }
    let mut seen_names: BTreeSet<&str> = BTreeSet::new();
    for entry in arr {
        let obj = entry.as_object().ok_or_else(|| {
            KernelError::PolicyDenied("shader uniform entry must be a JSON object".to_owned())
        })?;
        validate_allowed_keys(obj, ALLOWED_UNIFORM_KEYS, "shader uniform entry")?;
        let name = req_str(obj, "name")?;
        let ty = req_str(obj, "ty")?;
        for (label, value) in [("name", name), ("ty", ty)] {
            if value.trim().is_empty() || value.len() > MAX_SN_SHADER_UNIFORM_STR_BYTES {
                return Err(KernelError::PolicyDenied(format!(
                    "shader uniform '{label}' length must be 1..={MAX_SN_SHADER_UNIFORM_STR_BYTES} non-empty bytes"
                )));
            }
            if value
                .chars()
                .any(|c| is_disallowed_path_char(c) || c == '\u{202F}')
            {
                return Err(KernelError::PolicyDenied(format!(
                    "shader uniform '{label}' contains disallowed control/BiDi character"
                )));
            }
        }
        if !is_ascii_shader_ident(name) {
            return Err(KernelError::PolicyDenied(format!(
                "shader uniform name '{}' must be an ASCII identifier",
                super::sanitize_label(name, MAX_SN_SHADER_UNIFORM_STR_BYTES)
            )));
        }
        if !seen_names.insert(name) {
            return Err(KernelError::PolicyDenied(format!(
                "duplicate shader uniform name '{}'",
                super::sanitize_label(name, MAX_SN_SHADER_UNIFORM_STR_BYTES)
            )));
        }
        let offset_bytes = req_u64(obj, "offset_bytes")?;
        if uniform_bytes == 0 || offset_bytes >= uniform_bytes {
            return Err(KernelError::PolicyDenied(format!(
                "shader uniform '{}' offset_bytes {offset_bytes} out of bounds for uniform_bytes {uniform_bytes}",
                super::sanitize_label(name, MAX_SN_SHADER_UNIFORM_STR_BYTES)
            )));
        }
    }
    Ok(())
}
