//! Pure-Rust RFC 8785 JSON Canonicalization Scheme (JCS).

use crate::KernelError;
use serde_json::Value;

/// Maximum nesting depth permitted by [`to_jcs`] and [`canonicalize_json_str`].
pub const MAX_JCS_DEPTH: usize = 64;
/// Maximum raw UTF-8 JSON input length accepted by [`canonicalize_json_str`] (`16 MiB`).
pub const MAX_JCS_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum canonical JSON output length emitted by [`to_jcs`] (`16 MiB`).
pub const MAX_JCS_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum JSON value nodes traversed by [`to_jcs`] before failing closed.
pub const MAX_JCS_NODES: usize = 1_000_000;

/// Serializes `value` into deterministic RFC 8785 canonical JSON.
pub fn to_jcs(value: &Value) -> Result<String, KernelError> {
    let mut out = String::new();
    let mut nodes = 0usize;
    write_value(value, &mut out, 0, &mut nodes)?;
    Ok(out)
}

/// Parses and canonicalizes a JSON string according to RFC 8785.
pub fn canonicalize_json_str(raw: &str) -> Result<String, KernelError> {
    if raw.len() > MAX_JCS_INPUT_BYTES {
        return Err(KernelError::Storage(format!(
            "jcs input exceeds {MAX_JCS_INPUT_BYTES} bytes"
        )));
    }
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| KernelError::Storage(format!("invalid json for jcs: {e}")))?;
    to_jcs(&val)
}

fn check_output_budget(out: &str) -> Result<(), KernelError> {
    if out.len() > MAX_JCS_OUTPUT_BYTES {
        return Err(KernelError::Storage(format!(
            "jcs output exceeds {MAX_JCS_OUTPUT_BYTES} bytes"
        )));
    }
    Ok(())
}

fn write_value(
    value: &Value,
    out: &mut String,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), KernelError> {
    if depth > MAX_JCS_DEPTH {
        return Err(KernelError::Storage(format!(
            "jcs nesting depth exceeds {MAX_JCS_DEPTH}"
        )));
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_JCS_NODES {
        return Err(KernelError::Storage(format!(
            "jcs node count exceeds {MAX_JCS_NODES}"
        )));
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = num.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = num.as_f64() {
                format_es6_f64(f, out)?;
            } else {
                return Err(KernelError::Storage("unsupported json number".into()));
            }
        }
        Value::String(s) => write_escaped_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_value(item, out, depth + 1, nodes)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 Section 3.2.3: sort object property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_string(key, out);
                out.push(':');
                check_output_budget(out)?;
                write_value(val, out, depth + 1, nodes)?;
            }
            out.push('}');
        }
    }
    check_output_budget(out)
}

fn format_es6_f64(f: f64, out: &mut String) -> Result<(), KernelError> {
    if !f.is_finite() {
        return Err(KernelError::Storage("non-finite float in jcs".into()));
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    if f.is_sign_negative() {
        out.push('-');
    }

    // Rust `std` `{:e}` emits shortest round-trip decimal digits with round-half-to-even.
    let raw = format!("{:e}", f.abs());
    let (mantissa, exp_str) = raw
        .split_once('e')
        .ok_or_else(|| KernelError::Storage(format!("unexpected float format: {raw}")))?;
    let exp: i32 = exp_str
        .parse()
        .map_err(|e| KernelError::Storage(format!("invalid float exponent `{exp_str}`: {e}")))?;

    let mut digits = String::with_capacity(mantissa.len());
    for ch in mantissa.chars() {
        if ch != '.' {
            digits.push(ch);
        }
    }

    let k = digits.len() as i32;
    let n = exp + 1;

    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        if k == 1 {
            out.push_str(&digits);
        } else {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exp >= 0 { '+' } else { '-' });
        out.push_str(&exp.unsigned_abs().to_string());
    }
    Ok(())
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_jcs_input_and_output() {
        let oversized_raw = " ".repeat(MAX_JCS_INPUT_BYTES + 1);
        assert!(canonicalize_json_str(&oversized_raw).is_err());

        let oversized_val = Value::String("a".repeat(MAX_JCS_OUTPUT_BYTES + 1));
        assert!(to_jcs(&oversized_val).is_err());
    }
}
