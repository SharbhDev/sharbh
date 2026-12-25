//! Pure-Rust comment-preserving JSONC editor (`FF-045`).
//!
//! Validates JSONC syntax and optional field schemas before modifying a single
//! value byte span in place so comments and surrounding formatting stay intact.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Maximum accepted byte length for a JSONC document (`2 MiB`).
pub const MAX_JSONC_BYTES: usize = 2 * 1024 * 1024;

/// Maximum object nesting depth allowed when scanning JSONC spans.
pub const MAX_JSONC_DEPTH: usize = 64;

/// Expected JSON value type for schema validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JsonValueKind {
    String,
    Number,
    Bool,
    Null,
    Array,
    Object,
}

/// Optional field schema checked before applying a [`JsoncDocument::set_path`] edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonFieldSchema {
    pub expected_kind: JsonValueKind,
    pub min_int: Option<i64>,
    pub max_int: Option<i64>,
    pub max_str_len: Option<usize>,
}

/// Errors returned by [`JsoncDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum JsonEditError {
    #[error("JSONC input exceeds {MAX_JSONC_BYTES} bytes")]
    TooLarge,
    #[error("JSONC nesting depth exceeds {MAX_JSONC_DEPTH}")]
    DepthExceeded,
    #[error("JSONC syntax error: {detail}")]
    SyntaxError { detail: String },
    #[error("JSON path must not be empty")]
    EmptyPath,
    #[error("JSON path segment not found: {segment}")]
    PathNotFound { segment: String },
    #[error("JSON value schema mismatch: {detail}")]
    SchemaViolation { detail: String },
}

/// Comment-preserving JSONC document backed by its original source text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsoncDocument {
    source: String,
}

impl JsoncDocument {
    /// Parses and validates a JSONC document while preserving comments and whitespace.
    pub fn parse(raw: &str) -> Result<Self, JsonEditError> {
        if raw.len() > MAX_JSONC_BYTES {
            return Err(JsonEditError::TooLarge);
        }
        let stripped = Self::strip_comments(raw)?;
        let val =
            serde_json::from_str::<Value>(&stripped).map_err(|e| JsonEditError::SyntaxError {
                detail: e.to_string(),
            })?;
        validate_json_depth(&val, 0)?;
        Ok(Self {
            source: raw.to_owned(),
        })
    }

    /// Returns the original comment-preserving JSONC text.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// Strips `//` and `/* ... */` comments plus trailing commas while keeping string literals verbatim.
    pub fn strip_comments(raw: &str) -> Result<String, JsonEditError> {
        if raw.len() > MAX_JSONC_BYTES {
            return Err(JsonEditError::TooLarge);
        }
        let bytes = raw.as_bytes();
        let mut without_comments = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        let mut in_string = false;
        let mut escape = false;

        while i < bytes.len() {
            let b = bytes[i];
            if in_string {
                without_comments.push(b);
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if b == b'"' {
                in_string = true;
                without_comments.push(b);
                i += 1;
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if next == b'/' {
                    i += 2;
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                if next == b'*' {
                    i += 2;
                    let mut closed = false;
                    let mut saw_newline = false;
                    while i + 1 < bytes.len() {
                        if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                            i += 2;
                            closed = true;
                            break;
                        }
                        if bytes[i] == b'\n' {
                            saw_newline = true;
                            without_comments.push(b'\n');
                        }
                        i += 1;
                    }
                    if !closed {
                        return Err(JsonEditError::SyntaxError {
                            detail: "unterminated block comment".to_owned(),
                        });
                    }
                    if !saw_newline {
                        without_comments.push(b' ');
                    }
                    continue;
                }
            }
            without_comments.push(b);
            i += 1;
        }
        if in_string {
            return Err(JsonEditError::SyntaxError {
                detail: "unterminated string literal".to_owned(),
            });
        }

        // Remove trailing commas immediately before `}` or `]`, ignoring strings and whitespace.
        let mut out = Vec::with_capacity(without_comments.len());
        let mut j = 0usize;
        in_string = false;
        escape = false;
        while j < without_comments.len() {
            let b = without_comments[j];
            if in_string {
                out.push(b);
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_string = false;
                }
                j += 1;
                continue;
            }
            if b == b'"' {
                in_string = true;
                out.push(b);
                j += 1;
                continue;
            }
            if b == b',' {
                let mut k = j + 1;
                while k < without_comments.len() && without_comments[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < without_comments.len()
                    && (without_comments[k] == b'}' || without_comments[k] == b']')
                {
                    j += 1;
                    continue;
                }
            }
            out.push(b);
            j += 1;
        }

        String::from_utf8(out).map_err(|e| JsonEditError::SyntaxError {
            detail: e.to_string(),
        })
    }

    /// Parses the current JSONC document into a strict [`serde_json::Value`].
    pub fn to_value(&self) -> Result<Value, JsonEditError> {
        let stripped = Self::strip_comments(&self.source)?;
        let val =
            serde_json::from_str::<Value>(&stripped).map_err(|e| JsonEditError::SyntaxError {
                detail: e.to_string(),
            })?;
        validate_json_depth(&val, 0)?;
        Ok(val)
    }

    /// Replaces the value at `path` while preserving all comments and surrounding formatting.
    ///
    /// Validates `value_json` against `schema` before mutating the source text.
    pub fn set_path(
        &mut self,
        path: &[&str],
        value_json: &str,
        schema: Option<&JsonFieldSchema>,
    ) -> Result<(), JsonEditError> {
        if path.is_empty() {
            return Err(JsonEditError::EmptyPath);
        }
        if path.len() > MAX_JSONC_DEPTH {
            return Err(JsonEditError::DepthExceeded);
        }
        if value_json.len() > MAX_JSONC_BYTES {
            return Err(JsonEditError::TooLarge);
        }
        let parsed_new =
            serde_json::from_str::<Value>(value_json).map_err(|e| JsonEditError::SyntaxError {
                detail: format!("replacement value is invalid JSON: {e}"),
            })?;
        validate_json_depth(&parsed_new, 0)?;
        if let Some(s) = schema {
            validate_value_schema(&parsed_new, s)?;
        }

        let (start, end) = find_value_span(&self.source, path)?;
        let mut updated = String::with_capacity(
            self.source
                .len()
                .saturating_sub(end.saturating_sub(start))
                .saturating_add(value_json.len()),
        );
        updated.push_str(&self.source[..start]);
        updated.push_str(value_json);
        updated.push_str(&self.source[end..]);

        if updated.len() > MAX_JSONC_BYTES {
            return Err(JsonEditError::TooLarge);
        }
        let stripped = Self::strip_comments(&updated)?;
        let reparsed =
            serde_json::from_str::<Value>(&stripped).map_err(|e| JsonEditError::SyntaxError {
                detail: e.to_string(),
            })?;
        validate_json_depth(&reparsed, 0)?;
        self.source = updated;
        Ok(())
    }
}

fn validate_json_depth(val: &Value, depth: usize) -> Result<(), JsonEditError> {
    if depth > MAX_JSONC_DEPTH {
        return Err(JsonEditError::DepthExceeded);
    }
    match val {
        Value::Array(items) => {
            for item in items {
                validate_json_depth(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                validate_json_depth(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_value_schema(val: &Value, schema: &JsonFieldSchema) -> Result<(), JsonEditError> {
    let actual = match val {
        Value::String(_) => JsonValueKind::String,
        Value::Number(_) => JsonValueKind::Number,
        Value::Bool(_) => JsonValueKind::Bool,
        Value::Null => JsonValueKind::Null,
        Value::Array(_) => JsonValueKind::Array,
        Value::Object(_) => JsonValueKind::Object,
    };
    if actual != schema.expected_kind {
        return Err(JsonEditError::SchemaViolation {
            detail: format!("expected {:?}, got {:?}", schema.expected_kind, actual),
        });
    }
    if let Value::Number(n) = val
        && (schema.min_int.is_some() || schema.max_int.is_some())
    {
        let Some(int_val) = n.as_i64() else {
            return Err(JsonEditError::SchemaViolation {
                detail: "expected integer within configured bounds".to_owned(),
            });
        };
        if let Some(min) = schema.min_int
            && int_val < min
        {
            return Err(JsonEditError::SchemaViolation {
                detail: format!("value {int_val} is below minimum {min}"),
            });
        }
        if let Some(max) = schema.max_int
            && int_val > max
        {
            return Err(JsonEditError::SchemaViolation {
                detail: format!("value {int_val} exceeds maximum {max}"),
            });
        }
    }
    if let Value::String(s) = val
        && let Some(max_len) = schema.max_str_len
        && s.len() > max_len
    {
        return Err(JsonEditError::SchemaViolation {
            detail: format!("string length {} exceeds maximum {max_len}", s.len()),
        });
    }
    Ok(())
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> Result<usize, JsonEditError> {
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                let mut closed = false;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(JsonEditError::SyntaxError {
                        detail: "unterminated block comment".to_owned(),
                    });
                }
                continue;
            }
        }
        break;
    }
    Ok(i)
}

fn parse_json_string(
    raw: &str,
    bytes: &[u8],
    start: usize,
) -> Result<(String, usize), JsonEditError> {
    if start >= bytes.len() || bytes[start] != b'"' {
        return Err(JsonEditError::SyntaxError {
            detail: "expected string opening quote".to_owned(),
        });
    }
    let mut i = start + 1;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escape {
            escape = false;
        } else if b == b'\\' {
            escape = true;
        } else if b == b'"' {
            let slice = &raw[start..=i];
            let decoded: String =
                serde_json::from_str(slice).map_err(|e| JsonEditError::SyntaxError {
                    detail: format!("invalid string literal: {e}"),
                })?;
            return Ok((decoded, i + 1));
        }
        i += 1;
    }
    Err(JsonEditError::SyntaxError {
        detail: "unterminated string literal".to_owned(),
    })
}

fn skip_value(raw: &str, bytes: &[u8], start: usize, depth: usize) -> Result<usize, JsonEditError> {
    if depth > MAX_JSONC_DEPTH {
        return Err(JsonEditError::DepthExceeded);
    }
    let i = skip_ws_and_comments(bytes, start)?;
    if i >= bytes.len() {
        return Err(JsonEditError::SyntaxError {
            detail: "unexpected EOF while scanning value".to_owned(),
        });
    }
    match bytes[i] {
        b'"' => {
            let (_, end) = parse_json_string(raw, bytes, i)?;
            Ok(end)
        }
        b'{' => {
            let mut pos = skip_ws_and_comments(bytes, i + 1)?;
            if pos < bytes.len() && bytes[pos] == b'}' {
                return Ok(pos + 1);
            }
            loop {
                pos = skip_ws_and_comments(bytes, pos)?;
                if pos < bytes.len() && bytes[pos] == b'}' {
                    return Ok(pos + 1);
                }
                let (_, after_key) = parse_json_string(raw, bytes, pos)?;
                pos = skip_ws_and_comments(bytes, after_key)?;
                if pos >= bytes.len() || bytes[pos] != b':' {
                    return Err(JsonEditError::SyntaxError {
                        detail: "expected ':' after object key".to_owned(),
                    });
                }
                pos = skip_value(raw, bytes, pos + 1, depth + 1)?;
                pos = skip_ws_and_comments(bytes, pos)?;
                if pos < bytes.len() && bytes[pos] == b',' {
                    pos += 1;
                    continue;
                }
                if pos < bytes.len() && bytes[pos] == b'}' {
                    return Ok(pos + 1);
                }
                return Err(JsonEditError::SyntaxError {
                    detail: "expected ',' or '}' in object".to_owned(),
                });
            }
        }
        b'[' => {
            let mut pos = skip_ws_and_comments(bytes, i + 1)?;
            if pos < bytes.len() && bytes[pos] == b']' {
                return Ok(pos + 1);
            }
            loop {
                pos = skip_ws_and_comments(bytes, pos)?;
                if pos < bytes.len() && bytes[pos] == b']' {
                    return Ok(pos + 1);
                }
                pos = skip_value(raw, bytes, pos, depth + 1)?;
                pos = skip_ws_and_comments(bytes, pos)?;
                if pos < bytes.len() && bytes[pos] == b',' {
                    pos += 1;
                    continue;
                }
                if pos < bytes.len() && bytes[pos] == b']' {
                    return Ok(pos + 1);
                }
                return Err(JsonEditError::SyntaxError {
                    detail: "expected ',' or ']' in array".to_owned(),
                });
            }
        }
        _ => {
            let mut pos = i;
            while pos < bytes.len() {
                let c = bytes[pos];
                if c.is_ascii_whitespace()
                    || c == b','
                    || c == b'}'
                    || c == b']'
                    || (c == b'/'
                        && pos + 1 < bytes.len()
                        && (bytes[pos + 1] == b'/' || bytes[pos + 1] == b'*'))
                {
                    break;
                }
                pos += 1;
            }
            if pos == i {
                return Err(JsonEditError::SyntaxError {
                    detail: "empty primitive value".to_owned(),
                });
            }
            Ok(pos)
        }
    }
}

fn find_value_span(raw: &str, path: &[&str]) -> Result<(usize, usize), JsonEditError> {
    let bytes = raw.as_bytes();
    let mut pos = skip_ws_and_comments(bytes, 0)?;

    for (depth, target_key) in path.iter().enumerate() {
        if depth > MAX_JSONC_DEPTH {
            return Err(JsonEditError::DepthExceeded);
        }
        pos = skip_ws_and_comments(bytes, pos)?;
        if pos >= bytes.len() || bytes[pos] != b'{' {
            return Err(JsonEditError::PathNotFound {
                segment: (*target_key).to_owned(),
            });
        }
        pos = skip_ws_and_comments(bytes, pos + 1)?;
        let mut found_span = None;
        while pos < bytes.len() && bytes[pos] != b'}' {
            let (key, after_key) = parse_json_string(raw, bytes, pos)?;
            pos = skip_ws_and_comments(bytes, after_key)?;
            if pos >= bytes.len() || bytes[pos] != b':' {
                return Err(JsonEditError::SyntaxError {
                    detail: "expected ':' after object key".to_owned(),
                });
            }
            let val_start = skip_ws_and_comments(bytes, pos + 1)?;
            let val_end = skip_value(raw, bytes, val_start, depth + 1)?;
            if key == *target_key {
                if found_span.is_some() {
                    return Err(JsonEditError::SyntaxError {
                        detail: format!("duplicate object key `{target_key}`"),
                    });
                }
                found_span = Some((val_start, val_end));
            }
            pos = skip_ws_and_comments(bytes, val_end)?;
            if pos < bytes.len() && bytes[pos] == b',' {
                pos = skip_ws_and_comments(bytes, pos + 1)?;
            } else {
                break;
            }
        }
        let Some((val_start, val_end)) = found_span else {
            return Err(JsonEditError::PathNotFound {
                segment: (*target_key).to_owned(),
            });
        };
        if depth + 1 == path.len() {
            return Ok((val_start, val_end));
        }
        pos = val_start;
    }

    Err(JsonEditError::EmptyPath)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_path_rejects_duplicate_keys_and_combined_depth_overflow() -> Result<(), String> {
        let mut dup = JsoncDocument::parse(r#"{"a": 1, "a": 2}"#).map_err(|e| e.to_string())?;
        assert!(matches!(
            dup.set_path(&["a"], "99", None),
            Err(JsonEditError::SyntaxError { .. })
        ));

        let nested_in = format!(r#"{{"k": {}}}"#, "[".repeat(40) + &"]".repeat(40));
        let deep_doc = JsoncDocument::parse(&nested_in).map_err(|e| e.to_string())?;
        let deep_val = "[".repeat(40) + &"]".repeat(40);
        let deep_obj = format!(
            r#"{{"a": {}}}"#,
            r#"{"b": "#.repeat(30) + "1" + &"}".repeat(30)
        );
        let mut deep_host = JsoncDocument::parse(&deep_obj).map_err(|e| e.to_string())?;
        let mut path = vec!["a"];
        path.extend(std::iter::repeat_n("b", 30));
        assert!(matches!(
            deep_host.set_path(&path, &deep_val, None),
            Err(JsonEditError::DepthExceeded)
        ));
        assert!(deep_doc.to_value().is_ok());
        Ok(())
    }
}
