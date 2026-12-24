use std::collections::HashSet;
use std::fmt::Write as _;

/// Maximum UTF-8 byte length accepted by [`parse_json`].
pub const MAX_JSON_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSON_NODES: usize = 500_000;

/// Minimal RFC-8259 JSON value preserving object key insertion order.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

/// Parse an RFC-8259 JSON document, rejecting duplicate object keys.
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    JsonValue::parse(input)
}

impl JsonValue {
    pub fn empty_object() -> Self {
        Self::Object(Vec::new())
    }

    pub fn set(&mut self, key: &str, value: JsonValue) {
        if let Self::Object(entries) = self {
            if let Some((_, slot)) = entries.iter_mut().find(|(k, _)| k == key) {
                *slot = value;
            } else {
                entries.push((key.to_owned(), value));
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(Self::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn get_opt_str(&self, key: &str) -> Option<String> {
        match self.get(key) {
            Some(Self::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        }
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        match self.get(key) {
            Some(Self::Int(n)) => Some(*n),
            Some(Self::Number(f))
                if f.is_finite() && *f >= i64::MIN as f64 && *f < 9_223_372_036_854_775_808.0 =>
            {
                Some(*f as i64)
            }
            _ => None,
        }
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        match self.get(key) {
            Some(Self::Int(n)) if *n >= 0 => Some(*n as u64),
            Some(Self::Number(f))
                if f.is_finite() && *f >= 0.0 && *f < 18_446_744_073_709_551_616.0 =>
            {
                Some(*f as u64)
            }
            _ => None,
        }
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        match self.get(key) {
            Some(Self::Bool(b)) => Some(*b),
            _ => None,
        }
    }

    pub fn get_array(&self, key: &str) -> Option<&[JsonValue]> {
        match self.get(key) {
            Some(Self::Array(arr)) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub fn get_object(&self, key: &str) -> Option<&[(String, JsonValue)]> {
        match self.get(key) {
            Some(Self::Object(obj)) => Some(obj.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub fn opt_string(val: Option<&str>) -> Self {
        match val {
            Some(s) => Self::String(s.to_owned()),
            None => Self::Null,
        }
    }

    /// Serialize deterministically with 2-space indentation and trailing newline.
    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        write_pretty(self, 0, &mut out);
        out.push('\n');
        out
    }

    /// Serialize deterministically as compact single-line JSON.
    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        write_compact(self, &mut out);
        out
    }

    /// Parse an RFC-8259 JSON document, rejecting duplicate object keys.
    pub fn parse(input: &str) -> Result<Self, String> {
        if input.len() > MAX_JSON_INPUT_BYTES {
            return Err(format!(
                "JSON input length {} exceeds cap {MAX_JSON_INPUT_BYTES}",
                input.len()
            ));
        }
        let mut parser = Parser::new(input);
        parser.skip_ws();
        let value = parser.parse_value(0)?;
        parser.skip_ws();
        if parser.pos < parser.bytes.len() {
            return Err(format!("trailing bytes at offset {}", parser.pos));
        }
        Ok(value)
    }
}

fn write_pretty(value: &JsonValue, indent: usize, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => {
            let _ = write!(out, "{n}");
        }
        JsonValue::Number(f) => {
            if f.is_finite() {
                let _ = write!(out, "{f}");
            } else {
                out.push_str("null");
            }
        }
        JsonValue::String(s) => write_escaped_string(s, out),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            out.push('\n');
            for (idx, item) in items.iter().enumerate() {
                push_indent(indent + 1, out);
                write_pretty(item, indent + 1, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(indent, out);
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            out.push('\n');
            for (idx, (key, val)) in entries.iter().enumerate() {
                push_indent(indent + 1, out);
                write_escaped_string(key, out);
                out.push_str(": ");
                write_pretty(val, indent + 1, out);
                if idx + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(indent, out);
            out.push('}');
        }
    }
}

fn write_compact(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => {
            let _ = write!(out, "{n}");
        }
        JsonValue::Number(f) => {
            if f.is_finite() {
                let _ = write!(out, "{f}");
            } else {
                out.push_str("null");
            }
        }
        JsonValue::String(s) => write_escaped_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_compact(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (idx, (key, val)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_string(key, out);
                out.push(':');
                write_compact(val, out);
            }
            out.push('}');
        }
    }
}

fn push_indent(level: usize, out: &mut String) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            nodes: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), String> {
        let end = self
            .pos
            .checked_add(lit.len())
            .ok_or_else(|| format!("offset overflow at {}", self.pos))?;
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(format!("expected literal at offset {}", self.pos))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > 128 {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_JSON_NODES {
            return Err("JSON node limit exceeded".to_owned());
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(format!("unexpected end of JSON at offset {}", self.pos));
        };
        match b {
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected byte 0x{b:02x} at offset {}", self.pos)),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(format!("expected ',' or ']' at offset {}", self.pos));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at offset {}", self.pos));
            }
            let key_offset = self.pos;
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(format!(
                    "duplicate JSON object key '{key}' at offset {key_offset}"
                ));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after key at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => {
                    return Err(format!("expected ',' or '}}' at offset {}", self.pos));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let start = self.pos;
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' || b == b'\\' {
                    break;
                }
                if b < 0x20 {
                    return Err(format!(
                        "unescaped control byte 0x{b:02x} at offset {}",
                        self.pos
                    ));
                }
                self.pos += 1;
            }
            if self.pos > start {
                let chunk = self
                    .input
                    .get(start..self.pos)
                    .ok_or_else(|| format!("invalid UTF-8 boundary at offset {start}"))?;
                out.push_str(chunk);
            }
            let Some(b) = self.peek() else {
                return Err("unterminated JSON string".to_owned());
            };
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            self.pos += 1;
            let Some(esc) = self.peek() else {
                return Err("unterminated escape sequence".to_owned());
            };
            self.pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{08}'),
                b'f' => out.push('\u{0C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let code = self.parse_hex4()?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        self.expect_bytes(b"\\u")?;
                        let low = self.parse_hex4()?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(format!("invalid low surrogate 0x{low:04x}"));
                        }
                        let scalar =
                            0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                        let ch = char::from_u32(scalar)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{scalar:x}"))?;
                        out.push(ch);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(format!("unexpected low surrogate 0x{code:04x}"));
                    } else {
                        let ch = char::from_u32(code as u32)
                            .ok_or_else(|| format!("invalid unicode code unit 0x{code:04x}"))?;
                        out.push(ch);
                    }
                }
                _ => {
                    return Err(format!(
                        "invalid escape '\\{}' at offset {}",
                        esc as char, self.pos
                    ));
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| format!("truncated \\u escape at offset {}", self.pos))?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| format!("truncated \\u escape at offset {}", self.pos))?;
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid hex escape '\\u{slice}' at offset {}",
                self.pos
            ));
        }
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| format!("invalid hex escape '\\u{slice}' at offset {}", self.pos))?;
        self.pos = end;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let int_start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
        } else {
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if self.pos == int_start {
            return Err(format!("invalid number at offset {start}"));
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == frac_start {
                return Err(format!("invalid fraction at offset {start}"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == exp_start {
                return Err(format!("invalid exponent at offset {start}"));
            }
        }
        let raw = self
            .input
            .get(start..self.pos)
            .ok_or_else(|| format!("invalid number slice at offset {start}"))?;
        if !is_float && let Ok(n) = raw.parse::<i64>() {
            return Ok(JsonValue::Int(n));
        }
        let f = raw
            .parse::<f64>()
            .map_err(|_| format!("failed to parse number '{raw}' at offset {start}"))?;
        if !f.is_finite() {
            return Err(format!("non-finite number '{raw}' at offset {start}"));
        }
        Ok(JsonValue::Number(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rejects_signed_hex_escape_and_excessive_nodes() {
        assert!(parse_json("\"\\u+041\"").is_err());
        assert!(parse_json("\"\\u-041\"").is_err());
        assert_eq!(
            parse_json("\"\\u0041\"").ok(),
            Some(JsonValue::String("A".to_owned()))
        );

        let mut huge = String::with_capacity(MAX_JSON_NODES * 2 + 16);
        huge.push('[');
        for i in 0..=MAX_JSON_NODES {
            if i > 0 {
                huge.push(',');
            }
            huge.push('0');
        }
        huge.push(']');
        assert!(parse_json(&huge).is_err());

        let mut obj = JsonValue::empty_object();
        obj.set("i", JsonValue::Number(9_223_372_036_854_775_808.0));
        obj.set("u", JsonValue::Number(18_446_744_073_709_551_616.0));
        assert_eq!(obj.get_i64("i"), None);
        assert_eq!(obj.get_u64("u"), None);
    }
}
