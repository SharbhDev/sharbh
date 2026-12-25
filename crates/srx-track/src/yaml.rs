use crate::json::JsonValue;
use std::collections::BTreeSet;
use std::fmt::Write as _;

pub const MAX_YAML_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_YAML_DEPTH: usize = 64;
const MAX_YAML_LINES: usize = 2_000_000;

/// Serialize a `JsonValue` as deterministic, human-readable 2-space block YAML 1.2.
/// Strings that could be misread as scalars, indicators, or escapes are double-quoted
/// using RFC-8259 JSON string rules so round-tripping stays lossless.
pub fn to_yaml_pretty(val: &JsonValue) -> String {
    let mut out = String::new();
    match val {
        JsonValue::Object(entries) if !entries.is_empty() => {
            write_mapping(entries, 0, &mut out);
        }
        JsonValue::Array(items) if !items.is_empty() => {
            write_sequence(items, 0, &mut out);
        }
        other => {
            out.push_str(&format_inline(other));
            out.push('\n');
        }
    }
    out
}

/// Parse a block YAML 1.2 document (or JSON superset) into a `JsonValue`.
pub fn parse_yaml(input: &str) -> Result<JsonValue, String> {
    if input.len() > MAX_YAML_INPUT_BYTES {
        return Err(format!(
            "YAML input exceeds maximum size ({MAX_YAML_INPUT_BYTES} bytes)"
        ));
    }
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    validate_yaml_source_chars(stripped)?;
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return Ok(JsonValue::Null);
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return JsonValue::parse(trimmed);
    }

    let lines = tokenize_lines(stripped)?;
    if lines.is_empty() {
        return Ok(JsonValue::Null);
    }
    let mut pos = 0usize;
    let first_indent = lines[0].indent;
    let val = parse_block(&lines, &mut pos, first_indent, 0)?;
    if pos < lines.len() {
        return Err(format!(
            "line {}: unexpected trailing YAML content at indent {}: {}",
            lines[pos].line_no, lines[pos].indent, lines[pos].text
        ));
    }
    Ok(val)
}

fn write_mapping(entries: &[(String, JsonValue)], indent: usize, out: &mut String) {
    for (k, v) in entries {
        push_indent(out, indent);
        out.push_str(&format_yaml_key(k));
        match v {
            JsonValue::Object(sub) if !sub.is_empty() => {
                out.push_str(":\n");
                write_mapping(sub, indent + 2, out);
            }
            JsonValue::Array(sub) if !sub.is_empty() => {
                out.push_str(":\n");
                write_sequence(sub, indent + 2, out);
            }
            other => {
                out.push_str(": ");
                out.push_str(&format_inline(other));
                out.push('\n');
            }
        }
    }
}

fn write_sequence(items: &[JsonValue], indent: usize, out: &mut String) {
    for item in items {
        push_indent(out, indent);
        match item {
            JsonValue::Object(sub) if !sub.is_empty() => {
                let (first_k, first_v) = &sub[0];
                out.push_str("- ");
                out.push_str(&format_yaml_key(first_k));
                match first_v {
                    JsonValue::Object(nested) if !nested.is_empty() => {
                        out.push_str(":\n");
                        write_mapping(nested, indent + 4, out);
                    }
                    JsonValue::Array(nested) if !nested.is_empty() => {
                        out.push_str(":\n");
                        write_sequence(nested, indent + 4, out);
                    }
                    other => {
                        out.push_str(": ");
                        out.push_str(&format_inline(other));
                        out.push('\n');
                    }
                }
                if sub.len() > 1 {
                    write_mapping(&sub[1..], indent + 2, out);
                }
            }
            JsonValue::Array(sub) if !sub.is_empty() => {
                out.push_str("-\n");
                write_sequence(sub, indent + 2, out);
            }
            other => {
                out.push_str("- ");
                out.push_str(&format_inline(other));
                out.push('\n');
            }
        }
    }
}

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn format_inline(val: &JsonValue) -> String {
    match val {
        JsonValue::Null => "null".to_owned(),
        JsonValue::Bool(true) => "true".to_owned(),
        JsonValue::Bool(false) => "false".to_owned(),
        JsonValue::Int(n) => n.to_string(),
        JsonValue::Number(f) => {
            if f.is_nan() {
                ".nan".to_owned()
            } else if f.is_infinite() {
                if *f < 0.0 {
                    "-.inf".to_owned()
                } else {
                    ".inf".to_owned()
                }
            } else {
                let s = format!("{f}");
                if s.contains('.') || s.contains('e') || s.contains('E') {
                    s
                } else {
                    format!("{s}.0")
                }
            }
        }
        JsonValue::String(s) => format_yaml_string(s),
        JsonValue::Array(_) => "[]".to_owned(),
        JsonValue::Object(_) => "{}".to_owned(),
    }
}

fn format_yaml_key(key: &str) -> String {
    if is_safe_plain_scalar(key) && !key.contains(':') {
        key.to_owned()
    } else {
        quote_json_string(key)
    }
}

fn format_yaml_string(s: &str) -> String {
    if is_safe_plain_scalar(s) {
        s.to_owned()
    } else {
        quote_json_string(s)
    }
}

fn is_safe_plain_scalar(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.trim() != s {
        return false;
    }
    let Some(first) = s.chars().next() else {
        return false;
    };
    if matches!(
        first,
        '-' | '?'
            | ':'
            | ','
            | '['
            | ']'
            | '{'
            | '}'
            | '#'
            | '&'
            | '*'
            | '!'
            | '|'
            | '>'
            | '\''
            | '"'
            | '%'
            | '@'
            | '`'
    ) {
        return false;
    }
    if s.ends_with(':')
        || s.contains(": ")
        || s.contains(":\t")
        || s.contains(" #")
        || s.contains("\t#")
        || s == "<<"
    {
        return false;
    }
    if s.chars().any(|c| {
        crate::safety::is_bidi_or_invisible_control(c)
            || matches!(c, '\\' | '"' | '\'' | '[' | ']' | '{' | '}' | ',')
    }) {
        return false;
    }
    let low = s.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "null"
            | "~"
            | "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | "y"
            | "n"
            | ".nan"
            | ".inf"
            | "+.inf"
            | "-.inf"
    ) {
        return false;
    }
    if low.starts_with("0x") || low.starts_with("0o") || low.starts_with("0b") {
        return false;
    }
    if s.parse::<i64>().is_ok() {
        return false;
    }
    if (s.contains('.') || s.contains('e') || s.contains('E')) && s.parse::<f64>().is_ok() {
        return false;
    }
    true
}

fn quote_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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
            c if crate::safety::is_bidi_or_invisible_control(c) => {
                if (c as u32) <= 0xFFFF {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                } else {
                    let mut units = [0u16; 2];
                    for u in c.encode_utf16(&mut units) {
                        let _ = write!(out, "\\u{u:04x}");
                    }
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct YamlLine {
    line_no: usize,
    indent: usize,
    text: String,
}

fn validate_yaml_source_chars(input: &str) -> Result<(), String> {
    let bytes = input.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\r' && bytes.get(idx + 1) != Some(&b'\n') {
            return Err(format!(
                "bare carriage return is not allowed in YAML (byte offset {idx})"
            ));
        }
    }
    for (idx, ch) in input.char_indices() {
        if ch == '\0'
            || matches!(ch, '\u{0085}' | '\u{2028}' | '\u{2029}')
            || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        {
            return Err(format!(
                "disallowed control or line-separator character U+{:04X} at byte offset {idx}",
                ch as u32
            ));
        }
    }
    Ok(())
}

fn tokenize_lines(input: &str) -> Result<Vec<YamlLine>, String> {
    let mut out = Vec::new();
    let mut seen_doc_start = false;
    let mut seen_doc_end = false;
    for (idx, raw) in input.lines().enumerate() {
        let line_no = idx + 1;
        let clean_raw = raw.strip_suffix('\r').unwrap_or(raw);
        let mut indent = 0usize;
        for ch in clean_raw.chars() {
            if ch == ' ' {
                indent += 1;
            } else if ch == '\t' {
                return Err(format!(
                    "line {line_no}: tab indentation is not allowed in YAML"
                ));
            } else {
                break;
            }
        }
        let body = strip_inline_comment(&clean_raw[indent..]).trim_end();
        if body.is_empty() {
            continue;
        }
        if indent == 0 && body == "---" {
            if !out.is_empty() || seen_doc_start || seen_doc_end {
                return Err(format!(
                    "line {line_no}: multi-document YAML streams are not supported"
                ));
            }
            seen_doc_start = true;
            continue;
        }
        if indent == 0 && body == "..." {
            if seen_doc_end {
                return Err(format!(
                    "line {line_no}: duplicate YAML document end marker"
                ));
            }
            seen_doc_end = true;
            continue;
        }
        if seen_doc_end {
            return Err(format!(
                "line {line_no}: unexpected YAML content after document end marker"
            ));
        }
        out.push(YamlLine {
            line_no,
            indent,
            text: body.to_owned(),
        });
        if out.len() > MAX_YAML_LINES {
            return Err(format!("YAML line limit exceeded ({MAX_YAML_LINES} lines)"));
        }
    }
    Ok(out)
}

fn strip_inline_comment(s: &str) -> &str {
    if s.starts_with('#') {
        return "";
    }
    let bytes = s.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
        } else if b == b'"' {
            in_double = true;
            i += 1;
        } else if b == b'\'' {
            in_single = true;
            i += 1;
        } else if b == b'#' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            return &s[..i];
        } else {
            i += 1;
        }
    }
    s
}

fn is_seq_marker(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn parse_block(
    lines: &[YamlLine],
    pos: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<JsonValue, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("YAML nesting depth exceeded".to_owned());
    }
    if *pos >= lines.len() {
        return Ok(JsonValue::Null);
    }
    let line = &lines[*pos];
    if is_seq_marker(&line.text) {
        parse_sequence(lines, pos, indent, depth)
    } else if split_key_value(&line.text).is_some() {
        parse_mapping(lines, pos, indent, depth)
    } else {
        *pos += 1;
        parse_scalar(&line.text, line.line_no)
    }
}

fn parse_sequence(
    lines: &[YamlLine],
    pos: &mut usize,
    seq_indent: usize,
    depth: usize,
) -> Result<JsonValue, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("YAML nesting depth exceeded".to_owned());
    }
    let mut items = Vec::new();
    while *pos < lines.len() && lines[*pos].indent == seq_indent && is_seq_marker(&lines[*pos].text)
    {
        let line_no = lines[*pos].line_no;
        let line_text = lines[*pos].text.clone();
        *pos += 1;

        let after_dash = line_text.strip_prefix('-').unwrap_or("");
        let rest = after_dash.trim_start();
        if rest.is_empty() {
            if *pos < lines.len() && lines[*pos].indent > seq_indent {
                let child_indent = lines[*pos].indent;
                items.push(parse_block(lines, pos, child_indent, depth + 1)?);
            } else {
                items.push(JsonValue::Null);
            }
            continue;
        }

        if let Some((first_key, first_val_raw)) = split_key_value(rest) {
            let map_indent = seq_indent + (line_text.len() - rest.len());
            let mut entries = Vec::new();
            let mut seen_keys = BTreeSet::new();
            let first_val = if first_val_raw.is_empty() {
                parse_optional_child(lines, pos, map_indent, depth + 1)?
            } else {
                parse_scalar(first_val_raw, line_no)?
            };
            seen_keys.insert(first_key.clone());
            entries.push((first_key, first_val));
            while *pos < lines.len()
                && lines[*pos].indent == map_indent
                && !is_seq_marker(&lines[*pos].text)
            {
                let next_no = lines[*pos].line_no;
                let next_text = lines[*pos].text.clone();
                let Some((k, v_raw)) = split_key_value(&next_text) else {
                    return Err(format!(
                        "line {next_no}: expected 'key: value' inside mapping: {next_text}"
                    ));
                };
                *pos += 1;
                let v = if v_raw.is_empty() {
                    parse_optional_child(lines, pos, map_indent, depth + 1)?
                } else {
                    parse_scalar(v_raw, next_no)?
                };
                if !seen_keys.insert(k.clone()) {
                    return Err(format!("line {next_no}: duplicate mapping key '{k}'"));
                }
                entries.push((k, v));
            }
            items.push(JsonValue::Object(entries));
        } else {
            items.push(parse_scalar(rest, line_no)?);
        }
    }
    Ok(JsonValue::Array(items))
}

fn parse_mapping(
    lines: &[YamlLine],
    pos: &mut usize,
    map_indent: usize,
    depth: usize,
) -> Result<JsonValue, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("YAML nesting depth exceeded".to_owned());
    }
    let mut entries = Vec::new();
    let mut seen_keys = BTreeSet::new();
    while *pos < lines.len()
        && lines[*pos].indent == map_indent
        && !is_seq_marker(&lines[*pos].text)
    {
        let line_no = lines[*pos].line_no;
        let line_text = lines[*pos].text.clone();
        let Some((key, val_raw)) = split_key_value(&line_text) else {
            return Err(format!(
                "line {line_no}: expected 'key: value' mapping entry: {line_text}"
            ));
        };
        *pos += 1;
        let value = if val_raw.is_empty() {
            parse_optional_child(lines, pos, map_indent, depth + 1)?
        } else {
            parse_scalar(val_raw, line_no)?
        };
        if !seen_keys.insert(key.clone()) {
            return Err(format!("line {line_no}: duplicate mapping key '{key}'"));
        }
        entries.push((key, value));
    }
    Ok(JsonValue::Object(entries))
}

fn parse_optional_child(
    lines: &[YamlLine],
    pos: &mut usize,
    parent_indent: usize,
    depth: usize,
) -> Result<JsonValue, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("YAML nesting depth exceeded".to_owned());
    }
    if *pos < lines.len() {
        let next_indent = lines[*pos].indent;
        if next_indent > parent_indent
            || (next_indent == parent_indent && is_seq_marker(&lines[*pos].text))
        {
            return parse_block(lines, pos, next_indent, depth);
        }
    }
    Ok(JsonValue::Null)
}

fn split_key_value(s: &str) -> Option<(String, &str)> {
    let bytes = s.as_bytes();
    if s.starts_with('"') {
        let mut escaped = false;
        let mut end_idx = None;
        for (i, &b) in bytes.iter().enumerate().skip(1) {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                end_idx = Some(i);
                break;
            }
        }
        let close = end_idx?;
        let after_quote = s[close + 1..].trim_start();
        let rest = after_quote.strip_prefix(':')?;
        if !rest.is_empty() && !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            return None;
        }
        let key = JsonValue::parse(&s[..=close])
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))?;
        return Some((key, rest.trim()));
    }
    if s.starts_with('\'') {
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                let after_quote = s[i + 1..].trim_start();
                let rest = after_quote.strip_prefix(':')?;
                if !rest.is_empty() && !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                    return None;
                }
                let inner = &s[1..i];
                return Some((inner.replace("''", "'"), rest.trim()));
            }
            i += 1;
        }
        return None;
    }

    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' {
            let next_ok = i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace();
            if next_ok {
                let key = s[..i].trim();
                if key.is_empty() {
                    return None;
                }
                let val = s[i + 1..].trim();
                return Some((key.to_owned(), val));
            }
        }
    }
    None
}

fn parse_scalar(raw: &str, line_no: usize) -> Result<JsonValue, String> {
    let trimmed = raw.trim();
    if trimmed == "[]" {
        return Ok(JsonValue::Array(Vec::new()));
    }
    if trimmed == "{}" {
        return Ok(JsonValue::Object(Vec::new()));
    }
    if trimmed.starts_with('"') {
        return JsonValue::parse(trimmed)
            .map_err(|e| format!("line {line_no}: invalid double-quoted YAML string: {e}"));
    }
    if trimmed.starts_with('\'') {
        if trimmed.len() < 2 || !trimmed.ends_with('\'') {
            return Err(format!("line {line_no}: invalid single-quoted YAML string"));
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                    out.push('\'');
                } else {
                    return Err(format!("line {line_no}: invalid single-quoted YAML string"));
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(JsonValue::String(out));
    }
    match trimmed {
        "null" | "Null" | "NULL" | "~" => return Ok(JsonValue::Null),
        "true" | "True" | "TRUE" => return Ok(JsonValue::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(JsonValue::Bool(false)),
        ".nan" | ".NaN" | ".NAN" => return Ok(JsonValue::Number(f64::NAN)),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Ok(JsonValue::Number(f64::INFINITY));
        }
        "-.inf" | "-.Inf" | "-.INF" => return Ok(JsonValue::Number(f64::NEG_INFINITY)),
        _ => {}
    }
    let looks_clean_int = trimmed == "0"
        || (!trimmed.starts_with('0') && !trimmed.starts_with("-0") && !trimmed.starts_with('+'));
    if looks_clean_int && let Ok(n) = trimmed.parse::<i64>() {
        return Ok(JsonValue::Int(n));
    }
    if (trimmed.contains('.') || trimmed.contains('e') || trimmed.contains('E'))
        && let Ok(f) = trimmed.parse::<f64>()
        && f.is_finite()
    {
        return Ok(JsonValue::Number(f));
    }
    Ok(JsonValue::String(trimmed.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_multi_document_streams_and_content_after_doc_end() {
        assert!(parse_yaml("---\na: 1\n...\n").is_ok());
        assert!(parse_yaml("a: 1\n---\nb: 2\n").is_err());
        assert!(parse_yaml("---\n---\na: 1\n").is_err());
        assert!(parse_yaml("a: 1\n...\nb: 2\n").is_err());
    }

    #[test]
    fn rejects_nul_bare_cr_controls_and_unicode_line_separators() {
        assert!(parse_yaml("a: ok\0bad\n").is_err());
        assert!(parse_yaml("a: ok\rbad\n").is_err());
        assert!(parse_yaml("a: ok\x07bad\n").is_err());
        assert!(parse_yaml("a: ok\u{2028}bad\n").is_err());
        assert!(parse_yaml("a: ok\u{2029}bad\n").is_err());
        assert!(parse_yaml("a: ok\u{0085}bad\n").is_err());
        // Valid CRLF remains accepted.
        let parsed = parse_yaml("a: 1\r\nb: 2\r\n");
        assert!(parsed.is_ok());
    }

    #[test]
    fn quotes_merge_key_and_tab_delimited_colons_or_comments() {
        let mut obj = JsonValue::empty_object();
        obj.set("k1", JsonValue::String("<<".to_owned()));
        obj.set("k2", JsonValue::String("a:\tb".to_owned()));
        obj.set("k3", JsonValue::String("a\t#c".to_owned()));
        let yaml = to_yaml_pretty(&obj);
        assert!(yaml.contains("\"<<\""));
        let reparsed = parse_yaml(&yaml);
        assert!(reparsed.is_ok());
        assert_eq!(reparsed.ok(), Some(obj));
    }
}
