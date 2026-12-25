//! Strict `SRX-YAML-1` block parser and deterministic canonical JSON writer (zero dependencies).
//!
//! Supported subset:
//! - UTF-8 text, LF or CRLF line endings, optional BOM, optional `---`/`...` markers.
//! - Spaces-only indentation (tabs rejected), 2-space block mappings and block sequences.
//! - Empty inline collections (`[]`, `{}`) and simple inline quoted/plain string arrays (`[a, b]`).
//! - Plain, single-quoted, and double-quoted scalars (`null`, `true`, `false`, integers).
//! - Duplicate keys, anchors (`&`), aliases (`*`), merge keys (`<<`), block scalars (`|`/`>`),
//!   control characters, Unicode BiDi overrides, and symlinks are rejected with `file:line:col`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

pub const MAX_YAML_BYTES: u64 = 256 * 1024;
pub const MAX_YAML_DEPTH: usize = 32;
pub const MAX_YAML_LINES: usize = 8_192;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0x1_0000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x2_0000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object()
            .and_then(|entries| entries.iter().find(|(k, _)| k == key).map(|(_, v)| v))
    }
}

pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

pub fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing symlink or non-regular file: {}",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Opened path is not a regular file: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(format!(
                "File {} changed between stat and open.",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("File {} is not valid UTF-8: {e}", path.display()))
}

pub fn parse_yaml_file(path: &Path) -> Result<Value, String> {
    let text = read_regular_utf8_capped(path, MAX_YAML_BYTES)?;
    let label = path.display().to_string();
    parse_yaml(&label, &text)
}

#[derive(Debug)]
struct YamlLine {
    line_no: usize,
    indent: usize,
    text: String,
}

pub fn parse_yaml(source_label: &str, input: &str) -> Result<Value, String> {
    if (input.len() as u64) > MAX_YAML_BYTES {
        return Err(format!(
            "{source_label}:1:1: YAML file exceeds {MAX_YAML_BYTES} byte limit."
        ));
    }
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let lines = tokenize_lines(source_label, stripped)?;
    if lines.is_empty() {
        return Ok(Value::Null);
    }
    let mut pos = 0usize;
    let first_indent = lines[0].indent;
    if first_indent != 0 {
        return Err(format!(
            "{source_label}:{}:1: top-level YAML item must start at column 1.",
            lines[0].line_no
        ));
    }
    let val = parse_block(source_label, &lines, &mut pos, 0, 0)?;
    if pos < lines.len() {
        return Err(format!(
            "{source_label}:{}:{}: unexpected trailing YAML content: {}",
            lines[pos].line_no,
            lines[pos].indent + 1,
            lines[pos].text
        ));
    }
    Ok(val)
}

fn tokenize_lines(source_label: &str, input: &str) -> Result<Vec<YamlLine>, String> {
    let mut out = Vec::new();
    for (idx, raw) in input.lines().enumerate() {
        let line_no = idx + 1;
        let clean = raw.strip_suffix('\r').unwrap_or(raw);
        for (col_idx, ch) in clean.chars().enumerate() {
            if is_bidi_control(ch) {
                return Err(format!(
                    "{source_label}:{line_no}:{}: Unicode BiDi control character is forbidden.",
                    col_idx + 1
                ));
            }
            if ch.is_control() && ch != '\t' {
                return Err(format!(
                    "{source_label}:{line_no}:{}: control character is forbidden.",
                    col_idx + 1
                ));
            }
        }
        let mut indent = 0usize;
        for ch in clean.chars() {
            if ch == ' ' {
                indent += 1;
            } else if ch == '\t' {
                return Err(format!(
                    "{source_label}:{line_no}:{}: tab indentation is forbidden; use spaces.",
                    indent + 1
                ));
            } else {
                break;
            }
        }
        let body = strip_inline_comment(&clean[indent..]).trim_end();
        if body.is_empty() {
            continue;
        }
        if indent == 0 && (body == "---" || body == "...") {
            continue;
        }
        out.push(YamlLine {
            line_no,
            indent,
            text: body.to_owned(),
        });
        if out.len() > MAX_YAML_LINES {
            return Err(format!(
                "{source_label}:{line_no}:1: YAML line limit ({MAX_YAML_LINES}) exceeded."
            ));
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
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            return &s[..i];
        }
        i += 1;
    }
    s
}

fn is_seq_marker(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn parse_block(
    source_label: &str,
    lines: &[YamlLine],
    pos: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<Value, String> {
    if depth > MAX_YAML_DEPTH {
        let line_no = lines.get(*pos).map_or(1, |l| l.line_no);
        return Err(format!(
            "{source_label}:{line_no}:1: YAML nesting depth ({MAX_YAML_DEPTH}) exceeded."
        ));
    }
    if *pos >= lines.len() {
        return Ok(Value::Null);
    }
    let line = &lines[*pos];
    if is_seq_marker(&line.text) {
        parse_sequence(source_label, lines, pos, indent, depth + 1)
    } else if split_key_value(&line.text).is_some() {
        parse_mapping(source_label, lines, pos, indent, depth + 1)
    } else {
        *pos += 1;
        parse_scalar(source_label, &line.text, line.line_no, line.indent + 1)
    }
}

fn check_duplicate_key(
    seen: &mut BTreeSet<String>,
    key: &str,
    source_label: &str,
    line_no: usize,
    col: usize,
) -> Result<(), String> {
    if key == "<<" {
        return Err(format!(
            "{source_label}:{line_no}:{col}: YAML merge key '<<' is forbidden in SRX-YAML-1."
        ));
    }
    if !seen.insert(key.to_owned()) {
        return Err(format!(
            "{source_label}:{line_no}:{col}: duplicate key '{key}'."
        ));
    }
    Ok(())
}

fn parse_sequence(
    source_label: &str,
    lines: &[YamlLine],
    pos: &mut usize,
    seq_indent: usize,
    depth: usize,
) -> Result<Value, String> {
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
                items.push(parse_block(source_label, lines, pos, child_indent, depth)?);
            } else {
                items.push(Value::Null);
            }
            continue;
        }

        let col = seq_indent + (line_text.len() - rest.len()) + 1;
        if let Some((first_key, first_val_raw)) = split_key_value(rest) {
            let map_indent = seq_indent + (line_text.len() - rest.len());
            let mut entries = Vec::new();
            let mut seen = BTreeSet::new();
            check_duplicate_key(&mut seen, &first_key, source_label, line_no, col)?;
            let first_val = if first_val_raw.is_empty() {
                parse_optional_child(source_label, lines, pos, map_indent, depth)?
            } else {
                parse_scalar(source_label, first_val_raw, line_no, col)?
            };
            entries.push((first_key, first_val));
            while *pos < lines.len()
                && lines[*pos].indent == map_indent
                && !is_seq_marker(&lines[*pos].text)
            {
                let next_no = lines[*pos].line_no;
                let next_text = lines[*pos].text.clone();
                let next_col = map_indent + 1;
                let Some((k, v_raw)) = split_key_value(&next_text) else {
                    return Err(format!(
                        "{source_label}:{next_no}:{next_col}: expected 'key: value' inside mapping."
                    ));
                };
                check_duplicate_key(&mut seen, &k, source_label, next_no, next_col)?;
                *pos += 1;
                let v = if v_raw.is_empty() {
                    parse_optional_child(source_label, lines, pos, map_indent, depth)?
                } else {
                    parse_scalar(source_label, v_raw, next_no, next_col)?
                };
                entries.push((k, v));
            }
            items.push(Value::Object(entries));
        } else {
            items.push(parse_scalar(source_label, rest, line_no, col)?);
        }
    }
    Ok(Value::Array(items))
}

fn parse_mapping(
    source_label: &str,
    lines: &[YamlLine],
    pos: &mut usize,
    map_indent: usize,
    depth: usize,
) -> Result<Value, String> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    while *pos < lines.len()
        && lines[*pos].indent == map_indent
        && !is_seq_marker(&lines[*pos].text)
    {
        let line_no = lines[*pos].line_no;
        let line_text = lines[*pos].text.clone();
        let col = map_indent + 1;
        let Some((key, val_raw)) = split_key_value(&line_text) else {
            return Err(format!(
                "{source_label}:{line_no}:{col}: expected 'key: value' mapping entry."
            ));
        };
        check_duplicate_key(&mut seen, &key, source_label, line_no, col)?;
        *pos += 1;
        let value = if val_raw.is_empty() {
            parse_optional_child(source_label, lines, pos, map_indent, depth)?
        } else {
            parse_scalar(source_label, val_raw, line_no, col)?
        };
        entries.push((key, value));
    }
    Ok(Value::Object(entries))
}

fn parse_optional_child(
    source_label: &str,
    lines: &[YamlLine],
    pos: &mut usize,
    parent_indent: usize,
    depth: usize,
) -> Result<Value, String> {
    if *pos < lines.len() {
        let next_indent = lines[*pos].indent;
        if next_indent > parent_indent
            || (next_indent == parent_indent && is_seq_marker(&lines[*pos].text))
        {
            return parse_block(source_label, lines, pos, next_indent, depth);
        }
    }
    Ok(Value::Null)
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
        let key = unescape_double_quoted(&s[1..close]).ok()?;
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
                return Some((s[1..i].replace("''", "'"), rest.trim()));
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

fn parse_inline_array(
    source_label: &str,
    inner: &str,
    line_no: usize,
    col: usize,
) -> Result<Value, String> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_double {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            current.push(ch);
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    if let Some(next_q) = chars.next() {
                        current.push(next_q);
                    }
                } else {
                    in_single = false;
                }
            }
        } else {
            match ch {
                '"' => {
                    in_double = true;
                    current.push(ch);
                }
                '\'' => {
                    in_single = true;
                    current.push(ch);
                }
                '{' | '[' => {
                    return Err(format!(
                        "{source_label}:{line_no}:{col}: nested inline collections are forbidden in SRX-YAML-1."
                    ));
                }
                ',' => {
                    let elem = current.trim();
                    if elem.is_empty() {
                        return Err(format!(
                            "{source_label}:{line_no}:{col}: empty element inside inline array."
                        ));
                    }
                    items.push(parse_scalar(source_label, elem, line_no, col)?);
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
    }
    if in_double || in_single {
        return Err(format!(
            "{source_label}:{line_no}:{col}: unterminated quote inside inline array."
        ));
    }
    let last = current.trim();
    if last.is_empty() {
        return Err(format!(
            "{source_label}:{line_no}:{col}: trailing comma inside inline array."
        ));
    }
    items.push(parse_scalar(source_label, last, line_no, col)?);
    Ok(Value::Array(items))
}

fn parse_scalar(
    source_label: &str,
    raw: &str,
    line_no: usize,
    col: usize,
) -> Result<Value, String> {
    let trimmed = raw.trim();
    if trimmed == "[]" {
        return Ok(Value::Array(Vec::new()));
    }
    if trimmed == "{}" {
        return Ok(Value::Object(Vec::new()));
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return parse_inline_array(source_label, &trimmed[1..trimmed.len() - 1], line_no, col);
    }
    if trimmed.starts_with('&') || trimmed.starts_with('*') {
        return Err(format!(
            "{source_label}:{line_no}:{col}: YAML anchors and aliases are forbidden in SRX-YAML-1."
        ));
    }
    if matches!(trimmed, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
        return Err(format!(
            "{source_label}:{line_no}:{col}: YAML block scalars ('|' or '>') are forbidden in SRX-YAML-1."
        ));
    }
    if trimmed.starts_with('{') {
        return Err(format!(
            "{source_label}:{line_no}:{col}: non-empty flow mappings are forbidden in SRX-YAML-1."
        ));
    }
    if trimmed.starts_with('"') {
        if !trimmed.ends_with('"') || trimmed.len() < 2 {
            return Err(format!(
                "{source_label}:{line_no}:{col}: malformed double-quoted string."
            ));
        }
        let s = unescape_double_quoted(&trimmed[1..trimmed.len() - 1])
            .map_err(|e| format!("{source_label}:{line_no}:{col}: {e}"))?;
        return Ok(Value::String(s));
    }
    if trimmed.starts_with('\'') {
        let bytes = trimmed.as_bytes();
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                if i == bytes.len() - 1 {
                    return Ok(Value::String(trimmed[1..i].replace("''", "'")));
                }
                return Err(format!(
                    "{source_label}:{line_no}:{col}: malformed single-quoted string."
                ));
            }
            i += 1;
        }
        return Err(format!(
            "{source_label}:{line_no}:{col}: malformed single-quoted string."
        ));
    }
    match trimmed {
        "null" | "Null" | "NULL" | "~" => return Ok(Value::Null),
        "true" | "True" | "TRUE" => return Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(Value::Bool(false)),
        _ => {}
    }
    let clean_int = trimmed == "0"
        || (!trimmed.starts_with('0') && !trimmed.starts_with("-0") && !trimmed.starts_with('+'));
    if clean_int && let Ok(n) = trimmed.parse::<i64>() {
        return Ok(Value::Int(n));
    }
    Ok(Value::String(trimmed.to_owned()))
}

fn unescape_double_quoted(inner: &str) -> Result<String, String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Err("unescaped quote inside double-quoted string.".to_owned());
        }
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err("trailing backslash in double-quoted string.".to_owned());
        };
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            other => return Err(format!("unsupported escape sequence '\\{other}'.")),
        }
    }
    Ok(out)
}

pub fn json_escape_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Minimal strict JSON parser for reading `contracts.json` (ratchet baseline) and coverage JSONL.
pub fn parse_json(input: &str) -> Result<Value, String> {
    if (input.len() as u64) > 2 * 1024 * 1024 {
        return Err("JSON input exceeds 2 MiB limit.".to_owned());
    }
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("unexpected trailing JSON byte at offset {}", p.pos));
    }
    Ok(v)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_YAML_DEPTH {
            return Err("JSON nesting depth exceeded.".to_owned());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b't') => self.expect_lit(b"true", Value::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", Value::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(b) => Err(format!(
                "unexpected JSON char '{}' at offset {}",
                b as char, self.pos
            )),
            None => Err("unexpected end of JSON input".to_owned()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: Value) -> Result<Value, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bytes
                        .get(self.pos)
                        .copied()
                        .ok_or_else(|| "truncated JSON escape".to_owned())?;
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
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| "truncated \\u escape".to_owned())?;
                            let hex_s = std::str::from_utf8(hex)
                                .map_err(|_| "invalid \\u hex".to_owned())?;
                            let code = u32::from_str_radix(hex_s, 16)
                                .map_err(|_| "invalid \\u hex digits".to_owned())?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| "invalid Unicode scalar in \\u escape".to_owned())?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        _ => return Err(format!("unsupported JSON escape at offset {}", self.pos)),
                    }
                }
                b if b < 0x20 => {
                    return Err(format!(
                        "unescaped control byte 0x{b:02x} in JSON string at offset {}",
                        self.pos - 1
                    ));
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                        && self.bytes[self.pos] >= 0x20
                    {
                        self.pos += 1;
                    }
                    let s = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                    out.push_str(s);
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_int(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 integer".to_owned())?;
        let n = s
            .parse::<i64>()
            .map_err(|_| format!("invalid integer '{s}' at offset {start}"))?;
        Ok(Value::Int(n))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, String> {
        self.pos += 1;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(entries));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            if !seen.insert(k.clone()) {
                return Err(format!("duplicate JSON key '{k}'"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            let v = self.parse_value(depth)?;
            entries.push((k, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(entries));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Value, is_bidi_control, parse_json, parse_yaml};

    #[test]
    fn yaml_rejects_unescaped_quotes_trailing_commas_and_invisible_tags() {
        assert!(parse_yaml("test.yaml", "a: \"foo\" \"bar\"").is_err());
        assert!(parse_yaml("test.yaml", "a: [one, ]").is_err());
        assert!(parse_yaml("test.yaml", "a: ok\u{E0001}").is_err());
        assert!(parse_yaml("test.yaml", "a: ok\u{200B}").is_err());
        assert!(parse_yaml("test.yaml", "a: ok\u{FE0F}").is_err());
        assert!(is_bidi_control('\u{E0001}'));
        assert!(is_bidi_control('\u{200B}'));

        let parsed = parse_yaml("test.yaml", "a: ['it''s, ok', 'two']");
        assert_eq!(
            parsed,
            Ok(Value::Object(vec![(
                "a".to_owned(),
                Value::Array(vec![
                    Value::String("it's, ok".to_owned()),
                    Value::String("two".to_owned()),
                ])
            )]))
        );
    }

    #[test]
    fn json_rejects_unescaped_controls_and_decodes_bf_escapes() {
        assert!(parse_json("{\"a\":\"bad\nline\"}").is_err());
        assert!(parse_json("{\"a\":\"bad\tline\"}").is_err());
        assert_eq!(
            parse_json("{\"a\":\"x\\by\\fz\"}"),
            Ok(Value::Object(vec![(
                "a".to_owned(),
                Value::String("x\u{08}y\u{0C}z".to_owned()),
            )]))
        );
    }
}
