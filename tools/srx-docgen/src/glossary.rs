use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

const DEFAULT_BANNED_TERMS: &[&str] = &["utilize", "leverage", "ensure"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteGlossary {
    pub banned_terms: Vec<String>,
    pub replacements: HashMap<String, String>,
}

impl Default for SteGlossary {
    fn default() -> Self {
        Self {
            banned_terms: DEFAULT_BANNED_TERMS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            replacements: HashMap::new(),
        }
    }
}

pub fn load_glossary(root: &Path) -> Result<SteGlossary, String> {
    let srx_dir = root.join(".srx");
    if let Ok(meta) = fs::symlink_metadata(&srx_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err("refusing symlink or non-directory .srx".to_owned());
    }
    let path = srx_dir.join("ste-glossary.toml");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(SteGlossary::default()),
        Err(e) => return Err(format!("failed to stat .srx/ste-glossary.toml: {e}")),
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err("refusing symlink or non-regular .srx/ste-glossary.toml".to_owned());
        }
        Ok(_) => {}
    }
    let text = crate::read_regular_utf8_capped(&path, crate::MAX_DOC_FILE_BYTES)
        .map_err(|e| format!("failed to read .srx/ste-glossary.toml: {e}"))?;
    parse_glossary_toml(&text)
}

pub fn parse_glossary_toml(text: &str) -> Result<SteGlossary, String> {
    let mut banned_terms = Vec::new();
    let mut seen_terms = HashSet::new();
    let mut replacements = HashMap::new();

    let mut in_banned_array = false;
    let mut in_replacement_block = false;
    let mut pending_forbidden: Option<String> = None;
    let mut pending_replacement: Option<String> = None;

    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if in_banned_array {
            if let Some(close_pos) = find_unquoted_char(line, ']') {
                let before = line[..close_pos].trim();
                let after = line[close_pos + 1..].trim();
                if !after.is_empty() {
                    return Err(format!(
                        "line {line_no}: unexpected trailing tokens after `]`: `{after}`"
                    ));
                }
                if !before.is_empty() {
                    parse_string_items(before, line_no, &mut banned_terms, &mut seen_terms)?;
                }
                in_banned_array = false;
            } else {
                parse_string_items(line, line_no, &mut banned_terms, &mut seen_terms)?;
            }
            continue;
        }

        if line == "[[preferred_replacements]]" {
            flush_replacement(
                &mut pending_forbidden,
                &mut pending_replacement,
                &mut replacements,
            );
            in_replacement_block = true;
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            flush_replacement(
                &mut pending_forbidden,
                &mut pending_replacement,
                &mut replacements,
            );
            in_replacement_block = false;
            continue;
        }

        if in_replacement_block {
            if let Some((key, val)) = split_kv(line) {
                match key {
                    "forbidden" => {
                        let parsed = parse_quoted_string(val, line_no)?;
                        pending_forbidden = Some(parsed.to_lowercase());
                    }
                    "replacement" => {
                        let parsed = parse_quoted_string(val, line_no)?;
                        pending_replacement = Some(parsed);
                    }
                    _ => {}
                }
            }
            continue;
        }

        if let Some((key, val)) = split_kv(line)
            && key == "banned_terms"
        {
            let trimmed = val.trim();
            if !trimmed.starts_with('[') {
                return Err(format!("line {line_no}: banned_terms must be an array"));
            }
            let inner = &trimmed[1..];
            if let Some(close_pos) = find_unquoted_char(inner, ']') {
                let after = inner[close_pos + 1..].trim();
                if !after.is_empty() {
                    return Err(format!(
                        "line {line_no}: unexpected trailing tokens after `]`: `{after}`"
                    ));
                }
                let items = inner[..close_pos].trim();
                if !items.is_empty() {
                    parse_string_items(items, line_no, &mut banned_terms, &mut seen_terms)?;
                }
            } else {
                let items = inner.trim();
                if !items.is_empty() {
                    parse_string_items(items, line_no, &mut banned_terms, &mut seen_terms)?;
                }
                in_banned_array = true;
            }
        }
    }

    if in_banned_array {
        return Err("unclosed banned_terms array in .srx/ste-glossary.toml".to_owned());
    }

    flush_replacement(
        &mut pending_forbidden,
        &mut pending_replacement,
        &mut replacements,
    );

    if banned_terms.is_empty() {
        for term in DEFAULT_BANNED_TERMS {
            if seen_terms.insert((*term).to_owned()) {
                banned_terms.push((*term).to_owned());
            }
        }
    }

    Ok(SteGlossary {
        banned_terms,
        replacements,
    })
}

fn flush_replacement(
    forbidden: &mut Option<String>,
    replacement: &mut Option<String>,
    out: &mut HashMap<String, String>,
) {
    if let (Some(f), Some(r)) = (forbidden.take(), replacement.take())
        && !f.is_empty()
        && !r.is_empty()
    {
        out.insert(f, r);
    } else {
        *forbidden = None;
        *replacement = None;
    }
}

fn split_kv(line: &str) -> Option<(&str, &str)> {
    let eq = line.find('=')?;
    let key = line[..eq].trim();
    let val = line[eq + 1..].trim();
    Some((key, val))
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn find_unquoted_char(s: &str, target: char) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            c if !in_quotes && c == target => return Some(idx),
            _ => {}
        }
    }
    None
}

fn split_unquoted_commas(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                parts.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&raw[start..]);
    parts
}

fn parse_string_items(
    raw: &str,
    line_no: usize,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) -> Result<(), String> {
    for part in split_unquoted_commas(raw) {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let value = parse_quoted_string(item, line_no)?.to_lowercase();
        if !value.is_empty() && seen.insert(value.clone()) {
            out.push(value);
        }
    }
    Ok(())
}

pub(crate) fn parse_quoted_string(raw: &str, line_no: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || !trimmed.starts_with('"') || !trimmed.ends_with('"') {
        return Err(format!(
            "line {line_no}: expected double-quoted string, found `{trimmed}`"
        ));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Err(format!("line {line_no}: unescaped quote inside string"));
        }
        if ch == '\0' || (ch.is_control() && ch != '\t') {
            return Err(format!(
                "line {line_no}: control character not allowed inside glossary string"
            ));
        }
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(format!(
                        "line {line_no}: unsupported escape sequence `\\{other}`"
                    ));
                }
                None => return Err(format!("line {line_no}: trailing backslash in string")),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bom_and_quoted_brackets_or_commas_in_banned_terms() {
        let toml = "\u{FEFF}banned_terms = [\"foo, bar\", \"baz]qux\"]\n";
        let g = parse_glossary_toml(toml);
        assert!(g.is_ok(), "unexpected error: {g:?}");
        if let Ok(g) = g {
            assert_eq!(g.banned_terms, vec!["foo, bar", "baz]qux"]);
        }
    }

    #[test]
    fn rejects_unescaped_quotes_and_trailing_tokens_after_array() {
        assert!(parse_glossary_toml("banned_terms = [\"a\" \"b\"]\n").is_err());
        assert!(parse_glossary_toml("banned_terms = [\"a\"] trailing\n").is_err());
        assert!(parse_glossary_toml("banned_terms = [\"bad\0term\"]\n").is_err());
    }
}
