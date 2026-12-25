//! Pure-Rust line-by-line syntax highlighter for the `srx-web` read-only code viewer.
//!
//! Emits strictly HTML-escaped `<span class="tok-*">` markup with zero external dependencies,
//! zero JS, and `#![forbid(unsafe_code)]`.

#[cfg(not(target_arch = "wasm32"))]
use crate::ui::html_escape;

#[cfg(target_arch = "wasm32")]
fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Maximum line length in bytes tokenized by [`highlight_line`]; longer lines fall back to escaped plain text.
pub const MAX_HIGHLIGHT_LINE_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Rust,
    Shulni,
    TomlYaml,
    Json,
    Markdown,
    Cedar,
    Shell,
    Plain,
}

fn is_trojan_or_hidden_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    ) || (ch.is_control() && ch != '\t')
}

fn safe_html_escape(input: &str) -> String {
    if !input.chars().any(is_trojan_or_hidden_char) {
        return html_escape(input);
    }
    let mut scrubbed = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_trojan_or_hidden_char(ch) {
            let code = ch as u32;
            scrubbed.push_str(&format!("\\u{{{code:04X}}}"));
        } else {
            scrubbed.push(ch);
        }
    }
    html_escape(&scrubbed)
}

fn detect_lang(rel_path: &str) -> Lang {
    let lower = rel_path.trim().to_ascii_lowercase();
    if lower.ends_with(".rs") {
        Lang::Rust
    } else if lower.ends_with(".sn") {
        Lang::Shulni
    } else if lower.ends_with(".toml") || lower.ends_with(".yaml") || lower.ends_with(".yml") {
        Lang::TomlYaml
    } else if lower.ends_with(".json") || lower.ends_with(".jsonl") {
        Lang::Json
    } else if lower.ends_with(".md") || lower.ends_with(".markdown") {
        Lang::Markdown
    } else if lower.ends_with(".cedar") {
        Lang::Cedar
    } else if lower.ends_with(".sh") || lower.ends_with(".bash") || lower.ends_with(".zsh") {
        Lang::Shell
    } else {
        Lang::Plain
    }
}

fn push_span(out: &mut String, cls: &str, text: &str) {
    out.push_str("<span class=\"");
    out.push_str(cls);
    out.push_str("\">");
    out.push_str(&safe_html_escape(text));
    out.push_str("</span>");
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_rust_keyword(word: &str) -> bool {
    matches!(
        word,
        "fn" | "pub"
            | "struct"
            | "enum"
            | "impl"
            | "trait"
            | "let"
            | "mut"
            | "const"
            | "static"
            | "use"
            | "mod"
            | "match"
            | "if"
            | "else"
            | "for"
            | "while"
            | "loop"
            | "return"
            | "async"
            | "await"
            | "where"
            | "type"
            | "ref"
            | "move"
            | "in"
            | "as"
            | "crate"
            | "self"
            | "Self"
            | "super"
            | "unsafe"
            | "extern"
            | "true"
            | "false"
            | "break"
            | "continue"
            | "dyn"
    )
}

fn is_cedar_keyword(word: &str) -> bool {
    matches!(
        word,
        "permit"
            | "forbid"
            | "when"
            | "unless"
            | "principal"
            | "action"
            | "resource"
            | "in"
            | "is"
            | "has"
            | "like"
            | "if"
            | "then"
            | "else"
            | "true"
            | "false"
            | "context"
    )
}

fn is_shell_keyword(word: &str) -> bool {
    matches!(
        word,
        "if" | "then"
            | "else"
            | "elif"
            | "fi"
            | "for"
            | "in"
            | "do"
            | "done"
            | "while"
            | "case"
            | "esac"
            | "function"
            | "return"
            | "exit"
            | "export"
            | "local"
            | "set"
            | "true"
            | "false"
    )
}

fn consume_quoted(line: &str, mut i: usize, quote: u8) -> usize {
    let bytes = line.as_bytes();
    i += 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let ch_len = line[i + 1..].chars().next().map_or(1, char::len_utf8);
            i += 1 + ch_len;
            continue;
        }
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
        if b == quote {
            break;
        }
    }
    i
}

fn consume_single_quoted_literal(line: &str, mut i: usize) -> usize {
    let bytes = line.as_bytes();
    i += 1;
    while i < bytes.len() {
        let b = bytes[i];
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
        if b == b'\'' {
            break;
        }
    }
    i
}

fn consume_number(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn highlight_rust_or_cedar(line: &str, is_cedar: bool) -> String {
    let bytes = line.as_bytes();
    let trimmed = line.trim_start();
    if !is_cedar && (trimmed.starts_with("#[") || trimmed.starts_with("#![")) {
        let mut out = String::with_capacity(line.len() + 32);
        let indent = line.len() - trimmed.len();
        out.push_str(&safe_html_escape(&line[..indent]));
        push_span(&mut out, "tok-prop", trimmed);
        return out;
    }

    let mut out = String::with_capacity(line.len() + 32);
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            push_span(&mut out, "tok-cmt", &line[i..]);
            break;
        }
        if b == b'"' {
            let end = consume_quoted(line, i, b'"');
            push_span(&mut out, "tok-str", &line[i..end]);
            i = end;
            continue;
        }
        if b == b'\'' && !is_cedar {
            // Distinguish char literal `'a'` / `'\n'` / `'é'` from lifetime `'a`.
            let rest = &line[i + 1..];
            let char_len = if let Some(after_esc) = rest.strip_prefix('\\') {
                after_esc.chars().next().and_then(|c| {
                    let next_idx = 1 + c.len_utf8();
                    (rest.as_bytes().get(next_idx) == Some(&b'\'')).then_some(next_idx + 2)
                })
            } else {
                rest.chars().next().and_then(|c| {
                    let next_idx = c.len_utf8();
                    (rest.as_bytes().get(next_idx) == Some(&b'\'')).then_some(next_idx + 2)
                })
            };
            if let Some(len) = char_len {
                push_span(&mut out, "tok-str", &line[i..i + len]);
                i += len;
                continue;
            }
        }
        if b.is_ascii_digit() {
            let end = consume_number(bytes, i);
            push_span(&mut out, "tok-num", &line[i..end]);
            i = end;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let word = &line[start..i];
            if !is_cedar && i < bytes.len() && bytes[i] == b'!' {
                i += 1;
                push_span(&mut out, "tok-fn", &line[start..i]);
                continue;
            }
            let is_kw = if is_cedar {
                is_cedar_keyword(word)
            } else {
                is_rust_keyword(word)
            };
            if is_kw {
                push_span(&mut out, "tok-kw", word);
            } else if i < bytes.len() && bytes[i] == b'(' {
                push_span(&mut out, "tok-fn", word);
            } else if word.as_bytes().first().is_some_and(u8::is_ascii_uppercase) {
                push_span(&mut out, "tok-ty", word);
            } else {
                out.push_str(&safe_html_escape(word));
            }
            continue;
        }
        if matches!(
            b,
            b'=' | b':' | b'+' | b'-' | b'*' | b'/' | b'!' | b'<' | b'>' | b'&' | b'|' | b'?'
        ) {
            let start = i;
            i += 1;
            push_span(&mut out, "tok-op", &line[start..i]);
            continue;
        }
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&safe_html_escape(&line[i..i + ch_len]));
        i += ch_len;
    }
    out
}

fn highlight_inline_values(line: &str, start_offset: usize, allow_single_quote: bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len() + 24);
    let mut i = start_offset;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            push_span(&mut out, "tok-cmt", &line[i..]);
            break;
        }
        if b == b'"' || (allow_single_quote && b == b'\'') {
            let end = consume_quoted(line, i, b);
            push_span(&mut out, "tok-str", &line[i..end]);
            i = end;
            continue;
        }
        if b.is_ascii_digit() {
            let prev_is_ident = i > start_offset && is_ident_cont(bytes[i - 1]);
            if !prev_is_ident {
                let end = consume_number(bytes, i);
                push_span(&mut out, "tok-num", &line[i..end]);
                i = end;
                continue;
            }
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let word = &line[start..i];
            if matches!(word, "true" | "false" | "null") {
                push_span(&mut out, "tok-kw", word);
            } else {
                out.push_str(&safe_html_escape(word));
            }
            continue;
        }
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&safe_html_escape(&line[i..i + ch_len]));
        i += ch_len;
    }
    out
}

fn highlight_toml_yaml(line: &str) -> String {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    let indent = safe_html_escape(&line[..indent_len]);
    if trimmed.starts_with('#') {
        let mut out = indent;
        push_span(&mut out, "tok-cmt", trimmed);
        return out;
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let mut out = indent;
        push_span(&mut out, "tok-ty", trimmed);
        return out;
    }
    if let Some(pos) = find_unquoted_kv_sep(trimmed) {
        let mut out = indent;
        let (key, rest) = trimmed.split_at(pos);
        push_span(&mut out, "tok-prop", key);
        let sep_len = 1;
        push_span(&mut out, "tok-op", &rest[..sep_len]);
        out.push_str(&highlight_inline_values(rest, sep_len, true));
        return out;
    }
    let mut out = indent;
    out.push_str(&highlight_inline_values(trimmed, 0, true));
    out
}

fn find_unquoted_kv_sep(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if q == b'"' && b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            continue;
        }
        if b == b'#' {
            return None;
        }
        if b == b'=' {
            return if idx > 0 { Some(idx) } else { None };
        }
        if b == b':' {
            let next_ok = bytes
                .get(idx + 1)
                .is_none_or(|nb| *nb == b' ' || *nb == b'\t');
            return if idx > 0 && next_ok { Some(idx) } else { None };
        }
    }
    None
}

fn highlight_json(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len() + 32);
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let end = consume_quoted(line, i, b'"');
            let mut look = end;
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            if look < bytes.len() && bytes[look] == b':' {
                push_span(&mut out, "tok-prop", &line[i..end]);
            } else {
                push_span(&mut out, "tok-str", &line[i..end]);
            }
            i = end;
            continue;
        }
        if b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) || b.is_ascii_digit() {
            let start = i;
            if b == b'-' {
                i += 1;
            }
            let end = consume_number(bytes, i);
            push_span(&mut out, "tok-num", &line[start..end]);
            i = end;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let word = &line[start..i];
            if matches!(word, "true" | "false" | "null") {
                push_span(&mut out, "tok-kw", word);
            } else {
                out.push_str(&safe_html_escape(word));
            }
            continue;
        }
        if b == b':' {
            push_span(&mut out, "tok-op", ":");
            i += 1;
            continue;
        }
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&safe_html_escape(&line[i..i + ch_len]));
        i += ch_len;
    }
    out
}

fn highlight_markdown(line: &str) -> String {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    if trimmed.starts_with('#') {
        let mut out = safe_html_escape(&line[..indent_len]);
        push_span(&mut out, "tok-kw", trimmed);
        return out;
    }
    if trimmed.starts_with("```") {
        let mut out = safe_html_escape(&line[..indent_len]);
        push_span(&mut out, "tok-cmt", trimmed);
        return out;
    }
    let mut out = safe_html_escape(&line[..indent_len]);
    let mut rest = trimmed;
    if let Some(after) = rest
        .strip_prefix("- ")
        .or_else(|| rest.strip_prefix("* "))
        .or_else(|| rest.strip_prefix("> "))
    {
        let marker = &rest[..rest.len() - after.len()];
        push_span(&mut out, "tok-op", marker);
        rest = after;
    }
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'`' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            push_span(&mut out, "tok-str", &rest[start..i]);
            continue;
        }
        if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'*') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
                push_span(&mut out, "tok-ty", &rest[start..i]);
                continue;
            }
            out.push_str(&safe_html_escape(&rest[start..]));
            break;
        }
        let ch_len = rest[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&safe_html_escape(&rest[i..i + ch_len]));
        i += ch_len;
    }
    out
}

fn highlight_shell(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len() + 24);
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            push_span(&mut out, "tok-cmt", &line[i..]);
            break;
        }
        if b == b'"' || b == b'\'' {
            let end = if b == b'\'' {
                consume_single_quoted_literal(line, i)
            } else {
                consume_quoted(line, i, b)
            };
            push_span(&mut out, "tok-str", &line[i..end]);
            i = end;
            continue;
        }
        if b == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (is_ident_cont(bytes[i]) || bytes[i] == b'{' || bytes[i] == b'}')
            {
                i += 1;
            }
            push_span(&mut out, "tok-prop", &line[start..i]);
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let word = &line[start..i];
            if is_shell_keyword(word) {
                push_span(&mut out, "tok-kw", word);
            } else {
                out.push_str(&safe_html_escape(word));
            }
            continue;
        }
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&safe_html_escape(&line[i..i + ch_len]));
        i += ch_len;
    }
    out
}

fn is_shulni_keyword(word: &str) -> bool {
    matches!(
        word,
        "pub"
            | "use"
            | "as"
            | "const"
            | "struct"
            | "enum"
            | "interface"
            | "impl"
            | "extern"
            | "fn"
            | "let"
            | "mut"
            | "in"
            | "if"
            | "else"
            | "match"
            | "for"
            | "while"
            | "loop"
            | "return"
            | "break"
            | "continue"
            | "requires"
            | "ensures"
            | "true"
            | "false"
    )
}

fn is_shulni_effect(word: &str) -> bool {
    matches!(
        word,
        "Alloc" | "BlockFfi" | "Entropy" | "Io" | "PqcKem" | "PqcSign" | "Task" | "Timer"
    )
}

fn is_shulni_type(word: &str) -> bool {
    matches!(
        word,
        "U8" | "U16"
            | "U32"
            | "U64"
            | "I8"
            | "I16"
            | "I32"
            | "I64"
            | "F32"
            | "F64"
            | "Bool"
            | "Unit"
            | "Str"
            | "Bytes"
            | "Option"
            | "Result"
            | "Handle"
            | "Secret"
            | "ArenaSlice"
            | "LockGuard"
    )
}

fn highlight_shulni(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len() + 32);
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let cls = if bytes.get(i + 2) == Some(&b'/') || bytes.get(i + 2) == Some(&b'!') {
                "tok-doc"
            } else {
                "tok-cmt"
            };
            push_span(&mut out, cls, &line[i..]);
            break;
        }
        if b == b'@' && bytes.get(i + 1).is_some_and(|c| is_ident_start(*c)) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            push_span(&mut out, "tok-attr", &line[start..i]);
            continue;
        }
        if b == b'"' {
            let end = consume_quoted(line, i, b'"');
            push_span(&mut out, "tok-str", &line[i..end]);
            i = end;
            continue;
        }
        if b.is_ascii_digit() {
            let end = consume_number(bytes, i);
            push_span(&mut out, "tok-num", &line[i..end]);
            i = end;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let word = &line[start..i];
            if is_shulni_keyword(word) {
                push_span(&mut out, "tok-kw", word);
            } else if is_shulni_effect(word) {
                push_span(&mut out, "tok-tag", word);
            } else if bytes.get(i) == Some(&b'(') {
                push_span(&mut out, "tok-fn", word);
            } else if is_shulni_type(word)
                || word.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
            {
                push_span(&mut out, "tok-ty", word);
            } else {
                out.push_str(&safe_html_escape(word));
            }
            continue;
        }
        if matches!(
            b,
            b'=' | b':' | b'+' | b'-' | b'*' | b'/' | b'!' | b'<' | b'>' | b'&' | b'|' | b'?'
        ) {
            let start = i;
            i += 1;
            push_span(&mut out, "tok-op", &line[start..i]);
            continue;
        }
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&safe_html_escape(&line[i..i + ch_len]));
        i += ch_len;
    }
    out
}

/// Highlights one source line as safe HTML-escaped `<span class="tok-*">` markup.
pub fn highlight_line(rel_path: &str, line: &str) -> String {
    if line.len() > MAX_HIGHLIGHT_LINE_BYTES {
        return safe_html_escape(line);
    }
    match detect_lang(rel_path) {
        Lang::Rust => highlight_rust_or_cedar(line, false),
        Lang::Shulni => highlight_shulni(line),
        Lang::Cedar => highlight_rust_or_cedar(line, true),
        Lang::TomlYaml => highlight_toml_yaml(line),
        Lang::Json => highlight_json(line),
        Lang::Markdown => highlight_markdown(line),
        Lang::Shell => highlight_shell(line),
        Lang::Plain => safe_html_escape(line),
    }
}

#[cfg(test)]
mod tests {
    use super::highlight_line;

    #[test]
    fn highlights_rust_tokens_and_comments() {
        let out = highlight_line("src/lib.rs", "pub fn hello() -> usize { 42 } // note");
        assert!(out.contains("<span class=\"tok-kw\">pub</span>"));
        assert!(out.contains("<span class=\"tok-kw\">fn</span>"));
        assert!(out.contains("<span class=\"tok-fn\">hello</span>"));
        assert!(out.contains("<span class=\"tok-num\">42</span>"));
        assert!(out.contains("<span class=\"tok-cmt\">// note</span>"));
    }

    #[test]
    fn highlights_toml_sections_and_keys() {
        assert!(
            highlight_line("Cargo.toml", "[package]")
                .contains("<span class=\"tok-ty\">[package]</span>")
        );
        let kv = highlight_line("Cargo.toml", "name = \"srx-web\"");
        assert!(kv.contains("<span class=\"tok-prop\">name </span>"));
        assert!(kv.contains("<span class=\"tok-str\">&quot;srx-web&quot;</span>"));
    }

    #[test]
    fn highlights_markdown_headings_and_code() {
        let h = highlight_line("README.md", "# Title");
        assert!(h.contains("<span class=\"tok-kw\"># Title</span>"));
        let c = highlight_line("README.md", "- run `cargo test`");
        assert!(c.contains("<span class=\"tok-str\">`cargo test`</span>"));
    }

    #[test]
    fn highlights_shulni_effects_contracts_and_attributes() {
        let line = "@crypto_leaf pub fn seal(k: Secret<U32>, h: Handle<U8>) -> U32 ! {Io} requires k != 0 ensures true // ok";
        let out = highlight_line("wave3/pn_core/src/overlay.sn", line);
        assert!(out.contains("<span class=\"tok-attr\">@crypto_leaf</span>"));
        assert!(out.contains("<span class=\"tok-kw\">pub</span>"));
        assert!(out.contains("<span class=\"tok-kw\">requires</span>"));
        assert!(out.contains("<span class=\"tok-kw\">ensures</span>"));
        assert!(out.contains("<span class=\"tok-tag\">Io</span>"));
        assert!(out.contains("<span class=\"tok-ty\">Secret</span>"));
        assert!(out.contains("<span class=\"tok-ty\">Handle</span>"));
        assert!(out.contains("<span class=\"tok-fn\">seal</span>"));
        assert!(out.contains("<span class=\"tok-cmt\">// ok</span>"));

        let doc = highlight_line("main.sn", "let msg: Str = \"héllo\" /// doc");
        assert!(doc.contains("<span class=\"tok-str\">&quot;héllo&quot;</span>"));
        assert!(doc.contains("<span class=\"tok-doc\">/// doc</span>"));
    }

    #[test]
    fn escapes_html_xss_payloads_across_languages() {
        for path in [
            "src/lib.rs",
            "wave3/pn_core/src/overlay.sn",
            "Cargo.toml",
            "README.md",
            "plain.txt",
        ] {
            let out = highlight_line(path, "<script>alert(1)</script>");
            assert!(
                !out.contains("<script>"),
                "raw script tag leaked for {path}"
            );
            assert!(
                out.contains("&lt;"),
                "missing escaped '<' for {path}: {out}"
            );
            assert!(
                out.contains("&gt;"),
                "missing escaped '>' for {path}: {out}"
            );
        }
    }

    #[test]
    fn neutralizes_trojan_source_bidi_handles_escaped_kv_utf8_chars_and_shell_quotes() {
        let bidi = highlight_line("src/lib.rs", "let x = \"\u{202E}ok\u{E0001}\";");
        assert!(!bidi.contains('\u{202E}'));
        assert!(!bidi.contains('\u{E0001}'));
        assert!(bidi.contains("\\u{202E}"));

        let kv = highlight_line("Cargo.toml", r#""a\"=b" = 42"#);
        assert!(kv.contains(r#"<span class="tok-prop">&quot;a\&quot;=b&quot; </span>"#));
        assert!(kv.contains("<span class=\"tok-num\">42</span>"));

        let utf8_char = highlight_line("src/lib.rs", "let c = 'é';");
        assert!(utf8_char.contains("<span class=\"tok-str\">&#39;é&#39;</span>"));

        let sh = highlight_line("run.sh", r#"echo 'foo\' && export X=1"#);
        assert!(sh.contains(r#"<span class="tok-str">&#39;foo\&#39;</span>"#));
        assert!(sh.contains("<span class=\"tok-kw\">export</span>"));
    }
}
