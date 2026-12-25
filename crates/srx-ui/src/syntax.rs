//! Pure-Rust bounded line syntax tokenizer mapped onto `srx-icons` `SyntaxTokens`.
//!
//! Enforces `INV-SURF-15` (`MAX_SYNTAX_LINE_BYTES = 4_096`) and returns sorted,
//! non-overlapping UTF-8 char-boundary byte ranges with zero external dependencies.

use srx_icons::theme::{Rgba8, SyntaxTokens};
use std::ops::Range;

/// Maximum line length in bytes tokenized; longer lines render as plain text (`INV-SURF-15`).
pub const MAX_SYNTAX_LINE_BYTES: usize = 4_096;

/// Semantic token role mapped onto the 20-role `SyntaxTokens` theme contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntaxRole {
    Keyword,
    KeywordControl,
    Function,
    TypeName,
    String,
    Number,
    Comment,
    CommentDoc,
    Operator,
    Property,
    Attribute,
    MacroCall,
    Tag,
}

impl SyntaxRole {
    /// Projects this token role onto a compiled [`SyntaxTokens`] palette.
    pub const fn color(self, syn: &SyntaxTokens) -> Rgba8 {
        match self {
            Self::Keyword => syn.keyword,
            Self::KeywordControl => syn.keyword_control,
            Self::Function => syn.function,
            Self::TypeName => syn.type_name,
            Self::String => syn.string,
            Self::Number => syn.number,
            Self::Comment => syn.comment,
            Self::CommentDoc => syn.comment_doc,
            Self::Operator => syn.operator,
            Self::Property => syn.property,
            Self::Attribute => syn.attribute,
            Self::MacroCall => syn.macro_call,
            Self::Tag => syn.tag,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Rust,
    Shulni,
    TomlYaml,
    Json,
    Markdown,
    Cedar,
    Shell,
    Script,
    Plain,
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
    } else if lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".py")
        || lower.ends_with(".swift")
        || lower.ends_with(".kt")
        || lower.ends_with(".go")
    {
        Lang::Script
    } else {
        Lang::Plain
    }
}

/// Tokenizes one line into sorted, non-overlapping UTF-8 byte ranges.
pub fn tokenize_line(rel_path: &str, line: &str) -> Vec<(Range<usize>, SyntaxRole)> {
    if line.is_empty() || line.len() > MAX_SYNTAX_LINE_BYTES {
        return Vec::new();
    }
    match detect_lang(rel_path) {
        Lang::Rust => lex_c_like(line, true, false),
        Lang::Shulni => lex_shulni_line(line),
        Lang::Cedar => lex_c_like(line, false, true),
        Lang::Script => lex_c_like(line, false, false),
        Lang::TomlYaml => lex_kv_line(line, true),
        Lang::Json => lex_json_line(line),
        Lang::Markdown => lex_markdown_line(line),
        Lang::Shell => lex_shell_line(line),
        Lang::Plain => Vec::new(),
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn consume_quoted(line: &str, mut i: usize, quote: u8) -> usize {
    let bytes = line.as_bytes();
    i += 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let step = line[i + 1..].chars().next().map_or(1, char::len_utf8);
            i += 1 + step;
            continue;
        }
        let step = line[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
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
        let step = line[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
        if b == b'\'' {
            break;
        }
    }
    i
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
            return (idx > 0).then_some(idx);
        }
        if b == b':' {
            let next_ok = bytes
                .get(idx + 1)
                .is_none_or(|nb| *nb == b' ' || *nb == b'\t');
            return (idx > 0 && next_ok).then_some(idx);
        }
    }
    None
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

fn is_control_kw(word: &str) -> bool {
    matches!(
        word,
        "if" | "else"
            | "match"
            | "for"
            | "while"
            | "loop"
            | "return"
            | "break"
            | "continue"
            | "async"
            | "await"
            | "then"
            | "elif"
            | "fi"
            | "case"
            | "when"
            | "unless"
    )
}

fn is_lang_kw(word: &str, is_rust: bool, is_cedar: bool) -> bool {
    if is_cedar {
        return matches!(
            word,
            "permit"
                | "forbid"
                | "principal"
                | "action"
                | "resource"
                | "in"
                | "is"
                | "has"
                | "like"
                | "true"
                | "false"
                | "context"
        );
    }
    if is_rust {
        return matches!(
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
                | "dyn"
        );
    }
    matches!(
        word,
        "fn" | "func"
            | "fun"
            | "def"
            | "class"
            | "struct"
            | "enum"
            | "interface"
            | "type"
            | "let"
            | "var"
            | "val"
            | "const"
            | "import"
            | "export"
            | "from"
            | "package"
            | "return"
            | "true"
            | "false"
            | "null"
            | "None"
            | "nil"
            | "self"
            | "this"
    )
}

fn lex_c_like(line: &str, is_rust: bool, is_cedar: bool) -> Vec<(Range<usize>, SyntaxRole)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if is_rust && (trimmed.starts_with("#[") || trimmed.starts_with("#![")) {
        out.push((indent..line.len(), SyntaxRole::Attribute));
        return out;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let role = if bytes.get(i + 2) == Some(&b'/') || bytes.get(i + 2) == Some(&b'!') {
                SyntaxRole::CommentDoc
            } else {
                SyntaxRole::Comment
            };
            out.push((i..line.len(), role));
            break;
        }
        if !is_rust && !is_cedar && b == b'#' && bytes.get(i + 1) != Some(&b'[') {
            out.push((i..line.len(), SyntaxRole::Comment));
            break;
        }
        if b == b'"' || (!is_rust && b == b'\'') {
            let end = consume_quoted(line, i, b);
            out.push((i..end, SyntaxRole::String));
            i = end;
            continue;
        }
        if is_rust && b == b'\'' {
            let rest = &line[i + 1..];
            let lit_len = if let Some(after_esc) = rest.strip_prefix('\\') {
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
            if let Some(len) = lit_len {
                out.push((i..i + len, SyntaxRole::String));
                i += len;
                continue;
            }
        }
        if (b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) || b.is_ascii_digit() {
            let start = i;
            if b == b'-' {
                i += 1;
            }
            let end = consume_number(bytes, i);
            out.push((start..end, SyntaxRole::Number));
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
            if is_rust && bytes.get(i) == Some(&b'!') && bytes.get(i + 1) != Some(&b'=') {
                i += 1;
                out.push((start..i, SyntaxRole::MacroCall));
                continue;
            }
            if is_control_kw(word) {
                out.push((start..i, SyntaxRole::KeywordControl));
            } else if is_lang_kw(word, is_rust, is_cedar) {
                out.push((start..i, SyntaxRole::Keyword));
            } else if bytes.get(i) == Some(&b'(') {
                out.push((start..i, SyntaxRole::Function));
            } else if word.as_bytes().first().is_some_and(u8::is_ascii_uppercase) {
                out.push((start..i, SyntaxRole::TypeName));
            }
            continue;
        }
        if matches!(
            b,
            b'=' | b':' | b'+' | b'-' | b'*' | b'/' | b'!' | b'<' | b'>' | b'&' | b'|' | b'?'
        ) {
            out.push((i..i + 1, SyntaxRole::Operator));
            i += 1;
            continue;
        }
        let step = line[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    out
}

fn lex_kv_line(line: &str, allow_single_quote: bool) -> Vec<(Range<usize>, SyntaxRole)> {
    let mut out = Vec::new();
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if trimmed.starts_with('#') {
        out.push((indent..line.len(), SyntaxRole::Comment));
        return out;
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        out.push((indent..line.len(), SyntaxRole::Tag));
        return out;
    }
    let mut val_start = indent;
    if let Some(sep_rel) = find_unquoted_kv_sep(trimmed) {
        let key_part = &trimmed[..sep_rel];
        if !key_part.trim().is_empty() {
            out.push((indent..indent + sep_rel, SyntaxRole::Property));
            out.push((indent + sep_rel..indent + sep_rel + 1, SyntaxRole::Operator));
            val_start = indent + sep_rel + 1;
        }
    }
    lex_inline_values(line, val_start, allow_single_quote, false, &mut out);
    out
}

fn is_shulni_kw(word: &str) -> bool {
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

fn lex_shulni_line(line: &str) -> Vec<(Range<usize>, SyntaxRole)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let role = if bytes.get(i + 2) == Some(&b'/') || bytes.get(i + 2) == Some(&b'!') {
                SyntaxRole::CommentDoc
            } else {
                SyntaxRole::Comment
            };
            out.push((i..line.len(), role));
            break;
        }
        if b == b'@' && bytes.get(i + 1).is_some_and(|c| is_ident_start(*c)) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            out.push((start..i, SyntaxRole::Attribute));
            continue;
        }
        if b == b'"' {
            let end = consume_quoted(line, i, b'"');
            out.push((i..end, SyntaxRole::String));
            i = end;
            continue;
        }
        if (b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) || b.is_ascii_digit() {
            let start = i;
            if b == b'-' {
                i += 1;
            }
            let end = consume_number(bytes, i);
            out.push((start..end, SyntaxRole::Number));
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
            if is_control_kw(word) {
                out.push((start..i, SyntaxRole::KeywordControl));
            } else if is_shulni_kw(word) {
                out.push((start..i, SyntaxRole::Keyword));
            } else if is_shulni_effect(word) {
                out.push((start..i, SyntaxRole::Tag));
            } else if bytes.get(i) == Some(&b'(') {
                out.push((start..i, SyntaxRole::Function));
            } else if is_shulni_type(word)
                || word.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
            {
                out.push((start..i, SyntaxRole::TypeName));
            }
            continue;
        }
        if matches!(
            b,
            b'=' | b':' | b'+' | b'-' | b'*' | b'/' | b'!' | b'<' | b'>' | b'&' | b'|' | b'?'
        ) {
            out.push((i..i + 1, SyntaxRole::Operator));
            i += 1;
            continue;
        }
        let step = line[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    out
}

fn lex_json_line(line: &str) -> Vec<(Range<usize>, SyntaxRole)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let end = consume_quoted(line, i, b'"');
            let mut look = end;
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            let role = if bytes.get(look) == Some(&b':') {
                SyntaxRole::Property
            } else {
                SyntaxRole::String
            };
            out.push((i..end, role));
            i = end;
            continue;
        }
        if (b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) || b.is_ascii_digit() {
            let start = i;
            if b == b'-' {
                i += 1;
            }
            let end = consume_number(bytes, i);
            out.push((start..end, SyntaxRole::Number));
            i = end;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            if matches!(&line[start..i], "true" | "false" | "null") {
                out.push((start..i, SyntaxRole::Keyword));
            }
            continue;
        }
        let step = line[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    out
}

fn lex_markdown_line(line: &str) -> Vec<(Range<usize>, SyntaxRole)> {
    let mut out = Vec::new();
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if trimmed.starts_with('#') {
        out.push((indent..line.len(), SyntaxRole::Tag));
        return out;
    }
    if trimmed.starts_with("```") {
        out.push((indent..line.len(), SyntaxRole::Comment));
        return out;
    }
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'`' {
                i += line[i..].chars().next().map_or(1, char::len_utf8);
            }
            if i < bytes.len() {
                i += 1;
            }
            out.push((start..i, SyntaxRole::String));
            continue;
        }
        i += line[i..].chars().next().map_or(1, char::len_utf8);
    }
    out
}

fn lex_shell_line(line: &str) -> Vec<(Range<usize>, SyntaxRole)> {
    let mut out = Vec::new();
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if trimmed.starts_with('#') {
        out.push((indent..line.len(), SyntaxRole::Comment));
        return out;
    }
    lex_inline_values(line, 0, true, true, &mut out);
    out
}

fn lex_inline_values(
    line: &str,
    start_offset: usize,
    allow_single_quote: bool,
    posix_single_quote: bool,
    out: &mut Vec<(Range<usize>, SyntaxRole)>,
) {
    let bytes = line.as_bytes();
    let mut i = start_offset;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            out.push((i..line.len(), SyntaxRole::Comment));
            break;
        }
        if b == b'"' || (allow_single_quote && b == b'\'') {
            let end = if posix_single_quote && b == b'\'' {
                consume_single_quoted_literal(line, i)
            } else {
                consume_quoted(line, i, b)
            };
            out.push((i..end, SyntaxRole::String));
            i = end;
            continue;
        }
        if (b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) || b.is_ascii_digit() {
            let prev_ident = i > start_offset && is_ident_cont(bytes[i - 1]);
            if !prev_ident {
                let start = i;
                if b == b'-' {
                    i += 1;
                }
                let end = consume_number(bytes, i);
                out.push((start..end, SyntaxRole::Number));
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
                out.push((start..i, SyntaxRole::Keyword));
            }
            continue;
        }
        let step = line[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlights_rust_tokens_and_char_boundaries() {
        let line = "pub fn greet() -> String { println!(\"héllo\"); } // ok";
        let spans = tokenize_line("src/lib.rs", line);
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "pub" && *role == SyntaxRole::Keyword)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "greet" && *role == SyntaxRole::Function)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "String" && *role == SyntaxRole::TypeName)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "println!" && *role == SyntaxRole::MacroCall)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "\"héllo\"" && *role == SyntaxRole::String)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "// ok" && *role == SyntaxRole::Comment)
        );
        for (r, _) in &spans {
            assert!(line.is_char_boundary(r.start));
            assert!(line.is_char_boundary(r.end));
        }
    }

    #[test]
    fn highlights_toml_markdown_and_caps_oversized_lines() {
        let toml = "edition = \"2024\"";
        let ts = tokenize_line("Cargo.toml", toml);
        assert!(ts.iter().any(|(_, role)| *role == SyntaxRole::Property));
        assert!(ts.iter().any(|(_, role)| *role == SyntaxRole::String));

        let md = "# Title `code`";
        let ms = tokenize_line("README.md", md);
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].1, SyntaxRole::Tag);

        let huge = "a".repeat(MAX_SYNTAX_LINE_BYTES + 1);
        assert!(tokenize_line("src/big.rs", &huge).is_empty());
    }

    #[test]
    fn highlights_shulni_effects_contracts_and_attributes() {
        let line = "@crypto_leaf pub fn seal(k: Secret<U32>, h: Handle<U8>) -> U32 ! {Io} requires k != 0 ensures true // ok";
        let spans = tokenize_line("wave3/pn_core/src/overlay.sn", line);
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "@crypto_leaf"
                    && *role == SyntaxRole::Attribute)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "pub" && *role == SyntaxRole::Keyword)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "requires" && *role == SyntaxRole::Keyword)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "ensures" && *role == SyntaxRole::Keyword)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "Io" && *role == SyntaxRole::Tag)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "Secret" && *role == SyntaxRole::TypeName)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "Handle" && *role == SyntaxRole::TypeName)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "seal" && *role == SyntaxRole::Function)
        );
        assert!(
            spans
                .iter()
                .any(|(r, role)| &line[r.clone()] == "// ok" && *role == SyntaxRole::Comment)
        );
        for (r, _) in &spans {
            assert!(line.is_char_boundary(r.start));
            assert!(line.is_char_boundary(r.end));
        }

        let utf8_line = "let msg: Str = \"héllo\" /// doc";
        let u_spans = tokenize_line("main.sn", utf8_line);
        assert!(
            u_spans.iter().any(
                |(r, role)| &utf8_line[r.clone()] == "\"héllo\"" && *role == SyntaxRole::String
            )
        );
        assert!(
            u_spans
                .iter()
                .any(|(r, role)| &utf8_line[r.clone()] == "/// doc"
                    && *role == SyntaxRole::CommentDoc)
        );
        for (r, _) in &u_spans {
            assert!(utf8_line.is_char_boundary(r.start));
            assert!(utf8_line.is_char_boundary(r.end));
        }
    }

    #[test]
    fn lexes_multibyte_char_escaped_kv_negative_json_and_posix_shell_quotes() {
        let rust_line = "let ch = 'é';";
        let r_spans = tokenize_line("src/lib.rs", rust_line);
        assert!(
            r_spans
                .iter()
                .any(|(r, role)| &rust_line[r.clone()] == "'é'" && *role == SyntaxRole::String)
        );

        let yaml_url = "- https://example.com";
        let y_spans = tokenize_line("config.yaml", yaml_url);
        assert!(
            !y_spans
                .iter()
                .any(|(_, role)| *role == SyntaxRole::Property),
            "URL colon must not split YAML value into property"
        );

        let toml_kv = r#""a\"=b" = 7"#;
        let t_spans = tokenize_line("Cargo.toml", toml_kv);
        assert!(
            t_spans
                .iter()
                .any(|(r, role)| &toml_kv[r.clone()] == r#""a\"=b" "#
                    && *role == SyntaxRole::Property)
        );

        let json_line = r#"{"delta": -42}"#;
        let j_spans = tokenize_line("data.json", json_line);
        assert!(
            j_spans
                .iter()
                .any(|(r, role)| &json_line[r.clone()] == "-42" && *role == SyntaxRole::Number)
        );

        let sh_line = r#"echo 'foo\' true"#;
        let s_spans = tokenize_line("run.sh", sh_line);
        assert!(
            s_spans
                .iter()
                .any(|(r, role)| &sh_line[r.clone()] == r#"'foo\'"# && *role == SyntaxRole::String)
        );
        assert!(
            s_spans
                .iter()
                .any(|(r, role)| &sh_line[r.clone()] == "true" && *role == SyntaxRole::Keyword)
        );
    }
}
